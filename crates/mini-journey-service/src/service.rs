//! The journey service: a closed JSON operation set over `mini-journey`.
//!
//! `POST /api/op` carries one small JSON object `{"op": NAME, ...fields}`.
//! Every NAME is one of the cases in [`parse_op`]; an unknown NAME or an
//! unknown or missing field is refused. Journey operations become a typed
//! [`mini_journey::operation::Operation`] and run the same code the `mini`
//! CLI runs; the exchange operations move bounded files in and out of the
//! per-home exchange directory; `status` and `stop` are the service's own.
//! No operation takes a path, a command line or a command name.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mini_journey::credit::{Hex32, InspectMode};
use mini_journey::operation::{
    self, DidText, ExchangeName, HexId, MessageText, MsgCursor, Operation, OperationResult,
    MAX_EXCHANGE_FILE_BYTES,
};
use serde_json::{json, Map, Value};

use crate::http::{serve_loopback, Adapter, ApiHandler, Assets};
use crate::inspect::{validate_output, ProcessInspector};

/// The page's profile line: the one thing it must never blur.
pub const PROFILE: &str =
    "Identity journeys: this profile signs with your identity root and is NOT anonymous.";
/// Which transports exist in this slice.
pub const MODE: &str =
    "Offline only: Import/Export of files. Tor and relay delivery are not available here.";
/// The capability-matrix status of relay delivery.
pub const RELAY_STATUS: &str = "Relay delivery of grants and messages: not built (docs/design/beta-ui-capability-matrix.md row 11).";

/// The operation names that read or write exchange files (the UI's
/// Import/Export operations). A unit test keeps this equal to
/// `Operation::uses_exchange_files`.
pub const EXCHANGE_OPS: [&str; 10] = [
    "identity_backup_export",
    "identity_recover",
    "kel_export",
    "kel_trust",
    "contact_card_create",
    "grant_create",
    "grant_accept",
    "msg_send",
    "msg_send_retry",
    "msg_receive",
];

/// One parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOp {
    Journey(Operation),
    ExchangeList,
    ExchangeImport { name: ExchangeName, bytes: Vec<u8> },
    ExchangeExport { name: ExchangeName },
    Status,
    Stop,
}

fn take_str(map: &mut Map<String, Value>, key: &str) -> Result<String, String> {
    match map.remove(key) {
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(format!("`{key}` must be a string")),
        None => Err(format!("`{key}` is required")),
    }
}

fn take_u64(map: &mut Map<String, Value>, key: &str) -> Result<u64, String> {
    match map.remove(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| format!("`{key}` must be a non-negative whole number")),
        Some(_) => Err(format!("`{key}` must be a number")),
        None => Err(format!("`{key}` is required")),
    }
}

fn name(map: &mut Map<String, Value>, key: &str) -> Result<ExchangeName, String> {
    ExchangeName::parse(&take_str(map, key)?).map_err(|e| e.to_string())
}

fn id(map: &mut Map<String, Value>, key: &str) -> Result<HexId, String> {
    HexId::parse(&take_str(map, key)?).map_err(|e| e.to_string())
}

fn did(map: &mut Map<String, Value>, key: &str) -> Result<DidText, String> {
    DidText::parse(&take_str(map, key)?).map_err(|e| e.to_string())
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() > 2 * MAX_EXCHANGE_FILE_BYTES || s.is_empty() || !s.len().is_multiple_of(2) {
        return Err("file content must be non-empty hex within the size limit".into());
    }
    mini_journey::identity::hex_decode(s).map_err(|_| "file content is not valid hex".to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse one request body into a typed operation. Closed: every field of
/// every operation is consumed and a leftover field is an error.
pub fn parse_op(body: &[u8]) -> Result<ServiceOp, String> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "the request is not JSON")?;
    let Value::Object(mut map) = value else {
        return Err("the request must be a JSON object".into());
    };
    let op = take_str(&mut map, "op")?;
    let parsed = match op.as_str() {
        "identity_show" => ServiceOp::Journey(Operation::IdentityShow),
        "identity_init" => ServiceOp::Journey(Operation::IdentityInit),
        "identity_backup_export" => ServiceOp::Journey(Operation::IdentityBackupExport {
            file: name(&mut map, "file")?,
        }),
        "identity_recover" => ServiceOp::Journey(Operation::IdentityRecover {
            kel_bundle: name(&mut map, "kel_bundle")?,
            escrow: name(&mut map, "escrow")?,
        }),
        "kel_export" => ServiceOp::Journey(Operation::KelExport {
            file: name(&mut map, "file")?,
        }),
        "kel_trust" => ServiceOp::Journey(Operation::KelTrust {
            file: name(&mut map, "file")?,
        }),
        "contact_card_create" => ServiceOp::Journey(Operation::ContactCardCreate {
            file: name(&mut map, "file")?,
        }),
        "grant_create" => {
            let budget = take_u64(&mut map, "budget")?;
            ServiceOp::Journey(Operation::GrantCreate {
                card: name(&mut map, "card")?,
                budget: u32::try_from(budget).map_err(|_| "`budget` is too large".to_string())?,
                valid_secs: take_u64(&mut map, "valid_secs")?,
                file: name(&mut map, "file")?,
            })
        }
        "grant_accept" => ServiceOp::Journey(Operation::GrantAccept {
            file: name(&mut map, "file")?,
        }),
        "grant_revoke" => ServiceOp::Journey(Operation::GrantRevoke {
            grant: id(&mut map, "grant")?,
        }),
        "contact_list" => ServiceOp::Journey(Operation::ContactList),
        "contact_distrust" => ServiceOp::Journey(Operation::ContactDistrust {
            who: did(&mut map, "who")?,
            from_sn: take_u64(&mut map, "from_sn")?,
        }),
        "contact_distrust_clear" => ServiceOp::Journey(Operation::ContactDistrustClear {
            who: did(&mut map, "who")?,
        }),
        "msg_send" => ServiceOp::Journey(Operation::MsgSend {
            grant: id(&mut map, "grant")?,
            text: MessageText::parse(&take_str(&mut map, "text")?).map_err(|e| e.to_string())?,
            file: name(&mut map, "file")?,
        }),
        "msg_send_retry" => ServiceOp::Journey(Operation::MsgSendRetry {
            message: id(&mut map, "message")?,
            file: name(&mut map, "file")?,
        }),
        "msg_receive" => ServiceOp::Journey(Operation::MsgReceive {
            file: name(&mut map, "file")?,
        }),
        "msg_list" => {
            let after = match map.remove("after") {
                None | Some(Value::Null) => None,
                Some(Value::String(c)) => Some(MsgCursor::parse(&c).map_err(|e| e.to_string())?),
                Some(_) => return Err("`after` must be a string".into()),
            };
            let limit = match map.remove("limit") {
                None | Some(Value::Null) => 50,
                Some(Value::Number(n)) => n
                    .as_u64()
                    .filter(|n| (1..=200).contains(n))
                    .ok_or("`limit` is 1 to 200")? as u32,
                Some(_) => return Err("`limit` must be a number".into()),
            };
            ServiceOp::Journey(Operation::MsgList { after, limit })
        }
        "credit_list" => {
            let limit = match map.remove("limit") {
                None | Some(Value::Null) => 50,
                Some(Value::Number(n)) => n
                    .as_u64()
                    .filter(|n| (1..=200).contains(n))
                    .ok_or("`limit` is 1 to 200")? as u32,
                Some(_) => return Err("`limit` must be a number".into()),
            };
            ServiceOp::Journey(Operation::CreditList { limit })
        }
        "credit_inspect" => {
            let grant = id(&mut map, "grant")?;
            let message = id(&mut map, "message")?;
            let mode = parse_inspect_mode(&mut map)?;
            ServiceOp::Journey(Operation::CreditInspect {
                grant,
                message,
                mode,
            })
        }
        "msg_read" => ServiceOp::Journey(Operation::MsgRead {
            grant: id(&mut map, "grant")?,
            message: id(&mut map, "message")?,
        }),
        "msg_outbox" => ServiceOp::Journey(Operation::MsgOutbox),
        "exchange_list" => ServiceOp::ExchangeList,
        "exchange_import" => {
            let n = name(&mut map, "name")?;
            let bytes = hex_bytes(&take_str(&mut map, "hex")?)?;
            ServiceOp::ExchangeImport { name: n, bytes }
        }
        "exchange_export" => ServiceOp::ExchangeExport {
            name: name(&mut map, "name")?,
        },
        "status" => ServiceOp::Status,
        "stop" => ServiceOp::Stop,
        _ => return Err("unknown operation".into()),
    };
    if let Some(extra) = map.keys().next() {
        return Err(format!("unknown field `{extra}` for this operation"));
    }
    Ok(parsed)
}

fn hex32(map: &mut Map<String, Value>, key: &str) -> Result<Hex32, String> {
    Hex32::parse(key, &take_str(map, key)?).map_err(|e| e.to_string())
}

/// The closed set of inspection modes, each with exactly its own anchors.
fn parse_inspect_mode(map: &mut Map<String, Value>) -> Result<InspectMode, String> {
    let mode = take_str(map, "mode")?;
    let mode = match mode.as_str() {
        "structure" => InspectMode::Structure,
        "borrower" => InspectMode::Borrower {
            borrower_key: hex32(map, "borrower_key")?,
            issuer_key: hex32(map, "issuer_key")?,
            network_id: hex32(map, "network_id")?,
            max_height_span: take_u64(map, "max_height_span")?,
        },
        "payee" => InspectMode::Payee {
            payee_commitment: hex32(map, "payee_commitment")?,
            permit_grant: id(map, "permit_grant")?,
            permit_message: id(map, "permit_message")?,
            issuer_key: hex32(map, "issuer_key")?,
            network_id: hex32(map, "network_id")?,
            max_height_span: take_u64(map, "max_height_span")?,
            observed_height: take_u64(map, "observed_height")?,
        },
        _ => return Err("unknown inspection mode".into()),
    };
    mode.validate().map_err(|e| e.to_string())?;
    Ok(mode)
}

fn result_json(r: &OperationResult) -> Value {
    let envelope: Value = serde_json::from_str(&r.envelope).unwrap_or(Value::Null);
    json!({
        "ok": r.ok,
        "kind": r.kind,
        "error_code": r.error_code,
        "message": r.message,
        "result": envelope,
        "lines": r.lines,
        "messages": r.messages.iter().map(|m| json!({
            "name": m.name, "grant_id": m.grant_id, "message_id": m.message_id,
            "from": m.from, "sent_at_ms": m.sent_at_ms.to_string(), "text": m.text,
        })).collect::<Vec<_>>(),
        "total": r.total,
        "shown": r.messages.len() + r.credit.len(),
        "next": r.next,
        "credit": r.credit.iter().map(|c| json!({
            "grant_id": c.grant_id, "message_id": c.message_id, "from": c.from,
            "signing_sn": c.signing_sn.to_string(), "sent_at_ms": c.sent_at_ms.to_string(), "label": c.label,
            "bytes": c.bytes, "sha256": c.sha256,
        })).collect::<Vec<_>>(),
    })
}

fn refusal(kind: &str, message: &str) -> Value {
    json!({"ok": false, "kind": kind, "error_code": "usage", "message": message,
           "result": Value::Null, "lines": [], "messages": []})
}

/// The journey service: one home, one writer.
#[derive(Debug)]
pub struct JourneyService {
    home: PathBuf,
    _lock: File,
    run: Mutex<()>,
    stop: AtomicBool,
    inspector: ProcessInspector,
}

impl JourneyService {
    /// Open `home` (created owner-only) and take its single-writer lock; a
    /// second service on the same home is refused.
    pub fn open(home: &Path) -> Result<Self, String> {
        Self::open_with(home, ProcessInspector::sibling())
    }

    /// As [`Self::open`], with an explicit credit inspector (tests use stubs).
    pub fn open_with(home: &Path, inspector: ProcessInspector) -> Result<Self, String> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(home)
            .map_err(|e| format!("cannot create the journey home: {e}"))?;
        if home.is_symlink() {
            return Err("the journey home must not be a symlink".into());
        }
        let lock = mini_durable::try_lock_exclusive(&home.join("service.lock")).map_err(|_| {
            "another journey service is already using this home (one writer per home): stop it first".to_string()
        })?;
        Ok(Self {
            home: home.to_path_buf(),
            _lock: lock,
            run: Mutex::new(()),
            stop: AtomicBool::new(false),
            inspector,
        })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Run one parsed operation; operations run one at a time.
    pub fn execute(&self, op: &ServiceOp) -> Value {
        let _one_at_a_time = self.run.lock().unwrap_or_else(|p| p.into_inner());
        match op {
            ServiceOp::Journey(op) => {
                let mut r = operation::run_with(&self.home, op, &self.inspector);
                let mut inspection = Value::Null;
                if let Some(i) = r.inspection.take() {
                    inspection =
                        json!({"capability": i.capability.as_str(), "output": Value::Null});
                    match i.line.as_deref().map(validate_output) {
                        None => {}
                        Some(Ok(out)) => inspection["output"] = out,
                        Some(Err(why)) => {
                            r.ok = false;
                            r.message =
                                Some(format!("the credit inspector's answer was refused: {why}"));
                        }
                    }
                }
                let mut v = result_json(&r);
                v["inspection"] = inspection;
                v
            }
            ServiceOp::ExchangeList => match operation::exchange_list(&self.home) {
                Ok(files) => json!({
                    "ok": true, "kind": "exchange.list",
                    "files": files.iter().map(|(n, s)| json!({"name": n, "bytes": s})).collect::<Vec<_>>(),
                }),
                Err(e) => refusal("exchange.list", &e.to_string()),
            },
            ServiceOp::ExchangeImport { name, bytes } => {
                match operation::exchange_import(&self.home, name, bytes) {
                    Ok(()) => {
                        json!({"ok": true, "kind": "exchange.import", "name": name.as_str(), "bytes": bytes.len()})
                    }
                    Err(e) => refusal("exchange.import", &e.to_string()),
                }
            }
            ServiceOp::ExchangeExport { name } => {
                match operation::exchange_read(&self.home, name) {
                    Ok(bytes) => json!({
                        "ok": true, "kind": "exchange.export", "name": name.as_str(),
                        "bytes": bytes.len(), "hex": hex_encode(&bytes),
                    }),
                    Err(e) => refusal("exchange.export", &e.to_string()),
                }
            }
            ServiceOp::Status => json!({
                "ok": true, "kind": "service.status",
                "profile": PROFILE, "mode": MODE, "relay": RELAY_STATUS,
                "exchange_operations": EXCHANGE_OPS,
                "credit_inspector": if self.inspector.installed() { "available" } else { "not_installed" },
                "home": self.home.to_string_lossy(),
            }),
            ServiceOp::Stop => {
                self.request_stop();
                json!({"ok": true, "kind": "service.stop", "stopped": true})
            }
        }
    }
}

impl ApiHandler for JourneyService {
    fn op(&self, body: &[u8]) -> (u16, String) {
        match parse_op(body) {
            Ok(op) => (200, self.execute(&op).to_string()),
            Err(message) => (400, refusal("service.refused", &message).to_string()),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A running service: a loopback listener and the thread serving it.
#[derive(Debug)]
pub struct Running {
    adapter: Arc<Adapter<JourneyService>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// Bind a loopback port (`0` picks a free one) and start serving `home`.
    pub fn start(home: &Path, port: u16) -> Result<Self, String> {
        Self::start_with(home, port, ProcessInspector::sibling())
    }

    /// As [`Self::start`], with an explicit credit inspector.
    pub fn start_with(home: &Path, port: u16, inspector: ProcessInspector) -> Result<Self, String> {
        let service = Arc::new(JourneyService::open_with(home, inspector)?);
        let listener = std::net::TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| format!("cannot bind a loopback port: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let adapter = Arc::new(
            Adapter::new(
                service.clone(),
                Assets {
                    html: include_str!("../assets/app.html"),
                    js: include_str!("../assets/app.js"),
                    view_js: include_str!("../assets/inspect_view.js"),
                    css: include_str!("../assets/app.css"),
                },
                port,
            )
            .ok_or("no usable port")?,
        );
        let served = adapter.clone();
        let join = std::thread::spawn(move || {
            let svc = served.clone();
            let _ = serve_loopback(&listener, &served, now_ms, move || {
                svc.handler().stop_requested()
            });
        });
        Ok(Self {
            adapter,
            join: Some(join),
        })
    }

    pub fn port(&self) -> u16 {
        self.adapter.port()
    }

    /// A fresh single-use launch URL.
    pub fn launch_url(&self) -> Option<String> {
        self.adapter.launch_url(now_ms())
    }

    /// Ask the service to stop and wait for it; the home lock is released.
    pub fn stop(mut self) {
        self.adapter.handler().request_stop();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }

    /// Wait until a stop is requested (from the page) and the loop has ended.
    pub fn wait(mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange_flag(body: &str) -> bool {
        match parse_op(body.as_bytes()).unwrap() {
            ServiceOp::Journey(op) => op.uses_exchange_files(),
            _ => false,
        }
    }

    #[test]
    fn exchange_ops_list_matches_the_typed_operations() {
        let samples = [
            r#"{"op":"identity_backup_export","file":"b"}"#,
            r#"{"op":"identity_recover","kel_bundle":"a","escrow":"b"}"#,
            r#"{"op":"kel_export","file":"a"}"#,
            r#"{"op":"kel_trust","file":"a"}"#,
            r#"{"op":"contact_card_create","file":"a"}"#,
            r#"{"op":"grant_create","card":"a","budget":1,"valid_secs":60,"file":"b"}"#,
            r#"{"op":"grant_accept","file":"a"}"#,
            r#"{"op":"msg_send","grant":"00000000000000000000000000000000","text":"x","file":"a"}"#,
            r#"{"op":"msg_send_retry","message":"00000000000000000000000000000000","file":"a"}"#,
            r#"{"op":"msg_receive","file":"a"}"#,
        ];
        for s in samples {
            assert!(exchange_flag(s), "{s}");
            let op = serde_json::from_str::<Value>(s).unwrap()["op"]
                .as_str()
                .unwrap()
                .to_string();
            assert!(EXCHANGE_OPS.contains(&op.as_str()), "{op}");
        }
        for s in [
            r#"{"op":"identity_show"}"#,
            r#"{"op":"contact_list"}"#,
            r#"{"op":"msg_list"}"#,
            r#"{"op":"msg_outbox"}"#,
            r#"{"op":"grant_revoke","grant":"00000000000000000000000000000000"}"#,
        ] {
            assert!(!exchange_flag(s), "{s}");
        }
        assert_eq!(EXCHANGE_OPS.len(), 10);
    }

    #[test]
    fn the_operation_set_is_closed() {
        for bad in [
            r#"{"op":"identity_show","extra":1}"#,
            r#"{"op":"rm"}"#,
            r#"{"op":"run","argv":["identity","show"]}"#,
            r#"{"op":"msg_list","file":"x"}"#,
            r#"{"op":"msg_send","grant":"00000000000000000000000000000000","text":"x","file":"../x"}"#,
            r#"{"op":"msg_send","grant":"zz","text":"x","file":"a"}"#,
            r#"{"op":"grant_create","card":"a","budget":99999999999,"valid_secs":1,"file":"b"}"#,
            r#"[]"#,
            r#"{"op":3}"#,
            r#"not json"#,
        ] {
            assert!(parse_op(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
