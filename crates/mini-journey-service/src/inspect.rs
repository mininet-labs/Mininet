//! Running the sibling value-side inspector (`mininet-credit-inspect`).
//!
//! The journey service links no value crate (P1, Directive 16), so a received
//! credit object is checked by a separate process. This module is the only
//! place that starts it, and it does so with every guard that keeps the
//! boundary closed:
//!
//! * the program is FIXED: `mininet-credit-inspect` located next to this
//!   executable (`std::env::current_exe`), never found through `PATH` and never
//!   named by a request;
//! * the arguments are the fixed vector built from validated typed fields
//!   (`mini_journey::credit::inspector_args`); the object travels on stdin;
//! * no shell, the environment is cleared, stderr is discarded, the working
//!   directory is the program's own;
//! * a hard timeout kills it, and its output is capped and must be ONE line.
//!
//! The answer is then checked by [`validate_output`] before anything shows it:
//! a settlement state other than `pending` is refused outright.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mini_journey::credit::{InspectRun, InspectRunner};
use serde_json::Value;

/// The inspector's file name, next to the service's own executable.
pub const INSPECTOR_NAME: &str = if cfg!(windows) {
    "mininet-credit-inspect.exe"
} else {
    "mininet-credit-inspect"
};
/// How long an inspection may take.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of inspector output read.
pub const DEFAULT_OUTPUT_CAP: usize = 16 * 1024;

/// Starts the inspector as a separate process.
#[derive(Debug, Clone)]
pub struct ProcessInspector {
    path: Option<PathBuf>,
    timeout: Duration,
    cap: usize,
}

impl ProcessInspector {
    /// The inspector installed next to this executable (the only default).
    pub fn sibling() -> Self {
        let path = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|d| d.join(INSPECTOR_NAME)));
        Self {
            path,
            timeout: DEFAULT_TIMEOUT,
            cap: DEFAULT_OUTPUT_CAP,
        }
    }

    /// An explicit program, timeout and output cap (tests use stubs).
    pub fn at(path: PathBuf, timeout: Duration, cap: usize) -> Self {
        Self {
            path: Some(path),
            timeout,
            cap,
        }
    }

    /// No inspector at all.
    pub fn absent() -> Self {
        Self {
            path: None,
            timeout: DEFAULT_TIMEOUT,
            cap: DEFAULT_OUTPUT_CAP,
        }
    }

    /// Whether the program exists as a plain file.
    pub fn installed(&self) -> bool {
        self.path
            .as_ref()
            .and_then(|p| std::fs::symlink_metadata(p).ok())
            .is_some_and(|m| m.is_file())
    }
}

impl InspectRunner for ProcessInspector {
    fn run(&self, args: &[String], stdin: &[u8]) -> InspectRun {
        let Some(path) = self.path.as_ref().filter(|_| self.installed()) else {
            return InspectRun::NotInstalled;
        };
        let mut command = Command::new(path);
        command
            .args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(dir) = path.parent() {
            command.current_dir(dir);
        }
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => return InspectRun::Failed(format!("could not start it: {e}")),
        };
        let deadline = Instant::now() + self.timeout;
        let object = stdin.to_vec();
        let mut input = child.stdin.take();
        let writer = std::thread::spawn(move || {
            if let Some(mut input) = input.take() {
                let _ = input.write_all(&object);
            }
        });
        let mut output = child.stdout.take().expect("piped");
        let cap = self.cap;
        let (tx, rx) = mpsc::channel::<Result<Vec<u8>, &'static str>>();
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match output.read(&mut chunk) {
                    Ok(0) => {
                        let _ = tx.send(Ok(buf));
                        return;
                    }
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > cap {
                            let _ = tx.send(Err("it wrote more output than allowed"));
                            return;
                        }
                    }
                    Err(_) => {
                        let _ = tx.send(Err("its output could not be read"));
                        return;
                    }
                }
            }
        });
        let outcome = rx.recv_timeout(self.timeout);
        let result = match outcome {
            Ok(Ok(buf)) => {
                // Output ended: now it must exit promptly too.
                loop {
                    match child.try_wait() {
                        Ok(Some(status)) if status.success() => break to_line(buf),
                        Ok(Some(status)) => {
                            break InspectRun::Failed(format!("it exited with {status}"))
                        }
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Ok(None) => break InspectRun::Failed("it did not exit in time".into()),
                        Err(e) => break InspectRun::Failed(e.to_string()),
                    }
                }
            }
            Ok(Err(why)) => InspectRun::Failed(why.into()),
            Err(_) => InspectRun::Failed("it did not answer in time".into()),
        };
        // Whatever happened, it does not outlive the request.
        let _ = child.kill();
        let _ = child.wait();
        let _ = writer.join();
        let _ = reader.join();
        result
    }
}

fn to_line(buf: Vec<u8>) -> InspectRun {
    let Ok(text) = String::from_utf8(buf) else {
        return InspectRun::Failed("its output is not text".into());
    };
    let line = text.strip_suffix('\n').unwrap_or(&text);
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return InspectRun::Failed("its output is not exactly one line".into());
    }
    InspectRun::Output(line.to_string())
}

const TRI: [&str; 3] = ["verified", "refused", "not_checked"];
const DELIVERY_KEYS: [&str; 12] = [
    "verdict",
    "code",
    "explain",
    "kind",
    "digest",
    "object_id",
    "binding",
    "bound_to_recipient",
    "signature",
    "signature_checked",
    "terms_status",
    "terms",
];
const NUMBER_TERMS: [&str; 6] = [
    "limit_micro",
    "issued_height",
    "valid_through_height",
    "not_after_ms",
    "sequence",
    "amount_micro",
];
const HEX_TERMS: [&str; 6] = [
    "network_id",
    "policy_revision",
    "serial",
    "borrower_key",
    "permit_id",
    "payee_commitment",
];

fn is_hex64(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// A canonical decimal u64 string: digits only, no leading zero, fits a u64.
fn is_decimal_u64(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'))
            && s.parse::<u64>().is_ok()
    })
}

fn validate_delivery(d: &Value) -> Result<(), String> {
    let bad = |why: &str| {
        Err(format!(
            "its delivery section is not in the expected form ({why})"
        ))
    };
    let Some(map) = d.as_object() else {
        return bad("not an object");
    };
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    let mut want = DELIVERY_KEYS.to_vec();
    want.sort_unstable();
    if keys != want {
        return bad("fields differ");
    }
    let s = |k: &str| d[k].as_str();
    let verdict = s("verdict");
    if !matches!(verdict, Some("verified" | "refused"))
        || !d["code"].is_string()
        || !d["explain"].is_string()
    {
        return bad("verdict");
    }
    let verified = verdict == Some("verified");
    let (Some(binding), Some(signature)) = (s("binding"), s("signature")) else {
        return bad("binding or signature");
    };
    if !TRI.contains(&binding) || !TRI.contains(&signature) {
        return bad("binding or signature state");
    }
    // A positive claim must be backed by the state that earns it.
    if d["bound_to_recipient"] != (verified && binding == "verified")
        || d["signature_checked"] != (verified && signature == "verified")
    {
        return bad("a claim without its check");
    }
    if (binding == "verified" || signature == "verified") && !verified {
        return bad("a refusal claims a passed check");
    }
    let terms_status = s("terms_status");
    if !matches!(terms_status, Some("verified" | "unverified" | "none")) {
        return bad("terms status");
    }
    if (terms_status == Some("none")) != d["terms"].is_null() {
        return bad("terms and their status disagree");
    }
    if terms_status == Some("verified")
        && !(verified && binding == "verified" && signature == "verified")
    {
        return bad("terms called verified without verification");
    }
    if !(d["kind"].is_null() || matches!(s("kind"), Some("permit" | "iou"))) {
        return bad("kind");
    }
    for k in ["digest", "object_id"] {
        if !(d[k].is_null() || is_hex64(&d[k])) {
            return bad(k);
        }
    }
    if !(d["object_id"].is_null() || verified && binding == "verified") {
        return bad("an object id without a verified delivery");
    }
    if let Some(terms) = d["terms"].as_object() {
        for (k, v) in terms {
            let ok = if NUMBER_TERMS.contains(&k.as_str()) {
                is_decimal_u64(v)
            } else if HEX_TERMS.contains(&k.as_str()) {
                is_hex64(v)
            } else {
                false
            };
            if !ok {
                return bad(&format!("term {k}"));
            }
        }
    }
    Ok(())
}

/// Check the inspector's one line against the closed shape the page relies on.
/// The only settlement state it may report is `pending`, it may never claim
/// settlement is established, a positive claim (addressed to you, signature
/// checked, contents verified) must be backed by the check that earns it, and
/// every number in the terms is a canonical decimal string.
pub fn validate_output(line: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(line).map_err(|_| "it did not answer with JSON")?;
    let field = |v: &Value, k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    if field(&v, "tool") != "mini-credit-inspect" || field(&v, "version") != 1 {
        return Err("it is not the expected inspector".into());
    }
    let mode = field(&v, "mode");
    if !matches!(
        mode.as_str(),
        Some("structure" | "open-borrower" | "open-payee")
    ) {
        return Err("it reported an unknown mode".into());
    }
    validate_delivery(&field(&v, "delivery"))?;
    let settlement = field(&v, "settlement");
    if field(&settlement, "established") != false
        || field(&settlement, "state") != "pending"
        || !field(&settlement, "explain").is_string()
        || settlement.as_object().map(|o| o.len()) != Some(3)
    {
        return Err("it reported a settlement state this tool cannot establish".into());
    }
    if v.as_object().map(|o| o.len()) != Some(5) {
        return Err("it added fields the page does not know".into());
    }
    Ok(v)
}
