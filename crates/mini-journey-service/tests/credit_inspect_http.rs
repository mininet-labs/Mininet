//! The credit inspector through the journey service, over real loopback HTTP
//! (D-0791): a credit object is sent between two homes with the existing sealed
//! carrier, listed, and inspected by the SEPARATE value-side process, and the
//! page-facing result keeps delivery and settlement apart.
#![allow(dead_code)]
//! The journey service over its REAL loopback HTTP surface, with two homes and
//! two service instances: identities, card and grant exchange, a sealed message,
//! restart stability, revocation, an interrupted send retried through the UI
//! path, and the negative HTTP cases. No browser is involved: requests are raw
//! HTTP over a TCP socket.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use mini_journey_service::Running;
use serde_json::{json, Value};

/// The fault-injection hook is process-global, so these tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

fn raw(port: u16, request: &[u8]) -> Reply {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    s.write_all(request).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Reply {
        status,
        headers,
        body: body.to_string(),
    }
}

fn get(port: u16, path: &str, extra: &str) -> Reply {
    raw(
        port,
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n").as_bytes(),
    )
}

struct Client {
    port: u16,
    cookie: String,
    cap: String,
    csrf: String,
}

impl Client {
    /// Open a session the way the browser does: the single-use launch link,
    /// the cookie, the capability from the URL fragment, then the CSRF token.
    fn open(running: &Running) -> Client {
        let url = running.launch_url().unwrap();
        let port = running.port();
        let path = url.split(&format!("127.0.0.1:{port}")).nth(1).unwrap();
        let r = get(port, path, "");
        assert_eq!(r.status, 303, "{}", r.body);
        let cookie = r
            .header("set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert!(r.header("set-cookie").unwrap().contains("HttpOnly"));
        let cap = r
            .header("location")
            .unwrap()
            .trim_start_matches("/#")
            .to_string();
        let s = get(
            port,
            "/api/session",
            &format!("Cookie: {cookie}\r\nX-Capability: {cap}\r\n"),
        );
        assert_eq!(s.status, 200);
        let csrf = s.json()["csrf"].as_str().unwrap().to_string();
        Client {
            port,
            cookie,
            cap,
            csrf,
        }
    }

    fn post_raw(&self, body: &str, tweak: impl Fn(&str) -> String) -> Reply {
        let head = format!(
            "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: http://127.0.0.1:{p}\r\nContent-Type: application/json\r\nCookie: {c}\r\nX-Capability: {k}\r\nX-Csrf-Token: {t}\r\nContent-Length: {n}\r\n\r\n{body}",
            p = self.port,
            c = self.cookie,
            k = self.cap,
            t = self.csrf,
            n = body.len(),
        );
        raw(self.port, tweak(&head).as_bytes())
    }

    fn op(&self, body: Value) -> Value {
        let r = self.post_raw(&body.to_string(), |h| h.to_string());
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    }

    fn ok(&self, body: Value) -> Value {
        let r = self.op(body.clone());
        assert_eq!(r["ok"], true, "{body} -> {r}");
        r
    }

    fn fail(&self, body: Value) -> String {
        let r = self.op(body.clone());
        assert_eq!(r["ok"], false, "{body} -> {r}");
        r["message"].as_str().unwrap_or("").to_string()
    }

    /// Download `name` from this service and upload it to `to` as `as_name`.
    fn send_file(&self, name: &str, to: &Client, as_name: &str) {
        let r = self.ok(json!({"op": "exchange_export", "name": name}));
        to.ok(json!({"op": "exchange_import", "name": as_name, "hex": r["hex"]}));
    }
}

struct Pair {
    dir: tempfile::TempDir,
}

impl Pair {
    fn home(&self, who: &str) -> PathBuf {
        self.dir.path().join(who)
    }
}

fn did_of(show: &Value) -> String {
    show["result"]["result"]["human_did"]
        .as_str()
        .or_else(|| show["result"]["human_did"].as_str())
        .unwrap_or_else(|| panic!("no human_did in {show}"))
        .to_string()
}

fn grant_id(grant: &Value) -> String {
    grant["result"]["result"]["grant_id"]
        .as_str()
        .or_else(|| grant["result"]["grant_id"].as_str())
        .unwrap_or_else(|| panic!("no grant_id in {grant}"))
        .to_string()
}

/// Identities, KEL trust, a card, a grant and its acceptance, over HTTP.
fn establish(alice: &Client, bob: &Client, budget: u64, tag: &str) -> String {
    let card = format!("bob-{tag}.card");
    bob.ok(json!({"op": "contact_card_create", "file": card}));
    bob.send_file(&card, alice, &card);
    let grant_file = format!("grant-{tag}.sealed");
    let g = alice.ok(json!({"op": "grant_create", "card": card, "budget": budget,
                            "valid_secs": 3600, "file": grant_file}));
    alice.send_file(&grant_file, bob, &grant_file);
    bob.ok(json!({"op": "grant_accept", "file": grant_file}));
    grant_id(&g)
}

fn bootstrap_identities(alice: &Client, bob: &Client) -> (String, String) {
    let a = alice.ok(json!({"op": "identity_init"}));
    let b = bob.ok(json!({"op": "identity_init"}));
    for (me, peer, name) in [(alice, bob, "alice"), (bob, alice, "bob")] {
        let f = format!("{name}.kel");
        me.ok(json!({"op": "kel_export", "file": f}));
        me.send_file(&f, peer, &f);
        peer.ok(json!({"op": "kel_trust", "file": f}));
    }
    (did_of(&a), did_of(&b))
}

use mini_journey_service::inspect::ProcessInspector;
use std::time::Duration;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../mini-settlement/tests/vectors"
);

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(seed: u8) -> String {
    hexs(
        &mini_crypto::SigningKey::from_seed(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// The real inspector binary, built once (it is a separate crate, so cargo does
/// not build it for this package's tests).
fn inspector_binary() -> std::path::PathBuf {
    static BUILT: std::sync::Once = std::sync::Once::new();
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap().parent().unwrap().to_path_buf();
    let path = dir.join(mini_journey_service::inspect::INSPECTOR_NAME);
    BUILT.call_once(|| {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = std::process::Command::new(cargo)
            .args(["build", "-p", "mini-credit-inspect"])
            .status()
            .unwrap();
        assert!(status.success());
    });
    assert!(path.is_file(), "{path:?}");
    path
}

struct Pair2 {
    pair: Pair,
    alice: Client,
    bob: Client,
    ha: PathBuf,
    hb: PathBuf,
    sa: Option<Running>,
    sb: Option<Running>,
    grant: String,
}

impl Pair2 {
    fn start(inspector: ProcessInspector) -> Pair2 {
        let pair = Pair {
            dir: tempfile::tempdir().unwrap(),
        };
        let (ha, hb) = (pair.home("alice"), pair.home("bob"));
        let sa = Running::start_with(&ha, 0, inspector).unwrap();
        let sb = Running::start(&hb, 0).unwrap();
        let (alice, bob) = (Client::open(&sa), Client::open(&sb));
        bootstrap_identities(&alice, &bob);
        let grant = establish(&alice, &bob, 8, "credit");
        Pair2 {
            pair,
            alice,
            bob,
            ha,
            hb,
            sa: Some(sa),
            sb: Some(sb),
            grant,
        }
    }

    /// Bob sends `file` as a credit object (through the CLI: the page has no
    /// credit-sending operation in this slice); Alice receives it. Returns its
    /// (grant, message) ids from Alice's credit list.
    fn deliver(&self, vector: &str, label: &str) -> (String, String) {
        let before = self.credit_ids();
        let out = self.hb.join("exchange").join(format!("{label}.sealed"));
        let argv: Vec<String> = [
            "--home",
            self.hb.to_str().unwrap(),
            "msg",
            "send",
            "--grant",
            &self.grant,
            "--credit-file",
            &format!("{VECTORS}/{vector}"),
            "--label",
            label,
            "--out",
            out.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        mini_cli::run(&argv).unwrap();
        self.bob.send_file(
            &format!("{label}.sealed"),
            &self.alice,
            &format!("{label}.sealed"),
        );
        let got = self
            .alice
            .ok(json!({"op": "msg_receive", "file": format!("{label}.sealed")}));
        assert_eq!(
            got["messages"].as_array().unwrap().len(),
            0,
            "a credit object is not a text message"
        );
        let after = self.credit_ids();
        let new: Vec<_> = after.into_iter().filter(|i| !before.contains(i)).collect();
        assert_eq!(new.len(), 1);
        new[0].clone()
    }

    fn credit_ids(&self) -> Vec<(String, String)> {
        self.alice.ok(json!({"op": "credit_list"}))["credit"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["grant_id"].as_str().unwrap().to_string(),
                    c["message_id"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn stop(mut self) {
        self.sa.take().unwrap().stop();
        self.sb.take().unwrap().stop();
    }
}

fn real_inspector() -> ProcessInspector {
    ProcessInspector::at(inspector_binary(), Duration::from_secs(10), 16 * 1024)
}

fn borrower(g: &str, m: &str) -> Value {
    json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "borrower",
           "borrower_key": key(2), "issuer_key": key(1), "network_id": hexs(&[3u8; 32]),
           "max_height_span": 10})
}

fn payee(g: &str, m: &str, pg: &str, pm: &str) -> Value {
    json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "payee",
           "payee_commitment": hexs(&[6u8; 32]), "permit_grant": pg, "permit_message": pm,
           "issuer_key": key(1), "network_id": hexs(&[3u8; 32]), "max_height_span": 10,
           "observed_height": 15})
}

fn delivery(r: &Value) -> &Value {
    &r["inspection"]["output"]["delivery"]
}

fn settlement_is_only_pending(r: &Value) {
    let s = &r["inspection"]["output"]["settlement"];
    assert_eq!(s["established"], false);
    assert_eq!(s["state"], "pending");
    assert!(s["explain"]
        .as_str()
        .unwrap()
        .contains("consults no ledger"));
}

#[test]
fn a_received_credit_object_is_listed_then_inspected_with_delivery_verified_and_settlement_pending()
{
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = Pair2::start(real_inspector());
    let status = p.alice.ok(json!({"op": "status"}));
    assert_eq!(status["credit_inspector"], "available");
    let (pg, pm) = p.deliver("credit_delivery_permit.bin", "permit");
    let (ig, im) = p.deliver("credit_delivery_iou.bin", "iou");

    let listed = p.alice.op(json!({"op": "credit_list"}));
    assert_eq!(listed["ok"], true);
    assert_eq!(listed["total"], 2);
    assert_eq!(listed["shown"], 2);
    let labels: Vec<&str> = listed["credit"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["label"].as_str().unwrap())
        .collect();
    assert!(labels.contains(&"permit") && labels.contains(&"iou"));
    for c in listed["credit"].as_array().unwrap() {
        assert_eq!(c["sha256"].as_str().unwrap().len(), 64);
        assert!(c["bytes"].as_u64().unwrap() > 100);
        assert!(c["from"].as_str().unwrap().starts_with("did:mini:"));
    }
    // The listing never carries the object itself.
    assert!(
        !listed.to_string().contains("offline-credit"),
        "no payload bytes"
    );

    // Structure: well-formed, explicitly NOT tied to the recipient.
    let s = p
        .alice
        .ok(json!({"op": "credit_inspect", "grant": ig, "message": im, "mode": "structure"}));
    assert_eq!(s["inspection"]["capability"], "available");
    assert_eq!(delivery(&s)["verdict"], "verified");
    assert_eq!(delivery(&s)["bound_to_recipient"], false);
    assert_eq!(delivery(&s)["kind"], "iou");
    assert_eq!(delivery(&s)["terms"]["amount_micro"], "50");
    settlement_is_only_pending(&s);

    // A permit opened as its borrower: delivery verified, settlement pending.
    let b = p.alice.ok(borrower(&pg, &pm));
    assert_eq!(delivery(&b)["verdict"], "verified");
    assert_eq!(delivery(&b)["bound_to_recipient"], true);
    assert_eq!(delivery(&b)["signature_checked"], true);
    assert_eq!(delivery(&b)["terms"]["limit_micro"], "100");
    settlement_is_only_pending(&b);

    // An IOU opened as its payee against that permit.
    let i = p.alice.ok(payee(&ig, &im, &pg, &pm));
    assert_eq!(delivery(&i)["verdict"], "verified");
    assert_eq!(delivery(&i)["kind"], "iou");
    assert_eq!(delivery(&i)["terms"]["amount_micro"], "50");
    settlement_is_only_pending(&i);

    // Wrong anchors are a typed refusal, and settlement is still not established.
    let mut wrong = borrower(&pg, &pm);
    wrong["borrower_key"] = json!(key(9));
    let w = p.alice.ok(wrong);
    assert_eq!(delivery(&w)["verdict"], "refused");
    assert_eq!(delivery(&w)["code"], "wrong_recipient");
    settlement_is_only_pending(&w);
    let mut late = payee(&ig, &im, &pg, &pm);
    late["observed_height"] = json!(99);
    assert_eq!(
        delivery(&p.alice.ok(late))["code"],
        "payload_outside_window"
    );

    // An object that is not there, and a damaged record, are plain refusals.
    let none = p.alice.fail(json!({"op": "credit_inspect", "grant": "0".repeat(32), "message": "1".repeat(32), "mode": "structure"}));
    assert!(none.contains("no such received credit object"), "{none}");
    p.stop();
}

#[test]
fn a_missing_inspector_is_an_explicit_capability_status_not_an_error() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = Pair2::start(ProcessInspector::absent());
    assert_eq!(
        p.alice.ok(json!({"op": "status"}))["credit_inspector"],
        "not_installed"
    );
    let (g, m) = p.deliver("credit_delivery_iou.bin", "iou");
    let r = p
        .alice
        .ok(json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "structure"}));
    assert_eq!(r["ok"], true);
    assert_eq!(r["inspection"]["capability"], "not_installed");
    assert!(r["inspection"]["output"].is_null());
    // The list still works without an inspector.
    assert_eq!(p.alice.ok(json!({"op": "credit_list"}))["total"], 1);
    // And the page says so in words.
    let js = get(p.alice.port, "/inspect_view.js", "");
    assert!(js.body.contains("Credit inspector not installed"));
    p.stop();
}

/// A stub inspector: a shell script at a fixed path.
fn stub(dir: &Path, name: &str, script: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

const VALID_LINE: &str = r#"{"tool":"mini-credit-inspect","version":1,"mode":"structure","delivery":{"verdict":"verified","code":"ok","explain":"x","kind":"iou","digest":null,"object_id":null,"binding":"not_checked","bound_to_recipient":false,"signature":"not_checked","signature_checked":false,"terms_status":"none","terms":null},"settlement":{"established":false,"state":"pending","explain":"This tool consults no ledger"}}"#;

#[test]
fn typed_fields_cannot_inject_arguments_and_the_argv_is_the_fixed_one() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("argv.log");
    let stdin_copy = tmp.path().join("stdin.bin");
    let script = format!(
        "printf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nprintf '%s\\n' '{}'",
        log.display(),
        stdin_copy.display(),
        VALID_LINE
    );
    let stub_path = stub(tmp.path(), "stub-inspector", &script);
    let p = Pair2::start(ProcessInspector::at(
        stub_path,
        Duration::from_secs(10),
        16 * 1024,
    ));
    let (g, m) = p.deliver("credit_delivery_iou.bin", "iou");
    let (pg, pm) = p.deliver("credit_delivery_permit.bin", "permit");

    // Malformed typed fields are refused before anything is run.
    let mut attempts: Vec<Value> = Vec::new();
    let bad_hex = [
        "",
        "zz",
        "--issuer-key",
        "-",
        "A".repeat(64).as_str(),
        "0".repeat(63).as_str(),
        "0".repeat(65).as_str(),
        "0x00",
        "00 00",
        "0\u{0}0",
        "../..",
        "$(id)",
        "`id`",
        ";",
        "\n",
        "--max-height-span=1",
    ]
    .map(String::from);
    for h in &bad_hex {
        for field in ["borrower_key", "issuer_key", "network_id"] {
            let mut body = borrower(&g, &m);
            body[field] = json!(h);
            attempts.push(body);
        }
        let mut body = borrower(&g, &m);
        body["grant"] = json!(h);
        attempts.push(body);
        let mut body = payee(&g, &m, &pg, &pm);
        body["permit_message"] = json!(h);
        attempts.push(body);
        let mut body = payee(&g, &m, &pg, &pm);
        body["payee_commitment"] = json!(h);
        attempts.push(body);
    }
    for n in [
        json!(-1),
        json!(1.5),
        json!("10"),
        json!(null),
        json!(u64::MAX),
        json!(1_000_000_000_000_001u64),
        json!([1]),
        json!({"a": 1}),
    ] {
        let mut body = borrower(&g, &m);
        body["max_height_span"] = n.clone();
        attempts.push(body);
        let mut body = payee(&g, &m, &pg, &pm);
        body["observed_height"] = n;
        attempts.push(body);
    }
    // A zero span is no span.
    let mut zero_span = borrower(&g, &m);
    zero_span["max_height_span"] = json!(0);
    attempts.push(zero_span);
    // Extra or mode-foreign fields, and unknown modes.
    let mut extra = borrower(&g, &m);
    extra["argv"] = json!(["--now-ms", "0"]);
    attempts.push(extra);
    let mut foreign = borrower(&g, &m);
    foreign["payee_commitment"] = json!(hexs(&[6u8; 32]));
    attempts.push(foreign);
    let mut structure_with_anchor =
        json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "structure"});
    structure_with_anchor["issuer_key"] = json!(key(1));
    attempts.push(structure_with_anchor);
    attempts.push(json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "--now-ms"}));
    attempts.push(json!({"op": "credit_inspect", "grant": g, "message": m}));
    for body in attempts {
        let r = p.alice.post_raw(&body.to_string(), |h| h.to_string());
        // `null` bytes in JSON arrive as the character, never as a C string.
        if r.status == 200 {
            panic!("accepted: {body}");
        }
        assert_eq!(r.status, 400, "{body}: {}", r.body);
        assert!(!log.exists(), "the inspector must not have run for {body}");
    }

    // A valid request runs the stub with EXACTLY the fixed vector, and the
    // stored bytes (not a path) on stdin.
    let ok = p.alice.ok(borrower(&g, &m));
    assert_eq!(ok["inspection"]["capability"], "available");
    let logged = std::fs::read_to_string(&log).unwrap();
    let expected: Vec<String> = mini_journey::credit::inspector_args(
        &mini_journey::credit::InspectMode::Borrower {
            borrower_key: mini_journey::credit::Hex32::parse("k", &key(2)).unwrap(),
            issuer_key: mini_journey::credit::Hex32::parse("k", &key(1)).unwrap(),
            network_id: mini_journey::credit::Hex32::parse("k", &hexs(&[3u8; 32])).unwrap(),
            max_height_span: 10,
        },
        None,
    );
    assert_eq!(
        logged.lines().map(String::from).collect::<Vec<_>>(),
        expected
    );
    let stored = std::fs::read(format!("{VECTORS}/credit_delivery_iou.bin")).unwrap();
    assert_eq!(
        std::fs::read(&stdin_copy).unwrap(),
        stored,
        "the stored object, byte for byte"
    );
    p.stop();
}

#[test]
fn a_hung_or_flooding_or_lying_inspector_is_cut_off_and_never_trusted() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let cases: [(&str, String, &str); 10] = [
        (
            "hang",
            "while :; do :; done".into(),
            "did not answer in time",
        ),
        (
            "flood",
            "while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done".into(),
            "more output than allowed",
        ),
        (
            "two-lines",
            format!("printf '%s\\n%s\\n' '{VALID_LINE}' '{VALID_LINE}'"),
            "not exactly one line",
        ),
        ("exits-nonzero", "echo oops; exit 3".into(), "exited with"),
        (
            "claims-final",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace("\"pending\"", "\"final\"")
            ),
            "settlement state this tool cannot establish",
        ),
        (
            "number-in-terms",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace("\"terms\":null", "\"terms\":{\"amount_micro\":50}")
            ),
            "not in the expected form",
        ),
        (
            "bound-without-binding",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace(
                    "\"bound_to_recipient\":false",
                    "\"bound_to_recipient\":true"
                )
            ),
            "not in the expected form",
        ),
        (
            "signature-claimed-unchecked",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace("\"signature_checked\":false", "\"signature_checked\":true")
            ),
            "not in the expected form",
        ),
        (
            "unknown-binding",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace("\"binding\":\"not_checked\"", "\"binding\":\"maybe\"")
            ),
            "not in the expected form",
        ),
        (
            "claims-established",
            format!(
                "printf '%s\\n' '{}'",
                VALID_LINE.replace("\"established\":false", "\"established\":true")
            ),
            "settlement state this tool cannot establish",
        ),
    ];
    for (name, script, expect) in cases {
        let path = stub(tmp.path(), name, &script);
        let p = Pair2::start(ProcessInspector::at(
            path,
            Duration::from_millis(1500),
            1024,
        ));
        let (g, m) = p.deliver("credit_delivery_iou.bin", "iou");
        let started = std::time::Instant::now();
        let msg = p
            .alice
            .fail(json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "structure"}));
        assert!(msg.contains(expect), "{name}: {msg}");
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "{name} was cut off promptly"
        );
        // The service is still healthy afterwards.
        assert_eq!(p.alice.ok(json!({"op": "credit_list"}))["total"], 1);
        p.stop();
    }
}

#[test]
fn a_tampered_stored_object_is_refused_before_it_reaches_the_inspector() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = Pair2::start(real_inspector());
    let (g, m) = p.deliver("credit_delivery_iou.bin", "iou");
    let path = p.ha.join("credit-inbox").join(format!("{g}-{m}.credit"));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let msg = p
        .alice
        .fail(json!({"op": "credit_inspect", "grant": g, "message": m, "mode": "structure"}));
    assert!(msg.contains("does not match its record"), "{msg}");
    p.stop();
}

#[test]
fn large_values_and_the_binding_states_reach_the_page_exactly() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let p = Pair2::start(real_inspector());
    let (pg, pm) = p.deliver("credit_delivery_permit_max.bin", "permit-max");
    let (ig, im) = p.deliver("credit_delivery_iou_max.bin", "iou-max");
    let (hg, hm) = p.deliver("credit_delivery_permit_heights.bin", "permit-heights");
    const MAX: &str = "18446744073709551615";
    // Verified open: exact decimal strings, every claim true.
    let b = p.alice.ok(borrower(&pg, &pm));
    let d = delivery(&b);
    assert_eq!(d["verdict"], "verified");
    assert_eq!(d["terms"]["limit_micro"], MAX);
    assert_eq!(d["binding"], "verified");
    assert_eq!(d["bound_to_recipient"], true);
    assert_eq!(d["signature"], "verified");
    assert_eq!(d["terms_status"], "verified");
    // Structure of the IOU and of the heights vector.
    let s = p
        .alice
        .ok(json!({"op": "credit_inspect", "grant": ig, "message": im, "mode": "structure"}));
    assert_eq!(delivery(&s)["terms"]["amount_micro"], MAX);
    assert_eq!(delivery(&s)["terms"]["sequence"], MAX);
    assert_eq!(delivery(&s)["binding"], "not_checked");
    assert_eq!(delivery(&s)["terms_status"], "unverified");
    let h = p
        .alice
        .ok(json!({"op": "credit_inspect", "grant": hg, "message": hm, "mode": "structure"}));
    assert_eq!(delivery(&h)["terms"]["issued_height"], "9007199254740993");
    assert_eq!(
        delivery(&h)["terms"]["valid_through_height"],
        "9007199254741003"
    );
    // A wrong recipient never claims a positive binding or shows terms.
    let mut wrong = borrower(&pg, &pm);
    wrong["borrower_key"] = json!(key(9));
    let w = p.alice.ok(wrong);
    let d = delivery(&w);
    assert_eq!(d["verdict"], "refused");
    assert_eq!(d["bound_to_recipient"], false);
    assert_eq!(d["binding"], "refused");
    assert!(d["terms"].is_null());
    assert_eq!(d["terms_status"], "none");
    p.stop();
}
