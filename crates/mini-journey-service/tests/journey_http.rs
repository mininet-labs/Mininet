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

fn snapshot(c: &Client) -> Value {
    json!({
        "grants": c.ok(json!({"op": "contact_list"}))["lines"],
        "messages": c.ok(json!({"op": "msg_list"}))["messages"],
        "outbox": c.ok(json!({"op": "msg_outbox"}))["lines"],
        "files": c.ok(json!({"op": "exchange_list"}))["files"],
        "identity": c.ok(json!({"op": "identity_show"}))["result"]["result"],
    })
}

#[test]
fn two_services_complete_the_journey_and_survive_a_restart() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (ha, hb) = (pair.home("alice"), pair.home("bob"));
    let (sa, sb) = (
        Running::start(&ha, 0).unwrap(),
        Running::start(&hb, 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    // The page's header facts come from the service, not from the page.
    let status = alice.ok(json!({"op": "status"}));
    assert!(status["profile"]
        .as_str()
        .unwrap()
        .contains("NOT anonymous"));
    assert!(status["mode"].as_str().unwrap().contains("Offline only"));
    assert!(status["relay"].as_str().unwrap().contains("not built"));
    assert_eq!(status["exchange_operations"].as_array().unwrap().len(), 10);

    let (_alice_did, bob_did) = bootstrap_identities(&alice, &bob);
    let grant = establish(&alice, &bob, 3, "one");

    let sent = bob.ok(
        json!({"op": "msg_send", "grant": grant, "text": "hello alice",
                             "file": "m1.sealed"}),
    );
    assert!(sent["result"]["result"]["message_id"].is_string());
    bob.send_file("m1.sealed", &alice, "m1.sealed");
    let got = alice.ok(json!({"op": "msg_receive", "file": "m1.sealed"}));
    assert_eq!(got["messages"][0]["text"], "hello alice");
    // Delivered once: a second presentation of the same file is refused.
    let again = alice.fail(json!({"op": "msg_receive", "file": "m1.sealed"}));
    assert!(
        again.contains("replay") || again.contains("prekey"),
        "{again}"
    );
    let listed = alice.ok(json!({"op": "msg_list"}));
    assert_eq!(listed["messages"].as_array().unwrap().len(), 1);
    assert_eq!(listed["messages"][0]["from"], bob_did);
    assert!(alice.ok(json!({"op": "contact_list"}))["lines"][0]
        .as_str()
        .unwrap()
        .contains("used=1/3"));
    assert_eq!(
        bob.ok(json!({"op": "msg_outbox"}))["lines"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // RESTART: stop both services and start them again on the same homes.
    let before = (snapshot(&alice), snapshot(&bob));
    sa.stop();
    sb.stop();
    let (sa, sb) = (
        Running::start(&ha, 0).unwrap(),
        Running::start(&hb, 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    let after = (snapshot(&alice), snapshot(&bob));
    assert_eq!(
        before, after,
        "conversation and delivery state survive a restart"
    );
    // And the restarted pair still works: a second message flows and the
    // replay refusal survives the restart.
    let again = alice.fail(json!({"op": "msg_receive", "file": "m1.sealed"}));
    assert!(
        again.contains("replay") || again.contains("prekey"),
        "{again}"
    );
    bob.ok(json!({"op": "msg_send", "grant": grant, "text": "after restart", "file": "m2.sealed"}));
    bob.send_file("m2.sealed", &alice, "m2.sealed");
    alice.ok(json!({"op": "msg_receive", "file": "m2.sealed"}));
    assert_eq!(
        alice.ok(json!({"op": "msg_list"}))["messages"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // REVOCATION: Alice revokes; Bob (who has not heard) can still seal, but
    // Alice refuses to deliver, and nothing new appears in her inbox.
    alice.ok(json!({"op": "grant_revoke", "grant": grant}));
    bob.ok(json!({"op": "msg_send", "grant": grant, "text": "after revoke", "file": "m3.sealed"}));
    bob.send_file("m3.sealed", &alice, "m3.sealed");
    let refused = alice.fail(json!({"op": "msg_receive", "file": "m3.sealed"}));
    assert!(refused.contains("revoked"), "{refused}");
    assert_eq!(
        alice.ok(json!({"op": "msg_list"}))["messages"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // DISTRUST: a recipient can mark the sender's key states compromised.
    alice.ok(json!({"op": "contact_distrust", "who": bob_did, "from_sn": 0}));
    alice.ok(json!({"op": "contact_distrust_clear", "who": bob_did}));
    sa.stop();
    sb.stop();
}

#[test]
fn an_interrupted_send_retried_through_the_ui_path_is_one_visible_message() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (sa, sb) = (
        Running::start(&pair.home("alice"), 0).unwrap(),
        Running::start(&pair.home("bob"), 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    bootstrap_identities(&alice, &bob);
    let grant = establish(&alice, &bob, 16, "retry");
    let mut n = 0u64;
    loop {
        let text = format!("interrupted at boundary {n}");
        let mut file = format!("r{n}.sealed");
        mini_journey::identity::set_fault_after(Some(n));
        let attempt = bob.op(json!({"op": "msg_send", "grant": grant, "text": text, "file": file}));
        mini_journey::identity::set_fault_after(None);
        let finished = attempt["ok"] == true;
        if !finished {
            let outbox = bob.ok(json!({"op": "msg_outbox"}));
            let recorded: Vec<String> = outbox["lines"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            // The newest recorded message, if this attempt got far enough to
            // journal one; otherwise the send is simply made again.
            let before = n as usize;
            if recorded.len() > before {
                // Pick the one that has not been delivered yet.
                let delivered: Vec<String> = alice.ok(json!({"op": "msg_list"}))["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["name"].as_str().unwrap().to_string())
                    .collect();
                let mid = recorded
                    .iter()
                    .find(|id| !delivered.iter().any(|d| d.contains(id.as_str())))
                    .cloned()
                    .expect("a recorded, undelivered message");
                // A retry writes a NEW file name: an existing file is never replaced.
                file = format!("r{n}-retry.sealed");
                bob.ok(json!({"op": "msg_send_retry", "message": mid, "file": file}));
            } else {
                bob.ok(json!({"op": "msg_send", "grant": grant, "text": text, "file": file}));
            }
        }
        bob.send_file(&file, &alice, &file);
        alice.ok(json!({"op": "msg_receive", "file": file}));
        let seen = alice.ok(json!({"op": "msg_list"}));
        let hits = seen["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["text"] == text)
            .count();
        assert_eq!(hits, 1, "exactly one visible message at boundary {n}");
        // Presenting the same file again never makes a second one.
        assert!(!alice
            .fail(json!({"op": "msg_receive", "file": file}))
            .is_empty());
        assert_eq!(
            alice.ok(json!({"op": "msg_list"}))["messages"]
                .as_array()
                .unwrap()
                .len(),
            n as usize + 1
        );
        if finished {
            break;
        }
        n += 1;
        assert!(n < 12, "unbounded write boundaries");
    }
    sa.stop();
    sb.stop();
}

#[test]
fn the_http_surface_refuses_what_it_should() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("h");
    let running = Running::start(&home, 0).unwrap();
    let port = running.port();
    let c = Client::open(&running);
    let session = format!("Cookie: {}\r\nX-Capability: {}\r\n", c.cookie, c.cap);

    // The launch link is single-use.
    let url = running.launch_url().unwrap();
    let path = url
        .split(&format!("127.0.0.1:{port}"))
        .nth(1)
        .unwrap()
        .to_string();
    assert_eq!(get(port, &path, "").status, 303);
    assert_eq!(get(port, &path, "").status, 403);
    assert_eq!(get(port, "/bootstrap?t=wrong", "").status, 403);

    // Page and assets: served only to a session; the page says what it is.
    assert_eq!(get(port, "/", "").status, 403);
    let page = get(port, "/", &session);
    assert_eq!(page.status, 200);
    assert!(page.body.contains("NOT anonymous") && page.body.contains("not built"));
    assert!(page.body.contains("Import/Export"));
    let csp = page.header("content-security-policy").unwrap();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(get(port, "/app.js", "").status, 200);
    assert_eq!(get(port, "/app.css", "").status, 200);

    // Wrong Host (rebinding) and wrong Origin.
    let bad_host = raw(
        port,
        format!("GET /api/session HTTP/1.1\r\nHost: evil.example:{port}\r\n{session}\r\n")
            .as_bytes(),
    );
    assert_eq!(bad_host.status, 421);
    let bad_origin = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.replace("Origin: http://127.0.0.1", "Origin: http://evil.example")
    });
    assert_eq!(bad_origin.status, 403);
    let no_origin = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.lines()
            .filter(|l| !l.starts_with("Origin:"))
            .collect::<Vec<_>>()
            .join("\r\n")
    });
    assert_eq!(no_origin.status, 403);
    let cross_site = get(
        port,
        "/",
        &format!("{session}Sec-Fetch-Site: cross-site\r\n"),
    );
    assert_eq!(cross_site.status, 403);

    // Missing or wrong session, capability and CSRF.
    let no_cookie = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.lines()
            .filter(|l| !l.starts_with("Cookie:"))
            .collect::<Vec<_>>()
            .join("\r\n")
    });
    assert_eq!(no_cookie.status, 403);
    let wrong_cookie = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.replace(&c.cookie, &format!("mj_session_{port}=nope"))
    });
    assert_eq!(wrong_cookie.status, 403);
    let wrong_cap = c.post_raw(r#"{"op":"status"}"#, |h| h.replace(&c.cap, "0000"));
    assert_eq!(wrong_cap.status, 403);
    let no_csrf = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.lines()
            .filter(|l| !l.starts_with("X-Csrf-Token:"))
            .collect::<Vec<_>>()
            .join("\r\n")
    });
    assert_eq!(no_csrf.status, 403);
    let wrong_csrf = c.post_raw(r#"{"op":"status"}"#, |h| h.replace(&c.csrf, "0000"));
    assert_eq!(wrong_csrf.status, 403);
    let wrong_type = c.post_raw(r#"{"op":"status"}"#, |h| {
        h.replace("application/json", "application/x-www-form-urlencoded")
    });
    assert_eq!(wrong_type.status, 415);

    // Oversize body: refused from the declared length, before it is read.
    let big = format!(
        "POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\n{session}X-Csrf-Token: {}\r\nContent-Length: 50000000\r\n\r\n",
        c.csrf
    );
    assert_eq!(raw(port, big.as_bytes()).status, 413);
    // Malformed HTTP: chunked bodies, absolute-form targets, a bad verb.
    assert_eq!(
        raw(port, format!("POST /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes()).status,
        400
    );
    assert_eq!(
        raw(port, b"GET http://evil/ HTTP/1.1\r\nHost: x\r\n\r\n").status,
        400
    );
    assert_eq!(
        raw(
            port,
            format!("DELETE /api/op HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()
        )
        .status,
        400
    );

    // The route table is fixed: no other route, no command route.
    assert_eq!(get(port, "/api/command", &session).status, 404);
    assert_eq!(get(port, "/api/op", &session).status, 405);
    assert_eq!(get(port, "/../etc/passwd", &session).status, 400);
    assert_eq!(get(port, "/%2e%2e/x", &session).status, 400);

    // The operation set is closed.
    for body in [
        r#"{"op":"rm"}"#,
        r#"{"op":"run","argv":["identity","show"]}"#,
        r#"{"op":"identity_show","extra":true}"#,
        r#"{"op":"msg_list","file":"x"}"#,
        r#"[]"#,
        r#"nonsense"#,
    ] {
        let r = c.post_raw(body, |h| h.to_string());
        assert_eq!(r.status, 400, "{body}: {}", r.body);
        assert_eq!(r.json()["ok"], false);
    }
    // Path traversal in a file name, in every file-taking operation.
    for name in [
        "../identity.lock",
        "/etc/passwd",
        ".hidden",
        "a/b",
        "..",
        "a..b",
        "",
    ] {
        for body in [
            json!({"op": "msg_receive", "file": name}),
            json!({"op": "exchange_export", "name": name}),
            json!({"op": "exchange_import", "name": name, "hex": "00"}),
            json!({"op": "contact_card_create", "file": name}),
            json!({"op": "kel_trust", "file": name}),
        ] {
            let r = c.post_raw(&body.to_string(), |h| h.to_string());
            assert_eq!(r.status, 400, "{body}: {}", r.body);
        }
    }
    // Import limits and overwrite protection.
    c.ok(json!({"op": "exchange_import", "name": "a.bin", "hex": "0102"}));
    assert!(c
        .fail(json!({"op": "exchange_import", "name": "a.bin", "hex": "0102"}))
        .contains("already exists"));
    let too_big = "00".repeat(mini_journey::operation::MAX_EXCHANGE_FILE_BYTES + 1);
    let r = c.post_raw(
        &json!({"op": "exchange_import", "name": "big.bin", "hex": too_big}).to_string(),
        |h| h.to_string(),
    );
    assert_eq!(r.status, 400);
    // A file that is not there is a plain, actionable refusal, not a crash.
    c.ok(json!({"op": "identity_init"}));
    let missing = c.fail(json!({"op": "msg_receive", "file": "nothing.sealed"}));
    assert!(missing.contains("nothing.sealed"), "{missing}");

    // A second service on the same home is refused while the first runs.
    let second = Running::start(&home, 0).unwrap_err();
    assert!(second.contains("already using this home"), "{second}");
    // The page can stop the service; afterwards the home can be reused.
    let stopped = c.ok(json!({"op": "stop"}));
    assert_eq!(stopped["stopped"], true);
    running.wait();
    Running::start(&home, 0).unwrap().stop();
}

#[test]
fn the_exchange_directory_and_home_are_owner_only() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("h");
    let running = Running::start(&home, 0).unwrap();
    let c = Client::open(&running);
    c.ok(json!({"op": "exchange_import", "name": "x.bin", "hex": "aabb"}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home), 0o700);
        assert_eq!(mode(&home.join("exchange")), 0o700);
        assert_eq!(mode(&home.join("exchange/x.bin")) & 0o077, 0);
    }
    running.stop();
}

#[test]
fn a_listener_that_is_not_loopback_is_refused() {
    use mini_journey_service::http::{serve_loopback, Adapter, Assets};
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let service =
        std::sync::Arc::new(mini_journey_service::JourneyService::open(dir.path()).unwrap());
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let adapter = std::sync::Arc::new(
        Adapter::new(
            service,
            Assets {
                html: "",
                js: "",
                view_js: "",
                css: "",
            },
            port,
        )
        .unwrap(),
    );
    assert!(serve_loopback(&listener, &adapter, || 0, || true).is_err());
}

#[test]
fn an_identity_is_recovered_from_an_exported_backup_in_an_empty_home() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (sa, sb) = (
        Running::start(&pair.home("alice"), 0).unwrap(),
        Running::start(&pair.home("replacement"), 0).unwrap(),
    );
    let (alice, fresh) = (Client::open(&sa), Client::open(&sb));
    let created = alice.ok(json!({"op": "identity_init"}));
    // The plaintext-seed warning reaches the page through the result.
    assert!(
        created["result"]["result"]["warning"].is_string(),
        "{created}"
    );
    let did = did_of(&created);
    alice.ok(json!({"op": "kel_export", "file": "a.kel"}));
    alice.ok(json!({"op": "identity_backup_export", "file": "a.escrow"}));
    alice.send_file("a.kel", &fresh, "a.kel");
    alice.send_file("a.escrow", &fresh, "a.escrow");
    // A home that already has an identity refuses recovery.
    assert!(!alice
        .fail(json!({"op": "identity_recover", "kel_bundle": "a.kel", "escrow": "a.escrow"}))
        .is_empty());
    fresh.ok(json!({"op": "identity_recover", "kel_bundle": "a.kel", "escrow": "a.escrow"}));
    let shown = fresh.ok(json!({"op": "identity_show"}));
    assert_eq!(did_of(&shown), did, "the same identity, recovered");
    sa.stop();
    sb.stop();
}

impl Client {
    /// The same session, but sending `jar` as the Cookie header: what a
    /// browser does, since cookies are scoped to the host, not the port.
    fn with_jar(&self, jar: &str) -> Client {
        Client {
            port: self.port,
            cookie: jar.to_string(),
            cap: self.cap.clone(),
            csrf: self.csrf.clone(),
        }
    }
}

#[test]
fn two_services_in_one_browser_do_not_overwrite_each_others_session() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (sa, sb) = (
        Running::start(&pair.home("alice"), 0).unwrap(),
        Running::start(&pair.home("bob"), 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    // The cookies are named per service, so a shared jar holds both.
    assert_ne!(alice.cookie.split('=').next(), bob.cookie.split('=').next());
    assert!(alice
        .cookie
        .starts_with(&format!("mj_session_{}=", alice.port)));
    let jar = format!("{}; {}", alice.cookie, bob.cookie);
    let (a, b) = (alice.with_jar(&jar), bob.with_jar(&jar));
    // Both pages keep working after both launch links were opened.
    a.ok(json!({"op": "status"}));
    b.ok(json!({"op": "status"}));
    let page = get(a.port, "/", &format!("Cookie: {jar}\r\n"));
    assert_eq!(page.status, 200);
    let page = get(b.port, "/", &format!("Cookie: {jar}\r\n"));
    assert_eq!(page.status, 200);
    // Each service refuses the OTHER's cookie when it is all that is sent.
    let only_bobs = alice.with_jar(&bob.cookie);
    let r = only_bobs.post_raw(r#"{"op":"status"}"#, |h| h.to_string());
    assert_eq!(r.status, 403);
    let r = bob
        .with_jar(&alice.cookie)
        .post_raw(r#"{"op":"status"}"#, |h| h.to_string());
    assert_eq!(r.status, 403);
    // The capability and CSRF token are per service too (the capability rides
    // in the URL fragment, the CSRF token in page memory, both per origin):
    // one service's values do not open the other.
    let mut crossed = a.with_jar(&jar);
    crossed.cap = b.cap.clone();
    assert_eq!(
        crossed
            .post_raw(r#"{"op":"status"}"#, |h| h.to_string())
            .status,
        403
    );
    let mut crossed = a.with_jar(&jar);
    crossed.csrf = b.csrf.clone();
    assert_eq!(
        crossed
            .post_raw(r#"{"op":"status"}"#, |h| h.to_string())
            .status,
        403
    );
    sa.stop();
    sb.stop();
}

#[test]
fn exporting_a_kel_under_the_name_of_a_backup_does_not_destroy_the_backup() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(&dir.path().join("h"), 0).unwrap();
    let c = Client::open(&running);
    c.ok(json!({"op": "identity_init"}));
    c.ok(json!({"op": "identity_backup_export", "file": "backup.esc"}));
    let before = c.ok(json!({"op": "exchange_export", "name": "backup.esc"}))["hex"].clone();
    let refused = c.fail(json!({"op": "kel_export", "file": "backup.esc"}));
    assert!(refused.contains("already exists"), "{refused}");
    let after = c.ok(json!({"op": "exchange_export", "name": "backup.esc"}))["hex"].clone();
    assert_eq!(before, after, "the escrow is byte-identical");
    // A free name works.
    c.ok(json!({"op": "kel_export", "file": "me.kel"}));
    running.stop();
}

#[test]
fn message_texts_that_spell_options_are_stored_as_literal_text_and_change_nothing_else() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (ha, hb) = (pair.home("alice"), pair.home("bob"));
    let (sa, sb) = (
        Running::start(&ha, 0).unwrap(),
        Running::start(&hb, 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    bootstrap_identities(&alice, &bob);
    let grant = establish(&alice, &bob, 16, "opts");
    let exchange_path = hb
        .join("exchange")
        .join("t15.sealed")
        .to_string_lossy()
        .to_string();
    let texts: Vec<String> = [
        "--out",
        "--grant",
        "--retry",
        "--text",
        "--credit-file",
        "--label",
        "--budget",
        "--valid-secs",
        "--from",
        "--card",
        "--bundle",
        "--escrow",
        "--clear",
        "--",
        "../x",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(std::iter::once(exchange_path))
    .collect();
    assert_eq!(texts.len(), 16);
    let cwd = std::env::current_dir().unwrap();
    for (i, text) in texts.iter().enumerate() {
        let file = format!("t{i}.sealed");
        let files_before = bob.ok(json!({"op": "exchange_list"}))["files"]
            .as_array()
            .unwrap()
            .len();
        let sent = bob.ok(json!({"op": "msg_send", "grant": grant, "text": text, "file": file}));
        assert!(sent["result"]["result"]["message_id"].is_string());
        // Exactly the one named exchange file appeared, once.
        let files = bob.ok(json!({"op": "exchange_list"}))["files"].clone();
        assert_eq!(
            files.as_array().unwrap().len(),
            files_before + 1,
            "{text:?}"
        );
        assert_eq!(
            files
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| f["name"] == file.as_str() && f["bytes"].as_u64().unwrap() > 0)
                .count(),
            1,
            "{text:?}"
        );
        // Exactly one unit of budget, one recorded message.
        assert_eq!(
            bob.ok(json!({"op": "msg_outbox"}))["lines"]
                .as_array()
                .unwrap()
                .len(),
            i + 1
        );
        assert!(
            bob.ok(json!({"op": "contact_list"}))["lines"][0]
                .as_str()
                .unwrap()
                .contains(&format!("used={}/16", i + 1)),
            "{text:?}"
        );
        // Nothing was written anywhere else.
        assert!(!hb.join("x").exists(), "{text:?}");
        for stray in ["--out", "--text", "--grant", "--", "x"] {
            assert!(
                !cwd.join(stray).exists(),
                "{stray} appeared in the working directory"
            );
        }
        // And it arrives as the literal text.
        bob.send_file(&file, &alice, &file);
        let got = alice.ok(json!({"op": "msg_receive", "file": file}));
        let hits = got["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| m["text"] == text.as_str())
            .count();
        assert_eq!(hits, 1, "{text:?} arrives once, as literal text");
        let listed = alice.ok(json!({"op": "msg_list", "limit": 200}));
        assert_eq!(listed["total"], i + 1);
        assert_eq!(listed["shown"], i + 1);
    }
    sa.stop();
    sb.stop();
}

#[test]
fn a_full_exchange_directory_refuses_a_send_before_it_spends_any_budget() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (sa, sb) = (
        Running::start(&pair.home("alice"), 0).unwrap(),
        Running::start(&pair.home("bob"), 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    bootstrap_identities(&alice, &bob);
    let grant = establish(&alice, &bob, 3, "full");
    let mut i = 0;
    while bob.ok(json!({"op": "exchange_list"}))["files"]
        .as_array()
        .unwrap()
        .len()
        < mini_journey::operation::MAX_EXCHANGE_FILES
    {
        bob.ok(json!({"op": "exchange_import", "name": format!("fill{i}"), "hex": "00"}));
        i += 1;
    }
    let before = bob.ok(json!({"op": "exchange_list"}))["files"].clone();
    assert_eq!(before.as_array().unwrap().len(), 256);
    let refused = bob
        .fail(json!({"op": "msg_send", "grant": grant, "text": "hello", "file": "one-too-many"}));
    assert!(refused.contains("is full"), "{refused}");
    for body in [
        json!({"op": "kel_export", "file": "k2"}),
        json!({"op": "identity_backup_export", "file": "b2"}),
        json!({"op": "contact_card_create", "file": "c2"}),
    ] {
        assert!(bob.fail(body).contains("is full"));
    }
    assert!(bob.ok(json!({"op": "contact_list"}))["lines"][0]
        .as_str()
        .unwrap()
        .contains("used=0/3"));
    assert_eq!(
        bob.ok(json!({"op": "msg_outbox"}))["lines"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        bob.ok(json!({"op": "exchange_list"}))["files"],
        before,
        "every file is still listed"
    );
    sa.stop();
    sb.stop();
}

#[test]
fn a_thousand_and_one_received_messages_are_all_reachable_through_the_page_api() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pair = Pair {
        dir: tempfile::tempdir().unwrap(),
    };
    let (ha, hb) = (pair.home("alice"), pair.home("bob"));
    let (sa, sb) = (
        Running::start(&ha, 0).unwrap(),
        Running::start(&hb, 0).unwrap(),
    );
    let (alice, bob) = (Client::open(&sa), Client::open(&sb));
    bootstrap_identities(&alice, &bob);
    let grant = establish(&alice, &bob, 2, "many");
    // 1,100 older and NEWER-than-now messages already in Alice's inbox, so the
    // one received for real falls beyond the first pages.
    std::fs::create_dir_all(ha.join("inbox")).unwrap();
    for i in 0..1_100u32 {
        std::fs::write(
            ha.join("inbox").join(format!("{:032x}-{:032x}.msg", 7, i)),
            format!(
                "from=did:mini:x\nsent_at_ms={}\n\nfiller {i}\n",
                9_000_000_000_000u64 + i as u64
            ),
        )
        .unwrap();
    }
    bob.ok(
        json!({"op": "msg_send", "grant": grant, "text": "the real one", "file": "real.sealed"}),
    );
    bob.send_file("real.sealed", &alice, "real.sealed");
    let got = alice.ok(json!({"op": "msg_receive", "file": "real.sealed"}));
    // The receive names exactly the message it added, and says it was stored.
    assert_eq!(got["messages"].as_array().unwrap().len(), 1);
    let real = got["messages"][0].clone();
    assert_eq!(real["text"], "the real one");
    let (g, m) = (
        real["grant_id"].as_str().unwrap(),
        real["message_id"].as_str().unwrap(),
    );
    assert_eq!(got["result"]["result"]["message_id"], m);
    // MsgRead returns exactly that body, beyond any first page.
    let read = alice.ok(json!({"op": "msg_read", "grant": g, "message": m}));
    assert_eq!(read["messages"][0]["text"], "the real one");
    let filler = alice.ok(json!({"op": "msg_read", "grant": format!("{:032x}", 7), "message": format!("{:032x}", 1_099)}));
    assert_eq!(filler["messages"][0]["text"], "filler 1099");
    // Paging reaches every message and reports totals on every page.
    let mut after: Option<String> = None;
    let mut seen = 0usize;
    let mut found = false;
    let mut pages = 0;
    loop {
        let body = match &after {
            Some(c) => json!({"op": "msg_list", "after": c, "limit": 200}),
            None => json!({"op": "msg_list", "limit": 200}),
        };
        let page = alice.ok(body);
        assert_eq!(page["total"], 1_101);
        assert_eq!(
            page["shown"].as_u64().unwrap() as usize,
            page["messages"].as_array().unwrap().len()
        );
        seen += page["shown"].as_u64().unwrap() as usize;
        found |= page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["text"] == "the real one");
        pages += 1;
        match page["next"].as_str() {
            Some(c) => after = Some(c.to_string()),
            None => break,
        }
    }
    assert_eq!((seen, found, pages), (1_101, true, 6));
    // A bad cursor or limit is refused, not ignored.
    for body in [
        json!({"op": "msg_list", "after": "junk"}),
        json!({"op": "msg_list", "limit": 0}),
        json!({"op": "msg_list", "limit": 201}),
        json!({"op": "msg_read", "grant": "zz", "message": m}),
    ] {
        assert_eq!(
            alice.post_raw(&body.to_string(), |h| h.to_string()).status,
            400,
            "{body}"
        );
    }
    // The page is the browser's too: it says "showing N of M" and offers more.
    let page = get(alice.port, "/app.js", "");
    assert!(page.body.contains("Showing ") && page.body.contains("Older messages"));
    sa.stop();
    sb.stop();
}
