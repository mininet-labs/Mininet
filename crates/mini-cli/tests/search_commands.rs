//! Drives `mini search` through the real command-dispatch path
//! (`mini_cli::run`, exactly what the `mini` binary's `main.rs` calls):
//! intake local files, index them durably, query end to end with an
//! explanation, optionally federate to one peer over real loopback TCP, and
//! refuse poisoned, oversized, malformed or hostile input.

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use mini_bearer::{Bearer, Responder, TcpBearer};

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Home {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn path(&self) -> &Path {
        self.dir.path()
    }
    fn s(&self) -> String {
        self.path().to_str().unwrap().to_string()
    }
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let mut v = vec!["--home".to_string(), self.s()];
        v.extend(args.iter().map(|a| (*a).to_string()));
        mini_cli::run(&v).map_err(|e| e.to_string())
    }
    fn ok(&self, args: &[&str]) -> String {
        self.run(args)
            .unwrap_or_else(|e| panic!("{args:?} failed: {e}"))
    }
    fn err(&self, args: &[&str]) -> String {
        match self.run(args) {
            Ok(o) => panic!("{args:?} unexpectedly succeeded: {o}"),
            Err(e) => e,
        }
    }
    /// Intake one file and return its id.
    fn intake(&self, name: &str, text: &str) -> String {
        let p = self.path().join(name);
        fs::write(&p, text).unwrap();
        let out = self.ok(&["intake", "add", p.to_str().unwrap()]);
        out.split("intake id ")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    }
    fn accept(&self, id: &str) {
        self.ok(&["intake", "advance", id, "under-review"]);
        self.ok(&["intake", "advance", id, "accepted"]);
    }
    fn index_file(&self) -> PathBuf {
        self.path().join("search").join("index.v1")
    }
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap_or_else(|e| panic!("not json ({e}): {s}"))
}

fn corpus(h: &Home) -> (String, String, String) {
    let a = h.intake(
        "rust-ownership.md",
        "# Ownership\nRust ownership moves values; borrowing lends them. Ownership ownership ownership.",
    );
    let b = h.intake(
        "gardening.txt",
        "Tomatoes need sun and water. A garden bed drains well.",
    );
    let c = h.intake(
        "borrowing.txt",
        "Borrowing a book from the library is free for members.",
    );
    (a, b, c)
}

const NOW: &str = "1800000000000";

#[test]
fn index_query_explain_persist_and_verify_end_to_end() {
    let h = Home::new();
    let (a, _b, c) = corpus(&h);

    let out = h.ok(&["search", "index"]);
    assert!(out.contains("indexed 3 documents"), "{out}");
    assert!(h.index_file().is_file());

    // Status/verify read the durable file, not process memory.
    assert!(h.ok(&["search", "status"]).contains("3 documents"));
    assert!(h.ok(&["search", "verify"]).starts_with("verified"));

    let out = h.ok(&["search", "query", "ownership", "--now-ms", NOW]);
    assert!(out.contains("1 result(s)"), "{out}");
    assert!(out.contains("rust-ownership.md"), "{out}");
    assert!(out.contains("explanation: lexical="), "{out}");
    assert!(out.contains("origin=local"), "{out}");

    // Structured form: ranked, explained, deterministic.
    let j = json(&h.ok(&["--json", "search", "query", "borrowing", "--now-ms", NOW]));
    assert_eq!(j["ok"], true);
    assert_eq!(j["kind"], "search.query");
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let top = &results[0]["score_bps"].as_u64().unwrap();
    let next = &results[1]["score_bps"].as_u64().unwrap();
    assert!(top >= next);
    assert!(results[0]["explanation"]["lexical_bps"].as_u64().unwrap() > 0);
    assert_eq!(results[0]["origin"], "local");
    assert!(results[0]["url"]
        .as_str()
        .unwrap()
        .starts_with("https://intake.local/"));
    let again = json(&h.ok(&["--json", "search", "query", "borrowing", "--now-ms", NOW]));
    assert_eq!(
        j["results"], again["results"],
        "ranking must be deterministic"
    );
    assert!(j["peer"].is_null());

    // Phrase and exclusion filters go through mini-query.
    let phrase = h.ok(&["search", "query", "\"library is free\"", "--now-ms", NOW]);
    assert!(phrase.contains("borrowing.txt"), "{phrase}");
    let excl = json(&h.ok(&[
        "--json",
        "search",
        "query",
        "borrowing -library",
        "--now-ms",
        NOW,
    ]));
    assert_eq!(excl["results"].as_array().unwrap().len(), 1);

    // Rejecting material after indexing suppresses it at query time.
    h.ok(&["intake", "advance", &c, "rejected"]);
    let j = json(&h.ok(&["--json", "search", "query", "borrowing", "--now-ms", NOW]));
    assert_eq!(j["results"].as_array().unwrap().len(), 1);
    assert_eq!(j["suppressed_stale"], 1);
    // ...and a re-index drops it entirely.
    assert!(h.ok(&["search", "index"]).contains("indexed 2 documents"));
    let _ = a;
}

#[test]
fn json_error_envelope_for_missing_index_and_bad_flags() {
    let h = Home::new();
    let e = h.err(&["search", "query", "anything"]);
    assert!(e.contains("no search index yet"), "{e}");
    let e = h.err(&["search", "bogus"]);
    assert!(e.contains("unknown `search` subcommand"), "{e}");
}

#[test]
fn malformed_and_oversized_queries_are_refused() {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);

    let big = "a".repeat(513);
    assert!(h.err(&["search", "query", &big]).contains("limit is 512"));
    let ok_edge = "a".repeat(512);
    h.ok(&["search", "query", &ok_edge, "--now-ms", NOW]);

    assert!(h
        .err(&["search", "query", "   "])
        .contains("query is empty"));
    assert!(h
        .err(&["search", "query", "bad\u{0}query"])
        .contains("control characters"));
    assert!(h
        .err(&["search", "query", "-onlyexclusion"])
        .contains("no searchable terms"));
    assert!(h
        .err(&["search", "query", "x", "--max", "0"])
        .contains("--max must be"));
    assert!(h
        .err(&["search", "query", "x", "--max", "65"])
        .contains("--max must be"));
    assert!(h
        .err(&["search", "query", "two", "words"])
        .contains("quote the query"));
}

#[test]
fn corrupted_and_poisoned_index_entries_fail_closed() {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);
    let path = h.index_file();
    let original = fs::read(&path).unwrap();

    // 1. Accidental corruption: flip one byte in the body -> checksum.
    let mut flipped = original.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    fs::write(&path, &flipped).unwrap();
    assert!(h
        .err(&["search", "query", "ownership"])
        .contains("checksum mismatch"));
    assert!(h.err(&["search", "status"]).contains("corrupt"));

    // 2. Truncation and garbage.
    fs::write(&path, &original[..40]).unwrap();
    assert!(h.err(&["search", "status"]).contains("corrupt"));
    fs::write(&path, b"not an index at all").unwrap();
    assert!(h.err(&["search", "status"]).contains("corrupt"));

    // 3. Deliberate poisoning with a *recomputed* checksum: replace the
    //    stored snippet text of a real entry. The file is internally
    //    consistent, so only verification against intake can catch it.
    let magic_len = b"MININET-SEARCH-INDEX\x01".len();
    let body = &original[magic_len + 32..];
    let needle = b"Tomatoes need sun";
    let at = body
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("snippet present in entry");
    let mut poisoned_body = body.to_vec();
    poisoned_body[at..at + needle.len()].copy_from_slice(b"Buy shiny tokens!");
    let mut poisoned = original[..magic_len].to_vec();
    poisoned.extend_from_slice(blake3::hash(&poisoned_body).as_bytes());
    poisoned.extend_from_slice(&poisoned_body);
    fs::write(&path, &poisoned).unwrap();
    // Status only checks the file; verify and query re-derive.
    h.ok(&["search", "status"]);
    let e = h.err(&["search", "verify"]);
    assert!(e.contains("poisoned or stale"), "{e}");
    let e = h.err(&["search", "query", "tomatoes", "--now-ms", NOW]);
    assert!(e.contains("failed verification"), "{e}");
    assert!(
        !e.contains("shiny"),
        "poisoned text must never be shown: {e}"
    );

    // Restoring the real file recovers.
    fs::write(&path, &original).unwrap();
    h.ok(&["search", "verify"]);
}

#[test]
fn tampered_intake_source_is_never_displayed() {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);

    // Overwrite the stored source blob of the gardening document.
    let mut hit = None;
    for shard in fs::read_dir(h.path().join("intake/blobs")).unwrap() {
        for f in fs::read_dir(shard.unwrap().path()).unwrap() {
            let f = f.unwrap().path();
            if fs::read(&f).unwrap() == b"Tomatoes need sun and water. A garden bed drains well." {
                hit = Some(f);
            }
        }
    }
    fs::write(hit.expect("source blob"), "Tomatoes need sun!!! send money").unwrap();

    let e = h.err(&["search", "query", "tomatoes", "--now-ms", NOW]);
    assert!(e.contains("failed verification"), "{e}");
    assert!(!e.contains("send money"));
    assert!(h.err(&["search", "verify"]).contains("tampered"));
    // Rebuilding skips the tampered document instead of indexing it.
    let out = h.ok(&["search", "index"]);
    assert!(out.contains("indexed 2 documents"), "{out}");
    assert!(
        out.contains("1 with unreadable or tampered source"),
        "{out}"
    );
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap().to_string();
    drop(l);
    a
}

/// Run the client query, retrying only while the server thread has not yet
/// bound (a refused connection never consumes the one-shot accept).
fn query_peer(h: &Home, addr: &str, q: &str) -> serde_json::Value {
    for _ in 0..100 {
        let j = json(&h.ok(&[
            "--json",
            "search",
            "query",
            q,
            "--now-ms",
            NOW,
            "--peer",
            addr,
            "--peer-sees-query",
            "--peer-unauthenticated",
        ]));
        let refused = j["peer"]["error"]
            .as_str()
            .is_some_and(|e| e.to_lowercase().contains("refused"));
        if !refused {
            return j;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("peer never came up");
}

#[test]
fn federated_query_to_a_real_peer_over_tcp_merges_unverified_remote_results() {
    // The serving peer: one Accepted document and one merely Unreviewed.
    let server = Home::new();
    let shared = server.intake(
        "peer-notes.txt",
        "Mesh networking notes: ownership of routing keys stays with the node.",
    );
    server.accept(&shared);
    server.intake("peer-private.txt", "ownership of my private diary");

    let client = Home::new();
    corpus(&client);
    client.ok(&["search", "index"]);

    let addr = free_addr();
    let srv_home = server.s();
    let srv_addr = addr.clone();
    let handle = thread::spawn(move || {
        mini_cli::run(&[
            "--home".into(),
            srv_home,
            "search".into(),
            "serve".into(),
            "--addr".into(),
            srv_addr,
            "--accept-anonymous-queries".into(),
            "--now-ms".into(),
            NOW.into(),
        ])
        .map_err(|e| e.to_string())
    });

    let j = query_peer(&client, &addr, "ownership");
    assert_eq!(j["peer"]["ok"], true, "{j}");
    assert_eq!(j["peer"]["peer_saw_query"], true);
    assert_eq!(j["peer"]["remote_results"], 1);
    let results = j["results"].as_array().unwrap();
    let origins: Vec<_> = results
        .iter()
        .map(|r| r["origin"].as_str().unwrap())
        .collect();
    assert!(origins.contains(&"local"));
    assert!(origins.contains(&"remote-unverified"));
    let all = serde_json::to_string(results).unwrap();
    assert!(all.contains("peer-notes.txt"));
    // Unreviewed material on the server is never served.
    assert!(!all.contains("diary"), "{all}");

    let served = handle.join().unwrap().expect("serve ok");
    assert!(served.contains("served one anonymous query"), "{served}");
}

#[test]
fn peer_requires_explicit_acknowledgement_and_is_never_contacted_without_it() {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let e = h.err(&["search", "query", "ownership", "--peer", &addr]);
    assert!(e.contains("--peer-sees-query"), "{e}");
    let e = h.err(&["search", "query", "ownership", "--peer-sees-query"]);
    assert!(e.contains("requires --peer"), "{e}");
    // The peer is an unauthenticated responder: a second acknowledgement is
    // required, and nothing is dialled without it.
    let e = h.err(&[
        "search",
        "query",
        "ownership",
        "--peer",
        &addr,
        "--peer-sees-query",
    ]);
    assert!(e.contains("--peer-unauthenticated"), "{e}");
    let e = h.err(&["search", "query", "ownership", "--peer-unauthenticated"]);
    assert!(e.contains("requires --peer"), "{e}");
    // A purely local query never dials anything either.
    h.ok(&["search", "query", "ownership", "--now-ms", NOW]);
    assert!(
        listener.accept().is_err(),
        "no connection may have been made"
    );

    let e = h.err(&["search", "serve", "--addr", &addr]);
    assert!(e.contains("--accept-anonymous-queries"), "{e}");
}

#[test]
fn non_numeric_peer_is_reported_without_dns_and_local_results_survive() {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);
    let j = json(&h.ok(&[
        "--json",
        "search",
        "query",
        "ownership",
        "--now-ms",
        NOW,
        "--peer",
        "example.invalid:9",
        "--peer-sees-query",
        "--peer-unauthenticated",
    ]));
    assert_eq!(j["peer"]["ok"], false);
    assert!(j["peer"]["error"].as_str().unwrap().contains("numeric"));
    assert_eq!(j["results"].as_array().unwrap().len(), 1);
}

/// A hostile peer: completes the real handshake, reads the request, then
/// sends whatever `reply` produces (already sealed or raw).
fn hostile_peer(
    reply: impl FnOnce(&mut TcpBearer, &mut mini_bearer::Channel) + Send + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut bearer = TcpBearer::from_stream(stream).unwrap();
        let hello = bearer.recv().unwrap();
        let (mut chan, response) = Responder::respond_default(&hello).unwrap();
        bearer.send(&response).unwrap();
        let _request = bearer.recv();
        reply(&mut bearer, &mut chan);
    });
    addr
}

const QUERY_AAD: &[u8] = b"MINI/SEARCHFED-QUERY1";

fn assert_peer_rejected(addr: &str) {
    let h = Home::new();
    corpus(&h);
    h.ok(&["search", "index"]);
    let j = json(&h.ok(&[
        "--json",
        "search",
        "query",
        "ownership",
        "--now-ms",
        NOW,
        "--peer",
        addr,
        "--peer-sees-query",
        "--peer-unauthenticated",
    ]));
    assert_eq!(j["peer"]["ok"], false, "{j}");
    assert_eq!(j["peer"]["remote_results"], 0);
    // Only the local result survives; nothing from the peer was merged.
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["origin"], "local");
}

#[test]
fn peer_sending_unauthenticated_garbage_is_rejected() {
    let addr = hostile_peer(|bearer, _| {
        bearer
            .send(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5])
            .unwrap();
    });
    assert_peer_rejected(&addr);
}

#[test]
fn peer_sending_authenticated_but_malformed_message_is_rejected() {
    let addr = hostile_peer(|bearer, chan| {
        let ct = chan
            .seal(b"\x02this is not a query response", QUERY_AAD)
            .unwrap();
        bearer.send(&ct).unwrap();
    });
    assert_peer_rejected(&addr);
}

#[test]
fn peer_exceeding_result_limit_is_rejected() {
    let addr = hostile_peer(|bearer, chan| {
        // Response tag 2 claiming 1,000,000 results (limit is 64).
        let mut pt = vec![2u8];
        pt.extend_from_slice(&1_000_000u32.to_be_bytes());
        let ct = chan.seal(&pt, QUERY_AAD).unwrap();
        bearer.send(&ct).unwrap();
    });
    assert_peer_rejected(&addr);
}

#[test]
fn peer_that_hangs_up_is_reported_and_local_results_remain() {
    let addr = hostile_peer(|_, _| {});
    assert_peer_rejected(&addr);
}

#[test]
fn peer_sending_oversized_frame_is_rejected() {
    let addr = hostile_peer(|bearer, chan| {
        let big = vec![7u8; 5 * 1024 * 1024];
        let ct = chan.seal(&big, QUERY_AAD).unwrap();
        let _ = bearer.send(&ct);
    });
    assert_peer_rejected(&addr);
}

#[test]
fn a_raw_non_handshake_client_cannot_make_serve_answer() {
    let server = Home::new();
    let id = server.intake("n.txt", "ownership matters");
    server.accept(&id);
    let addr = free_addr();
    let (s_home, s_addr) = (server.s(), addr.clone());
    let handle = thread::spawn(move || {
        mini_cli::run(&[
            "--home".into(),
            s_home,
            "search".into(),
            "serve".into(),
            "--addr".into(),
            s_addr,
            "--accept-anonymous-queries".into(),
        ])
        .map_err(|e| e.to_string())
    });
    let mut stream = loop {
        match TcpStream::connect(&addr) {
            Ok(s) => break s,
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    };
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    drop(stream);
    let result = handle.join().unwrap();
    assert!(result.is_err(), "serve must not report success: {result:?}");
}

#[test]
fn many_documents_index_in_url_id_order_and_stay_loadable() {
    let h = Home::new();
    for i in 0..12 {
        let id = h.intake(
            &format!("doc{i}.txt"),
            &format!("short note number{i} alpha"),
        );
        h.accept(&id);
    }
    let out = h.ok(&["search", "index"]);
    assert!(out.contains("indexed 12 documents"), "{out}");
    h.ok(&["search", "status"]);
    h.ok(&["search", "verify"]);
    let j = json(&h.ok(&[
        "--json", "search", "query", "alpha", "--now-ms", NOW, "--max", "20",
    ]));
    assert_eq!(j["results"].as_array().unwrap().len(), 12);
}

#[test]
fn result_limit_applies_after_suppressing_ineligible_documents() {
    let h = Home::new();
    let a = h.intake(
        "a.md",
        "# Ownership\nownership ownership ownership ownership",
    );
    let b = h.intake("b.txt", "a single mention of ownership here");
    h.accept(&a);
    h.accept(&b);
    h.ok(&["search", "index"]);
    h.ok(&["intake", "advance", &a, "superseded"]);
    let j = json(&h.ok(&[
        "--json",
        "search",
        "query",
        "ownership",
        "--now-ms",
        NOW,
        "--max",
        "1",
    ]));
    assert_eq!(j["results"].as_array().unwrap().len(), 1, "{j}");
}
