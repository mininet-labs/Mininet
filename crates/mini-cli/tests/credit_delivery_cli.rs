//! Credit objects over the sealed carrier (Layer B, D-0787), across THREE CLI
//! homes: Bob sends, Alice receives, Mallory holds no grant.
//!
//! The carrier moves an OPAQUE payload: mini-cli never decodes it and never
//! links a value crate. Everything the text path guarantees must hold for the
//! credit kind: budget, exactly-once delivery across interruptions, replay
//! refusal, wrong-holder refusal, revocation, distrusted key states and expiry.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static SERIAL: Mutex<()> = Mutex::new(());

fn run(home: &Path, args: &[&str]) -> Result<String, String> {
    let mut argv = vec!["--home".to_string(), home.to_str().unwrap().to_string()];
    argv.extend(args.iter().map(|s| s.to_string()));
    mini_cli::run(&argv).map_err(|e| e.to_string())
}

fn json_field(text: &str, name: &str) -> String {
    let marker = format!("\"{name}\":\"");
    let s = &text[text
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name} in {text}"))
        + marker.len()..];
    s[..s.find('"').unwrap()].to_string()
}

struct World {
    dir: tempfile::TempDir,
    alice: PathBuf,
    bob: PathBuf,
    mallory: PathBuf,
}

impl World {
    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_string()
    }
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let alice = dir.path().join("alice");
    let bob = dir.path().join("bob");
    let mallory = dir.path().join("mallory");
    for h in [&alice, &bob, &mallory] {
        run(h, &["identity", "init"]).unwrap();
    }
    let kels: Vec<String> = [&alice, &bob, &mallory]
        .iter()
        .map(|h| run(h, &["kel", "export"]).unwrap().trim().to_string())
        .collect();
    for (i, h) in [&alice, &bob, &mallory].iter().enumerate() {
        for (j, k) in kels.iter().enumerate() {
            if i != j {
                run(h, &["kel", "trust", k]).unwrap();
            }
        }
    }
    World {
        dir,
        alice,
        bob,
        mallory,
    }
}

/// Bob gives Alice a card; Alice grants Bob `budget` messages for `valid`
/// seconds; Bob accepts. Returns the grant id.
fn establish_for(w: &World, budget: u32, valid: u32) -> String {
    let card = w.path("bob.card");
    run(&w.bob, &["contact", "card", "--out", &card]).unwrap();
    let g = w.path("g.sealed");
    let out = run(
        &w.alice,
        &[
            "--json",
            "contact",
            "grant",
            "--card",
            &card,
            "--budget",
            &budget.to_string(),
            "--valid-secs",
            &valid.to_string(),
            "--out",
            &g,
        ],
    )
    .unwrap();
    let id = json_field(&out, "grant_id");
    run(&w.bob, &["contact", "accept", &g]).unwrap();
    id
}

fn establish(w: &World, budget: u32) -> String {
    establish_for(w, budget, 3600)
}

/// A distinctive payload that must never appear in command output.
fn payload(len: usize) -> Vec<u8> {
    let mut v = b"SECRET-CREDIT-PAYLOAD-".to_vec();
    v.extend((0..len.saturating_sub(v.len())).map(|i| (i % 251) as u8));
    v
}

fn credit_file(w: &World, name: &str, bytes: &[u8]) -> String {
    let p = w.path(name);
    fs::write(&p, bytes).unwrap();
    p
}

fn send_credit(
    w: &World,
    grant: &str,
    file: &str,
    label: &str,
    out: &str,
) -> Result<String, String> {
    run(
        &w.bob,
        &[
            "--json",
            "msg",
            "send",
            "--grant",
            grant,
            "--credit-file",
            file,
            "--label",
            label,
            "--out",
            out,
        ],
    )
}

fn credit_entries(home: &Path, suffix: &str) -> Vec<PathBuf> {
    fs::read_dir(home.join("credit-inbox"))
        .map(|r| {
            r.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().ends_with(suffix))
                .collect()
        })
        .unwrap_or_default()
}

fn sha_hex(bytes: &[u8]) -> String {
    mini_crypto::HashAlgorithm::Sha256
        .digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn a_credit_object_is_stored_untouched_described_by_digest_and_never_printed() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let data = payload(900);
    let file = credit_file(&w, "iou.bin", &data);
    let sealed = w.path("c.sealed");
    let sent = send_credit(&w, &id, &file, "iou-1", &sealed).unwrap();
    assert!(!sent.contains("SECRET-CREDIT-PAYLOAD"), "{sent}");
    // The sealed file does not contain the payload in the clear.
    let object = fs::read(&sealed).unwrap();
    assert!(!object
        .windows(16)
        .any(|win| win == &b"SECRET-CREDIT-PA"[..]));

    let out = run(&w.alice, &["--json", "msg", "receive", &sealed]).unwrap();
    assert!(
        !out.contains("SECRET-CREDIT-PAYLOAD") && out.contains("\"kind\":\"credit\""),
        "{out}"
    );
    let stored = credit_entries(&w.alice, ".credit");
    assert_eq!(stored.len(), 1);
    assert_eq!(fs::read(&stored[0]).unwrap(), data);
    let meta = fs::read_to_string(stored[0].with_extension("meta")).unwrap();
    assert!(
        meta.contains(&format!("sha256={}", sha_hex(&data))),
        "{meta}"
    );
    assert!(
        meta.contains("label=iou-1") && meta.contains("signing_sn="),
        "{meta}"
    );
    assert!(meta.contains("from=did:mini:"), "{meta}");
    // It is not a text message, and the listing says which kind it is.
    assert!(w
        .alice
        .join("inbox")
        .read_dir()
        .map_or(true, |mut d| d.next().is_none()));
    let listing = run(&w.alice, &["msg", "list"]).unwrap();
    assert!(listing.starts_with("credit "), "{listing}");
}

#[test]
fn duplicate_delivery_and_replay_leave_one_entry_and_one_unit_of_budget() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let file = credit_file(&w, "p.bin", &payload(300));
    let sealed = w.path("c.sealed");
    send_credit(&w, &id, &file, "permit", &sealed).unwrap();
    run(&w.alice, &["msg", "receive", &sealed]).unwrap();
    let err = run(&w.alice, &["msg", "receive", &sealed]).unwrap_err();
    assert!(
        err.contains("replay") || err.contains("different") || err.contains("no such prekey"),
        "{err}"
    );
    assert_eq!(credit_entries(&w.alice, ".credit").len(), 1);
    assert_eq!(credit_entries(&w.alice, ".meta").len(), 1);
    let ledger = fs::read_to_string(w.alice.join("contacts/issued").join(&id)).unwrap();
    assert!(ledger.contains("used=1"), "{ledger}");
    // Replay after a restart (a brand-new process) is refused the same way.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_mini"))
        .arg("--home")
        .arg(&w.alice)
        .args(["msg", "receive", &sealed])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(credit_entries(&w.alice, ".credit").len(), 1);
}

#[test]
fn an_interrupted_credit_send_retried_delivers_exactly_once_at_every_boundary() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = 0u64;
    loop {
        let w = world();
        let id = establish(&w, 3);
        let data = payload(700);
        let file = credit_file(&w, "p.bin", &data);
        let sealed = w.path("c.sealed");
        mini_cli::identity::set_fault_after(Some(n));
        let attempt = send_credit(&w, &id, &file, "iou", &sealed);
        mini_cli::identity::set_fault_after(None);
        let finished = attempt.is_ok();
        if !finished {
            let recorded = fs::read_dir(w.bob.join("outbox"))
                .map(|r| {
                    r.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .find(|n| !n.contains('.'))
                })
                .unwrap_or(None);
            match recorded {
                Some(mid) => {
                    run(&w.bob, &["msg", "send", "--retry", &mid, "--out", &sealed]).unwrap();
                }
                None => {
                    send_credit(&w, &id, &file, "iou", &sealed).unwrap();
                }
            }
        }
        run(&w.alice, &["msg", "receive", &sealed]).unwrap();
        assert!(run(&w.alice, &["msg", "receive", &sealed]).is_err());
        let stored = credit_entries(&w.alice, ".credit");
        assert_eq!(stored.len(), 1, "boundary {n}");
        assert_eq!(fs::read(&stored[0]).unwrap(), data);
        let outbox = fs::read_dir(w.bob.join("outbox"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().contains('.'))
            .count();
        assert_eq!(outbox, 1, "exactly one recorded message, boundary {n}");
        if finished {
            return;
        }
        n += 1;
        assert!(n < 64, "unbounded write boundaries");
    }
}

#[test]
fn a_receive_interrupted_at_every_boundary_delivers_the_credit_object_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = 0u64;
    loop {
        let w = world();
        let id = establish(&w, 3);
        let data = payload(500);
        let file = credit_file(&w, "p.bin", &data);
        let sealed = w.path("c.sealed");
        send_credit(&w, &id, &file, "iou", &sealed).unwrap();
        mini_cli::identity::set_fault_after(Some(n));
        let attempt = run(&w.alice, &["msg", "receive", &sealed]);
        mini_cli::identity::set_fault_after(None);
        let finished = attempt.is_ok();
        if !finished {
            // Resumed: either it completes, or the first attempt had already
            // recorded delivery and the retry is refused as a replay.
            if let Err(e) = run(&w.alice, &["msg", "receive", &sealed]) {
                assert!(e.contains("replay"), "boundary {n}: {e}");
            }
        }
        assert!(run(&w.alice, &["msg", "receive", &sealed]).is_err());
        let stored = credit_entries(&w.alice, ".credit");
        assert_eq!(stored.len(), 1, "boundary {n}");
        assert_eq!(fs::read(&stored[0]).unwrap(), data);
        let ledger = fs::read_to_string(w.alice.join("contacts/issued").join(&id)).unwrap();
        assert!(ledger.contains("used=1"), "boundary {n}: {ledger}");
        if finished {
            return;
        }
        n += 1;
        assert!(n < 64, "unbounded write boundaries");
    }
}

#[test]
fn the_wrong_holder_cannot_open_and_wrong_use_leaves_nothing_behind() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let file = credit_file(&w, "p.bin", &payload(300));
    let sealed = w.path("c.sealed");
    send_credit(&w, &id, &file, "iou", &sealed).unwrap();
    // Mallory (a third home, trusted KELs, no grant) cannot open it.
    assert!(run(&w.mallory, &["msg", "receive", &sealed]).is_err());
    assert!(credit_entries(&w.mallory, ".credit").is_empty());
    // Bob (the sender) cannot open his own object either.
    assert!(run(&w.bob, &["msg", "receive", &sealed]).is_err());
    // Alice still can: the failed attempts spent nothing.
    run(&w.alice, &["msg", "receive", &sealed]).unwrap();
    assert_eq!(credit_entries(&w.alice, ".credit").len(), 1);
}

#[test]
fn a_revoked_grant_and_a_distrusted_sender_state_are_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let file = credit_file(&w, "p.bin", &payload(300));
    let first = w.path("a.sealed");
    let second = w.path("b.sealed");
    let third = w.path("c.sealed");
    send_credit(&w, &id, &file, "one", &first).unwrap();
    send_credit(&w, &id, &file, "two", &second).unwrap();
    send_credit(&w, &id, &file, "three", &third).unwrap();
    // A routine sender rotation: queued credit objects still deliver.
    run(&w.bob, &["identity", "rotate"]).unwrap();
    let new_kel = run(&w.bob, &["kel", "export"]).unwrap().trim().to_string();
    run(&w.alice, &["kel", "trust", &new_kel]).unwrap();
    run(&w.alice, &["msg", "receive", &first]).unwrap();
    // The recipient marks the sender's key states compromised: refused.
    let bob_did = run(&w.bob, &["identity", "show"])
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("human:").map(|d| d.trim().to_string()))
        .unwrap();
    run(&w.alice, &["contact", "distrust", &bob_did, "--from", "0"]).unwrap();
    let err = run(&w.alice, &["msg", "receive", &second]).unwrap_err();
    assert!(err.contains("compromised"), "{err}");
    run(&w.alice, &["contact", "distrust", &bob_did, "--clear"]).unwrap();
    // Revocation: refused, nothing stored.
    run(&w.alice, &["contact", "revoke", &id]).unwrap();
    let err = run(&w.alice, &["msg", "receive", &third]).unwrap_err();
    assert!(err.contains("revoked"), "{err}");
    assert_eq!(credit_entries(&w.alice, ".credit").len(), 1);
}

#[test]
fn an_expired_grant_is_refused_by_both_sides() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish_for(&w, 3, 1);
    let file = credit_file(&w, "p.bin", &payload(300));
    let sealed = w.path("c.sealed");
    send_credit(&w, &id, &file, "iou", &sealed).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2200));
    let err = run(&w.alice, &["msg", "receive", &sealed]).unwrap_err();
    assert!(err.contains("expired"), "{err}");
    assert!(credit_entries(&w.alice, ".credit").is_empty());
    let err = send_credit(&w, &id, &file, "iou", &w.path("late.sealed")).unwrap_err();
    assert!(err.contains("expired"), "{err}");
}

#[test]
fn an_oversize_or_malformed_payload_is_refused_before_anything_is_journaled() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 1);
    let out = w.path("c.sealed");
    let big = credit_file(&w, "big.bin", &vec![7u8; 16 * 1024 + 1]);
    let err = send_credit(&w, &id, &big, "iou", &out).unwrap_err();
    assert!(err.contains("16384"), "{err}");
    let empty = credit_file(&w, "empty.bin", b"");
    assert!(send_credit(&w, &id, &empty, "iou", &out).is_err());
    let ok = credit_file(&w, "ok.bin", &payload(100));
    for bad_label in ["", "has space", "x".repeat(33).as_str(), "bad/label"] {
        assert!(
            send_credit(&w, &id, &ok, bad_label, &out).is_err(),
            "{bad_label:?}"
        );
    }
    // Both content kinds, or neither, or a label on text: usage errors.
    assert!(run(
        &w.bob,
        &[
            "msg",
            "send",
            "--grant",
            &id,
            "--text",
            "t",
            "--credit-file",
            &ok,
            "--label",
            "x",
            "--out",
            &out
        ]
    )
    .is_err());
    assert!(run(&w.bob, &["msg", "send", "--grant", &id, "--out", &out]).is_err());
    assert!(!Path::new(&out).exists(), "nothing was sealed");
    let outbox = fs::read_dir(w.bob.join("outbox"))
        .map(|r| r.count())
        .unwrap_or(0);
    assert_eq!(outbox, 0, "nothing was journaled, so no budget was used");
    // The budget of one is still available for a valid payload at the limit.
    let max = credit_file(&w, "max.bin", &vec![9u8; 16 * 1024]);
    send_credit(&w, &id, &max, "iou", &out).unwrap();
    run(&w.alice, &["msg", "receive", &out]).unwrap();
    assert_eq!(
        fs::read(&credit_entries(&w.alice, ".credit")[0])
            .unwrap()
            .len(),
        16 * 1024
    );
}

#[test]
fn a_text_message_and_a_credit_object_cannot_be_confused_for_each_other() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 4);
    let text = w.path("t.sealed");
    run(
        &w.bob,
        &[
            "msg", "send", "--grant", &id, "--text", "hello", "--out", &text,
        ],
    )
    .unwrap();
    let file = credit_file(&w, "p.bin", &payload(300));
    let credit = w.path("c.sealed");
    send_credit(&w, &id, &file, "iou", &credit).unwrap();
    let alice_prekeys = || fs::read_dir(w.alice.join("prekeys")).unwrap().count();
    let before = alice_prekeys();
    // Flip the (authenticated) kind byte of each object: neither opens.
    for (src, kind) in [(&text, 3u8), (&credit, 2u8)] {
        let mut bytes = fs::read(src).unwrap();
        assert_ne!(bytes[6], kind);
        bytes[6] = kind;
        let forged = w.path("forged.sealed");
        fs::write(&forged, &bytes).unwrap();
        assert!(run(&w.alice, &["msg", "receive", &forged]).is_err());
    }
    assert_eq!(alice_prekeys(), before, "a refused object spends nothing");
    assert!(credit_entries(&w.alice, ".credit").is_empty());
    // The genuine objects still deliver, each as its own kind.
    run(&w.alice, &["msg", "receive", &text]).unwrap();
    run(&w.alice, &["msg", "receive", &credit]).unwrap();
    assert_eq!(credit_entries(&w.alice, ".credit").len(), 1);
    let listing = run(&w.alice, &["msg", "list"]).unwrap();
    assert!(
        listing.contains("text ") && listing.contains("credit "),
        "{listing}"
    );
}

/// The golden vector mini-settlement produced is read as PLAIN BYTES (this
/// crate links no value crate) and must arrive byte-identical.
#[test]
fn a_settlement_golden_vector_travels_byte_identical_without_a_dependency_edge() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    for name in ["credit_delivery_iou.bin", "credit_delivery_permit.bin"] {
        let vector = format!(
            "{}/../mini-settlement/tests/vectors/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let original = fs::read(&vector).unwrap();
        let sealed = w.path(&format!("{name}.sealed"));
        send_credit(&w, &id, &vector, name.trim_end_matches(".bin"), &sealed).unwrap();
        let out = run(&w.alice, &["--json", "msg", "receive", &sealed]).unwrap();
        assert_eq!(json_field(&out, "sha256"), sha_hex(&original), "{name}");
        let stored = PathBuf::from(json_field(&out, "file"));
        assert_eq!(fs::read(&stored).unwrap(), original, "{name}");
    }
}
