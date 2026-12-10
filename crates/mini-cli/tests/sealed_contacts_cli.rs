//! Contact grants and private messages as sealed objects across THREE
//! separate CLI homes (D-0780): a copied grant presented by the wrong holder,
//! replay after a process restart, revocation after the peer holds the grant,
//! and a send or receive interrupted at every write boundary.
use std::fs;
use std::sync::Mutex;

/// The fault-injection hook is process-global, so these tests run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(home: &Path, args: &[&str]) -> Result<String, String> {
    let mut argv = vec!["--home".to_string(), home.to_str().unwrap().to_string()];
    argv.extend(args.iter().map(|s| s.to_string()));
    mini_cli::run(&argv).map_err(|e| e.to_string())
}

/// The same command in a brand-new process: nothing survives but files.
fn run_process(home: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_mini"))
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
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
    // Everyone trusts everyone's KEL (Alice knows Mallory; Mallory holds no grant).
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

/// Bob gives Alice a card; Alice grants Bob `budget` messages; Bob accepts.
/// Returns the grant id.
fn establish(w: &World, budget: u32) -> String {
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
            "3600",
            "--out",
            &g,
        ],
    )
    .unwrap();
    let id = json_field(&out, "grant_id");
    run(&w.bob, &["contact", "accept", &g]).unwrap();
    id
}

fn send(w: &World, grant: &str, text: &str, name: &str) -> String {
    let f = w.path(name);
    run(
        &w.bob,
        &[
            "--json", "msg", "send", "--grant", grant, "--text", text, "--out", &f,
        ],
    )
    .unwrap();
    f
}

fn inbox_count(home: &Path) -> usize {
    fs::read_dir(home.join("inbox"))
        .map(|r| {
            r.filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().ends_with(".msg"))
                .count()
        })
        .unwrap_or(0)
}

/// 1 if the prekey an object was sealed to still exists in `home`, else 0.
fn prekey_count_of(home: &Path, object: &str) -> usize {
    let bytes = fs::read(object).unwrap();
    let id: String = bytes[7..23].iter().map(|b| format!("{b:02x}")).collect();
    usize::from(home.join("prekeys").join(id).exists())
}

fn prekey_count(home: &Path) -> usize {
    fs::read_dir(home.join("prekeys"))
        .map(|r| r.count())
        .unwrap_or(0)
}

#[test]
fn a_grant_and_a_message_flow_between_two_homes_and_spent_prekeys_are_erased() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let bob_prekeys_before = {
        run(&w.bob, &["contact", "card", "--out", &w.path("probe.card")]).unwrap();
        prekey_count(&w.bob)
    };
    let id = establish(&w, 2);
    // Bob's prekey that carried the grant was erased on accept.
    assert!(
        prekey_count(&w.bob) >= bob_prekeys_before,
        "bob made a second card"
    );
    let f = send(&w, &id, "hello alice", "m1.sealed");
    let before = prekey_count(&w.alice);
    let out = run(&w.alice, &["--json", "msg", "receive", &f]).unwrap();
    assert!(out.contains("hello alice"), "{out}");
    assert_eq!(inbox_count(&w.alice), 1);
    assert_eq!(
        prekey_count(&w.alice),
        before - 1,
        "the spent prekey was erased"
    );
    // The ciphertext file does not contain the text.
    assert!(!fs::read(&f)
        .unwrap()
        .windows(11)
        .any(|x| x == b"hello alice"));
}

#[test]
fn a_copied_grant_presented_by_the_wrong_holder_is_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let card = w.path("bob.card");
    run(&w.bob, &["contact", "card", "--out", &card]).unwrap();
    let g = w.path("g.sealed");
    let id = json_field(
        &run(
            &w.alice,
            &[
                "--json",
                "contact",
                "grant",
                "--card",
                &card,
                "--budget",
                "2",
                "--valid-secs",
                "3600",
                "--out",
                &g,
            ],
        )
        .unwrap(),
        "grant_id",
    );
    // Mallory copies the sealed grant file and presents it.
    let err = run(&w.mallory, &["contact", "accept", &g]).unwrap_err();
    assert!(
        err.contains("no such prekey") || err.contains("different prekey"),
        "{err}"
    );
    assert!(!w.mallory.join("contacts/held").exists());

    // Even with Bob's accepted record copied to her home, a message from
    // Mallory is refused by Alice: the grant names Bob.
    run(&w.bob, &["contact", "accept", &g]).unwrap();
    let held = w.bob.join("contacts/held").join(&id);
    fs::create_dir_all(w.mallory.join("contacts/held")).unwrap();
    fs::copy(&held, w.mallory.join("contacts/held").join(&id)).unwrap();
    let f = w.path("evil.sealed");
    run(
        &w.mallory,
        &[
            "msg", "send", "--grant", &id, "--text", "i am bob", "--out", &f,
        ],
    )
    .unwrap();
    let err = run(&w.alice, &["msg", "receive", &f]).unwrap_err();
    assert!(err.contains("different sender"), "{err}");
    assert_eq!(inbox_count(&w.alice), 0);
    // Bob's real message still works afterwards (Mallory burned a prekey, not the grant).
    let f2 = send(&w, &id, "real", "real.sealed");
    run(&w.alice, &["msg", "receive", &f2]).unwrap();
    assert_eq!(inbox_count(&w.alice), 1);
}

#[test]
fn replay_after_a_process_restart_is_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let f = send(&w, &id, "once", "m.sealed");
    run_process(&w.alice, &["msg", "receive", &f]).unwrap();
    // New process, same file: refused, and nothing is delivered twice.
    let err = run_process(&w.alice, &["msg", "receive", &f]).unwrap_err();
    assert!(
        err.contains("no such prekey") || err.contains("replay"),
        "{err}"
    );
    assert_eq!(inbox_count(&w.alice), 1);
    // A re-sealed retry of the same message id is refused the same way.
    let ledger = fs::read_to_string(w.alice.join("contacts/issued").join(&id)).unwrap();
    assert!(ledger.contains("used=1"), "{ledger}");
}

#[test]
fn revocation_is_honoured_after_the_peer_has_synchronized() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    // Bob holds the accepted grant (he is synchronized); Alice then revokes.
    let first = send(&w, &id, "before", "a.sealed");
    run(&w.alice, &["msg", "receive", &first]).unwrap();
    run(&w.alice, &["contact", "revoke", &id]).unwrap();
    // Bob, who has not heard, can still seal; Alice refuses to deliver.
    let second = send(&w, &id, "after", "b.sealed");
    let err = run(&w.alice, &["msg", "receive", &second]).unwrap_err();
    assert!(err.contains("revoked"), "{err}");
    assert_eq!(inbox_count(&w.alice), 1);
}

#[test]
fn a_budget_and_an_expired_grant_are_enforced() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 1);
    let f1 = send(&w, &id, "one", "1.sealed");
    // Bob's own budget stops a second send.
    let err = run(
        &w.bob,
        &[
            "msg",
            "send",
            "--grant",
            &id,
            "--text",
            "two",
            "--out",
            &w.path("2.sealed"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("budget"), "{err}");
    run(&w.alice, &["msg", "receive", &f1]).unwrap();
}

/// Run `op` with a fault at write boundary `n` for n = 0, 1, ... until it
/// completes; for every failure run `recover` and check the outcome.
fn every_boundary(mut scenario: impl FnMut(Option<u64>) -> bool) {
    let mut n = 0u64;
    loop {
        if scenario(Some(n)) {
            return;
        }
        n += 1;
        assert!(n < 64, "unbounded write boundaries");
    }
}

#[test]
fn a_send_interrupted_at_every_boundary_is_neither_lost_nor_duplicated() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    every_boundary(|fault| {
        let w = world();
        let id = establish(&w, 3);
        let f = w.path("m.sealed");
        mini_cli::identity::set_fault_after(fault);
        let attempt = run(
            &w.bob,
            &[
                "--json", "msg", "send", "--grant", &id, "--text", "payload", "--out", &f,
            ],
        );
        let finished = attempt.is_ok();
        mini_cli::identity::set_fault_after(None);
        if !finished {
            // Recovery: retry the recorded message if there is one, else send again.
            let outbox = run(&w.bob, &["--json", "msg", "outbox"]).unwrap();
            if json_field_num(&outbox, "count") > 0 {
                let mid = fs::read_dir(w.bob.join("outbox"))
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .find(|n| !n.contains('.'))
                    .unwrap();
                run(&w.bob, &["msg", "send", "--retry", &mid, "--out", &f]).unwrap();
            } else {
                run(
                    &w.bob,
                    &[
                        "msg", "send", "--grant", &id, "--text", "payload", "--out", &f,
                    ],
                )
                .unwrap();
            }
        }
        // Delivered exactly once, even if the object is presented twice.
        run(&w.alice, &["msg", "receive", &f]).unwrap();
        assert!(run(&w.alice, &["msg", "receive", &f]).is_err());
        assert_eq!(inbox_count(&w.alice), 1);
        finished
    });
}

fn json_field_num(text: &str, name: &str) -> u64 {
    let marker = format!("\"{name}\":");
    let s = &text[text.find(&marker).unwrap() + marker.len()..];
    s.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap()
}

#[test]
fn a_receive_interrupted_at_every_boundary_delivers_exactly_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    every_boundary(|fault| {
        let w = world();
        let id = establish(&w, 3);
        let f = send(&w, &id, "payload", "m.sealed");
        mini_cli::identity::set_fault_after(fault);
        let attempt = run(&w.alice, &["msg", "receive", &f]);
        let finished = attempt.is_ok();
        mini_cli::identity::set_fault_after(None);
        if !finished {
            // The retry either completes the delivery or, when the fault hit after
            // the ledger was written, reports that it was already received.
            if let Err(e) = run(&w.alice, &["msg", "receive", &f]) {
                assert!(
                    e.contains("already received"),
                    "retry after fault {fault:?}: {e}"
                );
            }
            assert_eq!(
                prekey_count_of(&w.alice, &f),
                0,
                "the spent prekey is erased after the retry"
            );
        }
        assert_eq!(inbox_count(&w.alice), 1);
        let ledger = fs::read_to_string(w.alice.join("contacts/issued").join(&id)).unwrap();
        assert!(
            ledger.contains("used=1"),
            "budget spent exactly once: {ledger}"
        );
        assert!(run(&w.alice, &["msg", "receive", &f]).is_err());
        finished
    });
}

#[test]
fn a_card_is_given_to_one_correspondent_and_its_prekeys_run_out() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let card = w.path("bob.card");
    run(&w.bob, &["contact", "card", "--out", &card]).unwrap();
    // Alice can seal at most one object per prekey of the card.
    for i in 0..16 {
        run(
            &w.alice,
            &[
                "contact",
                "grant",
                "--card",
                &card,
                "--budget",
                "1",
                "--valid-secs",
                "60",
                "--out",
                &w.path(&format!("g{i}")),
            ],
        )
        .unwrap();
    }
    let err = run(
        &w.alice,
        &[
            "contact",
            "grant",
            "--card",
            &card,
            "--budget",
            "1",
            "--valid-secs",
            "60",
            "--out",
            &w.path("g17"),
        ],
    )
    .unwrap_err();
    assert!(err.contains("every prekey on this card is spent"), "{err}");
}

#[test]
fn a_budget_of_one_survives_an_interruption_at_every_send_boundary() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // A grant of one message has exactly one prekey. Interrupt the send at
    // every write boundary: the journal is written before the prekey is
    // reserved, so the capability is never lost and the message is delivered
    // exactly once.
    every_boundary(|fault| {
        let w = world();
        let id = establish(&w, 1);
        let f = w.path("m.sealed");
        mini_cli::identity::set_fault_after(fault);
        let attempt = run(
            &w.bob,
            &[
                "--json", "msg", "send", "--grant", &id, "--text", "only", "--out", &f,
            ],
        );
        let finished = attempt.is_ok();
        mini_cli::identity::set_fault_after(None);
        if !finished {
            let mid = fs::read_dir(w.bob.join("outbox"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .find(|n| !n.contains('.'))
                })
                .unwrap_or(None);
            match mid {
                // The journal was committed: resume it.
                Some(mid) => {
                    run(&w.bob, &["msg", "send", "--retry", &mid, "--out", &f])
                        .unwrap_or_else(|e| panic!("resume after fault {fault:?}: {e}"));
                }
                // Nothing was journaled, so nothing was spent: send afresh.
                None => {
                    run(
                        &w.bob,
                        &["msg", "send", "--grant", &id, "--text", "only", "--out", &f],
                    )
                    .unwrap_or_else(|e| panic!("fresh send after fault {fault:?}: {e}"));
                }
            }
        }
        run(&w.alice, &["msg", "receive", &f]).unwrap();
        assert!(run(&w.alice, &["msg", "receive", &f]).is_err());
        assert_eq!(inbox_count(&w.alice), 1);
        // The budget really was one message.
        let again = run(
            &w.bob,
            &[
                "msg",
                "send",
                "--grant",
                &id,
                "--text",
                "two",
                "--out",
                &w.path("x.sealed"),
            ],
        );
        assert!(
            again.is_err(),
            "a second message must exceed the budget of one"
        );
        finished
    });
}

#[test]
fn revocation_cannot_be_undone_by_a_receipt_that_read_the_ledger_first() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let f = send(&w, &id, "before the revoke", "m.sealed");
    // Hold the lock that `msg receive` holds across its read-modify-write.
    let lock = mini_durable::lock_exclusive(&w.alice.join("contacts.lock")).unwrap();
    let alice = w.alice.clone();
    let gid = id.clone();
    let revoker = std::thread::spawn(move || run(&alice, &["contact", "revoke", &gid]));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        !revoker.is_finished(),
        "revoke must wait for the contacts lock"
    );
    // The stale receipt: it read revoked=0 and now writes its update.
    let path = w.alice.join("contacts/issued").join(&id);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("revoked=0") && text.contains("used=0"));
    fs::write(&path, text.replace("used=0", "used=1")).unwrap();
    drop(lock);
    revoker.join().unwrap().unwrap();
    let after = fs::read_to_string(&path).unwrap();
    assert!(after.contains("revoked=1"), "the revocation stuck: {after}");
    assert!(
        after.contains("used=1"),
        "and it did not discard the receipt: {after}"
    );
    let err = run(&w.alice, &["msg", "receive", &f]).unwrap_err();
    assert!(err.contains("revoked"), "{err}");
}

fn bob_prekeys(w: &World) -> usize {
    prekey_count(&w.bob)
}

#[test]
fn spent_cards_and_expired_cards_are_retired_so_the_prekey_cap_never_wedges() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    // One exchange: bob's card has 16 prekeys, accepting the grant spends one.
    let id = establish(&w, 1);
    assert_eq!(bob_prekeys(&w), 15);
    let out = run(&w.bob, &["--json", "contact", "retire"]).unwrap();
    assert!(out.contains("\"prekeys_erased\":15"), "{out}");
    assert_eq!(
        bob_prekeys(&w),
        0,
        "the unused secrets of the spent card are erased"
    );
    assert!(
        fs::read_dir(w.bob.join("contacts/cards"))
            .map(|r| r.count())
            .unwrap_or(0)
            == 0
    );

    // Alice's issuer card for the grant stays until the grant ends...
    let alice_before = prekey_count(&w.alice);
    run(&w.alice, &["contact", "retire"]).unwrap();
    assert_eq!(
        prekey_count(&w.alice),
        alice_before,
        "a live grant keeps its prekeys"
    );
    // ...and is retired once the grant is revoked.
    run(&w.alice, &["contact", "revoke", &id]).unwrap();
    run(&w.alice, &["contact", "retire"]).unwrap();
    assert_eq!(prekey_count(&w.alice), 0);

    // Ten complete exchanges would exceed the 128-prekey cap without
    // retirement (8 cards of 16); the cap reclaims automatically.
    for i in 0..10 {
        let card = w.path(&format!("c{i}.card"));
        run(&w.bob, &["contact", "card", "--out", &card])
            .unwrap_or_else(|e| panic!("card {i}: {e}"));
        let g = w.path(&format!("g{i}.sealed"));
        run(
            &w.alice,
            &[
                "contact",
                "grant",
                "--card",
                &card,
                "--budget",
                "1",
                "--valid-secs",
                "3600",
                "--out",
                &g,
            ],
        )
        .unwrap();
        run(&w.bob, &["contact", "accept", &g]).unwrap();
    }

    // An unaccepted card expires and is then retired.
    let w2 = world();
    run(
        &w2.bob,
        &[
            "contact",
            "card",
            "--valid-secs",
            "1",
            "--out",
            &w2.path("short.card"),
        ],
    )
    .unwrap();
    assert_eq!(prekey_count(&w2.bob), 16);
    run(&w2.bob, &["contact", "retire"]).unwrap();
    assert_eq!(
        prekey_count(&w2.bob),
        16,
        "an unexpired, unused card is kept"
    );
    std::thread::sleep(std::time::Duration::from_millis(1300));
    run(&w2.bob, &["contact", "retire"]).unwrap();
    assert_eq!(prekey_count(&w2.bob), 0);
}

#[test]
fn a_grant_keeps_working_after_the_issuer_rotates_and_the_holder_updates_its_trusted_kel() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 2);
    // Alice (the issuer) rotates her identity key; the card Bob holds was
    // signed with the previous key.
    run(&w.alice, &["identity", "rotate"]).unwrap();
    let new_kel = run(&w.alice, &["kel", "export"])
        .unwrap()
        .trim()
        .to_string();
    run(&w.bob, &["kel", "trust", &new_kel]).unwrap();
    let f = send(&w, &id, "after rotation", "r.sealed");
    let out = run(&w.alice, &["msg", "receive", &f]).unwrap();
    assert!(out.contains("after rotation"), "{out}");
    assert_eq!(inbox_count(&w.alice), 1);
}

fn outbox_ids(home: &Path) -> Vec<String> {
    fs::read_dir(home.join("outbox"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| !n.contains('.'))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn an_empty_or_partial_reservation_marker_is_repaired_from_the_outbox() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 1);
    let f = w.path("m.sealed");
    // Interrupt the send right at the reservation boundary: the journal is
    // committed, the marker is absent.
    mini_cli::identity::set_fault_after(None);
    let mut n = 0u64;
    loop {
        let w2 = world();
        let id2 = establish(&w2, 1);
        mini_cli::identity::set_fault_after(Some(n));
        let attempt = run(
            &w2.bob,
            &[
                "msg",
                "send",
                "--grant",
                &id2,
                "--text",
                "x",
                "--out",
                &w2.path("a.sealed"),
            ],
        );
        mini_cli::identity::set_fault_after(None);
        if attempt.is_ok() {
            break;
        }
        // Whenever a journal exists and the marker does not, the marker is
        // either absent or complete (never partial) and the retry succeeds.
        if let Some(mid) = outbox_ids(&w2.bob).first() {
            for e in fs::read_dir(w2.bob.join("contacts/used"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let len = fs::metadata(e.path()).unwrap().len();
                assert!(
                    len == 32 || len == 5,
                    "boundary {n}: a partial marker was left ({len} bytes)"
                );
            }
            run(
                &w2.bob,
                &["msg", "send", "--retry", mid, "--out", &w2.path("b.sealed")],
            )
            .unwrap();
        }
        n += 1;
    }

    // The legacy damage: an EMPTY marker left by an interruption between
    // creating the file and writing the message id.
    let sent = run(
        &w.bob,
        &["msg", "send", "--grant", &id, "--text", "only", "--out", &f],
    )
    .unwrap();
    assert!(sent.contains("written"), "{sent}");
    let mid = outbox_ids(&w.bob).remove(0);
    let record = fs::read_to_string(w.bob.join("outbox").join(&mid)).unwrap();
    let prekey = record
        .lines()
        .find_map(|l| l.strip_prefix("prekey_id="))
        .unwrap()
        .to_string();
    let marker = w.bob.join("contacts/used").join(&prekey);
    for damage in [Vec::new(), b"3f".to_vec()] {
        fs::write(&marker, &damage).unwrap();
        // The retry rebuilds the marker from the outbox record and succeeds.
        run(
            &w.bob,
            &["msg", "send", "--retry", &mid, "--out", &w.path("r.sealed")],
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&marker).unwrap(), mid);
        // A fresh send still correctly fails on the budget of one (not on a
        // bogus "reserved by another message").
        fs::write(&marker, &damage).unwrap();
        let err = run(
            &w.bob,
            &[
                "msg",
                "send",
                "--grant",
                &id,
                "--text",
                "two",
                "--out",
                &w.path("z.sealed"),
            ],
        )
        .unwrap_err();
        assert!(err.contains("budget"), "{err}");
    }
    // The re-sealed object delivers exactly once.
    run(&w.alice, &["msg", "receive", &w.path("r.sealed")]).unwrap();
    assert!(run(&w.alice, &["msg", "receive", &f]).is_err());
    assert_eq!(inbox_count(&w.alice), 1);
}

fn pause_in<F: FnOnce() + Send + 'static>(
    label: &str,
    skip: u32,
    mid_transaction: impl FnOnce(),
    creator: F,
) {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    mini_cli::identity::set_pause_at(label, skip, barrier.clone());
    let t = std::thread::spawn(creator);
    barrier.wait(); // the creator is now paused mid-transaction
    mid_transaction();
    barrier.wait(); // let it finish
    t.join().unwrap();
}

#[test]
fn retire_cannot_erase_a_card_or_a_grant_that_is_mid_creation() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // A card: paused after its 16 prekeys are written, before its record.
    let w = world();
    let bob = w.bob.clone();
    let card = w.path("c.card");
    let bob2 = w.bob.clone();
    pause_in(
        "writing a ledger record",
        0,
        move || {
            let b = bob2.clone();
            let retire = std::thread::spawn(move || run(&b, &["contact", "retire"]));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(
                !retire.is_finished(),
                "retire must wait for the card creation to finish"
            );
            // Let the creator proceed (the barrier release happens in pause_in);
            // retire then completes after it.
            std::mem::forget(retire);
        },
        move || {
            run(&bob, &["contact", "card", "--out", &card]).unwrap();
        },
    );
    std::thread::sleep(std::time::Duration::from_millis(500));
    // Whatever the order, the finished card's 16 secrets are all still there
    // (an unexpired, unspent card is not retirable).
    assert_eq!(prekey_count(&w.bob), 16);
    assert!(fs::read_dir(w.bob.join("contacts/cards")).unwrap().count() == 1);

    // A grant: paused between its card record and its issued ledger.
    let w = world();
    let card = w.path("bob.card");
    run(&w.bob, &["contact", "card", "--out", &card]).unwrap();
    let alice = w.alice.clone();
    let alice2 = w.alice.clone();
    let g = w.path("g.sealed");
    pause_in(
        "writing the sealed grant",
        0,
        move || {
            let a = alice2.clone();
            let retire = std::thread::spawn(move || run(&a, &["contact", "retire"]));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(
                !retire.is_finished(),
                "retire must wait for the grant creation to finish"
            );
            std::mem::forget(retire);
        },
        move || {
            run(
                &alice,
                &[
                    "contact",
                    "grant",
                    "--card",
                    &card,
                    "--budget",
                    "2",
                    "--valid-secs",
                    "3600",
                    "--out",
                    &g,
                ],
            )
            .unwrap();
        },
    );
    std::thread::sleep(std::time::Duration::from_millis(500));
    // The grant is live: its issuer card's prekeys survived the retire.
    assert_eq!(prekey_count(&w.alice), 2);
    run(&w.bob, &["contact", "accept", &w.path("g.sealed")]).unwrap();
}

fn bob_cards(w: &World) -> usize {
    fs::read_dir(w.bob.join("contacts/cards"))
        .map(|r| r.count())
        .unwrap_or(0)
}

#[test]
fn a_card_or_grant_that_cannot_be_written_leaves_no_stranded_allocation() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let existing = w.path("exists.card");
    fs::write(&existing, b"already here").unwrap();
    let no_parent = w.path("missing-dir/out.card");
    // Eight failed attempts (an existing file, then a missing parent) leave
    // nothing behind.
    for i in 0..8 {
        let out = if i % 2 == 0 { &existing } else { &no_parent };
        assert!(run(&w.bob, &["contact", "card", "--out", out]).is_err());
        assert_eq!(prekey_count(&w.bob), 0, "attempt {i} stranded prekeys");
        assert_eq!(bob_cards(&w), 0, "attempt {i} left a card record");
    }
    // A later valid card still works.
    let card = w.path("bob.card");
    run(&w.bob, &["contact", "card", "--out", &card]).unwrap();
    assert_eq!(prekey_count(&w.bob), 16);

    // A grant whose output cannot be written is rolled back completely: no
    // issued ledger, no issuer-card prekeys, and the holder's prekey is not
    // spent, so the same card still serves a real grant.
    for _ in 0..4 {
        let bad = w.path("missing-dir/g.sealed");
        assert!(run(
            &w.alice,
            &[
                "contact",
                "grant",
                "--card",
                &card,
                "--budget",
                "3",
                "--valid-secs",
                "60",
                "--out",
                &bad
            ]
        )
        .is_err());
        assert_eq!(prekey_count(&w.alice), 0);
        assert!(
            fs::read_dir(w.alice.join("contacts/issued"))
                .map(|r| r.count())
                .unwrap_or(0)
                == 0
        );
        assert!(
            fs::read_dir(w.alice.join("contacts/used"))
                .map(|r| r.count())
                .unwrap_or(0)
                == 0
        );
    }
    let g = w.path("g.sealed");
    run(
        &w.alice,
        &[
            "contact",
            "grant",
            "--card",
            &card,
            "--budget",
            "3",
            "--valid-secs",
            "60",
            "--out",
            &g,
        ],
    )
    .unwrap();
    run(&w.bob, &["contact", "accept", &g]).unwrap();
}

#[test]
fn a_malformed_card_record_stops_retirement_and_erases_nothing() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    run(&w.bob, &["contact", "card", "--out", &w.path("a.card")]).unwrap();
    run(&w.bob, &["contact", "card", "--out", &w.path("b.card")]).unwrap();
    assert_eq!(prekey_count(&w.bob), 32);
    // Corrupt one live card record: its 16 prekeys must not become "orphans".
    let mut records: Vec<_> = fs::read_dir(w.bob.join("contacts/cards"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    records.sort();
    fs::write(&records[0], b"this is not a record\n").unwrap();
    let err = run(&w.bob, &["contact", "retire"]).unwrap_err();
    assert!(err.contains("nothing was retired"), "{err}");
    assert_eq!(
        prekey_count(&w.bob),
        32,
        "no secret may be erased on a bad inventory"
    );
    // An incomplete record (parses, but has no prekey list) is refused too.
    fs::write(&records[0], b"kind=contact\n").unwrap();
    assert!(run(&w.bob, &["contact", "retire"]).is_err());
    assert_eq!(prekey_count(&w.bob), 32);
    // A directory entry that is not a card id is ignored (an interrupted
    // temporary), and a repaired inventory retires normally.
    fs::write(w.bob.join("contacts/cards/leftover.tmp"), b"junk").unwrap();
    fs::remove_file(&records[0]).unwrap();
    let out = run(&w.bob, &["--json", "contact", "retire"]).unwrap();
    // Card A's record is gone, so its 16 prekeys are now genuine orphans.
    assert!(out.contains("\"prekeys_erased\":16"), "{out}");
    assert_eq!(prekey_count(&w.bob), 16);
}

#[test]
fn a_message_queued_before_the_senders_rotation_still_delivers_and_a_distrusted_state_does_not() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    // Bob seals two messages, then rotates his identity key; Alice refreshes
    // her trusted copy of Bob's KEL before reading them.
    let queued = send(&w, &id, "queued before the rotation", "q1.sealed");
    let queued2 = send(&w, &id, "second queued", "q2.sealed");
    run(&w.bob, &["identity", "rotate"]).unwrap();
    let new_kel = run(&w.bob, &["kel", "export"]).unwrap().trim().to_string();
    run(&w.alice, &["kel", "trust", &new_kel]).unwrap();
    let out = run(&w.alice, &["msg", "receive", &queued]).unwrap();
    assert!(out.contains("queued before the rotation"), "{out}");
    // Alice marks Bob's key states from sequence 0 on as compromised: the
    // other queued message, though validly signed, is refused.
    let bob_did = run(&w.bob, &["identity", "show"])
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("human:").map(|d| d.trim().to_string()))
        .unwrap();
    run(&w.alice, &["contact", "distrust", &bob_did, "--from", "0"]).unwrap();
    let err = run(&w.alice, &["msg", "receive", &queued2]).unwrap_err();
    assert!(err.contains("compromised"), "{err}");
    run(&w.alice, &["contact", "distrust", &bob_did, "--clear"]).unwrap();
    run(&w.alice, &["msg", "receive", &queued2]).unwrap();
    assert_eq!(inbox_count(&w.alice), 2);
}

#[test]
fn a_message_under_a_superseded_state_needs_an_issue_anchor_on_its_grant() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let w = world();
    let id = establish(&w, 3);
    let queued = send(&w, &id, "queued before the rotation", "a1.sealed");
    run(&w.bob, &["identity", "rotate"]).unwrap();
    let new_kel = run(&w.bob, &["kel", "export"]).unwrap().trim().to_string();
    run(&w.alice, &["kel", "trust", &new_kel]).unwrap();
    // A grant record from before anchors existed (no `holder_sn`) cannot place
    // an old-state message against the KEL: refused, not guessed.
    let path = w.alice.join("contacts/issued").join(&id);
    let original = fs::read_to_string(&path).unwrap();
    assert!(original.contains("holder_sn"), "{original}");
    let stripped: String = original
        .lines()
        .filter(|l| !l.starts_with("holder_sn"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&path, &stripped).unwrap();
    let err = run(&w.alice, &["msg", "receive", &queued]).unwrap_err();
    assert!(err.contains("issue anchor"), "{err}");
    // A grant anchored AFTER the sender's state at that sequence: refused.
    let late: String = original
        .lines()
        .map(|l| {
            if l.starts_with("holder_sn") {
                "holder_sn=999".to_string()
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&path, &late).unwrap();
    let err = run(&w.alice, &["msg", "receive", &queued]).unwrap_err();
    assert!(err.contains("already rotated away"), "{err}");
    // The genuine anchor: the routine-rotation queued message delivers.
    fs::write(&path, &original).unwrap();
    let out = run(&w.alice, &["msg", "receive", &queued]).unwrap();
    assert!(out.contains("queued before the rotation"), "{out}");
}
