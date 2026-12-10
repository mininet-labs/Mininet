//! Three-device acceptance harness (pilot stage 1).
//!
//! Three separate `mini` homes (Alice, Bob, and a Newcomer who knows nobody)
//! plus a fourth **observer** that is given only what would cross the network
//! or sit on a relay (the shared store) and is never given a seed. Every
//! command is a separate real `mini` process, so nothing leaks between steps
//! in memory, and "restart" means a fresh process.
//!
//! The harness records an evidence report instead of only asserting. Each
//! journey step is `works` (exercised and passed), `gap` (the CLI has no such
//! command yet; recorded with the exact refusal), `available` (the command now
//! exists but this harness has no scenario for it: the report is stale and
//! `needs_update` is set), or `not_run_here` (needs real hardware, a second
//! binary or a network, and says which). When a gap closes the harness does
//! not fail; it flips that step to `available` and raises `needs_update`, so
//! the table in `docs/design/pilot-three-phone-journey.md` cannot silently rot.
//!
//! Report path: `MININET_ACCEPTANCE_REPORT` (JSON, one object), else a temp
//! file; the report is always also printed. `tools/pilot_acceptance.sh` runs
//! this on a device and appends the host facts. **What this does not show:**
//! anything about real phones, real radios, anonymity, or a real network. It
//! is the evidence harness, not the acceptance result.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MINI: &str = env!("CARGO_BIN_EXE_mini");

struct Step {
    name: &'static str,
    status: &'static str,
    detail: String,
}

fn mini(home: &Path, store: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(MINI);
    cmd.env_clear().arg("--home").arg(home);
    if let Some(store) = store {
        cmd.arg("--store").arg(store);
    }
    cmd.args(args).output().expect("spawn mini")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn ok(home: &Path, store: Option<&Path>, args: &[&str]) -> String {
    let out = mini(home, store, args);
    assert!(out.status.success(), "mini {args:?}: {}", text(&out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn did_of(shown: &str) -> String {
    shown
        .lines()
        .find_map(|l| l.strip_prefix("human:").map(|d| d.trim().to_string()))
        .expect("human: line")
}

fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(b) = fs::read(&p) {
                out.push((p, b));
            }
        }
    }
    out
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    !n.is_empty() && h.windows(n.len()).any(|w| w == n)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn passfile(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    p
}

/// Publish one accepted post from `home` into `store`; returns the post text.
fn publish_post(home: &Path, store: &Path, scratch: &Path, body: &str) {
    let note = scratch.join("note.txt");
    fs::write(&note, body).unwrap();
    let added = ok(
        home,
        Some(store),
        &["intake", "add", note.to_str().unwrap()],
    );
    let id = added
        .split("intake id ")
        .nth(1)
        .expect("intake id")
        .split_whitespace()
        .next()
        .unwrap()
        .trim_end_matches("...")
        .to_string();
    ok(
        home,
        Some(store),
        &["intake", "advance", &id, "under-review"],
    );
    ok(home, Some(store), &["intake", "advance", &id, "accepted"]);
    let out = ok(home, Some(store), &["intake", "publish-post", &id]);
    assert!(out.starts_with("published post "), "{out}");
}

/// Probe a command the journey needs. Only the specific top-level refusal
/// `unknown command: "<name>"` counts as a gap. Any other outcome (success, a
/// usage error about missing arguments, a runtime error) means the command now
/// exists, so the report is stale and `needs_update` is raised.
fn probe(home: &Path, name: &'static str, command: &str, why: &str) -> Step {
    let out = mini(home, None, &[command]);
    let t = text(&out);
    let unknown = format!("unknown command: {command:?}");
    if !out.status.success() && t.contains(&unknown) {
        Step {
            name,
            status: "gap",
            detail: format!("`mini {command}` is not a command: {why}"),
        }
    } else {
        Step {
            name,
            status: "available",
            detail: format!(
                "`mini {command}` now exists; this harness has no scenario for it yet. needs_update"
            ),
        }
    }
}

#[test]
fn three_homes_and_an_observer_produce_an_evidence_report() {
    let tmp = tempfile::tempdir().unwrap();
    let [alice, bob, newcomer] = ["alice", "bob", "newcomer"].map(|n| tmp.path().join(n));
    let store = tmp.path().join("shared-store");
    let observer_home = tmp.path().join("observer");
    let mut steps: Vec<Step> = Vec::new();

    // 1. Three identities, no sponsor, distinct.
    let mut dids = Vec::new();
    for home in [&alice, &bob, &newcomer] {
        ok(home, None, &["identity", "init"]);
        dids.push(did_of(&ok(home, None, &["identity", "show"])));
    }
    assert!(dids[0] != dids[1] && dids[1] != dids[2] && dids[0] != dids[2]);
    steps.push(Step {
        name: "join_without_sponsor",
        status: "works",
        detail: format!(
            "three distinct identities created with no sponsor, invite or balance: {}",
            dids.len()
        ),
    });

    // 2. Restart: a fresh process shows the same identity.
    for (home, did) in [&alice, &bob, &newcomer].into_iter().zip(&dids) {
        assert_eq!(&did_of(&ok(home, None, &["identity", "show"])), did);
    }
    steps.push(Step {
        name: "identity_survives_restart",
        status: "works",
        detail: "each home reports the same identity in a fresh process".into(),
    });

    // 3. Seeds sealed at rest; restart needs the passphrase; observer cannot read the seed.
    let plain_seeds: Vec<Vec<u8>> = [&alice, &bob, &newcomer]
        .iter()
        .flat_map(|h| {
            vec![
                fs::read(h.join("human.seed")).unwrap(),
                fs::read(h.join("device.seed")).unwrap(),
            ]
        })
        .collect();
    let pass = passfile(tmp.path(), "pass", "a long acceptance passphrase\n");
    let wrong = passfile(tmp.path(), "wrong", "not it\n");
    for home in [&alice, &bob, &newcomer] {
        ok(
            home,
            None,
            &[
                "--passphrase-file",
                pass.to_str().unwrap(),
                "identity",
                "encrypt",
            ],
        );
    }
    let blocked = mini(&alice, None, &["identity", "show"]);
    assert!(
        !blocked.status.success(),
        "sealed seed must need the passphrase"
    );
    let bad = mini(
        &alice,
        None,
        &[
            "--passphrase-file",
            wrong.to_str().unwrap(),
            "identity",
            "show",
        ],
    );
    assert!(!bad.status.success(), "wrong passphrase must be refused");
    let shown = ok(
        &alice,
        None,
        &[
            "--passphrase-file",
            pass.to_str().unwrap(),
            "identity",
            "show",
        ],
    );
    assert_eq!(did_of(&shown), dids[0]);
    for home in [&alice, &bob, &newcomer] {
        for (path, bytes) in files(home) {
            for seed in &plain_seeds {
                assert!(
                    !contains(&bytes, seed) && !contains(&bytes, hex(seed).as_bytes()),
                    "plaintext seed found at rest in {}",
                    path.display()
                );
            }
        }
    }
    steps.push(Step {
        name: "seeds_sealed_at_rest_and_restart_needs_passphrase",
        status: "works",
        detail: "no plaintext seed in any home after `identity encrypt`; no passphrase and a wrong passphrase are refused; the right one restores the same identity. Covers the two identity seed files only: the other secret files in a home are not sealed".into(),
    });

    // 4. Alice publishes a post to the shared store; the observer reads only the store.
    let post_text = "acceptance post: hello from alice";
    // intake commands need an unsealed identity; decrypt Alice for the publish step only.
    ok(
        &alice,
        None,
        &[
            "--passphrase-file",
            pass.to_str().unwrap(),
            "identity",
            "decrypt",
        ],
    );
    publish_post(&alice, &store, tmp.path(), post_text);
    let store_files = files(&store);
    let post_visible = store_files
        .iter()
        .any(|(_, b)| contains(b, post_text.as_bytes()));
    let author_visible = store_files
        .iter()
        .any(|(_, b)| contains(b, dids[0].as_bytes()));
    let mut observer_secret_hits = 0;
    for (_, bytes) in &store_files {
        for seed in &plain_seeds {
            if contains(bytes, seed) || contains(bytes, hex(seed).as_bytes()) {
                observer_secret_hits += 1;
            }
        }
    }
    assert_eq!(observer_secret_hits, 0, "a seed reached the shared store");
    assert!(
        post_visible,
        "the published post text must be present in the shared store, or delivery failed"
    );
    steps.push(Step {
        name: "post_reaches_store_observer_reads_only_public_material",
        status: "works",
        detail: format!(
            "{} store files; observer can read the post text: {post_visible}; the author's identity is visible in the store: {author_visible} (this post is NOT pseudonymous); seed material found by the observer: {observer_secret_hits}",
            store_files.len()
        ),
    });
    // The observer's own home exists and is independent of the three.
    ok(&observer_home, None, &["identity", "init"]);

    // 5. Bob blocks the newcomer; the block survives a restart and is consulted.
    ok(
        &bob,
        None,
        &[
            "--passphrase-file",
            pass.to_str().unwrap(),
            "identity",
            "decrypt",
        ],
    );
    ok(
        &bob,
        None,
        &["safety", "block", &dids[2], "--reason", "acceptance"],
    );
    let listed = ok(&bob, None, &["safety", "list"]);
    assert!(
        listed.contains(&dids[2]),
        "block must persist across processes"
    );
    let refused = mini(
        &bob,
        None,
        &[
            "remote",
            "add",
            "newcomer",
            "127.0.0.1:9",
            "--peer",
            &dids[2],
        ],
    );
    assert!(!refused.status.success());
    assert!(text(&refused).contains("blocklist"));
    steps.push(Step {
        name: "block_persists_and_is_consulted",
        status: "works",
        detail: "Bob's block of the newcomer persists across processes and `remote add --peer` refuses it. It is viewer-local policy: nothing is sent to the newcomer".into(),
    });

    // 6. Probes for journey steps that depend on unfinished carriers.
    steps.push(probe(
        &alice,
        "contact_grant",
        "contact",
        "no consent-to-be-contacted command",
    ));
    steps.push(probe(
        &alice,
        "private_message",
        "message",
        "no sealed private-message command",
    ));
    steps.push(probe(
        &alice,
        "device_recovery",
        "recover",
        "no recovery command; a lost home is a lost identity",
    ));
    steps.push(probe(
        &alice,
        "pseudonymous_post",
        "post",
        "no per-scope pseudonymous posting; posts are authored by the home identity",
    ));

    // 7. Things this harness cannot exercise, recorded rather than faked.
    steps.push(Step {
        name: "newcomer_first_contact",
        status: "not_run_here",
        detail: "the inbox policy and its simulation live in mini-inbox-policy and are not wired into the CLI; first-contact success is measured by the simulation (D-0777), not by this journey. A real run needs a real flood".into(),
    });
    steps.push(Step {
        name: "disconnected_recipient_pending_state",
        status: "not_run_here",
        detail: "needs the separate mini-v3-wallet binary (kept out of `mini` by the voice/value wall) and a second process on a network; the library-level evidence is the offline-payment convergence suite in mini-execution".into(),
    });
    steps.push(Step {
        name: "real_hardware_and_radio",
        status: "not_run_here",
        detail: "no phone, BLE or low-end device is exercised; run tools/pilot_acceptance.sh on the device and attach its host facts".into(),
    });

    // Report.
    let needs_update = steps.iter().any(|s| s.status == "available");
    let mut json = String::from("{\"harness\":\"pilot-acceptance-v1\",\"homes\":3,\"observer\":1,");
    json.push_str(&format!("\"needs_update\":{needs_update},\"steps\":["));
    for (i, s) in steps.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            "{{\"step\":{},\"status\":{},\"detail\":{}}}",
            json_str(s.name),
            json_str(s.status),
            json_str(&s.detail)
        ));
    }
    json.push_str("]}\n");
    let path = std::env::var("MININET_ACCEPTANCE_REPORT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| tmp.path().join("report.json"));
    fs::File::create(&path)
        .and_then(|mut f| f.write_all(json.as_bytes()))
        .expect("write report");
    println!("{json}");

    // The harness itself must be sound: every exercised step passed (asserts above),
    // and the report is well-formed with at least the exercised steps present.
    assert!(steps.iter().filter(|s| s.status == "works").count() >= 5);
    assert!(json.starts_with('{') && json.trim_end().ends_with('}'));
}
