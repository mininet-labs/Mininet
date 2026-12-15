//! Pilot journey, as far as the `mini` command line actually supports it
//! (pilot milestone 1, deliverable C). Real `mini` binary, one process per
//! command, throwaway homes.
//!
//! What exists and is tested here: a fresh identity with no sponsor, a stable
//! identity across processes, a published post through the intake bridge, and
//! the fact that no secret leaks into the store. What the CLI does NOT have is
//! recorded as asserted gaps (below) rather than faked: there is no
//! pseudonymous-post subcommand. Contact grants, private messages (D-0780
//! sealed objects) and key recovery now exist and are tested in
//! `sealed_contacts_cli.rs` and `identity_lifecycle_cli.rs`. A viewer-local
//! `safety block` list exists and pairing commands consult it. See
//! `docs/design/pilot-three-phone-journey.md`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MINI: &str = env!("CARGO_BIN_EXE_mini");

fn mini(args: &[&str]) -> Output {
    Command::new(MINI)
        .env_clear()
        .args(args)
        .output()
        .expect("spawn mini")
}

fn ok(args: &[&str]) -> String {
    let out = mini(args);
    assert!(
        out.status.success(),
        "`mini {}` failed: {}",
        args.iter()
            .filter(|a| a.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
            .take(3)
            .copied()
            .collect::<Vec<_>>()
            .join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn fails(args: &[&str]) -> String {
    let out = mini(args);
    assert!(!out.status.success(), "unexpectedly succeeded: {args:?}");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn did_in(text: &str) -> String {
    text.split_whitespace()
        .find(|w| w.starts_with("did:mini:"))
        .unwrap_or_else(|| panic!("no did:mini: in output"))
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':')
        .to_string()
}

/// Every regular file under `dir`, as (path, bytes).
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(d).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(bytes) = fs::read(&p) {
                out.push((p, bytes));
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_fresh_identity_joins_without_a_sponsor_and_is_stable_across_processes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let home = home.to_str().unwrap();
    // No sponsor, invite, balance or network is named anywhere.
    let created = ok(&["--home", home, "identity", "init"]);
    let did = did_in(&created);
    let shown = ok(&["--home", home, "identity", "show"]);
    assert_eq!(did_in(&shown), did, "one process later, the same identity");
    // A second init must not silently replace the identity.
    let again = fails(&["--home", home, "identity", "init"]);
    assert!(!again.is_empty());
    assert_eq!(did_in(&ok(&["--home", home, "identity", "show"])), did);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(Path::new(home).join("human.seed"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the seed file is owner-only");
    }
}

#[test]
fn a_published_post_reaches_the_store_and_no_secret_does() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let store = dir.path().join("store");
    let (home, store) = (home.to_str().unwrap(), store.to_str().unwrap());
    ok(&["--home", home, "identity", "init"]);
    let note = dir.path().join("note.txt");
    fs::write(&note, "first post from a fresh identity").unwrap();
    let added = ok(&[
        "--home",
        home,
        "--store",
        store,
        "intake",
        "add",
        note.to_str().unwrap(),
    ]);
    let id = added
        .split("intake id ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .trim_end_matches("...")
        .to_string();
    ok(&[
        "--home",
        home,
        "--store",
        store,
        "intake",
        "advance",
        &id,
        "under-review",
    ]);
    ok(&[
        "--home", home, "--store", store, "intake", "advance", &id, "accepted",
    ]);
    let published = ok(&[
        "--home",
        home,
        "--store",
        store,
        "intake",
        "publish-post",
        &id,
    ]);
    assert!(published.starts_with("published post "));

    // Cross-file check inside one persona: the identity's secret seed bytes
    // appear nowhere in what the store wrote (neither raw nor as hex).
    let seed = fs::read(Path::new(home).join("human.seed")).unwrap();
    let device_seed = fs::read(Path::new(home).join("device.seed")).unwrap();
    for (path, bytes) in files(Path::new(store)) {
        for secret in [&seed, &device_seed] {
            assert!(
                !contains(&bytes, secret) && !contains(&bytes, hex(secret).as_bytes()),
                "secret seed material found in {}",
                path.display()
            );
        }
    }
}

#[test]
fn a_viewer_local_blocklist_persists_across_processes_and_is_honest_about_scope() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let home = home.to_str().unwrap();
    // Any well-formed did:mini identifier can be blocked; take a real one.
    let other = dir.path().join("other");
    let target = did_in(&ok(&[
        "--home",
        other.to_str().unwrap(),
        "identity",
        "init",
    ]));
    let blocked = ok(&[
        "--home", home, "safety", "block", &target, "--reason", "spam",
    ]);
    assert!(blocked.contains("blocked") && blocked.contains("nothing was sent"));
    // A fresh process sees it; blocking twice is reported, not an error.
    let listed = ok(&["--home", home, "safety", "list"]);
    assert!(listed.contains("blocked=1") && listed.contains(&target));
    assert!(ok(&["--home", home, "safety", "block", &target]).contains("already blocked"));
    assert!(ok(&["--home", home, "safety", "unblock", &target]).contains("unblocked"));
    assert!(ok(&["--home", home, "safety", "list"]).contains("blocked=0"));
    // Bad input and the --json flag are refused cleanly.
    assert!(!fails(&["--home", home, "safety", "block", "not-a-did"]).is_empty());
    let json = fails(&["--json", "--home", home, "safety", "list"]);
    assert!(json.contains("--json is not yet supported"), "{json}");
}

#[test]
fn losing_the_device_is_recoverable_from_the_escrow_and_the_public_kel() {
    // CLOSED (D-0780): `identity backup` writes the escrow, `kel export` is
    // the public half, and `identity recover` rebuilds the SAME identity in an
    // empty home through `did-mini`'s `recover_from_kel`.
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let home = home.to_str().unwrap();
    let did = did_in(&ok(&["--home", home, "identity", "init"]));
    let escrow = dir.path().join("escrow.txt");
    ok(&[
        "--home",
        home,
        "identity",
        "backup",
        "--out",
        escrow.to_str().unwrap(),
    ]);
    let bundle = dir.path().join("bundle.hex");
    fs::write(&bundle, ok(&["--home", home, "kel", "export"]).trim()).unwrap();
    fs::remove_dir_all(home).unwrap();
    // The lost home cannot be shown...
    assert!(!fails(&["--home", home, "identity", "show"]).is_empty());
    // ...but the same person comes back.
    ok(&[
        "--home",
        home,
        "identity",
        "recover",
        "--bundle",
        bundle.to_str().unwrap(),
        "--escrow",
        escrow.to_str().unwrap(),
    ]);
    assert_eq!(did_in(&ok(&["--home", home, "identity", "show"])), did);
}

#[test]
fn private_messages_and_contact_grants_exist_and_pseudonymous_posts_are_still_a_gap() {
    // CLOSED (D-0780): `contact` and `msg` exist (see `sealed_contacts_cli`).
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let home = home.to_str().unwrap();
    ok(&["--home", home, "identity", "init"]);
    let out = fails(&["--home", home, "contact"]);
    assert!(
        out.contains("contact card|grant|accept|list|revoke"),
        "{out}"
    );
    let out = fails(&["--home", home, "msg"]);
    assert!(out.contains("msg send|receive"), "{out}");
    // ASSERTED GAP, not a feature: a pseudonymous post under a per-scope
    // delegation is not built; `post` is not a command.
    for missing in ["message", "post"] {
        let out = fails(&["--home", home, missing]);
        assert!(
            out.to_lowercase().contains("unknown") || out.to_lowercase().contains("usage"),
            "`mini {missing}` is expected to be an unknown command (a gap): {out}"
        );
    }
}

/// Cross-context linking check: files the persona side writes and files the
/// wallet side writes share no identifier. Needs the separate `mini-v3-wallet`
/// binary (it is deliberately not linked into `mini`; P1, Directive 16), so it
/// is run explicitly: `cargo build -p mini-v3-wallet && cargo test -p mini-cli
/// --test pilot_journey -- --ignored`.
#[test]
#[ignore = "needs the mini-v3-wallet binary built beside mini"]
fn persona_and_wallet_homes_share_no_identifier() {
    let wallet_bin = std::env::var("MINI_V3_WALLET_BIN").unwrap_or_else(|_| {
        Path::new(MINI)
            .parent()
            .unwrap()
            .join("mini-v3-wallet")
            .to_string_lossy()
            .into_owned()
    });
    assert!(
        Path::new(&wallet_bin).is_file(),
        "build mini-v3-wallet first or set MINI_V3_WALLET_BIN"
    );
    let dir = tempfile::tempdir().unwrap();
    let persona = dir.path().join("persona");
    let wallet = dir.path().join("wallet");
    let (p, w) = (persona.to_str().unwrap(), wallet.to_str().unwrap());
    let did = did_in(&ok(&["--home", p, "identity", "init"]));
    let scid = did.trim_start_matches("did:mini:").to_string();
    let run_wallet = |args: &[&str]| -> String {
        let out = Command::new(&wallet_bin)
            .env_clear()
            .args(["--json", "--home", w])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "wallet command failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    run_wallet(&["init"]);
    let address = run_wallet(&["address"]);
    let persona_files = files(&persona);
    let wallet_files = files(&wallet);
    assert!(!persona_files.is_empty() && !wallet_files.is_empty());
    // The persona's DID never appears in a wallet file, and no wallet
    // address (or any 32+ byte secret the wallet wrote) appears in a persona
    // file.
    for (path, bytes) in &wallet_files {
        assert!(
            !contains(bytes, scid.as_bytes()),
            "persona identifier found in wallet file {}",
            path.display()
        );
    }
    let address_token = address
        .split('"')
        .find(|t| t.len() > 40 && t.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_string);
    if let Some(token) = address_token {
        for (path, bytes) in &persona_files {
            assert!(
                !contains(bytes, token.as_bytes()),
                "wallet address found in persona file {}",
                path.display()
            );
        }
    }
    for (_, wbytes) in &wallet_files {
        if wbytes.len() >= 32 {
            for (path, pbytes) in &persona_files {
                assert!(
                    !contains(pbytes, &wbytes[..32]),
                    "wallet bytes found in persona file {}",
                    path.display()
                );
            }
        }
    }
}
