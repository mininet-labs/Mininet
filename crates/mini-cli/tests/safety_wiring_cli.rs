//! The viewer-local blocklist is consulted when this device is asked to pair
//! with, or serve, an identity (D-0778). It is local policy: nothing is sent
//! to the blocked party and nobody's network access changes.
use std::path::Path;

fn run(home: &Path, args: &[&str]) -> Result<String, String> {
    let mut argv = vec!["--home".to_string(), home.to_str().unwrap().to_string()];
    argv.extend(args.iter().map(|s| s.to_string()));
    mini_cli::run(&argv).map_err(|e| e.to_string())
}

fn human_did(home: &Path) -> String {
    let shown = run(home, &["identity", "show"]).unwrap();
    shown
        .lines()
        .find_map(|l| l.strip_prefix("human:").map(|d| d.trim().to_string()))
        .unwrap()
}

#[test]
fn a_blocked_identity_cannot_be_added_as_a_remote_peer_or_a_service_peer() {
    let tmp = tempfile::tempdir().unwrap();
    let me = tmp.path().join("me");
    let other = tmp.path().join("other");
    run(&me, &["identity", "init"]).unwrap();
    run(&other, &["identity", "init"]).unwrap();
    let target = human_did(&other);

    // Unblocked: both succeed in being configured.
    run(
        &me,
        &["remote", "add", "friend", "127.0.0.1:9", "--peer", &target],
    )
    .unwrap();
    run(&me, &["remote", "remove", "friend"]).unwrap();

    run(&me, &["safety", "block", &target, "--reason", "test"]).unwrap();

    let err = run(
        &me,
        &["remote", "add", "friend", "127.0.0.1:9", "--peer", &target],
    )
    .unwrap_err();
    assert!(err.contains("blocklist"), "{err}");
    let err = run(
        &me,
        &[
            "service",
            "run",
            "--allow-store-sharing",
            "--allow-peer",
            &target,
        ],
    )
    .unwrap_err();
    assert!(err.contains("blocklist"), "{err}");

    // A remote added before the block is refused at sync time, without a
    // network attempt.
    run(&me, &["safety", "unblock", &target]).unwrap();
    run(
        &me,
        &["remote", "add", "friend", "127.0.0.1:9", "--peer", &target],
    )
    .unwrap();
    run(&me, &["safety", "block", &target]).unwrap();
    let err = run(&me, &["remote", "sync", "friend"]).unwrap_err();
    assert!(err.contains("blocklist"), "{err}");

    // Unblocking restores the ability to pair (the failure here is only that
    // nothing listens on the port, not the blocklist).
    run(&me, &["safety", "unblock", &target]).unwrap();
    let err = run(&me, &["remote", "sync", "friend"]).unwrap_err();
    assert!(!err.contains("blocklist"), "{err}");
}
