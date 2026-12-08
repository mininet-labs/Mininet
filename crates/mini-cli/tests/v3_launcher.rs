//! `mini v3 ...` is a launcher for the separate `mini-v3-wallet` binary (the
//! value layer must never be linked into `mini`; P1, Directive 16). These
//! tests exercise only the launching contract, with a stub wallet beside a
//! copy of the real `mini` binary. The wallet itself is tested end to end in
//! `crates/mini-v3-wallet/tests/cli_e2e.rs`.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

/// Writing then executing a file races with another thread's fork (ETXTBSY);
/// these tests take turns.
static TURN: Mutex<()> = Mutex::new(());

fn install(dir: &Path, with_stub: bool) -> std::path::PathBuf {
    let mini = dir.join("mini");
    std::fs::copy(env!("CARGO_BIN_EXE_mini"), &mini).unwrap();
    if with_stub {
        let stub = dir.join("mini-v3-wallet");
        // Write under another name and rename into place, so no writable
        // handle to the stub can be open (or inherited by a concurrent fork)
        // when it is executed.
        let staging = dir.join(".mini-v3-wallet.staging");
        std::fs::write(
            &staging,
            "#!/bin/sh\ncase \"$*\" in\n*boom*) echo '{\"ok\":false,\"kind\":\"v3.boom\",\"error_code\":\"fee_above_cap\",\"message\":\"insufficient fee budget\"}'; exit 1;;\nesac\necho \"ARGS:$*\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staging, &stub).unwrap();
    }
    mini
}

fn mini(binary: &Path, args: &[&str]) -> std::process::Output {
    Command::new(binary)
        .env_clear()
        .env("PATH", "/nonexistent")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn v3_forwards_home_json_and_arguments_to_the_wallet_process() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let binary = install(dir.path(), true);
    // `mini` takes a maintenance lease under --home before dispatching, so the
    // home must be creatable by whoever runs the test (not a fixed root path).
    let home = dir.path().join("home");
    let home = home.to_str().unwrap();
    let out = mini(&binary, &["--json", "--home", home, "v3", "intent", "list"]);
    assert!(
        out.status.success(),
        "mini v3 failed: status {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("ARGS:--home {home} --json intent list")
    );
    let human = mini(&binary, &["--home", home, "v3", "status"]);
    assert_eq!(
        String::from_utf8_lossy(&human.stdout).trim(),
        format!("ARGS:--home {home} status")
    );
}

#[test]
fn a_failing_wallet_keeps_its_stable_code_in_the_json_envelope() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let binary = install(dir.path(), true);
    let out = mini(&binary, &["--json", "v3", "boom"]);
    assert!(!out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["error_code"], "v3_wallet");
    let message = value["message"].as_str().unwrap();
    assert!(message.contains("fee_above_cap") && message.contains("insufficient fee budget"));
}

#[test]
fn a_missing_wallet_binary_is_a_clear_error_not_a_panic() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let binary = install(dir.path(), false);
    let out = mini(&binary, &["v3", "status"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("mini-v3-wallet"));
    let bare = mini(&binary, &["v3"]);
    assert!(!bare.status.success());
}
