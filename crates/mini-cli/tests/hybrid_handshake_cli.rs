//! The hybrid CH2 handshake through the real `mini` binary, one process per
//! command (D-0775): `mini sync listen` and `mini sync connect` interoperate
//! under the default policy (hybrid), a classical-only connector is refused by
//! a default listener (no silent downgrade), `--handshake preferred` on the
//! listener serves an old classical peer, and a bad `--handshake` value is a
//! usage error. Loopback only; this is not an anonymity claim.

use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

const MINI: &str = env!("CARGO_BIN_EXE_mini");

fn mini(args: &[&str]) -> Output {
    Command::new(MINI)
        .env_clear()
        .args(args)
        .output()
        .expect("spawn mini")
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn listener(home: &Path, store: &Path, addr: &str, extra: &[&str]) -> Child {
    let child = Command::new(MINI)
        .env_clear()
        .args(extra)
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store",
            store.to_str().unwrap(),
        ])
        .args(["sync", "listen", "--addr", addr])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
}

fn connect(home: &Path, store: &Path, addr: &str, extra: &[&str]) -> Output {
    for _ in 0..100 {
        let out = Command::new(MINI)
            .env_clear()
            .args(extra)
            .args([
                "--home",
                home.to_str().unwrap(),
                "--store",
                store.to_str().unwrap(),
            ])
            .args(["sync", "connect", addr])
            .output()
            .unwrap();
        // Retry only while the listener has not bound yet.
        let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
        if out.status.success() || !err.contains("refused") {
            return out;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("listener never came up");
}

struct Homes {
    _dir: tempfile::TempDir,
    a: std::path::PathBuf,
    b: std::path::PathBuf,
    sa: std::path::PathBuf,
    sb: std::path::PathBuf,
}

fn homes() -> Homes {
    let dir = tempfile::tempdir().unwrap();
    let h = |n: &str| dir.path().join(n);
    let (a, b, sa, sb) = (h("a"), h("b"), h("sa"), h("sb"));
    for home in [&a, &b] {
        let out = mini(&["--home", home.to_str().unwrap(), "identity", "init"]);
        assert!(out.status.success());
    }
    Homes {
        _dir: dir,
        a,
        b,
        sa,
        sb,
    }
}

fn finish(mut child: Child) -> String {
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn the_default_policy_is_hybrid_on_both_ends_and_they_interoperate() {
    let h = homes();
    let addr = free_addr();
    let srv = listener(&h.a, &h.sa, &addr, &[]);
    let out = connect(&h.b, &h.sb, &addr, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = finish(srv);
}

#[test]
fn a_classical_only_peer_is_refused_by_a_default_listener() {
    let h = homes();
    let addr = free_addr();
    let srv = listener(&h.a, &h.sa, &addr, &[]);
    let out = connect(&h.b, &h.sb, &addr, &["--handshake", "classical"]);
    assert!(
        !out.status.success(),
        "a classical hello must not complete against a Required listener"
    );
    let _ = finish(srv);
}

#[test]
fn a_preferred_listener_serves_an_old_classical_peer() {
    let h = homes();
    let addr = free_addr();
    let srv = listener(&h.a, &h.sa, &addr, &["--handshake", "preferred"]);
    let out = connect(&h.b, &h.sb, &addr, &["--handshake", "classical"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = finish(srv);
}

#[test]
fn a_bad_handshake_value_is_a_usage_error() {
    let out = mini(&["--handshake", "sometimes", "identity", "show"]);
    assert!(!out.status.success());
    let text =
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--handshake takes"), "{text}");
}
