//! Follower convergence over REAL processes under peer changes, restarts and
//! a no-quorum peer (pilot milestone 2, deliverable E).
//!
//! **This is NOT a conflicting-spend run, and the reason is exact.** The
//! conflicting-spend scenario (two recipients each holding a locally
//! acceptable claim of conflicting spends of one output) cannot be driven
//! over today's processes:
//!
//! 1. The shielded V3 path: the devnet producer builds only transparent
//!    `mini-settlement` claim bodies; the follower binary installs no shielded
//!    claim verifier, so it refuses any shielded body (fail closed); no
//!    standalone claim-verify binary exists in this tree; and `mini-v3-wallet`
//!    runs on a simulated local ledger not connected to any follower.
//! 2. The transparent path: the devnet genesis funds nobody, so every claim
//!    is canonically rejected for insufficient funds and none ever finalizes
//!    (the existing `follower_processes.rs` asserts exactly that), and the
//!    archive-backed follower can only start from that default genesis, so a
//!    funded genesis cannot be supplied to producer and follower alike
//!    without changing the follower's trust model (see
//!    `docs/design/validator-admission-and-checkpoint-trust.md`).
//!
//! The in-process conflicting-spend suite therefore stays authoritative:
//! `mini-shielded-verify/tests/canonical_chain_v3.rs::offline_conflict`.
//!
//! What IS driven here, with real `mini-chain-devnet` and `mini-chain-node`
//! processes over loopback TCP: followers reach the identical verified head
//! and state commitment through different serving peers and in a different
//! delivery order (a short peer first, then a longer one); a follower process
//! killed mid-watch leaves a head a fresh process re-verifies and then
//! converges to the same state; and a peer certified by no pinned quorum
//! leaves every follower at height 0 (nothing finalizes).

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use tempfile::TempDir;

const NODE: &str = env!("CARGO_BIN_EXE_mini-chain-node");
const DEVNET: &str = env!("CARGO_BIN_EXE_mini-chain-devnet");
fn produce(dir: &Path, name: &str, heights: u64, extra: &[&str]) -> (String, String) {
    let state = dir.join(format!("{name}-state"));
    let trust = dir.join(format!("{name}-trust"));
    let out = Command::new(DEVNET)
        .args(["produce", "--state"])
        .arg(&state)
        .arg("--trust-out")
        .arg(&trust)
        .args(["--heights", &heights.to_string()])
        .args(extra)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "devnet failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (state.display().to_string(), trust.display().to_string())
}

struct Server {
    child: Child,
    addr: String,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(state: &str, connections: u64) -> Server {
    let mut child = Command::new(NODE)
        .args([
            "serve",
            "--state",
            state,
            "--listen",
            "127.0.0.1:0",
            "--connections",
        ])
        .arg(connections.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line
        .trim()
        .strip_prefix("listening=")
        .expect("listen line")
        .to_string();
    Server { child, addr }
}

fn follow(state: &Path, trust: &str, peer: &str) -> Output {
    Command::new(NODE)
        .args(["follow", "--state"])
        .arg(state)
        .args(["--trust", trust, "--peer", peer])
        .output()
        .unwrap()
}

fn status(state: &Path, trust: &str) -> Output {
    Command::new(NODE)
        .args(["status", "--state"])
        .arg(state)
        .args(["--trust", trust])
        .output()
        .unwrap()
}

fn field(out: &Output, key: &str) -> String {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_string))
        .unwrap_or_else(|| panic!("no {key} in {}", String::from_utf8_lossy(&out.stdout)))
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn followers_through_different_peers_and_restarts_reach_the_identical_verified_state() {
    let tmp = TempDir::new().unwrap();
    let (full, trust) = produce(tmp.path(), "chain", 3, &[]);
    // Two independent serving processes over copies of the same verified
    // chain: the "different peers".
    let copy = tmp.path().join("peer-two-state");
    copy_dir(Path::new(&full), &copy);
    let peer_one = serve(&full, 6);
    let peer_two = serve(copy.to_str().unwrap(), 6);

    let f1 = tmp.path().join("f1");
    assert!(follow(&f1, &trust, &peer_one.addr).status.success());
    let s1 = status(&f1, &trust);
    assert_eq!(field(&s1, "head_height"), "3");

    // Follower 2: a shorter chain from the same keys first (a prefix of the
    // history), then restart against the full peer: a different delivery
    // order, a process restart, the same final state.
    let (short, _t) = produce(tmp.path(), "short", 1, &[]);
    let short_peer = serve(&short, 6);
    let f2 = tmp.path().join("f2");
    let out = follow(&f2, &trust, &short_peer.addr);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(field(&status(&f2, &trust), "head_height"), "1");
    assert!(follow(&f2, &trust, &peer_two.addr).status.success());
    let s2 = status(&f2, &trust);
    assert_eq!(field(&s2, "head_height"), "3");
    assert_eq!(
        field(&s1, "state_commitment"),
        field(&s2, "state_commitment")
    );

    // A follower process killed mid-watch leaves a verified head that a fresh
    // process re-verifies, and it converges to the same state.
    let f3 = tmp.path().join("f3");
    let mut watcher = Command::new(NODE)
        .args(["follow", "--state"])
        .arg(&f3)
        .args(["--trust", &trust, "--peer", &peer_one.addr])
        .args(["--interval-secs", "1", "--iterations", "100"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(watcher.stdout.take().unwrap());
    while !line.starts_with("sync=ok") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "watcher ended early");
    }
    watcher.kill().unwrap();
    let _ = watcher.wait();
    let revived = status(&f3, &trust);
    assert_eq!(
        field(&revived, "state_commitment"),
        field(&s1, "state_commitment")
    );
}

#[test]
fn without_a_pinned_quorum_nothing_finalizes_and_every_follower_stays_at_genesis() {
    let tmp = TempDir::new().unwrap();
    let (_honest, trust) = produce(tmp.path(), "honest", 3, &[]);
    // A peer whose certificates come from a different key family: no pinned
    // quorum certifies it, so for these followers nothing ever finalizes.
    let (forged, _t) = produce(tmp.path(), "forged", 3, &["--seed-base", "100"]);
    let peer = serve(&forged, 4);
    for name in ["a", "b"] {
        let f = tmp.path().join(name);
        let out = follow(&f, &trust, &peer.addr);
        assert!(
            !out.status.success(),
            "an uncertified chain must be refused"
        );
        assert_eq!(field(&status(&f, &trust), "head_height"), "0");
    }
}
