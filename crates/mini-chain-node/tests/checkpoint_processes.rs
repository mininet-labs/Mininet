//! Signed checkpoints and the weak-subjectivity window through the REAL
//! `mini-chain-node` and `mini-chain-devnet` binaries (D-0779). Each test
//! builds a verified follower, pins a checkpoint in the trust directory's
//! optional `checkpoints.txt`, and reads `status`.
//!
//! Honest limits: devnet seeds are public, so these prove the verification and
//! the window logic, not that any deployed validator set is genuine. A
//! checkpoint anchors a node; it never moves its head.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;

use tempfile::TempDir;

mod common;
use common::{verify_bin, write_fixture};

const NODE: &str = env!("CARGO_BIN_EXE_mini-chain-node");
const DEVNET: &str = env!("CARGO_BIN_EXE_mini-chain-devnet");

fn fx() -> &'static Path {
    static FIXTURE: OnceLock<&'static TempDir> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let dir = Box::leak(Box::new(TempDir::new().unwrap()));
            write_fixture(dir.path());
            dir
        })
        .path()
}

fn verifier_args(command: &mut Command) -> &mut Command {
    command
        .arg("--claim-evidence")
        .arg(fx().join("evidence"))
        .arg("--claim-verify-bin")
        .arg(verify_bin())
}

fn produce(dir: &Path, heights: u64) -> (String, String) {
    let state = dir.join("prod-state");
    let trust = dir.join("trust");
    let out = Command::new(DEVNET)
        .args(["produce", "--state"])
        .arg(&state)
        .arg("--trust-out")
        .arg(&trust)
        .args(["--heights", &heights.to_string()])
        .arg("--fixture")
        .arg(fx())
        .arg("--claim-verify-bin")
        .arg(verify_bin())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (state.display().to_string(), trust.display().to_string())
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve(state: &str) -> (Server, String) {
    let mut child = Command::new(NODE)
        .args([
            "serve",
            "--state",
            state,
            "--listen",
            "127.0.0.1:0",
            "--connections",
            "8",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line.trim().strip_prefix("listening=").unwrap().to_string();
    (Server(child), addr)
}

fn node(sub: &str, state: &Path, trust: &str, extra: &[&str]) -> Output {
    let mut c = Command::new(NODE);
    c.arg(sub)
        .arg("--state")
        .arg(state)
        .args(["--trust", trust])
        .args(extra);
    verifier_args(&mut c).output().unwrap()
}

fn field(out: &Output, key: &str) -> String {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_string))
        .unwrap_or_else(|| panic!("no {key} in {}", String::from_utf8_lossy(&out.stdout)))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct World {
    _tmp: TempDir,
    follower: std::path::PathBuf,
    trust: String,
    network: String,
    commitment: String,
}

/// A follower verified to height 3 under an honest 4-validator devnet.
fn world() -> World {
    let tmp = TempDir::new().unwrap();
    let (prod, trust) = produce(tmp.path(), 3);
    let follower = tmp.path().join("follower");
    {
        let (_s, addr) = serve(&prod);
        let out = node("follow", &follower, &trust, &["--peer", &addr]);
        assert!(out.status.success(), "{}", stderr(&out));
    }
    let status = node("status", &follower, &trust, &[]);
    assert_eq!(field(&status, "checkpoint"), "none");
    World {
        network: field(&status, "network_id"),
        commitment: field(&status, "state_commitment"),
        follower,
        trust,
        _tmp: tmp,
    }
}

fn make_checkpoint(
    w: &World,
    height: u64,
    commitment: &str,
    issued: u64,
    extra: &[&str],
) -> String {
    let out = Command::new(DEVNET)
        .arg("checkpoint")
        .args(["--height", &height.to_string()])
        .args(["--commitment", commitment])
        .args(["--network", &w.network])
        .args(["--issued-at-ms", &issued.to_string()])
        .args(extra)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn pin(w: &World, lines: &[String]) {
    fs::write(
        Path::new(&w.trust).join("checkpoints.txt"),
        lines.join("\n") + "\n",
    )
    .unwrap();
}

fn refused(w: &World, extra: &[&str], needle: &str) {
    let out = node("status", &w.follower, &w.trust, extra);
    assert!(
        !out.status.success(),
        "must be refused: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err = stderr(&out);
    assert!(err.contains("checkpoint-refused"), "{err}");
    assert!(err.contains(needle), "wanted {needle:?} in {err}");
}

#[test]
fn a_node_with_no_checkpoint_behaves_as_before() {
    let w = world();
    let out = node("status", &w.follower, &w.trust, &[]);
    assert!(out.status.success());
    assert_eq!(field(&out, "checkpoint"), "none");
    assert_eq!(field(&out, "head_height"), "3");
}

#[test]
fn a_quorum_signed_fresh_checkpoint_is_accepted_and_does_not_move_the_head() {
    let w = world();
    pin(&w, &[make_checkpoint(&w, 3, &w.commitment, now_ms(), &[])]);
    let out = node("status", &w.follower, &w.trust, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(field(&out, "checkpoint"), "accepted");
    assert_eq!(field(&out, "checkpoint_height"), "3");
    assert_eq!(field(&out, "checkpoint_relation"), "matches");
    assert_eq!(field(&out, "checkpoint_signers"), "4");
    assert_eq!(field(&out, "head_height"), "3");
    assert_eq!(field(&out, "state_commitment"), w.commitment);

    // A checkpoint ahead of the head (within the window) is accepted as ahead
    // and still installs nothing.
    pin(
        &w,
        &[make_checkpoint(&w, 5, &"ab".repeat(32), now_ms(), &[])],
    );
    let out = node("status", &w.follower, &w.trust, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(field(&out, "checkpoint_relation"), "ahead:2");
    assert_eq!(field(&out, "head_height"), "3");
}

#[test]
fn forged_sub_threshold_wrong_set_and_wrong_network_checkpoints_are_refused() {
    let w = world();
    // Signed by a key family the trust directory does not pin: a different set.
    pin(
        &w,
        &[make_checkpoint(
            &w,
            3,
            &w.commitment,
            now_ms(),
            &["--seed-base", "100"],
        )],
    );
    refused(&w, &[], "different validator set");
    // Right set, but only 2 of 4 signed (the QC threshold is 3).
    pin(
        &w,
        &[make_checkpoint(
            &w,
            3,
            &w.commitment,
            now_ms(),
            &["--signers", "2"],
        )],
    );
    refused(&w, &[], "quorum not met");
    // Altered after signing: flip a byte of the state commitment in the hex.
    let good = make_checkpoint(&w, 3, &w.commitment, now_ms(), &[]);
    let mut bytes = mini_chain_node::unhex(&good).unwrap();
    let at = 24 + 32 + 8 + 4; // inside the state commitment field
    bytes[at] ^= 1;
    pin(&w, &[mini_chain_node::hex(&bytes)]);
    refused(&w, &[], "quorum not met");
    // Another network's checkpoint.
    let other = Command::new(DEVNET)
        .arg("checkpoint")
        .args(["--height", "3", "--commitment", &w.commitment])
        .args(["--network", &"cd".repeat(32)])
        .args(["--issued-at-ms", &now_ms().to_string()])
        .output()
        .unwrap();
    pin(
        &w,
        &[String::from_utf8_lossy(&other.stdout).trim().to_string()],
    );
    refused(&w, &[], "different network");
    // Malformed line: a trust-directory error, not a silent skip.
    pin(&w, &["not hex".to_string()]);
    let out = node("status", &w.follower, &w.trust, &[]);
    assert!(!out.status.success());
}

#[test]
fn a_stale_future_dated_and_conflicting_checkpoint_is_refused() {
    let w = world();
    let now = now_ms();
    // Older than the age window (default 30 days).
    pin(
        &w,
        &[make_checkpoint(
            &w,
            3,
            &w.commitment,
            now - 40 * 24 * 3600 * 1000,
            &[],
        )],
    );
    refused(&w, &[], "old (window");
    // Fresh by default, stale under a tight configured window.
    pin(
        &w,
        &[make_checkpoint(&w, 3, &w.commitment, now - 120_000, &[])],
    );
    refused(&w, &["--ws-age-secs", "60"], "old (window 60000)");
    // Dated in the future.
    pin(
        &w,
        &[make_checkpoint(&w, 3, &w.commitment, now + 3_600_000, &[])],
    );
    refused(&w, &[], "ahead of the local clock");
    // Same height as the head, different commitment: contradicts local state.
    pin(&w, &[make_checkpoint(&w, 3, &"ee".repeat(32), now, &[])]);
    refused(&w, &[], "contradicts the local state");
    // The node is further behind the checkpoint than the window.
    pin(&w, &[make_checkpoint(&w, 50, &"ee".repeat(32), now, &[])]);
    refused(
        &w,
        &["--ws-height-window", "10"],
        "fresh out-of-band anchor",
    );
}

#[test]
fn replaying_an_old_valid_checkpoint_after_a_newer_one_is_refused() {
    let w = world();
    let now = now_ms();
    let newer = make_checkpoint(&w, 3, &w.commitment, now, &[]);
    let older = make_checkpoint(&w, 1, &"11".repeat(32), now, &[]);
    pin(&w, &[newer]);
    assert!(node("status", &w.follower, &w.trust, &[]).status.success());
    // The older one is valid, fresh and inside a wide window, but below what
    // this node has already accepted.
    pin(&w, std::slice::from_ref(&older));
    refused(
        &w,
        &["--ws-height-window", "1000"],
        "below the already accepted",
    );
    // With no record of an earlier acceptance, the same checkpoint is still
    // refused as behind the head by more than a narrow window.
    fs::remove_file(w.follower.join("checkpoint.record")).unwrap();
    refused(&w, &["--ws-height-window", "1"], "behind the local head");
}
