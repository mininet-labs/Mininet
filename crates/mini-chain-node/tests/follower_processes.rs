//! Drives the REAL `mini-chain-node` and `mini-chain-devnet` binaries as separate
//! OS processes talking over loopback TCP: a producer-side process serves an
//! archive, a follower process verifies and persists it. Negative tests prove a
//! forged certificate, a fork under the same validator keys, a stale peer and a
//! rolled-back local archive never move or corrupt the follower's verified head.
//!
//! The devnet and the follower both verify every shielded spend and mint by
//! spawning the value-side `mini-claim-verify` binary (D-0710); the chain is
//! built from a real fixture: a shielded genesis, two real V3 spends and a
//! mint. No block is accepted on a quorum certificate alone.
//!
//! Honest limits: loopback on one machine, a 4-validator devnet with public
//! deterministic seeds, one peer at a time. This is evidence the follower's
//! verification path works through real processes and sockets, not that a
//! deployed network is safe.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use std::sync::OnceLock;

use mini_execution::process_wire::{decode_plan_text, PlanStep};
use tempfile::TempDir;

mod common;
use common::{verify_bin, write_fixture};

const NODE: &str = env!("CARGO_BIN_EXE_mini-chain-node");
const DEVNET: &str = env!("CARGO_BIN_EXE_mini-chain-devnet");

/// One fixture (genesis, real evidence, plans) shared read-only by every test
/// in this file; each test still gets its own chains and follower state.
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

fn plan() -> Vec<PlanStep> {
    decode_plan_text(&fs::read_to_string(fx().join("plan.txt")).unwrap()).unwrap()
}

fn produce(dir: &Path, name: &str, heights: u64, extra: &[&str]) -> (String, String) {
    let state = dir.join(format!("{name}-state"));
    let trust = dir.join(format!("{name}-trust"));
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
    let mut command = Command::new(NODE);
    command
        .args(["follow", "--state"])
        .arg(state)
        .args(["--trust", trust, "--peer", peer]);
    verifier_args(&mut command).output().unwrap()
}

fn status(state: &Path, trust: &str, extra: &[&str]) -> Output {
    let mut command = Command::new(NODE);
    command
        .args(["status", "--state"])
        .arg(state)
        .args(["--trust", trust])
        .args(extra);
    verifier_args(&mut command).output().unwrap()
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
fn follower_verifies_persists_and_survives_restart_across_processes() {
    let tmp = TempDir::new().unwrap();
    let (prod, trust) = produce(tmp.path(), "honest", 3, &[]);
    let server = serve(&prod, 3);

    let fstate = tmp.path().join("follower");
    let out = follow(&fstate, &trust, &server.addr);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(field(&out, "verified_before"), "0");
    assert_eq!(field(&out, "verified_after"), "3");
    assert_eq!(field(&out, "validator"), "false");
    let commitment = field(&out, "state_commitment");

    // A fresh process re-verifies the persisted head from disk (no peer).
    let again = status(&fstate, &trust, &[]);
    assert!(again.status.success(), "{}", stderr(&again));
    assert_eq!(field(&again, "head_height"), "3");
    assert_eq!(field(&again, "state_commitment"), commitment);

    // The locally verified ledger answers through FinalityView: the first
    // claim to take a key image, nothing about who paid whom. Block 1 of the
    // plan spends claim A; its key image resolves to A's digest.
    let PlanStep::Spend { digest, key_images } = &plan()[0] else {
        panic!("plan step 1 is a spend");
    };
    let view = status(
        &fstate,
        &trust,
        &["--key-image", &mini_chain_node::hex(&key_images[0])],
    );
    assert!(view.status.success(), "{}", stderr(&view));
    assert_eq!(field(&view, "claim_digest"), mini_chain_node::hex(digest));
    assert_eq!(field(&view, "nullifiers"), "2");
    // Genesis outputs, plus one output from each spend and the mint.
    let genesis_outputs = fs::read_to_string(fx().join("genesis.txt"))
        .unwrap()
        .lines()
        // The standing mint allowance (D-0772) is configuration, not a funded output.
        .filter(|line| !line.starts_with("mint-allowance "))
        .count();
    assert_eq!(
        field(&view, "shielded_outputs"),
        (genesis_outputs + 3).to_string()
    );
    // The public pool total is genesis plus the mint minus the fees the two
    // spends paid into the unallocated bucket; nothing here is a balance.
    let pool: u128 = field(&view, "shielded_pool_micro").parse().unwrap();
    let unallocated: u128 = field(&view, "unallocated_micro").parse().unwrap();
    assert_eq!(pool + unallocated, genesis_outputs as u128 * 10_000);
    let unknown = status(
        &fstate,
        &trust,
        &["--key-image", &mini_chain_node::hex(&[0x5a; 32])],
    );
    assert_eq!(field(&unknown, "claim_digest"), "none");
    let bad = status(&fstate, &trust, &["--key-image", "zz"]);
    assert!(!bad.status.success());

    // Idempotent re-follow of the same peer applies nothing new.
    let second = follow(&fstate, &trust, &server.addr);
    assert!(second.status.success(), "{}", stderr(&second));
    assert_eq!(field(&second, "verified_after"), "3");

    // A follower can itself serve what it verified, to a second follower.
    let relay = serve(&fstate.display().to_string(), 2);
    let f2 = tmp.path().join("follower2");
    let out2 = follow(&f2, &trust, &relay.addr);
    assert!(out2.status.success(), "{}", stderr(&out2));
    assert_eq!(field(&out2, "state_commitment"), commitment);
}

#[test]
fn forged_certificates_from_unpinned_validators_are_rejected_and_head_is_unchanged() {
    let tmp = TempDir::new().unwrap();
    let (honest, trust) = produce(tmp.path(), "honest", 2, &[]);
    // A different key family: certificates valid for ITS own set, forged for ours.
    let (rogue, _rogue_trust) = produce(tmp.path(), "rogue", 3, &["--seed-base", "100"]);

    let fstate = tmp.path().join("follower");
    {
        let s = serve(&honest, 2);
        let out = follow(&fstate, &trust, &s.addr);
        assert_eq!(field(&out, "verified_after"), "2");
    }
    let confirmed = status(&fstate, &trust, &[]);
    let before = field(&confirmed, "state_commitment");
    // After an honest sync the recorded catch-up outcome is confirmed.
    assert_eq!(field(&confirmed, "catch_up"), "confirmed");
    assert_eq!(field(&confirmed, "catch_up_height"), "2");

    let s = serve(&rogue, 1);
    let out = follow(&fstate, &trust, &s.addr);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("rejected-peer-data"),
        "{}",
        stderr(&out)
    );

    let after = status(&fstate, &trust, &[]);
    assert_eq!(field(&after, "head_height"), "2");
    assert_eq!(field(&after, "state_commitment"), before);
    // The failed attempt is surfaced, not hidden, and the head did not move.
    assert_eq!(field(&after, "catch_up"), "degraded");
    assert!(field(&after, "catch_up_reason").contains("rejected-peer-data"));

    // And a brand-new follower fed only the rogue chain stays at genesis.
    let fresh = tmp.path().join("fresh");
    let s2 = serve(&rogue, 1);
    let out = follow(&fresh, &trust, &s2.addr);
    assert!(!out.status.success());
    let fresh_status = status(&fresh, &trust, &[]);
    assert_eq!(field(&fresh_status, "head_height"), "0");
    assert_eq!(field(&fresh_status, "catch_up"), "degraded");

    // A follower that never synced says so.
    let never = tmp.path().join("never");
    assert_eq!(field(&status(&never, &trust, &[]), "catch_up"), "never");
}

#[test]
fn a_fork_signed_by_the_same_validators_cannot_replace_a_verified_head() {
    let tmp = TempDir::new().unwrap();
    let (honest, trust) = produce(tmp.path(), "honest", 2, &[]);
    // Same keys, different block contents, longer: both chains carry valid
    // certificates, i.e. the quorum equivocated. The follower must keep what
    // it already verified rather than jump forks.
    let (fork, _t) = produce(tmp.path(), "fork", 4, &["--body-salt", "7"]);

    let fstate = tmp.path().join("follower");
    {
        let s = serve(&honest, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "2"
        );
    }
    let before = field(&status(&fstate, &trust, &[]), "state_commitment");

    let s = serve(&fork, 1);
    let out = follow(&fstate, &trust, &s.addr);
    assert!(!out.status.success(), "fork must be refused");
    assert!(
        stderr(&out).contains("rejected-peer-data"),
        "{}",
        stderr(&out)
    );
    let after = status(&fstate, &trust, &[]);
    assert_eq!(field(&after, "head_height"), "2");
    assert_eq!(field(&after, "state_commitment"), before);
}

#[test]
fn a_stale_peer_never_rolls_the_head_back_and_a_rolled_back_archive_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let (short, trust) = produce(tmp.path(), "short", 1, &[]);
    let (long, _t) = produce(tmp.path(), "long", 3, &[]);

    // Stage 1: follow height 1, snapshot the whole state dir as the "old" copy.
    let fstate = tmp.path().join("follower");
    {
        let s = serve(&short, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "1"
        );
    }
    let old = tmp.path().join("follower-old");
    copy_dir(&fstate, &old);

    // Stage 2: advance to 3, then point at the stale (height 1) peer.
    {
        let s = serve(&long, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "3"
        );
    }
    let before = field(&status(&fstate, &trust, &[]), "state_commitment");
    {
        let s = serve(&short, 1);
        let out = follow(&fstate, &trust, &s.addr);
        // A behind peer is not an error to be believed or obeyed: the head
        // simply does not move backwards.
        let _ = out;
    }
    let after = status(&fstate, &trust, &[]);
    assert_eq!(field(&after, "head_height"), "3");
    assert_eq!(field(&after, "state_commitment"), before);

    // Stage 3: restore the OLD archive but keep the durable head record (3).
    fs::remove_dir_all(fstate.join("archive")).unwrap();
    copy_dir(&old.join("archive"), &fstate.join("archive"));
    let out = status(&fstate, &trust, &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("local-rollback"), "{}", stderr(&out));
    let out = follow(&fstate, &trust, "127.0.0.1:1");
    assert!(stderr(&out).contains("local-rollback"), "{}", stderr(&out));
}

#[test]
fn bad_trust_directories_are_refused() {
    let tmp = TempDir::new().unwrap();
    let (_p, trust) = produce(tmp.path(), "honest", 1, &[]);
    let fstate = tmp.path().join("follower");

    // Missing KEL for a listed validator.
    let broken = tmp.path().join("broken-trust");
    copy_dir(Path::new(&trust), &broken);
    for e in fs::read_dir(broken.join("kels")).unwrap() {
        fs::remove_file(e.unwrap().path()).unwrap();
    }
    let out = status(&fstate, &broken.display().to_string(), &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("trust configuration"),
        "{}",
        stderr(&out)
    );

    // Corrupted KEL bytes.
    let corrupt = tmp.path().join("corrupt-trust");
    copy_dir(Path::new(&trust), &corrupt);
    let victim = fs::read_dir(corrupt.join("kels"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&victim, b"not a kel").unwrap();
    let out = status(&fstate, &corrupt.display().to_string(), &[]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("trust configuration"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn watch_mode_survives_a_bad_peer_iteration_and_reports_failure_without_moving_head() {
    let tmp = TempDir::new().unwrap();
    let (honest, trust) = produce(tmp.path(), "honest", 2, &[]);
    let (rogue, _t) = produce(tmp.path(), "rogue", 3, &["--seed-base", "100"]);
    let fstate = tmp.path().join("follower");
    {
        let s = serve(&honest, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "2"
        );
    }
    let s = serve(&rogue, 2);
    let mut command = Command::new(NODE);
    command.args(["follow", "--state"]).arg(&fstate).args([
        "--trust",
        &trust,
        "--peer",
        &s.addr,
        "--interval-secs",
        "1",
        "--iterations",
        "2",
    ]);
    let out = verifier_args(&mut command).output().unwrap();
    assert!(
        out.status.success(),
        "watch mode reports and continues: {}",
        stderr(&out)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.matches("sync=failed").count(), 2, "{text}");
    assert_eq!(field(&status(&fstate, &trust, &[]), "head_height"), "2");
}

#[test]
fn a_snapshot_from_a_same_key_fork_cannot_replace_an_established_head() {
    let tmp = TempDir::new().unwrap();
    let (honest, trust) = produce(tmp.path(), "honest", 2, &[]);
    // Height 64 is the archive's snapshot interval: the peer answers with a
    // snapshot (a wholesale state jump), signed by the same pinned validators
    // but on a different history.
    let (fork, _t) = produce(tmp.path(), "fork64", 64, &["--body-salt", "7"]);

    let fstate = tmp.path().join("follower");
    {
        let s = serve(&honest, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "2"
        );
    }
    let before = field(&status(&fstate, &trust, &[]), "state_commitment");

    let s = serve(&fork, 1);
    let out = follow(&fstate, &trust, &s.addr);
    assert!(!out.status.success(), "snapshot jump must be refused");
    assert!(
        stderr(&out).contains("snapshot-jump-refused"),
        "{}",
        stderr(&out)
    );
    let after = status(&fstate, &trust, &[]);
    assert_eq!(field(&after, "head_height"), "2");
    assert_eq!(field(&after, "state_commitment"), before);
}

#[test]
fn an_archive_replaced_by_a_conflicting_one_at_the_same_height_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let (honest, trust) = produce(tmp.path(), "honest", 2, &[]);
    let (fork, _t) = produce(tmp.path(), "fork", 2, &["--body-salt", "7"]);

    let fstate = tmp.path().join("follower");
    {
        let s = serve(&honest, 2);
        assert_eq!(
            field(&follow(&fstate, &trust, &s.addr), "verified_after"),
            "2"
        );
    }
    // Same height, validly certified by the pinned keys, different history.
    fs::remove_dir_all(fstate.join("archive")).unwrap();
    copy_dir(&Path::new(&fork).join("archive"), &fstate.join("archive"));
    let out = status(&fstate, &trust, &[]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("local-conflict"), "{}", stderr(&out));
    // The failed start did not overwrite the recorded commitment.
    let out = follow(&fstate, &trust, "127.0.0.1:1");
    assert!(stderr(&out).contains("local-conflict"), "{}", stderr(&out));
}

#[test]
fn stalled_raw_tcp_clients_do_not_block_a_real_follower() {
    let tmp = TempDir::new().unwrap();
    let (prod, trust) = produce(tmp.path(), "honest", 2, &[]);
    // 3 stalled peers + a follower's 2 connections.
    let server = serve(&prod, 5);
    let stalled: Vec<std::net::TcpStream> = (0..3)
        .map(|_| std::net::TcpStream::connect(&server.addr).unwrap())
        .collect();
    let started = std::time::Instant::now();
    let fstate = tmp.path().join("follower");
    let out = follow(&fstate, &trust, &server.addr);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(field(&out, "verified_after"), "2");
    // Well under the 5 s per-operation timeout the stalled peers sit in.
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "follower waited behind stalled peers: {:?}",
        started.elapsed()
    );
    drop(stalled);
}

#[test]
fn devnet_rejects_seed_ranges_that_overflow_instead_of_panicking() {
    let tmp = TempDir::new().unwrap();
    for (validators, seed) in [("7", "200"), ("1", "1000")] {
        let out = Command::new(DEVNET)
            .args(["produce", "--state"])
            .arg(tmp.path().join("s"))
            .arg("--trust-out")
            .arg(tmp.path().join("t"))
            .args([
                "--heights",
                "1",
                "--validators",
                validators,
                "--seed-base",
                seed,
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(!err.contains("panicked"), "{err}");
    }
}
