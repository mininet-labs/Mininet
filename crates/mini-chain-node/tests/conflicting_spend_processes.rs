//! The conflicting-spend scenario over REAL processes (pilot milestone 2,
//! deliverable E), on the shielded-only R3 stack.
//!
//! The fixture (`mini-claim-verify fixture`) writes real V3 claims: `A` and `C`
//! spend the **same** genesis output to different recipients (a double spend),
//! `B` spends another. Real `mini-chain-devnet` validators finalize a plan in
//! which block 1 spends `A`; `C` is the conflicting claim that, in the story,
//! another disconnected recipient holds as locally acceptable. Real
//! `mini-chain-node` follower processes, each verifying every spend through a
//! separate real `mini-claim-verify` process, then answer the question a wallet
//! asks (`status --key-image HEX`, the `FinalityView` answer).
//!
//! Driven here: two followers fed through different serving peers; a follower
//! killed and restarted mid-watch; evidence delivered to a follower in
//! different orders (including the loser's claim only, which cannot finalize
//! anything); a peer certified by no pinned quorum; a missing verifier. Every
//! follower that finalizes gives the identical answer, and that answer names
//! `A`, never `C`.
//!
//! Honest limits. Both conflicting claims are never *proposed* in competing
//! blocks: with an honest quorum only one body can finalize, and a body that
//! conflicts with finalized state is refused wholesale (that rule is tested
//! in `process_verifier.rs` and in-process in
//! `mini-shielded-verify/tests/canonical_chain_v3.rs::offline_conflict`).
//! Consequently the "two disconnected recipients with pending claims" half of
//! the story (the wallet-journal states `Pending` and `RejectedFinal`) stays
//! **in-process only**: `mini-v3-wallet` runs on a simulated local ledger that
//! is not connected to any follower, so no process-level wallet reads these
//! followers. A hung verifier is covered by the library and binary tests in
//! `process_verifier.rs` (30 s default timeout) and is not re-run here.
//! Loopback, one machine, public deterministic devnet seeds, not a deployed
//! network.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;

use mini_chain_node::hex;
use mini_execution::process_wire::{decode_plan_text, PlanStep};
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

fn plan(file: &str) -> Vec<PlanStep> {
    decode_plan_text(&fs::read_to_string(fx().join(file)).unwrap()).unwrap()
}

/// (claim id, key images) of a spend step.
fn spend(step: &PlanStep) -> ([u8; 32], Vec<Vec<u8>>) {
    let PlanStep::Spend { digest, key_images } = step else {
        panic!("a spend step");
    };
    (*digest, key_images.clone())
}

fn evidence_name(id: &[u8; 32]) -> String {
    format!("{}.claim", hex(id))
}

/// A fresh evidence directory holding only the named claims.
fn evidence_with(dir: &Path, name: &str, ids: &[[u8; 32]]) -> PathBuf {
    let out = dir.join(name);
    fs::create_dir_all(&out).unwrap();
    for id in ids {
        add_evidence(&out, id);
    }
    out
}

fn add_evidence(dir: &Path, id: &[u8; 32]) {
    let file = evidence_name(id);
    fs::copy(fx().join("evidence").join(&file), dir.join(&file)).unwrap();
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

fn follow_with(state: &Path, trust: &str, peer: &str, evidence: &Path, bin: &Path) -> Output {
    Command::new(NODE)
        .args(["follow", "--state"])
        .arg(state)
        .args(["--trust", trust, "--peer", peer])
        .arg("--claim-evidence")
        .arg(evidence)
        .arg("--claim-verify-bin")
        .arg(bin)
        .output()
        .unwrap()
}

fn follow(state: &Path, trust: &str, peer: &str, evidence: &Path) -> Output {
    follow_with(state, trust, peer, evidence, verify_bin())
}

fn status(state: &Path, trust: &str, evidence: &Path, key_image: &[u8]) -> Output {
    Command::new(NODE)
        .args(["status", "--state"])
        .arg(state)
        .args(["--trust", trust])
        .arg("--claim-evidence")
        .arg(evidence)
        .arg("--claim-verify-bin")
        .arg(verify_bin())
        .args(["--key-image", &hex(key_image)])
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
fn one_conflicting_spend_finalizes_and_every_follower_gives_the_identical_answer() {
    let tmp = TempDir::new().unwrap();
    let (a, a_images) = spend(&plan("plan.txt")[0]);
    let (c, c_images) = spend(&plan("double-spend.txt")[0]);
    let (b, _) = spend(&plan("plan.txt")[2]);
    assert_ne!(a, c);
    assert_eq!(a_images, c_images, "A and C spend the same output");
    let image = &a_images[0];

    let (state, trust) = produce(tmp.path(), "chain", 3, &[]);
    let copy = tmp.path().join("peer-two-state");
    copy_dir(Path::new(&state), &copy);
    let peer_one = serve(&state, 8);
    let peer_two = serve(copy.to_str().unwrap(), 8);
    // Both recipients' claims are known evidence everywhere (C is the loser).
    let all = evidence_with(tmp.path(), "all", &[a, b, c]);

    let f1 = tmp.path().join("f1");
    let out = follow(&f1, &trust, &peer_one.addr, &all);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s1 = status(&f1, &trust, &all, image);
    assert_eq!(
        field(&s1, "claim_digest"),
        hex(&a),
        "the first spend owns the image"
    );
    assert_ne!(
        field(&s1, "claim_digest"),
        hex(&c),
        "the conflicting spend never finalizes"
    );
    assert_eq!(field(&s1, "head_height"), "3");

    let f2 = tmp.path().join("f2");
    assert!(follow(&f2, &trust, &peer_two.addr, &all).status.success());
    let s2 = status(&f2, &trust, &all, image);
    assert_eq!(field(&s2, "claim_digest"), field(&s1, "claim_digest"));
    assert_eq!(
        field(&s2, "state_commitment"),
        field(&s1, "state_commitment")
    );
    assert_eq!(field(&s2, "nullifiers"), field(&s1, "nullifiers"));
    assert_eq!(
        field(&s2, "shielded_pool_micro"),
        field(&s1, "shielded_pool_micro")
    );

    // A follower process killed mid-watch leaves a verified head that a fresh
    // process re-verifies, with the same answer.
    let f3 = tmp.path().join("f3");
    let mut watcher = Command::new(NODE)
        .args(["follow", "--state"])
        .arg(&f3)
        .args(["--trust", &trust, "--peer", &peer_one.addr])
        .arg("--claim-evidence")
        .arg(&all)
        .arg("--claim-verify-bin")
        .arg(verify_bin())
        .args(["--interval-secs", "1", "--iterations", "100"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut lines = BufReader::new(watcher.stdout.take().unwrap());
    while !line.starts_with("sync=ok") {
        line.clear();
        assert!(
            lines.read_line(&mut line).unwrap() > 0,
            "watcher ended early"
        );
    }
    watcher.kill().unwrap();
    let _ = watcher.wait();
    let revived = status(&f3, &trust, &all, image);
    assert_eq!(field(&revived, "claim_digest"), hex(&a));
    assert_eq!(
        field(&revived, "state_commitment"),
        field(&s1, "state_commitment")
    );
}

#[test]
fn evidence_delivered_in_different_orders_never_changes_the_outcome() {
    let tmp = TempDir::new().unwrap();
    let (a, a_images) = spend(&plan("plan.txt")[0]);
    let (c, _) = spend(&plan("double-spend.txt")[0]);
    let (b, _) = spend(&plan("plan.txt")[2]);
    let image = &a_images[0];
    let (state, trust) = produce(tmp.path(), "chain", 3, &[]);
    let peer = serve(&state, 20);

    // Order 1: the loser's claim arrives first. It is irrelevant to the chain:
    // the follower cannot verify block 1 without A, so nothing finalizes and
    // the answer is "pending" (none), never C and never rejected.
    let ev1 = evidence_with(tmp.path(), "order1", &[c]);
    let f1 = tmp.path().join("f1");
    assert!(!follow(&f1, &trust, &peer.addr, &ev1).status.success());
    let pending = status(&f1, &trust, &ev1, image);
    assert_eq!(field(&pending, "head_height"), "0");
    assert_eq!(field(&pending, "claim_digest"), "none");
    // Then A, then B, arrive: same follower, same state, now final.
    add_evidence(&ev1, &a);
    let partial = follow(&f1, &trust, &peer.addr, &ev1);
    let after_a = status(&f1, &trust, &ev1, image);
    // With only A (and C), block 3 (spending B) cannot verify yet: whatever
    // the follower holds, it is never C and never beyond what it verified.
    assert_ne!(field(&after_a, "claim_digest"), hex(&c));
    let _ = partial;
    add_evidence(&ev1, &b);
    assert!(follow(&f1, &trust, &peer.addr, &ev1).status.success());
    let done1 = status(&f1, &trust, &ev1, image);
    assert_eq!(field(&done1, "claim_digest"), hex(&a));
    assert_eq!(field(&done1, "head_height"), "3");

    // Order 2: everything at once, loser last.
    let ev2 = evidence_with(tmp.path(), "order2", &[a, b]);
    let f2 = tmp.path().join("f2");
    assert!(follow(&f2, &trust, &peer.addr, &ev2).status.success());
    add_evidence(&ev2, &c);
    let done2 = status(&f2, &trust, &ev2, image);
    assert_eq!(field(&done2, "claim_digest"), hex(&a));
    assert_eq!(
        field(&done1, "state_commitment"),
        field(&done2, "state_commitment")
    );
}

#[test]
fn without_a_pinned_quorum_both_conflicting_claims_stay_pending() {
    let tmp = TempDir::new().unwrap();
    let (a, a_images) = spend(&plan("plan.txt")[0]);
    let (c, _) = spend(&plan("double-spend.txt")[0]);
    let (b, _) = spend(&plan("plan.txt")[2]);
    let all = evidence_with(tmp.path(), "all", &[a, b, c]);
    let (_honest, trust) = produce(tmp.path(), "honest", 3, &[]);
    // Certificates from a different key family: no pinned quorum certifies the
    // chain, so for these followers neither claim ever finalizes.
    let (forged, _t) = produce(tmp.path(), "forged", 3, &["--seed-base", "100"]);
    let peer = serve(&forged, 8);
    for name in ["a", "b"] {
        let f = tmp.path().join(name);
        assert!(!follow(&f, &trust, &peer.addr, &all).status.success());
        let st = status(&f, &trust, &all, &a_images[0]);
        assert_eq!(field(&st, "head_height"), "0");
        assert_eq!(field(&st, "claim_digest"), "none");
    }
}

#[test]
fn a_missing_verifier_never_lets_a_follower_advance() {
    let tmp = TempDir::new().unwrap();
    let (a, a_images) = spend(&plan("plan.txt")[0]);
    let (state, trust) = produce(tmp.path(), "chain", 3, &[]);
    let peer = serve(&state, 8);
    let ev = evidence_with(tmp.path(), "ev", &[a]);
    let f = tmp.path().join("f");
    let out = follow_with(
        &f,
        &trust,
        &peer.addr,
        &ev,
        Path::new("/nonexistent/mini-claim-verify"),
    );
    assert!(!out.status.success(), "a missing verifier must fail closed");
    // The follower never advanced: a healthy start afterwards still sees genesis.
    let st = status(&f, &trust, &ev, &a_images[0]);
    assert_eq!(field(&st, "head_height"), "0");
}
