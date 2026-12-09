//! The process-boundary verifier, and a follower that depends on it (D-0710).
//!
//! Real `mini-claim-verify` child processes, real V3 claims and a real
//! 4-validator devnet over loopback TCP. Every negative case must leave the
//! follower where it was: refused, never accepted on a quorum certificate
//! alone.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use mini_chain_node::ProcessClaimVerifier;
use mini_execution::process_wire::{
    decode_genesis_text, decode_mint_allowances_text, decode_plan_text, PlanStep,
};
use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerState, ShieldedMint,
};
use tempfile::TempDir;

mod common;
use common::{verify_bin, write_fixture};

const NODE: &str = env!("CARGO_BIN_EXE_mini-chain-node");
const DEVNET: &str = env!("CARGO_BIN_EXE_mini-chain-devnet");
const NETWORK: [u8; 32] = mini_settlement::MININET_NETWORK_ID;

fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    write_fixture(dir.path());
    dir
}

fn plan(fx: &Path, file: &str) -> Vec<PlanStep> {
    decode_plan_text(&fs::read_to_string(fx.join(file)).unwrap()).unwrap()
}

fn verifier(evidence: &Path) -> ProcessClaimVerifier {
    ProcessClaimVerifier::new(verify_bin().to_path_buf(), evidence.to_path_buf())
}

/// Genesis state, verified allocation by allocation through the child process.
fn genesis_state(fx: &Path, v: &ProcessClaimVerifier) -> LedgerState {
    let text = fs::read_to_string(fx.join("genesis.txt")).unwrap();
    let allocations = decode_genesis_text(&text).unwrap();
    LedgerState::with_shielded_genesis(NETWORK, allocations, v)
        .unwrap()
        .with_mint_allocations(decode_mint_allowances_text(&text).unwrap())
        .unwrap()
}

/// The same genesis with the standing mint allowances left out.
fn genesis_state_without_allowances(fx: &Path, v: &ProcessClaimVerifier) -> LedgerState {
    let text = fs::read_to_string(fx.join("genesis.txt")).unwrap();
    let allocations = decode_genesis_text(&text).unwrap();
    LedgerState::with_shielded_genesis(NETWORK, allocations, v).unwrap()
}

fn apply(
    state: &LedgerState,
    step: &PlanStep,
    v: &ProcessClaimVerifier,
) -> Result<LedgerState, ExecutionError> {
    apply_block_with_verifier(state, &step.body(), Some(v))
}

#[test]
fn real_spends_and_a_mint_apply_through_the_process_verifier() {
    let fx = fixture();
    let v = verifier(&fx.path().join("evidence"));
    let steps = plan(fx.path(), "plan.txt");
    let genesis = genesis_state(fx.path(), &v);
    let pool_at_genesis = genesis.shielded_pool().as_micro();

    let after_a = apply(&genesis, &steps[0], &v).unwrap();
    assert_eq!(after_a.nullifier_count(), 1);
    let fee = after_a.unallocated_circulating().as_micro();
    assert!(fee > 0, "the V3 fee is paid into the unallocated bucket");

    // The mint places exactly that issuance back into the pool, no more.
    let after_mint = apply(&after_a, &steps[1], &v).unwrap();
    assert_eq!(after_mint.unallocated_circulating().as_micro(), 0);
    assert_eq!(after_mint.shielded_pool().as_micro(), pool_at_genesis);
    after_mint.verify_supply_conservation().unwrap();

    let after_b = apply(&after_mint, &steps[2], &v).unwrap();
    assert_eq!(after_b.nullifier_count(), 2);
    after_b.verify_supply_conservation().unwrap();
    // A replica given the same blocks reaches the same state.
    let replica = apply(
        &apply(
            &apply(&genesis_state(fx.path(), &v), &steps[0], &v).unwrap(),
            &steps[1],
            &v,
        )
        .unwrap(),
        &steps[2],
        &v,
    )
    .unwrap();
    assert_eq!(replica.commitment(), after_b.commitment());
}

#[test]
fn a_double_spent_key_image_finalizes_once_and_the_loser_takes_nothing() {
    let fx = fixture();
    let v = verifier(&fx.path().join("evidence"));
    let steps = plan(fx.path(), "plan.txt");
    let double = &plan(fx.path(), "double-spend.txt")[0];
    let after_a = apply(&genesis_state(fx.path(), &v), &steps[0], &v).unwrap();
    let after_c = apply(&after_a, double, &v).unwrap();

    let PlanStep::Spend {
        digest: a,
        key_images,
    } = &steps[0]
    else {
        unreachable!()
    };
    let PlanStep::Spend { digest: c, .. } = double else {
        unreachable!()
    };
    assert_ne!(a, c);
    assert_eq!(after_c.finalized_nullifier(&key_images[0]), Some(*a));
    assert_eq!(
        after_c.shielded_outputs().len(),
        after_a.shielded_outputs().len(),
        "the loser's outputs never enter canonical membership"
    );
    assert_eq!(after_c.commitment(), after_a.commitment());
}

#[test]
fn a_claim_without_its_evidence_or_with_tampered_evidence_is_refused() {
    let fx = fixture();
    let v = verifier(&fx.path().join("evidence"));
    let steps = plan(fx.path(), "plan.txt");
    let genesis = genesis_state(fx.path(), &v);
    let PlanStep::Spend { digest, .. } = &steps[0] else {
        unreachable!()
    };
    let file = fx
        .path()
        .join("evidence")
        .join(mini_chain_node::hex(digest) + ".claim");
    let good = fs::read(&file).unwrap();

    fs::remove_file(&file).unwrap();
    assert_eq!(
        apply(&genesis, &steps[0], &v).unwrap_err(),
        ExecutionError::InvalidShieldedClaim,
        "missing evidence"
    );
    let mut bad = good.clone();
    bad[good.len() / 2] ^= 1;
    fs::write(&file, bad).unwrap();
    assert_eq!(
        apply(&genesis, &steps[0], &v).unwrap_err(),
        ExecutionError::InvalidShieldedClaim,
        "tampered evidence"
    );
    fs::write(&file, good).unwrap();
    apply(&genesis, &steps[0], &v).unwrap();
}

#[test]
fn a_mint_above_unallocated_issuance_or_with_non_zero_blinding_is_refused() {
    let fx = fixture();
    let v = verifier(&fx.path().join("evidence"));
    let steps = plan(fx.path(), "plan.txt");
    let after_a = apply(&genesis_state(fx.path(), &v), &steps[0], &v).unwrap();

    // A valid public-amount commitment, but one micro-MINI more than was issued.
    let over = &plan(fx.path(), "over-mint.txt")[0];
    assert_eq!(
        apply(&after_a, over, &v).unwrap_err(),
        ExecutionError::MintExceedsUnallocated
    );
    // The right amount, committed with a non-zero blinding: refused by the
    // verifier before issuance is even compared.
    let blinded = &plan(fx.path(), "nonzero-blinding-mint.txt")[0];
    assert_eq!(
        apply(&after_a, blinded, &v).unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
    // A perfectly well-formed mint of exactly the fee that A paid, signed by a
    // key that is not a configured allocation: what a proposer minting the
    // unallocated bucket to itself would produce. Execution refuses it.
    let unauthorized = &plan(fx.path(), "unauthorized-mint.txt")[0];
    assert_eq!(
        apply(&after_a, unauthorized, &v).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
    // And a network that pinned no allowance accepts no mint at all, even the
    // properly signed one from the plan.
    let after_a_bare = apply(
        &genesis_state_without_allowances(fx.path(), &v),
        &steps[0],
        &v,
    )
    .unwrap();
    assert_eq!(
        apply(&after_a_bare, &steps[1], &v).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
    // A mint at genesis, before any issuance exists, is refused too.
    let PlanStep::Mint(ShieldedMint { .. }) = &steps[1] else {
        unreachable!()
    };
    assert_eq!(
        apply(&genesis_state(fx.path(), &v), &steps[1], &v).unwrap_err(),
        ExecutionError::MintExceedsUnallocated
    );
}

#[cfg(unix)]
#[test]
fn a_hung_silent_or_missing_verifier_binary_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let script = |name: &str, body: &str| -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let fx = fixture();
    let steps = plan(fx.path(), "plan.txt");
    let PlanStep::Spend { digest, key_images } = &steps[0] else {
        unreachable!()
    };
    let group = [mini_execution::NullifierRecord::new(
        key_images[0].clone(),
        *digest,
    )];
    let ask = |v: &ProcessClaimVerifier| v.verify_claim(&NETWORK, digest, &group);

    // Hangs: killed at the deadline, answered with a rejection.
    let slow = ProcessClaimVerifier::new(script("slow", "sleep 20"), dir.path().into())
        .with_timeout(Duration::from_millis(300));
    let started = Instant::now();
    assert!(ask(&slow).is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
    // Exits 0 but says nothing: not an acceptance of a claim.
    let silent = ProcessClaimVerifier::new(script("silent", "exit 0"), dir.path().into());
    assert!(ask(&silent).is_none());
    // Floods stdout past the cap: not an acceptance.
    let flood = ProcessClaimVerifier::new(script("flood", "yes"), dir.path().into())
        .with_timeout(Duration::from_secs(5));
    assert!(ask(&flood).is_none());
    // Exits non-zero.
    let no = ProcessClaimVerifier::new(script("no", "exit 1"), dir.path().into());
    assert!(ask(&no).is_none());
    // Does not exist.
    let missing = ProcessClaimVerifier::new(dir.path().join("nope"), dir.path().into());
    assert!(ask(&missing).is_none());
}

// --- a real follower over a real devnet --------------------------------------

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

fn produce(dir: &Path, fx: &Path, heights: u64) -> (String, String) {
    let state = dir.join("producer-state");
    let trust = dir.join("producer-trust");
    let out = Command::new(DEVNET)
        .args(["produce", "--state"])
        .arg(&state)
        .arg("--trust-out")
        .arg(&trust)
        .args(["--heights", &heights.to_string(), "--fixture"])
        .arg(fx)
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
    let addr = line.trim().strip_prefix("listening=").unwrap().to_string();
    Server { child, addr }
}

fn node(args: &[&str], evidence: Option<&Path>, bin: Option<&Path>) -> Output {
    let mut command = Command::new(NODE);
    command.args(args);
    if let Some(evidence) = evidence {
        command.arg("--claim-evidence").arg(evidence);
    }
    if let Some(bin) = bin {
        command.arg("--claim-verify-bin").arg(bin);
    }
    command.output().unwrap()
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

#[test]
fn a_follower_refuses_blocks_whose_evidence_it_does_not_hold_and_never_advances() {
    let tmp = TempDir::new().unwrap();
    let fx = fixture();
    let (prod, trust) = produce(tmp.path(), fx.path(), 3);
    let evidence = fx.path().join("evidence");
    let follower_state = tmp.path().join("follower");
    let follow = |evidence: &Path, state: &Path, server: &Server| {
        node(
            &[
                "follow",
                "--state",
                &state.display().to_string(),
                "--trust",
                &trust,
                "--peer",
                &server.addr,
            ],
            Some(evidence),
            Some(verify_bin()),
        )
    };

    // Evidence for block 1's claim is absent from the follower's directory.
    let partial = tmp.path().join("partial-evidence");
    fs::create_dir_all(&partial).unwrap();
    let PlanStep::Spend { digest: a, .. } = &plan(fx.path(), "plan.txt")[0] else {
        unreachable!()
    };
    for entry in fs::read_dir(&evidence).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy() != format!("{}.claim", mini_chain_node::hex(a)) {
            fs::copy(entry.path(), partial.join(entry.file_name())).unwrap();
        }
    }
    {
        let server = serve(&prod, 4);
        let out = follow(&partial, &follower_state, &server);
        assert!(!out.status.success(), "must refuse without evidence");
        assert!(
            stderr(&out).contains("rejected-peer-data"),
            "{}",
            stderr(&out)
        );
    }
    let status = node(
        &[
            "status",
            "--state",
            &follower_state.display().to_string(),
            "--trust",
            &trust,
        ],
        Some(&evidence),
        Some(verify_bin()),
    );
    assert_eq!(
        field(&status, "head_height"),
        "0",
        "a QC alone moves nothing"
    );

    // Tampered evidence is no better than none.
    let tampered = tmp.path().join("tampered-evidence");
    copy_dir(&evidence, &tampered);
    let file = tampered.join(format!("{}.claim", mini_chain_node::hex(a)));
    let mut bytes = fs::read(&file).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&file, bytes).unwrap();
    {
        let server = serve(&prod, 4);
        let out = follow(&tampered, &follower_state, &server);
        assert!(!out.status.success());
    }
    assert_eq!(
        field(
            &node(
                &[
                    "status",
                    "--state",
                    &follower_state.display().to_string(),
                    "--trust",
                    &trust
                ],
                Some(&evidence),
                Some(verify_bin()),
            ),
            "head_height"
        ),
        "0"
    );

    // With the right evidence the very same peer is followed to height 3.
    let server = serve(&prod, 4);
    let out = follow(&evidence, &follower_state, &server);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(field(&out, "verified_after"), "3");
}

#[test]
fn a_shielded_genesis_cannot_be_followed_without_a_verifier() {
    let tmp = TempDir::new().unwrap();
    let fx = fixture();
    let (_prod, trust) = produce(tmp.path(), fx.path(), 1);
    let state = tmp.path().join("f").display().to_string();

    // No --claim-evidence at all.
    let none = node(
        &["status", "--state", &state, "--trust", &trust],
        None,
        None,
    );
    assert!(!none.status.success());
    assert!(
        stderr(&none).contains("trust configuration"),
        "{}",
        stderr(&none)
    );
    // A verifier binary that does not exist cannot vouch for the genesis.
    let missing = node(
        &["status", "--state", &state, "--trust", &trust],
        Some(&fx.path().join("evidence")),
        Some(Path::new("/nonexistent/mini-claim-verify")),
    );
    assert!(!missing.status.success());
    assert!(
        stderr(&missing).contains("trust configuration"),
        "{}",
        stderr(&missing)
    );
    // A trust directory whose genesis was inflated is refused by the verifier.
    let forged = tmp.path().join("forged-trust");
    copy_dir(Path::new(&trust), &forged);
    let text = fs::read_to_string(forged.join("genesis.txt")).unwrap();
    let inflated: String = text
        .lines()
        .map(|l| {
            let mut parts: Vec<String> = l.split(' ').map(str::to_string).collect();
            parts[2] = (parts[2].parse::<u64>().unwrap() + 1).to_string();
            parts.join(" ") + "\n"
        })
        .collect();
    fs::write(forged.join("genesis.txt"), inflated).unwrap();
    let out = node(
        &[
            "status",
            "--state",
            &state,
            "--trust",
            &forged.display().to_string(),
        ],
        Some(&fx.path().join("evidence")),
        Some(verify_bin()),
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("shielded genesis"),
        "{}",
        stderr(&out)
    );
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
