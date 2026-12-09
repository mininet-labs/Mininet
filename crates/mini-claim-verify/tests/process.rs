//! Drives the REAL `mini-claim-verify` binary as a child process, the way a
//! chain node does: one request on stdin, one answer on stdout, an exit code.
//! Every negative case must be a rejection, never an acceptance.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mini_execution::process_wire::{
    decode_effects, decode_genesis_text, decode_plan_text, PlanStep, ProcessRequest,
};
use mini_execution::{NullifierRecord, ShieldedGenesisAllocation};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mini-claim-verify");
const NETWORK: [u8; 32] = mini_settlement::MININET_NETWORK_ID;

fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    let out = Command::new(BIN)
        .args(["fixture", "--out"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir
}

fn plan(dir: &Path, file: &str) -> Vec<PlanStep> {
    decode_plan_text(&std::fs::read_to_string(dir.join(file)).unwrap()).unwrap()
}

fn ask(evidence: &Path, bytes: &[u8]) -> (Option<i32>, Vec<u8>) {
    let mut child = Command::new(BIN)
        .args(["verify", "--evidence"])
        .arg(evidence)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let data = bytes.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let out = child.wait_with_output().unwrap();
    let _ = writer.join();
    (out.status.code(), out.stdout)
}

fn claim_request(step: &PlanStep, network: [u8; 32]) -> ProcessRequest {
    let PlanStep::Spend { digest, key_images } = step else {
        panic!("not a spend");
    };
    ProcessRequest::Claim {
        network_id: network,
        digest: *digest,
        group: key_images
            .iter()
            .map(|i| NullifierRecord::new(i.clone(), *digest))
            .collect(),
    }
}

fn mint_request(step: &PlanStep) -> ProcessRequest {
    let PlanStep::Mint(mint) = step else {
        panic!("not a mint");
    };
    ProcessRequest::Mint {
        network_id: NETWORK,
        commitment: ShieldedGenesisAllocation {
            output: mint.output.clone(),
            amount_micro: mint.amount_micro,
        },
    }
}

fn evidence_path(dir: &Path, step: &PlanStep) -> PathBuf {
    let PlanStep::Spend { digest, .. } = step else {
        panic!("not a spend");
    };
    dir.join("evidence")
        .join(mini_claim_verify::evidence_file_name(digest))
}

#[test]
fn a_real_claim_with_its_evidence_is_accepted_and_its_effects_decode() {
    let fx = fixture();
    let steps = plan(fx.path(), "plan.txt");
    let (code, out) = ask(
        &fx.path().join("evidence"),
        &claim_request(&steps[0], NETWORK).encode(),
    );
    assert_eq!(code, Some(0));
    let effects = decode_effects(&out).expect("effects decode");
    assert_eq!(effects.outputs.len(), 1);
    assert!(effects.fee_micro > 0, "the V3 fee is public and non-zero");
    assert!(!effects.ring_members.is_empty());
}

#[test]
fn missing_tampered_misnamed_and_oversized_evidence_is_never_trusted() {
    let fx = fixture();
    let steps = plan(fx.path(), "plan.txt");
    let evidence = fx.path().join("evidence");
    let request = claim_request(&steps[0], NETWORK).encode();
    let file = evidence_path(fx.path(), &steps[0]);
    let good = std::fs::read(&file).unwrap();

    // Missing.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(ask(&evidence, &request).0, Some(1), "missing evidence");

    // Tampered, one byte at a time across the file's start, middle and end.
    for position in [10, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[position] ^= 1;
        std::fs::write(&file, &bad).unwrap();
        assert_eq!(
            ask(&evidence, &request).0,
            Some(1),
            "tampered at {position}"
        );
    }

    // Another claim's bytes under this claim's name.
    let other = evidence_path(fx.path(), &steps[2]);
    std::fs::write(&file, std::fs::read(other).unwrap()).unwrap();
    assert_eq!(ask(&evidence, &request).0, Some(1), "misnamed evidence");

    // Oversized, and a directory where a file should be.
    std::fs::write(&file, vec![0u8; 2 * 1024 * 1024]).unwrap();
    assert_eq!(ask(&evidence, &request).0, Some(1), "oversized evidence");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert_eq!(ask(&evidence, &request).0, Some(1), "directory as evidence");

    // Restored, it verifies again: the rejections were about the evidence.
    std::fs::remove_dir(&file).unwrap();
    std::fs::write(&file, &good).unwrap();
    assert_eq!(ask(&evidence, &request).0, Some(0));
}

#[test]
fn a_claim_is_bound_to_its_network_and_to_exactly_its_own_key_images() {
    let fx = fixture();
    let steps = plan(fx.path(), "plan.txt");
    let evidence = fx.path().join("evidence");
    assert_eq!(
        ask(&evidence, &claim_request(&steps[0], [0x42; 32]).encode()).0,
        Some(1),
        "another network"
    );
    // Claim B's evidence cannot be presented for claim A's key image.
    let PlanStep::Spend { digest: a, .. } = &steps[0] else {
        unreachable!()
    };
    let PlanStep::Spend {
        key_images: b_images,
        ..
    } = &steps[2]
    else {
        unreachable!()
    };
    let stolen = ProcessRequest::Claim {
        network_id: NETWORK,
        digest: *a,
        group: vec![NullifierRecord::new(b_images[0].clone(), *a)],
    };
    assert_eq!(ask(&evidence, &stolen.encode()).0, Some(1));
}

#[test]
fn genesis_and_a_public_amount_mint_are_accepted_a_hostile_mint_is_not() {
    let fx = fixture();
    let evidence = fx.path().join("evidence");
    let genesis =
        decode_genesis_text(&std::fs::read_to_string(fx.path().join("genesis.txt")).unwrap())
            .unwrap();
    assert!(!genesis.is_empty());
    for allocation in &genesis {
        let request = ProcessRequest::Genesis {
            network_id: NETWORK,
            allocation: allocation.clone(),
        };
        assert_eq!(ask(&evidence, &request.encode()), (Some(0), Vec::new()));
    }
    let mut inflated = genesis[0].clone();
    inflated.amount_micro += 1;
    let request = ProcessRequest::Genesis {
        network_id: NETWORK,
        allocation: inflated,
    };
    assert_eq!(ask(&evidence, &request.encode()).0, Some(1));

    let mint = &plan(fx.path(), "plan.txt")[1];
    assert_eq!(ask(&evidence, &mint_request(mint).encode()).0, Some(0));
    let blinded = &plan(fx.path(), "nonzero-blinding-mint.txt")[0];
    assert_eq!(
        ask(&evidence, &mint_request(blinded).encode()).0,
        Some(1),
        "a non-zero-blinding commitment would hide the issued amount"
    );
    // A lie about the public amount.
    let PlanStep::Mint(m) = mint else {
        unreachable!()
    };
    let request = ProcessRequest::Mint {
        network_id: NETWORK,
        commitment: ShieldedGenesisAllocation {
            output: m.output.clone(),
            // A lie about the public amount.
            amount_micro: m.amount_micro + 1,
        },
    };
    assert_eq!(ask(&evidence, &request.encode()).0, Some(1));
}

#[test]
fn garbage_truncated_and_oversized_requests_are_errors_not_acceptances() {
    let fx = fixture();
    let evidence = fx.path().join("evidence");
    assert_eq!(ask(&evidence, b"").0, Some(2));
    assert_eq!(ask(&evidence, &[0xff; 200]).0, Some(2));
    let steps = plan(fx.path(), "plan.txt");
    let good = claim_request(&steps[0], NETWORK).encode();
    for cut in [1, 20, good.len() - 1] {
        assert_eq!(ask(&evidence, &good[..cut]).0, Some(2));
    }
    assert_eq!(ask(&evidence, &vec![1u8; 3 * 1024 * 1024]).0, Some(2));
}
