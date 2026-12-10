//! `mini-chain-devnet` — DEV-ONLY fixture producer for the follower tests.
//!
//! Runs N validators as threads in one process over a real loopback TCP mesh
//! (the same `mini-consensus` code `networked_consensus.rs` drives), finalizes
//! `--heights` blocks, leaves validator 0's archive in `--state`, and writes the
//! matching pinned-trust directory to `--trust-out`.
//!
//! With `--fixture DIR` (written by `mini-claim-verify fixture --out DIR`, the
//! value-side tool this crate must not link) the chain starts from a real
//! shielded genesis and the blocks carry real shielded spends and a mint from
//! the fixture's `plan.txt`; every validator verifies them through the
//! process verifier against the fixture's `evidence/` directory, so no block is
//! finalized on a quorum alone. `--plan FILE` substitutes another plan file
//! (for example the fixture's `double-spend.txt`). The trust directory written
//! by `--trust-out` carries the same `genesis.txt` so a follower pins it.
//!
//! **Never a network anyone should trust.** Every validator key is derived from
//! a small public seed number, so anyone can forge this chain's certificates.
//! `--seed-base` picks a different (still public) key family, which the
//! negative tests use as the "forged certificate" peer; `--body-salt` changes
//! block contents under the *same* keys, which the tests use as a fork /
//! equivocating-validators peer. This is a test fixture, not a node.
//!
//! ```text
//! mini-chain-devnet produce --state DIR --trust-out DIR --heights H
//!                           [--validators N] [--seed-base S] [--body-salt K]
//!                           [--fixture DIR [--plan FILE] [--claim-verify-bin PATH]]
//! ```

use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use did_mini::{Capabilities, Controller, Did};
use mini_chain::ValidatorSet;
use mini_chain_node::{archive_path, locate_binary, KelDirectory, ProcessClaimVerifier, Trust};
use mini_consensus::net::{run_to_height, MeshAdmission, TcpMesh};
use mini_consensus::{
    ConsensusArchive, ConsensusArchiveConfig, ConsensusNode, EquivocatorRegistry, NodeConfig,
};
use mini_execution::process_wire::{
    decode_genesis_text, decode_mint_allowances_text, decode_plan_text, PlanStep,
};
use mini_execution::{ClaimVerifier, LedgerChain, SettlementBlockBody};

fn validator(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

/// Block body for `height` from the plan (empty past its end). `salt` puts
/// that many empty blocks first, so a differently salted chain from the same
/// keys forks.
fn block_body(plan: &[PlanStep], height: u64, salt: u64) -> SettlementBlockBody {
    let index = (height - 1).checked_sub(salt).map(|i| i as usize);
    index
        .and_then(|i| plan.get(i))
        .map_or_else(SettlementBlockBody::default, PlanStep::body)
}

fn flag(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        return None;
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Some(v)
}

/// `mini-chain-devnet checkpoint --height H --commitment HEX --network HEX
/// --issued-at-ms MS [--validators N] [--seed-base S] [--signers K]`: print one
/// hex-encoded signed checkpoint (the format of a trust directory's
/// `checkpoints.txt`) signed by the first `K` devnet validators (default all).
/// DEV ONLY: the seeds are public, so anyone can forge this.
fn checkpoint_command(mut args: Vec<String>) -> Result<(), String> {
    let num = |v: Option<String>, name: &str| -> Result<u64, String> {
        v.ok_or(format!("{name} required"))?
            .parse()
            .map_err(|_| format!("{name} must be a number"))
    };
    let height = num(flag(&mut args, "--height"), "--height")?;
    let issued_at_ms = num(flag(&mut args, "--issued-at-ms"), "--issued-at-ms")?;
    let n = flag(&mut args, "--validators").map_or(Ok(4), |v| v.parse::<usize>());
    let n = n.map_err(|_| "--validators must be a number")?;
    let seed_base = flag(&mut args, "--seed-base").map_or(Ok(10), |v| v.parse::<u16>());
    let seed_base = seed_base.map_err(|_| "--seed-base must be a small number")?;
    let signer_count = match flag(&mut args, "--signers") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| "--signers must be a number")?,
        None => n,
    };
    let hex32 = |v: Option<String>, name: &str| -> Result<[u8; 32], String> {
        mini_chain_node::unhex(&v.ok_or(format!("{name} required"))?)
            .and_then(|b| b.try_into().ok())
            .ok_or(format!("{name} must be 64 hex characters"))
    };
    let commitment = hex32(flag(&mut args, "--commitment"), "--commitment")?;
    let network = hex32(flag(&mut args, "--network"), "--network")?;
    if !args.is_empty()
        || !(1..=7).contains(&n)
        || signer_count > n
        || u32::from(seed_base) + (n as u32 - 1) * 10 + 3 > 255
    {
        return Err(format!("bad arguments: {args:?}"));
    }
    let seed_base = seed_base as u8;
    let validators: Vec<(Controller, Controller)> = (0..n as u8)
        .map(|i| validator(seed_base + i * 10))
        .collect();
    let set = ValidatorSet::new(validators.iter().map(|(r, _)| r.did()).collect())
        .map_err(|e| e.to_string())?;
    let checkpoint = mini_chain::Checkpoint {
        network_id: network,
        height,
        state_commitment: commitment,
        validator_set_commitment: mini_chain::validator_set_commitment(&set),
        issued_at_ms,
    };
    let signed = mini_chain::SignedCheckpoint {
        checkpoint: checkpoint.clone(),
        signatures: validators
            .iter()
            .take(signer_count)
            .map(|(root, device)| mini_chain::sign_checkpoint(&checkpoint, &root.did(), device))
            .collect(),
    };
    println!("{}", mini_chain_node::hex(&signed.to_wire_bytes()));
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("checkpoint") {
        args.remove(0);
        return checkpoint_command(args);
    }
    if args.first().map(String::as_str) != Some("produce") {
        return Err("usage: mini-chain-devnet produce --state DIR --trust-out DIR --heights H [--validators N] [--seed-base S] [--body-salt K]".into());
    }
    args.remove(0);
    let state = flag(&mut args, "--state").ok_or("--state required")?;
    let trust_out = flag(&mut args, "--trust-out").ok_or("--trust-out required")?;
    let heights: u64 = flag(&mut args, "--heights")
        .ok_or("--heights required")?
        .parse()
        .map_err(|_| "--heights must be a number")?;
    let n: usize = flag(&mut args, "--validators")
        .map_or(Ok(4), |v| v.parse())
        .map_err(|_| "--validators must be a number")?;
    let seed_base: u16 = flag(&mut args, "--seed-base")
        .map_or(Ok(10), |v| v.parse())
        .map_err(|_| "--seed-base must be a small number")?;
    let salt: u64 = flag(&mut args, "--body-salt")
        .map_or(Ok(0), |v| v.parse())
        .map_err(|_| "--body-salt must be a number")?;
    let fixture = flag(&mut args, "--fixture").map(std::path::PathBuf::from);
    let plan_file = flag(&mut args, "--plan").map(std::path::PathBuf::from);
    let verify_bin = flag(&mut args, "--claim-verify-bin").map(std::path::PathBuf::from);
    // Highest seed byte used is seed_base + (n-1)*10 + 3; it must fit in a u8.
    if !args.is_empty()
        || !(1..=7).contains(&n)
        || u32::from(seed_base) + (n as u32 - 1) * 10 + 3 > 255
    {
        return Err(format!(
            "bad arguments (validators 1..=7 and seed-base + (validators-1)*10 + 3 <= 255): {args:?}"
        ));
    }
    let seed_base = seed_base as u8;

    let signers: Vec<(Controller, Controller)> = (0..n as u8)
        .map(|i| validator(seed_base + i * 10))
        .collect();
    let mut oracle = KelDirectory::default();
    let mut kels = Vec::new();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
        kels.push(root.kel());
        kels.push(device.kel());
    }
    let roots: Vec<Did> = signers.iter().map(|(r, _)| r.did()).collect();
    let validators = ValidatorSet::new(roots.clone()).map_err(|e| e.to_string())?;
    Trust::write(std::path::Path::new(&trust_out), &roots, &kels).map_err(|e| e.to_string())?;

    // Shielded genesis, plan and verifier, if a fixture was supplied.
    let (genesis_allocations, mint_allowances, plan, verifier): (
        _,
        _,
        Vec<PlanStep>,
        Option<Arc<dyn ClaimVerifier>>,
    ) = match &fixture {
        None => (Vec::new(), Vec::new(), Vec::new(), None),
        Some(dir) => {
            let genesis_text = std::fs::read_to_string(dir.join("genesis.txt"))
                .map_err(|e| format!("fixture genesis.txt: {e}"))?;
            let genesis =
                decode_genesis_text(&genesis_text).ok_or("fixture genesis.txt is malformed")?;
            let allowances = decode_mint_allowances_text(&genesis_text)
                .ok_or("fixture genesis.txt has a malformed mint-allowance")?;
            std::fs::write(
                std::path::Path::new(&trust_out).join(mini_chain_node::GENESIS_FILE),
                &genesis_text,
            )
            .map_err(|e| e.to_string())?;
            let plan_text =
                std::fs::read_to_string(plan_file.unwrap_or_else(|| dir.join("plan.txt")))
                    .map_err(|e| format!("fixture plan: {e}"))?;
            let plan = decode_plan_text(&plan_text).ok_or("fixture plan is malformed")?;
            let verifier: Arc<dyn ClaimVerifier> = Arc::new(ProcessClaimVerifier::new(
                locate_binary(verify_bin.as_deref()),
                dir.join("evidence"),
            ));
            (genesis, allowances, plan, Some(verifier))
        }
    };

    let listeners: Vec<TcpListener> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let completed = Arc::new(AtomicUsize::new(0));
    let archive = ConsensusArchive::open(
        archive_path(std::path::Path::new(&state)),
        ConsensusArchiveConfig::default(),
    )
    .map_err(|e| e.to_string())?;

    let mut handles = Vec::new();
    for (index, (listener, (root, device))) in listeners.into_iter().zip(signers).enumerate() {
        let (addrs, validators, roots, oracle) = (
            addrs.clone(),
            validators.clone(),
            roots.clone(),
            oracle.clone(),
        );
        let completed = Arc::clone(&completed);
        let archive = (index == 0).then(|| archive.clone());
        let (genesis_allocations, mint_allowances, plan, verifier) = (
            genesis_allocations.clone(),
            mint_allowances.clone(),
            plan.clone(),
            verifier.clone(),
        );
        handles.push(thread::spawn(move || -> Result<u64, String> {
            let root_did = root.did();
            let mut mesh = TcpMesh::establish(
                index,
                &addrs,
                &listener,
                &MeshAdmission {
                    network_id: mini_settlement::MININET_NETWORK_ID,
                    local_root: &root_did,
                    device: &device,
                    validators: &validators,
                    oracle: &oracle,
                    peer_roots: &roots,
                },
            )
            .map_err(|e| e.to_string())?;
            let config = NodeConfig {
                root: root_did,
                device,
                validators,
                oracle,
                body_source: Box::new(move |h| block_body(&plan, h, salt)),
            };
            let genesis = match (
                &verifier,
                genesis_allocations.is_empty() && mint_allowances.is_empty(),
            ) {
                (Some(v), false) => {
                    LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
                        mini_settlement::MININET_NETWORK_ID,
                        genesis_allocations,
                        mint_allowances,
                        v.as_ref(),
                    )
                }
                .map_err(|e| e.to_string())?,
                _ => LedgerChain::genesis(),
            };
            let node = ConsensusNode::new_with_genesis(config, genesis, verifier)
                .map_err(|e| e.to_string())?;
            let mut node = match archive {
                Some(a) => node.recover_archive(a).map_err(|e| e.to_string())?,
                None => node,
            };
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                heights,
                Duration::from_secs(60),
                &mut equivocators,
            )
            .map_err(|e| e.to_string())?;
            // Keep sockets relaying until every validator has finished.
            completed.fetch_add(1, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut seen = BTreeSet::new();
            while completed.load(Ordering::SeqCst) < addrs.len() && Instant::now() < deadline {
                for m in mesh.poll() {
                    if seen.insert(m.to_wire_bytes()) && seen.len() <= 4096 {
                        let _ = mesh.broadcast(&m);
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
            Ok(node.finalized_height())
        }));
    }
    let mut reached = Vec::new();
    for h in handles {
        reached.push(
            h.join()
                .map_err(|_| "validator thread panicked".to_string())??,
        );
    }
    println!("devnet_heights={reached:?}");
    println!("devnet_note=DEV ONLY: public deterministic seeds, forgeable by anyone");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
