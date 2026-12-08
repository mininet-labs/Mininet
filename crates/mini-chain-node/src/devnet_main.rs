//! `mini-chain-devnet` — DEV-ONLY fixture producer for the follower tests.
//!
//! Runs N validators as threads in one process over a real loopback TCP mesh
//! (the same `mini-consensus` code `networked_consensus.rs` drives), finalizes
//! `--heights` blocks, leaves validator 0's archive in `--state`, and writes the
//! matching pinned-trust directory to `--trust-out`.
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
use mini_chain_node::{archive_path, KelDirectory, Trust};
use mini_consensus::net::{run_to_height, MeshAdmission, TcpMesh};
use mini_consensus::{
    ConsensusArchive, ConsensusArchiveConfig, ConsensusNode, EquivocatorRegistry, NodeConfig,
};
use mini_crypto::SigningKey;
use mini_execution::SettlementBlockBody;
use mini_settlement::sign_claim;

fn validator(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

/// Deterministic block body: one claim from a per-height payer. `salt` shifts
/// the amount so a differently salted chain from the same keys forks.
fn block_body(height: u64, salt: u64) -> SettlementBlockBody {
    let payer = SigningKey::from_seed(&[height as u8; 32]);
    let claim = sign_claim(
        &payer,
        b"merchant",
        height * 100 + salt,
        0,
        1_000_000,
        b"genesis",
        0,
    )
    .unwrap();
    SettlementBlockBody::new(vec![claim])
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

fn run() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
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
                body_source: Box::new(move |h| block_body(h, salt)),
            };
            let mut node = match archive {
                Some(a) => ConsensusNode::new_with_archive(config, a).map_err(|e| e.to_string())?,
                None => ConsensusNode::new(config),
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
