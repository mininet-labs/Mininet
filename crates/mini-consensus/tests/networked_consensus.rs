//! The point of this whole crate, exercised end to end: four validator nodes,
//! in four real OS threads, each on its own TCP listener, with **completely
//! independent** ledgers that share no memory and no filesystem, run the
//! consensus protocol over a real socket mesh and converge — height by height
//! — on bit-identical finalized state.
//!
//! This is the first time in the tree that `mini_chain`'s finality and
//! `mini_execution`'s state machine cross a process boundary. Everything the
//! nodes agree on travels as bytes over a wire: proposals, signed
//! `did:mini` votes, quorum certificates. Nothing is shared but the public
//! validator KELs every node would have anyway, plus a test-only shutdown
//! counter that keeps relay sockets alive until all nodes finish.
//!
//! Honest caveat, matching the crate docs: these are threads over loopback,
//! not machines over the internet, and the round-0 driver assumes every
//! proposer is online. That is a real network transport exercising the real
//! protocol, not yet a deployment.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_bearer::{Bearer, TcpBearer};
use mini_chain::{ValidatorOracle, ValidatorSet};
use mini_consensus::net::{
    catch_up_over_tcp, run_to_height, serve_catch_up_over_tcp, MeshAdmission, TcpMesh,
};
use mini_consensus::{
    CatchupRequest, CatchupResponse, ConsensusNode, EquivocatorRegistry, NodeConfig,
};
use mini_execution::{
    ClaimVerifier, NullifierRecord, SettlementBlockBody, ShieldedClaimEffects,
    ShieldedGenesisAllocation, ShieldedOutput,
};

/// Local finality ends `run_to_height`, not the test's connected-network
/// assumption. Keep completed nodes' sockets alive and relay pending votes until
/// every participating node has finalized. This shares shutdown coordination
/// only: all ledger/finality evidence still arrives through authenticated TCP.
fn relay_until_all_finished(mesh: &mut TcpMesh, completed: &AtomicUsize, expected: usize) {
    completed.fetch_add(1, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(100);
    let mut seen = BTreeSet::new();
    while completed.load(Ordering::SeqCst) < expected {
        assert!(
            Instant::now() < deadline,
            "peer did not finish before shutdown deadline"
        );
        for message in mesh.poll() {
            if seen.insert(message.to_wire_bytes()) {
                assert!(
                    seen.len() <= 4096,
                    "shutdown relay exceeded its message budget"
                );
                mesh.broadcast(&message).unwrap();
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
}
/// A validator: an identity root plus a `VOTE`-capable delegated device.
fn validator(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

/// A clonable KEL directory — every node holds its own identical copy of the
/// public validator KELs (exactly what it would obtain from the network),
/// never anyone else's secret keys.
#[derive(Default, Clone)]
struct Directory(BTreeMap<String, Kel>);
impl Directory {
    fn insert(&mut self, kel: Kel) {
        self.0.insert(kel.scid().to_string(), kel);
    }
}
impl ValidatorOracle for Directory {
    fn kel(&self, did: &Did) -> Option<&Kel> {
        self.0.get(did.scid())
    }
}

/// The block every proposer builds for `height`: one shielded spend of a
/// per-height key image by a per-height claim. A pure function of the height,
/// so whichever validator is the designated proposer produces the *same*
/// block, and every height applies cleanly with no cross-height conflict.
fn block_body(height: u64) -> SettlementBlockBody {
    SettlementBlockBody::default().with_nullifiers(vec![NullifierRecord::new(
        vec![height as u8; 32],
        claim_digest(height),
    )])
}

fn claim_digest(height: u64) -> [u8; 32] {
    [0xc0 + height as u8; 32]
}

/// Vouches for every per-height claim. Real validity is
/// `mini-shielded-verify`'s job; what is under test here is ordering and
/// convergence over a real network (this crate cannot link the value stack).
struct HeightVerifier;
impl ClaimVerifier for HeightVerifier {
    fn verify_claim(
        &self,
        _: &[u8; 32],
        digest: &[u8; 32],
        _: &[NullifierRecord],
    ) -> Option<ShieldedClaimEffects> {
        (digest[0] >= 0xc0).then(|| ShieldedClaimEffects {
            ring_members: vec![funding_output()],
            outputs: vec![ShieldedOutput {
                public_key: digest.to_vec(),
                amount_commitment: vec![9; 32],
            }],
            fee_micro: 0,
        })
    }
    fn verify_genesis_allocation(&self, _: &[u8; 32], _: &ShieldedGenesisAllocation) -> bool {
        true
    }
}

fn funding_output() -> ShieldedOutput {
    ShieldedOutput {
        public_key: vec![7; 32],
        amount_commitment: vec![8; 32],
    }
}

fn test_genesis() -> mini_execution::LedgerChain {
    mini_execution::LedgerChain::genesis_with_shielded_allocations(
        mini_settlement::MININET_NETWORK_ID,
        vec![ShieldedGenesisAllocation {
            output: funding_output(),
            amount_micro: 1_000,
        }],
        &HeightVerifier,
    )
    .unwrap()
}

/// A node at the shielded test genesis with the height verifier configured.
fn test_node<O: ValidatorOracle>(config: NodeConfig<O>) -> ConsensusNode<O> {
    ConsensusNode::new_with_genesis(config, test_genesis(), Some(Arc::new(HeightVerifier)))
        .unwrap()
}

#[test]
fn four_nodes_over_a_real_tcp_mesh_finalize_and_converge() {
    const N: usize = 4;
    const TARGET_HEIGHT: u64 = 3;
    let completed = Arc::new(AtomicUsize::new(0));

    let signers: Vec<(Controller, Controller)> =
        (0..N as u8).map(|i| validator(10 + i * 10)).collect();

    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    let peer_roots: Vec<_> = signers.iter().map(|(r, _)| r.did()).collect();

    // Bind every listener *before* any node dials, so the mesh setup cannot
    // race on connection-refused (see TcpMesh::establish's contract).
    let listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let mut handles = Vec::new();
    for (index, (listener, (root, device))) in listeners.into_iter().zip(signers).enumerate() {
        let addrs = addrs.clone();
        let validators = validators.clone();
        let peer_roots = peer_roots.clone();
        let oracle = oracle.clone();
        let completed = Arc::clone(&completed);
        let root_did = root.did();

        handles.push(thread::spawn(move || {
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
                    peer_roots: &peer_roots[..addrs.len()],
                },
            )
            .unwrap();
            let mut node = test_node(NodeConfig {
                root: root_did,
                device,
                validators,
                oracle,
                body_source: Box::new(block_body),
            });
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                TARGET_HEIGHT,
                Duration::from_secs(30),
                &mut equivocators,
            )
            .expect("every honest node online should finalize the target height");
            relay_until_all_finished(&mut mesh, &completed, addrs.len());
            assert_eq!(
                equivocators.flagged_count(),
                0,
                "no validator equivocated in this run"
            );

            (node.finalized_height(), node.commitment())
        }));
    }

    let results: Vec<(u64, [u8; 32])> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    // Every node reached the target height.
    for (height, _) in &results {
        assert_eq!(
            *height, TARGET_HEIGHT,
            "a node stopped short of the target height"
        );
    }

    // And — the whole reason the crate exists — every node agrees, bit for
    // bit, on the finalized state (Directive 4: honest nodes never disagree).
    let reference = results[0].1;
    for (i, (_, commitment)) in results.iter().enumerate() {
        assert_eq!(
            *commitment, reference,
            "node {i} disagreed on finalized state after running consensus over the wire"
        );
    }

    // Sanity: consensus actually did something — the settled state is not
    // still genesis-empty.
    let genesis = test_genesis().state().commitment();
    assert_ne!(
        reference, genesis,
        "state never advanced past genesis — no block was really applied"
    );
}

/// View-change under a crashed proposer: a four-validator set (quorum 3) where
/// one validator is entirely **offline** — its KEL is known, it is a legitimate
/// proposer for some heights, but it never runs and the three online nodes are
/// not even meshed to it. Whenever the offline validator is a height's round-0
/// proposer, the three online nodes get no proposal, time out, prevote/precommit
/// `nil`, and roll to round 1 with a fresh (online) proposer — Tendermint
/// view-change over a real socket mesh. They must still finalize every height,
/// in lockstep, to identical state.
#[test]
fn a_crashed_proposer_is_survived_by_view_change_and_the_cluster_still_converges() {
    const N_VALIDATORS: usize = 4; // quorum = 3
    const N_ONLINE: usize = 3;
    const TARGET_HEIGHT: u64 = 4; // heights 1..=4 cover every proposer slot
    let completed = Arc::new(AtomicUsize::new(0));

    let signers: Vec<(Controller, Controller)> = (0..N_VALIDATORS as u8)
        .map(|i| validator(10 + i * 10))
        .collect();

    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    // The validator set is all four; only the first three ever run. The fourth
    // (signers[3]) is the permanently-offline validator.
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    let peer_roots: Vec<_> = signers.iter().map(|(r, _)| r.did()).collect();

    // Mesh only among the three online nodes — they never dial the offline one.
    let listeners: Vec<TcpListener> = (0..N_ONLINE)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let mut online = signers;
    online.truncate(N_ONLINE); // drop the offline validator's controllers

    let mut handles = Vec::new();
    for (index, (listener, (root, device))) in listeners.into_iter().zip(online).enumerate() {
        let addrs = addrs.clone();
        let validators = validators.clone();
        let peer_roots = peer_roots.clone();
        let oracle = oracle.clone();
        let completed = Arc::clone(&completed);
        let root_did = root.did();

        handles.push(thread::spawn(move || {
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
                    peer_roots: &peer_roots[..addrs.len()],
                },
            )
            .unwrap();
            let mut node = test_node(NodeConfig {
                root: root_did,
                device,
                validators,
                oracle,
                body_source: Box::new(block_body),
            });
            // A generous budget: view-change adds a few widening timeouts per
            // skipped proposer, but the height count is small.
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                TARGET_HEIGHT,
                Duration::from_secs(90),
                &mut equivocators,
            )
            .expect("three online validators (== quorum) must finalize via view-change");
            relay_until_all_finished(&mut mesh, &completed, addrs.len());
            assert_eq!(equivocators.flagged_count(), 0);
            (node.finalized_height(), node.commitment())
        }));
    }

    let results: Vec<(u64, [u8; 32])> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    for (height, _) in &results {
        assert_eq!(*height, TARGET_HEIGHT, "an online node stopped short");
    }
    let reference = results[0].1;
    for (i, (_, commitment)) in results.iter().enumerate() {
        assert_eq!(
            *commitment, reference,
            "online node {i} diverged despite view-change recovery"
        );
    }
    let genesis = test_genesis().state().commitment();
    assert_ne!(reference, genesis, "no block was really applied");
}

/// State sync / catch-up (`docs/STATUS.md` §1's named gap: "no state-sync
/// for a node that missed a whole height"), proven over a real socket. A
/// fifth node that **never runs a single Tendermint round** connects to a
/// live validator's already-finalized history over real TCP, pulls it as a
/// [`CatchupResponse`], and independently re-verifies and applies every
/// block via [`ConsensusNode::catch_up`] — reaching the *exact* state the
/// four-node cluster converged on purely by re-verifying already-decided
/// certificates, never by trusting the peer that served them.
#[test]
fn a_late_joining_node_catches_up_via_real_tcp_and_matches_the_clusters_state() {
    const N: usize = 4;
    const TARGET_HEIGHT: u64 = 3;
    let completed = Arc::new(AtomicUsize::new(0));

    let mut signers: Vec<(Controller, Controller)> =
        (0..N as u8).map(|i| validator(10 + i * 10)).collect();
    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    let peer_roots: Vec<_> = signers.iter().map(|(r, _)| r.did()).collect();

    let mut listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    // Node 0 additionally serves catch-up requests, on a separate listener,
    // once it finishes its own consensus run.
    let catchup_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let catchup_addr = catchup_listener.local_addr().unwrap();

    let (root0, device0) = signers.remove(0);
    let listener0 = listeners.remove(0);
    let handle0 = {
        let addrs = addrs.clone();
        let validators = validators.clone();
        let peer_roots = peer_roots.clone();
        let oracle = oracle.clone();
        let completed = Arc::clone(&completed);
        let root_did = root0.did();
        thread::spawn(move || {
            let mut mesh = TcpMesh::establish(
                0,
                &addrs,
                &listener0,
                &MeshAdmission {
                    network_id: mini_settlement::MININET_NETWORK_ID,
                    local_root: &root_did,
                    device: &device0,
                    validators: &validators,
                    oracle: &oracle,
                    peer_roots: &peer_roots[..addrs.len()],
                },
            )
            .unwrap();
            let mut node = test_node(NodeConfig {
                root: root_did,
                device: device0,
                validators,
                oracle,
                body_source: Box::new(block_body),
            });
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                TARGET_HEIGHT,
                Duration::from_secs(30),
                &mut equivocators,
            )
            .expect("node 0 must finalize the target height like every other honest node");
            relay_until_all_finished(&mut mesh, &completed, addrs.len());

            // Serve exactly one catch-up request from this node's own
            // finalized history -- the whole run, from genesis.
            let (stream, _) = catchup_listener.accept().unwrap();
            let mut bearer = TcpBearer::from_stream(stream).unwrap();
            let request_bytes = bearer.recv().unwrap();
            let request = CatchupRequest::from_wire_bytes(&request_bytes).unwrap();
            let response = CatchupResponse {
                blocks: node.history_since(request.from_height),
            };
            bearer.send(&response.to_wire_bytes()).unwrap();

            (node.finalized_height(), node.commitment())
        })
    };

    // Nodes 1..N: ordinary consensus participants, meshed with node 0 as
    // usual -- they have no idea a fifth node exists.
    let other_handles: Vec<_> = (1..N)
        .zip(listeners.into_iter().zip(signers))
        .map(|(index, (listener, (root, device)))| {
            let addrs = addrs.clone();
            let validators = validators.clone();
            let peer_roots = peer_roots.clone();
            let oracle = oracle.clone();
            let completed = Arc::clone(&completed);
            let root_did = root.did();
            thread::spawn(move || {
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
                        peer_roots: &peer_roots[..addrs.len()],
                    },
                )
                .unwrap();
                let mut node = test_node(NodeConfig {
                    root: root_did,
                    device,
                    validators,
                    oracle,
                    body_source: Box::new(block_body),
                });
                let mut equivocators = EquivocatorRegistry::new();
                run_to_height(
                    &mut node,
                    &mut mesh,
                    TARGET_HEIGHT,
                    Duration::from_secs(30),
                    &mut equivocators,
                )
                .expect("every honest node online should finalize the target height");
                relay_until_all_finished(&mut mesh, &completed, addrs.len());
                (node.finalized_height(), node.commitment())
            })
        })
        .collect();

    let other_results: Vec<(u64, [u8; 32])> = other_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let reference = other_results[0].1;
    for (height, commitment) in &other_results {
        assert_eq!(*height, TARGET_HEIGHT);
        assert_eq!(*commitment, reference);
    }

    // The fifth, late-joining node. Its identity is not even a member of
    // the validator set -- catch-up needs no voting standing, only the
    // ability to independently re-verify certificates against the real
    // validator set and oracle, exactly like any other verifier.
    let (late_root, late_device) = validator(200);
    let mut late_node = test_node(NodeConfig {
        root: late_root.did(),
        device: late_device,
        validators: validators.clone(),
        oracle: oracle.clone(),
        body_source: Box::new(|_| SettlementBlockBody::default()),
    });
    assert_eq!(
        late_node.finalized_height(),
        0,
        "a fresh node starts at genesis"
    );

    let stream = TcpStream::connect(catchup_addr).unwrap();
    let mut bearer = TcpBearer::from_stream(stream).unwrap();
    bearer
        .send(&CatchupRequest { from_height: 0 }.to_wire_bytes())
        .unwrap();
    let response_bytes = bearer.recv().unwrap();
    let response = CatchupResponse::from_wire_bytes(&response_bytes).unwrap();
    assert_eq!(
        response.blocks.len(),
        TARGET_HEIGHT as usize,
        "the served history must cover every finalized height from genesis"
    );
    late_node
        .catch_up(response.blocks)
        .expect("every block in the response carries a real quorum certificate");

    assert_eq!(
        late_node.finalized_height(),
        TARGET_HEIGHT,
        "catch-up must reach the same height as the live cluster"
    );
    assert_eq!(
        late_node.commitment(),
        reference,
        "a node that never ran a single Tendermint round must still reach the \
         exact state the live cluster converged on, purely via catch-up"
    );

    let (height0, commitment0) = handle0.join().unwrap();
    assert_eq!(height0, TARGET_HEIGHT);
    assert_eq!(commitment0, reference);
}

/// The same claim as the previous test, but through `net`'s own
/// `catch_up_over_tcp`/`serve_catch_up_over_tcp` convenience functions
/// instead of a test hand-rolling the `TcpBearer`/`Channel` exchange —
/// proving the crate's first-class transport for catch-up, not just the
/// underlying node/wire logic. The connection is genuinely encrypted (the
/// same `Channel` handshake every other consensus link in this crate uses),
/// not a bare cleartext pipe.
#[test]
fn a_late_joining_node_catches_up_through_the_net_modules_own_encrypted_transport() {
    const N: usize = 4;
    const TARGET_HEIGHT: u64 = 3;
    let completed = Arc::new(AtomicUsize::new(0));

    let mut signers: Vec<(Controller, Controller)> =
        (0..N as u8).map(|i| validator(10 + i * 10)).collect();
    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    let peer_roots: Vec<_> = signers.iter().map(|(r, _)| r.did()).collect();

    let mut listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    // A separate listener node 0 serves catch-up requests on, once it
    // finishes its own consensus run.
    let catchup_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let catchup_addr = catchup_listener.local_addr().unwrap();

    let (root0, device0) = signers.remove(0);
    let listener0 = listeners.remove(0);
    let handle0 = {
        let addrs = addrs.clone();
        let validators = validators.clone();
        let peer_roots = peer_roots.clone();
        let oracle = oracle.clone();
        let completed = Arc::clone(&completed);
        let root_did = root0.did();
        thread::spawn(move || {
            let mut mesh = TcpMesh::establish(
                0,
                &addrs,
                &listener0,
                &MeshAdmission {
                    network_id: mini_settlement::MININET_NETWORK_ID,
                    local_root: &root_did,
                    device: &device0,
                    validators: &validators,
                    oracle: &oracle,
                    peer_roots: &peer_roots[..addrs.len()],
                },
            )
            .unwrap();
            let mut node = test_node(NodeConfig {
                root: root_did,
                device: device0,
                validators,
                oracle,
                body_source: Box::new(block_body),
            });
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                TARGET_HEIGHT,
                Duration::from_secs(30),
                &mut equivocators,
            )
            .unwrap();
            relay_until_all_finished(&mut mesh, &completed, addrs.len());
            serve_catch_up_over_tcp(&node, &catchup_listener).unwrap();
            (node.finalized_height(), node.commitment())
        })
    };

    let other_handles: Vec<_> = (1..N)
        .zip(listeners.into_iter().zip(signers))
        .map(|(index, (listener, (root, device)))| {
            let addrs = addrs.clone();
            let validators = validators.clone();
            let peer_roots = peer_roots.clone();
            let oracle = oracle.clone();
            let completed = Arc::clone(&completed);
            let root_did = root.did();
            thread::spawn(move || {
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
                        peer_roots: &peer_roots[..addrs.len()],
                    },
                )
                .unwrap();
                let mut node = test_node(NodeConfig {
                    root: root_did,
                    device,
                    validators,
                    oracle,
                    body_source: Box::new(block_body),
                });
                let mut equivocators = EquivocatorRegistry::new();
                run_to_height(
                    &mut node,
                    &mut mesh,
                    TARGET_HEIGHT,
                    Duration::from_secs(30),
                    &mut equivocators,
                )
                .unwrap();
                relay_until_all_finished(&mut mesh, &completed, addrs.len());
                (node.finalized_height(), node.commitment())
            })
        })
        .collect();

    let other_results: Vec<(u64, [u8; 32])> = other_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let reference = other_results[0].1;
    for (height, commitment) in &other_results {
        assert_eq!(*height, TARGET_HEIGHT);
        assert_eq!(*commitment, reference);
    }

    let (late_root, late_device) = validator(200);
    let mut late_node = test_node(NodeConfig {
        root: late_root.did(),
        device: late_device,
        validators: validators.clone(),
        oracle: oracle.clone(),
        body_source: Box::new(|_| SettlementBlockBody::default()),
    });
    let applied = catch_up_over_tcp(&mut late_node, catchup_addr).unwrap();
    assert_eq!(applied, TARGET_HEIGHT as usize);
    assert_eq!(late_node.finalized_height(), TARGET_HEIGHT);
    assert_eq!(
        late_node.commitment(),
        reference,
        "catch_up_over_tcp must reach the exact state the live cluster converged on"
    );

    let (height0, commitment0) = handle0.join().unwrap();
    assert_eq!(height0, TARGET_HEIGHT);
    assert_eq!(commitment0, reference);
}

/// Consensus over a **partial** mesh: a four-node *line* 0—1—2—3, where the
/// endpoints (0 and 3) share no direct link. A vote from node 0 reaches node 3
/// only because every node dedup-floods (re-gossips) each message it has not
/// seen across its own edges. Without that re-gossip the endpoints would never
/// gather a quorum and the height would stall; with it, all four converge —
/// proving consensus no longer needs a *complete* graph, only a connected one.
#[test]
fn four_nodes_over_a_partial_line_mesh_finalize_via_re_gossip() {
    const N: usize = 4; // quorum = 3
    const TARGET_HEIGHT: u64 = 3;
    let completed = Arc::new(AtomicUsize::new(0));

    // Undirected line edges: 0-1, 1-2, 2-3. Each node's neighbor set.
    fn neighbors(i: usize) -> Vec<usize> {
        match i {
            0 => vec![1],
            3 => vec![2],
            k => vec![k - 1, k + 1],
        }
    }

    let signers: Vec<(Controller, Controller)> =
        (0..N as u8).map(|i| validator(10 + i * 10)).collect();
    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    let peer_roots: Vec<_> = signers.iter().map(|(r, _)| r.did()).collect();

    let listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let mut handles = Vec::new();
    for (index, (listener, (root, device))) in listeners.into_iter().zip(signers).enumerate() {
        let addrs = addrs.clone();
        let validators = validators.clone();
        let peer_roots = peer_roots.clone();
        let oracle = oracle.clone();
        let completed = Arc::clone(&completed);
        let root_did = root.did();
        handles.push(thread::spawn(move || {
            let mut mesh = TcpMesh::establish_topology(
                index,
                &addrs,
                &listener,
                &neighbors(index),
                &MeshAdmission {
                    network_id: mini_settlement::MININET_NETWORK_ID,
                    local_root: &root_did,
                    device: &device,
                    validators: &validators,
                    oracle: &oracle,
                    peer_roots: &peer_roots[..addrs.len()],
                },
            )
            .unwrap();
            let mut node = test_node(NodeConfig {
                root: root_did,
                device,
                validators,
                oracle,
                body_source: Box::new(block_body),
            });
            let mut equivocators = EquivocatorRegistry::new();
            run_to_height(
                &mut node,
                &mut mesh,
                TARGET_HEIGHT,
                Duration::from_secs(90),
                &mut equivocators,
            )
            .expect("a connected (if partial) mesh must finalize via re-gossip");
            relay_until_all_finished(&mut mesh, &completed, addrs.len());
            assert_eq!(equivocators.flagged_count(), 0);
            (node.finalized_height(), node.commitment())
        }));
    }

    let results: Vec<(u64, [u8; 32])> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for (height, _) in &results {
        assert_eq!(*height, TARGET_HEIGHT, "a node on the line stopped short");
    }
    let reference = results[0].1;
    for (i, (_, commitment)) in results.iter().enumerate() {
        assert_eq!(
            *commitment, reference,
            "line node {i} diverged — re-gossip failed to propagate a quorum"
        );
    }
    let genesis = test_genesis().state().commitment();
    assert_ne!(reference, genesis, "no block was really applied");
}

#[test]
fn mesh_rejects_wrong_network_expected_peer_and_membership_over_tcp() {
    for fault in 0..3 {
        let (root_a, device_a) = validator(11);
        let (root_b, device_b) = validator(31);
        let (root_c, device_c) = validator(51);
        let roots = vec![root_a.did(), root_b.did()];
        let validators = ValidatorSet::new(vec![root_a.did(), root_b.did(), root_c.did()]).unwrap();
        let mut oracle = Directory::default();
        for kel in [
            root_a.kel(),
            device_a.kel(),
            root_b.kel(),
            device_b.kel(),
            root_c.kel(),
            device_c.kel(),
        ] {
            oracle.insert(kel);
        }
        let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let addrs = [
            listener_a.local_addr().unwrap(),
            listener_b.local_addr().unwrap(),
        ];
        thread::scope(|scope| {
            let server = scope.spawn(|| {
                let network_id = if fault == 0 {
                    [73; 32]
                } else {
                    mini_settlement::MININET_NETWORK_ID
                };
                let server_set = if fault == 2 {
                    ValidatorSet::new(vec![root_b.did(), root_c.did()]).unwrap()
                } else {
                    validators.clone()
                };
                // For the removed root, the server pins C in A's address slot;
                // the actual connecting root A must never be substituted for C.
                let server_roots = if fault == 2 {
                    vec![root_c.did(), root_b.did()]
                } else {
                    roots.clone()
                };
                TcpMesh::establish(
                    1,
                    &addrs,
                    &listener_b,
                    &MeshAdmission {
                        network_id,
                        local_root: &root_b.did(),
                        device: &device_b,
                        validators: &server_set,
                        oracle: &oracle,
                        peer_roots: &server_roots,
                    },
                )
            });
            let client_roots = if fault == 1 {
                vec![root_a.did(), root_c.did()]
            } else {
                roots.clone()
            };
            let client = TcpMesh::establish(
                0,
                &addrs,
                &listener_a,
                &MeshAdmission {
                    network_id: mini_settlement::MININET_NETWORK_ID,
                    local_root: &root_a.did(),
                    device: &device_a,
                    validators: &validators,
                    oracle: &oracle,
                    peer_roots: &client_roots,
                },
            );
            assert!(
                client.is_err(),
                "invalid mesh context must fail on the connecting side: {fault}"
            );
            let server_result = server.join().unwrap();
            // A responder can finish sending its valid attestation before the
            // dialer checks its separately pinned expected root (fault 1).
            if fault != 1 {
                assert!(server_result.is_err());
            }
        });
    }
}
