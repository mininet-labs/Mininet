//! R8 (D-0730): the opt-in, identity-gated dynamic mesh over real loopback
//! TCP — bootstrap plus PEX topology, automatic startup catch-up, and
//! equivocation evidence gossip — with real threads and independent nodes.
//!
//! Loopback threads, not machines over the internet. Nothing here is audited
//! and nothing here is a deployed network. The negative-path unit tests that
//! need private frame access live in `crates/mini-consensus/src/mesh.rs`.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_chain::{sign_vote, BlockHeader, ValidatorOracle, ValidatorSet, VoteKind};
use mini_consensus::mesh::{
    serve_while, Bootstrap, DynamicMesh, MeshEvent, MeshIdentity, MeshLimits, NodeRunner,
    StartupSync,
};
use mini_consensus::{ConsensusError, ConsensusMessage, ConsensusNode, FinalizedBlock, NodeConfig};
use mini_execution::SettlementBlockBody;

const NETWORK: [u8; 32] = mini_settlement::MININET_NETWORK_ID;

#[derive(Default, Clone)]
struct Directory(BTreeMap<String, Kel>);
impl ValidatorOracle for Directory {
    fn kel(&self, did: &Did) -> Option<&Kel> {
        self.0.get(did.scid())
    }
}

fn seed(i: usize) -> u8 {
    10 + 10 * i as u8
}

/// Root plus its delegated `VOTE`-capable device, deterministic from the seed.
fn validator(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

/// A second handle on the same device key (the mesh and the node each own one;
/// `Controller` is deliberately not `Clone`).
fn device_copy(seed: u8) -> Controller {
    let root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
        .unwrap()
}

struct Fixture {
    roots: Vec<Did>,
    validators: ValidatorSet,
    oracle: Directory,
}

impl Fixture {
    fn new(n: usize) -> Self {
        let mut oracle = Directory::default();
        let mut roots = Vec::new();
        for i in 0..n {
            let (root, device) = validator(seed(i));
            oracle.0.insert(root.kel().scid().to_string(), root.kel());
            oracle
                .0
                .insert(device.kel().scid().to_string(), device.kel());
            roots.push(root.did());
        }
        let validators = ValidatorSet::new(roots.clone()).unwrap();
        Fixture {
            roots,
            validators,
            oracle,
        }
    }

    fn limits() -> MeshLimits {
        MeshLimits {
            allow_loopback: true,
            max_per_ip_prefix: 64,
            dial_interval: Duration::from_millis(5),
            pex_interval: Duration::from_millis(50),
            handshake_timeout: Duration::from_secs(3),
            ..MeshLimits::default()
        }
    }

    fn startup_with_links(min_links: usize) -> StartupSync {
        StartupSync {
            min_links,
            request_timeout: Duration::from_millis(800),
            overall_timeout: Duration::from_secs(40),
            ..StartupSync::default()
        }
    }

    fn mesh(&self, i: usize, listener: TcpListener, bootstrap: Vec<SocketAddr>) -> DynamicMesh {
        self.mesh_with(i, listener, bootstrap, Fixture::limits(), NETWORK)
    }

    fn mesh_with(
        &self,
        i: usize,
        listener: TcpListener,
        bootstrap: Vec<SocketAddr>,
        limits: MeshLimits,
        network_id: [u8; 32],
    ) -> DynamicMesh {
        DynamicMesh::new(
            MeshIdentity {
                network_id,
                local_root: self.roots[i].clone(),
                device: Arc::new(device_copy(seed(i))),
                validators: self.validators.clone(),
                oracle: Arc::new(self.oracle.clone()),
            },
            listener,
            bootstrap
                .into_iter()
                .map(|addr| Bootstrap {
                    addr,
                    expected_root: None,
                })
                .collect(),
            limits,
        )
        .unwrap()
    }

    fn node(&self, i: usize) -> ConsensusNode<Directory> {
        ConsensusNode::new(NodeConfig {
            root: self.roots[i].clone(),
            device: device_copy(seed(i)),
            validators: self.validators.clone(),
            oracle: self.oracle.clone(),
            body_source: Box::new(|_| SettlementBlockBody::new()),
        })
    }
}

fn bind() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

fn wait_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    false
}

/// Keep a node that reached its target taking part in consensus while others
/// are still working. Dropping its mesh instead would strand a slower node:
/// [`serve_while`] relays consensus messages without handing them to its own
/// node, so a node that left a pause late has missed votes, and it can only
/// repair itself while peers are ahead of it and still answering.
///
/// Gives up after as long as a slower node may take, so that a node which
/// failed outright is reported by its own `join` instead of hanging the test.
fn keep_running_while(
    runner: &mut NodeRunner,
    node: &mut ConsensusNode<Directory>,
    mesh: &mut DynamicMesh,
    mut keep_going: impl FnMut() -> bool,
) {
    let end = Instant::now() + Duration::from_secs(60);
    while keep_going() && Instant::now() < end {
        let next = node.finalized_height() + 1;
        let slice = Duration::from_millis(200);
        match runner.run(node, mesh, next, slice, &Fixture::startup_with_links(2)) {
            // The quorum may be gone by now; that is the caller's to decide.
            Ok(()) | Err(ConsensusError::Stalled) => {}
            Err(e) => panic!("a finished node failed while serving: {e:?}"),
        }
    }
}

/// The header (which binds the resulting state) and body a node finalized at
/// `height`. Not the certificate: honest nodes may hold different quorums of
/// valid votes, in a different order, for the same block.
fn block_at(node: &ConsensusNode<Directory>, height: u64) -> (BlockHeader, SettlementBlockBody) {
    let page = node.history_page(height - 1, 1);
    let block = page
        .into_iter()
        .next()
        .expect("the height is finalized and retained");
    assert_eq!(block.header.height, height);
    (block.header, block.body)
}

#[test]
fn an_authenticated_mesh_forms_from_one_bootstrap_address_and_pex() {
    const N: usize = 4;
    let fx = Arc::new(Fixture::new(N));
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let complete = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..N {
        let fx = Arc::clone(&fx);
        let complete = Arc::clone(&complete);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),      // node 0 is the bootstrap peer itself
                None => (bind().0, vec![addr0]), // everyone else knows ONLY node 0
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let formed = wait_until(Duration::from_secs(30), || {
                mesh.poll();
                mesh.link_roots().len() == N - 1
            });
            let at_formation = mesh.link_roots();
            complete.fetch_add(1, Ordering::SeqCst);
            // Keep serving PEX/announces until everyone is complete.
            wait_until(Duration::from_secs(30), || {
                mesh.poll();
                complete.load(Ordering::SeqCst) == N
            });
            (formed, at_formation, mesh.stats().clone())
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let (formed, links, stats) = h.join().unwrap();
        assert!(formed, "node {i} did not reach a full authenticated mesh");
        let expected: Vec<Did> = fx
            .roots
            .iter()
            .filter(|r| **r != fx.roots[i])
            .cloned()
            .collect();
        let mut expected_sorted = expected;
        expected_sorted.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        assert_eq!(links, expected_sorted, "node {i} link set; {stats:?}");
        // Bounded: the dial count never explodes for a 4-validator set.
        assert!(stats.dials_started < 40, "node {i}: {stats:?}");
        if i != 0 {
            assert!(
                stats.hints_accepted > 0,
                "node {i} learned nothing: {stats:?}"
            );
        }
    }
}

#[test]
fn consensus_runs_over_the_dynamic_mesh_and_every_node_converges() {
    const N: usize = 4;
    const TARGET: u64 = 3;
    let fx = Arc::new(Fixture::new(N));
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let done = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..N {
        let fx = Arc::clone(&fx);
        let done = Arc::clone(&done);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),
                None => (bind().0, vec![addr0]),
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let mut node = fx.node(i);
            NodeRunner::new()
                .run(
                    &mut node,
                    &mut mesh,
                    TARGET,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(3),
                )
                .expect("node should finalize the target height");
            done.fetch_add(1, Ordering::SeqCst);
            serve_while(&node, &mut mesh, || done.load(Ordering::SeqCst) < N);
            (node.finalized_height(), node.commitment())
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for (height, commitment) in &results {
        assert_eq!(*height, TARGET);
        assert_eq!(*commitment, results[0].1, "honest nodes must agree");
    }
}

#[test]
fn a_late_node_catches_up_before_participating_then_joins_a_round() {
    const N: usize = 4;
    let fx = Arc::new(Fixture::new(N));
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let ready = Arc::new(AtomicUsize::new(0));
    let d_synced = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    // Three validators run to height 3 without the fourth.
    for i in 0..3 {
        let fx = Arc::clone(&fx);
        let ready = Arc::clone(&ready);
        let d_synced = Arc::clone(&d_synced);
        let done = Arc::clone(&done);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),
                None => (bind().0, vec![addr0]),
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let mut node = fx.node(i);
            let mut runner = NodeRunner::new();
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    3,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(2),
                )
                .expect("three of four validators are a quorum");
            ready.fetch_add(1, Ordering::SeqCst);
            // Stay a catch-up source while the late node syncs.
            serve_while(&node, &mut mesh, || !d_synced.load(Ordering::SeqCst));
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    5,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(2),
                )
                .expect("all four finalize height 5");
            done.fetch_add(1, Ordering::SeqCst);
            keep_running_while(&mut runner, &mut node, &mut mesh, || {
                done.load(Ordering::SeqCst) < N
            });
            block_at(&node, 5)
        }));
    }
    let late = {
        let fx = Arc::clone(&fx);
        let ready = Arc::clone(&ready);
        let d_synced = Arc::clone(&d_synced);
        let done = Arc::clone(&done);
        thread::spawn(move || {
            assert!(wait_until(Duration::from_secs(60), || ready
                .load(Ordering::SeqCst)
                == 3));
            let mut mesh = fx.mesh(3, bind().0, vec![addr0]);
            let mut node = fx.node(3);
            assert_eq!(node.finalized_height(), 0);
            let mut runner = NodeRunner::new();
            runner
                .catch_up(&mut node, &mut mesh, &Fixture::startup_with_links(3))
                .expect("a verified catch-up from the running validators");
            let caught_up_to = node.finalized_height();
            d_synced.store(true, Ordering::SeqCst);
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    5,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(3),
                )
                .expect("the caught-up node joins and finalizes height 5");
            done.fetch_add(1, Ordering::SeqCst);
            keep_running_while(&mut runner, &mut node, &mut mesh, || {
                done.load(Ordering::SeqCst) < N
            });
            (caught_up_to, block_at(&node, 5))
        })
    };
    let (caught_up_to, late_block) = late.join().unwrap();
    assert!(
        caught_up_to >= 3,
        "must have applied verified history before any round: {caught_up_to}"
    );
    for h in handles {
        let block = h.join().unwrap();
        assert_eq!(block, late_block, "late node agrees bit for bit");
    }
}

#[test]
fn a_node_that_starts_stale_repairs_itself_by_resyncing_when_it_sees_a_higher_height() {
    // D skips startup catch-up entirely (confirmations = 0) and starts a round
    // at height 1 while A, B and C, a quorum, are already at height 3 and keep
    // finalizing. D must notice, from authenticated validator messages for a
    // higher height, that it is behind, ask the delivering peer, apply only
    // blocks verified against the pinned set, and then finalize with the rest.
    const N: usize = 4;
    let fx = Arc::new(Fixture::new(N));
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let ready = Arc::new(AtomicUsize::new(0));
    let d_started = Arc::new(AtomicBool::new(false));
    let quorum_final = Arc::new(std::sync::Mutex::new(Vec::<(u64, [u8; 32])>::new()));
    let mut handles = Vec::new();
    for i in 0..3 {
        let fx = Arc::clone(&fx);
        let ready = Arc::clone(&ready);
        let d_started = Arc::clone(&d_started);
        let quorum_final = Arc::clone(&quorum_final);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),
                None => (bind().0, vec![addr0]),
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let mut node = fx.node(i);
            let mut runner = NodeRunner::new();
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    3,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(2),
                )
                .expect("three of four validators are a quorum");
            ready.fetch_add(1, Ordering::SeqCst);
            serve_while(&node, &mut mesh, || !d_started.load(Ordering::SeqCst));
            // Keep finalizing while D is stale, and keep serving blocks after.
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    8,
                    Duration::from_secs(90),
                    &Fixture::startup_with_links(2),
                )
                .expect("a quorum keeps finalizing without D");
            quorum_final
                .lock()
                .unwrap()
                .push((node.finalized_height(), node.commitment()));
            serve_while(&node, &mut mesh, || true);
            (node.finalized_height(), node.commitment())
        }));
    }
    let stale = {
        let fx = Arc::clone(&fx);
        let ready = Arc::clone(&ready);
        let d_started = Arc::clone(&d_started);
        thread::spawn(move || {
            assert!(wait_until(Duration::from_secs(60), || ready
                .load(Ordering::SeqCst)
                == 3));
            let mut mesh = fx.mesh(3, bind().0, vec![addr0]);
            let mut node = fx.node(3);
            assert_eq!(node.finalized_height(), 0);
            let mut runner = NodeRunner::new();
            d_started.store(true, Ordering::SeqCst);
            let startup = StartupSync {
                confirmations: 0, // deliberately skip startup catch-up
                min_links: 1,
                ..Fixture::startup_with_links(1)
            };
            runner
                .run(&mut node, &mut mesh, 8, Duration::from_secs(90), &startup)
                .expect("the stale node repairs itself and finalizes height 8");
            (node.finalized_height(), node.commitment())
        })
    };
    let (d_height, d_commitment) = stale.join().unwrap();
    assert_eq!(d_height, 8);
    // The stale node ended on exactly the chain the quorum finalized. (The
    // helpers keep serving blocks, so they are not joined.)
    assert!(wait_until(Duration::from_secs(30), || quorum_final
        .lock()
        .unwrap()
        .len()
        == 3));
    for (height, commitment) in quorum_final.lock().unwrap().iter() {
        assert_eq!(*height, 8);
        assert_eq!(*commitment, d_commitment, "bit-for-bit the same chain");
    }
    drop(handles);
}

/// Honest history from a real four-node run, for the catch-up negatives.
fn honest_history(fx: &Arc<Fixture>, target: u64) -> Vec<FinalizedBlock> {
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let done = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..4 {
        let fx = Arc::clone(fx);
        let done = Arc::clone(&done);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),
                None => (bind().0, vec![addr0]),
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let mut node = fx.node(i);
            NodeRunner::new()
                .run(
                    &mut node,
                    &mut mesh,
                    target,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(3),
                )
                .unwrap();
            done.fetch_add(1, Ordering::SeqCst);
            serve_while(&node, &mut mesh, || done.load(Ordering::SeqCst) < 4);
            node.history_since(0)
        }));
    }
    let mut histories: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    histories.swap_remove(0)
}

/// A real, admitted validator (index 3) that answers every sync request with
/// `respond(history)`; a fresh node (index 0) must then fail closed.
fn catch_up_against_hostile_peer(
    fx: &Arc<Fixture>,
    network_for_victim: [u8; 32],
    respond: impl Fn(&[FinalizedBlock]) -> mini_consensus::StateSyncResponse + Send + 'static,
    history: Vec<FinalizedBlock>,
) -> (Result<(), mini_consensus::ConsensusError>, u64) {
    let (listener, addr) = bind();
    let stop = Arc::new(AtomicBool::new(false));
    let hostile = {
        let fx = Arc::clone(fx);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut mesh = fx.mesh(3, listener, Vec::new());
            while !stop.load(Ordering::SeqCst) {
                for event in mesh.poll() {
                    if let MeshEvent::SyncRequest { from, .. } = event {
                        mesh.send_sync_response(&from, respond(&history));
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        })
    };
    let mut mesh = fx.mesh_with(
        0,
        bind().0,
        vec![addr],
        Fixture::limits(),
        network_for_victim,
    );
    let mut node = fx.node(0);
    let startup = StartupSync {
        confirmations: 1,
        min_links: 1,
        max_attempts: 4,
        followup_interval: Duration::from_millis(60),
        request_timeout: Duration::from_millis(500),
        overall_timeout: Duration::from_secs(4),
        // Degraded mode is ON here on purpose: a hostile peer's answer must
        // not count as a verified source, so none of these may finish.
        allow_degraded: true,
        degraded_after: Duration::from_millis(300),
    };
    let result = NodeRunner::new().catch_up(&mut node, &mut mesh, &startup);
    stop.store(true, Ordering::SeqCst);
    hostile.join().unwrap();
    (result, node.finalized_height())
}

#[test]
fn catch_up_fails_closed_against_a_bad_qc_wrong_network_or_unavailable_peer() {
    let fx = Arc::new(Fixture::new(4));
    let history = honest_history(&fx, 2);
    assert!(history.len() >= 2);

    // 1. Genuine blocks whose QC has been stripped below quorum.
    let (result, height) = catch_up_against_hostile_peer(
        &fx,
        NETWORK,
        |history| {
            let mut blocks = history.to_vec();
            blocks[0].qc.votes.truncate(1);
            mini_consensus::StateSyncResponse::blocks(NETWORK, blocks)
        },
        history.clone(),
    );
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0, "a bad QC must never advance the node");

    // 2. A peer that claims the request was for another network.
    let (result, height) = catch_up_against_hostile_peer(
        &fx,
        NETWORK,
        |_| mini_consensus::StateSyncResponse::wrong_network([9; 32]),
        history.clone(),
    );
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0);

    // 3. A response that is bound to a different network than the node's.
    let (result, height) = catch_up_against_hostile_peer(
        &fx,
        NETWORK,
        |history| mini_consensus::StateSyncResponse::blocks([7; 32], history.to_vec()),
        history.clone(),
    );
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0);

    // 4. A peer that says it cannot serve at all.
    let (result, height) = catch_up_against_hostile_peer(
        &fx,
        NETWORK,
        |_| mini_consensus::StateSyncResponse::unavailable(NETWORK, 5, 9),
        history.clone(),
    );
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0);

    // 5. A node on another network never admits the peer at all: no link,
    //    no peer to confirm anything, so it fails closed rather than starting.
    let (result, height) = catch_up_against_hostile_peer(
        &fx,
        [0x55; 32],
        |history| mini_consensus::StateSyncResponse::blocks(NETWORK, history.to_vec()),
        history,
    );
    assert!(result.is_err(), "wrong-network admission must not succeed");
    assert_eq!(height, 0);
}

#[test]
fn an_equivocating_validator_is_detected_and_its_proof_reaches_every_honest_node() {
    const N: usize = 4;
    const HONEST: usize = 3;
    let fx = Arc::new(Fixture::new(N));
    let (listener0, addr0) = bind();
    let mut listener0 = Some(listener0);
    let e_voted = Arc::new(AtomicBool::new(false));
    let have_proof = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..HONEST {
        let fx = Arc::clone(&fx);
        let e_voted = Arc::clone(&e_voted);
        let have_proof = Arc::clone(&have_proof);
        let listener = listener0.take().filter(|_| i == 0);
        handles.push(thread::spawn(move || {
            let (listener, bootstrap) = match listener {
                Some(l) => (l, Vec::new()),
                None => (bind().0, vec![addr0]),
            };
            let mut mesh = fx.mesh(i, listener, bootstrap);
            let mut node = fx.node(i);
            let mut runner = NodeRunner::new();
            // Hold the round until the equivocator has spoken, keeping its
            // votes (this host polls the mesh itself, then stages them).
            while !e_voted.load(Ordering::SeqCst) {
                for event in mesh.poll() {
                    if let MeshEvent::Consensus { msg, .. } = event {
                        runner.stage(msg);
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
            runner
                .run(
                    &mut node,
                    &mut mesh,
                    3,
                    Duration::from_secs(60),
                    &Fixture::startup_with_links(3),
                )
                .expect("three honest validators of four are a quorum");
            let offender = fx.roots[3].clone();
            let mut counted = false;
            let deadline = Instant::now() + Duration::from_secs(30);
            while Instant::now() < deadline && have_proof.load(Ordering::SeqCst) < HONEST {
                mesh.poll();
                if !counted && mesh.equivocations().is_proven_faulty(&offender) {
                    counted = true;
                    have_proof.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(1));
            }
            (
                mesh.equivocations().is_proven_faulty(&offender),
                mesh.is_locally_suppressed(&offender),
                mesh.stats().votes_suppressed,
                node.validators().len(),
                mesh.proposed_exclusion_set().map(|s| s.len()).ok(),
            )
        }));
    }
    let equivocator = {
        let fx = Arc::clone(&fx);
        let e_voted = Arc::clone(&e_voted);
        let have_proof = Arc::clone(&have_proof);
        thread::spawn(move || {
            let mut mesh = fx.mesh(3, bind().0, vec![addr0]);
            assert!(wait_until(Duration::from_secs(30), || {
                mesh.poll();
                mesh.link_roots().len() == HONEST
            }));
            let device = device_copy(seed(3));
            let root = fx.roots[3].clone();
            for height in 1..=3u64 {
                let a = sign_vote(VoteKind::Prevote, height, 0, [0xAA; 32], &root, &device);
                let b = sign_vote(VoteKind::Prevote, height, 0, [0xBB; 32], &root, &device);
                mesh.broadcast(&ConsensusMessage::Vote(a));
                // The conflicting vote goes to ONE honest node only, so the
                // others must hear of it from evidence gossip or relay.
                mesh.send_to(&fx.roots[0], &ConsensusMessage::Vote(b));
            }
            e_voted.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline && have_proof.load(Ordering::SeqCst) < HONEST {
                mesh.poll();
                thread::sleep(Duration::from_millis(1));
            }
        })
    };
    for (i, h) in handles.into_iter().enumerate() {
        let (proven, suppressed, votes_suppressed, set_len, would_be) = h.join().unwrap();
        assert!(proven, "honest node {i} never held a verified proof");
        // The default policy only records and surfaces: nobody is excluded.
        assert!(!suppressed, "node {i}: default policy must not suppress");
        assert_eq!(votes_suppressed, 0);
        assert_eq!(set_len, N, "the node's validator set is untouched");
        assert_eq!(
            would_be,
            Some(N - 1),
            "informational set only, never adopted"
        );
    }
    equivocator.join().unwrap();
}

// ---- Codex P2 regressions (D-0730) ----------------------------------------

use mini_consensus::mesh::serve_sync_request_with_budget;
use mini_consensus::{StateSyncRequest, StateSyncResponse};
use std::sync::Mutex;

type Responder = dyn Fn(&StateSyncRequest) -> StateSyncResponse + Send + Sync;

/// A real, admitted validator thread that answers every sync request with
/// `respond` (subject to the mesh's own per-link rate limit).
struct ScriptedPeer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

fn scripted_peer(
    fx: &Arc<Fixture>,
    idx: usize,
    limits: MeshLimits,
    respond: Arc<Responder>,
) -> ScriptedPeer {
    let (listener, addr) = bind();
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let fx = Arc::clone(fx);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut mesh = fx.mesh_with(idx, listener, Vec::new(), limits, NETWORK);
            while !stop.load(Ordering::SeqCst) {
                for event in mesh.poll() {
                    if let MeshEvent::SyncRequest { from, request } = event {
                        mesh.send_sync_response(&from, respond(&request));
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        })
    };
    ScriptedPeer { addr, stop, handle }
}

fn finish(peers: Vec<ScriptedPeer>) {
    for p in &peers {
        p.stop.store(true, Ordering::SeqCst);
    }
    for p in peers {
        p.handle.join().unwrap();
    }
}

fn victim_catch_up(
    fx: &Arc<Fixture>,
    peers: &[&ScriptedPeer],
    cfg: &StartupSync,
) -> (Result<(), mini_consensus::ConsensusError>, u64) {
    let mut mesh = fx.mesh(0, bind().0, peers.iter().map(|p| p.addr).collect());
    let mut node = fx.node(0);
    let result = NodeRunner::new().catch_up(&mut node, &mut mesh, cfg);
    (result, node.finalized_height())
}

fn quick_cfg() -> StartupSync {
    StartupSync {
        confirmations: 1,
        min_links: 1,
        max_attempts: 12,
        followup_interval: Duration::from_millis(60),
        request_timeout: Duration::from_millis(500),
        overall_timeout: Duration::from_secs(8),
        // Strict: the lockout assertions below are about full confirmation.
        allow_degraded: false,
        degraded_after: Duration::from_secs(5),
    }
}

/// Like [`quick_cfg`] but allowed to finish degraded after a short wait.
fn degraded_cfg() -> StartupSync {
    StartupSync {
        allow_degraded: true,
        degraded_after: Duration::from_millis(400),
        ..quick_cfg()
    }
}

fn blocks_after(history: &[FinalizedBlock], from: u64) -> Vec<FinalizedBlock> {
    history
        .iter()
        .filter(|b| b.header.height > from)
        .cloned()
        .collect()
}

#[test]
fn one_root_answering_empty_forever_never_completes_catch_up() {
    let fx = Arc::new(Fixture::new(4));
    let liar = scripted_peer(
        &fx,
        3,
        Fixture::limits(),
        Arc::new(|_| StateSyncResponse::blocks(NETWORK, Vec::new())),
    );
    let (result, height) = victim_catch_up(&fx, &[&liar], &quick_cfg());
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0);
    finish(vec![liar]);
}

#[test]
fn a_single_verified_peer_lets_catch_up_finish_degraded_and_the_outcome_says_so() {
    // The Founder's objection to the f+1 lockout (D-0770 item 6): with four
    // validators and only one reachable, a node must still be able to start.
    let fx = Arc::new(Fixture::new(4));
    let history = honest_history(&fx, 2);
    let serves = history.clone();
    let only = scripted_peer(
        &fx,
        3,
        Fixture::limits(),
        Arc::new(move |req| {
            StateSyncResponse::blocks(NETWORK, blocks_after(&serves, req.from_height))
        }),
    );
    let mut mesh = fx.mesh(0, bind().0, vec![only.addr]);
    let mut node = fx.node(0);
    let mut runner = NodeRunner::new();
    runner
        .catch_up(&mut node, &mut mesh, &degraded_cfg())
        .expect("one verified peer is enough in degraded mode");
    // It really did take the verified blocks from that one peer...
    assert_eq!(
        node.finalized_height(),
        history.last().unwrap().header.height
    );
    // ...and the outcome records that freshness was NOT fully confirmed.
    match runner.catch_up_outcome() {
        Some(mini_consensus::mesh::CatchUpOutcome::Degraded {
            confirmations,
            required,
        }) => assert!(confirmations < required, "{confirmations} < {required}"),
        other => panic!("expected a degraded outcome, got {other:?}"),
    }
    finish(vec![only]);
}

#[test]
fn degraded_mode_still_refuses_a_peer_that_serves_nothing_verified() {
    // A peer that is silent or only unavailable never becomes a verified
    // source, so degraded mode cannot be used to skip catch-up entirely.
    let fx = Arc::new(Fixture::new(4));
    let silent = scripted_peer(
        &fx,
        3,
        Fixture::limits(),
        Arc::new(|_| StateSyncResponse::unavailable(NETWORK, 5, 9)),
    );
    let (result, height) = victim_catch_up(&fx, &[&silent], &degraded_cfg());
    assert_eq!(
        result,
        Err(mini_consensus::ConsensusError::StartupSyncFailed)
    );
    assert_eq!(height, 0);
    finish(vec![silent]);
}

#[test]
fn distinct_roots_confirming_complete_catch_up() {
    let fx = Arc::new(Fixture::new(4));
    let empty: Arc<Responder> = Arc::new(|_| StateSyncResponse::blocks(NETWORK, Vec::new()));
    let a = scripted_peer(&fx, 2, Fixture::limits(), Arc::clone(&empty));
    let b = scripted_peer(&fx, 3, Fixture::limits(), empty);
    let (result, _) = victim_catch_up(&fx, &[&a, &b], &quick_cfg());
    assert_eq!(result, Ok(()));
    finish(vec![a, b]);
}

#[test]
fn progress_resets_confirmations_and_a_rate_limited_follow_up_is_retried() {
    let fx = Arc::new(Fixture::new(4));
    let history = honest_history(&fx, 2);
    // `stale` always says "nothing further"; `honest` serves the history.
    let mut idx = [2usize, 3usize];
    idx.sort_by(|a, b| fx.roots[*a].as_str().cmp(fx.roots[*b].as_str()));
    let seen_by_stale: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let stale = {
        let seen = Arc::clone(&seen_by_stale);
        // Sorts first, so the victim asks it first (at height 0).
        scripted_peer(
            &fx,
            idx[0],
            Fixture::limits(),
            Arc::new(move |req| {
                seen.lock().unwrap().push(req.from_height);
                StateSyncResponse::blocks(NETWORK, Vec::new())
            }),
        )
    };
    // The honest peer's sync rate limit (300 ms) is slower than the victim's
    // first follow-up, which the mesh therefore drops: the victim must retry
    // after a cooldown instead of blacklisting an honest peer.
    let mut slow = Fixture::limits();
    slow.sync_serve_interval = Duration::from_millis(300);
    let hist = history.clone();
    let honest = scripted_peer(
        &fx,
        idx[1],
        slow,
        Arc::new(move |req| {
            StateSyncResponse::blocks(NETWORK, blocks_after(&hist, req.from_height))
        }),
    );
    let (result, height) = victim_catch_up(&fx, &[&stale, &honest], &quick_cfg());
    assert_eq!(
        result,
        Ok(()),
        "an honest, rate-limited peer must not be blacklisted"
    );
    assert_eq!(height, 2);
    // The stale peer's earlier answer was about height 0; after progress it
    // had to be asked again at the new height.
    assert!(
        seen_by_stale.lock().unwrap().contains(&2),
        "progress must reset confirmations: {:?}",
        seen_by_stale.lock().unwrap()
    );
    finish(vec![stale, honest]);
}

#[test]
fn a_retained_suffix_is_served_in_byte_bounded_pages() {
    let fx = Arc::new(Fixture::new(4));
    let history = honest_history(&fx, 2);
    assert_eq!(history.len(), 2);
    let budget = history[0].to_wire_bytes().unwrap().len() + 300;
    assert!(budget < 2 * history[1].to_wire_bytes().unwrap().len());
    let stop = Arc::new(AtomicBool::new(false));
    let pages_over_one_block = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    let mut addrs = Vec::new();
    for idx in [2usize, 3usize] {
        let (listener, addr) = bind();
        addrs.push(addr);
        let fx = Arc::clone(&fx);
        let stop = Arc::clone(&stop);
        let history = history.clone();
        handles.push(thread::spawn(move || {
            let mut mesh = fx.mesh_with(idx, listener, Vec::new(), Fixture::limits(), NETWORK);
            let mut node = fx.node(idx);
            node.catch_up(history).expect("verified history");
            while !stop.load(Ordering::SeqCst) {
                for event in mesh.poll() {
                    if let MeshEvent::SyncRequest { from, request } = event {
                        serve_sync_request_with_budget(&node, &mut mesh, &from, request, budget);
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
        }));
    }
    let mut mesh = fx.mesh(0, bind().0, addrs);
    let mut node = fx.node(0);
    let result = NodeRunner::new().catch_up(&mut node, &mut mesh, &quick_cfg());
    stop.store(true, Ordering::SeqCst);
    for h in handles {
        h.join().unwrap();
    }
    let _ = pages_over_one_block;
    assert_eq!(result, Ok(()));
    assert_eq!(
        node.finalized_height(),
        2,
        "paged across two one-block responses"
    );
}

#[test]
fn a_peer_hammering_the_same_old_height_is_throttled_and_struck_without_cloning() {
    let fx = Arc::new(Fixture::new(4));
    let history = honest_history(&fx, 2);
    let (listener, addr) = bind();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let fx = Arc::clone(&fx);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let limits = MeshLimits {
                sync_serve_interval: Duration::from_millis(1),
                ..Fixture::limits()
            };
            let mut mesh = fx.mesh_with(1, listener, Vec::new(), limits, NETWORK);
            let mut node = fx.node(1);
            node.catch_up(history).expect("verified history");
            while !stop.load(Ordering::SeqCst) {
                for event in mesh.poll() {
                    if let MeshEvent::SyncRequest { from, request } = event {
                        mini_consensus::mesh::serve_sync_request(&node, &mut mesh, &from, request);
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
            mesh.stats().clone()
        })
    };
    let mut attacker = fx.mesh(2, bind().0, vec![addr]);
    assert!(wait_until(Duration::from_secs(20), || {
        attacker.poll();
        attacker.link_roots().len() == 1
    }));
    let server_root = fx.roots[1].clone();
    let mut answered = 0usize;
    for _ in 0..60 {
        attacker.send_sync_request(
            &server_root,
            StateSyncRequest {
                network_id: NETWORK,
                from_height: 0,
            },
        );
        for _ in 0..4 {
            for event in attacker.poll() {
                if matches!(event, MeshEvent::SyncResponse { .. }) {
                    answered += 1;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
    stop.store(true, Ordering::SeqCst);
    let stats = server.join().unwrap();
    // The first request plus the bounded retries are served; the hammering is
    // rejected before any block is cloned, and the link is struck shut.
    assert!((2..=4).contains(&answered), "answered {answered}");
    assert!(stats.sync_requests_served <= 4, "{stats:?}");
    // Most of the 60 requests must be rejected; the exact count depends on
    // scheduling (the link is struck shut mid-run, so later sends may never
    // arrive), so the floor leaves headroom for a loaded CI runner.
    assert!(stats.sync_requests_rejected >= 40, "{stats:?}");
    assert!(stats.sync_blocks_cloned <= 4 * 2, "{stats:?}");
    assert!(stats.links_closed_for_misbehaviour >= 1, "{stats:?}");
}
