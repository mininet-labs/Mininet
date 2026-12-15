//! R9 (D-0740): the opt-in KEL-assurance gate on counting a release
//! attester. Real `mini-forge` governance/release paths, real KELs.

use std::collections::BTreeMap;

use did_mini::{
    AssurancePolicy, Capabilities, Controller, ControllerDuplicityProof, DuplicityRegistry,
    FalseAttestationProof, FalseAttestationRegistry, FreshnessPins, GateAction, GateRefusalReason,
    KelAssurance, WitnessId, WitnessJournal, WitnessObservation, WitnessUnavailabilityAttestation,
};
use mini_crypto::{HashAlgorithm, SigningKey};
use mini_forge::{
    approve, attest, commit, merge, project, propose, put_file, put_tree, release,
    verify_governed_release, verify_governed_release_gated, verify_release_artifact_gated,
    AttesterAssuranceGate, ForgeError, KelDirectory, Policy, ReleasePolicy, TreeEntry,
};
use mini_media::publish_media;
use mini_objects::ObjectId;
use mini_store::{MemoryBackend, Store};

fn identity_root(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

struct World {
    store: Store<MemoryBackend>,
    proj: ObjectId,
    rel: ObjectId,
    digest: [u8; 32],
    oracle: KelDirectory,
    policy: ReleasePolicy,
    attesters: Vec<(Controller, Controller)>,
}

/// A governed, merged, released project. `attesters` are NOT yet attested;
/// call `attest_all` / `attest_one`.
fn world(attester_roots: Vec<(Controller, Controller)>) -> World {
    let a = identity_root(10);
    let b = identity_root(50);
    let c = identity_root(90);
    let contrib = identity_root(130);
    let mut store = Store::new(MemoryBackend::new());
    let pol = Policy {
        min_approvals: 2,
        maintainers: vec![a.0.did(), b.0.did(), c.0.did()],
    };
    let proj = project(&mut store, &a.0.did(), &a.1, "mininet", &pol)
        .unwrap()
        .id()
        .clone();
    let f = put_file(&mut store, &contrib.0.did(), &contrib.1, b"change").unwrap();
    let t = put_tree(
        &mut store,
        &contrib.0.did(),
        &contrib.1,
        &[TreeEntry {
            name: "f.rs".into(),
            is_dir: false,
            target: f,
        }],
    )
    .unwrap();
    let head = commit(
        &mut store,
        &contrib.0.did(),
        &contrib.1,
        "change",
        &t,
        &[],
        100,
        1,
    )
    .unwrap();
    let pr = propose(
        &mut store,
        &contrib.0.did(),
        &contrib.1,
        &proj,
        "main",
        "ship",
        head.id(),
        &proj,
        200,
        1,
    )
    .unwrap();
    for (i, who) in [&a, &b].into_iter().enumerate() {
        approve(
            &mut store,
            &who.0.did(),
            &who.1,
            pr.id(),
            head.id(),
            true,
            300 + i as u64,
            1,
        )
        .unwrap();
    }
    merge(&mut store, &c.0.did(), &c.1, &proj, &proj, pr.id(), 400, 1).unwrap();
    let artifact = b"reproducible binary".to_vec();
    let digest = HashAlgorithm::Blake3.digest(&artifact);
    let manifest = publish_media(
        &mut store,
        &a.0.did(),
        &a.1,
        "application/octet-stream",
        &artifact,
        500,
        1,
    )
    .unwrap();
    let rel = release(
        &mut store,
        &a.0.did(),
        &a.1,
        "1.0.0",
        &proj,
        "main",
        head.id(),
        &manifest.id,
        digest,
        [9u8; 32],
        600,
        2,
    )
    .unwrap();
    let mut oracle = KelDirectory::new();
    for (r, d) in [&a, &b, &c, &contrib] {
        oracle.insert(r.kel());
        oracle.insert(d.kel());
    }
    World {
        store,
        proj,
        rel: rel.id().clone(),
        digest,
        oracle,
        policy: ReleasePolicy {
            min_attestations: 2,
            timelock_ms: 3_600_000,
            now_ms: 600 + 3_600_001,
        },
        attesters: attester_roots,
    }
}

impl World {
    fn attest_all(&mut self) {
        for (r, d) in &self.attesters {
            attest(&mut self.store, &r.did(), d, &self.rel, self.digest, 700, 1).unwrap();
            self.oracle.insert(r.kel());
            self.oracle.insert(d.kel());
        }
    }
}

struct Verifier {
    pins: FreshnessPins,
    dup: DuplicityRegistry,
    fa: FalseAttestationRegistry,
    certs: BTreeMap<String, did_mini::WitnessedEventCertificate>,
}

impl Verifier {
    fn new() -> Self {
        Verifier {
            pins: FreshnessPins::new(),
            dup: DuplicityRegistry::new(),
            fa: FalseAttestationRegistry::new(),
            certs: BTreeMap::new(),
        }
    }
}

fn run_gated(
    w: &World,
    v: &mut Verifier,
    policy: AssurancePolicy,
) -> Result<mini_forge::GatedRelease, ForgeError> {
    let resolve = |_: &WitnessId| None;
    let mut gate = AttesterAssuranceGate {
        policy,
        pins: &mut v.pins,
        duplicity: &v.dup,
        false_attestations: &v.fa,
        certificates: &v.certs,
        resolve_witness_key: &resolve,
    };
    verify_governed_release_gated(
        &w.store, &w.oracle, &w.rel, &w.proj, "main", &w.policy, &mut gate,
    )
}

fn three() -> Vec<(Controller, Controller)> {
    vec![identity_root(170), identity_root(210), identity_root(250)]
}

#[test]
fn default_behaviour_is_unchanged_and_a_direct_gate_matches_it_exactly() {
    let mut w = world(three());
    w.attest_all();
    let plain =
        verify_governed_release(&w.store, &w.oracle, &w.rel, &w.proj, "main", &w.policy).unwrap();
    assert_eq!(plain.attesters, 3);
    let mut v = Verifier::new();
    let gated = run_gated(
        &w,
        &mut v,
        AssurancePolicy::new(KelAssurance::Direct, 0, 0).unwrap(),
    )
    .unwrap();
    assert_eq!(gated.release, plain);
    assert!(gated.refused.is_empty());
}

#[test]
fn the_gate_refuses_below_required_with_typed_reasons_then_admits_once_pinned() {
    let mut w = world(three());
    w.attest_all();
    let mut v = Verifier::new();
    let pol = AssurancePolicy::new(KelAssurance::Pinned, 0, 0).unwrap();
    // First sight of every attester: Direct, below Pinned.
    match run_gated(&w, &mut v, pol) {
        Err(ForgeError::InsufficientAssuredAttesters {
            needed,
            got,
            refused,
        }) => {
            assert_eq!((needed, got), (2, 0));
            assert_eq!(refused.len(), 3);
            for r in &refused {
                assert_eq!(r.reason.code(), "below_required_assurance");
                assert_eq!(r.action, GateAction::Exclude);
            }
        }
        other => panic!("expected typed gate refusal, got {other:?}"),
    }
    // The verifier now holds its own pins; the same decision passes.
    let ok = run_gated(&w, &mut v, pol).unwrap();
    assert_eq!(ok.release.attesters, 3);
    assert!(ok.refused.is_empty());
}

#[test]
fn the_two_attestation_floor_still_holds_with_the_gate_on() {
    let mut w = world(three());
    w.attest_all();
    // Only one attester meets the gate: floor of 2 still refuses.
    let mut v = Verifier::new();
    v.pins.check_and_pin(&w.attesters[0].0.kel()).unwrap();
    v.pins.check_and_pin(&w.attesters[0].0.kel()).unwrap();
    let pol = AssurancePolicy::new(KelAssurance::Pinned, 0, 0).unwrap();
    // A fresh pins map was seeded only for attester 0 (pinned), the others
    // are first-sight Direct.
    assert!(matches!(
        run_gated(&w, &mut v, pol),
        Err(ForgeError::InsufficientAssuredAttesters {
            got: 1,
            needed: 2,
            ..
        })
    ));
    // The adoption floor itself cannot be weakened through the gated path.
    let mut weak = World {
        policy: ReleasePolicy {
            min_attestations: 1,
            ..w.policy.clone()
        },
        ..world(three())
    };
    weak.attest_all();
    let mut v2 = Verifier::new();
    assert_eq!(
        run_gated(
            &weak,
            &mut v2,
            AssurancePolicy::new(KelAssurance::Direct, 0, 0).unwrap()
        ),
        Err(ForgeError::BadObject)
    );
}

#[test]
fn the_gated_artifact_path_matches_the_governed_path_for_attester_counting() {
    let mut w = world(three());
    w.attest_all();
    let mut v = Verifier::new();
    let resolve = |_: &WitnessId| None;
    let mut gate = AttesterAssuranceGate {
        policy: AssurancePolicy::new(KelAssurance::Direct, 0, 0).unwrap(),
        pins: &mut v.pins,
        duplicity: &v.dup,
        false_attestations: &v.fa,
        certificates: &v.certs,
        resolve_witness_key: &resolve,
    };
    let g =
        verify_release_artifact_gated(&w.store, &w.oracle, &w.rel, &w.policy, &mut gate).unwrap();
    assert_eq!(g.release.attesters, 3);
}

#[test]
fn stale_and_duplicitous_attesters_fail_closed_and_decision_wide_refusal_is_typed() {
    let mut w = world(three());
    w.attest_all();
    let mut v = Verifier::new();
    // Attester 0: the verifier already pinned a HIGHER sn than the oracle's.
    let mut newer = w.attesters[0].0.kel();
    {
        let mut c = identity_root(170).0;
        c.rotate().unwrap();
        newer = if c.kel().events().len() > newer.events().len() {
            c.kel()
        } else {
            newer
        };
    }
    v.pins.check_and_pin(&newer).unwrap();
    // Attester 1: known controller duplicity.
    let k1 = w.attesters[1].0.kel();
    let e_a = k1.events()[0].clone();
    let mut e_b = e_a.clone();
    e_b.signatures.clear();
    e_b.kind = did_mini::EventKind::Interaction {
        anchors: vec![[1; 32]],
    };
    v.dup.record_controller_duplicity(
        ControllerDuplicityProof::assemble(w.attesters[1].0.did(), e_a, e_b).unwrap(),
    );
    let pol = AssurancePolicy::new(KelAssurance::Direct, 0, 0).unwrap();
    match run_gated(&w, &mut v, pol) {
        Err(ForgeError::InsufficientAssuredAttesters { got, refused, .. }) => {
            assert_eq!(got, 1);
            let codes: Vec<_> = refused.iter().map(|r| r.reason.code()).collect();
            assert!(codes.contains(&"stale_kel"), "{codes:?}");
            assert!(codes.contains(&"duplicity_detected"), "{codes:?}");
        }
        other => panic!("expected refusal, got {other:?}"),
    }
    // Decision-wide action on duplicity aborts with the typed refusal.
    let mut strict = pol;
    strict.on_duplicity = GateAction::RefuseDecision;
    let mut v2 = Verifier::new();
    v2.dup.record_controller_duplicity(
        ControllerDuplicityProof::assemble(w.attesters[1].0.did(), k1.events()[0].clone(), {
            let mut e = k1.events()[0].clone();
            e.signatures.clear();
            e.kind = did_mini::EventKind::Interaction {
                anchors: vec![[2; 32]],
            };
            e
        })
        .unwrap(),
    );
    match run_gated(&w, &mut v2, strict) {
        Err(ForgeError::AssuranceRefusedDecision(r)) => {
            assert_eq!(r.reason, GateRefusalReason::DuplicityDetected)
        }
        other => panic!("expected decision refusal, got {other:?}"),
    }
}

#[test]
fn caller_supplied_witness_evidence_cannot_raise_an_attesters_level() {
    let mut w = world(three());
    w.attest_all();
    // Attesters declared no witnesses; present a certificate anyway.
    let wid = WitnessId(Controller::incept_single().unwrap().did());
    let key = SigningKey::generate().unwrap();
    let mut other = Controller::incept_single().unwrap();
    other.appoint_witnesses(vec![wid.0.clone()], 1).unwrap();
    let mut j = WitnessJournal::new();
    let receipt = match j
        .observe_declared(&other.kel(), wid.clone(), &key, 5)
        .unwrap()
    {
        WitnessObservation::Accepted(r) => r,
        o => panic!("{o:?}"),
    };
    let cert = did_mini::WitnessedEventCertificate::assemble(
        other.did(),
        receipt.statement.sequence,
        receipt.statement.event_digest.clone(),
        receipt.statement.witness_policy_generation,
        vec![receipt],
    )
    .unwrap();
    let mut v = Verifier::new();
    for (r, _) in &w.attesters {
        v.certs.insert(r.did().scid().to_string(), cert.clone());
    }
    let resolve = move |id: &WitnessId| (*id == wid).then(|| key.verifying_key());
    let mut gate = AttesterAssuranceGate {
        policy: AssurancePolicy::new(KelAssurance::Witnessed, 10, 10).unwrap(),
        pins: &mut v.pins,
        duplicity: &v.dup,
        false_attestations: &v.fa,
        certificates: &v.certs,
        resolve_witness_key: &resolve,
    };
    match verify_governed_release_gated(
        &w.store, &w.oracle, &w.rel, &w.proj, "main", &w.policy, &mut gate,
    ) {
        Err(ForgeError::InsufficientAssuredAttesters {
            got: 0, refused, ..
        }) => {
            assert!(refused
                .iter()
                .all(|r| matches!(r.reason, GateRefusalReason::Unknown(_))));
        }
        other => panic!("expected Unknown refusals, got {other:?}"),
    }
}

/// A root that appointed a witness, then recovered, with a false claim.
fn falsely_attesting_root(
    seed: u8,
) -> (
    Controller,
    Controller,
    FalseAttestationProof,
    SigningKey,
    WitnessId,
) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    let wid = WitnessId(Controller::incept_single().unwrap().did());
    let wkey = SigningKey::generate().unwrap();
    root.appoint_witnesses(vec![wid.0.clone()], 1).unwrap();
    let mut j = WitnessJournal::new();
    let receipt = match j
        .observe_declared(&root.kel(), wid.clone(), &wkey, 100)
        .unwrap()
    {
        WitnessObservation::Accepted(r) => r,
        o => panic!("{o:?}"),
    };
    let kel = root.kel();
    let attesting_sn = kel.events().last().unwrap().sn;
    let generation = kel.declared_witness_policy().unwrap().generation;
    let att = WitnessUnavailabilityAttestation {
        identity: root.did(),
        witness_id: wid.clone(),
        witness_policy_generation: generation,
        first_unreachable_epoch: 0,
        last_attempt_epoch: 200,
    };
    let sigs = att.sign(&root);
    root.retire_witnesses().unwrap();
    let proof = FalseAttestationProof {
        controller_kel: root.kel(),
        attesting_sn,
        attestation: att,
        attestation_signatures: sigs,
        receipt,
    };
    (root, device, proof, wkey, wid)
}

#[test]
fn a_proven_false_attester_is_capped_out_of_a_pinned_gate_but_others_still_count() {
    let (r, d, proof, wkey, wid) = falsely_attesting_root(170);
    let mut w = world(vec![(r, d), identity_root(210), identity_root(250)]);
    w.attest_all();
    let mut v = Verifier::new();
    let resolve = |id: &WitnessId| (*id == wid).then(|| wkey.verifying_key());
    v.fa.record(proof, 1, resolve, &v.dup).unwrap();
    // Pin everyone first so the only difference is the cap.
    for (root, _) in &w.attesters {
        v.pins.check_and_pin(&root.kel()).unwrap();
    }
    let pol = AssurancePolicy::new(KelAssurance::Pinned, 0, 0).unwrap();
    let g = run_gated(&w, &mut v, pol).unwrap();
    assert_eq!(g.release.attesters, 2);
    assert_eq!(g.refused.len(), 1);
    match &g.refused[0].reason {
        GateRefusalReason::BelowRequired {
            capped_by_false_attestation,
            actual,
            ..
        } => {
            assert!(*capped_by_false_attestation);
            assert_eq!(*actual, KelAssurance::Direct);
        }
        other => panic!("{other:?}"),
    }
}
