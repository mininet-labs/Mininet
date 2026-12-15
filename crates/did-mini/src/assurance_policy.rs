//! `AssurancePolicy` -- a typed, opt-in, fail-closed gate over
//! [`KelAssurance`] (audit #12 F4, invariant M3; R9, D-0740).
//!
//! [`assess_kel_assurance`] classifies; nothing ever *required* a level.
//! This module is the requirement. It is deliberately a pure function of
//! the identity's own signed KEL (D-0459), the VERIFIER's own pins,
//! duplicity registry and false-attestation registry, and witness evidence
//! checked against the policy the KEL itself declares. There is no field
//! through which a caller can hand in an already-computed level or a
//! witness policy, so a caller cannot raise assurance, only present
//! evidence that is then verified.
//!
//! The gate can only make a decision STRICTER: it either admits evidence
//! the caller's existing rules already admit, or refuses it with a typed
//! [`GateRefusal`]. It never admits anything the caller refused. No
//! balance, stake or payment appears in any input (P1, Directive 16).
//! Unaudited; D-0047 still gates any high-value dependence on this layer.

use crate::assurance::{assess_kel_assurance, KelAssurance, WitnessEvidence};
use crate::duplicity::DuplicityRegistry;
use crate::error::IdentityError;
use crate::false_attestation::{cap_assurance, FalseAttestationRegistry};
use crate::freshness::FreshnessPins;
use crate::kel::Kel;
use crate::Did;

impl KelAssurance {
    /// Strength ordering for gating: `Direct` < `Pinned` < `Witnessed` <
    /// `WitnessedRecent`. `DuplicityDetected` has NO rank: it satisfies no
    /// requirement.
    pub fn rank(self) -> Option<u8> {
        match self {
            KelAssurance::Direct => Some(0),
            KelAssurance::Pinned => Some(1),
            KelAssurance::Witnessed => Some(2),
            KelAssurance::WitnessedRecent => Some(3),
            KelAssurance::DuplicityDetected => None,
        }
    }

    /// Whether this level satisfies a requirement of `required`.
    pub fn meets(self, required: KelAssurance) -> bool {
        match (self.rank(), required.rank()) {
            (Some(have), Some(need)) => have >= need,
            _ => false,
        }
    }
}

/// What to do with one piece of evidence that fails the gate. Both
/// variants fail closed; neither admits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateAction {
    /// Do not count this evidence; report it as refused.
    Exclude,
    /// Refuse the whole decision.
    RefuseDecision,
}

/// A required minimum assurance for an authority decision. Every field
/// fails closed; the default for a decision is NO policy (`None`), which
/// is today's behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssurancePolicy {
    required: KelAssurance,
    /// Freshness window for witness receipts, in epochs.
    pub max_epoch_age: u64,
    /// The verifier's own current epoch.
    pub now_epoch: u64,
    /// Action when assurance cannot be established (KEL invalid, or
    /// witness evidence presented but rejected).
    pub on_unknown: GateAction,
    /// Action when the KEL is behind the verifier's own pin.
    pub on_stale: GateAction,
    /// Action on known duplicity.
    pub on_duplicity: GateAction,
    /// Additionally refuse (not merely cap) an identity with a recorded
    /// false-attestation proof. Default `false`: cap only.
    pub refuse_proven_false_attesters: bool,
}

impl AssurancePolicy {
    /// A policy requiring at least `required`. `DuplicityDetected` is not
    /// a level anyone can require.
    pub fn new(
        required: KelAssurance,
        now_epoch: u64,
        max_epoch_age: u64,
    ) -> Result<Self, IdentityError> {
        if required.rank().is_none() {
            return Err(IdentityError::UnrequirableAssuranceLevel);
        }
        Ok(AssurancePolicy {
            required,
            max_epoch_age,
            now_epoch,
            on_unknown: GateAction::Exclude,
            on_stale: GateAction::Exclude,
            on_duplicity: GateAction::Exclude,
            refuse_proven_false_attesters: false,
        })
    }

    pub fn required(&self) -> KelAssurance {
        self.required
    }
}

/// Why the gate refused. Stable snake_case via [`Self::code`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateRefusalReason {
    /// Established assurance is below the requirement.
    BelowRequired {
        required: KelAssurance,
        actual: KelAssurance,
        capped_by_false_attestation: bool,
    },
    /// KEL behind this verifier's pin.
    Stale { pinned: u64, got: u64 },
    /// Known duplicity against the identity or an appointed witness.
    DuplicityDetected,
    /// Assurance could not be established.
    Unknown(IdentityError),
    /// A recorded false-attestation proof and the policy refuses those.
    ProvenFalseAttester,
}

impl GateRefusalReason {
    pub fn code(&self) -> &'static str {
        match self {
            Self::BelowRequired { .. } => "below_required_assurance",
            Self::Stale { .. } => "stale_kel",
            Self::DuplicityDetected => "duplicity_detected",
            Self::Unknown(_) => "assurance_unknown",
            Self::ProvenFalseAttester => "proven_false_attester",
        }
    }
}

/// A typed, explainable refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRefusal {
    pub identity: Did,
    pub reason: GateRefusalReason,
    pub action: GateAction,
}

/// The gate's verdict for one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Admit(KelAssurance),
    Refuse(GateRefusal),
}

/// Everything the gate reads besides the KEL: the verifier's OWN state.
#[derive(Debug)]
pub struct VerifierState<'a> {
    pub pins: &'a mut FreshnessPins,
    pub duplicity: &'a DuplicityRegistry,
    pub false_attestations: &'a FalseAttestationRegistry,
}

/// Evaluate `policy` for the identity whose KEL is `kel`. `witnessing`
/// is evidence to be verified against the KEL's own declared policy.
/// Advances `state.pins` exactly as [`assess_kel_assurance`] does.
pub fn evaluate_assurance_gate(
    policy: &AssurancePolicy,
    kel: &Kel,
    state: VerifierState<'_>,
    witnessing: Option<WitnessEvidence<'_>>,
) -> GateDecision {
    let identity = kel.did();
    let refuse = |reason, action| {
        GateDecision::Refuse(GateRefusal {
            identity: identity.clone(),
            reason,
            action,
        })
    };
    let known_duplicity = state
        .duplicity
        .has_known_duplicity(&identity, kel.declared_witness_policy().as_ref());
    let witnessing = witnessing.map(|mut w| {
        w.now_epoch = policy.now_epoch;
        w.max_epoch_age = policy.max_epoch_age;
        w
    });
    let raw = match assess_kel_assurance(kel, state.pins, witnessing, known_duplicity) {
        Ok(a) => a,
        Err(IdentityError::StaleKel { pinned, got }) => {
            return refuse(GateRefusalReason::Stale { pinned, got }, policy.on_stale)
        }
        Err(e) => return refuse(GateRefusalReason::Unknown(e), policy.on_unknown),
    };
    if raw == KelAssurance::DuplicityDetected {
        return refuse(GateRefusalReason::DuplicityDetected, policy.on_duplicity);
    }
    let proven = state.false_attestations.has_proof_against(&identity);
    if proven && policy.refuse_proven_false_attesters {
        return refuse(GateRefusalReason::ProvenFalseAttester, GateAction::Exclude);
    }
    let actual = cap_assurance(raw, &identity, state.false_attestations);
    if !actual.meets(policy.required) {
        return refuse(
            GateRefusalReason::BelowRequired {
                required: policy.required,
                actual,
                capped_by_false_attestation: actual != raw,
            },
            GateAction::Exclude,
        );
    }
    GateDecision::Admit(actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::false_attestation::test_support::fixture;
    use crate::witness::{
        sign_witness_receipt, WitnessId, WitnessReceiptStatement, WitnessReceiptVersion,
        WitnessedEventCertificate,
    };
    use crate::Controller;
    use mini_crypto::SigningKey;

    fn run(
        policy: &AssurancePolicy,
        kel: &Kel,
        pins: &mut FreshnessPins,
        dup: &DuplicityRegistry,
        fa: &FalseAttestationRegistry,
        w: Option<WitnessEvidence<'_>>,
    ) -> GateDecision {
        evaluate_assurance_gate(
            policy,
            kel,
            VerifierState {
                pins,
                duplicity: dup,
                false_attestations: fa,
            },
            w,
        )
    }

    fn pol(level: KelAssurance) -> AssurancePolicy {
        AssurancePolicy::new(level, 1000, 10).unwrap()
    }

    fn witnessed_identity(
        epoch: u64,
    ) -> (Controller, WitnessId, SigningKey, WitnessedEventCertificate) {
        let wid = WitnessId(Controller::incept_single().unwrap().did());
        let key = SigningKey::generate().unwrap();
        let mut c = Controller::incept_single().unwrap();
        c.appoint_witnesses(vec![wid.0.clone()], 1).unwrap();
        let kel = c.kel();
        let head = kel.events().last().unwrap();
        let generation = kel.declared_witness_policy().unwrap().generation;
        let st = WitnessReceiptStatement {
            version: WitnessReceiptVersion::V1,
            identity: kel.did(),
            sequence: head.sn,
            event_digest: head.digest(),
            prior_event_digest: Some(head.prior.clone()),
            event_kind: (&head.kind).into(),
            witness_policy_generation: generation,
            witness_id: wid.clone(),
            observed_epoch: epoch,
        };
        let cert = WitnessedEventCertificate::assemble(
            kel.did(),
            head.sn,
            head.digest(),
            generation,
            vec![sign_witness_receipt(st, &key)],
        )
        .unwrap();
        (c, wid, key, cert)
    }

    #[test]
    fn duplicity_detected_is_not_a_requirable_level_and_ranks_nothing() {
        assert_eq!(
            AssurancePolicy::new(KelAssurance::DuplicityDetected, 0, 0),
            Err(IdentityError::UnrequirableAssuranceLevel)
        );
        assert!(!KelAssurance::DuplicityDetected.meets(KelAssurance::Direct));
        assert!(KelAssurance::WitnessedRecent.meets(KelAssurance::Witnessed));
        assert!(!KelAssurance::Direct.meets(KelAssurance::Pinned));
    }

    #[test]
    fn refuses_below_required_with_a_typed_reason_and_admits_at_or_above() {
        let alice = Controller::incept_single().unwrap();
        let (dup, fa) = (DuplicityRegistry::new(), FalseAttestationRegistry::new());
        let mut pins = FreshnessPins::new();
        let p = pol(KelAssurance::Pinned);
        // First sight: Direct, below Pinned.
        let d = run(&p, &alice.kel(), &mut pins, &dup, &fa, None);
        match d {
            GateDecision::Refuse(r) => {
                assert_eq!(r.identity, alice.did());
                assert_eq!(r.action, GateAction::Exclude);
                assert_eq!(
                    r.reason,
                    GateRefusalReason::BelowRequired {
                        required: KelAssurance::Pinned,
                        actual: KelAssurance::Direct,
                        capped_by_false_attestation: false
                    }
                );
                assert_eq!(r.reason.code(), "below_required_assurance");
            }
            other => panic!("expected refusal, got {other:?}"),
        }
        // Second sight: Pinned, meets it.
        assert_eq!(
            run(&p, &alice.kel(), &mut pins, &dup, &fa, None),
            GateDecision::Admit(KelAssurance::Pinned)
        );
        // Direct is satisfied by anything.
        let mut fresh = FreshnessPins::new();
        assert_eq!(
            run(
                &pol(KelAssurance::Direct),
                &alice.kel(),
                &mut fresh,
                &dup,
                &fa,
                None
            ),
            GateDecision::Admit(KelAssurance::Direct)
        );
    }

    #[test]
    fn stale_and_duplicity_fail_closed() {
        let mut alice = Controller::incept_single().unwrap();
        let (mut dup, fa) = (DuplicityRegistry::new(), FalseAttestationRegistry::new());
        let mut pins = FreshnessPins::new();
        let old = alice.kel();
        alice.rotate().unwrap();
        let p = pol(KelAssurance::Direct);
        assert!(matches!(
            run(&p, &alice.kel(), &mut pins, &dup, &fa, None),
            GateDecision::Admit(_)
        ));
        match run(&p, &old, &mut pins, &dup, &fa, None) {
            GateDecision::Refuse(r) => {
                assert_eq!(r.reason, GateRefusalReason::Stale { pinned: 1, got: 0 })
            }
            other => panic!("expected stale refusal, got {other:?}"),
        }
        // Known controller duplicity.
        let bob = Controller::incept_single().unwrap();
        let e_a = bob.kel().events()[0].clone();
        let mut e_b = e_a.clone();
        e_b.signatures.clear();
        e_b.kind = crate::EventKind::Interaction {
            anchors: vec![[1; 32]],
        };
        let proof = crate::ControllerDuplicityProof::assemble(bob.did(), e_a, e_b).unwrap();
        dup.record_controller_duplicity(proof);
        match run(&p, &bob.kel(), &mut FreshnessPins::new(), &dup, &fa, None) {
            GateDecision::Refuse(r) => assert_eq!(r.reason, GateRefusalReason::DuplicityDetected),
            other => panic!("expected duplicity refusal, got {other:?}"),
        }
    }

    #[test]
    fn caller_supplied_forged_witness_evidence_cannot_raise_assurance() {
        let (dup, fa) = (DuplicityRegistry::new(), FalseAttestationRegistry::new());
        // An identity that appointed nobody cannot be "witnessed" by
        // evidence about witnesses it never authorised.
        let plain = Controller::incept_single().unwrap();
        let (_, wid, key, cert) = witnessed_identity(995);
        let resolve = |id: &WitnessId| (*id == wid).then(|| key.verifying_key());
        let ev = WitnessEvidence {
            certificate: &cert,
            resolve_witness_key: &resolve,
            now_epoch: 0,
            max_epoch_age: u64::MAX,
        };
        match run(
            &pol(KelAssurance::WitnessedRecent),
            &plain.kel(),
            &mut FreshnessPins::new(),
            &dup,
            &fa,
            Some(ev),
        ) {
            GateDecision::Refuse(r) => assert!(matches!(r.reason, GateRefusalReason::Unknown(_))),
            other => panic!("expected refusal, got {other:?}"),
        }
        // A certificate signed under a key the verifier did not pin.
        let (c, _, _, cert2) = witnessed_identity(995);
        let resolve_none = |_: &WitnessId| None;
        let ev = WitnessEvidence {
            certificate: &cert2,
            resolve_witness_key: &resolve_none,
            now_epoch: 0,
            max_epoch_age: u64::MAX,
        };
        assert!(matches!(
            run(
                &pol(KelAssurance::Witnessed),
                &c.kel(),
                &mut FreshnessPins::new(),
                &dup,
                &fa,
                Some(ev)
            ),
            GateDecision::Refuse(GateRefusal {
                reason: GateRefusalReason::Unknown(_),
                ..
            })
        ));
    }

    #[test]
    fn witnessed_recent_is_admitted_when_fresh_and_refused_when_old() {
        let (dup, fa) = (DuplicityRegistry::new(), FalseAttestationRegistry::new());
        let (c, wid, key, cert) = witnessed_identity(995);
        let resolve = |id: &WitnessId| (*id == wid).then(|| key.verifying_key());
        let mk = || WitnessEvidence {
            certificate: &cert,
            resolve_witness_key: &resolve,
            now_epoch: 0,
            max_epoch_age: 0,
        };
        // The policy's own window (10) overrides the evidence's: 1000-995=5.
        assert_eq!(
            run(
                &pol(KelAssurance::WitnessedRecent),
                &c.kel(),
                &mut FreshnessPins::new(),
                &dup,
                &fa,
                Some(mk())
            ),
            GateDecision::Admit(KelAssurance::WitnessedRecent)
        );
        let strict = AssurancePolicy::new(KelAssurance::WitnessedRecent, 1000, 2).unwrap();
        match run(
            &strict,
            &c.kel(),
            &mut FreshnessPins::new(),
            &dup,
            &fa,
            Some(mk()),
        ) {
            GateDecision::Refuse(r) => assert_eq!(
                r.reason,
                GateRefusalReason::BelowRequired {
                    required: KelAssurance::WitnessedRecent,
                    actual: KelAssurance::Witnessed,
                    capped_by_false_attestation: false
                }
            ),
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_recorded_false_attestation_caps_assurance_and_can_optionally_refuse() {
        let mut f = fixture(100);
        let (a, s) = f.attest(0, 200);
        f.recover(false);
        let mut fa = FalseAttestationRegistry::new();
        let dup = DuplicityRegistry::new();
        fa.record(f.proof(a, s), 1, |i| f.resolve(i), &dup).unwrap();
        let kel = f.owner.kel();
        let mut pins = FreshnessPins::new();
        pins.check_and_pin(&kel).unwrap(); // would be Pinned without the cap
        match run(&pol(KelAssurance::Pinned), &kel, &mut pins, &dup, &fa, None) {
            GateDecision::Refuse(r) => assert_eq!(
                r.reason,
                GateRefusalReason::BelowRequired {
                    required: KelAssurance::Pinned,
                    actual: KelAssurance::Direct,
                    capped_by_false_attestation: true
                }
            ),
            other => panic!("expected refusal, got {other:?}"),
        }
        // Default: capped identity still meets a Direct requirement.
        assert!(matches!(
            run(&pol(KelAssurance::Direct), &kel, &mut pins, &dup, &fa, None),
            GateDecision::Admit(KelAssurance::Direct)
        ));
        let mut strict = pol(KelAssurance::Direct);
        strict.refuse_proven_false_attesters = true;
        assert!(matches!(
            run(&strict, &kel, &mut pins, &dup, &fa, None),
            GateDecision::Refuse(GateRefusal {
                reason: GateRefusalReason::ProvenFalseAttester,
                ..
            })
        ));
    }
}
