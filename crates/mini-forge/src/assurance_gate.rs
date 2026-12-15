//! Opt-in KEL-assurance gate on counting a release attester (R9, D-0740).
//!
//! **The authority decision gated:** whether an attestation counts toward a
//! release's independent-attester quorum in `verify_release_artifact_only` /
//! `verify_governed_release`. Chosen over governed-merge approvals because
//! release adoption is already a VERIFIER-LOCAL decision (timelock, rollback
//! pins, `FreshnessPolicy`), so verifier-local assurance state (pins,
//! duplicity and false-attestation registries) fits it; `resolve_project`'s
//! quorum is pure over the store so every replica resolves the same state,
//! and a gate reading one verifier's pins would break that determinism.
//!
//! Default behaviour is unchanged: the ungated functions pass no gate. The
//! gated entry points can only REMOVE attesters from the count (each with a
//! typed [`GateRefusal`]), never add one, and the ordinary floors
//! (`ADOPTION_MIN_ATTESTATIONS`, timelock, governance lineage) still run
//! first and unchanged. The level is derived from the attester's own signed
//! KEL in the oracle and the verifier's own state; the caller supplies only
//! witness EVIDENCE, which `did-mini` verifies against the policy the KEL
//! itself declares (D-0459). Nothing here reads a balance or stake.

use std::collections::BTreeMap;

use did_mini::{
    evaluate_assurance_gate, AssurancePolicy, Did, DuplicityRegistry, FalseAttestationRegistry,
    FreshnessPins, GateDecision, GateRefusal, VerifierState, WitnessEvidence, WitnessId,
    WitnessedEventCertificate,
};
use mini_crypto::VerifyingKey;
use mini_objects::ObjectId;
use mini_store::{Backend, Store};

use crate::oracle::IdentityOracle;
use crate::{ReleasePolicy, Result, VerifiedRelease};

/// The verifier's own gate state for one gated decision.
pub struct AttesterAssuranceGate<'a> {
    pub policy: AssurancePolicy,
    pub pins: &'a mut FreshnessPins,
    pub duplicity: &'a DuplicityRegistry,
    pub false_attestations: &'a FalseAttestationRegistry,
    /// Witness certificates by attester identity-root scid. Evidence only:
    /// verified against the attester's own declared policy.
    pub certificates: &'a BTreeMap<String, WitnessedEventCertificate>,
    /// The verifier's own witness-key binding.
    pub resolve_witness_key: &'a dyn Fn(&WitnessId) -> Option<VerifyingKey>,
}

impl std::fmt::Debug for AttesterAssuranceGate<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttesterAssuranceGate")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl AttesterAssuranceGate<'_> {
    /// `Ok(())` if the attester root meets the gate; otherwise the typed
    /// refusal. An attester the oracle holds no KEL for is refused as
    /// `Unknown`, never admitted.
    pub(crate) fn admit(
        &mut self,
        oracle: &dyn IdentityOracle,
        root: &Did,
    ) -> std::result::Result<(), GateRefusal> {
        let kel = oracle.kel(root).ok_or_else(|| GateRefusal {
            identity: root.clone(),
            reason: did_mini::GateRefusalReason::Unknown(did_mini::IdentityError::EmptyKel),
            action: self.policy.on_unknown,
        })?;
        let evidence = self
            .certificates
            .get(root.scid())
            .map(|certificate| WitnessEvidence {
                certificate,
                resolve_witness_key: self.resolve_witness_key,
                now_epoch: self.policy.now_epoch,
                max_epoch_age: self.policy.max_epoch_age,
            });
        match evaluate_assurance_gate(
            &self.policy,
            kel,
            VerifierState {
                pins: &mut *self.pins,
                duplicity: self.duplicity,
                false_attestations: self.false_attestations,
            },
            evidence,
        ) {
            GateDecision::Admit(_) => Ok(()),
            GateDecision::Refuse(r) => Err(r),
        }
    }
}

/// A release that passed every gate, plus the attesters the gate refused
/// (still possibly enough remained; refusals are never silent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedRelease {
    pub release: VerifiedRelease,
    pub refused: Vec<GateRefusal>,
}

/// [`crate::verify_release_artifact_only`] with the opt-in attester gate.
/// NOT sufficient for adoption (see that function).
pub fn verify_release_artifact_gated<B: Backend>(
    store: &Store<B>,
    oracle: &dyn IdentityOracle,
    release_id: &ObjectId,
    policy: &ReleasePolicy,
    gate: &mut AttesterAssuranceGate<'_>,
) -> Result<GatedRelease> {
    crate::verify_release_artifact_inner(store, oracle, release_id, policy, Some(gate))
        .map(|(release, refused)| GatedRelease { release, refused })
}

/// [`crate::verify_governed_release`] with the opt-in attester gate. All
/// ordinary floors and governance lineage checks run unchanged first.
pub fn verify_governed_release_gated<B: Backend>(
    store: &Store<B>,
    oracle: &dyn IdentityOracle,
    release_id: &ObjectId,
    project_id: &ObjectId,
    branch: &str,
    policy: &ReleasePolicy,
    gate: &mut AttesterAssuranceGate<'_>,
) -> Result<GatedRelease> {
    crate::verify_governed_release_inner(
        store,
        oracle,
        release_id,
        project_id,
        branch,
        policy,
        Some(gate),
    )
    .map(|(release, refused)| GatedRelease { release, refused })
}
