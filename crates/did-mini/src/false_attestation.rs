//! `FalseAttestationProof` -- the dispute-resolution consequence for a
//! controller that signed a false [`WitnessUnavailabilityAttestation`]
//! (audit #12 F4, invariant M3; R9, D-0740).
//!
//! ## What a proof is
//!
//! D-0475's dead-witness recovery rests on the controller's OWN signed
//! claim that a named old witness was unreachable over a window of epochs.
//! A proof that the claim is false needs nothing new: the controller's
//! signed attestation, plus that same witness's own validly signed receipt
//! for an event of that same controller whose `observed_epoch` lies INSIDE
//! the claimed window. A witness cannot sign a receipt while unreachable,
//! so one of the two statements is wrong, and the controller's is the one
//! that was made to obtain recovery. No new cryptography: it composes
//! [`Kel::verify_message_at`], [`WitnessReceipt::verify`] and the
//! controller's own KEL.
//!
//! ## Consequence: loss of assurance only (D-0460, Directive 16)
//!
//! A verifier holding a valid proof (1) refuses that controller's
//! dead-witness recovery ([`verify_dead_witness_recovery_unless_proven_false`])
//! and (2) caps the identity's [`KelAssurance`] at
//! [`ASSURANCE_CAP_UNDER_FALSE_ATTESTATION`] ([`cap_assurance`]).
//! There is no stake, balance, payment or personhood effect anywhere.
//!
//! ## What this does NOT do
//!
//! - It cannot prove a claim TRUE. Absence of a proof means nothing.
//! - "Unreachable" is relative to the controller's vantage: a witness may
//!   have been reachable to a third party while partitioned from the
//!   controller. The receipt must be for the controller's own event, which
//!   narrows but does not remove that gap.
//! - `observed_epoch` is witness-self-reported. A witness may sign late,
//!   or a COMPROMISED witness may backdate a receipt for a real event of
//!   the controller and frame it. It cannot invent an event the controller
//!   never signed (the event must be in the controller's own KEL), and a
//!   witness this verifier holds an equivocation proof against is refused.
//! - Clock skew: honest epochs differ, so the receipt must be inside the
//!   window shrunk by [`FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS`] on each
//!   side; a verifier may use a larger margin, never a smaller one.
//! - The attestation signature is verified at the key state before the
//!   recovery rotation. A key retired by that rotation and compromised
//!   LATER can forge an attestation that verifies there
//!   ([`Kel::verify_message_at`] documents this); the proof would then
//!   incriminate an honest controller. This is why the consequence is a
//!   reversible loss of assurance, not exclusion or any penalty.
//! - No expiry or rehabilitation exists: a recorded proof is permanent in
//!   the registry. There is no rebuttal protocol.
//! - Unaudited; the registry is bounded and refuses when full (no
//!   eviction), so a flood of self-incriminating Sybil identities can fill
//!   it; callers should pre-filter to identities they track.

use std::collections::HashMap;

use mini_crypto::{HashAlgorithm, Multihash, Signature, SignatureSuite, VerifyingKey};

use crate::assurance::KelAssurance;
use crate::codec::{Reader, Writer};
use crate::duplicity::DuplicityRegistry;
use crate::error::{IdentityError, Result};
use crate::event::{EventKind, IndexedSig};
use crate::kel::Kel;
use crate::limits::{MAX_SIGNATURES, MAX_SIGNATURE_BYTES};
use crate::witness::{WitnessId, WitnessPolicy, WitnessReceipt, WitnessedEventCertificate};
use crate::witness_rotation::{
    is_policy_change, verify_dead_witness_recovery, DeadWitnessRecoveryPolicy,
    WitnessUnavailabilityAttestation,
};
use crate::Did;

/// Protocol floor for the clock-skew margin, in epochs, removed from each
/// end of the claimed window. RECOMMENDATION awaiting Founder confirmation.
pub const FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS: u64 = 1;
/// Highest assurance an identity with a recorded proof may be reported at.
/// RECOMMENDATION awaiting Founder confirmation.
pub const ASSURANCE_CAP_UNDER_FALSE_ATTESTATION: KelAssurance = KelAssurance::Direct;
/// Most identities the registry holds proofs for.
pub const FALSE_ATTESTATION_MAX_IDENTITIES: usize = 1024;
/// Most distinct attestations proven false per identity.
pub const FALSE_ATTESTATION_MAX_PER_IDENTITY: usize = 4;
/// Upper bound on one encoded proof.
pub const FALSE_ATTESTATION_MAX_PROOF_BYTES: usize = 1024 * 1024;

const PROOF_DOMAIN: &[u8] = b"did-mini/false-attestation-proof/v1";

/// A controller's signed unavailability attestation together with its
/// witness's own receipt inside the claimed window. See the module doc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FalseAttestationProof {
    /// The controller's KEL (self-certifying); must contain the recovery
    /// rotation at `attesting_sn + 1` and the receipt's event.
    pub controller_kel: Kel,
    /// Sequence whose key state signed the attestation (the state
    /// immediately before the witness-set-changing rotation).
    pub attesting_sn: u64,
    pub attestation: WitnessUnavailabilityAttestation,
    pub attestation_signatures: Vec<IndexedSig>,
    pub receipt: WitnessReceipt,
}

impl FalseAttestationProof {
    /// Verify offline. `resolve_witness_key` is the VERIFIER'S OWN
    /// witness-key binding (never carried by the proof). `margin_epochs`
    /// must be at least [`FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS`].
    pub fn verify(
        &self,
        margin_epochs: u64,
        resolve_witness_key: impl Fn(&WitnessId) -> Option<VerifyingKey>,
    ) -> Result<()> {
        if margin_epochs < FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS {
            return Err(IdentityError::FalseAttestationSkewMarginBelowFloor {
                floor: FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS,
                got: margin_epochs,
            });
        }
        let kel = &self.controller_kel;
        kel.verify()?;
        let a = &self.attestation;
        let st = &self.receipt.statement;
        let bad = IdentityError::FalseAttestationProofMalformed;

        if a.identity != kel.did() {
            return Err(bad("attestation names another identity"));
        }
        if st.identity != a.identity {
            return Err(bad("receipt is for another identity"));
        }
        if st.witness_id != a.witness_id {
            return Err(bad("receipt is from another witness"));
        }
        if st.witness_policy_generation != a.witness_policy_generation {
            return Err(bad("receipt is under another policy generation"));
        }
        if a.last_attempt_epoch < a.first_unreachable_epoch {
            return Err(bad("attestation window is inverted"));
        }

        // The attestation must be tied to a real witness-set change.
        let recovery_sn = self
            .attesting_sn
            .checked_add(1)
            .ok_or(bad("attesting sequence overflows"))?;
        let recovery = kel
            .events()
            .iter()
            .find(|e| e.sn == recovery_sn)
            .ok_or(bad("no event follows the attesting sequence"))?;
        if !matches!(recovery.kind, EventKind::Rotation(_)) {
            return Err(bad("the following event is not a rotation"));
        }
        let old_policy = kel
            .declared_witness_policy_at(self.attesting_sn)
            .ok_or(bad("no witness policy was in force at the attesting state"))?;
        let new_policy = kel.declared_witness_policy_at(recovery_sn);
        if !is_policy_change(&old_policy, new_policy.as_ref()) {
            return Err(IdentityError::NotAWitnessPolicyChange);
        }
        if old_policy.generation != a.witness_policy_generation {
            return Err(bad("attestation names another policy generation"));
        }
        if !old_policy.contains(&a.witness_id) {
            return Err(IdentityError::WitnessNotInPolicy);
        }

        kel.verify_message_at(self.attesting_sn, &a.encode(), &self.attestation_signatures)?;

        let key = resolve_witness_key(&st.witness_id).ok_or(IdentityError::UnresolvedWitnessKey)?;
        self.receipt.verify(&key)?;

        // The receipt must be for an event of THIS controller's own log
        // that already existed when the attestation was signed.
        if st.sequence > self.attesting_sn || kel.event_digest_at(st.sequence)? != st.event_digest {
            return Err(bad("receipt event is not in the controller's log"));
        }

        let lo = a.first_unreachable_epoch.saturating_add(margin_epochs);
        let hi = a.last_attempt_epoch.saturating_sub(margin_epochs);
        let e = st.observed_epoch;
        if lo > hi || e < lo || e > hi {
            return Err(IdentityError::ReceiptNotInsideClaimedWindow {
                receipt_epoch: e,
                first_unreachable_epoch: a.first_unreachable_epoch,
                last_attempt_epoch: a.last_attempt_epoch,
                margin_epochs,
            });
        }
        Ok(())
    }

    /// Dedup key: one entry per falsified attestation, whatever receipt
    /// was used to falsify it.
    fn key(&self) -> (String, String, u64, u64, u64) {
        let a = &self.attestation;
        (
            a.identity.as_str().to_string(),
            a.witness_id.0.as_str().to_string(),
            a.witness_policy_generation,
            a.first_unreachable_epoch,
            a.last_attempt_epoch,
        )
    }

    /// Canonical wire form (gossip-able like the other proofs).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(PROOF_DOMAIN);
        w.bytes(&self.controller_kel.to_bytes());
        w.u64(self.attesting_sn);
        w.bytes(&self.attestation.encode());
        w.u32(self.attestation_signatures.len() as u32);
        for s in &self.attestation_signatures {
            w.u32(s.index);
            w.u8(s.signature.suite().tag());
            w.bytes(&s.signature.to_bytes());
        }
        w.bytes(&self.receipt.encode());
        w.into_bytes()
    }

    /// Strict decode; does NOT verify (call [`Self::verify`]).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > FALSE_ATTESTATION_MAX_PROOF_BYTES {
            return Err(IdentityError::FalseAttestationProofMalformed(
                "proof exceeds size bound",
            ));
        }
        let mut r = Reader::new(bytes);
        let dom = r.bytes_limited("domain", PROOF_DOMAIN.len())?;
        if dom != PROOF_DOMAIN {
            return Err(IdentityError::BadEvent);
        }
        let kel_bytes = r.bytes_limited("kel", FALSE_ATTESTATION_MAX_PROOF_BYTES)?;
        let controller_kel = Kel::from_bytes(&kel_bytes)?;
        let attesting_sn = r.u64()?;
        let att_bytes = r.bytes_limited("attestation", 4096)?;
        let attestation = WitnessUnavailabilityAttestation::decode(&att_bytes)?;
        let n = r.u32()? as usize;
        if n > MAX_SIGNATURES {
            return Err(IdentityError::TooManyItems {
                field: "signatures",
                max: MAX_SIGNATURES,
                got: n,
            });
        }
        let mut attestation_signatures = Vec::with_capacity(n);
        for _ in 0..n {
            let index = r.u32()?;
            let suite = SignatureSuite::from_tag(r.u8()?)?;
            let sb = r.bytes_limited("signature", MAX_SIGNATURE_BYTES)?;
            attestation_signatures.push(IndexedSig {
                index,
                signature: Signature::from_suite_bytes(suite, &sb)?,
            });
        }
        let rb = r.bytes_limited("receipt", 8192)?;
        let receipt = WitnessReceipt::decode(&rb)?;
        if !r.finished() {
            return Err(IdentityError::TrailingBytes);
        }
        Ok(FalseAttestationProof {
            controller_kel,
            attesting_sn,
            attestation,
            attestation_signatures,
            receipt,
        })
    }

    /// Content id of the encoded proof.
    pub fn id(&self) -> Vec<u8> {
        Multihash::of(HashAlgorithm::Blake3, &self.encode()).to_bytes()
    }
}

/// Outcome of [`FalseAttestationRegistry::record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    /// The same falsified attestation was already recorded; no change.
    AlreadyKnown,
}

/// Local, bounded, deduplicated registry of verified proofs, kept
/// alongside [`DuplicityRegistry`]. Durable the same way the other proofs
/// are: persist [`Self::encoded_proofs`] and replay through
/// [`Self::record`], which re-verifies every proof.
#[derive(Debug, Default)]
pub struct FalseAttestationRegistry {
    by_identity: HashMap<Did, Vec<FalseAttestationProof>>,
}

impl FalseAttestationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify and record. A proof relying on a witness `duplicity` holds an
    /// equivocation proof against is refused. Never evicts.
    pub fn record(
        &mut self,
        proof: FalseAttestationProof,
        margin_epochs: u64,
        resolve_witness_key: impl Fn(&WitnessId) -> Option<VerifyingKey>,
        duplicity: &DuplicityRegistry,
    ) -> Result<RecordOutcome> {
        proof.verify(margin_epochs, resolve_witness_key)?;
        if duplicity
            .witness_equivocation_for(&proof.attestation.witness_id)
            .is_some()
        {
            return Err(IdentityError::FalseAttestationWitnessDistrusted);
        }
        let identity = proof.attestation.identity.clone();
        let key = proof.key();
        if let Some(existing) = self.by_identity.get(&identity) {
            if existing.iter().any(|p| p.key() == key) {
                return Ok(RecordOutcome::AlreadyKnown);
            }
            if existing.len() >= FALSE_ATTESTATION_MAX_PER_IDENTITY {
                return Err(IdentityError::FalseAttestationRegistryFull);
            }
        } else if self.by_identity.len() >= FALSE_ATTESTATION_MAX_IDENTITIES {
            return Err(IdentityError::FalseAttestationRegistryFull);
        }
        self.by_identity.entry(identity).or_default().push(proof);
        Ok(RecordOutcome::Recorded)
    }

    /// Whether a verified proof is held against `identity`.
    pub fn has_proof_against(&self, identity: &Did) -> bool {
        self.by_identity
            .get(identity)
            .is_some_and(|v| !v.is_empty())
    }

    /// Identities with at least one proof.
    pub fn identities(&self) -> usize {
        self.by_identity.len()
    }

    /// Total proofs held.
    pub fn len(&self) -> usize {
        self.by_identity.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_identity.is_empty()
    }

    /// Canonical encodings of every held proof, for durable storage.
    pub fn encoded_proofs(&self) -> Vec<Vec<u8>> {
        self.by_identity
            .values()
            .flat_map(|v| v.iter().map(FalseAttestationProof::encode))
            .collect()
    }
}

/// Cap `assurance` for an identity with a recorded proof. Only ever lowers
/// the level; `DuplicityDetected` is never raised.
pub fn cap_assurance(
    assurance: KelAssurance,
    identity: &Did,
    registry: &FalseAttestationRegistry,
) -> KelAssurance {
    match (assurance.rank(), registry.has_proof_against(identity)) {
        (Some(rank), true) if rank > ASSURANCE_CAP_UNDER_FALSE_ATTESTATION.rank().unwrap_or(0) => {
            ASSURANCE_CAP_UNDER_FALSE_ATTESTATION
        }
        _ => assurance,
    }
}

/// [`verify_dead_witness_recovery`], refused outright when `registry` holds
/// a valid proof against the recovering controller. The unchanged function
/// is not edited; this only adds a stricter pre-check.
pub fn verify_dead_witness_recovery_unless_proven_false(
    registry: &FalseAttestationRegistry,
    policy: &DeadWitnessRecoveryPolicy,
    old_policy: &WitnessPolicy,
    new_kel: &Kel,
    attestations: &[(WitnessUnavailabilityAttestation, Vec<IndexedSig>)],
    new_policy_certificate: Option<&WitnessedEventCertificate>,
    resolve_witness_key: impl Fn(&WitnessId) -> Option<VerifyingKey>,
) -> Result<()> {
    if registry.has_proof_against(&new_kel.did()) {
        return Err(IdentityError::DeadWitnessRecoveryRefusedProvenFalse);
    }
    verify_dead_witness_recovery(
        policy,
        old_policy,
        new_kel,
        attestations,
        new_policy_certificate,
        resolve_witness_key,
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::witness::{sign_witness_receipt, WitnessReceiptStatement};
    use crate::witness_state::{WitnessJournal, WitnessObservation};
    use crate::Controller;
    use mini_crypto::SigningKey;

    pub(crate) struct Fixture {
        pub owner: Controller,
        pub witness: WitnessId,
        pub witness_key: SigningKey,
        pub receipt: WitnessReceipt,
        pub attesting_sn: u64,
        pub generation: u64,
    }

    impl Fixture {
        pub(crate) fn resolve(&self, id: &WitnessId) -> Option<VerifyingKey> {
            (*id == self.witness).then(|| self.witness_key.verifying_key())
        }

        /// Attestation for `[first, last]` signed at the attesting state.
        /// Call BEFORE `recover`.
        pub(crate) fn attest(
            &self,
            first: u64,
            last: u64,
        ) -> (WitnessUnavailabilityAttestation, Vec<IndexedSig>) {
            let a = WitnessUnavailabilityAttestation {
                identity: self.owner.did(),
                witness_id: self.witness.clone(),
                witness_policy_generation: self.generation,
                first_unreachable_epoch: first,
                last_attempt_epoch: last,
            };
            let sigs = a.sign(&self.owner);
            (a, sigs)
        }

        pub(crate) fn recover(&mut self, retire: bool) {
            if retire {
                self.owner.retire_witnesses().unwrap();
            } else {
                let other = Controller::incept_single().unwrap().did();
                self.owner.appoint_witnesses(vec![other], 1).unwrap();
            }
        }

        pub(crate) fn proof(
            &self,
            a: WitnessUnavailabilityAttestation,
            sigs: Vec<IndexedSig>,
        ) -> FalseAttestationProof {
            FalseAttestationProof {
                controller_kel: self.owner.kel(),
                attesting_sn: self.attesting_sn,
                attestation: a,
                attestation_signatures: sigs,
                receipt: self.receipt.clone(),
            }
        }
    }

    /// A controller with one appointed witness whose receipt for the
    /// appointing event carries `receipt_epoch`. NOT yet recovered.
    pub(crate) fn fixture(receipt_epoch: u64) -> Fixture {
        let witness = WitnessId(Controller::incept_single().unwrap().did());
        let witness_key = SigningKey::generate().unwrap();
        let mut owner = Controller::incept_single().unwrap();
        owner.appoint_witnesses(vec![witness.0.clone()], 1).unwrap();
        let mut journal = WitnessJournal::new();
        let receipt = match journal
            .observe_declared(&owner.kel(), witness.clone(), &witness_key, receipt_epoch)
            .unwrap()
        {
            WitnessObservation::Accepted(r) => r,
            other => panic!("expected Accepted, got {other:?}"),
        };
        let kel = owner.kel();
        let policy = kel.declared_witness_policy().unwrap();
        let attesting_sn = kel.events().last().unwrap().sn;
        Fixture {
            owner,
            witness,
            witness_key,
            receipt,
            attesting_sn,
            generation: policy.generation,
        }
    }

    pub(crate) fn resign(f: &Fixture, mut st: WitnessReceiptStatement) -> WitnessReceipt {
        st.witness_id = f.witness.clone();
        sign_witness_receipt(st, &f.witness_key)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::witness::sign_witness_receipt;
    use crate::witness_state::WitnessEquivocationProof;
    use crate::Controller;
    use mini_crypto::SigningKey;

    const MARGIN: u64 = FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS;

    fn genuine() -> (Fixture, FalseAttestationProof) {
        let mut f = fixture(100);
        let (a, s) = f.attest(0, 200);
        f.recover(false);
        let p = f.proof(a, s);
        (f, p)
    }

    #[test]
    fn a_genuine_false_attestation_yields_a_verifiable_proof_and_caps_assurance() {
        let (f, p) = genuine();
        p.verify(MARGIN, |id| f.resolve(id)).unwrap();
        let mut reg = FalseAttestationRegistry::new();
        let dup = DuplicityRegistry::new();
        assert_eq!(
            reg.record(p, MARGIN, |id| f.resolve(id), &dup).unwrap(),
            RecordOutcome::Recorded
        );
        let id = f.owner.did();
        assert_eq!(
            cap_assurance(KelAssurance::WitnessedRecent, &id, &reg),
            KelAssurance::Direct
        );
        assert_eq!(
            cap_assurance(KelAssurance::Witnessed, &id, &reg),
            KelAssurance::Direct
        );
        assert_eq!(
            cap_assurance(KelAssurance::Pinned, &id, &reg),
            KelAssurance::Direct
        );
        assert_eq!(
            cap_assurance(KelAssurance::Direct, &id, &reg),
            KelAssurance::Direct
        );
        assert_eq!(
            cap_assurance(KelAssurance::DuplicityDetected, &id, &reg),
            KelAssurance::DuplicityDetected
        );
        // Other identities are unaffected.
        let other = Controller::incept_single().unwrap().did();
        assert_eq!(
            cap_assurance(KelAssurance::Pinned, &other, &reg),
            KelAssurance::Pinned
        );
    }

    #[test]
    fn an_honest_attestation_with_receipt_outside_the_window_yields_no_proof() {
        let mut f = fixture(300);
        let (a, s) = f.attest(0, 200);
        f.recover(false);
        let p = f.proof(a, s);
        assert!(matches!(
            p.verify(MARGIN, |id| f.resolve(id)),
            Err(IdentityError::ReceiptNotInsideClaimedWindow { .. })
        ));
        let mut reg = FalseAttestationRegistry::new();
        assert!(reg
            .record(p, MARGIN, |id| f.resolve(id), &DuplicityRegistry::new())
            .is_err());
        assert!(reg.is_empty());
    }

    #[test]
    fn receipts_within_the_clock_skew_margin_of_the_window_edge_yield_no_proof() {
        for (epoch, inside) in [(0u64, false), (1, true), (199, true), (200, false)] {
            let mut f = fixture(epoch);
            let (a, s) = f.attest(0, 200);
            f.recover(false);
            let p = f.proof(a, s);
            assert_eq!(
                p.verify(MARGIN, |id| f.resolve(id)).is_ok(),
                inside,
                "epoch {epoch}"
            );
        }
        // A larger margin is stricter, never looser.
        let (f, p) = genuine();
        assert!(p.verify(MARGIN + 60, |id| f.resolve(id)).is_ok());
        assert!(p.verify(MARGIN + 100, |id| f.resolve(id)).is_err());
        // A window too short to hold any receipt after the margin: no proof.
        let mut f = fixture(5);
        let (a, s) = f.attest(4, 5);
        f.recover(false);
        assert!(f.proof(a, s).verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn the_skew_margin_cannot_be_below_the_floor() {
        let (f, p) = genuine();
        assert!(matches!(
            p.verify(0, |id| f.resolve(id)),
            Err(IdentityError::FalseAttestationSkewMarginBelowFloor { .. })
        ));
    }

    #[test]
    fn a_forged_receipt_is_rejected() {
        let (f, mut p) = genuine();
        let forger = SigningKey::generate().unwrap();
        p.receipt = sign_witness_receipt(p.receipt.statement.clone(), &forger);
        assert!(p.verify(MARGIN, |id| f.resolve(id)).is_err());
        // An unresolvable witness key never verifies.
        let (_, p2) = genuine();
        assert_eq!(
            p2.verify(MARGIN, |_| None),
            Err(IdentityError::UnresolvedWitnessKey)
        );
    }

    #[test]
    fn a_receipt_for_a_fabricated_event_or_a_later_event_is_rejected() {
        let (f, p) = genuine();
        let mut st = p.receipt.statement.clone();
        st.event_digest = vec![7; 34];
        let mut fake = p.clone();
        fake.receipt = resign(&f, st);
        assert!(matches!(
            fake.verify(MARGIN, |id| f.resolve(id)),
            Err(IdentityError::FalseAttestationProofMalformed(_))
        ));
        let mut st = p.receipt.statement.clone();
        st.sequence = f.attesting_sn + 1;
        let mut later = p;
        later.receipt = resign(&f, st);
        assert!(later.verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn a_receipt_for_another_identity_or_witness_is_rejected() {
        let (f, p) = genuine();
        let (g, q) = genuine();
        let mut cross = p.clone();
        cross.receipt = q.receipt.clone();
        assert!(cross
            .verify(MARGIN, |id| f.resolve(id).or_else(|| g.resolve(id)))
            .is_err());
        let mut other_witness = p;
        let mut st = other_witness.receipt.statement.clone();
        st.witness_id = WitnessId(Controller::incept_single().unwrap().did());
        other_witness.receipt = sign_witness_receipt(st, &f.witness_key);
        assert!(other_witness.verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn a_proof_replayed_against_another_identity_is_rejected() {
        let (f, mut p) = genuine();
        let victim = Controller::incept_single().unwrap().did();
        p.attestation.identity = victim;
        assert!(p.verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn an_attestation_not_signed_by_the_controller_is_rejected() {
        let (f, mut p) = genuine();
        let stranger = Controller::incept_single().unwrap();
        p.attestation_signatures = p.attestation.sign(&stranger);
        assert!(p.verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn an_attestation_without_a_following_witness_set_change_is_rejected() {
        let mut f = fixture(100);
        let (a, s) = f.attest(0, 200);
        // No recovery rotation: nothing follows the attesting sequence.
        assert!(f
            .proof(a.clone(), s.clone())
            .verify(MARGIN, |id| f.resolve(id))
            .is_err());
        // Re-declaring the very same witness set is no recovery.
        let same = f.witness.0.clone();
        f.owner.appoint_witnesses(vec![same], 1).unwrap();
        assert!(f.proof(a, s).verify(MARGIN, |id| f.resolve(id)).is_err());
    }

    #[test]
    fn replay_into_the_registry_dedups_and_bounds_hold() {
        let mut f = fixture(100);
        let atts: Vec<_> = (0..=FALSE_ATTESTATION_MAX_PER_IDENTITY as u64)
            .map(|i| f.attest(i, 200 + i))
            .collect();
        f.recover(false);
        let dup = DuplicityRegistry::new();
        let mut reg = FalseAttestationRegistry::new();
        let first = f.proof(atts[0].0.clone(), atts[0].1.clone());
        assert_eq!(
            reg.record(first.clone(), MARGIN, |i| f.resolve(i), &dup)
                .unwrap(),
            RecordOutcome::Recorded
        );
        assert_eq!(
            reg.record(first, MARGIN, |i| f.resolve(i), &dup).unwrap(),
            RecordOutcome::AlreadyKnown
        );
        assert_eq!(reg.len(), 1);
        for (a, s) in &atts[1..FALSE_ATTESTATION_MAX_PER_IDENTITY] {
            reg.record(
                f.proof(a.clone(), s.clone()),
                MARGIN,
                |i| f.resolve(i),
                &dup,
            )
            .unwrap();
        }
        assert_eq!(reg.len(), FALSE_ATTESTATION_MAX_PER_IDENTITY);
        let (a, s) = &atts[FALSE_ATTESTATION_MAX_PER_IDENTITY];
        assert_eq!(
            reg.record(
                f.proof(a.clone(), s.clone()),
                MARGIN,
                |i| f.resolve(i),
                &dup
            ),
            Err(IdentityError::FalseAttestationRegistryFull)
        );
        assert_eq!(reg.len(), FALSE_ATTESTATION_MAX_PER_IDENTITY);
    }

    #[test]
    fn a_proof_relying_on_an_equivocating_witness_is_refused() {
        let (f, p) = genuine();
        let st_a = p.receipt.statement.clone();
        let mut st_b = st_a.clone();
        st_b.event_digest = vec![9; 34];
        let eq = WitnessEquivocationProof::assemble(
            sign_witness_receipt(st_a, &f.witness_key),
            sign_witness_receipt(st_b, &f.witness_key),
        )
        .unwrap();
        let mut dup = DuplicityRegistry::new();
        dup.record_witness_equivocation(eq);
        let mut reg = FalseAttestationRegistry::new();
        assert_eq!(
            reg.record(p, MARGIN, |i| f.resolve(i), &dup),
            Err(IdentityError::FalseAttestationWitnessDistrusted)
        );
    }

    #[test]
    fn a_witness_that_backdates_a_receipt_for_a_real_event_cannot_be_told_apart_documented_limit() {
        // The receipt's epoch is witness-self-reported: a compromised
        // witness stamping a REAL event with an in-window epoch yields a
        // proof that verifies. This is the stated limit that makes the
        // consequence a reversible loss of assurance only.
        let (f, p) = genuine();
        assert!(p.verify(MARGIN, |id| f.resolve(id)).is_ok());
    }

    #[test]
    fn wire_form_round_trips_and_rejects_truncation_and_trailing_bytes() {
        let (f, p) = genuine();
        let bytes = p.encode();
        let back = FalseAttestationProof::decode(&bytes).unwrap();
        assert_eq!(back, p);
        back.verify(MARGIN, |id| f.resolve(id)).unwrap();
        assert_eq!(p.id(), back.id());
        assert!(FalseAttestationProof::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(FalseAttestationProof::decode(&extra).is_err());
        assert!(FalseAttestationProof::decode(&[0u8; 8]).is_err());
    }

    #[test]
    fn a_proven_controllers_dead_witness_recovery_is_refused() {
        let mut f = fixture(100);
        let (a, s) = f.attest(0, 200);
        let old_policy = f.owner.kel().declared_witness_policy().unwrap();
        f.recover(true); // retire: no readiness certificate needed
        let kel = f.owner.kel();
        let policy = DeadWitnessRecoveryPolicy {
            min_unreachable_witnesses: 1,
            min_waiting_period_epochs: 100,
        };
        let atts = vec![(a.clone(), s.clone())];
        let empty = FalseAttestationRegistry::new();
        verify_dead_witness_recovery_unless_proven_false(
            &empty,
            &policy,
            &old_policy,
            &kel,
            &atts,
            None,
            |id| f.resolve(id),
        )
        .unwrap();

        let mut reg = FalseAttestationRegistry::new();
        reg.record(
            f.proof(a, s),
            MARGIN,
            |i| f.resolve(i),
            &DuplicityRegistry::new(),
        )
        .unwrap();
        assert_eq!(
            verify_dead_witness_recovery_unless_proven_false(
                &reg,
                &policy,
                &old_policy,
                &kel,
                &atts,
                None,
                |id| f.resolve(id),
            ),
            Err(IdentityError::DeadWitnessRecoveryRefusedProvenFalse)
        );
    }
}
