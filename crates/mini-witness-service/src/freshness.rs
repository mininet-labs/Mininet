//! Fail-closed KEL freshness verdict from witness receipts (audit #12 F4,
//! invariant M3), for a human or script that needs ONE answer instead of a
//! graded enum: is this KEL head backed by enough recent, authentic witness
//! receipts, or not?
//!
//! This is a thin, pure layer over `did-mini`'s own
//! [`assess_kel_assurance`]: every cryptographic and policy decision is
//! `did-mini`'s (the witness policy is read from the KEL's own signed
//! history, never from the caller -- D-0459), and this module only (a)
//! pre-filters loose receipts so one bad or off-topic receipt cannot poison
//! an otherwise sufficient set, (b) reports WHY a verdict was not `Fresh`,
//! and (c) maps every non-fresh outcome to `Stale`, `Unknown` or
//! `DuplicityDetected`. There is deliberately no `Fresh` default: missing,
//! old, unverifiable, wrong-identity, wrong-head, wrong-policy-generation,
//! below-threshold, future-dated, or equivocating evidence all fail closed.
//!
//! ## What `Fresh` does and does not mean
//!
//! `Fresh` means: the presented KEL verified and does not regress below this
//! verifier's own pin; at least `threshold` distinct witnesses appointed by
//! the KEL itself signed receipts for exactly the presented head event under
//! the KEL's current policy generation; and each of those receipts was
//! observed within `max_epoch_age` epochs of `now_epoch`. It does NOT mean
//! the witnesses are independent of each other or of the controller, that
//! the witness-id-to-key bindings the caller supplied are authentic (that is
//! the caller's pinning job), that a fresher branch cannot exist at
//! witnesses the verifier never heard from, or that gossip has run (Phase 5
//! gossip is not part of this verdict). Nothing here is audited.

use did_mini::{
    assess_kel_assurance, Did, FreshnessPins, IdentityError, Kel, KelAssurance,
    WitnessEquivocationProof, WitnessEvidence, WitnessId, WitnessReceipt,
    WitnessedEventCertificate,
};
use mini_crypto::VerifyingKey;

/// A receipt whose `observed_epoch` is more than this many epochs ahead of
/// the verifier's `now_epoch` is refused rather than counted as "age 0":
/// `did-mini`'s age arithmetic saturates, so without this bound a witness
/// with a far-future clock would read as perpetually fresh.
pub const MAX_FUTURE_EPOCH_SKEW: u64 = 1;

/// The single answer. `Fresh` is the only value a caller may treat as
/// "witnessed and recent"; every other value means do not rely on freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessVerdict {
    /// Threshold of appointed witnesses, exact head, recent.
    Fresh,
    /// Evidence exists but is old, behind the head, or the KEL itself is
    /// behind this verifier's pin.
    Stale,
    /// Evidence is missing, insufficient, or unusable.
    Unknown,
    /// An appointed witness equivocated, or the caller knows of controller
    /// duplicity: the presented head must not be trusted at all.
    DuplicityDetected,
}

impl FreshnessVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Unknown => "unknown",
            Self::DuplicityDetected => "duplicity_detected",
        }
    }
}

/// Why the verdict is what it is. Stable snake_case codes via
/// [`FreshnessReason::as_str`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessReason {
    WitnessedRecent,
    KelInvalid,
    KelBehindPin,
    NoWitnessPolicy,
    NoReceiptsForHead,
    ReceiptsOnlyForEarlierHead,
    BelowThreshold,
    ReceiptsTooOld,
    WitnessEquivocation,
    KnownControllerDuplicity,
}

impl FreshnessReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WitnessedRecent => "witnessed_recent",
            Self::KelInvalid => "kel_invalid",
            Self::KelBehindPin => "kel_behind_pin",
            Self::NoWitnessPolicy => "no_witness_policy",
            Self::NoReceiptsForHead => "no_receipts_for_head",
            Self::ReceiptsOnlyForEarlierHead => "receipts_only_for_earlier_head",
            Self::BelowThreshold => "below_threshold",
            Self::ReceiptsTooOld => "receipts_too_old",
            Self::WitnessEquivocation => "witness_equivocation",
            Self::KnownControllerDuplicity => "known_controller_duplicity",
        }
    }
}

/// Everything a verdict needs. No `policy` field, by design (D-0459).
pub struct FreshnessInputs<'a> {
    pub kel: &'a Kel,
    /// Loose receipts from any source; irrelevant ones are ignored, never
    /// trusted.
    pub receipts: &'a [WitnessReceipt],
    /// Equivocation proofs the verifier holds; only ones naming an
    /// appointed witness for this identity, verifying under its pinned
    /// key, count.
    pub equivocations: &'a [WitnessEquivocationProof],
    /// Caller-pinned witness-id to key binding. `None` means "not pinned",
    /// and an unpinned witness's receipts do not count.
    pub resolve_witness_key: &'a dyn Fn(&WitnessId) -> Option<VerifyingKey>,
    pub now_epoch: u64,
    pub max_epoch_age: u64,
    /// Whether the verifier independently knows of controller duplicity.
    pub known_controller_duplicity: bool,
}

/// Verdict plus the counts a tester needs to understand it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessReport {
    pub verdict: FreshnessVerdict,
    pub reason: FreshnessReason,
    pub identity: Option<Did>,
    pub head_sequence: Option<u64>,
    pub policy_generation: Option<u64>,
    pub threshold: Option<u16>,
    pub appointed_witnesses: usize,
    /// Distinct appointed, pinned, correctly-signed receipts for the exact
    /// head under the current generation.
    pub valid_receipts_for_head: usize,
    /// Of those, how many are within `max_epoch_age`.
    pub recent_receipts_for_head: usize,
    pub newest_receipt_epoch: Option<u64>,
    pub oldest_receipt_epoch: Option<u64>,
    /// Receipts submitted that were ignored (wrong identity, wrong head,
    /// wrong generation, unappointed or unpinned witness, bad signature,
    /// future-dated).
    pub ignored_receipts: usize,
    pub now_epoch: u64,
    pub max_epoch_age: u64,
}

impl FreshnessReport {
    fn bare(
        inputs: &FreshnessInputs<'_>,
        verdict: FreshnessVerdict,
        reason: FreshnessReason,
    ) -> Self {
        FreshnessReport {
            verdict,
            reason,
            identity: None,
            head_sequence: None,
            policy_generation: None,
            threshold: None,
            appointed_witnesses: 0,
            valid_receipts_for_head: 0,
            recent_receipts_for_head: 0,
            newest_receipt_epoch: None,
            oldest_receipt_epoch: None,
            ignored_receipts: 0,
            now_epoch: inputs.now_epoch,
            max_epoch_age: inputs.max_epoch_age,
        }
    }
}

/// Compute the fail-closed verdict. `pins` is advanced exactly as
/// [`FreshnessPins::check_and_pin`] does; the caller persists it.
pub fn evaluate_kel_freshness(
    inputs: &FreshnessInputs<'_>,
    pins: &mut FreshnessPins,
) -> FreshnessReport {
    // 1. The KEL itself: verify, and refuse to go backwards past the pin.
    let verified = inputs.kel.verify();
    if verified.is_err() {
        return FreshnessReport::bare(
            inputs,
            FreshnessVerdict::Unknown,
            FreshnessReason::KelInvalid,
        );
    }
    let identity = inputs.kel.did();
    let Some(head) = inputs.kel.events().last() else {
        return FreshnessReport::bare(
            inputs,
            FreshnessVerdict::Unknown,
            FreshnessReason::KelInvalid,
        );
    };
    let mut report = FreshnessReport::bare(
        inputs,
        FreshnessVerdict::Unknown,
        FreshnessReason::NoWitnessPolicy,
    );
    report.identity = Some(identity.clone());
    report.head_sequence = Some(head.sn);
    match pins.check_and_pin(inputs.kel) {
        Ok(_) => {}
        Err(IdentityError::StaleKel { .. }) => {
            report.verdict = FreshnessVerdict::Stale;
            report.reason = FreshnessReason::KelBehindPin;
            return report;
        }
        Err(_) => {
            report.reason = FreshnessReason::KelInvalid;
            return report;
        }
    }

    // 2. The policy comes from the KEL's own signed history.
    let Some(policy) = inputs.kel.declared_witness_policy() else {
        // No appointed witnesses: nothing can ever make this "witnessed".
        // Still honour caller-known controller duplicity.
        if inputs.known_controller_duplicity {
            report.verdict = FreshnessVerdict::DuplicityDetected;
            report.reason = FreshnessReason::KnownControllerDuplicity;
        }
        return report;
    };
    report.policy_generation = Some(policy.generation);
    report.threshold = Some(policy.threshold);
    report.appointed_witnesses = policy.witnesses.len();

    if inputs.known_controller_duplicity {
        report.verdict = FreshnessVerdict::DuplicityDetected;
        report.reason = FreshnessReason::KnownControllerDuplicity;
        return report;
    }

    // 3. A proven equivocation by an appointed witness overrides everything.
    for proof in inputs.equivocations {
        // Not restricted to this identity: a witness proven to equivocate on
        // ANY identity is untrustworthy for every identity that appoints it
        // (did-mini's DuplicityRegistry applies it the same way).
        if !policy.contains(&proof.witness_id) {
            continue;
        }
        if let Some(key) = (inputs.resolve_witness_key)(&proof.witness_id) {
            if proof.verify(&key).is_ok() {
                report.verdict = FreshnessVerdict::DuplicityDetected;
                report.reason = FreshnessReason::WitnessEquivocation;
                return report;
            }
        }
    }

    // 4. Filter loose receipts down to ones that count for THIS head.
    let head_digest = head.digest();
    let mut counted: Vec<WitnessReceipt> = Vec::new();
    let mut earlier_head_receipts = 0usize;
    let mut ignored = 0usize;
    for receipt in inputs.receipts {
        let s = &receipt.statement;
        if s.identity != identity || !policy.contains(&s.witness_id) {
            ignored += 1;
            continue;
        }
        let Some(key) = (inputs.resolve_witness_key)(&s.witness_id) else {
            ignored += 1;
            continue;
        };
        if receipt.verify(&key).is_err() {
            ignored += 1;
            continue;
        }
        if s.observed_epoch > inputs.now_epoch.saturating_add(MAX_FUTURE_EPOCH_SKEW) {
            ignored += 1;
            continue;
        }
        if s.sequence < head.sn {
            // Authentic, but about an earlier state of this identity.
            earlier_head_receipts += 1;
            continue;
        }
        if s.sequence != head.sn
            || s.event_digest != head_digest
            || s.witness_policy_generation != policy.generation
        {
            ignored += 1;
            continue;
        }
        // One receipt per witness: keep the newest.
        match counted
            .iter_mut()
            .find(|r| r.statement.witness_id == s.witness_id)
        {
            Some(existing) => {
                if s.observed_epoch > existing.statement.observed_epoch {
                    *existing = receipt.clone();
                }
            }
            None => counted.push(receipt.clone()),
        }
    }
    report.ignored_receipts = ignored;
    report.valid_receipts_for_head = counted.len();
    report.newest_receipt_epoch = counted.iter().map(|r| r.statement.observed_epoch).max();
    report.oldest_receipt_epoch = counted.iter().map(|r| r.statement.observed_epoch).min();
    let recent: Vec<WitnessReceipt> = counted
        .iter()
        .filter(|r| {
            inputs.now_epoch.saturating_sub(r.statement.observed_epoch) <= inputs.max_epoch_age
        })
        .cloned()
        .collect();
    report.recent_receipts_for_head = recent.len();

    if (counted.len() as u64) < u64::from(policy.threshold) {
        report.reason = if counted.is_empty() && earlier_head_receipts > 0 {
            report.verdict = FreshnessVerdict::Stale;
            FreshnessReason::ReceiptsOnlyForEarlierHead
        } else if counted.is_empty() {
            FreshnessReason::NoReceiptsForHead
        } else {
            FreshnessReason::BelowThreshold
        };
        return report;
    }

    // 5. Hand did-mini the final decision on a self-consistent certificate.
    let recent_ok = (recent.len() as u64) >= u64::from(policy.threshold);
    let chosen = if recent_ok { recent } else { counted };
    let certificate = match WitnessedEventCertificate::assemble(
        identity,
        head.sn,
        head_digest,
        policy.generation,
        chosen,
    ) {
        Ok(c) => c,
        Err(_) => {
            report.reason = FreshnessReason::BelowThreshold;
            return report;
        }
    };
    let resolve = inputs.resolve_witness_key;
    let evidence = WitnessEvidence {
        certificate: &certificate,
        resolve_witness_key: resolve,
        now_epoch: inputs.now_epoch,
        max_epoch_age: inputs.max_epoch_age,
    };
    // A scratch pin copy: this call already advanced the real pin above.
    let mut scratch = pins.clone();
    match assess_kel_assurance(inputs.kel, &mut scratch, Some(evidence), false) {
        Ok(KelAssurance::WitnessedRecent) => {
            report.verdict = FreshnessVerdict::Fresh;
            report.reason = FreshnessReason::WitnessedRecent;
        }
        Ok(KelAssurance::Witnessed) => {
            report.verdict = FreshnessVerdict::Stale;
            report.reason = FreshnessReason::ReceiptsTooOld;
        }
        Ok(KelAssurance::DuplicityDetected) => {
            report.verdict = FreshnessVerdict::DuplicityDetected;
            report.reason = FreshnessReason::KnownControllerDuplicity;
        }
        // Pinned/Direct cannot occur with evidence supplied; any error or
        // anything unexpected stays Unknown.
        Ok(_) | Err(_) => {
            report.reason = FreshnessReason::BelowThreshold;
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_mini::{
        sign_witness_receipt, Controller, WitnessReceiptStatement, WitnessReceiptVersion,
    };
    use mini_crypto::SigningKey;

    struct W {
        id: WitnessId,
        key: SigningKey,
    }

    fn witness() -> W {
        W {
            id: WitnessId(Controller::incept_single().unwrap().did()),
            key: SigningKey::generate().unwrap(),
        }
    }

    fn subject(ws: &[&W], threshold: u32) -> Controller {
        let mut c = Controller::incept_single().unwrap();
        c.appoint_witnesses(ws.iter().map(|w| w.id.0.clone()).collect(), threshold)
            .unwrap();
        c
    }

    fn receipt(kel: &Kel, w: &W, epoch: u64) -> WitnessReceipt {
        receipt_at(kel, w, epoch, kel.events().last().unwrap().sn)
    }

    fn receipt_at(kel: &Kel, w: &W, epoch: u64, sequence: u64) -> WitnessReceipt {
        let event = &kel.events()[sequence as usize];
        let generation = kel.declared_witness_policy().unwrap().generation;
        sign_witness_receipt(
            WitnessReceiptStatement {
                version: WitnessReceiptVersion::V1,
                identity: kel.did(),
                sequence: event.sn,
                event_digest: event.digest(),
                prior_event_digest: if event.prior.is_empty() {
                    None
                } else {
                    Some(event.prior.clone())
                },
                event_kind: (&event.kind).into(),
                witness_policy_generation: generation,
                witness_id: w.id.clone(),
                observed_epoch: epoch,
            },
            &w.key,
        )
    }

    fn eval(
        kel: &Kel,
        receipts: &[WitnessReceipt],
        pinned: &[&W],
        now: u64,
        age: u64,
    ) -> FreshnessReport {
        let table: Vec<(WitnessId, VerifyingKey)> = pinned
            .iter()
            .map(|w| (w.id.clone(), w.key.verifying_key()))
            .collect();
        let resolve =
            move |id: &WitnessId| table.iter().find(|(i, _)| i == id).map(|(_, k)| k.clone());
        evaluate_kel_freshness(
            &FreshnessInputs {
                kel,
                receipts,
                equivocations: &[],
                resolve_witness_key: &resolve,
                now_epoch: now,
                max_epoch_age: age,
                known_controller_duplicity: false,
            },
            &mut FreshnessPins::new(),
        )
    }

    #[test]
    fn threshold_recent_receipts_for_the_exact_head_are_fresh() {
        let (a, b) = (witness(), witness());
        let s = subject(&[&a, &b], 2);
        let kel = s.kel();
        let r = [receipt(&kel, &a, 100), receipt(&kel, &b, 101)];
        let report = eval(&kel, &r, &[&a, &b], 102, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Fresh);
        assert_eq!(report.valid_receipts_for_head, 2);
    }

    #[test]
    fn no_receipts_is_unknown_not_fresh() {
        let a = witness();
        let kel = subject(&[&a], 1).kel();
        let report = eval(&kel, &[], &[&a], 10, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.reason, FreshnessReason::NoReceiptsForHead);
    }

    #[test]
    fn an_identity_with_no_appointed_witnesses_is_unknown() {
        let kel = Controller::incept_single().unwrap().kel();
        let report = eval(&kel, &[], &[], 10, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.reason, FreshnessReason::NoWitnessPolicy);
    }

    #[test]
    fn old_receipts_are_stale() {
        let a = witness();
        let kel = subject(&[&a], 1).kel();
        let r = [receipt(&kel, &a, 10)];
        let report = eval(&kel, &r, &[&a], 1000, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Stale);
        assert_eq!(report.reason, FreshnessReason::ReceiptsTooOld);
    }

    #[test]
    fn below_threshold_is_unknown() {
        let (a, b) = (witness(), witness());
        let kel = subject(&[&a, &b], 2).kel();
        let r = [receipt(&kel, &a, 100)];
        let report = eval(&kel, &r, &[&a, &b], 100, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.reason, FreshnessReason::BelowThreshold);
    }

    #[test]
    fn one_witness_counted_once_cannot_meet_a_two_threshold() {
        let (a, b) = (witness(), witness());
        let kel = subject(&[&a, &b], 2).kel();
        let r = [receipt(&kel, &a, 100), receipt(&kel, &a, 101)];
        let report = eval(&kel, &r, &[&a, &b], 101, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.valid_receipts_for_head, 1);
    }

    #[test]
    fn a_receipt_for_an_earlier_head_does_not_freshen_a_later_head() {
        let a = witness();
        let mut s = subject(&[&a], 1);
        let old_kel = s.kel();
        let old = receipt(&old_kel, &a, 100);
        s.interact(vec![[7u8; 32]]).unwrap();
        let report = eval(&s.kel(), &[old], &[&a], 100, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Stale);
        assert_eq!(report.reason, FreshnessReason::ReceiptsOnlyForEarlierHead);
    }

    #[test]
    fn an_unappointed_or_unpinned_witness_does_not_count() {
        let (a, outsider) = (witness(), witness());
        let kel = subject(&[&a], 1).kel();
        let r = [receipt(&kel, &outsider, 100)];
        assert_eq!(
            eval(&kel, &r, &[&a, &outsider], 100, 5).verdict,
            FreshnessVerdict::Unknown
        );
        let r = [receipt(&kel, &a, 100)];
        // appointed but not pinned
        assert_eq!(
            eval(&kel, &r, &[], 100, 5).verdict,
            FreshnessVerdict::Unknown
        );
    }

    #[test]
    fn a_forged_signature_is_ignored() {
        let (a, imposter) = (witness(), witness());
        let kel = subject(&[&a], 1).kel();
        // Imposter signs a statement naming the real witness id.
        let forged = receipt(
            &kel,
            &W {
                id: a.id.clone(),
                key: imposter.key.clone(),
            },
            100,
        );
        let report = eval(&kel, &[forged], &[&a], 100, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.ignored_receipts, 1);
    }

    #[test]
    fn a_receipt_for_another_identity_is_ignored() {
        let a = witness();
        let kel = subject(&[&a], 1).kel();
        let other = subject(&[&a], 1).kel();
        let r = [receipt(&other, &a, 100)];
        let report = eval(&kel, &r, &[&a], 100, 5);
        assert_eq!(report.verdict, FreshnessVerdict::Unknown);
        assert_eq!(report.ignored_receipts, 1);
    }

    #[test]
    fn a_far_future_receipt_is_not_perpetually_fresh() {
        let a = witness();
        let kel = subject(&[&a], 1).kel();
        let r = [receipt(&kel, &a, 1_000_000)];
        assert_eq!(
            eval(&kel, &r, &[&a], 100, 5).verdict,
            FreshnessVerdict::Unknown
        );
    }

    #[test]
    fn a_verified_witness_equivocation_overrides_a_sufficient_set() {
        let a = witness();
        let mut s = subject(&[&a], 1);
        let kel = s.kel();
        let good = receipt(&kel, &a, 100);
        // Same witness, same identity/sequence/generation, different digest.
        let mut other = good.clone();
        other.statement.event_digest = vec![0x1e, 0x20, 1, 2, 3];
        let other = sign_witness_receipt(other.statement, &a.key);
        let proof = WitnessEquivocationProof::assemble(good.clone(), other).unwrap();
        let table = [(a.id.clone(), a.key.verifying_key())];
        let resolve =
            move |id: &WitnessId| table.iter().find(|(i, _)| i == id).map(|(_, k)| k.clone());
        let report = evaluate_kel_freshness(
            &FreshnessInputs {
                kel: &kel,
                receipts: &[good],
                equivocations: &[proof],
                resolve_witness_key: &resolve,
                now_epoch: 100,
                max_epoch_age: 5,
                known_controller_duplicity: false,
            },
            &mut FreshnessPins::new(),
        );
        assert_eq!(report.verdict, FreshnessVerdict::DuplicityDetected);
        assert_eq!(report.reason, FreshnessReason::WitnessEquivocation);
        let _ = &mut s;
    }

    #[test]
    fn a_witness_equivocation_on_another_identity_still_disqualifies_that_witness() {
        let a = witness();
        let kel_b = subject(&[&a], 1).kel();
        let kel_a = subject(&[&a], 1).kel();
        let good_b = receipt(&kel_b, &a, 100);
        let r1 = receipt(&kel_a, &a, 100);
        let mut other = r1.clone();
        other.statement.event_digest = vec![0x1e, 0x20, 4, 4, 4];
        let r2 = sign_witness_receipt(other.statement, &a.key);
        let proof = WitnessEquivocationProof::assemble(r1, r2).unwrap();
        let table = [(a.id.clone(), a.key.verifying_key())];
        let resolve =
            move |id: &WitnessId| table.iter().find(|(i, _)| i == id).map(|(_, k)| k.clone());
        let report = evaluate_kel_freshness(
            &FreshnessInputs {
                kel: &kel_b,
                receipts: &[good_b],
                equivocations: &[proof],
                resolve_witness_key: &resolve,
                now_epoch: 100,
                max_epoch_age: 5,
                known_controller_duplicity: false,
            },
            &mut FreshnessPins::new(),
        );
        assert_eq!(report.verdict, FreshnessVerdict::DuplicityDetected);
    }

    #[test]
    fn a_kel_behind_the_verifiers_pin_is_stale_even_with_receipts() {
        let a = witness();
        let mut s = subject(&[&a], 1);
        let old_kel = s.kel();
        let old_receipt = receipt(&old_kel, &a, 100);
        s.interact(vec![[9u8; 32]]).unwrap();
        let mut pins = FreshnessPins::new();
        pins.check_and_pin(&s.kel()).unwrap();
        let table = [(a.id.clone(), a.key.verifying_key())];
        let resolve =
            move |id: &WitnessId| table.iter().find(|(i, _)| i == id).map(|(_, k)| k.clone());
        let report = evaluate_kel_freshness(
            &FreshnessInputs {
                kel: &old_kel,
                receipts: &[old_receipt],
                equivocations: &[],
                resolve_witness_key: &resolve,
                now_epoch: 100,
                max_epoch_age: 5,
                known_controller_duplicity: false,
            },
            &mut pins,
        );
        assert_eq!(report.verdict, FreshnessVerdict::Stale);
        assert_eq!(report.reason, FreshnessReason::KelBehindPin);
    }
}
