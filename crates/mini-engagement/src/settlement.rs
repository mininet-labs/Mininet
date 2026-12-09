//! Bridging an [`Engagement`]'s local state to real canonical settlement
//! truth (roadmap issue #226).
//!
//! Before this module, `transitions::complete` only ever produced
//! [`EngagementState::Completed`] in memory -- nothing in this crate ever
//! asked a real [`FinalityView`] whether `escrow settlement` actually
//! reached canonical finality (M2/M3, `docs/INVARIANTS.md` §4). A caller
//! who only read `Engagement::state` could not honestly distinguish "I
//! locally recorded this as done" from "the canonical ledger agrees value
//! moved" -- exactly the gap FD-18 Wave 4's `mini-attest` must not paper
//! over (PR #220's research proposal, §3.1: attestation must not infer
//! completion from a serialized struct a reviewer supplied).
//!
//! [`canonical_completion_status`] closes that gap the same way
//! `mini_settlement::reconcile_images` itself works: strictly read-only, no
//! merging (M1), no authority to finalize anything on its own. It answers
//! one question -- does the canonical ledger's view of `escrow settlement`
//! agree with this engagement's local state? -- and nothing more.
//! Actually getting a claim in front of a canonical ledger (broadcasting
//! it toward consensus so it *can* finalize) is real, separate networked-
//! consensus wiring (roadmap #36-#45) this module does not perform; it
//! only reads whatever a [`FinalityView`] already reports.

use mini_settlement::{CanonicalRejection, FinalityView, SettlementState};

use crate::error::{EngagementError, Result};
use crate::state::{Engagement, EngagementState};

/// Whether an engagement's escrow claim -- the only thing that ever
/// actually moves value here (FD-05: a signed promise is never final
/// ownership by itself) -- has reached canonical resolution, read from a
/// real [`FinalityView`] rather than trusted from whatever local
/// [`EngagementState`] a caller was handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CanonicalCompletionStatus {
    /// The canonical ledger has not yet resolved this engagement's escrow
    /// claim's `(payer, sequence)` slot one way or another.
    Pending,
    /// The escrow claim finalized on the canonical ledger *and* the
    /// engagement's own local state has reached [`EngagementState::Completed`]
    /// -- the only combination a caller (e.g. `mini-attest`, FD-18 Wave 4)
    /// may treat as a genuinely provable, canonical completion.
    CanonicallyCompleted,
    /// The escrow claim finalized, but the local state never reached
    /// `Completed` (still `Accepted`/`Milestone`, or even `Disputed`).
    /// Value moved without local bookkeeping agreeing the work was done --
    /// surfaced explicitly rather than silently folded into either
    /// "complete" or "pending", since local state and canonical truth are
    /// allowed to diverge and a caller must be told when they do.
    FinalizedWithoutLocalCompletion,
    /// The canonical ledger resolved the escrow claim's `(payer,
    /// sequence)` slot with a **different** claim (M3, canonical ordering
    /// alone decides conflicts). This engagement's escrow never moved
    /// value, regardless of local state.
    RejectedConflict,
    /// This exact escrow claim was canonically evaluated but could not
    /// execute for the stated deterministic reason.
    RejectedCanonical(CanonicalRejection),
    /// The escrow claim's validity window passed before canonical
    /// inclusion, and the ledger never referenced it.
    Expired,
}

impl CanonicalCompletionStatus {
    /// The single question `mini-attest` (or any other consumer) should
    /// ever ask: is this engagement provably, canonically done? `true`
    /// only for [`CanonicalCompletionStatus::CanonicallyCompleted`] --
    /// mirroring [`mini_settlement::SettlementState::is_final`]'s
    /// deliberately narrow contract.
    pub const fn is_canonically_complete(self) -> bool {
        matches!(self, CanonicalCompletionStatus::CanonicallyCompleted)
    }
}

/// Reconcile `engagement.escrow settlement` against a real canonical ledger and
/// combine that truth with the engagement's local state.
///
/// Read-only, exactly mirroring [`mini_settlement::reconcile_images`]: never
/// writes to `ledger`, never submits `engagement.escrow settlement` anywhere,
/// and never finalizes anything on its own authority. A caller who wants
/// to actually get the claim in front of consensus does that separately,
/// through whatever real `mini-net`/`mini-chain` submission path exists;
/// this function only ever reads what a [`FinalityView`] already
/// knows.
pub fn canonical_completion_status(
    engagement: &Engagement,
    ledger: &impl FinalityView,
    now_ms: u64,
) -> Result<CanonicalCompletionStatus> {
    let settlement = engagement
        .escrow
        .settlement()
        .reconcile(ledger, now_ms)
        .map_err(EngagementError::Settlement)?;

    Ok(match settlement {
        SettlementState::Finalized => {
            if matches!(engagement.state, EngagementState::Completed { .. }) {
                CanonicalCompletionStatus::CanonicallyCompleted
            } else {
                CanonicalCompletionStatus::FinalizedWithoutLocalCompletion
            }
        }
        SettlementState::RejectedConflict => CanonicalCompletionStatus::RejectedConflict,
        SettlementState::RejectedCanonical(reason) => {
            CanonicalCompletionStatus::RejectedCanonical(reason)
        }
        SettlementState::Expired => CanonicalCompletionStatus::Expired,
        SettlementState::SignedLocal
        | SettlementState::AcceptedLocal
        | SettlementState::PendingCanonical => CanonicalCompletionStatus::Pending,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EscrowTerms;
    use did_mini::Controller;
    use mini_objects::{ObjectBuilder, ObjectType, Payload};
    use mini_settlement::{InMemoryFinalityView, SettlementRef};

    const DIGEST: [u8; 32] = [0xd1; 32];

    fn sample_object_id() -> mini_objects::ObjectId {
        let root = Controller::incept_single_from_seeds(&[1u8; 32], &[2u8; 32]).unwrap();
        let device =
            Controller::incept_device_single_from_seeds(&root.did(), &[3u8; 32], &[4u8; 32])
                .unwrap();
        let obj = ObjectBuilder::new(ObjectType::Custom("terms".to_string()))
            .payload(Payload::Public(vec![1, 2, 3]))
            .sign(&root.did(), &device)
            .unwrap();
        obj.id().clone()
    }

    fn settlement(digest: [u8; 32], valid_until_ms: u64) -> SettlementRef {
        SettlementRef::new([7u8; 32], digest, vec![vec![5u8; 32]], valid_until_ms).unwrap()
    }

    fn sample_engagement(amount_micro: u64, valid_until_ms: u64) -> Engagement {
        let payer = Controller::incept_single().unwrap().did();
        let performer = Controller::incept_single().unwrap().did();
        let escrow = EscrowTerms::new(amount_micro, settlement(DIGEST, valid_until_ms)).unwrap();
        Engagement::offer(sample_object_id(), payer, performer, escrow, 10_000)
    }

    fn completed() -> Engagement {
        let e = sample_engagement(1_000, u64::MAX);
        let by = Controller::incept_single().unwrap().did();
        let e = crate::transitions::accept(e, by, 500).unwrap();
        crate::transitions::complete(e, 700).unwrap()
    }

    #[test]
    fn nothing_finalized_yet_is_pending() {
        let e = sample_engagement(1_000, u64::MAX);
        let ledger = InMemoryFinalityView::new();
        assert_eq!(
            canonical_completion_status(&e, &ledger, 100).unwrap(),
            CanonicalCompletionStatus::Pending
        );
    }

    #[test]
    fn finalized_claim_with_local_completion_is_canonically_completed() {
        let e = completed();
        let mut ledger = InMemoryFinalityView::new();
        let s = e.escrow.settlement();
        assert!(ledger.finalize(s.key_images(), *s.claim_digest()));

        let status = canonical_completion_status(&e, &ledger, 800).unwrap();
        assert_eq!(status, CanonicalCompletionStatus::CanonicallyCompleted);
        assert!(status.is_canonically_complete());
    }

    #[test]
    fn finalized_claim_without_local_completion_is_flagged_not_silently_completed() {
        let e = sample_engagement(1_000, u64::MAX);
        let mut ledger = InMemoryFinalityView::new();
        let s = e.escrow.settlement();
        assert!(ledger.finalize(s.key_images(), *s.claim_digest()));

        // Local state is still `Offered` -- never accepted, never completed.
        let status = canonical_completion_status(&e, &ledger, 800).unwrap();
        assert_eq!(
            status,
            CanonicalCompletionStatus::FinalizedWithoutLocalCompletion
        );
        assert!(!status.is_canonically_complete());
    }

    #[test]
    fn a_conflicting_finalized_claim_is_rejected_regardless_of_local_completion() {
        let e = completed();
        // A *different* claim spent the same output first (M3).
        let mut ledger = InMemoryFinalityView::new();
        assert!(ledger.finalize(e.escrow.settlement().key_images(), [0xee; 32]));

        let status = canonical_completion_status(&e, &ledger, 800).unwrap();
        assert_eq!(status, CanonicalCompletionStatus::RejectedConflict);
        assert!(!status.is_canonically_complete());
    }

    #[test]
    fn a_canonical_payment_rejection_is_not_reported_pending() {
        let e = sample_engagement(1_000, u64::MAX);
        let mut ledger = InMemoryFinalityView::new();
        ledger.reject(DIGEST, CanonicalRejection::WrongNetwork);

        assert_eq!(
            canonical_completion_status(&e, &ledger, 800).unwrap(),
            CanonicalCompletionStatus::RejectedCanonical(CanonicalRejection::WrongNetwork)
        );
    }

    #[test]
    fn an_unresolved_claim_past_its_validity_window_is_expired() {
        let e = sample_engagement(1_000, 500);
        let ledger = InMemoryFinalityView::new();
        let status = canonical_completion_status(&e, &ledger, 600).unwrap();
        assert_eq!(status, CanonicalCompletionStatus::Expired);
    }

    #[test]
    fn a_partially_finalized_view_is_an_error_not_silently_pending() {
        // Replaces the old bad-signature test, whose intent was "a tampered
        // escrow must not read as merely pending". A claim is atomic: a view
        // that finalized only some of its inputs is surfaced, never folded
        // into `Pending` or `CanonicallyCompleted`.
        struct Partial;
        impl FinalityView for Partial {
            fn finalized_claim(&self, key_image: &[u8]) -> Option<[u8; 32]> {
                (key_image == [5u8; 32]).then_some(DIGEST)
            }
        }
        let payer = Controller::incept_single().unwrap().did();
        let performer = Controller::incept_single().unwrap().did();
        let two_inputs = SettlementRef::new(
            [7u8; 32],
            DIGEST,
            vec![vec![5u8; 32], vec![6u8; 32]],
            u64::MAX,
        )
        .unwrap();
        let e = Engagement::offer(
            sample_object_id(),
            payer,
            performer,
            EscrowTerms::new(1_000, two_inputs).unwrap(),
            10_000,
        );
        assert_eq!(
            canonical_completion_status(&e, &Partial, 100).unwrap_err(),
            EngagementError::Settlement(mini_settlement::SettlementError::IncompleteFinality)
        );
    }

    #[test]
    fn an_escrow_must_move_real_value() {
        assert!(EscrowTerms::new(0, settlement(DIGEST, 1)).is_none());
    }
}
