//! Settlement references and the key-image finality view (roadmap R3, D-0710).
//!
//! Crates that coordinate work around a payment -- engagements, receipts,
//! payout journals -- need to ask one question: *did the canonical ledger
//! finalize exactly this payment?* They must not link the value stack to ask
//! it, and they must not learn who paid whom or how much. A
//! [`SettlementRef`] is therefore only the opaque facts the canonical ledger
//! itself keys on: the claim's digest and the key images it spends. A wallet
//! that built the claim derives it; nothing here can build or verify a claim.
//!
//! [`reconcile_images`] is the **one** implementation of the M1/M2/M3
//! reconciliation rule for shielded payments; `mini-private-payment`'s
//! `reconcile` calls it rather than restating it, so a wallet and a
//! coordination crate cannot disagree about what "final" means.
//!
//! - **M1** -- there is no function here that combines claims. A conflicting
//!   claim is [`SettlementState::RejectedConflict`], never merged or netted.
//! - **M2** -- only [`SettlementState::Finalized`] is final; a ledger that has
//!   not seen the claim yields `PendingCanonical`, never anything stronger.
//! - **M3** -- every answer comes from a [`FinalityView`]; nothing local
//!   decides a conflict.

use std::collections::BTreeMap;

use crate::error::{Result, SettlementError};
use crate::{CanonicalRejection, SettlementState};

/// A claim spends at most this many outputs (mirrors the private claim cap).
pub const MAX_REF_KEY_IMAGES: usize = 16;
/// Longest key image a reference will hold (mirrors the ledger's own bound).
pub const MAX_REF_KEY_IMAGE_BYTES: usize = 64;

/// The canonical ledger, as a shielded payment needs to see it: two
/// questions, one keyed on a key image and one on a claim digest.
pub trait FinalityView {
    /// The digest of the claim canonically finalized against `key_image`.
    fn finalized_claim(&self, key_image: &[u8]) -> Option<[u8; 32]>;

    /// A canonical rejection recorded for this exact claim digest.
    fn rejected_claim(&self, _digest: &[u8; 32]) -> Option<CanonicalRejection> {
        None
    }
}

/// Opaque handle on one shielded payment: its digest and the key images it
/// spends, plus the network and device-clock deadline a wallet recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementRef {
    network_id: [u8; 32],
    claim_digest: [u8; 32],
    key_images: Vec<Vec<u8>>,
    valid_until_ms: u64,
}

impl SettlementRef {
    /// Validate and wrap. Refuses an empty or oversized input set, a
    /// duplicate image, and an empty or oversized image.
    pub fn new(
        network_id: [u8; 32],
        claim_digest: [u8; 32],
        key_images: Vec<Vec<u8>>,
        valid_until_ms: u64,
    ) -> Result<Self> {
        if key_images.is_empty()
            || key_images.len() > MAX_REF_KEY_IMAGES
            || key_images
                .iter()
                .any(|i| i.is_empty() || i.len() > MAX_REF_KEY_IMAGE_BYTES)
        {
            return Err(SettlementError::MalformedReference);
        }
        let mut sorted: Vec<&Vec<u8>> = key_images.iter().collect();
        sorted.sort();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Err(SettlementError::MalformedReference);
        }
        Ok(Self {
            network_id,
            claim_digest,
            key_images,
            valid_until_ms,
        })
    }

    pub fn network_id(&self) -> &[u8; 32] {
        &self.network_id
    }
    pub fn claim_digest(&self) -> &[u8; 32] {
        &self.claim_digest
    }
    pub fn key_images(&self) -> &[Vec<u8>] {
        &self.key_images
    }
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }

    /// Reconcile against `view`; see [`reconcile_images`].
    pub fn reconcile(&self, view: &impl FinalityView, now_ms: u64) -> Result<SettlementState> {
        reconcile_images(
            &self.claim_digest,
            self.key_images.iter().map(Vec::as_slice),
            self.valid_until_ms,
            view,
            now_ms,
        )
    }
}

/// The shielded reconciliation rule.
///
/// `now_ms` is a device clock, so expiry is a local judgement. A claim is
/// reported `Expired` only when the ledger has not finalized it: value that
/// moved cannot un-move.
///
/// **Every** input is asked about. A conflict on any input beats a
/// finalization on any other, and a view that finalized some inputs but not
/// all is an error, not money: a claim is atomic, and inventing a partial
/// state would be the merge M1 forbids.
pub fn reconcile_images<'a>(
    digest: &[u8; 32],
    key_images: impl Iterator<Item = &'a [u8]>,
    valid_until_ms: u64,
    view: &impl FinalityView,
    now_ms: u64,
) -> Result<SettlementState> {
    if let Some(reason) = view.rejected_claim(digest) {
        return Ok(SettlementState::RejectedCanonical(reason));
    }
    let mut finalized_here = 0;
    let mut inputs = 0;
    for key_image in key_images {
        inputs += 1;
        match view.finalized_claim(key_image) {
            Some(finalized) if finalized != *digest => {
                return Ok(SettlementState::RejectedConflict);
            }
            Some(_) => finalized_here += 1,
            None => {}
        }
    }
    if finalized_here == inputs && inputs > 0 {
        return Ok(SettlementState::Finalized);
    }
    if finalized_here > 0 {
        return Err(SettlementError::IncompleteFinality);
    }
    if valid_until_ms < now_ms {
        return Ok(SettlementState::Expired);
    }
    Ok(SettlementState::PendingCanonical)
}

/// An in-memory [`FinalityView`] with first-wins semantics, for tests and
/// simulations. A real view is chain-backed.
#[derive(Debug, Default, Clone)]
pub struct InMemoryFinalityView {
    finalized: BTreeMap<Vec<u8>, [u8; 32]>,
    rejected: BTreeMap<[u8; 32], CanonicalRejection>,
}

impl InMemoryFinalityView {
    pub fn new() -> Self {
        Self::default()
    }

    /// Finalize `digest` against each image, all or nothing, exactly as the
    /// chain's nullifier set does (M3, M1). Returns whether the claim took
    /// its images.
    pub fn finalize(&mut self, key_images: &[Vec<u8>], digest: [u8; 32]) -> bool {
        if key_images
            .iter()
            .any(|i| self.finalized.get(i).is_some_and(|held| *held != digest))
        {
            return false;
        }
        for image in key_images {
            self.finalized.insert(image.clone(), digest);
        }
        true
    }

    pub fn reject(&mut self, digest: [u8; 32], reason: CanonicalRejection) {
        self.rejected.insert(digest, reason);
    }
}

impl FinalityView for InMemoryFinalityView {
    fn finalized_claim(&self, key_image: &[u8]) -> Option<[u8; 32]> {
        self.finalized.get(key_image).copied()
    }
    fn rejected_claim(&self, digest: &[u8; 32]) -> Option<CanonicalRejection> {
        self.rejected.get(digest).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(images: &[u8], digest: u8) -> SettlementRef {
        SettlementRef::new(
            [1; 32],
            [digest; 32],
            images.iter().map(|i| vec![*i; 32]).collect(),
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn an_unseen_claim_is_pending_then_expires_but_never_final() {
        let view = InMemoryFinalityView::new();
        let claim = r(&[1], 0xa);
        assert_eq!(
            claim.reconcile(&view, 10).unwrap(),
            SettlementState::PendingCanonical
        );
        assert!(!claim.reconcile(&view, 10).unwrap().is_final());
        assert_eq!(
            claim.reconcile(&view, 2_000).unwrap(),
            SettlementState::Expired
        );
    }

    #[test]
    fn a_finalized_claim_stays_final_after_its_deadline() {
        let mut view = InMemoryFinalityView::new();
        let claim = r(&[1, 2], 0xa);
        assert!(view.finalize(claim.key_images(), *claim.claim_digest()));
        assert_eq!(
            claim.reconcile(&view, 99_999).unwrap(),
            SettlementState::Finalized
        );
    }

    #[test]
    fn a_partial_overlap_loses_and_takes_nothing() {
        let mut view = InMemoryFinalityView::new();
        let first = r(&[1, 2], 0xa);
        let second = r(&[3, 2], 0xb);
        assert!(view.finalize(first.key_images(), *first.claim_digest()));
        assert!(!view.finalize(second.key_images(), *second.claim_digest()));
        assert_eq!(
            second.reconcile(&view, 1).unwrap(),
            SettlementState::RejectedConflict
        );
        assert_eq!(
            view.finalized_claim(&[3; 32]),
            None,
            "no partial application"
        );
    }

    #[test]
    fn a_view_that_finalized_only_some_inputs_is_an_error_not_money() {
        struct Partial;
        impl FinalityView for Partial {
            fn finalized_claim(&self, key_image: &[u8]) -> Option<[u8; 32]> {
                (key_image == [1u8; 32]).then_some([0xa; 32])
            }
        }
        assert_eq!(
            r(&[1, 2], 0xa).reconcile(&Partial, 1).unwrap_err(),
            SettlementError::IncompleteFinality
        );
    }

    #[test]
    fn a_canonical_rejection_is_reported_and_malformed_references_are_refused() {
        let mut view = InMemoryFinalityView::new();
        let claim = r(&[1], 0xa);
        view.reject(*claim.claim_digest(), CanonicalRejection::WrongNetwork);
        assert_eq!(
            claim.reconcile(&view, 1).unwrap(),
            SettlementState::RejectedCanonical(CanonicalRejection::WrongNetwork)
        );
        assert!(SettlementRef::new([0; 32], [0; 32], vec![], 1).is_err());
        assert!(SettlementRef::new([0; 32], [0; 32], vec![vec![1; 32], vec![1; 32]], 1).is_err());
        assert!(SettlementRef::new([0; 32], [0; 32], vec![vec![]], 1).is_err());
        assert!(SettlementRef::new([0; 32], [0; 32], vec![vec![1; 65]], 1).is_err());
    }
}
