//! A settlement block body: the shielded spends, monetary epoch and mints a
//! proposer includes at one height. Order matters — it **is** the canonical
//! order [`crate::state::apply_block`] resolves conflicting spends by (M3,
//! `docs/INVARIANTS.md` §4): the first claim to take a key image keeps it,
//! permanently. There is no transparent claim list (D-0710).
//!
//! A [`NullifierRecord`] is not verified here, and cannot be, because the
//! cryptography that would validate it lives on the other side of the
//! voice/value wall; an injected verifier does that.

use mini_crypto::HashAlgorithm;
use mini_economy::ScalableEpochPlan;

use crate::nullifier::NullifierRecord;
use crate::shielded::ShieldedMint;

/// One monetary transition per block keeps issuance progression explicit and
/// bounds decoding before execution.
pub const MAX_MONETARY_EPOCHS_PER_BLOCK: usize = 1;

/// Hard cap on post-genesis mints per block, applied before any verification.
pub const MAX_MINTS_PER_BLOCK: usize = 256;

/// An ordered list of claims proposed for inclusion at one height.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettlementBlockBody {
    /// Shielded spends, as opaque `(key_image, claim_digest)` facts.
    ///
    /// A [`NullifierRecord`] is deliberately not verified by this crate —
    /// see [`crate::nullifier`] for what that costs and why it is the
    /// shape the voice/value wall permits.
    pub nullifiers: Vec<NullifierRecord>,
    pub monetary_epochs: Vec<ScalableEpochPlan>,
    /// Post-genesis issuance into the shielded pool, bounded by finalized,
    /// unallocated supply. Public amount, zero blinding, verifier-checked.
    pub mints: Vec<ShieldedMint>,
}

impl SettlementBlockBody {
    /// An empty body — a valid block that settles nothing, the same way an
    /// empty vote list is a structurally valid (if unfinalizable) quorum
    /// certificate.
    pub fn new() -> Self {
        SettlementBlockBody {
            nullifiers: Vec::new(),
            monetary_epochs: Vec::new(),
            mints: Vec::new(),
        }
    }

    /// Add shielded-spend records. Order is canonical: the first record to take a key image wins it.
    pub fn with_nullifiers(mut self, nullifiers: Vec<NullifierRecord>) -> Self {
        self.nullifiers = nullifiers;
        self
    }

    /// Add post-genesis mints. They apply after the block's spends and
    /// monetary epoch, in order, all or nothing.
    pub fn with_mints(mut self, mints: Vec<ShieldedMint>) -> Self {
        self.mints = mints;
        self
    }

    /// Add one or more proposed monetary epochs. Execution currently accepts
    /// at most one per block and validates it against finalized supply.
    pub fn with_monetary_epochs(mut self, epochs: Vec<ScalableEpochPlan>) -> Self {
        self.monetary_epochs = epochs;
        self
    }

    /// Content hash of the exact ordered body — what v2 block headers commit
    /// to separately from [`crate::state::LedgerState::commitment`]'s
    /// commitment to what the body resolved to.
    pub fn hash(&self) -> [u8; 32] {
        let mut w = Vec::new();
        w.extend_from_slice(b"mini-execution/settlement-block-body/v6");
        w.extend_from_slice(&(self.nullifiers.len() as u64).to_be_bytes());
        for record in &self.nullifiers {
            w.extend_from_slice(&record.canonical_bytes());
        }
        w.extend_from_slice(&(self.monetary_epochs.len() as u64).to_be_bytes());
        for epoch in &self.monetary_epochs {
            let bytes = epoch.canonical_bytes();
            w.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            w.extend_from_slice(&bytes);
        }
        w.extend_from_slice(&(self.mints.len() as u64).to_be_bytes());
        for mint in &self.mints {
            w.extend_from_slice(&mint.output.public_key);
            w.extend_from_slice(&mint.output.amount_commitment);
            w.extend_from_slice(&mint.amount_micro.to_be_bytes());
            w.extend_from_slice(&mint.unlock.allocation_key);
            w.extend_from_slice(&mint.unlock.epoch.to_be_bytes());
            w.extend_from_slice(&mint.unlock.signature);
        }
        HashAlgorithm::Blake3.digest(&w)
    }
}
