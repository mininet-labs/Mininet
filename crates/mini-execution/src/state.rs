//! The settlement ledger state: shielded-only (D-0710).
//!
//! A finalized payment is a set of key images (nullifiers) that the chain
//! recorded first, the outputs it created, and its public fee. There is no
//! payer, no payee, no per-payer sequence and no cleartext balance anywhere in
//! this state: the transparent claim and its balance map were deleted outright
//! (roadmap R3). Value enters the shielded pool only through an explicit
//! genesis allocation or a [`crate::ShieldedMint`], both public-amount and
//! zero-blinding, so total issuance stays auditable as a sum of public numbers.
//!
//! [`LedgerState`] implements [`mini_settlement::FinalityView`]: the whole
//! surface a wallet or coordination crate reads from canonical state is "which
//! claim, if any, was the first to take this key image" (M3).

use std::collections::BTreeMap;

use mini_crypto::HashAlgorithm;
use mini_economy::{Amount, IssuancePolicy, MonetaryLedger};
use mini_settlement::MININET_NETWORK_ID;

use crate::body::SettlementBlockBody;
use crate::error::{ExecutionError, Result};

/// The deterministic result of applying every finalized block up to some
/// height: the nullifier set, the shielded pool, the monetary ledger and the
/// unallocated issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerState {
    pub(crate) network_id: [u8; 32],
    /// Shielded spends: key image -> the digest of the claim that first
    /// spent it. Opaque bytes on both sides; see [`crate::nullifier`].
    pub(crate) nullifiers: BTreeMap<Vec<u8>, [u8; 32]>,
    pub(crate) monetary: MonetaryLedger,
    pub(crate) shielded: crate::shielded::ShieldedLedger,
    /// Finalized issuance not yet placed in the shielded pool: grows with
    /// finalized monetary epochs and collected fees, shrinks with mints.
    pub(crate) unallocated_circulating: Amount,
}

impl LedgerState {
    /// The empty state — genesis, nothing settled yet.
    pub fn new() -> Self {
        Self::with_genesis_supply(Amount::ZERO)
    }

    /// Construct genesis with an explicitly supplied circulating MINI amount.
    pub fn with_genesis_supply(genesis_circulating: Amount) -> Self {
        Self::with_network_and_genesis_supply(MININET_NETWORK_ID, genesis_circulating)
    }

    pub fn with_network_and_genesis_supply(
        network_id: [u8; 32],
        genesis_circulating: Amount,
    ) -> Self {
        Self {
            network_id,
            nullifiers: BTreeMap::new(),
            monetary: MonetaryLedger::new(genesis_circulating),
            shielded: crate::shielded::ShieldedLedger::default(),
            unallocated_circulating: genesis_circulating,
        }
    }

    pub fn monetary(&self) -> &MonetaryLedger {
        &self.monetary
    }

    pub fn network_id(&self) -> [u8; 32] {
        self.network_id
    }

    /// The digest of the claim that first spent `key_image`, if the chain
    /// has finalized one.
    ///
    /// This is the whole surface a shielded wallet reads from canonical
    /// state. Pair it with `mini_private_payment::ChainBackedPrivateLedger`
    /// — which this crate deliberately cannot name — to reconcile a private
    /// claim against real finality.
    pub fn finalized_nullifier(&self, key_image: &[u8]) -> Option<[u8; 32]> {
        self.nullifiers.get(key_image).copied()
    }

    /// Configure a funded shielded genesis. Real network genesis must be
    /// established by its governing process; this constructor grants no authority.
    pub fn with_shielded_genesis(
        network_id: [u8; 32],
        allocations: Vec<crate::ShieldedGenesisAllocation>,
        verifier: &dyn crate::ClaimVerifier,
    ) -> Result<Self> {
        let shielded =
            crate::shielded::ShieldedLedger::genesis(&network_id, allocations, verifier)?;
        let mut state = Self::with_network_and_genesis_supply(
            network_id,
            Amount::from_micro(shielded.pool_micro()),
        );
        state.unallocated_circulating = Amount::ZERO;
        state.shielded = shielded;
        state.verify_supply_conservation()?;
        Ok(state)
    }

    /// Configure the standing mint allowances for this network (D-0772). Part
    /// of genesis configuration: set once, bound into the state commitment and
    /// every snapshot. With none configured, **no mint is ever accepted**, so a
    /// proposer cannot place unallocated issuance anywhere.
    pub fn with_mint_allocations(
        mut self,
        allocations: Vec<crate::MintAllocation>,
    ) -> Result<Self> {
        self.shielded = std::mem::take(&mut self.shielded).with_allocations(allocations)?;
        Ok(self)
    }

    pub fn shielded_genesis_commitment(&self) -> [u8; 32] {
        self.shielded.genesis_commitment()
    }
    pub fn shielded_outputs(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        self.shielded.outputs()
    }
    pub fn shielded_pool(&self) -> Amount {
        Amount::from_micro(self.shielded.pool_micro())
    }

    /// How many shielded spends this state has finalized.
    pub fn nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }

    pub fn unallocated_circulating(&self) -> Amount {
        self.unallocated_circulating
    }

    /// A commitment to this exact state, suitable for a block header's
    /// `state_root`: BLAKE3 over the canonically-sorted (payer, sequence,
    /// digest) triples. `BTreeMap` iteration is already key-sorted, so two
    /// states with the same entries always produce the same commitment
    /// regardless of the order those entries were inserted in — the
    /// property that makes "two honest nodes reconcile to one answer"
    /// (Directive 4) checkable as a plain equality on this one hash.
    pub fn commitment(&self) -> [u8; 32] {
        let mut w = Vec::new();
        w.extend_from_slice(b"mini-execution/ledger-state/v6");
        w.extend_from_slice(&self.network_id);
        w.extend_from_slice(&(self.nullifiers.len() as u64).to_be_bytes());
        for (key_image, claim_digest) in &self.nullifiers {
            w.extend_from_slice(&(key_image.len() as u32).to_be_bytes());
            w.extend_from_slice(key_image);
            w.extend_from_slice(claim_digest);
        }
        w.extend_from_slice(&self.shielded.to_bytes());
        w.extend_from_slice(&self.monetary.commitment().to_bytes());
        w.extend_from_slice(&self.unallocated_circulating.as_micro().to_be_bytes());
        HashAlgorithm::Blake3.digest(&w)
    }

    /// Shielded pool plus unallocated issuance must equal circulating supply.
    pub fn verify_supply_conservation(&self) -> Result<()> {
        let accounted = self
            .unallocated_circulating
            .checked_add(self.shielded_pool())
            .map_err(|_| ExecutionError::AmountOverflow)?;
        let circulating = self
            .monetary
            .circulating_supply()
            .map_err(ExecutionError::InvalidMonetaryEpoch)?;
        if accounted != circulating {
            return Err(ExecutionError::SupplyConservationViolation);
        }
        Ok(())
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}

/// The chain-backed finality view for shielded payments: a key image is
/// finalized exactly when the canonical nullifier set holds it. Coordination
/// crates reconcile a `mini_settlement::SettlementRef` against this without
/// linking the value stack.
impl mini_settlement::FinalityView for LedgerState {
    fn finalized_claim(&self, key_image: &[u8]) -> Option<[u8; 32]> {
        self.finalized_nullifier(key_image)
    }
}

impl LedgerState {
    /// Independently validate every shielded claim retained in a checkpoint.
    /// Decoding and a finality certificate do not establish spend validity.
    pub fn verify_shielded_claims(
        &self,
        verifier: Option<&dyn crate::ClaimVerifier>,
    ) -> Result<()> {
        self.shielded.verify_replay(
            &self.network_id,
            &self.nullifiers,
            self.monetary.last_epoch(),
            verifier,
        )
    }
}

/// Apply a finalized block's body to `prev`, producing the next state, for a
/// body that carries no shielded spend or mint (a verifier is then not needed).
///
/// Per spend group, in body order (canonical order -- M3): a claim takes its
/// key images only if none is held by a different claim, all or nothing (M1).
/// See [`apply_block_with_verifier`] for the rules and the fail-closed cases.
pub fn apply_block(prev: &LedgerState, body: &SettlementBlockBody) -> Result<LedgerState> {
    apply_block_with_verifier(prev, body, None)
}

/// Apply a body, requiring a verifier whenever it contains shielded spends or
/// mints. A body with neither (an empty block, or only a monetary epoch) may
/// omit it. Missing evidence fails closed.
pub fn apply_block_with_verifier(
    prev: &LedgerState,
    body: &SettlementBlockBody,
    claim_verifier: Option<&dyn crate::ClaimVerifier>,
) -> Result<LedgerState> {
    if body.monetary_epochs.len() > crate::body::MAX_MONETARY_EPOCHS_PER_BLOCK {
        return Err(ExecutionError::TooManyMonetaryEpochs);
    }
    if body.nullifiers.len() > crate::nullifier::MAX_NULLIFIERS_PER_BLOCK {
        return Err(ExecutionError::TooManyNullifiers);
    }
    if body.mints.len() > crate::body::MAX_MINTS_PER_BLOCK {
        return Err(ExecutionError::TooManyMints);
    }
    if (!body.nullifiers.is_empty() || !body.mints.is_empty()) && claim_verifier.is_none() {
        return Err(ExecutionError::MissingClaimVerifier);
    }
    let mut next = prev.clone();
    apply_nullifiers(&mut next, &body.nullifiers, claim_verifier)?;
    if let Some(epoch) = body.monetary_epochs.first() {
        epoch
            .to_wire_bytes()
            .map_err(ExecutionError::InvalidMonetaryEpoch)?;
        let before = next
            .monetary
            .circulating_supply()
            .map_err(ExecutionError::InvalidMonetaryEpoch)?;
        next.monetary = next
            .monetary
            .apply_epoch(epoch, &IssuancePolicy::d0074())
            .map_err(ExecutionError::InvalidMonetaryEpoch)?;
        let after = next
            .monetary
            .circulating_supply()
            .map_err(ExecutionError::InvalidMonetaryEpoch)?;
        let newly_circulating = after
            .checked_sub(before)
            .map_err(|_| ExecutionError::SupplyConservationViolation)?;
        next.unallocated_circulating = next
            .unallocated_circulating
            .checked_add(newly_circulating)
            .map_err(|_| ExecutionError::AmountOverflow)?;
    }
    let last_epoch = next.monetary.last_epoch();
    apply_mints(&mut next, &body.mints, last_epoch, claim_verifier)?;
    next.verify_supply_conservation()?;
    Ok(next)
}

/// Place finalized, unallocated issuance into the shielded pool.
///
/// Each mint is verified (public amount, zero blinding), must name a fresh
/// output key, and may not exceed what is still unallocated. The whole body
/// is rejected on the first failure; nothing is minted partially, and a mint
/// moves value between two buckets that supply conservation already counts,
/// so it cannot create value.
fn apply_mints(
    state: &mut LedgerState,
    mints: &[crate::ShieldedMint],
    last_epoch: Option<u64>,
    claim_verifier: Option<&dyn crate::ClaimVerifier>,
) -> Result<()> {
    if mints.is_empty() {
        return Ok(());
    }
    let verifier = claim_verifier.ok_or(ExecutionError::MissingClaimVerifier)?;
    for mint in mints {
        let amount = Amount::from(mint.amount_micro);
        state.unallocated_circulating = state
            .unallocated_circulating
            .checked_sub(amount)
            .map_err(|_| ExecutionError::MintExceedsUnallocated)?;
        state
            .shielded
            .mint(&state.network_id, mint, last_epoch, verifier)?;
    }
    Ok(())
}

/// Finalize shielded spends, one **claim** at a time rather than one record
/// at a time.
///
/// Records carrying the same `claim_digest` are one spend, and a spend is
/// all-or-nothing. A claim spending outputs `{X, Y}` where `Y` was already
/// spent by somebody else must take neither — recording `X` and dropping
/// `Y` would finalize half a double-spend as a success, leaving `X` burned
/// by a claim that no honest verifier accepts. That is the merge M1
/// forbids, arriving through partial application.
///
/// Within that rule the discipline is first-wins, in body order (M3):
/// a claim keeps a key image permanently. Re-including a group already finalized
/// under the same digest is idempotent, because networks re-deliver and a
/// duplicate is not a double-spend.
///
/// Every group must carry valid evidence before any nullifier is applied.
/// Missing or rejected evidence invalidates the entire candidate body.
fn apply_nullifiers(
    state: &mut LedgerState,
    records: &[crate::nullifier::NullifierRecord],
    claim_verifier: Option<&dyn crate::ClaimVerifier>,
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let verifier = claim_verifier.ok_or(ExecutionError::MissingClaimVerifier)?;
    let mut order: Vec<[u8; 32]> = Vec::new();
    let mut groups: BTreeMap<[u8; 32], Vec<&crate::nullifier::NullifierRecord>> = BTreeMap::new();
    for record in records {
        if !record.is_well_formed() {
            return Err(ExecutionError::InvalidShieldedClaim);
        }
        let entry = groups.entry(record.claim_digest).or_insert_with(|| {
            order.push(record.claim_digest);
            Vec::new()
        });
        entry.push(record);
    }

    for digest in order {
        let Some(group) = groups.get(&digest) else {
            continue;
        };
        let owned: Vec<_> = group.iter().map(|record| (*record).clone()).collect();
        let effects = verifier
            .verify_claim(&state.network_id, &digest, &owned)
            .ok_or(ExecutionError::InvalidShieldedClaim)?;
        let takeable = group.iter().all(|record| {
            match state.nullifiers.get(&record.key_image) {
                // Free, or already ours: a re-broadcast of the same claim.
                None => true,
                Some(held) => *held == digest,
            }
        });
        if !takeable {
            continue;
        }
        let fee = state.shielded.apply(digest, effects)?;
        state.unallocated_circulating = state
            .unallocated_circulating
            .checked_add(Amount::from(fee))
            .map_err(|_| ExecutionError::AmountOverflow)?;
        for record in group {
            state.nullifiers.insert(record.key_image.clone(), digest);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_body_leaves_state_unchanged() {
        let prev = LedgerState::new();
        let next = apply_block(&prev, &SettlementBlockBody::default()).unwrap();
        assert_eq!(prev, next);
    }

    #[test]
    fn a_body_with_a_spend_is_refused_without_a_verifier() {
        let body = SettlementBlockBody::default().with_nullifiers(vec![
            crate::nullifier::NullifierRecord::new(vec![1; 32], [2; 32]),
        ]);
        assert_eq!(
            apply_block(&LedgerState::new(), &body).unwrap_err(),
            ExecutionError::MissingClaimVerifier
        );
    }

    #[test]
    fn state_commitment_is_deterministic_and_binds_network_and_supply() {
        let a = LedgerState::with_genesis_supply(Amount::from(100));
        let b = LedgerState::with_genesis_supply(Amount::from(100));
        assert_eq!(a.commitment(), b.commitment());
        assert_ne!(a.commitment(), LedgerState::new().commitment());
        assert_ne!(
            a.commitment(),
            LedgerState::with_network_and_genesis_supply([9; 32], Amount::from(100)).commitment()
        );
    }

    #[test]
    fn unallocated_supply_alone_conserves() {
        let state = LedgerState::with_genesis_supply(Amount::from(100));
        state.verify_supply_conservation().unwrap();
        assert_eq!(state.unallocated_circulating(), Amount::from(100));
        assert_eq!(state.shielded_pool(), Amount::ZERO);
    }
}
