//! The settlement ledger state: for each payer, only the *latest*
//! finalized `(sequence, claim_digest)` pair. That is deliberately all
//! [`mini_settlement::reconcile`] ever needs from a
//! [`mini_settlement::CanonicalLedgerView`] — it only ever asks
//! `finalized_claim_digest` for the sequence `finalized_sequence` itself
//! just returned — so this state carries no more history than the
//! protocol it backs actually reads, the same "don't build more than the
//! seam requires" discipline `mini_settlement::InMemoryLedgerView` already
//! modeled as a test double. This module makes that seam real.

use std::collections::BTreeMap;

use mini_crypto::{HashAlgorithm, SignatureSuite, VerifyingKey};
use mini_economy::{Amount, IssuancePolicy, MonetaryLedger};
use mini_settlement::{
    claim_digest, verify_claim_signature, CanonicalLedgerView, CanonicalRejection, PaymentClaim,
    MININET_NETWORK_ID,
};

use crate::body::SettlementBlockBody;
use crate::error::{ExecutionError, Result};

/// Supports current/PQ opaque account identifiers while bounding state-memory
/// amplification from an untrusted payee field.
pub const MAX_ACCOUNT_BYTES: usize = 4_096;

/// The deterministic result of applying every finalized block up to some
/// height: one `(sequence, digest)` high-water-mark per payer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerState {
    pub(crate) network_id: [u8; 32],
    pub(crate) finalized: BTreeMap<Vec<u8>, (u64, [u8; 32])>,
    pub(crate) rejected: BTreeMap<[u8; 32], CanonicalRejection>,
    /// Shielded spends: key image -> the digest of the claim that first
    /// spent it. Opaque bytes on both sides; see [`crate::nullifier`].
    pub(crate) nullifiers: BTreeMap<Vec<u8>, [u8; 32]>,
    pub(crate) monetary: MonetaryLedger,
    pub(crate) shielded: crate::shielded::ShieldedLedger,
    pub(crate) balances: BTreeMap<Vec<u8>, Amount>,
    pub(crate) allocated_circulating: Amount,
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
            finalized: BTreeMap::new(),
            rejected: BTreeMap::new(),
            nullifiers: BTreeMap::new(),
            monetary: MonetaryLedger::new(genesis_circulating),
            shielded: crate::shielded::ShieldedLedger::default(),
            balances: BTreeMap::new(),
            allocated_circulating: Amount::ZERO,
            unallocated_circulating: genesis_circulating,
        }
    }

    /// Construct a transparent Tier-0 account allocation. The allocations
    /// must account for the exact genesis circulating supply.
    pub fn with_genesis_balances(
        genesis_circulating: Amount,
        allocations: Vec<(Vec<u8>, Amount)>,
    ) -> Result<Self> {
        Self::with_network_and_genesis_balances(
            MININET_NETWORK_ID,
            genesis_circulating,
            allocations,
        )
    }

    pub fn with_network_and_genesis_balances(
        network_id: [u8; 32],
        genesis_circulating: Amount,
        allocations: Vec<(Vec<u8>, Amount)>,
    ) -> Result<Self> {
        let mut balances = BTreeMap::new();
        let mut allocated = Amount::ZERO;
        for (account, amount) in allocations {
            if !is_supported_account(&account)
                || amount == Amount::ZERO
                || balances.insert(account, amount).is_some()
            {
                return Err(ExecutionError::InvalidGenesisAllocation);
            }
            allocated = allocated
                .checked_add(amount)
                .map_err(|_| ExecutionError::AmountOverflow)?;
        }
        if allocated != genesis_circulating {
            return Err(ExecutionError::InvalidGenesisAllocation);
        }
        Ok(Self {
            network_id,
            finalized: BTreeMap::new(),
            rejected: BTreeMap::new(),
            nullifiers: BTreeMap::new(),
            monetary: MonetaryLedger::new(genesis_circulating),
            shielded: crate::shielded::ShieldedLedger::default(),
            balances,
            allocated_circulating: allocated,
            unallocated_circulating: Amount::ZERO,
        })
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

    pub fn balance(&self, account: &[u8]) -> Amount {
        self.balances.get(account).copied().unwrap_or(Amount::ZERO)
    }

    pub fn unallocated_circulating(&self) -> Amount {
        self.unallocated_circulating
    }

    pub fn allocated_circulating(&self) -> Amount {
        self.allocated_circulating
    }

    pub fn balances(&self) -> &BTreeMap<Vec<u8>, Amount> {
        &self.balances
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
        w.extend_from_slice(b"mini-execution/ledger-state/v5");
        w.extend_from_slice(&self.network_id);
        w.extend_from_slice(&(self.finalized.len() as u64).to_be_bytes());
        for (payer, (sequence, digest)) in &self.finalized {
            w.extend_from_slice(&(payer.len() as u32).to_be_bytes());
            w.extend_from_slice(payer);
            w.extend_from_slice(&sequence.to_be_bytes());
            w.extend_from_slice(digest);
        }
        w.extend_from_slice(&(self.rejected.len() as u64).to_be_bytes());
        for (digest, reason) in &self.rejected {
            w.extend_from_slice(digest);
            w.push(rejection_tag(*reason));
        }
        w.extend_from_slice(&(self.nullifiers.len() as u64).to_be_bytes());
        for (key_image, claim_digest) in &self.nullifiers {
            w.extend_from_slice(&(key_image.len() as u32).to_be_bytes());
            w.extend_from_slice(key_image);
            w.extend_from_slice(claim_digest);
        }
        w.extend_from_slice(&self.shielded.to_bytes());
        w.extend_from_slice(&self.monetary.commitment().to_bytes());
        w.extend_from_slice(&(self.balances.len() as u64).to_be_bytes());
        for (account, balance) in &self.balances {
            w.extend_from_slice(&(account.len() as u32).to_be_bytes());
            w.extend_from_slice(account);
            w.extend_from_slice(&balance.as_micro().to_be_bytes());
        }
        w.extend_from_slice(&self.allocated_circulating.as_micro().to_be_bytes());
        w.extend_from_slice(&self.unallocated_circulating.as_micro().to_be_bytes());
        HashAlgorithm::Blake3.digest(&w)
    }

    pub fn verify_supply_conservation(&self) -> Result<()> {
        let accounted = self
            .allocated_circulating
            .checked_add(self.unallocated_circulating)
            .and_then(|amount| amount.checked_add(self.shielded_pool()))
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

    /// Expensive audit/recovery check. Ordinary block execution uses the
    /// consensus-tracked `allocated_circulating` total in O(1).
    pub fn verify_balance_map_total(&self) -> Result<()> {
        let mut recomputed = Amount::ZERO;
        for balance in self.balances.values() {
            recomputed = recomputed
                .checked_add(*balance)
                .map_err(|_| ExecutionError::AmountOverflow)?;
        }
        if recomputed != self.allocated_circulating {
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

impl CanonicalLedgerView for LedgerState {
    fn finalized_sequence(&self, payer: &[u8]) -> Option<u64> {
        self.finalized.get(payer).map(|(sequence, _)| *sequence)
    }

    fn finalized_claim_digest(&self, payer: &[u8], sequence: u64) -> Option<[u8; 32]> {
        self.finalized
            .get(payer)
            .filter(|(finalized_sequence, _)| *finalized_sequence == sequence)
            .map(|(_, digest)| *digest)
    }

    fn rejected_claim(&self, digest: &[u8; 32]) -> Option<CanonicalRejection> {
        self.rejected.get(digest).copied()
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
        self.shielded
            .verify_replay(&self.network_id, &self.nullifiers, verifier)
    }
}

/// Apply a finalized block's body to `prev`, producing the next state.
///
/// Per claim, in body order (canonical order — M3): a claim wins its
/// `(payer, sequence)` slot only if it strictly exceeds that payer's
/// current high-water-mark, which then becomes the new mark. Everything
/// else is silently dropped, never merged, never partially honored (M1):
/// a claim with a bad signature, an already-claimed sequence (whether the
/// digest matches or not — first inclusion wins, permanently), or a
/// sequence at or below what's already finalized. This mirrors
/// [`mini_settlement::reconcile`]'s own rules exactly, because this
/// function is what makes `reconcile`'s answers real instead of
/// hypothetical: whatever this produces *is* what a [`LedgerState`]-backed
/// `CanonicalLedgerView` reports afterward.
pub fn apply_block(prev: &LedgerState, body: &SettlementBlockBody) -> Result<LedgerState> {
    apply_block_with_verifier(prev, body, None)
}

/// Apply a body, requiring a verifier whenever it contains shielded spends.
/// Transparent-only callers may omit the verifier. Missing evidence fails closed.
///
pub fn apply_block_with_verifier(
    prev: &LedgerState,
    body: &SettlementBlockBody,
    claim_verifier: Option<&dyn crate::ClaimVerifier>,
) -> Result<LedgerState> {
    if body.claims.len() > crate::body::MAX_CLAIMS_PER_BLOCK {
        return Err(ExecutionError::TooManyClaims);
    }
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
    for claim in &body.claims {
        apply_one_claim(&mut next, claim)?;
    }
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
    apply_mints(&mut next, &body.mints, claim_verifier)?;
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
        state.shielded.mint(&state.network_id, mint, verifier)?;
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
/// Within that rule the discipline is the transparent path's: first wins,
/// permanently, in body order (M3). Re-including a group already finalized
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

fn apply_one_claim(state: &mut LedgerState, claim: &PaymentClaim) -> Result<()> {
    if verify_claim_signature(claim).is_err() {
        return Ok(());
    }
    let digest = claim_digest(claim);
    if claim.network_id != state.network_id {
        state
            .rejected
            .insert(digest, CanonicalRejection::WrongNetwork);
        return Ok(());
    }
    if !is_supported_account(&claim.payee) {
        state
            .rejected
            .insert(digest, CanonicalRejection::UnsupportedPayee);
        return Ok(());
    }
    let current = state.finalized_sequence(&claim.payer);
    let wins = match current {
        None => true,
        Some(existing_sequence) => claim.sequence > existing_sequence,
    };
    if !wins {
        state
            .rejected
            .insert(digest, CanonicalRejection::StaleSequence);
        return Ok(());
    }
    let amount = Amount::from(claim.amount_micro);
    let payer_balance = state.balance(&claim.payer);
    if payer_balance < amount {
        state
            .rejected
            .insert(digest, CanonicalRejection::InsufficientFunds);
        return Ok(());
    }
    if claim.payer != claim.payee {
        let payee_balance = state.balance(&claim.payee);
        let debited = payer_balance
            .checked_sub(amount)
            .map_err(|_| ExecutionError::SupplyConservationViolation)?;
        let credited = payee_balance
            .checked_add(amount)
            .map_err(|_| ExecutionError::AmountOverflow)?;
        if debited == Amount::ZERO {
            state.balances.remove(&claim.payer);
        } else {
            state.balances.insert(claim.payer.clone(), debited);
        }
        state.balances.insert(claim.payee.clone(), credited);
    }
    // A previously unaffordable claim may be retried after the payer receives
    // funds. Finalization is the newer canonical outcome for that exact
    // digest and must replace its earlier rejection.
    state.rejected.remove(&digest);
    state
        .finalized
        .insert(claim.payer.clone(), (claim.sequence, digest));
    Ok(())
}

fn rejection_tag(reason: CanonicalRejection) -> u8 {
    match reason {
        CanonicalRejection::WrongNetwork => 0,
        CanonicalRejection::UnsupportedPayee => 1,
        CanonicalRejection::StaleSequence => 2,
        CanonicalRejection::InsufficientFunds => 3,
        // Gate #28, D-0513: kept numerically identical to
        // `snapshot::rejection_tag`'s own append-only tag for the same
        // variant.
        CanonicalRejection::UnrecognizedAnchor => 4,
    }
}

pub(crate) fn is_supported_account(account: &[u8]) -> bool {
    !account.is_empty()
        && account.len() <= MAX_ACCOUNT_BYTES
        && VerifyingKey::from_suite_bytes(SignatureSuite::DEFAULT, account).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mini_crypto::SigningKey;
    use mini_settlement::sign_claim;

    fn payer() -> SigningKey {
        SigningKey::from_seed(&[0x33; 32])
    }

    fn funded_state(amount_micro: u64) -> LedgerState {
        let account = payer().verifying_key().to_bytes().to_vec();
        let amount = Amount::from(amount_micro);
        LedgerState::with_genesis_balances(amount, vec![(account, amount)]).unwrap()
    }

    fn recipient(seed: u8) -> Vec<u8> {
        SigningKey::from_seed(&[seed; 32])
            .verifying_key()
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn an_empty_body_leaves_state_unchanged() {
        let prev = LedgerState::new();
        let body = SettlementBlockBody::new(vec![]);
        let next = apply_block(&prev, &body).unwrap();
        assert_eq!(prev, next);
    }

    #[test]
    fn a_single_valid_claim_finalizes() {
        let claim =
            sign_claim(&payer(), &recipient(0x41), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        let body = SettlementBlockBody::new(vec![claim.clone()]);
        let next = apply_block(&funded_state(1_000), &body).unwrap();
        assert_eq!(next.finalized_sequence(&claim.payer), Some(0));
        assert_eq!(
            next.finalized_claim_digest(&claim.payer, 0),
            Some(mini_settlement::claim_digest(&claim))
        );
    }

    #[test]
    fn a_tampered_claim_is_dropped_not_finalized() {
        let mut claim =
            sign_claim(&payer(), &recipient(0x41), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        claim.amount_micro = 999_999; // invalidates the signature
        let body = SettlementBlockBody::new(vec![claim.clone()]);
        let next = apply_block(&funded_state(1_000), &body).unwrap();
        assert_eq!(next.finalized_sequence(&claim.payer), None);
    }

    #[test]
    fn two_conflicting_claims_in_one_body_the_first_in_order_wins() {
        let claim_a =
            sign_claim(&payer(), &recipient(0x41), 500, 0, 10_000, b"chain-1", 0).unwrap();
        let claim_b =
            sign_claim(&payer(), &recipient(0x42), 500, 0, 10_000, b"chain-1", 0).unwrap();
        assert_ne!(
            mini_settlement::claim_digest(&claim_a),
            mini_settlement::claim_digest(&claim_b)
        );

        let body = SettlementBlockBody::new(vec![claim_a.clone(), claim_b.clone()]);
        let next = apply_block(&funded_state(1_000), &body).unwrap();
        assert_eq!(
            next.finalized_claim_digest(&claim_a.payer, 0),
            Some(mini_settlement::claim_digest(&claim_a)),
            "the first claim at a slot wins; the second is dropped, never merged"
        );
    }

    #[test]
    fn a_higher_sequence_in_a_later_block_supersedes_the_previous_finalized_entry() {
        let first =
            sign_claim(&payer(), &recipient(0x41), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        let second =
            sign_claim(&payer(), &recipient(0x42), 2_000, 1, 10_000, b"chain-2", 0).unwrap();

        let after_first = apply_block(
            &funded_state(3_000),
            &SettlementBlockBody::new(vec![first.clone()]),
        )
        .unwrap();
        let after_second = apply_block(
            &after_first,
            &SettlementBlockBody::new(vec![second.clone()]),
        )
        .unwrap();

        assert_eq!(after_second.finalized_sequence(&first.payer), Some(1));
        assert_eq!(
            after_second.finalized_claim_digest(&first.payer, 1),
            Some(mini_settlement::claim_digest(&second))
        );
    }

    #[test]
    fn a_stale_or_repeated_sequence_in_a_later_block_never_overwrites_the_finalized_entry() {
        let first =
            sign_claim(&payer(), &recipient(0x41), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        let replay_attempt = sign_claim(
            &payer(),
            &recipient(0x42),
            999_999,
            0,
            10_000,
            b"chain-1",
            0,
        )
        .unwrap();

        let after_first = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![first.clone()]),
        )
        .unwrap();
        let after_replay = apply_block(
            &after_first,
            &SettlementBlockBody::new(vec![replay_attempt]),
        )
        .unwrap();

        assert_eq!(
            after_replay.finalized_claim_digest(&first.payer, 0),
            Some(mini_settlement::claim_digest(&first)),
            "an already-finalized slot can never be overwritten by a later block"
        );
    }

    #[test]
    fn state_commitment_is_deterministic_and_content_sensitive() {
        let claim =
            sign_claim(&payer(), &recipient(0x41), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        let body = SettlementBlockBody::new(vec![claim]);
        let a = apply_block(&funded_state(1_000), &body).unwrap();
        let b = apply_block(&funded_state(1_000), &body).unwrap();
        assert_eq!(a.commitment(), b.commitment());
        assert_ne!(a.commitment(), LedgerState::new().commitment());
    }

    #[test]
    fn too_many_claims_is_rejected_before_processing() {
        use mini_crypto::{Signature, SignatureSuite};

        // Cheap placeholder claims (garbage, unsigned-in-effect) are fine
        // here: the cap check must happen before any per-claim signature
        // verification, so an over-cap body is rejected regardless of
        // content.
        let placeholder = PaymentClaim {
            network_id: MININET_NETWORK_ID,
            payer: vec![0u8; 32],
            payee: vec![1u8; 32],
            amount_micro: 1,
            sequence: 0,
            valid_until_ms: u64::MAX,
            last_known_chain: vec![],
            signature: Signature::from_suite_bytes(SignatureSuite::Ed25519, &[0u8; 64]).unwrap(),
        };
        let claims = vec![placeholder; crate::body::MAX_CLAIMS_PER_BLOCK + 1];
        let body = SettlementBlockBody::new(claims);
        assert_eq!(
            apply_block(&LedgerState::new(), &body).unwrap_err(),
            ExecutionError::TooManyClaims
        );
    }

    #[test]
    fn transfer_debits_credits_and_conserves_supply() {
        let claim = sign_claim(&payer(), &recipient(0x41), 400, 0, 10_000, b"chain-1", 0).unwrap();
        let next = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![claim.clone()]),
        )
        .unwrap();
        assert_eq!(next.balance(&claim.payer), Amount::from(600));
        assert_eq!(next.balance(&claim.payee), Amount::from(400));
        assert_eq!(next.unallocated_circulating(), Amount::ZERO);
        next.verify_supply_conservation().unwrap();
        next.verify_balance_map_total().unwrap();
    }

    #[test]
    fn overspend_is_not_finalized_and_does_not_consume_sequence() {
        let too_large =
            sign_claim(&payer(), &recipient(0x41), 1_001, 0, 10_000, b"chain-1", 0).unwrap();
        let valid =
            sign_claim(&payer(), &recipient(0x42), 1_000, 0, 10_000, b"chain-1", 0).unwrap();
        let after_rejected = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![too_large.clone()]),
        )
        .unwrap();
        assert_eq!(after_rejected.finalized_sequence(&too_large.payer), None);
        assert_eq!(
            after_rejected.balance(&too_large.payer),
            Amount::from(1_000)
        );
        assert_eq!(
            after_rejected.rejected_claim(&claim_digest(&too_large)),
            Some(CanonicalRejection::InsufficientFunds)
        );

        let after_valid = apply_block(
            &after_rejected,
            &SettlementBlockBody::new(vec![valid.clone()]),
        )
        .unwrap();
        assert_eq!(after_valid.finalized_sequence(&valid.payer), Some(0));
        assert_eq!(after_valid.balance(&valid.payee), Amount::from(1_000));
    }

    #[test]
    fn a_claim_for_another_network_is_rejected_without_moving_value() {
        let foreign_network = [0xA5; 32];
        let claim = mini_settlement::sign_claim_for_network(
            &payer(),
            &recipient(0x41),
            400,
            0,
            10_000,
            &foreign_network,
            b"foreign-head",
            0,
        )
        .unwrap();
        let next = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![claim.clone()]),
        )
        .unwrap();
        assert_eq!(next.balance(&claim.payer), Amount::from(1_000));
        assert_eq!(next.balance(&claim.payee), Amount::ZERO);
        assert_eq!(
            next.rejected_claim(&claim_digest(&claim)),
            Some(CanonicalRejection::WrongNetwork)
        );
    }

    #[test]
    fn an_exact_overspend_retry_can_finalize_after_the_payer_receives_funds() {
        let payer_key = payer();
        let donor = SigningKey::from_seed(&[0x44; 32]);
        let payer_account = payer_key.verifying_key().to_bytes().to_vec();
        let donor_account = donor.verifying_key().to_bytes().to_vec();
        let state = LedgerState::with_genesis_balances(
            Amount::from(1_001),
            vec![
                (payer_account.clone(), Amount::from(1_000)),
                (donor_account, Amount::from(1)),
            ],
        )
        .unwrap();
        let claim = sign_claim(&payer_key, &recipient(0x41), 1_001, 0, 10_000, b"head", 0).unwrap();
        let after_rejection =
            apply_block(&state, &SettlementBlockBody::new(vec![claim.clone()])).unwrap();
        assert_eq!(
            after_rejection.rejected_claim(&claim_digest(&claim)),
            Some(CanonicalRejection::InsufficientFunds)
        );

        let funding = sign_claim(&donor, &payer_account, 1, 0, 10_000, b"head", 0).unwrap();
        let funded =
            apply_block(&after_rejection, &SettlementBlockBody::new(vec![funding])).unwrap();
        let finalized =
            apply_block(&funded, &SettlementBlockBody::new(vec![claim.clone()])).unwrap();
        assert_eq!(finalized.finalized_sequence(&claim.payer), Some(0));
        assert_eq!(finalized.rejected_claim(&claim_digest(&claim)), None);
    }

    #[test]
    fn canonical_body_order_prevents_aggregate_overspend() {
        let first = sign_claim(&payer(), &recipient(0x41), 700, 0, 10_000, b"chain-1", 0).unwrap();
        let second = sign_claim(&payer(), &recipient(0x42), 700, 1, 10_000, b"chain-1", 0).unwrap();
        let next = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![first.clone(), second.clone()]),
        )
        .unwrap();
        assert_eq!(next.balance(&first.payee), Amount::from(700));
        assert_eq!(next.balance(&second.payee), Amount::ZERO);
        assert_eq!(next.finalized_sequence(&first.payer), Some(0));
        next.verify_supply_conservation().unwrap();
    }

    #[test]
    fn self_transfer_changes_sequence_but_never_supply_or_balance() {
        let payer_key = payer();
        let payer_account = payer_key.verifying_key().to_bytes().to_vec();
        let claim = sign_claim(&payer_key, &payer_account, 500, 0, 10_000, b"chain-1", 0).unwrap();
        let next = apply_block(
            &funded_state(1_000),
            &SettlementBlockBody::new(vec![claim.clone()]),
        )
        .unwrap();
        assert_eq!(next.balance(&payer_account), Amount::from(1_000));
        assert_eq!(next.finalized_sequence(&payer_account), Some(0));
        next.verify_supply_conservation().unwrap();
    }

    #[test]
    fn genesis_allocations_must_be_exact_unique_nonzero_and_bounded() {
        assert_eq!(
            LedgerState::with_genesis_balances(
                Amount::from(10),
                vec![(b"alice".to_vec(), Amount::from(9))]
            )
            .unwrap_err(),
            ExecutionError::InvalidGenesisAllocation
        );
        assert_eq!(
            LedgerState::with_genesis_balances(
                Amount::from(10),
                vec![
                    (b"alice".to_vec(), Amount::from(5)),
                    (b"alice".to_vec(), Amount::from(5))
                ]
            )
            .unwrap_err(),
            ExecutionError::InvalidGenesisAllocation
        );
        assert_eq!(
            LedgerState::with_genesis_balances(
                Amount::from(1),
                vec![(vec![7; MAX_ACCOUNT_BYTES + 1], Amount::from(1))]
            )
            .unwrap_err(),
            ExecutionError::InvalidGenesisAllocation
        );
    }
}
