//! Canonical shielded membership and accounting, using only opaque byte pairs.
//! Cryptographic proof verification is supplied through `ClaimVerifier`; no
//! balances or commitments reach validator/governance vote-weight interfaces.

use std::collections::{BTreeMap, BTreeSet};

use crate::{ClaimVerifier, ExecutionError, NullifierRecord, Result};

const MAX_OUTPUTS: usize = crate::MAX_LEDGER_SNAPSHOT_ENTRIES;
const MAX_RING_MEMBERS: usize = 16 * 128;

/// One canonical one-time public key and its amount commitment. Both are opaque
/// 32-byte encodings; the concrete verifier validates their cryptographic format.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShieldedOutput {
    pub public_key: Vec<u8>,
    pub amount_commitment: Vec<u8>,
}

impl ShieldedOutput {
    fn well_formed(&self) -> bool {
        self.public_key.len() == 32 && self.amount_commitment.len() == 32
    }
}

/// Explicit genesis funding. The concrete verifier checks the commitment equals
/// this public amount with zero blinding. Genesis is network configuration, not
/// a transaction that can mint funds later or a claim of production authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedGenesisAllocation {
    pub output: ShieldedOutput,
    pub amount_micro: u64,
}

/// A post-genesis issuance: new supply placed in the shielded pool as an output
/// whose amount is **public at creation**, with a deterministic (zero) blinding,
/// so total issuance stays auditable as a sum of public numbers (the Monero
/// coinbase shape). The injected verifier checks the commitment equals the
/// public amount; execution bounds the amount by finalized, unallocated
/// issuance. A mint is not a transaction and carries no spending authority.
/// Which mints a network permits is a governance question this type does not
/// answer; see `docs/design/retire-transparent-payment.md` section 4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedMint {
    pub output: ShieldedOutput,
    pub amount_micro: u64,
    /// Proof that the holder of an allocation's secret key authorizes this
    /// exact mint (D-0772). Without it a proposer could mint the whole
    /// unallocated bucket to itself.
    pub unlock: MintUnlock,
}

impl ShieldedMint {
    pub(crate) fn as_allocation(&self) -> ShieldedGenesisAllocation {
        ShieldedGenesisAllocation {
            output: self.output.clone(),
            amount_micro: self.amount_micro,
        }
    }
}

/// Domain for the signature an allocation key makes to authorize one mint.
pub const MINT_UNLOCK_DOMAIN: &[u8] = b"mini-execution/mint-unlock/v1";

/// Hard cap on mint allocations a network may configure.
pub const MAX_MINT_ALLOCATIONS: usize = 1_024;

/// A standing allowance configured at genesis (public network configuration):
/// the holder of `key`'s secret may unlock up to `per_epoch_micro` of
/// finalized, unallocated issuance for each unlock period (the genesis period
/// and one more for every finalized monetary epoch). The key
/// is a bare Ed25519 key unrelated to any identity root, so holding an
/// allocation reveals nothing about who holds it, and the recipient of each
/// mint is a fresh one-time output key (D-0772).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintAllocation {
    pub key: [u8; 32],
    pub per_epoch_micro: u64,
}

/// The authority a mint carries: which allocation, for which unlock period
/// (0 is the genesis period; n + 1 opens when monetary epoch n finalizes),
/// and the allocation key's signature over the exact mint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintUnlock {
    pub allocation_key: [u8; 32],
    pub epoch: u64,
    /// Ed25519 signature, 64 bytes.
    pub signature: Vec<u8>,
}

/// The one thing an allocation key may sign: a specific mint of a specific
/// amount to a specific one-time output, for a specific epoch, on a specific
/// network. A typed request, never a generic byte signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintUnlockRequest {
    pub network_id: [u8; 32],
    pub epoch: u64,
    pub output: ShieldedOutput,
    pub amount_micro: u64,
}

impl MintUnlockRequest {
    fn message(&self, allocation_key: &[u8; 32]) -> Vec<u8> {
        let mut m = MINT_UNLOCK_DOMAIN.to_vec();
        m.extend_from_slice(&self.network_id);
        m.extend_from_slice(allocation_key);
        m.extend_from_slice(&self.epoch.to_be_bytes());
        m.extend_from_slice(&self.amount_micro.to_be_bytes());
        m.extend_from_slice(&self.output.public_key);
        m.extend_from_slice(&self.output.amount_commitment);
        m
    }

    /// Sign this request with the allocation's secret key.
    pub fn sign(&self, allocation_key: &mini_crypto::SigningKey) -> MintUnlock {
        let key = allocation_key.verifying_key().to_bytes();
        let key: [u8; 32] = key.try_into().expect("Ed25519 verifying keys are 32 bytes");
        let signature = allocation_key.sign(&self.message(&key));
        MintUnlock {
            allocation_key: key,
            epoch: self.epoch,
            signature: signature.to_bytes(),
        }
    }
}

impl MintUnlock {
    /// Does this unlock carry a valid signature, by its own named allocation
    /// key, over exactly this mint on this network?
    pub(crate) fn verifies(&self, network_id: &[u8; 32], mint: &ShieldedMint) -> bool {
        use mini_crypto::{Signature, SignatureSuite, VerifyingKey};
        let Ok(key) = VerifyingKey::from_suite_bytes(SignatureSuite::Ed25519, &self.allocation_key)
        else {
            return false;
        };
        let Ok(signature) = Signature::from_suite_bytes(SignatureSuite::Ed25519, &self.signature)
        else {
            return false;
        };
        let request = MintUnlockRequest {
            network_id: *network_id,
            epoch: self.epoch,
            output: mint.output.clone(),
            amount_micro: mint.amount_micro,
        };
        key.verify_strict(&request.message(&self.allocation_key), &signature)
            .is_ok()
    }
}

/// Effects returned only after verifying the claim's complete cryptographic
/// transcript. Execution independently checks canonical membership and output
/// uniqueness before applying these effects and the claim's nullifiers together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedClaimEffects {
    /// Every ring member, including decoys, with its exact committed amount.
    pub ring_members: Vec<ShieldedOutput>,
    /// All outputs, in the order committed by the claim transcript.
    pub outputs: Vec<ShieldedOutput>,
    pub fee_micro: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ShieldedLedger {
    genesis: Vec<ShieldedGenesisAllocation>,
    outputs: BTreeMap<Vec<u8>, Vec<u8>>,
    applied: Vec<[u8; 32]>,
    /// Post-genesis mints, each tagged with how many claims had been applied
    /// when it was, so replay reproduces the exact interleaving.
    minted: Vec<(u32, ShieldedMint)>,
    /// Standing mint allowances configured with genesis (D-0772), by key.
    allocations: BTreeMap<[u8; 32], u64>,
    /// How much of each allowance each epoch has already unlocked. Derived
    /// from `minted`, never serialized separately.
    claimed: BTreeMap<([u8; 32], u64), u64>,
    pool_micro: u128,
}

impl ShieldedLedger {
    pub(crate) fn genesis(
        network: &[u8; 32],
        mut allocations: Vec<ShieldedGenesisAllocation>,
        verifier: &dyn ClaimVerifier,
    ) -> Result<Self> {
        if allocations.len() > MAX_OUTPUTS {
            return Err(ExecutionError::SnapshotTooLarge);
        }
        allocations.sort_by(|a, b| a.output.cmp(&b.output));
        let mut ledger = Self::default();
        for allocation in &allocations {
            if !allocation.output.well_formed()
                || !verifier.verify_genesis_allocation(network, allocation)
                || ledger
                    .outputs
                    .insert(
                        allocation.output.public_key.clone(),
                        allocation.output.amount_commitment.clone(),
                    )
                    .is_some()
            {
                return Err(ExecutionError::InvalidShieldedClaim);
            }
            ledger.pool_micro = ledger
                .pool_micro
                .checked_add(u128::from(allocation.amount_micro))
                .ok_or(ExecutionError::AmountOverflow)?;
        }
        ledger.genesis = allocations;
        Ok(ledger)
    }

    /// Configure the standing mint allowances (genesis configuration, set once).
    /// Keys must be distinct, valid Ed25519 keys with a non-zero allowance.
    pub(crate) fn with_allocations(mut self, allocations: Vec<MintAllocation>) -> Result<Self> {
        use mini_crypto::{SignatureSuite, VerifyingKey};
        if !self.allocations.is_empty() || allocations.len() > MAX_MINT_ALLOCATIONS {
            return Err(ExecutionError::InvalidMintAllocation);
        }
        for allocation in allocations {
            let valid_key =
                VerifyingKey::from_suite_bytes(SignatureSuite::Ed25519, &allocation.key)
                    .is_ok_and(|key| !key.is_weak());
            if allocation.per_epoch_micro == 0
                || !valid_key
                || self
                    .allocations
                    .insert(allocation.key, allocation.per_epoch_micro)
                    .is_some()
            {
                return Err(ExecutionError::InvalidMintAllocation);
            }
        }
        Ok(self)
    }

    /// Place one authorized mint. A mint is accepted only when (1) its unlock
    /// names a configured allocation and carries that key's valid signature
    /// over exactly this mint, (2) the unlock's epoch has been finalized, (3)
    /// that allocation's per-epoch allowance still covers the amount, and (4)
    /// the output commitment is the public amount with zero blinding.
    pub(crate) fn mint(
        &mut self,
        network: &[u8; 32],
        mint: &ShieldedMint,
        last_epoch: Option<u64>,
        verifier: &dyn ClaimVerifier,
    ) -> Result<()> {
        let unlock = &mint.unlock;
        let Some(&allowance) = self.allocations.get(&unlock.allocation_key) else {
            return Err(ExecutionError::UnauthorizedMint);
        };
        // Period 0 is the genesis period and is always open; period n + 1 opens
        // once monetary epoch n is finalized. An allowance therefore accrues
        // once per finalized epoch (weekly or monthly, whatever cadence the
        // network's issuance uses) and cannot be drawn ahead of it.
        let open_periods = last_epoch.map_or(0, |last| last.saturating_add(1));
        if unlock.epoch > open_periods || !unlock.verifies(network, mint) {
            return Err(ExecutionError::UnauthorizedMint);
        }
        let claimed = self
            .claimed
            .get(&(unlock.allocation_key, unlock.epoch))
            .copied()
            .unwrap_or(0);
        match claimed.checked_add(mint.amount_micro) {
            Some(total) if total <= allowance => {}
            _ => return Err(ExecutionError::UnauthorizedMint),
        }
        if !mint.output.well_formed()
            || mint.amount_micro == 0
            || self.outputs.contains_key(&mint.output.public_key)
            || self.outputs.len() >= MAX_OUTPUTS
            || self.minted.len() >= MAX_OUTPUTS
            || !verifier.verify_mint(network, mint)
        {
            return Err(ExecutionError::InvalidShieldedMint);
        }
        let pool = self
            .pool_micro
            .checked_add(u128::from(mint.amount_micro))
            .ok_or(ExecutionError::AmountOverflow)?;
        let at = u32::try_from(self.applied.len()).map_err(|_| ExecutionError::SnapshotTooLarge)?;
        self.outputs.insert(
            mint.output.public_key.clone(),
            mint.output.amount_commitment.clone(),
        );
        self.minted.push((at, mint.clone()));
        self.claimed.insert(
            (unlock.allocation_key, unlock.epoch),
            claimed + mint.amount_micro,
        );
        self.pool_micro = pool;
        Ok(())
    }

    pub(crate) fn pool_micro(&self) -> u128 {
        self.pool_micro
    }
    pub(crate) fn outputs(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.outputs
    }

    pub(crate) fn genesis_commitment(&self) -> [u8; 32] {
        let mut bytes = b"mini-execution/shielded-genesis/v2".to_vec();
        for allocation in &self.genesis {
            bytes.extend_from_slice(&allocation.output.public_key);
            bytes.extend_from_slice(&allocation.output.amount_commitment);
            bytes.extend_from_slice(&allocation.amount_micro.to_be_bytes());
        }
        bytes.extend_from_slice(&(self.allocations.len() as u32).to_be_bytes());
        for (key, per_epoch) in &self.allocations {
            bytes.extend_from_slice(key);
            bytes.extend_from_slice(&per_epoch.to_be_bytes());
        }
        mini_crypto::HashAlgorithm::Blake3.digest(&bytes)
    }

    pub(crate) fn apply(&mut self, digest: [u8; 32], effects: ShieldedClaimEffects) -> Result<u64> {
        if self.applied.contains(&digest) {
            return Ok(0);
        }
        if effects.ring_members.is_empty()
            || effects.ring_members.len() > MAX_RING_MEMBERS
            || effects.outputs.is_empty()
            || effects.outputs.len() > 16
            || self.outputs.len().saturating_add(effects.outputs.len()) > MAX_OUTPUTS
            || self.applied.len() >= MAX_OUTPUTS
        {
            return Err(ExecutionError::InvalidShieldedClaim);
        }
        for member in &effects.ring_members {
            if !member.well_formed()
                || self.outputs.get(&member.public_key) != Some(&member.amount_commitment)
            {
                return Err(ExecutionError::UnknownShieldedInput);
            }
        }
        let mut new_keys = BTreeSet::new();
        for output in &effects.outputs {
            if !output.well_formed()
                || self.outputs.contains_key(&output.public_key)
                || !new_keys.insert(&output.public_key)
            {
                return Err(ExecutionError::DuplicateShieldedOutput);
            }
        }
        self.pool_micro = self
            .pool_micro
            .checked_sub(u128::from(effects.fee_micro))
            .ok_or(ExecutionError::SupplyConservationViolation)?;
        for output in effects.outputs {
            self.outputs
                .insert(output.public_key, output.amount_commitment);
        }
        self.applied.push(digest);
        Ok(effects.fee_micro)
    }

    /// Reconstruct outputs from the configured genesis and the exact historical
    /// order. A checkpoint cannot use its own invented outputs as membership proof.
    pub(crate) fn verify_replay(
        &self,
        network: &[u8; 32],
        nullifiers: &BTreeMap<Vec<u8>, [u8; 32]>,
        last_epoch: Option<u64>,
        verifier: Option<&dyn ClaimVerifier>,
    ) -> Result<()> {
        if self == &Self::default() && nullifiers.is_empty() {
            return Ok(());
        }
        let verifier = verifier.ok_or(ExecutionError::MissingClaimVerifier)?;
        let allocations = self
            .allocations
            .iter()
            .map(|(key, per_epoch)| MintAllocation {
                key: *key,
                per_epoch_micro: *per_epoch,
            })
            .collect();
        let mut replay = Self::genesis(network, self.genesis.clone(), verifier)?
            .with_allocations(allocations)?;
        let mut groups: BTreeMap<[u8; 32], Vec<NullifierRecord>> = BTreeMap::new();
        for (image, digest) in nullifiers {
            groups
                .entry(*digest)
                .or_default()
                .push(NullifierRecord::new(image.clone(), *digest));
        }
        let mut mints = self.minted.iter().peekable();
        for (index, digest) in self.applied.iter().enumerate() {
            while let Some((at, mint)) = mints.peek() {
                if *at as usize != index {
                    break;
                }
                replay.mint(network, mint, last_epoch, verifier)?;
                mints.next();
            }
            let group = groups
                .remove(digest)
                .ok_or(ExecutionError::InvalidShieldedClaim)?;
            let effects = verifier
                .verify_claim(network, digest, &group)
                .ok_or(ExecutionError::InvalidShieldedClaim)?;
            replay.apply(*digest, effects)?;
        }
        for (_, mint) in mints {
            replay.mint(network, mint, last_epoch, verifier)?;
        }
        if !groups.is_empty() || replay != *self {
            return Err(ExecutionError::InvalidShieldedClaim);
        }
        Ok(())
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut out = b"mini-execution/shielded-ledger/v3".to_vec();
        out.extend_from_slice(&(self.genesis.len() as u32).to_be_bytes());
        for allocation in &self.genesis {
            out.extend_from_slice(&allocation.output.public_key);
            out.extend_from_slice(&allocation.output.amount_commitment);
            out.extend_from_slice(&allocation.amount_micro.to_be_bytes());
        }
        out.extend_from_slice(&(self.allocations.len() as u32).to_be_bytes());
        for (key, per_epoch) in &self.allocations {
            out.extend_from_slice(key);
            out.extend_from_slice(&per_epoch.to_be_bytes());
        }
        out.extend_from_slice(&(self.outputs.len() as u32).to_be_bytes());
        for (key, commitment) in &self.outputs {
            out.extend_from_slice(key);
            out.extend_from_slice(commitment);
        }
        out.extend_from_slice(&(self.applied.len() as u32).to_be_bytes());
        for digest in &self.applied {
            out.extend_from_slice(digest);
        }
        out.extend_from_slice(&(self.minted.len() as u32).to_be_bytes());
        for (at, mint) in &self.minted {
            out.extend_from_slice(&at.to_be_bytes());
            out.extend_from_slice(&mint.output.public_key);
            out.extend_from_slice(&mint.output.amount_commitment);
            out.extend_from_slice(&mint.amount_micro.to_be_bytes());
            out.extend_from_slice(&mint.unlock.allocation_key);
            out.extend_from_slice(&mint.unlock.epoch.to_be_bytes());
            out.extend_from_slice(&mint.unlock.signature);
        }
        out.extend_from_slice(&self.pool_micro.to_be_bytes());
        out
    }

    pub(crate) fn from_bytes(mut bytes: &[u8]) -> Result<Self> {
        fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
            if bytes.len() < count {
                return Err(ExecutionError::SnapshotMalformed);
            }
            let (value, rest) = bytes.split_at(count);
            *bytes = rest;
            Ok(value)
        }
        fn count(bytes: &mut &[u8]) -> Result<usize> {
            let count = u32::from_be_bytes(take(bytes, 4)?.try_into().unwrap()) as usize;
            if count > MAX_OUTPUTS {
                return Err(ExecutionError::SnapshotTooLarge);
            }
            Ok(count)
        }
        if take(&mut bytes, b"mini-execution/shielded-ledger/v3".len())?
            != b"mini-execution/shielded-ledger/v3"
        {
            return Err(ExecutionError::SnapshotMalformed);
        }
        let mut ledger = Self::default();
        let mut genesis_keys = BTreeSet::new();
        for _ in 0..count(&mut bytes)? {
            let public_key = take(&mut bytes, 32)?.to_vec();
            let amount_commitment = take(&mut bytes, 32)?.to_vec();
            let amount_micro = u64::from_be_bytes(take(&mut bytes, 8)?.try_into().unwrap());
            if !genesis_keys.insert(public_key.clone()) {
                return Err(ExecutionError::SnapshotMalformed);
            }
            ledger.genesis.push(ShieldedGenesisAllocation {
                output: ShieldedOutput {
                    public_key,
                    amount_commitment,
                },
                amount_micro,
            });
        }
        for _ in 0..count(&mut bytes)? {
            let key: [u8; 32] = take(&mut bytes, 32)?.try_into().unwrap();
            let per_epoch = u64::from_be_bytes(take(&mut bytes, 8)?.try_into().unwrap());
            if per_epoch == 0 || ledger.allocations.insert(key, per_epoch).is_some() {
                return Err(ExecutionError::SnapshotMalformed);
            }
        }
        for _ in 0..count(&mut bytes)? {
            let key = take(&mut bytes, 32)?.to_vec();
            let commitment = take(&mut bytes, 32)?.to_vec();
            if ledger.outputs.insert(key, commitment).is_some() {
                return Err(ExecutionError::SnapshotMalformed);
            }
        }
        let mut seen = BTreeSet::new();
        for _ in 0..count(&mut bytes)? {
            let digest = take(&mut bytes, 32)?.try_into().unwrap();
            if !seen.insert(digest) {
                return Err(ExecutionError::SnapshotMalformed);
            }
            ledger.applied.push(digest);
        }
        let mut last_at = 0u32;
        for _ in 0..count(&mut bytes)? {
            let at = u32::from_be_bytes(take(&mut bytes, 4)?.try_into().unwrap());
            if at < last_at || at as usize > ledger.applied.len() {
                return Err(ExecutionError::SnapshotMalformed);
            }
            last_at = at;
            let public_key = take(&mut bytes, 32)?.to_vec();
            let amount_commitment = take(&mut bytes, 32)?.to_vec();
            let amount_micro = u64::from_be_bytes(take(&mut bytes, 8)?.try_into().unwrap());
            let allocation_key: [u8; 32] = take(&mut bytes, 32)?.try_into().unwrap();
            let epoch = u64::from_be_bytes(take(&mut bytes, 8)?.try_into().unwrap());
            let signature = take(&mut bytes, 64)?.to_vec();
            let allowance = ledger
                .allocations
                .get(&allocation_key)
                .copied()
                .ok_or(ExecutionError::SnapshotMalformed)?;
            let claimed = ledger.claimed.entry((allocation_key, epoch)).or_insert(0);
            *claimed = claimed
                .checked_add(amount_micro)
                .filter(|total| *total <= allowance)
                .ok_or(ExecutionError::SnapshotMalformed)?;
            ledger.minted.push((
                at,
                ShieldedMint {
                    output: ShieldedOutput {
                        public_key,
                        amount_commitment,
                    },
                    amount_micro,
                    unlock: MintUnlock {
                        allocation_key,
                        epoch,
                        signature,
                    },
                },
            ));
        }
        ledger.pool_micro = u128::from_be_bytes(take(&mut bytes, 16)?.try_into().unwrap());
        if !bytes.is_empty() {
            return Err(ExecutionError::SnapshotMalformed);
        }
        Ok(ledger)
    }
}
