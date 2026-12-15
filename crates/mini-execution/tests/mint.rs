//! Post-genesis issuance into the shielded pool (roadmap R3, D-0710).
//!
//! A mint is value placed in the pool with a **public amount** and a
//! deterministic blinding, so supply stays auditable as a sum of public
//! numbers. The cryptographic check (commitment equals the public amount with
//! zero blinding) belongs to the injected verifier, exactly as for genesis;
//! what is under test here is execution's half: bounded by finalized,
//! unallocated issuance, all-or-nothing, fresh output keys only, replayable.
//!
//! Like `shielded_ordering.rs`, this cannot link `mini-private-payment` (P1),
//! so the verifier is a hand-rolled one that decides from opaque fields.

use mini_crypto::SigningKey;
use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerChain, LedgerState,
    MintAllocation, MintUnlock, MintUnlockRequest, NullifierRecord, SettlementBlockBody,
    ShieldedClaimEffects, ShieldedGenesisAllocation, ShieldedMint, ShieldedOutput,
    MAX_MINTS_PER_BLOCK,
};

const CLAIM_FEE: [u8; 32] = [0xa1; 32];
const CLAIM_SPEND_MINTED: [u8; 32] = [0xb2; 32];
const FEE: u64 = 500;

fn out(key: u8, commitment: u8) -> ShieldedOutput {
    ShieldedOutput {
        public_key: vec![key; 32],
        amount_commitment: vec![commitment; 32],
    }
}

fn minted_output() -> ShieldedOutput {
    out(0x40, 0x41)
}

/// The standing allowance each unlock period: generous enough that the
/// authorization rule is not what the older tests are exercising.
const ALLOWANCE: u64 = 10_000;

fn allocation_key() -> SigningKey {
    SigningKey::from_seed(&[0x77; 32])
}

fn signed(output: ShieldedOutput, amount_micro: u64, epoch: u64, by: &SigningKey) -> ShieldedMint {
    let unlock = MintUnlockRequest {
        network_id: mini_settlement::MININET_NETWORK_ID,
        epoch,
        output: output.clone(),
        amount_micro,
    }
    .sign(by);
    ShieldedMint {
        output,
        amount_micro,
        unlock,
    }
}

fn mint_to(output: ShieldedOutput, amount_micro: u64) -> ShieldedMint {
    signed(output, amount_micro, 0, &allocation_key())
}

fn mint(amount_micro: u64) -> ShieldedMint {
    mint_to(minted_output(), amount_micro)
}

/// Approves a fixed pair of claims and, unless told otherwise, every mint.
struct Verifier {
    accept_mints: bool,
}

impl ClaimVerifier for Verifier {
    fn verify_claim(
        &self,
        _network: &[u8; 32],
        digest: &[u8; 32],
        _group: &[NullifierRecord],
    ) -> Option<ShieldedClaimEffects> {
        if *digest == CLAIM_FEE {
            // Spends the genesis output, pays a public fee into the
            // unallocated bucket: the only way this fixture gets issuance.
            return Some(ShieldedClaimEffects {
                ring_members: vec![out(7, 8)],
                outputs: vec![out(0x50, 0x51)],
                fee_micro: FEE,
            });
        }
        if *digest == CLAIM_SPEND_MINTED {
            // Spends the *minted* output, so it verifies only if the mint is
            // already in canonical membership at that point of the history.
            return Some(ShieldedClaimEffects {
                ring_members: vec![minted_output()],
                outputs: vec![out(0x60, 0x61)],
                fee_micro: 0,
            });
        }
        None
    }

    fn verify_genesis_allocation(
        &self,
        _network: &[u8; 32],
        _allocation: &ShieldedGenesisAllocation,
    ) -> bool {
        true
    }

    fn verify_mint(&self, _network: &[u8; 32], _mint: &ShieldedMint) -> bool {
        self.accept_mints
    }
}

fn verifier() -> Verifier {
    Verifier { accept_mints: true }
}

fn apply(state: &LedgerState, body: &SettlementBlockBody) -> mini_execution::Result<LedgerState> {
    apply_block_with_verifier(state, body, Some(&verifier()))
}

fn genesis() -> LedgerState {
    LedgerChain::genesis_with_shielded_allocations(
        mini_settlement::MININET_NETWORK_ID,
        vec![ShieldedGenesisAllocation {
            output: out(7, 8),
            amount_micro: 1_000,
        }],
        &verifier(),
    )
    .unwrap()
    .state()
    .clone()
    .with_mint_allocations(vec![MintAllocation {
        key: allocation_key()
            .verifying_key()
            .to_bytes()
            .try_into()
            .unwrap(),
        per_epoch_micro: ALLOWANCE,
    }])
    .unwrap()
}

fn fee_body() -> SettlementBlockBody {
    SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x01; 32], CLAIM_FEE)])
}

/// Genesis plus one fee-paying spend: 500 micro-MINI unallocated, 500 in the pool.
fn funded() -> LedgerState {
    let state = apply(&genesis(), &fee_body()).unwrap();
    assert_eq!(state.unallocated_circulating().as_micro(), u128::from(FEE));
    assert_eq!(state.shielded_pool().as_micro(), 1_000 - u128::from(FEE));
    state
}

#[test]
fn a_mint_moves_unallocated_issuance_into_the_pool_and_conserves_supply() {
    let before = funded();
    let body = SettlementBlockBody::default().with_mints(vec![mint(FEE)]);
    let after = apply(&before, &body).unwrap();

    assert_eq!(after.unallocated_circulating().as_micro(), 0);
    assert_eq!(after.shielded_pool().as_micro(), 1_000);
    after.verify_supply_conservation().unwrap();
    assert_eq!(
        after.shielded_outputs().get(&minted_output().public_key),
        Some(&minted_output().amount_commitment),
        "the minted output joins canonical membership"
    );
}

#[test]
fn a_mint_cannot_exceed_finalized_unallocated_issuance_and_mints_nothing_partially() {
    let before = funded();
    // First mint fits, second pushes past what is unallocated: the whole
    // body is refused, so the first mint does not survive either.
    let second = mint_to(out(0x42, 0x43), 1);
    let body = SettlementBlockBody::default().with_mints(vec![mint(FEE), second]);
    assert_eq!(
        apply(&before, &body).unwrap_err(),
        ExecutionError::MintExceedsUnallocated
    );
    // Nothing was applied to the caller's state.
    assert_eq!(before.unallocated_circulating().as_micro(), u128::from(FEE));
    assert!(!before
        .shielded_outputs()
        .contains_key(&minted_output().public_key));

    // And with no issuance at all, even one micro-MINI is refused.
    assert_eq!(
        apply(
            &genesis(),
            &SettlementBlockBody::default().with_mints(vec![mint(1)])
        )
        .unwrap_err(),
        ExecutionError::MintExceedsUnallocated
    );
}

#[test]
fn a_mint_without_a_verifier_fails_closed() {
    let body = SettlementBlockBody::default().with_mints(vec![mint(FEE)]);
    assert_eq!(
        apply_block_with_verifier(&funded(), &body, None).unwrap_err(),
        ExecutionError::MissingClaimVerifier
    );
}

#[test]
fn a_mint_the_verifier_does_not_vouch_for_is_refused() {
    let body = SettlementBlockBody::default().with_mints(vec![mint(FEE)]);
    let rejecting = Verifier {
        accept_mints: false,
    };
    assert_eq!(
        apply_block_with_verifier(&funded(), &body, Some(&rejecting)).unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
}

#[test]
fn a_mint_cannot_reuse_an_existing_output_key_or_be_empty() {
    // The genesis output's key.
    let reuse = mint_to(out(7, 9), 1);
    assert_eq!(
        apply(
            &funded(),
            &SettlementBlockBody::default().with_mints(vec![reuse])
        )
        .unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
    // The same fresh key twice in one body.
    assert_eq!(
        apply(
            &funded(),
            &SettlementBlockBody::default().with_mints(vec![mint(1), mint(1)])
        )
        .unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
    assert_eq!(
        apply(
            &funded(),
            &SettlementBlockBody::default().with_mints(vec![mint(0)])
        )
        .unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
}

#[test]
fn an_oversized_mint_list_is_refused_before_anything_is_applied() {
    let many: Vec<ShieldedMint> = (0..=MAX_MINTS_PER_BLOCK)
        .map(|i| {
            mint_to(
                ShieldedOutput {
                    public_key: (i as u64).to_be_bytes().repeat(4),
                    amount_commitment: vec![1; 32],
                },
                1,
            )
        })
        .collect();
    assert_eq!(
        apply(&funded(), &SettlementBlockBody::default().with_mints(many)).unwrap_err(),
        ExecutionError::TooManyMints
    );
}

#[test]
fn mints_change_the_body_hash_and_the_state_commitment() {
    let plain = SettlementBlockBody::default();
    let minting = SettlementBlockBody::default().with_mints(vec![mint(FEE)]);
    assert_ne!(plain.hash(), minting.hash());
    let other_amount = SettlementBlockBody::default().with_mints(vec![mint(FEE - 1)]);
    assert_ne!(minting.hash(), other_amount.hash());

    let before = funded();
    let after = apply(&before, &minting).unwrap();
    assert_ne!(before.commitment(), after.commitment());
}

#[test]
fn a_snapshot_round_trip_preserves_mints_and_replay_reproduces_their_ordering() {
    // History: fee-paying spend, then a mint, then a spend of the *minted*
    // output. Replay must interleave the mint between the two claims; a
    // replay that applied mints last would fail to find the ring member.
    let after_fee = funded();
    let after_mint = apply(
        &after_fee,
        &SettlementBlockBody::default().with_mints(vec![mint(FEE)]),
    )
    .unwrap();
    let after_spend = apply(
        &after_mint,
        &SettlementBlockBody::default().with_nullifiers(vec![NullifierRecord::new(
            vec![0x02; 32],
            CLAIM_SPEND_MINTED,
        )]),
    )
    .unwrap();

    after_spend
        .verify_shielded_claims(Some(&verifier()))
        .unwrap();
    after_spend.verify_supply_conservation().unwrap();

    let bytes = after_spend.to_snapshot_bytes().unwrap();
    let restored = LedgerState::from_snapshot_bytes(&bytes).unwrap();
    assert_eq!(restored, after_spend);
    assert_eq!(restored.commitment(), after_spend.commitment());
    restored.verify_shielded_claims(Some(&verifier())).unwrap();

    // A verifier that no longer vouches for the mint cannot replay history.
    let rejecting = Verifier {
        accept_mints: false,
    };
    assert!(restored.verify_shielded_claims(Some(&rejecting)).is_err());
}

#[test]
fn a_spend_of_an_output_that_was_never_minted_is_still_refused() {
    // The control for the replay test above: without the mint, the same
    // claim names a ring member that is not in canonical membership.
    let body = SettlementBlockBody::default().with_nullifiers(vec![NullifierRecord::new(
        vec![0x02; 32],
        CLAIM_SPEND_MINTED,
    )]);
    assert_eq!(
        apply(&funded(), &body).unwrap_err(),
        ExecutionError::UnknownShieldedInput
    );
}

// ---------------------------------------------------------------------------
// D-0772: a mint must be authorized by an allocation key. Without that, a
// proposer could place the whole unallocated bucket at a key of its choosing.
// ---------------------------------------------------------------------------

fn genesis_without_allowances() -> LedgerState {
    LedgerChain::genesis_with_shielded_allocations(
        mini_settlement::MININET_NETWORK_ID,
        vec![ShieldedGenesisAllocation {
            output: out(7, 8),
            amount_micro: 1_000,
        }],
        &verifier(),
    )
    .unwrap()
    .state()
    .clone()
}

fn minting(mints: Vec<ShieldedMint>) -> SettlementBlockBody {
    SettlementBlockBody::default().with_mints(mints)
}

#[test]
fn a_network_with_no_mint_allowances_accepts_no_mint_at_all() {
    // The proposer holds no allocation key, and none is configured: even a
    // perfectly well-formed mint of issuance that really is unallocated fails.
    let funded = apply(&genesis_without_allowances(), &fee_body()).unwrap();
    assert_eq!(funded.unallocated_circulating().as_micro(), u128::from(FEE));
    assert_eq!(
        apply(&funded, &minting(vec![mint(FEE)])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
}

#[test]
fn a_mint_signed_by_a_key_that_is_not_a_configured_allocation_is_refused() {
    let proposer = SigningKey::from_seed(&[0x99; 32]);
    let stolen = signed(minted_output(), FEE, 0, &proposer);
    assert_eq!(
        apply(&funded(), &minting(vec![stolen])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
}

#[test]
fn an_unlock_is_bound_to_the_exact_output_amount_and_network() {
    // One micro-MINI below the unallocated supply, so raising the amount after
    // signing stays within supply and only the signature can refuse it.
    let amount = FEE - 1;
    let good = mint(amount);

    // Redirect the minted value to a different one-time key after signing.
    let mut redirected = good.clone();
    redirected.output = out(0x42, 0x43);
    // Raise the amount after signing.
    let mut inflated = good.clone();
    inflated.amount_micro = amount + 1;
    // A signature made for another network.
    let other_network = ShieldedMint {
        unlock: MintUnlockRequest {
            network_id: [0x01; 32],
            epoch: 0,
            output: minted_output(),
            amount_micro: amount,
        }
        .sign(&allocation_key()),
        ..good.clone()
    };
    // The right signature attached to a different period.
    let other_period = ShieldedMint {
        unlock: MintUnlock {
            epoch: 1,
            ..good.unlock.clone()
        },
        ..good.clone()
    };
    // A truncated signature.
    let truncated = ShieldedMint {
        unlock: MintUnlock {
            signature: good.unlock.signature[..63].to_vec(),
            ..good.unlock.clone()
        },
        ..good.clone()
    };
    for bad in [redirected, inflated, other_network, other_period, truncated] {
        assert_eq!(
            apply(&funded(), &minting(vec![bad])).unwrap_err(),
            ExecutionError::UnauthorizedMint
        );
    }
    // And the untouched mint still works.
    apply(&funded(), &minting(vec![good])).unwrap();
}

#[test]
fn an_unlock_period_that_has_not_opened_cannot_be_drawn_early() {
    // No monetary epoch has finalized, so only period 0 is open.
    let early = signed(minted_output(), FEE, 1, &allocation_key());
    assert_eq!(
        apply(&funded(), &minting(vec![early])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
    let far_future = signed(minted_output(), FEE, u64::MAX, &allocation_key());
    assert_eq!(
        apply(&funded(), &minting(vec![far_future])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
}

/// A genesis whose pool is big enough that the *allowance*, not the supply, is
/// what stops a mint.
fn rich_with_allowance(per_epoch: u64) -> LedgerState {
    let state = LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
        mini_settlement::MININET_NETWORK_ID,
        vec![ShieldedGenesisAllocation {
            output: out(7, 8),
            amount_micro: 1_000,
        }],
        vec![MintAllocation {
            key: allocation_key()
                .verifying_key()
                .to_bytes()
                .try_into()
                .unwrap(),
            per_epoch_micro: per_epoch,
        }],
        &verifier(),
    )
    .unwrap()
    .state()
    .clone();
    apply(&state, &fee_body()).unwrap()
}

#[test]
fn an_allocation_cannot_draw_more_than_its_per_period_allowance() {
    // 500 micro-MINI is unallocated, but this allocation may unlock only 300.
    let state = rich_with_allowance(300);
    // Within the allowance, split across two mints, up to the exact cap.
    let two = minting(vec![
        mint_to(out(0x40, 0x41), 200),
        mint_to(out(0x42, 0x43), 100),
    ]);
    let after = apply(&state, &two).unwrap();
    assert_eq!(after.unallocated_circulating().as_micro(), 200);
    // One micro-MINI over the cap is refused, all or nothing.
    let over = minting(vec![
        mint_to(out(0x40, 0x41), 200),
        mint_to(out(0x42, 0x43), 101),
    ]);
    assert_eq!(
        apply(&state, &over).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
    // The cap holds across blocks in the same period, not just within one body.
    let first = apply(&state, &minting(vec![mint_to(out(0x40, 0x41), 250)])).unwrap();
    assert_eq!(
        apply(&first, &minting(vec![mint_to(out(0x42, 0x43), 51)])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
    apply(&first, &minting(vec![mint_to(out(0x42, 0x43), 50)])).unwrap();
}

#[test]
fn allowances_are_per_allocation_and_unlocking_one_does_not_spend_another() {
    let other = SigningKey::from_seed(&[0x78; 32]);
    let state = LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
        mini_settlement::MININET_NETWORK_ID,
        vec![ShieldedGenesisAllocation {
            output: out(7, 8),
            amount_micro: 1_000,
        }],
        vec![
            MintAllocation {
                key: allocation_key()
                    .verifying_key()
                    .to_bytes()
                    .try_into()
                    .unwrap(),
                per_epoch_micro: 300,
            },
            MintAllocation {
                key: other.verifying_key().to_bytes().try_into().unwrap(),
                per_epoch_micro: 200,
            },
        ],
        &verifier(),
    )
    .unwrap()
    .state()
    .clone();
    let state = apply(&state, &fee_body()).unwrap();
    // Each key draws its own full allowance in the same period.
    let both = minting(vec![
        signed(out(0x40, 0x41), 300, 0, &allocation_key()),
        signed(out(0x42, 0x43), 200, 0, &other),
    ]);
    // 500 unallocated exactly covers 300 + 200.
    apply(&state, &both).unwrap();
}

#[test]
fn allocations_are_validated_once_at_genesis() {
    let key: [u8; 32] = allocation_key()
        .verifying_key()
        .to_bytes()
        .try_into()
        .unwrap();
    let one = |per_epoch_micro: u64| MintAllocation {
        key,
        per_epoch_micro,
    };
    // A zero allowance, a duplicate key and a non-key are all invalid.
    assert!(genesis_without_allowances()
        .with_mint_allocations(vec![one(0)])
        .is_err());
    assert!(genesis_without_allowances()
        .with_mint_allocations(vec![one(1), one(2)])
        .is_err());
    assert!(genesis_without_allowances()
        .with_mint_allocations(vec![MintAllocation {
            // The identity point: a small-order (weak) key anyone could "sign" for.
            key: {
                let mut weak = [0u8; 32];
                weak[0] = 1;
                weak
            },
            per_epoch_micro: 1,
        }])
        .is_err());
    // They cannot be reconfigured after the fact.
    let configured = genesis_without_allowances()
        .with_mint_allocations(vec![one(5)])
        .unwrap();
    assert!(configured.with_mint_allocations(vec![one(6)]).is_err());
}

#[test]
fn the_allowances_are_bound_into_the_state_commitment() {
    let key: [u8; 32] = allocation_key()
        .verifying_key()
        .to_bytes()
        .try_into()
        .unwrap();
    let a = genesis_without_allowances()
        .with_mint_allocations(vec![MintAllocation {
            key,
            per_epoch_micro: 5,
        }])
        .unwrap();
    let b = genesis_without_allowances()
        .with_mint_allocations(vec![MintAllocation {
            key,
            per_epoch_micro: 6,
        }])
        .unwrap();
    assert_ne!(a.commitment(), b.commitment());
    assert_ne!(a.commitment(), genesis_without_allowances().commitment());
    assert_ne!(
        a.shielded_genesis_commitment(),
        b.shielded_genesis_commitment()
    );
}

#[test]
fn a_restored_snapshot_keeps_enforcing_the_allowance_that_was_already_drawn() {
    let state = rich_with_allowance(300);
    let drawn = apply(&state, &minting(vec![mint_to(out(0x40, 0x41), 300)])).unwrap();
    let restored = LedgerState::from_snapshot_bytes(&drawn.to_snapshot_bytes().unwrap()).unwrap();
    // The 300 already drawn in period 0 is remembered across the snapshot:
    // one more micro-MINI is refused on the restored state.
    assert_eq!(
        apply(&restored, &minting(vec![mint_to(out(0x42, 0x43), 1)])).unwrap_err(),
        ExecutionError::UnauthorizedMint
    );
}

#[test]
fn a_snapshot_whose_stored_unlock_was_tampered_cannot_replay() {
    let state = rich_with_allowance(300);
    let drawn = apply(&state, &minting(vec![mint_to(out(0x40, 0x41), 300)])).unwrap();
    let bytes = drawn.to_snapshot_bytes().unwrap();
    let signature = mint(300).unlock.signature;
    let at = bytes
        .windows(64)
        .position(|w| w == signature.as_slice())
        .expect("the stored unlock signature is in the snapshot");
    let mut forged = bytes.clone();
    forged[at] ^= 1;
    // It still parses (a snapshot is structurally valid), but history that
    // carries a bad unlock cannot be re-verified.
    let restored = LedgerState::from_snapshot_bytes(&forged).unwrap();
    assert!(restored.verify_shielded_claims(Some(&verifier())).is_err());
    // The untampered one replays fine.
    LedgerState::from_snapshot_bytes(&bytes)
        .unwrap()
        .verify_shielded_claims(Some(&verifier()))
        .unwrap();
}

#[test]
fn a_genesis_with_allowances_but_no_funded_outputs_still_installs_them() {
    // The allowance table is part of the configured genesis even when no
    // output is funded at height 0: it must not be silently dropped.
    let chain = LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
        mini_settlement::MININET_NETWORK_ID,
        Vec::new(),
        vec![MintAllocation {
            key: allocation_key()
                .verifying_key()
                .to_bytes()
                .try_into()
                .unwrap(),
            per_epoch_micro: 5,
        }],
        &verifier(),
    )
    .unwrap();
    assert_ne!(
        chain.state().commitment(),
        LedgerChain::genesis().state().commitment()
    );
}
