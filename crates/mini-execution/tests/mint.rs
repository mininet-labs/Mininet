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

use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerChain, LedgerState,
    NullifierRecord, SettlementBlockBody, ShieldedClaimEffects, ShieldedGenesisAllocation,
    ShieldedMint, ShieldedOutput, MAX_MINTS_PER_BLOCK,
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

fn mint(amount_micro: u64) -> ShieldedMint {
    ShieldedMint {
        output: minted_output(),
        amount_micro,
    }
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
    let second = ShieldedMint {
        output: out(0x42, 0x43),
        amount_micro: 1,
    };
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
    let reuse = ShieldedMint {
        output: out(7, 9),
        amount_micro: 1,
    };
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
        .map(|i| ShieldedMint {
            output: ShieldedOutput {
                public_key: (i as u64).to_be_bytes().repeat(4),
                amount_commitment: vec![1; 32],
            },
            amount_micro: 1,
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
