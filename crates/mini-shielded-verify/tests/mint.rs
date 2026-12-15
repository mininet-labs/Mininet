//! Mints against the **real** verifiers (roadmap R3, D-0710).
//!
//! `mini-execution/tests/mint.rs` proves execution's half with a hand-rolled
//! verifier. This file proves the other half: the real verifiers accept a
//! mint only when its commitment is the public amount with zero blinding, on
//! the right network, with a well-formed one-time key. That check is the whole
//! reason issuance stays auditable, so it is tested for both commitment bases.

use std::sync::Arc;

use mini_crypto::SigningKey;
use mini_economy::Amount;
use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerState, MintAllocation,
    MintUnlockRequest, SettlementBlockBody, ShieldedMint, ShieldedOutput,
};
use mini_shielded_verify::{
    ClaimEvidencePool, ClaimEvidencePoolV3, ShieldedClaimVerifier, ShieldedClaimVerifierV3,
};
use mini_value::{public_amount_commitment, public_amount_commitment_v2, StealthKeypair};

const NETWORK: [u8; 32] = [0x59; 32];

fn key() -> Vec<u8> {
    StealthKeypair::generate()
        .unwrap()
        .spend_public_bytes()
        .to_vec()
}

fn allocation_key() -> SigningKey {
    SigningKey::from_seed(&[0x77; 32])
}

/// A mint carrying a valid period-0 unlock from the test allocation: the real
/// verifier ignores the unlock (execution checks it), so these tests exercise
/// only the commitment, while the state test below needs the unlock to be real.
fn mint_with(commitment: [u8; 32], amount_micro: u64) -> ShieldedMint {
    let output = ShieldedOutput {
        public_key: key(),
        amount_commitment: commitment.to_vec(),
    };
    let unlock = MintUnlockRequest {
        network_id: NETWORK,
        epoch: 0,
        output: output.clone(),
        amount_micro,
    }
    .sign(&allocation_key());
    ShieldedMint {
        output,
        amount_micro,
        unlock,
    }
}

fn v1() -> ShieldedClaimVerifier {
    ShieldedClaimVerifier::new(NETWORK, Arc::new(ClaimEvidencePool::new()))
}

fn v3() -> ShieldedClaimVerifierV3 {
    ShieldedClaimVerifierV3::new(NETWORK, Arc::new(ClaimEvidencePoolV3::new()))
}

#[test]
fn the_v1_verifier_accepts_only_a_public_amount_zero_blinding_mint() {
    let verifier = v1();
    assert!(verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment(700), 700)));
    // A commitment to a different amount: inflating the pool by lying about
    // the public number is exactly what this check exists to stop.
    assert!(!verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment(700), 701)));
    assert!(!verifier.verify_mint(&[0x01; 32], &mint_with(public_amount_commitment(700), 700)));
    // A V3-basis commitment is not a V1 mint.
    assert!(!verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment_v2(700), 700)));
    // An ill-formed one-time key.
    let mut bad = mint_with(public_amount_commitment(700), 700);
    bad.output.public_key = vec![0; 32];
    assert!(!verifier.verify_mint(&NETWORK, &bad));
}

#[test]
fn the_v3_verifier_accepts_only_the_v3_basis() {
    let verifier = v3();
    assert!(verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment_v2(700), 700)));
    assert!(!verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment_v2(700), 699)));
    assert!(!verifier.verify_mint(&NETWORK, &mint_with(public_amount_commitment(700), 700)));
}

#[test]
fn a_real_verifier_mint_moves_unallocated_issuance_into_the_pool() {
    let state = LedgerState::with_network_and_genesis_supply(NETWORK, Amount::from_micro(1_000))
        .with_mint_allocations(vec![MintAllocation {
            key: allocation_key()
                .verifying_key()
                .to_bytes()
                .try_into()
                .unwrap(),
            per_epoch_micro: 1_000,
        }])
        .unwrap();
    let verifier = v1();
    let body = SettlementBlockBody::default()
        .with_mints(vec![mint_with(public_amount_commitment(600), 600)]);
    let next = apply_block_with_verifier(&state, &body, Some(&verifier)).unwrap();
    assert_eq!(next.unallocated_circulating().as_micro(), 400);
    assert_eq!(next.shielded_pool().as_micro(), 600);
    next.verify_supply_conservation().unwrap();

    // The same mint with a falsified public amount is refused whole.
    let lie = SettlementBlockBody::default()
        .with_mints(vec![mint_with(public_amount_commitment(600), 900)]);
    assert_eq!(
        apply_block_with_verifier(&state, &lie, Some(&verifier)).unwrap_err(),
        ExecutionError::InvalidShieldedMint
    );
}
