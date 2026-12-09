//! M1/M2/M3 for shielded settlement, through **real quorum certificates**
//! (roadmap R3, D-0710).
//!
//! `shielded_ordering.rs` pins first-wins ordering on bare state transitions.
//! The transparent path's equivalent evidence lived in `end_to_end.rs`
//! (finality gating, a double spend across competing proposals, convergence
//! of two honest nodes), which is deleted with the transparent claim. These
//! tests carry the same three properties over to shielded bodies, so the
//! frozen rows' enforcement does not rest on code that is about to go.
//!
//! The verifier is hand-rolled because this crate cannot link the value
//! stack (P1); `mini-shielded-verify/tests/canonical_chain*.rs` runs the same
//! shape with the real verifier and real proofs.

use std::collections::BTreeMap;

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_chain::{
    sign_vote, BlockHeader, QuorumCertificate, ValidatorOracle, ValidatorSet, VoteKind,
};
use mini_crypto::SigningKey;
use mini_economy::Amount;
use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerChain, MintAllocation,
    MintUnlockRequest, NullifierRecord, SettlementBlockBody, ShieldedClaimEffects,
    ShieldedGenesisAllocation, ShieldedMint, ShieldedOutput,
};

const NETWORK: [u8; 32] = [0x59; 32];
const CLAIM_A: [u8; 32] = [0xa1; 32];
const CLAIM_B: [u8; 32] = [0xb2; 32];
const CLAIM_C: [u8; 32] = [0xc3; 32];
const FEE: u64 = 40;

fn out(key: u8, commitment: u8) -> ShieldedOutput {
    ShieldedOutput {
        public_key: vec![key; 32],
        amount_commitment: vec![commitment; 32],
    }
}

/// Every digest in the list verifies; each spends the genesis output, creates
/// one output keyed by its own digest, and pays [`FEE`].
struct Verifier;

impl ClaimVerifier for Verifier {
    fn verify_claim(
        &self,
        _network: &[u8; 32],
        digest: &[u8; 32],
        _group: &[NullifierRecord],
    ) -> Option<ShieldedClaimEffects> {
        [CLAIM_A, CLAIM_B, CLAIM_C]
            .contains(digest)
            .then(|| ShieldedClaimEffects {
                ring_members: vec![out(7, 8)],
                outputs: vec![ShieldedOutput {
                    public_key: digest.to_vec(),
                    amount_commitment: vec![9; 32],
                }],
                fee_micro: FEE,
            })
    }

    fn verify_genesis_allocation(&self, _: &[u8; 32], _: &ShieldedGenesisAllocation) -> bool {
        true
    }
}

fn allocation_key() -> SigningKey {
    SigningKey::from_seed(&[0x77; 32])
}

fn genesis() -> LedgerChain {
    LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
        NETWORK,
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
            per_epoch_micro: 10_000,
        }],
        &Verifier,
    )
    .unwrap()
}

fn spend(image: u8, digest: [u8; 32]) -> SettlementBlockBody {
    SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![image; 32], digest)])
}

fn mint_body(amount_micro: u64) -> SettlementBlockBody {
    let output = out(0x40, 0x41);
    let unlock = MintUnlockRequest {
        network_id: NETWORK,
        epoch: 0,
        output: output.clone(),
        amount_micro,
    }
    .sign(&allocation_key());
    SettlementBlockBody::default().with_mints(vec![ShieldedMint {
        output,
        amount_micro,
        unlock,
    }])
}

fn validator(seed: u8) -> (Controller, Controller) {
    let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
    let device =
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    (root, device)
}

#[derive(Default)]
struct Directory(BTreeMap<String, Kel>);
impl ValidatorOracle for Directory {
    fn kel(&self, did: &Did) -> Option<&Kel> {
        self.0.get(did.scid())
    }
}

struct Fixture {
    validators: ValidatorSet,
    oracle: Directory,
    signers: Vec<(Controller, Controller)>,
}

fn fixture() -> Fixture {
    let signers: Vec<_> = [10u8, 20, 30, 40].into_iter().map(validator).collect();
    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.0.insert(root.kel().scid().to_string(), root.kel());
        oracle
            .0
            .insert(device.kel().scid().to_string(), device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    Fixture {
        validators,
        oracle,
        signers,
    }
}

impl Fixture {
    /// A header and a QC signed by `voters` validators for `body` at the
    /// next height of `chain`.
    fn seal(
        &self,
        chain: &LedgerChain,
        body: &SettlementBlockBody,
        voters: usize,
    ) -> (BlockHeader, QuorumCertificate) {
        let height = chain.height() + 1;
        let next = apply_block_with_verifier(chain.state(), body, Some(&Verifier)).unwrap();
        let header = BlockHeader {
            height,
            prev_hash: chain.tip_hash(),
            state_root: next.commitment(),
            body_root: body.hash(),
            timestamp_ms: height,
            proposer: self.signers[0].0.did(),
        };
        let hash = header.hash();
        let votes = self.signers[..voters]
            .iter()
            .map(|(root, device)| {
                sign_vote(VoteKind::Precommit, height, 0, hash, &root.did(), device)
            })
            .collect();
        let qc = QuorumCertificate {
            height,
            round: 0,
            block_hash: hash,
            votes,
        };
        (header, qc)
    }

    fn finalize(
        &self,
        chain: &mut LedgerChain,
        body: &SettlementBlockBody,
    ) -> mini_execution::Result<[u8; 32]> {
        let (header, qc) = self.seal(chain, body, 3);
        chain.apply_finalized_block_with_verifier(
            &header,
            body,
            &qc,
            &self.validators,
            &self.oracle,
            Some(&Verifier),
        )
    }
}

#[test]
fn an_unfinalized_shielded_block_is_never_applied() {
    // M2: a spend that has not reached a quorum certificate changes nothing.
    let fx = fixture();
    let mut chain = genesis();
    let body = spend(1, CLAIM_A);
    // 2 of 4 precommits: below the 3-of-4 threshold.
    let (header, qc) = fx.seal(&chain, &body, 2);
    let err = chain
        .apply_finalized_block_with_verifier(
            &header,
            &body,
            &qc,
            &fx.validators,
            &fx.oracle,
            Some(&Verifier),
        )
        .unwrap_err();
    assert!(matches!(err, ExecutionError::NotFinalized(_)));
    assert_eq!(chain.height(), 0);
    assert_eq!(chain.state().finalized_nullifier(&[1; 32]), None);
    assert_eq!(chain.state().nullifier_count(), 0);
}

#[test]
fn a_shielded_double_spend_resolves_to_exactly_one_winner_through_real_blocks() {
    // M3: two different claims name the same key image. Whichever is first in
    // canonical order keeps it, permanently; the loser takes nothing, not even
    // its other outputs (M1: no partial application, no merge).
    let fx = fixture();
    let mut chain = genesis();
    fx.finalize(&mut chain, &spend(1, CLAIM_A)).unwrap();
    assert_eq!(chain.state().finalized_nullifier(&[1; 32]), Some(CLAIM_A));

    // The conflicting claim arrives in a later block, with a fresh image too.
    let conflicting = SettlementBlockBody::default().with_nullifiers(vec![
        NullifierRecord::new(vec![1; 32], CLAIM_B),
        NullifierRecord::new(vec![2; 32], CLAIM_B),
    ]);
    fx.finalize(&mut chain, &conflicting).unwrap();

    assert_eq!(
        chain.state().finalized_nullifier(&[1; 32]),
        Some(CLAIM_A),
        "the first claim keeps its key image for good"
    );
    assert_eq!(
        chain.state().finalized_nullifier(&[2; 32]),
        None,
        "the loser's other input is not burned either"
    );
    assert!(
        !chain
            .state()
            .shielded_outputs()
            .contains_key(&CLAIM_B.to_vec()),
        "the loser's outputs never enter canonical membership"
    );
    assert!(chain
        .state()
        .shielded_outputs()
        .contains_key(&CLAIM_A.to_vec()));
}

#[test]
fn two_independent_chains_fed_the_same_finalized_blocks_converge_to_identical_state() {
    // Directive 4 / M3: honest nodes given the same finalized blocks never
    // disagree, including through a mint and a spend of conflicting claims.
    let fx = fixture();
    let mut one = genesis();
    let mut two = genesis();
    let bodies = [
        spend(1, CLAIM_A),
        mint_body(FEE),
        SettlementBlockBody::default().with_nullifiers(vec![
            NullifierRecord::new(vec![1; 32], CLAIM_B),
            NullifierRecord::new(vec![2; 32], CLAIM_C),
        ]),
    ];
    for body in &bodies {
        assert_eq!(one.tip_hash(), two.tip_hash());
        let (header, qc) = fx.seal(&one, body, 3);
        for chain in [&mut one, &mut two] {
            chain
                .apply_finalized_block_with_verifier(
                    &header,
                    body,
                    &qc,
                    &fx.validators,
                    &fx.oracle,
                    Some(&Verifier),
                )
                .unwrap();
        }
    }
    assert_eq!(one.height(), 3);
    assert_eq!(one.height(), two.height());
    assert_eq!(one.tip_hash(), two.tip_hash());
    assert_eq!(
        one.state().commitment(),
        two.state().commitment(),
        "two honest nodes given the same finalized blocks must never disagree (Directive 4)"
    );
    one.state().verify_supply_conservation().unwrap();
    // Fees from the two finalized claims funded the mint; supply is conserved
    // through all of it.
    assert_eq!(
        one.state().shielded_pool().as_micro() + one.state().unallocated_circulating().as_micro(),
        Amount::from_micro(1_000).as_micro()
    );
}

#[test]
fn a_mint_cannot_bypass_finality_either() {
    // Issuance is state, so it advances only behind a quorum certificate.
    let fx = fixture();
    let mut chain = genesis();
    fx.finalize(&mut chain, &spend(1, CLAIM_A)).unwrap();
    let body = mint_body(FEE);
    let (header, qc) = fx.seal(&chain, &body, 2);
    assert!(matches!(
        chain
            .apply_finalized_block_with_verifier(
                &header,
                &body,
                &qc,
                &fx.validators,
                &fx.oracle,
                Some(&Verifier),
            )
            .unwrap_err(),
        ExecutionError::NotFinalized(_)
    ));
    assert!(!chain
        .state()
        .shielded_outputs()
        .contains_key(&out(0x40, 0x41).public_key));
}

#[test]
fn a_settlement_reference_reconciles_against_the_chain_without_the_value_stack() {
    // The coordination crates (engagement, attest, payout journal) hold only a
    // `SettlementRef`. Against real finalized blocks it is pending until its
    // key images are finalized, final exactly when this claim took them, and
    // lost when a different claim did (M2, M3).
    use mini_settlement::{SettlementRef, SettlementState};
    let fx = fixture();
    let mut chain = genesis();
    let winner = SettlementRef::new(NETWORK, CLAIM_A, vec![vec![1; 32]], u64::MAX).unwrap();
    let loser = SettlementRef::new(NETWORK, CLAIM_B, vec![vec![1; 32]], u64::MAX).unwrap();
    assert_eq!(
        winner.reconcile(chain.state(), 1).unwrap(),
        SettlementState::PendingCanonical
    );
    fx.finalize(&mut chain, &spend(1, CLAIM_A)).unwrap();
    assert_eq!(
        winner.reconcile(chain.state(), 1).unwrap(),
        SettlementState::Finalized
    );
    assert_eq!(
        loser.reconcile(chain.state(), 1).unwrap(),
        SettlementState::RejectedConflict
    );
}
