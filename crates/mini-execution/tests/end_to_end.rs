//! Integration tests for the chain layer around the shielded ledger: finality
//! gating of monetary epochs, state-root and body-root binding, height/parent/
//! timestamp discipline, and the injected-verifier gating (D-0474).
//!
//! The transparent-claim tests that used to live here (single claim, overspend,
//! double spend, convergence, unfinalized block) were deleted with the
//! transparent claim (D-0710); their M1/M2/M3 evidence is carried by
//! `shielded_chain.rs` and `shielded_ordering.rs`.

use std::collections::BTreeMap;

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_chain::{
    sign_vote, BlockHeader, QuorumCertificate, ValidatorOracle, ValidatorSet, VoteKind,
};
use mini_economy::{
    plan_scalable_epoch, Allocation, Amount, HumanSnapshot, IssuancePolicy, ScalableEpochRequest,
    YEAR_MS,
};
use mini_execution::{
    apply_block_with_verifier, ClaimVerifier, ExecutionError, LedgerChain, NullifierRecord,
    SettlementBlockBody,
};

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
impl Directory {
    fn insert(&mut self, kel: Kel) {
        self.0.insert(kel.scid().to_string(), kel);
    }
}
impl ValidatorOracle for Directory {
    fn kel(&self, did: &Did) -> Option<&Kel> {
        self.0.get(did.scid())
    }
}

struct Fixture {
    validators: ValidatorSet,
    oracle: Directory,
    signers: Vec<(Controller, Controller)>, // (root, device), 4 validators, 3-of-4 quorum
}

fn fixture() -> Fixture {
    let signers: Vec<(Controller, Controller)> =
        [10u8, 20, 30, 40].into_iter().map(validator).collect();
    let mut oracle = Directory::default();
    for (root, device) in &signers {
        oracle.insert(root.kel());
        oracle.insert(device.kel());
    }
    let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
    Fixture {
        validators,
        oracle,
        signers,
    }
}

fn monetary_plan(epoch: u64, opening: Amount) -> mini_economy::ScalableEpochPlan {
    plan_scalable_epoch(
        &ScalableEpochRequest {
            epoch,
            duration_ms: YEAR_MS,
            opening_circulating: opening,
            human_snapshot: HumanSnapshot {
                root: [42; 32],
                eligible_count: 2,
            },
            service: vec![Allocation {
                beneficiary: "did:mini:relay".into(),
                amount: Amount::from_micro(opening.as_micro() * 7_500 / 1_000_000),
            }],
            treasury: vec![Allocation {
                beneficiary: "did:mini:treasury".into(),
                amount: Amount::from_micro(opening.as_micro() * 2_500 / 1_000_000),
            }],
        },
        &IssuancePolicy::d0074(),
    )
    .unwrap()
}

#[test]
fn finalized_monetary_epoch_updates_supply_and_replay_fails() {
    let fx = fixture();
    let genesis = Amount::from_micro(1_000_000_000);
    let mut chain = LedgerChain::genesis_with_supply(genesis);
    let plan = monetary_plan(0, genesis);
    let body = SettlementBlockBody::default().with_monetary_epochs(vec![plan.clone()]);
    let next_state = mini_execution::apply_block(chain.state(), &body).unwrap();
    let header = BlockHeader {
        height: 1,
        prev_hash: chain.tip_hash(),
        state_root: next_state.commitment(),
        body_root: body.hash(),
        timestamp_ms: 1,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let qc = QuorumCertificate {
        height: 1,
        round: 0,
        block_hash: hash,
        votes: fx.signers[..3]
            .iter()
            .map(|(root, device)| sign_vote(VoteKind::Precommit, 1, 0, hash, &root.did(), device))
            .collect(),
    };
    chain
        .apply_finalized_block(&header, &body, &qc, &fx.validators, &fx.oracle)
        .unwrap();
    assert_eq!(chain.state().monetary().last_epoch(), Some(0));
    assert_eq!(chain.state().monetary().total_issued(), plan.total_issued);
    assert_eq!(
        chain.state().unallocated_circulating(),
        chain.state().monetary().circulating_supply().unwrap()
    );
    chain.state().verify_supply_conservation().unwrap();

    let replay = SettlementBlockBody::default().with_monetary_epochs(vec![plan]);
    assert_eq!(
        mini_execution::apply_block(chain.state(), &replay).unwrap_err(),
        ExecutionError::InvalidMonetaryEpoch(mini_economy::EconomyError::UnexpectedEpoch)
    );
}

#[test]
fn a_dishonest_state_root_is_rejected() {
    let fx = fixture();
    let mut chain = LedgerChain::genesis();

    let body = SettlementBlockBody::default();
    let header = BlockHeader {
        height: 1,
        prev_hash: chain.tip_hash(),
        state_root: [0xFFu8; 32], // does not match what `body` actually produces
        body_root: body.hash(),
        timestamp_ms: 1,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let votes = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 1, 0, hash, &root.did(), device))
        .collect();
    let qc = QuorumCertificate {
        height: 1,
        round: 0,
        block_hash: hash,
        votes,
    };

    let err = chain
        .apply_finalized_block(&header, &body, &qc, &fx.validators, &fx.oracle)
        .unwrap_err();
    assert_eq!(err, ExecutionError::StateRootMismatch);
    assert_eq!(chain.height(), 0);
}

#[test]
fn a_qc_cannot_be_reused_for_different_body_bytes_with_the_same_state_root() {
    // A losing spend (its key image already belongs to another claim) is
    // dropped, so a body carrying it produces the SAME state as an empty body
    // while having different bytes: the historical ambiguity that state_root
    // alone cannot prevent, which the separate body_root commitment closes.
    let fx = fixture();
    let verifier = AllowListVerifier {
        allowed: vec![NULLIFIER_CLAIM, OTHER_CLAIM],
    };
    let mut chain = shielded_genesis();
    let first = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x77; 32], NULLIFIER_CLAIM)]);
    finalize(&fx, &mut chain, &first, &verifier);
    let original_tip = chain.tip_hash();
    let original_state = chain.state().commitment();

    let committed_body = SettlementBlockBody::default();
    let substituted_body = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x77; 32], OTHER_CLAIM)]);

    assert_ne!(committed_body.hash(), substituted_body.hash());
    assert_eq!(
        apply_block_with_verifier(chain.state(), &committed_body, Some(&verifier))
            .unwrap()
            .commitment(),
        apply_block_with_verifier(chain.state(), &substituted_body, Some(&verifier))
            .unwrap()
            .commitment(),
        "this is the historical ambiguity that state_root alone cannot prevent"
    );

    let header = BlockHeader {
        height: 2,
        prev_hash: chain.tip_hash(),
        state_root: original_state,
        body_root: committed_body.hash(),
        timestamp_ms: 2,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let qc = QuorumCertificate {
        height: 2,
        round: 0,
        block_hash: hash,
        votes: fx.signers[..3]
            .iter()
            .map(|(root, device)| sign_vote(VoteKind::Precommit, 2, 0, hash, &root.did(), device))
            .collect(),
    };

    assert_eq!(
        chain
            .apply_finalized_block_with_verifier(
                &header,
                &substituted_body,
                &qc,
                &fx.validators,
                &fx.oracle,
                Some(&verifier),
            )
            .unwrap_err(),
        ExecutionError::BodyRootMismatch
    );
    assert_eq!(chain.height(), 1);
    assert_eq!(chain.tip_hash(), original_tip);
    assert_eq!(chain.state().commitment(), original_state);
}

#[test]
fn wrong_height_and_wrong_parent_are_both_rejected() {
    let fx = fixture();
    let chain = LedgerChain::genesis();

    let body = SettlementBlockBody::default();
    let next_state = mini_execution::apply_block(chain.state(), &body).unwrap();

    let wrong_height_header = BlockHeader {
        height: 2, // should be 1
        prev_hash: chain.tip_hash(),
        state_root: next_state.commitment(),
        body_root: body.hash(),
        timestamp_ms: 1_000,
        proposer: fx.signers[0].0.did(),
    };
    let hash = wrong_height_header.hash();
    let votes = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 2, 0, hash, &root.did(), device))
        .collect();
    let qc = QuorumCertificate {
        height: 2,
        round: 0,
        block_hash: hash,
        votes,
    };
    let mut chain_copy = chain.clone();
    let err = chain_copy
        .apply_finalized_block(&wrong_height_header, &body, &qc, &fx.validators, &fx.oracle)
        .unwrap_err();
    assert_eq!(
        err,
        ExecutionError::WrongHeight {
            expected: 1,
            got: 2
        }
    );

    let wrong_parent_header = BlockHeader {
        height: 1,
        prev_hash: [0xAAu8; 32], // not the real genesis tip hash
        state_root: next_state.commitment(),
        body_root: body.hash(),
        timestamp_ms: 1_000,
        proposer: fx.signers[0].0.did(),
    };
    let hash2 = wrong_parent_header.hash();
    let votes2 = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 1, 0, hash2, &root.did(), device))
        .collect();
    let qc2 = QuorumCertificate {
        height: 1,
        round: 0,
        block_hash: hash2,
        votes: votes2,
    };
    let mut chain_copy2 = chain.clone();
    let err2 = chain_copy2
        .apply_finalized_block(
            &wrong_parent_header,
            &body,
            &qc2,
            &fx.validators,
            &fx.oracle,
        )
        .unwrap_err();
    assert_eq!(err2, ExecutionError::WrongParent);
}

#[test]
fn a_timestamp_that_does_not_equal_the_block_height_is_rejected() {
    // Timestamp-attack finding (roadmap #44): `BlockHeader::timestamp_ms`
    // is proposer-controlled and a signature only proves who proposed a
    // value, never that it reflects real time. Consensus therefore uses
    // deterministic logical time -- at height N, `timestamp_ms` must equal
    // N exactly, giving the proposer no discretion over it at all, not
    // merely a monotonicity bound a malicious proposer could still exploit
    // (e.g. jumping straight to `u64::MAX`).
    let fx = fixture();
    let verifier = AllowListVerifier {
        allowed: vec![NULLIFIER_CLAIM, OTHER_CLAIM],
    };
    let mut chain = shielded_genesis();
    let body_1 = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x77; 32], NULLIFIER_CLAIM)]);
    finalize(&fx, &mut chain, &body_1, &verifier);
    assert_eq!(chain.height(), 1);

    // Height 2, claiming a wildly advanced timestamp instead of exactly 2 --
    // still "increasing," so a merely-monotonic check would have let this
    // through. It must be rejected even though everything else about it
    // (height, parent, state root, quorum) is perfectly valid.
    let body_2 = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x78; 32], OTHER_CLAIM)]);
    let next_state_2 = apply_block_with_verifier(chain.state(), &body_2, Some(&verifier)).unwrap();
    let header_2 = BlockHeader {
        height: 2,
        prev_hash: chain.tip_hash(),
        state_root: next_state_2.commitment(),
        body_root: body_2.hash(),
        timestamp_ms: u64::MAX, // increasing, but not the required value
        proposer: fx.signers[0].0.did(),
    };
    let hash_2 = header_2.hash();
    let votes_2 = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 2, 0, hash_2, &root.did(), device))
        .collect();
    let qc_2 = QuorumCertificate {
        height: 2,
        round: 0,
        block_hash: hash_2,
        votes: votes_2,
    };
    let err = chain
        .apply_finalized_block_with_verifier(
            &header_2,
            &body_2,
            &qc_2,
            &fx.validators,
            &fx.oracle,
            Some(&verifier),
        )
        .unwrap_err();
    assert_eq!(
        err,
        ExecutionError::TimestampNotDeterministic {
            expected: 2,
            got: u64::MAX,
        }
    );
    assert_eq!(
        chain.height(),
        1,
        "the chain must not advance on a non-deterministic timestamp"
    );
}

/// Finalize `body` as the next block of `chain` through a real 3-of-4 QC.
fn finalize(
    fx: &Fixture,
    chain: &mut LedgerChain,
    body: &SettlementBlockBody,
    verifier: &dyn ClaimVerifier,
) {
    let next = apply_block_with_verifier(chain.state(), body, Some(verifier)).unwrap();
    let height = chain.height() + 1;
    let header = BlockHeader {
        height,
        prev_hash: chain.tip_hash(),
        state_root: next.commitment(),
        body_root: body.hash(),
        timestamp_ms: height,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let qc = QuorumCertificate {
        height,
        round: 0,
        block_hash: hash,
        votes: fx.signers[..3]
            .iter()
            .map(|(root, device)| {
                sign_vote(VoteKind::Precommit, height, 0, hash, &root.did(), device)
            })
            .collect(),
    };
    chain
        .apply_finalized_block_with_verifier(
            &header,
            body,
            &qc,
            &fx.validators,
            &fx.oracle,
            Some(verifier),
        )
        .unwrap();
}

// --- ClaimVerifier at the chain layer (D-0474, roadmap R8) ---

const NULLIFIER_CLAIM: [u8; 32] = [0x9c; 32];
const OTHER_CLAIM: [u8; 32] = [0x9d; 32];

struct AllowListVerifier {
    allowed: Vec<[u8; 32]>,
}

impl ClaimVerifier for AllowListVerifier {
    fn verify_claim(
        &self,
        _network: &[u8; 32],
        digest: &[u8; 32],
        _group: &[NullifierRecord],
    ) -> Option<mini_execution::ShieldedClaimEffects> {
        self.allowed.contains(digest).then(|| test_effects(digest))
    }
    fn verify_genesis_allocation(
        &self,
        _network: &[u8; 32],
        _allocation: &mini_execution::ShieldedGenesisAllocation,
    ) -> bool {
        true
    }
}

/// A validator whose local `ClaimVerifier` cannot verify a proposed
/// shielded spend refuses the proposal at the chain layer: recomputing
/// the state independently produces a different commitment than the one
/// an honest-but-unverifying proposer's header claims, so
/// `apply_finalized_block_with_verifier` reports the mismatch rather than
/// silently trusting the header. This is exactly the mechanism
/// `mini_consensus::node::validate_proposal` relies on to prevote `nil`
/// on a block it cannot verify (see that function's own docs) — proven
/// here at the layer that actually computes the two commitments.
#[test]
fn a_validator_with_a_configured_verifier_rejects_a_block_whose_claim_it_cannot_verify() {
    let fx = fixture();
    let mut chain = shielded_genesis();
    let body = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x77; 32], NULLIFIER_CLAIM)]);

    // The proposer never verified the claim -- this is the state_root an
    // unconditionally-trusting node (no verifier configured) would sign.
    let unverified_next = mini_execution::apply_block_with_verifier(
        chain.state(),
        &body,
        Some(&AllowListVerifier {
            allowed: vec![NULLIFIER_CLAIM],
        }),
    )
    .unwrap();
    let header = BlockHeader {
        height: 1,
        prev_hash: chain.tip_hash(),
        state_root: unverified_next.commitment(),
        body_root: body.hash(),
        timestamp_ms: 1,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let votes = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 1, 0, hash, &root.did(), device))
        .collect();
    let qc = QuorumCertificate {
        height: 1,
        round: 0,
        block_hash: hash,
        votes,
    };

    // This validator's own verifier never approved NULLIFIER_CLAIM, so its
    // own recomputation drops the group -- a different commitment than
    // the header the (unverifying) proposer signed.
    let verifier = AllowListVerifier { allowed: vec![] };
    let err = chain
        .apply_finalized_block_with_verifier(
            &header,
            &body,
            &qc,
            &fx.validators,
            &fx.oracle,
            Some(&verifier),
        )
        .unwrap_err();
    assert_eq!(err, ExecutionError::InvalidShieldedClaim);
    assert_eq!(
        chain.height(),
        0,
        "a validator that cannot verify the claim must not advance"
    );
}

/// The mirror case: a validator whose verifier *does* approve the claim
/// finalizes it exactly as the unconditionally-trusting path would.
#[test]
fn a_validator_with_a_configured_verifier_finalizes_a_claim_it_can_verify() {
    let fx = fixture();
    let mut chain = shielded_genesis();
    let body = SettlementBlockBody::default()
        .with_nullifiers(vec![NullifierRecord::new(vec![0x77; 32], NULLIFIER_CLAIM)]);
    let verifier = AllowListVerifier {
        allowed: vec![NULLIFIER_CLAIM],
    };

    let next =
        mini_execution::apply_block_with_verifier(chain.state(), &body, Some(&verifier)).unwrap();
    let header = BlockHeader {
        height: 1,
        prev_hash: chain.tip_hash(),
        state_root: next.commitment(),
        body_root: body.hash(),
        timestamp_ms: 1,
        proposer: fx.signers[0].0.did(),
    };
    let hash = header.hash();
    let votes = fx.signers[..3]
        .iter()
        .map(|(root, device)| sign_vote(VoteKind::Precommit, 1, 0, hash, &root.did(), device))
        .collect();
    let qc = QuorumCertificate {
        height: 1,
        round: 0,
        block_hash: hash,
        votes,
    };

    chain
        .apply_finalized_block_with_verifier(
            &header,
            &body,
            &qc,
            &fx.validators,
            &fx.oracle,
            Some(&verifier),
        )
        .unwrap();
    assert_eq!(chain.height(), 1);
    assert_eq!(
        chain.state().finalized_nullifier(&[0x77; 32]),
        Some(NULLIFIER_CLAIM)
    );
}

fn test_effects(digest: &[u8; 32]) -> mini_execution::ShieldedClaimEffects {
    mini_execution::ShieldedClaimEffects {
        ring_members: vec![mini_execution::ShieldedOutput {
            public_key: vec![7; 32],
            amount_commitment: vec![8; 32],
        }],
        outputs: vec![mini_execution::ShieldedOutput {
            public_key: digest.to_vec(),
            amount_commitment: vec![8; 32],
        }],
        fee_micro: 0,
    }
}
fn shielded_genesis() -> mini_execution::LedgerChain {
    mini_execution::LedgerChain::genesis_with_shielded_allocations(
        mini_settlement::MININET_NETWORK_ID,
        vec![mini_execution::ShieldedGenesisAllocation {
            output: mini_execution::ShieldedOutput {
                public_key: vec![7; 32],
                amount_commitment: vec![8; 32],
            },
            amount_micro: 1_000,
        }],
        &AllowListVerifier { allowed: vec![] },
    )
    .unwrap()
}
