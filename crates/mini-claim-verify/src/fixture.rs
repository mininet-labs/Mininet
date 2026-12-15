//! DEV-ONLY devnet fixture: a shielded genesis, real V3 claims as evidence, and
//! a plan of block bodies, written as plain files the chain-node side can read
//! with no cryptography.
//!
//! The chain node cannot build claims (it must not link the value stack), so
//! the value side does it here, once, and writes:
//!
//! - `genesis.txt` -- the funded outputs (public amount, zero blinding) and one
//!   `mint-allowance` line: the standing allowance (D-0772) whose key signs the
//!   plan's mint;
//! - `evidence/<claim id>.claim` -- the real claims: `A` and `B` spend two
//!   different genesis outputs, `C` spends the **same** output as `A` to a
//!   different recipient (a double spend);
//! - `plan.txt` -- block 1 spends `A`, block 2 mints the fees `A` paid, block 3
//!   spends `B`;
//! - `double-spend.txt` -- a one-line plan step spending `C`;
//! - `over-mint.txt`, `nonzero-blinding-mint.txt`, `unauthorized-mint.txt` --
//!   one hostile mint each (the last is signed by a key that is not an
//!   allocation, which execution must refuse whatever else is true of it).
//!
//! Keys are random: this is not a network anyone should trust.

use std::io;
use std::path::Path;

use mini_execution::process_wire::{
    encode_genesis_text_with_allowances, encode_plan_text, PlanStep,
};
use mini_execution::{
    MintAllocation, MintUnlockRequest, ShieldedGenesisAllocation, ShieldedMint, ShieldedOutput,
};
use mini_private_payment::{
    build_v3, quote_fee_micro, InMemoryOutputSet, PaymentPurpose, PaymentRequestV3,
    PrivatePaymentClaimV3, RecipientV3, SpendableOutputV3, RING_SIZE_V3,
};
use mini_value::{pedersen_commitment_v2, public_amount_commitment_v2, StealthKeypair};

const FEE_POLICY: [u8; 32] = [0x77; 32];
const FUNDING_MICRO: u64 = 10_000;
/// Far more than the fixture's fees, so the allowance is not what the over-mint
/// negative test exercises.
const MINT_ALLOWANCE_MICRO: u64 = 1_000_000;

fn io_err(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}

fn pay(
    outputs: &InMemoryOutputSet,
    owners: &[StealthKeypair],
    from: usize,
    to: &StealthKeypair,
) -> io::Result<PrivatePaymentClaimV3> {
    let fee = quote_fee_micro(&FEE_POLICY, 1, 1);
    let request = PaymentRequestV3 {
        network_id: mini_settlement::MININET_NETWORK_ID,
        fee_policy_id: FEE_POLICY,
        spends: vec![SpendableOutputV3 {
            set_index: from,
            one_time_secret: owners[from].spend_secret_bytes(),
            value_micro: FUNDING_MICRO,
            blinding: [0; 32],
        }],
        recipients: vec![RecipientV3 {
            spend_public: to.spend_public_bytes().to_vec(),
            view_public: to.view_public_bytes().to_vec(),
            amount_micro: FUNDING_MICRO - fee,
            purpose: PaymentPurpose::new(b"devnet-fixture".to_vec()),
        }],
    };
    build_v3(&request, outputs)
        .map(|(claim, _)| claim)
        .map_err(io_err)
}

fn step(claim: &PrivatePaymentClaimV3) -> PlanStep {
    PlanStep::Spend {
        digest: claim.claim_id(),
        key_images: claim
            .inputs
            .iter()
            .map(|i| i.signature.key_image.clone())
            .collect(),
    }
}

/// Write the fixture into `out` (created if needed).
pub fn write(out: &Path) -> io::Result<()> {
    let owners: Vec<StealthKeypair> = (0..RING_SIZE_V3 + 3)
        .map(|_| StealthKeypair::generate().map_err(io_err))
        .collect::<io::Result<_>>()?;
    let mut outputs = InMemoryOutputSet::new();
    let mut genesis = Vec::new();
    for owner in &owners {
        let key = owner.spend_public_bytes().to_vec();
        let commitment = public_amount_commitment_v2(FUNDING_MICRO).to_vec();
        outputs.push(key.clone(), commitment.clone());
        genesis.push(ShieldedGenesisAllocation {
            output: ShieldedOutput {
                public_key: key,
                amount_commitment: commitment,
            },
            amount_micro: FUNDING_MICRO,
        });
    }
    let recipient_a = StealthKeypair::generate().map_err(io_err)?;
    let recipient_b = StealthKeypair::generate().map_err(io_err)?;
    let recipient_c = StealthKeypair::generate().map_err(io_err)?;
    let a = pay(&outputs, &owners, 0, &recipient_a)?;
    let b = pay(&outputs, &owners, 1, &recipient_b)?;
    let c = pay(&outputs, &owners, 0, &recipient_c)?;

    // The mint places exactly the fee claim A paid back into the pool: public
    // amount, zero blinding, a fresh one-time key.
    let fee = quote_fee_micro(&FEE_POLICY, 1, 1);
    let mint_key = StealthKeypair::generate().map_err(io_err)?;
    let allocation = mini_crypto::SigningKey::generate().map_err(io_err)?;
    let allowances = vec![MintAllocation {
        key: allocation
            .verifying_key()
            .to_bytes()
            .try_into()
            .map_err(|_| io_err("allocation key length"))?,
        per_epoch_micro: MINT_ALLOWANCE_MICRO,
    }];
    // The period-0 unlock for this exact mint, signed by the allocation key.
    let authorize = |output: ShieldedOutput, amount_micro: u64, by: &mini_crypto::SigningKey| {
        let unlock = MintUnlockRequest {
            network_id: mini_settlement::MININET_NETWORK_ID,
            epoch: 0,
            output: output.clone(),
            amount_micro,
        }
        .sign(by);
        ShieldedMint {
            output,
            amount_micro,
            unlock,
        }
    };
    let mint = authorize(
        ShieldedOutput {
            public_key: mint_key.spend_public_bytes().to_vec(),
            amount_commitment: public_amount_commitment_v2(fee).to_vec(),
        },
        fee,
        &allocation,
    );

    // Two hostile mints for the negative tests: one asks for more than the
    // finalized issuance (a perfectly valid public-amount commitment, just too
    // large), the other commits to the right amount with a NON-ZERO blinding,
    // which hides the amount and so would make issuance unauditable.
    let over_key = StealthKeypair::generate().map_err(io_err)?;
    let over = authorize(
        ShieldedOutput {
            public_key: over_key.spend_public_bytes().to_vec(),
            amount_commitment: public_amount_commitment_v2(fee + 1).to_vec(),
        },
        fee + 1,
        &allocation,
    );
    let blind_key = StealthKeypair::generate().map_err(io_err)?;
    let mut blinding = [0u8; 32];
    blinding[0] = 7;
    let blinded = authorize(
        ShieldedOutput {
            public_key: blind_key.spend_public_bytes().to_vec(),
            amount_commitment: pedersen_commitment_v2(fee, &blinding)
                .ok_or_else(|| io_err("blinded commitment"))?
                .to_vec(),
        },
        fee,
        &allocation,
    );
    // A perfectly well-formed mint of exactly the fee, signed by a key that is
    // not an allocation: what a proposer minting to itself would produce.
    let stranger = mini_crypto::SigningKey::generate().map_err(io_err)?;
    let steal_key = StealthKeypair::generate().map_err(io_err)?;
    let unauthorized = authorize(
        ShieldedOutput {
            public_key: steal_key.spend_public_bytes().to_vec(),
            amount_commitment: public_amount_commitment_v2(fee).to_vec(),
        },
        fee,
        &stranger,
    );

    std::fs::create_dir_all(out.join("evidence"))?;
    for claim in [&a, &b, &c] {
        std::fs::write(
            out.join("evidence")
                .join(crate::evidence_file_name(&claim.claim_id())),
            claim.encode(),
        )?;
    }
    std::fs::write(
        out.join("genesis.txt"),
        encode_genesis_text_with_allowances(&genesis, &allowances),
    )?;
    std::fs::write(
        out.join("plan.txt"),
        encode_plan_text(&[step(&a), PlanStep::Mint(mint), step(&b)]),
    )?;
    std::fs::write(out.join("double-spend.txt"), encode_plan_text(&[step(&c)]))?;
    std::fs::write(
        out.join("over-mint.txt"),
        encode_plan_text(&[PlanStep::Mint(over)]),
    )?;
    std::fs::write(
        out.join("nonzero-blinding-mint.txt"),
        encode_plan_text(&[PlanStep::Mint(blinded)]),
    )?;
    std::fs::write(
        out.join("unauthorized-mint.txt"),
        encode_plan_text(&[PlanStep::Mint(unauthorized)]),
    )?;
    Ok(())
}
