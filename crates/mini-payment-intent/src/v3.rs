//! Adapter from a verified V3 private-payment claim to a [`PreparedClaim`].

use crate::error::{IntentError, Result};
use crate::intent::PaymentIntent;
use crate::record::PreparedClaim;
use mini_private_payment::{quote_fee_micro, VerifiedPrivateClaimV3};

/// Build the claim record for `intent` from a claim the wallet has just
/// built *and verified* (`verify_v3`). Everything identity-bearing -- bytes,
/// claim id, nullifiers, fee -- is derived from the claim itself.
///
/// Units: V3 amounts and fees are micro-MINI, so for a V3 asset
/// `fee_atoms` is micro-MINI and the intent's atoms are assumed to be too.
/// The claim's network id must equal the intent's `chain_context`; the
/// amount and recipient are hidden in the claim and **cannot** be checked
/// here -- the wallet built the claim from the approved intent and that
/// binding is the wallet's to uphold.
pub fn prepared_from_v3(
    intent: &PaymentIntent,
    verified: &VerifiedPrivateClaimV3,
    funding_notes: Vec<[u8; 32]>,
) -> Result<PreparedClaim> {
    let claim = verified.claim();
    if claim.network_id != intent.chain_context {
        return Err(IntentError::InvalidClaim(
            "claim network differs from intent",
        ));
    }
    Ok(PreparedClaim {
        claim_id: *verified.claim_id(),
        claim_bytes: claim.encode(),
        fee_atoms: quote_fee_micro(
            &claim.fee_policy_id,
            claim.inputs.len(),
            claim.outputs.len(),
        ),
        reserved_notes: funding_notes,
        spend_markers: verified.key_images().map(<[u8]>::to_vec).collect(),
    })
}
