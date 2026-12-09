//! Turning a completed, evidence-bound engagement into payment instructions
//! for a wallet.

use mini_engagement::{Engagement, EngagementState};

use crate::error::{ContributionError, Result};
use crate::evidence::DeliveryEvidence;
use crate::split::{split_amount, PayeeShare, RewardSplit};

/// Compute the payee shares for a completed, delivery-evidenced engagement:
/// one [`PayeeShare`] per non-zero share, in a fixed order (creator, then
/// seeder). **Builds nothing that can move value.**
///
/// Since D-0710 there is no transparent claim anywhere in the tree, and this
/// crate does not link the value stack, so it cannot sign or build a payment.
/// The returned shares are instructions: the payer's wallet turns them into
/// the outputs of **one** private claim (a multi-output claim hides which
/// output is which, and a split is just more outputs), and the engagement's
/// [`mini_engagement::EscrowTerms::settlement`] is derived from that claim.
/// A signed or built payment is still never final ownership (FD-05); only
/// canonical finality of that claim is, which
/// [`mini_engagement::canonical_completion_status`] reads.
///
/// `share.account` is an opaque recipient address (for the shielded path, the
/// recipient's published stealth-address keys), never a ledger account.
///
/// `_evidence` is not read by this function -- its role is purely as a
/// caller-side proof that [`crate::bind_delivery_evidence`] already checked
/// a real verified serve against this exact engagement before settlement
/// was attempted. A `DeliveryEvidence` value cannot exist otherwise.
pub fn settle_completed_engagement(
    engagement: &Engagement,
    _evidence: &DeliveryEvidence,
    split: RewardSplit,
    creator_recipient: Vec<u8>,
    seeder_recipient: Vec<u8>,
) -> Result<Vec<PayeeShare>> {
    if !matches!(engagement.state, EngagementState::Completed { .. }) {
        return Err(ContributionError::EngagementNotCompleted);
    }
    Ok(split_amount(
        engagement.escrow.amount_micro(),
        split,
        creator_recipient,
        seeder_recipient,
    ))
}
