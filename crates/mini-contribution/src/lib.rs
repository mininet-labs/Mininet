//! `mini-contribution` -- the Contribution and Settlement Coordinator
//! (D-0417): composes already-shipped `mini-media`/`mini-provider`/
//! `mini-engagement`/`mini-storage` primitives into one
//! publish -> seed -> request -> deliver -> receipt -> settle -> reward
//! lifecycle for content/resources. See
//! `docs/design/contribution-and-settlement-coordinator.md` for the full
//! doctrine and the honest limits this crate does not solve.
//!
//! LEAF crate: no network client, no key material, no value stack. Since
//! D-0710 it builds no payment at all: [`settle_completed_engagement`]
//! returns payee shares that a wallet turns into one private claim. It
//! must never depend on `mini-forge` or `mini-chain` voting, nor on
//! `mini-value`/`mini-private-payment` (P1, the voice/value wall).
//!
//! Every payout this crate ever describes is funded exclusively by the
//! requester's own shielded outputs -- never treasury, never new issuance
//! -- and only from a verified `mini_storage::ServeVerdict`
//! ([`bind_delivery_evidence`]). The reward-evidence floor is exactly
//! `mini_storage::verify_serve`'s existing checks; this crate does not
//! raise it, and it does not solve the open personhood/Sybil question
//! (roadmap #18).

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod error;
mod evidence;
mod offer;
mod role;
mod settle;
mod split;

pub use error::{ContributionError, Result};
pub use evidence::{bind_delivery_evidence, DeliveryEvidence};
pub use offer::ContributionOffer;
pub use role::DeliveryRole;
pub use settle::settle_completed_engagement;
pub use split::{split_amount, PayeeShare, RewardSplit};
