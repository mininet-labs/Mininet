//! `mini-payment-intent` -- durable payment intents (proposal work package W04).
//!
//! **Maturity: experimental, unaudited wallet-side bookkeeping.** It builds no
//! claim, signs nothing, verifies no proof and moves no money; it is gated
//! behind D-0037/D-0047 like every other value-path crate.
//!
//! # The problem
//!
//! A wallet that disconnects after it has handed a claim to the network must
//! not, on restart, construct a *fresh independent* payment for the same
//! purchase: that is how a payer pays twice, or tells a merchant "failed" for
//! a payment that later settles. So the wallet persists, **before sending**:
//!
//! 1. the approved [`PaymentIntent`] (who, what asset, how much, fee cap, expiry),
//! 2. the exact claim bytes it prepared, and
//! 3. the local notes reserved to fund it.
//!
//! After any crash the same record answers "what was authorized, what exact
//! bytes were sent, and what do we know". The only legal way to learn more
//! is to rebroadcast *those same bytes* and ask a [`SettlementOracle`].
//!
//! # States
//!
//! ```text
//! Draft -> Approved -> Prepared -> Submitted -> Pending
//! Prepared | Submitted | Pending -> Settled | RejectedFinal | ExpiredFinal
//! Draft | Approved -> ExpiredFinal          (no claim was ever prepared)
//! ```
//!
//! `Settled`, `RejectedFinal` and `ExpiredFinal` are terminal and immutable.
//! A timeout, one peer's error, or the local clock **never** produces a final
//! state for a prepared claim: only the oracle -- canonical finality evidence
//! -- can, and it records the evidence digest. The one local-clock exception
//! is an intent with no prepared claim: nothing exists that could settle, so
//! expiry is trivially safe.
//!
//! # What is NOT here
//!
//! No wire format for the network (the encoding below is the wallet's local
//! journal format), no fee policy, no claim construction, no transport, no
//! merchant API, no encryption at rest of the journal (the description field
//! is already opaque ciphertext, but claim bytes and reservations are stored
//! in the clear under the wallet's own directory), and no defence against
//! whole-disk rollback -- restoring an old journal beside an old signer is
//! the custody-rollback problem (W07), not solved here.

mod codec;
mod error;
mod intent;
mod journal;
mod record;

pub use error::{IntentError, Result};
pub use intent::{
    IntentId, PaymentIntent, MAX_DESCRIPTION_BYTES, MAX_RECIPIENT_BYTES, MIN_ENCODED_INTENT,
};
pub use journal::IntentJournal;
pub use record::{
    OracleOutcome, PaymentRecord, PreparedClaim, SettlementOracle, Stage, MAX_CLAIM_BYTES,
    MAX_RESERVED_NOTES,
};
