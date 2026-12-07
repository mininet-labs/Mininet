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
//! # Wiring, sealing, rollback
//!
//! - [`prepared_from_v3`] derives the stored claim record (bytes, claim id,
//!   nullifiers, deterministic fee) from a verified V3 claim.
//! - [`ChainOracle`] reads finality through a caller-implemented
//!   [`FinalityView`] (nullifier -> first-spending claim + finality-evidence
//!   digest), so this crate has no edge to `mini-execution`/`mini-chain`.
//!   `mini-shielded-verify/tests/canonical_chain_v3.rs` drives it against a
//!   real quorum-certified chain.
//! - The journal is one ChaCha20-Poly1305-sealed snapshot ([`JournalKey`]),
//!   bound to a [`RollbackAnchor`]: an old restored journal, a deleted one, or
//!   a wiped anchor are all refused rather than treated as a fresh start.
//!
//! # What is NOT here
//!
//! No claim construction, fee policy (the V3 fee is still the placeholder
//! `quote_fee_micro`), transport, merchant API or receipt format. **No claim
//! expiry:** V3 claims carry no valid-until field, so the oracle never reports
//! `ExpiredFinal` for a prepared claim -- absence of finality proves nothing --
//! and a prepared claim stays unresolved until it settles or a rival wins.
//! Rollback protection is only as strong as the anchor's medium: a
//! [`FileAnchor`] on the same disk as the journal protects nothing, and an
//! attacker who restores journal *and* anchor together is not detected.
//! Note reservation is local bookkeeping; it cannot stop another device or a
//! restored wallet from spending the same note (the chain's nullifier rule
//! does, and the oracle then reports `RejectedFinal`). The journal key's
//! custody is the caller's. Unaudited.

mod anchor;
mod codec;
mod error;
mod intent;
mod journal;
mod oracle;
mod record;
mod v3;

pub use anchor::{FileAnchor, MemoryAnchor, RollbackAnchor};
pub use error::{IntentError, Result};
pub use intent::{
    IntentId, PaymentIntent, MAX_DESCRIPTION_BYTES, MAX_RECIPIENT_BYTES, MIN_ENCODED_INTENT,
};
pub use journal::{IntentJournal, JournalKey};
pub use oracle::{ChainOracle, FinalityView, FinalizedSpend};
pub use record::{
    OracleOutcome, PaymentRecord, PreparedClaim, SettlementOracle, Stage, MAX_CLAIM_BYTES,
    MAX_RESERVED_NOTES, MAX_SPEND_MARKER_BYTES,
};
pub use v3::prepared_from_v3;
