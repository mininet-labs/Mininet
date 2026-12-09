//! `mini-airdrop-treasury` -- bridges a `mini-airdrop` `ClaimOutcome` to a
//! real treasury payout *approval*, composing already-existing pieces
//! rather than inventing anything new.
//!
//! ## Scope
//!
//! [`verify_payout_approvals`] checks candidate approvals (a treasury
//! signer's real `did-mini` KEL plus signatures over
//! [`payout_message`]) against a `mini_treasury::TreasurySignerSet`,
//! using `mini_treasury::meets_threshold`'s existing distinct-identity
//! counting -- the same "did enough authorized people agree" discipline
//! `mini-forge`'s governance approval counting and `mini_treasury::
//! signers` itself already use safely, composed here rather than
//! reimplemented.
//!
//! [`PayoutJournal`] durably records approval and an independently built
//! private claim ([`BuiltPayout`]: opaque bytes plus a settlement reference)
//! before dispatch, retries the exact recorded claim, and marks finalization
//! only against verified canonical ledger history. It builds no claim and
//! cannot see a private claim's payee or amount, so the wallet that built it
//! owns that check (D-0710).
//!
//! ## What this crate deliberately does not do
//!
//! - **Does not touch `mini_treasury::frost_sign`.** That module's own
//!   docs name it the "permanent honeypot" component: generating and
//!   combining real threshold-signature shares over actual treasury
//!   funds, which the whitepaper (§11) and D-0035 require external
//!   cryptographic audit for before any production use. This crate's
//!   approval counting is ordinary identity counting, not a cryptographic
//!   threshold scheme, and produces no signature at all.
//! - **Does not build a payment.** A [`TreasuryApprovedPayout`] is evidence
//!   that enough authorized signers agreed to a specific payout -- not a
//!   settlement claim. Building the private claim from an approved payout is
//!   a wallet's job and still depends on how treasury authority becomes a
//!   spend authorization, which is deliberately not decided here.
//! - **No new cryptography.** Only real `did-mini` KEL signature
//!   verification, composed exactly like `mini-airdrop`'s own claimant
//!   verification.
//! - **Not audited, not production-ready.** Gated behind D-0047 like
//!   every other crate touching treasury custody.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod approval;
mod error;
mod payout_journal;
mod reconciliation;
pub use payout_journal::{BuiltPayout, PayoutJournal, PayoutPhase, MAX_PAYOUT_CLAIM_BYTES};

pub use approval::{
    payout_message, verify_payout_approvals, CandidateApproval, TreasuryApprovedPayout,
};
pub use error::{PayoutApprovalError, ReconciliationError, ReconciliationResult, Result};
pub use reconciliation::{check_snapshot_within_treasury_balance, total_allocated_micro};
