//! Claim transport (W02): how V3 claim evidence reaches the validators that
//! must verify it.
//!
//! `mini-shielded-verify` already has a bounded request/response codec and an
//! evidence pool, but nothing carried it between machines. This crate does:
//!
//! * [`serve_claims`] / [`fetch_claims`] run one bounded exchange over an
//!   [`AuthenticatedConnection`] that was authenticated for
//!   [`TransportPurpose::ClaimFetch`] and nothing else.
//! * [`ServeQuota`] bounds what any one peer may pull from a server per window.
//! * [`ClaimFetchScheduler`] remembers which claims are still missing, which
//!   peer was asked, which peers withheld or misbehaved, and which claims no
//!   reachable peer has -- and can be saved across a restart.
//!
//! * [`RetentionLedger`] turns "this claim was finalized at height h" into a
//!   local pruning decision (drop evidence `depth` blocks past finality, never
//!   anything not known to be finalized).
//!
//! What this is NOT: it does not decide whether a claim is valid (that is the
//! verifier, after the bytes are in the pool), it does not find peers, and it
//! has not been run over a real BLE or narrow bearer. It moves bytes whose
//! identity is their hash; a hostile peer can withhold, never forge.
//!
//! [`AuthenticatedConnection`]: mini_transport_security::AuthenticatedConnection
//! [`TransportPurpose::ClaimFetch`]: mini_transport_security::TransportPurpose

#![forbid(unsafe_code)]

mod quota;
mod retention;
mod scheduler;
mod session;

pub use quota::{QuotaDenied, QuotaLimits, ServeQuota};
pub use retention::{RetentionError, RetentionLedger, RetentionPolicy};
pub use scheduler::{ClaimFetchScheduler, SchedulerError, SchedulerPolicy};
pub use session::{fetch_claims, serve_claims, ClaimTransportError, ServeOutcome};
