//! `mini-fee-policy` -- fee tables as genesis data (proposal work package W03).
//!
//! **Maturity: experimental, unaudited, not wired into consensus.** No table
//! shipped here is calibrated: the accepted direction (D-0550 era, activation
//! decision 2) requires measured weak-device verification costs before any
//! real floor is set, and none has been measured. Every table in this crate's
//! tests is illustrative.
//!
//! # The model
//!
//! A V3 claim signs a `fee_policy_id`. That id is **the hash of a fee table**
//! (bound to the network), so the id *is* the commitment: nobody can serve a
//! different table under the same id, and the fee a claim balanced to is a pure
//! function of `(table, inputs, outputs)` -- independent of the epoch, the
//! block, the proposer, and any validator-local setting.
//!
//! What epochs decide is only **which policy ids a validator accepts**:
//!
//! ```text
//! P accepted at epoch E  <=>  activation(P) <= E < activation(next(P)) + grace
//! ```
//!
//! (the last policy never retires). The grace window is what lets a claim
//! signed under the outgoing table still be included just after a boundary
//! without the wallet having to guess the inclusion epoch -- and because the
//! claim's own signed policy fixes its fee, a boundary can never change what a
//! claim must pay after it was signed.
//!
//! The whole [`FeeRegistry`] is canonical bytes with a [`FeeRegistry::digest`]
//! meant to be committed in genesis, so "every validator resolves the same
//! table" is checkable by comparing one hash.
//!
//! # What is NOT here
//!
//! Who may change the schedule (that is the existing consensus-parameter
//! amendment process, which this crate cannot and must not model); any
//! calibration; the consensus plumbing that gives a validator the inclusion
//! epoch of a block (see D-0574: the verifier is built per epoch, and
//! `mini-consensus` does not yet do so); fee *collection* or distribution.

mod error;
mod registry;
mod table;

pub use error::{FeeError, Result};
pub use registry::{FeeRegistry, ScheduledPolicy, MAX_SCHEDULED_POLICIES};
pub use table::{FeeTable, PolicyId, ENCODED_TABLE_BYTES};
