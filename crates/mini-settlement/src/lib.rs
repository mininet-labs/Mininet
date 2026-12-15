//! # mini-settlement
//!
//! The shared vocabulary of settlement (SPEC-05, Directive 5, roadmap
//! [#41](../../issues/41)) and the one implementation of the reconciliation
//! rule that makes the three frozen settlement invariants (`docs/INVARIANTS.md`
//! §4, D-0045) true for **shielded** payments.
//!
//! There is no transparent payment claim here any more (D-0710, roadmap R3):
//! the signed claim with a stable payer key, a cleartext amount and a per-payer
//! sequence, its V2 sibling, its reconciliation, its local-acceptance policy
//! and its `(payer, sequence)` watcher were deleted outright. A payment now
//! exists only as `mini-private-payment`'s claim, and a canonical ledger knows
//! it only by the key images it spent.
//!
//! What this crate keeps:
//!
//! - [`SettlementState`] and [`WalletLabel`] (**M2**): the pending / accepted /
//!   finalized distinction as a *type*. Only [`SettlementState::Finalized`] is
//!   final, never [`SettlementState::AcceptedLocal`];
//!   [`SettlementState::is_final`] is the one function that should ever answer
//!   "is this money mine".
//! - [`SettlementRef`], [`FinalityView`] and [`reconcile_images`] (**M1, M3**):
//!   one opaque handle on a shielded payment, the narrow view of canonical
//!   state it is read through, and the single reconciliation rule. There is no
//!   function that merges claims, and only a [`FinalityView`] decides a
//!   conflict; nothing local can finalize anything.
//! - [`CanonicalRejection`] and [`MININET_NETWORK_ID`].
//! - [`credit_permit`] and [`credit_journal`]: offline credit receivables. They
//!   are **still transparent** (a stable issuer key and a cleartext limit) and
//!   are not cash; they are named as such in D-0710 as follow-up.
//!
//! ## What this crate is not
//!
//! Not a ledger (the chain-backed view is `mini-execution`'s), not a wallet
//! (`mini-private-payment`), not confidential by itself, and not audited.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod credit_delivery;
pub mod credit_permit;
mod error;
mod finality;
mod state;

pub use error::{Result, SettlementError};
pub use finality::{
    reconcile_images, FinalityView, InMemoryFinalityView, SettlementRef, MAX_REF_KEY_IMAGES,
    MAX_REF_KEY_IMAGE_BYTES,
};
pub use state::{CanonicalRejection, SettlementState, WalletLabel, MININET_NETWORK_ID};

pub mod credit_journal;
