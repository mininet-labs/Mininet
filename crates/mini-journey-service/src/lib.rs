//! `mini-journey-service`: a local, loopback-only browser service for the
//! identity, contact and sealed-message journey (D-0790).
//!
//! It calls the same `mini-journey` code the `mini` CLI calls, through the
//! closed typed [`mini_journey::operation::Operation`] set, so the page and the
//! CLI cannot disagree. Transfers are files the tester imports and exports; there
//! is no relay, no Tor and no credit in this slice.
//!
//! ## Honest limits
//!
//! Unaudited. The journey profile signs with the identity root and is **not
//! anonymous**. Offline only. One writer per home. The page has been served and
//! driven over real loopback HTTP in tests but has not been rendered in a real
//! browser here, and nothing is verified on Tails. The voice/value wall holds:
//! no value crate is linked.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod http;
pub mod inspect;
pub mod service;

pub use service::{parse_op, JourneyService, Running, ServiceOp};
