//! `mini-journey`: the identity, contact and private-message journey as a
//! library (D-0789).
//!
//! This is the code `mini identity|contact|msg|kel|store` ran inside the
//! `mini-cli` binary crate, moved here with no behaviour change so the CLI and
//! a future local journey service call the same functions. It holds:
//!
//! - [`identity`] and [`identity_lifecycle`]: the persisted identity, crash-safe
//!   numbered generations, rotation, device replacement, recovery and seed
//!   sealing (D-0778, D-0780);
//! - [`sealed`] and [`contact`]: hybrid sealed objects to one-time prekeys,
//!   contact cards and grants, private messages and the opaque credit-object
//!   carrier (D-0780, D-0787);
//! - the small support they need: [`seal`] (passphrase-sealed seeds),
//!   [`sequence`] (the per-home author counter), [`store`] (trusted KELs and
//!   the object store handle), [`safety`] (blocklist enforcement), [`error`]
//!   and [`json`] (the single-line `--json` envelope).
//!
//! ## Honest limits
//!
//! Unaudited. The journey profile signs with the identity root, so it is
//! **not anonymous**; there is no relay mailbox (objects travel as files); the
//! default seed file is plaintext at rest unless sealed. The public items here
//! are the moved dispatch entry points and their data types as they were; a
//! typed operation API is a later stage. This crate has no dependency on any
//! value crate, and no value crate depends on it (the voice/value wall, P1,
//! Directive 16).

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod contact;
pub mod credit;
pub mod error;
pub mod identity;
pub mod identity_lifecycle;
pub mod json;
pub mod operation;
pub mod safety;
pub mod seal;
pub mod sealed;
pub mod sequence;
pub mod store;

pub use error::{CliError, Result};
