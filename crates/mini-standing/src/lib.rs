//! Beta identity-root standing: a durable store of signed mutual vouches and a
//! conservative standing function over them.
//!
//! This crate closes one gap named by the beta integration audit (backlog item
//! 15): the app service used to count every community member's ballot because
//! no device had any personhood evidence to judge standing from. Here a device
//! can keep signed vouch evidence, create and verify vouches with a peer, and
//! compute a [`mini_uniqueness::Standing`] per identity root.
//!
//! ## What this is
//!
//! - [`StandingStore`]: crash-safe files (via `mini-durable`) holding verified
//!   [`VouchBundle`]s, signed withdrawals ([`VouchRevocation`]), pending offers
//!   and a **device-local seed set** of trusted identity roots.
//! - [`compute_book`] / [`StandingStore::book`]: the existing `mini-uniqueness`
//!   vouching-graph pipeline (`VouchGraph`, `trust_scores`, `vouch_strengths`,
//!   `PersonhoodPolicy::standing`), plus conservative guards that only ever lower
//!   a standing. No new scoring theory and no new cryptography: signing and
//!   verification are `mini-uniqueness`'s vouch transcript over `did-mini` keys.
//!
//! ## What this is not
//!
//! **Identity-root standing, not verified personhood.** One person can hold many
//! roots; colluding trusted roots can lift a cluster; physical-presence evidence
//! is not collected here; seeds are each device's own choice (two devices can
//! disagree); logs are verified as supplied, not freshly (M3). Sybil resistance
//! is the project's open question (roadmap #18). Nothing here is "one human, one
//! vote", and the result must never be described as such.
//!
//! ## Voice/value wall
//!
//! This crate feeds *voice* (vote eligibility). It depends on no value crate and
//! no value crate may depend on it.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod book;
mod error;
mod store;
mod vouch;
mod wire;

pub use book::{
    compute_book, standing_label, Basis, BetaStandingPolicy, StandingBook, StandingReport,
    POLICY_LABEL,
};
pub use error::{Result, StandingError};
pub use store::{
    Imported, Loaded, StandingStore, StoredVouch, MAX_FUTURE_SKEW_MS, MAX_PENDING_OFFERS,
    MAX_SEEDS, MAX_VOUCHES, OFFER_TTL_MS,
};
pub use vouch::{
    armor, unarmor, VouchBundle, VouchId, VouchOffer, VouchPartial, VouchRevocation,
    MAX_ARTIFACT_BYTES,
};
