//! Errors for the standing store. Every variant has a stable, machine-readable
//! [`StandingError::code`] so the CLI's `--json` envelope can carry it.

use std::fmt;

/// Why a standing operation was refused. Refusals fail closed: nothing is
/// stored and no standing is granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandingError {
    /// The input is not a well-formed offer, partial, bundle or revocation.
    Malformed(&'static str),
    /// The input exceeds a fixed size or count bound.
    TooLarge(&'static str),
    /// A signature, key event log, delegation or transcript did not verify.
    Invalid(String),
    /// An identity root cannot vouch for itself.
    SelfVouch,
    /// This vouch (or one of its nonces) has already been stored.
    Replay,
    /// The vouch claims to be asserted too far in the future.
    FutureDated,
    /// The vouch was already withdrawn.
    AlreadyRevoked,
    /// No stored vouch has this id.
    UnknownVouch,
    /// The signer of a withdrawal is not one of the vouch's two devices.
    NotAParty,
    /// The offer or partial does not name this device, or was never issued here.
    UnknownOffer,
    /// The counter-party is not the identity root the caller expected.
    PeerMismatch,
    /// The store holds as many vouches as it is allowed to.
    StoreFull,
    /// A local filesystem failure.
    Io(String),
    /// A local identity could not sign.
    Identity(String),
}

impl StandingError {
    /// A stable snake_case identifier for `--json` error output.
    pub fn code(&self) -> &'static str {
        match self {
            StandingError::Malformed(_) => "standing_malformed",
            StandingError::TooLarge(_) => "standing_too_large",
            StandingError::Invalid(_) => "standing_invalid",
            StandingError::SelfVouch => "standing_self_vouch",
            StandingError::Replay => "standing_replay",
            StandingError::FutureDated => "standing_future_dated",
            StandingError::AlreadyRevoked => "standing_already_revoked",
            StandingError::UnknownVouch => "standing_unknown_vouch",
            StandingError::NotAParty => "standing_not_a_party",
            StandingError::UnknownOffer => "standing_unknown_offer",
            StandingError::PeerMismatch => "standing_peer_mismatch",
            StandingError::StoreFull => "standing_store_full",
            StandingError::Io(_) => "standing_io",
            StandingError::Identity(_) => "standing_identity",
        }
    }
}

impl fmt::Display for StandingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StandingError::Malformed(what) => write!(f, "malformed standing input: {what}"),
            StandingError::TooLarge(what) => write!(f, "standing input too large: {what}"),
            StandingError::Invalid(why) => write!(f, "vouch did not verify: {why}"),
            StandingError::SelfVouch => f.write_str("an identity root cannot vouch for itself"),
            StandingError::Replay => {
                f.write_str("this vouch was already stored (replayed vouch refused)")
            }
            StandingError::FutureDated => {
                f.write_str("the vouch claims a time too far in the future")
            }
            StandingError::AlreadyRevoked => f.write_str("this vouch was already withdrawn"),
            StandingError::UnknownVouch => f.write_str("no stored vouch has that id"),
            StandingError::NotAParty => {
                f.write_str("only one of the two vouching devices can withdraw a vouch")
            }
            StandingError::UnknownOffer => f.write_str(
                "this device never issued that offer (or it was already used): refusing to sign",
            ),
            StandingError::PeerMismatch => {
                f.write_str("the counter-party is not the identity root you named")
            }
            StandingError::StoreFull => f.write_str("the standing store is full"),
            StandingError::Io(e) => write!(f, "standing store I/O error: {e}"),
            StandingError::Identity(e) => write!(f, "identity error: {e}"),
        }
    }
}

impl std::error::Error for StandingError {}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, StandingError>;
