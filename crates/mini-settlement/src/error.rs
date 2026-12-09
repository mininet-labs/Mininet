//! Errors for `mini-settlement`.

use core::fmt;

/// Errors constructing, verifying, or reconciling a payment claim.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettlementError {
    /// A claim's signature did not verify against its claimed payer key.
    BadSignature,
    /// A payer/payee key was not a well-formed key for its suite.
    BadKey,
    /// This payment format does not support the supplied signing-key suite.
    UnsupportedSignatureSuite,
    /// An amount of zero was rejected — a claim must move real value.
    ZeroAmount,
    /// `valid_until_ms` was not strictly after the claim's construction
    /// time, or was zero — every claim must have a real, bounded window.
    BadValidityWindow,
    /// This claim conflicts with a different claim already observed for
    /// the same `(payer, sequence)` pair — see [`crate::ClaimWatcher`].
    ConflictsWithKnownClaim,
    /// A payment-claim wire frame was truncated, ambiguous, or malformed.
    MalformedClaim,
    /// A claim or one of its opaque fields exceeded the protocol bound.
    ClaimTooLarge,
    /// A shielded settlement reference had no inputs, too many, an empty or
    /// oversized key image, or a duplicate.
    MalformedReference,
    /// A finality view reported only some of a claim's inputs finalized. A
    /// claim is atomic; this is not a state, so it is not turned into money.
    IncompleteFinality,
}

impl fmt::Display for SettlementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettlementError::BadSignature => write!(f, "claim signature does not verify"),
            SettlementError::BadKey => write!(f, "malformed payer or payee key"),
            SettlementError::UnsupportedSignatureSuite => {
                write!(f, "unsupported payment signing-key suite")
            }
            SettlementError::ZeroAmount => write!(f, "claim amount must be nonzero"),
            SettlementError::BadValidityWindow => {
                write!(
                    f,
                    "claim validity window is zero or already expired at signing time"
                )
            }
            SettlementError::ConflictsWithKnownClaim => write!(
                f,
                "a different claim was already observed for this (payer, sequence) pair"
            ),
            SettlementError::MalformedClaim => write!(f, "malformed payment claim"),
            SettlementError::ClaimTooLarge => write!(f, "payment claim exceeds protocol bounds"),
            SettlementError::MalformedReference => write!(f, "malformed settlement reference"),
            SettlementError::IncompleteFinality => {
                write!(f, "canonical view finalized only part of an atomic claim")
            }
        }
    }
}

impl std::error::Error for SettlementError {}

/// Convenience result type for this crate.
pub type Result<T> = core::result::Result<T, SettlementError>;
