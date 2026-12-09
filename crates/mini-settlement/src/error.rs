//! Errors for `mini-settlement`.

use core::fmt;

/// Errors building or reconciling a shielded settlement reference.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettlementError {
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
