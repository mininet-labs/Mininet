use std::fmt;

pub type Result<T> = std::result::Result<T, FeeError>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FeeError {
    /// A table or registry field is out of range.
    Invalid(&'static str),
    /// Bytes are not the canonical encoding.
    Malformed(&'static str),
    /// No table has this id on this network.
    UnknownPolicy,
    /// The policy exists but its activation epoch has not been reached.
    NotYetActive { activation_epoch: u64 },
    /// The policy was superseded and its grace window has ended.
    Retired { retired_at_epoch: u64 },
    /// The claim has more inputs/outputs than the table allows, or none.
    ShapeOutOfRange,
    /// The fee does not fit in 64 bits.
    Overflow,
}

impl fmt::Display for FeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid fee configuration: {s}"),
            Self::Malformed(s) => write!(f, "malformed fee registry: {s}"),
            Self::UnknownPolicy => write!(f, "unknown fee policy"),
            Self::NotYetActive { activation_epoch } => {
                write!(f, "fee policy not active until epoch {activation_epoch}")
            }
            Self::Retired { retired_at_epoch } => {
                write!(f, "fee policy retired at epoch {retired_at_epoch}")
            }
            Self::ShapeOutOfRange => write!(f, "claim shape outside the fee table's range"),
            Self::Overflow => write!(f, "fee overflows"),
        }
    }
}

impl std::error::Error for FeeError {}
