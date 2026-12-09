//! Error type for `mini-execution`.

use core::fmt;

/// Errors this crate can produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    /// A candidate block's height did not immediately follow the chain's
    /// current height.
    WrongHeight {
        expected: u64,
        got: u64,
    },
    /// A candidate block's `prev_hash` did not match the current chain
    /// tip's header hash.
    WrongParent,
    /// A block's quorum certificate did not verify — see
    /// [`mini_chain::ChainError`] for the underlying reason. This block is
    /// not finalized and must never be applied.
    NotFinalized(mini_chain::ChainError),
    /// A block's header claimed a `state_root` that does not match the
    /// state actually produced by applying its body — the proposer either
    /// lied about the result or the body/state disagree for some other
    /// reason. Never silently accepted.
    StateRootMismatch,
    /// A block's header did not commit to the exact supplied body. This check
    /// is independent of `state_root` because rejected operations may leave
    /// the same post-state while changing historical block bytes.
    BodyRootMismatch,
    /// The body carries more shielded-spend records than
    /// [`crate::MAX_NULLIFIERS_PER_BLOCK`], bounded before any allocation.
    TooManyNullifiers,
    /// A shielded body or checkpoint cannot be accepted without validity evidence.
    MissingClaimVerifier,
    /// At least one shielded group was malformed or failed independent verification.
    InvalidShieldedClaim,
    UnknownShieldedInput,
    DuplicateShieldedOutput,
    ShieldedGenesisMismatch,
    TooManyMonetaryEpochs,
    /// The body carries more mints than [`crate::MAX_MINTS_PER_BLOCK`].
    TooManyMints,
    /// A mint was malformed, a duplicate of an existing output, or rejected
    /// by the injected verifier's public-amount, zero-blinding check.
    InvalidShieldedMint,
    /// A mint asked for more than the finalized issuance not yet placed in
    /// the shielded pool. Nothing is minted partially.
    MintExceedsUnallocated,
    /// A mint was not authorized by a configured allocation: unknown
    /// allocation key, bad signature, an epoch not yet finalized, or more
    /// than that allocation's per-epoch allowance (D-0772).
    UnauthorizedMint,
    /// The configured mint allocations are invalid (duplicate or malformed
    /// key, zero allowance, too many, or set twice).
    InvalidMintAllocation,
    InvalidMonetaryEpoch(mini_economy::EconomyError),
    AmountOverflow,
    SupplyConservationViolation,
    /// Exact ledger snapshot bytes were truncated, non-canonical, or
    /// structurally inconsistent.
    SnapshotMalformed,
    /// A snapshot or one of its bounded collections exceeded the declared cap.
    SnapshotTooLarge,
    /// A snapshot belongs to a different settlement/consensus network.
    SnapshotWrongNetwork,
    /// The snapshot header/QC/state commitment do not describe one finalized
    /// checkpoint.
    SnapshotProofMismatch,
    /// A candidate block's `timestamp_ms` did not equal its own height.
    /// `timestamp_ms` is deterministic logical time, not proposer-supplied
    /// wall time (roadmap #44's timestamp-attack finding): a signature only
    /// proves who proposed a value, never that it reflects real time, so
    /// consensus gives the proposer no discretion over it at all rather than
    /// merely bounding what discretion would otherwise exist. Every honest
    /// node enforces this identically, so it can never itself cause two
    /// honest chains to disagree (Directive 4).
    TimestampNotDeterministic {
        expected: u64,
        got: u64,
    },
}

impl fmt::Display for ExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecutionError::WrongHeight { expected, got } => {
                write!(f, "expected block height {expected}, got {got}")
            }
            ExecutionError::WrongParent => {
                write!(f, "block's prev_hash does not match the chain tip")
            }
            ExecutionError::NotFinalized(e) => write!(f, "block is not finalized: {e}"),
            ExecutionError::StateRootMismatch => {
                write!(
                    f,
                    "header's state_root does not match the state its body produces"
                )
            }
            ExecutionError::BodyRootMismatch => {
                write!(f, "header's body_root does not match the exact block body")
            }
            ExecutionError::TooManyNullifiers => {
                write!(f, "block body exceeds the shielded-spend record cap")
            }
            ExecutionError::UnknownShieldedInput => write!(f, "shielded ring input is absent from canonical state"),
            ExecutionError::DuplicateShieldedOutput => write!(f, "shielded output key already exists"),
            ExecutionError::ShieldedGenesisMismatch => write!(f, "shielded genesis differs from configured canonical genesis"),
            ExecutionError::MissingClaimVerifier => write!(f, "shielded validity verifier is required"),
            ExecutionError::InvalidShieldedClaim => write!(f, "shielded claim evidence is invalid or unavailable"),
            ExecutionError::TooManyMints => write!(f, "block body exceeds the mint cap"),
            ExecutionError::InvalidShieldedMint => {
                write!(f, "shielded mint is malformed, duplicated or unverified")
            }
            ExecutionError::MintExceedsUnallocated => {
                write!(f, "mint exceeds finalized, unallocated issuance")
            }
            ExecutionError::UnauthorizedMint => {
                write!(f, "mint is not authorized by an allocation unlock")
            }
            ExecutionError::InvalidMintAllocation => {
                write!(f, "mint allocations are invalid")
            }
            ExecutionError::TooManyMonetaryEpochs => {
                write!(f, "block body contains more than one monetary epoch")
            }
            ExecutionError::InvalidMonetaryEpoch(error) => {
                write!(f, "invalid monetary epoch: {error}")
            }
            ExecutionError::AmountOverflow => write!(f, "account amount arithmetic overflow"),
            ExecutionError::SupplyConservationViolation => {
                write!(f, "shielded pool plus unallocated issuance does not equal circulating supply")
            }
            ExecutionError::SnapshotMalformed => write!(f, "ledger snapshot is malformed"),
            ExecutionError::SnapshotTooLarge => write!(f, "ledger snapshot exceeds its cap"),
            ExecutionError::SnapshotWrongNetwork => {
                write!(f, "ledger snapshot belongs to another network")
            }
            ExecutionError::SnapshotProofMismatch => {
                write!(f, "ledger snapshot proof does not match its finalized header")
            }
            ExecutionError::TimestampNotDeterministic { expected, got } => write!(
                f,
                "block timestamp_ms {got} does not equal its required deterministic value {expected}"
            ),
        }
    }
}

impl std::error::Error for ExecutionError {}

impl From<mini_chain::ChainError> for ExecutionError {
    fn from(e: mini_chain::ChainError) -> Self {
        ExecutionError::NotFinalized(e)
    }
}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, ExecutionError>;
