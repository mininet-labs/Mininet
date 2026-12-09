//! Error types for `mini-consensus`.

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, ConsensusError>;

/// Why a consensus operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsensusError {
    /// A message's wire encoding was truncated, over-long, or otherwise
    /// malformed. Purely structural — a well-framed but untrusted message
    /// decodes fine and is rejected later, on its merits, by the round
    /// driver and `mini_chain::verify_finality`.
    Malformed,
    /// A decoded message declared a size beyond this crate's hard cap for
    /// untrusted input ([`crate::MAX_MESSAGE_BYTES`] and the per-field
    /// bounds around it).
    TooLarge,
    /// Chain/finality verification failed while forming or applying a
    /// certificate.
    Chain(mini_chain::ChainError),
    /// The state machine could not apply a finalized block.
    Execution(mini_execution::ExecutionError),
    /// A transport (socket) error surfaced while running a networked round.
    Transport(mini_bearer::BearerError),
    /// A round was driven past the guarantees this crate currently offers —
    /// most often: the target height was not reached before the caller's
    /// deadline, because round-0's proposer never delivered (see the
    /// crate-level "Honest limits": there is no view-change yet).
    Stalled,
    /// A [`crate::catchup::FinalizedBlock`] supplied to
    /// [`crate::node::ConsensusNode::catch_up`] was not exactly the next
    /// height this node needs — a gap, a duplicate, or an out-of-order
    /// block. Catch-up requires a contiguous run starting at
    /// `current_height()`; it is never partially applied past the first
    /// mismatch.
    CatchupOutOfOrder {
        /// The height this node actually needed next.
        expected: u64,
        /// The height the supplied block claimed.
        got: u64,
    },
    /// Local persistent consensus archive I/O or structural failure.
    Storage(String),
    /// The peer/archive belongs to a different settlement network.
    StateSyncWrongNetwork,
    /// A state-sync response contains more finalized suffix blocks than the
    /// protocol's explicit per-response bound.
    StateSyncTooManyBlocks { maximum: usize, got: usize },
    /// The peer no longer retains a checkpoint covering the request.
    StateSyncUnavailable {
        earliest_height: u64,
        tip_height: u64,
    },
    /// A snapshot did not match its header, QC, or state commitment.
    SnapshotProofMismatch,
    /// A snapshot would move a node backward or replace the same height.
    SnapshotNotNewer { current: u64, got: u64 },
    /// Persistent history already contains different bytes for this height.
    ArchiveConflict { height: u64 },
    /// A peer-exchange (discovery) message's wire encoding was malformed.
    Discovery(mini_net::NetError),
    /// `did-mini` identity/delegation verification failed while checking a
    /// validator-handshake attestation.
    Identity(did_mini::IdentityError),
    /// A validator-handshake attestation's `channel_binding` did not match
    /// the channel it was actually presented over — the transplant attack
    /// `crate::validator_channel`'s binding exists to prevent.
    ValidatorHandshakeChannelMismatch,
    /// A validator-handshake attestation's claimed root or device did not
    /// match the KEL supplied to verify it.
    ValidatorHandshakeIdentityMismatch,
    /// A validator-handshake attestation's device is delegated but was
    /// never appointed `did_mini::Capabilities::VOTE`.
    ValidatorHandshakeMissingVoteCapability,
    /// A validator-handshake attestation's root has a valid, currently
    /// undelegated `VOTE`-capable device -- but that root is not a member
    /// of the validator set the caller is actually checking against
    /// (F-14). A root can hold `VOTE` capability without ever having been
    /// admitted to any real consensus deployment, or after having been
    /// removed from one; `crate::validator_channel` proves *which*
    /// identity is on the other end of a channel, never that the identity
    /// is a currently seated validator for a particular epoch — that is
    /// this separate check.
    ValidatorHandshakeNotAMember,
    /// [`crate::mesh::run_node`]'s startup catch-up could not obtain the
    /// required number of verified peer responses within its bounded
    /// attempts. The node fails closed: it does not start a round on an
    /// unconfirmed height.
    StartupSyncFailed,
    /// A [`crate::mesh`] limit or identity configuration was inconsistent
    /// (for example a zero bound, or a local root not in the validator set).
    MeshConfig,
}

impl core::fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ConsensusError::Malformed => write!(f, "consensus message is malformed"),
            ConsensusError::TooLarge => write!(f, "consensus message exceeds its size cap"),
            ConsensusError::Chain(e) => write!(f, "chain: {e}"),
            ConsensusError::Execution(e) => write!(f, "execution: {e}"),
            ConsensusError::Transport(e) => write!(f, "transport: {e}"),
            ConsensusError::Stalled => {
                write!(f, "round stalled before reaching the target height")
            }
            ConsensusError::CatchupOutOfOrder { expected, got } => {
                write!(
                    f,
                    "catch-up block out of order: expected height {expected}, got {got}"
                )
            }
            ConsensusError::Storage(message) => write!(f, "consensus archive: {message}"),
            ConsensusError::StateSyncWrongNetwork => {
                write!(f, "state-sync response belongs to another network")
            }
            ConsensusError::StateSyncTooManyBlocks { maximum, got } => write!(
                f,
                "state-sync response contains {got} suffix blocks; maximum is {maximum}"
            ),
            ConsensusError::StateSyncUnavailable {
                earliest_height,
                tip_height,
            } => write!(
                f,
                "state sync unavailable: earliest checkpoint {earliest_height}, tip {tip_height}"
            ),
            ConsensusError::SnapshotProofMismatch => {
                write!(f, "snapshot header, QC, and state commitment disagree")
            }
            ConsensusError::SnapshotNotNewer { current, got } => write!(
                f,
                "snapshot height {got} does not advance current height {current}"
            ),
            ConsensusError::ArchiveConflict { height } => write!(
                f,
                "persistent archive contains conflicting bytes at height {height}"
            ),
            ConsensusError::Discovery(e) => write!(f, "discovery: {e}"),
            ConsensusError::Identity(e) => write!(f, "identity: {e}"),
            ConsensusError::ValidatorHandshakeChannelMismatch => write!(
                f,
                "validator-handshake attestation does not match this channel's binding"
            ),
            ConsensusError::ValidatorHandshakeIdentityMismatch => write!(
                f,
                "validator-handshake attestation's claimed identity does not match the supplied KEL"
            ),
            ConsensusError::ValidatorHandshakeMissingVoteCapability => write!(
                f,
                "validator-handshake device is not a VOTE-capable delegate of its claimed root"
            ),
            ConsensusError::ValidatorHandshakeNotAMember => write!(
                f,
                "validator-handshake root is not a member of the checked validator set"
            ),
            ConsensusError::StartupSyncFailed => write!(
                f,
                "startup catch-up could not obtain a verified peer response; not starting a round"
            ),
            ConsensusError::MeshConfig => write!(f, "dynamic mesh configuration is invalid"),
        }
    }
}

impl std::error::Error for ConsensusError {}

impl From<mini_chain::ChainError> for ConsensusError {
    fn from(e: mini_chain::ChainError) -> Self {
        ConsensusError::Chain(e)
    }
}

impl From<mini_execution::ExecutionError> for ConsensusError {
    fn from(e: mini_execution::ExecutionError) -> Self {
        ConsensusError::Execution(e)
    }
}

impl From<mini_bearer::BearerError> for ConsensusError {
    fn from(e: mini_bearer::BearerError) -> Self {
        ConsensusError::Transport(e)
    }
}

impl From<std::io::Error> for ConsensusError {
    fn from(error: std::io::Error) -> Self {
        ConsensusError::Storage(error.to_string())
    }
}

impl From<mini_net::NetError> for ConsensusError {
    fn from(e: mini_net::NetError) -> Self {
        ConsensusError::Discovery(e)
    }
}

impl From<did_mini::IdentityError> for ConsensusError {
    fn from(e: did_mini::IdentityError) -> Self {
        ConsensusError::Identity(e)
    }
}
