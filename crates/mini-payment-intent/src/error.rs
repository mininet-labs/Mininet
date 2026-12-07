use std::fmt;

pub type Result<T> = std::result::Result<T, IntentError>;

#[derive(Debug)]
pub enum IntentError {
    /// A field is zero, oversized, or the amounts overflow.
    InvalidIntent(&'static str),
    /// Bytes are not the canonical encoding.
    Malformed(&'static str),
    /// The transition is not legal from the current stage.
    IllegalTransition {
        from: &'static str,
        action: &'static str,
    },
    /// The intent's expiry has passed (local clock, approval only).
    Expired,
    /// Fee exceeds the intent's authorized maximum.
    FeeAboveCap,
    /// The prepared claim is unusable (empty, oversized, no notes, duplicate notes).
    InvalidClaim(&'static str),
    /// A note is already reserved by another intent.
    NoteReserved,
    /// Another intent already pays the same invoice with different terms.
    InvoiceConflict,
    /// The oracle reported evidence for a different claim.
    OracleMismatch,
    /// The journal on disk is older than the rollback anchor: it was restored
    /// from a backup or an old snapshot.
    RolledBack {
        disk: u64,
        anchor: u64,
    },
    /// The anchor shows prior commits but the journal snapshot is missing.
    StateLost,
    /// The journal is ahead of the anchor by more than one interrupted commit.
    AnchorBehind {
        disk: u64,
        anchor: u64,
    },
    /// The anchor itself failed.
    Anchor(String),
    /// Wrong key, or the journal snapshot was altered.
    Unsealable,
    /// No such intent in the journal.
    UnknownIntent,
    /// Journal directory is in use by another process/instance.
    Locked,
    /// A persistence step failed; it may have committed. Reopen the journal.
    Poisoned,
    Io(std::io::Error),
}

impl fmt::Display for IntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIntent(s) => write!(f, "invalid payment intent: {s}"),
            Self::Malformed(s) => write!(f, "malformed encoding: {s}"),
            Self::IllegalTransition { from, action } => {
                write!(f, "cannot {action} from stage {from}")
            }
            Self::Expired => write!(f, "payment intent has expired"),
            Self::FeeAboveCap => write!(f, "fee exceeds the authorized maximum"),
            Self::InvalidClaim(s) => write!(f, "invalid prepared claim: {s}"),
            Self::NoteReserved => write!(f, "a note is already reserved by another intent"),
            Self::InvoiceConflict => write!(f, "invoice already has a different payment intent"),
            Self::OracleMismatch => write!(f, "oracle evidence names a different claim"),
            Self::RolledBack { disk, anchor } => write!(
                f,
                "journal is older than its rollback anchor (disk {disk} < anchor {anchor}): restored from a backup?"
            ),
            Self::StateLost => write!(f, "rollback anchor shows prior payments but the journal is missing"),
            Self::AnchorBehind { disk, anchor } => {
                write!(f, "journal is ahead of its anchor (disk {disk}, anchor {anchor})")
            }
            Self::Anchor(e) => write!(f, "rollback anchor: {e}"),
            Self::Unsealable => write!(f, "journal cannot be opened: wrong key or altered"),
            Self::UnknownIntent => write!(f, "unknown payment intent"),
            Self::Locked => write!(f, "intent journal is locked by another instance"),
            Self::Poisoned => write!(f, "journal failed mid-write; reopen before continuing"),
            Self::Io(e) => write!(f, "journal i/o: {e}"),
        }
    }
}

impl std::error::Error for IntentError {}

impl From<std::io::Error> for IntentError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
