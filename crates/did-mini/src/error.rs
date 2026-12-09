//! Error types for `did-mini`.

use core::fmt;
use mini_crypto::CryptoError;

/// Errors produced while building, encoding, or verifying a `did:mini` identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    /// A cryptographic primitive failed (bad key/signature length, etc.).
    Crypto(CryptoError),
    /// The byte buffer ended before a field could be fully read.
    Truncated,
    /// Bytes remained after a structure was fully decoded.
    TrailingBytes,
    /// An event carried an unrecognised type tag.
    UnknownEventTag(u8),
    /// The Key Event Log had no events.
    EmptyKel,
    /// The first event was not a well-formed inception (`icp`, sn 0, no prior),
    /// or a later event claimed to be an inception.
    NotInception,
    /// An event's sequence number did not follow the previous one.
    WrongSequence { expected: u64, got: u64 },
    /// The self-certifying identifier did not match the inception it claims to
    /// derive from — the identity is not authentic.
    ScidMismatch,
    /// An event's `prior` digest did not match the previous event — the log was
    /// tampered with or reordered.
    BrokenChain { sn: u64 },
    /// A rotation revealed keys that do not match the prior pre-rotation
    /// commitment — the rotation is not authorised by the legitimate controller.
    PreRotationMismatch { sn: u64 },
    /// Too few valid signatures from the authoritative keys to meet the
    /// signing threshold.
    ThresholdNotMet { sn: u64, needed: u32, got: u32 },
    /// A structurally invalid event (e.g. a non-UTF-8 identifier, a malformed
    /// establishment, or an out-of-spec field).
    BadEvent,
    /// A decoded field was larger than this wire profile permits.
    FieldTooLarge {
        field: &'static str,
        max: usize,
        got: usize,
    },
    /// A decoded vector had too many entries for this wire profile.
    TooManyItems {
        field: &'static str,
        max: usize,
        got: usize,
    },
    /// An establishment event had no keys.
    EmptyKeySet,
    /// An establishment threshold was zero or larger than the key set.
    InvalidThreshold { threshold: u32, key_count: usize },
    /// An establishment event repeated the same public key.
    DuplicateKey,
    /// A pre-rotation commitment set was empty or had an invalid next threshold.
    InvalidNextThreshold {
        threshold: u32,
        commitment_count: usize,
    },
    /// A string was not a valid `did:mini:<scid>` identifier.
    DidFormat,
    /// A device is not (or no longer) delegated by the claimed human-root, or the
    /// device does not name that root as its delegator (SPEC-01 §6).
    NotDelegated,
    /// Detached signatures over a message did not reach the identity's threshold.
    SignatureThresholdNotMet {
        /// Distinct valid signatures required.
        needed: u32,
        /// Distinct valid signatures found.
        got: u32,
    },
    /// A pairwise pseudonym was requested from a multi-key/threshold root —
    /// there is no canonical single key to derive from.
    PairwiseRequiresSingleKey,
    /// The claimed delegator is itself a delegated (device) identity. Delegation
    /// chains are rejected: every device must chain to a true (non-delegated)
    /// root, or "one identity root" counting could be handed a device posing as
    /// a root (SPEC-01 §6; device hierarchies are roadmap #14, not implicit).
    RootIsDelegated,
    /// Recovery keys did not match the KEL's standing pre-rotation commitments —
    /// whoever supplied them does not hold the committed next keys.
    RecoveryKeysMismatch,
    /// A [`crate::Controller::restore`] call's supplied current or next keys
    /// did not match the KEL's own claimed current key set/threshold or
    /// standing pre-rotation commitments — the persisted secret material is
    /// stale, corrupted, or does not belong to this KEL.
    RestoreKeysMismatch,
    /// A KEL's sequence number was lower than one this verifier has already
    /// pinned for the same SCID — the interim freshness rule
    /// ([`crate::FreshnessPins`]) rejecting a stale replay.
    StaleKel { pinned: u64, got: u64 },
    /// A historical lookup ([`crate::Kel::key_state_at`],
    /// [`crate::Kel::event_digest_at`]) named a sequence this log does not
    /// reach.
    UnknownSequence { sn: u64, head: u64 },
    /// A [`crate::WitnessPolicy`] had no witnesses, or a
    /// [`crate::WitnessedEventCertificate`] had no receipts.
    EmptyWitnessSet,
    /// A [`crate::WitnessPolicy`]'s threshold was zero or larger than its
    /// witness count.
    InvalidWitnessThreshold {
        threshold: u16,
        witness_count: usize,
    },
    /// A [`crate::WitnessPolicy`] repeated the same witness identifier.
    DuplicateWitness,
    /// Witness evidence was presented for an identity whose own KEL
    /// declares no witness policy. There is nothing authentic to check the
    /// certificate against, and checking it against a caller-supplied
    /// policy is exactly the forgery D-0459 closed.
    NoWitnessPolicyDeclared,
    /// A decoded [`crate::WitnessReceiptStatement`]/[`crate::
    /// WitnessReceipt`] carried an unrecognised version tag.
    UnknownWitnessReceiptVersion(u8),
    /// A decoded [`crate::WitnessedEventCertificate`] carried an
    /// unrecognised version tag.
    UnknownWitnessCertificateVersion(u8),
    /// A decoded [`crate::WitnessReceiptStatement`] carried an
    /// unrecognised [`crate::KeyEventKind`] tag.
    UnknownKeyEventKindTag(u8),
    /// A [`crate::WitnessReceipt`] admitted into (or checked against) a
    /// [`crate::WitnessedEventCertificate`] claimed a different identity,
    /// sequence, event digest, or witness-policy generation than the
    /// certificate itself.
    WitnessReceiptMismatch,
    /// A [`crate::WitnessedEventCertificate`] carried a receipt from a
    /// witness that is not a member of the [`crate::WitnessPolicy`] it
    /// was checked against.
    WitnessNotInPolicy,
    /// A [`crate::WitnessedEventCertificate`]'s claimed
    /// `witness_policy_generation` did not match the [`crate::
    /// WitnessPolicy`] it was checked against.
    WitnessPolicyGenerationMismatch { expected: u64, got: u64 },
    /// [`crate::WitnessedEventCertificate::verify`]'s caller-supplied
    /// resolver could not produce a verifying key for a witness named in
    /// the certificate.
    UnresolvedWitnessKey,
    /// A [`crate::WitnessedEventCertificate`] did not carry enough
    /// distinct, valid witness signatures to meet its policy's threshold.
    WitnessThresholdNotMet { needed: u16, got: u16 },
    /// [`crate::WitnessJournal::observe`] was given an event that neither
    /// matches, extends, precedes, nor conflicts-at-the-same-sequence with
    /// this witness's accepted state for the identity — e.g. it claims a
    /// later sequence but its `prior` digest does not match what this
    /// witness actually accepted. Phase 2 rejects this outright rather
    /// than attempting the fork-proof construction the research report's
    /// harder "conflicting descendant" case describes; that remains
    /// future work.
    WitnessConflictingDescendant { sequence: u64 },
    /// [`crate::ControllerDuplicityProof::assemble`]'s two events did not
    /// actually demonstrate duplicity: different identity, different
    /// sequence, or identical digest.
    ControllerDuplicityMismatch,
    /// [`crate::WitnessEquivocationProof::assemble`]'s two receipts did
    /// not actually demonstrate equivocation: different witness, identity,
    /// sequence, or policy generation, or an identical event digest.
    WitnessEquivocationMismatch,
    /// [`crate::compare_head_summaries`] was given two
    /// [`crate::KelHeadSummary`]s naming different identities — they are
    /// not comparable, and the caller has a bug.
    MismatchedGossipIdentity,
    /// A witness was asked to certify a policy transition for an identity
    /// it has never observed before — it cannot certify leaving a policy
    /// it was never actually part of.
    NoRetainedWitnessState,
    /// The presented establishment event does not actually change the
    /// witness set or threshold relative to the policy being certified —
    /// old-policy certification (research report §17.2) exists for real
    /// witness-set transitions, not ordinary rotations.
    NotAWitnessPolicyChange,
    /// A [`crate::WitnessUnavailabilityAttestation`] claimed a waiting
    /// period shorter than the caller's [`crate::DeadWitnessRecoveryPolicy`]
    /// requires (research report §17.4) — dead-witness recovery cannot be
    /// triggered casually.
    RecoveryWaitingPeriodNotMet { needed_epochs: u64, got_epochs: u64 },
    /// [`crate::verify_dead_witness_recovery`] was not shown enough
    /// *distinct* old witnesses attested unreachable to meet the caller's
    /// [`crate::DeadWitnessRecoveryPolicy`] — a single missing witness must
    /// never be enough to justify recovery.
    InsufficientUnavailabilityEvidence { needed: usize, got: usize },
    /// A witness was asked to certify a *different* successor than the one
    /// it already certified for the exact same predecessor event and
    /// retiring policy generation (F-06) — refused, since signing it would
    /// let a compromised controller collect old-policy certificates for
    /// two rival policy-changing successors by asking each old witness
    /// separately, one certificate per rival.
    ConflictingPolicyTransitionCertification,
    /// A false-attestation proof's witness receipt does not fall strictly
    /// inside the claimed unreachability window once the clock-skew margin
    /// is removed from both ends (R9, D-0740) -- so it does not contradict
    /// the claim, and no proof exists.
    ReceiptNotInsideClaimedWindow {
        receipt_epoch: u64,
        first_unreachable_epoch: u64,
        last_attempt_epoch: u64,
        margin_epochs: u64,
    },
    /// A false-attestation proof is structurally unsound: the attestation
    /// is not tied to a real witness-set-changing rotation of the same
    /// controller KEL, or the receipt names an event that is not in it.
    FalseAttestationProofMalformed(&'static str),
    /// The caller asked for a clock-skew margin below the protocol floor.
    FalseAttestationSkewMarginBelowFloor { floor: u64, got: u64 },
    /// `DuplicityDetected` was named as a required assurance level (D-0740).
    UnrequirableAssuranceLevel,
    /// A dead-witness recovery was refused because the registry holds a
    /// valid false-attestation proof against that controller (D-0740).
    DeadWitnessRecoveryRefusedProvenFalse,
    /// The false-attestation registry is at its bound (D-0740).
    FalseAttestationRegistryFull,
    /// The proof relies on a witness this verifier holds an equivocation
    /// proof against; its receipt cannot ground a consequence (D-0740).
    FalseAttestationWitnessDistrusted,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdentityError::Crypto(e) => write!(f, "crypto error: {e}"),
            IdentityError::Truncated => write!(f, "buffer truncated"),
            IdentityError::TrailingBytes => write!(f, "unexpected trailing bytes"),
            IdentityError::UnknownEventTag(t) => write!(f, "unknown event tag: 0x{t:02x}"),
            IdentityError::EmptyKel => write!(f, "empty key event log"),
            IdentityError::NotInception => write!(f, "malformed or misplaced inception event"),
            IdentityError::WrongSequence { expected, got } => {
                write!(f, "out-of-order event: expected sn {expected}, got {got}")
            }
            IdentityError::ScidMismatch => {
                write!(f, "scid does not match inception (not authentic)")
            }
            IdentityError::BrokenChain { sn } => write!(f, "broken kel chain at sn {sn}"),
            IdentityError::PreRotationMismatch { sn } => {
                write!(
                    f,
                    "rotation at sn {sn} does not match pre-rotation commitment"
                )
            }
            IdentityError::ThresholdNotMet { sn, needed, got } => {
                write!(
                    f,
                    "signing threshold not met at sn {sn}: needed {needed}, got {got}"
                )
            }
            IdentityError::BadEvent => write!(f, "structurally invalid event"),
            IdentityError::FieldTooLarge { field, max, got } => {
                write!(
                    f,
                    "field {field} too large: max {max} bytes/items, got {got}"
                )
            }
            IdentityError::TooManyItems { field, max, got } => {
                write!(f, "too many {field}: max {max}, got {got}")
            }
            IdentityError::EmptyKeySet => write!(f, "establishment event has no keys"),
            IdentityError::InvalidThreshold {
                threshold,
                key_count,
            } => write!(
                f,
                "invalid threshold {threshold} for key set of size {key_count}"
            ),
            IdentityError::DuplicateKey => write!(f, "establishment event repeats a public key"),
            IdentityError::InvalidNextThreshold {
                threshold,
                commitment_count,
            } => write!(
                f,
                "invalid next threshold {threshold} for {commitment_count} commitments"
            ),
            IdentityError::DidFormat => write!(f, "not a valid did:mini identifier"),
            IdentityError::NotDelegated => write!(f, "device is not delegated by this root"),
            IdentityError::SignatureThresholdNotMet { needed, got } => {
                write!(f, "signature threshold not met: needed {needed}, got {got}")
            }
            IdentityError::PairwiseRequiresSingleKey => write!(
                f,
                "pairwise pseudonym derivation requires a single-key (1-of-1) root"
            ),
            IdentityError::RootIsDelegated => write!(
                f,
                "delegator is itself a delegated identity: devices must chain to a true root"
            ),
            IdentityError::RecoveryKeysMismatch => write!(
                f,
                "recovery keys do not match the KEL's pre-rotation commitments"
            ),
            IdentityError::RestoreKeysMismatch => write!(
                f,
                "restore keys do not match the KEL's current keys or pre-rotation commitments"
            ),
            IdentityError::StaleKel { pinned, got } => write!(
                f,
                "stale kel: previously pinned sn {pinned}, this kel only reaches sn {got}"
            ),
            IdentityError::UnknownSequence { sn, head } => write!(
                f,
                "no event at sn {sn}: this kel's head is sn {head}"
            ),
            IdentityError::EmptyWitnessSet => write!(f, "empty witness set"),
            IdentityError::InvalidWitnessThreshold {
                threshold,
                witness_count,
            } => write!(
                f,
                "invalid witness threshold {threshold} for witness set of size {witness_count}"
            ),
            IdentityError::DuplicateWitness => write!(f, "witness policy repeats a witness id"),
            IdentityError::NoWitnessPolicyDeclared => {
                write!(f, "identity declares no witness policy in its own KEL")
            }
            IdentityError::UnknownWitnessReceiptVersion(v) => {
                write!(f, "unknown witness receipt version: {v}")
            }
            IdentityError::UnknownWitnessCertificateVersion(v) => {
                write!(f, "unknown witness certificate version: {v}")
            }
            IdentityError::UnknownKeyEventKindTag(t) => {
                write!(f, "unknown key event kind tag: {t}")
            }
            IdentityError::WitnessReceiptMismatch => write!(
                f,
                "witness receipt does not match the certificate's claimed event"
            ),
            IdentityError::WitnessNotInPolicy => {
                write!(f, "witness receipt from a witness outside the policy")
            }
            IdentityError::WitnessPolicyGenerationMismatch { expected, got } => write!(
                f,
                "witness policy generation mismatch: policy is generation {expected}, certificate claims {got}"
            ),
            IdentityError::UnresolvedWitnessKey => {
                write!(f, "could not resolve a verifying key for a witness")
            }
            IdentityError::WitnessThresholdNotMet { needed, got } => write!(
                f,
                "witness threshold not met: needed {needed}, got {got}"
            ),
            IdentityError::WitnessConflictingDescendant { sequence } => write!(
                f,
                "event at sequence {sequence} neither matches, extends, nor precedes this witness's accepted state"
            ),
            IdentityError::ControllerDuplicityMismatch => write!(
                f,
                "the two events do not demonstrate controller duplicity"
            ),
            IdentityError::WitnessEquivocationMismatch => write!(
                f,
                "the two receipts do not demonstrate witness equivocation"
            ),
            IdentityError::MismatchedGossipIdentity => write!(
                f,
                "cannot compare KEL head summaries for two different identities"
            ),
            IdentityError::NoRetainedWitnessState => write!(
                f,
                "cannot certify a policy transition for an identity this witness has never observed"
            ),
            IdentityError::NotAWitnessPolicyChange => write!(
                f,
                "the presented event does not change the witness set or threshold"
            ),
            IdentityError::RecoveryWaitingPeriodNotMet {
                needed_epochs,
                got_epochs,
            } => write!(
                f,
                "dead-witness recovery waiting period not met: needed {needed_epochs} epochs, got {got_epochs}"
            ),
            IdentityError::InsufficientUnavailabilityEvidence { needed, got } => write!(
                f,
                "not enough distinct old witnesses attested unreachable: needed {needed}, got {got}"
            ),
            IdentityError::ReceiptNotInsideClaimedWindow {
                receipt_epoch,
                first_unreachable_epoch,
                last_attempt_epoch,
                margin_epochs,
            } => write!(
                f,
                "receipt epoch {receipt_epoch} is not inside the claimed window [{first_unreachable_epoch}, {last_attempt_epoch}] after a {margin_epochs}-epoch skew margin"
            ),
            IdentityError::FalseAttestationProofMalformed(why) => {
                write!(f, "false-attestation proof malformed: {why}")
            }
            IdentityError::UnrequirableAssuranceLevel => {
                write!(f, "DuplicityDetected is not a requirable assurance level")
            }
            IdentityError::FalseAttestationSkewMarginBelowFloor { floor, got } => write!(
                f,
                "false-attestation skew margin {got} is below the protocol floor {floor}"
            ),
            IdentityError::DeadWitnessRecoveryRefusedProvenFalse => write!(
                f,
                "dead-witness recovery refused: a valid false-attestation proof exists against this controller"
            ),
            IdentityError::FalseAttestationRegistryFull => {
                write!(f, "false-attestation registry is full")
            }
            IdentityError::FalseAttestationWitnessDistrusted => write!(
                f,
                "false-attestation proof relies on a witness with a recorded equivocation proof"
            ),
            IdentityError::ConflictingPolicyTransitionCertification => write!(
                f,
                "already certified a different successor for this exact predecessor and generation"
            ),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<CryptoError> for IdentityError {
    fn from(e: CryptoError) -> Self {
        IdentityError::Crypto(e)
    }
}

/// Convenience result type for this crate.
pub type Result<T> = core::result::Result<T, IdentityError>;
