//! Signed checkpoints and the weak-subjectivity rule (D-0779).
//!
//! A [`Checkpoint`] states "at `height` on network `network_id` the state
//! commitment was `state_commitment`, under the validator set whose
//! commitment is `validator_set_commitment`, as of `issued_at_ms`". It is
//! signed by validator devices exactly as votes are (a root counts once, the
//! device must hold `Capabilities::VOTE`), and [`verify_checkpoint`] needs the
//! **same threshold as a quorum certificate** (`ValidatorSet::quorum_threshold`,
//! more than 2/3 of the pinned set's distinct identity roots).
//!
//! There is deliberately no generic `sign(bytes)`: [`sign_checkpoint`] takes a
//! typed [`Checkpoint`], and the signed transcript carries its own domain tag
//! (`mini-chain/checkpoint-sign/v1`), so a vote signature can never be
//! replayed as a checkpoint signature or the reverse.
//!
//! ## What the weak-subjectivity rule does and does not buy
//!
//! [`evaluate_checkpoint`] refuses (fail closed, with a typed [`Refusal`]) a
//! checkpoint that is older than a configured window relative to the node's
//! own last finalized height and the clock, that is dated in the future, that
//! regresses behind a checkpoint the node already accepted, that names another
//! network, or that contradicts the node's own state at the same height. It
//! also refuses when the node's own state is itself older than the window
//! behind the checkpoint: the node's pinned validator set cannot be trusted
//! across an arbitrary gap, so it needs a fresh **out-of-band** anchor.
//!
//! **This bounds long-range attacks only to the extent that the window is
//! chosen well, the clock is honest enough, and the operator's pinned
//! validator set (the out-of-band anchor) is itself genuine.** A checkpoint is
//! exactly as trustworthy as the set that signed it: it cannot tell a node
//! holding a very old set which set is current, it adds no admission rule, and
//! it is not a proof of liveness or of the absence of a fork elsewhere. It does
//! not advance the node's head and installs no state. Unaudited.

use std::collections::HashSet;

use did_mini::{verify_delegation, Capabilities, Controller, Did, IndexedSig};
use mini_crypto::{HashAlgorithm, Signature, SignatureSuite};

use crate::finality::ValidatorOracle;
use crate::validator::{ValidatorSet, MAX_VALIDATORS};
use crate::vote::{put_str, take_did, SliceReader};

/// Domain tag of the signed checkpoint transcript.
pub const CHECKPOINT_SIGN_DOMAIN: &[u8] = b"mini-chain/checkpoint-sign/v1";
const CHECKPOINT_WIRE_DOMAIN: &[u8] = b"mini-chain/checkpoint/v1";
const SET_COMMITMENT_DOMAIN: &[u8] = b"mini-chain/validator-set-commitment/v1";
/// Most signatures accepted in one checkpoint (one per validator at most).
pub const MAX_CHECKPOINT_SIGNATURES: usize = MAX_VALIDATORS;
const MAX_SIGS_PER_DEVICE: usize = did_mini::MAX_SIGNATURES;

/// The commitment a checkpoint carries for a validator set: BLAKE3 over a
/// domain tag, the member count and each canonically sorted root's DID.
pub fn validator_set_commitment(set: &ValidatorSet) -> [u8; 32] {
    let mut w = Vec::new();
    w.extend_from_slice(SET_COMMITMENT_DOMAIN);
    w.extend_from_slice(&(set.len() as u32).to_be_bytes());
    for root in set.roots() {
        put_str(&mut w, root.as_str());
    }
    HashAlgorithm::Blake3.digest(&w)
}

/// What the validators attest to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The network this checkpoint belongs to.
    pub network_id: [u8; 32],
    /// Finalized height.
    pub height: u64,
    /// The state commitment at that height.
    pub state_commitment: [u8; 32],
    /// [`validator_set_commitment`] of the set that signs it.
    pub validator_set_commitment: [u8; 32],
    /// When it was issued, milliseconds since the Unix epoch (the issuing
    /// validators' clock; used only by the weak-subjectivity window).
    pub issued_at_ms: u64,
}

impl Checkpoint {
    fn transcript(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(CHECKPOINT_SIGN_DOMAIN.len() + 32 + 8 + 32 + 32 + 8);
        w.extend_from_slice(CHECKPOINT_SIGN_DOMAIN);
        w.extend_from_slice(&self.network_id);
        w.extend_from_slice(&self.height.to_be_bytes());
        w.extend_from_slice(&self.state_commitment);
        w.extend_from_slice(&self.validator_set_commitment);
        w.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        w
    }
}

/// One validator device's signature over a [`Checkpoint`]. Only
/// [`sign_checkpoint`] or [`SignedCheckpoint::from_wire_bytes`] can make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSignature {
    /// The signing validator's identity root.
    pub validator_root: Did,
    /// The delegated device that signed.
    pub validator_device: Did,
    signature: Vec<IndexedSig>,
}

/// Sign `checkpoint` with a validator's delegated device. Signing is local and
/// free; [`verify_checkpoint`] is where trust is decided.
pub fn sign_checkpoint(
    checkpoint: &Checkpoint,
    validator_root: &Did,
    device: &Controller,
) -> CheckpointSignature {
    CheckpointSignature {
        validator_root: validator_root.clone(),
        validator_device: device.did(),
        signature: device.sign_message(&checkpoint.transcript()),
    }
}

/// A checkpoint plus the signatures offered for it. Untrusted until
/// [`verify_checkpoint`] returns a [`VerifiedCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub signatures: Vec<CheckpointSignature>,
}

/// A checkpoint that carries a quorum of valid signatures from the pinned set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    checkpoint: Checkpoint,
    signers: usize,
}

impl VerifiedCheckpoint {
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    /// Distinct validator roots counted.
    pub fn signers(&self) -> usize {
        self.signers
    }
}

/// Why a checkpoint's signatures did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointError {
    /// The checkpoint names a different validator set than the pinned one.
    SetCommitmentMismatch,
    /// Fewer than the QC threshold of distinct roots signed validly.
    QuorumNotMet { needed: usize, got: usize },
    /// More signatures than the cap.
    TooManySignatures,
    /// The wire form was malformed.
    Malformed,
}

impl core::fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CheckpointError::SetCommitmentMismatch => {
                write!(
                    f,
                    "checkpoint names a different validator set than the pinned one"
                )
            }
            CheckpointError::QuorumNotMet { needed, got } => {
                write!(f, "checkpoint quorum not met: needed {needed}, got {got}")
            }
            CheckpointError::TooManySignatures => write!(f, "too many checkpoint signatures"),
            CheckpointError::Malformed => write!(f, "malformed checkpoint"),
        }
    }
}
impl std::error::Error for CheckpointError {}

/// Verify a signed checkpoint against the **pinned** validator set: the
/// checkpoint's set commitment must equal the pinned set's, and more than 2/3
/// of the set's distinct roots (the QC threshold) must have a delegated,
/// unrevoked, `VOTE`-capable device whose signature verifies over the
/// checkpoint transcript. A root counts once however many devices signed.
pub fn verify_checkpoint(
    signed: &SignedCheckpoint,
    validators: &ValidatorSet,
    oracle: &dyn ValidatorOracle,
) -> Result<VerifiedCheckpoint, CheckpointError> {
    if signed.checkpoint.validator_set_commitment != validator_set_commitment(validators) {
        return Err(CheckpointError::SetCommitmentMismatch);
    }
    if signed.signatures.len() > MAX_CHECKPOINT_SIGNATURES {
        return Err(CheckpointError::TooManySignatures);
    }
    let transcript = signed.checkpoint.transcript();
    let mut counted: HashSet<String> = HashSet::new();
    for sig in &signed.signatures {
        if !validators.contains(&sig.validator_root) {
            continue;
        }
        let scid = sig.validator_root.scid().to_string();
        if counted.contains(&scid) {
            continue;
        }
        let (Some(root_kel), Some(device_kel)) = (
            oracle.kel(&sig.validator_root),
            oracle.kel(&sig.validator_device),
        ) else {
            continue;
        };
        if root_kel.did().as_str() != sig.validator_root.as_str()
            || device_kel.did().as_str() != sig.validator_device.as_str()
        {
            continue;
        }
        let Ok(caps) = verify_delegation(root_kel, device_kel) else {
            continue;
        };
        if !caps.contains(Capabilities::VOTE) {
            continue;
        }
        if device_kel
            .verify_message(&transcript, &sig.signature)
            .is_err()
        {
            continue;
        }
        counted.insert(scid);
    }
    let needed = validators.quorum_threshold();
    if counted.len() < needed {
        return Err(CheckpointError::QuorumNotMet {
            needed,
            got: counted.len(),
        });
    }
    Ok(VerifiedCheckpoint {
        checkpoint: signed.checkpoint.clone(),
        signers: counted.len(),
    })
}

impl SignedCheckpoint {
    /// Canonical wire bytes (domain tag, fixed-width fields, length-prefixed
    /// strings).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let c = &self.checkpoint;
        let mut w = Vec::new();
        w.extend_from_slice(CHECKPOINT_WIRE_DOMAIN);
        w.extend_from_slice(&c.network_id);
        w.extend_from_slice(&c.height.to_be_bytes());
        w.extend_from_slice(&c.state_commitment);
        w.extend_from_slice(&c.validator_set_commitment);
        w.extend_from_slice(&c.issued_at_ms.to_be_bytes());
        w.extend_from_slice(&(self.signatures.len() as u32).to_be_bytes());
        for s in &self.signatures {
            put_str(&mut w, s.validator_root.as_str());
            put_str(&mut w, s.validator_device.as_str());
            w.extend_from_slice(&(s.signature.len() as u32).to_be_bytes());
            for sig in &s.signature {
                w.extend_from_slice(&sig.index.to_be_bytes());
                w.push(sig.signature.suite().tag());
                w.extend_from_slice(&sig.signature.to_bytes());
            }
        }
        w
    }

    /// Decode [`Self::to_wire_bytes`]. Structural only: no trust decision.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CheckpointError> {
        let bad = |_| CheckpointError::Malformed;
        let mut r = SliceReader::new(bytes);
        if r.take(CHECKPOINT_WIRE_DOMAIN.len()).map_err(bad)? != CHECKPOINT_WIRE_DOMAIN {
            return Err(CheckpointError::Malformed);
        }
        let mut network_id = [0u8; 32];
        network_id.copy_from_slice(r.take(32).map_err(bad)?);
        let height = r.u64().map_err(bad)?;
        let mut state_commitment = [0u8; 32];
        state_commitment.copy_from_slice(r.take(32).map_err(bad)?);
        let mut validator_set_commitment = [0u8; 32];
        validator_set_commitment.copy_from_slice(r.take(32).map_err(bad)?);
        let issued_at_ms = r.u64().map_err(bad)?;
        let count = r.u32().map_err(bad)? as usize;
        if count > MAX_CHECKPOINT_SIGNATURES {
            return Err(CheckpointError::Malformed);
        }
        let mut signatures = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            let validator_root = take_did(&mut r).map_err(bad)?;
            let validator_device = take_did(&mut r).map_err(bad)?;
            let n = r.u32().map_err(bad)? as usize;
            if n > MAX_SIGS_PER_DEVICE {
                return Err(CheckpointError::Malformed);
            }
            let mut signature = Vec::with_capacity(n);
            for _ in 0..n {
                let index = r.u32().map_err(bad)?;
                let suite = SignatureSuite::from_tag(r.u8().map_err(bad)?)
                    .map_err(|_| CheckpointError::Malformed)?;
                let sig_bytes = r.take(suite.signature_len()).map_err(bad)?;
                let sig = Signature::from_suite_bytes(suite, sig_bytes)
                    .map_err(|_| CheckpointError::Malformed)?;
                signature.push(IndexedSig {
                    index,
                    signature: sig,
                });
            }
            signatures.push(CheckpointSignature {
                validator_root,
                validator_device,
                signature,
            });
        }
        if !r.finished() {
            return Err(CheckpointError::Malformed);
        }
        Ok(SignedCheckpoint {
            checkpoint: Checkpoint {
                network_id,
                height,
                state_commitment,
                validator_set_commitment,
                issued_at_ms,
            },
            signatures,
        })
    }
}

// ---- weak subjectivity -------------------------------------------------------

/// The configured window. Every number is a placeholder for the Founder to
/// choose (see D-0779 and the validator-admission design note, question 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeakSubjectivity {
    /// Largest accepted height distance between the checkpoint and the node's
    /// own last finalized height, in either direction.
    pub max_height_lag: u64,
    /// Oldest accepted checkpoint age, milliseconds.
    pub max_age_ms: u64,
    /// Largest accepted clock lead of a checkpoint over the local clock.
    pub max_future_skew_ms: u64,
}

impl Default for WeakSubjectivity {
    fn default() -> Self {
        WeakSubjectivity {
            max_height_lag: 10_000,
            max_age_ms: 30 * 24 * 60 * 60 * 1000,
            max_future_skew_ms: 5 * 60 * 1000,
        }
    }
}

/// What the node knows locally when it judges a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAnchor {
    pub network_id: [u8; 32],
    /// The node's own last finalized (verified) height.
    pub finalized_height: u64,
    /// The node's state commitment at that height.
    pub state_commitment: [u8; 32],
    /// The height of the newest checkpoint this node already accepted.
    pub last_accepted_height: Option<u64>,
    /// The local clock, milliseconds since the Unix epoch.
    pub now_ms: u64,
}

/// Why a verified checkpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    WrongNetwork,
    /// Dated further ahead of the local clock than the skew allowance.
    FutureDated {
        ahead_ms: u64,
        max_ms: u64,
    },
    /// Older than the window by the clock.
    StaleByTime {
        age_ms: u64,
        max_ms: u64,
    },
    /// Older than an already accepted checkpoint (a replay or rollback).
    NotNewerThanAccepted {
        accepted: u64,
        checkpoint: u64,
    },
    /// Older than the window relative to the node's own head.
    StaleByHeight {
        checkpoint: u64,
        local: u64,
        window: u64,
    },
    /// The node's own state is further behind the checkpoint than the window:
    /// its pinned set cannot be trusted across the gap; it needs a fresh
    /// out-of-band anchor.
    LocalBehindWindow {
        local: u64,
        checkpoint: u64,
        window: u64,
    },
    /// Same height as the node's head but a different state commitment.
    ConflictsWithLocal {
        height: u64,
    },
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::WrongNetwork => write!(f, "checkpoint is for a different network"),
            Refusal::FutureDated { ahead_ms, max_ms } => {
                write!(f, "checkpoint is dated {ahead_ms} ms ahead of the local clock (allowed {max_ms})")
            }
            Refusal::StaleByTime { age_ms, max_ms } => {
                write!(f, "checkpoint is {age_ms} ms old (window {max_ms})")
            }
            Refusal::NotNewerThanAccepted { accepted, checkpoint } => write!(
                f,
                "checkpoint height {checkpoint} is below the already accepted {accepted}"
            ),
            Refusal::StaleByHeight { checkpoint, local, window } => write!(
                f,
                "checkpoint height {checkpoint} is more than {window} behind the local head {local}"
            ),
            Refusal::LocalBehindWindow { local, checkpoint, window } => write!(
                f,
                "local head {local} is more than {window} behind checkpoint {checkpoint}: a fresh out-of-band anchor is required"
            ),
            Refusal::ConflictsWithLocal { height } => {
                write!(f, "checkpoint contradicts the local state at height {height}")
            }
        }
    }
}
impl std::error::Error for Refusal {}

/// How an accepted checkpoint relates to the node's head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The node's head is exactly the checkpoint and its commitment matches.
    Matches,
    /// The checkpoint is ahead of the node's head (by this many heights).
    Ahead(u64),
    /// The checkpoint is behind the node's head, within the window.
    Behind(u64),
}

/// A checkpoint that passed the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    pub height: u64,
    pub relation: Relation,
}

/// Apply the weak-subjectivity rule to a signature-verified checkpoint. Fails
/// closed with a typed [`Refusal`]. See the module docs for what this does not
/// prove.
pub fn evaluate_checkpoint(
    verified: &VerifiedCheckpoint,
    policy: &WeakSubjectivity,
    anchor: &LocalAnchor,
) -> Result<Accepted, Refusal> {
    let c = verified.checkpoint();
    if c.network_id != anchor.network_id {
        return Err(Refusal::WrongNetwork);
    }
    if c.issued_at_ms > anchor.now_ms {
        let ahead = c.issued_at_ms - anchor.now_ms;
        if ahead > policy.max_future_skew_ms {
            return Err(Refusal::FutureDated {
                ahead_ms: ahead,
                max_ms: policy.max_future_skew_ms,
            });
        }
    } else {
        let age = anchor.now_ms - c.issued_at_ms;
        if age > policy.max_age_ms {
            return Err(Refusal::StaleByTime {
                age_ms: age,
                max_ms: policy.max_age_ms,
            });
        }
    }
    if let Some(accepted) = anchor.last_accepted_height {
        if c.height < accepted {
            return Err(Refusal::NotNewerThanAccepted {
                accepted,
                checkpoint: c.height,
            });
        }
    }
    let local = anchor.finalized_height;
    if c.height.saturating_add(policy.max_height_lag) < local {
        return Err(Refusal::StaleByHeight {
            checkpoint: c.height,
            local,
            window: policy.max_height_lag,
        });
    }
    if local.saturating_add(policy.max_height_lag) < c.height {
        return Err(Refusal::LocalBehindWindow {
            local,
            checkpoint: c.height,
            window: policy.max_height_lag,
        });
    }
    if c.height == local {
        if c.state_commitment != anchor.state_commitment {
            return Err(Refusal::ConflictsWithLocal { height: local });
        }
        return Ok(Accepted {
            height: c.height,
            relation: Relation::Matches,
        });
    }
    Ok(Accepted {
        height: c.height,
        relation: if c.height > local {
            Relation::Ahead(c.height - local)
        } else {
            Relation::Behind(local - c.height)
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vote::{sign_vote, VoteKind};
    use did_mini::Kel;
    use std::collections::HashMap;

    struct Dir(HashMap<String, Kel>);
    impl ValidatorOracle for Dir {
        fn kel(&self, did: &Did) -> Option<&Kel> {
            self.0.get(did.as_str())
        }
    }

    struct Net {
        roots: Vec<Controller>,
        devices: Vec<Controller>,
        set: ValidatorSet,
        dir: Dir,
    }

    fn net(n: u8, base: u8) -> Net {
        let mut roots = Vec::new();
        let mut devices = Vec::new();
        let mut map = HashMap::new();
        for i in 0..n {
            let s = base + i * 10;
            let mut root = Controller::incept_single_from_seeds(&[s; 32], &[s + 1; 32]).unwrap();
            let device = Controller::incept_device_single_from_seeds(
                &root.did(),
                &[s + 2; 32],
                &[s + 3; 32],
            )
            .unwrap();
            root.delegate_device(&device.did(), Capabilities::primary())
                .unwrap();
            map.insert(root.did().as_str().to_string(), root.kel().clone());
            map.insert(device.did().as_str().to_string(), device.kel().clone());
            roots.push(root);
            devices.push(device);
        }
        let set = ValidatorSet::new(roots.iter().map(|r| r.did()).collect()).unwrap();
        Net {
            roots,
            devices,
            set,
            dir: Dir(map),
        }
    }

    fn cp(set: &ValidatorSet, height: u64, issued: u64) -> Checkpoint {
        Checkpoint {
            network_id: [7; 32],
            height,
            state_commitment: [9; 32],
            validator_set_commitment: validator_set_commitment(set),
            issued_at_ms: issued,
        }
    }

    fn sign_with(n: &Net, c: &Checkpoint, who: &[usize]) -> SignedCheckpoint {
        SignedCheckpoint {
            checkpoint: c.clone(),
            signatures: who
                .iter()
                .map(|&i| sign_checkpoint(c, &n.roots[i].did(), &n.devices[i]))
                .collect(),
        }
    }

    #[test]
    fn a_quorum_verifies_and_round_trips_on_the_wire() {
        let n = net(4, 10);
        let c = cp(&n.set, 5, 1000);
        let s = sign_with(&n, &c, &[0, 1, 2]);
        let v = verify_checkpoint(&s, &n.set, &n.dir).unwrap();
        assert_eq!(v.signers(), 3);
        let again = SignedCheckpoint::from_wire_bytes(&s.to_wire_bytes()).unwrap();
        assert_eq!(again, s);
        assert!(verify_checkpoint(&again, &n.set, &n.dir).is_ok());
    }

    #[test]
    fn sub_threshold_signatures_are_refused() {
        let n = net(4, 10); // threshold 3
        let c = cp(&n.set, 5, 1000);
        let s = sign_with(&n, &c, &[0, 1]);
        assert_eq!(
            verify_checkpoint(&s, &n.set, &n.dir),
            Err(CheckpointError::QuorumNotMet { needed: 3, got: 2 })
        );
        // The same validator signing twice still counts once.
        let mut dup = sign_with(&n, &c, &[0, 1]);
        dup.signatures.push(dup.signatures[0].clone());
        assert!(verify_checkpoint(&dup, &n.set, &n.dir).is_err());
    }

    #[test]
    fn a_forged_or_altered_signature_does_not_count() {
        let n = net(4, 10);
        let c = cp(&n.set, 5, 1000);
        // Signatures over a different height, relabelled onto this one.
        let other = cp(&n.set, 6, 1000);
        let mut s = sign_with(&n, &other, &[0, 1, 2]);
        s.checkpoint = c.clone();
        assert!(verify_checkpoint(&s, &n.set, &n.dir).is_err());
        // A different key family signing the right transcript is not pinned.
        let rogue = net(4, 100);
        let mut forged = sign_with(&rogue, &c, &[0, 1, 2, 3]);
        forged.checkpoint = c.clone();
        assert!(verify_checkpoint(&forged, &n.set, &n.dir).is_err());
        // Altering any field after signing breaks the signatures.
        let mut s = sign_with(&n, &c, &[0, 1, 2]);
        s.checkpoint.state_commitment[0] ^= 1;
        assert!(verify_checkpoint(&s, &n.set, &n.dir).is_err());
    }

    #[test]
    fn a_vote_signature_cannot_stand_in_for_a_checkpoint_signature() {
        let n = net(4, 10);
        let c = cp(&n.set, 5, 1000);
        // A precommit by each validator over the checkpoint's hash-sized
        // field must not verify as a checkpoint signature.
        let mut s = sign_with(&n, &c, &[]);
        for i in 0..3 {
            let v = sign_vote(
                VoteKind::Precommit,
                5,
                0,
                c.state_commitment,
                &n.roots[i].did(),
                &n.devices[i],
            );
            s.signatures.push(CheckpointSignature {
                validator_root: n.roots[i].did(),
                validator_device: n.devices[i].did(),
                signature: v.signature().to_vec(),
            });
        }
        assert!(verify_checkpoint(&s, &n.set, &n.dir).is_err());
    }

    #[test]
    fn a_set_commitment_mismatch_is_refused_before_signatures_are_counted() {
        let n = net(4, 10);
        let other = net(4, 100);
        let c = cp(&other.set, 5, 1000); // names the other set
        let s = sign_with(&n, &c, &[0, 1, 2, 3]);
        assert_eq!(
            verify_checkpoint(&s, &n.set, &n.dir),
            Err(CheckpointError::SetCommitmentMismatch)
        );
    }

    #[test]
    fn malformed_wire_bytes_are_refused() {
        let n = net(4, 10);
        let s = sign_with(&n, &cp(&n.set, 5, 1000), &[0, 1, 2]);
        let wire = s.to_wire_bytes();
        for cut in [0, 5, wire.len() / 2, wire.len() - 1] {
            assert!(SignedCheckpoint::from_wire_bytes(&wire[..cut]).is_err());
        }
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(SignedCheckpoint::from_wire_bytes(&trailing).is_err());
    }

    fn verified(n: &Net, height: u64, issued: u64) -> VerifiedCheckpoint {
        let c = cp(&n.set, height, issued);
        verify_checkpoint(&sign_with(n, &c, &[0, 1, 2]), &n.set, &n.dir).unwrap()
    }

    fn anchor(local: u64, now: u64) -> LocalAnchor {
        LocalAnchor {
            network_id: [7; 32],
            finalized_height: local,
            state_commitment: [9; 32],
            last_accepted_height: None,
            now_ms: now,
        }
    }

    const POLICY: WeakSubjectivity = WeakSubjectivity {
        max_height_lag: 100,
        max_age_ms: 10_000,
        max_future_skew_ms: 500,
    };

    #[test]
    fn the_window_accepts_a_fresh_checkpoint_and_refuses_each_violation() {
        let n = net(4, 10);
        let now = 100_000;
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 50, now - 1000), &POLICY, &anchor(40, now)),
            Ok(Accepted {
                height: 50,
                relation: Relation::Ahead(10)
            })
        );
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 40, now), &POLICY, &anchor(40, now))
                .unwrap()
                .relation,
            Relation::Matches
        );
        // wrong network
        let mut a = anchor(40, now);
        a.network_id = [1; 32];
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 40, now), &POLICY, &a),
            Err(Refusal::WrongNetwork)
        );
        // stale by time
        assert!(matches!(
            evaluate_checkpoint(&verified(&n, 40, now - 20_000), &POLICY, &anchor(40, now)),
            Err(Refusal::StaleByTime { .. })
        ));
        // future dated
        assert!(matches!(
            evaluate_checkpoint(&verified(&n, 40, now + 5_000), &POLICY, &anchor(40, now)),
            Err(Refusal::FutureDated { .. })
        ));
        // stale by height (old valid checkpoint replayed against an advanced node)
        assert!(matches!(
            evaluate_checkpoint(&verified(&n, 10, now), &POLICY, &anchor(500, now)),
            Err(Refusal::StaleByHeight { .. })
        ));
        // the node itself is too far behind the checkpoint
        assert!(matches!(
            evaluate_checkpoint(&verified(&n, 900, now), &POLICY, &anchor(10, now)),
            Err(Refusal::LocalBehindWindow { .. })
        ));
        // replay below an accepted checkpoint, within the height window
        let mut a = anchor(60, now);
        a.last_accepted_height = Some(55);
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 50, now), &POLICY, &a),
            Err(Refusal::NotNewerThanAccepted {
                accepted: 55,
                checkpoint: 50
            })
        );
        // same height, different commitment
        let mut a = anchor(40, now);
        a.state_commitment = [1; 32];
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 40, now), &POLICY, &a),
            Err(Refusal::ConflictsWithLocal { height: 40 })
        );
    }

    #[test]
    fn a_checkpoint_behind_the_head_but_within_the_window_is_accepted_as_behind() {
        let n = net(4, 10);
        let now = 100_000;
        assert_eq!(
            evaluate_checkpoint(&verified(&n, 30, now), &POLICY, &anchor(60, now)),
            Ok(Accepted {
                height: 30,
                relation: Relation::Behind(30)
            })
        );
    }
}
