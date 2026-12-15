//! # mini-chain-node
//!
//! The first runnable consensus-side binary in the tree (BETA integration audit
//! backlog item 13, D-0600): a chain **follower**.
//!
//! A follower connects to a peer over the existing encrypted real-TCP
//! state-sync transport ([`mini_consensus::net::fetch_state_sync_over_tcp`]), asks for
//! finalized blocks (or a QC-bound snapshot plus suffix) after its own head, and
//! applies them through [`mini_consensus::ConsensusNode`], which re-verifies
//! every `>2/3` quorum certificate with [`mini_chain::verify_finality`] against
//! a validator set and KEL directory **pinned locally by the operator**, and
//! re-executes every block body through [`mini_execution::LedgerChain`] so the
//! resulting state commitment is recomputed rather than believed. The peer
//! supplies bytes, never trust.
//!
//! The verified head is persisted durably in two places: the
//! [`mini_consensus::ConsensusArchive`] (journaled, locked, fsynced atomic
//! writes of blocks and snapshots) and a small head record written with
//! [`mini_durable::atomic_replace`] that is used to detect a local rollback of
//! the archive at the next start.
//!
//! ## What this is NOT (read before relying on it)
//!
//! - **Not a validator.** It holds no validator key, signs no vote and proposes
//!   nothing. It has an ephemeral, random, non-validator identity only because
//!   [`mini_consensus::NodeConfig`] requires one; that identity never signs.
//! - **Not networked-consensus-complete.** The static validator set and the
//!   KELs behind it are an operator-supplied trust root that is read once at
//!   start: there is no validator-set epoch change, no KEL freshness or
//!   revocation tracking (invariant M3's stale-KEL gap is unchanged) and no
//!   weak-subjectivity or long-range defence. Whoever writes the trust
//!   directory chooses which quorum the follower believes.
//! - **One peer at a time, no retry across peers.** A single peer that is
//!   honest but behind, or malicious, can stall a follower; it cannot make it
//!   accept a state no pinned quorum certified. No peer scoring or discovery.
//! - **A local rollback is only partly detected.** The head record catches an
//!   archive that was truncated or replaced by an older copy *alone*. An
//!   attacker who can rewrite both files, or the trust directory, can roll the
//!   follower back; nothing external anchors the head.
//! - **Not audited.** No external review. Real-value release stays NO-GO
//!   (D-0037/D-0047).
//! - Counts identity roots, not humans: a validator is a `did:mini` identity
//!   root, never "one human, one vote".

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use did_mini::{Capabilities, Controller, Did, Kel};
use mini_chain::{
    evaluate_checkpoint, verify_checkpoint, LocalAnchor, Relation, SignedCheckpoint,
    ValidatorOracle, ValidatorSet, WeakSubjectivity,
};
use mini_consensus::net::fetch_state_sync_over_tcp;
use mini_consensus::{
    ConsensusArchive, ConsensusArchiveConfig, ConsensusError, ConsensusNode, StateSyncPayload,
};
use mini_execution::{ClaimVerifier, LedgerChain, SettlementBlockBody};
use mini_settlement::FinalityView;

pub mod process_verifier;
pub use process_verifier::{locate_binary, ProcessClaimVerifier};

/// File listing validator identity roots, one `did:mini:...` per line.
pub const VALIDATORS_FILE: &str = "validators.txt";
/// Directory of `*.kel` files holding every validator root and device KEL.
pub const KELS_DIR: &str = "kels";
/// Optional file with the shielded genesis (`public_key commitment amount` per
/// line, hex). Absent means an empty genesis.
pub const GENESIS_FILE: &str = "genesis.txt";
const MAX_GENESIS_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KEL_FILES: usize = 512;
const MAX_KEL_FILE_BYTES: u64 = 1024 * 1024;
const MAX_VALIDATORS_FILE_BYTES: u64 = 64 * 1024;
const HEAD_FILE: &str = "head.record";
const ARCHIVE_DIR: &str = "archive";
const HEAD_DOMAIN: &str = "mini-chain-node-head/v1";
/// Optional file of operator-pinned signed checkpoints (D-0779), one
/// hex-encoded `SignedCheckpoint` per line, `#` comments allowed. Absent means
/// the follower behaves exactly as before.
pub const CHECKPOINTS_FILE: &str = "checkpoints.txt";
const MAX_CHECKPOINTS_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CHECKPOINTS: usize = 64;
const CHECKPOINT_RECORD_FILE: &str = "checkpoint.record";
const CHECKPOINT_RECORD_DOMAIN: &str = "mini-chain-node-checkpoint/v1";
const CATCHUP_FILE: &str = "catchup.record";
const CATCHUP_DOMAIN: &str = "mini-chain-node-catchup/v1";
/// Upper bound on state-sync round trips in one `sync_from` call.
const MAX_SYNC_ROUNDS: usize = 4096;

/// Why a follower operation failed.
#[derive(Debug)]
pub enum NodeError {
    /// Bad command-line usage.
    Usage(String),
    /// The pinned trust directory was missing, malformed or inconsistent.
    Trust(String),
    /// Local storage failed.
    Storage(String),
    /// The archive recovered to a lower height than a previously recorded head.
    LocalRollback {
        /// Height durably recorded as verified earlier.
        recorded: u64,
        /// Height the archive recovered to now.
        found: u64,
    },
    /// The archive recovered to the recorded height but with a different state
    /// commitment: it was replaced by a conflicting (even if validly certified)
    /// history. Fail closed.
    LocalConflict {
        /// The height at which the commitments differ.
        height: u64,
    },
    /// The peer could not be reached or the transport failed. The follower's
    /// head is unchanged.
    Transport(String),
    /// A pinned checkpoint did not verify or was refused by the
    /// weak-subjectivity window (D-0779). Fail closed: remove or replace the
    /// `checkpoints.txt` entry only after confirming it out of band.
    Checkpoint(String),
    /// The peer's data was reachable but did not verify (forged or wrong
    /// certificate, fork, bad state commitment, wrong network, unavailable
    /// range). The follower's head is unchanged.
    Rejected(String),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Usage(m) => write!(f, "usage: {m}"),
            NodeError::Trust(m) => write!(f, "trust configuration: {m}"),
            NodeError::Storage(m) => write!(f, "storage: {m}"),
            NodeError::LocalRollback { recorded, found } => write!(
                f,
                "local-rollback: head record says height {recorded} was verified but the archive recovered only height {found}; refusing to start (remove {HEAD_FILE} only if you intentionally restored an older archive)"
            ),
            NodeError::LocalConflict { height } => write!(
                f,
                "local-conflict: the archive recovered to height {height} with a different state commitment than the one recorded as verified; refusing to start (remove {HEAD_FILE} only if you intentionally replaced the archive)"
            ),
            NodeError::Checkpoint(m) => write!(f, "checkpoint-refused: {m}"),
            NodeError::Transport(m) => write!(f, "transport: {m}"),
            NodeError::Rejected(m) => write!(f, "rejected-peer-data: {m}"),
        }
    }
}

impl std::error::Error for NodeError {}

fn classify(err: ConsensusError) -> NodeError {
    match err {
        ConsensusError::Transport(e) => NodeError::Transport(e.to_string()),
        ConsensusError::Storage(m) => NodeError::Storage(m),
        other => NodeError::Rejected(other.to_string()),
    }
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

/// Decode lower- or upper-case hex.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(nib(p[0])? << 4 | nib(p[1])?))
        .collect()
}

/// A map of verified KELs, keyed by SCID: the operator-pinned validator oracle.
#[derive(Debug, Default, Clone)]
pub struct KelDirectory(BTreeMap<String, Kel>);

impl KelDirectory {
    /// Add a KEL (callers verify it first).
    pub fn insert(&mut self, kel: Kel) {
        self.0.insert(kel.scid().to_string(), kel);
    }
}

impl ValidatorOracle for KelDirectory {
    fn kel(&self, did: &Did) -> Option<&Kel> {
        self.0.get(did.scid())
    }
}

/// The operator-pinned trust root: which identity roots form the validator set
/// and the KELs needed to verify their devices' signatures.
#[derive(Debug, Clone)]
pub struct Trust {
    /// The static validator set.
    pub validators: ValidatorSet,
    /// Verified KELs for validator roots and delegated devices.
    pub oracle: KelDirectory,
    /// The shielded genesis the operator pinned (empty if none). Each entry is
    /// independently verified through the claim verifier before the follower
    /// starts, so a trust directory cannot invent funded outputs.
    pub genesis: Vec<mini_execution::ShieldedGenesisAllocation>,
    /// The standing mint allowances the operator pinned alongside the genesis
    /// (D-0772). With none, no mint is ever accepted: a proposer cannot place
    /// unallocated issuance anywhere.
    pub mint_allowances: Vec<mini_execution::MintAllocation>,
    /// Operator-pinned signed checkpoints (D-0779); empty when the optional
    /// `checkpoints.txt` is absent. Parsed only: verified in
    /// [`Follower::open_with`] against the pinned set.
    pub checkpoints: Vec<SignedCheckpoint>,
}

impl Trust {
    /// Load and verify a trust directory (`validators.txt` + `kels/*.kel`).
    pub fn load(dir: &Path) -> Result<Self, NodeError> {
        let list_path = dir.join(VALIDATORS_FILE);
        let text = read_bounded(&list_path, MAX_VALIDATORS_FILE_BYTES)?;
        let text = String::from_utf8(text)
            .map_err(|_| NodeError::Trust(format!("{VALIDATORS_FILE} is not UTF-8")))?;
        let mut roots = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            roots.push(
                Did::parse(line)
                    .map_err(|_| NodeError::Trust(format!("bad validator DID {line:?}")))?,
            );
        }
        let validators = ValidatorSet::new(roots.clone())
            .map_err(|e| NodeError::Trust(format!("validator set: {e}")))?;

        let kel_dir = dir.join(KELS_DIR);
        let mut files: Vec<PathBuf> = fs::read_dir(&kel_dir)
            .map_err(|e| NodeError::Trust(format!("{}: {e}", kel_dir.display())))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "kel"))
            .collect();
        files.sort();
        if files.len() > MAX_KEL_FILES {
            return Err(NodeError::Trust(format!(
                "more than {MAX_KEL_FILES} KEL files"
            )));
        }
        let mut oracle = KelDirectory::default();
        for path in files {
            let bytes = read_bounded(&path, MAX_KEL_FILE_BYTES)?;
            let kel = Kel::from_bytes(&bytes)
                .map_err(|e| NodeError::Trust(format!("{}: {e}", path.display())))?;
            kel.verify().map_err(|e| {
                NodeError::Trust(format!("{}: KEL does not verify: {e}", path.display()))
            })?;
            oracle.insert(kel);
        }
        for root in &roots {
            if oracle.kel(root).is_none() {
                return Err(NodeError::Trust(format!(
                    "no KEL supplied for validator {root}"
                )));
            }
        }
        let (genesis, mint_allowances) =
            match read_bounded(&dir.join(GENESIS_FILE), MAX_GENESIS_FILE_BYTES) {
                Ok(bytes) => {
                    let text = String::from_utf8(bytes)
                        .map_err(|_| NodeError::Trust(format!("{GENESIS_FILE} is not UTF-8")))?;
                    let malformed = || NodeError::Trust(format!("{GENESIS_FILE} is malformed"));
                    (
                        mini_execution::process_wire::decode_genesis_text(&text)
                            .ok_or_else(malformed)?,
                        mini_execution::process_wire::decode_mint_allowances_text(&text)
                            .ok_or_else(malformed)?,
                    )
                }
                Err(_) if !dir.join(GENESIS_FILE).exists() => (Vec::new(), Vec::new()),
                Err(e) => return Err(e),
            };
        let checkpoints = load_checkpoints(dir)?;
        Ok(Trust {
            validators,
            oracle,
            genesis,
            mint_allowances,
            checkpoints,
        })
    }

    /// Write a trust directory (used by the dev-only devnet fixture).
    pub fn write(dir: &Path, roots: &[Did], kels: &[Kel]) -> Result<(), NodeError> {
        let io = |e: std::io::Error| NodeError::Storage(e.to_string());
        fs::create_dir_all(dir.join(KELS_DIR)).map_err(io)?;
        let list: String = roots.iter().map(|d| format!("{d}\n")).collect();
        fs::write(dir.join(VALIDATORS_FILE), list).map_err(io)?;
        for kel in kels {
            fs::write(
                dir.join(KELS_DIR).join(format!("{}.kel", kel.scid())),
                kel.to_bytes(),
            )
            .map_err(io)?;
        }
        Ok(())
    }
}

fn load_checkpoints(dir: &Path) -> Result<Vec<SignedCheckpoint>, NodeError> {
    let path = dir.join(CHECKPOINTS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = String::from_utf8(read_bounded(&path, MAX_CHECKPOINTS_FILE_BYTES)?)
        .map_err(|_| NodeError::Trust(format!("{CHECKPOINTS_FILE} is not UTF-8")))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_CHECKPOINTS {
            return Err(NodeError::Trust(format!(
                "more than {MAX_CHECKPOINTS} checkpoints"
            )));
        }
        let bytes = unhex(line)
            .ok_or_else(|| NodeError::Trust(format!("{CHECKPOINTS_FILE}: line is not hex")))?;
        out.push(
            SignedCheckpoint::from_wire_bytes(&bytes)
                .map_err(|e| NodeError::Trust(format!("{CHECKPOINTS_FILE}: {e}")))?,
        );
    }
    Ok(out)
}

/// Whether a pinned checkpoint was applied, and how it relates to the head
/// (D-0779). Read it with the caveats of `mini_chain::checkpoint`: it bounds
/// long-range attacks only as far as the window and the operator's pinned
/// validator set hold, it installs no state and it does not move the head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointStatus {
    /// No `checkpoints.txt`: behaves as before.
    None,
    /// The newest pinned checkpoint verified against the pinned set at the QC
    /// threshold and passed the weak-subjectivity window.
    Accepted {
        /// Its height.
        height: u64,
        /// `matches`, `ahead:N` or `behind:N` relative to the verified head.
        relation: String,
        /// Distinct validator roots that signed it.
        signers: usize,
    },
}

impl CheckpointStatus {
    fn render(&self) -> String {
        match self {
            CheckpointStatus::None => {
                "checkpoint=none\ncheckpoint_height=0\ncheckpoint_relation=\ncheckpoint_signers=0\n".into()
            }
            CheckpointStatus::Accepted {
                height,
                relation,
                signers,
            } => format!(
                "checkpoint=accepted\ncheckpoint_height={height}\ncheckpoint_relation={relation}\ncheckpoint_signers={signers}\n"
            ),
        }
    }
}

/// The weak-subjectivity configuration of a follower, and the clock it uses.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckpointPolicy {
    /// The window (placeholder defaults; see `mini_chain::WeakSubjectivity`).
    pub window: WeakSubjectivity,
    /// The local clock in ms since the Unix epoch; `None` reads the system
    /// clock when the follower opens.
    pub now_ms: Option<u64>,
}

/// The durably recorded accepted-checkpoint height. A missing file is `None`;
/// an existing record that cannot be read or decoded is an error, so a
/// truncated or corrupted record can never silently reset replay protection.
fn read_checkpoint_record(state_dir: &Path) -> Result<Option<u64>, NodeError> {
    let path = state_dir.join(CHECKPOINT_RECORD_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(NodeError::Checkpoint(format!(
                "{} exists but cannot be read: {e}",
                path.display()
            )))
        }
    };
    let bad = || {
        NodeError::Checkpoint(format!(
            "{} is malformed; refusing to start without its replay protection",
            path.display()
        ))
    };
    let mut lines = text.lines();
    if lines.next() != Some(CHECKPOINT_RECORD_DOMAIN) {
        return Err(bad());
    }
    let height = lines
        .next()
        .and_then(|l| l.strip_prefix("height="))
        .and_then(|h| h.parse().ok())
        .ok_or_else(bad)?;
    Ok(Some(height))
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, NodeError> {
    let meta =
        fs::metadata(path).map_err(|e| NodeError::Trust(format!("{}: {e}", path.display())))?;
    if !meta.is_file() || meta.len() > max {
        return Err(NodeError::Trust(format!(
            "{} is not a regular file of at most {max} bytes",
            path.display()
        )));
    }
    fs::read(path).map_err(|e| NodeError::Trust(format!("{}: {e}", path.display())))
}

/// The durably recorded verified head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadRecord {
    /// Finalized height verified locally.
    pub height: u64,
    /// State commitment at that height.
    pub commitment: [u8; 32],
}

impl HeadRecord {
    fn encode(&self) -> String {
        format!(
            "{HEAD_DOMAIN}\nheight={}\ncommitment={}\n",
            self.height,
            hex(&self.commitment)
        )
    }

    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != HEAD_DOMAIN {
            return None;
        }
        let height = lines.next()?.strip_prefix("height=")?.parse().ok()?;
        let commitment = unhex(lines.next()?.strip_prefix("commitment=")?)?
            .try_into()
            .ok()?;
        if lines.next().is_some() {
            return None;
        }
        Some(HeadRecord { height, commitment })
    }

    /// Read the record in `state_dir`, if any. A present but malformed record
    /// is an error (fail closed), not "absent".
    pub fn read(state_dir: &Path) -> Result<Option<Self>, NodeError> {
        let path = state_dir.join(HEAD_FILE);
        match fs::read_to_string(&path) {
            Ok(text) if text.len() <= 1024 => Self::decode(&text)
                .map(Some)
                .ok_or_else(|| NodeError::Storage(format!("{} is malformed", path.display()))),
            Ok(_) => Err(NodeError::Storage(format!(
                "{} is too large",
                path.display()
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(NodeError::Storage(format!("{}: {e}", path.display()))),
        }
    }

    fn write(&self, state_dir: &Path) -> Result<(), NodeError> {
        if let Some(existing) = Self::read(state_dir)? {
            if existing.height > self.height {
                return Err(NodeError::LocalRollback {
                    recorded: existing.height,
                    found: self.height,
                });
            }
        }
        mini_durable::atomic_replace(&state_dir.join(HEAD_FILE), self.encode().as_bytes())
            .map_err(|e| NodeError::Storage(e.to_string()))
    }
}

/// The outcome of this follower's most recent catch-up attempt (D-0778).
///
/// **What it does and does not say.** `Confirmed` means the last
/// [`Follower::sync_from`] finished against one peer, every block it applied
/// verified against the pinned validator set, and the peer had nothing newer
/// than the verified head. It does **not** mean the head is the network's
/// head: one peer can be stale or partitioned, and it proves nothing about
/// liveness or the absence of a fork elsewhere. `Degraded` means the last
/// attempt failed (peer unreachable, data that did not verify, or the round
/// limit reached) and the head may be stale; the verified head itself is
/// unchanged by a failure. `Never` means no sync has been attempted from this
/// state directory. The record is as of the last sync, not a live probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatchUp {
    /// No sync recorded.
    Never,
    /// The last sync completed with nothing newer on offer.
    Confirmed {
        /// Verified height when it completed.
        height: u64,
    },
    /// The last sync failed or stopped early.
    Degraded {
        /// Verified height at that time.
        height: u64,
        /// Short, sanitized reason.
        reason: String,
    },
}

impl CatchUp {
    fn sanitize(reason: &str) -> String {
        reason
            .chars()
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    '?'
                }
            })
            .take(160)
            .collect()
    }

    fn encode(&self) -> Option<String> {
        match self {
            CatchUp::Never => None,
            CatchUp::Confirmed { height } => Some(format!(
                "{CATCHUP_DOMAIN}\nstate=confirmed\nheight={height}\nreason=\n"
            )),
            CatchUp::Degraded { height, reason } => Some(format!(
                "{CATCHUP_DOMAIN}\nstate=degraded\nheight={height}\nreason={}\n",
                Self::sanitize(reason)
            )),
        }
    }

    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != CATCHUP_DOMAIN {
            return None;
        }
        let state = lines.next()?.strip_prefix("state=")?;
        let height = lines.next()?.strip_prefix("height=")?.parse().ok()?;
        let reason = lines.next()?.strip_prefix("reason=")?.to_string();
        match state {
            "confirmed" => Some(CatchUp::Confirmed { height }),
            "degraded" => Some(CatchUp::Degraded { height, reason }),
            _ => None,
        }
    }

    /// Read the record in `state_dir`. A missing record is `Never`; an
    /// unreadable one is reported as `Degraded`, never as `Confirmed`.
    pub fn read(state_dir: &Path) -> Self {
        let unreadable = |why: &str| CatchUp::Degraded {
            height: 0,
            reason: why.into(),
        };
        match fs::read_to_string(state_dir.join(CATCHUP_FILE)) {
            Ok(text) if text.len() <= 1024 => {
                Self::decode(&text).unwrap_or_else(|| unreadable("catch-up record unreadable"))
            }
            Ok(_) => unreadable("catch-up record too large"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CatchUp::Never,
            Err(_) => unreadable("catch-up record unreadable"),
        }
    }

    /// `key=value` lines for [`Status::render`].
    fn render(&self) -> String {
        match self {
            CatchUp::Never => {
                "catch_up=never\ncatch_up_height=0\ncatch_up_reason=no sync recorded\n".into()
            }
            CatchUp::Confirmed { height } => {
                format!("catch_up=confirmed\ncatch_up_height={height}\ncatch_up_reason=\n")
            }
            CatchUp::Degraded { height, reason } => format!(
                "catch_up=degraded\ncatch_up_height={height}\ncatch_up_reason={}\n",
                Self::sanitize(reason)
            ),
        }
    }
}

/// A snapshot of the follower's verified head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Verified finalized height.
    pub height: u64,
    /// Locally recomputed state commitment at `height`.
    pub commitment: [u8; 32],
    /// Network id the follower is bound to.
    pub network_id: [u8; 32],
    /// Number of pinned validator identity roots.
    pub validators: usize,
    /// Finalized shielded spends (key images) recorded.
    pub nullifiers: usize,
    /// Outputs in canonical shielded membership.
    pub shielded_outputs: usize,
    /// Public total of the shielded pool, micro-MINI (a sum of public numbers:
    /// genesis, mints and fees; never an individual balance).
    pub shielded_pool_micro: u128,
    /// Finalized issuance not yet placed in the pool, micro-MINI.
    pub unallocated_micro: u128,
    /// The outcome of the most recent catch-up attempt (see [`CatchUp`]).
    pub catch_up: CatchUp,
    /// The pinned-checkpoint outcome (see [`CheckpointStatus`]).
    pub checkpoint: CheckpointStatus,
}

impl Status {
    /// `key=value` lines, stable and easy to script against.
    pub fn render(&self) -> String {
        format!(
            "head_height={}\nstate_commitment={}\nnetwork_id={}\npinned_validators={}\nnullifiers={}\nshielded_outputs={}\nshielded_pool_micro={}\nunallocated_micro={}\nrole=follower\nvalidator=false\n{}{}",
            self.height,
            hex(&self.commitment),
            hex(&self.network_id),
            self.validators,
            self.nullifiers,
            self.shielded_outputs,
            self.shielded_pool_micro,
            self.unallocated_micro,
            self.catch_up.render(),
            self.checkpoint.render()
        )
    }
}

/// Result of one [`Follower::sync_from`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Verified height before the call.
    pub before: u64,
    /// Verified height after the call.
    pub after: u64,
    /// State-sync round trips performed.
    pub rounds: usize,
}

/// A chain follower bound to one state directory and one pinned trust root.
pub struct Follower {
    node: ConsensusNode<KelDirectory>,
    state_dir: PathBuf,
    validators: usize,
    catch_up: CatchUp,
    checkpoint: CheckpointStatus,
    /// The verified checkpoint still ahead of the head: `(height, state
    /// commitment)`. Sync may not skip past it, and must land on it exactly.
    anchor: Option<(u64, [u8; 32])>,
    /// Set once a sync contradicted the pinned checkpoint. The response was
    /// already installed by the consensus node, so this follower can no longer
    /// be trusted: every later sync fails and a reopen refuses (it re-checks
    /// the pinned checkpoint against the archive).
    quarantined: Option<String>,
}

impl fmt::Debug for Follower {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Follower")
            .field("state_dir", &self.state_dir)
            .field("finalized_height", &self.node.finalized_height())
            .finish_non_exhaustive()
    }
}

impl Follower {
    /// Open (creating if needed) `state_dir`, recover the persisted verified
    /// head by re-verifying it against `trust`, and refuse to start if the
    /// archive is behind the durably recorded head.
    ///
    /// `verifier` independently checks every shielded spend, mint and genesis
    /// allocation; a body carrying any of them is refused without one (a QC
    /// proves ordering, not validity). It is required whenever the trust
    /// directory pins a shielded genesis.
    pub fn open(
        state_dir: &Path,
        trust: Trust,
        verifier: Option<Arc<dyn ClaimVerifier>>,
    ) -> Result<Self, NodeError> {
        Self::open_with(state_dir, trust, verifier, CheckpointPolicy::default())
    }

    /// [`Self::open`] with an explicit weak-subjectivity policy for pinned
    /// checkpoints. With no `checkpoints.txt` the policy is not consulted.
    pub fn open_with(
        state_dir: &Path,
        trust: Trust,
        verifier: Option<Arc<dyn ClaimVerifier>>,
        policy: CheckpointPolicy,
    ) -> Result<Self, NodeError> {
        let pinned = (!trust.checkpoints.is_empty()).then(|| {
            (
                trust.checkpoints.clone(),
                trust.validators.clone(),
                trust.oracle.clone(),
            )
        });
        fs::create_dir_all(state_dir).map_err(|e| NodeError::Storage(e.to_string()))?;
        let archive = ConsensusArchive::open(
            state_dir.join(ARCHIVE_DIR),
            ConsensusArchiveConfig::default(),
        )
        .map_err(classify)?;
        let validators = trust.validators.len();

        // Non-validator throwaway identity: NodeConfig requires one, this node
        // never signs a vote or proposal because it never calls `start`.
        let seeds = || mini_crypto::random_32().map_err(|e| NodeError::Storage(e.to_string()));
        let mut root = Controller::incept_single_from_seeds(&seeds()?, &seeds()?)
            .map_err(|e| NodeError::Storage(e.to_string()))?;
        let device = Controller::incept_device_single_from_seeds(&root.did(), &seeds()?, &seeds()?)
            .map_err(|e| NodeError::Storage(e.to_string()))?;
        root.delegate_device(&device.did(), Capabilities::primary())
            .map_err(|e| NodeError::Storage(e.to_string()))?;

        let genesis = if trust.genesis.is_empty() && trust.mint_allowances.is_empty() {
            LedgerChain::genesis()
        } else {
            let verifier = verifier.as_deref().ok_or_else(|| {
                NodeError::Trust(
                    "the trust directory pins a shielded genesis, which must be verified: supply a claim verifier"
                        .to_string(),
                )
            })?;
            LedgerChain::genesis_with_shielded_allocations_and_mint_allowances(
                mini_settlement::MININET_NETWORK_ID,
                trust.genesis,
                trust.mint_allowances,
                verifier,
            )
            .map_err(|e| NodeError::Trust(format!("shielded genesis: {e}")))?
        };
        let node = ConsensusNode::new_with_genesis(
            mini_consensus::NodeConfig {
                root: root.did(),
                device,
                validators: trust.validators,
                oracle: trust.oracle,
                body_source: Box::new(|_| SettlementBlockBody::default()),
            },
            genesis,
            verifier,
        )
        .and_then(|node| node.recover_archive(archive))
        .map_err(classify)?;

        if let Some(recorded) = HeadRecord::read(state_dir)? {
            if recorded.height > node.finalized_height() {
                return Err(NodeError::LocalRollback {
                    recorded: recorded.height,
                    found: node.finalized_height(),
                });
            }
            if recorded.height == node.finalized_height()
                && recorded.commitment != node.commitment()
            {
                return Err(NodeError::LocalConflict {
                    height: recorded.height,
                });
            }
        }
        let mut sync_anchor: Option<(u64, [u8; 32])> = None;
        let checkpoint = match pinned {
            None => CheckpointStatus::None,
            Some((checkpoints, set, oracle)) => {
                // Every pinned checkpoint must verify against the pinned set
                // at the QC threshold; the newest one is then held to the
                // weak-subjectivity window. Any failure refuses to start.
                let mut best: Option<mini_chain::VerifiedCheckpoint> = None;
                for (i, signed) in checkpoints.iter().enumerate() {
                    let verified = verify_checkpoint(signed, &set, &oracle)
                        .map_err(|e| NodeError::Checkpoint(format!("checkpoint {}: {e}", i + 1)))?;
                    match best.as_ref() {
                        None => best = Some(verified),
                        Some(b) => {
                            let (n, o) = (verified.checkpoint(), b.checkpoint());
                            if n.height > o.height {
                                best = Some(verified);
                            } else if n.height == o.height {
                                if n.state_commitment != o.state_commitment {
                                    return Err(NodeError::Checkpoint(format!(
                                        "pinned checkpoints disagree about the state at height {}",
                                        n.height
                                    )));
                                }
                                // A renewal of the same state: the newest
                                // issuance wins, whatever the file order.
                                if n.issued_at_ms > o.issued_at_ms {
                                    best = Some(verified);
                                }
                            }
                        }
                    }
                }
                let verified = best.expect("pinned checkpoints are non-empty");
                let now_ms = policy.now_ms.unwrap_or_else(|| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64)
                });
                let anchor = LocalAnchor {
                    network_id: node.state().network_id(),
                    finalized_height: node.finalized_height(),
                    state_commitment: node.commitment(),
                    last_accepted_height: read_checkpoint_record(state_dir)?,
                    now_ms,
                };
                let accepted = evaluate_checkpoint(&verified, &policy.window, &anchor)
                    .map_err(|r| NodeError::Checkpoint(r.to_string()))?;
                mini_durable::atomic_replace(
                    &state_dir.join(CHECKPOINT_RECORD_FILE),
                    format!("{CHECKPOINT_RECORD_DOMAIN}\nheight={}\n", accepted.height).as_bytes(),
                )
                .map_err(|e| NodeError::Storage(e.to_string()))?;
                let ahead_anchor = (accepted.height > node.finalized_height())
                    .then(|| (accepted.height, verified.checkpoint().state_commitment));
                sync_anchor = ahead_anchor;
                CheckpointStatus::Accepted {
                    height: accepted.height,
                    relation: match accepted.relation {
                        Relation::Matches => "matches".to_string(),
                        Relation::Ahead(n) => format!("ahead:{n}"),
                        Relation::Behind(n) => format!("behind:{n}"),
                    },
                    signers: verified.signers(),
                }
            }
        };
        let follower = Follower {
            node,
            state_dir: state_dir.to_path_buf(),
            validators,
            catch_up: CatchUp::read(state_dir),
            checkpoint,
            anchor: sync_anchor,
            quarantined: None,
        };
        follower.persist_head()?;
        Ok(follower)
    }

    fn persist_head(&self) -> Result<(), NodeError> {
        HeadRecord {
            height: self.node.finalized_height(),
            commitment: self.node.commitment(),
        }
        .write(&self.state_dir)
    }

    /// The verified head.
    pub fn status(&self) -> Status {
        let state = self.node.state();
        Status {
            height: self.node.finalized_height(),
            commitment: self.node.commitment(),
            network_id: state.network_id(),
            validators: self.validators,
            nullifiers: state.nullifier_count(),
            shielded_outputs: state.shielded_outputs().len(),
            shielded_pool_micro: state.shielded_pool().as_micro(),
            unallocated_micro: state.unallocated_circulating().as_micro(),
            catch_up: self.catch_up.clone(),
            checkpoint: self.checkpoint.clone(),
        }
    }

    /// Read the locally verified canonical ledger through
    /// [`mini_settlement::FinalityView`]: the digest of the claim that first
    /// took `key_image`, if any. A key image says nothing about who paid whom.
    pub fn claim_for_key_image(&self, key_image: &[u8]) -> Option<[u8; 32]> {
        self.node.state().finalized_claim(key_image)
    }

    /// Pull from `peer` until it offers nothing newer, verifying everything
    /// locally and persisting after each verified response. On any rejection
    /// the verified head is exactly what it was before the bad response.
    pub fn sync_from(&mut self, peer: SocketAddr) -> Result<SyncOutcome, NodeError> {
        let result = self.sync_from_inner(peer);
        let height = self.node.finalized_height();
        self.catch_up = match &result {
            Ok(outcome) if outcome.rounds >= MAX_SYNC_ROUNDS => CatchUp::Degraded {
                height,
                reason: "round limit reached; the peer may have more".into(),
            },
            Ok(_) => CatchUp::Confirmed { height },
            Err(e) => CatchUp::Degraded {
                height,
                reason: e.to_string(),
            },
        };
        if let Some(text) = self.catch_up.encode() {
            let written =
                mini_durable::atomic_replace(&self.state_dir.join(CATCHUP_FILE), text.as_bytes())
                    .map_err(|e| NodeError::Storage(e.to_string()));
            if result.is_ok() {
                written?;
            }
        }
        result
    }

    /// Whether a sync contradicted the pinned checkpoint, leaving this
    /// follower unusable until it is reopened (which refuses).
    pub fn is_quarantined(&self) -> bool {
        self.quarantined.is_some()
    }

    fn sync_from_inner(&mut self, peer: SocketAddr) -> Result<SyncOutcome, NodeError> {
        if let Some(why) = &self.quarantined {
            return Err(NodeError::Checkpoint(format!(
                "follower quarantined after a sync contradicted the pinned checkpoint: {why}"
            )));
        }
        let before = self.node.finalized_height();
        let mut rounds = 0;
        while rounds < MAX_SYNC_ROUNDS {
            let tip = self.node.finalized_height();
            let mut response = fetch_state_sync_over_tcp(self.node.state().network_id(), tip, peer)
                .map_err(classify)?;
            // A verified checkpoint still ahead of the head is an anchor the
            // sync must land on exactly: a snapshot could skip past it, and a
            // block run is cut at its height so the state there can be compared.
            if let Some((anchor_height, _)) = self.anchor {
                if tip < anchor_height {
                    match &mut response.payload {
                        StateSyncPayload::Snapshot { .. } => {
                            return Err(NodeError::Rejected(format!(
                                "snapshot-refused-before-checkpoint: a snapshot could skip the pinned checkpoint at height {anchor_height}; only block runs are accepted until it is reached"
                            )));
                        }
                        StateSyncPayload::Blocks(blocks) => {
                            blocks.truncate((anchor_height - tip) as usize);
                        }
                        _ => {}
                    }
                }
            }
            // Continuity policy. A snapshot replaces state wholesale and carries
            // no proof that it descends from this follower's verified head, so
            // for an established head (height > 0) it is refused outright: a
            // different history signed by the same pinned validators must not be
            // able to replace what was already verified. Only block runs are
            // accepted there; each block is checked against the local tip hash.
            // Cost: a follower further behind than its peer retains as blocks
            // cannot resume and needs a fresh state directory.
            if tip > 0 && matches!(response.payload, StateSyncPayload::Snapshot { .. }) {
                return Err(NodeError::Rejected(format!(
                    "snapshot-jump-refused: peer offered a snapshot instead of blocks after verified height {tip}; continuity with the verified head cannot be established"
                )));
            }
            self.node.apply_state_sync(response).map_err(classify)?;
            if let Some((anchor_height, anchor_commitment)) = self.anchor {
                if self.node.finalized_height() >= anchor_height {
                    if self.node.finalized_height() == anchor_height
                        && self.node.commitment() != anchor_commitment
                    {
                        // The head is not persisted: reopening re-checks the
                        // pinned checkpoint against the archive and refuses.
                        let why = format!(
                            "synced state at height {anchor_height} contradicts the pinned checkpoint"
                        );
                        self.quarantined = Some(why.clone());
                        return Err(NodeError::Checkpoint(why));
                    }
                    self.anchor = None;
                }
            }
            rounds += 1;
            self.persist_head()?;
            if self.node.finalized_height() == tip {
                break;
            }
        }
        Ok(SyncOutcome {
            before,
            after: self.node.finalized_height(),
            rounds,
        })
    }
}

/// Open only the archive under `state_dir` to serve it (no trust needed: a
/// receiver verifies everything itself).
pub fn open_archive(state_dir: &Path) -> Result<ConsensusArchive, NodeError> {
    ConsensusArchive::open(
        state_dir.join(ARCHIVE_DIR),
        ConsensusArchiveConfig::default(),
    )
    .map_err(classify)
}

/// Archive subdirectory name, for fixtures that must place an archive.
pub fn archive_path(state_dir: &Path) -> PathBuf {
    state_dir.join(ARCHIVE_DIR)
}
