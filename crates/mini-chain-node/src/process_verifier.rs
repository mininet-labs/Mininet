//! A [`ClaimVerifier`] that asks a **separate process** (D-0710).
//!
//! The chain follower must never accept a shielded spend or a mint because a
//! quorum certified it: a QC proves ordering, not validity of evidence the
//! node cannot see. Checking validity needs the value stack, which this crate
//! must not link (P1, Directive 16; `tests/dependency_wall.rs`). So every
//! question is put to `mini-claim-verify`, spawned afresh, the same pattern
//! `mini build run` and `mini v3` use.
//!
//! Everything here fails closed. A missing binary, a spawn error, a write
//! error, a timeout, an oversized or undecodable answer, or any exit code other
//! than 0 is a rejection, never an acceptance and never a retry that could
//! hang a block. Standard output is read through a hard size cap, and the
//! child is killed at the deadline.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mini_execution::process_wire::{decode_effects, ProcessRequest, MAX_PROCESS_MESSAGE_BYTES};
use mini_execution::{
    ClaimVerifier, NullifierRecord, ShieldedClaimEffects, ShieldedGenesisAllocation, ShieldedMint,
};

/// Default per-question deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Name of the verifier binary looked up next to the running executable or on
/// `PATH` when no explicit path is configured.
pub const VERIFIER_BINARY: &str = if cfg!(windows) {
    "mini-claim-verify.exe"
} else {
    "mini-claim-verify"
};

/// Resolve the verifier binary: an explicit path, else a sibling of the
/// running executable, else the bare name (resolved through `PATH`).
pub fn locate_binary(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(VERIFIER_BINARY);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(VERIFIER_BINARY)
}

/// Verifies by spawning `mini-claim-verify`.
#[derive(Debug, Clone)]
pub struct ProcessClaimVerifier {
    binary: PathBuf,
    evidence: PathBuf,
    timeout: Duration,
}

impl ProcessClaimVerifier {
    /// `evidence` is the directory of claim files, by claim id.
    pub fn new(binary: PathBuf, evidence: PathBuf) -> Self {
        Self {
            binary,
            evidence,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Override the per-question deadline (tests use short ones).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Ask one question. `Some(stdout)` only on a clean exit 0.
    fn ask(&self, request: &ProcessRequest) -> Option<Vec<u8>> {
        let mut child = Command::new(&self.binary)
            .arg("verify")
            .arg("--evidence")
            .arg(&self.evidence)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + self.timeout;

        // Write the request on its own thread so a child that never reads
        // cannot block us; the pipe closes when the thread finishes.
        let bytes = request.encode();
        let mut stdin = child.stdin.take()?;
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
        // Read stdout through a hard cap on its own thread for the same
        // reason, and hand the result back over a channel: a grandchild that
        // inherited the pipe can keep it open after the child is killed, so we
        // must never *join* this thread, only wait for its answer until the
        // deadline.
        let mut stdout = child.stdout.take()?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = (&mut stdout)
                .take(MAX_PROCESS_MESSAGE_BYTES as u64 + 1)
                .read_to_end(&mut out);
            let _ = tx.send(out);
        });

        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
            }
        };
        let status = status?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let out = rx
            .recv_timeout(remaining.max(Duration::from_millis(250)))
            .ok()?;
        (status.success() && out.len() <= MAX_PROCESS_MESSAGE_BYTES).then_some(out)
    }
}

impl ClaimVerifier for ProcessClaimVerifier {
    fn verify_claim(
        &self,
        network_id: &[u8; 32],
        digest: &[u8; 32],
        group: &[NullifierRecord],
    ) -> Option<ShieldedClaimEffects> {
        let out = self.ask(&ProcessRequest::Claim {
            network_id: *network_id,
            digest: *digest,
            group: group.to_vec(),
        })?;
        decode_effects(&out)
    }

    fn verify_genesis_allocation(
        &self,
        network_id: &[u8; 32],
        allocation: &ShieldedGenesisAllocation,
    ) -> bool {
        self.ask(&ProcessRequest::Genesis {
            network_id: *network_id,
            allocation: allocation.clone(),
        })
        .is_some()
    }

    fn verify_mint(&self, network_id: &[u8; 32], mint: &ShieldedMint) -> bool {
        // Only the commitment is asked of the value-side process; the unlock is
        // verified by execution itself (D-0772).
        self.ask(&ProcessRequest::Mint {
            network_id: *network_id,
            commitment: ShieldedGenesisAllocation {
                output: mint.output.clone(),
                amount_micro: mint.amount_micro,
            },
        })
        .is_some()
    }
}
