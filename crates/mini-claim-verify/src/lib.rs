//! # mini-claim-verify
//!
//! The process-boundary shielded verifier (roadmap R3, D-0710).
//!
//! A chain node (`mini-chain-node`) must never accept a shielded spend or a
//! mint on a quorum certificate alone: *a QC proves ordering, not validity of
//! unavailable evidence* (`mini-execution::chain`). Verifying needs the value
//! stack, which a chain node must not link (P1, Directive 16). So the node
//! spawns this binary instead, the same pattern `mini build run` and
//! `mini v3` use: one bounded request on stdin, one bounded answer on stdout.
//!
//! - **Exit 0** accept (a claim's effects are on stdout; a genesis or mint
//!   check prints nothing). **Exit 1** reject. Anything else is an error, and
//!   the caller treats errors, timeouts and oversize exactly like rejection.
//! - **Evidence** is a directory of canonical V3 claim files named
//!   `<claim id hex>.claim`. The verifier opens only the one file the request
//!   names, refuses anything but a regular file within the size cap, and
//!   re-derives the claim id from the bytes: a file under the wrong name, a
//!   tampered file, or a missing file is "no evidence", never trust.
//! - **V3 only.** The V1/V2 commitment bases are refused at genesis under V3
//!   and are not verified here.
//!
//! ## Honest limits
//!
//! Unaudited. One process per question (simple, not fast). The evidence
//! directory is supplied by the operator; fetching evidence over the network
//! with `mini-claim-transport` is follow-up work. The fee is priced by
//! `quote_fee_micro`, the placeholder schedule, not a calibrated registry.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod fixture;

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use mini_execution::process_wire::{encode_effects, ProcessRequest, MAX_PROCESS_MESSAGE_BYTES};
use mini_execution::ClaimVerifier;
use mini_shielded_verify::{ClaimEvidencePoolV3, ShieldedClaimVerifierV3};

/// Largest claim file the verifier will read.
pub const MAX_EVIDENCE_FILE_BYTES: u64 = 1024 * 1024;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The evidence file name for a claim id.
pub fn evidence_file_name(claim_id: &[u8; 32]) -> String {
    format!("{}.claim", hex(claim_id))
}

fn load_evidence(dir: &Path, digest: &[u8; 32]) -> Option<Vec<u8>> {
    let path = dir.join(evidence_file_name(digest));
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_EVIDENCE_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(&path)
        .ok()?
        .take(MAX_EVIDENCE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= MAX_EVIDENCE_FILE_BYTES).then_some(bytes)
}

/// Answer one request. `Some(bytes)` is an acceptance (the bytes to print);
/// `None` is a rejection.
pub fn answer(evidence_dir: &Path, request: &ProcessRequest) -> Option<Vec<u8>> {
    match request {
        ProcessRequest::Claim {
            network_id,
            digest,
            group,
        } => {
            let pool = Arc::new(ClaimEvidencePoolV3::new());
            // No evidence, no trust: a missing, oversized, malformed or
            // non-canonical file never reaches the verifier.
            pool.insert(load_evidence(evidence_dir, digest)?).ok()?;
            let verifier = ShieldedClaimVerifierV3::new(*network_id, pool);
            let effects = verifier.verify_claim(network_id, digest, group)?;
            Some(encode_effects(&effects))
        }
        ProcessRequest::Genesis {
            network_id,
            allocation,
        } => {
            let verifier =
                ShieldedClaimVerifierV3::new(*network_id, Arc::new(ClaimEvidencePoolV3::new()));
            verifier
                .verify_genesis_allocation(network_id, allocation)
                .then(Vec::new)
        }
        ProcessRequest::Mint {
            network_id,
            commitment,
        } => {
            // Only the commitment crosses this boundary: a mint's commitment must
            // be its public amount with zero blinding, exactly like genesis. The
            // unlock (allocation key, period, signature) is checked by execution.
            let verifier =
                ShieldedClaimVerifierV3::new(*network_id, Arc::new(ClaimEvidencePoolV3::new()));
            verifier
                .verify_genesis_allocation(network_id, commitment)
                .then(Vec::new)
        }
    }
}

/// Read one bounded request from `input`, answer it, and return the exit code
/// and the bytes to write to stdout.
pub fn run(evidence_dir: &Path, input: &mut impl Read) -> (i32, Vec<u8>) {
    let mut bytes = Vec::new();
    if input
        .take(MAX_PROCESS_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return (2, Vec::new());
    }
    let Some(request) = ProcessRequest::decode(&bytes) else {
        return (2, Vec::new());
    };
    match answer(evidence_dir, &request) {
        Some(out) => (0, out),
        None => (1, Vec::new()),
    }
}
