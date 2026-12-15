//! `mini witness ...` and `mini kel freshness` -- a first real process for
//! `mini-witness-service` and a fail-closed way to ask "how fresh is this
//! KEL, according to witness receipts?" (audit #12 F4, invariant M3;
//! BETA_INTEGRATION_AUDIT backlog item 17, D-0680).
//!
//! ```text
//! witness init                      create this home's witness signing key
//! witness status                    id, public key, journal, pins, receipts
//! witness serve --addr A [--repeat N] [--epoch E]
//! witness trust --witness DID --key HEX [--replace]
//! witness subject init --witness DID ... --threshold N
//! witness subject advance | show
//! witness submit --addr A           ask a witness to receipt the subject head
//! witness fetch  --addr A [--sequence N]
//! witness import-receipt --receipt HEX
//! kel freshness [--kel-hex HEX | --identity] [--now-epoch N] [--max-age N]
//!               [--require-fresh]
//! kel gate --require direct|pinned|witnessed|witnessed-recent
//!          [--kel-hex HEX | --identity] [--now-epoch N] [--max-age N]
//!          [--refuse-proven-false-attesters]
//! witness false-attestation verify --proof-hex HEX [--margin N]
//! witness false-attestation record --proof-hex HEX [--margin N]
//! witness false-attestation status
//! ```
//!
//! `kel gate` (R9, D-0740) evaluates did-mini's opt-in `AssurancePolicy`
//! against one KEL using ONLY this home's own state (pins, pinned witness
//! keys, stored receipts, stored equivocation and false-attestation
//! proofs); a refusal exits non-zero with the gate's typed reason as the
//! `error_code`. It is a tester surface for the same gate `mini-forge`
//! applies to release attesters; it changes nothing about any other command.
//!
//! The wire protocol is did-mini's existing `SubmitEventForWitnessing` /
//! `FetchWitnessReceipt` messages, one request and one response per TCP
//! connection, over `mini-bearer`'s anonymous encrypted channel
//! ([`EncryptedLink`]). Nothing on the wire is trusted: a receipt is only
//! believed after its signature verifies under a witness key the OPERATOR
//! pinned with `witness trust`, and only counted if its statement matches
//! the exact head, identity and policy generation. The witness durable
//! journal is `mini-witness-service`'s `PersistentWitnessJournal`.
//!
//! ## Honest limits
//!
//! - **Slow peers.** `serve` enforces an ABSOLUTE per-connection handshake
//!   deadline (default 5 s) and request deadline (default 15 s) by shutting
//!   the socket down from a watchdog thread, so a peer dripping bytes cannot
//!   hold the accept loop. Residual: the loop is still sequential, so a peer
//!   can occupy it for up to the deadline per connection and a flood of such
//!   peers still degrades availability (no per-source limits or backlog
//!   shedding); a stall inside the durable journal write is not covered.
//! - **One connection per `--repeat` slot, sequential, then exit.** No
//!   daemon, no concurrency, no gossip (design Phase 5), no witness
//!   rotation/recovery commands, no transparency log.
//! - **Witness key pinning is manual.** A witness's DID is this home's
//!   human DID, but the receipt-signing key is a separate key and nothing
//!   binds it to that DID's KEL; the tester pins `(did, key)` by hand.
//!   A wrong pin makes receipts verify or not verify; it is never
//!   discovered automatically.
//! - **The `subject` is a dedicated testing identity** (`<home>/witness/
//!   subject.state`), not the home identity: the CLI home identity is
//!   replayed from seeds and cannot yet persist a witness-appointing
//!   rotation (no key rotation from the CLI, see `crate::identity`). A
//!   witness can only receipt the head it is shown, so a subject that
//!   advances more than one event between submissions is refused as a
//!   conflicting descendant (did-mini `witness_state`); submit after each
//!   advance.
//! - **Epoch is wall-clock hours** (`unix_seconds / 3600`) unless the
//!   operator forces one with `--epoch`/`--now-epoch` (a testing hook).
//!   Receipts say when a witness SAW an event, not that it is the latest.
//! - Unaudited; not an independent or decentralised witness network. A
//!   `fresh` verdict means only what
//!   `mini_witness_service::freshness` documents.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use did_mini::{
    evaluate_assurance_gate, AssurancePolicy, Controller, Did, DuplicityRegistry,
    FalseAttestationProof, FalseAttestationRegistry, FetchWitnessReceiptRequest,
    FetchWitnessReceiptResponse, FreshnessPins, GateDecision, Kel, KelAssurance, RecordOutcome,
    RejectionReason, SubmitEventForWitnessingRequest, SubmitEventForWitnessingResponse,
    VerifierState, WitnessEquivocationProof, WitnessEvidence, WitnessId, WitnessReceipt,
    WitnessedEventCertificate, FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS,
};
use mini_bearer::{EncryptedLink, TcpBearer};
use mini_crypto::{HashAlgorithm, SignatureSuite, SigningKey, VerifyingKey};
use mini_witness_service::freshness::{
    evaluate_kel_freshness, FreshnessInputs, FreshnessReport, FreshnessVerdict,
};
use mini_witness_service::PersistentWitnessJournal;
use zeroize::Zeroizing;

use crate::error::{CliError, Result};
use crate::json::{CommandResult, JsonValue};

/// Seconds per witness epoch. Coarse on purpose (receipt statements carry an
/// epoch, not a timestamp).
pub const EPOCH_SECONDS: u64 = 3600;
const DEFAULT_MAX_AGE_EPOCHS: u64 = 24;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Absolute per-connection deadlines for `serve` (tunable with
/// `--handshake-secs` / `--request-secs`). Per-read timeouts alone let a peer
/// drip bytes just under them forever.
const DEFAULT_HANDSHAKE_SECS: u64 = 5;
const DEFAULT_REQUEST_SECS: u64 = 15;
const MAX_RECEIPTS: usize = 4096;
const MAX_PROOFS: usize = 1024;
const MAX_TRUST_ENTRIES: usize = 256;
const MAX_REPEAT: u32 = 1024;
const TAG_SUBMIT: u8 = 1;
const TAG_FETCH: u8 = 2;
const SUBJECT_MAGIC: &[u8] = b"mini-cli/witness-subject/v1\0";

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

fn refuse(code: &'static str, message: impl Into<String>) -> CliError {
    CliError::Witness {
        code,
        message: message.into(),
    }
}

fn io(e: impl std::fmt::Display) -> CliError {
    CliError::Io(e.to_string())
}

// ---------------------------------------------------------------- paths --

fn wdir(home: &Path) -> PathBuf {
    home.join("witness")
}

fn ensure_dir(path: &Path) -> Result<()> {
    mini_durable::create_dir_all(path).map_err(io)?;
    Ok(())
}

/// Serialize every mutation of witness client state (trust, receipts,
/// proofs, pins, subject) across concurrent invocations.
fn state_lock(home: &Path) -> Result<fs::File> {
    ensure_dir(&wdir(home))?;
    mini_durable::lock_exclusive(&wdir(home).join("state.lock")).map_err(io)
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / EPOCH_SECONDS)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn digest_hex(bytes: &[u8]) -> String {
    hex(&HashAlgorithm::Blake3.digest(bytes))
}

/// Write `bytes` privately (0600 on Unix) via a flushed temp file published
/// atomically, so a crash never leaves a half-written secret or record.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| io("no parent directory"))?;
    ensure_dir(parent)?;
    let temp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        std::process::id(),
        crate::sequence::now_ms()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(io)?;
    drop(file);
    mini_durable::publish_staged_file(&temp, path).map_err(|e| {
        let _ = fs::remove_file(&temp);
        io(e)
    })
}

fn read_private(path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > max {
        return Err(refuse(
            "witness_state_corrupt",
            format!("{} is not a bounded regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err(refuse(
                "witness_state_corrupt",
                format!("{} must be owner-only and not hard-linked", path.display()),
            ));
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
        .map_err(io)?;
    Ok(Some(bytes))
}

// ------------------------------------------------------ witness identity --

fn key_path(home: &Path) -> PathBuf {
    wdir(home).join("signing.seed")
}

/// This home's witness id is its human DID. Never created implicitly by a
/// read-only command.
fn witness_id(home: &Path, create: bool) -> Result<WitnessId> {
    let identity = if create {
        crate::identity::load_or_init(home)?
    } else {
        crate::identity::load(home)?
    };
    Ok(WitnessId(identity.human_did()))
}

fn load_witness_key(home: &Path, create: bool) -> Result<Option<(SigningKey, bool)>> {
    if let Some(bytes) = read_private(&key_path(home), 32)? {
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            refuse(
                "witness_state_corrupt",
                "witness signing seed has wrong length",
            )
        })?;
        let seed = Zeroizing::new(seed);
        return Ok(Some((SigningKey::from_seed(&seed), false)));
    }
    if !create {
        return Ok(None);
    }
    // Serialize creation: two first-run processes must not each generate a
    // key and overwrite one another (that would invalidate a pinned key).
    let _guard = state_lock(home)?;
    if let Some(bytes) = read_private(&key_path(home), 32)? {
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            refuse(
                "witness_state_corrupt",
                "witness signing seed has wrong length",
            )
        })?;
        return Ok(Some((SigningKey::from_seed(&Zeroizing::new(seed)), false)));
    }
    let key = SigningKey::generate().map_err(|e| CliError::Identity(e.to_string()))?;
    let seed = Zeroizing::new(key.to_seed_bytes());
    write_private(&key_path(home), seed.as_ref())?;
    Ok(Some((key, true)))
}

/// `suite-tag || raw public key`, hex.
fn key_to_hex(key: &VerifyingKey) -> String {
    let mut bytes = vec![key.suite().tag()];
    bytes.extend_from_slice(&key.to_bytes());
    hex(&bytes)
}

fn key_from_hex(text: &str) -> Result<VerifyingKey> {
    let bytes = crate::identity::hex_decode(text.trim())?;
    let (tag, rest) = bytes
        .split_first()
        .ok_or_else(|| usage("empty witness key"))?;
    let suite = SignatureSuite::from_tag(*tag).map_err(|e| usage(e.to_string()))?;
    VerifyingKey::from_suite_bytes(suite, rest).map_err(|e| usage(e.to_string()))
}

// ------------------------------------------------------------ trust set --

fn trust_path(home: &Path) -> PathBuf {
    wdir(home).join("trusted.tsv")
}

fn load_trust(home: &Path) -> Result<Vec<(WitnessId, VerifyingKey)>> {
    let Some(bytes) = read_private(&trust_path(home), 1 << 20)? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| refuse("witness_state_corrupt", "trusted.tsv is not UTF-8"))?;
    let mut out: Vec<(WitnessId, VerifyingKey)> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let (did, key) = line
            .split_once('\t')
            .ok_or_else(|| refuse("witness_state_corrupt", "malformed trusted.tsv line"))?;
        let did = Did::parse(did).map_err(|_| {
            refuse(
                "witness_state_corrupt",
                "malformed witness DID in trusted.tsv",
            )
        })?;
        let key = key_from_hex(key)
            .map_err(|_| refuse("witness_state_corrupt", "malformed key in trusted.tsv"))?;
        if out.iter().any(|(w, _)| w.0 == did) || out.len() >= MAX_TRUST_ENTRIES {
            return Err(refuse(
                "witness_state_corrupt",
                "duplicate or excess trust entry",
            ));
        }
        out.push((WitnessId(did), key));
    }
    Ok(out)
}

fn save_trust(home: &Path, entries: &[(WitnessId, VerifyingKey)]) -> Result<()> {
    let mut text = String::new();
    for (id, key) in entries {
        text.push_str(id.0.as_str());
        text.push('\t');
        text.push_str(&key_to_hex(key));
        text.push('\n');
    }
    write_private(&trust_path(home), text.as_bytes())
}

fn resolver(trust: Vec<(WitnessId, VerifyingKey)>) -> impl Fn(&WitnessId) -> Option<VerifyingKey> {
    move |id| trust.iter().find(|(w, _)| w == id).map(|(_, k)| k.clone())
}

fn cmd_trust(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let did = flag(&mut args, "--witness")?
        .ok_or_else(|| usage("witness trust requires --witness DID"))?;
    let key_text =
        flag(&mut args, "--key")?.ok_or_else(|| usage("witness trust requires --key HEX"))?;
    let replace = bool_flag(&mut args, "--replace");
    no_more(&args, "witness trust")?;
    let did = Did::parse(&did).map_err(|e| CliError::Identity(e.to_string()))?;
    let key = key_from_hex(&key_text)?;
    let _guard = state_lock(home)?;
    let mut trust = load_trust(home)?;
    let existing = trust.iter().position(|(w, _)| w.0 == did);
    let action = match existing {
        Some(i) if trust[i].1 == key => "already_pinned",
        Some(_) if !replace => {
            return Err(refuse(
                "witness_key_conflict",
                "a different key is already pinned for this witness; pass --replace to change it deliberately",
            ))
        }
        Some(i) => {
            trust[i].1 = key.clone();
            "replaced"
        }
        None => {
            if trust.len() >= MAX_TRUST_ENTRIES {
                return Err(refuse("witness_state_corrupt", "trust set is full"));
            }
            trust.push((WitnessId(did.clone()), key.clone()));
            "pinned"
        }
    };
    if action != "already_pinned" {
        save_trust(home, &trust)?;
    }
    Ok(CommandResult::new(format!(
        "witness {} {}\n  key: {}",
        did.as_str(),
        action.replace('_', " "),
        key_to_hex(&key)
    ))
    .field("witness_id", JsonValue::str(did.as_str()))
    .field("public_key", JsonValue::str(key_to_hex(&key)))
    .field("action", JsonValue::str(action)))
}

// ------------------------------------------------------- receipts store --

fn receipts_dir(home: &Path) -> PathBuf {
    wdir(home).join("receipts")
}
fn proofs_dir(home: &Path) -> PathBuf {
    wdir(home).join("equivocation")
}

fn list_files(dir: &Path, ext: &str, cap: usize) -> Result<Vec<Vec<u8>>> {
    list_files_limited(dir, ext, cap, 64 * 1024)
}

/// Like [`list_files`] with a per-file read limit, for records whose
/// supported size exceeds the 64 KiB default (false-attestation proofs).
fn list_files_limited(dir: &Path, ext: &str, cap: usize, max_bytes: u64) -> Result<Vec<Vec<u8>>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(io)?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(ext) {
            continue;
        }
        if out.len() >= cap {
            return Err(refuse(
                "witness_state_corrupt",
                "too many stored witness records",
            ));
        }
        if let Some(bytes) = read_private(&path, max_bytes)? {
            out.push(bytes);
        }
    }
    Ok(out)
}

/// Undecodable stored receipts are ignored (fail closed: they can only ever
/// reduce what counts) and counted for the report.
fn load_receipts(home: &Path) -> Result<(Vec<WitnessReceipt>, usize)> {
    let mut receipts = Vec::new();
    let mut unreadable = 0;
    for bytes in list_files(&receipts_dir(home), "receipt", MAX_RECEIPTS)? {
        match WitnessReceipt::decode(&bytes) {
            Ok(r) => receipts.push(r),
            Err(_) => unreadable += 1,
        }
    }
    Ok((receipts, unreadable))
}

fn load_proofs(home: &Path) -> Result<Vec<WitnessEquivocationProof>> {
    let mut proofs = Vec::new();
    for bytes in list_files(&proofs_dir(home), "proof", MAX_PROOFS)? {
        // Fail closed: a proof that cannot be decoded must never silently
        // discard detected equivocation (the conflicting receipts stay in
        // the store, and the wrong-head one is ignored by the verdict).
        let proof = WitnessEquivocationProof::decode(&bytes).map_err(|_| {
            refuse(
                "witness_state_corrupt",
                "a stored equivocation proof is undecodable; refusing to evaluate freshness",
            )
        })?;
        proofs.push(proof);
    }
    Ok(proofs)
}

#[derive(Debug, PartialEq, Eq)]
enum Stored {
    New,
    AlreadyHeld,
    /// The same pinned witness signed a conflicting receipt: proof recorded.
    Equivocation,
}

/// Verify `receipt` under the PINNED key for its witness and keep it.
/// Fails closed: an unpinned witness or a bad signature stores nothing.
fn store_receipt(home: &Path, receipt: &WitnessReceipt) -> Result<Stored> {
    store_receipt_capped(home, receipt, MAX_PROOFS)
}

fn store_receipt_capped(
    home: &Path,
    receipt: &WitnessReceipt,
    max_proofs: usize,
) -> Result<Stored> {
    let _guard = state_lock(home)?;
    let trust = load_trust(home)?;
    let key = resolver(trust)(&receipt.statement.witness_id).ok_or_else(|| {
        refuse(
            "witness_untrusted",
            format!(
                "no pinned key for witness {} (see `mini witness trust`)",
                receipt.statement.witness_id.0.as_str()
            ),
        )
    })?;
    receipt.verify(&key).map_err(|_| {
        refuse(
            "receipt_invalid",
            "receipt signature does not verify under the pinned witness key",
        )
    })?;
    let bytes = receipt.encode();
    let path = receipts_dir(home).join(format!("{}.receipt", digest_hex(&bytes)));
    let (held, _) = load_receipts(home)?;
    if held.contains(receipt) {
        return Ok(Stored::AlreadyHeld);
    }
    if held.len() >= MAX_RECEIPTS {
        return Err(refuse("witness_state_corrupt", "receipt store is full"));
    }
    let s = &receipt.statement;
    // Only receipts that verify under the CURRENT pin can be an equivocation
    // partner: after `trust --replace`, receipts signed by a retired key would
    // produce a proof no current-pin verifier accepts.
    let conflicting = held.iter().find(|h| {
        let t = &h.statement;
        h.verify(&key).is_ok()
            && t.witness_id == s.witness_id
            && t.identity == s.identity
            && t.sequence == s.sequence
            && t.witness_policy_generation == s.witness_policy_generation
            && t.event_digest != s.event_digest
    });
    let outcome = if let Some(other) = conflicting {
        let proof = WitnessEquivocationProof::assemble(other.clone(), receipt.clone())
            .map_err(|e| CliError::Identity(e.to_string()))?;
        let encoded = proof.encode();
        let proof_path = proofs_dir(home).join(format!("{}.proof", digest_hex(&encoded)));
        if !proof_path.exists() {
            // Refuse BEFORE publishing anything: exceeding the cap would make
            // every later load_proofs fail for every identity.
            let held_proofs = fs::read_dir(proofs_dir(home))
                .map(|d| {
                    d.filter_map(|e| e.ok())
                        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("proof"))
                        .count()
                })
                .unwrap_or(0);
            if held_proofs >= max_proofs {
                return Err(refuse(
                    "witness_state_full",
                    "equivocation proof store is full; receipt not stored",
                ));
            }
            write_private(&proof_path, &encoded)?;
        }
        Stored::Equivocation
    } else {
        Stored::New
    };
    write_private(&path, &bytes)?;
    Ok(outcome)
}

fn receipt_json(r: &WitnessReceipt) -> JsonValue {
    let s = &r.statement;
    JsonValue::Object(vec![
        ("witness_id".into(), JsonValue::str(s.witness_id.0.as_str())),
        ("identity".into(), JsonValue::str(s.identity.as_str())),
        ("sequence".into(), JsonValue::num(s.sequence)),
        ("event_digest".into(), JsonValue::str(hex(&s.event_digest))),
        (
            "policy_generation".into(),
            JsonValue::num(s.witness_policy_generation),
        ),
        ("observed_epoch".into(), JsonValue::num(s.observed_epoch)),
        ("receipt_hex".into(), JsonValue::str(hex(&r.encode()))),
    ])
}

fn cmd_import_receipt(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let text = flag(&mut args, "--receipt")?
        .ok_or_else(|| usage("witness import-receipt requires --receipt HEX"))?;
    no_more(&args, "witness import-receipt")?;
    let bytes = crate::identity::hex_decode(&text)?;
    let receipt = WitnessReceipt::decode(&bytes)
        .map_err(|e| refuse("receipt_invalid", format!("not a witness receipt: {e}")))?;
    let outcome = store_receipt(home, &receipt)?;
    let label = match outcome {
        Stored::New => "stored",
        Stored::AlreadyHeld => "already_held",
        Stored::Equivocation => "witness_equivocation_detected",
    };
    Ok(CommandResult::new(format!(
        "receipt {label}{}",
        if outcome == Stored::Equivocation {
            " -- this witness signed two different events at one sequence; its receipts for this identity no longer count toward freshness"
        } else {
            ""
        }
    ))
    .field("outcome", JsonValue::str(label))
    .field("receipt", receipt_json(&receipt)))
}

// -------------------------------------------------------------- subject --

fn subject_path(home: &Path) -> PathBuf {
    wdir(home).join("subject.state")
}

fn save_subject(home: &Path, subject: &Controller) -> Result<()> {
    let (current, next) = subject.export_current_and_next_keys_for_storage();
    let kel = subject.kel().to_bytes();
    // Never publish state this program cannot reload (did-mini bounds a KEL).
    if Kel::from_bytes(&kel).is_err() {
        return Err(refuse(
            "subject_kel_limit",
            "subject KEL would exceed the maximum event count; persisted state left unchanged",
        ));
    }
    let mut out = Zeroizing::new(SUBJECT_MAGIC.to_vec());
    out.extend_from_slice(&(kel.len() as u32).to_be_bytes());
    out.extend_from_slice(&kel);
    for set in [&current, &next] {
        out.push(set.len() as u8);
        for key in set.iter() {
            out.extend_from_slice(&key.to_seed_bytes());
        }
    }
    write_private(&subject_path(home), &out)
}

fn load_subject(home: &Path) -> Result<Option<Controller>> {
    let Some(bytes) = read_private(&subject_path(home), 16 * 1024 * 1024)? else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    let corrupt = || refuse("witness_state_corrupt", "subject state is corrupt");
    let mut rest = bytes.strip_prefix(SUBJECT_MAGIC).ok_or_else(corrupt)?;
    let mut take = |n: usize| -> Result<&[u8]> {
        if rest.len() < n {
            return Err(corrupt());
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        Ok(head)
    };
    let kel_len = u32::from_be_bytes(take(4)?.try_into().map_err(|_| corrupt())?) as usize;
    let kel = Kel::from_bytes(take(kel_len)?).map_err(|e| CliError::Identity(e.to_string()))?;
    let mut sets: Vec<Vec<SigningKey>> = Vec::new();
    for _ in 0..2 {
        let n = take(1)?[0] as usize;
        let mut set = Vec::new();
        for _ in 0..n {
            let seed: [u8; 32] = take(32)?.try_into().map_err(|_| corrupt())?;
            set.push(SigningKey::from_seed(&Zeroizing::new(seed)));
        }
        sets.push(set);
    }
    let next = sets.pop().ok_or_else(corrupt)?;
    let current = sets.pop().ok_or_else(corrupt)?;
    if !rest.is_empty() {
        return Err(corrupt());
    }
    Controller::restore(&kel, current, next)
        .map(Some)
        .map_err(|e| CliError::Identity(e.to_string()))
}

fn require_subject(home: &Path) -> Result<Controller> {
    load_subject(home)?.ok_or_else(|| {
        refuse(
            "no_subject",
            "no witnessed subject identity here -- run `mini witness subject init --witness DID --threshold N`",
        )
    })
}

fn subject_result(subject: &Controller, headline: &str, receipts: usize) -> CommandResult {
    let kel = subject.kel();
    let head = kel.events().last();
    let policy = kel.declared_witness_policy();
    let sn = head.map(|h| h.sn).unwrap_or(0);
    let witnesses: Vec<String> = policy
        .iter()
        .flat_map(|p| p.witnesses.iter().map(|w| w.0.as_str().to_string()))
        .collect();
    let human = format!(
        "{headline}\n  identity: {}\n  head sequence: {sn}\n  witness policy: {}\n  stored receipts: {receipts}",
        subject.did().as_str(),
        match &policy {
            Some(p) => format!(
                "{} of {} (generation {})",
                p.threshold,
                p.witnesses.len(),
                p.generation
            ),
            None => "none".to_string(),
        }
    );
    CommandResult::new(human)
        .field("identity", JsonValue::str(subject.did().as_str()))
        .field("head_sequence", JsonValue::num(sn))
        .field(
            "policy_generation",
            policy
                .as_ref()
                .map(|p| JsonValue::num(p.generation))
                .unwrap_or(JsonValue::Null),
        )
        .field(
            "threshold",
            policy
                .as_ref()
                .map(|p| JsonValue::num(u64::from(p.threshold)))
                .unwrap_or(JsonValue::Null),
        )
        .field("witnesses", JsonValue::strs(witnesses))
        .field("stored_receipts", JsonValue::num(receipts as u64))
        .field("kel_hex", JsonValue::str(hex(&kel.to_bytes())))
}

fn stored_receipts_for(home: &Path, identity: &Did) -> Result<usize> {
    Ok(load_receipts(home)?
        .0
        .iter()
        .filter(|r| &r.statement.identity == identity)
        .count())
}

fn cmd_subject(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let sub = take_first(&mut args, "witness subject")?;
    match sub.as_str() {
        "init" => {
            let witnesses = flag_multi(&mut args, "--witness")?;
            let threshold = flag(&mut args, "--threshold")?
                .ok_or_else(|| usage("witness subject init requires --threshold N"))?
                .parse::<u32>()
                .map_err(|_| usage("--threshold must be a positive integer"))?;
            no_more(&args, "witness subject init")?;
            if witnesses.is_empty() {
                return Err(usage(
                    "witness subject init requires at least one --witness DID",
                ));
            }
            let dids = witnesses
                .iter()
                .map(|w| Did::parse(w).map_err(|e| CliError::Identity(e.to_string())))
                .collect::<Result<Vec<_>>>()?;
            let _guard = state_lock(home)?;
            if subject_path(home).exists() {
                return Err(CliError::AlreadyInitialized);
            }
            let mut subject =
                Controller::incept_single().map_err(|e| CliError::Identity(e.to_string()))?;
            subject
                .appoint_witnesses(dids, threshold)
                .map_err(|e| CliError::Identity(e.to_string()))?;
            save_subject(home, &subject)?;
            Ok(subject_result(&subject, "witnessed subject created", 0))
        }
        "advance" => {
            no_more(&args, "witness subject advance")?;
            let _guard = state_lock(home)?;
            let mut subject = require_subject(home)?;
            let sn = subject.kel().events().last().map(|e| e.sn).unwrap_or(0) + 1;
            let mut seed = Vec::from(&b"mini-cli/witness-subject/advance"[..]);
            seed.extend_from_slice(subject.scid().as_bytes());
            seed.extend_from_slice(&sn.to_be_bytes());
            seed.extend_from_slice(&crate::sequence::now_ms().to_be_bytes());
            let digest = HashAlgorithm::Blake3.digest(&seed);
            let anchor: [u8; 32] = digest
                .as_slice()
                .try_into()
                .map_err(|_| io("unexpected digest size"))?;
            subject
                .interact(vec![anchor])
                .map_err(|e| CliError::Identity(e.to_string()))?;
            save_subject(home, &subject)?;
            let receipts = stored_receipts_for(home, &subject.did())?;
            Ok(subject_result(
                &subject,
                "subject advanced; existing receipts now describe an earlier head until witnesses receipt this one",
                receipts,
            ))
        }
        "show" => {
            no_more(&args, "witness subject show")?;
            let subject = require_subject(home)?;
            let receipts = stored_receipts_for(home, &subject.did())?;
            Ok(subject_result(&subject, "witnessed subject", receipts))
        }
        other => Err(usage(format!(
            "unknown `witness subject` subcommand: {other:?}"
        ))),
    }
}

// ------------------------------------------------------------ transport --

fn dial(addr: &str) -> Result<EncryptedLink<TcpBearer>> {
    let stream = match crate::transport::anon_dial(addr)? {
        Some(stream) => stream,
        None => {
            let target = addr
                .to_socket_addrs()
                .map_err(|e| CliError::Sync(format!("{addr}: {e}")))?
                .next()
                .ok_or_else(|| CliError::Sync(format!("{addr}: no address")))?;
            crate::transport::direct_connect(&target, Duration::from_secs(10))
                .map_err(|e| CliError::Sync(format!("connect {addr}: {e}")))?
        }
    };
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(io)?;
    let bearer = TcpBearer::from_stream(stream).map_err(|e| CliError::Sync(e.to_string()))?;
    EncryptedLink::dial(bearer).map_err(|e| CliError::Sync(e.to_string()))
}

fn exchange(addr: &str, tag: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut link = dial(addr)?;
    let mut message = vec![tag];
    message.extend_from_slice(payload);
    link.send(&message)
        .map_err(|e| CliError::Sync(e.to_string()))?;
    link.recv().map_err(|e| CliError::Sync(e.to_string()))
}

fn rejection_code(reason: RejectionReason) -> String {
    match reason {
        RejectionReason::ChainInvalid => "chain_invalid".into(),
        RejectionReason::NoWitnessPolicyDeclared => "no_witness_policy_declared".into(),
        RejectionReason::WitnessNotInPolicy => "witness_not_in_policy".into(),
        RejectionReason::ConflictingDescendant { sequence } => {
            format!("conflicting_descendant_at_{sequence}")
        }
    }
}

/// A receipt a witness hands back must be about exactly what we asked,
/// for an appointed witness, before it is even signature-checked.
fn check_receipt_matches_request(receipt: &WitnessReceipt, kel: &Kel, sequence: u64) -> Result<()> {
    let s = &receipt.statement;
    let event = kel.events().get(sequence as usize).ok_or_else(|| {
        refuse(
            "receipt_mismatch",
            "receipt sequence is beyond the subject KEL",
        )
    })?;
    let policy = kel.declared_witness_policy();
    if s.identity != kel.did()
        || s.sequence != event.sn
        || s.event_digest != event.digest()
        || policy
            .as_ref()
            .map(|p| p.generation != s.witness_policy_generation || !p.contains(&s.witness_id))
            .unwrap_or(true)
    {
        return Err(refuse(
            "receipt_mismatch",
            "witness returned a receipt that is not for this identity, event, policy generation or an appointed witness",
        ));
    }
    Ok(())
}

fn cmd_submit(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let addr = flag(&mut args, "--addr")?
        .ok_or_else(|| usage("witness submit requires --addr HOST:PORT"))?;
    no_more(&args, "witness submit")?;
    let subject = require_subject(home)?;
    let kel = subject.kel();
    let head_sn = kel.events().last().map(|e| e.sn).unwrap_or(0);
    let request = SubmitEventForWitnessingRequest { kel: kel.clone() };
    let reply = exchange(&addr, TAG_SUBMIT, &request.encode())?;
    let response = SubmitEventForWitnessingResponse::decode(&reply).map_err(|e| {
        refuse(
            "receipt_invalid",
            format!("undecodable witness response: {e}"),
        )
    })?;
    let (receipt, label) = match response {
        SubmitEventForWitnessingResponse::Accepted(r) => (r, "accepted"),
        SubmitEventForWitnessingResponse::AlreadyAccepted(r) => (r, "already_accepted"),
        SubmitEventForWitnessingResponse::Stale { accepted_sequence } => {
            return Err(refuse(
                "witness_ahead",
                format!("witness already accepted sequence {accepted_sequence}, ahead of this subject's head {head_sn}; no receipt issued"),
            ))
        }
        SubmitEventForWitnessingResponse::ControllerDuplicity(_) => {
            return Err(refuse(
                "controller_duplicity",
                "witness holds a different event at this sequence for this identity; no receipt issued",
            ))
        }
        SubmitEventForWitnessingResponse::Rejected(reason) => {
            return Err(refuse(
                "witness_rejected",
                format!("witness rejected the submission: {}", rejection_code(reason)),
            ))
        }
    };
    check_receipt_matches_request(&receipt, &kel, head_sn)?;
    let stored = store_receipt(home, &receipt)?;
    let stored_label = match stored {
        Stored::New => "stored",
        Stored::AlreadyHeld => "already_held",
        Stored::Equivocation => "witness_equivocation_detected",
    };
    Ok(CommandResult::new(format!(
        "witness {} {label} sequence {head_sn} (observed epoch {}); receipt {stored_label}",
        receipt.statement.witness_id.0.as_str(),
        receipt.statement.observed_epoch
    ))
    .field("outcome", JsonValue::str(label))
    .field("stored", JsonValue::str(stored_label))
    .field("receipt", receipt_json(&receipt)))
}

fn cmd_fetch(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let addr = flag(&mut args, "--addr")?
        .ok_or_else(|| usage("witness fetch requires --addr HOST:PORT"))?;
    let sequence = flag(&mut args, "--sequence")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--sequence must be a non-negative integer"))
        })
        .transpose()?;
    no_more(&args, "witness fetch")?;
    let subject = require_subject(home)?;
    let kel = subject.kel();
    let sequence = sequence.unwrap_or_else(|| kel.events().last().map(|e| e.sn).unwrap_or(0));
    let request = FetchWitnessReceiptRequest {
        identity: kel.did(),
        sequence,
    };
    let reply = exchange(&addr, TAG_FETCH, &request.encode())?;
    let response = FetchWitnessReceiptResponse::decode(&reply).map_err(|e| {
        refuse(
            "receipt_invalid",
            format!("undecodable witness response: {e}"),
        )
    })?;
    let FetchWitnessReceiptResponse::Found(receipt) = response else {
        return Err(refuse(
            "receipt_not_found",
            format!("witness holds no receipt for sequence {sequence}"),
        ));
    };
    check_receipt_matches_request(&receipt, &kel, sequence)?;
    let stored = store_receipt(home, &receipt)?;
    let stored_label = match stored {
        Stored::New => "stored",
        Stored::AlreadyHeld => "already_held",
        Stored::Equivocation => "witness_equivocation_detected",
    };
    Ok(CommandResult::new(format!(
        "fetched receipt for sequence {sequence} from {} (observed epoch {}); {stored_label}",
        receipt.statement.witness_id.0.as_str(),
        receipt.statement.observed_epoch
    ))
    .field("stored", JsonValue::str(stored_label))
    .field("receipt", receipt_json(&receipt)))
}

// --------------------------------------------------------------- server --

fn serve_one(
    stream: TcpStream,
    journal: &mut PersistentWitnessJournal,
    wid: &WitnessId,
    key: &SigningKey,
    epoch: u64,
    deadlines: (Duration, Duration),
) -> Result<&'static str> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|_| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(io)?;
    // Watchdog: shut the socket down when the handshake or the whole exchange
    // exceeds its ABSOLUTE deadline, which unblocks any pending read/write.
    let killer = stream.try_clone().map_err(io)?;
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    let (handshake_limit, total_limit) = deadlines;
    let watchdog = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        // First signal `true` = handshake done, `false` = whole exchange done.
        match rx.recv_timeout(handshake_limit) {
            Ok(false) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
            Ok(true) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                let _ = killer.shutdown(std::net::Shutdown::Both);
                return;
            }
        }
        let remaining = total_limit.saturating_sub(started.elapsed());
        if rx
            .recv_timeout(remaining)
            .is_err_and(|e| matches!(e, std::sync::mpsc::RecvTimeoutError::Timeout))
        {
            let _ = killer.shutdown(std::net::Shutdown::Both);
        }
    });
    let outcome = serve_exchange(stream, journal, wid, key, epoch, &tx);
    let _ = tx.send(false);
    let _ = watchdog.join();
    outcome
}

fn serve_exchange(
    stream: TcpStream,
    journal: &mut PersistentWitnessJournal,
    wid: &WitnessId,
    key: &SigningKey,
    epoch: u64,
    tx: &std::sync::mpsc::Sender<bool>,
) -> Result<&'static str> {
    let bearer = TcpBearer::from_stream(stream).map_err(|e| CliError::Sync(e.to_string()))?;
    let mut link = EncryptedLink::accept(bearer).map_err(|e| CliError::Sync(e.to_string()))?;
    let _ = tx.send(true);
    let message = link.recv().map_err(|e| CliError::Sync(e.to_string()))?;
    let (tag, payload) = message
        .split_first()
        .ok_or_else(|| refuse("bad_request", "empty witness request"))?;
    let (label, reply) = match *tag {
        TAG_SUBMIT => {
            let request = SubmitEventForWitnessingRequest::decode(payload)
                .map_err(|e| refuse("bad_request", e.to_string()))?;
            let response = journal
                .handle_submit(&request, wid.clone(), key, epoch)
                .map_err(|e| refuse("journal", e.to_string()))?;
            let label = match &response {
                SubmitEventForWitnessingResponse::Accepted(_) => "accepted",
                SubmitEventForWitnessingResponse::AlreadyAccepted(_) => "already_accepted",
                SubmitEventForWitnessingResponse::Stale { .. } => "stale",
                SubmitEventForWitnessingResponse::ControllerDuplicity(_) => "controller_duplicity",
                SubmitEventForWitnessingResponse::Rejected(_) => "rejected",
            };
            (label, response.encode())
        }
        TAG_FETCH => {
            let request = FetchWitnessReceiptRequest::decode(payload)
                .map_err(|e| refuse("bad_request", e.to_string()))?;
            let response = journal.handle_fetch(&request);
            let label = match &response {
                FetchWitnessReceiptResponse::Found(_) => "fetch_found",
                FetchWitnessReceiptResponse::NotFound => "fetch_not_found",
            };
            (label, response.encode())
        }
        _ => return Err(refuse("bad_request", "unknown witness request tag")),
    };
    link.send(&reply)
        .map_err(|e| CliError::Sync(e.to_string()))?;
    Ok(label)
}

fn cmd_serve(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let addr = flag(&mut args, "--addr")?
        .ok_or_else(|| usage("witness serve requires --addr HOST:PORT"))?;
    let repeat = flag(&mut args, "--repeat")?
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| usage("--repeat must be a positive integer"))
        })
        .transpose()?
        .unwrap_or(1)
        .clamp(1, MAX_REPEAT);
    let forced_epoch = flag(&mut args, "--epoch")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--epoch must be a non-negative integer"))
        })
        .transpose()?;
    let handshake_secs = flag(&mut args, "--handshake-secs")?
        .map(|s| s.parse::<u64>().ok().filter(|n| *n > 0))
        .map(|n| n.ok_or_else(|| usage("--handshake-secs must be a positive integer")))
        .transpose()?
        .unwrap_or(DEFAULT_HANDSHAKE_SECS);
    let request_secs = flag(&mut args, "--request-secs")?
        .map(|s| s.parse::<u64>().ok().filter(|n| *n > 0))
        .map(|n| n.ok_or_else(|| usage("--request-secs must be a positive integer")))
        .transpose()?
        .unwrap_or(DEFAULT_REQUEST_SECS);
    let deadlines = (
        Duration::from_secs(handshake_secs),
        Duration::from_secs(request_secs.max(handshake_secs)),
    );
    no_more(&args, "witness serve")?;
    let wid = witness_id(home, true)?;
    let (key, _) = load_witness_key(home, true)?.ok_or_else(|| io("witness key unavailable"))?;
    let mut journal = PersistentWitnessJournal::open(wdir(home).join("journal"), wid.clone(), &key)
        .map_err(|e| refuse("journal", e.to_string()))?;
    let listener = crate::transport::bind(&addr)?;
    let bound = listener.local_addr().map_err(io)?;
    // stderr so a `--json` caller's stdout stays one envelope.
    eprintln!("witness listening on {bound}");
    let mut handled = Vec::new();
    for _ in 0..repeat {
        let (stream, peer) = listener.accept().map_err(io)?;
        let epoch = forced_epoch.unwrap_or_else(now_epoch);
        let outcome = match serve_one(stream, &mut journal, &wid, &key, epoch, deadlines) {
            Ok(label) => label.to_string(),
            // One bad peer must not take the witness down.
            Err(e) => format!("error: {e}"),
        };
        handled.push((peer.to_string(), outcome));
    }
    let human = handled
        .iter()
        .map(|(p, o)| format!("{p}: {o}"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(CommandResult::new(format!(
        "witness {} served {} connection(s) on {bound}\n{human}",
        wid.0.as_str(),
        handled.len()
    ))
    .field("witness_id", JsonValue::str(wid.0.as_str()))
    .field("listen", JsonValue::str(bound.to_string()))
    .field(
        "connections",
        JsonValue::Array(
            handled
                .iter()
                .map(|(p, o)| {
                    JsonValue::Object(vec![
                        ("peer".into(), JsonValue::str(p)),
                        ("outcome".into(), JsonValue::str(o)),
                    ])
                })
                .collect(),
        ),
    ))
}

// ----------------------------------------------------------- init/status --

fn cmd_init(home: &Path, args: Vec<String>) -> Result<CommandResult> {
    no_more(&args, "witness init")?;
    let wid = witness_id(home, true)?;
    let (key, created) =
        load_witness_key(home, true)?.ok_or_else(|| io("witness key unavailable"))?;
    let public = key_to_hex(&key.verifying_key());
    Ok(CommandResult::new(format!(
        "witness {}\n  witness id: {}\n  public key: {public}\n  pin on a subject's host with: mini witness trust --witness {} --key {public}",
        if created { "created" } else { "already initialized" },
        wid.0.as_str(),
        wid.0.as_str()
    ))
    .field("witness_id", JsonValue::str(wid.0.as_str()))
    .field("public_key", JsonValue::str(public))
    .field("created", JsonValue::Bool(created)))
}

fn cmd_status(home: &Path, args: Vec<String>) -> Result<CommandResult> {
    no_more(&args, "witness status")?;
    let mut human = String::new();
    let mut fields: Vec<(&'static str, JsonValue)> = Vec::new();

    // Witness role (read-only: never creates a key or identity).
    let witness = match (witness_id(home, false), load_witness_key(home, false)?) {
        (Ok(wid), Some((key, _))) => Some((wid, key)),
        _ => None,
    };
    match &witness {
        Some((wid, key)) => {
            let public = key_to_hex(&key.verifying_key());
            human.push_str(&format!(
                "witness role: initialized\n  witness id: {}\n  public key: {public}\n",
                wid.0.as_str()
            ));
            fields.push(("witness_id", JsonValue::str(wid.0.as_str())));
            fields.push(("public_key", JsonValue::str(public)));
            match PersistentWitnessJournal::open(wdir(home).join("journal"), wid.clone(), key) {
                Ok(journal) => {
                    let mut rows = Vec::new();
                    let mut ids = journal.tracked_identities();
                    ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                    human.push_str(&format!("  journal: {} identities\n", ids.len()));
                    for id in &ids {
                        if let Some(state) = journal.state_for(id) {
                            let epoch = state.issued_receipt().statement.observed_epoch;
                            human.push_str(&format!(
                                "    {} accepted sequence {} (observed epoch {epoch})\n",
                                id.as_str(),
                                state.accepted_sequence
                            ));
                            rows.push(JsonValue::Object(vec![
                                ("identity".into(), JsonValue::str(id.as_str())),
                                (
                                    "accepted_sequence".into(),
                                    JsonValue::num(state.accepted_sequence),
                                ),
                                (
                                    "policy_generation".into(),
                                    JsonValue::num(state.witness_policy_generation),
                                ),
                                ("observed_epoch".into(), JsonValue::num(epoch)),
                            ]));
                        }
                    }
                    fields.push(("journal_available", JsonValue::Bool(true)));
                    fields.push(("journal_identities", JsonValue::Array(rows)));
                }
                Err(e) => {
                    human.push_str(&format!("  journal: unavailable ({e})\n"));
                    fields.push(("journal_available", JsonValue::Bool(false)));
                    fields.push(("journal_error", JsonValue::str(e.to_string())));
                }
            }
        }
        None => {
            human.push_str("witness role: not initialized (run `mini witness init`)\n");
            fields.push(("witness_id", JsonValue::Null));
        }
    }

    // Verifier role.
    let trust = load_trust(home)?;
    let (receipts, unreadable) = load_receipts(home)?;
    let proofs = load_proofs(home)?;
    human.push_str(&format!(
        "verifier role:\n  pinned witnesses: {}\n  stored receipts: {} ({unreadable} unreadable)\n  equivocation proofs: {}\n",
        trust.len(),
        receipts.len(),
        proofs.len()
    ));
    for (id, key) in &trust {
        human.push_str(&format!("    {} {}\n", id.0.as_str(), key_to_hex(key)));
    }
    fields.push((
        "pinned_witnesses",
        JsonValue::Array(
            trust
                .iter()
                .map(|(id, key)| {
                    JsonValue::Object(vec![
                        ("witness_id".into(), JsonValue::str(id.0.as_str())),
                        ("public_key".into(), JsonValue::str(key_to_hex(key))),
                    ])
                })
                .collect(),
        ),
    ));
    fields.push(("stored_receipts", JsonValue::num(receipts.len() as u64)));
    fields.push(("unreadable_receipts", JsonValue::num(unreadable as u64)));
    fields.push(("equivocation_proofs", JsonValue::num(proofs.len() as u64)));
    match load_subject(home)? {
        Some(subject) => {
            let sn = subject.kel().events().last().map(|e| e.sn).unwrap_or(0);
            human.push_str(&format!(
                "  subject: {} at sequence {sn}\n",
                subject.did().as_str()
            ));
            fields.push(("subject", JsonValue::str(subject.did().as_str())));
        }
        None => fields.push(("subject", JsonValue::Null)),
    }
    human.push_str("current epoch: ");
    human.push_str(&format!("{} (hours since Unix epoch)\n", now_epoch()));
    fields.push(("current_epoch", JsonValue::num(now_epoch())));
    let mut result = CommandResult::new(human.trim_end().to_string());
    for (k, v) in fields {
        result = result.field(k, v);
    }
    Ok(result)
}

// ------------------------------------------------------------ freshness --

fn pin_path(home: &Path, scid: &str) -> PathBuf {
    wdir(home)
        .join("pins")
        .join(format!("{}.kel", digest_hex(scid.as_bytes())))
}

/// The verifier's persisted per-identity pin is the highest KEL it ever
/// evaluated; reloading it through `check_and_pin` re-verifies it.
fn load_pins(home: &Path, scid: &str) -> Result<FreshnessPins> {
    let mut pins = FreshnessPins::new();
    if let Some(bytes) = read_private(&pin_path(home, scid), 16 * 1024 * 1024)? {
        let kel = Kel::from_bytes(&bytes)
            .map_err(|_| refuse("witness_state_corrupt", "pinned KEL is corrupt"))?;
        pins.check_and_pin(&kel)
            .map_err(|_| refuse("witness_state_corrupt", "pinned KEL does not verify"))?;
    }
    Ok(pins)
}

fn freshness_result(report: &FreshnessReport, source: &str, unreadable: usize) -> CommandResult {
    let verdict = report.verdict.as_str();
    let headline = match report.verdict {
        FreshnessVerdict::Fresh => "KEL freshness: FRESH".to_string(),
        FreshnessVerdict::Stale => "KEL freshness: STALE -- do not rely on this KEL being current".to_string(),
        FreshnessVerdict::Unknown => "KEL freshness: UNKNOWN -- no sufficient witness evidence; do not rely on this KEL being current".to_string(),
        FreshnessVerdict::DuplicityDetected => "KEL freshness: DUPLICITY DETECTED -- do not trust this KEL head".to_string(),
    };
    let opt = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "-".into());
    let human = format!(
        "{headline}\n  reason: {}\n  source: {source}\n  identity: {}\n  head sequence: {}\n  witness policy: {} of {} (generation {})\n  valid receipts for head: {} (recent: {}, newest epoch {}, oldest epoch {})\n  ignored receipts: {}  unreadable files: {unreadable}\n  now epoch: {}  max age: {} epochs\n  note: first-slice, unaudited; not a decentralised witness network; no gossip",
        report.reason.as_str(),
        report.identity.as_ref().map(|d| d.as_str()).unwrap_or("-"),
        opt(report.head_sequence),
        opt(report.threshold.map(u64::from)),
        report.appointed_witnesses,
        opt(report.policy_generation),
        report.valid_receipts_for_head,
        report.recent_receipts_for_head,
        opt(report.newest_receipt_epoch),
        opt(report.oldest_receipt_epoch),
        report.ignored_receipts,
        report.now_epoch,
        report.max_epoch_age,
    );
    let num = |v: Option<u64>| v.map(JsonValue::num).unwrap_or(JsonValue::Null);
    CommandResult::new(human)
        .field("verdict", JsonValue::str(verdict))
        .field("fresh", JsonValue::Bool(report.verdict == FreshnessVerdict::Fresh))
        .field("reason", JsonValue::str(report.reason.as_str()))
        .field("source", JsonValue::str(source))
        .field(
            "identity",
            JsonValue::opt_str(report.identity.as_ref().map(|d| d.as_str())),
        )
        .field("head_sequence", num(report.head_sequence))
        .field("policy_generation", num(report.policy_generation))
        .field("threshold", num(report.threshold.map(u64::from)))
        .field("appointed_witnesses", JsonValue::num(report.appointed_witnesses as u64))
        .field(
            "valid_receipts_for_head",
            JsonValue::num(report.valid_receipts_for_head as u64),
        )
        .field(
            "recent_receipts_for_head",
            JsonValue::num(report.recent_receipts_for_head as u64),
        )
        .field("newest_receipt_epoch", num(report.newest_receipt_epoch))
        .field("oldest_receipt_epoch", num(report.oldest_receipt_epoch))
        .field("ignored_receipts", JsonValue::num(report.ignored_receipts as u64))
        .field("unreadable_receipt_files", JsonValue::num(unreadable as u64))
        .field("now_epoch", JsonValue::num(report.now_epoch))
        .field("max_epoch_age", JsonValue::num(report.max_epoch_age))
        .field(
            "note",
            JsonValue::str("first-slice and unaudited; not a decentralised witness network; no gossip; fresh means only what mini-witness-service::freshness documents"),
        )
}

/// `mini kel freshness`
pub fn cmd_freshness(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let kel_hex = flag(&mut args, "--kel-hex")?;
    let use_identity = bool_flag(&mut args, "--identity");
    let now = flag(&mut args, "--now-epoch")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--now-epoch must be a non-negative integer"))
        })
        .transpose()?
        .unwrap_or_else(now_epoch);
    let max_age = flag(&mut args, "--max-age")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--max-age must be a non-negative integer"))
        })
        .transpose()?
        .unwrap_or(DEFAULT_MAX_AGE_EPOCHS);
    let require_fresh = bool_flag(&mut args, "--require-fresh");
    no_more(&args, "kel freshness")?;
    if kel_hex.is_some() && use_identity {
        return Err(usage("--kel-hex and --identity are mutually exclusive"));
    }

    let (kel, source) = if let Some(text) = kel_hex {
        let bytes = crate::identity::hex_decode(text.trim())?;
        let kel = Kel::from_bytes(&bytes)
            .map_err(|e| refuse("kel_invalid", format!("not a KEL: {e}")))?;
        (kel, "kel-hex")
    } else if use_identity {
        (crate::identity::load(home)?.human.kel(), "home-identity")
    } else if let Some(subject) = load_subject(home)? {
        (subject.kel(), "witnessed-subject")
    } else {
        (crate::identity::load(home)?.human.kel(), "home-identity")
    };

    let _guard = state_lock(home)?;
    let trust = load_trust(home)?;
    let (receipts, unreadable) = load_receipts(home)?;
    let proofs = load_proofs(home)?;
    let mut pins = load_pins(home, kel.scid())?;
    let before = pins.pinned_sn(kel.scid());
    let resolve = resolver(trust);
    let report = evaluate_kel_freshness(
        &FreshnessInputs {
            kel: &kel,
            receipts: &receipts,
            equivocations: &proofs,
            resolve_witness_key: &resolve,
            now_epoch: now,
            max_epoch_age: max_age,
            known_controller_duplicity: false,
        },
        &mut pins,
    );
    // Advance the persisted pin only for a KEL that verified and was not
    // behind the existing pin.
    let advanced = pins.pinned_sn(kel.scid());
    if advanced.is_some() && advanced != before {
        write_private(&pin_path(home, kel.scid()), &kel.to_bytes())?;
    }

    if require_fresh && report.verdict != FreshnessVerdict::Fresh {
        return Err(refuse(
            "freshness_not_established",
            format!(
                "KEL freshness is {} ({}); --require-fresh refuses to proceed",
                report.verdict.as_str(),
                report.reason.as_str()
            ),
        ));
    }
    Ok(freshness_result(&report, source, unreadable))
}

// ------------------------------------------- R9: gate and false attestation --

fn false_attestation_dir(home: &Path) -> PathBuf {
    wdir(home).join("false-attestation")
}

fn margin_flag(args: &mut Vec<String>) -> Result<u64> {
    Ok(flag(args, "--margin")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--margin must be a non-negative integer"))
        })
        .transpose()?
        .unwrap_or(FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS))
}

fn decode_proof_hex(text: &str) -> Result<FalseAttestationProof> {
    let bytes = crate::identity::hex_decode(text.trim())?;
    FalseAttestationProof::decode(&bytes)
        .map_err(|e| refuse("false_attestation_invalid", format!("not a proof: {e}")))
}

/// Equivocation proofs this home holds, as a did-mini registry.
///
/// A proof counts only if it verifies under the CURRENTLY pinned key for its
/// witness (as `mini_witness_service::freshness` does); a proof signed under
/// a since-replaced pin is ignored and counted, never trusted.
fn duplicity_registry(home: &Path) -> Result<(DuplicityRegistry, usize)> {
    let resolve = resolver(load_trust(home)?);
    let mut dup = DuplicityRegistry::new();
    let mut ignored = 0usize;
    for proof in load_proofs(home)? {
        if resolve(&proof.witness_id).is_some_and(|k| proof.verify(&k).is_ok()) {
            dup.record_witness_equivocation(proof);
        } else {
            ignored += 1;
        }
    }
    Ok((dup, ignored))
}

/// Replays every stored proof through `record` (re-verifying each).
/// Fail closed: a stored proof that no longer verifies refuses evaluation
/// rather than silently dropping a consequence.
fn load_false_attestations(
    home: &Path,
    dup: &DuplicityRegistry,
) -> Result<FalseAttestationRegistry> {
    let resolve = resolver(load_trust(home)?);
    let mut reg = FalseAttestationRegistry::new();
    // Load bounds match the registry's own: identities x proofs per identity,
    // and the decoder's per-proof size limit, so anything `record` accepted
    // and persisted can be reloaded.
    for bytes in list_files_limited(
        &false_attestation_dir(home),
        "proof",
        did_mini::FALSE_ATTESTATION_MAX_IDENTITIES * did_mini::FALSE_ATTESTATION_MAX_PER_IDENTITY,
        did_mini::FALSE_ATTESTATION_MAX_PROOF_BYTES as u64,
    )? {
        let proof = FalseAttestationProof::decode(&bytes).map_err(|_| {
            refuse(
                "witness_state_corrupt",
                "a stored false-attestation proof is undecodable",
            )
        })?;
        reg.record(
            proof,
            FALSE_ATTESTATION_MIN_SKEW_MARGIN_EPOCHS,
            &resolve,
            dup,
        )
        .map_err(|e| {
            refuse(
                "witness_state_corrupt",
                format!("a stored false-attestation proof no longer verifies: {e}"),
            )
        })?;
    }
    Ok(reg)
}

fn cmd_false_attestation(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let sub = take_first(&mut args, "witness false-attestation")?;
    match sub.as_str() {
        "verify" | "record" => {
            let proof_hex =
                flag(&mut args, "--proof-hex")?.ok_or_else(|| usage("--proof-hex is required"))?;
            let margin = margin_flag(&mut args)?;
            no_more(&args, "witness false-attestation")?;
            let proof = decode_proof_hex(&proof_hex)?;
            let _guard = state_lock(home)?;
            let resolve = resolver(load_trust(home)?);
            let (dup, _) = duplicity_registry(home)?;
            let identity = proof.attestation.identity.clone();
            let witness = proof.attestation.witness_id.0.clone();
            if sub == "verify" {
                proof.verify(margin, &resolve).map_err(|e| {
                    refuse("false_attestation_not_proven", format!("no proof: {e}"))
                })?;
                return Ok(CommandResult::new(format!(
                    "VALID false-attestation proof against {}: witness {} has a receipt inside the claimed unreachability window. Consequence if recorded: assurance capped at direct; dead-witness recovery refused. This does NOT prove any other claim true or false.",
                    identity.as_str(),
                    witness.as_str()
                ))
                .field("valid", JsonValue::Bool(true))
                .field("identity", JsonValue::str(identity.as_str()))
                .field("witness", JsonValue::str(witness.as_str()))
                .field("margin_epochs", JsonValue::num(margin)));
            }
            let mut reg = load_false_attestations(home, &dup)?;
            let id = digest_hex(&proof.id());
            let encoded = proof.encode();
            let outcome = reg.record(proof, margin, &resolve, &dup).map_err(|e| {
                refuse("false_attestation_not_proven", format!("not recorded: {e}"))
            })?;
            if outcome == RecordOutcome::Recorded {
                write_private(
                    &false_attestation_dir(home).join(format!("{id}.proof")),
                    &encoded,
                )?;
            }
            Ok(CommandResult::new(format!(
                "false-attestation proof against {}: {}",
                identity.as_str(),
                if outcome == RecordOutcome::Recorded {
                    "recorded"
                } else {
                    "already known"
                }
            ))
            .field("identity", JsonValue::str(identity.as_str()))
            .field(
                "outcome",
                JsonValue::str(if outcome == RecordOutcome::Recorded {
                    "recorded"
                } else {
                    "already_known"
                }),
            )
            .field("proofs_held", JsonValue::num(reg.len() as u64)))
        }
        "status" => {
            no_more(&args, "witness false-attestation status")?;
            let _guard = state_lock(home)?;
            let (dup, _) = duplicity_registry(home)?;
            let reg = load_false_attestations(home, &dup)?;
            Ok(CommandResult::new(format!(
                "false-attestation proofs held: {} across {} identit(ies)",
                reg.len(),
                reg.identities()
            ))
            .field("proofs", JsonValue::num(reg.len() as u64))
            .field("identities", JsonValue::num(reg.identities() as u64)))
        }
        other => Err(usage(format!(
            "unknown `witness false-attestation` subcommand: {other:?}"
        ))),
    }
}

fn parse_level(text: &str) -> Result<KelAssurance> {
    match text {
        "direct" => Ok(KelAssurance::Direct),
        "pinned" => Ok(KelAssurance::Pinned),
        "witnessed" => Ok(KelAssurance::Witnessed),
        "witnessed-recent" => Ok(KelAssurance::WitnessedRecent),
        _ => Err(usage(
            "--require must be one of direct, pinned, witnessed, witnessed-recent",
        )),
    }
}

fn level_name(level: KelAssurance) -> &'static str {
    match level {
        KelAssurance::Direct => "direct",
        KelAssurance::Pinned => "pinned",
        KelAssurance::Witnessed => "witnessed",
        KelAssurance::WitnessedRecent => "witnessed-recent",
        KelAssurance::DuplicityDetected => "duplicity-detected",
    }
}

/// A certificate for exactly the KEL's head from stored receipts whose
/// witness key this home pinned. Evidence only: did-mini re-verifies it
/// against the policy the KEL itself declares.
fn stored_certificate(
    kel: &Kel,
    receipts: &[WitnessReceipt],
    resolve: &dyn Fn(&WitnessId) -> Option<VerifyingKey>,
) -> Option<WitnessedEventCertificate> {
    let policy = kel.declared_witness_policy()?;
    let head = kel.events().last()?;
    let digest = head.digest();
    // Every valid candidate for this exact head, freshest first; then only
    // as many distinct witnesses as the threshold needs, so an unneeded
    // stale receipt can never turn a recent quorum into a merely witnessed one.
    let mut candidates: Vec<&WitnessReceipt> = receipts
        .iter()
        .filter(|r| {
            let s = &r.statement;
            s.identity == kel.did()
                && s.sequence == head.sn
                && s.event_digest == digest
                && s.witness_policy_generation == policy.generation
                && policy.contains(&s.witness_id)
                && resolve(&s.witness_id).is_some_and(|k| r.verify(&k).is_ok())
        })
        .collect();
    candidates.sort_by_key(|r| std::cmp::Reverse(r.statement.observed_epoch));
    let mut chosen: Vec<WitnessReceipt> = Vec::new();
    for r in candidates {
        if chosen.len() >= usize::from(policy.threshold) {
            break;
        }
        if chosen
            .iter()
            .any(|c| c.statement.witness_id == r.statement.witness_id)
        {
            continue;
        }
        chosen.push(r.clone());
    }
    // Partial evidence must not suppress a lower level the KEL otherwise
    // meets: supply a certificate only once the declared threshold is met.
    if chosen.len() < usize::from(policy.threshold) {
        return None;
    }
    WitnessedEventCertificate::assemble(kel.did(), head.sn, digest, policy.generation, chosen).ok()
}

/// `mini kel gate --require LEVEL ...` (R9, D-0740)
pub fn cmd_gate(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    let required = parse_level(
        &flag(&mut args, "--require")?.ok_or_else(|| usage("kel gate requires --require LEVEL"))?,
    )?;
    let kel_hex = flag(&mut args, "--kel-hex")?;
    let use_identity = bool_flag(&mut args, "--identity");
    let now = flag(&mut args, "--now-epoch")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--now-epoch must be a non-negative integer"))
        })
        .transpose()?
        .unwrap_or_else(now_epoch);
    let max_age = flag(&mut args, "--max-age")?
        .map(|s| {
            s.parse::<u64>()
                .map_err(|_| usage("--max-age must be a non-negative integer"))
        })
        .transpose()?
        .unwrap_or(DEFAULT_MAX_AGE_EPOCHS);
    let refuse_proven = bool_flag(&mut args, "--refuse-proven-false-attesters");
    no_more(&args, "kel gate")?;
    if kel_hex.is_some() && use_identity {
        return Err(usage("--kel-hex and --identity are mutually exclusive"));
    }
    let kel = if let Some(text) = kel_hex {
        let bytes = crate::identity::hex_decode(text.trim())?;
        Kel::from_bytes(&bytes).map_err(|e| refuse("kel_invalid", format!("not a KEL: {e}")))?
    } else if use_identity {
        crate::identity::load(home)?.human.kel()
    } else if let Some(subject) = load_subject(home)? {
        subject.kel()
    } else {
        crate::identity::load(home)?.human.kel()
    };
    let mut policy = AssurancePolicy::new(required, now, max_age)
        .map_err(|e| usage(format!("bad policy: {e}")))?;
    policy.refuse_proven_false_attesters = refuse_proven;

    let _guard = state_lock(home)?;
    let trust = load_trust(home)?;
    let (receipts, _) = load_receipts(home)?;
    let (dup, ignored_proofs) = duplicity_registry(home)?;
    let fa = load_false_attestations(home, &dup)?;
    let mut pins = load_pins(home, kel.scid())?;
    let before = pins.pinned_sn(kel.scid());
    let resolve = resolver(trust);
    let certificate = stored_certificate(&kel, &receipts, &resolve);
    let evidence = certificate.as_ref().map(|certificate| WitnessEvidence {
        certificate,
        resolve_witness_key: &resolve,
        now_epoch: now,
        max_epoch_age: max_age,
    });
    let decision = evaluate_assurance_gate(
        &policy,
        &kel,
        VerifierState {
            pins: &mut pins,
            duplicity: &dup,
            false_attestations: &fa,
        },
        evidence,
    );
    let advanced = pins.pinned_sn(kel.scid());
    if advanced.is_some() && advanced != before {
        write_private(&pin_path(home, kel.scid()), &kel.to_bytes())?;
    }
    match decision {
        GateDecision::Admit(actual) => Ok(CommandResult::new(format!(
            "assurance gate: ADMIT (required {}, established {})",
            level_name(required),
            level_name(actual)
        ))
        .field("decision", JsonValue::str("admit"))
        .field("required", JsonValue::str(level_name(required)))
        .field("assurance", JsonValue::str(level_name(actual)))
        .field(
            "ignored_equivocation_proofs",
            JsonValue::num(ignored_proofs as u64),
        )
        .field("identity", JsonValue::str(kel.did().as_str()))),
        GateDecision::Refuse(r) => Err(refuse(
            r.reason.code(),
            format!(
                "assurance gate: REFUSE {} (required {}): {:?}",
                r.identity.as_str(),
                level_name(required),
                r.reason
            ),
        )),
    }
}

// ------------------------------------------------------------- dispatch --

fn take_first(args: &mut Vec<String>, context: &str) -> Result<String> {
    if args.is_empty() {
        return Err(usage(format!("{context}: missing subcommand")));
    }
    Ok(args.remove(0))
}

fn flag(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    let Some(pos) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    if pos + 1 >= args.len() {
        return Err(usage(format!("{name} requires a value")));
    }
    args.remove(pos);
    Ok(Some(args.remove(pos)))
}

fn flag_multi(args: &mut Vec<String>, name: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    while let Some(v) = flag(args, name)? {
        out.push(v);
    }
    Ok(out)
}

fn bool_flag(args: &mut Vec<String>, name: &str) -> bool {
    match args.iter().position(|a| a == name) {
        Some(pos) => {
            args.remove(pos);
            true
        }
        None => false,
    }
}

fn no_more(args: &[String], context: &str) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(usage(format!("{context}: unexpected arguments {args:?}")))
    }
}

/// `mini witness ...`
pub fn dispatch(home: &Path, mut args: Vec<String>, json: bool) -> Result<String> {
    let sub = take_first(&mut args, "witness")?;
    let result = match sub.as_str() {
        "init" => cmd_init(home, args),
        "status" => cmd_status(home, args),
        "serve" => cmd_serve(home, args),
        "trust" => cmd_trust(home, args),
        "subject" => cmd_subject(home, args),
        "submit" => cmd_submit(home, args),
        "fetch" => cmd_fetch(home, args),
        "import-receipt" => cmd_import_receipt(home, args),
        "false-attestation" => cmd_false_attestation(home, args),
        other => Err(usage(format!("unknown `witness` subcommand: {other:?}"))),
    }?;
    Ok(result.render(json, &format!("witness.{sub}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_files_limited_reads_what_the_default_limit_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![7u8; 100 * 1024];
        write_private(&dir.path().join("a.proof"), &big).unwrap();
        // The 64 KiB default refuses a 100 KiB record; the proof-specific
        // limit (the decoder's own bound) reads it back.
        assert!(list_files(dir.path(), "proof", 8).is_err());
        let got = list_files_limited(
            dir.path(),
            "proof",
            8,
            did_mini::FALSE_ATTESTATION_MAX_PROOF_BYTES as u64,
        )
        .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), big.len());
    }

    #[test]
    fn stored_certificate_waits_for_the_declared_threshold() {
        let w1 = Controller::incept_single().unwrap().did();
        let w2 = Controller::incept_single().unwrap().did();
        let k1 = SigningKey::generate().unwrap();
        let mut c = Controller::incept_single().unwrap();
        c.appoint_witnesses(vec![w1.clone(), w2.clone()], 2)
            .unwrap();
        let kel = c.kel();
        let r1 = match did_mini::WitnessJournal::new()
            .observe_declared(&kel, WitnessId(w1.clone()), &k1, 10)
            .unwrap()
        {
            did_mini::WitnessObservation::Accepted(r) => r,
            o => panic!("{o:?}"),
        };
        let vk = k1.verifying_key();
        let resolve = move |id: &WitnessId| (id.0 == w1).then(|| vk.clone());
        // One valid receipt of a two-witness threshold: no certificate, so a
        // lower level the KEL meets is not suppressed by partial evidence.
        assert!(stored_certificate(&kel, &[r1], &resolve).is_none());
    }

    fn one_of_two_fixture() -> (Kel, WitnessId, SigningKey, WitnessId, SigningKey) {
        let w1 = WitnessId(Controller::incept_single().unwrap().did());
        let w2 = WitnessId(Controller::incept_single().unwrap().did());
        let mut c = Controller::incept_single().unwrap();
        c.appoint_witnesses(vec![w1.0.clone(), w2.0.clone()], 1)
            .unwrap();
        (
            c.kel(),
            w1,
            SigningKey::generate().unwrap(),
            w2,
            SigningKey::generate().unwrap(),
        )
    }

    fn receipt_at(kel: &Kel, w: &WitnessId, k: &SigningKey, epoch: u64) -> WitnessReceipt {
        match did_mini::WitnessJournal::new()
            .observe_declared(kel, w.clone(), k, epoch)
            .unwrap()
        {
            did_mini::WitnessObservation::Accepted(r) => r,
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn a_stale_second_receipt_does_not_change_a_recent_quorum_gate_result() {
        let (kel, w1, k1, w2, k2) = one_of_two_fixture();
        let (v1, v2) = (k1.verifying_key(), k2.verifying_key());
        let (i1, i2) = (w1.clone(), w2.clone());
        let resolve = move |id: &WitnessId| {
            if *id == i1 {
                Some(v1.clone())
            } else if *id == i2 {
                Some(v2.clone())
            } else {
                None
            }
        };
        let fresh = receipt_at(&kel, &w1, &k1, 995);
        let stale = receipt_at(&kel, &w2, &k2, 100);
        let level = |receipts: &[WitnessReceipt]| {
            let cert = stored_certificate(&kel, receipts, &resolve).expect("threshold met");
            let ev = WitnessEvidence {
                certificate: &cert,
                resolve_witness_key: &resolve,
                now_epoch: 1000,
                max_epoch_age: 10,
            };
            let policy = AssurancePolicy::new(KelAssurance::WitnessedRecent, 1000, 10).unwrap();
            evaluate_assurance_gate(
                &policy,
                &kel,
                VerifierState {
                    pins: &mut FreshnessPins::new(),
                    duplicity: &DuplicityRegistry::new(),
                    false_attestations: &FalseAttestationRegistry::new(),
                },
                Some(ev),
            )
        };
        let before = level(std::slice::from_ref(&fresh));
        assert_eq!(before, GateDecision::Admit(KelAssurance::WitnessedRecent));
        // Importing the older valid receipt (either order) changes nothing.
        assert_eq!(level(&[fresh.clone(), stale.clone()]), before);
        assert_eq!(level(&[stale, fresh]), before);
    }

    #[test]
    fn equivocation_proofs_count_only_under_the_currently_pinned_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let (kel, w1, k1, _w2, _k2) = one_of_two_fixture();
        let ra = receipt_at(&kel, &w1, &k1, 10);
        let mut st = ra.statement.clone();
        st.event_digest = vec![0x1e, 0x20, 7];
        let rb = did_mini::sign_witness_receipt(st, &k1);
        let proof = WitnessEquivocationProof::assemble(ra, rb).unwrap();
        ensure_dir(&proofs_dir(&home)).unwrap();
        write_private(&proofs_dir(&home).join("a.proof"), &proof.encode()).unwrap();

        save_trust(&home, &[(w1.clone(), k1.verifying_key())]).unwrap();
        let (dup, ignored) = duplicity_registry(&home).unwrap();
        assert!(dup.witness_equivocation_for(&w1).is_some());
        assert_eq!(ignored, 0);

        // The operator corrects the pin: the old-key proof is no longer trusted.
        let k_new = SigningKey::generate().unwrap();
        save_trust(&home, &[(w1.clone(), k_new.verifying_key())]).unwrap();
        let (dup, ignored) = duplicity_registry(&home).unwrap();
        assert!(dup.witness_equivocation_for(&w1).is_none());
        assert_eq!(ignored, 1);

        // A proof valid under the current pin still counts.
        let ra = receipt_at(&kel, &w1, &k_new, 10);
        let mut st = ra.statement.clone();
        st.event_digest = vec![0x1e, 0x20, 8];
        let rb = did_mini::sign_witness_receipt(st, &k_new);
        let good = WitnessEquivocationProof::assemble(ra, rb).unwrap();
        write_private(&proofs_dir(&home).join("b.proof"), &good.encode()).unwrap();
        let (dup, ignored) = duplicity_registry(&home).unwrap();
        assert!(dup.witness_equivocation_for(&w1).is_some());
        assert_eq!(ignored, 1);
    }

    #[test]
    fn an_over_limit_subject_advance_is_refused_and_persisted_state_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let mut subject = Controller::incept_single().unwrap();
        subject
            .appoint_witnesses(vec![Controller::incept_single().unwrap().did()], 1)
            .unwrap();
        // 2 events so far; fill to exactly the 1024-event bound.
        for i in 0..1022u32 {
            let mut anchor = [0u8; 32];
            anchor[..4].copy_from_slice(&i.to_be_bytes());
            subject.interact(vec![anchor]).unwrap();
        }
        assert_eq!(subject.kel().events().len(), 1024);
        save_subject(&home, &subject).unwrap();
        subject.interact(vec![[9u8; 32]]).unwrap();
        let err = save_subject(&home, &subject).unwrap_err();
        assert_eq!(err.error_code(), "subject_kel_limit");
        let reloaded = load_subject(&home).unwrap().unwrap();
        assert_eq!(reloaded.kel().events().len(), 1024);
    }

    #[test]
    fn a_full_proof_store_refuses_before_publishing_and_stays_readable() {
        use did_mini::{sign_witness_receipt, WitnessReceiptStatement, WitnessReceiptVersion};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let wkey = SigningKey::generate().unwrap();
        let wid = WitnessId(Controller::incept_single().unwrap().did());
        save_trust(&home, &[(wid.clone(), wkey.verifying_key())]).unwrap();
        let mut subject = Controller::incept_single().unwrap();
        subject.appoint_witnesses(vec![wid.0.clone()], 1).unwrap();
        let kel = subject.kel();
        let event = &kel.events()[1];
        let base = WitnessReceiptStatement {
            version: WitnessReceiptVersion::V1,
            identity: kel.did(),
            sequence: event.sn,
            event_digest: event.digest(),
            prior_event_digest: Some(event.prior.clone()),
            event_kind: (&event.kind).into(),
            witness_policy_generation: 1,
            witness_id: wid.clone(),
            observed_epoch: 10,
        };
        let sign = |digest: Vec<u8>| {
            let mut st = base.clone();
            st.event_digest = digest;
            sign_witness_receipt(st, &wkey)
        };
        let r0 = sign(event.digest());
        let r1 = sign(vec![0x1e, 0x20, 1]);
        let r2 = sign(vec![0x1e, 0x20, 2]);
        assert_eq!(store_receipt_capped(&home, &r0, 1).unwrap(), Stored::New);
        assert_eq!(
            store_receipt_capped(&home, &r1, 1).unwrap(),
            Stored::Equivocation
        );
        let err = store_receipt_capped(&home, &r2, 1).unwrap_err();
        assert_eq!(err.error_code(), "witness_state_full");
        assert_eq!(load_receipts(&home).unwrap().0.len(), 2, "r2 not stored");
        assert_eq!(load_proofs(&home).unwrap().len(), 1, "still readable");
    }

    #[test]
    fn concurrent_first_run_key_creation_yields_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let h = home.clone();
                std::thread::spawn(move || {
                    let (k, _) = load_witness_key(&h, true).unwrap().unwrap();
                    key_to_hex(&k.verifying_key())
                })
            })
            .collect();
        let keys: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(keys.windows(2).all(|w| w[0] == w[1]), "{keys:?}");
    }
}
