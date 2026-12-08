//! The durable evidence store.
//!
//! Layout under one directory (all writes go through `mini-durable`):
//!
//! ```text
//! standing.lock            stable lock file, never unlinked
//! vouches/<id>.vouch       one verified bundle per file, named by its id
//! revocations/<id>.rev     one signed withdrawal per withdrawn vouch
//! offers/<nonce>.offer     offers this device issued and has not yet used
//! seeds.list               device-local trust anchors, one DID per line
//! ```
//!
//! **Crash safety.** Every record is one file written with
//! `mini_durable::atomic_replace` (flushed temporary, atomic rename, directory
//! barrier) under an exclusive OS lock, so a crash leaves either the old state
//! or the whole new record, never half of one. There is no index and no
//! multi-file transaction: the set of files *is* the state, and every load
//! re-verifies every record, so a truncated, edited or planted file is counted
//! as unreadable and contributes nothing rather than being trusted.
//! `unreadable` is reported, never silently dropped.
//!
//! **Replay.** A vouch's two nonces are checked against every stored vouch
//! (withdrawn ones included) before it is accepted, and an identical vouch is
//! refused by id. Withdrawing a vouch never frees its nonces.
//!
//! **Honest limits.** The store verifies each bundle against the key event logs
//! the bundle carries; it does not fetch newer logs, so a device revoked after
//! the bundle was made is invisible here (the M3 freshness gap). Whole-directory
//! rollback by someone with write access cannot be detected. Bounds: at most
//! [`MAX_VOUCHES`] vouches, [`MAX_SEEDS`] seeds, [`MAX_PENDING_OFFERS`] offers.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use did_mini::Did;
use mini_uniqueness::{ReplayGuard, VouchVerdict};

use crate::book::{compute_book, BetaStandingPolicy, StandingBook};
use crate::error::{Result, StandingError};
use crate::vouch::{VouchBundle, VouchId, VouchOffer, VouchRevocation, MAX_ARTIFACT_BYTES};

/// Most vouches a store holds.
pub const MAX_VOUCHES: usize = 2048;
/// Most trust anchors a store holds.
pub const MAX_SEEDS: usize = 256;
/// Most unanswered offers a store remembers.
pub const MAX_PENDING_OFFERS: usize = 64;
/// How long an issued offer stays pending before a later offer may purge it.
pub const OFFER_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// How far past "now" a vouch's own timestamp may claim to be.
pub const MAX_FUTURE_SKEW_MS: u64 = 24 * 60 * 60 * 1000;

/// An in-memory set of seen `(device, nonce)` pairs. Rebuilt from the stored
/// vouches on every operation, so it is never a second source of truth.
#[derive(Debug, Default)]
pub(crate) struct SetGuard(HashSet<(String, [u8; 32])>);

impl ReplayGuard for SetGuard {
    fn is_seen(&self, device: &Did, nonce: &[u8; 32]) -> bool {
        self.0.contains(&(device.as_str().to_string(), *nonce))
    }
    fn check_and_record(&mut self, device: &Did, nonce: &[u8; 32]) -> bool {
        self.0.insert((device.as_str().to_string(), *nonce))
    }
}

/// One stored, re-verified vouch.
#[derive(Debug, Clone)]
pub struct StoredVouch {
    /// Its id.
    pub id: VouchId,
    /// The bundle.
    pub bundle: VouchBundle,
    /// The verified identity-root pair and time.
    pub verdict: VouchVerdict,
    /// When it was withdrawn, if it was.
    pub revoked_at_ms: Option<u64>,
    /// A withdrawal file exists for this vouch but is truncated, mis-named or
    /// fails verification. Its content (and so its time) cannot be trusted, so
    /// [`StandingStore::book`] fails closed and never counts this vouch.
    pub withdrawal_damaged: bool,
}

/// Everything readable in a store.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// Re-verified vouches, ordered by id.
    pub vouches: Vec<StoredVouch>,
    /// Files that did not decode, verify, or match their name; they count for nothing.
    pub unreadable: usize,
}

/// What a successful import produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// The vouch id.
    pub id: VouchId,
    /// The two identity roots and the time.
    pub verdict: VouchVerdict,
}

/// A handle on one standing directory. Cheap to construct; holds no open files.
#[derive(Debug, Clone)]
pub struct StandingStore {
    dir: PathBuf,
}

fn io(e: std::io::Error) -> StandingError {
    StandingError::Io(e.to_string())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(io)?;
    if !meta.is_file() {
        return Err(StandingError::Malformed("not a regular file"));
    }
    if meta.len() > MAX_ARTIFACT_BYTES as u64 {
        return Err(StandingError::TooLarge("stored file"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path)
        .map_err(io)?
        .take(MAX_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    Ok(bytes)
}

/// `<64 hex>.<ext>` file names in `dir`, sorted. A missing directory is empty.
fn names(dir: &Path, ext: &str) -> Result<Vec<(String, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(e)),
    };
    let suffix = format!(".{ext}");
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(&suffix) {
            if stem.len() == 64 && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                out.push((stem.to_string(), entry.path()));
            }
        }
    }
    out.sort();
    Ok(out)
}

impl StandingStore {
    /// A handle on `dir`. Nothing is created until something is written, so a
    /// reader can point at a directory that does not exist yet (it reads as empty).
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        StandingStore { dir: dir.into() }
    }

    /// The directory this store lives in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn vouch_path(&self, id: &VouchId) -> PathBuf {
        self.dir
            .join("vouches")
            .join(format!("{}.vouch", id.to_hex()))
    }

    fn rev_path(&self, id: &VouchId) -> PathBuf {
        self.dir
            .join("revocations")
            .join(format!("{}.rev", id.to_hex()))
    }

    fn offer_path(&self, nonce: &[u8; 32]) -> PathBuf {
        self.dir
            .join("offers")
            .join(format!("{}.offer", crate::wire::to_hex(nonce)))
    }

    fn seeds_path(&self) -> PathBuf {
        self.dir.join("seeds.list")
    }

    fn lock(&self) -> Result<fs::File> {
        for sub in ["vouches", "revocations", "offers"] {
            mini_durable::create_dir_all(&self.dir.join(sub)).map_err(io)?;
        }
        mini_durable::lock_exclusive(&self.dir.join("standing.lock")).map_err(io)
    }

    fn write_new(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        if fs::symlink_metadata(path).is_ok() {
            return Err(StandingError::Replay);
        }
        mini_durable::atomic_replace(path, bytes).map_err(io)
    }

    /// Read and re-verify every record. Does not take the lock: each record is
    /// published atomically, so a concurrent writer is seen as old-or-new.
    pub fn load(&self) -> Result<Loaded> {
        self.load_with_guard().map(|(loaded, _)| loaded)
    }

    fn load_with_guard(&self) -> Result<(Loaded, SetGuard)> {
        let mut guard = SetGuard::default();
        let mut loaded = Loaded::default();
        for (stem, path) in names(&self.dir.join("vouches"), "vouch")? {
            let Ok(bytes) = read_bounded(&path) else {
                loaded.unreadable += 1;
                continue;
            };
            let Ok(bundle) = VouchBundle::decode(&bytes) else {
                loaded.unreadable += 1;
                continue;
            };
            let id = bundle.id();
            if id.to_hex() != stem {
                loaded.unreadable += 1;
                continue;
            }
            match bundle.verify(&mut guard) {
                Ok(verdict) => loaded.vouches.push(StoredVouch {
                    id,
                    bundle,
                    verdict,
                    revoked_at_ms: None,
                    withdrawal_damaged: false,
                }),
                Err(_) => loaded.unreadable += 1,
            }
        }
        for (stem, path) in names(&self.dir.join("revocations"), "rev")? {
            let revocation = read_bounded(&path)
                .and_then(|bytes| VouchRevocation::decode(&bytes))
                .ok()
                .filter(|r| r.vouch.to_hex() == stem);
            let mut good = false;
            if let Some(revocation) = &revocation {
                if let Some(v) = loaded.vouches.iter_mut().find(|v| v.id == revocation.vouch) {
                    if revocation.verify_against(&v.bundle).is_ok() {
                        v.revoked_at_ms = Some(revocation.at_ms);
                        good = true;
                    }
                }
            }
            if !good {
                loaded.unreadable += 1;
                // Fail closed: damaged withdrawal evidence must never restore a
                // vouch, so mark the vouch the file is named for.
                if let Some(v) = loaded.vouches.iter_mut().find(|v| v.id.to_hex() == stem) {
                    v.withdrawal_damaged = true;
                }
            }
        }
        Ok((loaded, guard))
    }

    /// Verify and durably store a vouch bundle.
    ///
    /// Refused (nothing written): malformed or oversized input; a bundle that
    /// does not verify (forged signature, wrong key log, revoked or
    /// non-`ATTEST` device); an identity root vouching for itself; a vouch
    /// already stored or reusing a stored nonce (replay); a vouch dated more
    /// than [`MAX_FUTURE_SKEW_MS`] ahead of `now_ms`; or a full store.
    pub fn import_vouch(&self, bytes: &[u8], now_ms: u64) -> Result<Imported> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(StandingError::TooLarge("artifact"));
        }
        let bundle = VouchBundle::decode(bytes)?;
        let id = bundle.id();
        let _lock = self.lock()?;
        let (loaded, mut guard) = self.load_with_guard()?;
        if fs::symlink_metadata(self.vouch_path(&id)).is_ok()
            || loaded.vouches.iter().any(|v| v.id == id)
        {
            return Err(StandingError::Replay);
        }
        if loaded.vouches.len() + loaded.unreadable >= MAX_VOUCHES {
            return Err(StandingError::StoreFull);
        }
        if bundle.fields.asserted_at_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(StandingError::FutureDated);
        }
        let verdict = bundle.verify(&mut guard)?;
        // Stored in canonical form, not as the caller's bytes.
        self.write_new(&self.vouch_path(&id), &bundle.encode())?;
        Ok(Imported { id, verdict })
    }

    /// Verify and store a withdrawal of a stored vouch. A withdrawal for a vouch
    /// this store has not seen is refused rather than parked.
    pub fn import_revocation(&self, bytes: &[u8]) -> Result<VouchId> {
        let revocation = VouchRevocation::decode(bytes)?;
        let _lock = self.lock()?;
        let (loaded, _) = self.load_with_guard()?;
        let stored = loaded
            .vouches
            .iter()
            .find(|v| v.id == revocation.vouch)
            .ok_or(StandingError::UnknownVouch)?;
        if stored.revoked_at_ms.is_some()
            || fs::symlink_metadata(self.rev_path(&revocation.vouch)).is_ok()
        {
            return Err(StandingError::AlreadyRevoked);
        }
        revocation.verify_against(&stored.bundle)?;
        self.write_new(&self.rev_path(&revocation.vouch), &revocation.encode())?;
        Ok(revocation.vouch)
    }

    /// Remember an offer this device issued, so it will sign only for it later.
    pub fn record_offer(&self, offer: &VouchOffer, now_ms: u64) -> Result<()> {
        let _lock = self.lock()?;
        let mut pending = names(&self.dir.join("offers"), "offer")?;
        // Purge expired (or unreadable) offers first so abandoned ones cannot
        // fill the store forever. Purging only makes a late `finish` fail with
        // UnknownOffer; it never grants anything.
        pending.retain(|(_, path)| {
            let issued = read_bounded(path)
                .ok()
                .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
                .map(u64::from_be_bytes);
            let expired = issued.map_or(true, |at| now_ms.saturating_sub(at) > OFFER_TTL_MS);
            if expired {
                let _ = mini_durable::remove_file(path);
            }
            !expired
        });
        if pending.len() >= MAX_PENDING_OFFERS {
            return Err(StandingError::StoreFull);
        }
        self.write_new(&self.offer_path(&offer.party.nonce), &now_ms.to_be_bytes())
    }

    /// Whether this device issued an offer with this nonce and has not used it.
    pub fn offer_is_pending(&self, nonce: &[u8; 32]) -> bool {
        fs::symlink_metadata(self.offer_path(nonce)).is_ok_and(|m| m.is_file())
    }

    /// Mark an offer used. Refuses a nonce this device never issued.
    pub fn consume_offer(&self, nonce: &[u8; 32]) -> Result<()> {
        let _lock = self.lock()?;
        if !self.offer_is_pending(nonce) {
            return Err(StandingError::UnknownOffer);
        }
        mini_durable::remove_file(&self.offer_path(nonce)).map_err(io)
    }

    /// Drop every pending offer (explicit cancel). Returns how many were removed.
    pub fn cancel_offers(&self) -> Result<usize> {
        let _lock = self.lock()?;
        let mut removed = 0;
        for (_, path) in names(&self.dir.join("offers"), "offer")? {
            mini_durable::remove_file(&path).map_err(io)?;
            removed += 1;
        }
        Ok(removed)
    }

    /// The canonical bytes of a stored vouch, for re-export.
    pub fn vouch_bytes(&self, id: &VouchId) -> Result<Vec<u8>> {
        let loaded = self.load()?;
        loaded
            .vouches
            .iter()
            .find(|v| v.id == *id)
            .map(|v| v.bundle.encode())
            .ok_or(StandingError::UnknownVouch)
    }

    /// The canonical bytes of a stored, verified withdrawal, for re-export.
    pub fn revocation_bytes(&self, id: &VouchId) -> Result<Vec<u8>> {
        let loaded = self.load()?;
        let stored = loaded
            .vouches
            .iter()
            .find(|v| v.id == *id)
            .ok_or(StandingError::UnknownVouch)?;
        if stored.revoked_at_ms.is_none() {
            return Err(StandingError::UnknownVouch);
        }
        let bytes = read_bounded(&self.rev_path(id))?;
        VouchRevocation::decode(&bytes)?.verify_against(&stored.bundle)?;
        Ok(bytes)
    }

    /// The device-local trust anchors.
    pub fn seeds(&self) -> Result<Vec<Did>> {
        let bytes = match read_bounded(&self.seeds_path()) {
            Ok(bytes) => bytes,
            Err(StandingError::Io(_)) if !self.seeds_path().exists() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| StandingError::Malformed("seeds file is not text"))?;
        let mut out: Vec<Did> = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let did = Did::parse(line).map_err(|_| StandingError::Malformed("bad seed id"))?;
            if !out.contains(&did) {
                out.push(did);
            }
        }
        if out.len() > MAX_SEEDS {
            return Err(StandingError::TooLarge("seeds"));
        }
        Ok(out)
    }

    fn write_seeds(&self, seeds: &[Did]) -> Result<()> {
        let mut sorted: Vec<&str> = seeds.iter().map(Did::as_str).collect();
        sorted.sort_unstable();
        let mut text = sorted.join("\n");
        text.push('\n');
        mini_durable::atomic_replace(&self.seeds_path(), text.as_bytes()).map_err(io)
    }

    /// Trust `root` as an anchor on this device. Returns whether it was new.
    pub fn seed_add(&self, root: &Did) -> Result<bool> {
        let _lock = self.lock()?;
        let mut seeds = self.seeds()?;
        if seeds.contains(root) {
            return Ok(false);
        }
        if seeds.len() >= MAX_SEEDS {
            return Err(StandingError::StoreFull);
        }
        seeds.push(root.clone());
        self.write_seeds(&seeds)?;
        Ok(true)
    }

    /// Stop trusting `root` as an anchor. Returns whether it was present.
    pub fn seed_remove(&self, root: &Did) -> Result<bool> {
        let _lock = self.lock()?;
        let mut seeds = self.seeds()?;
        let before = seeds.len();
        seeds.retain(|s| s != root);
        if seeds.len() == before {
            return Ok(false);
        }
        self.write_seeds(&seeds)?;
        Ok(true)
    }

    /// Compute every root's standing as of `now_ms` under `policy`. An empty or
    /// missing store yields a book in which no root is Full unless it is an anchor.
    pub fn book(&self, policy: &BetaStandingPolicy, now_ms: u64) -> Result<StandingBook> {
        let loaded = self.load()?;
        let verdicts: Vec<VouchVerdict> = loaded
            .vouches
            .iter()
            // A withdrawal counts only once its own timestamp has been reached:
            // a later withdrawal must not rewrite an earlier standing. A damaged
            // withdrawal file excludes the vouch outright (fail closed).
            .filter(|v| !v.withdrawal_damaged && v.revoked_at_ms.map_or(true, |at| at > now_ms))
            .map(|v| v.verdict.clone())
            .collect();
        Ok(compute_book(&verdicts, &self.seeds()?, policy, now_ms))
    }
}
