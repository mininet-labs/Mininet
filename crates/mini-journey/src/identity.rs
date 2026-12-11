//! Local identity persistence: a human root plus one delegated device,
//! reconstructed deterministically on every CLI invocation from a small
//! on-disk seed file — the CLI is a fresh process each run, so there is no
//! long-lived [`Controller`] to hold state in memory between commands.
//!
//! **Honest limit:** reconstruction replays exactly the inception +
//! device-delegation events, and nothing else. There is no key rotation
//! from the CLI yet — rotating would require persisting the full KEL, not
//! just the original seeds, and is deferred to a later batch (rotation
//! support is orthogonal to Batch 1's governed-merge exit condition). The
//! seed file is the actual secret: anyone who reads it controls this
//! identity. It is written with owner-only permissions on Unix; there is
//! no OS keychain integration yet.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use did_mini::{verify_delegation, Capabilities, Controller, Did, Kel};
use mini_crypto::SigningKey;

use crate::json::{CommandResult, JsonValue};
use crate::CliError;

const SEED_FILE_LEN: usize = 64; // current_seed(32) || next_seed(32)

/// The reconstructed local identity: a human root and its one delegated
/// device, ready to sign.
#[derive(Debug)]
pub struct Identity {
    pub human: Controller,
    pub device: Controller,
}

impl Identity {
    pub fn human_did(&self) -> Did {
        self.human.did()
    }

    pub fn device_did(&self) -> Did {
        self.device.did()
    }
}

// ---- generations -------------------------------------------------------------
//
// An identity created by `init` lives in the legacy layout (`human.seed`,
// `device.seed`, `human.kel`). Every change after that (rotate, replace the
// device, recover) writes a complete new **generation** of those three files
// under numbered names, then switches with ONE atomic commit point: replacing
// `identity.gen`. A load therefore sees a complete old generation or a
// complete new one, never seeds from one and a KEL from the other.

const GENERATION_FILE: &str = "identity.gen";
const GENERATION_HEADER: &str = "mini-identity-generation/v1";

/// Which files are live.
#[derive(Debug, Clone)]
pub struct Layout {
    /// 0 for the legacy layout, otherwise the committed generation number.
    pub generation: u64,
    pub human_seed: PathBuf,
    pub device_seed: PathBuf,
    pub human_kel: PathBuf,
}

pub fn layout_for(home: &Path, generation: u64) -> Layout {
    if generation == 0 {
        Layout {
            generation,
            human_seed: home.join("human.seed"),
            device_seed: home.join("device.seed"),
            human_kel: home.join("human.kel"),
        }
    } else {
        Layout {
            generation,
            human_seed: home.join(format!("human.seed.{generation}")),
            device_seed: home.join(format!("device.seed.{generation}")),
            human_kel: home.join(format!("human.kel.{generation}")),
        }
    }
}

/// The live layout: the committed generation if `identity.gen` exists (a
/// corrupt record is an error, never a silent fall back to older files), else
/// the legacy layout.
pub fn layout(home: &Path) -> Result<Layout, CliError> {
    let path = home.join(GENERATION_FILE);
    match fs::read_to_string(&path) {
        Ok(text) if text.len() <= 256 => {
            let mut lines = text.lines();
            let ok = lines.next() == Some(GENERATION_HEADER);
            let generation = lines
                .next()
                .and_then(|l| l.strip_prefix("generation="))
                .and_then(|n| n.parse::<u64>().ok())
                .filter(|n| *n >= 1);
            match (ok, generation) {
                (true, Some(g)) => Ok(layout_for(home, g)),
                _ => Err(CliError::Identity(
                    "identity.gen is corrupt: restore the home from a backup or run `mini identity recover` in an empty home"
                        .into(),
                )),
            }
        }
        Ok(_) => Err(CliError::Identity("identity.gen is corrupt".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(layout_for(home, 0)),
        Err(e) => Err(CliError::Io(e.to_string())),
    }
}

// A corrupt generation record is an ERROR, never a reason to fall back to the
// legacy file names: only an ABSENT `identity.gen` selects the legacy layout.
// Falling back would make a damaged identity look like an empty home and let
// `init` or `load_or_init` silently create a different one.
pub fn human_seed_path(home: &Path) -> Result<PathBuf, CliError> {
    Ok(layout(home)?.human_seed)
}

pub fn device_seed_path(home: &Path) -> Result<PathBuf, CliError> {
    Ok(layout(home)?.device_seed)
}

// ---- fault injection (tests) -----------------------------------------------------

static FAULT_AFTER: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);
static POINTS_SEEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test hook: make the Nth write boundary (0-based) of the next lifecycle
/// operation fail as if the process had died there. `None` disables it.
#[doc(hidden)]
pub fn set_fault_after(n: Option<u64>) {
    use std::sync::atomic::Ordering::SeqCst;
    FAULT_AFTER.store(n.map_or(-1, |v| v as i64), SeqCst);
    POINTS_SEEN.store(0, SeqCst);
}

/// Test hook: how many write boundaries the last operation crossed.
#[doc(hidden)]
pub fn fault_points_seen() -> u64 {
    POINTS_SEEN.load(std::sync::atomic::Ordering::SeqCst)
}

type PauseSlot = Option<(String, u32, std::sync::Arc<std::sync::Barrier>)>;
static PAUSE: std::sync::Mutex<PauseSlot> = std::sync::Mutex::new(None);

/// Test hook: the `skip`-th (0-based) time any thread reaches the write
/// boundary named `label`, it waits on `barrier` twice (arrive, then resume),
/// so a test can run another command while this one is mid-transaction.
#[doc(hidden)]
pub fn set_pause_at(label: &str, skip: u32, barrier: std::sync::Arc<std::sync::Barrier>) {
    *PAUSE.lock().unwrap_or_else(|e| e.into_inner()) = Some((label.to_string(), skip, barrier));
}

/// A write boundary: before the step it names, a test may stop the world.
pub fn fault_point(label: &str) -> Result<(), CliError> {
    use std::sync::atomic::Ordering::SeqCst;
    let paused = {
        let mut slot = PAUSE.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_mut() {
            Some((l, skip, _)) if l == label && *skip > 0 => {
                *skip -= 1;
                None
            }
            Some((l, _, _)) if l == label => slot.take().map(|(_, _, b)| b),
            _ => None,
        }
    };
    if let Some(b) = paused {
        b.wait();
        b.wait();
    }
    POINTS_SEEN.fetch_add(1, SeqCst);
    let left = FAULT_AFTER.load(SeqCst);
    if left == 0 {
        FAULT_AFTER.store(-1, SeqCst);
        return Err(CliError::Io(format!("injected fault before {label}")));
    }
    if left > 0 {
        FAULT_AFTER.store(left - 1, SeqCst);
    }
    Ok(())
}

/// Atomically switch the live generation to `generation`: the single commit
/// point of every lifecycle change. All files of the new generation must
/// already be fully written and flushed.
pub fn commit_generation(home: &Path, generation: u64) -> Result<(), CliError> {
    fault_point("generation commit")?;
    replace_seed_file(
        &home.join(GENERATION_FILE),
        format!("{GENERATION_HEADER}\ngeneration={generation}\n").as_bytes(),
    )
}

#[doc(hidden)]
/// Whether `name` is EXACTLY a file this module writes: a seed or KEL under
/// the legacy name, a numbered generation (`human.seed.3`), or a temporary
/// of either (`human.seed.3.4242.tmp`, `human.seed.4242.tmp`). Anything else
/// in the home (for example an escrow written to `human.seed.escrow`) is the
/// user's and is never touched.
pub fn is_identity_artifact(name: &str) -> bool {
    for base in ["human.seed", "device.seed", "human.kel"] {
        let Some(rest) = name.strip_prefix(base) else {
            continue;
        };
        if rest.is_empty() {
            return true;
        }
        let Some(rest) = rest.strip_prefix('.') else {
            continue;
        };
        let parts: Vec<&str> = rest.split('.').collect();
        let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        let ok = match parts.as_slice() {
            [n] => digits(n),
            // Staging temporaries: `NAME.<pid>.tmp` (old), `NAME.<pid>.<random>.tmp`
            // (current), and the same two for a numbered generation
            // `NAME.<N>.<pid>[.<random>].tmp`. All fields are decimal digits.
            [n, pid, rnd, "tmp"] => digits(n) && digits(pid) && digits(rnd),
            [n, pid, "tmp"] => digits(n) && digits(pid),
            [pid, "tmp"] => digits(pid),
            _ => false,
        };
        if ok {
            return true;
        }
    }
    false
}

/// Remove every identity file that is not part of `live` (older generations,
/// the legacy files, stale staging files). Idempotent; a failure here never
/// affects which identity loads.
pub fn collect_garbage(home: &Path, live: &Layout) -> Result<(), CliError> {
    let keep: Vec<&PathBuf> = vec![&live.human_seed, &live.device_seed, &live.human_kel];
    let rd = match fs::read_dir(home) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if is_identity_artifact(&name) && !keep.contains(&&entry.path()) {
            fault_point("cleanup of a superseded file")?;
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

fn write_seed_file(path: &Path, current: &[u8; 32], next: &[u8; 32]) -> Result<(), CliError> {
    let mut bytes = Zeroizing::new([0u8; SEED_FILE_LEN]);
    bytes[..32].copy_from_slice(current);
    bytes[32..].copy_from_slice(next);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Exclusive creation with private mode: secret bytes are never written to
    // an existing file, symlink, or a temporarily world-readable file.
    let mut file = options
        .open(path)
        .map_err(|e| CliError::Io(e.to_string()))?;
    file.write_all(bytes.as_ref())
        .and_then(|_| file.sync_all())
        .map_err(|e| CliError::Io(e.to_string()))?;
    mini_durable::sync_parent(path).map_err(|e| CliError::Io(e.to_string()))
}

pub type SeedPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

pub fn read_seed_file(path: &Path, role: &str) -> Result<SeedPair, CliError> {
    let bytes = read_seed_bytes(path)?;
    let pair = if crate::seal::is_sealed(&bytes) {
        let pass = crate::seal::passphrase()?;
        crate::seal::open(role, &bytes, &pass)?
    } else if bytes.len() == SEED_FILE_LEN {
        let mut b = Zeroizing::new([0u8; SEED_FILE_LEN]);
        b.copy_from_slice(&bytes);
        b
    } else {
        return Err(CliError::CorruptSeedFile);
    };
    let mut current = Zeroizing::new([0u8; 32]);
    let mut next = Zeroizing::new([0u8; 32]);
    current.copy_from_slice(&pair[..32]);
    next.copy_from_slice(&pair[32..]);
    Ok((current, next))
}

/// The raw bytes of a seed file (plaintext or sealed) after the owner-only,
/// no-symlink, single-link checks.
pub fn read_seed_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            CliError::NotInitialized
        } else {
            CliError::Io(error.to_string())
        }
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(CliError::CorruptSeedFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.permissions().mode() & 0o077 != 0 || metadata.nlink() != 1 {
            return Err(CliError::Identity(
                "seed file must be owner-only and not hard-linked".into(),
            ));
        }
    }
    let mut file = fs::File::open(path).map_err(|e| CliError::Io(e.to_string()))?;
    let opened = file.metadata().map_err(|e| CliError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(CliError::CorruptSeedFile);
        }
    }
    let len = opened.len();
    if len != SEED_FILE_LEN as u64 && len != crate::seal::SEALED_LEN as u64 {
        return Err(CliError::CorruptSeedFile);
    }
    let mut bytes = Zeroizing::new(vec![0u8; len as usize]);
    file.read_exact(bytes.as_mut_slice())
        .map_err(|_| CliError::CorruptSeedFile)?;
    Ok(bytes)
}

/// Create a fresh human root + delegated device identity under `home`.
/// Errors if one already exists — use [`load`] to reuse it.
pub fn init(home: &Path) -> Result<Identity, CliError> {
    if home.is_symlink() {
        return Err(CliError::Identity(
            "identity home must not be a symlink".into(),
        ));
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(home)
        .map_err(|e| CliError::Io(e.to_string()))?;
    let _identity_lock = mini_durable::lock_exclusive(&home.join("identity.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    if human_seed_path(home)?.symlink_metadata().is_ok()
        || device_seed_path(home)?.symlink_metadata().is_ok()
        || human_kel_path(home)?.symlink_metadata().is_ok()
    {
        return Err(CliError::AlreadyInitialized);
    }

    let (h_current, h_next) = fresh_seed_pair()?;
    let human = Controller::incept_single_from_seeds(&h_current, &h_next)
        .map_err(|e| CliError::Identity(e.to_string()))?;

    let (d_current, d_next) = fresh_seed_pair()?;
    let mut human = human;
    let device = Controller::incept_device_single_from_seeds(&human.did(), &d_current, &d_next)
        .map_err(|e| CliError::Identity(e.to_string()))?;

    human
        .delegate_device(&device.did(), Capabilities::primary())
        .map_err(|e| CliError::Identity(e.to_string()))?;

    // The human seed is the final publication marker. Interrupted initialization
    // fails closed on a retained device seed; it never invents a replacement.
    write_seed_file(&device_seed_path(home)?, &d_current, &d_next)?;
    write_human_kel(home, &human.kel())?;
    write_seed_file(&human_seed_path(home)?, &h_current, &h_next)?;
    Ok(Identity { human, device })
}

pub fn human_kel_path(home: &Path) -> Result<PathBuf, CliError> {
    Ok(layout(home)?.human_kel)
}

pub const MAX_KEL_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The persisted full human KEL (public data, owner-only anyway), if any.
/// An identity created before D-0780 has none and is rebuilt by replay.
pub fn read_human_kel_at(path: &Path) -> Result<Option<Kel>, CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::Io(e.to_string())),
    };
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_KEL_FILE_BYTES {
        return Err(CliError::Identity("human.kel is not a plain file".into()));
    }
    let bytes = fs::read(path).map_err(|e| CliError::Io(e.to_string()))?;
    Kel::from_bytes(&bytes)
        .map(Some)
        .map_err(|e| CliError::Identity(format!("human.kel does not parse: {e}")))
}

pub fn write_human_kel(home: &Path, kel: &Kel) -> Result<(), CliError> {
    replace_seed_file(&human_kel_path(home)?, &kel.to_bytes())
}

/// Rebuild the human controller from its persisted KEL and seed pair. The two
/// belong to one generation, so any mismatch is an error, never repaired
/// silently.
fn restore_human(kel: &Kel, current: &[u8; 32], next: &[u8; 32]) -> Result<Controller, CliError> {
    Controller::restore(
        kel,
        vec![SigningKey::from_seed(current)],
        vec![SigningKey::from_seed(next)],
    )
    .map_err(|_| {
        CliError::Identity(
            "the seed files do not match the KEL of this identity generation: restore the home from a backup or run `mini identity recover` in an empty home"
                .into(),
        )
    })
}

/// Reconstruct the identity at `home`: from the committed generation or the
/// legacy files, replaying only identities created before the persisted KEL.
pub fn load(home: &Path) -> Result<Identity, CliError> {
    if !home.exists() {
        return Err(CliError::NotInitialized);
    }
    if home.is_symlink() {
        return Err(CliError::Identity(
            "identity home must not be a symlink".into(),
        ));
    }
    let _identity_lock = mini_durable::lock_exclusive(&home.join("identity.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    load_locked(home)
}

/// [`load`] for a caller that already holds `identity.lock` (the lock is not
/// re-entrant: taking it twice in one process would deadlock).
pub fn load_locked(home: &Path) -> Result<Identity, CliError> {
    let live = layout(home)?;
    if live.generation > 0 {
        for f in [&live.human_seed, &live.device_seed, &live.human_kel] {
            if f.symlink_metadata().is_err() {
                return Err(CliError::Identity(format!(
                    "identity generation {} is incomplete ({} is missing): restore the home from a backup or run `mini identity recover` in an empty home",
                    live.generation,
                    f.file_name().and_then(|n| n.to_str()).unwrap_or("?")
                )));
            }
        }
    }
    let (h_current, h_next) = read_seed_file(&live.human_seed, "human")?;
    match read_human_kel_at(&live.human_kel)? {
        Some(kel) => {
            let human = restore_human(&kel, &h_current, &h_next)?;
            let (d_current, d_next) = read_seed_file(&live.device_seed, "device")?;
            let device =
                Controller::incept_device_single_from_seeds(&human.did(), &d_current, &d_next)
                    .map_err(|e| CliError::Identity(e.to_string()))?;
            verify_delegation(&human.kel(), &device.kel()).map_err(|_| {
                CliError::Identity(
                    "this device is not delegated by the identity's KEL (it was replaced or revoked)"
                        .into(),
                )
            })?;
            Ok(Identity { human, device })
        }
        // An identity created before the persisted KEL: replay inception and delegation.
        None => {
            let mut human = Controller::incept_single_from_seeds(&h_current, &h_next)
                .map_err(|e| CliError::Identity(e.to_string()))?;
            let (d_current, d_next) = read_seed_file(&live.device_seed, "device")?;
            let device =
                Controller::incept_device_single_from_seeds(&human.did(), &d_current, &d_next)
                    .map_err(|e| CliError::Identity(e.to_string()))?;
            human
                .delegate_device(&device.did(), Capabilities::primary())
                .map_err(|e| CliError::Identity(e.to_string()))?;
            Ok(Identity { human, device })
        }
    }
}

/// The human root's current signing seed, for deriving unlinkable
/// purpose-specific identities (BETA accounts). The caller must not retain it
/// beyond one derivation and never print it.
pub fn human_root_seed(home: &Path) -> Result<Zeroizing<[u8; 32]>, CliError> {
    if !home.exists() {
        return Err(CliError::NotInitialized);
    }
    if home.is_symlink() {
        return Err(CliError::Identity(
            "identity home must not be a symlink".into(),
        ));
    }
    let _identity_lock = mini_durable::lock_exclusive(&home.join("identity.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    let (current, _next) = read_seed_file(&human_seed_path(home)?, "human")?;
    Ok(current)
}

/// Load the identity at `home` if one exists, otherwise create one —
/// the convenience path most commands want.
pub fn load_or_init(home: &Path) -> Result<Identity, CliError> {
    if human_seed_path(home)?.exists() {
        load(home)
    } else {
        init(home)
    }
}

/// Replace a seed file atomically, keeping owner-only permissions from the
/// first byte: a private temporary file in the same directory, flushed, then
/// renamed over the target.
/// A fresh temporary name next to `path`: `NAME.<pid>.<random>.tmp`. The random
/// part is unpredictable and every use creates the file EXCLUSIVELY, so a file
/// that is already there (a user's own `report.<pid>.tmp`, a stale temporary) is
/// never touched, let alone removed. The shape still matches
/// [`is_identity_artifact`], so a stale temporary of an identity file is
/// collected like any other.
pub(crate) fn fresh_temp_path(path: &Path) -> Result<PathBuf, CliError> {
    let random = mini_crypto::random_32().map_err(|e| CliError::Io(e.to_string()))?;
    let n = u64::from_be_bytes(random[..8].try_into().expect("8 bytes"));
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    Ok(path.with_file_name(name))
}

pub fn replace_seed_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Exclusive creation under a fresh random name; a name that is already
    // taken is skipped, never removed.
    let mut attempts = 0;
    let (temp, mut file) = loop {
        let temp = fresh_temp_path(path)?;
        match options.open(&temp) {
            Ok(file) => break (temp, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => {
                attempts += 1;
            }
            Err(e) => return Err(CliError::Io(e.to_string())),
        }
    };
    let written = file
        .write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| CliError::Io(e.to_string()));
    drop(file);
    let result = written
        .and_then(|_| fault_point("the rename of a staged file"))
        .and_then(|_| fs::rename(&temp, path).map_err(|e| CliError::Io(e.to_string())));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return result;
    }
    mini_durable::sync_parent(path).map_err(|e| CliError::Io(e.to_string()))
}

/// Which way to convert the seed files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Convert {
    Encrypt,
    Decrypt,
}

/// Under `identity.lock`: delete every identity artifact (exact-name match,
/// never a prefix) that is not part of the live generation, then prove none is
/// left. Anything that cannot be removed is an error, not a silent success.
fn purge_obsolete_artifacts(home: &Path) -> Result<(), CliError> {
    let live = layout(home)?;
    collect_garbage(home, &live)?;
    let keep = [&live.human_seed, &live.device_seed, &live.human_kel];
    let rd = fs::read_dir(home).map_err(|e| CliError::Io(e.to_string()))?;
    for entry in rd {
        let entry = entry.map_err(|e| CliError::Io(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_identity_artifact(&name) && !keep.contains(&&entry.path()) {
            return Err(CliError::Identity(format!(
                "`{name}` is a leftover of an interrupted identity change and could not be removed, so seed encryption was NOT applied: it may still hold plaintext seed material. Delete it yourself (it is not part of the live identity), then run `mini identity encrypt` again"
            )));
        }
    }
    Ok(())
}

fn convert_seeds(home: &Path, direction: Convert) -> Result<usize, CliError> {
    if !human_seed_path(home)?.exists() {
        return Err(CliError::NotInitialized);
    }
    if home.is_symlink() {
        return Err(CliError::Identity(
            "identity home must not be a symlink".into(),
        ));
    }
    let _lock = mini_durable::lock_exclusive(&home.join("identity.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    let pass = crate::seal::passphrase()?;
    if direction == Convert::Encrypt {
        // An interrupted rotation / device replacement / recovery can leave a
        // staged, uncommitted generation (`human.seed.N`) holding plaintext
        // seed material, including the next key `recover` accepts. Encrypting
        // only the live files would report success while that copy stays
        // readable, so remove every obsolete identity artifact first, and
        // refuse if any cannot be proven gone.
        purge_obsolete_artifacts(home)?;
    }
    let mut changed = 0;
    // The device seed first; the human seed is the publication marker.
    for (path, role) in [
        (device_seed_path(home)?, "device"),
        (human_seed_path(home)?, "human"),
    ] {
        let raw = read_seed_bytes(&path)?;
        let sealed = crate::seal::is_sealed(&raw);
        match (direction, sealed) {
            (Convert::Encrypt, false) => {
                let mut pair = Zeroizing::new([0u8; SEED_FILE_LEN]);
                pair.copy_from_slice(&raw);
                let out = crate::seal::seal(role, &pair, &pass, crate::seal::PRODUCTION)?;
                // Never replace the only copy of a secret with bytes that do
                // not open back to it.
                let back = crate::seal::open(role, &out, &pass)?;
                if *back != *pair {
                    return Err(CliError::Identity(
                        "seed encryption self-check failed".into(),
                    ));
                }
                replace_seed_file(&path, &out)?;
                changed += 1;
            }
            (Convert::Decrypt, true) => {
                let pair = crate::seal::open(role, &raw, &pass)?;
                replace_seed_file(&path, pair.as_ref())?;
                changed += 1;
            }
            _ => {}
        }
    }
    Ok(changed)
}

/// `mini identity encrypt`: seal both seed files under the configured
/// passphrase. Idempotent: an already sealed file is left alone.
pub fn cmd_encrypt_result(home: &Path) -> Result<CommandResult, CliError> {
    let changed = convert_seeds(home, Convert::Encrypt)?;
    Ok(CommandResult::new(format!(
        "identity seeds encrypted at rest ({changed} file(s) changed)"
    ))
    .field(
        "result",
        JsonValue::Object(vec![
            ("seed_storage".into(), JsonValue::str("encrypted")),
            ("files_changed".into(), JsonValue::num(changed as u64)),
        ]),
    ))
}

/// `mini identity decrypt`: write the seed files back as owner-only plaintext.
pub fn cmd_decrypt_result(home: &Path) -> Result<CommandResult, CliError> {
    let changed = convert_seeds(home, Convert::Decrypt)?;
    Ok(CommandResult::new(format!(
        "identity seeds decrypted to plaintext at rest ({changed} file(s) changed)"
    ))
    .field(
        "result",
        JsonValue::Object(vec![
            ("seed_storage".into(), JsonValue::str("plaintext")),
            ("files_changed".into(), JsonValue::num(changed as u64)),
        ]),
    ))
}

/// `mini identity init`
pub fn cmd_init(home: &Path) -> Result<String, CliError> {
    cmd_init_result(home).map(|result| result.human)
}

pub fn cmd_init_result(home: &Path) -> Result<CommandResult, CliError> {
    let identity = init(home)?;
    let human = format!(
        "identity created\n  human:  {}\n  device: {}",
        identity.human_did().as_str(),
        identity.device_did().as_str()
    );
    Ok(identity_result(home, &identity, human, "created"))
}

/// `mini identity show` loads an existing profile and never initializes one.
pub fn cmd_show(home: &Path) -> Result<String, CliError> {
    cmd_show_result(home).map(|result| result.human)
}

pub fn cmd_show_result(home: &Path) -> Result<CommandResult, CliError> {
    let identity = load(home)?;
    let human = format!(
        "human:  {}\ndevice: {}",
        identity.human_did().as_str(),
        identity.device_did().as_str()
    );
    Ok(identity_result(home, &identity, human, "initialized"))
}
/// How this home stores its identity seeds, which include the pre-committed
/// NEXT key: the credential `identity recover` accepts. `"encrypted"` when the
/// human seed file is passphrase-sealed (D-0778), `"plaintext"` when it is the
/// default owner-only plaintext file.
pub fn seed_storage(home: &Path) -> &'static str {
    match human_seed_path(home).and_then(|p| read_seed_bytes(&p)) {
        Ok(bytes) if crate::seal::is_sealed(&bytes) => "encrypted",
        Ok(_) => "plaintext",
        Err(_) => "unknown",
    }
}

const PLAINTEXT_WARNING: &str = "warning: this home keeps its identity seeds, including the recovery (next) key, in PLAINTEXT on this device: whoever copies them also holds your recovery authority, and can recover the same public KEL into a competing branch even after you have recovered and revoked this device. Run `mini identity encrypt --passphrase-file PATH`, and keep the `mini identity backup` escrow off this device.";

/// `(seed_storage, warning)` for the output of identity commands.
pub fn storage_notice(home: &Path) -> (&'static str, Option<&'static str>) {
    let storage = seed_storage(home);
    (
        storage,
        (storage == "plaintext").then_some(PLAINTEXT_WARNING),
    )
}

fn identity_result(home: &Path, identity: &Identity, human: String, state: &str) -> CommandResult {
    let (storage, warning) = storage_notice(home);
    let human = match warning {
        Some(w) => format!("{human}\n{w}"),
        None => human,
    };
    CommandResult::new(human).field(
        "result",
        JsonValue::Object(vec![
            ("seed_storage".into(), JsonValue::str(storage)),
            ("warning".into(), JsonValue::opt_str(warning)),
            (
                "human_did".into(),
                JsonValue::str(identity.human_did().as_str()),
            ),
            (
                "device_did".into(),
                JsonValue::str(identity.device_did().as_str()),
            ),
            (state.into(), JsonValue::Bool(true)),
        ]),
    )
}

/// `mini kel export` — print this home's human **and** device KELs as
/// hex, for another `mini` home to `mini kel trust` (see
/// `crate::store::cmd_trust_kel`). Both are required: provenance verification
/// (`mini_objects::verify_provenance`) checks the signing device's
/// delegation against the root's KEL *and* needs the device's own KEL to
/// verify the device's signature itself -- trusting only the human root's
/// KEL is not enough to verify anything that root's device ever signed.
pub fn cmd_export_kel(home: &Path) -> Result<String, CliError> {
    cmd_export_kel_result(home).map(|result| result.human)
}
pub fn cmd_export_kel_result(home: &Path) -> Result<CommandResult, CliError> {
    let identity = load(home)?;
    let bytes = bundle_kels(&identity);
    let hex = hex_encode(&bytes);
    Ok(CommandResult::new(hex.clone()).field(
        "result",
        JsonValue::Object(vec![
            (
                "human_did".into(),
                JsonValue::str(identity.human_did().as_str()),
            ),
            (
                "device_did".into(),
                JsonValue::str(identity.device_did().as_str()),
            ),
            (
                "bundle_id".into(),
                JsonValue::str(blake3::hash(&bytes).to_hex().to_string()),
            ),
            ("hex".into(), JsonValue::str(hex)),
        ]),
    ))
}

/// The longest hex KEL bundle `store::inspect_bundle` (and so `trust-kel`,
/// `recover --bundle`) accepts. The lifecycle commands refuse any change whose
/// exported bundle would exceed it, so an identity never outgrows what peers
/// can import.
pub const MAX_BUNDLE_HEX_CHARS: usize = 128 * 1024;

fn bundle_kels(identity: &Identity) -> Vec<u8> {
    bundle_kel_pair(&identity.human.kel(), &identity.device.kel())
}

/// The exact export encoding of a human + device KEL pair.
pub fn bundle_kel_pair(human: &Kel, device: &Kel) -> Vec<u8> {
    let mut out = Vec::new();
    for bytes in [human.to_bytes(), device.to_bytes()] {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

/// Split a [`cmd_export_kel`] bundle back into its two KEL byte strings
/// (human, device).
pub fn unbundle_kels(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CliError> {
    let mut off = 0usize;
    let mut take = |b: &[u8]| -> Result<Vec<u8>, CliError> {
        if off + 4 > b.len() {
            return Err(CliError::Usage("truncated KEL bundle".to_string()));
        }
        let len = u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as usize;
        off += 4;
        if off + len > b.len() {
            return Err(CliError::Usage("truncated KEL bundle".to_string()));
        }
        let out = b[off..off + len].to_vec();
        off += len;
        Ok(out)
    };
    let human = take(bytes)?;
    let device = take(bytes)?;
    if off != bytes.len() {
        return Err(CliError::Usage("trailing bytes in KEL bundle".to_string()));
    }
    Ok((human, device))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            use std::fmt::Write;
            let _ = write!(out, "{b:02x}");
            out
        })
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, CliError> {
    if !s.len().is_multiple_of(2) {
        return Err(CliError::Usage("hex input has odd length".into()));
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = digit(pair[0]).ok_or_else(|| CliError::Usage("invalid hex".into()))?;
            let low = digit(pair[1]).ok_or_else(|| CliError::Usage("invalid hex".into()))?;
            Ok(high * 16 + low)
        })
        .collect()
}

pub fn fresh_seed_pair() -> Result<SeedPair, CliError> {
    let current = SigningKey::generate().map_err(|e| CliError::Identity(e.to_string()))?;
    let next = SigningKey::generate().map_err(|e| CliError::Identity(e.to_string()))?;
    Ok((
        Zeroizing::new(current.to_seed_bytes()),
        Zeroizing::new(next.to_seed_bytes()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_then_load_reconstructs_the_identical_identity() {
        let dir = tempdir();
        let created = init(&dir).unwrap();
        let human_did = created.human_did();
        let device_did = created.device_did();

        let loaded = load(&dir).unwrap();
        assert_eq!(loaded.human_did(), human_did);
        assert_eq!(loaded.device_did(), device_did);
        // The reconstructed KELs must verify identically, not just share a DID.
        assert_eq!(
            loaded.human.kel().to_bytes(),
            created.human.kel().to_bytes()
        );
        assert_eq!(
            loaded.device.kel().to_bytes(),
            created.device.kel().to_bytes()
        );
    }

    #[test]
    fn init_twice_is_rejected() {
        let dir = tempdir();
        init(&dir).unwrap();
        assert!(matches!(init(&dir), Err(CliError::AlreadyInitialized)));
    }

    #[test]
    fn loading_before_init_fails() {
        let dir = tempdir();
        assert!(matches!(load(&dir), Err(CliError::NotInitialized)));
    }

    #[test]
    fn two_homes_get_different_identities() {
        let dir_a = tempdir();
        let dir_b = tempdir();
        let a = init(&dir_a).unwrap();
        let b = init(&dir_b).unwrap();
        assert_ne!(a.human_did(), b.human_did());
    }

    #[test]
    fn partial_initialization_never_overwrites_an_existing_device() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            device_seed_path(dir.path()).unwrap(),
            b"retained partial initialization",
        )
        .unwrap();
        assert!(matches!(
            init(dir.path()),
            Err(CliError::AlreadyInitialized)
        ));
        assert_eq!(
            fs::read(device_seed_path(dir.path()).unwrap()).unwrap(),
            b"retained partial initialization"
        );
        assert!(!human_seed_path(dir.path()).unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn secret_files_are_private_and_links_or_widened_permissions_are_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        init(dir.path()).unwrap();
        let path = human_seed_path(dir.path()).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(load(dir.path()), Err(CliError::Identity(_))));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let moved = dir.path().join("retained.seed");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(matches!(load(dir.path()), Err(CliError::CorruptSeedFile)));
        fs::remove_file(&path).unwrap();
        fs::hard_link(&moved, &path).unwrap();
        assert!(matches!(load(dir.path()), Err(CliError::Identity(_))));
    }

    #[test]
    fn concurrent_initializers_publish_only_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let mut threads = Vec::new();
        for _ in 0..4 {
            let path = dir.path().to_path_buf();
            threads.push(std::thread::spawn(move || init(&path)));
        }
        let mut winner = None;
        for thread in threads {
            match thread.join().unwrap() {
                Ok(identity) => {
                    assert!(winner.is_none());
                    winner = Some(identity.human_did());
                }
                Err(CliError::AlreadyInitialized) => {}
                Err(error) => panic!("unexpected initialization failure: {error}"),
            }
        }
        assert_eq!(winner.unwrap(), load(dir.path()).unwrap().human_did());
    }

    fn tempdir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "mini-cli-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }
}
