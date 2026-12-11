//! Identity lifecycle over the persisted full KEL (D-0780): rotate the human
//! root key, replace the delegated device, write an escrow of the next-key
//! seed, and recover an identity from its public KEL plus that escrow.
//!
//! Everything here is `did-mini` used as designed (`rotate_with_next`,
//! `revoke_device`, `delegate_device`, `recover_from_kel`); no new
//! cryptography. The state it leaves behind is `human.kel` (the full signed
//! KEL, public data), the human seed pair (current, next) and the device seed.
//!
//! **Honest limits.** Recovery needs the escrowed next-key seed: an identity
//! whose escrow is lost with its device is orphaned by design. The KEL used
//! for recovery should be the latest one any peer holds; a stale KEL forks the
//! identity's history against whatever peers already saw (divergence detection
//! is the witness work, M3). Pseudonymous identities derived from the human
//! root's *current* seed (BETA accounts) are derived from a different seed
//! after a rotation. Unaudited.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use did_mini::{Capabilities, Controller, Kel};
use mini_crypto::SigningKey;
use zeroize::Zeroizing;

use crate::identity::{
    collect_garbage, commit_generation, fault_point, fresh_seed_pair, layout, layout_for,
    load_locked, read_seed_bytes, read_seed_file, replace_seed_file, unbundle_kels, Layout,
};
use crate::json::{CommandResult, JsonValue};
use crate::CliError;

fn id_err<E: std::fmt::Display>(e: E) -> CliError {
    CliError::Identity(e.to_string())
}

/// A seed pair in the same form (sealed or plaintext) as the file at `like`,
/// or plaintext when there is none.
fn seed_pair_bytes(
    role: &str,
    like: &Path,
    current: &[u8; 32],
    next: &[u8; 32],
) -> Result<Vec<u8>, CliError> {
    let sealed = read_seed_bytes(like)
        .map(|b| crate::seal::is_sealed(&b))
        .unwrap_or(false);
    let mut pair = Zeroizing::new([0u8; 64]);
    pair[..32].copy_from_slice(current);
    pair[32..].copy_from_slice(next);
    if sealed {
        crate::seal::seal(
            role,
            &pair,
            &crate::seal::passphrase()?,
            crate::seal::PRODUCTION,
        )
    } else {
        Ok(pair.to_vec())
    }
}

fn lock(home: &Path) -> Result<std::fs::File, CliError> {
    mini_durable::lock_exclusive(&home.join("identity.lock"))
        .map_err(|e| CliError::Io(e.to_string()))
}

/// Write a complete new generation (human seed, device seed, KEL) under
/// numbered names, then switch to it with the single atomic commit
/// (`identity.gen`). A crash at any earlier point leaves the previous
/// generation live and complete; a crash after leaves the new one live and
/// complete; the leftovers are collected on the next operation.
fn stage_and_commit(
    home: &Path,
    live: &Layout,
    human_seed: &[u8],
    device_seed: &[u8],
    kel: &Kel,
    device_kel: &Kel,
) -> Result<u64, CliError> {
    // The loader refuses a KEL it cannot read back (`Kel::from_bytes` bounds
    // the event count and each event's size). Prove the new generation loads
    // BEFORE anything is staged or collected, so a change that would strand
    // the identity leaves the current generation untouched.
    let kel_bytes = kel.to_bytes();
    if Kel::from_bytes(&kel_bytes).is_err()
        || kel_bytes.len() > crate::identity::MAX_KEL_FILE_BYTES as usize
    {
        return Err(CliError::Identity(format!(
            "this change would make the identity's key event log ({} events) larger than the loader accepts, so it was NOT applied and your identity is unchanged: start a fresh identity and migrate, or recover into an empty home from the escrow",
            kel.events().len()
        )));
    }
    // Peers import the exported bundle (human + device KEL, hex) under a
    // smaller limit than the file loader's. Refuse a change whose export
    // they could not import, again before anything is touched.
    let exported = crate::identity::bundle_kel_pair(kel, device_kel).len() * 2;
    if exported > crate::identity::MAX_BUNDLE_HEX_CHARS {
        return Err(CliError::Identity(format!(
            "this change would make the identity's exported KEL bundle ({exported} hex characters, {} events) larger than the {} peers import, so it was NOT applied and your identity is unchanged: start a fresh identity and migrate, or recover into an empty home from the escrow",
            kel.events().len(),
            crate::identity::MAX_BUNDLE_HEX_CHARS
        )));
    }
    collect_garbage(home, live)?;
    let generation = live.generation + 1;
    let new = layout_for(home, generation);
    fault_point("staging the human seed")?;
    replace_seed_file(&new.human_seed, human_seed)?;
    fault_point("staging the device seed")?;
    replace_seed_file(&new.device_seed, device_seed)?;
    fault_point("staging the KEL")?;
    replace_seed_file(&new.human_kel, &kel.to_bytes())?;
    commit_generation(home, generation)?;
    collect_garbage(home, &new)?;
    Ok(generation)
}

fn result(home: &Path, human: String, fields: Vec<(&str, JsonValue)>) -> CommandResult {
    // Every lifecycle command says plainly when the home keeps its recovery
    // key in plaintext (see `identity::storage_notice`).
    let (storage, warning) = crate::identity::storage_notice(home);
    let human = match warning {
        Some(w) => format!("{human}\n{w}"),
        None => human,
    };
    let mut fields: Vec<(String, JsonValue)> = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    fields.push(("seed_storage".into(), JsonValue::str(storage)));
    fields.push(("warning".into(), JsonValue::opt_str(warning)));
    CommandResult::new(human).field("result", JsonValue::Object(fields))
}

/// `mini identity rotate`: reveal the pre-committed next key as the new
/// current key and commit a fresh next key, as one new generation.
pub fn cmd_rotate(home: &Path) -> Result<CommandResult, CliError> {
    let _guard = lock(home)?;
    let identity = load_locked(home)?;
    let live = layout(home)?;
    let mut human = identity.human;
    let (_current, next) = read_seed_file(&live.human_seed, "human")?;
    let fresh = mini_crypto::random_32().map_err(id_err)?;
    human
        .rotate_with_next(vec![SigningKey::from_seed(&fresh)])
        .map_err(id_err)?;
    let human_seed = seed_pair_bytes("human", &live.human_seed, &next, &fresh)?;
    let device_seed = read_seed_bytes(&live.device_seed)?;
    let g = stage_and_commit(
        home,
        &live,
        &human_seed,
        &device_seed,
        &human.kel(),
        &identity.device.kel(),
    )?;
    let events = human.kel().events().len();
    Ok(result(
        home,
        format!(
            "identity rotated (generation {g}); the KEL now has {events} events\n  human: {}",
            human.did().as_str()
        ),
        vec![
            ("human_did", JsonValue::str(human.did().as_str())),
            ("kel_events", JsonValue::num(events as u64)),
            ("generation", JsonValue::num(g)),
            ("rotated", JsonValue::Bool(true)),
        ],
    ))
}

/// `mini identity replace-device`: revoke this device and delegate a fresh
/// one, as one new generation.
pub fn cmd_replace_device(home: &Path) -> Result<CommandResult, CliError> {
    let _guard = lock(home)?;
    let identity = load_locked(home)?;
    let live = layout(home)?;
    let mut human = identity.human;
    let old = identity.device.did();
    let (d_current, d_next) = fresh_seed_pair()?;
    let device = Controller::incept_device_single_from_seeds(&human.did(), &d_current, &d_next)
        .map_err(id_err)?;
    human.revoke_device(&old).map_err(id_err)?;
    human
        .delegate_device(&device.did(), Capabilities::primary())
        .map_err(id_err)?;
    let human_seed = read_seed_bytes(&live.human_seed)?;
    let device_seed = seed_pair_bytes("device", &live.device_seed, &d_current, &d_next)?;
    let g = stage_and_commit(
        home,
        &live,
        &human_seed,
        &device_seed,
        &human.kel(),
        &device.kel(),
    )?;
    Ok(result(
        home,
        format!(
            "device replaced (generation {g})\n  revoked: {}\n  new:     {}",
            old.as_str(),
            device.did().as_str()
        ),
        vec![
            ("revoked_device_did", JsonValue::str(old.as_str())),
            ("device_did", JsonValue::str(device.did().as_str())),
            ("generation", JsonValue::num(g)),
        ],
    ))
}

/// Remove `name` and its value, walking option by option so that an option
/// VALUE (a file path) is never read as an option.
fn take_flag(args: &mut Vec<String>, name: &str) -> Result<Option<String>, CliError> {
    let mut at = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            at = Some(i);
            break;
        }
        i += if matches!(args[i].as_str(), "--out" | "--bundle" | "--escrow") {
            2
        } else {
            1
        };
    }
    match at {
        None => Ok(None),
        Some(i) if i + 1 < args.len() => {
            let v = args.remove(i + 1);
            args.remove(i);
            Ok(Some(v))
        }
        Some(_) => Err(CliError::Usage(format!("{name} needs a value"))),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const ESCROW_HEADER: &str = "mini-identity-escrow/v1";

/// `mini identity backup --out FILE`: write the next-key seed, the one secret
/// that can recover this identity if the device is lost, to a new owner-only
/// file. Store it somewhere that is not this device.
pub fn cmd_backup(home: &Path, args: &mut Vec<String>) -> Result<CommandResult, CliError> {
    let out = take_flag(args, "--out")?
        .ok_or_else(|| CliError::Usage("identity backup needs --out FILE".into()))?;
    if !args.is_empty() {
        return Err(CliError::Usage(
            "unexpected identity backup arguments".into(),
        ));
    }
    backup(home, &out)
}

/// `identity backup` with its destination already separated from the options.
pub fn backup(home: &Path, out: &str) -> Result<CommandResult, CliError> {
    let _guard = lock(home)?;
    let identity = load_locked(home)?;
    let (_c, next) = read_seed_file(&layout(home)?.human_seed, "human")?;
    let text = Zeroizing::new(format!(
        "{ESCROW_HEADER}\nscid={}\nnext_seed={}\n",
        identity.human.scid(),
        hex(next.as_ref())
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(out).map_err(|e| CliError::Io(e.to_string()))?;
    file.write_all(text.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(result(
        home,
        format!("escrow written to {out}\n  SECRET: whoever holds this file and your public KEL can take over this identity; keep it off this device"),
        vec![
            ("escrow_file", JsonValue::str(out)),
            ("human_did", JsonValue::str(identity.human.did().as_str())),
        ],
    ))
}

/// `mini identity recover --bundle FILE --escrow FILE`: in an empty home,
/// rebuild control of an identity from its public KEL (a `mini kel export`
/// hex bundle, from any peer) and an escrow file. The recovery rotation
/// retires the lost device's keys, all old devices are revoked and a fresh
/// device is delegated.
pub fn cmd_recover(home: &Path, args: &mut Vec<String>) -> Result<CommandResult, CliError> {
    let bundle = take_flag(args, "--bundle")?
        .ok_or_else(|| CliError::Usage("identity recover needs --bundle FILE".into()))?;
    let escrow = take_flag(args, "--escrow")?
        .ok_or_else(|| CliError::Usage("identity recover needs --escrow FILE".into()))?;
    if !args.is_empty() {
        return Err(CliError::Usage(
            "unexpected identity recover arguments".into(),
        ));
    }
    recover(home, &bundle, &escrow)
}

/// `identity recover` with its two files already separated from the options.
pub fn recover(home: &Path, bundle: &str, escrow: &str) -> Result<CommandResult, CliError> {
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
    let _guard = lock(home)?;
    let live = layout(home)?;
    if live.generation > 0
        || live.human_seed.symlink_metadata().is_ok()
        || live.device_seed.symlink_metadata().is_ok()
        || live.human_kel.symlink_metadata().is_ok()
    {
        return Err(CliError::AlreadyInitialized);
    }
    let hex_text = fs::read_to_string(bundle).map_err(|e| CliError::Io(e.to_string()))?;
    let bundle_bytes = crate::identity::hex_decode(hex_text.trim())?;
    let (human_kel_bytes, _device_kel_bytes) = unbundle_kels(&bundle_bytes)?;
    let kel = Kel::from_bytes(&human_kel_bytes).map_err(id_err)?;
    let escrow_text =
        Zeroizing::new(fs::read_to_string(escrow).map_err(|e| CliError::Io(e.to_string()))?);
    let mut lines = escrow_text.lines();
    if lines.next() != Some(ESCROW_HEADER) {
        return Err(CliError::Identity("not an identity escrow file".into()));
    }
    let scid = lines
        .next()
        .and_then(|l| l.strip_prefix("scid="))
        .ok_or_else(|| CliError::Identity("escrow has no scid".into()))?;
    if scid != kel.scid() {
        return Err(CliError::Identity(
            "the escrow belongs to a different identity than the KEL bundle".into(),
        ));
    }
    let seed_bytes = crate::identity::hex_decode(
        lines
            .next()
            .and_then(|l| l.strip_prefix("next_seed="))
            .ok_or_else(|| CliError::Identity("escrow has no next_seed".into()))?,
    )?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| CliError::Identity("escrow seed has the wrong length".into()))?;
    let seed = Zeroizing::new(seed);
    let fresh_next = mini_crypto::random_32().map_err(id_err)?;
    let mut human = Controller::recover_from_kel(
        &kel,
        vec![SigningKey::from_seed(&seed)],
        vec![SigningKey::from_seed(&fresh_next)],
        1,
    )
    .map_err(id_err)?;
    human.revoke_all_devices().map_err(id_err)?;
    let (d_current, d_next) = fresh_seed_pair()?;
    let device = Controller::incept_device_single_from_seeds(&human.did(), &d_current, &d_next)
        .map_err(id_err)?;
    human
        .delegate_device(&device.did(), Capabilities::primary())
        .map_err(id_err)?;
    let plain = |a: &[u8; 32], b: &[u8; 32]| {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(a);
        v.extend_from_slice(b);
        Zeroizing::new(v)
    };
    // Keep the KELs as they stood before the recovery (the lost device was
    // still delegated then): `sequence::next` needs them to verify objects the
    // lost device signed, so the author sequence continues after them instead
    // of restarting below them.
    let history = home.join("identity-history");
    private_dir_all(&history)?;
    replace_seed_file(
        &history.join(format!(
            "pre-recovery-{}.bundle",
            &human.scid()[..16.min(human.scid().len())]
        )),
        &bundle_bytes,
    )?;
    stage_and_commit(
        home,
        &live,
        &plain(&seed, &fresh_next),
        &plain(&d_current, &d_next),
        &human.kel(),
        &device.kel(),
    )?;
    Ok(result(
        home,
        format!(
            "identity recovered\n  human:  {}\n  device: {} (new; every earlier device was revoked)",
            human.did().as_str(),
            device.did().as_str()
        ),
        vec![
            ("human_did", JsonValue::str(human.did().as_str())),
            ("device_did", JsonValue::str(device.did().as_str())),
            ("recovered", JsonValue::Bool(true)),
        ],
    ))
}

fn private_dir_all(path: &Path) -> Result<(), CliError> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path).map_err(|e| CliError::Io(e.to_string()))
}

/// The human and device KELs recorded by `identity recover` (see
/// `cmd_recover`), each pair as `(human, device)`. Unreadable or unparsable
/// history is an error, never silently dropped: a missing floor must not look
/// like "no history".
pub fn load_history(home: &Path) -> Result<Vec<(Kel, Kel)>, CliError> {
    let dir = home.join("identity-history");
    let rd = match fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CliError::Io(e.to_string())),
    };
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| CliError::Io(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("pre-recovery-") || !name.ends_with(".bundle") {
            continue;
        }
        let bytes = fs::read(entry.path()).map_err(|e| CliError::Io(e.to_string()))?;
        let (h, d) = unbundle_kels(&bytes)?;
        out.push((
            Kel::from_bytes(&h).map_err(id_err)?,
            Kel::from_bytes(&d).map_err(id_err)?,
        ));
    }
    Ok(out)
}
