//! `mini contact` and `mini msg`: consent-based first contact and private
//! messages as sealed objects (D-0780), over the persisted identity.
//!
//! Flow: the *issuer* of a grant is the person who consents to be contacted.
//! Bob runs `contact card --out bob.card` and gives it to Alice **only** (one
//! card per correspondent: a card's prekeys are one-time). Alice runs
//! `contact grant --card bob.card --budget N --valid-secs S --out g.sealed`;
//! Bob runs `contact accept g.sealed`, then `msg send --grant ID --text ...
//! --out m.sealed`; Alice runs `msg receive m.sealed`. Both sides must already
//! have `kel trust`ed each other.
//!
//! **Carrier.** Sealed objects are files: the caller moves them. There is **no
//! relay mailbox store** in this tree for the CLI to deliver through
//! (`mini-relay` has the mailbox *capability* objects and a relay transport,
//! but no store a client can post to), so this module does not claim mailbox
//! delivery. The ledgers below (budget, expiry, revocation, replay) are
//! **local state on the issuer's device**, enforced when the issuer receives.
//!
//! **Secrecy.** See `crate::sealed` for the exact account: one-time prekeys,
//! erased after delivery; what an interrupted or retried send does not break:
//! a send first records the message in an outbox (id, text, prekey), then
//! writes the object; `msg send --retry ID` re-seals the *same* message id to
//! the *same* prekey, so a retry can neither lose the message nor deliver it
//! twice (the receiver's ledger and the erased prekey refuse the second copy).
//!
//! The blocklist (`mini safety`) is consulted on every step. Unaudited.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::identity::{self, fault_point};
use crate::json::{CommandResult, JsonValue};
use crate::sealed::{
    self, ContactGrantRequest, PrekeySecret, PrivateMessageRequest, MAX_CARD_PREKEYS,
    MAX_SEALED_BYTES, PREKEY_SECRET_LEN,
};
use crate::{CliError, Result};

const MAX_LEDGER_BYTES: u64 = 256 * 1024;
/// A grant's budget cannot exceed the one-time prekeys a card can carry.
const MAX_BUDGET: u32 = MAX_CARD_PREKEYS as u32;
const MAX_LIVE_PREKEYS: usize = 128;
/// Default lifetime of a contact card (and so of its unspent prekeys).
const CARD_TTL_MS: u64 = 30 * 24 * 3600 * 1000;

fn usage(m: &str) -> CliError {
    CliError::Usage(m.to_string())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex16(s: &str) -> Result<[u8; 16]> {
    let v = identity::hex_decode(s).map_err(|_| usage("an id is 32 hex characters"))?;
    v.try_into()
        .map_err(|_| usage("an id is 32 hex characters"))
}

/// Every option that takes a value in `contact` and `msg`. The scanner below
/// skips the value of any of these, so a VALUE (a message text, a path) that
/// happens to spell an option name is never read as that option.
const VALUE_FLAGS: &[&str] = &[
    "--out",
    "--retry",
    "--grant",
    "--credit-file",
    "--label",
    "--text",
    "--card",
    "--budget",
    "--valid-secs",
    "--from",
];

/// Where the option `name` starts in `args`, walking option by option so that
/// option values are never mistaken for options.
fn flag_position(args: &[String], name: &str) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return Some(i);
        }
        i += if VALUE_FLAGS.contains(&args[i].as_str()) {
            2
        } else {
            1
        };
    }
    None
}

/// Remove the option `name` together with its value (and only that pair).
fn take_flag(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    match flag_position(args, name) {
        None => Ok(None),
        Some(i) if i + 1 < args.len() => {
            let v = args.remove(i + 1);
            args.remove(i);
            Ok(Some(v))
        }
        Some(_) => Err(usage(&format!("{name} needs a value"))),
    }
}

/// Remove a valueless switch such as `--clear`.
fn take_switch(args: &mut Vec<String>, name: &str) -> bool {
    match flag_position(args, name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

fn need(args: &mut Vec<String>, name: &str) -> Result<String> {
    take_flag(args, name)?.ok_or_else(|| usage(&format!("missing {name}")))
}

fn none_left(args: &[String]) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(usage("unexpected arguments"))
    }
}

/// Create `path` (and missing ancestors) owner-only, and make the new
/// directory entries durable: each created directory and its parent are
/// flushed, so a published card cannot outlive the directory that holds its
/// secrets.
fn private_dir(path: &Path) -> Result<()> {
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || p.symlink_metadata().is_ok() {
            break;
        }
        missing.push(p.to_path_buf());
        cur = p.parent();
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path).map_err(|e| CliError::Io(e.to_string()))?;
    for dir in missing.iter().rev() {
        mini_durable::sync_directory(dir).map_err(|e| CliError::Io(e.to_string()))?;
        mini_durable::sync_parent(dir).map_err(|e| CliError::Io(e.to_string()))?;
    }
    Ok(())
}

fn write_new_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| CliError::Io(e.to_string()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| CliError::Io(e.to_string()))?;
    // The file's own flush is not enough: flush the directory entry too, or a
    // power cut can lose the name (and with it the secret) after a card that
    // depends on it was published.
    mini_durable::sync_parent(path).map_err(|e| CliError::Io(e.to_string()))
}

/// Create or replace an owner-only output file atomically.
fn write_private_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    identity::replace_seed_file(path, bytes)
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| CliError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() || meta.len() > max {
        return Err(CliError::Io(format!(
            "{} is not a plain file within bounds",
            path.display()
        )));
    }
    fs::read(path).map_err(|e| CliError::Io(e.to_string()))
}

// ---- prekeys ------------------------------------------------------------------

fn prekey_dir(home: &Path) -> PathBuf {
    home.join("prekeys")
}

fn live_prekeys(home: &Path) -> usize {
    fs::read_dir(prekey_dir(home))
        .map(|r| r.count())
        .unwrap_or(0)
}

fn new_prekeys(home: &Path, n: usize) -> Result<Vec<PrekeySecret>> {
    if live_prekeys(home) + n > MAX_LIVE_PREKEYS {
        // Reclaim what is safe to reclaim (expired cards, the unused prekeys
        // of cards whose purpose is complete) before refusing.
        retire_prekeys_locked(home, crate::sequence::now_ms())?;
    }
    if live_prekeys(home) + n > MAX_LIVE_PREKEYS {
        return Err(CliError::Identity(format!(
            "too many unspent prekeys ({MAX_LIVE_PREKEYS} at most) that are still needed; `mini contact retire` reclaims the rest"
        )));
    }
    private_dir(&prekey_dir(home))?;
    let mut out = Vec::new();
    for _ in 0..n {
        let (id, bytes) = PrekeySecret::generate_bytes()?;
        fault_point("writing a prekey")?;
        write_new_private(&prekey_dir(home).join(hex(&id)), bytes.as_ref())?;
        out.push(PrekeySecret::from_bytes(id, &bytes));
    }
    fault_point("flushing the prekey directory")?;
    mini_durable::sync_directory(&prekey_dir(home)).map_err(|e| CliError::Io(e.to_string()))?;
    Ok(out)
}

fn load_prekey(home: &Path, id: &[u8; 16]) -> Result<PrekeySecret> {
    let path = prekey_dir(home).join(hex(id));
    let bytes = Zeroizing::new(read_bounded(&path, PREKEY_SECRET_LEN as u64).map_err(|_| {
        CliError::Identity(
            "no such prekey here: it was already spent and erased, or it was never issued by this home"
                .into(),
        )
    })?);
    let arr: Zeroizing<[u8; PREKEY_SECRET_LEN]> = Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| CliError::Identity("a prekey file has the wrong length".into()))?,
    );
    Ok(PrekeySecret::from_bytes(*id, &arr))
}

/// Erase a spent prekey: overwrite with zeros, flush, unlink. Best effort on
/// flash and journaled filesystems (see `crate::sealed`).
fn erase_prekey(home: &Path, id: &[u8; 16]) -> Result<()> {
    let path = prekey_dir(home).join(hex(id));
    if path.symlink_metadata().is_err() {
        return Ok(());
    }
    fault_point("erasing a spent prekey")?;
    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&path) {
        let _ = f.write_all(&[0u8; PREKEY_SECRET_LEN]);
        let _ = f.sync_all();
    }
    fs::remove_file(&path).map_err(|e| CliError::Io(e.to_string()))?;
    mini_durable::sync_parent(&path).map_err(|e| CliError::Io(e.to_string()))?;
    mark_card_consumed(home, id);
    Ok(())
}

// ---- card lifetimes and retirement -------------------------------------------------

fn cards_dir(home: &Path) -> PathBuf {
    home.join("contacts").join("cards")
}

/// A prekey of one of our cards was spent: remember that the card has done
/// its job (benign if it races: it only ever flips 0 to 1).
fn mark_card_consumed(home: &Path, prekey: &[u8; 16]) {
    let Ok(rd) = fs::read_dir(cards_dir(home)) else {
        return;
    };
    let want = hex(prekey);
    for e in rd.flatten() {
        if let Ok(mut rec) = load_record(&e.path()) {
            let has = rec
                .get("prekeys")
                .map(|p| p.split(';').any(|x| x == want))
                .unwrap_or(false);
            if has && rec.get("consumed").unwrap_or("0") != "1" {
                rec.set("consumed", "1".into());
                let _ = write_private_replace(&e.path(), rec.render().as_bytes());
            }
        }
    }
}

/// Erase the unspent prekeys of cards that no longer have a purpose, and
/// forget those cards. A card is retired when it has expired; when it is a
/// one-correspondent contact card whose grant has been accepted (one prekey
/// was spent, the rest can never be used); or when it is the issuer card of a
/// grant that is revoked, expired or fully used. Prekeys that belong to no card
/// record at all (a card creation that was interrupted) are erased too.
/// Returns `(prekeys_erased, cards_retired)`.
pub fn retire_prekeys(home: &Path, now_ms: u64) -> Result<(usize, usize)> {
    private_dir(home)?;
    let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    retire_prekeys_locked(home, now_ms)
}

/// [`retire_prekeys`] for a caller that already holds `contacts.lock` (the
/// lock is not re-entrant).
fn retire_prekeys_locked(home: &Path, now_ms: u64) -> Result<(usize, usize)> {
    // PASS 1: a complete, successfully parsed inventory of every card record.
    // Any read or parse problem, including an entry the directory iterator
    // could not return, stops here with nothing erased: an unreadable record
    // must never turn its prekeys into "orphans".
    let mut cards: Vec<(PathBuf, Record)> = Vec::new();
    match fs::read_dir(cards_dir(home)) {
        Ok(rd) => {
            for entry in rd {
                let e = entry.map_err(|e| {
                    CliError::Io(format!(
                        "the card inventory could not be read ({e}); nothing was retired"
                    ))
                })?;
                let name = e.file_name().to_string_lossy().to_string();
                // Card ids are 32 hex characters; anything else (such as a
                // temporary left by an interrupted write) is not a card.
                if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let rec = load_record(&e.path()).map_err(|_| {
                    CliError::Io(format!(
                        "card record {name} is unreadable or malformed; nothing was retired (repair or remove it by hand)"
                    ))
                })?;
                if rec.get("prekeys").is_err() || rec.num("expires_ms").is_err() {
                    return Err(CliError::Io(format!(
                        "card record {name} is incomplete; nothing was retired (repair or remove it by hand)"
                    )));
                }
                cards.push((e.path(), rec));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::Io(format!(
                "the card inventory could not be read ({e}); nothing was retired"
            )))
        }
    }
    let mut on_disk: Vec<String> = Vec::new();
    match fs::read_dir(prekey_dir(home)) {
        Ok(rd) => {
            for entry in rd {
                let e = entry.map_err(|e| {
                    CliError::Io(format!(
                        "the prekey directory could not be read ({e}); nothing was retired"
                    ))
                })?;
                on_disk.push(e.file_name().to_string_lossy().to_string());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CliError::Io(format!(
                "the prekey directory could not be read ({e}); nothing was retired"
            )))
        }
    }

    // PASS 2: act on the verified inventory.
    let mut erased = 0usize;
    let mut retired = 0usize;
    let mut referenced: std::collections::BTreeSet<String> = Default::default();
    for (path, rec) in &cards {
        let ids: Vec<String> = rec
            .get("prekeys")
            .unwrap_or("")
            .split(';')
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect();
        let expired = rec.num("expires_ms").map(|t| t < now_ms).unwrap_or(false);
        let done = match rec.get("kind").unwrap_or("contact") {
            "grant" => unhex16(rec.get("grant").unwrap_or(""))
                .ok()
                .and_then(|g| load_record(&issued_path(home, &g)).ok())
                .map(|g| {
                    g.get("revoked").unwrap_or("0") == "1"
                        || g.num("expires_ms").map(|t| t < now_ms).unwrap_or(true)
                        || g.num("used").unwrap_or(0) >= g.num("budget").unwrap_or(0)
                })
                // No issued ledger (yet): the grant is not finished.
                .unwrap_or(false),
            _ => rec.get("consumed").unwrap_or("0") == "1",
        };
        if expired || done {
            for id in &ids {
                if let Ok(raw) = unhex16(id) {
                    if prekey_dir(home).join(id).symlink_metadata().is_ok() {
                        erase_prekey(home, &raw)?;
                        erased += 1;
                    }
                }
            }
            fault_point("forgetting a retired card")?;
            let _ = fs::remove_file(path);
            retired += 1;
        } else {
            referenced.extend(ids);
        }
    }
    // Orphans: prekey files that no live card record accounts for. Safe to
    // sweep because the inventory above was complete.
    for name in on_disk {
        if !referenced.contains(&name) && !cards_cover(&cards, &name) {
            if let Ok(raw) = unhex16(&name) {
                if prekey_dir(home).join(&name).symlink_metadata().is_ok() {
                    erase_prekey(home, &raw)?;
                    erased += 1;
                }
            }
        }
    }
    Ok((erased, retired))
}

/// Whether any parsed card record (live or just retired) names `prekey`; a
/// retired card's prekeys are already erased above.
fn cards_cover(cards: &[(PathBuf, Record)], prekey: &str) -> bool {
    cards.iter().any(|(_, r)| {
        r.get("prekeys")
            .map(|p| p.split(';').any(|x| x == prekey))
            .unwrap_or(false)
    })
}

fn used_dir(home: &Path) -> PathBuf {
    home.join("contacts").join("used")
}

/// The first prekey of `card` this home has not already sealed to, marked
/// spent before anything is sealed (a crash then wastes a prekey, never
/// reuses one).
fn take_card_prekey(home: &Path, card: &sealed::VerifiedCard) -> Result<usize> {
    private_dir(&used_dir(home))?;
    for (i, p) in card.prekeys.iter().enumerate() {
        let mark = used_dir(home).join(hex(&p.id()));
        if mark.symlink_metadata().is_err() {
            fault_point("marking a recipient prekey spent")?;
            commit_new_file(&mark, b"grant")?;
            return Ok(i);
        }
    }
    Err(CliError::Identity(
        "every prekey on this card is spent: ask for a fresh card (one card per correspondent)"
            .into(),
    ))
}

/// Write `bytes` to `path` so that it is either absent or complete: a flushed
/// temporary in the same directory, hard-linked into place (which fails if the
/// name exists), then the temporary is removed.
fn commit_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    // A fresh, unpredictable temporary created exclusively: an existing file
    // is never removed, and only the file made here is cleaned up.
    let tmp = identity::fresh_temp_path(path)?;
    write_new_private(&tmp, bytes)?;
    let linked = fs::hard_link(&tmp, path).map_err(|e| CliError::Io(e.to_string()));
    let _ = fs::remove_file(&tmp);
    linked?;
    mini_durable::sync_parent(path).map_err(|e| CliError::Io(e.to_string()))
}

fn is_whole_marker(bytes: &[u8]) -> bool {
    bytes == b"grant" || (bytes.len() == 32 && bytes.iter().all(|b| b.is_ascii_hexdigit()))
}

/// Reserve `prekey` for message `mid`, idempotently and atomically. The
/// marker names the message, so a resumed send finds its own reservation and
/// another message cannot take it. A marker that is empty or partial (left by
/// an interruption in an earlier version of this step) is rebuilt from the
/// durable outbox record, which names the message and its chosen prekey. The
/// caller holds `contacts.lock`.
fn reserve_prekey(home: &Path, prekey: &[u8; 16], mid: &[u8; 16]) -> Result<()> {
    private_dir(&used_dir(home))?;
    let mark = used_dir(home).join(hex(prekey));
    match fs::read(&mark) {
        Ok(existing) if existing == hex(mid).as_bytes() => Ok(()),
        Ok(existing) if is_whole_marker(&existing) => Err(CliError::Identity(
            "that prekey is already reserved by another message".into(),
        )),
        Ok(_) => {
            // Partial marker: believe it only if the outbox says it is ours.
            let ob = load_record(&outbox_path(home, mid))?;
            if ob
                .get("prekey_id")
                .map(|p| p == hex(prekey))
                .unwrap_or(false)
            {
                fault_point("repairing a partial prekey marker")?;
                write_private_replace(&mark, hex(mid).as_bytes())
            } else {
                Err(CliError::Identity(
                    "that prekey has a damaged reservation that this message does not own".into(),
                ))
            }
        }
        Err(_) => {
            fault_point("marking a recipient prekey spent")?;
            commit_new_file(&mark, hex(mid).as_bytes())
        }
    }
}

/// The first prekey of `card` that neither a marker nor an outbox record
/// already claims.
fn choose_unreserved_prekey(home: &Path, card: &sealed::VerifiedCard) -> Result<usize> {
    let mut claimed: std::collections::BTreeSet<String> = Default::default();
    if let Ok(rd) = fs::read_dir(home.join("outbox")) {
        for e in rd.flatten() {
            if let Ok(rec) = load_record(&e.path()) {
                if let Ok(id) = rec.get("prekey_id") {
                    claimed.insert(id.to_string());
                }
            }
        }
    }
    card.prekeys
        .iter()
        .position(|p| {
            let id = hex(&p.id());
            !claimed.contains(&id) && used_dir(home).join(&id).symlink_metadata().is_err()
        })
        .ok_or_else(|| {
            CliError::Identity(
                "every prekey on this card is spent: ask for a fresh card (one card per correspondent)"
                    .into(),
            )
        })
}

/// Messages recorded in the outbox for `grant` (the sender's budget use).
fn outbox_count(home: &Path, grant: &[u8; 16]) -> usize {
    let want = hex(grant);
    fs::read_dir(home.join("outbox"))
        .map(|rd| {
            rd.flatten()
                .filter(|e| !e.file_name().to_string_lossy().contains('.'))
                .filter_map(|e| load_record(&e.path()).ok())
                .filter(|r| r.get("grant").map(|g| g == want).unwrap_or(false))
                .count()
        })
        .unwrap_or(0)
}

// ---- ledgers ------------------------------------------------------------------

/// Key states of a sender this home has marked compromised (`contact
/// distrust`): messages bound to any sequence at or after `from` are refused.
struct Distrusted {
    from: std::collections::BTreeMap<String, u64>,
}

impl sealed::KeyStatePolicy for Distrusted {
    fn is_revoked(&self, sender: &did_mini::Did, sn: u64) -> bool {
        self.from
            .get(sender.scid())
            .map(|f| sn >= *f)
            .unwrap_or(false)
    }
}

fn distrust_dir(home: &Path) -> PathBuf {
    home.join("contacts").join("distrust")
}

fn load_distrusted(home: &Path) -> Result<Distrusted> {
    let mut from = std::collections::BTreeMap::new();
    match fs::read_dir(distrust_dir(home)) {
        Ok(rd) => {
            for e in rd {
                let e = e.map_err(|e| CliError::Io(e.to_string()))?;
                let rec = load_record(&e.path())?;
                from.insert(
                    e.file_name().to_string_lossy().to_string(),
                    rec.num("from_sn")?,
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CliError::Io(e.to_string())),
    }
    Ok(Distrusted { from })
}

fn issued_path(home: &Path, id: &[u8; 16]) -> PathBuf {
    home.join("contacts").join("issued").join(hex(id))
}
fn held_path(home: &Path, id: &[u8; 16]) -> PathBuf {
    home.join("contacts").join("held").join(hex(id))
}
fn outbox_path(home: &Path, id: &[u8; 16]) -> PathBuf {
    home.join("outbox").join(hex(id))
}

/// A tiny `key=value` record.
#[derive(Debug, Default, Clone)]
struct Record(Vec<(String, String)>);

impl Record {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text =
            std::str::from_utf8(bytes).map_err(|_| CliError::Io("ledger is not UTF-8".into()))?;
        let mut v = Vec::new();
        for l in text.lines() {
            let (k, val) = l
                .split_once('=')
                .ok_or_else(|| CliError::Io("corrupt ledger".into()))?;
            v.push((k.to_string(), val.to_string()));
        }
        Ok(Record(v))
    }
    fn get(&self, k: &str) -> Result<&str> {
        self.0
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| CliError::Io(format!("ledger has no {k}")))
    }
    fn num(&self, k: &str) -> Result<u64> {
        self.get(k)?
            .parse()
            .map_err(|_| CliError::Io(format!("ledger {k} is not a number")))
    }
    fn set(&mut self, k: &str, v: String) {
        if let Some(e) = self.0.iter_mut().find(|(a, _)| a == k) {
            e.1 = v;
        } else {
            self.0.push((k.to_string(), v));
        }
    }
    fn render(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
    }
}

fn save_record(path: &Path, r: &Record) -> Result<()> {
    if let Some(p) = path.parent() {
        private_dir(p)?;
    }
    fault_point("writing a ledger record")?;
    write_private_replace(path, r.render().as_bytes())
}

fn load_record(path: &Path) -> Result<Record> {
    Record::parse(&read_bounded(path, MAX_LEDGER_BYTES)?)
}

fn field(k: &str, v: JsonValue) -> (String, JsonValue) {
    (k.to_string(), v)
}

fn result(human: String, fields: Vec<(String, JsonValue)>) -> CommandResult {
    CommandResult::new(human).field("result", JsonValue::Object(fields))
}

fn card_from_file(
    path: &str,
    oracle: &dyn mini_forge::IdentityOracle,
) -> Result<sealed::VerifiedCard> {
    sealed::verify_card(
        &read_bounded(Path::new(path), MAX_SEALED_BYTES as u64)?,
        oracle,
        sealed::CardPolicy::CurrentKey,
        crate::sequence::now_ms(),
    )
}

/// Undo an allocation that was never published: erase the prekeys of the card
/// whose first prekey is `card_id`, then forget the record. The caller holds
/// `contacts.lock`.
fn rollback_card(home: &Path, card_id: &str) {
    let path = cards_dir(home).join(card_id);
    if let Ok(rec) = load_record(&path) {
        for id in rec.get("prekeys").unwrap_or("").split(';') {
            if let Ok(raw) = unhex16(id) {
                let _ = erase_prekey(home, &raw);
            }
        }
    }
    let _ = fs::remove_file(&path);
}

/// Issue a card of `n` fresh prekeys valid until `expires_at_ms`, and record
/// its lifetime so its unused prekeys can be retired. `grant` is set for the
/// issuer card of a grant, which stays needed until that grant ends.
fn fresh_card(
    home: &Path,
    human: &did_mini::Controller,
    n: usize,
    expires_at_ms: u64,
    grant: Option<&[u8; 16]>,
) -> Result<(Vec<u8>, String)> {
    private_dir(home)?;
    let secrets = new_prekeys(home, n)?;
    let refs: Vec<&PrekeySecret> = secrets.iter().collect();
    let bytes = sealed::make_card(human, &refs, expires_at_ms)?;
    let mut rec = Record::default();
    rec.set(
        "kind",
        if grant.is_some() { "grant" } else { "contact" }.into(),
    );
    rec.set("grant", grant.map(|g| hex(g)).unwrap_or_default());
    rec.set("expires_ms", expires_at_ms.to_string());
    rec.set("consumed", "0".into());
    rec.set(
        "prekeys",
        secrets
            .iter()
            .map(|k| hex(&k.public().id()))
            .collect::<Vec<_>>()
            .join(";"),
    );
    private_dir(&cards_dir(home))?;
    let card_id = hex(&secrets[0].public().id());
    save_record(&cards_dir(home).join(&card_id), &rec)?;
    Ok((bytes, card_id))
}

/// One line per grant this home issued or holds, with its budget use and
/// revocation (what `contact list` prints). Read-only.
pub fn grant_lines(home: &Path) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for (kind, dir) in [
        ("issued", home.join("contacts/issued")),
        ("held", home.join("contacts/held")),
    ] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut names: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        names.sort();
        for p in names {
            let rec = load_record(&p)?;
            let id = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string();
            let who = rec
                .get("holder")
                .or_else(|_| rec.get("issuer"))?
                .to_string();
            let used = rec.num("used").unwrap_or_else(|_| {
                unhex16(&id)
                    .map(|g| outbox_count(home, &g) as u64)
                    .unwrap_or(0)
            });
            let revoked = rec.get("revoked").unwrap_or("0");
            lines.push(format!(
                "{kind} {id} peer={who} used={used}/{} revoked={revoked}",
                rec.num("budget")?
            ));
        }
    }
    Ok(lines)
}

/// A received text message as stored in the inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxMessage {
    /// The stored file name (`<grant>-<message id>.msg`).
    pub name: String,
    /// The grant id (32 hex characters) it arrived under.
    pub grant_id: String,
    /// The message id (32 hex characters).
    pub message_id: String,
    pub from: String,
    pub sent_at_ms: u64,
    pub text: String,
}

/// Most received messages one page may hold.
pub const MAX_INBOX_PAGE: usize = 200;
/// Most received messages the inbox index will scan; beyond it a listing is an
/// error, never a silent cut.
pub const MAX_INBOX_SCAN: usize = 100_000;

/// One page of received messages, newest first, with the total so the caller
/// can always say "showing N of M" and reach the rest through `next`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxPage {
    pub messages: Vec<InboxMessage>,
    /// Every received text message.
    pub total: u64,
    /// The cursor of the next (older) page, if there is one.
    pub next: Option<String>,
}

/// `<grant>-<message>.msg` -> (grant, message) when both are 32 lowercase hex.
fn split_inbox_name(name: &str) -> Option<(&str, &str)> {
    let stem = name.strip_suffix(".msg")?;
    let (grant, message) = stem.split_once('-')?;
    let ok = |h: &str| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (ok(grant) && ok(message)).then_some((grant, message))
}

fn parse_inbox_file(name: &str, text: &str) -> Option<InboxMessage> {
    let (grant, message) = split_inbox_name(name)?;
    let (head, body) = text.split_once("\n\n")?;
    let mut from = None;
    let mut sent = None;
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("from=") {
            from = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("sent_at_ms=") {
            sent = v.parse().ok();
        }
    }
    Some(InboxMessage {
        name: name.to_string(),
        grant_id: grant.to_string(),
        message_id: message.to_string(),
        from: from?,
        sent_at_ms: sent?,
        text: body.strip_suffix('\n').unwrap_or(body).to_string(),
    })
}

/// `(sent_at_ms, grant-message stem)` of every received message, newest first.
/// Only each file's header is read.
fn inbox_index(home: &Path) -> Result<Vec<(u64, String)>> {
    use std::io::Read;
    let Ok(rd) = fs::read_dir(home.join("inbox")) else {
        return Ok(Vec::new());
    };
    let mut keys = Vec::new();
    for entry in rd.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if split_inbox_name(&name).is_none() {
            continue;
        }
        if keys.len() >= MAX_INBOX_SCAN {
            return Err(CliError::Io(format!(
                "the inbox holds more than {MAX_INBOX_SCAN} messages; archive some before listing"
            )));
        }
        let Ok(file) = fs::File::open(entry.path()) else {
            continue;
        };
        let mut head = Vec::new();
        if file.take(2048).read_to_end(&mut head).is_err() {
            continue;
        }
        let head = String::from_utf8_lossy(&head);
        let Some(sent) = head.lines().find_map(|l| {
            l.strip_prefix("sent_at_ms=")
                .and_then(|v| v.parse::<u64>().ok())
        }) else {
            continue;
        };
        keys.push((sent, name.trim_end_matches(".msg").to_string()));
    }
    keys.sort_by(|a, b| b.cmp(a));
    Ok(keys)
}

/// Whether `cursor` is `<sent_at_ms>:<grant>-<message>`.
pub fn valid_inbox_cursor(cursor: &str) -> bool {
    let Some((ms, stem)) = cursor.split_once(':') else {
        return false;
    };
    !ms.is_empty()
        && ms.len() <= 20
        && ms.bytes().all(|b| b.is_ascii_digit())
        && split_inbox_name(&format!("{stem}.msg")).is_some()
}

/// One page of received messages, newest first. `after` is the `next` cursor of
/// the previous page; `limit` is clamped to `1..=`[`MAX_INBOX_PAGE`]. Read-only.
pub fn inbox_page(home: &Path, after: Option<&str>, limit: usize) -> Result<InboxPage> {
    let limit = limit.clamp(1, MAX_INBOX_PAGE);
    let index = inbox_index(home)?;
    let total = index.len() as u64;
    let start = match after {
        None => 0,
        Some(c) => {
            if !valid_inbox_cursor(c) {
                return Err(usage("not a message page cursor"));
            }
            let (ms, stem) = c.split_once(':').expect("checked");
            let key = (
                ms.parse::<u64>()
                    .map_err(|_| usage("not a message page cursor"))?,
                stem.to_string(),
            );
            // The index is newest first: skip everything at or newer than the cursor.
            index.partition_point(|k| k >= &key)
        }
    };
    let page: Vec<&(u64, String)> = index[start..].iter().take(limit).collect();
    let next = if start + page.len() < index.len() {
        page.last().map(|(ms, stem)| format!("{ms}:{stem}"))
    } else {
        None
    };
    let messages = page
        .into_iter()
        .filter_map(|(_, stem)| {
            let name = format!("{stem}.msg");
            let bytes = read_bounded(&home.join("inbox").join(&name), MAX_LEDGER_BYTES).ok()?;
            parse_inbox_file(&name, &String::from_utf8(bytes).ok()?)
        })
        .collect();
    Ok(InboxPage {
        messages,
        total,
        next,
    })
}

/// One received message by its grant id and message id.
pub fn inbox_read(home: &Path, grant: &str, message: &str) -> Result<InboxMessage> {
    let name = format!("{grant}-{message}.msg");
    if split_inbox_name(&name).is_none() {
        return Err(usage("an id is 32 lowercase hex characters"));
    }
    let bytes = read_bounded(&home.join("inbox").join(&name), MAX_LEDGER_BYTES)
        .map_err(|_| usage("no such received message"))?;
    String::from_utf8(bytes)
        .ok()
        .and_then(|t| parse_inbox_file(&name, &t))
        .ok_or_else(|| CliError::Io("that stored message is damaged".into()))
}

/// The names of the received text messages (unsorted), for noticing which
/// message a receive just added.
pub fn inbox_names(home: &Path) -> std::collections::BTreeSet<String> {
    fs::read_dir(home.join("inbox"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| split_inbox_name(n).is_some())
                .collect()
        })
        .unwrap_or_default()
}

/// A parsed `contact` command: every value already separated from every option
/// name. The CLI parses argv into this; the journey service builds it directly,
/// so no free-form value ever travels through an argument parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactCmd {
    Card {
        out: String,
        valid_secs: Option<u64>,
    },
    Grant {
        card_file: String,
        budget: u32,
        valid: u64,
        out: String,
    },
    Accept {
        file: String,
    },
    List,
    Revoke {
        id: [u8; 16],
    },
    Distrust {
        who: did_mini::Did,
        from: Option<u64>,
        clear: bool,
    },
    Retire,
}

impl ContactCmd {
    fn verb(&self) -> &'static str {
        match self {
            ContactCmd::Card { .. } => "card",
            ContactCmd::Grant { .. } => "grant",
            ContactCmd::Accept { .. } => "accept",
            ContactCmd::List => "list",
            ContactCmd::Revoke { .. } => "revoke",
            ContactCmd::Distrust { .. } => "distrust",
            ContactCmd::Retire => "retire",
        }
    }
}

/// Parse `contact` arguments (the part after `contact`) into a typed command.
pub fn parse_contact(mut args: Vec<String>) -> Result<ContactCmd> {
    let verb = if args.is_empty() {
        return Err(usage(
            "contact card|grant|accept|list|revoke|retire|distrust",
        ));
    } else {
        args.remove(0)
    };
    let cmd = match verb.as_str() {
        "card" => {
            let out = need(&mut args, "--out")?;
            let valid_secs: Option<u64> = take_flag(&mut args, "--valid-secs")?
                .map(|v| v.parse().map_err(|_| usage("--valid-secs is a number")))
                .transpose()?;
            none_left(&args)?;
            ContactCmd::Card { out, valid_secs }
        }
        "grant" => {
            let card_file = need(&mut args, "--card")?;
            let budget: u32 = need(&mut args, "--budget")?
                .parse()
                .map_err(|_| usage("--budget is a number"))?;
            let valid: u64 = need(&mut args, "--valid-secs")?
                .parse()
                .map_err(|_| usage("--valid-secs is a number"))?;
            let out = need(&mut args, "--out")?;
            none_left(&args)?;
            ContactCmd::Grant {
                card_file,
                budget,
                valid,
                out,
            }
        }
        "accept" => {
            let file = args.pop().ok_or_else(|| usage("contact accept FILE"))?;
            none_left(&args)?;
            ContactCmd::Accept { file }
        }
        "list" => {
            none_left(&args)?;
            ContactCmd::List
        }
        "revoke" => {
            let id = unhex16(&args.pop().ok_or_else(|| usage("contact revoke ID"))?)?;
            none_left(&args)?;
            ContactCmd::Revoke { id }
        }
        "distrust" => {
            // `contact distrust DID --from SN` marks the sender's key states
            // from KEL sequence SN on as compromised here; `--clear` undoes it.
            let who = did_mini::Did::parse(
                &args
                    .first()
                    .cloned()
                    .ok_or_else(|| usage("contact distrust DID --from SN | --clear"))?,
            )
            .map_err(|e| CliError::Identity(e.to_string()))?;
            args.remove(0);
            let clear = take_switch(&mut args, "--clear");
            let from: Option<u64> = take_flag(&mut args, "--from")?
                .map(|v| v.parse().map_err(|_| usage("--from is a number")))
                .transpose()?;
            none_left(&args)?;
            ContactCmd::Distrust { who, from, clear }
        }
        "retire" => {
            none_left(&args)?;
            ContactCmd::Retire
        }
        other => return Err(usage(&format!("unknown `contact` subcommand: {other:?}"))),
    };
    Ok(cmd)
}

pub fn dispatch_contact(home: &Path, args: Vec<String>, json: bool) -> Result<String> {
    execute_contact(home, parse_contact(args)?, json)
}

/// Run a typed `contact` command.
pub fn execute_contact(home: &Path, cmd: ContactCmd, json: bool) -> Result<String> {
    let verb = cmd.verb();
    let r = match cmd {
        ContactCmd::Card { out, valid_secs } => {
            let valid_secs = valid_secs.unwrap_or(CARD_TTL_MS / 1000);
            if valid_secs == 0 {
                return Err(usage("--valid-secs must be positive"));
            }
            let identity = identity::load(home)?;
            let expires = crate::sequence::now_ms().saturating_add(valid_secs.saturating_mul(1000));
            private_dir(home)?;
            // One transaction under the contacts lock: prekeys, then the card
            // record, so `contact retire` can never see (and erase) half a card.
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            if Path::new(&out).symlink_metadata().is_ok() {
                return Err(usage("--out already exists; choose a new file"));
            }
            let (bytes, card_id) =
                fresh_card(home, &identity.human, MAX_CARD_PREKEYS, expires, None)?;
            if let Err(e) = write_new_private(Path::new(&out), &bytes) {
                // Never published: give the allocation back.
                rollback_card(home, &card_id);
                return Err(e);
            }
            result(
                format!(
                    "contact card written to {out}\n  owner: {}\n  give it to ONE correspondent (its prekeys are one-time); they must `mini kel trust` your KEL first",
                    identity.human.did().as_str()
                ),
                vec![
                    field("card_file", JsonValue::str(&out)),
                    field("owner", JsonValue::str(identity.human.did().as_str())),
                    field("prekeys", JsonValue::num(MAX_CARD_PREKEYS as u64)),
                ],
            )
        }
        ContactCmd::Grant {
            card_file,
            budget,
            valid,
            out,
        } => {
            if budget == 0 || budget > MAX_BUDGET || valid == 0 {
                return Err(usage(
                    "--budget must be 1..=16 (one prekey per message) and --valid-secs positive",
                ));
            }
            let identity = identity::load(home)?;
            let oracle = crate::store::build_oracle(home, &identity)?;
            let holder = card_from_file(&card_file, &oracle)?;
            crate::safety::refuse_if_blocked(home, &holder.owner)?;
            // The whole creation (their prekey marker, our card's prekeys and
            // record, the issued ledger) is one transaction under the contacts
            // lock, so `contact retire` never sees a half-built card or grant.
            private_dir(home)?;
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            let idx = take_card_prekey(home, &holder)?;
            let holder_marker = used_dir(home).join(hex(&holder.prekeys[idx].id()));
            let id = mini_crypto::random_32().map_err(|e| CliError::Identity(e.to_string()))?;
            let mut grant_id = [0u8; 16];
            grant_id.copy_from_slice(&id[..16]);
            let expires = crate::sequence::now_ms().saturating_add(valid.saturating_mul(1000));
            let mut issuer_card_id: Option<String> = None;
            let mut publish = || -> Result<()> {
                let (issuer_card, cid) = fresh_card(
                    home,
                    &identity.human,
                    budget as usize,
                    expires,
                    Some(&grant_id),
                )?;
                issuer_card_id = Some(cid);
                let request = ContactGrantRequest {
                    grant_id,
                    budget_messages: budget,
                    expires_at_ms: expires,
                    issuer_card,
                };
                let bytes = sealed::seal_contact_grant(&request, &identity.human, &holder, idx)?;
                let mut rec = Record::default();
                rec.set("holder", holder.owner.as_str().to_string());
                // The holder's key state when the grant was issued: messages
                // under an older, since-rotated state are refused.
                rec.set("holder_sn", holder.signing_sn.to_string());
                rec.set("budget", budget.to_string());
                rec.set("used", "0".into());
                rec.set("expires_ms", expires.to_string());
                rec.set("revoked", "0".into());
                rec.set("seen", String::new());
                save_record(&issued_path(home, &grant_id), &rec)?;
                fault_point("writing the sealed grant")?;
                write_private_replace(Path::new(&out), &bytes)
            };
            if let Err(e) = publish() {
                // Nothing was published: undo the whole allocation (our card's
                // prekeys and record, the issued ledger and the marker that
                // spent the holder's prekey) so nothing is stranded.
                if let Some(cid) = &issuer_card_id {
                    rollback_card(home, cid);
                }
                let _ = fs::remove_file(issued_path(home, &grant_id));
                let _ = fs::remove_file(&holder_marker);
                return Err(e);
            }
            result(
                format!(
                    "contact grant {} for {} written to {out} (budget {budget}, valid {valid}s)",
                    hex(&grant_id),
                    holder.owner.as_str()
                ),
                vec![
                    field("grant_id", JsonValue::str(hex(&grant_id))),
                    field("holder", JsonValue::str(holder.owner.as_str())),
                    field("budget", JsonValue::num(budget as u64)),
                    field("expires_ms", JsonValue::num(expires)),
                ],
            )
        }
        ContactCmd::Accept { file } => {
            let identity = identity::load(home)?;
            let oracle = crate::store::build_oracle(home, &identity)?;
            let bytes = read_bounded(Path::new(&file), MAX_SEALED_BYTES as u64)?;
            let prekey_id = sealed::sealed_prekey_id(&bytes)?;
            let prekey = load_prekey(home, &prekey_id)?;
            let distrusted = load_distrusted(home)?;
            let g = sealed::open_contact_grant_with(
                &prekey,
                &bytes,
                &oracle,
                crate::sequence::now_ms(),
                &distrusted,
            )?;
            crate::safety::refuse_if_blocked(home, &g.issuer)?;
            if g.expires_at_ms < crate::sequence::now_ms() {
                return Err(CliError::Identity("this grant has already expired".into()));
            }
            if held_path(home, &g.grant_id).symlink_metadata().is_ok() {
                erase_prekey(home, &prekey_id)?;
                return Err(CliError::Identity("this grant was already accepted".into()));
            }
            let mut rec = Record::default();
            rec.set("issuer", g.issuer.as_str().to_string());
            rec.set("budget", g.budget_messages.to_string());
            rec.set("expires_ms", g.expires_at_ms.to_string());
            rec.set("sent", "0".into());
            rec.set("card", hex(&g.issuer_card));
            save_record(&held_path(home, &g.grant_id), &rec)?;
            erase_prekey(home, &prekey_id)?;
            result(
                format!(
                    "accepted grant {} from {} (up to {} messages)",
                    hex(&g.grant_id),
                    g.issuer.as_str(),
                    g.budget_messages
                ),
                vec![
                    field("grant_id", JsonValue::str(hex(&g.grant_id))),
                    field("issuer", JsonValue::str(g.issuer.as_str())),
                    field("budget", JsonValue::num(g.budget_messages as u64)),
                ],
            )
        }
        ContactCmd::List => {
            let lines = grant_lines(home)?;
            let n = lines.len();
            result(
                if lines.is_empty() {
                    "no contact grants".to_string()
                } else {
                    lines.join("\n")
                },
                vec![field("count", JsonValue::num(n as u64))],
            )
        }
        ContactCmd::Revoke { id } => {
            // The same lock `msg receive` holds across its read-modify-write, so a
            // revocation can never be overwritten by a stale receipt.
            private_dir(home)?;
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            let path = issued_path(home, &id);
            let mut rec = load_record(&path).map_err(|_| usage("no such issued grant"))?;
            rec.set("revoked", "1".into());
            save_record(&path, &rec)?;
            result(
                format!(
                    "grant {} revoked; further messages under it are refused here",
                    hex(&id)
                ),
                vec![field("revoked", JsonValue::Bool(true))],
            )
        }
        ContactCmd::Distrust { who, from, clear } => {
            private_dir(home)?;
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            let path = distrust_dir(home).join(who.scid());
            if clear {
                let _ = fs::remove_file(&path);
                result(
                    format!("cleared distrust of {}", who.as_str()),
                    vec![field("distrusted", JsonValue::Bool(false))],
                )
            } else {
                let from = from.ok_or_else(|| usage("contact distrust DID --from SN | --clear"))?;
                let mut rec = Record::default();
                rec.set("from_sn", from.to_string());
                save_record(&path, &rec)?;
                result(
                    format!(
                        "messages bound to {} key states from sequence {from} on are now refused",
                        who.as_str()
                    ),
                    vec![
                        field("distrusted", JsonValue::Bool(true)),
                        field("from_sn", JsonValue::num(from)),
                    ],
                )
            }
        }
        ContactCmd::Retire => {
            let (erased, retired) = retire_prekeys(home, crate::sequence::now_ms())?;
            result(
                format!("retired {retired} card(s); erased {erased} unspent prekey secret(s)"),
                vec![
                    field("prekeys_erased", JsonValue::num(erased as u64)),
                    field("cards_retired", JsonValue::num(retired as u64)),
                ],
            )
        }
    };
    Ok(r.render(json, &format!("contact.{verb}")))
}

/// Seal the outbox message `mid` to its recorded prekey and write `out`.
fn write_outbox_object(home: &Path, mid: &[u8; 16], out: &str) -> Result<()> {
    let identity = identity::load(home)?;
    let oracle = crate::store::build_oracle(home, &identity)?;
    let ob = load_record(&outbox_path(home, mid))?;
    let grant_id = unhex16(ob.get("grant")?)?;
    let held = load_record(&held_path(home, &grant_id))?;
    // The held card was verified under `CurrentKey` when the grant was
    // accepted; re-check the stored bytes under the historical policy so a
    // routine rotation of the issuer does not break an unexpired grant.
    let issuer_card = sealed::verify_card(
        &identity::hex_decode(held.get("card")?)?,
        &oracle,
        sealed::CardPolicy::StoredHistorical,
        crate::sequence::now_ms(),
    )?;
    crate::safety::refuse_if_blocked(home, &issuer_card.owner)?;
    let prekey_index = ob.num("prekey_index")? as usize;
    // Idempotent: a resumed send finds its own reservation.
    let prekey_id = issuer_card
        .prekeys
        .get(prekey_index)
        .ok_or_else(|| CliError::Identity("the recorded prekey is not on the card".into()))?
        .id();
    reserve_prekey(home, &prekey_id, mid)?;
    let bytes = if ob.get("kind").map(|k| k == "credit").unwrap_or(false) {
        let request = sealed::CreditObjectRequest {
            grant_id,
            message_id: *mid,
            sent_at_ms: ob.num("sent_at_ms")?,
            label: ob.get("label")?.to_string(),
            payload: identity::hex_decode(ob.get("payload")?)?,
        };
        sealed::seal_credit_object(&request, &identity.human, &issuer_card, prekey_index)?
    } else {
        let request = PrivateMessageRequest {
            grant_id,
            message_id: *mid,
            sent_at_ms: ob.num("sent_at_ms")?,
            text: String::from_utf8(identity::hex_decode(ob.get("text")?)?)
                .map_err(|_| CliError::Io("corrupt outbox".into()))?,
        };
        sealed::seal_private_message(&request, &identity.human, &issuer_card, prekey_index)?
    };
    fault_point("writing the sealed message")?;
    write_private_replace(Path::new(out), &bytes)
}

/// What `msg send` is sealing.
enum Outgoing {
    Text(String),
    Credit { label: String, payload: Vec<u8> },
}

/// What `msg receive` opened.
enum Incoming {
    Text(String),
    Credit { label: String, payload: Vec<u8> },
}

struct Received {
    sender: did_mini::Did,
    signing_sn: u64,
    grant_id: [u8; 16],
    message_id: [u8; 16],
    sent_at_ms: u64,
    content: Incoming,
}

/// What `msg send` seals, before any file is read or any bound is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendContent {
    Text(String),
    CreditFile { label: String, file: String },
}

/// A parsed `msg` command (see [`ContactCmd`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgCmd {
    Send {
        id: [u8; 16],
        content: SendContent,
        out: String,
    },
    Retry {
        mid: [u8; 16],
        out: String,
    },
    Receive {
        file: String,
    },
    List,
    Outbox,
    /// Show one received text message by its grant id and message id.
    Read {
        grant: String,
        message: String,
    },
}

impl MsgCmd {
    fn verb(&self) -> &'static str {
        match self {
            MsgCmd::Send { .. } | MsgCmd::Retry { .. } => "send",
            MsgCmd::Receive { .. } => "receive",
            MsgCmd::List => "list",
            MsgCmd::Outbox => "outbox",
            MsgCmd::Read { .. } => "read",
        }
    }
}

/// Parse `msg` arguments (the part after `msg`) into a typed command.
pub fn parse_msg(mut args: Vec<String>) -> Result<MsgCmd> {
    let verb = if args.is_empty() {
        return Err(usage("msg send|receive|list|outbox"));
    } else {
        args.remove(0)
    };
    let cmd = match verb.as_str() {
        "send" => {
            let out = need(&mut args, "--out")?;
            if let Some(mid) = take_flag(&mut args, "--retry")? {
                none_left(&args)?;
                MsgCmd::Retry {
                    mid: unhex16(&mid)?,
                    out,
                }
            } else {
                let id = unhex16(&need(&mut args, "--grant")?)?;
                let credit_file = take_flag(&mut args, "--credit-file")?;
                let label = take_flag(&mut args, "--label")?;
                let text_arg = take_flag(&mut args, "--text")?;
                none_left(&args)?;
                // Exactly one content kind.
                let content = match (text_arg, credit_file) {
                    (Some(text), None) => {
                        if label.is_some() {
                            return Err(usage("--label belongs to --credit-file"));
                        }
                        SendContent::Text(text)
                    }
                    (None, Some(file)) => {
                        let label =
                            label.ok_or_else(|| usage("--credit-file needs --label NAME"))?;
                        SendContent::CreditFile { label, file }
                    }
                    _ => {
                        return Err(usage(
                            "msg send needs exactly one of --text TEXT or --credit-file FILE --label NAME",
                        ))
                    }
                };
                MsgCmd::Send { id, content, out }
            }
        }
        "outbox" => {
            none_left(&args)?;
            MsgCmd::Outbox
        }
        "receive" => {
            let file = args.pop().ok_or_else(|| usage("msg receive FILE"))?;
            none_left(&args)?;
            MsgCmd::Receive { file }
        }
        "list" => {
            none_left(&args)?;
            MsgCmd::List
        }
        "read" => {
            let message = args
                .pop()
                .ok_or_else(|| usage("msg read GRANT_ID MESSAGE_ID"))?;
            let grant = args
                .pop()
                .ok_or_else(|| usage("msg read GRANT_ID MESSAGE_ID"))?;
            none_left(&args)?;
            MsgCmd::Read { grant, message }
        }
        other => return Err(usage(&format!("unknown `msg` subcommand: {other:?}"))),
    };
    Ok(cmd)
}

pub fn dispatch_msg(home: &Path, args: Vec<String>, json: bool) -> Result<String> {
    execute_msg(home, parse_msg(args)?, json)
}

/// Run a typed `msg` command.
pub fn execute_msg(home: &Path, cmd: MsgCmd, json: bool) -> Result<String> {
    let verb = cmd.verb();
    let r = match cmd {
        MsgCmd::Retry { mid, out } => {
            // Re-seal an already recorded message: same id, same prekey.
            if load_record(&outbox_path(home, &mid)).is_err() {
                return Err(usage("no such message in the outbox"));
            }
            // Under the contacts lock: repairing a partial reservation
            // must not race a concurrent send.
            private_dir(home)?;
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            write_outbox_object(home, &mid, &out)?;
            result(
                format!(
                    "message {} re-sealed to {out} (same message id: it cannot be delivered twice)",
                    hex(&mid)
                ),
                vec![
                    field("message_id", JsonValue::str(hex(&mid))),
                    field("retry", JsonValue::Bool(true)),
                ],
            )
        }
        MsgCmd::Send { id, content, out } => {
            {
                // The content is bound-checked (and a credit file read) before
                // anything is journaled or sealed.
                let content = match content {
                    SendContent::Text(text) => {
                        if text.len() > sealed::MAX_MESSAGE_BYTES {
                            return Err(usage("a message is at most 4096 bytes"));
                        }
                        Outgoing::Text(text)
                    }
                    SendContent::CreditFile { label, file } => {
                        sealed::validate_credit_label(&label)?;
                        let payload =
                            read_bounded(Path::new(&file), sealed::MAX_CREDIT_PAYLOAD_BYTES as u64)
                                .map_err(|_| {
                                    usage(&format!(
                                        "the credit file must be a plain file of 1..={} bytes",
                                        sealed::MAX_CREDIT_PAYLOAD_BYTES
                                    ))
                                })?;
                        if payload.is_empty() {
                            return Err(usage("the credit file is empty"));
                        }
                        Outgoing::Credit { label, payload }
                    }
                };
                let identity = identity::load(home)?;
                let oracle = crate::store::build_oracle(home, &identity)?;
                let held = load_record(&held_path(home, &id))
                    .map_err(|_| usage("no such accepted grant (run `contact accept` first)"))?;
                let now = crate::sequence::now_ms();
                if held.num("expires_ms")? < now {
                    return Err(CliError::Identity("this grant has expired".into()));
                }
                let issuer_card = sealed::verify_card(
                    &identity::hex_decode(held.get("card")?)?,
                    &oracle,
                    sealed::CardPolicy::StoredHistorical,
                    now,
                )?;
                crate::safety::refuse_if_blocked(home, &issuer_card.owner)?;
                let m = mini_crypto::random_32().map_err(|e| CliError::Identity(e.to_string()))?;
                let mut mid = [0u8; 16];
                mid.copy_from_slice(&m[..16]);
                private_dir(home)?;
                let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                    .map_err(|e| CliError::Io(e.to_string()))?;
                // Journal first: the budget is the number of recorded messages,
                // and the prekey is reserved only AFTER the record is durable, so
                // no interruption can spend the only prekey without leaving a
                // record to resume from.
                let sent = outbox_count(home, &id) as u64 + 1;
                if sent > held.num("budget")? {
                    return Err(CliError::Identity(
                        "this grant's message budget is used up".into(),
                    ));
                }
                let prekey_index = choose_unreserved_prekey(home, &issuer_card)?;
                let mut ob = Record::default();
                ob.set("grant", hex(&id));
                match &content {
                    Outgoing::Text(text) => ob.set("text", hex(text.as_bytes())),
                    Outgoing::Credit { label, payload } => {
                        ob.set("kind", "credit".into());
                        ob.set("label", label.clone());
                        ob.set("payload", hex(payload));
                    }
                }
                ob.set("sent_at_ms", now.to_string());
                ob.set("prekey_index", prekey_index.to_string());
                ob.set("prekey_id", hex(&issuer_card.prekeys[prekey_index].id()));
                save_record(&outbox_path(home, &mid), &ob)?;
                write_outbox_object(home, &mid, &out)?;
                result(
                    format!(
                        "sealed {}message {} written to {out} ({sent}/{} of the grant used); if it is interrupted, retry with `msg send --retry {} --out FILE`",
                        if matches!(content, Outgoing::Credit { .. }) {
                            "credit "
                        } else {
                            ""
                        },
                        hex(&mid),
                        held.num("budget")?,
                        hex(&mid)
                    ),
                    vec![
                        field("message_id", JsonValue::str(hex(&mid))),
                        field("file", JsonValue::str(&out)),
                        field("sent", JsonValue::num(sent)),
                    ],
                )
            }
        }
        MsgCmd::Read { grant, message } => {
            let m = inbox_read(home, &grant, &message)?;
            result(
                format!("message from {} at {}:\n{}", m.from, m.sent_at_ms, m.text),
                vec![
                    field("from", JsonValue::str(&m.from)),
                    field("text", JsonValue::str(&m.text)),
                    field("grant_id", JsonValue::str(&m.grant_id)),
                    field("message_id", JsonValue::str(&m.message_id)),
                    field("sent_at_ms", JsonValue::num(m.sent_at_ms)),
                ],
            )
        }
        MsgCmd::Outbox => {
            let mut names: Vec<String> = fs::read_dir(home.join("outbox"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().into_string().ok())
                        .filter(|n| !n.contains('.'))
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            let n = names.len();
            result(
                if names.is_empty() {
                    "outbox is empty".to_string()
                } else {
                    names.join("\n")
                },
                vec![field("count", JsonValue::num(n as u64))],
            )
        }
        MsgCmd::Receive { file } => {
            let identity = identity::load(home)?;
            let oracle = crate::store::build_oracle(home, &identity)?;
            let bytes = read_bounded(Path::new(&file), MAX_SEALED_BYTES as u64)?;
            let prekey_id = sealed::sealed_prekey_id(&bytes)?;
            let prekey = load_prekey(home, &prekey_id)?;
            let distrusted = load_distrusted(home)?;
            let msg = match sealed::sealed_kind(&bytes)? {
                sealed::ObjectKind::PrivateMessage => {
                    let m =
                        sealed::open_private_message_with(&prekey, &bytes, &oracle, &distrusted)?;
                    Received {
                        sender: m.sender,
                        signing_sn: m.signing_sn,
                        grant_id: m.grant_id,
                        message_id: m.message_id,
                        sent_at_ms: m.sent_at_ms,
                        content: Incoming::Text(m.text),
                    }
                }
                sealed::ObjectKind::CreditObject => {
                    let m = sealed::open_credit_object_with(&prekey, &bytes, &oracle, &distrusted)?;
                    Received {
                        sender: m.sender,
                        signing_sn: m.signing_sn,
                        grant_id: m.grant_id,
                        message_id: m.message_id,
                        sent_at_ms: m.sent_at_ms,
                        content: Incoming::Credit {
                            label: m.label,
                            payload: m.payload,
                        },
                    }
                }
                sealed::ObjectKind::ContactGrant => {
                    return Err(usage(
                        "this is a contact grant, not a message: use `contact accept`",
                    ))
                }
            };
            crate::safety::refuse_if_blocked(home, &msg.sender)?;
            private_dir(home)?;
            let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            let path = issued_path(home, &msg.grant_id);
            let mut rec = load_record(&path).map_err(|_| {
                CliError::Identity("no such grant: this sender holds no consent from you".into())
            })?;
            if rec.get("holder")? != msg.sender.as_str() {
                return Err(CliError::Identity(
                    "this grant belongs to a different sender".into(),
                ));
            }
            if rec.get("revoked")? == "1" {
                return Err(CliError::Identity("this grant was revoked".into()));
            }
            // Acceptance window for a message under a superseded key state.
            let sender_kel = mini_forge::IdentityOracle::kel(&oracle, &msg.sender)
                .ok_or_else(|| CliError::Identity("the sender's KEL is not trusted".into()))?;
            sealed::check_issue_anchor(sender_kel, msg.signing_sn, rec.num("holder_sn").ok())?;
            if rec.num("expires_ms")? < crate::sequence::now_ms() {
                return Err(CliError::Identity("this grant has expired".into()));
            }
            let mid = hex(&msg.message_id);
            if rec.get("seen")?.split(';').any(|s| s == mid) {
                // Already delivered once: refuse, and make sure its prekey is gone.
                erase_prekey(home, &prekey_id)?;
                return Err(CliError::Identity(
                    "this message was already received (replay)".into(),
                ));
            }
            if rec.num("used")? >= rec.num("budget")? {
                return Err(CliError::Identity(
                    "this grant's message budget is used up".into(),
                ));
            }
            // 1. store the message (idempotent: the name is the message id);
            // 2. spend the budget and remember the id; 3. erase the prekey.
            let credit_summary = match &msg.content {
                Incoming::Text(text) => {
                    let inbox_dir = home.join("inbox");
                    private_dir(&inbox_dir)?;
                    let stored = inbox_dir.join(format!("{}-{}.msg", hex(&msg.grant_id), mid));
                    let body = format!(
                        "from={}\nsent_at_ms={}\n\n{}\n",
                        msg.sender.as_str(),
                        msg.sent_at_ms,
                        text
                    );
                    fault_point("storing the message")?;
                    write_private_replace(&stored, body.as_bytes())?;
                    None
                }
                Incoming::Credit { label, payload } => {
                    // The payload is stored untouched and never interpreted or
                    // printed here; the metadata record names it by digest.
                    let dir = home.join("credit-inbox");
                    private_dir(&dir)?;
                    let stem = format!("{}-{}", hex(&msg.grant_id), mid);
                    let digest = hex(&mini_crypto::HashAlgorithm::Sha256.digest(payload));
                    fault_point("storing the credit object")?;
                    write_private_replace(&dir.join(format!("{stem}.credit")), payload)?;
                    let mut meta = Record::default();
                    meta.set("from", msg.sender.as_str().to_string());
                    meta.set("signing_sn", msg.signing_sn.to_string());
                    meta.set("sent_at_ms", msg.sent_at_ms.to_string());
                    meta.set("label", label.clone());
                    meta.set("bytes", payload.len().to_string());
                    meta.set("sha256", digest.clone());
                    write_private_replace(
                        &dir.join(format!("{stem}.meta")),
                        meta.render().as_bytes(),
                    )?;
                    Some((
                        label.clone(),
                        payload.len(),
                        digest,
                        dir.join(format!("{stem}.credit")),
                    ))
                }
            };
            let used = rec.num("used")? + 1;
            rec.set("used", used.to_string());
            let seen = if rec.get("seen")?.is_empty() {
                mid.clone()
            } else {
                format!("{};{}", rec.get("seen")?, mid)
            };
            rec.set("seen", seen);
            save_record(&path, &rec)?;
            erase_prekey(home, &prekey_id)?;
            match (&msg.content, credit_summary) {
                (Incoming::Text(text), _) => result(
                    format!("message from {}:\n{}", msg.sender.as_str(), text),
                    vec![
                        field("from", JsonValue::str(msg.sender.as_str())),
                        field("text", JsonValue::str(text)),
                        field("message_id", JsonValue::str(&mid)),
                        field("grant_used", JsonValue::num(used)),
                    ],
                ),
                (_, Some((label, bytes, digest, path))) => result(
                    format!(
                        "credit object from {} stored ({bytes} bytes, label {label}, sha256 {digest}) at {}; its contents are not interpreted or shown here",
                        msg.sender.as_str(),
                        path.display()
                    ),
                    vec![
                        field("kind", JsonValue::str("credit")),
                        field("from", JsonValue::str(msg.sender.as_str())),
                        field("label", JsonValue::str(&label)),
                        field("bytes", JsonValue::num(bytes as u64)),
                        field("sha256", JsonValue::str(&digest)),
                        field("file", JsonValue::str(path.display().to_string())),
                        field("message_id", JsonValue::str(&mid)),
                        field("grant_used", JsonValue::num(used)),
                    ],
                ),
                _ => unreachable!("a credit object always has a summary"),
            }
        }
        MsgCmd::List => {
            let names_in = |dir: PathBuf, suffix: &str, kind: &str| -> Vec<String> {
                fs::read_dir(&dir)
                    .map(|rd| {
                        rd.filter_map(|e| e.ok())
                            .filter_map(|e| e.file_name().into_string().ok())
                            .filter(|n| n.ends_with(suffix))
                            .map(|n| format!("{kind} {n}"))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut names = names_in(home.join("inbox"), ".msg", "text");
            names.extend(names_in(home.join("credit-inbox"), ".credit", "credit"));
            names.sort();
            let n = names.len();
            result(
                if names.is_empty() {
                    "inbox is empty".to_string()
                } else {
                    names.join("\n")
                },
                vec![field("count", JsonValue::num(n as u64))],
            )
        }
    };
    Ok(r.render(json, &format!("msg.{verb}")))
}
