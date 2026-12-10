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

fn take_flag(args: &mut Vec<String>, name: &str) -> Result<Option<String>> {
    match args.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) if i + 1 < args.len() => {
            let v = args.remove(i + 1);
            args.remove(i);
            Ok(Some(v))
        }
        Some(_) => Err(usage(&format!("{name} needs a value"))),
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

fn private_dir(path: &Path) -> Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path).map_err(|e| CliError::Io(e.to_string()))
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
        .map_err(|e| CliError::Io(e.to_string()))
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
pub(crate) fn retire_prekeys(home: &Path, now_ms: u64) -> Result<(usize, usize)> {
    private_dir(home)?;
    let _lock = mini_durable::lock_exclusive(&home.join("contacts.lock"))
        .map_err(|e| CliError::Io(e.to_string()))?;
    retire_prekeys_locked(home, now_ms)
}

/// [`retire_prekeys`] for a caller that already holds `contacts.lock` (the
/// lock is not re-entrant).
fn retire_prekeys_locked(home: &Path, now_ms: u64) -> Result<(usize, usize)> {
    let mut erased = 0usize;
    let mut retired = 0usize;
    let mut referenced: std::collections::BTreeSet<String> = Default::default();
    if let Ok(rd) = fs::read_dir(cards_dir(home)) {
        for e in rd.flatten() {
            let Ok(rec) = load_record(&e.path()) else {
                continue;
            };
            let ids: Vec<String> = rec
                .get("prekeys")
                .unwrap_or("")
                .split(';')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect();
            let expired = rec.num("expires_ms").map(|t| t < now_ms).unwrap_or(true);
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
                let _ = fs::remove_file(e.path());
                retired += 1;
            } else {
                referenced.extend(ids);
            }
        }
    }
    // Orphans: prekey files that no live card record accounts for.
    if let Ok(rd) = fs::read_dir(prekey_dir(home)) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !referenced.contains(&name) {
                if let Ok(raw) = unhex16(&name) {
                    erase_prekey(home, &raw)?;
                    erased += 1;
                }
            }
        }
    }
    Ok((erased, retired))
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
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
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

/// Issue a card of `n` fresh prekeys valid until `expires_at_ms`, and record
/// its lifetime so its unused prekeys can be retired. `grant` is set for the
/// issuer card of a grant, which stays needed until that grant ends.
fn fresh_card(
    home: &Path,
    human: &did_mini::Controller,
    n: usize,
    expires_at_ms: u64,
    grant: Option<&[u8; 16]>,
) -> Result<Vec<u8>> {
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
    save_record(&cards_dir(home).join(hex(&secrets[0].public().id())), &rec)?;
    Ok(bytes)
}

pub(crate) fn dispatch_contact(home: &Path, mut args: Vec<String>, json: bool) -> Result<String> {
    let verb = if args.is_empty() {
        return Err(usage("contact card|grant|accept|list|revoke|retire"));
    } else {
        args.remove(0)
    };
    let r = match verb.as_str() {
        "card" => {
            let out = need(&mut args, "--out")?;
            let valid_secs: u64 = take_flag(&mut args, "--valid-secs")?
                .map(|v| v.parse().map_err(|_| usage("--valid-secs is a number")))
                .transpose()?
                .unwrap_or(CARD_TTL_MS / 1000);
            none_left(&args)?;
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
            let bytes = fresh_card(home, &identity.human, MAX_CARD_PREKEYS, expires, None)?;
            write_new_private(Path::new(&out), &bytes)?;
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
            let id = mini_crypto::random_32().map_err(|e| CliError::Identity(e.to_string()))?;
            let mut grant_id = [0u8; 16];
            grant_id.copy_from_slice(&id[..16]);
            let expires = crate::sequence::now_ms().saturating_add(valid.saturating_mul(1000));
            let request = ContactGrantRequest {
                grant_id,
                budget_messages: budget,
                expires_at_ms: expires,
                issuer_card: fresh_card(
                    home,
                    &identity.human,
                    budget as usize,
                    expires,
                    Some(&grant_id),
                )?,
            };
            let bytes = sealed::seal_contact_grant(&request, &identity.human, &holder, idx)?;
            let mut rec = Record::default();
            rec.set("holder", holder.owner.as_str().to_string());
            rec.set("budget", budget.to_string());
            rec.set("used", "0".into());
            rec.set("expires_ms", expires.to_string());
            rec.set("revoked", "0".into());
            rec.set("seen", String::new());
            save_record(&issued_path(home, &grant_id), &rec)?;
            fault_point("writing the sealed grant")?;
            write_private_replace(Path::new(&out), &bytes)?;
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
        "accept" => {
            let file = args.pop().ok_or_else(|| usage("contact accept FILE"))?;
            none_left(&args)?;
            let identity = identity::load(home)?;
            let oracle = crate::store::build_oracle(home, &identity)?;
            let bytes = read_bounded(Path::new(&file), MAX_SEALED_BYTES as u64)?;
            let prekey_id = sealed::sealed_prekey_id(&bytes)?;
            let prekey = load_prekey(home, &prekey_id)?;
            let g =
                sealed::open_contact_grant(&prekey, &bytes, &oracle, crate::sequence::now_ms())?;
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
        "list" => {
            none_left(&args)?;
            let mut lines = Vec::new();
            for (kind, dir) in [
                ("issued", home.join("contacts/issued")),
                ("held", home.join("contacts/held")),
            ] {
                let Ok(rd) = fs::read_dir(&dir) else { continue };
                let mut names: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                names.sort();
                for p in names.into_iter().take(1000) {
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
        "revoke" => {
            let id = unhex16(&args.pop().ok_or_else(|| usage("contact revoke ID"))?)?;
            none_left(&args)?;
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
        "retire" => {
            none_left(&args)?;
            let (erased, retired) = retire_prekeys(home, crate::sequence::now_ms())?;
            result(
                format!("retired {retired} card(s); erased {erased} unspent prekey secret(s)"),
                vec![
                    field("prekeys_erased", JsonValue::num(erased as u64)),
                    field("cards_retired", JsonValue::num(retired as u64)),
                ],
            )
        }
        other => return Err(usage(&format!("unknown `contact` subcommand: {other:?}"))),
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
    let request = PrivateMessageRequest {
        grant_id,
        message_id: *mid,
        sent_at_ms: ob.num("sent_at_ms")?,
        text: String::from_utf8(identity::hex_decode(ob.get("text")?)?)
            .map_err(|_| CliError::Io("corrupt outbox".into()))?,
    };
    let bytes =
        sealed::seal_private_message(&request, &identity.human, &issuer_card, prekey_index)?;
    fault_point("writing the sealed message")?;
    write_private_replace(Path::new(out), &bytes)
}

pub(crate) fn dispatch_msg(home: &Path, mut args: Vec<String>, json: bool) -> Result<String> {
    let verb = if args.is_empty() {
        return Err(usage("msg send|receive|list|outbox"));
    } else {
        args.remove(0)
    };
    let r = match verb.as_str() {
        "send" => {
            let out = need(&mut args, "--out")?;
            let retry = take_flag(&mut args, "--retry")?;
            if let Some(mid) = retry {
                // Re-seal an already recorded message: same id, same prekey.
                none_left(&args)?;
                let mid = unhex16(&mid)?;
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
                    format!("message {} re-sealed to {out} (same message id: it cannot be delivered twice)", hex(&mid)),
                    vec![field("message_id", JsonValue::str(hex(&mid))), field("retry", JsonValue::Bool(true))],
                )
            } else {
                let id = unhex16(&need(&mut args, "--grant")?)?;
                let text = need(&mut args, "--text")?;
                none_left(&args)?;
                if text.len() > sealed::MAX_MESSAGE_BYTES {
                    return Err(usage("a message is at most 4096 bytes"));
                }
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
                ob.set("text", hex(text.as_bytes()));
                ob.set("sent_at_ms", now.to_string());
                ob.set("prekey_index", prekey_index.to_string());
                ob.set("prekey_id", hex(&issuer_card.prekeys[prekey_index].id()));
                save_record(&outbox_path(home, &mid), &ob)?;
                write_outbox_object(home, &mid, &out)?;
                result(
                    format!(
                        "sealed message {} written to {out} ({sent}/{} of the grant used); if it is interrupted, retry with `msg send --retry {} --out FILE`",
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
        "outbox" => {
            none_left(&args)?;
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
        "receive" => {
            let file = args.pop().ok_or_else(|| usage("msg receive FILE"))?;
            none_left(&args)?;
            let identity = identity::load(home)?;
            let oracle = crate::store::build_oracle(home, &identity)?;
            let bytes = read_bounded(Path::new(&file), MAX_SEALED_BYTES as u64)?;
            let prekey_id = sealed::sealed_prekey_id(&bytes)?;
            let prekey = load_prekey(home, &prekey_id)?;
            let msg = sealed::open_private_message(&prekey, &bytes, &oracle)?;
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
            let inbox_dir = home.join("inbox");
            private_dir(&inbox_dir)?;
            let stored = inbox_dir.join(format!("{}-{}.msg", hex(&msg.grant_id), mid));
            let body = format!(
                "from={}\nsent_at_ms={}\n\n{}\n",
                msg.sender.as_str(),
                msg.sent_at_ms,
                msg.text
            );
            fault_point("storing the message")?;
            write_private_replace(&stored, body.as_bytes())?;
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
            result(
                format!("message from {}:\n{}", msg.sender.as_str(), msg.text),
                vec![
                    field("from", JsonValue::str(msg.sender.as_str())),
                    field("text", JsonValue::str(&msg.text)),
                    field("message_id", JsonValue::str(&mid)),
                    field("grant_used", JsonValue::num(used)),
                ],
            )
        }
        "list" => {
            none_left(&args)?;
            let dir = home.join("inbox");
            let mut names: Vec<String> = fs::read_dir(&dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().into_string().ok())
                        .filter(|n| n.ends_with(".msg"))
                        .collect()
                })
                .unwrap_or_default();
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
        other => return Err(usage(&format!("unknown `msg` subcommand: {other:?}"))),
    };
    Ok(r.render(json, &format!("msg.{verb}")))
}
