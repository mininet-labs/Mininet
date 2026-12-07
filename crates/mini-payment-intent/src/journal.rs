use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use mini_crypto::aead::{AeadKey, AeadNonce, AeadSuite};

use crate::anchor::RollbackAnchor;
use crate::codec::{Reader, Writer};
use crate::error::{IntentError, Result};
use crate::intent::{IntentId, PaymentIntent};
use crate::record::{PaymentRecord, PreparedClaim, SettlementOracle, Stage, MAX_CLAIM_BYTES};

const FILE: &str = "journal.mnpj";
const MAGIC: &[u8; 4] = b"MNPJ";
const VERSION: u8 = 1;
const MAX_RECORDS: usize = 100_000;
const MAX_RECORD_BYTES: usize = MAX_CLAIM_BYTES + 64 * 1024;

/// The 256-bit key that seals the journal. Held by the wallet (device
/// keystore / vault); this crate never stores it.
pub struct JournalKey(AeadKey);

impl JournalKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        AeadKey::from_suite_bytes(AeadSuite::DEFAULT, bytes)
            .map(Self)
            .map_err(|_| IntentError::Unsealable)
    }
}

impl std::fmt::Debug for JournalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JournalKey(..)")
    }
}

/// Every payment record in **one** sealed file, bound to a rollback anchor.
///
/// *Sealed:* the whole snapshot (intents, exact claim bytes, reservations,
/// evidence digests) is ChaCha20-Poly1305 ciphertext under the wallet's
/// [`JournalKey`]; alteration or a wrong key is `Unsealable`.
///
/// *One file* because rollback detection needs one commit point: a per-intent
/// directory lets an attacker delete or revert a single record without moving
/// any generation number. Cost: each commit rewrites the snapshot, which is
/// fine for a wallet's payment count and wrong for a merchant's ledger.
///
/// *Rollback:* each commit writes snapshot generation `g+1`, **then** advances
/// the [`RollbackAnchor`] from `g` to `g+1`. On open, disk `== anchor` is
/// normal; disk `== anchor + 1` is a commit interrupted before the anchor
/// moved, and is completed; disk `< anchor` is a restored old journal and is
/// refused ([`IntentError::RolledBack`]); a missing snapshot with a non-zero
/// anchor is lost state, never a fresh start ([`IntentError::StateLost`]).
/// This is only as strong as the anchor's medium: restore the anchor too and
/// the journal verifies.
///
/// Every mutation is persisted *before* it is visible in memory. If a write
/// fails (it may nevertheless have committed) the journal poisons itself and
/// refuses further work: reopen and reload rather than retry from a memory
/// image that may disagree with disk.
pub struct IntentJournal<A: RollbackAnchor> {
    dir: PathBuf,
    _lock: File,
    key: JournalKey,
    anchor: A,
    generation: u64,
    records: BTreeMap<IntentId, PaymentRecord>,
    /// Funding note -> the one live intent that reserved it.
    reservations: HashMap<[u8; 32], IntentId>,
    /// (chain, asset, invoice) -> the one live intent paying it.
    invoices: HashMap<[u8; 96], IntentId>,
    poisoned: bool,
}

/// An intent still holds its notes and its invoice unless it ended without
/// settling. `Settled` stays live: its notes are spent, and the invoice is paid.
fn holds_resources(stage: Stage) -> bool {
    !matches!(stage, Stage::RejectedFinal | Stage::ExpiredFinal)
}

fn aad() -> [u8; 5] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION]
}

impl<A: RollbackAnchor> IntentJournal<A> {
    pub fn open(dir: &Path, key: JournalKey, mut anchor: A) -> Result<Self> {
        mini_durable::create_dir_all(dir)?;
        let lock = mini_durable::try_lock_exclusive(&dir.join("LOCK")).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                IntentError::Locked
            } else {
                IntentError::Io(e)
            }
        })?;
        let anchored = anchor.current()?;
        let (generation, loaded) = match fs::read(dir.join(FILE)) {
            Ok(bytes) => Self::unseal(&key, &bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if anchored != 0 {
                    return Err(IntentError::StateLost);
                }
                (0, Vec::new())
            }
            Err(e) => return Err(e.into()),
        };
        if generation < anchored {
            return Err(IntentError::RolledBack {
                disk: generation,
                anchor: anchored,
            });
        }
        if generation > anchored + 1 {
            return Err(IntentError::AnchorBehind {
                disk: generation,
                anchor: anchored,
            });
        }
        if generation == anchored + 1 {
            anchor.compare_and_advance(anchored)?; // finish the interrupted commit
        }
        let mut journal = Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            key,
            anchor,
            generation,
            records: BTreeMap::new(),
            reservations: HashMap::new(),
            invoices: HashMap::new(),
            poisoned: false,
        };
        for rec in loaded {
            let id = rec.intent().id()?;
            journal.index_insert(id, &rec)?;
            if journal.records.insert(id, rec).is_some() {
                return Err(IntentError::Malformed("duplicate record"));
            }
        }
        Ok(journal)
    }

    fn seal(&self, generation: u64, records: &[&PaymentRecord]) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        w.u64(generation);
        w.u32(records.len() as u32);
        for r in records {
            w.bytes(&r.encode()?);
        }
        let nonce = AeadNonce::generate().map_err(|_| IntentError::Unsealable)?;
        let ct = self
            .key
            .0
            .encrypt(&nonce, &w.0, &aad())
            .map_err(|_| IntentError::Unsealable)?;
        let mut out = Vec::with_capacity(5 + 12 + ct.len());
        out.extend_from_slice(&aad());
        out.extend_from_slice(nonce.as_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unseal(key: &JournalKey, bytes: &[u8]) -> Result<(u64, Vec<PaymentRecord>)> {
        if bytes.len() < 5 + 12 || bytes[..5] != aad() {
            return Err(IntentError::Malformed("journal header"));
        }
        let nonce = AeadNonce::from_bytes(&bytes[5..17]).map_err(|_| IntentError::Unsealable)?;
        let plain = key
            .0
            .decrypt(&nonce, &bytes[17..], &aad())
            .map_err(|_| IntentError::Unsealable)?;
        let mut r = Reader::new(&plain);
        let generation = r.u64()?;
        let n = r.u32()? as usize;
        if n > MAX_RECORDS {
            return Err(IntentError::Malformed("too many records"));
        }
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(PaymentRecord::decode(r.bytes(MAX_RECORD_BYTES)?)?);
        }
        r.finish()?;
        Ok((generation, out))
    }

    /// Claim the indexes for a live record; an inconsistent journal (two live
    /// intents on one note or invoice) is refused, not repaired.
    fn index_insert(&mut self, id: IntentId, rec: &PaymentRecord) -> Result<()> {
        if !holds_resources(rec.stage()) {
            return Ok(());
        }
        if self
            .invoices
            .insert(rec.intent().invoice_key(), id)
            .is_some_and(|o| o != id)
        {
            return Err(IntentError::InvoiceConflict);
        }
        if let Some(c) = rec.prepared() {
            for n in &c.reserved_notes {
                if self.reservations.insert(*n, id).is_some_and(|o| o != id) {
                    return Err(IntentError::NoteReserved);
                }
            }
        }
        Ok(())
    }

    fn check_open(&self) -> Result<()> {
        if self.poisoned {
            Err(IntentError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Commit the snapshot with `rec` in place of (or in addition to) `id`'s
    /// current record: write generation g+1, then advance the anchor.
    fn commit(&mut self, id: &IntentId, rec: &PaymentRecord) -> Result<()> {
        let next = self
            .generation
            .checked_add(1)
            .ok_or_else(|| IntentError::Anchor("generation exhausted".into()))?;
        let mut all: Vec<&PaymentRecord> = self
            .records
            .iter()
            .filter(|(k, _)| *k != id)
            .map(|(_, v)| v)
            .collect();
        all.push(rec);
        let bytes = self.seal(next, &all)?;
        let result = mini_durable::atomic_replace(&self.dir.join(FILE), &bytes)
            .map_err(IntentError::from)
            .and_then(|()| self.anchor.compare_and_advance(self.generation));
        if let Err(e) = result {
            self.poisoned = true; // the write may have committed
            return Err(e);
        }
        self.generation = next;
        Ok(())
    }

    /// Persist the clone, then publish it and refresh the indexes.
    fn apply<T>(
        &mut self,
        id: &IntentId,
        f: impl FnOnce(&mut PaymentRecord) -> Result<T>,
    ) -> Result<T> {
        self.check_open()?;
        let mut rec = self
            .records
            .get(id)
            .ok_or(IntentError::UnknownIntent)?
            .clone();
        let out = f(&mut rec)?;
        self.commit(id, &rec)?;
        self.reservations.retain(|_, v| v != id);
        self.invoices.retain(|_, v| v != id);
        self.index_insert(*id, &rec)
            .expect("indexes were checked before the transition");
        self.records.insert(*id, rec);
        Ok(out)
    }

    /// Record a new Draft intent. Idempotent for an identical intent. A second
    /// intent for the same (chain, asset, invoice) is refused while the first
    /// is live, so retrying a purchase cannot become paying it twice.
    pub fn create(&mut self, intent: PaymentIntent) -> Result<IntentId> {
        self.check_open()?;
        let id = intent.id()?;
        if self.records.contains_key(&id) {
            return Ok(id);
        }
        if self.invoices.contains_key(&intent.invoice_key()) {
            return Err(IntentError::InvoiceConflict);
        }
        let rec = PaymentRecord::new(intent)?;
        self.commit(&id, &rec)?;
        self.index_insert(id, &rec)?;
        self.records.insert(id, rec);
        Ok(id)
    }

    pub fn approve(&mut self, id: &IntentId, now_ms: u64) -> Result<()> {
        self.apply(id, |r| r.approve(now_ms))
    }

    /// Fix the exact claim and reserve its funding notes, atomically.
    pub fn prepare(&mut self, id: &IntentId, claim: PreparedClaim) -> Result<()> {
        if claim
            .reserved_notes
            .iter()
            .any(|n| self.reservations.get(n).is_some_and(|o| o != id))
        {
            return Err(IntentError::NoteReserved);
        }
        self.apply(id, |r| r.prepare(claim))
    }

    pub fn mark_submitted(&mut self, id: &IntentId) -> Result<()> {
        self.apply(id, |r| r.mark_submitted())
    }

    pub fn mark_pending(&mut self, id: &IntentId) -> Result<()> {
        self.apply(id, |r| r.mark_pending())
    }

    pub fn expire_unprepared(&mut self, id: &IntentId, now_ms: u64) -> Result<()> {
        self.apply(id, |r| r.expire_unprepared(now_ms))
    }

    /// Ask the oracle about one intent; terminal only on conclusive evidence.
    pub fn reconcile(&mut self, id: &IntentId, oracle: &impl SettlementOracle) -> Result<Stage> {
        self.apply(id, |r| r.reconcile(oracle).map(|_| r.stage()))
    }

    /// Restart recovery: every intent with a live claim, to rebroadcast
    /// (`claim_for_resubmission`) and reconcile.
    pub fn unresolved(&self) -> Vec<IntentId> {
        self.records
            .iter()
            .filter(|(_, r)| r.stage().is_unresolved_with_claim())
            .map(|(id, _)| *id)
            .collect()
    }

    pub fn reconcile_all(
        &mut self,
        oracle: &impl SettlementOracle,
    ) -> Result<Vec<(IntentId, Stage)>> {
        let mut out = Vec::new();
        for id in self.unresolved() {
            out.push((id, self.reconcile(&id, oracle)?));
        }
        Ok(out)
    }

    /// The number of commits so far; equals the anchor value after each.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn get(&self, id: &IntentId) -> Option<&PaymentRecord> {
        self.records.get(id)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether a funding note is held by a live intent (spent or in flight).
    pub fn note_reserved_by(&self, note: &[u8; 32]) -> Option<IntentId> {
        self.reservations.get(note).copied()
    }
}
