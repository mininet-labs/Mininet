use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{IntentError, Result};
use crate::intent::{IntentId, PaymentIntent};
use crate::record::{PaymentRecord, PreparedClaim, SettlementOracle, Stage};

const EXT: &str = "intent";

/// A directory of payment records, one atomically replaced file per intent,
/// guarded by an exclusive lock so two instances cannot interleave writes.
///
/// Every mutation is persisted *before* it is visible in memory. If a write
/// fails (it may nevertheless have committed) the journal poisons itself and
/// refuses further work: the caller must reopen and reload rather than retry
/// from a memory image that may disagree with disk.
pub struct IntentJournal {
    dir: PathBuf,
    _lock: File,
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

impl IntentJournal {
    pub fn open(dir: &Path) -> Result<Self> {
        mini_durable::create_dir_all(dir)?;
        let lock = mini_durable::try_lock_exclusive(&dir.join("LOCK")).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                IntentError::Locked
            } else {
                IntentError::Io(e)
            }
        })?;
        let mut journal = Self {
            dir: dir.to_path_buf(),
            _lock: lock,
            records: BTreeMap::new(),
            reservations: HashMap::new(),
            invoices: HashMap::new(),
            poisoned: false,
        };
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some(EXT) {
                continue; // LOCK, and `.tmp` leftovers of an interrupted replace
            }
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(IntentId::from_hex)
                .ok_or(IntentError::Malformed("journal file name"))?;
            let rec = PaymentRecord::decode(&fs::read(&path)?)?;
            if rec.intent().id()? != id {
                return Err(IntentError::Malformed("file name does not match intent"));
            }
            journal.index_insert(id, &rec)?;
            journal.records.insert(id, rec);
        }
        Ok(journal)
    }

    fn path_of(&self, id: &IntentId) -> PathBuf {
        self.dir.join(format!("{}.{EXT}", id.to_hex()))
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

    fn persist(&mut self, id: &IntentId, rec: &PaymentRecord) -> Result<()> {
        let bytes = rec.encode()?;
        if let Err(e) = mini_durable::atomic_replace(&self.path_of(id), &bytes) {
            self.poisoned = true;
            return Err(e.into());
        }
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
        self.persist(id, &rec)?;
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
        self.persist(&id, &rec)?;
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
