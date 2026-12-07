use mini_payment_intent::*;
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "mini-payment-intent-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn intent(invoice: u8) -> PaymentIntent {
    PaymentIntent {
        chain_context: [1; 32],
        asset_id: [2; 32],
        invoice_id: [invoice; 32],
        recipient_descriptor: b"bob-invoice-key".to_vec(),
        amount_atoms: 4_000_000,
        maximum_fee_atoms: 10_000,
        expiry_ms: 1_000_000,
        encrypted_description: vec![9; 40],
    }
}

fn claim(tag: u8, notes: &[u8]) -> PreparedClaim {
    PreparedClaim {
        claim_bytes: vec![tag; 300],
        fee_atoms: 9_000,
        reserved_notes: notes.iter().map(|n| [*n; 32]).collect(),
    }
}

struct Oracle(Cell<OracleOutcome>);
impl SettlementOracle for Oracle {
    fn outcome(&self, _: &[u8; 32]) -> OracleOutcome {
        self.0.get()
    }
}

#[test]
fn intent_encoding_round_trips_and_is_canonical() {
    let i = intent(1);
    let enc = i.encode().unwrap();
    assert_eq!(PaymentIntent::decode(&enc).unwrap(), i);
    let mut longer = enc.clone();
    longer.push(0);
    assert!(PaymentIntent::decode(&longer).is_err());
    for cut in 0..enc.len() {
        assert!(
            PaymentIntent::decode(&enc[..cut]).is_err(),
            "truncated at {cut}"
        );
    }
    let mut other = i.clone();
    other.amount_atoms += 1;
    assert_ne!(other.id().unwrap(), i.id().unwrap());
}

#[test]
fn intent_validation_rejects_bad_amounts() {
    let mut i = intent(1);
    i.amount_atoms = 0;
    assert!(i.validate().is_err());
    let mut i = intent(1);
    i.amount_atoms = u64::MAX;
    i.maximum_fee_atoms = 1;
    assert!(i.validate().is_err(), "amount + fee cap must not overflow");
    let mut i = intent(1);
    i.recipient_descriptor.clear();
    assert!(i.validate().is_err());
    let mut i = intent(1);
    i.encrypted_description = vec![0; MAX_DESCRIPTION_BYTES + 1];
    assert!(i.validate().is_err());
}

#[test]
fn happy_path_survives_a_restart_at_every_step() {
    let t = TempDir::new();
    let id = {
        let mut j = IntentJournal::open(&t.0).unwrap();
        j.create(intent(1)).unwrap()
    };
    // Each block drops the journal, i.e. a crash between steps.
    IntentJournal::open(&t.0).unwrap().approve(&id, 10).unwrap();
    IntentJournal::open(&t.0)
        .unwrap()
        .prepare(&id, claim(7, &[1, 2]))
        .unwrap();
    IntentJournal::open(&t.0)
        .unwrap()
        .mark_submitted(&id)
        .unwrap();
    IntentJournal::open(&t.0)
        .unwrap()
        .mark_pending(&id)
        .unwrap();

    let mut j = IntentJournal::open(&t.0).unwrap();
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Pending);
    assert_eq!(j.unresolved(), vec![id]);
    // Restart rebroadcasts the *same* bytes, never a new claim.
    assert_eq!(
        j.get(&id).unwrap().claim_for_resubmission().unwrap(),
        &[7u8; 300][..]
    );
    let oracle = Oracle(Cell::new(OracleOutcome::Finalized { evidence: [5; 32] }));
    assert_eq!(
        j.reconcile_all(&oracle).unwrap(),
        vec![(id, Stage::Settled)]
    );
    drop(j);
    let j = IntentJournal::open(&t.0).unwrap();
    let r = j.get(&id).unwrap();
    assert_eq!(r.stage(), Stage::Settled);
    assert_eq!(r.resolution_evidence(), Some(&[5; 32]));
    assert!(r.claim_for_resubmission().is_none());
    assert!(j.unresolved().is_empty());
}

#[test]
fn unknown_outcome_never_changes_state_and_timeouts_are_not_final() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    j.approve(&id, 0).unwrap();
    j.prepare(&id, claim(7, &[1])).unwrap();
    j.mark_submitted(&id).unwrap();
    let o = Oracle(Cell::new(OracleOutcome::Unknown));
    assert_eq!(j.reconcile(&id, &o).unwrap(), Stage::Submitted);
    // Local clock far past expiry does not end a prepared claim.
    assert!(j.expire_unprepared(&id, u64::MAX).is_err());
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Submitted);
}

#[test]
fn terminal_states_are_immutable() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    j.approve(&id, 0).unwrap();
    j.prepare(&id, claim(7, &[1])).unwrap();
    j.mark_submitted(&id).unwrap();
    let fin = Oracle(Cell::new(OracleOutcome::Finalized { evidence: [1; 32] }));
    j.reconcile(&id, &fin).unwrap();
    let rej = Oracle(Cell::new(OracleOutcome::Rejected { evidence: [2; 32] }));
    assert!(
        j.reconcile(&id, &rej).is_err(),
        "settled cannot become rejected"
    );
    assert!(j.mark_pending(&id).is_err());
    assert!(j.approve(&id, 0).is_err());
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Settled);
    assert_eq!(j.get(&id).unwrap().resolution_evidence(), Some(&[1; 32]));
}

#[test]
fn transitions_must_follow_the_order() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    assert!(
        j.prepare(&id, claim(7, &[1])).is_err(),
        "prepare needs approval"
    );
    assert!(j.mark_submitted(&id).is_err());
    j.approve(&id, 0).unwrap();
    assert!(j.approve(&id, 0).is_err());
    assert!(j.mark_pending(&id).is_err());
    let o = Oracle(Cell::new(OracleOutcome::Finalized { evidence: [1; 32] }));
    assert!(j.reconcile(&id, &o).is_err(), "no claim, nothing to settle");
}

#[test]
fn approval_after_expiry_is_refused_and_unprepared_expiry_is_local() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    assert!(matches!(
        j.approve(&id, 1_000_000),
        Err(IntentError::Expired)
    ));
    assert!(
        j.expire_unprepared(&id, 999_999).is_err(),
        "not yet expired"
    );
    j.expire_unprepared(&id, 1_000_000).unwrap();
    assert_eq!(j.get(&id).unwrap().stage(), Stage::ExpiredFinal);
    assert!(j.get(&id).unwrap().resolution_evidence().is_none());
}

#[test]
fn fee_above_cap_and_bad_claims_are_refused() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    j.approve(&id, 0).unwrap();
    let mut c = claim(7, &[1]);
    c.fee_atoms = 10_001;
    assert!(matches!(j.prepare(&id, c), Err(IntentError::FeeAboveCap)));
    assert!(j.prepare(&id, claim(7, &[])).is_err());
    assert!(j.prepare(&id, claim(7, &[3, 3])).is_err());
    let mut empty = claim(7, &[1]);
    empty.claim_bytes.clear();
    assert!(j.prepare(&id, empty).is_err());
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Approved);
    assert!(
        j.note_reserved_by(&[1; 32]).is_none(),
        "failed prepare reserves nothing"
    );
}

#[test]
fn a_note_cannot_fund_two_live_intents_until_the_first_ends_unsettled() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let a = j.create(intent(1)).unwrap();
    let b = j.create(intent(2)).unwrap();
    j.approve(&a, 0).unwrap();
    j.approve(&b, 0).unwrap();
    j.prepare(&a, claim(7, &[1, 2])).unwrap();
    assert!(matches!(
        j.prepare(&b, claim(8, &[2, 3])),
        Err(IntentError::NoteReserved)
    ));
    assert_eq!(j.note_reserved_by(&[2; 32]), Some(a));
    j.mark_submitted(&a).unwrap();
    // Rejected: notes are released and may fund the other payment.
    let rej = Oracle(Cell::new(OracleOutcome::Rejected { evidence: [3; 32] }));
    assert_eq!(j.reconcile(&a, &rej).unwrap(), Stage::RejectedFinal);
    assert!(j.note_reserved_by(&[2; 32]).is_none());
    j.prepare(&b, claim(8, &[2, 3])).unwrap();
    // Settled: notes stay held (spent) forever.
    j.mark_submitted(&b).unwrap();
    let fin = Oracle(Cell::new(OracleOutcome::Finalized { evidence: [4; 32] }));
    j.reconcile(&b, &fin).unwrap();
    assert_eq!(j.note_reserved_by(&[3; 32]), Some(b));
}

#[test]
fn the_same_invoice_cannot_be_paid_twice() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let a = j.create(intent(1)).unwrap();
    assert_eq!(
        j.create(intent(1)).unwrap(),
        a,
        "identical create is idempotent"
    );
    let mut changed = intent(1);
    changed.expiry_ms += 1;
    assert!(matches!(
        j.create(changed.clone()),
        Err(IntentError::InvoiceConflict)
    ));
    // Once the first ends unsettled, the invoice may be retried with new terms.
    j.expire_unprepared(&a, 1_000_000).unwrap();
    let b = j.create(changed).unwrap();
    assert_ne!(a, b);
    // But a settled invoice is paid for good.
    j.approve(&b, 0).unwrap();
    j.prepare(&b, claim(7, &[1])).unwrap();
    let fin = Oracle(Cell::new(OracleOutcome::Finalized { evidence: [4; 32] }));
    j.reconcile(&b, &fin).unwrap();
    let mut third = intent(1);
    third.expiry_ms += 2;
    assert!(matches!(j.create(third), Err(IntentError::InvoiceConflict)));
}

#[test]
fn reservations_and_invoices_are_rebuilt_on_reopen() {
    let t = TempDir::new();
    let (a, b) = {
        let mut j = IntentJournal::open(&t.0).unwrap();
        let a = j.create(intent(1)).unwrap();
        let b = j.create(intent(2)).unwrap();
        j.approve(&a, 0).unwrap();
        j.approve(&b, 0).unwrap();
        j.prepare(&a, claim(7, &[1])).unwrap();
        (a, b)
    };
    let mut j = IntentJournal::open(&t.0).unwrap();
    assert_eq!(j.note_reserved_by(&[1; 32]), Some(a));
    assert!(matches!(
        j.prepare(&b, claim(8, &[1])),
        Err(IntentError::NoteReserved)
    ));
    assert!(matches!(
        j.create({
            let mut x = intent(1);
            x.expiry_ms += 5;
            x
        }),
        Err(IntentError::InvoiceConflict)
    ));
}

#[test]
fn a_second_instance_is_locked_out() {
    let t = TempDir::new();
    let _first = IntentJournal::open(&t.0).unwrap();
    assert!(matches!(
        IntentJournal::open(&t.0),
        Err(IntentError::Locked)
    ));
}

#[test]
fn corrupt_or_inconsistent_journal_files_are_refused_not_repaired() {
    let t = TempDir::new();
    let id = {
        let mut j = IntentJournal::open(&t.0).unwrap();
        let id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
        id
    };
    let path = t.0.join(format!("{}.intent", id.to_hex()));
    let good = std::fs::read(&path).unwrap();
    // Truncation and every single-byte flip must be refused or decode to
    // something that still re-encodes identically -- never panic.
    for cut in 0..good.len() {
        std::fs::write(&path, &good[..cut]).unwrap();
        assert!(IntentJournal::open(&t.0).is_err(), "truncated at {cut}");
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        std::fs::write(&path, &bad).unwrap();
        if let Ok(j) = IntentJournal::open(&t.0) {
            // A flip that still opens must have decoded to the identical
            // record (e.g. none exist today, but tolerate canonical equality).
            assert_eq!(j.get(&id).unwrap().encode().unwrap(), bad, "flip at {i}");
        }
    }
    // File renamed to a different intent id.
    std::fs::write(&path, &good).unwrap();
    let wrong = t.0.join(format!("{}.intent", IntentId([9; 32]).to_hex()));
    std::fs::rename(&path, &wrong).unwrap();
    assert!(IntentJournal::open(&t.0).is_err());
}

#[test]
fn record_decode_rejects_inconsistent_stage_and_claim() {
    let i = intent(1);
    let mut draft = PaymentRecord::new(i.clone()).unwrap();
    let enc = draft.encode().unwrap();
    assert_eq!(PaymentRecord::decode(&enc).unwrap(), draft);
    // Forge "Settled" by flipping the stage tag of a claimless draft.
    let tag_pos = enc.len() - 3; // stage, prepared flag, resolution flag
    let mut forged = enc.clone();
    forged[tag_pos] = 5;
    assert!(PaymentRecord::decode(&forged).is_err());
    draft.approve(0).unwrap();
    draft.prepare(claim(1, &[1])).unwrap();
    let enc = draft.encode().unwrap();
    assert_eq!(PaymentRecord::decode(&enc).unwrap(), draft);
}

#[test]
fn stale_tmp_files_from_an_interrupted_write_are_ignored() {
    let t = TempDir::new();
    let id = {
        let mut j = IntentJournal::open(&t.0).unwrap();
        j.create(intent(1)).unwrap()
    };
    std::fs::write(
        t.0.join(format!("{}.intent.1-0.tmp", id.to_hex())),
        b"garbage",
    )
    .unwrap();
    let j = IntentJournal::open(&t.0).unwrap();
    assert_eq!(j.len(), 1);
}

#[test]
fn a_failed_write_poisons_the_journal_and_reload_shows_the_truth() {
    let t = TempDir::new();
    let mut j = IntentJournal::open(&t.0).unwrap();
    let id = j.create(intent(1)).unwrap();
    let path = t.0.join(format!("{}.intent", id.to_hex()));
    let good = std::fs::read(&path).unwrap();
    // Inject a write fault that works for root too: a non-empty directory
    // squatting on the record's name makes the atomic replace fail.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("x"), b"x").unwrap();
    assert!(matches!(j.approve(&id, 0), Err(IntentError::Io(_))));
    std::fs::remove_dir_all(&path).unwrap();
    std::fs::write(&path, &good).unwrap();
    assert!(matches!(j.approve(&id, 0), Err(IntentError::Poisoned)));
    assert!(matches!(j.create(intent(2)), Err(IntentError::Poisoned)));
    assert_eq!(
        j.get(&id).unwrap().stage(),
        Stage::Draft,
        "memory never ran ahead of disk"
    );
    drop(j);
    let mut j = IntentJournal::open(&t.0).unwrap();
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Draft);
    j.approve(&id, 0).unwrap();
}
