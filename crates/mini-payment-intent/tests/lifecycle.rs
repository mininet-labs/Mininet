use mini_payment_intent::*;
use std::cell::Cell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf, MemoryAnchor);
impl TempDir {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "mini-payment-intent-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        Self(p, MemoryAnchor::new())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const KEY: [u8; 32] = [0x42; 32];

fn open(t: &TempDir) -> Result<IntentJournal<MemoryAnchor>> {
    IntentJournal::open(&t.0, JournalKey::from_bytes(&KEY).unwrap(), t.1.clone())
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
        claim_id: [tag; 32],
        claim_bytes: vec![tag; 300],
        fee_atoms: 9_000,
        reserved_notes: notes.iter().map(|n| [*n; 32]).collect(),
        spend_markers: notes.iter().map(|n| vec![0xA0, *n]).collect(),
    }
}

struct Oracle(Cell<OracleOutcome>);
impl SettlementOracle for Oracle {
    fn outcome(&self, _: &PreparedClaim) -> OracleOutcome {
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
        let mut j = open(&t).unwrap();
        j.create(intent(1)).unwrap()
    };
    // Each block drops the journal, i.e. a crash between steps.
    open(&t).unwrap().approve(&id, 10).unwrap();
    open(&t).unwrap().prepare(&id, claim(7, &[1, 2])).unwrap();
    open(&t).unwrap().mark_submitted(&id).unwrap();
    open(&t).unwrap().mark_pending(&id).unwrap();

    let mut j = open(&t).unwrap();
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
    let j = open(&t).unwrap();
    let r = j.get(&id).unwrap();
    assert_eq!(r.stage(), Stage::Settled);
    assert_eq!(r.resolution_evidence(), Some(&[5; 32]));
    assert!(r.claim_for_resubmission().is_none());
    assert!(j.unresolved().is_empty());
}

#[test]
fn unknown_outcome_never_changes_state_and_timeouts_are_not_final() {
    let t = TempDir::new();
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
    let mut j = open(&t).unwrap();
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
        let mut j = open(&t).unwrap();
        let a = j.create(intent(1)).unwrap();
        let b = j.create(intent(2)).unwrap();
        j.approve(&a, 0).unwrap();
        j.approve(&b, 0).unwrap();
        j.prepare(&a, claim(7, &[1])).unwrap();
        (a, b)
    };
    let mut j = open(&t).unwrap();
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
    let _first = open(&t).unwrap();
    assert!(matches!(open(&t), Err(IntentError::Locked)));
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
    {
        open(&t).unwrap().create(intent(1)).unwrap();
    }
    std::fs::write(t.0.join("journal.mnpj.1-0.tmp"), b"garbage").unwrap();
    assert_eq!(open(&t).unwrap().len(), 1);
}

#[test]
fn a_failed_write_poisons_the_journal_and_reload_shows_the_truth() {
    let t = TempDir::new();
    let mut j = open(&t).unwrap();
    let id = j.create(intent(1)).unwrap();
    let path = t.0.join("journal.mnpj");
    let good = std::fs::read(&path).unwrap();
    // Inject a write fault that works for root too: a non-empty directory
    // squatting on the snapshot's name makes the atomic replace fail.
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
    let mut j = open(&t).unwrap();
    assert_eq!(j.get(&id).unwrap().stage(), Stage::Draft);
    j.approve(&id, 0).unwrap();
}

// ---- sealing ----

#[test]
fn the_snapshot_is_ciphertext_and_needs_the_right_key() {
    let t = TempDir::new();
    {
        let mut j = open(&t).unwrap();
        let id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
        j.prepare(&id, claim(0x5A, &[1])).unwrap();
    }
    let raw = std::fs::read(t.0.join("journal.mnpj")).unwrap();
    assert!(
        !raw.windows(16).any(|w| w == [0x5A; 16]),
        "claim bytes visible on disk"
    );
    assert!(
        !raw.windows(15).any(|w| w == b"bob-invoice-key"),
        "recipient visible on disk"
    );
    let wrong = JournalKey::from_bytes(&[7; 32]).unwrap();
    assert!(matches!(
        IntentJournal::open(&t.0, wrong, t.1.clone()),
        Err(IntentError::Unsealable)
    ));
}

#[test]
fn any_truncation_or_bit_flip_of_the_snapshot_is_refused() {
    let t = TempDir::new();
    {
        let mut j = open(&t).unwrap();
        let id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
    }
    let path = t.0.join("journal.mnpj");
    let good = std::fs::read(&path).unwrap();
    for cut in 0..good.len() {
        std::fs::write(&path, &good[..cut]).unwrap();
        assert!(open(&t).is_err(), "truncated at {cut}");
    }
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x01;
        std::fs::write(&path, &bad).unwrap();
        assert!(open(&t).is_err(), "flip at {i} accepted");
    }
    std::fs::write(&path, &good).unwrap();
    assert!(open(&t).is_ok());
}

// ---- rollback ----

#[test]
fn restoring_an_old_journal_is_refused() {
    let t = TempDir::new();
    let path = t.0.join("journal.mnpj");
    let id;
    let old;
    {
        let mut j = open(&t).unwrap();
        id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
        old = std::fs::read(&path).unwrap(); // the "backup"
        j.prepare(&id, claim(7, &[1])).unwrap();
        j.mark_submitted(&id).unwrap();
        assert_eq!(j.generation(), 4);
    }
    assert_eq!(t.1.current().unwrap(), 4, "anchor tracks every commit");
    std::fs::write(&path, &old).unwrap();
    match open(&t) {
        Err(IntentError::RolledBack { disk: 2, anchor: 4 }) => {}
        other => panic!("expected RolledBack, got {:?}", other.map(|_| ())),
    }
    // Deleting the snapshot is not a fresh start either.
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(open(&t), Err(IntentError::StateLost)));
}

#[test]
fn first_install_is_distinct_from_lost_state() {
    let t = TempDir::new();
    let j = open(&t).unwrap();
    assert!(j.is_empty());
    assert_eq!(j.generation(), 0);
    assert_eq!(t.1.current().unwrap(), 0);
}

#[test]
fn a_commit_interrupted_before_the_anchor_moved_is_completed_on_open() {
    let t = TempDir::new();
    {
        let mut j = open(&t).unwrap();
        let id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
    }
    // Simulate the crash window: snapshot at generation 2, anchor still at 1.
    let behind = MemoryAnchor::new();
    let mut b = behind.clone();
    b.compare_and_advance(0).unwrap();
    let j =
        IntentJournal::open(&t.0, JournalKey::from_bytes(&KEY).unwrap(), behind.clone()).unwrap();
    assert_eq!(j.generation(), 2);
    assert_eq!(behind.current().unwrap(), 2, "open finished the commit");
}

#[test]
fn an_anchor_far_behind_the_journal_is_refused() {
    let t = TempDir::new();
    {
        let mut j = open(&t).unwrap();
        let id = j.create(intent(1)).unwrap();
        j.approve(&id, 0).unwrap();
        j.prepare(&id, claim(7, &[1])).unwrap();
    }
    let reset = MemoryAnchor::new(); // anchor wiped: cannot vouch for anything
    match IntentJournal::open(&t.0, JournalKey::from_bytes(&KEY).unwrap(), reset) {
        Err(IntentError::AnchorBehind { disk: 3, anchor: 0 }) => {}
        other => panic!("expected AnchorBehind, got {:?}", other.map(|_| ())),
    }
}

// ---- chain oracle ----

struct View(
    HashMap<Vec<u8>, FinalizedSpend>,
    HashMap<[u8; 32], [u8; 32]>,
);
impl FinalityView for View {
    fn finalized_spend(&self, n: &[u8]) -> Option<FinalizedSpend> {
        self.0.get(n).copied()
    }
    fn rejection(&self, c: &[u8; 32]) -> Option<[u8; 32]> {
        self.1.get(c).copied()
    }
}
fn spend(claim: u8, evidence: u8) -> FinalizedSpend {
    FinalizedSpend {
        claim_id: [claim; 32],
        evidence: [evidence; 32],
    }
}

#[test]
fn chain_oracle_follows_canonical_nullifiers_and_never_guesses() {
    let mine = claim(7, &[1, 2]); // markers [A0,1] [A0,2]
    let m1 = vec![0xA0, 1];
    let m2 = vec![0xA0, 2];
    let o = |pairs: Vec<(&Vec<u8>, FinalizedSpend)>, rej: Option<[u8; 32]>| {
        let mut rejected = HashMap::new();
        if let Some(e) = rej {
            rejected.insert([7; 32], e);
        }
        ChainOracle(View(
            pairs.into_iter().map(|(k, v)| (k.clone(), v)).collect(),
            rejected,
        ))
        .outcome(&mine)
    };
    assert_eq!(o(vec![], None), OracleOutcome::Unknown);
    assert_eq!(
        o(vec![(&m1, spend(7, 9))], None),
        OracleOutcome::Unknown,
        "partial group"
    );
    assert_eq!(
        o(vec![(&m1, spend(7, 9)), (&m2, spend(7, 8))], None),
        OracleOutcome::Unknown,
        "disagreeing evidence"
    );
    assert_eq!(
        o(vec![(&m1, spend(7, 9)), (&m2, spend(7, 9))], None),
        OracleOutcome::Finalized { evidence: [9; 32] }
    );
    // Another claim won one of our inputs: we can never settle (M1).
    assert_eq!(
        o(vec![(&m2, spend(3, 6))], None),
        OracleOutcome::Rejected { evidence: [6; 32] }
    );
    assert_eq!(
        o(vec![], Some([5; 32])),
        OracleOutcome::Rejected { evidence: [5; 32] }
    );
}

#[test]
fn a_conflicting_finalization_rejects_and_releases_notes() {
    let t = TempDir::new();
    let mut j = open(&t).unwrap();
    let id = j.create(intent(1)).unwrap();
    j.approve(&id, 0).unwrap();
    j.prepare(&id, claim(7, &[1])).unwrap();
    j.mark_submitted(&id).unwrap();
    let mut finalized = HashMap::new();
    finalized.insert(vec![0xA0, 1], spend(3, 6));
    let oracle = ChainOracle(View(finalized, HashMap::new()));
    assert_eq!(j.reconcile(&id, &oracle).unwrap(), Stage::RejectedFinal);
    assert!(j.note_reserved_by(&[1; 32]).is_none());
}
