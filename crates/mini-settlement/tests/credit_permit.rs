use mini_crypto::SigningKey;
use mini_settlement::credit_permit::*;

fn signed() -> (SigningKey, SigningKey, SignedCreditPermit) {
    let issuer = SigningKey::from_seed(&[1; 32]);
    let borrower = SigningKey::from_seed(&[2; 32]);
    let permit = sign_credit_permit(
        &issuer,
        CreditPermitTerms {
            network_id: [3; 32],
            policy_revision: [4; 32],
            serial: [5; 32],
            borrower_key: borrower.verifying_key().to_bytes().try_into().unwrap(),
            limit_micro: 100,
            issued_height: 10,
            valid_through_height: 20,
        },
        10,
    )
    .unwrap();
    (issuer, borrower, permit)
}

#[test]
fn offline_coupon_binds_person_permit_amount_and_recipient() {
    let (issuer, borrower, signed) = signed();
    let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    let iou = sign_credit_iou(
        &borrower,
        &permit,
        CreditIouTerms {
            permit_id: *permit.id(),
            sequence: 0,
            payee_commitment: [6; 32],
            amount_micro: 50,
        },
    )
    .unwrap();
    let verified = verify_credit_iou(&iou, &permit, 15).unwrap();
    assert_eq!(
        SignedCreditIou::decode(&iou.encode().unwrap()).unwrap(),
        iou
    );
    assert_eq!(
        SignedCreditPermit::decode(&signed.encode().unwrap()).unwrap(),
        signed
    );
    for bytes in [iou.encode().unwrap(), signed.encode().unwrap()] {
        for len in 0..bytes.len() {
            assert!(SignedCreditIou::decode(&bytes[..len]).is_err());
            assert!(SignedCreditPermit::decode(&bytes[..len]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(SignedCreditIou::decode(&extra).is_err());
        assert!(SignedCreditPermit::decode(&extra).is_err());
    }
    assert_eq!(verified.terms().amount_micro, 50);
    for n in 0..3 {
        let mut bad = iou.clone();
        match n {
            0 => bad.terms.amount_micro += 1,
            1 => bad.terms.payee_commitment = [7; 32],
            _ => bad.terms.sequence += 1,
        }
        assert_eq!(
            verify_credit_iou(&bad, &permit, 15),
            Err(CreditSignatureError::BadSignature)
        );
    }
    assert!(sign_credit_iou(&issuer, &permit, iou.terms.clone()).is_err());
    assert!(verify_credit_iou(&iou, &permit, 9).is_err());
    assert!(verify_credit_iou(&iou, &permit, 21).is_err());
    assert!(verify_credit_iou(&iou, &permit, 20).is_ok());
    assert_eq!(format!("{iou:?}"), "SignedCreditIou(<private>)");
    assert_eq!(format!("{permit:?}"), "VerifiedCreditPermit(<private>)");
}

#[test]
fn online_signature_cannot_be_forged_rebound_or_used_on_another_network() {
    let (issuer, _, signed) = signed();
    assert_eq!(
        verify_credit_permit(&signed, &issuer.verifying_key(), &[9; 32], 10),
        Err(CreditSignatureError::WrongNetwork)
    );
    assert!(verify_credit_permit(
        &signed,
        &SigningKey::from_seed(&[8; 32]).verifying_key(),
        &[3; 32],
        10
    )
    .is_err());
    for n in 0..6 {
        let mut forged = signed.clone();
        match n {
            0 => forged.terms.limit_micro += 1,
            1 => forged.terms.serial = [8; 32],
            2 => forged.terms.policy_revision = [8; 32],
            3 => forged.terms.issued_height += 1,
            4 => forged.terms.valid_through_height -= 1,
            _ => {
                forged.terms.borrower_key = SigningKey::from_seed(&[8; 32])
                    .verifying_key()
                    .to_bytes()
                    .try_into()
                    .unwrap()
            }
        }
        assert_eq!(
            verify_credit_permit(&forged, &issuer.verifying_key(), &[3; 32], 10),
            Err(CreditSignatureError::BadSignature)
        );
    }
}

#[test]
fn refreshed_signature_does_not_authorize_an_old_coupon() {
    let (issuer, borrower, signed) = signed();
    let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    let iou = sign_credit_iou(
        &borrower,
        &permit,
        CreditIouTerms {
            permit_id: *permit.id(),
            sequence: 0,
            payee_commitment: [6; 32],
            amount_micro: 50,
        },
    )
    .unwrap();
    let mut terms = signed.terms;
    terms.serial = [7; 32];
    let renewed = sign_credit_permit(&issuer, terms, 10).unwrap();
    let renewed = verify_credit_permit(&renewed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    assert_eq!(
        verify_credit_iou(&iou, &renewed, 15),
        Err(CreditSignatureError::WrongPermit)
    );
    let mut excessive = iou.terms;
    excessive.amount_micro = 101;
    assert!(sign_credit_iou(&borrower, &permit, excessive).is_err());
}

#[derive(Default)]
struct Journal {
    used: CreditUse,
    saved: Vec<SignedCreditIou>,
    fail: bool,
}
impl CreditUseJournal for Journal {
    fn load(&self, _: &[u8; 32]) -> Result<CreditUse, CreditSignatureError> {
        Ok(self.used)
    }
    fn compare_and_record(
        &mut self,
        prior: CreditUse,
        next: CreditUse,
        coupon: &SignedCreditIou,
    ) -> Result<bool, CreditSignatureError> {
        if self.fail || self.used != prior {
            return Ok(false);
        }
        self.used = next;
        self.saved.push(coupon.clone());
        Ok(true)
    }
}

#[test]
fn honest_wallet_will_not_sign_beyond_allowance_or_return_unjournaled_coupon() {
    let (issuer, borrower, signed) = signed();
    let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    let mut journal = Journal::default();
    let first = sign_next_credit_iou(&borrower, &permit, 60, [6; 32], &mut journal).unwrap();
    assert_eq!(first.terms.sequence, 0);
    assert_eq!(journal.saved.len(), 1);
    assert_eq!(
        sign_next_credit_iou(&borrower, &permit, 41, [6; 32], &mut journal),
        Err(CreditSignatureError::AllowanceExhausted)
    );
    journal.fail = true;
    assert_eq!(
        sign_next_credit_iou(&borrower, &permit, 40, [6; 32], &mut journal),
        Err(CreditSignatureError::JournalFailure)
    );
    assert_eq!(journal.used.signed_micro, 60);
    assert_eq!(journal.saved.len(), 1);
    journal.fail = false;
    let second = sign_next_credit_iou(&borrower, &permit, 40, [6; 32], &mut journal).unwrap();
    assert_eq!(second.terms.sequence, 1);
    assert_eq!(journal.used.signed_micro, 100);
    assert_eq!(
        sign_next_credit_iou(&borrower, &permit, 1, [6; 32], &mut journal),
        Err(CreditSignatureError::AllowanceExhausted)
    );
}

#[test]
fn durable_sender_budget_survives_restart_and_refuses_tampering() {
    use mini_crypto::{AeadKey, AeadSuite};
    use mini_settlement::credit_journal::{FileCreditJournal, JournalKey};
    let (issuer, borrower, signed) = signed();
    let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    let key = JournalKey::from_aead_key(AeadKey::generate(AeadSuite::DEFAULT).unwrap());
    let dir = std::env::temp_dir().join(format!(
        "mini-credit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut first = FileCreditJournal::create(&dir, permit.clone(), key.clone()).unwrap();
    let mut second = FileCreditJournal::open(&dir, permit.clone(), key.clone()).unwrap();
    let stale = second.load(permit.id()).unwrap();
    let a = sign_next_credit_iou(&borrower, &permit, 30, [6; 32], &mut first).unwrap();
    assert!(!second
        .compare_and_record(
            stale,
            CreditUse {
                signed_micro: 30,
                next_sequence: 1
            },
            &a
        )
        .unwrap());
    let b = sign_next_credit_iou(&borrower, &permit, 20, [7; 32], &mut second).unwrap();
    drop(first);
    drop(second);
    let mut recovered = FileCreditJournal::open(&dir, permit.clone(), key.clone()).unwrap();
    assert_eq!(recovered.outbox().unwrap(), vec![a, b]);
    sign_next_credit_iou(&borrower, &permit, 50, [8; 32], &mut recovered).unwrap();
    assert_eq!(
        sign_next_credit_iou(&borrower, &permit, 1, [8; 32], &mut recovered),
        Err(CreditSignatureError::AllowanceExhausted)
    );
    assert!(FileCreditJournal::create(&dir, permit.clone(), key.clone()).is_err());
    assert!(FileCreditJournal::open(
        &dir,
        permit.clone(),
        JournalKey::from_aead_key(AeadKey::generate(AeadSuite::DEFAULT).unwrap())
    )
    .is_err());
    std::fs::write(dir.join("credit.enc"), [0; 32]).unwrap();
    assert!(FileCreditJournal::open(&dir, permit.clone(), key.clone()).is_err());
    assert!(sign_next_credit_iou(&borrower, &permit, 1, [8; 32], &mut recovered).is_err());
    std::fs::remove_file(dir.join("credit.enc")).unwrap();
    assert!(FileCreditJournal::open(&dir, permit.clone(), key.clone()).is_err());
    assert!(FileCreditJournal::create(&dir, permit, key).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_derived_journal_key_is_bound_to_its_secret_and_its_permit() {
    use mini_settlement::credit_journal::{derive_journal_key, FileCreditJournal};
    let (issuer, _borrower, signed) = signed();
    let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
    let secret = [9u8; 32];
    let dir = std::env::temp_dir().join(format!(
        "mini-credit-derived-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let key = derive_journal_key(&secret, permit.id()).unwrap();
    FileCreditJournal::create(&dir, permit.clone(), key).unwrap();
    // The same secret and permit re-derive the same key and recover the journal.
    let again = derive_journal_key(&secret, permit.id()).unwrap();
    assert!(FileCreditJournal::open(&dir, permit.clone(), again).is_ok());
    // A different device secret, or a different permit id, derives another key.
    let other_secret = derive_journal_key(&[10u8; 32], permit.id()).unwrap();
    assert!(FileCreditJournal::open(&dir, permit.clone(), other_secret).is_err());
    let other_permit = derive_journal_key(&secret, &[1u8; 32]).unwrap();
    assert!(FileCreditJournal::open(&dir, permit, other_permit).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

// ---- journal key rotation and restore (D-0784) -------------------------------

mod journal_rotation {
    use super::*;
    use mini_settlement::credit_journal::{derive_journal_key, FileCreditJournal, JournalKey};

    fn dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "mini-credit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn setup(
        tag: &str,
        issued: usize,
    ) -> (
        std::path::PathBuf,
        VerifiedCreditPermit,
        mini_crypto::SigningKey,
        FileCreditJournal,
        JournalKey,
    ) {
        let (issuer, borrower, signed) = signed();
        let permit = verify_credit_permit(&signed, &issuer.verifying_key(), &[3; 32], 10).unwrap();
        let k1 = derive_journal_key(&[1u8; 32], permit.id()).unwrap();
        let d = dir(tag);
        let mut j = FileCreditJournal::create(&d, permit.clone(), k1.clone()).unwrap();
        for n in 0..issued {
            sign_next_credit_iou(&borrower, &permit, 10, [n as u8 + 1; 32], &mut j).unwrap();
        }
        (d, permit, borrower, j, k1)
    }

    #[test]
    fn rekey_moves_the_journal_to_the_new_key_and_signing_continues() {
        let (d, permit, borrower, mut j, k1) = setup("rekey", 2);
        let before = j.outbox().unwrap();
        let k2 = derive_journal_key(&[2u8; 32], permit.id()).unwrap();
        j.rekey(k2.clone()).unwrap();
        assert_eq!(j.outbox().unwrap(), before);
        sign_next_credit_iou(&borrower, &permit, 10, [9; 32], &mut j).unwrap();
        drop(j);
        // New key opens it with the IOUs intact; the old key no longer does.
        let reopened = FileCreditJournal::open(&d, permit.clone(), k2).unwrap();
        assert_eq!(reopened.outbox().unwrap().len(), 3);
        assert!(FileCreditJournal::open(&d, permit, k1).is_err());
        assert!(
            !d.join("credit.enc.next").exists(),
            "staged file is cleaned up"
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_crash_between_staging_and_replacing_leaves_the_old_key_working() {
        let (d, permit, _b, mut j, k1) = setup("crash", 2);
        let live_before = std::fs::read(d.join("credit.enc")).unwrap();
        // Simulate the crash point: a staged file exists (here: garbage, as a
        // torn write) but the live file was never replaced.
        std::fs::write(d.join("credit.enc.next"), b"torn staged write").unwrap();
        assert_eq!(std::fs::read(d.join("credit.enc")).unwrap(), live_before);
        drop(j);
        let reopened = FileCreditJournal::open(&d, permit.clone(), k1.clone()).unwrap();
        assert_eq!(
            reopened.outbox().unwrap().len(),
            2,
            "old key still opens it"
        );
        // A later rekey simply overwrites the stale staged file and succeeds.
        let k2 = derive_journal_key(&[2u8; 32], permit.id()).unwrap();
        j = reopened;
        j.rekey(k2.clone()).unwrap();
        drop(j);
        assert!(FileCreditJournal::open(&d, permit, k2).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_failed_rekey_changes_nothing_and_never_creates_an_empty_journal() {
        let (d, permit, _b, mut j, k1) = setup("fail", 2);
        let live_before = std::fs::read(d.join("credit.enc")).unwrap();
        // Corrupt the live file: rekey must refuse (it cannot verify the old
        // state) and must leave the bytes exactly as they were.
        std::fs::write(d.join("credit.enc"), [0u8; 40]).unwrap();
        let corrupt = std::fs::read(d.join("credit.enc")).unwrap();
        let k2 = derive_journal_key(&[2u8; 32], permit.id()).unwrap();
        assert!(j.rekey(k2).is_err());
        assert_eq!(std::fs::read(d.join("credit.enc")).unwrap(), corrupt);
        assert_ne!(corrupt, live_before);
        // A wrong key neither opens, nor re-creates, nor alters the file.
        let wrong = derive_journal_key(&[7u8; 32], permit.id()).unwrap();
        assert!(FileCreditJournal::open(&d, permit.clone(), wrong.clone()).is_err());
        assert!(FileCreditJournal::create(&d, permit.clone(), wrong).is_err());
        assert_eq!(std::fs::read(d.join("credit.enc")).unwrap(), corrupt);
        drop(k1);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn an_ambiguous_replace_adopts_whichever_key_opens_the_live_file() {
        // Committed-then-failed: the rename landed, a later step errored.
        let (d, permit, borrower, mut j, k1) = setup("ambig-commit", 2);
        let k2 = derive_journal_key(&[2u8; 32], permit.id()).unwrap();
        let committed_then_failed = |path: &std::path::Path, bytes: &[u8]| {
            mini_durable::atomic_replace(path, bytes)?;
            Err(std::io::Error::other("directory fsync failed after rename"))
        };
        assert!(j.rekey_with(k2.clone(), committed_then_failed).is_err());
        // The journal object is not stranded on the retired key: it already
        // switched, so it keeps working and can keep signing.
        assert_eq!(j.outbox().unwrap().len(), 2);
        sign_next_credit_iou(&borrower, &permit, 10, [9; 32], &mut j).unwrap();
        drop(j);
        assert!(FileCreditJournal::open(&d, permit.clone(), k2).is_ok());
        assert!(FileCreditJournal::open(&d, permit, k1).is_err());
        std::fs::remove_dir_all(d).unwrap();

        // Failed-before-commit: nothing changed, the old key still opens it.
        let (d, permit, _b, mut j, k1) = setup("ambig-nochange", 2);
        let k2 = derive_journal_key(&[2u8; 32], permit.id()).unwrap();
        let live_before = std::fs::read(d.join("credit.enc")).unwrap();
        let never_wrote = |_: &std::path::Path, _: &[u8]| Err(std::io::Error::other("disk full"));
        assert!(j.rekey_with(k2.clone(), never_wrote).is_err());
        assert_eq!(std::fs::read(d.join("credit.enc")).unwrap(), live_before);
        assert_eq!(j.outbox().unwrap().len(), 2, "still on the old key");
        drop(j);
        assert!(FileCreditJournal::open(&d, permit.clone(), k1).is_ok());
        assert!(FileCreditJournal::open(&d, permit, k2).is_err());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_restored_older_snapshot_decrypts_but_cannot_sign_until_reconciled() {
        let (d, permit, borrower, mut j, k1) = setup("restore", 1);
        let snapshot = std::fs::read(d.join("credit.enc")).unwrap();
        // The device keeps issuing after the backup was taken.
        sign_next_credit_iou(&borrower, &permit, 10, [5; 32], &mut j).unwrap();
        sign_next_credit_iou(&borrower, &permit, 10, [6; 32], &mut j).unwrap();
        drop(j);
        // Restore the older (still authentic) file, as a backup restore would.
        std::fs::write(d.join("credit.enc"), &snapshot).unwrap();

        // A plain open accepts it: AEAD proves authenticity, not freshness. The
        // allowance looks less spent than it really is.
        let plain = FileCreditJournal::open(&d, permit.clone(), k1.clone()).unwrap();
        assert_eq!(plain.next_sequence().unwrap(), 1);
        drop(plain);

        // The restore path refuses to sign until the caller attests it has
        // reconciled with the canonical host.
        let mut restored = FileCreditJournal::open_restored(&d, permit.clone(), k1).unwrap();
        assert!(restored.needs_reconciliation());
        assert_eq!(restored.next_sequence().unwrap(), 1);
        assert!(
            sign_next_credit_iou(&borrower, &permit, 10, [8; 32], &mut restored).is_err(),
            "an unreconciled restored journal must not sign"
        );
        restored.mark_reconciled();
        assert!(!restored.needs_reconciliation());
        assert!(sign_next_credit_iou(&borrower, &permit, 10, [8; 32], &mut restored).is_ok());
        std::fs::remove_dir_all(d).unwrap();
    }
}
