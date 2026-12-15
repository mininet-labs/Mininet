//! Encrypted, crash-consistent sender allowance and retransmission outbox.
//!
//! One owner-controlled directory per permit, one stable lock across processes.
//! The owner supplies a dedicated wallet storage key; it is never written here.
//! Restoring a directory backup or copying it to another device is NOT prevented.
//! Canonical reconciliation is still required. A missing/corrupt existing journal
//! must not be replaced with a new one while the authorization remains usable.
use crate::credit_permit::*;
use mini_crypto::{AeadKey, AeadNonce, AeadSuite, KdfSuite};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const DOMAIN: &[u8] = b"mininet/credit-journal/v1";
const KEY_DOMAIN: &[u8] = b"mininet/credit-journal-key/v1";
const MAX_COUPONS: usize = 4096;
const MAX_BYTES: u64 = 1024 * 1024;

/// The storage key of one credit journal (D-0782, D-0784).
///
/// A distinct type so a journal can never be opened with a key meant for
/// something else. Build it with [`JournalKey::derive`] (the normal path: HKDF
/// over a device secret, bound to one permit) or [`JournalKey::from_aead_key`]
/// for a key the caller already manages. It has no `Debug` output of its bytes.
#[derive(Clone)]
pub struct JournalKey(AeadKey);

impl core::fmt::Debug for JournalKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("JournalKey(<private>)")
    }
}

impl JournalKey {
    /// Derive the key from a 32-byte device secret the device already holds
    /// and never shares. HKDF-SHA256 with a fixed domain tag as salt and the
    /// permit id as context, so the key is bound to one permit and cannot be
    /// reused for anything else this device derives. A custody convenience: no
    /// passphrase prompt, no new cryptography. It protects a copied or
    /// backed-up journal file; it does not hide an IOU from its issuer, its
    /// payee or a canonical host.
    pub fn derive(
        device_secret: &[u8; 32],
        permit_id: &[u8; 32],
    ) -> Result<Self, CreditSignatureError> {
        KdfSuite::HkdfSha256
            .derive_aead_key(
                Some(KEY_DOMAIN),
                device_secret,
                permit_id,
                AeadSuite::DEFAULT,
            )
            .map(Self)
            .map_err(|_| CreditSignatureError::JournalFailure)
    }

    /// Wrap a key the caller already manages.
    pub fn from_aead_key(key: AeadKey) -> Self {
        Self(key)
    }
}

/// Derive the journal key for `permit_id` from a device secret (see
/// [`JournalKey::derive`]).
pub fn derive_journal_key(
    device_secret: &[u8; 32],
    permit_id: &[u8; 32],
) -> Result<JournalKey, CreditSignatureError> {
    JournalKey::derive(device_secret, permit_id)
}

pub struct FileCreditJournal {
    directory: PathBuf,
    permit: VerifiedCreditPermit,
    key: AeadKey,
    /// Set by [`FileCreditJournal::open_restored`]: the directory came from a
    /// backup, so it may be an older valid snapshot. Signing is refused until
    /// the caller attests reconciliation with the canonical host.
    unreconciled: bool,
}
impl core::fmt::Debug for FileCreditJournal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FileCreditJournal(<private>)")
    }
}
impl FileCreditJournal {
    /// Only for a newly admitted permit, never recovery. Refuses an existing file.
    pub fn create(
        directory: &Path,
        permit: VerifiedCreditPermit,
        key: JournalKey,
    ) -> Result<Self, CreditSignatureError> {
        mini_durable::create_dir_all(directory)
            .map_err(|_| CreditSignatureError::JournalFailure)?;
        let journal = Self {
            directory: directory.into(),
            permit,
            key: key.0,
            unreconciled: false,
        };
        let _lock = journal.lock()?;
        match fs::symlink_metadata(journal.path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(CreditSignatureError::JournalFailure),
        }
        // A missing data file must never silently turn a used permit into fresh
        // allowance. Burn initialization before writing; partial creation fails closed.
        let marker = journal.directory.join("initialized");
        let marker_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .map_err(|_| CreditSignatureError::JournalFailure)?;
        marker_file
            .sync_all()
            .map_err(|_| CreditSignatureError::JournalFailure)?;
        mini_durable::sync_parent(&marker).map_err(|_| CreditSignatureError::JournalFailure)?;
        journal.write(&[])?;
        Ok(journal)
    }
    /// Recovery fails closed if state is missing, corrupt, or belongs to another permit.
    pub fn open(
        directory: &Path,
        permit: VerifiedCreditPermit,
        key: JournalKey,
    ) -> Result<Self, CreditSignatureError> {
        let journal = Self {
            directory: directory.into(),
            permit,
            key: key.0,
            unreconciled: false,
        };
        let _lock = journal.lock()?;
        journal.read()?;
        Ok(journal)
    }
    /// Open a journal that came from a **backup or another device**.
    ///
    /// AEAD authenticates a snapshot, not its freshness: an older valid
    /// snapshot decrypts fine and would let the device sign IOUs it already
    /// signed (the allowance would look unspent). A restored journal therefore
    /// refuses every signing step until [`Self::mark_reconciled`] is called,
    /// and the caller is expected to compare [`Self::next_sequence`] with what
    /// the canonical host has seen for this permit (M3) before doing so.
    /// Detecting IOUs the host holds that this snapshot lacks is the host's
    /// job, not this file's.
    pub fn open_restored(
        directory: &Path,
        permit: VerifiedCreditPermit,
        key: JournalKey,
    ) -> Result<Self, CreditSignatureError> {
        let mut journal = Self::open(directory, permit, key)?;
        journal.unreconciled = true;
        Ok(journal)
    }
    /// Attest that this restored journal was reconciled with the canonical
    /// host. Only meaningful after [`Self::open_restored`].
    pub fn mark_reconciled(&mut self) {
        self.unreconciled = false;
    }
    /// Whether signing is currently refused pending reconciliation.
    pub fn needs_reconciliation(&self) -> bool {
        self.unreconciled
    }
    /// The next IOU sequence number this journal would sign.
    pub fn next_sequence(&self) -> Result<u64, CreditSignatureError> {
        let _lock = self.lock()?;
        Ok(self.read()?.0.next_sequence)
    }
    /// Re-seal the journal under `new_key` (key rotation or custody change).
    ///
    /// Order: read and verify under the old key; seal under the new key and
    /// stage the result beside the live file; read the staged file back with
    /// the new key and require it to decode to the same IOUs; only then replace
    /// the live file atomically and switch keys. A crash before the replace
    /// leaves the live file untouched and openable with the **old** key (a
    /// stale staged file is ignored and overwritten next time); a crash after
    /// it leaves a journal openable with the **new** key. There is no instant at
    /// which neither key opens the journal, and a failure never creates an
    /// empty journal.
    pub fn rekey(&mut self, new_key: JournalKey) -> Result<(), CreditSignatureError> {
        self.rekey_with(new_key, mini_durable::atomic_replace)
    }

    /// [`Self::rekey`] with the final live-file replace injectable, so the
    /// ambiguous "rename committed but a later step failed" outcome can be tested.
    ///
    /// `mini_durable::atomic_replace` documents that an error *after* the rename
    /// may mean the replacement committed. So a failed replace is never trusted
    /// to mean "unchanged": the live file is reloaded and whichever key opens it
    /// becomes the active key. If the new key opens it, this journal switches to
    /// the new key (and the call still returns an error unless durability is
    /// then confirmed); if only the old key opens it, nothing changed. Either
    /// way the object stays usable, and **a caller that gets an error must keep
    /// both keys until a later `open` succeeds with one of them.**
    #[doc(hidden)]
    pub fn rekey_with(
        &mut self,
        new_key: JournalKey,
        replace: impl Fn(&Path, &[u8]) -> std::io::Result<()>,
    ) -> Result<(), CreditSignatureError> {
        let fail = || CreditSignatureError::JournalFailure;
        let _lock = self.lock()?;
        let (_, coupons) = self.read()?;
        let bytes = Self::seal(&new_key.0, &self.aad(), &coupons)?;
        let staged = self.directory.join("credit.enc.next");
        mini_durable::atomic_replace(&staged, &bytes).map_err(|_| fail())?;
        // Verify the staged copy with the NEW key before retiring the old one.
        let (_, check) = self.read_with(&staged, &new_key.0)?;
        if check != coupons {
            return Err(fail());
        }
        let live = self.path();
        if replace(&live, &bytes).is_err() {
            // Ambiguous: reload and adopt whichever key actually opens the file.
            if let Ok((_, now)) = self.read_with(&live, &new_key.0) {
                if now == coupons {
                    self.key = new_key.0;
                    // Committed, but its durability was not confirmed: say so.
                    let _ = fs::remove_file(&staged);
                    return Err(fail());
                }
            }
            return Err(fail());
        }
        let _ = fs::remove_file(&staged);
        self.key = new_key.0;
        Ok(())
    }
    pub fn outbox(&self) -> Result<Vec<SignedCreditIou>, CreditSignatureError> {
        let _lock = self.lock()?;
        Ok(self.read()?.1)
    }
    fn path(&self) -> PathBuf {
        self.directory.join("credit.enc")
    }
    fn lock(&self) -> Result<fs::File, CreditSignatureError> {
        mini_durable::lock_exclusive(&self.directory.join("credit.lock"))
            .map_err(|_| CreditSignatureError::JournalFailure)
    }
    fn aad(&self) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(self.permit.id());
        bytes
    }
    fn read(&self) -> Result<(CreditUse, Vec<SignedCreditIou>), CreditSignatureError> {
        self.read_with(&self.path(), &self.key)
    }
    fn read_with(
        &self,
        path: &Path,
        key: &AeadKey,
    ) -> Result<(CreditUse, Vec<SignedCreditIou>), CreditSignatureError> {
        let fail = || CreditSignatureError::JournalFailure;
        let mut bytes = Vec::new();
        fs::File::open(path)
            .map_err(|_| fail())?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| fail())?;
        if bytes.len() < 28 || bytes.len() as u64 > MAX_BYTES {
            return Err(fail());
        }
        let nonce = AeadNonce::from_bytes(&bytes[..12]).map_err(|_| fail())?;
        let plain = key
            .decrypt(&nonce, &bytes[12..], &self.aad())
            .map_err(|_| fail())?;
        let mut at = 0;
        let mut coupons = Vec::new();
        let mut usage = CreditUse::default();
        while at < plain.len() {
            if plain.len() - at < 4 || coupons.len() >= MAX_COUPONS {
                return Err(fail());
            }
            let len =
                u32::from_be_bytes(plain[at..at + 4].try_into().map_err(|_| fail())?) as usize;
            at += 4;
            if len > plain.len() - at {
                return Err(fail());
            }
            let coupon = SignedCreditIou::decode(&plain[at..at + len]).map_err(|_| fail())?;
            verify_credit_iou(&coupon, &self.permit, self.permit.terms().issued_height)
                .map_err(|_| fail())?;
            if coupon.terms.sequence != usage.next_sequence {
                return Err(fail());
            }
            usage.signed_micro = usage
                .signed_micro
                .checked_add(coupon.terms.amount_micro)
                .ok_or_else(fail)?;
            if usage.signed_micro > self.permit.terms().limit_micro {
                return Err(fail());
            }
            usage.next_sequence += 1;
            coupons.push(coupon);
            at += len;
        }
        Ok((usage, coupons))
    }
    fn seal(
        key: &AeadKey,
        aad: &[u8],
        coupons: &[SignedCreditIou],
    ) -> Result<Vec<u8>, CreditSignatureError> {
        let mut plain = Vec::new();
        for coupon in coupons {
            let bytes = coupon.encode()?;
            plain.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            plain.extend_from_slice(&bytes);
        }
        let nonce = AeadNonce::generate().map_err(|_| CreditSignatureError::JournalFailure)?;
        let mut bytes = nonce.to_bytes().to_vec();
        bytes.extend(
            key.encrypt(&nonce, &plain, aad)
                .map_err(|_| CreditSignatureError::JournalFailure)?,
        );
        Ok(bytes)
    }
    fn write(&self, coupons: &[SignedCreditIou]) -> Result<(), CreditSignatureError> {
        let bytes = Self::seal(&self.key, &self.aad(), coupons)?;
        mini_durable::atomic_replace(&self.path(), &bytes)
            .map_err(|_| CreditSignatureError::JournalFailure)
    }
}
impl CreditUseJournal for FileCreditJournal {
    fn load(&self, permit_id: &[u8; 32]) -> Result<CreditUse, CreditSignatureError> {
        if permit_id != self.permit.id() {
            return Err(CreditSignatureError::WrongPermit);
        }
        let _lock = self.lock()?;
        Ok(self.read()?.0)
    }
    fn compare_and_record(
        &mut self,
        expected: CreditUse,
        next: CreditUse,
        coupon: &SignedCreditIou,
    ) -> Result<bool, CreditSignatureError> {
        if self.unreconciled {
            return Err(CreditSignatureError::JournalFailure);
        }
        let _lock = self.lock()?;
        let (usage, mut coupons) = self.read()?;
        if usage != expected {
            return Ok(false);
        }
        if coupons.len() >= MAX_COUPONS {
            return Err(CreditSignatureError::JournalFailure);
        }
        verify_credit_iou(coupon, &self.permit, self.permit.terms().issued_height)?;
        if coupon.terms.sequence != usage.next_sequence
            || usage.next_sequence.checked_add(1) != Some(next.next_sequence)
            || usage.signed_micro.checked_add(coupon.terms.amount_micro) != Some(next.signed_micro)
            || next.signed_micro > self.permit.terms().limit_micro
        {
            return Err(CreditSignatureError::JournalFailure);
        }
        coupons.push(coupon.clone());
        self.write(&coupons)?;
        Ok(true)
    }
}
