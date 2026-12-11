//! Sealed objects for contact grants and private messages (D-0780).
//!
//! A sealed object is a **hybrid sealed box to a one-time prekey**: the sender
//! draws a fresh ephemeral X25519 key and an ML-KEM-768 encapsulation to one
//! of the recipient's signed one-time prekeys, concatenates the two shared
//! secrets, derives one ChaCha20-Poly1305 key with HKDF-SHA256 over the whole
//! transcript (the combiner shape of the D-0775 handshake) and seals a typed,
//! **signed** inner record. Only `mini-crypto` primitives are used; there is
//! no generic `seal(bytes)`: the public entry points take a
//! [`ContactGrantRequest`] or a [`PrivateMessageRequest`], and opening is typed
//! the same way.
//!
//! ## Secrecy account (read this before relying on it)
//!
//! - **Ephemeral secrets per object.** The sender generates, per sealed
//!   object, one X25519 secret and one ML-KEM-768 encapsulation randomness.
//!   Both are dropped (zeroized) when sealing returns; nothing about them is
//!   stored.
//! - **Recipient prekey secrets.** The recipient generates a batch of
//!   one-time prekeys (X25519 seed plus ML-KEM-768 seeds) when it issues a
//!   card. A prekey secret is used for exactly one object and is **erased**
//!   (overwritten with zeros, flushed, unlinked) by the caller after that
//!   object has been delivered. There is no long-lived decryption key, so a
//!   later theft of the device, of the identity seeds, or of any identity key
//!   cannot decrypt recorded objects whose prekey has been erased. (A
//!   static-key sealed box would not have this property: its key could
//!   reconstruct every recorded object.)
//! - **What binds the object to the intended contact.** Each prekey is signed
//!   into the recipient's card by the recipient's identity root, and the
//!   sender verifies that card against a KEL it already trusts. The sender's
//!   inner signature covers the recipient prekey's fingerprint, the sender's
//!   DID and the whole body; the AEAD key and associated data bind the
//!   ephemeral key, the KEM ciphertext and the prekey fingerprint. An object
//!   re-addressed to another prekey, another kind or another recipient fails.
//! - **What still leaks.** Until the recipient opens and erases it, an object
//!   is protected only by its prekey, so compromise of the device **before
//!   delivery** exposes the unread objects for the remaining prekeys. Erasure
//!   by overwrite-and-unlink is best effort: flash storage, filesystem
//!   journals and backups may retain the bytes, and this crate cannot promise
//!   otherwise. A store-and-forward relay can hold the sealed object, see its
//!   size, timing and prekey id and learn the recipient's mailbox; it cannot
//!   read it, and a later compromise of the relay or of either party's keys
//!   does not reveal it once the prekey is erased. It can withhold, delay or
//!   replay it (replay is refused by the receiving ledger). The sender's own
//!   signature is a classical Ed25519 signature: a future quantum adversary
//!   could forge authorship of old objects but not decrypt them
//!   (confidentiality needs breaking both X25519 and ML-KEM-768).
//! - **The CH2 bearer handshake protects a link only.** It is not end-to-end
//!   protection and is not cited as such here.
//!
//! Sender anonymity towards the recipient is not provided. No transport:
//! objects travel as files. Unaudited.

use did_mini::{Controller, Did, EventKind, IndexedSig, Kel, Seal};
use mini_crypto::{
    AeadKey, AeadNonce, AeadSuite, AgreementPublicKey, AgreementSecretKey, KdfSuite,
    KeyAgreementSuite, MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey, Signature,
    SignatureSuite, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN,
};
use mini_forge::IdentityOracle;
use zeroize::Zeroizing;

use crate::CliError;

const SEAL_MAGIC: &[u8; 6] = b"MSOBJ1";
const CARD_MAGIC: &[u8; 6] = b"MCARD1";
const SEAL_SALT: &[u8] = b"MINI/sealed-object v1";
const CARD_DOMAIN: &[u8] = b"mini-cli/contact-card/v1";
const INNER_DOMAIN: &[u8] = b"mini-cli/sealed-inner/v1";
/// The inner record of a credit object is a new format: its own domain, so a
/// text message's signature can never be replayed as a credit object (and the
/// outer kind byte is signed, keyed and authenticated as well).
const INNER_DOMAIN_CREDIT: &[u8] = b"mini-cli/sealed-inner/v2-credit";
/// Largest opaque credit payload one object carries.
pub const MAX_CREDIT_PAYLOAD_BYTES: usize = 16 * 1024;
/// Longest credit label, in ASCII bytes.
pub const MAX_CREDIT_LABEL_BYTES: usize = 32;
/// Largest text of one private message, in bytes.
pub const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_DID_BYTES: usize = 512;
const MAX_SIGS: usize = did_mini::MAX_SIGNATURES;
/// Largest sealed object accepted from a file.
pub const MAX_SEALED_BYTES: usize = 64 * 1024;

fn err(msg: &str) -> CliError {
    CliError::Identity(msg.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    ContactGrant = 1,
    PrivateMessage = 2,
    /// An opaque credit payload (a delivery envelope, never decoded here).
    CreditObject = 3,
}

/// What a sealed object file is, read from its unauthenticated header (the
/// kind byte is authenticated when the object is opened).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ObjectKind {
    ContactGrant,
    PrivateMessage,
    CreditObject,
}

/// The kind named in a sealed object's header.
pub fn sealed_kind(bytes: &[u8]) -> Result<ObjectKind, CliError> {
    let mut r = Reader::new(bytes);
    if r.take(SEAL_MAGIC.len())? != SEAL_MAGIC {
        return Err(err("not a sealed object"));
    }
    match r.u8()? {
        1 => Ok(ObjectKind::ContactGrant),
        2 => Ok(ObjectKind::PrivateMessage),
        3 => Ok(ObjectKind::CreditObject),
        _ => Err(err("unknown sealed object kind")),
    }
}

// ---- prekeys and cards ------------------------------------------------------

/// The public half of a one-time prekey: what a sender needs to seal to it.
#[derive(Clone, Debug)]
pub struct PrekeyPublic {
    id: [u8; 16],
    x25519: [u8; 32],
    ml_kem: MlKem768EncapsKey,
}

impl PrekeyPublic {
    /// The random identifier the recipient uses to find the secret.
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    fn fingerprint(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"mini-cli/prekey-fingerprint/v1");
        h.update(&self.id);
        h.update(&self.x25519);
        h.update(self.ml_kem.as_bytes());
        *h.finalize().as_bytes()
    }
}

/// The secret half of one prekey, 96 owner-only bytes: the X25519 seed and the
/// two ML-KEM-768 key-generation seeds (FIPS 203's compact private form).
pub struct PrekeySecret {
    x25519: AgreementSecretKey,
    dk: MlKem768DecapsKey,
    public: PrekeyPublic,
}

pub const PREKEY_SECRET_LEN: usize = 96;

impl core::fmt::Debug for PrekeySecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrekeySecret(<private>)")
    }
}

impl PrekeySecret {
    /// Build from the stored bytes and the prekey id.
    pub fn from_bytes(id: [u8; 16], bytes: &[u8; PREKEY_SECRET_LEN]) -> Self {
        let mut x = [0u8; 32];
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        x.copy_from_slice(&bytes[..32]);
        d.copy_from_slice(&bytes[32..64]);
        z.copy_from_slice(&bytes[64..]);
        let secret = AgreementSecretKey::from_seed(&x);
        let (ek, dk) = MlKem768DecapsKey::from_seed(d, z);
        let public = PrekeyPublic {
            id,
            x25519: secret.public_key().to_bytes(),
            ml_kem: ek,
        };
        PrekeySecret {
            x25519: secret,
            dk,
            public,
        }
    }

    /// A fresh random prekey: its id and its 96 storable secret bytes.
    pub fn generate_bytes() -> Result<([u8; 16], Zeroizing<[u8; PREKEY_SECRET_LEN]>), CliError> {
        let mut out = Zeroizing::new([0u8; PREKEY_SECRET_LEN]);
        for i in 0..3 {
            let r = mini_crypto::random_32().map_err(|e| err(&e.to_string()))?;
            out[i * 32..(i + 1) * 32].copy_from_slice(&r);
        }
        let idr = mini_crypto::random_32().map_err(|e| err(&e.to_string()))?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&idr[..16]);
        Ok((id, out))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn public(&self) -> &PrekeyPublic {
        &self.public
    }
}

fn put_str(w: &mut Vec<u8>, s: &str) {
    w.extend_from_slice(&(s.len() as u32).to_be_bytes());
    w.extend_from_slice(s.as_bytes());
}

fn put_sigs(w: &mut Vec<u8>, sigs: &[IndexedSig]) {
    w.extend_from_slice(&(sigs.len() as u32).to_be_bytes());
    for s in sigs {
        w.extend_from_slice(&s.index.to_be_bytes());
        w.push(s.signature.suite().tag());
        w.extend_from_slice(&s.signature.to_bytes());
    }
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CliError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| err("malformed object"))?;
        let s = self
            .b
            .get(self.pos..end)
            .ok_or_else(|| err("malformed object"))?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, CliError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CliError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, CliError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn did(&mut self) -> Result<Did, CliError> {
        let n = self.u32()? as usize;
        if n > MAX_DID_BYTES {
            return Err(err("malformed object"));
        }
        let s = core::str::from_utf8(self.take(n)?).map_err(|_| err("malformed object"))?;
        Did::parse(s).map_err(|_| err("malformed object"))
    }
    fn sigs(&mut self) -> Result<Vec<IndexedSig>, CliError> {
        let n = self.u32()? as usize;
        if n > MAX_SIGS {
            return Err(err("malformed object"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let index = self.u32()?;
            let suite =
                SignatureSuite::from_tag(self.u8()?).map_err(|_| err("malformed object"))?;
            let bytes = self.take(suite.signature_len())?;
            let signature =
                Signature::from_suite_bytes(suite, bytes).map_err(|_| err("malformed object"))?;
            out.push(IndexedSig { index, signature });
        }
        Ok(out)
    }
    fn rest(&self) -> &'a [u8] {
        &self.b[self.pos..]
    }
    fn finished(&self) -> bool {
        self.pos == self.b.len()
    }
}

/// A contact card: an identity root's one-time prekeys, signed by that root.
#[derive(Clone, Debug)]
pub struct VerifiedCard {
    pub owner: Did,
    /// The KEL sequence of the owner's key state that signed this card: the
    /// anchor a grant issued to it records (see [`check_issue_anchor`]).
    pub signing_sn: u64,
    pub prekeys: Vec<PrekeyPublic>,
    #[cfg_attr(not(test), allow(dead_code))]
    bytes: Vec<u8>,
}

impl VerifiedCard {
    /// The exact card bytes (embeddable, re-verifiable).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Most prekeys one card may carry.
pub const MAX_CARD_PREKEYS: usize = 16;

fn card_transcript(
    owner: &Did,
    prekeys: &[PrekeyPublic],
    signing_sn: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(CARD_DOMAIN);
    put_str(&mut t, owner.as_str());
    t.extend_from_slice(&signing_sn.to_be_bytes());
    t.extend_from_slice(&expires_at_ms.to_be_bytes());
    t.extend_from_slice(&(prekeys.len() as u32).to_be_bytes());
    for p in prekeys {
        t.extend_from_slice(&p.fingerprint());
    }
    t
}

/// Sign this identity's prekeys as a card that is valid until `expires_at_ms`.
/// The card binds the KEL sequence number of the key state that signed it, so
/// it can still be checked after the identity rotates (see [`CardPolicy`]).
pub fn make_card(
    human: &Controller,
    prekeys: &[&PrekeySecret],
    expires_at_ms: u64,
) -> Result<Vec<u8>, CliError> {
    if prekeys.is_empty() || prekeys.len() > MAX_CARD_PREKEYS {
        return Err(err("a card carries 1 to 16 prekeys"));
    }
    let owner = human.did();
    let publics: Vec<PrekeyPublic> = prekeys.iter().map(|p| p.public.clone()).collect();
    let signing_sn = human.kel().events().len().saturating_sub(1) as u64;
    let sigs = human.sign_message(&card_transcript(
        &owner,
        &publics,
        signing_sn,
        expires_at_ms,
    ));
    let mut w = Vec::new();
    w.extend_from_slice(CARD_MAGIC);
    put_str(&mut w, owner.as_str());
    w.extend_from_slice(&signing_sn.to_be_bytes());
    w.extend_from_slice(&expires_at_ms.to_be_bytes());
    w.push(publics.len() as u8);
    for p in &publics {
        w.extend_from_slice(&p.id);
        w.extend_from_slice(&p.x25519);
        w.extend_from_slice(p.ml_kem.as_bytes());
    }
    put_sigs(&mut w, &sigs);
    Ok(w)
}

/// Which key states of the owner's trusted KEL may have signed a card.
///
/// - [`CardPolicy::CurrentKey`] is for a card **presented to us** (to seal a
///   new grant to, or the issuer card inside a grant we are accepting): it must
///   have been signed by the owner's *current* keys, so a card signed with a
///   key the owner has since rotated away from is refused as a new offer.
/// - [`CardPolicy::StoredHistorical`] is for a card **we already accepted and
///   stored** (a held grant's issuer card, re-checked when we send). It may
///   have been signed by any earlier key state that exists in the trusted,
///   internally verified KEL (`Kel::verify_message_at`).
///
/// Why the second is safe: the card was authenticated under the first policy
/// while its key was current, and it is held in our own owner-only record; the
/// historical check only confirms the stored bytes are unchanged and were
/// signed by a key state the identity really had, inside the card's own signed
/// validity window (`expires_at_ms`). A key that was later compromised cannot
/// inject a *new* card this way, because new cards are verified under
/// `CurrentKey`; it could only be replayed if an attacker could already write
/// to our home. Limit: this trusts the pinned KEL's view of history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardPolicy {
    CurrentKey,
    StoredHistorical,
}

/// Parse a card and verify its signature against a KEL the caller already
/// trusts (`oracle`) under `policy`, at local time `now_ms`. A card from an
/// identity the caller has not trusted, a card past its signed expiry or a
/// card whose signing key state is not allowed by the policy is refused.
pub fn verify_card(
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    policy: CardPolicy,
    now_ms: u64,
) -> Result<VerifiedCard, CliError> {
    if bytes.len() > MAX_SEALED_BYTES {
        return Err(err("card too large"));
    }
    let mut r = Reader::new(bytes);
    if r.take(CARD_MAGIC.len())? != CARD_MAGIC {
        return Err(err("not a contact card"));
    }
    let owner = r.did()?;
    let signing_sn = r.u64()?;
    let expires_at_ms = r.u64()?;
    let n = r.u8()? as usize;
    if n == 0 || n > MAX_CARD_PREKEYS {
        return Err(err("malformed object"));
    }
    let mut prekeys = Vec::with_capacity(n);
    for _ in 0..n {
        let mut id = [0u8; 16];
        id.copy_from_slice(r.take(16)?);
        let mut x = [0u8; 32];
        x.copy_from_slice(r.take(32)?);
        let ek = MlKem768EncapsKey::from_bytes(r.take(ML_KEM_768_EK_LEN)?)
            .map_err(|_| err("card has an invalid ML-KEM key"))?;
        prekeys.push(PrekeyPublic {
            id,
            x25519: x,
            ml_kem: ek,
        });
    }
    let sigs = r.sigs()?;
    if !r.finished() {
        return Err(err("malformed object"));
    }
    let kel = oracle.kel(&owner).ok_or_else(|| {
        err("the card's owner is not a trusted identity (`mini kel trust` it first)")
    })?;
    if expires_at_ms < now_ms {
        return Err(err("this contact card has expired"));
    }
    let transcript = card_transcript(&owner, &prekeys, signing_sn, expires_at_ms);
    let bad = || err("the contact card's signature does not verify");
    match policy {
        CardPolicy::CurrentKey => {
            // The signing key state must still be the owner's current keys.
            let then = kel.key_state_at(signing_sn).map_err(|_| bad())?;
            let now = kel.verify().map_err(|_| bad())?;
            if then.keys != now.keys || then.threshold != now.threshold {
                return Err(err(
                    "this contact card was signed with a key its owner has since rotated: ask for a fresh card",
                ));
            }
            kel.verify_message(&transcript, &sigs).map_err(|_| bad())?;
        }
        CardPolicy::StoredHistorical => {
            kel.verify_message_at(signing_sn, &transcript, &sigs)
                .map_err(|_| bad())?;
        }
    }
    Ok(VerifiedCard {
        owner,
        signing_sn,
        prekeys,
        bytes: bytes.to_vec(),
    })
}

// ---- typed requests --------------------------------------------------------------

/// "I consent to be contacted by `holder`, up to `budget_messages`, until
/// `expires_at_ms`." `issuer_card` is the issuer's own card, so the holder can
/// seal messages back.
#[derive(Debug, Clone)]
pub struct ContactGrantRequest {
    pub grant_id: [u8; 16],
    pub budget_messages: u32,
    pub expires_at_ms: u64,
    pub issuer_card: Vec<u8>,
}

/// One private message sent under a grant.
#[derive(Debug, Clone)]
pub struct PrivateMessageRequest {
    pub grant_id: [u8; 16],
    pub message_id: [u8; 16],
    pub sent_at_ms: u64,
    pub text: String,
}

/// One opaque credit object sent under a grant. `payload` is never decoded by
/// this crate (it is a `mini-settlement` delivery envelope to whoever opens it);
/// the object only guarantees it arrives encrypted, signed and exactly once.
#[derive(Clone)]
pub struct CreditObjectRequest {
    pub grant_id: [u8; 16],
    pub message_id: [u8; 16],
    pub sent_at_ms: u64,
    pub label: String,
    pub payload: Vec<u8>,
}

impl core::fmt::Debug for CreditObjectRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CreditObjectRequest(<private>)")
    }
}

/// A credit object as opened by its recipient.
#[derive(Clone)]
pub struct OpenedCreditObject {
    pub sender: Did,
    /// The sender's KEL key-state sequence the object is signed under.
    pub signing_sn: u64,
    pub grant_id: [u8; 16],
    pub message_id: [u8; 16],
    pub sent_at_ms: u64,
    pub label: String,
    pub payload: Vec<u8>,
}

impl core::fmt::Debug for OpenedCreditObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OpenedCreditObject(<private>)")
    }
}

/// A label is short printable ASCII (letters, digits, `.`, `_`, `-`).
pub fn validate_credit_label(label: &str) -> Result<(), CliError> {
    if label.is_empty()
        || label.len() > MAX_CREDIT_LABEL_BYTES
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::Usage(format!(
            "--label is 1..={MAX_CREDIT_LABEL_BYTES} ASCII characters from letters, digits, '.', '_', '-'"
        )));
    }
    Ok(())
}

fn credit_body(req: &CreditObjectRequest) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&req.grant_id);
    b.extend_from_slice(&req.message_id);
    b.extend_from_slice(&req.sent_at_ms.to_be_bytes());
    b.push(req.label.len() as u8);
    b.extend_from_slice(req.label.as_bytes());
    b.extend_from_slice(&(req.payload.len() as u32).to_be_bytes());
    b.extend_from_slice(&req.payload);
    b
}

/// A grant as opened by its holder.
#[derive(Debug, Clone)]
pub struct OpenedContactGrant {
    pub issuer: Did,
    pub grant_id: [u8; 16],
    pub budget_messages: u32,
    pub expires_at_ms: u64,
    pub issuer_card: Vec<u8>,
}

/// A message as opened by its recipient.
#[derive(Debug, Clone)]
pub struct OpenedPrivateMessage {
    pub sender: Did,
    /// The sender's KEL key-state sequence the message is signed under.
    pub signing_sn: u64,
    pub grant_id: [u8; 16],
    pub message_id: [u8; 16],
    pub sent_at_ms: u64,
    pub text: String,
}

fn grant_body(req: &ContactGrantRequest) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&req.grant_id);
    b.extend_from_slice(&req.budget_messages.to_be_bytes());
    b.extend_from_slice(&req.expires_at_ms.to_be_bytes());
    b.extend_from_slice(&(req.issuer_card.len() as u32).to_be_bytes());
    b.extend_from_slice(&req.issuer_card);
    b
}

fn message_body(req: &PrivateMessageRequest) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&req.grant_id);
    b.extend_from_slice(&req.message_id);
    b.extend_from_slice(&req.sent_at_ms.to_be_bytes());
    b.extend_from_slice(&(req.text.len() as u32).to_be_bytes());
    b.extend_from_slice(req.text.as_bytes());
    b
}

fn inner_transcript(
    kind: Kind,
    recipient: &PrekeyPublic,
    sender: &Did,
    signing_sn: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(match kind {
        Kind::CreditObject => INNER_DOMAIN_CREDIT,
        _ => INNER_DOMAIN,
    });
    t.push(kind as u8);
    t.extend_from_slice(&recipient.fingerprint());
    put_str(&mut t, sender.as_str());
    t.extend_from_slice(&signing_sn.to_be_bytes());
    t.extend_from_slice(&(body.len() as u32).to_be_bytes());
    t.extend_from_slice(body);
    t
}

fn derive_key(
    kind: Kind,
    eph_pk: &[u8; 32],
    ct: &[u8],
    recipient: &PrekeyPublic,
    ss_x: &[u8; 32],
    ss_k: &[u8; 32],
) -> Result<AeadKey, CliError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_x);
    ikm[32..].copy_from_slice(ss_k);
    let mut info = Vec::new();
    info.extend_from_slice(b"MINI/sealed-object traffic v1");
    info.push(kind as u8);
    info.extend_from_slice(eph_pk);
    info.extend_from_slice(ct);
    info.extend_from_slice(&recipient.fingerprint());
    KdfSuite::HkdfSha256
        .derive_aead_key(
            Some(SEAL_SALT),
            ikm.as_ref(),
            &info,
            AeadSuite::ChaCha20Poly1305,
        )
        .map_err(|e| err(&e.to_string()))
}

fn aad(kind: Kind, eph_pk: &[u8; 32], ct: &[u8], recipient: &PrekeyPublic) -> Vec<u8> {
    let mut a = Vec::new();
    a.extend_from_slice(SEAL_MAGIC);
    a.push(kind as u8);
    a.extend_from_slice(eph_pk);
    a.extend_from_slice(ct);
    a.extend_from_slice(&recipient.fingerprint());
    a
}

fn seal_inner(
    kind: Kind,
    sender: &Controller,
    recipient: &PrekeyPublic,
    body: &[u8],
) -> Result<Vec<u8>, CliError> {
    let signing_sn = sender.kel().events().len().saturating_sub(1) as u64;
    seal_inner_at(kind, sender, recipient, body, signing_sn)
}

/// [`seal_inner`] with an explicit bound key-state sequence (tests forge it).
fn seal_inner_at(
    kind: Kind,
    sender: &Controller,
    recipient: &PrekeyPublic,
    body: &[u8],
    signing_sn: u64,
) -> Result<Vec<u8>, CliError> {
    let sender_did = sender.did();
    let sigs = sender.sign_message(&inner_transcript(
        kind,
        recipient,
        &sender_did,
        signing_sn,
        body,
    ));
    let mut inner = Vec::new();
    put_str(&mut inner, sender_did.as_str());
    inner.extend_from_slice(&signing_sn.to_be_bytes());
    inner.extend_from_slice(&(body.len() as u32).to_be_bytes());
    inner.extend_from_slice(body);
    put_sigs(&mut inner, &sigs);

    let eph = AgreementSecretKey::generate().map_err(|e| err(&e.to_string()))?;
    let eph_pk = eph.public_key().to_bytes();
    let recip_x =
        AgreementPublicKey::from_suite_bytes(KeyAgreementSuite::X25519, &recipient.x25519)
            .map_err(|e| err(&e.to_string()))?;
    let ss_x = eph.agree(&recip_x).map_err(|e| err(&e.to_string()))?;
    let (ct, ss_k) = recipient
        .ml_kem
        .encapsulate()
        .map_err(|e| err(&e.to_string()))?;
    let key = derive_key(
        kind,
        &eph_pk,
        ct.as_bytes(),
        recipient,
        ss_x.as_bytes(),
        ss_k.as_bytes(),
    )?;
    let nonce = AeadNonce::generate().map_err(|e| err(&e.to_string()))?;
    let sealed = key
        .encrypt(
            &nonce,
            &inner,
            &aad(kind, &eph_pk, ct.as_bytes(), recipient),
        )
        .map_err(|e| err(&e.to_string()))?;
    let mut out = Vec::new();
    out.extend_from_slice(SEAL_MAGIC);
    out.push(kind as u8);
    out.extend_from_slice(&recipient.id);
    out.extend_from_slice(&eph_pk);
    out.extend_from_slice(ct.as_bytes());
    out.extend_from_slice(&nonce.to_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Whether key state `sn` was superseded by a rotation in `kel`.
pub fn is_superseded(kel: &Kel, sn: u64) -> bool {
    kel.events()
        .iter()
        .any(|e| e.sn > sn && matches!(e.kind, EventKind::Rotation(_)))
}

/// Whether key state `sn` was superseded AND the KEL records a device
/// revocation (`Seal::Revoke`) after that first superseding rotation.
///
/// The KEL has no distinct "recovery" or "compromise" event: a recovery is an
/// ordinary rotation followed by revocation seals for the lost devices. This is
/// therefore a conservative heuristic, not proof: it refuses queued objects
/// under such a state even after a legitimate later `replace-device`
/// (fail-closed), and it cannot see a thief's rotation that revokes nothing.
pub fn superseded_with_revocation(kel: &Kel, sn: u64) -> bool {
    let events = kel.events();
    let Some(first) = events
        .iter()
        .position(|e| e.sn > sn && matches!(e.kind, EventKind::Rotation(_)))
    else {
        return false;
    };
    events[first + 1..].iter().any(|e| match &e.kind {
        EventKind::Seal { seals } => seals.iter().any(|s| matches!(s, Seal::Revoke { .. })),
        _ => false,
    })
}

/// The acceptance window for an object signed under a SUPERSEDED key state.
///
/// A grant is issued to the holder's card, which records the key state
/// (`anchor`) the holder had then; a legitimate holder signs at or after it.
/// So an object under a state older than that anchor was signed with a key the
/// holder had already rotated away from when the grant was issued, and a
/// superseded state with no recorded anchor (a grant from before this check)
/// cannot be placed against the KEL: both are refused, never guessed.
pub fn check_issue_anchor(kel: &Kel, signing_sn: u64, anchor: Option<u64>) -> Result<(), CliError> {
    if !is_superseded(kel, signing_sn) {
        return Ok(());
    }
    match anchor {
        None => Err(err(
            "the message is signed under a key state the sender has since rotated away from, and this grant records no issue anchor to place it against: refused; ask the sender to send again under their current keys",
        )),
        Some(a) if signing_sn < a => Err(err(
            "the message is signed under a key state the sender had already rotated away from when this grant was issued: refused",
        )),
        Some(_) => Ok(()),
    }
}

/// Open a sealed object, verify the sender's signature against `oracle` and
/// return `(sender, signing_sn, body)`.
/// What the recipient has decided about a sender's key states: the one place
/// revocation enters sealed-object verification.
pub trait KeyStatePolicy {
    /// Whether messages bound to the sender's key state `sn` must be refused
    /// (the recipient knows that state was compromised).
    fn is_revoked(&self, sender: &Did, sn: u64) -> bool;
}

/// No key state is revoked.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub struct NoRevocations;

#[cfg(test)]
impl KeyStatePolicy for NoRevocations {
    fn is_revoked(&self, _sender: &Did, _sn: u64) -> bool {
        false
    }
}

fn open_inner(
    expected: Kind,
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    policy: &dyn KeyStatePolicy,
) -> Result<(Did, u64, Vec<u8>), CliError> {
    if bytes.len() > MAX_SEALED_BYTES {
        return Err(err("sealed object too large"));
    }
    let bad = || err("this is not a sealed object for this inbox, or it was altered");
    let mut r = Reader::new(bytes);
    if r.take(SEAL_MAGIC.len())? != SEAL_MAGIC {
        return Err(err("not a sealed object"));
    }
    let kind = match r.u8()? {
        1 => Kind::ContactGrant,
        2 => Kind::PrivateMessage,
        3 => Kind::CreditObject,
        _ => return Err(err("unknown sealed object kind")),
    };
    if kind != expected {
        return Err(err("this sealed object is a different kind than expected"));
    }
    let mut prekey_id = [0u8; 16];
    prekey_id.copy_from_slice(r.take(16)?);
    if prekey_id != inbox.public.id {
        return Err(err("this object was sealed to a different prekey"));
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(r.take(32)?);
    let ct_bytes = r.take(ML_KEM_768_CT_LEN)?;
    let nonce = AeadNonce::from_bytes(r.take(12)?).map_err(|_| bad())?;
    let sealed = r.rest();
    let ct = MlKem768Ciphertext::from_bytes(ct_bytes).map_err(|_| bad())?;
    let eph_pub = AgreementPublicKey::from_suite_bytes(KeyAgreementSuite::X25519, &eph_pk)
        .map_err(|_| bad())?;
    let ss_x = inbox.x25519.agree(&eph_pub).map_err(|_| bad())?;
    let ss_k = inbox.dk.decapsulate(&ct).map_err(|_| bad())?;
    let key = derive_key(
        kind,
        &eph_pk,
        ct_bytes,
        &inbox.public,
        ss_x.as_bytes(),
        ss_k.as_bytes(),
    )?;
    let inner = Zeroizing::new(
        key.decrypt(&nonce, sealed, &aad(kind, &eph_pk, ct_bytes, &inbox.public))
            .map_err(|_| bad())?,
    );
    let mut ir = Reader::new(&inner);
    let sender = ir.did()?;
    let signing_sn = ir.u64()?;
    let body_len = ir.u32()? as usize;
    let body = ir.take(body_len)?.to_vec();
    let sigs = ir.sigs()?;
    if !ir.finished() {
        return Err(err("malformed object"));
    }
    let kel = oracle.kel(&sender).ok_or_else(|| {
        err("the sender is not a trusted identity (`mini kel trust` their KEL first)")
    })?;
    // Verification policy. The sender binds the KEL sequence of the key state
    // it signed under; we verify against exactly that state in the KEL we
    // already trust (`verify_message_at`), so a message queued before the
    // sender rotated still verifies once we have refreshed their KEL, and an
    // unknown sequence (beyond our trusted KEL: refresh it) or one whose keys
    // did not sign is refused. A state the recipient has marked compromised is
    // refused whatever its signature says.
    if policy.is_revoked(&sender, signing_sn) {
        return Err(err(
            "the sender's key state this message was signed under is marked compromised here",
        ));
    }
    kel.key_state_at(signing_sn).map_err(|_| {
        err("the message names a sender key state that is not in the trusted KEL (refresh it with `mini kel trust`)")
    })?;
    kel.verify_message_at(
        signing_sn,
        &inner_transcript(kind, &inbox.public, &sender, signing_sn, &body),
        &sigs,
    )
    .map_err(|_| err("the sender's signature does not verify"))?;
    // A key state the KEL itself shows was superseded in the course of a
    // revocation (the owner revoked a device after rotating away from it, as a
    // recovery does) is refused without any manual `contact distrust`.
    if superseded_with_revocation(kel, signing_sn) {
        return Err(err(
            "the sender's key state this message was signed under was superseded and the KEL records a device revocation after that rotation (a recovery): refused; ask the sender to send again under their current keys",
        ));
    }
    Ok((sender, signing_sn, body))
}

/// The id of the prekey an object was sealed to, so the caller can fetch the
/// matching secret (and erase it after delivery).
pub fn sealed_prekey_id(bytes: &[u8]) -> Result<[u8; 16], CliError> {
    let mut r = Reader::new(bytes);
    if r.take(SEAL_MAGIC.len())? != SEAL_MAGIC {
        return Err(err("not a sealed object"));
    }
    let _kind = r.u8()?;
    let mut id = [0u8; 16];
    id.copy_from_slice(r.take(16)?);
    Ok(id)
}

/// Seal a contact grant for `recipient`, signed by the issuer's identity root.
pub fn seal_contact_grant(
    request: &ContactGrantRequest,
    issuer: &Controller,
    recipient: &VerifiedCard,
    prekey_index: usize,
) -> Result<Vec<u8>, CliError> {
    let prekey = recipient
        .prekeys
        .get(prekey_index)
        .ok_or_else(|| err("the card has no such prekey"))?;
    seal_inner(Kind::ContactGrant, issuer, prekey, &grant_body(request))
}

/// Open a contact grant addressed to this inbox.
#[cfg(test)]
pub fn open_contact_grant(
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    now_ms: u64,
) -> Result<OpenedContactGrant, CliError> {
    open_contact_grant_with(inbox, bytes, oracle, now_ms, &NoRevocations)
}

/// [`open_contact_grant`] under an explicit [`KeyStatePolicy`].
pub fn open_contact_grant_with(
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    now_ms: u64,
    policy: &dyn KeyStatePolicy,
) -> Result<OpenedContactGrant, CliError> {
    let (issuer, _signing_sn, body) = open_inner(Kind::ContactGrant, inbox, bytes, oracle, policy)?;
    let mut r = Reader::new(&body);
    let mut grant_id = [0u8; 16];
    grant_id.copy_from_slice(r.take(16)?);
    let budget_messages = r.u32()?;
    let expires_at_ms = r.u64()?;
    let card_len = r.u32()? as usize;
    let issuer_card = r.take(card_len)?.to_vec();
    if !r.finished() {
        return Err(err("malformed object"));
    }
    // The embedded card must be the issuer's own.
    let card = verify_card(&issuer_card, oracle, CardPolicy::CurrentKey, now_ms)?;
    if card.owner.as_str() != issuer.as_str() {
        return Err(err("the grant embeds someone else's card"));
    }
    Ok(OpenedContactGrant {
        issuer,
        grant_id,
        budget_messages,
        expires_at_ms,
        issuer_card,
    })
}

/// Seal a private message for `recipient`, signed by the sender's identity root.
pub fn seal_private_message(
    request: &PrivateMessageRequest,
    sender: &Controller,
    recipient: &VerifiedCard,
    prekey_index: usize,
) -> Result<Vec<u8>, CliError> {
    let prekey = recipient
        .prekeys
        .get(prekey_index)
        .ok_or_else(|| err("the card has no such prekey"))?;
    if request.text.len() > MAX_MESSAGE_BYTES {
        return Err(CliError::Usage(format!(
            "a message is at most {MAX_MESSAGE_BYTES} bytes"
        )));
    }
    seal_inner(Kind::PrivateMessage, sender, prekey, &message_body(request))
}

/// Seal an opaque credit object for `recipient`, signed by the sender's root.
pub fn seal_credit_object(
    request: &CreditObjectRequest,
    sender: &Controller,
    recipient: &VerifiedCard,
    prekey_index: usize,
) -> Result<Vec<u8>, CliError> {
    let prekey = recipient
        .prekeys
        .get(prekey_index)
        .ok_or_else(|| err("the card has no such prekey"))?;
    validate_credit_label(&request.label)?;
    if request.payload.is_empty() || request.payload.len() > MAX_CREDIT_PAYLOAD_BYTES {
        return Err(CliError::Usage(format!(
            "a credit payload is 1..={MAX_CREDIT_PAYLOAD_BYTES} bytes"
        )));
    }
    seal_inner(Kind::CreditObject, sender, prekey, &credit_body(request))
}

/// Open a credit object addressed to this inbox under an explicit policy.
pub fn open_credit_object_with(
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    policy: &dyn KeyStatePolicy,
) -> Result<OpenedCreditObject, CliError> {
    let (sender, signing_sn, body) = open_inner(Kind::CreditObject, inbox, bytes, oracle, policy)?;
    let mut r = Reader::new(&body);
    let mut grant_id = [0u8; 16];
    grant_id.copy_from_slice(r.take(16)?);
    let mut message_id = [0u8; 16];
    message_id.copy_from_slice(r.take(16)?);
    let sent_at_ms = r.u64()?;
    let label_len = r.u8()? as usize;
    let label = String::from_utf8(r.take(label_len)?.to_vec())
        .map_err(|_| err("credit label is not ASCII"))?;
    validate_credit_label(&label)?;
    let n = r.u32()? as usize;
    if n == 0 || n > MAX_CREDIT_PAYLOAD_BYTES {
        return Err(err("credit payload out of bounds"));
    }
    let payload = r.take(n)?.to_vec();
    if !r.finished() {
        return Err(err("malformed object"));
    }
    Ok(OpenedCreditObject {
        sender,
        signing_sn,
        grant_id,
        message_id,
        sent_at_ms,
        label,
        payload,
    })
}

/// Open a private message addressed to this inbox.
#[cfg(test)]
pub fn open_private_message(
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
) -> Result<OpenedPrivateMessage, CliError> {
    open_private_message_with(inbox, bytes, oracle, &NoRevocations)
}

/// [`open_private_message`] under an explicit [`KeyStatePolicy`].
pub fn open_private_message_with(
    inbox: &PrekeySecret,
    bytes: &[u8],
    oracle: &dyn IdentityOracle,
    policy: &dyn KeyStatePolicy,
) -> Result<OpenedPrivateMessage, CliError> {
    let (sender, signing_sn, body) =
        open_inner(Kind::PrivateMessage, inbox, bytes, oracle, policy)?;
    let mut r = Reader::new(&body);
    let mut grant_id = [0u8; 16];
    grant_id.copy_from_slice(r.take(16)?);
    let mut message_id = [0u8; 16];
    message_id.copy_from_slice(r.take(16)?);
    let sent_at_ms = r.u64()?;
    let n = r.u32()? as usize;
    if n > MAX_MESSAGE_BYTES {
        return Err(err("message too long"));
    }
    let text = String::from_utf8(r.take(n)?.to_vec()).map_err(|_| err("message is not UTF-8"))?;
    if !r.finished() {
        return Err(err("malformed object"));
    }
    Ok(OpenedPrivateMessage {
        sender,
        signing_sn,
        grant_id,
        message_id,
        sent_at_ms,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_mini::Capabilities;
    use mini_forge::KelDirectory;

    const FAR: u64 = u64::MAX / 2;

    struct Person {
        human: Controller,
        prekeys: Vec<PrekeySecret>,
    }

    fn person(tag: u8) -> Person {
        let mut human = Controller::incept_single_from_seeds(&[tag; 32], &[tag + 1; 32]).unwrap();
        let device = Controller::incept_device_single_from_seeds(
            &human.did(),
            &[tag + 2; 32],
            &[tag + 3; 32],
        )
        .unwrap();
        human
            .delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        let prekeys = (0..3u8)
            .map(|k| {
                let mut key = [0u8; PREKEY_SECRET_LEN];
                for (i, b) in key.iter_mut().enumerate() {
                    *b = tag
                        .wrapping_mul(7)
                        .wrapping_add(i as u8)
                        .wrapping_add(k * 31);
                }
                PrekeySecret::from_bytes([tag.wrapping_add(k); 16], &key)
            })
            .collect();
        Person { human, prekeys }
    }

    fn dir(people: &[&Person]) -> KelDirectory {
        let mut d = KelDirectory::new();
        for p in people {
            d.insert(p.human.kel());
        }
        d
    }

    fn card(p: &Person, oracle: &KelDirectory) -> VerifiedCard {
        let refs: Vec<&PrekeySecret> = p.prekeys.iter().collect();
        verify_card(
            &make_card(&p.human, &refs, FAR).unwrap(),
            oracle,
            CardPolicy::CurrentKey,
            0,
        )
        .unwrap()
    }

    fn msg(text: &str) -> PrivateMessageRequest {
        PrivateMessageRequest {
            grant_id: [1; 16],
            message_id: [2; 16],
            sent_at_ms: 5,
            text: text.into(),
        }
    }

    #[test]
    fn a_grant_and_a_message_round_trip_between_two_people() {
        let alice = person(10);
        let bob = person(40);
        let oracle = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &oracle);
        let bob_card = card(&bob, &oracle);
        let req = ContactGrantRequest {
            grant_id: [1; 16],
            budget_messages: 3,
            expires_at_ms: 99,
            issuer_card: alice_card.to_bytes().to_vec(),
        };
        let sealed = seal_contact_grant(&req, &alice.human, &bob_card, 0).unwrap();
        assert_eq!(
            sealed_prekey_id(&sealed).unwrap(),
            bob.prekeys[0].public().id()
        );
        let opened = open_contact_grant(&bob.prekeys[0], &sealed, &oracle, 0).unwrap();
        assert_eq!(opened.issuer.as_str(), alice.human.did().as_str());
        assert_eq!(
            (
                opened.grant_id,
                opened.budget_messages,
                opened.expires_at_ms
            ),
            ([1; 16], 3, 99)
        );

        let sealed = seal_private_message(&msg("hello alice"), &bob.human, &alice_card, 1).unwrap();
        assert!(!sealed.windows(11).any(|w| w == b"hello alice"));
        let got = open_private_message(&alice.prekeys[1], &sealed, &oracle).unwrap();
        assert_eq!(got.text, "hello alice");
        assert_eq!(got.sender.as_str(), bob.human.did().as_str());
    }

    #[test]
    fn only_the_addressed_prekey_opens_and_every_byte_flip_is_refused() {
        let alice = person(10);
        let bob = person(40);
        let carol = person(70);
        let oracle = dir(&[&alice, &bob, &carol]);
        let alice_card = card(&alice, &oracle);
        let sealed = seal_private_message(&msg("x"), &bob.human, &alice_card, 0).unwrap();
        // Another prekey of the same person, and another person's prekey.
        assert!(open_private_message(&alice.prekeys[1], &sealed, &oracle).is_err());
        assert!(open_private_message(&carol.prekeys[0], &sealed, &oracle).is_err());
        for i in (0..sealed.len())
            .step_by(37)
            .chain([0, 6, 7, 23, 24, 56, sealed.len() - 1])
        {
            let mut t = sealed.clone();
            t[i] ^= 1;
            assert!(
                open_private_message(&alice.prekeys[0], &t, &oracle).is_err(),
                "flip at {i}"
            );
        }
        for cut in [0, 6, 40, sealed.len() / 2, sealed.len() - 1] {
            assert!(open_private_message(&alice.prekeys[0], &sealed[..cut], &oracle).is_err());
        }
    }

    #[test]
    fn a_grant_cannot_be_opened_as_a_message() {
        let alice = person(10);
        let bob = person(40);
        let oracle = dir(&[&alice, &bob]);
        let ac = card(&alice, &oracle);
        let bc = card(&bob, &oracle);
        let g = ContactGrantRequest {
            grant_id: [1; 16],
            budget_messages: 1,
            expires_at_ms: 1,
            issuer_card: ac.to_bytes().to_vec(),
        };
        let sealed = seal_contact_grant(&g, &alice.human, &bc, 0).unwrap();
        assert!(open_private_message(&bob.prekeys[0], &sealed, &oracle).is_err());
    }

    #[test]
    fn an_untrusted_sender_or_card_is_refused_and_a_tampered_card_does_not_verify() {
        let alice = person(10);
        let bob = person(40);
        let mallory = person(90);
        let alice_view = dir(&[&alice, &bob]);
        let full = dir(&[&alice, &bob, &mallory]);
        let alice_card = card(&alice, &full);
        let sealed = seal_private_message(&msg("hi"), &mallory.human, &alice_card, 0).unwrap();
        let e = open_private_message(&alice.prekeys[0], &sealed, &alice_view).unwrap_err();
        assert!(e.to_string().contains("not a trusted identity"), "{e}");
        let refs: Vec<&PrekeySecret> = mallory.prekeys.iter().collect();
        assert!(verify_card(
            &make_card(&mallory.human, &refs, FAR).unwrap(),
            &alice_view,
            CardPolicy::CurrentKey,
            0
        )
        .is_err());
        let refs: Vec<&PrekeySecret> = alice.prekeys.iter().collect();
        let mut tampered = make_card(&alice.human, &refs, FAR).unwrap();
        let n = tampered.len();
        tampered[n / 2] ^= 1;
        assert!(verify_card(&tampered, &alice_view, CardPolicy::CurrentKey, 0).is_err());
    }

    #[test]
    fn after_the_prekey_secret_is_gone_nothing_decrypts_even_with_every_identity_key() {
        // Forward secrecy model: the only decryption capability is the prekey
        // secret. Rebuild the recipient with all identity keys but WITHOUT the
        // erased prekey: it cannot open the recorded object.
        let alice = person(10);
        let bob = person(40);
        let oracle = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &oracle);
        let sealed = seal_private_message(&msg("secret"), &bob.human, &alice_card, 2).unwrap();
        // "Erase": alice's prekey 2 is dropped; a later compromise gets her
        // identity controller and her remaining prekeys.
        let survivors = [&alice.prekeys[0], &alice.prekeys[1]];
        for p in survivors {
            assert!(open_private_message(p, &sealed, &oracle).is_err());
        }
        let _compromised_identity = &alice.human;
        assert_eq!(
            sealed_prekey_id(&sealed).unwrap(),
            alice.prekeys[2].public().id()
        );
    }

    #[test]
    fn a_card_survives_rotation_only_as_a_stored_card_and_expires() {
        let alice = person(10);
        let mut rotated = person(10);
        rotated
            .human
            .rotate_with_next(vec![mini_crypto::SigningKey::from_seed(&[200; 32])])
            .unwrap();
        let refs: Vec<&PrekeySecret> = alice.prekeys.iter().collect();
        let old_card = make_card(&alice.human, &refs, 1_000).unwrap();
        // The verifier now trusts the rotated KEL of the same identity.
        let after = dir(&[&rotated]);
        // As a NEW offer it is refused: its key has been rotated away.
        let e = verify_card(&old_card, &after, CardPolicy::CurrentKey, 0).unwrap_err();
        assert!(e.to_string().contains("rotated"), "{e}");
        // As a card we had already accepted and stored, it still verifies.
        let c = verify_card(&old_card, &after, CardPolicy::StoredHistorical, 0).unwrap();
        assert_eq!(c.owner.as_str(), alice.human.did().as_str());
        // Neither policy accepts it past its signed expiry.
        assert!(verify_card(&old_card, &after, CardPolicy::StoredHistorical, 1_001).is_err());
        // The signing sequence number cannot be altered without breaking the signature.
        let mut forged = old_card.clone();
        let sn_at = CARD_MAGIC.len() + 4 + alice.human.did().as_str().len() + 7;
        forged[sn_at] ^= 1;
        assert!(verify_card(&forged, &after, CardPolicy::StoredHistorical, 0).is_err());
    }

    struct Revoked(u64);
    impl KeyStatePolicy for Revoked {
        fn is_revoked(&self, _sender: &Did, sn: u64) -> bool {
            sn >= self.0
        }
    }

    #[test]
    fn a_queued_message_survives_the_senders_rotation_and_a_forged_key_state_does_not() {
        let alice = person(10);
        let bob = person(40);
        let before = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &before);
        // Bob seals while his KEL is at its original state.
        let queued = seal_private_message(&msg("queued"), &bob.human, &alice_card, 0).unwrap();
        // Bob rotates; Alice refreshes her trusted copy of his KEL.
        let mut rotated = person(40);
        rotated
            .human
            .rotate_with_next(vec![mini_crypto::SigningKey::from_seed(&[222; 32])])
            .unwrap();
        let after = dir(&[&alice, &rotated]);
        let got = open_private_message(&alice.prekeys[0], &queued, &after).unwrap();
        assert_eq!(got.text, "queued");
        // A message sealed AFTER the rotation also verifies.
        let fresh = seal_private_message(&msg("fresh"), &rotated.human, &alice_card, 1).unwrap();
        assert_eq!(
            open_private_message(&alice.prekeys[1], &fresh, &after)
                .unwrap()
                .text,
            "fresh"
        );
        // Alice who has NOT refreshed Bob's KEL cannot verify the post-rotation
        // message: the state it names is unknown to her.
        let e = open_private_message(&alice.prekeys[1], &fresh, &before).unwrap_err();
        assert!(
            e.to_string().contains("not in the trusted KEL")
                || e.to_string().contains("does not verify"),
            "{e}"
        );
        // Forged bound sequences: unknown (beyond the KEL) and a real earlier
        // state whose keys did not sign.
        let body = message_body(&msg("forged"));
        let beyond = seal_inner_at(
            Kind::PrivateMessage,
            &rotated.human,
            &alice_card.prekeys[2],
            &body,
            9999,
        )
        .unwrap();
        assert!(open_private_message(&alice.prekeys[2], &beyond, &after).is_err());
        let wrong_state = seal_inner_at(
            Kind::PrivateMessage,
            &rotated.human,
            &alice_card.prekeys[2],
            &body,
            0,
        )
        .unwrap();
        assert!(open_private_message(&alice.prekeys[2], &wrong_state, &after).is_err());
    }

    #[test]
    fn a_state_superseded_in_a_recovery_is_refused_without_any_distrust_and_a_routine_one_is_not() {
        let alice = person(10);
        let bob = person(40);
        let before = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &before);
        let queued = seal_private_message(&msg("queued"), &bob.human, &alice_card, 0).unwrap();
        let queued2 = seal_private_message(&msg("queued2"), &bob.human, &alice_card, 1).unwrap();

        // Routine: only a rotation. The queued message still opens.
        let mut routine = person(40);
        routine
            .human
            .rotate_with_next(vec![mini_crypto::SigningKey::from_seed(&[222; 32])])
            .unwrap();
        let routine_dir = dir(&[&alice, &routine]);
        assert!(open_private_message(&alice.prekeys[0], &queued, &routine_dir).is_ok());

        // Recovery-style: the rotation is followed by the revocation of the
        // old device. The KEL itself marks the old state; no `distrust` needed.
        let mut recovered = person(40);
        recovered
            .human
            .rotate_with_next(vec![mini_crypto::SigningKey::from_seed(&[222; 32])])
            .unwrap();
        let old_device = Controller::incept_device_single_from_seeds(
            &recovered.human.did(),
            &[42; 32],
            &[43; 32],
        )
        .unwrap()
        .did();
        recovered.human.revoke_device(&old_device).unwrap();
        let recovered_dir = dir(&[&alice, &recovered]);
        let e = open_private_message(&alice.prekeys[1], &queued2, &recovered_dir).unwrap_err();
        assert!(e.to_string().contains("recovery"), "{e}");
        // A message under the NEW state still opens.
        let fresh = seal_private_message(&msg("fresh"), &recovered.human, &alice_card, 2).unwrap();
        assert!(open_private_message(&alice.prekeys[2], &fresh, &recovered_dir).is_ok());
    }

    #[test]
    fn an_old_state_message_needs_a_grant_anchored_at_or_before_that_state() {
        let mut bob = person(40);
        let state = bob.human.kel().events().len() as u64 - 1;
        // Current state: no anchor needed.
        assert!(check_issue_anchor(&bob.human.kel(), state, None).is_ok());
        bob.human
            .rotate_with_next(vec![mini_crypto::SigningKey::from_seed(&[222; 32])])
            .unwrap();
        let kel = bob.human.kel();
        // Superseded state: refused with no anchor, or an anchor after it.
        assert!(check_issue_anchor(&kel, state, None).is_err());
        assert!(check_issue_anchor(&kel, state, Some(state + 1)).is_err());
        // Anchored at or before the state: accepted (routine rotation).
        assert!(check_issue_anchor(&kel, state, Some(state)).is_ok());
        assert!(check_issue_anchor(&kel, state, Some(0)).is_ok());
    }

    #[test]
    fn a_credit_object_round_trips_and_is_not_a_text_message() {
        let alice = person(10);
        let bob = person(40);
        let oracle = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &oracle);
        let req = CreditObjectRequest {
            grant_id: [1; 16],
            message_id: [2; 16],
            sent_at_ms: 7,
            label: "iou-1".into(),
            payload: vec![0xAB; 300],
        };
        let sealed = seal_credit_object(&req, &bob.human, &alice_card, 0).unwrap();
        assert_eq!(sealed_kind(&sealed).unwrap(), ObjectKind::CreditObject);
        let got =
            open_credit_object_with(&alice.prekeys[0], &sealed, &oracle, &NoRevocations).unwrap();
        assert_eq!(got.payload, req.payload);
        assert_eq!(got.label, "iou-1");
        // The same ids as a text message: a different kind, a different
        // transcript; neither object opens as the other.
        let text = seal_private_message(
            &PrivateMessageRequest {
                grant_id: [1; 16],
                message_id: [2; 16],
                sent_at_ms: 7,
                text: "x".into(),
            },
            &bob.human,
            &alice_card,
            1,
        )
        .unwrap();
        assert_eq!(sealed_kind(&text).unwrap(), ObjectKind::PrivateMessage);
        assert!(open_private_message(&alice.prekeys[0], &sealed, &oracle).is_err());
        assert!(
            open_credit_object_with(&alice.prekeys[1], &text, &oracle, &NoRevocations).is_err()
        );
        // Bounds: empty, oversize and bad labels never seal.
        let mut bad = req.clone();
        bad.payload = vec![];
        assert!(seal_credit_object(&bad, &bob.human, &alice_card, 2).is_err());
        bad.payload = vec![0; MAX_CREDIT_PAYLOAD_BYTES + 1];
        assert!(seal_credit_object(&bad, &bob.human, &alice_card, 2).is_err());
        bad.payload = vec![0; MAX_CREDIT_PAYLOAD_BYTES];
        assert!(seal_credit_object(&bad, &bob.human, &alice_card, 2).is_ok());
        bad.label = "no good".into();
        assert!(seal_credit_object(&bad, &bob.human, &alice_card, 3).is_err());
    }

    #[test]
    fn text_messages_keep_their_original_inner_format() {
        // Compatibility: kinds 1 and 2 are signed over the v1 domain with the
        // layout they always had; only the new credit kind uses the v2 domain.
        let alice = person(10);
        let fp = alice.prekeys[0].public.fingerprint();
        let t = inner_transcript(
            Kind::PrivateMessage,
            &alice.prekeys[0].public,
            &Controller::incept_single_from_seeds(&[40; 32], &[41; 32])
                .unwrap()
                .did(),
            9,
            b"body",
        );
        assert!(t.starts_with(INNER_DOMAIN));
        assert_eq!(t[INNER_DOMAIN.len()], 2);
        assert_eq!(
            &t[INNER_DOMAIN.len() + 1..INNER_DOMAIN.len() + 1 + fp.len()],
            &fp[..]
        );
        let c = inner_transcript(
            Kind::CreditObject,
            &alice.prekeys[0].public,
            &Controller::incept_single_from_seeds(&[40; 32], &[41; 32])
                .unwrap()
                .did(),
            9,
            b"body",
        );
        assert!(c.starts_with(INNER_DOMAIN_CREDIT) && c[INNER_DOMAIN_CREDIT.len()] == 3);
    }

    #[test]
    fn a_key_state_the_recipient_marked_compromised_is_refused_even_with_a_valid_signature() {
        let alice = person(10);
        let bob = person(40);
        let oracle = dir(&[&alice, &bob]);
        let alice_card = card(&alice, &oracle);
        let sealed = seal_private_message(&msg("m"), &bob.human, &alice_card, 0).unwrap();
        // Bob's only key state so far is sn 1 (inception, delegation).
        let e = open_private_message_with(&alice.prekeys[0], &sealed, &oracle, &Revoked(0))
            .unwrap_err();
        assert!(e.to_string().contains("marked compromised"), "{e}");
        assert!(
            open_private_message_with(&alice.prekeys[0], &sealed, &oracle, &Revoked(99)).is_ok()
        );
    }
}
