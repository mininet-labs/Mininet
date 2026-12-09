//! **CH2: the hybrid X25519 + ML-KEM-768 handshake** (D-0775), additive beside
//! the frozen CH1 ([`crate::channel`], D-0015: untouched).
//!
//! ```text
//! Initiator -> Responder : 2 | ka | kem | kdf | aead | x25519_pk (32) | mlkem768_ek (1184)    = 1221 B
//! Responder -> Initiator : 2 | ka | kem | kdf | aead | x25519_pk (32) | mlkem768_ct (1088)    = 1125 B
//! ```
//!
//! Still anonymous (no identities, no signatures): CH2 changes only the key
//! exchange. The initiator generates an X25519 ephemeral and an ML-KEM-768
//! keypair; the responder answers with its own X25519 ephemeral and an
//! encapsulation to the initiator's key. Both derive
//!
//! ```text
//! IKM  = ss_x25519 || ss_mlkem                                   (64 bytes)
//! salt = "MINI/CH2 v1 handshake"
//! info = "MINI/CH2 v1 traffic" || hello_initiator || hello_responder
//! OKM  = HKDF-SHA256(IKM, salt, info) -> k_i2r | k_r2i | channel_binding   (96 bytes)
//! ```
//!
//! ## The combiner, and why
//!
//! This is the **concatenation combiner** of `draft-ietf-tls-hybrid-design`
//! (the two shared secrets concatenated into one KDF input), with the **full
//! transcript** in the KDF info: every public value and the ML-KEM ciphertext
//! from both hellos, including the suite identifiers. Binding both KEM
//! ciphertexts and public keys into the KDF is the condition under which a
//! concatenation combiner is IND-CCA secure if *either* component is (the
//! Giacon-Heuer-Poettering / Bindel et al. analyses of hybrid KEM
//! combiners); X-Wing makes the same two-component choice with a fixed
//! SHA3-256 combiner. We use HKDF-SHA256 because the rest of the channel
//! already does, and add no new primitive. Security therefore needs only one
//! of X25519 or ML-KEM-768 to hold: a future quantum adversary that breaks
//! X25519 still faces ML-KEM, and a flaw found in ML-KEM still leaves X25519.
//!
//! ## Downgrade handling
//!
//! The offered suite identifiers are inside both hellos and therefore inside
//! the KDF transcript. A man in the middle that rewrites either hello (to
//! strip the KEM, change a suite id, or substitute its own key) makes the two
//! sides derive **different keys**, so the first frame fails to authenticate
//! and the channel is useless to everyone, including the attacker: the
//! handshake fails rather than silently downgrading. A CH1 hello sent to a
//! [`HandshakePolicy::Required`] responder is refused outright
//! ([`BearerError::DowngradeRefused`]). **Residual, stated plainly:** a man in
//! the middle can still *deny service* (drop or corrupt a hello), and under
//! [`HandshakePolicy::Preferred`] an initiator that retries a failed hybrid
//! attempt with CH1 on a fresh connection can be pushed down to CH1 by exactly
//! that denial. `Required` never retries.

use mini_crypto::{
    AeadKey, AeadSuite, AgreementPublicKey, AgreementSecretKey, KdfSuite, KeyAgreementSuite,
    MlKem768Ciphertext, MlKem768DecapsKey, MlKem768EncapsKey, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN,
};
use std::sync::atomic::{AtomicU8, Ordering};

use crate::channel::Channel;
use crate::error::{BearerError, Result};

/// Wire version of the hybrid handshake.
pub const HYBRID_PROTOCOL_VERSION: u8 = 2;
/// The KEM suite identifier carried in a CH2 hello: ML-KEM-768 (FIPS 203).
pub const KEM_SUITE_ML_KEM_768: u8 = 0x01;

const KA_SUITE: KeyAgreementSuite = KeyAgreementSuite::X25519;
const KDF_SUITE: KdfSuite = KdfSuite::HkdfSha256;
const AEAD_SUITE: AeadSuite = AeadSuite::ChaCha20Poly1305;
const HS_SALT: &[u8] = b"MINI/CH2 v1 handshake";
const TRAFFIC_INFO: &[u8] = b"MINI/CH2 v1 traffic";
const OKM_LEN: usize = 96;
const HEADER_LEN: usize = 5;
/// Initiator hello length: header, X25519 public key, ML-KEM-768 encapsulation key.
pub const HYBRID_INITIATOR_HELLO_LEN: usize = HEADER_LEN + 32 + ML_KEM_768_EK_LEN;
/// Responder hello length: header, X25519 public key, ML-KEM-768 ciphertext.
pub const HYBRID_RESPONDER_HELLO_LEN: usize = HEADER_LEN + 32 + ML_KEM_768_CT_LEN;

/// Which handshake a link will speak and accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakePolicy {
    /// Hybrid (CH2) only. A peer that cannot do CH2 is refused: a CH1 hello is
    /// rejected, and an initiator never falls back. **The default.**
    Required,
    /// A responder accepts CH1 and CH2; an initiator offers CH2 (a caller may
    /// retry a failed attempt with [`HandshakePolicy::ClassicalOnly`] on a fresh
    /// connection, which a network attacker can force by denying service).
    Preferred,
    /// Classical (CH1) only, for old peers. An explicit operator choice.
    ClassicalOnly,
}

const UNSET: u8 = 255;
static PROCESS_DEFAULT: AtomicU8 = AtomicU8::new(UNSET);

impl HandshakePolicy {
    fn to_u8(self) -> u8 {
        match self {
            HandshakePolicy::Required => 0,
            HandshakePolicy::Preferred => 1,
            HandshakePolicy::ClassicalOnly => 2,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(HandshakePolicy::Required),
            1 => Some(HandshakePolicy::Preferred),
            2 => Some(HandshakePolicy::ClassicalOnly),
            _ => None,
        }
    }

    /// Parse an operator-supplied name: `required`, `preferred` or `classical`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "required" => Some(HandshakePolicy::Required),
            "preferred" => Some(HandshakePolicy::Preferred),
            "classical" => Some(HandshakePolicy::ClassicalOnly),
            _ => None,
        }
    }

    /// The process-wide policy used by [`crate::Initiator::start_default`] and
    /// [`crate::Responder::respond_default`]: whatever
    /// [`Self::set_process_default`] last stored, else the `MININET_HANDSHAKE`
    /// environment variable (`required`, `preferred` or `classical`), else
    /// [`HandshakePolicy::Required`]. An unrecognized environment value is
    /// treated as `Required` (fail closed), never as a weaker policy.
    pub fn process_default() -> Self {
        if let Some(p) = Self::from_u8(PROCESS_DEFAULT.load(Ordering::Relaxed)) {
            return p;
        }
        let p = std::env::var("MININET_HANDSHAKE")
            .ok()
            .and_then(|v| Self::parse(v.trim()))
            .unwrap_or(HandshakePolicy::Required);
        PROCESS_DEFAULT.store(p.to_u8(), Ordering::Relaxed);
        p
    }

    /// Set the process-wide policy (the CLI's `--handshake` option).
    pub fn set_process_default(policy: Self) {
        PROCESS_DEFAULT.store(policy.to_u8(), Ordering::Relaxed);
    }
}

fn hello_header() -> [u8; HEADER_LEN] {
    [
        HYBRID_PROTOCOL_VERSION,
        KA_SUITE.tag(),
        KEM_SUITE_ML_KEM_768,
        KDF_SUITE.tag(),
        AEAD_SUITE.tag(),
    ]
}

fn check_header(msg: &[u8]) -> Result<()> {
    if msg.first() != Some(&HYBRID_PROTOCOL_VERSION) {
        return Err(BearerError::BadHandshake);
    }
    if msg.len() < HEADER_LEN
        || KeyAgreementSuite::from_tag(msg[1])? != KA_SUITE
        || msg[2] != KEM_SUITE_ML_KEM_768
        || KdfSuite::from_tag(msg[3])? != KDF_SUITE
        || AeadSuite::from_tag(msg[4])? != AEAD_SUITE
    {
        return Err(BearerError::BadHandshake);
    }
    Ok(())
}

/// The initiator side of a hybrid handshake.
#[derive(Debug)]
pub(crate) struct HybridInitiator {
    x: AgreementSecretKey,
    kem: MlKem768DecapsKey,
    hello: Vec<u8>,
}

impl HybridInitiator {
    pub(crate) fn start() -> Result<(Self, Vec<u8>)> {
        let x = AgreementSecretKey::generate()?;
        let (ek, kem) = MlKem768DecapsKey::generate()?;
        let mut hello = Vec::with_capacity(HYBRID_INITIATOR_HELLO_LEN);
        hello.extend_from_slice(&hello_header());
        hello.extend_from_slice(&x.public_key().to_bytes());
        hello.extend_from_slice(ek.as_bytes());
        Ok((
            HybridInitiator {
                x,
                kem,
                hello: hello.clone(),
            },
            hello,
        ))
    }

    pub(crate) fn finish(self, responder_hello: &[u8]) -> Result<Channel> {
        if responder_hello.first() == Some(&crate::channel::PROTOCOL_VERSION) {
            // The peer answered a hybrid offer in classical form: refuse, never accept.
            return Err(BearerError::DowngradeRefused);
        }
        check_header(responder_hello)?;
        if responder_hello.len() != HYBRID_RESPONDER_HELLO_LEN {
            return Err(BearerError::BadHandshake);
        }
        let peer_x = AgreementPublicKey::from_suite_bytes(
            KA_SUITE,
            &responder_hello[HEADER_LEN..HEADER_LEN + 32],
        )?;
        let ct = MlKem768Ciphertext::from_bytes(&responder_hello[HEADER_LEN + 32..])?;
        let ss_x = self.x.agree(&peer_x)?;
        let ss_k = self.kem.decapsulate(&ct)?;
        let (k_i2r, k_r2i, binding) = derive_keys(
            &self.hello,
            responder_hello,
            ss_x.as_bytes(),
            ss_k.as_bytes(),
        )?;
        Ok(Channel::new(k_i2r, k_r2i, binding))
    }
}

/// Respond to a CH2 initiator hello.
pub(crate) fn hybrid_respond(initiator_hello: &[u8]) -> Result<(Channel, Vec<u8>)> {
    check_header(initiator_hello)?;
    if initiator_hello.len() != HYBRID_INITIATOR_HELLO_LEN {
        return Err(BearerError::BadHandshake);
    }
    let peer_x = AgreementPublicKey::from_suite_bytes(
        KA_SUITE,
        &initiator_hello[HEADER_LEN..HEADER_LEN + 32],
    )?;
    let ek = MlKem768EncapsKey::from_bytes(&initiator_hello[HEADER_LEN + 32..])?;
    let x = AgreementSecretKey::generate()?;
    let ss_x = x.agree(&peer_x)?;
    let (ct, ss_k) = ek.encapsulate()?;
    let mut hello = Vec::with_capacity(HYBRID_RESPONDER_HELLO_LEN);
    hello.extend_from_slice(&hello_header());
    hello.extend_from_slice(&x.public_key().to_bytes());
    hello.extend_from_slice(ct.as_bytes());
    let (k_i2r, k_r2i, binding) =
        derive_keys(initiator_hello, &hello, ss_x.as_bytes(), ss_k.as_bytes())?;
    Ok((Channel::new(k_r2i, k_i2r, binding), hello))
}

fn derive_keys(
    initiator_hello: &[u8],
    responder_hello: &[u8],
    ss_x: &[u8; 32],
    ss_k: &[u8; 32],
) -> Result<(AeadKey, AeadKey, [u8; 32])> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(ss_x);
    ikm[32..].copy_from_slice(ss_k);
    let mut info =
        Vec::with_capacity(TRAFFIC_INFO.len() + initiator_hello.len() + responder_hello.len());
    info.extend_from_slice(TRAFFIC_INFO);
    info.extend_from_slice(initiator_hello);
    info.extend_from_slice(responder_hello);
    let okm = KDF_SUITE.derive_bytes(Some(HS_SALT), &ikm, &info, OKM_LEN);
    ikm.fill(0);
    let mut okm = okm?;
    let k_i2r = AeadKey::from_suite_bytes(AEAD_SUITE, &okm[0..32]);
    let k_r2i = AeadKey::from_suite_bytes(AEAD_SUITE, &okm[32..64]);
    let mut binding = [0u8; 32];
    binding.copy_from_slice(&okm[64..96]);
    okm.fill(0);
    Ok((k_i2r?, k_r2i?, binding))
}
