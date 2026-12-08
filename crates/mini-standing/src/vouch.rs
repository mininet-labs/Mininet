//! The three-step mutual vouch exchange and its wire forms.
//!
//! A vouch needs both devices to sign one transcript
//! ([`mini_uniqueness::VouchFields`]), so two people who are not online at the
//! same time exchange small files:
//!
//! 1. **Offer** (A): A's device and fresh nonce, plus A's key event logs.
//! 2. **Partial** (B): B reads the offer, adds its own party and signs.
//! 3. **Bundle** (A): A checks B's signature, adds its own, and holds a
//!    complete [`VouchBundle`] that anyone can verify offline.
//!
//! A bundle carries all four key event logs (two identity roots, two delegated
//! devices) so a verifier needs nothing else. That makes verification
//! self-contained but **not fresh**: a bundle proves the keys and delegations as
//! they were in the supplied logs, and a later revocation of a device that this
//! store has not seen is invisible (the M3 freshness gap, `docs/INVARIANTS.md`).
//!
//! Nothing here invents a signature scheme: the transcript, the signing and the
//! verification are `mini-uniqueness`'s `VouchFields` / `verify_vouch` over
//! `did-mini` device keys. This module only frames bytes.

use did_mini::{verify_delegation, Capabilities, Controller, Did, IndexedSig, Kel};
use mini_presence::{kel_digest, TransportKind};
use mini_uniqueness::{
    verify_vouch, ReplayGuard, UniquenessError, VerifyContext, VouchAttestation, VouchFields,
    VouchVerdict, VoucherParty, VOUCH_VERSION,
};

use crate::error::{Result, StandingError};
use crate::wire::{Reader, Writer};

/// Largest accepted offer, partial, bundle or revocation, in bytes.
pub const MAX_ARTIFACT_BYTES: usize = 192 * 1024;
const MAX_KEL_BYTES: usize = 64 * 1024;

const OFFER_MAGIC: &[u8] = b"mininet/standing/vouch-offer/v1\0";
const PARTIAL_MAGIC: &[u8] = b"mininet/standing/vouch-partial/v1\0";
const BUNDLE_MAGIC: &[u8] = b"mininet/standing/vouch-bundle/v1\0";
const REVOCATION_MAGIC: &[u8] = b"mininet/standing/vouch-revocation/v1\0";
const ID_DOMAIN: &[u8] = b"mininet/standing/vouch-id/v1\0";

/// The content address of a vouch: a hash of its signed transcript, so the
/// same two devices and nonces always name the same vouch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VouchId(pub [u8; 32]);

impl VouchId {
    /// Lower-case hex.
    pub fn to_hex(&self) -> String {
        crate::wire::to_hex(&self.0)
    }

    /// Parse 64 hex characters.
    pub fn from_hex(text: &str) -> Result<Self> {
        let bytes = crate::wire::from_hex(text)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| StandingError::Malformed("vouch id must be 32 bytes"))?;
        Ok(VouchId(array))
    }
}

fn id_of(fields: &VouchFields) -> VouchId {
    let mut input = ID_DOMAIN.to_vec();
    input.extend_from_slice(&fields.transcript());
    VouchId(mini_crypto::HashAlgorithm::Blake3.digest(&input))
}

fn kel_from(bytes: &[u8]) -> Result<Kel> {
    Kel::from_bytes(bytes).map_err(|e| StandingError::Invalid(e.to_string()))
}

fn put_kel(w: &mut Writer, kel: &Kel) {
    w.bytes(&kel.to_bytes());
}

fn get_kel(r: &mut Reader<'_>) -> Result<Kel> {
    kel_from(r.bytes(MAX_KEL_BYTES)?)
}

fn put_party(w: &mut Writer, p: &VoucherParty) {
    w.bytes(p.device.as_str().as_bytes());
    w.raw(&p.kel_digest);
    w.raw(&p.nonce);
}

fn get_party(r: &mut Reader<'_>) -> Result<VoucherParty> {
    let did = std::str::from_utf8(r.bytes(did_mini::MAX_DID_BYTES)?)
        .map_err(|_| StandingError::Malformed("device id is not text"))?;
    let device = Did::parse(did).map_err(|_| StandingError::Malformed("bad device id"))?;
    Ok(VoucherParty {
        device,
        kel_digest: r.array32()?,
        nonce: r.array32()?,
    })
}

fn put_sigs(w: &mut Writer, sigs: &[IndexedSig]) {
    w.u8(sigs.len() as u8);
    for s in sigs {
        w.u32(s.index);
        w.u8(s.signature.suite().tag());
        w.bytes(&s.signature.to_bytes());
    }
}

fn get_sigs(r: &mut Reader<'_>) -> Result<Vec<IndexedSig>> {
    let n = r.u8()? as usize;
    if n == 0 || n > did_mini::MAX_SIGNATURES {
        return Err(StandingError::Malformed("signature count"));
    }
    (0..n)
        .map(|_| {
            let index = r.u32()?;
            let suite = mini_crypto::SignatureSuite::from_tag(r.u8()?)
                .map_err(|_| StandingError::Malformed("unknown signature suite"))?;
            let signature = mini_crypto::Signature::from_suite_bytes(
                suite,
                r.bytes(did_mini::MAX_SIGNATURE_BYTES)?,
            )
            .map_err(|_| StandingError::Malformed("bad signature length"))?;
            Ok(IndexedSig { index, signature })
        })
        .collect()
}

fn transport_from(tag: u8) -> Result<TransportKind> {
    match tag {
        1 => Ok(TransportKind::Ble),
        2 => Ok(TransportKind::LocalWifi),
        3 => Ok(TransportKind::InProcess),
        4 => Ok(TransportKind::Relay),
        _ => Err(StandingError::Malformed("unknown transport")),
    }
}

fn put_fields(w: &mut Writer, f: &VouchFields) {
    w.u8(f.version);
    w.raw(&f.channel_binding);
    w.u8(f.transport.tag());
    put_party(w, &f.a);
    put_party(w, &f.b);
    w.u64(f.asserted_at_ms);
}

fn get_fields(r: &mut Reader<'_>) -> Result<VouchFields> {
    Ok(VouchFields {
        version: r.u8()?,
        channel_binding: r.array32()?,
        transport: transport_from(r.u8()?)?,
        a: get_party(r)?,
        b: get_party(r)?,
        asserted_at_ms: r.u64()?,
    })
}

fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_ARTIFACT_BYTES {
        Err(StandingError::TooLarge("artifact"))
    } else {
        Ok(())
    }
}

fn map_verify(error: UniquenessError) -> StandingError {
    match error {
        UniquenessError::SelfVouch => StandingError::SelfVouch,
        UniquenessError::Replay => StandingError::Replay,
        other => StandingError::Invalid(other.to_string()),
    }
}

/// Check that `device` is a delegated, `ATTEST`-capable device of `root` and
/// that `party` names exactly it.
fn check_party_shape(party: &VoucherParty, root: &Kel, device: &Kel) -> Result<()> {
    if device.did().as_str() != party.device.as_str() {
        return Err(StandingError::Invalid(
            "device id does not match its log".into(),
        ));
    }
    if kel_digest(device) != party.kel_digest {
        return Err(StandingError::Invalid("device log digest mismatch".into()));
    }
    let caps =
        verify_delegation(root, device).map_err(|e| StandingError::Invalid(e.to_string()))?;
    if !caps.contains(Capabilities::ATTEST) {
        return Err(StandingError::Invalid("device cannot attest".into()));
    }
    Ok(())
}

/// Step 1: what A hands to B.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchOffer {
    /// A's device, key-log digest and fresh nonce.
    pub party: VoucherParty,
    /// A's identity-root key event log.
    pub root_kel: Kel,
    /// A's device key event log.
    pub device_kel: Kel,
}

impl VouchOffer {
    /// Create an offer from this home's identity. The nonce is random.
    pub fn create(root: &Controller, device: &Controller) -> Result<Self> {
        let nonce = mini_crypto::random_32().map_err(|e| StandingError::Identity(e.to_string()))?;
        let device_kel = device.kel();
        Ok(VouchOffer {
            party: VoucherParty {
                device: device.did(),
                kel_digest: kel_digest(&device_kel),
                nonce,
            },
            root_kel: root.kel(),
            device_kel,
        })
    }

    /// The identity root that made the offer.
    pub fn root_did(&self) -> Did {
        self.root_kel.did()
    }

    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(OFFER_MAGIC);
        put_party(&mut w, &self.party);
        put_kel(&mut w, &self.root_kel);
        put_kel(&mut w, &self.device_kel);
        w.finish()
    }

    /// Parse (does not verify signatures; there are none yet).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_size(bytes)?;
        let mut r = Reader::new(bytes, OFFER_MAGIC)?;
        let offer = VouchOffer {
            party: get_party(&mut r)?,
            root_kel: get_kel(&mut r)?,
            device_kel: get_kel(&mut r)?,
        };
        if !r.finished() {
            return Err(StandingError::Malformed("trailing bytes"));
        }
        Ok(offer)
    }

    /// Step 2: B adds its own party and signs the shared transcript.
    pub fn accept(
        &self,
        root: &Controller,
        device: &Controller,
        now_ms: u64,
    ) -> Result<VouchPartial> {
        check_party_shape(&self.party, &self.root_kel, &self.device_kel)?;
        if self.root_kel.scid() == root.kel().scid() {
            return Err(StandingError::SelfVouch);
        }
        let nonce = mini_crypto::random_32().map_err(|e| StandingError::Identity(e.to_string()))?;
        let device_kel = device.kel();
        let fields = VouchFields {
            version: VOUCH_VERSION,
            channel_binding: [0u8; 32],
            // Vouching is not proximity-bound; an exchange of files is the
            // nearest honest label. Verification ignores it.
            transport: TransportKind::Relay,
            a: self.party.clone(),
            b: VoucherParty {
                device: device.did(),
                kel_digest: kel_digest(&device_kel),
                nonce,
            },
            asserted_at_ms: now_ms,
        };
        let b_sig = fields.sign(device);
        Ok(VouchPartial {
            fields,
            b_sig,
            a_root: self.root_kel.clone(),
            a_device: self.device_kel.clone(),
            b_root: root.kel(),
            b_device: device_kel,
        })
    }
}

/// Step 2 output: the transcript plus B's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchPartial {
    /// The transcript both devices sign.
    pub fields: VouchFields,
    /// B's device signature.
    pub b_sig: Vec<IndexedSig>,
    /// A's identity-root log.
    pub a_root: Kel,
    /// A's device log.
    pub a_device: Kel,
    /// B's identity-root log.
    pub b_root: Kel,
    /// B's device log.
    pub b_device: Kel,
}

impl VouchPartial {
    /// The identity root of the accepting party (B).
    pub fn peer_root_did(&self) -> Did {
        self.b_root.did()
    }

    /// The offer nonce this partial answers (A's nonce).
    pub fn offer_nonce(&self) -> [u8; 32] {
        self.fields.a.nonce
    }

    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(PARTIAL_MAGIC);
        put_fields(&mut w, &self.fields);
        put_sigs(&mut w, &self.b_sig);
        for kel in [&self.a_root, &self.a_device, &self.b_root, &self.b_device] {
            put_kel(&mut w, kel);
        }
        w.finish()
    }

    /// Parse. Does not verify.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_size(bytes)?;
        let mut r = Reader::new(bytes, PARTIAL_MAGIC)?;
        let partial = VouchPartial {
            fields: get_fields(&mut r)?,
            b_sig: get_sigs(&mut r)?,
            a_root: get_kel(&mut r)?,
            a_device: get_kel(&mut r)?,
            b_root: get_kel(&mut r)?,
            b_device: get_kel(&mut r)?,
        };
        if !r.finished() {
            return Err(StandingError::Malformed("trailing bytes"));
        }
        Ok(partial)
    }

    /// Step 3: A signs the same transcript, then verifies the finished bundle
    /// end to end before returning it. The caller (the CLI) must already have
    /// matched [`Self::offer_nonce`] to an offer this device issued.
    pub fn countersign(&self, root: &Controller, device: &Controller) -> Result<VouchBundle> {
        if self.fields.a.device.as_str() != device.did().as_str()
            || self.fields.a.kel_digest != kel_digest(&device.kel())
            || self.a_root.scid() != root.kel().scid()
        {
            return Err(StandingError::UnknownOffer);
        }
        let bundle = VouchBundle {
            fields: self.fields.clone(),
            a_sig: self.fields.sign(device),
            b_sig: self.b_sig.clone(),
            a_root: root.kel(),
            b_root: self.b_root.clone(),
            a_device: device.kel(),
            b_device: self.b_device.clone(),
        };
        bundle.verify(&mut crate::store::SetGuard::default())?;
        Ok(bundle)
    }
}

/// A complete, mutually signed vouch with the four logs needed to verify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchBundle {
    /// The signed transcript.
    pub fields: VouchFields,
    /// A's device signature.
    pub a_sig: Vec<IndexedSig>,
    /// B's device signature.
    pub b_sig: Vec<IndexedSig>,
    /// A's identity-root log.
    pub a_root: Kel,
    /// B's identity-root log.
    pub b_root: Kel,
    /// A's device log.
    pub a_device: Kel,
    /// B's device log.
    pub b_device: Kel,
}

impl VouchBundle {
    /// The vouch's content address.
    pub fn id(&self) -> VouchId {
        id_of(&self.fields)
    }

    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(BUNDLE_MAGIC);
        put_fields(&mut w, &self.fields);
        put_sigs(&mut w, &self.a_sig);
        put_sigs(&mut w, &self.b_sig);
        for kel in [&self.a_root, &self.b_root, &self.a_device, &self.b_device] {
            put_kel(&mut w, kel);
        }
        w.finish()
    }

    /// Parse. Does not verify; call [`Self::verify`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_size(bytes)?;
        let mut r = Reader::new(bytes, BUNDLE_MAGIC)?;
        let bundle = VouchBundle {
            fields: get_fields(&mut r)?,
            a_sig: get_sigs(&mut r)?,
            b_sig: get_sigs(&mut r)?,
            a_root: get_kel(&mut r)?,
            b_root: get_kel(&mut r)?,
            a_device: get_kel(&mut r)?,
            b_device: get_kel(&mut r)?,
        };
        if !r.finished() {
            return Err(StandingError::Malformed("trailing bytes"));
        }
        Ok(bundle)
    }

    /// Verify with no store: self-contained checks only (a fresh replay guard,
    /// so nothing is compared against previously stored vouches).
    pub fn verify_standalone(&self) -> Result<VouchVerdict> {
        self.verify(&mut crate::store::SetGuard::default())
    }

    /// Verify with `mini-uniqueness`'s `verify_vouch`: version, distinct
    /// nonces, delegated `ATTEST` devices of distinct identity roots, both
    /// signatures, and no replayed nonce against `replay`.
    pub fn verify(&self, replay: &mut dyn ReplayGuard) -> Result<VouchVerdict> {
        let attestation =
            VouchAttestation::new(self.fields.clone(), self.a_sig.clone(), self.b_sig.clone());
        let ctx = VerifyContext {
            a_root: &self.a_root,
            b_root: &self.b_root,
            a_device: &self.a_device,
            b_device: &self.b_device,
        };
        verify_vouch(&attestation, &ctx, replay).map_err(map_verify)
    }
}

/// A signed withdrawal of one vouch by one of its two devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchRevocation {
    /// The vouch being withdrawn.
    pub vouch: VouchId,
    /// The device that signed (one of the vouch's two devices).
    pub device: Did,
    /// When it was withdrawn (device clock, ms).
    pub at_ms: u64,
    /// The device's signature over [`Self::transcript`].
    pub sig: Vec<IndexedSig>,
}

impl VouchRevocation {
    /// The exact bytes signed: a fixed domain tag, the vouch id, the signing
    /// device and the time. The domain tag means this signature can never be
    /// confused with a vouch transcript or any other signed object.
    pub fn transcript(vouch: &VouchId, device: &Did, at_ms: u64) -> Vec<u8> {
        let mut w = Writer::new(b"mininet/standing/vouch-revocation-transcript/v1\0");
        w.raw(&vouch.0);
        w.bytes(device.as_str().as_bytes());
        w.u64(at_ms);
        w.finish()
    }

    /// Sign a withdrawal of `vouch` with this home's device.
    pub fn create(vouch: VouchId, device: &Controller, at_ms: u64) -> Self {
        let did = device.did();
        let sig = device.sign_message(&Self::transcript(&vouch, &did, at_ms));
        VouchRevocation {
            vouch,
            device: did,
            at_ms,
            sig,
        }
    }

    /// Canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(REVOCATION_MAGIC);
        w.raw(&self.vouch.0);
        w.bytes(self.device.as_str().as_bytes());
        w.u64(self.at_ms);
        put_sigs(&mut w, &self.sig);
        w.finish()
    }

    /// Parse. Does not verify; the store verifies against the stored vouch.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_size(bytes)?;
        let mut r = Reader::new(bytes, REVOCATION_MAGIC)?;
        let vouch = VouchId(r.array32()?);
        let did = std::str::from_utf8(r.bytes(did_mini::MAX_DID_BYTES)?)
            .map_err(|_| StandingError::Malformed("device id is not text"))?;
        let device = Did::parse(did).map_err(|_| StandingError::Malformed("bad device id"))?;
        let at_ms = r.u64()?;
        let sig = get_sigs(&mut r)?;
        if !r.finished() {
            return Err(StandingError::Malformed("trailing bytes"));
        }
        Ok(VouchRevocation {
            vouch,
            device,
            at_ms,
            sig,
        })
    }

    /// Verify this withdrawal against the vouch it names.
    pub fn verify_against(&self, bundle: &VouchBundle) -> Result<()> {
        let device_kel = if self.device.as_str() == bundle.fields.a.device.as_str() {
            &bundle.a_device
        } else if self.device.as_str() == bundle.fields.b.device.as_str() {
            &bundle.b_device
        } else {
            return Err(StandingError::NotAParty);
        };
        device_kel
            .verify_message(
                &Self::transcript(&self.vouch, &self.device, self.at_ms),
                &self.sig,
            )
            .map_err(|e| StandingError::Invalid(e.to_string()))
    }
}

/// Hex armor so an artifact can travel as text (a chat message, a file).
pub fn armor(bytes: &[u8]) -> String {
    format!("{}\n", crate::wire::to_hex(bytes))
}

/// Undo [`armor`]; accepts surrounding whitespace.
pub fn unarmor(text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_ARTIFACT_BYTES * 2 + 16 {
        return Err(StandingError::TooLarge("artifact"));
    }
    crate::wire::from_hex(text)
}
