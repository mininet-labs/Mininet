//! Typed delivery envelope for offline-credit permits and IOUs (Layer B of
//! `docs/design/confidential-credit-receivables.md`).
//!
//! The envelope is the exact byte string a sealed carrier (for example
//! `mini msg send --credit-file`) transports as an opaque payload. It names
//! the kind, the intended recipient binding, a delivery deadline and the
//! digest of the payload, and [`open_delivery`] refuses anything that does not
//! line up before a recipient acts on it.
//!
//! **What this is not.** It is not confidentiality from the payee, the issuer
//! or a canonical host (the terms are transparent to them), and it does not
//! make a permit or IOU authentic beyond what `verify_credit_permit` /
//! `verify_credit_iou` already prove. It makes the carrier choice structural:
//! the recipient only accepts these bytes in this typed, bounded, digest-bound
//! frame. Delivery is idempotent by construction: opening the same envelope
//! twice returns equal [`VerifiedDelivery`] values (an IOU carries its own
//! digest), and conflicting IOUs for one `(permit, sequence)` are detected by
//! the canonical accounting engine's digest comparison, independent of how
//! they travelled.

use mini_crypto::{HashAlgorithm, VerifyingKey};

use crate::credit_permit::{
    verify_credit_iou, verify_credit_permit, CreditSignatureError, SignedCreditIou,
    SignedCreditPermit, VerifiedCreditIou, VerifiedCreditPermit,
};

const ENVELOPE_DOMAIN: &[u8] = b"mini-settlement/credit-delivery/v1";
const DIGEST_DOMAIN: &[u8] = b"mini-settlement/credit-delivery-payload/v1";

/// Envelope format version this module reads and writes.
pub const CREDIT_DELIVERY_VERSION: u8 = 1;
/// Largest payload an envelope may carry (a permit is 256 bytes, an IOU 185).
pub const MAX_CREDIT_DELIVERY_PAYLOAD: usize = 512;

/// What an envelope delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditDeliveryKind {
    /// A [`SignedCreditPermit`] for its borrower.
    Permit,
    /// A [`SignedCreditIou`] for its payee.
    Iou,
}

impl CreditDeliveryKind {
    fn tag(self) -> u8 {
        match self {
            CreditDeliveryKind::Permit => 1,
            CreditDeliveryKind::Iou => 2,
        }
    }
    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(CreditDeliveryKind::Permit),
            2 => Some(CreditDeliveryKind::Iou),
            _ => None,
        }
    }
}

/// Distinct refusals; none is collapsed into another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditDeliveryError {
    /// The envelope bytes are truncated, oversized, have trailing bytes, the
    /// wrong domain or an unknown kind.
    Malformed,
    UnsupportedVersion,
    PayloadTooLarge,
    /// The payload does not hash to the envelope's `payload_digest`.
    DigestMismatch,
    /// The payload does not decode as the kind the envelope declares.
    PayloadMalformed,
    /// The envelope's kind is not what this recipient expects to receive.
    WrongKindForRecipient,
    /// The envelope's `intended_payee` is not the payload's own payee /
    /// borrower binding.
    EnvelopeBindingMismatch,
    /// The recipient is not the one the payload names.
    WrongRecipient,
    /// `now_ms` is past the envelope's `not_after_ms`.
    Expired,
    /// The payload's own signature or terms check refused it.
    Payload(CreditSignatureError),
}

impl core::fmt::Display for CreditDeliveryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "credit delivery refused: {self:?}")
    }
}
impl std::error::Error for CreditDeliveryError {}

/// The framed bytes a carrier transports.
#[derive(Clone, PartialEq, Eq)]
pub struct CreditDeliveryEnvelope {
    pub version: u8,
    pub kind: CreditDeliveryKind,
    /// The binding the recipient must hold: for an IOU the payee commitment it
    /// names, for a permit the borrower device key.
    pub intended_payee: [u8; 32],
    pub not_after_ms: u64,
    /// The exact `SignedCreditPermit` / `SignedCreditIou` encoding.
    pub payload: Vec<u8>,
    pub payload_digest: [u8; 32],
}

impl core::fmt::Debug for CreditDeliveryEnvelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CreditDeliveryEnvelope(<private>)")
    }
}

fn payload_digest(kind: CreditDeliveryKind, payload: &[u8]) -> [u8; 32] {
    let mut m = DIGEST_DOMAIN.to_vec();
    m.push(kind.tag());
    m.extend_from_slice(payload);
    HashAlgorithm::Blake3.digest(&m)
}

impl CreditDeliveryEnvelope {
    /// Frame a permit for its borrower device.
    pub fn for_permit(
        permit: &SignedCreditPermit,
        not_after_ms: u64,
    ) -> Result<Self, CreditSignatureError> {
        let payload = permit.encode()?;
        Ok(Self::build(
            CreditDeliveryKind::Permit,
            permit.terms.borrower_key,
            not_after_ms,
            payload,
        ))
    }

    /// Frame an IOU for the payee it names.
    pub fn for_iou(iou: &SignedCreditIou, not_after_ms: u64) -> Result<Self, CreditSignatureError> {
        let payload = iou.encode()?;
        Ok(Self::build(
            CreditDeliveryKind::Iou,
            iou.terms.payee_commitment,
            not_after_ms,
            payload,
        ))
    }

    fn build(
        kind: CreditDeliveryKind,
        intended_payee: [u8; 32],
        not_after_ms: u64,
        payload: Vec<u8>,
    ) -> Self {
        let payload_digest = payload_digest(kind, &payload);
        Self {
            version: CREDIT_DELIVERY_VERSION,
            kind,
            intended_payee,
            not_after_ms,
            payload,
            payload_digest,
        }
    }

    /// Whether `payload_digest` is the digest of `payload` for this kind: the
    /// check `open_delivery` makes first, available on its own so a
    /// display-only inspector can say a digest is wrong without a recipient.
    pub fn digest_matches(&self) -> bool {
        payload_digest(self.kind, &self.payload) == self.payload_digest
    }

    pub fn encode(&self) -> Result<Vec<u8>, CreditDeliveryError> {
        if self.payload.len() > MAX_CREDIT_DELIVERY_PAYLOAD {
            return Err(CreditDeliveryError::PayloadTooLarge);
        }
        let mut out = ENVELOPE_DOMAIN.to_vec();
        out.push(self.version);
        out.push(self.kind.tag());
        out.extend_from_slice(&self.intended_payee);
        out.extend_from_slice(&self.not_after_ms.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.payload_digest);
        Ok(out)
    }

    /// Strict, bounded decode. Decoding is not verification.
    pub fn decode(bytes: &[u8]) -> Result<Self, CreditDeliveryError> {
        let fixed = ENVELOPE_DOMAIN.len() + 1 + 1 + 32 + 8 + 2;
        if bytes.len() < fixed + 32
            || bytes.len() > fixed + MAX_CREDIT_DELIVERY_PAYLOAD + 32
            || !bytes.starts_with(ENVELOPE_DOMAIN)
        {
            return Err(CreditDeliveryError::Malformed);
        }
        let mut at = ENVELOPE_DOMAIN.len();
        let version = bytes[at];
        at += 1;
        let kind = CreditDeliveryKind::from_tag(bytes[at]).ok_or(CreditDeliveryError::Malformed)?;
        at += 1;
        let mut intended_payee = [0u8; 32];
        intended_payee.copy_from_slice(&bytes[at..at + 32]);
        at += 32;
        let mut ms = [0u8; 8];
        ms.copy_from_slice(&bytes[at..at + 8]);
        at += 8;
        let len = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
        at += 2;
        if len > MAX_CREDIT_DELIVERY_PAYLOAD {
            return Err(CreditDeliveryError::PayloadTooLarge);
        }
        if bytes.len() != at + len + 32 {
            return Err(CreditDeliveryError::Malformed);
        }
        let payload = bytes[at..at + len].to_vec();
        at += len;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[at..]);
        if version != CREDIT_DELIVERY_VERSION {
            return Err(CreditDeliveryError::UnsupportedVersion);
        }
        Ok(Self {
            version,
            kind,
            intended_payee,
            not_after_ms: u64::from_be_bytes(ms),
            payload,
            payload_digest: digest,
        })
    }
}

/// Who the recipient is, typed: never raw bytes.
#[derive(Debug, Clone, Copy)]
pub enum ExpectedRecipient<'a> {
    /// The borrower device receiving its permit.
    Borrower {
        borrower_key: [u8; 32],
        issuer: &'a VerifyingKey,
        network_id: &'a [u8; 32],
        max_height_span: u64,
    },
    /// The payee receiving an IOU. The permit is the verified permit the IOU
    /// spends against (a payee obtains it separately, for example from an
    /// earlier permit delivery or the canonical host).
    Payee {
        payee_commitment: [u8; 32],
        permit: &'a VerifiedCreditPermit,
        observed_height: u64,
    },
}

/// A delivery whose frame, digest, binding, deadline and payload signature
/// all checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedDelivery {
    Permit(VerifiedCreditPermit),
    Iou(VerifiedCreditIou),
}

impl VerifiedDelivery {
    /// The IOU digest (idempotence / conflict key) or the permit id.
    pub fn key(&self) -> [u8; 32] {
        match self {
            VerifiedDelivery::Permit(p) => *p.id(),
            VerifiedDelivery::Iou(i) => *i.digest(),
        }
    }
}

/// Check an envelope and the payload inside it for `expected`, at `now_ms`.
/// Pure: opening the same bytes twice yields equal results, which is what
/// makes duplicate delivery idempotent here.
pub fn open_delivery(
    envelope_bytes: &[u8],
    expected: ExpectedRecipient<'_>,
    now_ms: u64,
) -> Result<VerifiedDelivery, CreditDeliveryError> {
    let env = CreditDeliveryEnvelope::decode(envelope_bytes)?;
    if payload_digest(env.kind, &env.payload) != env.payload_digest {
        return Err(CreditDeliveryError::DigestMismatch);
    }
    if now_ms > env.not_after_ms {
        return Err(CreditDeliveryError::Expired);
    }
    match (env.kind, expected) {
        (
            CreditDeliveryKind::Permit,
            ExpectedRecipient::Borrower {
                borrower_key,
                issuer,
                network_id,
                max_height_span,
            },
        ) => {
            let signed = SignedCreditPermit::decode(&env.payload)
                .map_err(|_| CreditDeliveryError::PayloadMalformed)?;
            if signed.terms.borrower_key != env.intended_payee {
                return Err(CreditDeliveryError::EnvelopeBindingMismatch);
            }
            if signed.terms.borrower_key != borrower_key {
                return Err(CreditDeliveryError::WrongRecipient);
            }
            let verified = verify_credit_permit(&signed, issuer, network_id, max_height_span)
                .map_err(CreditDeliveryError::Payload)?;
            Ok(VerifiedDelivery::Permit(verified))
        }
        (
            CreditDeliveryKind::Iou,
            ExpectedRecipient::Payee {
                payee_commitment,
                permit,
                observed_height,
            },
        ) => {
            let signed = SignedCreditIou::decode(&env.payload)
                .map_err(|_| CreditDeliveryError::PayloadMalformed)?;
            if signed.terms.payee_commitment != env.intended_payee {
                return Err(CreditDeliveryError::EnvelopeBindingMismatch);
            }
            if signed.terms.payee_commitment != payee_commitment {
                return Err(CreditDeliveryError::WrongRecipient);
            }
            let verified = verify_credit_iou(&signed, permit, observed_height)
                .map_err(CreditDeliveryError::Payload)?;
            Ok(VerifiedDelivery::Iou(verified))
        }
        _ => Err(CreditDeliveryError::WrongKindForRecipient),
    }
}
