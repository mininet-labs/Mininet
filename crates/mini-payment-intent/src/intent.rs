use crate::codec::{Reader, Writer};
use crate::error::{IntentError, Result};
use mini_crypto::hash::blake3_256;

pub const MAX_RECIPIENT_BYTES: usize = 1024;
pub const MAX_DESCRIPTION_BYTES: usize = 4096;
/// version + three 32-byte ids + two u64 + u64 expiry + two empty length prefixes.
pub const MIN_ENCODED_INTENT: usize = 1 + 32 * 3 + 8 * 3 + 4 * 2;
const VERSION: u8 = 1;
const ID_DOMAIN: &[u8] = b"mininet/payment-intent/id/v1";

/// Content-derived identity of an intent: any change to any field is a
/// different intent.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct IntentId(pub [u8; 32]);

impl IntentId {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 64 || !s.is_ascii() {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(out))
    }
}

/// One authorized payment, as the trusted wallet surface showed it to the
/// user. Amounts are checked integers in atoms. `encrypted_description` is
/// opaque ciphertext: private invoice metadata does not become ledger data
/// and this crate never sees plaintext.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PaymentIntent {
    /// Network/chain/suite context the claim must be built under.
    pub chain_context: [u8; 32],
    pub asset_id: [u8; 32],
    pub invoice_id: [u8; 32],
    pub recipient_descriptor: Vec<u8>,
    pub amount_atoms: u64,
    pub maximum_fee_atoms: u64,
    /// Milliseconds on the canonical timeline the claim must settle by.
    pub expiry_ms: u64,
    pub encrypted_description: Vec<u8>,
}

impl PaymentIntent {
    pub fn validate(&self) -> Result<()> {
        if self.amount_atoms == 0 {
            return Err(IntentError::InvalidIntent("amount is zero"));
        }
        if self.recipient_descriptor.is_empty() {
            return Err(IntentError::InvalidIntent("recipient is empty"));
        }
        if self.recipient_descriptor.len() > MAX_RECIPIENT_BYTES {
            return Err(IntentError::InvalidIntent("recipient too long"));
        }
        if self.encrypted_description.len() > MAX_DESCRIPTION_BYTES {
            return Err(IntentError::InvalidIntent("description too long"));
        }
        if self
            .amount_atoms
            .checked_add(self.maximum_fee_atoms)
            .is_none()
        {
            return Err(IntentError::InvalidIntent("amount plus fee cap overflows"));
        }
        if self.expiry_ms == 0 {
            return Err(IntentError::InvalidIntent("expiry is zero"));
        }
        Ok(())
    }

    /// Total the payer authorizes at most: amount plus fee cap.
    pub fn maximum_spend_atoms(&self) -> u64 {
        // validate() guarantees no overflow; saturate rather than panic if
        // a caller skipped it.
        self.amount_atoms.saturating_add(self.maximum_fee_atoms)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut w = Writer::default();
        w.u8(VERSION);
        w.raw(&self.chain_context);
        w.raw(&self.asset_id);
        w.raw(&self.invoice_id);
        w.bytes(&self.recipient_descriptor);
        w.u64(self.amount_atoms);
        w.u64(self.maximum_fee_atoms);
        w.u64(self.expiry_ms);
        w.bytes(&self.encrypted_description);
        Ok(w.0)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != VERSION {
            return Err(IntentError::Malformed("unknown intent version"));
        }
        let chain_context = r.arr32()?;
        let asset_id = r.arr32()?;
        let invoice_id = r.arr32()?;
        let recipient_descriptor = r.bytes(MAX_RECIPIENT_BYTES)?.to_vec();
        let amount_atoms = r.u64()?;
        let maximum_fee_atoms = r.u64()?;
        let expiry_ms = r.u64()?;
        let encrypted_description = r.bytes(MAX_DESCRIPTION_BYTES)?.to_vec();
        r.finish()?;
        let intent = Self {
            chain_context,
            asset_id,
            invoice_id,
            recipient_descriptor,
            amount_atoms,
            maximum_fee_atoms,
            expiry_ms,
            encrypted_description,
        };
        intent
            .validate()
            .map_err(|_| IntentError::Malformed("invalid intent"))?;
        Ok(intent)
    }

    pub fn id(&self) -> Result<IntentId> {
        let enc = self.encode()?;
        let mut buf = Vec::with_capacity(ID_DOMAIN.len() + enc.len());
        buf.extend_from_slice(ID_DOMAIN);
        buf.extend_from_slice(&enc);
        Ok(IntentId(blake3_256(&buf)))
    }

    /// Key identifying "the same purchase": same network, asset and invoice.
    pub(crate) fn invoice_key(&self) -> [u8; 96] {
        let mut k = [0u8; 96];
        k[..32].copy_from_slice(&self.chain_context);
        k[32..64].copy_from_slice(&self.asset_id);
        k[64..].copy_from_slice(&self.invoice_id);
        k
    }
}
