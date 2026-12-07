use crate::error::{FeeError, Result};
use mini_crypto::hash::blake3_256;

const TABLE_VERSION: u8 = 1;
pub const ENCODED_TABLE_BYTES: usize = 1 + 8 * 3 + 2;
const ID_DOMAIN: &[u8] = b"mininet/fee-policy/id/v1";

/// A policy's identity: the hash of its network and canonical table bytes.
pub type PolicyId = [u8; 32];

/// What a claim of a given shape pays, in micro-MINI:
/// `base + per_input * inputs + per_output * outputs`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeTable {
    /// Anti-spam floor: every claim pays at least this. Must be non-zero, or
    /// the policy admits free claims.
    pub base_micro: u64,
    pub per_input_micro: u64,
    pub per_output_micro: u64,
    /// Largest claim shape this table prices. This is where a measured
    /// weak-device verification budget is expressed.
    pub max_inputs: u8,
    pub max_outputs: u8,
}

impl FeeTable {
    pub fn validate(&self) -> Result<()> {
        if self.base_micro == 0 {
            return Err(FeeError::Invalid("base fee is zero (free claims)"));
        }
        if self.max_inputs == 0 || self.max_outputs == 0 {
            return Err(FeeError::Invalid("table prices no claim shape"));
        }
        // The worst case must be representable, so `fee_micro` can only fail
        // on shape, never on arithmetic, for any shape the table accepts.
        self.fee_unchecked_shape(self.max_inputs, self.max_outputs)
            .ok_or(FeeError::Invalid("worst-case fee overflows"))?;
        Ok(())
    }

    fn fee_unchecked_shape(&self, inputs: u8, outputs: u8) -> Option<u64> {
        self.base_micro
            .checked_add(self.per_input_micro.checked_mul(u64::from(inputs))?)?
            .checked_add(self.per_output_micro.checked_mul(u64::from(outputs))?)
    }

    /// The fee for a claim with `inputs` inputs and `outputs` outputs.
    pub fn fee_micro(&self, inputs: usize, outputs: usize) -> Result<u64> {
        if inputs == 0
            || outputs == 0
            || inputs > usize::from(self.max_inputs)
            || outputs > usize::from(self.max_outputs)
        {
            return Err(FeeError::ShapeOutOfRange);
        }
        self.fee_unchecked_shape(inputs as u8, outputs as u8)
            .ok_or(FeeError::Overflow)
    }

    pub fn encode(&self) -> [u8; ENCODED_TABLE_BYTES] {
        let mut out = [0u8; ENCODED_TABLE_BYTES];
        out[0] = TABLE_VERSION;
        out[1..9].copy_from_slice(&self.base_micro.to_be_bytes());
        out[9..17].copy_from_slice(&self.per_input_micro.to_be_bytes());
        out[17..25].copy_from_slice(&self.per_output_micro.to_be_bytes());
        out[25] = self.max_inputs;
        out[26] = self.max_outputs;
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ENCODED_TABLE_BYTES || bytes[0] != TABLE_VERSION {
            return Err(FeeError::Malformed("fee table"));
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(bytes[r].try_into().unwrap());
        let table = Self {
            base_micro: u(1..9),
            per_input_micro: u(9..17),
            per_output_micro: u(17..25),
            max_inputs: bytes[25],
            max_outputs: bytes[26],
        };
        table
            .validate()
            .map_err(|_| FeeError::Malformed("fee table values"))?;
        Ok(table)
    }

    /// This table's id on `network_id`. The network is hashed in, so a table
    /// agreed for one network has a different id on every other.
    pub fn policy_id(&self, network_id: &[u8; 32]) -> PolicyId {
        let mut buf = Vec::with_capacity(ID_DOMAIN.len() + 32 + ENCODED_TABLE_BYTES);
        buf.extend_from_slice(ID_DOMAIN);
        buf.extend_from_slice(network_id);
        buf.extend_from_slice(&self.encode());
        blake3_256(&buf)
    }
}
