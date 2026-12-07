use crate::error::{FeeError, Result};
use crate::table::{FeeTable, PolicyId, ENCODED_TABLE_BYTES};
use mini_crypto::hash::blake3_256;

pub const MAX_SCHEDULED_POLICIES: usize = 64;
const REGISTRY_VERSION: u8 = 1;
const DIGEST_DOMAIN: &[u8] = b"mininet/fee-policy/registry/v1";
const HEADER: usize = 1 + 32 + 8 + 8 + 1;
const ENTRY: usize = 8 + ENCODED_TABLE_BYTES;

/// One row of genesis data: from `activation_epoch`, this table is priced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScheduledPolicy {
    pub activation_epoch: u64,
    pub table: FeeTable,
}

/// The network's fee tables and when each is accepted. Immutable once built:
/// changing it is a consensus-parameter change, not an operation on this type.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeeRegistry {
    network_id: [u8; 32],
    blocks_per_epoch: u64,
    grace_epochs: u64,
    entries: Vec<(u64, PolicyId, FeeTable)>,
}

impl FeeRegistry {
    /// Build and validate. The first policy must activate at epoch 0 (there is
    /// never an epoch with no accepted policy), activation epochs must strictly
    /// increase, and no table may repeat.
    pub fn new(
        network_id: [u8; 32],
        blocks_per_epoch: u64,
        grace_epochs: u64,
        schedule: Vec<ScheduledPolicy>,
    ) -> Result<Self> {
        if blocks_per_epoch == 0 {
            return Err(FeeError::Invalid("blocks_per_epoch is zero"));
        }
        if schedule.is_empty() || schedule.len() > MAX_SCHEDULED_POLICIES {
            return Err(FeeError::Invalid("schedule size"));
        }
        if schedule[0].activation_epoch != 0 {
            return Err(FeeError::Invalid("first policy must activate at epoch 0"));
        }
        let mut entries: Vec<(u64, PolicyId, FeeTable)> = Vec::with_capacity(schedule.len());
        for s in &schedule {
            s.table.validate()?;
            let id = s.table.policy_id(&network_id);
            if let Some(prev) = entries.last() {
                if s.activation_epoch <= prev.0 {
                    return Err(FeeError::Invalid(
                        "activation epochs must strictly increase",
                    ));
                }
            }
            if entries.iter().any(|e| e.1 == id) {
                return Err(FeeError::Invalid("a table appears twice"));
            }
            entries.push((s.activation_epoch, id, s.table));
        }
        Ok(Self {
            network_id,
            blocks_per_epoch,
            grace_epochs,
            entries,
        })
    }

    pub fn network_id(&self) -> &[u8; 32] {
        &self.network_id
    }

    /// The epoch containing block `height`.
    pub fn epoch_of(&self, height: u64) -> u64 {
        height / self.blocks_per_epoch
    }

    /// The epoch from which entry `i` is no longer accepted, if it ever retires.
    fn retirement(&self, i: usize) -> Option<u64> {
        self.entries
            .get(i + 1)
            .map(|next| next.0.saturating_add(self.grace_epochs))
    }

    /// The policy new claims should be signed under at `epoch`.
    pub fn active_policy(&self, epoch: u64) -> (PolicyId, FeeTable) {
        let e = self
            .entries
            .iter()
            .rev()
            .find(|e| e.0 <= epoch)
            .expect("first policy activates at epoch 0");
        (e.1, e.2)
    }

    /// The table for `policy`, if a validator at `epoch` accepts it.
    pub fn table_at(&self, policy: &PolicyId, epoch: u64) -> Result<&FeeTable> {
        let i = self
            .entries
            .iter()
            .position(|e| &e.1 == policy)
            .ok_or(FeeError::UnknownPolicy)?;
        let (activation, _, table) = &self.entries[i];
        if epoch < *activation {
            return Err(FeeError::NotYetActive {
                activation_epoch: *activation,
            });
        }
        if let Some(retired) = self.retirement(i) {
            if epoch >= retired {
                return Err(FeeError::Retired {
                    retired_at_epoch: retired,
                });
            }
        }
        Ok(table)
    }

    /// The fee a claim signed under `policy` with this shape must pay, if
    /// `policy` is acceptable at inclusion epoch `epoch`.
    pub fn fee_micro(
        &self,
        policy: &PolicyId,
        epoch: u64,
        inputs: usize,
        outputs: usize,
    ) -> Result<u64> {
        self.table_at(policy, epoch)?.fee_micro(inputs, outputs)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.entries.len() * ENTRY);
        out.push(REGISTRY_VERSION);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.blocks_per_epoch.to_be_bytes());
        out.extend_from_slice(&self.grace_epochs.to_be_bytes());
        out.push(self.entries.len() as u8);
        for (activation, _, table) in &self.entries {
            out.extend_from_slice(&activation.to_be_bytes());
            out.extend_from_slice(&table.encode());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = FeeError::Malformed("fee registry");
        if bytes.len() < HEADER || bytes[0] != REGISTRY_VERSION {
            return Err(bad);
        }
        let network_id: [u8; 32] = bytes[1..33].try_into().unwrap();
        let blocks_per_epoch = u64::from_be_bytes(bytes[33..41].try_into().unwrap());
        let grace_epochs = u64::from_be_bytes(bytes[41..49].try_into().unwrap());
        let count = usize::from(bytes[49]);
        if bytes.len() != HEADER + count * ENTRY {
            return Err(bad);
        }
        let mut schedule = Vec::with_capacity(count);
        for i in 0..count {
            let at = HEADER + i * ENTRY;
            schedule.push(ScheduledPolicy {
                activation_epoch: u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap()),
                table: FeeTable::decode(&bytes[at + 8..at + ENTRY])?,
            });
        }
        Self::new(network_id, blocks_per_epoch, grace_epochs, schedule)
            .map_err(|_| FeeError::Malformed("fee registry values"))
    }

    /// The commitment genesis should carry: one hash that fixes every table,
    /// every activation epoch, the epoch length and the grace window.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = DIGEST_DOMAIN.to_vec();
        buf.extend_from_slice(&self.encode());
        blake3_256(&buf)
    }
}
