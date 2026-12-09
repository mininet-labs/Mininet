//! Bounded wire format for a **process-boundary** claim verifier (D-0710).
//!
//! A chain node must not link the value stack (P1, Directive 16), yet it must
//! never accept a shielded spend or mint on a quorum certificate alone. The
//! same pattern `mini build run` and `mini v3` already use applies: the node
//! spawns a separate verifier binary, hands it one request on stdin and reads
//! one answer from stdout. This module is the codec both sides share, kept
//! here so that neither the node nor the verifier crate needs the other.
//!
//! Every decoder is strictly bounded and returns `None` on any irregularity;
//! a caller treats `None` exactly like a rejection (fail closed).

use crate::{
    NullifierRecord, ShieldedClaimEffects, ShieldedGenesisAllocation, ShieldedMint, ShieldedOutput,
    MAX_KEY_IMAGE_BYTES,
};

/// Largest request or response either side will read or write.
pub const MAX_PROCESS_MESSAGE_BYTES: usize = 1024 * 1024;
const MAX_FIELD: usize = 64;
const MAX_GROUP: usize = 16;
const MAX_RING_MEMBERS: usize = 16 * 128;
const MAX_OUTPUTS: usize = 16;

const TAG_CLAIM: u8 = 1;
const TAG_GENESIS: u8 = 2;
const TAG_MINT: u8 = 3;

/// What the verifier is being asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessRequest {
    Claim {
        network_id: [u8; 32],
        digest: [u8; 32],
        group: Vec<NullifierRecord>,
    },
    Genesis {
        network_id: [u8; 32],
        allocation: ShieldedGenesisAllocation,
    },
    /// Is this mint's commitment its public amount with zero blinding? Only the
    /// commitment crosses the verifier boundary: the unlock (allocation key,
    /// epoch, signature) is checked by execution itself, never by the value stack.
    Mint {
        network_id: [u8; 32],
        commitment: ShieldedGenesisAllocation,
    },
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn array(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn field(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = usize::from(self.u16()?);
        if len > max {
            return None;
        }
        Some(self.take(len)?.to_vec())
    }
    fn finished(&self) -> bool {
        self.0.is_empty()
    }
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl ProcessRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            ProcessRequest::Claim {
                network_id,
                digest,
                group,
            } => {
                out.push(TAG_CLAIM);
                out.extend_from_slice(network_id);
                out.extend_from_slice(digest);
                out.extend_from_slice(&(group.len() as u32).to_be_bytes());
                for record in group {
                    put_field(&mut out, &record.key_image);
                }
            }
            ProcessRequest::Genesis {
                network_id,
                allocation,
            } => {
                out.push(TAG_GENESIS);
                out.extend_from_slice(network_id);
                put_field(&mut out, &allocation.output.public_key);
                put_field(&mut out, &allocation.output.amount_commitment);
                out.extend_from_slice(&allocation.amount_micro.to_be_bytes());
            }
            ProcessRequest::Mint {
                network_id,
                commitment,
            } => {
                out.push(TAG_MINT);
                out.extend_from_slice(network_id);
                put_field(&mut out, &commitment.output.public_key);
                put_field(&mut out, &commitment.output.amount_commitment);
                out.extend_from_slice(&commitment.amount_micro.to_be_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PROCESS_MESSAGE_BYTES {
            return None;
        }
        let mut r = Reader(bytes);
        let tag = r.u8()?;
        let network_id = r.array()?;
        let request = match tag {
            TAG_CLAIM => {
                let digest = r.array()?;
                let count = r.u32()? as usize;
                if count == 0 || count > MAX_GROUP {
                    return None;
                }
                let mut group = Vec::with_capacity(count);
                for _ in 0..count {
                    let image = r.field(MAX_KEY_IMAGE_BYTES)?;
                    group.push(NullifierRecord::new(image, digest));
                }
                ProcessRequest::Claim {
                    network_id,
                    digest,
                    group,
                }
            }
            TAG_GENESIS | TAG_MINT => {
                let output = ShieldedOutput {
                    public_key: r.field(MAX_FIELD)?,
                    amount_commitment: r.field(MAX_FIELD)?,
                };
                let amount_micro = r.u64()?;
                if tag == TAG_GENESIS {
                    ProcessRequest::Genesis {
                        network_id,
                        allocation: ShieldedGenesisAllocation {
                            output,
                            amount_micro,
                        },
                    }
                } else {
                    ProcessRequest::Mint {
                        network_id,
                        commitment: ShieldedGenesisAllocation {
                            output,
                            amount_micro,
                        },
                    }
                }
            }
            _ => return None,
        };
        r.finished().then_some(request)
    }
}

/// Encode the effects of a verified claim.
pub fn encode_effects(effects: &ShieldedClaimEffects) -> Vec<u8> {
    let mut out = Vec::new();
    for list in [&effects.ring_members, &effects.outputs] {
        out.extend_from_slice(&(list.len() as u32).to_be_bytes());
        for member in list {
            put_field(&mut out, &member.public_key);
            put_field(&mut out, &member.amount_commitment);
        }
    }
    out.extend_from_slice(&effects.fee_micro.to_be_bytes());
    out
}

/// Decode effects; `None` on any irregularity, oversize or trailing byte.
pub fn decode_effects(bytes: &[u8]) -> Option<ShieldedClaimEffects> {
    if bytes.len() > MAX_PROCESS_MESSAGE_BYTES {
        return None;
    }
    let mut r = Reader(bytes);
    let mut lists = [Vec::new(), Vec::new()];
    for (list, max) in lists.iter_mut().zip([MAX_RING_MEMBERS, MAX_OUTPUTS]) {
        let count = r.u32()? as usize;
        if count == 0 || count > max {
            return None;
        }
        for _ in 0..count {
            list.push(ShieldedOutput {
                public_key: r.field(MAX_FIELD)?,
                amount_commitment: r.field(MAX_FIELD)?,
            });
        }
    }
    let fee_micro = r.u64()?;
    let [ring_members, outputs] = lists;
    r.finished().then_some(ShieldedClaimEffects {
        ring_members,
        outputs,
        fee_micro,
    })
}

// --- text fixture files ------------------------------------------------------
//
// A devnet needs a shielded genesis and a plan of block bodies, but the node
// side cannot build claims. The value-side `mini-claim-verify fixture` command
// writes these two plain-text files; the node side reads them with no
// cryptography at all. One line per record, lower-case hex, `#` comments.

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// `genesis.txt`: one `public_key commitment amount_micro` line per output.
pub fn encode_genesis_text(allocations: &[ShieldedGenesisAllocation]) -> String {
    allocations
        .iter()
        .map(|a| {
            format!(
                "{} {} {}\n",
                hex(&a.output.public_key),
                hex(&a.output.amount_commitment),
                a.amount_micro
            )
        })
        .collect()
}

/// `genesis.txt` lines: `PUBKEY COMMITMENT AMOUNT` for a funded output, and
/// `mint-allowance ALLOCATION_KEY PER_EPOCH_MICRO` for a standing mint allowance
/// (D-0772). Both live in the pinned genesis file, so both are network
/// configuration that every node must agree on up front.
pub fn encode_genesis_text_with_allowances(
    allocations: &[ShieldedGenesisAllocation],
    allowances: &[crate::MintAllocation],
) -> String {
    let mut out = encode_genesis_text(allocations);
    for a in allowances {
        out.push_str(&format!(
            "mint-allowance {} {}\n",
            hex(&a.key),
            a.per_epoch_micro
        ));
    }
    out
}

fn genesis_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// The funded outputs in a `genesis.txt`; `mint-allowance` lines are skipped
/// here and read by [`decode_mint_allowances_text`].
pub fn decode_genesis_text(text: &str) -> Option<Vec<ShieldedGenesisAllocation>> {
    let mut out = Vec::new();
    for line in genesis_lines(text).filter(|l| !l.starts_with("mint-allowance ")) {
        let mut parts = line.split(' ');
        let public_key = unhex(parts.next()?)?;
        let amount_commitment = unhex(parts.next()?)?;
        let amount_micro = parts.next()?.parse().ok()?;
        if parts.next().is_some() || out.len() >= 65_536 {
            return None;
        }
        out.push(ShieldedGenesisAllocation {
            output: ShieldedOutput {
                public_key,
                amount_commitment,
            },
            amount_micro,
        });
    }
    Some(out)
}

/// The standing mint allowances in a `genesis.txt` (possibly none, in which
/// case no mint is ever accepted).
pub fn decode_mint_allowances_text(text: &str) -> Option<Vec<crate::MintAllocation>> {
    let mut out = Vec::new();
    for line in genesis_lines(text).filter(|l| l.starts_with("mint-allowance ")) {
        let mut parts = line.split(' ');
        parts.next()?;
        let key: [u8; 32] = unhex(parts.next()?)?.try_into().ok()?;
        let per_epoch_micro = parts.next()?.parse().ok()?;
        if parts.next().is_some() || out.len() >= crate::MAX_MINT_ALLOCATIONS {
            return None;
        }
        out.push(crate::MintAllocation {
            key,
            per_epoch_micro,
        });
    }
    Some(out)
}

/// One block body of a devnet plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanStep {
    /// A shielded spend: the claim digest and the key images it takes.
    Spend {
        digest: [u8; 32],
        key_images: Vec<Vec<u8>>,
    },
    /// A post-genesis mint.
    Mint(ShieldedMint),
    /// An empty block.
    Empty,
}

impl PlanStep {
    /// The body this step proposes.
    pub fn body(&self) -> crate::SettlementBlockBody {
        match self {
            PlanStep::Spend { digest, key_images } => crate::SettlementBlockBody::default()
                .with_nullifiers(
                    key_images
                        .iter()
                        .map(|image| NullifierRecord::new(image.clone(), *digest))
                        .collect(),
                ),
            PlanStep::Mint(mint) => {
                crate::SettlementBlockBody::default().with_mints(vec![mint.clone()])
            }
            PlanStep::Empty => crate::SettlementBlockBody::default(),
        }
    }
}

/// `plan.txt`: `spend DIGEST IMAGE[,IMAGE...]`,
/// `mint PUBKEY COMMITMENT AMOUNT ALLOCATION_KEY EPOCH SIGNATURE` or `empty`,
/// one block per line, in height order.
pub fn encode_plan_text(steps: &[PlanStep]) -> String {
    steps
        .iter()
        .map(|step| match step {
            PlanStep::Spend { digest, key_images } => format!(
                "spend {} {}\n",
                hex(digest),
                key_images
                    .iter()
                    .map(|i| hex(i))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            PlanStep::Mint(m) => format!(
                "mint {} {} {} {} {} {}\n",
                hex(&m.output.public_key),
                hex(&m.output.amount_commitment),
                m.amount_micro,
                hex(&m.unlock.allocation_key),
                m.unlock.epoch,
                hex(&m.unlock.signature)
            ),
            PlanStep::Empty => "empty\n".to_string(),
        })
        .collect()
}

pub fn decode_plan_text(text: &str) -> Option<Vec<PlanStep>> {
    let mut out = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = line.split(' ');
        let step = match parts.next()? {
            "empty" => PlanStep::Empty,
            "spend" => {
                let digest: [u8; 32] = unhex(parts.next()?)?.try_into().ok()?;
                let key_images: Option<Vec<Vec<u8>>> =
                    parts.next()?.split(',').map(unhex).collect();
                PlanStep::Spend {
                    digest,
                    key_images: key_images?,
                }
            }
            "mint" => PlanStep::Mint(ShieldedMint {
                output: ShieldedOutput {
                    public_key: unhex(parts.next()?)?,
                    amount_commitment: unhex(parts.next()?)?,
                },
                amount_micro: parts.next()?.parse().ok()?,
                unlock: crate::MintUnlock {
                    allocation_key: unhex(parts.next()?)?.try_into().ok()?,
                    epoch: parts.next()?.parse().ok()?,
                    signature: unhex(parts.next()?)?,
                },
            }),
            _ => return None,
        };
        if parts.next().is_some() || out.len() >= 4096 {
            return None;
        }
        out.push(step);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(k: u8) -> ShieldedOutput {
        ShieldedOutput {
            public_key: vec![k; 32],
            amount_commitment: vec![k + 1; 32],
        }
    }

    #[test]
    fn fixture_text_files_round_trip_and_reject_garbage() {
        let genesis = vec![ShieldedGenesisAllocation {
            output: out(5),
            amount_micro: 77,
        }];
        assert_eq!(
            decode_genesis_text(&encode_genesis_text(&genesis)),
            Some(genesis.clone())
        );
        let plan = vec![
            PlanStep::Spend {
                digest: [4; 32],
                key_images: vec![vec![1; 32], vec![2; 32]],
            },
            PlanStep::Mint(ShieldedMint {
                output: out(6),
                amount_micro: 9,
                unlock: crate::MintUnlock {
                    allocation_key: [7; 32],
                    epoch: 3,
                    signature: vec![8; 64],
                },
            }),
            PlanStep::Empty,
        ];
        assert_eq!(decode_plan_text(&encode_plan_text(&plan)), Some(plan));
        assert!(decode_plan_text("spend zz 00").is_none());
        assert!(decode_plan_text("launch").is_none());
        assert!(decode_genesis_text("00 11").is_none());

        // Mint allowances share the file, and neither reader trips on the other.
        let allowances = vec![crate::MintAllocation {
            key: [3; 32],
            per_epoch_micro: 12_345,
        }];
        let text = encode_genesis_text_with_allowances(&genesis, &allowances);
        assert_eq!(decode_genesis_text(&text), Some(genesis));
        assert_eq!(decode_mint_allowances_text(&text), Some(allowances));
        assert_eq!(decode_mint_allowances_text("# none\n"), Some(Vec::new()));
        assert!(decode_mint_allowances_text("mint-allowance zz 1").is_none());
        assert!(decode_mint_allowances_text("mint-allowance 00 1").is_none());
    }

    #[test]
    fn every_request_shape_round_trips() {
        let digest = [9u8; 32];
        for request in [
            ProcessRequest::Claim {
                network_id: [1; 32],
                digest,
                group: vec![
                    NullifierRecord::new(vec![3; 32], digest),
                    NullifierRecord::new(vec![4; 32], digest),
                ],
            },
            ProcessRequest::Genesis {
                network_id: [1; 32],
                allocation: ShieldedGenesisAllocation {
                    output: out(5),
                    amount_micro: 77,
                },
            },
            ProcessRequest::Mint {
                network_id: [1; 32],
                commitment: ShieldedGenesisAllocation {
                    output: out(6),
                    amount_micro: 88,
                },
            },
        ] {
            assert_eq!(ProcessRequest::decode(&request.encode()), Some(request));
        }
    }

    #[test]
    fn effects_round_trip_and_hostile_bytes_are_refused() {
        let effects = ShieldedClaimEffects {
            ring_members: vec![out(1), out(2)],
            outputs: vec![out(3)],
            fee_micro: 1_300,
        };
        let bytes = encode_effects(&effects);
        assert_eq!(decode_effects(&bytes), Some(effects));
        for cut in 0..bytes.len() {
            assert!(decode_effects(&bytes[..cut]).is_none());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_effects(&trailing).is_none());
        // A count claiming more outputs than the protocol allows.
        let mut big = vec![0, 0, 0, 1];
        big.extend_from_slice(&[0, 32]);
        big.extend_from_slice(&[1; 32]);
        big.extend_from_slice(&[0, 32]);
        big.extend_from_slice(&[2; 32]);
        big.extend_from_slice(&1_000u32.to_be_bytes());
        assert!(decode_effects(&big).is_none());
    }

    #[test]
    fn requests_with_unknown_tags_empty_groups_or_trailing_bytes_are_refused() {
        let mut bytes = ProcessRequest::Mint {
            network_id: [1; 32],
            commitment: ShieldedGenesisAllocation {
                output: out(6),
                amount_micro: 1,
            },
        }
        .encode();
        bytes.push(0);
        assert!(ProcessRequest::decode(&bytes).is_none());
        assert!(ProcessRequest::decode(&[9; 40]).is_none());
        let empty_group = ProcessRequest::Claim {
            network_id: [1; 32],
            digest: [2; 32],
            group: vec![],
        };
        assert!(ProcessRequest::decode(&empty_group.encode()).is_none());
        assert!(ProcessRequest::decode(&[]).is_none());
    }
}
