//! Retention of claim evidence tied to finality depth.
//!
//! `ClaimEvidencePoolV3::prune_except` is only a primitive: the pool cannot
//! know which claims a block still needs. This ledger supplies the missing
//! policy for the one case that is safe to decide locally: a claim that the
//! chain has **finalized** at height `h` is no longer needed to verify
//! anything new once the finalized tip is `depth` blocks past `h`, so its
//! evidence may be dropped.
//!
//! What it deliberately does not do:
//!
//! * It never drops a claim it was not told was finalized. Evidence for
//!   unfinalized, in-flight or merely fetched claims is always kept, so a
//!   validator can still be asked to vote on a block that names them.
//! * It is local policy, not consensus. A node that prunes early can still
//!   re-fetch a pruned claim from a peer that kept it; a node that prunes late
//!   only spends disk. Nothing here changes what is valid.
//! * It does not say what `depth` should be. That is a host choice (a syncing
//!   peer may ask for older claims; an archive node may choose never to prune).

use std::collections::BTreeMap;

use mini_shielded_verify::{ClaimEvidencePoolV3, PruneReport};

/// A finite, host-chosen retention depth in blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Keep evidence for a finalized claim until the finalized tip is at least
    /// this many blocks past the block that finalized it. Zero is refused: it
    /// would drop evidence the moment it is finalized.
    depth: u64,
}

impl RetentionPolicy {
    /// `None` for a zero depth.
    pub fn new(depth: u64) -> Option<Self> {
        (depth > 0).then_some(Self { depth })
    }

    pub fn depth(&self) -> u64 {
        self.depth
    }
}

/// Which claims are finalized and at what height, and the pruning decision
/// derived from that. Memory is one `(id, height)` pair per not-yet-pruned
/// finalized claim, bounded by `max_tracked`.
#[derive(Debug)]
pub struct RetentionLedger {
    policy: RetentionPolicy,
    max_tracked: usize,
    finalized_at: BTreeMap<[u8; 32], u64>,
}

/// Why a claim was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionError {
    /// The ledger already tracks its maximum number of finalized claims; prune
    /// first. The claim stays in the pool (nothing is lost), it is simply not
    /// eligible for pruning until there is room.
    LedgerFull,
    /// Saved bytes that do not parse as a ledger (wrong magic, length, order).
    Malformed,
    /// Saved state holds more entries than this host's `max_tracked`.
    TooMany,
}

const MAGIC: &[u8] = b"MNRL1";

impl RetentionLedger {
    pub fn new(policy: RetentionPolicy, max_tracked: usize) -> Self {
        Self {
            policy,
            max_tracked,
            finalized_at: BTreeMap::new(),
        }
    }

    pub fn tracked_len(&self) -> usize {
        self.finalized_at.len()
    }

    /// Record that `ids` were finalized in the block at `height`. The earliest
    /// recorded height wins for a repeated id, so a replayed notification can
    /// never extend a claim's retention. Returns how many were newly tracked.
    pub fn record_finalized(
        &mut self,
        ids: impl IntoIterator<Item = [u8; 32]>,
        height: u64,
    ) -> Result<usize, RetentionError> {
        let mut added = 0;
        for id in ids {
            if let Some(existing) = self.finalized_at.get_mut(&id) {
                // The earliest height wins whatever order notifications
                // arrive in, so a replay can shorten but never extend retention.
                *existing = (*existing).min(height);
                continue;
            }
            if self.finalized_at.len() >= self.max_tracked {
                return Err(RetentionError::LedgerFull);
            }
            self.finalized_at.insert(id, height);
            added += 1;
        }
        Ok(added)
    }

    /// Serialize the finalized-height records so retention survives a restart.
    /// Ids are written in ascending order, which `decode` requires.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(self.finalized_at.len() as u32).to_be_bytes());
        for (id, height) in &self.finalized_at {
            out.extend_from_slice(id);
            out.extend_from_slice(&height.to_be_bytes());
        }
        out
    }

    /// Rebuild a ledger from [`Self::encode`] output under this host's policy
    /// and bound. Refuses (never truncates) anything malformed, out of order
    /// or over `max_tracked`: a damaged file means "nothing is pruned until
    /// finalization is reported again", which is the safe direction.
    pub fn decode(
        bytes: &[u8],
        policy: RetentionPolicy,
        max_tracked: usize,
    ) -> Result<Self, RetentionError> {
        const ENTRY: usize = 32 + 8;
        let rest = bytes.strip_prefix(MAGIC).ok_or(RetentionError::Malformed)?;
        let (count, mut body) = rest.split_at_checked(4).ok_or(RetentionError::Malformed)?;
        let count = u32::from_be_bytes(count.try_into().expect("4 bytes")) as usize;
        if count > max_tracked {
            return Err(RetentionError::TooMany);
        }
        if count.checked_mul(ENTRY) != Some(body.len()) {
            return Err(RetentionError::Malformed);
        }
        let mut ledger = Self::new(policy, max_tracked);
        let mut previous: Option<[u8; 32]> = None;
        while !body.is_empty() {
            let (entry, tail) = body.split_at(ENTRY);
            let id: [u8; 32] = entry[..32].try_into().expect("32 bytes");
            let height = u64::from_be_bytes(entry[32..].try_into().expect("8 bytes"));
            if previous.is_some_and(|p| p >= id) {
                return Err(RetentionError::Malformed);
            }
            previous = Some(id);
            ledger.finalized_at.insert(id, height);
            body = tail;
        }
        Ok(ledger)
    }

    /// Ids whose retention has run out at `finalized_tip`.
    pub fn expired(&self, finalized_tip: u64) -> Vec<[u8; 32]> {
        self.finalized_at
            .iter()
            .filter(|(_, h)| h.saturating_add(self.policy.depth) <= finalized_tip)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Drop expired evidence from `pool` and forget it here. Only ids this
    /// ledger was told were finalized can be dropped; everything else in the
    /// pool is kept. Call `pool.save` afterwards to make it durable.
    pub fn prune(&mut self, pool: &ClaimEvidencePoolV3, finalized_tip: u64) -> PruneReport {
        let expired: std::collections::BTreeSet<[u8; 32]> =
            self.expired(finalized_tip).into_iter().collect();
        if expired.is_empty() {
            return PruneReport::default();
        }
        // Remove exactly the expired ids under one lock: no snapshot of the
        // rest of the pool, so a claim fetched meanwhile cannot be swept away.
        let report = pool.remove_ids(&expired);
        for id in &expired {
            self.finalized_at.remove(id);
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn zero_depth_is_refused() {
        assert!(RetentionPolicy::new(0).is_none());
        assert_eq!(RetentionPolicy::new(5).unwrap().depth(), 5);
    }

    #[test]
    fn a_claim_expires_exactly_depth_blocks_after_finalization() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(10).unwrap(), 100);
        l.record_finalized([id(1)], 100).unwrap();
        assert!(l.expired(109).is_empty());
        assert_eq!(l.expired(110), vec![id(1)]);
    }

    #[test]
    fn a_replayed_finalization_cannot_extend_retention() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(10).unwrap(), 100);
        assert_eq!(l.record_finalized([id(1)], 100).unwrap(), 1);
        assert_eq!(l.record_finalized([id(1)], 500).unwrap(), 0);
        assert_eq!(l.expired(110), vec![id(1)]);
    }

    #[test]
    fn an_out_of_order_earlier_height_shortens_retention() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(10).unwrap(), 100);
        l.record_finalized([id(1)], 500).unwrap();
        l.record_finalized([id(1)], 100).unwrap();
        assert_eq!(l.expired(110), vec![id(1)]);
        assert_eq!(l.tracked_len(), 1);
    }

    #[test]
    fn the_ledger_is_bounded_and_refuses_when_full() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(1).unwrap(), 2);
        l.record_finalized([id(1), id(2)], 1).unwrap();
        assert_eq!(
            l.record_finalized([id(3)], 1),
            Err(RetentionError::LedgerFull)
        );
        // An id already tracked is not a new entry even when full.
        assert_eq!(l.record_finalized([id(1)], 9).unwrap(), 0);
    }

    #[test]
    fn a_saved_ledger_round_trips_and_keeps_its_retention() {
        let policy = RetentionPolicy::new(10).unwrap();
        let mut l = RetentionLedger::new(policy, 100);
        l.record_finalized([id(3), id(1), id(2)], 100).unwrap();
        l.record_finalized([id(9)], 7).unwrap();
        let back = RetentionLedger::decode(&l.encode(), policy, 100).unwrap();
        assert_eq!(back.tracked_len(), 4);
        assert_eq!(back.expired(110), l.expired(110));
        assert_eq!(back.expired(17), vec![id(9)]);
    }

    #[test]
    fn damaged_or_oversized_saved_state_is_refused_not_truncated() {
        let policy = RetentionPolicy::new(10).unwrap();
        let mut l = RetentionLedger::new(policy, 100);
        l.record_finalized([id(1), id(2)], 5).unwrap();
        let good = l.encode();
        // Wrong magic, truncation, trailing bytes.
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert_eq!(
            RetentionLedger::decode(&bad, policy, 100).err(),
            Some(RetentionError::Malformed)
        );
        assert_eq!(
            RetentionLedger::decode(&good[..good.len() - 1], policy, 100).err(),
            Some(RetentionError::Malformed)
        );
        let mut long = good.clone();
        long.push(0);
        assert_eq!(
            RetentionLedger::decode(&long, policy, 100).err(),
            Some(RetentionError::Malformed)
        );
        // More entries than this host allows.
        assert_eq!(
            RetentionLedger::decode(&good, policy, 1).err(),
            Some(RetentionError::TooMany)
        );
        // A claimed count that would overflow the length check.
        let mut huge = MAGIC.to_vec();
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(RetentionLedger::decode(&huge, policy, usize::MAX).is_err());
        // Out-of-order ids are refused.
        let mut swapped = MAGIC.to_vec();
        swapped.extend_from_slice(&2u32.to_be_bytes());
        for n in [2u8, 1u8] {
            swapped.extend_from_slice(&[n; 32]);
            swapped.extend_from_slice(&5u64.to_be_bytes());
        }
        assert_eq!(
            RetentionLedger::decode(&swapped, policy, 100).err(),
            Some(RetentionError::Malformed)
        );
    }

    #[test]
    fn near_u64_max_heights_do_not_overflow() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(u64::MAX).unwrap(), 4);
        l.record_finalized([id(1)], u64::MAX - 1).unwrap();
        assert!(l.expired(u64::MAX - 1).is_empty());
    }
}
