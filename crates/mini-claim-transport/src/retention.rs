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
}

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
    fn near_u64_max_heights_do_not_overflow() {
        let mut l = RetentionLedger::new(RetentionPolicy::new(u64::MAX).unwrap(), 4);
        l.record_finalized([id(1)], u64::MAX - 1).unwrap();
        assert!(l.expired(u64::MAX - 1).is_empty());
    }
}
