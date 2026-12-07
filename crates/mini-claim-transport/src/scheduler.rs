use std::collections::{BTreeMap, BTreeSet};

use mini_shielded_verify::exchange::{ClaimRequest, IngestReport, MAX_REQUEST_IDS};

const MAGIC: &[u8] = b"mininet/claim-transport/pending/v1\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerPolicy {
    /// Claims tracked as wanted at once.
    pub max_pending: usize,
    /// How long an asked-for claim is reserved for one peer before another may
    /// be asked (a peer that never answers must not stall a claim forever).
    pub lease_ms: u64,
    /// Misbehaviours or failures before a peer is not asked again for a while.
    pub max_strikes: u32,
    pub ban_ms: u64,
    /// Peers remembered; the oldest is forgotten past this.
    pub max_peers: usize,
}

impl Default for SchedulerPolicy {
    fn default() -> Self {
        Self {
            max_pending: 4096,
            lease_ms: 15_000,
            max_strikes: 3,
            ban_ms: 10 * 60_000,
            max_peers: 256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerError {
    Malformed,
    TooMany,
}

#[derive(Debug, Default)]
struct Want {
    /// Peers that were asked and did not deliver this claim.
    tried: BTreeSet<[u8; 32]>,
    lease: Option<([u8; 32], u64)>,
}

#[derive(Debug, Default, Clone, Copy)]
struct PeerState {
    strikes: u32,
    banned_until_ms: u64,
    last_seen_ms: u64,
}

/// Tracks claim ids a node still needs and plans who to ask for what.
///
/// It never sees claim bytes. A peer that withholds is remembered per claim, so
/// the same peer is not asked again for it; a peer that sends unsolicited or
/// unparseable claims, or fails mid-exchange, takes a strike and is eventually
/// set aside. A claim is reported unavailable only when *every* peer the caller
/// currently considers reachable has been tried for it -- never on one peer's
/// say-so.
#[derive(Debug, Default)]
pub struct ClaimFetchScheduler {
    policy: SchedulerPolicy,
    pending: BTreeMap<[u8; 32], Want>,
    peers: BTreeMap<[u8; 32], PeerState>,
}

impl ClaimFetchScheduler {
    pub fn new(policy: SchedulerPolicy) -> Self {
        Self {
            policy,
            pending: BTreeMap::new(),
            peers: BTreeMap::new(),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_pending(&self, id: &[u8; 32]) -> bool {
        self.pending.contains_key(id)
    }

    /// Start wanting these claims. Returns how many were newly tracked; ids
    /// beyond `max_pending` are not tracked (the caller keeps them and retries).
    pub fn want(&mut self, ids: impl IntoIterator<Item = [u8; 32]>) -> usize {
        let mut added = 0;
        for id in ids {
            if self.pending.contains_key(&id) {
                continue;
            }
            if self.pending.len() >= self.policy.max_pending {
                break;
            }
            self.pending.insert(id, Want::default());
            added += 1;
        }
        added
    }

    /// Stop wanting claims that arrived another way (or are no longer needed).
    pub fn satisfied(&mut self, ids: impl IntoIterator<Item = [u8; 32]>) {
        for id in ids {
            self.pending.remove(&id);
        }
    }

    pub fn is_banned(&self, peer: &[u8; 32], now_ms: u64) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|p| p.banned_until_ms > now_ms)
    }

    /// The next request to send `peer`, or `None` if it is set aside or there
    /// is nothing it has not already been asked for. The chosen claims are
    /// leased to this peer until the lease expires or an outcome is recorded.
    pub fn next_request(
        &mut self,
        peer: [u8; 32],
        now_ms: u64,
        max_ids: usize,
    ) -> Option<ClaimRequest> {
        if self.is_banned(&peer, now_ms) {
            return None;
        }
        let limit = max_ids.min(MAX_REQUEST_IDS);
        let lease_until = now_ms.saturating_add(self.policy.lease_ms);
        let mut chosen = Vec::new();
        for (id, want) in self.pending.iter_mut() {
            if chosen.len() >= limit {
                break;
            }
            if want.tried.contains(&peer) {
                continue;
            }
            if let Some((holder, until)) = want.lease {
                if until > now_ms && holder != peer {
                    continue;
                }
            }
            want.lease = Some((peer, lease_until));
            chosen.push(*id);
        }
        if chosen.is_empty() {
            return None;
        }
        self.touch_peer(peer, now_ms);
        ClaimRequest::new(chosen).ok()
    }

    fn touch_peer(&mut self, peer: [u8; 32], now_ms: u64) {
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.policy.max_peers {
            if let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, p)| p.last_seen_ms)
                .map(|(k, _)| *k)
            {
                self.peers.remove(&oldest);
                // Forget it everywhere, so per-claim history stays within the
                // `max_peers` bound however many endpoints come and go.
                for want in self.pending.values_mut() {
                    want.tried.remove(&oldest);
                }
            }
        }
        self.peers.entry(peer).or_default().last_seen_ms = now_ms;
    }

    fn strike(&mut self, peer: [u8; 32], now_ms: u64) {
        self.touch_peer(peer, now_ms);
        let state = self.peers.entry(peer).or_default();
        state.strikes += 1;
        if state.strikes >= self.policy.max_strikes {
            state.banned_until_ms = now_ms.saturating_add(self.policy.ban_ms);
            state.strikes = 0;
        }
    }

    /// Record a completed exchange. Delivered claims stop being wanted;
    /// withheld ones remember this peer; unsolicited or refused bytes are a
    /// strike against it.
    pub fn record_report(
        &mut self,
        peer: [u8; 32],
        request: &ClaimRequest,
        report: &IngestReport,
        now_ms: u64,
    ) {
        for id in &report.stored {
            self.pending.remove(id);
        }
        // Tracked before it is written into any claim's history, so the
        // history only ever names tracked peers (see `touch_peer`).
        self.touch_peer(peer, now_ms);
        // `report.local_full` ids are deliberately left alone: the peer
        // delivered them and only our own pool was full, so they are neither
        // withheld nor a strike. Their lease is released below and they are
        // asked for again once the host has freed space.
        for id in &report.still_missing {
            if let Some(want) = self.pending.get_mut(id) {
                want.tried.insert(peer);
                want.lease = None;
            }
        }
        // Anything leased to this peer for this request is released.
        for id in request.ids() {
            if let Some(want) = self.pending.get_mut(id) {
                if matches!(want.lease, Some((holder, _)) if holder == peer) {
                    want.lease = None;
                }
            }
        }
        if report.unsolicited > 0 || report.refused > 0 {
            self.strike(peer, now_ms);
        }
    }

    /// Record that the exchange itself failed (connection dropped, bad frame,
    /// quota refusal). The claims are released for someone else and the peer
    /// takes a strike; they are not marked as withheld, because nothing was
    /// learned about what the peer holds.
    pub fn record_failure(&mut self, peer: [u8; 32], request: &ClaimRequest, now_ms: u64) {
        for id in request.ids() {
            if let Some(want) = self.pending.get_mut(id) {
                if matches!(want.lease, Some((holder, _)) if holder == peer) {
                    want.lease = None;
                }
            }
        }
        self.strike(peer, now_ms);
    }

    /// Claims that every peer in `reachable` has been asked for and did not
    /// deliver. Empty `reachable` reports nothing: with nobody to ask, nothing
    /// has been learned.
    pub fn unavailable(&self, reachable: &[[u8; 32]]) -> Vec<[u8; 32]> {
        if reachable.is_empty() {
            return Vec::new();
        }
        self.pending
            .iter()
            .filter(|(_, want)| reachable.iter().all(|p| want.tried.contains(p)))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Forget who withheld what, e.g. after the peer set changed or time
    /// passed. The wanted set is kept.
    pub fn reset_tried(&mut self) {
        for want in self.pending.values_mut() {
            want.tried.clear();
            want.lease = None;
        }
    }

    /// Serialize the wanted ids. Peer history and leases are deliberately not
    /// saved: after a restart every peer gets a fresh chance.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(self.pending.len() as u32).to_be_bytes());
        for id in self.pending.keys() {
            out.extend_from_slice(id);
        }
        out
    }

    pub fn decode(bytes: &[u8], policy: SchedulerPolicy) -> Result<Self, SchedulerError> {
        let rest = bytes.strip_prefix(MAGIC).ok_or(SchedulerError::Malformed)?;
        let (count, mut body) = rest.split_at_checked(4).ok_or(SchedulerError::Malformed)?;
        let count = u32::from_be_bytes(count.try_into().expect("4 bytes")) as usize;
        if count > policy.max_pending {
            return Err(SchedulerError::TooMany);
        }
        if body.len() != count * 32 {
            return Err(SchedulerError::Malformed);
        }
        let mut scheduler = Self::new(policy);
        let mut previous: Option<[u8; 32]> = None;
        while !body.is_empty() {
            let (id, tail) = body.split_at(32);
            let id: [u8; 32] = id.try_into().expect("32 bytes");
            if previous.is_some_and(|p| p >= id) {
                return Err(SchedulerError::Malformed);
            }
            previous = Some(id);
            scheduler.pending.insert(id, Want::default());
            body = tail;
        }
        Ok(scheduler)
    }
}
