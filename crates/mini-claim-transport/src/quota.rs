use std::collections::BTreeMap;

/// Per-peer ceilings over one fixed window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    pub window_ms: u64,
    pub max_requests: u32,
    pub max_ids: u32,
    pub max_bytes: u64,
    /// Peers tracked at once; beyond this the least recently seen is forgotten
    /// (so the table itself cannot be grown without bound by many identities).
    pub max_tracked_peers: usize,
}

impl Default for QuotaLimits {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            max_requests: 30,
            max_ids: 600,
            max_bytes: 32 * 1024 * 1024,
            max_tracked_peers: 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaDenied {
    Requests,
    Ids,
    Bytes,
}

#[derive(Debug, Clone, Copy, Default)]
struct Usage {
    window_start_ms: u64,
    last_seen_ms: u64,
    requests: u32,
    ids: u32,
    bytes: u64,
}

/// Fixed-window usage per authenticated peer endpoint. Time is passed in, so
/// the policy is deterministic and testable.
#[derive(Debug, Default)]
pub struct ServeQuota {
    limits: QuotaLimits,
    peers: BTreeMap<[u8; 32], Usage>,
}

impl ServeQuota {
    pub fn new(limits: QuotaLimits) -> Self {
        Self {
            limits,
            peers: BTreeMap::new(),
        }
    }

    pub fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    fn usage_mut(&mut self, peer: [u8; 32], now_ms: u64) -> &mut Usage {
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.limits.max_tracked_peers {
            if let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, u)| u.last_seen_ms)
                .map(|(k, _)| *k)
            {
                self.peers.remove(&oldest);
            }
        }
        let window = self.limits.window_ms;
        let usage = self.peers.entry(peer).or_insert(Usage {
            window_start_ms: now_ms,
            ..Usage::default()
        });
        if now_ms.saturating_sub(usage.window_start_ms) >= window {
            *usage = Usage {
                window_start_ms: now_ms,
                ..Usage::default()
            };
        }
        usage.last_seen_ms = now_ms;
        usage
    }

    /// Count one request of `ids` ids, or say which ceiling it would break.
    /// A refused request is not counted.
    pub fn admit_request(
        &mut self,
        peer: [u8; 32],
        ids: usize,
        now_ms: u64,
    ) -> Result<(), QuotaDenied> {
        let limits = self.limits;
        let usage = self.usage_mut(peer, now_ms);
        if usage.bytes >= limits.max_bytes {
            return Err(QuotaDenied::Bytes);
        }
        if usage.requests >= limits.max_requests {
            return Err(QuotaDenied::Requests);
        }
        let ids = u32::try_from(ids).unwrap_or(u32::MAX);
        if usage.ids.saturating_add(ids) > limits.max_ids {
            return Err(QuotaDenied::Ids);
        }
        usage.requests += 1;
        usage.ids += ids;
        Ok(())
    }

    pub fn charge_bytes(&mut self, peer: [u8; 32], bytes: usize, now_ms: u64) {
        let usage = self.usage_mut(peer, now_ms);
        usage.bytes = usage.bytes.saturating_add(bytes as u64);
    }
}
