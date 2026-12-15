//! Moderation economics for one recipient's first-contact path (D-0777).
//!
//! **Local policy, experimental, unaudited, not consensus.** Everything here
//! decides only what *one recipient's device* (or a host acting for that
//! recipient) queues and what a host charges for carrying traffic. It never
//! removes, bans, deletes or excludes an account: the strongest effect on
//! any account is a **reach floor** (strictly positive) for strangers, and
//! contacts, grant holders, introduced senders and opted-in senders are never
//! dampened at all. No balance, deposit or payment enters any reach decision:
//! [`reach_factor`] takes no cost argument and [`HostingCostModel`] never
//! reads reach, so reach cannot be bought (P1, Directive 16; this crate links
//! no value crate and these are plain `u64` cost units).
//!
//! ## What is modelled
//!
//! 1. **Dampening from block/report signals** ([`ModerationState`]). A
//!    [`Signal`] is one block or report of one target by one reporter, tagged
//!    with the reporter's independence [`ClusterId`]. The cluster is an
//!    *input* the host derives (for example from invitation lineage); this
//!    crate does not know how to compute independence and cannot make a
//!    Sybil cluster costly by itself. Weight is decayed linearly over a
//!    window, multiplied by a reporter credibility, capped **per cluster**
//!    (so any number of accounts in one cluster contribute at most
//!    `per_cluster_cap`), and scaled down while fewer than `min_clusters`
//!    distinct clusters agree. Reach is `max(floor, 1 / (1 + effective / k))`,
//!    so a brigade controlling `C` clusters can never push reach below
//!    [`reach_lower_bound`], whatever its size.
//! 2. **Report-abuse dampening.** A reporter's signals beyond
//!    `reporter_rate_cap` per window count for nothing, one signal per
//!    (reporter, target) counts, and credibility `(corroborated + 1) /
//!    (filed + 2)` falls for a reporter whose reports other independent
//!    clusters do not corroborate.
//! 3. **Hosting cost surcharge** ([`HostingCostModel`]) that rises with the
//!    independent flag rate and is capped.
//! 4. **First-contact rate and cost** ([`FirstContactLimiter`]): a small free
//!    allowance, then a token bucket whose cost is the surcharge-scaled base.
//!
//! ## Honest limits
//!
//! Independence is only as good as the cluster function: an attacker who
//! really controls many independent clusters is limited only by the floor.
//! A per-identity limiter does nothing against fresh free identities. A brigade
//! can still raise a target's *hosting surcharge* up to the cap and push its
//! stranger reach down to the bound; it cannot exclude it. None of this is
//! field evidence.

use crate::{SenderId, Tick};
use std::collections::{BTreeMap, BTreeSet};

/// An independence class of reporters, derived by the host (not by this
/// crate). Reporters sharing a cluster are treated as one voice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClusterId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    Block,
    Report,
}

/// One block or report of `target` by `reporter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    pub reporter: SenderId,
    pub cluster: ClusterId,
    pub target: SenderId,
    pub kind: SignalKind,
    pub at: Tick,
}

#[derive(Debug, Clone)]
pub struct ModerationConfig {
    /// Signals older than this many ticks count for nothing; younger ones
    /// decay linearly to zero over it.
    pub window: Tick,
    /// Most effective weight any single cluster can contribute.
    pub per_cluster_cap: f64,
    /// Fewer distinct clusters than this scale the total down proportionally.
    pub min_clusters: usize,
    /// Effective weight at which reach halves (`k`).
    pub half_reach_at: f64,
    /// Reach never goes below this. Must be in `(0, 1]`.
    pub reach_floor: f64,
    /// Signals per reporter per window that count at all.
    pub reporter_rate_cap: usize,
    /// Other clusters needed to corroborate a report.
    pub corroboration_clusters: usize,
}

impl Default for ModerationConfig {
    fn default() -> Self {
        ModerationConfig {
            window: 200,
            per_cluster_cap: 2.0,
            min_clusters: 3,
            half_reach_at: 6.0,
            reach_floor: 0.05,
            reporter_rate_cap: 5,
            corroboration_clusters: 2,
        }
    }
}

impl ModerationConfig {
    pub fn is_valid(&self) -> bool {
        self.window > 0
            && self.per_cluster_cap > 0.0
            && self.min_clusters >= 1
            && self.half_reach_at > 0.0
            && self.reach_floor > 0.0
            && self.reach_floor <= 1.0
            && self.reporter_rate_cap >= 1
    }
}

/// The reach multiplier for a given effective signal weight. Takes no cost,
/// payment or identity argument: reach is a function of independent flags
/// only.
pub fn reach_factor(cfg: &ModerationConfig, effective: f64) -> f64 {
    let raw = 1.0 / (1.0 + effective.max(0.0) / cfg.half_reach_at);
    raw.max(cfg.reach_floor)
}

/// The least reach any adversary controlling `clusters` independent clusters
/// can force on a target, however many accounts it runs.
pub fn reach_lower_bound(cfg: &ModerationConfig, clusters: usize) -> f64 {
    reach_factor(cfg, clusters as f64 * cfg.per_cluster_cap)
}

/// What the stranger gate decided for one message. `Dampened` is not
/// rejection of the account: the same sender reaches contacts and any
/// recipient who opted it in, and may try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Pass,
    Dampened,
}

type ClusterCache = BTreeMap<SenderId, BTreeSet<ClusterId>>;

#[derive(Debug, Default)]
pub struct ModerationState {
    cfg: ModerationConfig,
    /// One signal per (reporter, target); the latest wins.
    signals: BTreeMap<(SenderId, SenderId), Signal>,
    /// The same signals keyed (target, reporter), for per-target scans.
    by_target: BTreeMap<(SenderId, SenderId), Signal>,
    opted_in: BTreeSet<SenderId>,
}

impl ModerationState {
    pub fn new(cfg: ModerationConfig) -> Option<Self> {
        cfg.is_valid().then(|| ModerationState {
            cfg,
            signals: BTreeMap::new(),
            by_target: BTreeMap::new(),
            opted_in: BTreeSet::new(),
        })
    }

    pub fn config(&self) -> &ModerationConfig {
        &self.cfg
    }

    pub fn record(&mut self, signal: Signal) {
        self.signals
            .insert((signal.reporter, signal.target), signal);
        self.by_target
            .insert((signal.target, signal.reporter), signal);
    }

    /// The recipient opts a sender back in to full reach (the opt-in path).
    pub fn opt_in(&mut self, sender: SenderId) {
        self.opted_in.insert(sender);
    }

    pub fn opt_out(&mut self, sender: &SenderId) {
        self.opted_in.remove(sender);
    }

    fn is_live(&self, s: &Signal, now: Tick) -> bool {
        s.at <= now && now - s.at < self.cfg.window
    }

    fn live_for_target<'a>(
        &'a self,
        target: &SenderId,
        now: Tick,
    ) -> impl Iterator<Item = &'a Signal> + 'a {
        self.by_target
            .range((*target, SenderId([0; 32]))..=(*target, SenderId([0xFF; 32])))
            .map(|(_, s)| s)
            .filter(move |s| self.is_live(s, now))
    }

    /// Signals of this reporter that count, oldest first, up to the rate cap.
    fn counted_for_reporter(&self, reporter: &SenderId, now: Tick) -> Vec<&Signal> {
        let mut v: Vec<&Signal> = self
            .signals
            .range((*reporter, SenderId([0; 32]))..=(*reporter, SenderId([0xFF; 32])))
            .map(|(_, s)| s)
            .filter(|s| self.is_live(s, now))
            .collect();
        v.sort_by_key(|s| (s.at, s.target));
        v.truncate(self.cfg.reporter_rate_cap);
        v
    }

    fn corroborated(&self, s: &Signal, now: Tick, cache: &mut ClusterCache) -> bool {
        let clusters = cache.entry(s.target).or_insert_with(|| {
            self.live_for_target(&s.target, now)
                .map(|o| o.cluster)
                .collect()
        });
        let others = clusters.len() - usize::from(clusters.contains(&s.cluster));
        others >= self.cfg.corroboration_clusters
    }

    /// `(corroborated + 1) / (filed + 2)` over the reporter's counted signals.
    pub fn credibility(&self, reporter: &SenderId, now: Tick) -> f64 {
        self.credibility_cached(reporter, now, &mut ClusterCache::new())
    }

    fn credibility_cached(&self, reporter: &SenderId, now: Tick, cache: &mut ClusterCache) -> f64 {
        let counted = self.counted_for_reporter(reporter, now);
        let filed = counted.len() as f64;
        let ok = counted
            .iter()
            .filter(|s| self.corroborated(s, now, cache))
            .count() as f64;
        (ok + 1.0) / (filed + 2.0)
    }

    /// Effective independent weight against `target` now.
    pub fn effective_weight(&self, target: &SenderId, now: Tick) -> f64 {
        let w = self.cfg.window as f64;
        let mut per_cluster: BTreeMap<ClusterId, f64> = BTreeMap::new();
        let mut cache = ClusterCache::new();
        let reporters: BTreeSet<SenderId> = self
            .live_for_target(target, now)
            .map(|s| s.reporter)
            .collect();
        for r in reporters {
            let counted = self.counted_for_reporter(&r, now);
            let Some(sig) = counted.iter().find(|s| &s.target == target) else {
                continue; // beyond the reporter's rate cap
            };
            let age = (now - sig.at) as f64;
            let decay = 1.0 - age / w;
            let cred = self.credibility_cached(&r, now, &mut cache);
            *per_cluster.entry(sig.cluster).or_insert(0.0) += decay * cred;
        }
        let mut total = 0.0;
        let mut clusters = 0usize;
        for v in per_cluster.values() {
            let v = v.min(self.cfg.per_cluster_cap);
            if v > 0.0 {
                clusters += 1;
                total += v;
            }
        }
        if clusters < self.cfg.min_clusters {
            total *= clusters as f64 / self.cfg.min_clusters as f64;
        }
        total
    }

    /// Stranger reach for `target` now, in `[reach_floor, 1]`.
    pub fn reach(&self, target: &SenderId, now: Tick) -> f64 {
        if self.opted_in.contains(target) {
            return 1.0;
        }
        reach_factor(&self.cfg, self.effective_weight(target, now))
    }

    /// Decide one stranger message. `roll` is a caller-supplied uniform
    /// sample in `[0, 1)` so the decision is deterministic and testable.
    /// Contacts, grant holders and introduced senders must not be passed
    /// through this gate at all; it is for the open lane only.
    pub fn gate_stranger(&self, target: &SenderId, now: Tick, roll: f64) -> Gate {
        if roll < self.reach(target, now) {
            Gate::Pass
        } else {
            Gate::Dampened
        }
    }
}

/// Hosting cost surcharge in abstract cost units. Reads only the flag rate;
/// never reach, and reach never reads it.
#[derive(Debug, Clone)]
pub struct HostingCostModel {
    pub base_cost: u64,
    /// Flags per 100 contacts reached that cost nothing extra.
    pub free_rate: f64,
    /// Added multiplier per flag-per-100 above `free_rate`.
    pub slope: f64,
    pub max_multiplier: f64,
}

impl Default for HostingCostModel {
    fn default() -> Self {
        HostingCostModel {
            base_cost: 10,
            free_rate: 1.0,
            slope: 0.5,
            max_multiplier: 10.0,
        }
    }
}

impl HostingCostModel {
    /// `effective` flag weight against a sender over `contacts_reached`
    /// distinct recipients.
    pub fn multiplier(&self, effective: f64, contacts_reached: u64) -> f64 {
        let rate = 100.0 * effective.max(0.0) / contacts_reached.max(1) as f64;
        (1.0 + self.slope * (rate - self.free_rate).max(0.0)).min(self.max_multiplier)
    }

    pub fn cost(&self, effective: f64, contacts_reached: u64) -> u64 {
        (self.base_cost as f64 * self.multiplier(effective, contacts_reached)).ceil() as u64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstContactDenied {
    /// Out of tokens until the bucket refills.
    RateLimited,
}

/// Rate and cost for unsolicited first contact by one sender identity: a free
/// allowance, then a token bucket, with the per-contact cost scaled by the
/// hosting surcharge. A genuine newcomer sending a handful of first contacts
/// pays nothing.
#[derive(Debug, Clone)]
pub struct FirstContactLimiter {
    pub free_allowance: u32,
    pub capacity: u32,
    pub refill_every: Tick,
    state: BTreeMap<SenderId, (u32, u32, Tick)>, // (free used, tokens, last refill)
}

impl FirstContactLimiter {
    pub fn new(free_allowance: u32, capacity: u32, refill_every: Tick) -> Self {
        FirstContactLimiter {
            free_allowance,
            capacity: capacity.max(1),
            refill_every: refill_every.max(1),
            state: BTreeMap::new(),
        }
    }

    /// Charge one first contact. Returns the cost units owed.
    pub fn charge(
        &mut self,
        sender: SenderId,
        now: Tick,
        model: &HostingCostModel,
        multiplier: f64,
    ) -> Result<u64, FirstContactDenied> {
        let cap = self.capacity;
        let every = self.refill_every;
        let free = self.free_allowance;
        let e = self.state.entry(sender).or_insert((0, cap, now));
        let refills = ((now.saturating_sub(e.2)) / every) as u32;
        if refills > 0 {
            e.1 = (e.1 + refills).min(cap);
            e.2 += refills as u64 * every;
        }
        if e.0 < free {
            e.0 += 1;
            return Ok(0);
        }
        if e.1 == 0 {
            return Err(FirstContactDenied::RateLimited);
        }
        e.1 -= 1;
        Ok((model.base_cost as f64 * multiplier.max(1.0)).ceil() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> SenderId {
        SenderId([n; 32])
    }
    fn sig(reporter: u8, cluster: u64, target: u8, at: Tick) -> Signal {
        Signal {
            reporter: id(reporter),
            cluster: ClusterId(cluster),
            target: id(target),
            kind: SignalKind::Report,
            at,
        }
    }

    #[test]
    fn invalid_config_is_refused_and_floor_is_positive() {
        let bad = ModerationConfig {
            reach_floor: 0.0,
            ..Default::default()
        };
        assert!(ModerationState::new(bad).is_none());
        let cfg = ModerationConfig::default();
        assert!(reach_factor(&cfg, 1e12) >= cfg.reach_floor);
        assert!(cfg.reach_floor > 0.0);
    }

    #[test]
    fn many_accounts_in_one_cluster_count_as_one_capped_voice() {
        let mut m = ModerationState::new(ModerationConfig::default()).unwrap();
        for r in 0..200u8 {
            m.record(sig(r, 1, 250, 0));
        }
        let cfg = m.config().clone();
        assert!(m.effective_weight(&id(250), 0) <= cfg.per_cluster_cap);
        assert!(m.reach(&id(250), 0) >= reach_lower_bound(&cfg, 1));
    }

    #[test]
    fn independent_clusters_do_dampen_and_decay_restores_reach() {
        let mut m = ModerationState::new(ModerationConfig::default()).unwrap();
        for c in 0..6u8 {
            m.record(sig(c, c as u64, 250, 0));
        }
        let early = m.reach(&id(250), 1);
        assert!(early < 0.9, "{early}");
        let late = m.reach(&id(250), 10_000);
        assert_eq!(late, 1.0);
    }

    #[test]
    fn opt_in_restores_full_reach_for_that_recipient() {
        let mut m = ModerationState::new(ModerationConfig::default()).unwrap();
        for c in 0..20u8 {
            m.record(sig(c, c as u64, 250, 0));
        }
        assert!(m.reach(&id(250), 1) < 0.5);
        m.opt_in(id(250));
        assert_eq!(m.reach(&id(250), 1), 1.0);
        m.opt_out(&id(250));
        assert!(m.reach(&id(250), 1) < 0.5);
    }

    #[test]
    fn a_reporter_over_its_rate_cap_stops_counting() {
        let cfg = ModerationConfig {
            reporter_rate_cap: 2,
            min_clusters: 1,
            ..Default::default()
        };
        let mut m = ModerationState::new(cfg).unwrap();
        for t in 0..10u8 {
            m.record(sig(1, 1, 100 + t, t as u64));
        }
        let counted = (100..110u8)
            .filter(|t| m.effective_weight(&id(*t), 20) > 0.0)
            .count();
        assert_eq!(counted, 2);
    }

    #[test]
    fn uncorroborated_reporters_lose_credibility_corroborated_keep_it() {
        let mut m = ModerationState::new(ModerationConfig::default()).unwrap();
        // Reporter 1 files five lone reports; reporter 2's report is
        // corroborated by two other clusters.
        for t in 0..5u8 {
            m.record(sig(1, 1, 100 + t, 0));
        }
        m.record(sig(2, 2, 200, 0));
        m.record(sig(3, 3, 200, 0));
        m.record(sig(4, 4, 200, 0));
        assert!(m.credibility(&id(1), 1) < m.credibility(&id(2), 1));
    }

    #[test]
    fn surcharge_rises_with_flag_rate_is_capped_and_reads_no_reach() {
        let model = HostingCostModel::default();
        let calm = model.multiplier(0.5, 100);
        let hot = model.multiplier(30.0, 100);
        let mad = model.multiplier(1e9, 100);
        assert_eq!(calm, 1.0);
        assert!(hot > calm);
        assert_eq!(mad, model.max_multiplier);
        // A mass sender with few flags per contact stays cheap.
        assert_eq!(model.multiplier(5.0, 100_000), 1.0);
    }

    #[test]
    fn first_contact_is_free_for_a_newcomer_then_limited_then_costly() {
        let model = HostingCostModel::default();
        let mut l = FirstContactLimiter::new(3, 2, 10);
        let s = id(9);
        for _ in 0..3 {
            assert_eq!(l.charge(s, 0, &model, 1.0), Ok(0));
        }
        assert_eq!(l.charge(s, 0, &model, 1.0), Ok(10));
        assert_eq!(l.charge(s, 0, &model, 4.0), Ok(40));
        assert_eq!(
            l.charge(s, 0, &model, 1.0),
            Err(FirstContactDenied::RateLimited)
        );
        assert_eq!(l.charge(s, 10, &model, 1.0), Ok(10));
    }
}
