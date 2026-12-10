//! Welcome desks: optional, recipient-selected, budgeted introducers for
//! senders who have no introducer, no pass and a weak device (D-0781).
//!
//! **What a desk is.** A recipient (or a community it belongs to) may *select*
//! a small number of desks. A sender with nothing else sends a request to a
//! desk; people who staff the desk screen requests from a bounded queue and
//! admit or decline each one; an admitted sender receives a [`DeskGrant`]: a
//! limited, single-use, expiring introduction to **one recipient scope**. At the
//! recipient the grant is an ordinary [`crate::Credential::Introduced`] under the
//! desk's registered introducer budget, so it lands in the bounded invited
//! lane and the recipient's own limits still apply.
//!
//! **What a desk is not.** A grant carries **no account status and no governance
//! authority**: [`DeskGrant`] has no field that could express either, a desk
//! cannot ban, rank or vouch an identity for anything but this one introduction,
//! and a declined sender is not excluded from anything: the open lane and every
//! other path remain. Nothing is bought: the desk's budget is a count of
//! introductions per window, not a price, and a desk grant is not a purchasable
//! reach.
//!
//! **Costs, modelled honestly.** The queue is bounded (a flood fills it and
//! further requests are refused, which is a denial of service on the desk, not
//! on the recipient); staff screen a fixed number of requests per tick; the
//! per-window budget caps introductions however good the screening; an
//! over-issuing desk admits everyone it can, up to its budget, and that budget
//! is the most damage it can do to this recipient; an unavailable desk answers
//! nothing. Screening itself is a human judgement supplied by the caller (a
//! typed [`Screening`]); this crate does not decide who is genuine.
//!
//! Not built: how desks are discovered, how staff are paid or recognised, how
//! a desk's own abuse intake is moderated beyond its queue and budget, and any
//! networked runtime. A model, not field evidence.

use crate::{SenderId, Tick};
use std::collections::VecDeque;

/// A desk's configuration. Every bound is explicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeskSpec {
    /// Introductions the desk may issue per window (its budget).
    pub budget_per_window: u32,
    /// Window length in ticks.
    pub window: Tick,
    /// Requests the staff can screen per tick (their capacity).
    pub staff_per_tick: u32,
    /// Most requests waiting at once; further requests are refused.
    pub queue_cap: usize,
    /// How long an issued grant stays valid.
    pub grant_valid_ticks: Tick,
}

impl DeskSpec {
    pub fn is_valid(&self) -> bool {
        self.budget_per_window > 0
            && self.window > 0
            && self.staff_per_tick > 0
            && self.queue_cap > 0
            && self.grant_valid_ticks > 0
    }
}

/// A limited introduction to one recipient scope. It has no status, rank or
/// authority field by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeskGrant {
    pub desk: SenderId,
    pub holder: SenderId,
    pub expires_at: Tick,
}

/// The staff's decision on one request: the typed domain in which a person
/// exercises the desk's one power.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screening {
    Admit,
    Decline,
}

/// What happened to a submitted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submitted {
    Queued,
    /// The bounded queue is full; the sender may try again.
    QueueFull,
}

/// What screening one request produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screened {
    Issued(DeskGrant),
    Declined(SenderId),
    /// Admitted, but the desk's budget for this window is spent.
    BudgetSpent(SenderId),
}

/// Workload and abuse counters, for the desk's own accounting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeskStats {
    pub requests: u64,
    pub queue_full: u64,
    pub screened: u64,
    pub issued: u64,
    pub declined: u64,
    pub budget_refused: u64,
    pub max_queue: usize,
}

#[derive(Debug)]
pub struct WelcomeDesk {
    id: SenderId,
    spec: DeskSpec,
    queue: VecDeque<SenderId>,
    issued_in_window: u32,
    window_end: Tick,
    stats: DeskStats,
}

impl WelcomeDesk {
    pub fn new(id: SenderId, spec: DeskSpec) -> Option<Self> {
        spec.is_valid().then(|| WelcomeDesk {
            id,
            window_end: spec.window,
            spec,
            queue: VecDeque::new(),
            issued_in_window: 0,
            stats: DeskStats::default(),
        })
    }

    pub fn id(&self) -> SenderId {
        self.id
    }

    pub fn spec(&self) -> &DeskSpec {
        &self.spec
    }

    pub fn stats(&self) -> &DeskStats {
        &self.stats
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Whether the queue is full right now. A saturated desk cannot take
    /// genuine requests (a flood has filled it); a recipient should not rely on
    /// it and may deselect it. This is an observation, not a penalty.
    pub fn is_saturated(&self) -> bool {
        self.queue.len() >= self.spec.queue_cap
    }

    /// A sender asks for an introduction.
    pub fn submit(&mut self, requester: SenderId) -> Submitted {
        self.stats.requests += 1;
        if self.queue.len() >= self.spec.queue_cap {
            self.stats.queue_full += 1;
            return Submitted::QueueFull;
        }
        self.queue.push_back(requester);
        self.stats.max_queue = self.stats.max_queue.max(self.queue.len());
        Submitted::Queued
    }

    fn roll_window(&mut self, now: Tick) {
        while now >= self.window_end {
            self.window_end += self.spec.window;
            self.issued_in_window = 0;
        }
    }

    /// Staff screen up to `staff_per_tick` requests at `now`; `decide` is the
    /// human judgement on each requester.
    pub fn work(
        &mut self,
        now: Tick,
        mut decide: impl FnMut(&SenderId) -> Screening,
    ) -> Vec<Screened> {
        self.roll_window(now);
        let mut out = Vec::new();
        for _ in 0..self.spec.staff_per_tick {
            let Some(requester) = self.queue.pop_front() else {
                break;
            };
            self.stats.screened += 1;
            match decide(&requester) {
                Screening::Decline => {
                    self.stats.declined += 1;
                    out.push(Screened::Declined(requester));
                }
                Screening::Admit if self.issued_in_window >= self.spec.budget_per_window => {
                    self.stats.budget_refused += 1;
                    out.push(Screened::BudgetSpent(requester));
                }
                Screening::Admit => {
                    self.issued_in_window += 1;
                    self.stats.issued += 1;
                    out.push(Screened::Issued(DeskGrant {
                        desk: self.id,
                        holder: requester,
                        expires_at: now + self.spec.grant_valid_ticks,
                    }));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u8) -> SenderId {
        SenderId([n; 32])
    }
    fn spec() -> DeskSpec {
        DeskSpec {
            budget_per_window: 2,
            window: 10,
            staff_per_tick: 2,
            queue_cap: 3,
            grant_valid_ticks: 50,
        }
    }

    #[test]
    fn an_invalid_spec_is_refused() {
        let mut bad = spec();
        bad.queue_cap = 0;
        assert!(WelcomeDesk::new(s(1), bad).is_none());
    }

    #[test]
    fn the_queue_is_bounded_and_a_full_queue_refuses_without_dropping_the_queued() {
        let mut d = WelcomeDesk::new(s(1), spec()).unwrap();
        assert!(!d.is_saturated());
        for n in 10..13 {
            assert_eq!(d.submit(s(n)), Submitted::Queued);
        }
        assert!(d.is_saturated());
        assert_eq!(d.submit(s(99)), Submitted::QueueFull);
        assert_eq!(d.queued(), 3);
        assert_eq!(d.stats().queue_full, 1);
    }

    #[test]
    fn staff_capacity_and_the_window_budget_bound_issuance_however_generous_the_staff() {
        let mut d = WelcomeDesk::new(s(1), spec()).unwrap();
        for n in 10..13 {
            d.submit(s(n));
        }
        // Capacity: two per tick even if staff would admit all.
        let first = d.work(0, |_| Screening::Admit);
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|x| matches!(x, Screened::Issued(_))));
        d.submit(s(20));
        d.submit(s(21));
        // Budget: only two per window; the rest are refused, not queued forever.
        let second = d.work(1, |_| Screening::Admit);
        assert_eq!(second.len(), 2);
        assert!(second.iter().all(|x| matches!(x, Screened::BudgetSpent(_))));
        // A new window restores the budget.
        d.submit(s(30));
        let third = d.work(10, |_| Screening::Admit);
        assert!(matches!(third[0], Screened::Issued(_)));
    }

    #[test]
    fn a_decline_excludes_nobody_and_a_grant_has_no_status_field() {
        let mut d = WelcomeDesk::new(s(1), spec()).unwrap();
        d.submit(s(10));
        let out = d.work(0, |_| Screening::Decline);
        assert_eq!(out, vec![Screened::Declined(s(10))]);
        // The same sender may ask again.
        assert_eq!(d.submit(s(10)), Submitted::Queued);
        // The grant is exactly (desk, holder, expiry): nothing else to read.
        let g = DeskGrant {
            desk: s(1),
            holder: s(10),
            expires_at: 5,
        };
        assert_eq!(g, g);
    }
}
