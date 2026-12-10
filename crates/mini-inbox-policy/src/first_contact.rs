//! A like-for-like comparison of first-contact mitigations for the newcomers
//! the open lane cannot serve (D-0781). One runner, one policy
//! ([`Policy::BoundedPlusIntroduction`] with the D-0777 moderation layer), the
//! same scenario, **separate random streams** for spam traffic, newcomers,
//! moderation and desk staff so that every arm sees byte-for-byte the same
//! spam and the same newcomers, the same recipient capacity and the same
//! success definition (a first message of a newcomer read by the recipient
//! within the horizon).
//!
//! The arms: the baseline (none); **welcome desks** ([`crate::desk`], a real
//! mechanism); a **reserved share** for senders with no prior stranger
//! traffic; a **longer retry horizon** for low-end devices; and **assisted
//! pass issuance**, which is a *model only* (anonymous passes are not built:
//! it just gives low-end devices the pass access the other classes assume).
//! Everything here is a model with stated assumptions, not field evidence.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::desk::{DeskGrant, DeskSpec, DeskStats, Screened, Screening, Submitted, WelcomeDesk};
use crate::moderation::{
    ClusterId, FirstContactLimiter, Gate, ModerationState, Signal, SignalKind,
};
use crate::sim::{
    config_for, sender, NewcomerClass, Policy, Rng, Scenario, ALL_CLASSES, INTRODUCER,
    MAX_UNWANTED_DELIVERY_RATE, MIN_NEWCOMER_SUCCESS_RATE, SPAM_TAG,
};
use crate::{
    Credential, Degraded, Inbox, Incoming, Outcome, Pass, SenderId, TestPassVerifier, Tick,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeskKind {
    Healthy,
    /// Answers nothing.
    Unavailable,
    /// Admits everyone it can, up to its budget.
    OverIssuing,
}

/// How an attacker aims its desk requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attacker {
    /// Uniformly over desks.
    Spread,
    /// Everything at the over-issuing desk, if there is one (the worst case).
    TargetWeakest,
}

#[derive(Debug, Clone)]
pub struct DeskArm {
    pub desks: Vec<(DeskSpec, DeskKind)>,
    /// Fresh-identity spam requests per tick, all competing for desk queues.
    pub spam_requests_per_tick: usize,
    pub attacker: Attacker,
    /// Probability that staff decline a spam request they screen.
    pub spam_caught: f64,
    /// Probability that staff admit a genuine request they screen.
    pub genuine_admitted: f64,
}

/// What is being compared. `Default` is the baseline.
#[derive(Debug, Clone, Default)]
pub struct Mitigation {
    pub desks: Option<DeskArm>,
    /// `(capacity, drain_every)`: a bounded queue for senders with no prior
    /// stranger traffic, read ahead of the open lane every `drain_every` ticks
    /// from the recipient's own reading capacity.
    pub reserved_first_time: Option<(usize, Tick)>,
    /// Low-end devices keep trying for the whole horizon.
    pub low_end_full_horizon: bool,
    /// MODEL ONLY: the probability a low-end device obtains a pass.
    pub assisted_pass_low_end: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClassStats {
    pub class: NewcomerClass,
    pub attempted: usize,
    pub succeeded: usize,
    /// Mean ticks from a newcomer's first possible attempt to its first
    /// message being read, over the ones that succeeded.
    pub mean_ticks_to_first: Option<f64>,
    pub cost_units: u64,
}

impl ClassStats {
    pub fn rate(&self) -> f64 {
        if self.attempted == 0 {
            1.0
        } else {
            self.succeeded as f64 / self.attempted as f64
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeskReport {
    pub per_desk: Vec<(DeskKind, DeskStats)>,
    pub genuine_requests: u64,
    pub spam_requests: u64,
    pub genuine_grants: u64,
    pub spam_grants: u64,
    pub requests_lost_to_unavailable_desk: u64,
    pub spam_messages_sent_with_a_grant: u64,
    /// Requests screened per tick as a share of the capacity of the desks
    /// that were answering.
    pub staff_utilization: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArmReport {
    pub spam_sent: usize,
    pub spam_delivered: usize,
    /// Messages the recipient actually read (the recipient's workload).
    pub reads: usize,
    pub classes: Vec<ClassStats>,
    pub desks: Option<DeskReport>,
    pub reserved_refused: usize,
}

impl ArmReport {
    pub fn unwanted_rate(&self) -> f64 {
        if self.spam_sent == 0 {
            0.0
        } else {
            self.spam_delivered as f64 / self.spam_sent as f64
        }
    }
    pub fn class(&self, class: NewcomerClass) -> &ClassStats {
        self.classes.iter().find(|c| c.class == class).unwrap()
    }
    /// Classes below the per-class floor.
    pub fn short_classes(&self) -> Vec<NewcomerClass> {
        self.classes
            .iter()
            .filter(|c| c.rate() < MIN_NEWCOMER_SUCCESS_RATE)
            .map(|c| c.class)
            .collect()
    }
    pub fn within_unwanted_limit(&self) -> bool {
        self.unwanted_rate() <= MAX_UNWANTED_DELIVERY_RATE
    }
}

struct Newcomer {
    class: NewcomerClass,
    id: SenderId,
    start: Tick,
    next_attempt: Tick,
    attempts_left: u32,
    pass: Option<Pass>,
    queued: bool,
    done: bool,
    grant: Option<DeskGrant>,
    request_open_until: Tick,
    delivered_at: Option<Tick>,
}

fn desk_id(i: usize) -> SenderId {
    sender(0xD0, i as u64)
}

/// How the spam source behaves towards a mitigation, beyond the scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attack {
    /// Messages each fresh identity sends before it is discarded. `1` is the
    /// plain fresh-identity flood; `2` is an attacker who learns that a
    /// first-time-sender queue exists and sends every identity's second
    /// message past it.
    pub messages_per_fresh_identity: u64,
}

impl Default for Attack {
    fn default() -> Self {
        Attack {
            messages_per_fresh_identity: 1,
        }
    }
}

/// Run one arm against the plain flood. Fully deterministic in the seed.
pub fn run_arm(sc: &Scenario, arm: &Mitigation) -> ArmReport {
    run_arm_against(sc, arm, &Attack::default())
}

/// Run one arm against a chosen attacker behaviour.
pub fn run_arm_against(sc: &Scenario, arm: &Mitigation, attack: &Attack) -> ArmReport {
    let policy = Policy::BoundedPlusIntroduction;
    // One stream per source of randomness, so arms share their inputs.
    let mut traffic = Rng(sc.seed);
    let mut newc = Rng(sc.seed ^ 0x1111_1111_1111_1111);
    let mut modr = Rng(sc.seed ^ 0x2222_2222_2222_2222);
    let mut deskr = Rng(sc.seed ^ 0x3333_3333_3333_3333);
    let mut assist = Rng(sc.seed ^ 0x4444_4444_4444_4444);

    let mut inbox = Inbox::new(config_for(policy), TestPassVerifier::new()).unwrap();
    inbox.register_introducer(INTRODUCER, 200, 100);
    let mut desks: Vec<(WelcomeDesk, DeskKind)> = Vec::new();
    if let Some(d) = &arm.desks {
        for (i, (spec, kind)) in d.desks.iter().enumerate() {
            inbox.register_introducer(desk_id(i), spec.budget_per_window, spec.window);
            desks.push((WelcomeDesk::new(desk_id(i), spec.clone()).unwrap(), *kind));
        }
    }

    let mut newcomers: Vec<Newcomer> = Vec::new();
    let mut by_id: HashMap<SenderId, usize> = HashMap::new();
    let mut idx = 0u64;
    for class in ALL_CLASSES {
        for _ in 0..sc.newcomers_per_class {
            idx += 1;
            let start = newc.next() % (sc.ticks / 2).max(1);
            let mut pass = match class {
                NewcomerClass::NoIntroducer | NewcomerClass::IntermittentConnectivity
                    if newc.unit() < sc.pass_access =>
                {
                    Some(inbox.verifier_mut().issue())
                }
                _ => None,
            };
            if class == NewcomerClass::LowEndDevice {
                if let Some(p) = arm.assisted_pass_low_end {
                    if assist.unit() < p {
                        pass = Some(inbox.verifier_mut().issue());
                    }
                }
            }
            let attempts = match class {
                NewcomerClass::LowEndDevice if arm.low_end_full_horizon => sc.max_attempts,
                NewcomerClass::LowEndDevice => (sc.max_attempts / 4).max(1),
                _ => sc.max_attempts,
            };
            let id = sender(0x10, idx);
            by_id.insert(id, newcomers.len());
            newcomers.push(Newcomer {
                class,
                id,
                start,
                next_attempt: start,
                attempts_left: attempts,
                pass,
                queued: false,
                done: false,
                grant: None,
                request_open_until: 0,
                delivered_at: None,
            });
        }
    }

    let moderation = sc.moderation.as_ref();
    let mut modstate = moderation.map(|m| ModerationState::new(m.config.clone()).unwrap());
    let mut limiter = moderation
        .map(|m| FirstContactLimiter::new(m.first_contact.0, m.first_contact.1, m.first_contact.2));
    let mut contacts_reached: BTreeMap<SenderId, u64> = BTreeMap::new();
    let mut cost_by_class: BTreeMap<NewcomerClass, u64> = BTreeMap::new();

    let mut spam_sent = 0usize;
    let mut spam_delivered = 0usize;
    let mut reads = 0usize;
    let mut spam_counter = 0u64;
    let mut spam_req_counter = 0u64;
    let mut seen_strangers: BTreeSet<SenderId> = BTreeSet::new();
    // Reserved queue of (tag, sender).
    let mut reserved: VecDeque<(u64, SenderId)> = VecDeque::new();
    let mut reserved_refused = 0usize;
    // Spam senders holding desk grants, each to send one introduced message.
    let mut spam_grants: Vec<DeskGrant> = Vec::new();
    let mut spam_requests = 0u64;
    let mut spam_grants_issued = 0u64;
    let mut spam_via_grant = 0u64;
    let mut genuine_requests = 0u64;
    let mut genuine_grants = 0u64;
    let mut lost_unavailable = 0u64;
    let mut staff_screened = 0u64;
    let mut staff_capacity = 0u64;
    let spam_request_ids: std::cell::RefCell<BTreeSet<SenderId>> = Default::default();

    for now in 0..sc.ticks {
        // ---- spam messages ---------------------------------------------------
        for _ in 0..sc.spam_per_tick {
            spam_counter += 1;
            spam_sent += 1;
            let credential = if traffic.unit() < sc.spam_pass_fraction {
                Credential::Pass(inbox.verifier_mut().issue())
            } else {
                Credential::None
            };
            let spam_id = match sc.spam_identity_pool {
                Some(p) => sender(0x20, traffic.next() % p.max(1) as u64),
                None => sender(
                    0x20,
                    (spam_counter - 1) / attack.messages_per_fresh_identity.max(1) + 1,
                ),
            };
            if let (Some(m), Some(ms), Some(lim)) =
                (moderation, modstate.as_ref(), limiter.as_mut())
            {
                if matches!(credential, Credential::None) {
                    let reached = contacts_reached.entry(spam_id).or_insert(0);
                    *reached += 1;
                    let eff = ms.effective_weight(&spam_id, now);
                    let mult = m.cost.multiplier(eff, *reached);
                    if lim.charge(spam_id, now, &m.cost, mult).is_err() {
                        continue;
                    }
                    if ms.gate_stranger(&spam_id, now, modr.unit()) == Gate::Dampened {
                        continue;
                    }
                }
            }
            if let (Some((cap, _)), Credential::None) = (arm.reserved_first_time, &credential) {
                if seen_strangers.insert(spam_id) {
                    // First stranger traffic from this identity.
                    if reserved.len() < cap {
                        reserved.push_back((SPAM_TAG | spam_counter, spam_id));
                    } else {
                        reserved_refused += 1;
                    }
                    continue;
                }
            }
            let _ = inbox.receive(
                Incoming {
                    sender: spam_id,
                    device: 0,
                    bytes: 200,
                    credential,
                    tag: SPAM_TAG | spam_counter,
                },
                now,
            );
        }

        // ---- spam desk requests and spam holding grants --------------------------
        if let Some(d) = &arm.desks {
            for _ in 0..d.spam_requests_per_tick {
                spam_req_counter += 1;
                spam_requests += 1;
                let id = sender(0x21, spam_req_counter);
                spam_request_ids.borrow_mut().insert(id);
                let target = match d.attacker {
                    Attacker::TargetWeakest => desks
                        .iter()
                        .position(|(_, k)| *k == DeskKind::OverIssuing)
                        .unwrap_or_else(|| (deskr.next() % desks.len() as u64) as usize),
                    Attacker::Spread => (deskr.next() % desks.len() as u64) as usize,
                };
                match desks[target].1 {
                    DeskKind::Unavailable => lost_unavailable += 1,
                    _ => {
                        let _ = desks[target].0.submit(id);
                    }
                }
            }
            // Grant holders among the spammers send their one introduced message.
            for g in std::mem::take(&mut spam_grants) {
                if g.expires_at <= now {
                    continue;
                }
                spam_counter += 1;
                spam_sent += 1;
                spam_via_grant += 1;
                let _ = inbox.receive(
                    Incoming {
                        sender: g.holder,
                        device: 0,
                        bytes: 200,
                        credential: Credential::Introduced { introducer: g.desk },
                        tag: SPAM_TAG | spam_counter,
                    },
                    now,
                );
            }
        }

        // ---- newcomers ---------------------------------------------------------
        for (i, n) in newcomers.iter_mut().enumerate() {
            if n.done || n.queued || n.attempts_left == 0 || now < n.next_attempt {
                continue;
            }
            if n.class == NewcomerClass::IntermittentConnectivity
                && newc.unit() >= sc.online_fraction
            {
                continue;
            }
            // Ask a desk if there is none in hand and no request is open.
            let mut credential = match (n.grant, n.class) {
                (Some(g), _) if g.expires_at > now => Credential::Introduced { introducer: g.desk },
                (_, NewcomerClass::WithIntroducer) => Credential::Introduced {
                    introducer: INTRODUCER,
                },
                _ => match n.pass.clone() {
                    Some(p) => Credential::Pass(p),
                    None => Credential::None,
                },
            };
            if let Some(d) = &arm.desks {
                if n.grant.is_none_or(|g| g.expires_at <= now)
                    && n.class != NewcomerClass::WithIntroducer
                    && now >= n.request_open_until
                {
                    let k = (deskr.next() % desks.len() as u64) as usize;
                    genuine_requests += 1;
                    n.request_open_until = now + sc.retry_interval * 2;
                    match desks[k].1 {
                        DeskKind::Unavailable => lost_unavailable += 1,
                        _ => {
                            if desks[k].0.submit(n.id) == Submitted::QueueFull {
                                n.request_open_until = now;
                            }
                        }
                    }
                    let _ = d;
                }
            }
            // Moderation gate and first-contact limit for stranger traffic.
            if let (Some(m), Some(ms), Some(lim)) =
                (moderation, modstate.as_ref(), limiter.as_mut())
            {
                if matches!(credential, Credential::None) {
                    let reached = contacts_reached.entry(n.id).or_insert(0);
                    *reached += 1;
                    let mult = m.cost.multiplier(ms.effective_weight(&n.id, now), *reached);
                    match lim.charge(n.id, now, &m.cost, mult) {
                        Err(_) => {
                            n.attempts_left -= 1;
                            n.next_attempt = now + sc.retry_interval;
                            continue;
                        }
                        Ok(cost) => *cost_by_class.entry(n.class).or_insert(0) += cost,
                    }
                    if ms.gate_stranger(&n.id, now, modr.unit()) == Gate::Dampened {
                        n.attempts_left -= 1;
                        n.next_attempt = now + sc.retry_interval;
                        continue;
                    }
                }
            }
            n.attempts_left -= 1;
            let interval = if n.class == NewcomerClass::LowEndDevice {
                sc.retry_interval * 4
            } else {
                sc.retry_interval
            };
            n.next_attempt = now + interval;
            if let (Some((cap, _)), Credential::None) = (arm.reserved_first_time, &credential) {
                if seen_strangers.insert(n.id) {
                    if reserved.len() < cap {
                        reserved.push_back((i as u64, n.id));
                        n.queued = true;
                    } else {
                        reserved_refused += 1;
                    }
                    continue;
                }
            }
            if let Credential::Introduced { introducer } = &mut credential {
                let _ = introducer;
            }
            let used_grant = matches!(credential, Credential::Introduced { introducer } if introducer != INTRODUCER);
            let outcome = inbox.receive(
                Incoming {
                    sender: n.id,
                    device: 0,
                    bytes: 300,
                    credential,
                    tag: i as u64,
                },
                now,
            );
            match outcome {
                Outcome::Queued(_) => {
                    n.queued = true;
                    if used_grant {
                        n.grant = None;
                    }
                }
                Outcome::Degraded(Degraded::LaneFull(_)) | Outcome::Rejected(_) => {}
                Outcome::Direct => n.done = true,
            }
        }

        // ---- desks work ---------------------------------------------------------
        if let Some(d) = &arm.desks {
            for (desk, kind) in desks.iter_mut() {
                if *kind == DeskKind::Unavailable {
                    continue;
                }
                staff_capacity += desk.spec().staff_per_tick as u64;
                let over = *kind == DeskKind::OverIssuing;
                let spam_ids = spam_request_ids.borrow();
                let results = desk.work(now, |who| {
                    let genuine = !spam_ids.contains(who);
                    let admit = if over {
                        true
                    } else if genuine {
                        deskr.unit() < d.genuine_admitted
                    } else {
                        deskr.unit() >= d.spam_caught
                    };
                    if admit {
                        Screening::Admit
                    } else {
                        Screening::Decline
                    }
                });
                drop(spam_ids);
                for r in results {
                    staff_screened += 1;
                    match r {
                        Screened::Issued(g) => {
                            if let Some(&k) = by_id.get(&g.holder) {
                                genuine_grants += 1;
                                newcomers[k].grant = Some(g);
                                newcomers[k].next_attempt = newcomers[k].next_attempt.min(now + 1);
                                newcomers[k].request_open_until = now;
                            } else {
                                spam_grants_issued += 1;
                                spam_grants.push(g);
                            }
                        }
                        Screened::Declined(who) | Screened::BudgetSpent(who) => {
                            if let Some(&k) = by_id.get(&who) {
                                newcomers[k].request_open_until = now;
                            }
                        }
                    }
                }
            }
        }

        // ---- the recipient reads (one capacity for every arm) ----------------------
        let mut budget = sc.drain_per_tick;
        if let Some((_, every)) = arm.reserved_first_time {
            if every > 0 && now % every == 0 && budget > 0 {
                if let Some((tag, who)) = reserved.pop_front() {
                    budget -= 1;
                    reads += 1;
                    if tag & SPAM_TAG != 0 {
                        spam_delivered += 1;
                        flag(sc, &mut modstate, &mut modr, who, now);
                    } else {
                        let n = &mut newcomers[tag as usize];
                        n.delivered_at.get_or_insert(now);
                        n.done = true;
                    }
                }
            }
        }
        for dlv in inbox.drain(now, budget) {
            reads += 1;
            if dlv.tag & SPAM_TAG != 0 {
                spam_delivered += 1;
                flag(sc, &mut modstate, &mut modr, dlv.sender, now);
            } else {
                let n = &mut newcomers[dlv.tag as usize];
                n.delivered_at.get_or_insert(now);
            }
        }
    }

    let classes = ALL_CLASSES
        .iter()
        .map(|class| {
            let mut attempted = 0;
            let mut succeeded = 0;
            let mut total_ticks = 0u64;
            for n in newcomers.iter().filter(|n| n.class == *class) {
                attempted += 1;
                if let Some(at) = n.delivered_at {
                    succeeded += 1;
                    total_ticks += at.saturating_sub(n.start);
                }
            }
            ClassStats {
                class: *class,
                attempted,
                succeeded,
                mean_ticks_to_first: (succeeded > 0).then(|| total_ticks as f64 / succeeded as f64),
                cost_units: cost_by_class.get(class).copied().unwrap_or(0),
            }
        })
        .collect();
    let desk_report = arm.desks.as_ref().map(|_| DeskReport {
        per_desk: desks.iter().map(|(d, k)| (*k, d.stats().clone())).collect(),
        genuine_requests,
        spam_requests,
        genuine_grants,
        spam_grants: spam_grants_issued,
        requests_lost_to_unavailable_desk: lost_unavailable,
        spam_messages_sent_with_a_grant: spam_via_grant,
        staff_utilization: if staff_capacity == 0 {
            0.0
        } else {
            staff_screened as f64 / staff_capacity as f64
        },
    });
    ArmReport {
        spam_sent,
        spam_delivered,
        reads,
        classes,
        desks: desk_report,
        reserved_refused,
    }
}

fn flag(
    sc: &Scenario,
    modstate: &mut Option<ModerationState>,
    modr: &mut Rng,
    target: SenderId,
    now: Tick,
) {
    if let (Some(m), Some(ms)) = (sc.moderation.as_ref(), modstate.as_mut()) {
        if modr.unit() < m.flag_prob {
            let reader = modr.next() % m.community_readers.max(1);
            ms.record(Signal {
                reporter: sender(0x30, reader),
                cluster: ClusterId(reader % m.clusters.max(1)),
                target,
                kind: SignalKind::Report,
                at: now,
            });
        }
    }
}
