//! A deterministic **simulation** comparing three first-contact policies. It
//! is a model with stated, adjustable assumptions: it is not field evidence
//! and says nothing about real attackers, real newcomers, real devices or
//! real networks. Its job is to make the trade-off measurable and to fail
//! loudly when a policy buys spam suppression by making an isolated newcomer
//! unreachable.
//!
//! It reports BOTH sides of the trade for every policy: how much unwanted
//! traffic reached the recipient, and how many legitimate newcomers of each
//! class managed a first contact, split by class.

use crate::moderation::{
    ClusterId, FirstContactLimiter, Gate, HostingCostModel, ModerationConfig, ModerationState,
    Signal, SignalKind,
};
use crate::{
    Credential, Degraded, Inbox, InboxConfig, Incoming, InvitationToken, Outcome, Pass, SenderId,
    TestPassVerifier, Tick,
};

/// **Pilot placeholder, for the Founder to confirm.** The largest share of
/// spam sent that may reach the recipient's reading queue.
pub const MAX_UNWANTED_DELIVERY_RATE: f64 = 0.05;

/// **Pilot placeholder, for the Founder to confirm.** The smallest share of
/// legitimate newcomers of *each* class that must complete a first contact
/// within the horizon. It applies per class so that a policy cannot average
/// an unreachable class away.
pub const MIN_NEWCOMER_SUCCESS_RATE: f64 = 0.50;

/// The three policies under comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// One bounded public queue; credentials are ignored.
    BoundedPublicInbox,
    /// No public path and no anonymous passes: invitations, grants and
    /// introducers only.
    InvitationOnly,
    /// Bounded open lane (slowly read) plus introducers, direct invitations
    /// and a reserved anonymous-pass lane.
    BoundedPlusIntroduction,
}

/// Who a legitimate newcomer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NewcomerClass {
    /// No money, no sponsor, ordinary device: nothing but the open path
    /// (and, with some probability, an anonymous pass).
    NoIntroducer,
    /// As above but online only part of the time.
    IntermittentConnectivity,
    /// As `NoIntroducer` but too weak to obtain a pass or retry often.
    LowEndDevice,
    /// Has a registered introducer.
    WithIntroducer,
}

pub const ALL_CLASSES: [NewcomerClass; 4] = [
    NewcomerClass::NoIntroducer,
    NewcomerClass::IntermittentConnectivity,
    NewcomerClass::LowEndDevice,
    NewcomerClass::WithIntroducer,
];

/// Every modelling assumption in one place.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub ticks: Tick,
    /// Messages the recipient reads per tick.
    pub drain_per_tick: usize,
    /// Spam messages per tick, each from a fresh free identity (Sybil).
    pub spam_per_tick: usize,
    /// Fraction of spam that carries a *valid* anonymous pass because the
    /// issuer over-issued (the Privacy Pass limit this models).
    pub spam_pass_fraction: f64,
    /// Newcomers per class.
    pub newcomers_per_class: usize,
    /// Probability that an ordinary-device newcomer without an introducer
    /// can obtain a pass at all (an assumption about the issuer set, not a
    /// measured fact).
    pub pass_access: f64,
    /// Fraction of ticks an intermittent newcomer is online.
    pub online_fraction: f64,
    /// Ticks between a newcomer's attempts (low-end devices use 4x this).
    pub retry_interval: Tick,
    pub max_attempts: u32,
    pub seed: u64,
    /// `None`: every spam message is a fresh free identity (Sybil). `Some(n)`:
    /// spam comes from a persistent pool of `n` identities, which is what
    /// block/report history can attach to.
    pub spam_identity_pool: Option<usize>,
    /// `None`: no moderation layer (the original model).
    pub moderation: Option<Moderation>,
}

/// The moderation layer under test (D-0777). All of it is a model with
/// stated assumptions, not field evidence.
#[derive(Debug, Clone)]
pub struct Moderation {
    pub config: ModerationConfig,
    pub cost: HostingCostModel,
    /// Community readers who may flag a delivered spam message.
    pub community_readers: u64,
    /// Independence clusters the readers fall into.
    pub clusters: u64,
    /// Probability that a delivered spam message is flagged by one reader.
    pub flag_prob: f64,
    /// First-contact limiter: (free allowance, bucket capacity, refill every).
    pub first_contact: (u32, u32, Tick),
}

impl Moderation {
    pub fn standard() -> Self {
        Moderation {
            config: ModerationConfig::default(),
            cost: HostingCostModel::default(),
            community_readers: 400,
            clusters: 20,
            flag_prob: 0.5,
            first_contact: (12, 2, 50),
        }
    }
}

impl Scenario {
    /// A heavy free-identity flood: 20 spam per tick against 5 reads.
    pub fn flood() -> Self {
        Scenario {
            ticks: 600,
            drain_per_tick: 5,
            spam_per_tick: 20,
            spam_pass_fraction: 0.01,
            newcomers_per_class: 40,
            pass_access: 0.6,
            online_fraction: 0.4,
            retry_interval: 20,
            max_attempts: 12,
            seed: 0x5EED,
            spam_identity_pool: None,
            moderation: None,
        }
    }

    /// Light spam: 1 per tick.
    pub fn light() -> Self {
        Scenario {
            spam_per_tick: 1,
            ..Scenario::flood()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassResult {
    pub class: NewcomerClass,
    pub attempted: usize,
    pub succeeded: usize,
}

impl ClassResult {
    pub fn rate(&self) -> f64 {
        if self.attempted == 0 {
            1.0
        } else {
            self.succeeded as f64 / self.attempted as f64
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub policy: Policy,
    pub spam_sent: usize,
    pub spam_delivered: usize,
    /// Spam messages the stranger gate dampened (not rejected: the same
    /// identity can still reach contacts and anyone who opted it in).
    pub spam_dampened: usize,
    /// Spam messages refused by the first-contact limiter.
    pub spam_rate_limited: usize,
    /// Total hosting cost units the spammers owed.
    pub spam_cost_units: u64,
    /// Total hosting cost units the legitimate newcomers owed.
    pub newcomer_cost_units: u64,
    pub per_class: Vec<ClassResult>,
}

/// Why a report fails the placeholder acceptance threshold.
#[derive(Debug, Clone, PartialEq)]
pub enum Violation {
    UnwantedDeliveryTooHigh { rate: f64 },
    NewcomerClassUnreachable { class: NewcomerClass, rate: f64 },
}

impl Report {
    pub fn unwanted_rate(&self) -> f64 {
        if self.spam_sent == 0 {
            0.0
        } else {
            self.spam_delivered as f64 / self.spam_sent as f64
        }
    }

    pub fn class(&self, class: NewcomerClass) -> &ClassResult {
        self.per_class.iter().find(|c| c.class == class).unwrap()
    }

    /// Check both thresholds. Any class below [`MIN_NEWCOMER_SUCCESS_RATE`]
    /// is a violation however well spam is suppressed.
    pub fn check(&self) -> Result<(), Vec<Violation>> {
        let mut out = Vec::new();
        if self.unwanted_rate() > MAX_UNWANTED_DELIVERY_RATE {
            out.push(Violation::UnwantedDeliveryTooHigh {
                rate: self.unwanted_rate(),
            });
        }
        for c in &self.per_class {
            if c.rate() < MIN_NEWCOMER_SUCCESS_RATE {
                out.push(Violation::NewcomerClassUnreachable {
                    class: c.class,
                    rate: c.rate(),
                });
            }
        }
        if out.is_empty() {
            Ok(())
        } else {
            Err(out)
        }
    }
}

pub(crate) struct Rng(pub(crate) u64);
impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub(crate) fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

pub(crate) fn sender(prefix: u8, n: u64) -> SenderId {
    let mut b = [0u8; 32];
    b[0] = prefix;
    b[1..9].copy_from_slice(&n.to_be_bytes());
    SenderId(b)
}

pub(crate) const SPAM_TAG: u64 = 1 << 62;
pub(crate) const INTRODUCER: SenderId = SenderId([0xAB; 32]);

struct Newcomer {
    class: NewcomerClass,
    id: SenderId,
    next_attempt: Tick,
    attempts_left: u32,
    pass: Option<Pass>,
    queued: bool,
    done: bool,
    attempted: bool,
}

pub(crate) fn config_for(policy: Policy) -> InboxConfig {
    match policy {
        Policy::BoundedPublicInbox => InboxConfig {
            accept_passes: false,
            ..InboxConfig::default()
        },
        Policy::InvitationOnly => InboxConfig {
            accept_open: false,
            accept_passes: false,
            ..InboxConfig::default()
        },
        // The open lane is read slowly (1 in 10 ticks) so a flood into it
        // cannot become reading load; capacity is reserved for passes and
        // for invited (introducer/invitation/grant) traffic.
        Policy::BoundedPlusIntroduction => InboxConfig {
            open_drain_every: 10,
            ..InboxConfig::default()
        },
    }
}

/// Run one policy against one scenario. Fully deterministic in `seed`.
pub fn run(policy: Policy, sc: &Scenario) -> Report {
    let mut rng = Rng(sc.seed);
    let mut inbox = Inbox::new(config_for(policy), TestPassVerifier::new()).unwrap();
    // The introducer is registered with a generous budget: this models a
    // trusted person vouching for a handful of newcomers, not a free pass.
    inbox.register_introducer(INTRODUCER, 200, 100);

    let mut newcomers = Vec::new();
    let mut idx = 0u64;
    for class in ALL_CLASSES {
        for _ in 0..sc.newcomers_per_class {
            idx += 1;
            let start = rng.next() % (sc.ticks / 2).max(1);
            let pass = match class {
                NewcomerClass::NoIntroducer | NewcomerClass::IntermittentConnectivity
                    if rng.unit() < sc.pass_access =>
                {
                    Some(inbox.verifier_mut().issue())
                }
                _ => None,
            };
            let attempts = match class {
                NewcomerClass::LowEndDevice => (sc.max_attempts / 4).max(1),
                _ => sc.max_attempts,
            };
            newcomers.push(Newcomer {
                class,
                id: sender(0x10, idx),
                next_attempt: start,
                attempts_left: attempts,
                pass,
                queued: false,
                done: false,
                attempted: false,
            });
        }
    }

    let mut spam_sent = 0usize;
    let mut spam_delivered = 0usize;
    let mut spam_counter = 0u64;
    let mut modstate = sc
        .moderation
        .as_ref()
        .map(|m| ModerationState::new(m.config.clone()).expect("valid moderation config"));
    let mut limiter = sc
        .moderation
        .as_ref()
        .map(|m| FirstContactLimiter::new(m.first_contact.0, m.first_contact.1, m.first_contact.2));
    let mut spam_dampened = 0usize;
    let mut spam_rate_limited = 0usize;
    let mut spam_cost_units = 0u64;
    let mut newcomer_cost_units = 0u64;
    let mut contacts_reached: std::collections::BTreeMap<SenderId, u64> =
        std::collections::BTreeMap::new();
    let mut delivered_newcomers = std::collections::BTreeSet::new();

    for now in 0..sc.ticks {
        // Spam: a fresh free identity per message.
        for _ in 0..sc.spam_per_tick {
            spam_counter += 1;
            spam_sent += 1;
            let credential = if rng.unit() < sc.spam_pass_fraction {
                Credential::Pass(inbox.verifier_mut().issue())
            } else {
                Credential::None
            };
            let spam_id = match sc.spam_identity_pool {
                Some(p) => sender(0x20, rng.next() % p.max(1) as u64),
                None => sender(0x20, spam_counter),
            };
            if let (Some(m), Some(ms), Some(lim)) =
                (sc.moderation.as_ref(), modstate.as_ref(), limiter.as_mut())
            {
                if matches!(credential, Credential::None) {
                    let reached = contacts_reached.entry(spam_id).or_insert(0);
                    *reached += 1;
                    let eff = ms.effective_weight(&spam_id, now);
                    let mult = m.cost.multiplier(eff, *reached);
                    match lim.charge(spam_id, now, &m.cost, mult) {
                        Err(_) => {
                            spam_rate_limited += 1;
                            continue;
                        }
                        Ok(cost) => spam_cost_units += cost,
                    }
                    if ms.gate_stranger(&spam_id, now, rng.unit()) == Gate::Dampened {
                        spam_dampened += 1;
                        continue;
                    }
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
        // Newcomers.
        for (i, n) in newcomers.iter_mut().enumerate() {
            if n.done || n.queued || n.attempts_left == 0 || now < n.next_attempt {
                continue;
            }
            if n.class == NewcomerClass::IntermittentConnectivity
                && rng.unit() >= sc.online_fraction
            {
                continue; // offline this tick; try again next tick
            }
            n.attempted = true;
            let credential = match (policy, n.class) {
                (Policy::BoundedPublicInbox, _) => Credential::None,
                (_, NewcomerClass::WithIntroducer) => Credential::Introduced {
                    introducer: INTRODUCER,
                },
                (Policy::InvitationOnly, _) => Credential::Invitation(InvitationToken(vec![])),
                (Policy::BoundedPlusIntroduction, _) => match n.pass.clone() {
                    Some(p) => Credential::Pass(p),
                    None => Credential::None,
                },
            };
            if let (Some(m), Some(ms), Some(lim)) =
                (sc.moderation.as_ref(), modstate.as_ref(), limiter.as_mut())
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
                        Ok(cost) => newcomer_cost_units += cost,
                    }
                    if ms.gate_stranger(&n.id, now, rng.unit()) == Gate::Dampened {
                        n.attempts_left -= 1;
                        n.next_attempt = now + sc.retry_interval;
                        continue;
                    }
                }
            }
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
            n.attempts_left -= 1;
            let interval = if n.class == NewcomerClass::LowEndDevice {
                sc.retry_interval * 4
            } else {
                sc.retry_interval
            };
            n.next_attempt = now + interval;
            match outcome {
                Outcome::Queued(_) => n.queued = true,
                Outcome::Degraded(Degraded::LaneFull(_)) | Outcome::Rejected(_) => {}
                Outcome::Direct => n.done = true,
            }
        }
        // The recipient reads.
        for d in inbox.drain(now, sc.drain_per_tick) {
            if d.tag & SPAM_TAG != 0 {
                spam_delivered += 1;
                if let (Some(m), Some(ms)) = (sc.moderation.as_ref(), modstate.as_mut()) {
                    if rng.unit() < m.flag_prob {
                        let reader = rng.next() % m.community_readers.max(1);
                        ms.record(Signal {
                            reporter: sender(0x30, reader),
                            cluster: ClusterId(reader % m.clusters.max(1)),
                            target: d.sender,
                            kind: SignalKind::Report,
                            at: now,
                        });
                    }
                }
            } else {
                delivered_newcomers.insert(d.tag as usize);
            }
        }
    }

    let per_class = ALL_CLASSES
        .iter()
        .map(|class| {
            let mut attempted = 0;
            let mut succeeded = 0;
            for (i, n) in newcomers.iter().enumerate() {
                if n.class == *class {
                    // Every newcomer is a legitimate person who wanted
                    // contact; one that never got an attempt in (offline the
                    // whole horizon) still counts as unreached.
                    attempted += 1;
                    if delivered_newcomers.contains(&i) {
                        succeeded += 1;
                    }
                }
            }
            ClassResult {
                class: *class,
                attempted,
                succeeded,
            }
        })
        .collect();
    Report {
        policy,
        spam_sent,
        spam_delivered,
        spam_dampened,
        spam_rate_limited,
        spam_cost_units,
        newcomer_cost_units,
        per_class,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(report: &Report) -> String {
        let classes: Vec<String> = report
            .per_class
            .iter()
            .map(|c| format!("{:?}={:.2}", c.class, c.rate()))
            .collect();
        format!(
            "{:?}: unwanted={:.3} [{}]",
            report.policy,
            report.unwanted_rate(),
            classes.join(", ")
        )
    }

    #[test]
    fn the_simulation_is_deterministic() {
        let a = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
        let b = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
        assert_eq!(a, b);
    }

    #[test]
    fn a_bounded_public_inbox_either_reads_the_spam_or_loses_the_newcomers() {
        for sc in [Scenario::light(), Scenario::flood()] {
            let r = run(Policy::BoundedPublicInbox, &sc);
            eprintln!("{}", show(&r));
            let violations = r
                .check()
                .expect_err("a single public queue cannot meet both");
            assert!(!violations.is_empty());
        }
    }

    #[test]
    fn invitation_only_suppresses_spam_but_visibly_fails_for_isolated_newcomers() {
        for sc in [Scenario::light(), Scenario::flood()] {
            let r = run(Policy::InvitationOnly, &sc);
            eprintln!("{}", show(&r));
            // Spam is fully suppressed (no public path)...
            assert_eq!(r.spam_delivered, 0);
            // ...which is exactly why it must FAIL the acceptance threshold:
            // every class with no introducer is unreachable.
            let violations = r.check().expect_err("must fail");
            for class in [
                NewcomerClass::NoIntroducer,
                NewcomerClass::IntermittentConnectivity,
                NewcomerClass::LowEndDevice,
            ] {
                assert!(
                    violations.iter().any(|v| matches!(
                        v,
                        Violation::NewcomerClassUnreachable { class: c, .. } if *c == class
                    )),
                    "{class:?} must be reported unreachable"
                );
                assert_eq!(r.class(class).succeeded, 0);
            }
            assert_eq!(r.class(NewcomerClass::WithIntroducer).rate(), 1.0);
        }
    }

    #[test]
    fn the_mixed_policy_holds_unwanted_delivery_down_and_keeps_every_class_with_a_path_reachable() {
        let r = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
        eprintln!("{}", show(&r));
        assert!(
            r.unwanted_rate() <= MAX_UNWANTED_DELIVERY_RATE,
            "{}",
            show(&r)
        );
        // Introduced newcomers always get through.
        assert_eq!(r.class(NewcomerClass::WithIntroducer).rate(), 1.0);
        // Newcomers able to obtain a pass reach the recipient far more often
        // than under a bare public inbox.
        let public = run(Policy::BoundedPublicInbox, &Scenario::flood());
        assert!(
            r.class(NewcomerClass::NoIntroducer).rate()
                > public.class(NewcomerClass::NoIntroducer).rate()
        );
    }

    #[test]
    fn the_residual_isolated_newcomer_problem_is_reported_not_hidden() {
        // Under a heavy flood, a low-end device with no introducer and no
        // access to a pass has only the slowly-read open lane. If that class
        // falls under the placeholder threshold the harness must say so.
        let r = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
        let low = r.class(NewcomerClass::LowEndDevice);
        eprintln!("low-end rate under flood: {:.2}", low.rate());
        // Deterministic for this seed and these placeholder assumptions: the
        // class is below the threshold, so the harness must fail the policy
        // for it. This is the open problem recorded for the Founder, not a
        // result to be tuned away.
        assert!(low.rate() < MIN_NEWCOMER_SUCCESS_RATE);
        let violations = r.check().expect_err("must be reported");
        assert!(violations.iter().any(|v| matches!(
            v,
            Violation::NewcomerClassUnreachable {
                class: NewcomerClass::LowEndDevice,
                ..
            }
        )));
    }

    #[test]
    fn pass_overissue_leaks_spam_into_the_reserved_lane_as_the_docs_warn() {
        let leaky = Scenario {
            spam_pass_fraction: 0.5,
            ..Scenario::flood()
        };
        let tight = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
        let loose = run(Policy::BoundedPlusIntroduction, &leaky);
        eprintln!("{}\n{}", show(&tight), show(&loose));
        assert!(loose.unwanted_rate() > tight.unwanted_rate());
    }
}
