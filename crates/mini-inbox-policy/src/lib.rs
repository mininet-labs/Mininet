//! `mini-inbox-policy` -- a recipient-controlled first-contact inbox policy
//! **experiment** (pilot milestone 1, deliverable B).
//!
//! **Maturity: experimental, unaudited, local policy.** This is not consensus
//! and never a rule the network enforces: it decides only what *one
//! recipient's own device* queues and shows (Constitution principles 7 and
//! 10; the same boundary `mini-safety` keeps). It moves no value, takes no
//! balance, stake or payment into any decision, and links no value crate
//! (P1, Directive 16): there is deliberately no price, deposit or fee
//! anywhere in this crate.
//!
//! ## The problem
//!
//! A newcomer with no money, no sponsor and a weak device must still be able
//! to reach someone, while the recipient must not be forced to read whatever
//! anyone cares to send. A single public queue cannot do both: an attacker
//! who mints free identities fills it. So the recipient, and only the
//! recipient, decides how first contact may arrive, through separate bounded
//! **lanes**:
//!
//! - [`Lane::Invited`]: a [`Credential::Grant`] (recipient-issued, revocable,
//!   expiring, with message and byte budgets, scoped to one holder and
//!   optionally one device), a [`Credential::Invitation`] (single use,
//!   expiring) or [`Credential::Introduced`] (an introducer the recipient
//!   registered, with its own windowed budget).
//! - [`Lane::Pass`]: a [`Credential::Pass`] checked by a caller-supplied
//!   [`PassVerifier`] (see below).
//! - [`Lane::Open`]: no credential at all. Always present, never zero-sized:
//!   this is the preserved contact path for a newcomer with nothing else.
//!
//! Replies from an **established contact** never enter any lane
//! ([`Outcome::Direct`]); blocked senders are refused first. When a lane is
//! full the sender gets an explicit [`Outcome::Degraded`] and nothing is
//! silently dropped; a credential is **not** spent on a full lane, so an
//! honest retry still works.
//!
//! ## Anonymous single-use passes: NOT implemented here
//!
//! This crate implements no blind-signature, VOPRF or any other
//! cryptography. [`PassVerifier`] is a small typed seam with a deterministic
//! test double ([`TestPassVerifier`], which is *not* unlinkable and exists
//! only so the policy and simulation are testable). The candidate
//! construction is Privacy Pass (architecture RFC 9576, issuance protocol
//! RFC 9578, the publicly verifiable blind-RSA variant being the deployed
//! one). Its stated limits matter to this policy and are a Founder decision,
//! not made here: an issuer can **over-issue** passes (the simulation's
//! `spam_pass_fraction` models exactly that leak); an issuer can **refuse
//! service** to a class of people; the issue and redemption steps can be
//! **timing-linked** by an observer of both; and with **several issuers**
//! each honored issuer multiplies the allowance a single party can obtain.
//! Which issuer set, if any, is a question for the Founder (see
//! `docs/design/pilot-three-phone-journey.md`).
//!
//! ## Moderation economics
//!
//! [`moderation`] adds reach dampening from independent block/report signals
//! (strictly positive floor, per-cluster cap, opt-in), a capped hosting-cost
//! surcharge, report-abuse dampening and first-contact rate/cost, with a
//! simulation in `tests/moderation_sim.rs` (D-0777). It never excludes an
//! account and never lets payment buy reach.
//!
//! ## Honest limits
//!
//! The grant/invitation/introducer identities here are opaque 32-byte ids the
//! caller has **already authenticated** (for example via `mini-objects`
//! capability grants or `mini-relay` mailbox grants, which are signed and
//! holder-bound); this crate adds the budget, revocation and queueing policy
//! those signed objects do not carry, and verifies no signature itself. A
//! free-identity (Sybil) flood into [`Lane::Open`] is bounded and surfaced,
//! not prevented: an isolated newcomer's open-lane odds fall as the flood
//! grows, and the [`sim`] module reports that rather than hiding it.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod desk;
pub mod first_contact;
pub mod moderation;
pub mod sim;

/// A logical tick (the caller's clock). Never read from the system.
pub type Tick = u64;

/// An opaque, already-authenticated sender or introducer identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SenderId(pub [u8; 32]);

/// A recipient-issued grant id (a local counter; the signed, holder-bound
/// object that carries it lives in `mini-objects` or `mini-relay`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub u64);

/// A single-use invitation token.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InvitationToken(pub Vec<u8>);

/// An opaque anonymous-pass presentation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pass(pub Vec<u8>);

/// What a [`PassVerifier`] concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassVerdict {
    /// Valid and now spent.
    Valid,
    /// Not a pass this verifier issued or accepts.
    Invalid,
    /// Was valid, already redeemed.
    AlreadySpent,
}

/// Verify and spend one anonymous single-use pass. A typed seam, not a
/// generic `verify(bytes)`: the only thing it can do is decide a [`Pass`].
pub trait PassVerifier {
    fn verify_and_spend(&mut self, pass: &Pass, now: Tick) -> PassVerdict;
}

/// A deterministic **test double**: passes are counter-derived byte strings.
/// It is not unlinkable and not cryptography; see the module docs.
#[derive(Debug, Default)]
pub struct TestPassVerifier {
    issued: BTreeSet<Vec<u8>>,
    spent: BTreeSet<Vec<u8>>,
    counter: u64,
}

impl TestPassVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint one pass (the issuer side, which the real design leaves to a
    /// Founder-chosen issuer set).
    pub fn issue(&mut self) -> Pass {
        self.counter += 1;
        let bytes = self.counter.to_be_bytes().to_vec();
        self.issued.insert(bytes.clone());
        Pass(bytes)
    }
}

impl PassVerifier for TestPassVerifier {
    fn verify_and_spend(&mut self, pass: &Pass, _now: Tick) -> PassVerdict {
        if !self.issued.contains(&pass.0) {
            PassVerdict::Invalid
        } else if !self.spent.insert(pass.0.clone()) {
            PassVerdict::AlreadySpent
        } else {
            PassVerdict::Valid
        }
    }
}

/// One of the three first-contact lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lane {
    Invited,
    Pass,
    Open,
}

/// What a first-contact sender presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    None,
    Grant(GrantId),
    Invitation(InvitationToken),
    Introduced { introducer: SenderId },
    Pass(Pass),
}

/// One inbound message. `bytes` is its size; content is opaque here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    pub sender: SenderId,
    pub device: u32,
    pub bytes: u32,
    pub credential: Credential,
    /// Caller label returned on delivery (a message id, a test tag).
    pub tag: u64,
}

/// Why a message was refused outright (as opposed to degraded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Blocked,
    Oversize,
    GrantUnknown,
    GrantRevoked,
    GrantExpired,
    GrantHolderMismatch,
    GrantBudgetExhausted,
    InvitationUnknownOrUsed,
    InvitationExpired,
    IntroducerUnknown,
    IntroducerBudgetExhausted,
    PassInvalid,
    PassSpent,
    /// The sender already has its per-sender allowance queued in this lane.
    SenderAlreadyQueued,
}

/// The explicit degraded-delivery signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Degraded {
    /// This lane is full. The message was **not** queued, nothing was
    /// spent, and the sender should retry later.
    LaneFull(Lane),
}

/// What happened to one inbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// An established contact: straight through, never queued.
    Direct,
    Queued(Lane),
    Rejected(Reject),
    Degraded(Degraded),
}

/// A message handed to the recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    pub sender: SenderId,
    pub tag: u64,
    pub lane: Option<Lane>,
}

/// Local sizing. Every bound is explicit; all lane capacities must be
/// non-zero, and `open_capacity` in particular is what preserves a path for a
/// newcomer with nothing.
#[derive(Debug, Clone)]
pub struct InboxConfig {
    pub open_capacity: usize,
    pub pass_capacity: usize,
    pub invited_capacity: usize,
    /// Queued items one sender may hold in one lane.
    pub per_sender_cap: usize,
    pub max_item_bytes: u32,
    /// The open lane is drained only on ticks divisible by this (so a flood
    /// into it cannot be *read* faster than the recipient allows). `1`
    /// drains it every tick.
    pub open_drain_every: Tick,
    /// Whether anonymous passes are accepted at all.
    pub accept_passes: bool,
    /// Whether the open (credential-less) lane accepts anything.
    pub accept_open: bool,
}

impl Default for InboxConfig {
    fn default() -> Self {
        InboxConfig {
            open_capacity: 8,
            pass_capacity: 8,
            invited_capacity: 8,
            per_sender_cap: 1,
            max_item_bytes: 4096,
            open_drain_every: 1,
            accept_passes: true,
            accept_open: true,
        }
    }
}

/// What a recipient configured for one grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTerms {
    pub holder: SenderId,
    /// `None` = the whole relationship; `Some(d)` = that one device only.
    pub device: Option<u32>,
    pub expires_at: Tick,
    pub max_messages: u32,
    pub max_bytes: u64,
}

#[derive(Debug, Clone)]
struct Grant {
    terms: GrantTerms,
    messages_left: u32,
    bytes_left: u64,
    revoked: bool,
}

#[derive(Debug, Clone)]
struct Introducer {
    budget_per_window: u32,
    window: Tick,
    remaining: u32,
    window_end: Tick,
}

#[derive(Debug, Clone)]
struct Queued {
    sender: SenderId,
    tag: u64,
}

/// One recipient's inbox policy state.
#[derive(Debug)]
pub struct Inbox<V: PassVerifier> {
    cfg: InboxConfig,
    verifier: V,
    contacts: BTreeSet<SenderId>,
    blocked: BTreeSet<SenderId>,
    grants: BTreeMap<GrantId, Grant>,
    next_grant: u64,
    invitations: BTreeMap<InvitationToken, Tick>,
    introducers: BTreeMap<SenderId, Introducer>,
    invited: VecDeque<Queued>,
    pass: VecDeque<Queued>,
    open: VecDeque<Queued>,
    direct_delivered: u64,
}

/// A configuration the policy refuses to run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError;

impl<V: PassVerifier> Inbox<V> {
    /// Fails closed on a zero-sized lane or a zero drain period, so the open
    /// path can never be configured out of existence by accident.
    pub fn new(cfg: InboxConfig, verifier: V) -> Result<Self, ConfigError> {
        if cfg.open_capacity == 0
            || cfg.pass_capacity == 0
            || cfg.invited_capacity == 0
            || cfg.per_sender_cap == 0
            || cfg.open_drain_every == 0
            || cfg.max_item_bytes == 0
        {
            return Err(ConfigError);
        }
        Ok(Inbox {
            cfg,
            verifier,
            contacts: BTreeSet::new(),
            blocked: BTreeSet::new(),
            grants: BTreeMap::new(),
            next_grant: 1,
            invitations: BTreeMap::new(),
            introducers: BTreeMap::new(),
            invited: VecDeque::new(),
            pass: VecDeque::new(),
            open: VecDeque::new(),
            direct_delivered: 0,
        })
    }

    pub fn verifier_mut(&mut self) -> &mut V {
        &mut self.verifier
    }

    // ---- recipient controls ------------------------------------------------

    /// Mark a sender an established contact: their messages go straight
    /// through. (Blocking still wins.)
    pub fn add_contact(&mut self, sender: SenderId) {
        self.contacts.insert(sender);
    }

    pub fn block(&mut self, sender: SenderId) {
        self.contacts.remove(&sender);
        self.blocked.insert(sender);
        for lane in [&mut self.invited, &mut self.pass, &mut self.open] {
            lane.retain(|q| q.sender != sender);
        }
    }

    pub fn unblock(&mut self, sender: &SenderId) {
        self.blocked.remove(sender);
    }

    /// Issue a budgeted, expiring, revocable grant.
    pub fn issue_grant(&mut self, terms: GrantTerms) -> GrantId {
        let id = GrantId(self.next_grant);
        self.next_grant += 1;
        self.grants.insert(
            id,
            Grant {
                messages_left: terms.max_messages,
                bytes_left: terms.max_bytes,
                terms,
                revoked: false,
            },
        );
        id
    }

    /// Revoke a grant. Anything it already let into a lane stays queued; it
    /// admits nothing more.
    pub fn revoke_grant(&mut self, id: GrantId) -> bool {
        match self.grants.get_mut(&id) {
            Some(g) => {
                g.revoked = true;
                true
            }
            None => false,
        }
    }

    /// Issue a single-use invitation valid until `expires_at`.
    pub fn issue_invitation(&mut self, token: InvitationToken, expires_at: Tick) {
        self.invitations.insert(token, expires_at);
    }

    /// Register an introducer who may vouch for `budget_per_window`
    /// newcomers per `window` ticks.
    pub fn register_introducer(&mut self, who: SenderId, budget_per_window: u32, window: Tick) {
        self.introducers.insert(
            who,
            Introducer {
                budget_per_window,
                window: window.max(1),
                remaining: budget_per_window,
                window_end: window.max(1),
            },
        );
    }

    pub fn remove_introducer(&mut self, who: &SenderId) {
        self.introducers.remove(who);
    }

    // ---- inbound ---------------------------------------------------------

    fn lane(&self, lane: Lane) -> &VecDeque<Queued> {
        match lane {
            Lane::Invited => &self.invited,
            Lane::Pass => &self.pass,
            Lane::Open => &self.open,
        }
    }

    fn capacity(&self, lane: Lane) -> usize {
        match lane {
            Lane::Invited => self.cfg.invited_capacity,
            Lane::Pass => self.cfg.pass_capacity,
            Lane::Open => self.cfg.open_capacity,
        }
    }

    fn push(&mut self, lane: Lane, q: Queued) {
        match lane {
            Lane::Invited => self.invited.push_back(q),
            Lane::Pass => self.pass.push_back(q),
            Lane::Open => self.open.push_back(q),
        }
    }

    /// Decide one inbound message at logical time `now`.
    pub fn receive(&mut self, msg: Incoming, now: Tick) -> Outcome {
        if self.blocked.contains(&msg.sender) {
            return Outcome::Rejected(Reject::Blocked);
        }
        if msg.bytes > self.cfg.max_item_bytes {
            return Outcome::Rejected(Reject::Oversize);
        }
        // Established contacts never touch the public lanes.
        if self.contacts.contains(&msg.sender) {
            self.direct_delivered += 1;
            return Outcome::Direct;
        }
        let lane = match &msg.credential {
            Credential::None => {
                if !self.cfg.accept_open {
                    return Outcome::Rejected(Reject::GrantUnknown);
                }
                Lane::Open
            }
            Credential::Pass(_) => {
                if !self.cfg.accept_passes {
                    return Outcome::Rejected(Reject::PassInvalid);
                }
                Lane::Pass
            }
            _ => Lane::Invited,
        };
        // Space first, so a credential is never spent on a full lane.
        if self.lane(lane).len() >= self.capacity(lane) {
            return Outcome::Degraded(Degraded::LaneFull(lane));
        }
        let held = self
            .lane(lane)
            .iter()
            .filter(|q| q.sender == msg.sender)
            .count();
        if held >= self.cfg.per_sender_cap {
            return Outcome::Rejected(Reject::SenderAlreadyQueued);
        }
        // Validate, and only then spend.
        match &msg.credential {
            Credential::None => {}
            Credential::Grant(id) => {
                let Some(g) = self.grants.get_mut(id) else {
                    return Outcome::Rejected(Reject::GrantUnknown);
                };
                if g.revoked {
                    return Outcome::Rejected(Reject::GrantRevoked);
                }
                if now >= g.terms.expires_at {
                    return Outcome::Rejected(Reject::GrantExpired);
                }
                if g.terms.holder != msg.sender || g.terms.device.is_some_and(|d| d != msg.device) {
                    return Outcome::Rejected(Reject::GrantHolderMismatch);
                }
                if g.messages_left == 0 || g.bytes_left < u64::from(msg.bytes) {
                    return Outcome::Rejected(Reject::GrantBudgetExhausted);
                }
                g.messages_left -= 1;
                g.bytes_left -= u64::from(msg.bytes);
            }
            Credential::Invitation(token) => match self.invitations.get(token) {
                None => return Outcome::Rejected(Reject::InvitationUnknownOrUsed),
                Some(&exp) if now >= exp => return Outcome::Rejected(Reject::InvitationExpired),
                Some(_) => {
                    self.invitations.remove(token);
                }
            },
            Credential::Introduced { introducer } => {
                let Some(i) = self.introducers.get_mut(introducer) else {
                    return Outcome::Rejected(Reject::IntroducerUnknown);
                };
                while now >= i.window_end {
                    i.window_end += i.window;
                    i.remaining = i.budget_per_window;
                }
                if i.remaining == 0 {
                    return Outcome::Rejected(Reject::IntroducerBudgetExhausted);
                }
                i.remaining -= 1;
            }
            Credential::Pass(pass) => match self.verifier.verify_and_spend(pass, now) {
                PassVerdict::Valid => {}
                PassVerdict::Invalid => return Outcome::Rejected(Reject::PassInvalid),
                PassVerdict::AlreadySpent => return Outcome::Rejected(Reject::PassSpent),
            },
        }
        self.push(
            lane,
            Queued {
                sender: msg.sender,
                tag: msg.tag,
            },
        );
        Outcome::Queued(lane)
    }

    /// Hand the recipient up to `max` queued messages at tick `now`, serving
    /// the invited lane, then passes, then open (open only on its drain
    /// ticks). Order inside a lane is first in, first out.
    pub fn drain(&mut self, now: Tick, max: usize) -> Vec<Delivered> {
        let mut out = Vec::new();
        let open_due = now.is_multiple_of(self.cfg.open_drain_every);
        while out.len() < max {
            let mut progressed = false;
            for lane in [Lane::Invited, Lane::Pass, Lane::Open] {
                if out.len() >= max {
                    break;
                }
                if lane == Lane::Open && !open_due {
                    continue;
                }
                let q = match lane {
                    Lane::Invited => self.invited.pop_front(),
                    Lane::Pass => self.pass.pop_front(),
                    Lane::Open => self.open.pop_front(),
                };
                if let Some(q) = q {
                    out.push(Delivered {
                        sender: q.sender,
                        tag: q.tag,
                        lane: Some(lane),
                    });
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        out
    }

    /// Lanes currently full: the recipient-visible degraded signal.
    pub fn degraded_lanes(&self) -> Vec<Lane> {
        [Lane::Invited, Lane::Pass, Lane::Open]
            .into_iter()
            .filter(|l| self.lane(*l).len() >= self.capacity(*l))
            .collect()
    }

    pub fn queued(&self, lane: Lane) -> usize {
        self.lane(lane).len()
    }

    pub fn direct_delivered(&self) -> u64 {
        self.direct_delivered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u8) -> SenderId {
        SenderId([n; 32])
    }

    fn inbox() -> Inbox<TestPassVerifier> {
        Inbox::new(InboxConfig::default(), TestPassVerifier::new()).unwrap()
    }

    fn msg(sender: u8, credential: Credential) -> Incoming {
        Incoming {
            sender: s(sender),
            device: 0,
            bytes: 100,
            credential,
            tag: u64::from(sender),
        }
    }

    #[test]
    fn a_zero_sized_lane_is_refused_so_the_open_path_cannot_be_configured_away() {
        for mutate in [
            |c: &mut InboxConfig| c.open_capacity = 0,
            |c: &mut InboxConfig| c.pass_capacity = 0,
            |c: &mut InboxConfig| c.invited_capacity = 0,
            |c: &mut InboxConfig| c.open_drain_every = 0,
            |c: &mut InboxConfig| c.per_sender_cap = 0,
        ] {
            let mut cfg = InboxConfig::default();
            mutate(&mut cfg);
            assert!(Inbox::new(cfg, TestPassVerifier::new()).is_err());
        }
    }

    #[test]
    fn replies_from_an_established_contact_never_use_the_public_queue() {
        let mut ib = inbox();
        ib.add_contact(s(1));
        // Fill the open lane completely.
        for n in 100..108 {
            assert_eq!(
                ib.receive(msg(n, Credential::None), 0),
                Outcome::Queued(Lane::Open)
            );
        }
        assert_eq!(
            ib.receive(msg(200, Credential::None), 0),
            Outcome::Degraded(Degraded::LaneFull(Lane::Open))
        );
        // The contact is unaffected by the full public lane, many times over.
        for _ in 0..50 {
            assert_eq!(ib.receive(msg(1, Credential::None), 0), Outcome::Direct);
        }
        assert_eq!(ib.queued(Lane::Open), 8);
    }

    #[test]
    fn a_full_lane_is_an_explicit_signal_and_never_spends_the_credential() {
        let mut ib = inbox();
        ib.issue_invitation(InvitationToken(b"t".to_vec()), 100);
        ib.register_introducer(s(9), 100, 100);
        for n in 100..108 {
            assert_eq!(
                ib.receive(msg(n, Credential::Introduced { introducer: s(9) }), 0),
                Outcome::Queued(Lane::Invited)
            );
        }
        let full = ib.receive(
            msg(50, Credential::Invitation(InvitationToken(b"t".to_vec()))),
            0,
        );
        assert_eq!(full, Outcome::Degraded(Degraded::LaneFull(Lane::Invited)));
        assert_eq!(ib.degraded_lanes(), vec![Lane::Invited]);
        // Drain one, retry: the invitation was not burned by the full lane.
        ib.drain(0, 1);
        assert_eq!(
            ib.receive(
                msg(50, Credential::Invitation(InvitationToken(b"t".to_vec()))),
                0
            ),
            Outcome::Queued(Lane::Invited)
        );
        // Single use.
        ib.drain(0, 10);
        assert_eq!(
            ib.receive(
                msg(51, Credential::Invitation(InvitationToken(b"t".to_vec()))),
                0
            ),
            Outcome::Rejected(Reject::InvitationUnknownOrUsed)
        );
    }

    #[test]
    fn grants_are_budgeted_expiring_revocable_holder_and_device_scoped() {
        let mut ib = inbox();
        let id = ib.issue_grant(GrantTerms {
            holder: s(7),
            device: Some(2),
            expires_at: 10,
            max_messages: 2,
            max_bytes: 250,
        });
        let g = |sender: u8, device: u32, bytes: u32| Incoming {
            sender: s(sender),
            device,
            bytes,
            credential: Credential::Grant(id),
            tag: 0,
        };
        assert_eq!(
            ib.receive(g(8, 2, 10), 0),
            Outcome::Rejected(Reject::GrantHolderMismatch)
        );
        assert_eq!(
            ib.receive(g(7, 3, 10), 0),
            Outcome::Rejected(Reject::GrantHolderMismatch)
        );
        assert_eq!(ib.receive(g(7, 2, 100), 0), Outcome::Queued(Lane::Invited));
        ib.drain(0, 5);
        // Byte budget: 250 - 100 = 150 left; a 200-byte message does not fit.
        assert_eq!(
            ib.receive(g(7, 2, 200), 0),
            Outcome::Rejected(Reject::GrantBudgetExhausted)
        );
        assert_eq!(ib.receive(g(7, 2, 100), 0), Outcome::Queued(Lane::Invited));
        ib.drain(0, 5);
        // Message budget now exhausted.
        assert_eq!(
            ib.receive(g(7, 2, 1), 0),
            Outcome::Rejected(Reject::GrantBudgetExhausted)
        );
        // Expiry and revocation on a fresh grant.
        let id2 = ib.issue_grant(GrantTerms {
            holder: s(7),
            device: None,
            expires_at: 5,
            max_messages: 9,
            max_bytes: 9_999,
        });
        let g2 = Incoming {
            sender: s(7),
            device: 0,
            bytes: 1,
            credential: Credential::Grant(id2),
            tag: 0,
        };
        assert_eq!(
            ib.receive(g2.clone(), 5),
            Outcome::Rejected(Reject::GrantExpired)
        );
        assert!(ib.revoke_grant(id2));
        assert_eq!(ib.receive(g2, 1), Outcome::Rejected(Reject::GrantRevoked));
    }

    #[test]
    fn introducers_have_a_windowed_budget_that_refreshes() {
        let mut ib = inbox();
        ib.register_introducer(s(9), 2, 10);
        let intro = |n: u8| msg(n, Credential::Introduced { introducer: s(9) });
        assert_eq!(ib.receive(intro(1), 0), Outcome::Queued(Lane::Invited));
        assert_eq!(ib.receive(intro(2), 1), Outcome::Queued(Lane::Invited));
        assert_eq!(
            ib.receive(intro(3), 2),
            Outcome::Rejected(Reject::IntroducerBudgetExhausted)
        );
        assert_eq!(ib.receive(intro(3), 10), Outcome::Queued(Lane::Invited));
        assert_eq!(
            ib.receive(msg(4, Credential::Introduced { introducer: s(77) }), 0),
            Outcome::Rejected(Reject::IntroducerUnknown)
        );
        ib.remove_introducer(&s(9));
        assert_eq!(
            ib.receive(intro(5), 50),
            Outcome::Rejected(Reject::IntroducerUnknown)
        );
    }

    #[test]
    fn passes_are_single_use_and_a_blocked_sender_is_refused_first() {
        let mut ib = inbox();
        let p = ib.verifier_mut().issue();
        assert_eq!(
            ib.receive(msg(1, Credential::Pass(p.clone())), 0),
            Outcome::Queued(Lane::Pass)
        );
        assert_eq!(
            ib.receive(msg(2, Credential::Pass(p)), 0),
            Outcome::Rejected(Reject::PassSpent)
        );
        assert_eq!(
            ib.receive(msg(3, Credential::Pass(Pass(b"forged".to_vec()))), 0),
            Outcome::Rejected(Reject::PassInvalid)
        );
        ib.block(s(1));
        assert_eq!(
            ib.queued(Lane::Pass),
            0,
            "blocking also clears what it queued"
        );
        assert_eq!(
            ib.receive(msg(1, Credential::None), 0),
            Outcome::Rejected(Reject::Blocked)
        );
        ib.add_contact(s(1));
        assert_eq!(
            ib.receive(msg(1, Credential::None), 0),
            Outcome::Rejected(Reject::Blocked)
        );
        ib.unblock(&s(1));
        assert_eq!(ib.receive(msg(1, Credential::None), 0), Outcome::Direct);
    }

    #[test]
    fn the_open_lane_is_read_only_on_its_drain_ticks_but_credentialed_lanes_are_not_starved() {
        let cfg = InboxConfig {
            open_drain_every: 10,
            ..InboxConfig::default()
        };
        let mut ib = Inbox::new(cfg, TestPassVerifier::new()).unwrap();
        ib.receive(msg(1, Credential::None), 1);
        ib.register_introducer(s(9), 5, 100);
        ib.receive(msg(2, Credential::Introduced { introducer: s(9) }), 1);
        let d = ib.drain(1, 10);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].lane, Some(Lane::Invited));
        let d = ib.drain(10, 10);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].lane, Some(Lane::Open));
    }

    #[test]
    fn one_sender_cannot_fill_a_lane_alone() {
        let mut ib = inbox();
        assert_eq!(
            ib.receive(msg(1, Credential::None), 0),
            Outcome::Queued(Lane::Open)
        );
        assert_eq!(
            ib.receive(msg(1, Credential::None), 0),
            Outcome::Rejected(Reject::SenderAlreadyQueued)
        );
    }

    #[test]
    fn an_oversize_message_is_refused() {
        let mut ib = inbox();
        let mut m = msg(1, Credential::None);
        m.bytes = 1_000_000;
        assert_eq!(ib.receive(m, 0), Outcome::Rejected(Reject::Oversize));
    }
}
