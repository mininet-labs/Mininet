//! Worlds: small communities people can enter, stay quiet in, and always leave.
//!
//! This is the rule book of one world as a plain, local state machine. It
//! contains no money, no networking, no storage format and no clock (every
//! time-dependent call takes `now_ms`). Nothing in the applications uses it yet.
//!
//! # How it relates to [`crate::Community`]
//!
//! A [`crate::Community`] is a signed public card, and membership there is a
//! public signed declaration by an identity root. A [`World`] adds what a card
//! cannot express: a door with four settings, names that differ per world,
//! knocking, invitations, consent, leaving, and a decision rule.
//! [`Door::public_mode`] says how a world may be advertised as a card. Knocks
//! and names of a world must not be published as community membership objects,
//! because those name the identity root.
//!
//! # What this does not do
//!
//! - **It does not check who is calling.** Every request names a
//!   [`MemberName`]; the caller must have verified a signature from that name's
//!   pseudonym first. Ballots likewise.
//! - **It does not count people.** One vote per *name* is not one vote per
//!   human. A person can hold several identity roots, and also gets a new
//!   derived name after rotating a root key. Sybil resistance is unsolved here
//!   as everywhere in this project (`docs/INVARIANTS.md`).
//! - **The breadth rule stops a crowd in one branch, not a crowd in many.**
//!   Fakes spread over most branches defeat it, and with fewer than two
//!   branches of [`BREADTH_MIN_MEMBERS`] it is an ordinary majority. Both limits
//!   are recorded as tests below.
//! - **Different names do not make people unrecognisable.** What they write,
//!   when they are online, and what they tell others can still connect them.
//! - The numbers (days, budgets, bounds) are starting values, not measured ones
//!   and not adopted governance.

use std::collections::{BTreeMap, BTreeSet};

use did_mini::{Controller, Did};

use crate::{MembershipMode, MAX_COMMUNITY_CHARTER_BYTES, MAX_COMMUNITY_NAME_BYTES};

const DAY_MS: u64 = 86_400_000;
/// The window invitation and admission budgets are counted over (90 days).
pub const QUARTER_MS: u64 = 90 * DAY_MS;
/// How long a member must have been in a world before inviting.
pub const INVITE_AFTER_MS: u64 = 90 * DAY_MS;
/// Invitations one member may issue per quarter.
pub const INVITES_PER_QUARTER: usize = 2;
/// Knocks one member may accept per quarter. The budget alone is not a bound:
/// everyone let in would bring a budget of their own, at once. So only founders
/// may accept knocks from the start, and others from [`INVITE_AFTER_MS`].
pub const ADMISSIONS_PER_QUARTER: usize = 10;
/// For how long after joining a sponsor answers for the person they brought in,
/// and for how long the sponsor may bring in nobody if that person is removed.
pub const SPONSOR_ANSWERS_MS: u64 = 180 * DAY_MS;
/// How long an unanswered knock, invitation or contact offer lasts.
pub const REQUEST_LIFETIME_MS: u64 = 30 * DAY_MS;
/// How long a removed name stays out.
pub const REMOVED_FOR_MS: u64 = 180 * DAY_MS;
/// Branches smaller than this are not counted by the breadth rule.
pub const BREADTH_MIN_MEMBERS: u32 = 5;

/// Largest size limit a world may set.
pub const MAX_WORLD_MEMBERS: u32 = 5_000;
/// Most branches in one world.
pub const MAX_BRANCHES: usize = 64;
/// Most knocks waiting at once.
pub const MAX_WAITING_KNOCKS: usize = 64;
/// Longest knock message in bytes.
pub const MAX_KNOCK_BYTES: usize = 280;
/// Contact offers one member may have open at once.
pub const MAX_OPEN_OFFERS: usize = 32;
/// Closed contacts remembered per member; the oldest is forgotten first.
pub const MAX_CLOSED_CONTACTS: usize = 256;
/// Declined knocks, and removed names, remembered per world; oldest first out.
pub const MAX_REMEMBERED_NAMES: usize = 1_024;

/// Domain-separation prefix, so a world identity never collides with any other
/// use of [`Controller::incept_pairwise_pseudonym`].
const WORLD_CONTEXT_PREFIX: &[u8] = b"mininet/mini-social/world-member/v1/";

/// Which world. Chosen at random by whoever creates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorldId(pub [u8; 32]);

/// Derive `root`'s separate identity for one world, using the repository's
/// existing pairwise-pseudonym primitive.
///
/// The same root and world give the same identity; another world gives an
/// independent one that nothing in its public form links back. The derivation
/// uses the root's *current* key, so a rotated root derives a different
/// identity: persist the result instead of deriving it again.
pub fn derive_world_identity(root: &Controller, world: &WorldId) -> crate::Result<Controller> {
    let mut context = WORLD_CONTEXT_PREFIX.to_vec();
    context.extend_from_slice(&world.0);
    Ok(root.incept_pairwise_pseudonym(&context)?)
}

/// What a member is called inside one world: the DID of the identity from
/// [`derive_world_identity`], never an identity root's own DID. This type
/// cannot tell the two apart, so passing the right one is the caller's duty.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberName(String);

impl MemberName {
    /// The name for a derived world identity.
    pub fn from_world_identity(identity: &Did) -> Self {
        MemberName(identity.as_str().to_string())
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a world lets people in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// Anyone may walk in.
    Open,
    /// Anyone may knock; a member lets them in.
    Knock,
    /// Only people a member invited. The world may be known to exist.
    Invited,
    /// Only people a member invited, and strangers are told nothing.
    Hidden,
}

impl Door {
    /// How this world may be advertised as a public [`crate::Community`] card,
    /// or `None` if it must not be advertised with an entrance at all.
    pub fn public_mode(self) -> Option<MembershipMode> {
        match self {
            Door::Open => Some(MembershipMode::Open),
            Door::Knock => Some(MembershipMode::ApprovalRequired),
            Door::Invited | Door::Hidden => None,
        }
    }
}

/// A branch of a world, by position in the list the world was created with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BranchId(pub u16);

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WorldError {
    /// A text field is empty, too long, or contains control or invisible
    /// direction-changing characters.
    BadText,
    /// A size limit, branch list or founder list is out of bounds.
    BadLimits,
    /// No such branch.
    UnknownBranch,
    /// The caller, or the person named, is not a member.
    NotAMember,
    /// The name is already a member.
    AlreadyAMember,
    /// The world is at its size limit.
    Full,
    /// Nothing here for this caller. Also what a hidden world answers.
    NoSuchWorld,
    /// This world does not take knocks, or entry needs an invitation.
    DoorClosed,
    /// This name was removed by a decision and may come back at this time.
    RemovedUntil(u64),
    /// Too many knocks are waiting already; try later.
    TooManyKnocks,
    /// No such knock is waiting.
    NoSuchKnock,
    /// Not a member for long enough to bring people in; possible from this time.
    InviteTooEarly(u64),
    /// The quarter's budget is used up; possible again from this time.
    BudgetSpent(u64),
    /// Someone this member brought in was removed; possible again from this time.
    SponsorPaused(u64),
    /// That person is already invited.
    AlreadyInvited,
    /// Too many contact offers are open; close one first.
    TooManyOffers,
    /// A member cannot be their own contact.
    SamePerson,
}

impl core::fmt::Display for WorldError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadText => write!(f, "text is empty, too long or has forbidden characters"),
            Self::BadLimits => write!(f, "size, branch or founder limits are out of bounds"),
            Self::UnknownBranch => write!(f, "no such branch"),
            Self::NotAMember => write!(f, "not a member of this world"),
            Self::AlreadyAMember => write!(f, "already a member of this world"),
            Self::Full => write!(f, "this world is full"),
            Self::NoSuchWorld => write!(f, "no such world"),
            Self::DoorClosed => write!(f, "this door does not open that way"),
            Self::RemovedUntil(at) => write!(f, "removed from this world until {at}"),
            Self::TooManyKnocks => write!(f, "too many people are knocking; try later"),
            Self::NoSuchKnock => write!(f, "no such knock is waiting"),
            Self::InviteTooEarly(at) => write!(f, "bringing people in is possible from {at}"),
            Self::BudgetSpent(at) => write!(f, "budget for this quarter is used up until {at}"),
            Self::SponsorPaused(at) => write!(f, "cannot bring anyone in until {at}"),
            Self::AlreadyInvited => write!(f, "already invited"),
            Self::TooManyOffers => write!(f, "too many open contact offers"),
            Self::SamePerson => write!(f, "that is the same person"),
        }
    }
}
impl std::error::Error for WorldError {}

type Outcome<T> = core::result::Result<T, WorldError>;

/// Everything needed to start a world.
#[derive(Debug, Clone)]
pub struct NewWorld {
    /// Random identifier.
    pub id: WorldId,
    /// Name shown to people.
    pub name: String,
    /// What the world is for and how people treat each other.
    pub charter: String,
    /// How people get in.
    pub door: Door,
    /// Most members, `1..=`[`MAX_WORLD_MEMBERS`].
    pub size_limit: u32,
    /// Branch names, `1..=`[`MAX_BRANCHES`], all different.
    pub branches: Vec<String>,
    /// People who are members from the start. Their one extra right is to accept
    /// knocks without the waiting time.
    pub founders: Vec<(MemberName, BranchId)>,
}

/// A request to be let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Knock {
    /// The name the person would have in this world.
    pub name: MemberName,
    /// The branch they would like to join.
    pub branch: BranchId,
    /// One short message.
    pub message: String,
}

/// What a contact offer led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactState {
    /// Offered. Says nothing about whether it was seen, hidden or ignored.
    Offered,
    /// Both sides have offered: they are contacts now.
    Connected,
}

/// Something the members decide together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// Remove a member for [`REMOVED_FOR_MS`].
    RemoveMember(MemberName),
    /// Change how people get in.
    SetDoor(Door),
    /// Change the size limit (not below the present number of members).
    SetSizeLimit(u32),
    /// Add a branch. A decision, because whoever could add branches freely
    /// could manufacture the majority the breadth rule asks for.
    AddBranch(String),
}

/// How a count came out. Every number needed to check it is here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreadthCount {
    /// Members who voted yes.
    pub yes: u32,
    /// Members who voted no.
    pub no: u32,
    /// Ballots from names that are not members. Never counted.
    pub not_members: u32,
    /// Branches with at least [`BREADTH_MIN_MEMBERS`] members.
    pub counted_branches: u32,
    /// Counted branches in which most of those who voted said yes.
    pub branches_in_favour: u32,
}

impl BreadthCount {
    /// More yes than no among the voters, **and** in favour in more than half
    /// of the counted branches. With no counted branch only the first applies.
    pub fn passed(&self) -> bool {
        self.yes > self.no
            && (self.counted_branches == 0 || self.branches_in_favour * 2 > self.counted_branches)
    }
}

/// The result of [`World::decide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The count.
    pub count: BreadthCount,
    /// Whether the question passed and was applied.
    pub applied: bool,
    /// The records of a member this decision removed, for handing to them.
    pub removed: Option<OwnRecords>,
}

/// Everything a world held about one member, returned to that member on leaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnRecords {
    /// The world left.
    pub world: WorldId,
    /// The member's name there.
    pub name: MemberName,
    /// The member's branch.
    pub branch: BranchId,
    /// When they joined.
    pub joined_at_ms: u64,
    /// Whether they were quiet.
    pub quiet: bool,
    /// Who brought them in, if anyone and if still a member.
    pub sponsor: Option<MemberName>,
    /// Their contacts.
    pub contacts: Vec<MemberName>,
    /// People they had offered contact to.
    pub offers: Vec<MemberName>,
    /// People whose contact they had closed.
    pub closed: Vec<MemberName>,
    /// People they had invited who had not come yet.
    pub invited: Vec<MemberName>,
}

#[derive(Debug, Clone)]
struct Member {
    branch: BranchId,
    joined_at_ms: u64,
    /// Here since the world was created, without leaving. Kept apart from
    /// `sponsor`, which is forgotten when the sponsor leaves.
    founder: bool,
    quiet: bool,
    sponsor: Option<MemberName>,
    /// Times of this quarter's invitations, at most [`INVITES_PER_QUARTER`].
    invites: Vec<u64>,
    /// Times of this quarter's accepted knocks, at most [`ADMISSIONS_PER_QUARTER`].
    admissions: Vec<u64>,
    /// No bringing people in before this time.
    paused_until_ms: u64,
    contacts: BTreeSet<MemberName>,
    /// Open offers and when each was made, at most [`MAX_OPEN_OFFERS`].
    offers: BTreeMap<MemberName, u64>,
    /// Oldest first, at most [`MAX_CLOSED_CONTACTS`].
    closed: Vec<MemberName>,
}

impl Member {
    fn new(branch: BranchId, sponsor: Option<MemberName>, now_ms: u64) -> Self {
        Member {
            branch,
            joined_at_ms: now_ms,
            founder: false,
            quiet: false,
            sponsor,
            invites: Vec::new(),
            admissions: Vec::new(),
            paused_until_ms: 0,
            contacts: BTreeSet::new(),
            offers: BTreeMap::new(),
            closed: Vec::new(),
        }
    }

    fn been_here_long_enough(&self, now_ms: u64) -> Outcome<()> {
        if now_ms.saturating_sub(self.joined_at_ms) < INVITE_AFTER_MS {
            return Err(WorldError::InviteTooEarly(
                self.joined_at_ms.saturating_add(INVITE_AFTER_MS),
            ));
        }
        Ok(())
    }

    fn may_sponsor(&self, now_ms: u64) -> Outcome<()> {
        if now_ms < self.paused_until_ms {
            return Err(WorldError::SponsorPaused(self.paused_until_ms));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct WaitingKnock {
    branch: BranchId,
    message: String,
    at_ms: u64,
}

#[derive(Debug, Clone)]
struct Invitation {
    sponsor: MemberName,
    at_ms: u64,
}

/// One world and everything it holds.
#[derive(Debug, Clone)]
pub struct World {
    id: WorldId,
    name: String,
    charter: String,
    door: Door,
    size_limit: u32,
    branches: Vec<String>,
    members: BTreeMap<MemberName, Member>,
    knocks: BTreeMap<MemberName, WaitingKnock>,
    /// Names whose knock was declined, with the time, oldest first. Only here so
    /// that knocking again looks the same to them as waiting.
    declined: Vec<(MemberName, u64)>,
    invitations: BTreeMap<MemberName, Invitation>,
    /// Removed names and when each may return, oldest first.
    removed: Vec<(MemberName, u64)>,
}

fn live(at_ms: u64, lifetime_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(at_ms) < lifetime_ms
}

/// Text people will see: not empty, bounded, and free of characters that could
/// make it display as something else. `newlines` allows line breaks.
fn valid_text(text: &str, max_bytes: usize, newlines: bool) -> Outcome<()> {
    let forbidden = |c: char| {
        (c.is_control() && !(newlines && c == '\n'))
            || matches!(c, '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
    };
    if text.trim().is_empty() || text.len() > max_bytes || text.contains(forbidden) {
        return Err(WorldError::BadText);
    }
    Ok(())
}

/// Use one unit of a per-quarter budget. Changes nothing on refusal.
fn spend(used: &mut Vec<u64>, limit: usize, now_ms: u64) -> Outcome<()> {
    let recent = used.iter().filter(|at| live(**at, QUARTER_MS, now_ms));
    if recent.clone().count() >= limit {
        let oldest = recent.min().copied().unwrap_or(now_ms);
        return Err(WorldError::BudgetSpent(oldest.saturating_add(QUARTER_MS)));
    }
    used.retain(|at| live(*at, QUARTER_MS, now_ms));
    used.push(now_ms);
    Ok(())
}

fn push_bounded<T>(list: &mut Vec<T>, item: T, max: usize) {
    if list.len() >= max {
        list.drain(..=list.len() - max);
    }
    list.push(item);
}

impl World {
    /// Start a world. Founders are ordinary members with one exception: they may
    /// accept knocks from the start, or nobody could. The waiting time before
    /// inviting applies to them too, so an [`Door::Invited`] or [`Door::Hidden`]
    /// world cannot grow in its first 90 days beyond them.
    pub fn create(new: NewWorld, now_ms: u64) -> Outcome<World> {
        valid_text(&new.name, MAX_COMMUNITY_NAME_BYTES, false)?;
        valid_text(&new.charter, MAX_COMMUNITY_CHARTER_BYTES, true)?;
        for branch in &new.branches {
            valid_text(branch, MAX_COMMUNITY_NAME_BYTES, false)?;
        }
        let distinct: BTreeSet<&String> = new.branches.iter().collect();
        if new.size_limit == 0
            || new.size_limit > MAX_WORLD_MEMBERS
            || new.branches.is_empty()
            || new.branches.len() > MAX_BRANCHES
            || distinct.len() != new.branches.len()
            || new.founders.is_empty()
            || new.founders.len() > new.size_limit as usize
        {
            return Err(WorldError::BadLimits);
        }
        let mut world = World {
            id: new.id,
            name: new.name,
            charter: new.charter,
            door: new.door,
            size_limit: new.size_limit,
            branches: new.branches,
            members: BTreeMap::new(),
            knocks: BTreeMap::new(),
            declined: Vec::new(),
            invitations: BTreeMap::new(),
            removed: Vec::new(),
        };
        for (name, branch) in new.founders {
            world.admit(name.clone(), branch, None, now_ms)?;
            world.member_mut(&name)?.founder = true;
        }
        Ok(world)
    }

    /// The world's identifier.
    pub fn id(&self) -> WorldId {
        self.id
    }

    /// The world's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The world's charter.
    pub fn charter(&self) -> &str {
        &self.charter
    }

    /// How people get in.
    pub fn door(&self) -> Door {
        self.door
    }

    /// Branch names, in [`BranchId`] order.
    pub fn branches(&self) -> &[String] {
        &self.branches
    }

    /// How many members there are.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Whether `name` is a member.
    pub fn is_member(&self, name: &MemberName) -> bool {
        self.members.contains_key(name)
    }

    /// Who brought `name` in, as far as another member may see it.
    pub fn sponsor_of(
        &self,
        reader: &MemberName,
        name: &MemberName,
    ) -> Outcome<Option<&MemberName>> {
        self.member(reader)?;
        Ok(self.member(name)?.sponsor.as_ref())
    }

    fn member(&self, name: &MemberName) -> Outcome<&Member> {
        self.members.get(name).ok_or(WorldError::NotAMember)
    }

    fn member_mut(&mut self, name: &MemberName) -> Outcome<&mut Member> {
        self.members.get_mut(name).ok_or(WorldError::NotAMember)
    }

    fn check_branch(&self, branch: BranchId) -> Outcome<()> {
        if usize::from(branch.0) < self.branches.len() {
            Ok(())
        } else {
            Err(WorldError::UnknownBranch)
        }
    }

    fn removed_until(&self, name: &MemberName, now_ms: u64) -> Option<u64> {
        let entry = self.removed.iter().rev().find(|(n, _)| n == name);
        entry.map(|(_, until)| *until).filter(|at| now_ms < *at)
    }

    /// The one place a member is added. Checks everything before changing
    /// anything.
    fn admit(
        &mut self,
        name: MemberName,
        branch: BranchId,
        sponsor: Option<MemberName>,
        now_ms: u64,
    ) -> Outcome<()> {
        self.check_branch(branch)?;
        if self.is_member(&name) {
            return Err(WorldError::AlreadyAMember);
        }
        if let Some(until) = self.removed_until(&name, now_ms) {
            return Err(WorldError::RemovedUntil(until));
        }
        if self.members.len() >= self.size_limit as usize {
            return Err(WorldError::Full);
        }
        self.knocks.remove(&name);
        self.declined.retain(|(n, _)| *n != name);
        self.invitations.remove(&name);
        self.members
            .insert(name, Member::new(branch, sponsor, now_ms));
        Ok(())
    }

    // ---- Getting in ----

    /// Walk in: through an open door, or with a live invitation.
    pub fn enter(&mut self, name: MemberName, branch: BranchId, now_ms: u64) -> Outcome<()> {
        let sponsor = self
            .invitations
            .get(&name)
            .filter(|i| live(i.at_ms, REQUEST_LIFETIME_MS, now_ms))
            .map(|i| i.sponsor.clone());
        if sponsor.is_none() && !self.is_member(&name) {
            match self.door {
                Door::Open => {}
                Door::Knock | Door::Invited => return Err(WorldError::DoorClosed),
                Door::Hidden => return Err(WorldError::NoSuchWorld),
            }
        }
        self.admit(name, branch, sponsor, now_ms)
    }

    /// Knock. One short message per name can wait at a time.
    ///
    /// `Ok` means only that the knock was well formed. It is the same whether
    /// the knock is new, already waiting, was declined, or comes from a removed
    /// name, so nobody is told that they were turned down, or whether anyone has
    /// read it. The way to learn the answer is to be let in.
    pub fn knock(&mut self, knock: Knock, now_ms: u64) -> Outcome<()> {
        if self.is_member(&knock.name) {
            return Err(WorldError::AlreadyAMember);
        }
        match self.door {
            Door::Knock => {}
            Door::Open | Door::Invited => return Err(WorldError::DoorClosed),
            Door::Hidden => return Err(WorldError::NoSuchWorld),
        }
        valid_text(&knock.message, MAX_KNOCK_BYTES, false)?;
        self.check_branch(knock.branch)?;
        self.knocks
            .retain(|_, k| live(k.at_ms, REQUEST_LIFETIME_MS, now_ms));
        self.declined
            .retain(|(_, at)| live(*at, REQUEST_LIFETIME_MS, now_ms));
        // Before the quiet answers below, so that a full queue answers everyone
        // the same and cannot be used to test for a refusal.
        if self.knocks.len() >= MAX_WAITING_KNOCKS {
            return Err(WorldError::TooManyKnocks);
        }
        if self.knocks.contains_key(&knock.name)
            || self.declined.iter().any(|(n, _)| *n == knock.name)
            || self.removed_until(&knock.name, now_ms).is_some()
        {
            return Ok(());
        }
        self.knocks.insert(
            knock.name,
            WaitingKnock {
                branch: knock.branch,
                message: knock.message,
                at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// The knocks waiting now, for a member to read, ordered by name. Reading
    /// leaves no trace.
    pub fn waiting_knocks(&self, reader: &MemberName, now_ms: u64) -> Outcome<Vec<Knock>> {
        self.member(reader)?;
        Ok(self
            .knocks
            .iter()
            .filter(|(_, k)| live(k.at_ms, REQUEST_LIFETIME_MS, now_ms))
            .map(|(name, k)| Knock {
                name: name.clone(),
                branch: k.branch,
                message: k.message.clone(),
            })
            .collect())
    }

    /// Let someone who knocked in. The accepting member becomes their sponsor.
    /// Anyone but a founder must have been a member for [`INVITE_AFTER_MS`].
    pub fn accept_knock(
        &mut self,
        member: &MemberName,
        name: &MemberName,
        now_ms: u64,
    ) -> Outcome<()> {
        let sponsor = self.member(member)?;
        if self.door != Door::Knock {
            return Err(WorldError::DoorClosed);
        }
        sponsor.may_sponsor(now_ms)?;
        if !sponsor.founder {
            sponsor.been_here_long_enough(now_ms)?;
        }
        let mut admissions = sponsor.admissions.clone();
        let branch = self
            .knocks
            .get(name)
            .filter(|k| live(k.at_ms, REQUEST_LIFETIME_MS, now_ms))
            .ok_or(WorldError::NoSuchKnock)?
            .branch;
        spend(&mut admissions, ADMISSIONS_PER_QUARTER, now_ms)?;
        self.admit(name.clone(), branch, Some(member.clone()), now_ms)?;
        self.member_mut(member)?.admissions = admissions;
        Ok(())
    }

    /// Turn a knock away. Nobody is told, the person who knocked included.
    pub fn decline_knock(
        &mut self,
        member: &MemberName,
        name: &MemberName,
        now_ms: u64,
    ) -> Outcome<()> {
        self.member(member)?;
        self.knocks.remove(name).ok_or(WorldError::NoSuchKnock)?;
        push_bounded(
            &mut self.declined,
            (name.clone(), now_ms),
            MAX_REMEMBERED_NAMES,
        );
        Ok(())
    }

    /// Invite someone by the name they would have here: at most
    /// [`INVITES_PER_QUARTER`], from [`INVITE_AFTER_MS`] after joining. The
    /// budget is used when inviting, whether or not the person comes.
    pub fn invite(
        &mut self,
        sponsor: &MemberName,
        invitee: &MemberName,
        now_ms: u64,
    ) -> Outcome<()> {
        let member = self.member(sponsor)?;
        member.may_sponsor(now_ms)?;
        member.been_here_long_enough(now_ms)?;
        if self.is_member(invitee) {
            return Err(WorldError::AlreadyAMember);
        }
        if let Some(until) = self.removed_until(invitee, now_ms) {
            return Err(WorldError::RemovedUntil(until));
        }
        self.invitations
            .retain(|_, i| live(i.at_ms, REQUEST_LIFETIME_MS, now_ms));
        if self.invitations.contains_key(invitee) {
            return Err(WorldError::AlreadyInvited);
        }
        spend(
            &mut self.member_mut(sponsor)?.invites,
            INVITES_PER_QUARTER,
            now_ms,
        )?;
        self.invitations.insert(
            invitee.clone(),
            Invitation {
                sponsor: sponsor.clone(),
                at_ms: now_ms,
            },
        );
        Ok(())
    }

    // ---- Contact ----

    /// Offer contact. Two members are contacts only once each has offered.
    ///
    /// The answer never says whether the other person is quiet, has closed this
    /// contact, or has seen the offer.
    pub fn offer_contact(
        &mut self,
        from: &MemberName,
        to: &MemberName,
        now_ms: u64,
    ) -> Outcome<ContactState> {
        if from == to {
            return Err(WorldError::SamePerson);
        }
        let fresh = |at: &u64| live(*at, REQUEST_LIFETIME_MS, now_ms);
        let other_offered = self.member(to)?.offers.get(from).is_some_and(fresh);
        let me = self.member_mut(from)?;
        if me.contacts.contains(to) {
            return Ok(ContactState::Connected);
        }
        me.offers.retain(|_, at| fresh(at));
        if !other_offered {
            if !me.offers.contains_key(to) && me.offers.len() >= MAX_OPEN_OFFERS {
                return Err(WorldError::TooManyOffers);
            }
            me.closed.retain(|n| n != to);
            me.offers.entry(to.clone()).or_insert(now_ms);
            return Ok(ContactState::Offered);
        }
        me.closed.retain(|n| n != to);
        me.offers.remove(to);
        me.contacts.insert(to.clone());
        let other = self.member_mut(to)?;
        other.offers.remove(from);
        other.contacts.insert(from.clone());
        Ok(ContactState::Connected)
    }

    /// Who is offering contact to `member`, ordered by name. Empty while the
    /// member is quiet; never includes anyone they closed.
    pub fn offers_to(&self, member: &MemberName, now_ms: u64) -> Outcome<Vec<&MemberName>> {
        let me = self.member(member)?;
        if me.quiet {
            return Ok(Vec::new());
        }
        Ok(self
            .members
            .iter()
            .filter(|(name, other)| {
                !me.closed.contains(name)
                    && other
                        .offers
                        .get(member)
                        .is_some_and(|at| live(*at, REQUEST_LIFETIME_MS, now_ms))
            })
            .map(|(name, _)| name)
            .collect())
    }

    /// `member`'s contacts, ordered by name.
    pub fn contacts_of(&self, member: &MemberName) -> Outcome<Vec<&MemberName>> {
        Ok(self.member(member)?.contacts.iter().collect())
    }

    // ---- Quiet, close, leave ----

    /// Be quiet, or stop being quiet. A quiet member stays a member and keeps
    /// their contacts and vote, and is shown no new contact offers. Nobody else
    /// can see it.
    pub fn set_quiet(&mut self, member: &MemberName, quiet: bool) -> Outcome<()> {
        self.member_mut(member)?.quiet = quiet;
        Ok(())
    }

    /// End a contact, turn down an offer, or withdraw one. One side is enough,
    /// no reason is asked and no notice is sent; later offers from `other` are
    /// not shown to `member`. Only `member` offering again undoes it.
    pub fn close_contact(&mut self, member: &MemberName, other: &MemberName) -> Outcome<()> {
        if member == other {
            return Err(WorldError::SamePerson);
        }
        let me = self.member_mut(member)?;
        me.contacts.remove(other);
        me.offers.remove(other);
        me.closed.retain(|n| n != other);
        push_bounded(&mut me.closed, other.clone(), MAX_CLOSED_CONTACTS);
        if let Some(them) = self.members.get_mut(other) {
            them.contacts.remove(member);
        }
        Ok(())
    }

    /// Leave, at once. There is no condition, vote, waiting time or setting that
    /// can refuse it, which is why there is no error to return: `None` means
    /// only that `name` was not a member.
    ///
    /// The member gets back everything the world held about them, and the world
    /// forgets it: contacts, offers, invitations and sponsorships naming them go
    /// too. One thing stays: a member who had closed contact with them keeps that
    /// closed, or leaving and returning would undo it. It cannot take back what
    /// others saw or copied. A knock waiting under this name is withdrawn as well.
    ///
    /// Because nothing can refuse it, someone about to be removed can leave first
    /// and is then not barred from returning.
    pub fn leave(&mut self, name: &MemberName) -> Option<OwnRecords> {
        self.knocks.remove(name);
        let member = self.members.remove(name)?;
        for other in self.members.values_mut() {
            other.contacts.remove(name);
            other.offers.remove(name);
            if other.sponsor.as_ref() == Some(name) {
                other.sponsor = None;
            }
        }
        let mut invited = Vec::new();
        self.invitations.retain(|invitee, invitation| {
            let theirs = invitation.sponsor == *name;
            if theirs {
                invited.push(invitee.clone());
            }
            !theirs
        });
        Some(OwnRecords {
            world: self.id,
            name: name.clone(),
            branch: member.branch,
            joined_at_ms: member.joined_at_ms,
            quiet: member.quiet,
            sponsor: member.sponsor,
            contacts: member.contacts.into_iter().collect(),
            offers: member.offers.into_keys().collect(),
            closed: member.closed,
            invited,
        })
    }

    // ---- Deciding together ----

    /// Count ballots under the breadth rule. One name has one entry in the map,
    /// so one vote; every vote weighs the same.
    pub fn count(&self, ballots: &BTreeMap<MemberName, bool>) -> BreadthCount {
        // Per branch: members, yes, no.
        let mut branches = vec![(0u32, 0u32, 0u32); self.branches.len()];
        for (name, member) in &self.members {
            let tally = &mut branches[usize::from(member.branch.0)];
            tally.0 += 1;
            match ballots.get(name) {
                Some(true) => tally.1 += 1,
                Some(false) => tally.2 += 1,
                None => {}
            }
        }
        let yes = branches.iter().map(|b| b.1).sum();
        let no = branches.iter().map(|b| b.2).sum();
        let counted = branches.iter().filter(|b| b.0 >= BREADTH_MIN_MEMBERS);
        BreadthCount {
            yes,
            no,
            not_members: ballots.keys().filter(|n| !self.is_member(n)).count() as u32,
            counted_branches: counted.clone().count() as u32,
            branches_in_favour: counted.filter(|b| b.1 > b.2).count() as u32,
        }
    }

    /// Count the ballots on `question` and, if it passed, apply it.
    ///
    /// The caller is responsible for the ballots being genuine, for this
    /// question, and for members having had time to vote; none of that is
    /// checked here. There is no minimum turnout. The question is validated
    /// first, so an impossible one is an error and never a passed vote without
    /// effect.
    pub fn decide(
        &mut self,
        question: Question,
        ballots: &BTreeMap<MemberName, bool>,
        now_ms: u64,
    ) -> Outcome<Decision> {
        match &question {
            Question::RemoveMember(name) => {
                self.member(name)?;
            }
            Question::SetDoor(_) => {}
            Question::SetSizeLimit(limit) => {
                if *limit == 0
                    || *limit > MAX_WORLD_MEMBERS
                    || (*limit as usize) < self.members.len()
                {
                    return Err(WorldError::BadLimits);
                }
            }
            Question::AddBranch(name) => {
                valid_text(name, MAX_COMMUNITY_NAME_BYTES, false)?;
                if self.branches.len() >= MAX_BRANCHES || self.branches.contains(name) {
                    return Err(WorldError::BadLimits);
                }
            }
        }
        let count = self.count(ballots);
        let mut decision = Decision {
            count,
            applied: count.passed(),
            removed: None,
        };
        if decision.applied {
            match question {
                Question::RemoveMember(name) => decision.removed = self.remove(&name, now_ms),
                Question::SetDoor(door) => self.door = door,
                Question::SetSizeLimit(limit) => self.size_limit = limit,
                Question::AddBranch(name) => self.branches.push(name),
            }
        }
        Ok(decision)
    }

    fn remove(&mut self, name: &MemberName, now_ms: u64) -> Option<OwnRecords> {
        let records = self.leave(name)?;
        push_bounded(
            &mut self.removed,
            (name.clone(), now_ms.saturating_add(REMOVED_FOR_MS)),
            MAX_REMEMBERED_NAMES,
        );
        if live(records.joined_at_ms, SPONSOR_ANSWERS_MS, now_ms) {
            if let Some(sponsor) = records.sponsor.as_ref() {
                if let Some(member) = self.members.get_mut(sponsor) {
                    member.paused_until_ms = now_ms.saturating_add(SPONSOR_ANSWERS_MS);
                }
            }
        }
        Some(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_800_000_000_000;

    fn name(n: u32) -> MemberName {
        MemberName(format!("m{n:05}"))
    }

    /// `per_branch[i]` founders in branch `i`, numbered from zero upwards.
    fn world(door: Door, per_branch: &[u32]) -> World {
        let mut founders = Vec::new();
        for (branch, people) in per_branch.iter().enumerate() {
            for _ in 0..*people {
                founders.push((name(founders.len() as u32), BranchId(branch as u16)));
            }
        }
        World::create(
            NewWorld {
                id: WorldId([1; 32]),
                name: "Harbour choir".into(),
                charter: "We sing.\nBe kind.".into(),
                door,
                size_limit: MAX_WORLD_MEMBERS,
                branches: (0..per_branch.len()).map(|i| format!("b{i}")).collect(),
                founders,
            },
            T0,
        )
        .unwrap()
    }

    fn knock(n: u32) -> Knock {
        Knock {
            name: name(n),
            branch: BranchId(0),
            message: "May I join?".into(),
        }
    }

    fn votes(
        yes: impl IntoIterator<Item = u32>,
        no: impl IntoIterator<Item = u32>,
    ) -> BTreeMap<MemberName, bool> {
        let yes = yes.into_iter().map(|n| (name(n), true));
        yes.chain(no.into_iter().map(|n| (name(n), false)))
            .collect()
    }

    // ---- Names ----

    #[test]
    fn one_root_has_a_stable_name_per_world_and_unrelated_names_across_worlds() {
        let root = Controller::incept_single_from_seeds(&[7; 32], &[8; 32]).unwrap();
        let other = Controller::incept_single_from_seeds(&[9; 32], &[10; 32]).unwrap();
        let (a, b) = (WorldId([1; 32]), WorldId([2; 32]));
        let named = |root: &Controller, world: &WorldId| {
            MemberName::from_world_identity(&derive_world_identity(root, world).unwrap().did())
        };
        assert_eq!(named(&root, &a), named(&root, &a));
        assert_ne!(named(&root, &a), named(&root, &b));
        assert_ne!(named(&root, &a), named(&other, &a));
        // The name is not the root's, and does not equal a relationship
        // pseudonym's derivation for the same bytes.
        assert_ne!(named(&root, &a).as_str(), root.did().as_str());
        let bare = root.incept_pairwise_pseudonym(&a.0).unwrap();
        assert_ne!(named(&root, &a).as_str(), bare.did().as_str());
    }

    // ---- Creating ----

    #[test]
    fn a_world_with_bad_text_or_limits_is_refused() {
        let good = NewWorld {
            id: WorldId([1; 32]),
            name: "Choir".into(),
            charter: "Sing".into(),
            door: Door::Open,
            size_limit: 10,
            branches: vec!["north".into()],
            founders: vec![(name(0), BranchId(0))],
        };
        assert!(World::create(good.clone(), T0).is_ok());
        let refused = |change: &dyn Fn(&mut NewWorld)| {
            let mut new = good.clone();
            change(&mut new);
            World::create(new, T0).unwrap_err()
        };
        for text in ["", "  ", "a\u{202E}b", "a\u{200B}", "a\nb", "a\0b"] {
            assert_eq!(refused(&|n| n.name = text.into()), WorldError::BadText);
        }
        let long = "x".repeat(MAX_COMMUNITY_NAME_BYTES + 1);
        assert_eq!(refused(&|n| n.name = long.clone()), WorldError::BadText);
        assert_eq!(
            refused(&|n| n.branches[0] = long.clone()),
            WorldError::BadText
        );
        let long = "x".repeat(MAX_COMMUNITY_CHARTER_BYTES + 1);
        assert_eq!(refused(&|n| n.charter = long.clone()), WorldError::BadText);
        for limit in [0, MAX_WORLD_MEMBERS + 1] {
            assert_eq!(refused(&|n| n.size_limit = limit), WorldError::BadLimits);
        }
        assert_eq!(refused(&|n| n.branches.clear()), WorldError::BadLimits);
        assert_eq!(
            refused(&|n| n.branches.push("north".into())),
            WorldError::BadLimits
        );
        let many = (0..=MAX_BRANCHES)
            .map(|i| format!("b{i}"))
            .collect::<Vec<_>>();
        assert_eq!(
            refused(&|n| n.branches = many.clone()),
            WorldError::BadLimits
        );
        assert_eq!(refused(&|n| n.founders.clear()), WorldError::BadLimits);
        assert_eq!(
            refused(&|n| n.founders = (0..11).map(|i| (name(i), BranchId(0))).collect()),
            WorldError::BadLimits
        );
        assert_eq!(
            refused(&|n| n.founders[0].1 = BranchId(1)),
            WorldError::UnknownBranch
        );
        assert_eq!(
            refused(&|n| n.founders = vec![(name(0), BranchId(0)); 2]),
            WorldError::AlreadyAMember
        );
    }

    #[test]
    fn only_open_and_knock_worlds_may_be_advertised() {
        assert_eq!(Door::Open.public_mode(), Some(MembershipMode::Open));
        assert_eq!(
            Door::Knock.public_mode(),
            Some(MembershipMode::ApprovalRequired)
        );
        assert_eq!(Door::Invited.public_mode(), None);
        assert_eq!(Door::Hidden.public_mode(), None);
    }

    // ---- Doors ----

    #[test]
    fn each_door_opens_only_its_own_way() {
        let enter = |door| world(door, &[3]).enter(name(50), BranchId(0), T0);
        let knocked = |door| world(door, &[3]).knock(knock(50), T0);
        assert_eq!(enter(Door::Open), Ok(()));
        assert_eq!(enter(Door::Knock), Err(WorldError::DoorClosed));
        assert_eq!(enter(Door::Invited), Err(WorldError::DoorClosed));
        assert_eq!(enter(Door::Hidden), Err(WorldError::NoSuchWorld));
        assert_eq!(knocked(Door::Open), Err(WorldError::DoorClosed));
        assert_eq!(knocked(Door::Knock), Ok(()));
        assert_eq!(knocked(Door::Invited), Err(WorldError::DoorClosed));
        assert_eq!(knocked(Door::Hidden), Err(WorldError::NoSuchWorld));
    }

    #[test]
    fn a_full_world_admits_nobody_until_someone_leaves() {
        let mut w = world(Door::Open, &[3]);
        w.size_limit = 3;
        assert_eq!(w.enter(name(9), BranchId(0), T0), Err(WorldError::Full));
        w.leave(&name(0)).unwrap();
        assert_eq!(
            w.enter(name(9), BranchId(4), T0),
            Err(WorldError::UnknownBranch)
        );
        w.enter(name(9), BranchId(0), T0).unwrap();
        assert_eq!(
            w.enter(name(9), BranchId(0), T0),
            Err(WorldError::AlreadyAMember)
        );
    }

    // ---- Knocks ----

    #[test]
    fn a_knock_waits_once_and_acceptance_makes_a_sponsor() {
        let mut w = world(Door::Knock, &[3]);
        w.knock(knock(50), T0).unwrap();
        let mut second = knock(50);
        second.message = "Hello? Hello?".into();
        w.knock(second, T0 + 1).unwrap();
        let waiting = w.waiting_knocks(&name(0), T0 + 1).unwrap();
        assert_eq!(waiting, vec![knock(50)], "the first message stands");
        assert_eq!(w.waiting_knocks(&name(77), T0), Err(WorldError::NotAMember));
        assert_eq!(
            w.accept_knock(&name(77), &name(50), T0),
            Err(WorldError::NotAMember)
        );
        assert_eq!(
            w.accept_knock(&name(1), &name(51), T0),
            Err(WorldError::NoSuchKnock)
        );
        w.accept_knock(&name(1), &name(50), T0 + 2).unwrap();
        assert_eq!(w.sponsor_of(&name(0), &name(50)), Ok(Some(&name(1))));
        assert!(w.waiting_knocks(&name(0), T0 + 2).unwrap().is_empty());
        assert_eq!(w.knock(knock(50), T0 + 3), Err(WorldError::AlreadyAMember));
    }

    #[test]
    fn someone_turned_away_or_removed_cannot_tell_from_the_answers() {
        let mut w = world(Door::Knock, &[3]);
        w.knock(knock(50), T0).unwrap();
        w.knock(knock(51), T0).unwrap();
        w.decline_knock(&name(0), &name(50), T0).unwrap();
        w.enter(name(52), BranchId(0), T0).unwrap_err();
        w.removed.push((name(52), T0 + REMOVED_FOR_MS));
        // Declined, still waiting, removed, and new: the same answer.
        for n in [50, 51, 52, 53] {
            assert_eq!(w.knock(knock(n), T0 + 1), Ok(()));
        }
        let waiting = w.waiting_knocks(&name(0), T0 + 1).unwrap();
        let names: Vec<_> = waiting.iter().map(|k| k.name.clone()).collect();
        assert_eq!(names, vec![name(51), name(53)]);
        // With the queue full, still the same answer for all of them.
        for n in 100..100 + MAX_WAITING_KNOCKS as u32 - 2 {
            w.knock(knock(n), T0 + 1).unwrap();
        }
        for n in [50, 51, 52, 999] {
            assert_eq!(w.knock(knock(n), T0 + 2), Err(WorldError::TooManyKnocks));
        }
        // Unanswered knocks expire and make room; a declined name may try again.
        let later = T0 + 1 + REQUEST_LIFETIME_MS;
        assert!(w.waiting_knocks(&name(0), later).unwrap().is_empty());
        w.knock(knock(50), later).unwrap();
        assert_eq!(w.waiting_knocks(&name(0), later).unwrap().len(), 1);
    }

    #[test]
    fn knock_messages_are_short_and_plain() {
        let mut w = world(Door::Knock, &[3]);
        for message in [
            String::new(),
            "x".repeat(MAX_KNOCK_BYTES + 1),
            "a\nb".into(),
        ] {
            let bad = Knock {
                message,
                ..knock(50)
            };
            assert_eq!(w.knock(bad, T0), Err(WorldError::BadText));
        }
    }

    #[test]
    fn one_member_can_let_in_only_so_many_per_quarter() {
        let mut w = world(Door::Knock, &[3]);
        for n in 0..=ADMISSIONS_PER_QUARTER as u32 {
            w.knock(knock(100 + n), T0).unwrap();
        }
        for n in 0..ADMISSIONS_PER_QUARTER as u32 {
            w.accept_knock(&name(0), &name(100 + n), T0).unwrap();
        }
        let last = name(100 + ADMISSIONS_PER_QUARTER as u32);
        assert_eq!(
            w.accept_knock(&name(0), &last, T0 + 1),
            Err(WorldError::BudgetSpent(T0 + QUARTER_MS))
        );
        w.accept_knock(&name(1), &last, T0 + 1).unwrap();
    }

    // ---- Invitations and sponsors ----

    #[test]
    fn people_just_let_in_cannot_let_in_others_so_one_member_cannot_flood_a_world() {
        // Everyone let in immediately tries to let in as many as they can.
        let mut w = world(Door::Knock, &[5]);
        let (mut next, mut queue, mut at) = (100u32, vec![name(0)], 0);
        while at < queue.len() && w.member_count() < 500 {
            let host = queue[at].clone();
            at += 1;
            for _ in 0..ADMISSIONS_PER_QUARTER {
                w.knock(knock(next), T0).unwrap();
                if w.accept_knock(&host, &name(next), T0).is_ok() {
                    queue.push(name(next));
                } else {
                    w.decline_knock(&name(0), &name(next), T0).unwrap();
                }
                next += 1;
            }
        }
        assert_eq!(w.member_count(), 5 + ADMISSIONS_PER_QUARTER);
    }

    #[test]
    fn the_wait_to_let_people_in_cannot_be_dodged_by_leaving() {
        let mut w = world(Door::Knock, &[5]);
        w.knock(knock(50), T0).unwrap();
        w.accept_knock(&name(0), &name(50), T0).unwrap();
        w.knock(knock(51), T0).unwrap();
        let early = Err(WorldError::InviteTooEarly(T0 + INVITE_AFTER_MS));
        assert_eq!(w.accept_knock(&name(50), &name(51), T0), early);
        // The sponsor leaving clears who brought them in, not the wait.
        w.leave(&name(0)).unwrap();
        assert_eq!(w.accept_knock(&name(50), &name(51), T0), early);
        // A founder who left and came back is a newcomer, with a fresh wait.
        w.knock(knock(0), T0).unwrap();
        w.accept_knock(&name(1), &name(0), T0).unwrap();
        assert_eq!(w.accept_knock(&name(0), &name(51), T0), early);
        // After the wait, it works.
        let later = T0 + INVITE_AFTER_MS;
        assert_eq!(w.accept_knock(&name(50), &name(51), later - 1), early);
        w.knock(knock(52), later).unwrap();
        w.accept_knock(&name(50), &name(52), later).unwrap();
    }

    #[test]
    fn inviting_needs_ninety_days_and_allows_two_per_quarter() {
        let mut w = world(Door::Hidden, &[3]);
        let ready = T0 + INVITE_AFTER_MS;
        assert_eq!(
            w.invite(&name(0), &name(50), ready - 1),
            Err(WorldError::InviteTooEarly(ready))
        );
        w.invite(&name(0), &name(50), ready).unwrap();
        assert_eq!(
            w.invite(&name(1), &name(50), ready),
            Err(WorldError::AlreadyInvited)
        );
        assert_eq!(
            w.invite(&name(0), &name(1), ready),
            Err(WorldError::AlreadyAMember)
        );
        w.enter(name(50), BranchId(0), ready + 1).unwrap();
        assert_eq!(w.sponsor_of(&name(2), &name(50)), Ok(Some(&name(0))));
        w.invite(&name(0), &name(51), ready + 5).unwrap();
        assert_eq!(
            w.invite(&name(0), &name(52), ready + 6),
            Err(WorldError::BudgetSpent(ready + QUARTER_MS))
        );
        // Refused invitations above cost nothing, and one unit returns at a time.
        w.invite(&name(0), &name(52), ready + QUARTER_MS).unwrap();
        assert_eq!(
            w.invite(&name(0), &name(53), ready + QUARTER_MS),
            Err(WorldError::BudgetSpent(ready + 5 + QUARTER_MS))
        );
        // An invitation is for one name and expires.
        assert_eq!(
            w.enter(name(60), BranchId(0), ready),
            Err(WorldError::NoSuchWorld)
        );
        assert_eq!(
            w.enter(name(51), BranchId(0), ready + 5 + REQUEST_LIFETIME_MS),
            Err(WorldError::NoSuchWorld)
        );
    }

    #[test]
    fn a_sponsor_answers_for_whom_they_brought_in() {
        let everyone = votes(0..5, []);
        for (removed_after, paused) in [(SPONSOR_ANSWERS_MS - 1, true), (SPONSOR_ANSWERS_MS, false)]
        {
            let mut w = world(Door::Invited, &[5]);
            let joined = T0 + INVITE_AFTER_MS;
            w.invite(&name(0), &name(50), joined).unwrap();
            w.enter(name(50), BranchId(0), joined).unwrap();
            let now = joined + removed_after;
            let decision = w
                .decide(Question::RemoveMember(name(50)), &everyone, now)
                .unwrap();
            assert!(decision.applied);
            assert_eq!(decision.removed.unwrap().sponsor, Some(name(0)));
            let until = now + SPONSOR_ANSWERS_MS;
            let next = w.invite(&name(0), &name(51), now + 1);
            if paused {
                assert_eq!(next, Err(WorldError::SponsorPaused(until)));
                w.invite(&name(0), &name(51), until).unwrap();
            } else {
                assert_eq!(next, Ok(()));
            }
            // Nobody else is affected, and the removed name stays out for a while.
            w.invite(&name(1), &name(52), now + 1).unwrap();
            assert_eq!(
                w.invite(&name(2), &name(50), now + 1),
                Err(WorldError::RemovedUntil(now + REMOVED_FOR_MS))
            );
        }
    }

    #[test]
    fn a_person_leaving_by_choice_costs_the_sponsor_nothing() {
        let mut w = world(Door::Knock, &[3]);
        w.knock(knock(50), T0).unwrap();
        w.accept_knock(&name(0), &name(50), T0).unwrap();
        w.leave(&name(50)).unwrap();
        w.knock(knock(51), T0).unwrap();
        w.accept_knock(&name(0), &name(51), T0).unwrap();
    }

    // ---- Contact ----

    #[test]
    fn contact_needs_both_sides() {
        let mut w = world(Door::Open, &[3]);
        let (a, b) = (name(0), name(1));
        assert_eq!(w.offer_contact(&a, &b, T0), Ok(ContactState::Offered));
        assert_eq!(w.offer_contact(&a, &b, T0), Ok(ContactState::Offered));
        assert!(w.contacts_of(&a).unwrap().is_empty());
        assert_eq!(w.offers_to(&b, T0).unwrap(), vec![&a]);
        assert_eq!(w.offer_contact(&b, &a, T0), Ok(ContactState::Connected));
        assert_eq!(w.contacts_of(&a).unwrap(), vec![&b]);
        assert_eq!(w.contacts_of(&b).unwrap(), vec![&a]);
        assert!(w.offers_to(&b, T0).unwrap().is_empty());
        assert_eq!(w.offer_contact(&a, &a, T0), Err(WorldError::SamePerson));
        assert_eq!(
            w.offer_contact(&a, &name(9), T0),
            Err(WorldError::NotAMember)
        );
        assert_eq!(
            w.offer_contact(&name(9), &a, T0),
            Err(WorldError::NotAMember)
        );
    }

    #[test]
    fn an_expired_offer_does_not_connect() {
        let mut w = world(Door::Open, &[3]);
        w.offer_contact(&name(0), &name(1), T0).unwrap();
        let later = T0 + REQUEST_LIFETIME_MS;
        assert!(w.offers_to(&name(1), later).unwrap().is_empty());
        assert_eq!(
            w.offer_contact(&name(1), &name(0), later),
            Ok(ContactState::Offered)
        );
    }

    #[test]
    fn open_offers_are_bounded() {
        let mut w = world(Door::Open, &[MAX_OPEN_OFFERS as u32 + 3]);
        for n in 1..=MAX_OPEN_OFFERS as u32 {
            w.offer_contact(&name(0), &name(n), T0).unwrap();
        }
        let one_more = name(MAX_OPEN_OFFERS as u32 + 1);
        assert_eq!(
            w.offer_contact(&name(0), &one_more, T0),
            Err(WorldError::TooManyOffers)
        );
        w.close_contact(&name(0), &name(1)).unwrap();
        w.offer_contact(&name(0), &one_more, T0).unwrap();
    }

    // ---- Quiet, close, leave ----

    #[test]
    fn a_quiet_member_is_shown_no_offers_and_the_sender_cannot_tell() {
        let mut w = world(Door::Open, &[5]);
        w.set_quiet(&name(1), true).unwrap();
        assert_eq!(
            w.offer_contact(&name(0), &name(1), T0),
            Ok(ContactState::Offered)
        );
        assert!(w.offers_to(&name(1), T0).unwrap().is_empty());
        // Still a full member.
        assert_eq!(w.count(&votes([1], [])).yes, 1);
        w.set_quiet(&name(1), false).unwrap();
        assert_eq!(w.offers_to(&name(1), T0).unwrap(), vec![&name(0)]);
    }

    #[test]
    fn closing_takes_one_side_and_stays_closed_even_if_the_other_leaves_and_returns() {
        let mut w = world(Door::Open, &[3]);
        let (a, b) = (name(0), name(1));
        w.offer_contact(&a, &b, T0).unwrap();
        w.offer_contact(&b, &a, T0).unwrap();
        w.close_contact(&a, &b).unwrap();
        assert!(w.contacts_of(&a).unwrap().is_empty());
        assert!(w.contacts_of(&b).unwrap().is_empty());
        assert_eq!(w.offer_contact(&b, &a, T0), Ok(ContactState::Offered));
        assert!(w.offers_to(&a, T0).unwrap().is_empty());
        w.leave(&b).unwrap();
        w.enter(b.clone(), BranchId(0), T0).unwrap();
        w.offer_contact(&b, &a, T0).unwrap();
        assert!(w.offers_to(&a, T0).unwrap().is_empty());
        // Only the one who closed it can open it again.
        assert_eq!(w.offer_contact(&a, &b, T0), Ok(ContactState::Connected));
    }

    #[test]
    fn leaving_returns_the_members_own_records_and_the_world_forgets_them() {
        let mut w = world(Door::Knock, &[4]);
        let me = name(0);
        let now = T0 + INVITE_AFTER_MS;
        w.offer_contact(&me, &name(1), now).unwrap();
        w.offer_contact(&name(1), &me, now).unwrap();
        w.offer_contact(&me, &name(2), now).unwrap();
        w.close_contact(&me, &name(3)).unwrap();
        w.invite(&me, &name(60), now).unwrap();
        w.knock(knock(50), now).unwrap();
        w.accept_knock(&me, &name(50), now).unwrap();
        w.set_quiet(&me, true).unwrap();
        let records = w.leave(&me).unwrap();
        assert_eq!(
            records,
            OwnRecords {
                world: WorldId([1; 32]),
                name: me.clone(),
                branch: BranchId(0),
                joined_at_ms: T0,
                quiet: true,
                sponsor: None,
                contacts: vec![name(1)],
                offers: vec![name(2)],
                closed: vec![name(3)],
                invited: vec![name(60)],
            }
        );
        assert!(!w.is_member(&me));
        assert!(!format!("{w:?}").contains(me.as_str()));
        assert_eq!(w.leave(&me), None);
    }

    #[test]
    fn nothing_can_stop_a_member_from_leaving() {
        // Full world, every door, sponsor paused, being voted on, last one out.
        for door in [Door::Open, Door::Knock, Door::Invited, Door::Hidden] {
            let mut w = world(door, &[6, 6]);
            w.size_limit = 12;
            w.member_mut(&name(0)).unwrap().paused_until_ms = u64::MAX;
            let nobody_wants_it = votes([], 0..12);
            w.decide(Question::RemoveMember(name(0)), &nobody_wants_it, 0)
                .unwrap();
            for n in 0..12 {
                assert!(w.leave(&name(n)).is_some(), "{door:?} {n}");
            }
            assert_eq!(w.member_count(), 0);
        }
    }

    // ---- Deciding ----

    #[test]
    fn a_thousand_fakes_in_one_branch_do_not_pass_the_breadth_rule() {
        // Five branches of 20 real members, then 1,000 names walk into branch 0.
        let mut w = world(Door::Open, &[20; 5]);
        for n in 1_000..2_000 {
            w.enter(name(n), BranchId(0), T0).unwrap();
        }
        // Every fake votes yes and every other member votes no.
        let ballots = votes(1_000..2_000, 0..100);
        let decision = w
            .decide(Question::RemoveMember(name(99)), &ballots, T0)
            .unwrap();
        assert_eq!(
            decision.count,
            BreadthCount {
                yes: 1_000,
                no: 100,
                not_members: 0,
                counted_branches: 5,
                branches_in_favour: 1,
            }
        );
        assert!(!decision.applied);
        assert!(w.is_member(&name(99)));
        // They cannot vote themselves more branches either.
        for n in 0..10 {
            let more = Question::AddBranch(format!("fake{n}"));
            assert!(!w.decide(more, &ballots, T0).unwrap().applied);
        }
    }

    #[test]
    fn documented_limit_fakes_spread_over_most_branches_do_pass() {
        // Not a defence that works: this records where the rule ends, so nobody
        // claims more for it. Keeping fakes out is the door's and sponsors' job.
        let mut w = world(Door::Open, &[20; 5]);
        for n in 0..63 {
            w.enter(name(1_000 + n), BranchId((n % 3) as u16), T0)
                .unwrap();
        }
        let count = w.count(&votes(1_000..1_063, 0..60));
        assert_eq!((count.branches_in_favour, count.counted_branches), (3, 5));
        assert!(count.passed());
    }

    #[test]
    fn documented_limit_with_one_counted_branch_the_rule_is_a_plain_majority() {
        let w = world(Door::Open, &[9, 4, 4]);
        let count = w.count(&votes(0..9, 9..17));
        assert_eq!((count.branches_in_favour, count.counted_branches), (1, 1));
        assert!(count.passed());
        // No branch large enough: likewise only the majority of voters.
        let w = world(Door::Open, &[4, 4]);
        assert!(w.count(&votes(0..3, 3..5)).passed());
    }

    #[test]
    fn both_halves_of_the_rule_are_needed_and_ties_fail() {
        let w = world(Door::Open, &[10; 4]);
        // In favour in 3 of 4 branches by one vote each, outvoted overall.
        let narrow = w.count(&votes([0, 10, 20], 30..40));
        assert_eq!(narrow.branches_in_favour, 3);
        assert!(!narrow.passed());
        // Ahead overall, in favour in exactly half of the branches.
        let half = w.count(&votes(0..20, 20..30));
        assert_eq!((half.branches_in_favour, half.counted_branches), (2, 4));
        assert!(!half.passed());
        // A tie among voters, and nobody voting.
        assert!(!w.count(&votes(0..20, 20..40)).passed());
        assert!(!w.count(&votes([], [])).passed());
        // Both.
        assert!(w.count(&votes(0..30, 30..40)).passed());
    }

    #[test]
    fn only_members_count_and_branches_of_five_are_the_smallest_counted() {
        let w = world(Door::Open, &[5, 4]);
        let count = w.count(&votes([0, 1, 500, 501], [5]));
        assert_eq!((count.yes, count.no, count.not_members), (2, 1, 2));
        assert_eq!(count.counted_branches, 1);
    }

    #[test]
    fn a_question_is_checked_before_the_votes_and_applied_only_if_it_passed() {
        let mut w = world(Door::Open, &[5, 5]);
        let (all, none) = (votes(0..10, []), votes([], 0..10));
        assert!(
            !w.decide(Question::SetDoor(Door::Hidden), &none, T0)
                .unwrap()
                .applied
        );
        assert_eq!(w.door(), Door::Open);
        assert!(
            w.decide(Question::SetDoor(Door::Hidden), &all, T0)
                .unwrap()
                .applied
        );
        assert_eq!(w.door(), Door::Hidden);
        for limit in [0, 9, MAX_WORLD_MEMBERS + 1] {
            let question = Question::SetSizeLimit(limit);
            assert_eq!(w.decide(question, &all, T0), Err(WorldError::BadLimits));
        }
        w.decide(Question::SetSizeLimit(10), &all, T0).unwrap();
        assert_eq!(w.size_limit, 10);
        w.decide(Question::AddBranch("south".into()), &all, T0)
            .unwrap();
        assert_eq!(w.branches().len(), 3);
        let same = Question::AddBranch("south".into());
        assert_eq!(w.decide(same, &all, T0), Err(WorldError::BadLimits));
        let missing = Question::RemoveMember(name(77));
        assert_eq!(w.decide(missing, &all, T0), Err(WorldError::NotAMember));
    }

    #[test]
    fn a_clock_that_goes_backwards_or_overflows_grants_nothing() {
        let mut w = world(Door::Invited, &[3]);
        assert_eq!(
            w.invite(&name(0), &name(50), 0),
            Err(WorldError::InviteTooEarly(T0 + INVITE_AFTER_MS))
        );
        w.invite(&name(0), &name(50), u64::MAX).unwrap();
        w.invite(&name(0), &name(51), u64::MAX).unwrap();
        assert_eq!(
            w.invite(&name(0), &name(52), T0 + INVITE_AFTER_MS),
            Err(WorldError::BudgetSpent(u64::MAX))
        );
    }

    #[test]
    fn remembered_names_are_bounded_and_forget_the_oldest_first() {
        let mut list = Vec::new();
        for n in 0..10 {
            push_bounded(&mut list, n, 4);
        }
        assert_eq!(list, vec![6, 7, 8, 9]);
    }
}
