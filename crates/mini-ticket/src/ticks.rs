//! Pay-per-chunk ticks: streaming micropayments for swarm delivery.
//!
//! **Maturity: experimental prototype, unaudited, test credit only
//! (D-0795, D-0037/D-0047).** Nothing in the tree calls this module; it moves
//! no money and is not wired to any ledger, session or user interface.
//!
//! One *tick* pays for one chunk. A tick is 32 bytes: the next value of a hash
//! chain the viewer committed to with a single signature (PayWord, Rivest and
//! Shamir, 1996). Each tick is also a tiny lottery ticket worth its price on
//! average (Rivest, "Electronic Lottery Tickets as Micropayments", 1997), so
//! only the rare winning ticks ever need the canonical ledger. Nothing here is
//! a new cryptographic primitive, but **this composition of the two is ours and
//! nobody outside this repository has reviewed it**.
//!
//! Why neither side can steer the draw alone: tick `i` wins if
//! `H(session, seeder_secret, x_i)` is small enough. The seeder commits to its
//! secret before the viewer picks the chain, so the viewer cannot aim. The
//! seeder does not know `x_i` until it is paid, so it cannot see ahead and quit
//! before a losing streak. Every tick is a separate draw. A viewer and a seeder
//! who *collude* can steer it freely, which is why every slot has its own
//! escrow: they can only win back money that was set aside for that slot.
//!
//! What this cannot do:
//! - stop someone who holds the bytes from sharing them elsewhere, or stop a
//!   viewer and a seeder who agree to cut out the author;
//! - stop a purse owner from signing one slot for many seeders at once. That is
//!   provable afterwards and costs the bond, but the number of victims before
//!   the proof is not bounded, so a large enough fraud still pays;
//! - prove that a purse key belongs to any identity root, or hide that one
//!   purse was used with several seeders;
//! - protect an honest viewer who forgets, after a crash, that a slot was
//!   already signed. Callers must store the slot as used *before* signing;
//! - replace the ledger. [`PurseBook`] is a model of rules a ledger would have
//!   to enforce. Funding there is unauthenticated: a real funding transaction
//!   must be signed by the purse key, or anyone could take the purse id first.

use mini_crypto::keys::{Signature, SigningKey, VerifyingKey};
use mini_crypto::{HashAlgorithm, SignatureSuite};
use std::collections::BTreeMap;

pub type Hash = [u8; 32];

/// Bytes one tick pays for: the 1 MiB chunk `mini-media` already uses.
pub const TICK_BYTES: u64 = 1024 * 1024;
/// Longest chain in one session (4 GiB of chunks).
pub const MAX_TICKS: u32 = 4096;
/// Written words up to this size never carry a price (D-0311).
pub const FREE_TEXT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickError {
    /// Prices, lengths or the prize make no sense together.
    BadTerms,
    BadSignature,
    /// The revealed value is not the next one in the chain.
    BadTick,
    /// The seeder's revealed secret is not the one it committed to.
    BadSecret,
    ChainSpent,
    NothingWon,
    UnknownPurse,
    /// This slot was already used by this purse in this period.
    SlotTaken,
    AlreadyClaimed,
    /// The period has not begun, or the purse cannot be closed yet.
    TooEarly,
    Expired,
    /// The slot's escrow is too small for the session it is asked to back.
    PurseEmpty,
    /// Signed for a different network than this one.
    WrongNetwork,
    /// The purse was already caught using a slot twice.
    Punished,
}
impl std::fmt::Display for TickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tick payment refused: {self:?}")
    }
}
impl std::error::Error for TickError {}
pub type Result<T> = std::result::Result<T, TickError>;

/// Domain-separated, length-prefixed hash: no two field lists collide.
pub(crate) fn hash(domain: &str, parts: &[&[u8]]) -> Hash {
    let mut buf = Vec::with_capacity(160);
    buf.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    buf.extend_from_slice(domain.as_bytes());
    for p in parts {
        buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
        buf.extend_from_slice(p);
    }
    HashAlgorithm::Blake3.digest(&buf)
}
fn link(x: &Hash) -> Hash {
    hash("mininet/tick-link/v1", &[x])
}

// ---------------------------------------------------------------- prices

/// What a thing is, for the one rule that decides whether it may cost anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Posts, comments, votes, profiles, messages.
    Words,
    /// Photos, sound, video, files.
    Media,
}

/// Price of one chunk. Two separate numbers, always shown separately: the
/// seeder is paid for carrying, the author for the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub seed: u64,
    pub view: u64,
}
impl Price {
    pub fn total(self) -> Option<u64> {
        self.seed.checked_add(self.view)
    }
    /// What `ticks` chunks cost. Show and check this, not the author's figure:
    /// see the rounding note on [`price_per_tick`].
    pub fn for_ticks(self, ticks: u32) -> u128 {
        (u128::from(self.seed) + u128::from(self.view)) * u128::from(ticks)
    }
}

/// `None` means free, and words are always free (D-0311): there is no argument
/// that could make them cost something. The caller states the [`Kind`]; nothing
/// here can check it.
///
/// `view_total` is rounded *up* to a whole unit per chunk, so the viewer pays up
/// to one unit per chunk more than the author asked. For a price far below the
/// number of chunks that is a large multiple (1 unit over 4096 chunks costs
/// 4096), so callers must price in small units and show [`Price::for_ticks`].
/// Whether an author may set `view_total` at all is open: D-0544 says no.
pub fn price_per_tick(kind: Kind, bytes: u64, seed_ask: u64, view_total: u64) -> Option<Price> {
    if kind == Kind::Words || bytes <= FREE_TEXT_BYTES {
        return None;
    }
    let ticks = bytes.div_ceil(TICK_BYTES);
    Some(Price {
        seed: seed_ask,
        view: view_total.div_ceil(ticks),
    })
}

/// The owner's own spending rule, so watching never means deciding every time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    pub per_day: u64,
    /// Anything up to this just plays.
    pub play_without_asking: u64,
    pub spent_today: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    Play,
    AskFirst,
    OverDailyLimit,
}
impl Allowance {
    pub fn check(&self, item: u64) -> Ask {
        match self.spent_today.checked_add(item) {
            Some(t) if t <= self.per_day => {
                if item <= self.play_without_asking {
                    Ask::Play
                } else {
                    Ask::AskFirst
                }
            }
            _ => Ask::OverDailyLimit,
        }
    }
}

// --------------------------------------------------------------- opening

/// Everything the viewer signs, once per seeder. It names no person and no
/// content: `purse` is a throwaway key, the payouts are one-time addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// The one network this may be claimed on.
    pub network: Hash,
    pub purse: Hash,
    /// The period this may be used in, and a numbered slot inside it. A purse
    /// may use each slot once; using it twice is provable cheating.
    pub period: u32,
    pub slot: u16,
    pub seeder_payout: Hash,
    pub author_payout: Hash,
    pub price: Price,
    /// What one winning tick pays.
    pub prize: u64,
    pub max_ticks: u32,
    /// `H(secret)`, chosen by the seeder before it sees `anchor`.
    pub seeder_commit: Hash,
    /// First value of the viewer's chain.
    pub anchor: Hash,
}
impl Opening {
    pub fn check(&self) -> Result<()> {
        let price = self.price.total().ok_or(TickError::BadTerms)?;
        let ok = price > 0 && price <= self.prize && (1..=MAX_TICKS).contains(&self.max_ticks);
        if ok {
            Ok(())
        } else {
            Err(TickError::BadTerms)
        }
    }
    pub fn session(&self) -> Hash {
        hash(
            "mininet/tick-opening/v1",
            &[
                &self.network,
                &self.purse,
                &self.period.to_be_bytes(),
                &self.slot.to_be_bytes(),
                &self.seeder_payout,
                &self.author_payout,
                &self.price.seed.to_be_bytes(),
                &self.price.view.to_be_bytes(),
                &self.prize.to_be_bytes(),
                &self.max_ticks.to_be_bytes(),
                &self.seeder_commit,
                &self.anchor,
            ],
        )
    }
    /// Does tick value `x` win? The chance is price / prize, to within 2^-64.
    fn wins(&self, session: &Hash, secret: &Hash, x: &Hash) -> bool {
        let h = hash("mininet/tick-draw/v1", &[session, secret, x]);
        let draw = u64::from_be_bytes(h[..8].try_into().expect("8 bytes"));
        let price = self.price.for_ticks(1);
        (draw as u128) * (self.prize as u128) < price << 64
    }
}

#[derive(Clone)]
pub struct SignedOpening {
    pub opening: Opening,
    pub key: VerifyingKey,
    pub signature: Signature,
}
impl SignedOpening {
    pub fn verify(&self) -> Result<Hash> {
        self.opening.check()?;
        if self.key.suite() != SignatureSuite::Ed25519 || purse_id(&self.key) != self.opening.purse
        {
            return Err(TickError::BadSignature);
        }
        let session = self.opening.session();
        self.key
            .verify_strict(&session, &self.signature)
            .map_err(|_| TickError::BadSignature)?;
        Ok(session)
    }
}
pub fn purse_id(key: &VerifyingKey) -> Hash {
    hash("mininet/purse/v1", &[&key.to_bytes()])
}
/// The only thing this module signs, and the only shape it accepts. Ed25519
/// only: `SigningKey::sign` panics on any other suite, so refuse it first.
fn sign_opening(key: &SigningKey, opening: Opening) -> Result<SignedOpening> {
    opening.check()?;
    if key.suite() != SignatureSuite::Ed25519 || purse_id(&key.verifying_key()) != opening.purse {
        return Err(TickError::BadSignature);
    }
    let signature = key.sign(&opening.session());
    Ok(SignedOpening {
        opening,
        key: key.verifying_key(),
        signature,
    })
}

// ------------------------------------------------------------ the viewer

/// The viewer's side of one session with one seeder.
pub struct Viewer {
    pub signed: SignedOpening,
    chain: Vec<Hash>,
    next: usize,
}
impl Viewer {
    /// `chain_seed` must be fresh randomness; `opening.anchor` is filled here.
    pub fn open(key: &SigningKey, chain_seed: &Hash, mut opening: Opening) -> Result<Self> {
        opening.check()?;
        let n = opening.max_ticks as usize;
        let mut chain = vec![[0u8; 32]; n + 1];
        chain[n] = hash("mininet/tick-seed/v1", &[chain_seed]);
        for i in (0..n).rev() {
            chain[i] = link(&chain[i + 1]);
        }
        opening.anchor = chain[0];
        Ok(Self {
            signed: sign_opening(key, opening)?,
            chain,
            next: 1,
        })
    }
    /// Pay for the next chunk. At most one unearned tick is ever out.
    pub fn pay(&mut self) -> Result<Hash> {
        let x = *self.chain.get(self.next).ok_or(TickError::ChainSpent)?;
        self.next += 1;
        Ok(x)
    }
    pub fn paid(&self) -> u128 {
        // `next` starts at 1 and never passes MAX_TICKS + 1.
        self.signed.opening.price.for_ticks(self.next as u32 - 1)
    }
}

// ------------------------------------------------------------ the seeder

/// A secret for exactly one session. Not `Clone`, and consumed by `accept`:
/// reusing one after a claim revealed it would let a viewer aim at losing.
pub struct SeederSecret(Hash);
impl SeederSecret {
    pub fn from_random(random: Hash) -> Self {
        Self(random)
    }
    pub fn commit(&self) -> Hash {
        hash("mininet/tick-secret/v1", &[&self.0])
    }
}

/// What a seeder insists on before it serves anyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeederTerms {
    pub network: Hash,
    /// Lowest acceptable price, both parts. Checking the author's part is what
    /// lets an honest seeder refuse a viewer who quietly left the author out.
    pub price: Price,
    pub payout: Hash,
    pub author_payout: Hash,
}

pub struct Seeder {
    signed: SignedOpening,
    session: Hash,
    secret: SeederSecret,
    last: Hash,
    ticks: u32,
    wins: u32,
}
impl Seeder {
    /// Check the viewer's side of the deal. This cannot see the ledger: call
    /// [`PurseBook::covers`] as well before sending the first chunk.
    pub fn accept(
        signed: SignedOpening,
        secret: SeederSecret,
        terms: &SeederTerms,
    ) -> Result<Self> {
        let session = signed.verify()?;
        let o = &signed.opening;
        if o.seeder_commit != secret.commit() {
            return Err(TickError::BadSecret);
        }
        if o.network != terms.network {
            return Err(TickError::WrongNetwork);
        }
        if o.price.seed < terms.price.seed
            || o.price.view < terms.price.view
            || o.seeder_payout != terms.payout
            || o.author_payout != terms.author_payout
        {
            return Err(TickError::BadTerms);
        }
        let last = o.anchor;
        Ok(Self {
            signed,
            session,
            secret,
            last,
            ticks: 0,
            wins: 0,
        })
    }
    /// Check a tick. `Ok(true)` means it also won. After `Ok`, send one chunk.
    pub fn receive(&mut self, x: Hash) -> Result<bool> {
        if self.ticks >= self.signed.opening.max_ticks {
            return Err(TickError::ChainSpent);
        }
        if link(&x) != self.last {
            return Err(TickError::BadTick);
        }
        self.last = x;
        self.ticks += 1;
        let won = self.signed.opening.wins(&self.session, &self.secret.0, &x);
        self.wins += won as u32;
        Ok(won)
    }
    pub fn chunks_owed(&self) -> u32 {
        self.ticks
    }
    /// Close the session. Only now does the secret leave the device, and only
    /// if something was won.
    pub fn close(self) -> Option<Claim> {
        (self.wins > 0).then_some(Claim {
            signed: self.signed,
            secret: self.secret.0,
            last: self.last,
            ticks: self.ticks,
        })
    }
}

/// One session's winnings. Constant size however many chunks were served,
/// because the last chain value reproduces all the earlier ones.
///
/// It is not signed by the seeder, so anyone who sees one can hash `last`
/// forward and submit a shorter version. [`PurseBook::redeem`] therefore lets a
/// longer claim of the same session collect the difference.
#[derive(Clone)]
pub struct Claim {
    pub signed: SignedOpening,
    pub secret: Hash,
    pub last: Hash,
    pub ticks: u32,
}
impl Claim {
    /// Anyone can check it: re-walk the chain, recount the wins.
    pub fn verify(&self) -> Result<u32> {
        let session = self.signed.verify()?;
        let o = &self.signed.opening;
        if hash("mininet/tick-secret/v1", &[&self.secret]) != o.seeder_commit {
            return Err(TickError::BadSecret);
        }
        if self.ticks == 0 || self.ticks > o.max_ticks {
            return Err(TickError::BadTick);
        }
        let (mut x, mut wins) = (self.last, 0u32);
        for _ in 0..self.ticks {
            wins += o.wins(&session, &self.secret, &x) as u32;
            x = link(&x);
        }
        if x != o.anchor {
            return Err(TickError::BadTick);
        }
        if wins == 0 {
            Err(TickError::NothingWon)
        } else {
            Ok(wins)
        }
    }
}

// ---------------------------------------------- what the ledger must enforce

/// Two different openings signed for the same slot: proof on its own.
pub struct SlotFraud {
    pub a: SignedOpening,
    pub b: SignedOpening,
}
impl SlotFraud {
    pub fn verify(&self) -> Result<Hash> {
        let (sa, sb) = (self.a.verify()?, self.b.verify()?);
        let (a, b) = (&self.a.opening, &self.b.opening);
        let same = a.network == b.network
            && a.purse == b.purse
            && a.period == b.period
            && a.slot == b.slot;
        if same && sa != sb {
            Ok(a.purse)
        } else {
            Err(TickError::BadTerms)
        }
    }
}

/// Money to set aside so that `draws` lottery draws, each paying `prize` with
/// chance `price / prize`, are very rarely worth more: the expected payout, plus
/// four standard deviations, plus one prize, and never more than every draw
/// winning. Integer arithmetic only. `None` if it does not fit in a `u64`.
///
/// Wins above it go unpaid. By the Poisson approximation that happens in at most
/// about 1.5 of 1,000 sessions and costs the seller at most about 2.5% of the
/// expected income (both worst when about 0.05 wins are expected).
pub fn lottery_reserve(price: u64, draws: u32, prize: u64) -> Option<u64> {
    let expected = u128::from(price) * u128::from(draws);
    let worst = u128::from(prize) * u128::from(draws);
    let deviation = u128::from(u64::try_from(expected).ok()?)
        .checked_mul(u128::from(prize))?
        .isqrt()
        + 1;
    let wanted = expected + 4 * deviation + u128::from(prize);
    u64::try_from(wanted.min(worst)).ok()
}

/// What the owner locks up, once, before the first period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurseTerms {
    /// What one winning tick pays, in every session of this purse.
    pub prize: u64,
    /// Slots in each period, and the longest chain one slot may carry.
    pub slots: u16,
    pub ticks_per_slot: u32,
    /// Set aside for each slot of each period, and the most that slot can pay.
    pub slot_reserve: u64,
    /// Lost if a slot is ever used twice. At least one slot's reserve.
    pub bond: u64,
    pub first_period: u32,
    pub last_period: u32,
    /// Where the unspent rest goes when the purse closes.
    pub refund: Hash,
}
impl PurseTerms {
    /// Every slot's reserve added up: no two slots ever share a coin.
    pub fn escrow(&self) -> Option<u64> {
        let periods = u64::from(self.last_period.checked_sub(self.first_period)?) + 1;
        self.slot_reserve
            .checked_mul(u64::from(self.slots))?
            .checked_mul(periods)
    }
    /// The whole deposit.
    pub fn deposit(&self) -> Option<u64> {
        self.escrow()?.checked_add(self.bond)
    }
    fn check(&self) -> Result<u64> {
        let ok = self.prize > 0
            && self.slots > 0
            && (1..=MAX_TICKS).contains(&self.ticks_per_slot)
            && self.slot_reserve >= self.prize
            && self.bond >= self.slot_reserve
            && self.last_period.checked_add(CLAIM_GRACE).is_some()
            && self.deposit().is_some();
        self.escrow().filter(|_| ok).ok_or(TickError::BadTerms)
    }
    /// The opening stays inside what this purse was funded for.
    fn allow(&self, o: &Opening) -> bool {
        o.prize == self.prize
            && o.slot < self.slots
            && o.max_ticks <= self.ticks_per_slot
            && (self.first_period..=self.last_period).contains(&o.period)
    }
}

#[derive(Debug, Clone)]
struct UsedSlot {
    session: Hash,
    ticks: u32,
    paid: u64,
}
#[derive(Debug, Clone)]
struct Purse {
    terms: PurseTerms,
    escrow: u64,
    bond: u64,
    punished: bool,
    closed: bool,
    used: BTreeMap<(u32, u16), UsedSlot>,
}

/// What one claim paid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paid {
    pub seeder: u64,
    pub author: u64,
    /// Wins beyond the slot's reserve. They are never paid.
    pub unpaid_wins: u32,
}

/// Reference model of the canonical rule. It is a model, not a ledger: only a
/// finalized claim is money (M2, M3), and nothing here finalizes anything.
/// `now` is the ledger's own period and must never run backwards.
pub struct PurseBook {
    network: Hash,
    purses: BTreeMap<Hash, Purse>,
    paid: BTreeMap<Hash, u128>,
    forfeited: u128,
}
/// Periods after a purse ends in which seeders may still claim.
pub const CLAIM_GRACE: u32 = 24;
/// One part in this many of a lost bond goes to whoever proves the fraud. The
/// rest is destroyed: paid out whole, the cheat would report itself and get it
/// all back.
pub const REPORTER_PART: u64 = 10;

impl PurseBook {
    pub fn new(network: Hash) -> Self {
        Self {
            network,
            purses: BTreeMap::new(),
            paid: BTreeMap::new(),
            forfeited: 0,
        }
    }
    /// Lock up a purse and return the deposit it takes. A purse id is good for
    /// one funding, ever; otherwise old claims could be replayed.
    pub fn fund(&mut self, purse: Hash, terms: PurseTerms) -> Result<u64> {
        let escrow = terms.check()?;
        if self.purses.contains_key(&purse) {
            return Err(TickError::BadTerms);
        }
        let bond = terms.bond;
        self.purses.insert(
            purse,
            Purse {
                terms,
                escrow,
                bond,
                punished: false,
                closed: false,
                used: BTreeMap::new(),
            },
        );
        Ok(escrow + bond)
    }
    /// Escrow and bond still held for a purse.
    pub fn funds(&self, purse: &Hash) -> Option<(u64, u64)> {
        self.purses.get(purse).map(|p| (p.escrow, p.bond))
    }
    pub fn paid(&self, to: &Hash) -> u128 {
        self.paid.get(to).copied().unwrap_or(0)
    }
    /// Bonds destroyed so far.
    pub fn forfeited(&self) -> u128 {
        self.forfeited
    }
    fn pay(&mut self, to: Hash, amount: u64) {
        *self.paid.entry(to).or_default() += u128::from(amount);
    }
    fn purse(&self, o: &Opening) -> Result<&Purse> {
        if o.network != self.network {
            return Err(TickError::WrongNetwork);
        }
        let p = self.purses.get(&o.purse).ok_or(TickError::UnknownPurse)?;
        if p.terms.allow(o) {
            Ok(p)
        } else {
            Err(TickError::BadTerms)
        }
    }
    /// What a seeder checks before serving a stranger: this slot has its own
    /// money, enough of it, in this very period, and is not known to be used.
    /// It cannot reveal that the slot was also signed for someone else.
    pub fn covers(&self, o: &Opening, now: u32) -> Result<()> {
        o.check()?;
        let p = self.purse(o)?;
        if o.period != now {
            return Err(if o.period > now {
                TickError::TooEarly
            } else {
                TickError::Expired
            });
        }
        if p.punished {
            return Err(TickError::Punished);
        }
        if p.used.contains_key(&(o.period, o.slot)) {
            return Err(TickError::SlotTaken);
        }
        let price = o.price.total().ok_or(TickError::BadTerms)?;
        match lottery_reserve(price, o.max_ticks, o.prize) {
            Some(need) if need <= p.terms.slot_reserve => Ok(()),
            _ => Err(TickError::PurseEmpty),
        }
    }
    /// Pay a claim, from that slot's reserve only. A later claim that walks the
    /// same chain further collects just the difference.
    pub fn redeem(&mut self, claim: &Claim, now: u32) -> Result<Paid> {
        let o = &claim.signed.opening;
        // Cheap checks first, so junk costs the ledger no signature work.
        let p = self.purse(o)?;
        if o.period > now {
            return Err(TickError::TooEarly);
        }
        if p.closed || now > p.terms.last_period + CLAIM_GRACE {
            return Err(TickError::Expired);
        }
        let wins = u64::from(claim.verify()?);
        let session = o.session();
        let before = match p.used.get(&(o.period, o.slot)) {
            Some(u) if u.session != session => return Err(TickError::SlotTaken),
            Some(u) if claim.ticks <= u.ticks => return Err(TickError::AlreadyClaimed),
            Some(u) => u.paid,
            None => 0,
        };
        let payable = wins.min(p.terms.slot_reserve / o.prize);
        // At most `slot_reserve`, so no overflow; never less than `before`,
        // because a longer walk of the same chain keeps every earlier win.
        let total = payable * o.prize;
        let author_part =
            |sum: u64| (u128::from(sum) * u128::from(o.price.view) / o.price.for_ticks(1)) as u64;
        let author = author_part(total) - author_part(before);
        let seeder = (total - before) - author;
        let p = self
            .purses
            .get_mut(&o.purse)
            .ok_or(TickError::UnknownPurse)?;
        p.escrow = p
            .escrow
            .checked_sub(total - before)
            .ok_or(TickError::PurseEmpty)?;
        p.used.insert(
            (o.period, o.slot),
            UsedSlot {
                session,
                ticks: claim.ticks,
                paid: total,
            },
        );
        self.pay(o.seeder_payout, seeder);
        self.pay(o.author_payout, author);
        Ok(Paid {
            seeder,
            author,
            unpaid_wins: (wins - payable) as u32,
        })
    }
    /// Cheating a slot costs the whole bond, once. The reporter gets a tenth and
    /// the rest is destroyed; claims already earned are still paid.
    pub fn punish(&mut self, fraud: &SlotFraud, reporter: Hash) -> Result<u64> {
        if fraud.a.opening.network != self.network || fraud.b.opening.network != self.network {
            return Err(TickError::WrongNetwork);
        }
        let purse = fraud.verify()?;
        let p = self.purses.get_mut(&purse).ok_or(TickError::UnknownPurse)?;
        if p.punished || p.closed {
            return Err(TickError::Punished);
        }
        p.punished = true;
        let bond = std::mem::take(&mut p.bond);
        let reward = bond / REPORTER_PART;
        self.forfeited += u128::from(bond - reward);
        self.pay(reporter, reward);
        Ok(reward)
    }
    /// Give the unspent rest back once nobody can claim any more. Anyone may
    /// call it: the address was fixed when the purse was funded.
    pub fn close(&mut self, purse: &Hash, now: u32) -> Result<u64> {
        let p = self.purses.get_mut(purse).ok_or(TickError::UnknownPurse)?;
        if p.closed {
            return Err(TickError::AlreadyClaimed);
        }
        if now <= p.terms.last_period + CLAIM_GRACE {
            return Err(TickError::TooEarly);
        }
        p.closed = true;
        // Their sum was the original deposit or less, so it fits.
        let rest = std::mem::take(&mut p.escrow) + std::mem::take(&mut p.bond);
        let refund = p.terms.refund;
        self.pay(refund, rest);
        Ok(rest)
    }
}

#[cfg(test)]
#[path = "ticks_tests.rs"]
mod tests;
