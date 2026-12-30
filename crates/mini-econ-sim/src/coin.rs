//! What if every action cost a little, and coins came only from a daily share?
//!
//! **SIMULATION ONLY, not adopted, not built (D-0795).** Nothing here creates,
//! moves or prices anything real, and no ledger or client code may call it. It
//! contradicts decisions that stand:
//! - D-0074 fixes issuance (2% / 0.75% / 0.25% a year). One coin per identity
//!   root per day would replace that, which takes a constitutional amendment;
//! - D-0311 keeps reading, posting and discussion free. Here they have a price.
//!
//! **Open question, close to P1:** [`Action::Decide`] puts a price on a vote in
//! a world's decision and, for an empty wallet, charges it to tomorrow's share.
//! A price on voting is a price on voice, even a tiny equal one that never
//! blocks. Modelling it here does not answer whether it is allowed.
//!
//! One rule for supply: a coin is created only as an accepted identity root's
//! equal daily share, at most one share per root per day. Everything else moves
//! coins that exist. A root is **not** a proven human: whoever obtains many
//! accepted roots obtains many shares, and nothing here prevents that.
//!
//! What the model shows does not work: the price of an action deters nobody who
//! can name their own second account as the carrier, because the whole price then
//! comes back. The "a million posts cost 100 days of income" figure holds only if
//! something outside this model picks carriers the sender does not control.

type Hash = [u8; 32];
use std::collections::{BTreeMap, BTreeSet};

/// One day's share. Every price below reads as millionths of it.
pub const DAY_SHARE: u64 = 1_000_000;
/// Rent for one gigabyte on one device for thirty days. A starting value: the
/// market sets the real one.
pub const RENT_GB_MONTH: u64 = 10_000;
const GB: u128 = 1_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    ReadPage,
    Message,
    UpVote,
    Comment,
    Post,
    Join,
    /// First message to someone who has not agreed to talk.
    MessageStranger,
    StartWorld,
    /// A vote in a world's decision.
    Decide,
    /// Leaving a world, or reporting something to the people who carry it.
    LeaveOrReport,
}
pub const ALL: [Action; 10] = [
    Action::ReadPage,
    Action::Message,
    Action::UpVote,
    Action::Comment,
    Action::Post,
    Action::Join,
    Action::MessageStranger,
    Action::StartWorld,
    Action::Decide,
    Action::LeaveOrReport,
];
impl Action {
    /// Never zero, and the same for everyone. No argument for who is asking.
    pub fn base(self) -> u64 {
        match self {
            Action::ReadPage => 1,
            Action::Message | Action::UpVote | Action::Decide | Action::LeaveOrReport => 10,
            Action::Comment => 50,
            Action::Post | Action::Join => 100,
            Action::MessageStranger => 1_000,
            Action::StartWorld => 10_000,
        }
    }
    /// Things a root must be able to do with an empty wallet, because money
    /// must never decide who has a voice (P1). See the open question above.
    pub fn never_blocked(self) -> bool {
        matches!(self, Action::Decide | Action::LeaveOrReport)
    }
}
/// Base price plus real rent for what the action leaves on other devices.
pub fn price(action: Action, bytes: u64, copies: u32, days: u32) -> Option<u64> {
    let rent = (bytes as u128)
        .checked_mul(copies as u128)?
        .checked_mul(days as u128)?
        .checked_mul(RENT_GB_MONTH as u128)?
        .div_ceil(GB * 30);
    action.base().checked_add(u64::try_from(rent).ok()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinError {
    AlreadyClaimed,
    NotEnough,
    NoOneToPay,
    /// The payer named itself as a carrier.
    SelfPaid,
    /// Not an accepted identity root.
    NotAccepted,
    /// The price does not fit, or the day would run backwards.
    BadTerms,
}

/// What an action leaves on other devices, which sets its rent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Footprint {
    pub bytes: u64,
    pub copies: u32,
    pub days: u32,
}

#[derive(Default)]
pub struct Coins {
    today: u32,
    balances: BTreeMap<Hash, u128>,
    /// Owed against the next daily share. Never above one share.
    advance: BTreeMap<Hash, u64>,
    /// Last day each root took its share.
    claimed: BTreeMap<Hash, u32>,
    /// Accepted identity roots: only they have a share, or a next one to borrow.
    roots: BTreeSet<Hash>,
    created: u128,
}
impl Coins {
    pub fn created(&self) -> u128 {
        self.created
    }
    pub fn balance(&self, who: &Hash) -> u128 {
        self.balances.get(who).copied().unwrap_or(0)
    }
    pub fn owed(&self, who: &Hash) -> u64 {
        self.advance.get(who).copied().unwrap_or(0)
    }
    pub fn total(&self) -> u128 {
        self.balances.values().sum()
    }
    /// Move the clock. Days a root did not claim are gone, and no future day can
    /// be claimed early.
    pub fn start_day(&mut self, day: u32) -> Result<(), CoinError> {
        if day < self.today {
            return Err(CoinError::BadTerms);
        }
        self.today = day;
        Ok(())
    }
    /// The identity layer accepted this root. This model takes that as given.
    pub fn accept_root(&mut self, root: Hash) {
        self.roots.insert(root);
    }
    /// The only way a coin comes to exist. Returns what the root receives after
    /// settling any advance; those coins were already paid out.
    pub fn daily_share(&mut self, root: Hash) -> Result<u64, CoinError> {
        if !self.roots.contains(&root) {
            return Err(CoinError::NotAccepted);
        }
        if self.claimed.get(&root) == Some(&self.today) {
            return Err(CoinError::AlreadyClaimed);
        }
        self.claimed.insert(root, self.today);
        // Never above DAY_SHARE: `act` refuses a larger advance.
        let rest = DAY_SHARE - self.advance.remove(&root).unwrap_or(0);
        self.created += u128::from(rest);
        *self.balances.entry(root).or_default() += u128::from(rest);
        Ok(rest)
    }
    /// Pay for an action at its list price and return that price. All of it goes
    /// to the carriers; nothing is burned and nothing goes to an operator.
    pub fn act(
        &mut self,
        who: Hash,
        action: Action,
        size: Footprint,
        carriers: &[Hash],
    ) -> Result<u64, CoinError> {
        let cost = price(action, size.bytes, size.copies, size.days).ok_or(CoinError::BadTerms)?;
        if carriers.is_empty() {
            return Err(CoinError::NoOneToPay);
        }
        if carriers.contains(&who) {
            return Err(CoinError::SelfPaid);
        }
        let have = self.balance(&who);
        if have >= u128::from(cost) {
            self.balances.insert(who, have - u128::from(cost));
        } else if action.never_blocked()
            && self.roots.contains(&who)
            && self.owed(&who).saturating_add(cost) <= DAY_SHARE
        {
            // Tomorrow's share, handed out early: created now, not again later.
            *self.advance.entry(who).or_default() += cost;
            self.created += u128::from(cost);
        } else {
            return Err(CoinError::NotEnough);
        }
        let n = carriers.len() as u64;
        for (i, c) in carriers.iter().enumerate() {
            *self.balances.entry(*c).or_default() +=
                u128::from(cost / n + u64::from((i as u64) < cost % n));
        }
        Ok(cost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const WORDS: Footprint = Footprint {
        bytes: 0,
        copies: 0,
        days: 0,
    };
    fn p(n: u8) -> Hash {
        [n; 32]
    }
    fn with_roots(n: u8) -> Coins {
        let mut c = Coins::default();
        (1..=n).for_each(|i| c.accept_root(p(i)));
        c
    }

    #[test]
    fn nothing_is_free_and_nothing_depends_on_who_asks() {
        for a in ALL {
            assert!(a.base() > 0);
            assert!(price(a, 0, 0, 0).unwrap() > 0);
        }
    }
    #[test]
    fn there_are_no_coins_before_the_first_share() {
        let mut c = with_roots(1);
        assert_eq!((c.created(), c.total()), (0, 0));
        assert_eq!(
            c.act(p(1), Action::Post, WORDS, &[p(2)]),
            Err(CoinError::NotEnough)
        );
    }
    #[test]
    fn a_share_is_equal_and_once_a_day() {
        let mut c = with_roots(2);
        assert_eq!(c.daily_share(p(1)), Ok(DAY_SHARE));
        assert_eq!(c.daily_share(p(1)), Err(CoinError::AlreadyClaimed));
        assert_eq!(c.daily_share(p(2)), Ok(DAY_SHARE));
        c.start_day(1).unwrap();
        assert_eq!(c.daily_share(p(1)), Ok(DAY_SHARE));
        assert_eq!(c.total(), 3 * u128::from(DAY_SHARE));
        // Going back would open the same day twice.
        assert_eq!(c.start_day(0), Err(CoinError::BadTerms));
    }
    #[test]
    fn a_root_nobody_accepted_gets_no_share_and_cannot_borrow() {
        // The first version accepted any account the moment it asked.
        let mut c = with_roots(1);
        assert_eq!(c.daily_share(p(9)), Err(CoinError::NotAccepted));
        for a in ALL {
            assert_eq!(c.act(p(9), a, WORDS, &[p(2)]), Err(CoinError::NotEnough));
        }
        assert_eq!((c.created(), c.total()), (0, 0));
    }
    #[test]
    fn a_year_of_random_life_creates_only_shares() {
        let (mut c, mut r) = (with_roots(20), 12345u64);
        let mut next = |n: u64| {
            r = r
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (r >> 33) % n
        };
        let mut claims = 0u128;
        for day in 0..365 {
            c.start_day(day).unwrap();
            for who in 1..=20 {
                if next(10) > 0 {
                    c.daily_share(p(who)).unwrap();
                    claims += 1;
                }
            }
            for _ in 0..200 {
                let a = ALL[next(10) as usize];
                let to: Vec<Hash> = (0..1 + next(5)).map(|_| p(1 + next(20) as u8)).collect();
                let size = Footprint {
                    bytes: next(5_000_000),
                    copies: 30,
                    days: 365,
                };
                let _ = c.act(p(1 + next(20) as u8), a, size, &to);
            }
            assert_eq!(c.total(), c.created());
        }
        let owed: u64 = (1..=20).map(|w| c.owed(&p(w))).sum();
        assert_eq!(
            c.created(),
            claims * u128::from(DAY_SHARE) + u128::from(owed)
        );
    }
    #[test]
    fn an_empty_wallet_can_still_vote_leave_and_report_but_not_post() {
        let mut c = with_roots(1);
        c.act(p(1), Action::Decide, WORDS, &[p(2)]).unwrap();
        c.act(p(1), Action::LeaveOrReport, WORDS, &[p(2)]).unwrap();
        assert_eq!(
            c.act(p(1), Action::Post, WORDS, &[p(2)]),
            Err(CoinError::NotEnough)
        );
        assert_eq!(c.daily_share(p(1)), Ok(DAY_SHARE - 20));
        assert_eq!(c.created(), u128::from(DAY_SHARE));
    }
    #[test]
    fn the_whole_price_reaches_the_carriers() {
        let mut c = with_roots(1);
        c.daily_share(p(1)).unwrap();
        let odd = Footprint {
            bytes: 1,
            copies: 1,
            days: 1,
        };
        assert_eq!(c.act(p(1), Action::Post, odd, &[p(2), p(3)]), Ok(101));
        assert_eq!((c.balance(&p(2)), c.balance(&p(3))), (51, 50));
        assert_eq!(
            c.act(p(1), Action::Post, WORDS, &[]),
            Err(CoinError::NoOneToPay)
        );
    }
    #[test]
    fn rent_grows_with_size_copies_and_time() {
        assert_eq!(
            price(Action::Post, 1_000_000_000, 1, 30),
            Some(100 + RENT_GB_MONTH)
        );
        assert_eq!(
            price(Action::Post, 1_000_000_000, 3, 60),
            Some(100 + 6 * RENT_GB_MONTH)
        );
        assert_eq!(price(Action::Post, 1, 1, 1), Some(101));
        assert_eq!(price(Action::Post, u64::MAX, u32::MAX, u32::MAX), None);
    }
    #[test]
    fn an_ordinary_day_costs_a_quarter_of_a_percent() {
        // The counts are assumptions from the plan, not measurements.
        let day = [
            (Action::ReadPage, 300, 0),
            (Action::UpVote, 40, 200),
            (Action::Message, 60, 1000),
            (Action::Comment, 10, 1000),
            (Action::Post, 2, 5000),
            (Action::Decide, 1, 200),
        ];
        let sum: u64 = day
            .iter()
            .map(|&(a, n, bytes)| n * price(a, bytes, 30, 365).unwrap())
            .sum();
        assert_eq!(sum, 2369);
    }

    // -------------------------------------- flaws of the design, not the code

    #[test]
    fn a_second_account_as_carrier_makes_every_action_free() {
        let mut c = with_roots(1);
        c.daily_share(p(1)).unwrap();
        assert_eq!(
            c.act(p(1), Action::Post, WORDS, &[p(1)]),
            Err(CoinError::SelfPaid)
        );
        for _ in 0..1000 {
            c.act(p(1), Action::Post, WORDS, &[p(77)]).unwrap();
        }
        // A thousand posts later the same owner still holds everything.
        assert_eq!(c.balance(&p(1)) + c.balance(&p(77)), u128::from(DAY_SHARE));
    }
    #[test]
    fn a_vote_can_be_used_as_a_loan_and_then_voting_does_block() {
        let mut c = with_roots(1);
        // A vote that leaves 100 GB-months behind costs nearly the whole share.
        let big = Footprint {
            bytes: 999_990_000,
            copies: 100,
            days: 30,
        };
        assert_eq!(c.act(p(1), Action::Decide, big, &[p(77)]), Ok(DAY_SHARE));
        assert_eq!(c.balance(&p(77)), u128::from(DAY_SHARE));
        // The advance is spent, so the empty wallet cannot vote after all.
        assert_eq!(
            c.act(p(1), Action::Decide, WORDS, &[p(2)]),
            Err(CoinError::NotEnough)
        );
        assert_eq!(c.daily_share(p(1)), Ok(0));
        assert_eq!(c.created(), u128::from(DAY_SHARE));
    }
}
