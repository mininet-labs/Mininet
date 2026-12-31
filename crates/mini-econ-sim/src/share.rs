//! **Proposal comparison only.** The adopted equal share (2% of supply per
//! year, D-0074) next to a proposed one (1% of supply per month).
//!
//! Nothing here changes issuance policy. The proposal is above D-0074's 3% total
//! ceiling, so adopting it would need the project's formal amendment process.
//! This module exists to show what the two would do before anyone argues about
//! them.
//!
//! # The model, month by month
//!
//! There are three holders of money: **active people**, who spend a fixed part of
//! what they hold every month; **hoarders**, who hold an opening amount and never
//! spend it; and **fake claimants**, who collect the share like everyone else and
//! keep all of it. Each month the share is created, split equally over all
//! claimants, and then active people trade. Service and treasury issuance is paid
//! to active people, at the full D-0074 ceiling, the same in both plans.
//!
//! # What it leaves out
//!
//! Prices, a market, goods, behaviour, vesting (365 days for the current plan),
//! dormancy, and lost keys. "Trade" is money changing hands inside the network,
//! not its value outside. In particular it assumes people spend at the same speed
//! under both plans. With faster issuance they might well spend, or refuse the
//! money, differently, and this cannot say how. How many claimants are fake is an
//! input: the model has no opinion on how many there would be.

use mini_economy::{Amount, IssuancePolicy, MILLION};

use crate::{mul_ppm, ratio_ppm, SimulationError};

const MONTHS: u32 = 12;

/// How much new money is created, as parts per million of supply per year. A
/// month creates one twelfth of it, on the supply at the start of that month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharePlan {
    /// Split equally over every claimant.
    pub share_annual_ppm: u32,
    /// Everything else (service and treasury), paid to active people.
    pub other_annual_ppm: u32,
}

impl SharePlan {
    /// The adopted plan, read from D-0074's own policy values.
    pub const fn current() -> Self {
        let policy = IssuancePolicy::d0074();
        SharePlan {
            share_annual_ppm: policy.human_floor_ppm,
            other_annual_ppm: policy.service_ceiling_ppm + policy.treasury_ceiling_ppm,
        }
    }

    /// The proposal, **not adopted**: an equal share of 1% per month, everything
    /// else as it is now.
    pub const fn proposed() -> Self {
        SharePlan {
            share_annual_ppm: 10_000 * MONTHS,
            ..Self::current()
        }
    }
}

/// The assumptions both plans are run under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareScenario {
    pub years: u16,
    pub opening_supply: Amount,
    /// Real people claiming from the first month.
    pub people: u64,
    pub joins_per_month: u64,
    /// Part of their money active people spend per month. One million means all
    /// of it, once a month; more is possible.
    pub spend_ppm_per_month: u32,
    /// Part of the opening supply held by people who never spend it.
    pub hoarder_opening_ppm: u32,
    /// Fake claimants per million real ones.
    pub fakes_per_million: u32,
}

/// One month's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareMonth {
    /// Counted from 1.
    pub month: u32,
    pub total_supply: Amount,
    pub people: u64,
    pub fakes: u64,
    /// What each claimant received this month.
    pub share_per_claimant: Amount,
    /// In-network trade this month.
    pub trade: Amount,
    /// All shares paid this month as part of this month's trade, which is also
    /// the share as a part of the average real person's takings when no claimant
    /// is fake. Not capped: above one million, the share exceeds all trade.
    pub share_of_trade_ppm: u64,
    /// Hoarders' part of the supply.
    pub hoarder_ppm: u32,
    /// Fake claimants' part of the supply, everything they ever received.
    pub fakes_hold_ppm: u32,
}

/// Run one plan. Returns one row per month.
pub fn run_share(
    plan: SharePlan,
    scenario: ShareScenario,
) -> Result<Vec<ShareMonth>, SimulationError> {
    let million = MILLION as u32;
    if scenario.years == 0
        || scenario.people == 0
        || scenario.opening_supply == Amount::ZERO
        || scenario.spend_ppm_per_month == 0
        || scenario.hoarder_opening_ppm >= million
        || plan.share_annual_ppm > million
        || plan.other_annual_ppm > million
    {
        return Err(SimulationError::InvalidScenario);
    }
    let mut supply = scenario.opening_supply.as_micro();
    let hoarded = mul_ppm(supply, scenario.hoarder_opening_ppm)?;
    let mut active = supply - hoarded;
    let mut faked = 0u128;
    let mut people = scenario.people;
    let months = u32::from(scenario.years) * MONTHS;
    let mut rows = Vec::with_capacity(months as usize);

    for month in 1..=months {
        let fakes = u64::try_from(mul_ppm(u128::from(people), scenario.fakes_per_million)?)
            .map_err(|_| SimulationError::Overflow)?;
        let claimants = u128::from(people) + u128::from(fakes);
        // Rounded down per claimant; what does not divide is not created.
        let share = mul_ppm(supply, plan.share_annual_ppm)? / u128::from(MONTHS) / claimants;
        let other = mul_ppm(supply, plan.other_annual_ppm)? / u128::from(MONTHS);
        let to_fakes = share * u128::from(fakes);
        let paid = share * claimants;

        faked += to_fakes;
        active += paid - to_fakes + other;
        supply += paid + other;
        let trade = mul_ppm(active, scenario.spend_ppm_per_month)?;
        let share_of_trade = paid
            .checked_mul(MILLION)
            .ok_or(SimulationError::Overflow)?
            .checked_div(trade)
            .unwrap_or(0);
        rows.push(ShareMonth {
            month,
            total_supply: Amount::from_micro(supply),
            people,
            fakes,
            share_per_claimant: Amount::from_micro(share),
            trade: Amount::from_micro(trade),
            share_of_trade_ppm: u64::try_from(share_of_trade)
                .map_err(|_| SimulationError::Overflow)?,
            hoarder_ppm: ratio_ppm(hoarded, supply),
            fakes_hold_ppm: ratio_ppm(faked, supply),
        });
        people = people
            .checked_add(scenario.joins_per_month)
            .ok_or(SimulationError::Overflow)?;
    }
    Ok(rows)
}
