//! The share comparison is a proposal study. These tests check the arithmetic,
//! not whether either plan is a good idea.

use mini_econ_sim::share::{run_share, ShareMonth, SharePlan, ShareScenario};
use mini_econ_sim::SimulationError;
use mini_economy::{Amount, IssuancePolicy, MILLION};

/// 100,000 people, 1,000 more each month, a tenth of the money hoarded, and
/// active people spending half of what they hold each month.
fn baseline() -> ShareScenario {
    ShareScenario {
        years: 20,
        opening_supply: Amount::from_micro(100_000_000 * Amount::MICRO_PER_MINI),
        people: 100_000,
        joins_per_month: 1_000,
        spend_ppm_per_month: 500_000,
        hoarder_opening_ppm: 100_000,
        fakes_per_million: 0,
    }
}

fn last(plan: SharePlan, scenario: ShareScenario) -> ShareMonth {
    *run_share(plan, scenario).unwrap().last().unwrap()
}

#[test]
fn the_current_plan_is_d0074_and_the_proposal_breaks_its_ceiling() {
    let policy = IssuancePolicy::d0074();
    let total = |p: SharePlan| p.share_annual_ppm + p.other_annual_ppm;
    assert_eq!(SharePlan::current().share_annual_ppm, 20_000);
    assert_eq!(total(SharePlan::current()), policy.total_ceiling_ppm);
    assert_eq!(SharePlan::proposed().share_annual_ppm, 120_000);
    assert!(total(SharePlan::proposed()) > policy.total_ceiling_ppm);
}

#[test]
fn share_of_income_is_the_annual_rate_divided_by_velocity() {
    // Velocity: how often a unit of money changes hands per year. It depends on
    // nothing else: not on how many people there are, nor on how rich they are.
    for plan in [SharePlan::current(), SharePlan::proposed()] {
        for spend_ppm_per_month in [100_000u32, 500_000, 1_000_000, 2_000_000] {
            for people in [1_000, 1_000_000] {
                let scenario = ShareScenario {
                    people,
                    spend_ppm_per_month,
                    hoarder_opening_ppm: 0,
                    ..baseline()
                };
                let year = &run_share(plan, scenario).unwrap()[228..240];
                let sum = |f: &dyn Fn(&ShareMonth) -> u128| year.iter().map(f).sum::<u128>();
                let shares =
                    sum(&|m| m.share_per_claimant.as_micro() * u128::from(m.people + m.fakes));
                let trade = sum(&|m| m.trade.as_micro());
                let velocity_ppm = u128::from(spend_ppm_per_month) * 12;
                let expected = u128::from(plan.share_annual_ppm) * MILLION / velocity_ppm;
                let measured = shares * MILLION / trade;
                // The share is counted on the supply before the month's issuance
                // and trade on the supply after, at most 1.1% apart.
                assert!(
                    measured <= expected && measured + expected / 90 + 2 >= expected,
                    "{plan:?} {spend_ppm_per_month} {people}: {measured} vs {expected}"
                );
            }
        }
    }
}

#[test]
fn hoarders_shrink_under_both_plans_and_much_faster_under_the_proposal() {
    let (now, then) = (
        last(SharePlan::current(), baseline()),
        last(SharePlan::proposed(), baseline()),
    );
    // 10% / 1.0025^240 and 10% / 1.0108333^240.
    assert!((54_800..=55_000).contains(&now.hoarder_ppm), "{now:?}");
    assert!((7_500..=7_600).contains(&then.hoarder_ppm), "{then:?}");
}

#[test]
fn fakes_take_their_part_of_the_claims_and_more_under_the_proposal() {
    let scenario = ShareScenario {
        fakes_per_million: 200_000,
        ..baseline()
    };
    let mut held = Vec::new();
    for plan in [SharePlan::current(), SharePlan::proposed()] {
        let rows = run_share(plan, scenario).unwrap();
        for row in &rows {
            assert_eq!(row.fakes, row.people / 5);
            // They can never hold more than their sixth of the claims.
            assert!(row.fakes_hold_ppm <= 166_667);
        }
        held.push(rows.last().unwrap().fakes_hold_ppm);
    }
    assert!(held[1] > 2 * held[0], "{held:?}");
    assert_eq!(last(SharePlan::proposed(), baseline()).fakes_hold_ppm, 0);
}

#[test]
fn everyone_gets_the_same_and_the_run_is_repeatable() {
    let rows = run_share(SharePlan::proposed(), baseline()).unwrap();
    assert_eq!(rows.len(), 240);
    assert_eq!(rows, run_share(SharePlan::proposed(), baseline()).unwrap());
    assert_eq!(rows[0].people, 100_000);
    assert_eq!(rows[239].people, 339_000);
    // First month: 1% of 100 million over 100,000 people is 10 each.
    assert_eq!(
        rows[0].share_per_claimant,
        Amount::from_micro(10 * Amount::MICRO_PER_MINI)
    );
}

#[test]
fn impossible_scenarios_are_refused_instead_of_panicking() {
    let bad = |change: &dyn Fn(&mut ShareScenario)| {
        let mut scenario = baseline();
        change(&mut scenario);
        run_share(SharePlan::current(), scenario)
    };
    let invalid = Err(SimulationError::InvalidScenario);
    assert_eq!(bad(&|s| s.years = 0), invalid);
    assert_eq!(bad(&|s| s.people = 0), invalid);
    assert_eq!(bad(&|s| s.opening_supply = Amount::ZERO), invalid);
    assert_eq!(bad(&|s| s.spend_ppm_per_month = 0), invalid);
    assert_eq!(bad(&|s| s.hoarder_opening_ppm = 1_000_000), invalid);
    let overflow = Err(SimulationError::Overflow);
    assert_eq!(bad(&|s| s.joins_per_month = u64::MAX), overflow);
    assert_eq!(
        bad(&|s| s.opening_supply = Amount::from_micro(u128::MAX)),
        overflow
    );
    // Supply too small to give anyone a unit: zero shares, not an error.
    let dust = bad(&|s| s.opening_supply = Amount::from_micro(1)).unwrap();
    assert!(dust.iter().all(|m| m.share_per_claimant == Amount::ZERO));
}
