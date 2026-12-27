use mini_econ_sim::share::{run_share, SharePlan, ShareScenario};
use mini_econ_sim::{run, Scenario};
use mini_economy::Amount;

/// `share`: the adopted share next to the proposed one. A proposal comparison,
/// not policy; see `mini_econ_sim::share`.
fn print_share_comparison() {
    eprintln!(
        "PROPOSAL COMPARISON, not adopted policy. 1%/month needs the amendment process (D-0074)."
    );
    println!("plan,fakes_per_million,spend_ppm_per_month,month,people,share_per_claimant_micro,share_of_trade_ppm,hoarder_ppm,fakes_hold_ppm");
    for (name, plan) in [
        ("current_2pct_per_year", SharePlan::current()),
        ("proposed_1pct_per_month", SharePlan::proposed()),
    ] {
        for fakes_per_million in [0, 100_000, 1_000_000] {
            for spend_ppm_per_month in [100_000, 500_000, 1_000_000] {
                let scenario = ShareScenario {
                    years: 20,
                    opening_supply: Amount::from_micro(100_000_000 * Amount::MICRO_PER_MINI),
                    people: 100_000,
                    joins_per_month: 1_000,
                    spend_ppm_per_month,
                    hoarder_opening_ppm: 100_000,
                    fakes_per_million,
                };
                let rows = run_share(plan, scenario).expect("built-in scenario must be valid");
                for row in rows.iter().filter(|r| r.month == 1 || r.month % 60 == 0) {
                    println!(
                        "{name},{fakes_per_million},{spend_ppm_per_month},{},{},{},{},{},{}",
                        row.month,
                        row.people,
                        row.share_per_claimant.as_micro(),
                        row.share_of_trade_ppm,
                        row.hoarder_ppm,
                        row.fakes_hold_ppm
                    );
                }
            }
        }
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        None => {}
        Some("share") => return print_share_comparison(),
        Some(_) => {
            eprintln!("usage: mini-econ-sim [share]");
            std::process::exit(2);
        }
    }
    let scenario = Scenario {
        years: 200,
        opening_supply: Amount::from_micro(8_000_000_000_u128 * Amount::MICRO_PER_MINI),
        early_humans: 8_000_000_000,
        humans_joining_per_year: 80_000_000,
        dormant_ppm_per_year: 5_000,
        verified_sybil_identities: 0,
        whale_opening_ppm: 10_000,
        service_utilization_ppm: 500_000,
        treasury_utilization_ppm: 500_000,
    };
    println!(
        "year,total_supply_micro,active_humans,late_adopters,dormant_humans,sybil_share_ppm,whale_share_ppm,annual_inflation_ppm,human_share_per_identity_micro"
    );
    for row in run(scenario).expect("built-in scenario must be valid") {
        println!(
            "{},{},{},{},{},{},{},{},{}",
            row.year,
            row.total_supply.as_micro(),
            row.active_humans,
            row.late_adopters,
            row.dormant_humans,
            row.sybil_share_ppm,
            row.whale_share_ppm,
            row.annual_inflation_ppm,
            row.human_share_per_identity.as_micro()
        );
    }
}
