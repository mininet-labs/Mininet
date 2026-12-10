//! Fair comparison of first-contact mitigations for isolated low-end senders
//! (D-0781). A MODEL with stated assumptions, not field evidence. Identical
//! seed, spam stream, newcomers, recipient capacity and success definition in
//! every arm (see `first_contact`).
use mini_inbox_policy::desk::DeskSpec;
use mini_inbox_policy::first_contact::*;
use mini_inbox_policy::sim::{
    Moderation, NewcomerClass, Scenario, ALL_CLASSES, MAX_UNWANTED_DELIVERY_RATE,
    MIN_NEWCOMER_SUCCESS_RATE,
};

fn persistent() -> Scenario {
    Scenario {
        spam_identity_pool: Some(200),
        moderation: Some(Moderation::standard()),
        ..Scenario::flood()
    }
}

fn fresh() -> Scenario {
    Scenario {
        moderation: Some(Moderation::standard()),
        ..Scenario::flood()
    }
}

fn spec(budget: u32, staff: u32) -> DeskSpec {
    DeskSpec {
        budget_per_window: budget,
        window: 100,
        staff_per_tick: staff,
        queue_cap: 40,
        grant_valid_ticks: 400,
    }
}

/// One healthy desk, one unavailable, one over-issuing (the Founder's case).
fn mixed_desks(attacker: Attacker) -> Mitigation {
    Mitigation {
        desks: Some(DeskArm {
            desks: vec![
                (spec(20, 2), DeskKind::Healthy),
                (spec(20, 2), DeskKind::Unavailable),
                (spec(20, 2), DeskKind::OverIssuing),
            ],
            spam_requests_per_tick: 10,
            attacker,
            spam_caught: 0.9,
            genuine_admitted: 0.9,
        }),
        ..Mitigation::default()
    }
}

fn healthy_desks(attacker: Attacker) -> Mitigation {
    Mitigation {
        desks: Some(DeskArm {
            desks: vec![
                (spec(20, 2), DeskKind::Healthy),
                (spec(20, 2), DeskKind::Healthy),
                (spec(20, 2), DeskKind::Healthy),
            ],
            spam_requests_per_tick: 10,
            attacker,
            spam_caught: 0.9,
            genuine_admitted: 0.9,
        }),
        ..Mitigation::default()
    }
}

/// What it would take: well-staffed desks (16 screens per tick each, 98% of
/// spam caught), with the same failures (one down, one over-issuing).
fn well_staffed_mixed(attacker: Attacker) -> Mitigation {
    Mitigation {
        desks: Some(DeskArm {
            desks: vec![
                (spec(20, 16), DeskKind::Healthy),
                (spec(20, 16), DeskKind::Unavailable),
                (spec(20, 16), DeskKind::OverIssuing),
            ],
            spam_requests_per_tick: 10,
            attacker,
            spam_caught: 0.98,
            genuine_admitted: 0.9,
        }),
        ..Mitigation::default()
    }
}

fn arms() -> Vec<(&'static str, Mitigation)> {
    vec![
        ("baseline", Mitigation::default()),
        ("desks (1 healthy, 1 down, 1 over-issuing; attacker spreads)", mixed_desks(Attacker::Spread)),
        ("desks (1 healthy, 1 down, 1 over-issuing; attacker targets the weak desk)", mixed_desks(Attacker::TargetWeakest)),
        ("desks (3 healthy; attacker spreads)", healthy_desks(Attacker::Spread)),
        ("WHAT IT WOULD TAKE: well-staffed desks (16/tick, 98% caught), 1 down, 1 over-issuing; attacker spreads", well_staffed_mixed(Attacker::Spread)),
        ("COMBINATION: modest desks (2/tick, 90% caught), 1 down, 1 over-issuing, spread, + longer low-end horizon", Mitigation { low_end_full_horizon: true, ..mixed_desks(Attacker::Spread) }),
        ("COMBINATION: well-staffed desks, 1 down, 1 over-issuing, spread, + longer low-end horizon", Mitigation { low_end_full_horizon: true, ..well_staffed_mixed(Attacker::Spread) }),
        ("reserved first-time share (cap 8, 1 read per 5 ticks)", Mitigation { reserved_first_time: Some((8, 5)), ..Mitigation::default() }),
        ("longer retry horizon (low-end keeps trying)", Mitigation { low_end_full_horizon: true, ..Mitigation::default() }),
        ("assisted pass issuance (MODEL: low-end pass access 0.6)", Mitigation { assisted_pass_low_end: Some(0.6), ..Mitigation::default() }),
    ]
}

fn row(name: &str, r: &ArmReport) -> String {
    let c = |class| {
        let s: &ClassStats = r.class(class);
        let t = s
            .mean_ticks_to_first
            .map_or("-".to_string(), |t| format!("{t:.0}"));
        format!("{:.2}/{t}t/${}", s.rate(), s.cost_units)
    };
    let d = r.desks.as_ref().map_or(String::new(), |d| {
        format!(
            " | desk: genuine req {} granted {} lost-to-down {} ; spam req {} granted {} spam-msgs-via-grant {} ; staff use {:.2}",
            d.genuine_requests, d.genuine_grants, d.requests_lost_to_unavailable_desk,
            d.spam_requests, d.spam_grants, d.spam_messages_sent_with_a_grant, d.staff_utilization
        )
    });
    format!(
        "{name}\n    unwanted {:.3} reads {} | NoIntro {} | Interm {} | LowEnd {} | Introduced {}{d}",
        r.unwanted_rate(),
        r.reads,
        c(NewcomerClass::NoIntroducer),
        c(NewcomerClass::IntermittentConnectivity),
        c(NewcomerClass::LowEndDevice),
        c(NewcomerClass::WithIntroducer)
    )
}

#[test]
fn print_the_comparison() {
    let plain = Attack::default();
    let adaptive = Attack {
        messages_per_fresh_identity: 2,
    };
    for (label, sc, atk) in [
        ("PERSISTENT CAMPAIGN (pool of 200)", persistent(), plain),
        (
            "FRESH-IDENTITY FLOOD (1 message per identity)",
            fresh(),
            plain,
        ),
        (
            "FRESH-IDENTITY FLOOD, ADAPTIVE (2 messages per identity)",
            fresh(),
            adaptive,
        ),
    ] {
        eprintln!("\n=== {label} ===  (rate / mean ticks to first delivery / newcomer cost units)");
        for (name, m) in arms() {
            eprintln!("  {}", row(name, &run_arm_against(&sc, &m, &atk)));
        }
    }
    // Desk staffing sensitivity (worst attacker: spread).
    eprintln!("\n=== DESK STAFFING SENSITIVITY (fresh flood, 3 healthy desks, spread) ===");
    for staff in [2u32, 4, 8, 16] {
        let m = Mitigation {
            desks: Some(DeskArm {
                desks: vec![(spec(20, staff), DeskKind::Healthy); 3],
                spam_requests_per_tick: 10,
                attacker: Attacker::Spread,
                spam_caught: 0.9,
                genuine_admitted: 0.9,
            }),
            ..Mitigation::default()
        };
        eprintln!(
            "  staff {staff}/tick/desk: {}",
            row("", &run_arm(&fresh(), &m))
        );
    }
    eprintln!("\n=== DESK SCREENING SENSITIVITY (fresh flood, 3 healthy desks, 16 staff/tick, spread) ===");
    for caught in [0.9, 0.95, 0.98, 0.995] {
        let m = Mitigation {
            desks: Some(DeskArm {
                desks: vec![(spec(20, 16), DeskKind::Healthy); 3],
                spam_requests_per_tick: 10,
                attacker: Attacker::Spread,
                spam_caught: caught,
                genuine_admitted: 0.9,
            }),
            ..Mitigation::default()
        };
        eprintln!(
            "  spam caught {caught}: {}",
            row("", &run_arm(&fresh(), &m))
        );
    }
}

#[test]
fn every_arm_sees_the_same_newcomers_and_capacity() {
    for sc in [persistent(), fresh()] {
        let base = run_arm(&sc, &Mitigation::default());
        for (name, m) in arms() {
            let r = run_arm(&sc, &m);
            for class in ALL_CLASSES {
                assert_eq!(
                    r.class(class).attempted,
                    base.class(class).attempted,
                    "{name}"
                );
            }
            // Reads never exceed the recipient's capacity.
            assert!(r.reads <= (sc.drain_per_tick * sc.ticks as usize), "{name}");
        }
    }
    // Deterministic.
    assert_eq!(
        run_arm(&fresh(), &mixed_desks(Attacker::TargetWeakest)),
        run_arm(&fresh(), &mixed_desks(Attacker::TargetWeakest))
    );
    let _ = (MAX_UNWANTED_DELIVERY_RATE, MIN_NEWCOMER_SUCCESS_RATE);
}

// ---- the selection rule -------------------------------------------------------

fn models() -> Vec<(&'static str, Scenario, Attack)> {
    vec![
        ("persistent campaign", persistent(), Attack::default()),
        ("fresh-identity flood", fresh(), Attack::default()),
        (
            "fresh-identity flood, adaptive",
            fresh(),
            Attack {
                messages_per_fresh_identity: 2,
            },
        ),
    ]
}

/// The Founder's rule: the isolated class clears the floor in every flood
/// model, unwanted delivery stays within the limit, and the open lane stays
/// usable (the classes that depend on it clear the floor and are not worse
/// than the baseline by more than two newcomers: with 40 newcomers per class one newcomer is 2.5 points, so this tolerance is 5 points).
fn clears_everywhere(m: &Mitigation) -> Result<(), String> {
    for (name, sc, atk) in models() {
        let base = run_arm_against(&sc, &Mitigation::default(), &atk);
        let r = run_arm_against(&sc, m, &atk);
        let low = r.class(NewcomerClass::LowEndDevice).rate();
        if low < MIN_NEWCOMER_SUCCESS_RATE {
            return Err(format!("{name}: isolated low-end class at {low:.2}"));
        }
        if !r.within_unwanted_limit() {
            return Err(format!(
                "{name}: unwanted delivery {:.3} over the limit",
                r.unwanted_rate()
            ));
        }
        for class in [
            NewcomerClass::NoIntroducer,
            NewcomerClass::IntermittentConnectivity,
        ] {
            let (now, was) = (r.class(class).rate(), base.class(class).rate());
            if now < MIN_NEWCOMER_SUCCESS_RATE || now + 0.05 < was {
                return Err(format!(
                    "{name}: open-lane class {class:?} at {now:.2} (baseline {was:.2})"
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn the_selection_outcome_is_stated_by_the_rule_not_by_hand() {
    // Pre-registered, modest staffing: desks alone, desks plus a longer
    // horizon, the reserved share, the horizon alone: none clears.
    let alone = clears_everywhere(&mixed_desks(Attacker::Spread));
    let plus_horizon = clears_everywhere(&Mitigation {
        low_end_full_horizon: true,
        ..mixed_desks(Attacker::Spread)
    });
    let reserved = clears_everywhere(&Mitigation {
        reserved_first_time: Some((8, 5)),
        ..Mitigation::default()
    });
    let horizon = clears_everywhere(&Mitigation {
        low_end_full_horizon: true,
        ..Mitigation::default()
    });
    eprintln!(
        "modest desks alone: {alone:?}\nmodest desks + horizon: {plus_horizon:?}\nreserved share: {reserved:?}\nhorizon alone: {horizon:?}"
    );
    assert!(alone.is_err(), "modest desks alone must not be selected");
    assert!(
        plus_horizon.is_err(),
        "modest desks plus a longer horizon must not be selected"
    );
    assert!(
        reserved.is_err(),
        "the reserved share must not be selected: an adaptive flood defeats it"
    );
    assert!(horizon.is_err());
    // Well-staffed desks alone still fall short for the isolated class when
    // one desk is down (a sender does not know which desk is down and a
    // low-end device has few attempts).
    let well_alone = clears_everywhere(&well_staffed_mixed(Attacker::Spread));
    eprintln!("well-staffed desks alone: {well_alone:?}");
    assert!(well_alone.is_err());
    // The only desk configuration that clears the rule: well-staffed desks
    // (chosen AFTER the modest ones failed: a requirement, not a prediction)
    // together with a longer retry horizon for low-end devices.
    let chosen = Mitigation {
        low_end_full_horizon: true,
        ..well_staffed_mixed(Attacker::Spread)
    };
    assert_eq!(
        clears_everywhere(&chosen),
        Ok(()),
        "{:?}",
        clears_everywhere(&chosen)
    );
    // Assisted pass issuance (MODEL ONLY: passes are not built) clears only
    // because it assumes low-end devices obtain passes with probability 0.6.
    let assisted = Mitigation {
        assisted_pass_low_end: Some(0.6),
        ..Mitigation::default()
    };
    assert_eq!(clears_everywhere(&assisted), Ok(()));
}

#[test]
fn desks_stay_budgeted_bounded_and_without_authority_even_when_one_over_issues() {
    let sc = fresh();
    let r = run_arm(&sc, &mixed_desks(Attacker::TargetWeakest));
    let d = r.desks.as_ref().unwrap();
    // The over-issuing desk admits everything it screens, but never more than
    // its per-window budget: 20 per 100 ticks over 600 ticks.
    let windows = sc.ticks / 100;
    let over = d
        .per_desk
        .iter()
        .find(|(k, _)| *k == DeskKind::OverIssuing)
        .unwrap();
    assert!(over.1.issued <= 20 * windows, "{:?}", over.1);
    assert!(d.spam_grants <= 20 * windows);
    // Requests sent to the unavailable desk are lost, not answered.
    let spread = run_arm(&sc, &mixed_desks(Attacker::Spread));
    assert!(
        spread
            .desks
            .as_ref()
            .unwrap()
            .requests_lost_to_unavailable_desk
            > 0
    );
    // A flood saturates the modest desks' queues and staff (a denial of
    // service on the DESK, not on the recipient: the open lane is unchanged).
    let modest = spread.desks.as_ref().unwrap();
    assert!(modest.per_desk.iter().any(|(_, s)| s.queue_full > 0));
    assert!(modest.staff_utilization > 0.95);
}

#[test]
fn a_fresh_identity_flood_consumes_the_reserved_share_and_an_adaptive_one_defeats_it() {
    let reserved = Mitigation {
        reserved_first_time: Some((8, 5)),
        ..Mitigation::default()
    };
    let r = run_arm(&fresh(), &reserved);
    assert!(
        r.reserved_refused > 1000,
        "the flood fills the reserved queue: {}",
        r.reserved_refused
    );
    // The plain flood looks defeated only because every spam identity sends
    // a single message; a second message per identity restores the baseline.
    let atk = Attack {
        messages_per_fresh_identity: 2,
    };
    let adaptive = run_arm_against(&fresh(), &reserved, &atk);
    let base = run_arm_against(&fresh(), &Mitigation::default(), &atk);
    assert_eq!(
        adaptive.class(NewcomerClass::LowEndDevice).succeeded,
        base.class(NewcomerClass::LowEndDevice).succeeded
    );
}
