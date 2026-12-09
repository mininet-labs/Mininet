//! Moderation economics simulation (D-0777). A deterministic MODEL with
//! stated assumptions; not field evidence.
use mini_inbox_policy::moderation::*;
use mini_inbox_policy::sim::*;
use mini_inbox_policy::{SenderId, Tick};

fn show(label: &str, r: &Report) {
    let classes: Vec<String> = r
        .per_class
        .iter()
        .map(|c| format!("{:?}={:.2}", c.class, c.rate()))
        .collect();
    eprintln!(
        "{label}: unwanted={:.3} dampened={} rate_limited={} spam_cost={} newcomer_cost={} [{}]",
        r.unwanted_rate(),
        r.spam_dampened,
        r.spam_rate_limited,
        r.spam_cost_units,
        r.newcomer_cost_units,
        classes.join(", ")
    );
}

fn pooled(moderation: Option<Moderation>) -> Scenario {
    Scenario {
        spam_identity_pool: Some(200),
        moderation,
        ..Scenario::flood()
    }
}

#[test]
fn a_persistent_spam_campaign_becomes_dampened_and_costly() {
    let off = run(Policy::BoundedPlusIntroduction, &pooled(None));
    let on = run(
        Policy::BoundedPlusIntroduction,
        &pooled(Some(Moderation::standard())),
    );
    show("pool, moderation off", &off);
    show("pool, moderation on ", &on);
    assert!(on.spam_dampened + on.spam_rate_limited > off.spam_dampened);
    assert!(on.spam_delivered < off.spam_delivered, "reach must fall");
    assert!(on.spam_cost_units > 0, "the campaign is charged");
    assert!(on.unwanted_rate() <= MAX_UNWANTED_DELIVERY_RATE);
    // Genuine newcomers pay nothing (free allowance) for their few contacts.
    assert_eq!(on.newcomer_cost_units, 0);
}

#[test]
fn newcomer_success_with_moderation_is_never_worse_for_any_class() {
    let off = run(Policy::BoundedPlusIntroduction, &pooled(None));
    let on = run(
        Policy::BoundedPlusIntroduction,
        &pooled(Some(Moderation::standard())),
    );
    for class in ALL_CLASSES {
        eprintln!(
            "{class:?}: off={:.2} on={:.2}",
            off.class(class).rate(),
            on.class(class).rate()
        );
        assert!(
            on.class(class).rate() + 1e-9 >= off.class(class).rate(),
            "{class:?} got worse with moderation"
        );
    }
    // The Founder-confirmed floor, per class, where a persistent campaign is
    // what the recipient faces.
    // Every class but the isolated low-end device clears the floor. That one
    // improves but stays below it: the residual open problem (D-0777).
    let violations = on.check().expect_err("low-end is still below the floor");
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(matches!(
        violations[0],
        Violation::NewcomerClassUnreachable {
            class: NewcomerClass::LowEndDevice,
            ..
        }
    ));
    assert!(
        on.class(NewcomerClass::LowEndDevice).rate()
            > off.class(NewcomerClass::LowEndDevice).rate()
    );
}

#[test]
fn a_fresh_identity_flood_is_not_fixed_by_moderation_and_the_gap_is_reported() {
    // Every spam message is a new free identity: there is no history to
    // attach a flag to, and a per-identity limiter never sees a repeat.
    let sc = Scenario {
        moderation: Some(Moderation::standard()),
        ..Scenario::flood()
    };
    let r = run(Policy::BoundedPlusIntroduction, &sc);
    show("fresh-identity flood, moderation on", &r);
    // Newcomers are not made worse (they are fresh identities too).
    let base = run(Policy::BoundedPlusIntroduction, &Scenario::flood());
    for class in ALL_CLASSES {
        assert!(r.class(class).rate() + 1e-9 >= base.class(class).rate());
    }
    // The open problem stays visible: an isolated low-end newcomer is below
    // the floor in this model. Moderation cannot fix it; see D-0777 for the
    // mitigations proposed instead.
    let low = r.class(NewcomerClass::LowEndDevice).rate();
    eprintln!("low-end under fresh-identity flood: {low:.2}");
    assert!(low < MIN_NEWCOMER_SUCCESS_RATE);
    assert!(r.check().is_err());
}

fn sid(n: u64) -> SenderId {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&n.to_be_bytes());
    SenderId(b)
}

/// A brigade of `colluders` colluders spread over `clusters` clusters, each
/// reporting the same legitimate target at every tick of the window. Returns
/// the lowest reach the target ever had.
fn brigade_min_reach(cfg: &ModerationConfig, colluders: u64, clusters: u64) -> f64 {
    let mut m = ModerationState::new(cfg.clone()).unwrap();
    let target = sid(1 << 40);
    let mut min = 1.0f64;
    // The whole brigade files at tick 0; the lowest reach is early, before
    // decay. Re-filing later would only refresh the same capped weight.
    for a in 0..colluders {
        m.record(Signal {
            reporter: sid(a),
            cluster: ClusterId(a % clusters),
            target,
            kind: SignalKind::Report,
            at: 0,
        });
    }
    for at in (0..cfg.window as Tick).step_by(10) {
        min = min.min(m.reach(&target, at));
    }
    min
}

#[test]
fn a_brigade_of_any_size_cannot_zero_a_legitimate_account() {
    let cfg = ModerationConfig::default();
    for clusters in [1u64, 2, 3, 5, 10, 50] {
        let bound = reach_lower_bound(&cfg, clusters as usize);
        for colluders in [clusters, 10 * clusters, 100 * clusters] {
            let min = brigade_min_reach(&cfg, colluders, clusters);
            eprintln!(
                "colluders={colluders:5} clusters={clusters:3} min reach={min:.3} bound={bound:.3}"
            );
            assert!(min >= bound - 1e-12, "bound violated");
            assert!(min >= cfg.reach_floor, "floor violated");
            assert!(min > 0.0, "a real account was zeroed");
        }
    }
    // More accounts in the SAME clusters buy nothing.
    let a = brigade_min_reach(&cfg, 10, 2);
    let b = brigade_min_reach(&cfg, 1000, 2);
    assert!(b <= a + 1e-9, "{a} vs {b}");
    assert!(b >= reach_lower_bound(&cfg, 2));
    // A single cluster cannot even reach the minimum-diversity requirement.
    assert!(brigade_min_reach(&cfg, 5000, 1) > 0.7);
}

#[test]
fn a_brigade_does_not_touch_contacts_or_opted_in_senders() {
    let cfg = ModerationConfig::default();
    let mut m = ModerationState::new(cfg.clone()).unwrap();
    let target = sid(1 << 41);
    for a in 0..60 {
        m.record(Signal {
            reporter: sid(a),
            cluster: ClusterId(a),
            target,
            kind: SignalKind::Block,
            at: 0,
        });
    }
    assert!(m.reach(&target, 1) <= 0.2);
    assert!(m.reach(&target, 1) >= cfg.reach_floor);
    m.opt_in(target);
    assert_eq!(m.reach(&target, 1), 1.0);
}

#[test]
fn report_abuse_by_a_lockstep_ring_is_weaker_than_honest_independent_flags() {
    let cfg = ModerationConfig::default();
    let mut honest = ModerationState::new(cfg.clone()).unwrap();
    let mut ring = ModerationState::new(cfg.clone()).unwrap();
    let spammer = sid(7_000);
    let victim = sid(8_000);
    for c in 0..8u64 {
        honest.record(Signal {
            reporter: sid(c),
            cluster: ClusterId(c),
            target: spammer,
            kind: SignalKind::Report,
            at: 0,
        });
    }
    // Eight accounts in one cluster each file reports on many targets.
    for a in 0..8u64 {
        for t in 0..5u64 {
            ring.record(Signal {
                reporter: sid(100 + a),
                cluster: ClusterId(99),
                target: sid(9_000 + t),
                kind: SignalKind::Report,
                at: 0,
            });
        }
        ring.record(Signal {
            reporter: sid(100 + a),
            cluster: ClusterId(99),
            target: victim,
            kind: SignalKind::Report,
            at: 0,
        });
    }
    assert!(ring.reach(&victim, 1) > honest.reach(&spammer, 1));
}

#[test]
fn surcharge_is_bounded_so_a_brigade_cannot_make_hosting_unaffordable_without_limit() {
    let cfg = ModerationConfig::default();
    let model = HostingCostModel::default();
    let mut m = ModerationState::new(cfg.clone()).unwrap();
    let target = sid(1 << 42);
    for a in 0..10_000u64 {
        m.record(Signal {
            reporter: sid(a),
            cluster: ClusterId(a % 4),
            target,
            kind: SignalKind::Report,
            at: 0,
        });
    }
    let eff = m.effective_weight(&target, 1);
    assert!(eff <= 4.0 * cfg.per_cluster_cap);
    // Few contacts reached makes the rate look high: still capped.
    assert!(model.multiplier(eff, 1) <= model.max_multiplier);
    assert!(model.cost(eff, 1) <= model.base_cost * model.max_multiplier as u64);
}

#[test]
fn reach_never_depends_on_payment_by_construction() {
    // `reach_factor` and `ModerationState::reach` take no cost argument; this
    // pins that the multiplier from the same effective weight has no effect on
    // reach.
    let cfg = ModerationConfig::default();
    let model = HostingCostModel::default();
    let w = 3.0;
    let before = reach_factor(&cfg, w);
    let _ = model.cost(w, 10);
    assert_eq!(before, reach_factor(&cfg, w));
}

#[test]
fn the_moderation_simulation_is_deterministic() {
    let sc = pooled(Some(Moderation::standard()));
    assert_eq!(
        run(Policy::BoundedPlusIntroduction, &sc),
        run(Policy::BoundedPlusIntroduction, &sc)
    );
}
