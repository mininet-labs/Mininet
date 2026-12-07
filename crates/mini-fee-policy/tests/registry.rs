use mini_fee_policy::*;

const NET: [u8; 32] = [0x59; 32];

fn table(base: u64) -> FeeTable {
    FeeTable {
        base_micro: base,
        per_input_micro: 7,
        per_output_micro: 3,
        max_inputs: 4,
        max_outputs: 4,
    }
}

fn sched(points: &[(u64, u64)]) -> Vec<ScheduledPolicy> {
    points
        .iter()
        .map(|&(activation_epoch, base)| ScheduledPolicy {
            activation_epoch,
            table: table(base),
        })
        .collect()
}

fn registry(points: &[(u64, u64)], grace: u64) -> FeeRegistry {
    FeeRegistry::new(NET, 10, grace, sched(points)).unwrap()
}

#[test]
fn a_table_prices_a_shape_with_checked_arithmetic() {
    let t = table(100);
    assert_eq!(t.fee_micro(1, 1).unwrap(), 100 + 7 + 3);
    assert_eq!(t.fee_micro(4, 4).unwrap(), 100 + 28 + 12);
    for (i, o) in [(0, 1), (1, 0), (5, 1), (1, 5)] {
        assert_eq!(t.fee_micro(i, o), Err(FeeError::ShapeOutOfRange), "{i}/{o}");
    }
}

#[test]
fn invalid_tables_are_refused() {
    let mut t = table(100);
    t.base_micro = 0;
    assert!(t.validate().is_err(), "a zero base admits free claims");
    let mut t = table(100);
    t.max_inputs = 0;
    assert!(t.validate().is_err());
    let mut t = table(100);
    t.max_outputs = 0;
    assert!(t.validate().is_err());
    let mut t = table(u64::MAX - 5);
    assert!(t.validate().is_err(), "worst case must be representable");
    t = table(100);
    t.per_input_micro = u64::MAX;
    assert!(t.validate().is_err());
}

#[test]
fn the_policy_id_commits_to_the_network_and_every_field() {
    let t = table(100);
    let id = t.policy_id(&NET);
    assert_eq!(id, t.policy_id(&NET));
    assert_ne!(id, t.policy_id(&[0x60; 32]), "network is bound");
    let mut m = [t; 5];
    m[0].base_micro += 1;
    m[1].per_input_micro += 1;
    m[2].per_output_micro += 1;
    m[3].max_inputs -= 1;
    m[4].max_outputs -= 1;
    for (i, v) in m.iter().enumerate() {
        assert_ne!(v.policy_id(&NET), id, "field {i} not committed");
    }
}

#[test]
fn schedule_rules() {
    let ok = |p: &[(u64, u64)]| FeeRegistry::new(NET, 10, 1, sched(p)).is_ok();
    assert!(ok(&[(0, 100)]));
    assert!(ok(&[(0, 100), (5, 110), (9, 120)]));
    assert!(!ok(&[]), "empty");
    assert!(!ok(&[(1, 100)]), "must start at epoch 0");
    assert!(
        !ok(&[(0, 100), (0, 110)]),
        "activations must strictly increase"
    );
    assert!(!ok(&[(0, 100), (5, 110), (3, 120)]));
    assert!(!ok(&[(0, 100), (5, 100)]), "same table twice");
    assert!(
        FeeRegistry::new(NET, 0, 1, sched(&[(0, 100)])).is_err(),
        "epoch length zero"
    );
    let many: Vec<_> = (0..=MAX_SCHEDULED_POLICIES as u64)
        .map(|i| (i, 100 + i))
        .collect();
    assert!(!ok(&many), "too many policies");
}

#[test]
fn epochs_come_from_height() {
    let r = registry(&[(0, 100)], 1);
    assert_eq!(r.epoch_of(0), 0);
    assert_eq!(r.epoch_of(9), 0);
    assert_eq!(r.epoch_of(10), 1);
    assert_eq!(r.epoch_of(u64::MAX), u64::MAX / 10);
}

#[test]
fn acceptance_window_boundaries_are_exact() {
    // policy A from epoch 0; B from epoch 5; grace 2 => A accepted through epoch 6.
    let r = registry(&[(0, 100), (5, 110)], 2);
    let a = table(100).policy_id(&NET);
    let b = table(110).policy_id(&NET);
    assert!(r.fee_micro(&a, 0, 1, 1).is_ok());
    assert!(r.fee_micro(&a, 4, 1, 1).is_ok());
    assert!(r.fee_micro(&a, 5, 1, 1).is_ok(), "overlap at the boundary");
    assert!(r.fee_micro(&a, 6, 1, 1).is_ok(), "last grace epoch");
    assert_eq!(
        r.fee_micro(&a, 7, 1, 1),
        Err(FeeError::Retired {
            retired_at_epoch: 7
        })
    );
    assert_eq!(
        r.fee_micro(&b, 4, 1, 1),
        Err(FeeError::NotYetActive {
            activation_epoch: 5
        })
    );
    assert!(r.fee_micro(&b, 5, 1, 1).is_ok());
    assert!(
        r.fee_micro(&b, u64::MAX, 1, 1).is_ok(),
        "the last policy never retires"
    );
    assert_eq!(
        r.fee_micro(&[0u8; 32], 5, 1, 1),
        Err(FeeError::UnknownPolicy)
    );
    // The fee follows the claim's own policy, not the active one.
    assert_eq!(r.fee_micro(&a, 5, 1, 1).unwrap(), 110 - 10 + 7 + 3);
    assert_eq!(r.fee_micro(&b, 5, 1, 1).unwrap(), 110 + 7 + 3);
}

#[test]
fn zero_grace_retires_at_the_boundary_and_huge_grace_never_overflows() {
    let r = registry(&[(0, 100), (5, 110)], 0);
    let a = table(100).policy_id(&NET);
    assert!(r.fee_micro(&a, 4, 1, 1).is_ok());
    assert!(r.fee_micro(&a, 5, 1, 1).is_err());
    let r = registry(&[(0, 100), (5, 110)], u64::MAX);
    assert!(
        r.fee_micro(&a, u64::MAX - 1, 1, 1).is_ok(),
        "saturating, not wrapping"
    );
}

#[test]
fn active_policy_is_the_latest_started() {
    let r = registry(&[(0, 100), (5, 110), (9, 120)], 1);
    let id = |b| table(b).policy_id(&NET);
    assert_eq!(r.active_policy(0).0, id(100));
    assert_eq!(r.active_policy(4).0, id(100));
    assert_eq!(r.active_policy(5).0, id(110));
    assert_eq!(r.active_policy(8).0, id(110));
    assert_eq!(r.active_policy(9).0, id(120));
    assert_eq!(r.active_policy(1_000).1, table(120));
}

/// Independent reference for the acceptance rule, written from the prose
/// definition (activation <= E < next activation + grace), never from the
/// implementation's helpers.
fn model_accepts(points: &[(u64, u64)], grace: u64, base: u64, epoch: u64) -> bool {
    let i = points.iter().position(|p| p.1 == base).unwrap();
    let started = points[i].0 <= epoch;
    let not_retired = match points.get(i + 1) {
        None => true,
        Some(next) => u128::from(epoch) < u128::from(next.0) + u128::from(grace),
    };
    started && not_retired
}

#[test]
fn the_implementation_matches_the_model_over_a_grid() {
    let points = [(0u64, 100u64), (3, 110), (4, 120), (11, 130)];
    for grace in [0u64, 1, 2, 5, 100] {
        let r = FeeRegistry::new(NET, 10, grace, sched(&points)).unwrap();
        for &(_, base) in &points {
            let id = table(base).policy_id(&NET);
            for epoch in 0..=30u64 {
                assert_eq!(
                    r.fee_micro(&id, epoch, 1, 1).is_ok(),
                    model_accepts(&points, grace, base, epoch),
                    "grace {grace}, policy {base}, epoch {epoch}"
                );
            }
        }
    }
}

#[test]
fn encoding_round_trips_and_refuses_every_truncation_and_noncanonical_flip() {
    let r = registry(&[(0, 100), (5, 110), (9, 120)], 3);
    let enc = r.encode();
    assert_eq!(FeeRegistry::decode(&enc).unwrap(), r);
    assert_eq!(FeeRegistry::decode(&enc).unwrap().digest(), r.digest());
    for cut in 0..enc.len() {
        assert!(
            FeeRegistry::decode(&enc[..cut]).is_err(),
            "truncated at {cut}"
        );
    }
    let mut longer = enc.clone();
    longer.push(0);
    assert!(FeeRegistry::decode(&longer).is_err());
    for i in 0..enc.len() {
        for bit in 0..8 {
            let mut bad = enc.clone();
            bad[i] ^= 1 << bit;
            if let Ok(d) = FeeRegistry::decode(&bad) {
                // A flip may name a *different* valid registry, but then it
                // must be canonical and must hash differently.
                assert_eq!(d.encode(), bad, "non-canonical acceptance at {i}.{bit}");
                assert_ne!(d.digest(), r.digest());
            }
        }
    }
}

#[test]
fn the_digest_commits_to_every_parameter() {
    let base = registry(&[(0, 100), (5, 110)], 2);
    let d = base.digest();
    assert_ne!(d, registry(&[(0, 100), (5, 110)], 3).digest(), "grace");
    assert_ne!(d, registry(&[(0, 100), (6, 110)], 2).digest(), "activation");
    assert_ne!(d, registry(&[(0, 100), (5, 111)], 2).digest(), "table");
    assert_ne!(
        d,
        FeeRegistry::new(NET, 11, 2, sched(&[(0, 100), (5, 110)]))
            .unwrap()
            .digest(),
        "epoch length"
    );
    assert_ne!(
        d,
        FeeRegistry::new([0x60; 32], 10, 2, sched(&[(0, 100), (5, 110)]))
            .unwrap()
            .digest(),
        "network"
    );
}

#[test]
fn the_digest_is_a_pinned_vector() {
    // Pinned regression vector (generated by this implementation, not an
    // independent one): genesis commits to this, so a change is a
    // consensus-format change.
    let d = registry(&[(0, 100), (5, 110)], 2).digest();
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "53a6c79bcb978badd06b7fca305a23b4cc1fd9311c13dc0b44134e701e55de96"
    );
}
