use super::*;

const NET: Hash = [42; 32];
fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}
fn h(n: u8) -> Hash {
    [n; 32]
}
fn beacon(d: u32) -> Hash {
    hash("beacon", &[&d.to_be_bytes()])
}
fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 / 7) as u8).collect()
}
fn made(bytes: usize, rent: u64, prize: u64) -> (SignedLease, Shard) {
    let k = key();
    let s = Shard::new(&data(bytes)).unwrap();
    let l = Lease {
        network: NET,
        purse: crate::ticks::purse_id(&k.verifying_key()),
        shard_root: s.root(),
        blocks: s.blocks(),
        holder_payout: h(2),
        owner_refund: h(3),
        first_day: 10,
        days: 4000,
        rent_per_day: rent,
        prize,
    };
    (sign_lease(&k, l).unwrap(), s)
}
fn first_win(l: &SignedLease, s: &Shard) -> Win {
    (10..4010).find_map(|d| l.play(s, d, &beacon(d))).unwrap()
}

#[test]
fn every_block_of_every_shape_proves_itself_and_only_itself() {
    for n in 1..=17u32 {
        let s = Shard::new(&data(n as usize * BLOCK_BYTES - 5)).unwrap();
        assert_eq!(s.blocks(), n);
        for i in 0..n {
            let (b, p) = (&s.blocks[i as usize], s.path(i as usize));
            assert_eq!(root_from(i, n, b, &p), Some(s.root()));
            assert_ne!(root_from(i + 1, n, b, &p), Some(s.root()));
            assert_ne!(root_from(i, n, b"other", &p), Some(s.root()));
            let mut long = p.clone();
            long.push(h(1));
            assert_eq!(root_from(i, n, b, &long), None);
        }
    }
    assert!(Shard::new(&[]).is_none());
}
#[test]
fn a_full_holder_earns_the_rent_on_average() {
    let (l, s) = made(20 * BLOCK_BYTES, 100, 1000);
    let wins = (10..4010)
        .filter(|&d| l.play(&s, d, &beacon(d)).is_some())
        .count();
    assert!((340..=460).contains(&wins), "{wins}"); // 400 expected, sd 19
}
#[test]
fn dropping_half_the_shard_halves_the_income() {
    let (l, mut s) = made(20 * BLOCK_BYTES, 500, 1000);
    let full = (10..4010)
        .filter(|&d| l.play(&s, d, &beacon(d)).is_some())
        .count();
    for b in s.blocks.iter_mut().step_by(2) {
        b.clear();
    }
    let honest = |w: &Win| w.verify(&beacon(w.day)).is_ok();
    let half = (10..4010)
        .filter_map(|d| l.play(&s, d, &beacon(d)))
        .filter(honest)
        .count();
    assert!(
        (full * 45 / 100..=full * 55 / 100).contains(&half),
        "{half} of {full}"
    );
}
/// A ledger on day 9 with this lease open and every beacon it needs.
fn opened(l: &SignedLease) -> (ShelfBook, Hash, u64) {
    let mut b = ShelfBook::new(NET);
    let escrow = b.open(l, 9).unwrap();
    for d in 10..4010 {
        b.publish_beacon(d, beacon(d)).unwrap();
    }
    (b, l.lease.id(), escrow)
}
#[test]
fn a_win_is_paid_once_and_only_in_time() {
    let (l, s) = made(20 * BLOCK_BYTES, 100, 1000);
    let w = first_win(&l, &s);
    let (mut b, id, escrow) = opened(&l);
    assert_eq!(b.redeem(&w, w.day - 1), Err(ShelfError::BadDay));
    assert_eq!(
        b.redeem(&w, w.day + CLAIM_DAYS + 1),
        Err(ShelfError::BadDay)
    );
    assert_eq!(b.redeem(&w, w.day), Ok(1000));
    assert_eq!(b.redeem(&w, w.day), Err(ShelfError::AlreadyPaid));
    assert_eq!(b.escrow(&id), Some(escrow - 1000));
    assert_eq!(b.paid(&h(2)), 1000);
}
#[test]
fn another_day_another_beacon_or_another_block_is_refused() {
    let (l, s) = made(200 * BLOCK_BYTES, 100, 1000);
    let w = first_win(&l, &s);
    assert!(w.verify(&beacon(w.day)).is_ok());
    assert!(w.verify(&h(9)).is_err());
    let mut x = w.clone();
    x.day += 1;
    assert!(x.verify(&beacon(x.day)).is_err());
    let mut x = w.clone();
    x.block[0] ^= 1;
    assert_eq!(x.verify(&beacon(x.day)), Err(ShelfError::BadBlock));
    let mut x = w.clone();
    x.day = 9;
    assert_eq!(x.verify(&beacon(9)), Err(ShelfError::BadDay));
}
#[test]
fn changing_any_signed_term_is_refused() {
    let (l, s) = made(20 * BLOCK_BYTES, 100, 1000);
    let w = first_win(&l, &s);
    let edits: Vec<fn(&mut Lease)> = vec![
        |l| l.purse = h(1),
        |l| l.shard_root = h(1),
        |l| l.blocks = 1,
        |l| l.holder_payout = h(1),
        |l| l.first_day = 0,
        |l| l.days += 1,
        |l| l.rent_per_day = 1000,
        |l| l.prize = 5000,
        |l| l.network = h(1),
        |l| l.owner_refund = h(1),
    ];
    for e in edits {
        let mut x = w.clone();
        e(&mut x.signed.lease);
        assert_eq!(x.verify(&beacon(x.day)), Err(ShelfError::BadSignature));
    }
}
#[test]
fn senseless_leases_are_refused() {
    let k = key();
    let l = made(BLOCK_BYTES, 100, 1000).0.lease;
    for bad in [
        Lease {
            blocks: 0,
            ..l.clone()
        },
        Lease {
            days: 0,
            ..l.clone()
        },
        Lease {
            rent_per_day: 0,
            ..l.clone()
        },
        Lease {
            prize: 99,
            ..l.clone()
        },
        Lease {
            first_day: u32::MAX - 4001,
            ..l.clone()
        },
    ] {
        assert!(sign_lease(&k, bad).is_err());
    }
}
#[test]
fn shard_planning_matches_hand_arithmetic() {
    assert_eq!(shards_needed(1, 0.9, 0.99), Some(2));
    assert_eq!(shards_needed(1, 0.5, 0.999), Some(10));
    assert_eq!(shards_needed(1, 0.0, 0.5), None);
}

// ------------------------------------------ attacks the first version allowed

#[test]
fn a_holder_is_paid_every_win_of_a_long_lease() {
    // One purse used to back any number of leases with a single prize.
    let (l, s) = made(20 * BLOCK_BYTES, 100, 1000);
    let (mut b, id, escrow) = opened(&l);
    let mut paid = 0;
    for d in 10..4010 {
        if let Some(w) = l.play(&s, d, &beacon(d)) {
            paid += b.redeem(&w, d).unwrap();
        }
    }
    assert_eq!(b.close(&id, 4009 + CLAIM_DAYS), Err(ShelfError::BadDay));
    assert_eq!(b.close(&id, 4010 + CLAIM_DAYS), Ok(escrow - paid));
    assert_eq!(b.paid(&h(3)), u128::from(escrow - paid));
    assert!(!b.is_open(&id));
    assert_eq!(b.open(&l, 5000), Err(ShelfError::BadDay));
}
#[test]
fn a_lease_nobody_funded_pays_nothing() {
    let (l, s) = made(20 * BLOCK_BYTES, 100, 1000);
    let w = first_win(&l, &s);
    let mut b = ShelfBook::new(NET);
    b.publish_beacon(w.day, beacon(w.day)).unwrap();
    assert_eq!(b.redeem(&w, w.day), Err(ShelfError::Empty));
}
#[test]
fn terms_cannot_be_chosen_after_the_randomness_is_known() {
    let (l, _) = made(BLOCK_BYTES, 100, 1000);
    let mut b = ShelfBook::new(NET);
    assert_eq!(b.open(&l, 10), Err(ShelfError::BadDay));
    b.publish_beacon(10, beacon(10)).unwrap();
    assert_eq!(b.open(&l, 9), Err(ShelfError::BadDay));
    assert_eq!(b.publish_beacon(10, h(1)), Err(ShelfError::BadDay));
    let mut b = ShelfBook::new(NET);
    b.open(&l, 9).unwrap();
    assert_eq!(b.open(&l, 9), Err(ShelfError::BadLease));
    assert_eq!(
        ShelfBook::new(h(1)).open(&l, 9),
        Err(ShelfError::WrongNetwork)
    );
}
#[test]
fn a_false_block_count_is_caught_before_anything_is_stored() {
    let (l, s) = made(6 * BLOCK_BYTES, 100, 1000);
    assert_eq!(l.accept(&s, &NET, 100, &h(2)), Ok(l.lease.id()));
    for bad in [
        Lease {
            blocks: 8,
            ..l.lease.clone()
        },
        Lease {
            blocks: u32::MAX,
            ..l.lease.clone()
        },
        Lease {
            shard_root: h(1),
            ..l.lease.clone()
        },
        Lease {
            rent_per_day: 99,
            ..l.lease.clone()
        },
        Lease {
            holder_payout: h(1),
            ..l.lease.clone()
        },
    ] {
        let signed = sign_lease(&key(), bad).unwrap();
        assert_eq!(
            signed.accept(&s, &NET, 100, &h(2)),
            Err(ShelfError::BadDeal)
        );
    }
    assert_eq!(
        l.accept(&s, &h(1), 100, &h(2)),
        Err(ShelfError::WrongNetwork)
    );
    // The same tree top under two counts has two roots.
    assert_ne!(seal(6, &h(5)), seal(8, &h(5)));
}
#[test]
fn the_largest_numbers_do_not_overflow() {
    let (l, s) = made(BLOCK_BYTES, u64::MAX, u64::MAX);
    assert_eq!(l.lease.escrow(), None);
    assert_eq!(ShelfBook::new(NET).open(&l, 9), Err(ShelfError::BadLease));
    assert!(l.play(&s, 10, &beacon(10)).is_some());
    assert!(l.play(&s, u32::MAX, &beacon(10)).is_none());
}
#[test]
fn a_post_quantum_key_is_refused_instead_of_panicking() {
    let k = SigningKey::generate_ml_dsa_65().unwrap();
    let lease = Lease {
        purse: crate::ticks::purse_id(&k.verifying_key()),
        ..made(BLOCK_BYTES, 100, 1000).0.lease
    };
    assert_eq!(sign_lease(&k, lease).err(), Some(ShelfError::BadSignature));
}
#[test]
fn a_lease_signature_is_not_an_opening_signature() {
    use crate::ticks::{Opening, Price, SignedOpening, TickError};
    let (l, _) = made(BLOCK_BYTES, 100, 1000);
    let opening = Opening {
        network: NET,
        purse: l.lease.purse,
        period: 0,
        slot: 0,
        seeder_payout: h(1),
        author_payout: h(1),
        price: Price { seed: 1, view: 0 },
        prize: 1,
        max_ticks: 1,
        seeder_commit: h(1),
        anchor: h(1),
    };
    let swapped = SignedOpening {
        opening,
        key: l.key,
        signature: l.signature,
    };
    assert_eq!(swapped.verify(), Err(TickError::BadSignature));
}

// ---------------------------------------- known holes, shown and not closed

#[test]
fn one_copy_earns_on_every_lease_of_the_same_shard() {
    let (l, s) = made(20 * BLOCK_BYTES, 1000, 1000);
    for holder in 50..60 {
        let other = Lease {
            holder_payout: h(holder),
            ..l.lease.clone()
        };
        let other = sign_lease(&key(), other).unwrap();
        assert!(other.play(&s, 10, &beacon(10)).is_some());
    }
}

#[test]
fn planning_a_very_large_file_does_not_round_failure_away() {
    // 0.5^1100 is zero as an f64; the first version then said 1100 was enough.
    let n = shards_needed(1100, 0.5, 0.99).unwrap();
    assert!((2250..2400).contains(&n), "{n}");
    assert_eq!(shards_needed(5, 1.0, 0.99), Some(5));
    assert_eq!(shards_needed(1, f64::NAN, 0.99), None);
    assert_eq!(shards_needed(1, 0.5, 1.5), None);
}
#[test]
fn ten_pieces_need_this_many_homes() {
    // The plan's table: homes online this share of the time, 99.9% reachable.
    for (up, pieces, copies) in [
        (0.3, 69, 20),
        (0.5, 38, 10),
        (0.7, 24, 6),
        (0.9, 16, 3),
        (0.95, 14, 3),
    ] {
        assert_eq!(shards_needed(10, up, 0.999), Some(pieces));
        assert_eq!(shards_needed(1, up, 0.999), Some(copies));
    }
}

#[test]
fn a_later_beacon_published_early_also_blocks_opening() {
    // The first day is still secret, but day 12 is not: an owner could already
    // pick terms that win or lose that day.
    let (l, _) = made(BLOCK_BYTES, 100, 1000);
    let mut b = ShelfBook::new(NET);
    b.publish_beacon(12, beacon(12)).unwrap();
    assert_eq!(b.open(&l, 5), Err(ShelfError::BadDay));
    // A beacon from before the lease reveals nothing about it.
    let mut b = ShelfBook::new(NET);
    b.publish_beacon(9, beacon(9)).unwrap();
    assert!(b.open(&l, 9).is_ok());
}
