use super::*;

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}
fn h(n: u8) -> Hash {
    [n; 32]
}

const NET: Hash = [42; 32];
const PRICE: Price = Price { seed: 10, view: 30 };

fn setup(n: u8, slot: u16, prize: u64, ticks: u32) -> (Viewer, Seeder) {
    setup_at(n, slot, PRICE, prize, ticks)
}
fn setup_at(n: u8, slot: u16, price: Price, prize: u64, ticks: u32) -> (Viewer, Seeder) {
    let k = key(1);
    let secret = SeederSecret::from_random(hash("t", &[&[n], &slot.to_be_bytes()]));
    let o = Opening {
        network: NET,
        purse: purse_id(&k.verifying_key()),
        period: 5,
        slot,
        seeder_payout: h(2),
        author_payout: h(3),
        price,
        prize,
        max_ticks: ticks,
        seeder_commit: secret.commit(),
        anchor: h(0),
    };
    let v = Viewer::open(&k, &hash("c", &[&[n], &slot.to_be_bytes()]), o).unwrap();
    let s = Seeder::accept(v.signed.clone(), secret, &asks(price)).unwrap();
    (v, s)
}
fn asks(price: Price) -> SeederTerms {
    SeederTerms {
        network: NET,
        price,
        payout: h(2),
        author_payout: h(3),
    }
}
fn terms(slot_reserve: u64, prize: u64) -> PurseTerms {
    PurseTerms {
        prize,
        slots: 64,
        ticks_per_slot: 1024,
        slot_reserve,
        bond: slot_reserve,
        first_period: 5,
        last_period: 10,
        refund: h(4),
    }
}
fn purse() -> Hash {
    purse_id(&key(1).verifying_key())
}
fn book(slot_reserve: u64, prize: u64) -> (PurseBook, Hash) {
    let mut b = PurseBook::new(NET);
    b.fund(purse(), terms(slot_reserve, prize)).unwrap();
    (b, purse())
}
fn run(n: u8, slot: u16, prize: u64, ticks: u32) -> (u32, Option<Claim>) {
    let (mut v, mut s) = setup(n, slot, prize, ticks);
    let mut w = 0;
    for _ in 0..ticks {
        w += s.receive(v.pay().unwrap()).unwrap() as u32;
    }
    (w, s.close())
}

#[test]
fn words_are_free_whatever_is_asked() {
    assert_eq!(
        price_per_tick(Kind::Words, u64::MAX, u64::MAX, u64::MAX),
        None
    );
    assert_eq!(price_per_tick(Kind::Media, FREE_TEXT_BYTES, 9, 9), None);
    assert_eq!(
        price_per_tick(Kind::Media, 10 * TICK_BYTES, 9, 95),
        Some(Price { seed: 9, view: 10 })
    );
}
#[test]
fn the_allowance_plays_asks_or_stops() {
    let a = Allowance {
        per_day: 100,
        play_without_asking: 10,
        spent_today: 50,
    };
    assert_eq!(a.check(10), Ask::Play);
    assert_eq!(a.check(11), Ask::AskFirst);
    assert_eq!(a.check(51), Ask::OverDailyLimit);
    assert_eq!(a.check(u64::MAX), Ask::OverDailyLimit);
}
#[test]
fn a_claim_counts_exactly_the_wins_the_seeder_saw() {
    let (w, c) = run(1, 0, 400, 600);
    assert!(w > 0);
    assert_eq!(c.unwrap().verify().unwrap(), w);
}
#[test]
fn when_price_equals_prize_every_tick_wins() {
    let (w, c) = run(1, 0, 40, 50);
    assert_eq!((w, c.unwrap().verify().unwrap()), (50, 50));
}
#[test]
fn the_average_payout_is_the_price() {
    // 60 sessions of 1000 ticks at a 1 in 10 chance: 6000 wins expected, sd 73.
    let wins: u32 = (0..60).map(|i| run(i as u8, i, 400, 1000).0).sum();
    assert!((5700..=6300).contains(&wins), "{wins}");
}
#[test]
fn a_skipped_repeated_or_invented_tick_is_refused() {
    let (mut v, mut s) = setup(1, 0, 400, 10);
    let a = v.pay().unwrap();
    s.receive(a).unwrap();
    assert_eq!(s.receive(a), Err(TickError::BadTick));
    let _lost = v.pay().unwrap();
    assert_eq!(s.receive(v.pay().unwrap()), Err(TickError::BadTick));
    assert_eq!(s.receive(h(9)), Err(TickError::BadTick));
    assert_eq!(s.chunks_owed(), 1);
}
#[test]
fn the_chain_runs_out() {
    let (mut v, mut s) = setup(1, 0, 400, 2);
    for _ in 0..2 {
        s.receive(v.pay().unwrap()).unwrap();
    }
    assert_eq!(v.pay(), Err(TickError::ChainSpent));
    assert_eq!(v.paid(), 80);
}
#[test]
fn changing_any_signed_term_breaks_the_claim() {
    let c = run(1, 0, 400, 600).1.unwrap();
    let edits: Vec<fn(&mut Opening)> = vec![
        |o| o.price.view = 0,
        |o| o.price.seed = 1,
        |o| o.author_payout = h(2),
        |o| o.seeder_payout = h(8),
        |o| o.slot = 1,
        |o| o.period = 6,
        |o| o.prize = 401,
        |o| o.max_ticks = 601,
        |o| o.anchor = h(7),
        |o| o.seeder_commit = h(7),
        |o| o.purse = h(7),
        |o| o.network = h(7),
    ];
    for e in edits {
        let mut bad = c.clone();
        e(&mut bad.signed.opening);
        assert_eq!(bad.verify(), Err(TickError::BadSignature));
    }
}
#[test]
fn a_seeder_cannot_claim_unpaid_ticks_or_swap_its_secret() {
    let (mut v, mut s) = setup(1, 0, 400, 600);
    for _ in 0..300 {
        s.receive(v.pay().unwrap()).unwrap();
    }
    let c = s.close().unwrap();
    let mut more = c.clone();
    more.ticks = 301;
    assert_eq!(more.verify(), Err(TickError::BadTick));
    let mut other = c.clone();
    other.secret = h(9);
    assert_eq!(other.verify(), Err(TickError::BadSecret));
}
#[test]
fn author_and_seeder_are_paid_together_in_the_signed_split() {
    let (mut b, id) = book(1_000_000, 400);
    let before = b.funds(&id).unwrap().0;
    let (w, c) = run(1, 0, 400, 600);
    let total = w as u64 * 400;
    let paid = Paid {
        seeder: total / 4,
        author: total * 3 / 4,
        unpaid_wins: 0,
    };
    assert_eq!(b.redeem(&c.unwrap(), 5), Ok(paid));
    assert_eq!(b.funds(&id).unwrap().0, before - total);
    assert_eq!(b.paid(&h(2)) + b.paid(&h(3)), u128::from(total));
}
#[test]
fn a_claim_is_paid_once() {
    let (mut b, _) = book(1_000_000, 400);
    let c = run(1, 0, 400, 600).1.unwrap();
    b.redeem(&c, 5).unwrap();
    assert_eq!(b.redeem(&c, 5), Err(TickError::AlreadyClaimed));
}
#[test]
fn using_a_slot_twice_is_provable_and_costs_the_bond_once() {
    let (mut b, _) = book(1_000_000, 400);
    let (x, y) = (
        run(1, 0, 400, 600).1.unwrap(),
        run(2, 0, 400, 600).1.unwrap(),
    );
    b.redeem(&x, 5).unwrap();
    assert_eq!(b.redeem(&y, 5), Err(TickError::SlotTaken));
    let f = || SlotFraud {
        a: x.signed.clone(),
        b: y.signed.clone(),
    };
    assert_eq!(b.punish(&f(), h(6)), Ok(100_000));
    assert_eq!(b.punish(&f(), h(6)), Err(TickError::Punished));
    let honest = SlotFraud {
        a: x.signed.clone(),
        b: x.signed,
    };
    assert!(honest.verify().is_err());
    let fair = SlotFraud {
        a: run(1, 0, 400, 600).1.unwrap().signed,
        b: run(1, 1, 400, 600).1.unwrap().signed,
    };
    assert!(fair.verify().is_err());
}
#[test]
fn a_slot_never_pays_more_than_its_reserve_and_says_what_it_left_out() {
    let (mut b, id) = book(1000, 400);
    let before = b.funds(&id).unwrap().0;
    let (w, c) = run(1, 0, 400, 600);
    assert!(w > 2);
    let p = b.redeem(&c.unwrap(), 5).unwrap();
    assert_eq!((p.seeder + p.author, p.unpaid_wins), (800, w - 2));
    assert_eq!(b.funds(&id).unwrap().0, before - 800);
}
#[test]
fn a_seeder_refuses_a_purse_that_does_not_cover_the_session() {
    let (b, _) = book(1_000_000, 400);
    let (v, _) = setup(1, 0, 400, 600);
    let o = v.signed.opening;
    assert_eq!(b.covers(&o, 5), Ok(()));
    assert_eq!(b.covers(&o, 6), Err(TickError::Expired));
    assert_eq!(b.covers(&o, 4), Err(TickError::TooEarly));
    for bad in [
        Opening {
            slot: 64,
            ..o.clone()
        },
        Opening {
            prize: 399,
            ..o.clone()
        },
        Opening {
            max_ticks: 1025,
            ..o.clone()
        },
    ] {
        assert_eq!(b.covers(&bad, 5), Err(TickError::BadTerms));
    }
    assert_eq!(
        b.covers(&Opening { purse: h(9), ..o }, 5),
        Err(TickError::UnknownPurse)
    );
}
#[test]
fn a_seeder_refuses_a_lower_price_another_payee_or_a_foreign_secret() {
    let (v, _) = setup(1, 0, 400, 10);
    let want = asks(PRICE);
    let mk = || SeederSecret::from_random(hash("t", &[&[1], &0u16.to_be_bytes()]));
    let e = |secret, t: SeederTerms| Seeder::accept(v.signed.clone(), secret, &t).err();
    let dear = Price { seed: 11, view: 30 };
    let author_cut = Price { seed: 10, view: 31 };
    for bad in [
        asks(dear),
        asks(author_cut),
        SeederTerms {
            payout: h(9),
            ..want
        },
        SeederTerms {
            author_payout: h(9),
            ..want
        },
    ] {
        assert_eq!(e(mk(), bad), Some(TickError::BadTerms));
    }
    let elsewhere = SeederTerms {
        network: h(9),
        ..want
    };
    assert_eq!(e(mk(), elsewhere), Some(TickError::WrongNetwork));
    let foreign = SeederSecret::from_random(h(4));
    assert_eq!(e(foreign, want), Some(TickError::BadSecret));
    assert_eq!(e(mk(), want), None);
}
#[test]
fn senseless_terms_are_refused() {
    let k = key(1);
    let (v, _) = setup(1, 0, 400, 10);
    let o = v.signed.opening;
    for bad in [
        Opening {
            price: Price { seed: 0, view: 0 },
            ..o.clone()
        },
        Opening {
            prize: 39,
            ..o.clone()
        },
        Opening {
            max_ticks: 0,
            ..o.clone()
        },
        Opening {
            max_ticks: MAX_TICKS + 1,
            ..o.clone()
        },
        Opening {
            price: Price {
                seed: u64::MAX,
                view: 1,
            },
            ..o.clone()
        },
    ] {
        assert!(Viewer::open(&k, &h(1), bad).is_err());
    }
}

// ------------------------------------------ attacks the first version allowed

#[test]
fn every_slot_can_pay_at_once() {
    // Before slot reserves, 64 open sessions were each "covered" by one prize.
    let need = lottery_reserve(40, 1000, 400).unwrap();
    let (mut b, id) = book(need, 400);
    let (mut unpaid, mut paid) = (0, 0);
    for slot in 0..64 {
        let (v, _) = setup(slot as u8, slot, 400, 1000);
        assert_eq!(b.covers(&v.signed.opening, 5), Ok(()));
        let p = b
            .redeem(&run(slot as u8, slot, 400, 1000).1.unwrap(), 5)
            .unwrap();
        unpaid += p.unpaid_wins;
        paid += p.seeder + p.author;
    }
    assert_eq!(unpaid, 0);
    assert_eq!(
        b.funds(&id).unwrap().0,
        terms(need, 400).escrow().unwrap() - paid
    );
}
#[test]
fn an_owner_who_plays_both_sides_cannot_empty_another_sellers_slot() {
    let need = lottery_reserve(40, 1000, 400).unwrap();
    let (mut b, id) = book(need, 400);
    // Price equal to prize: every tick wins. One such session used to drain all.
    let every = Price { seed: 400, view: 0 };
    let (mut v, mut s) = setup_at(1, 1, every, 400, 1000);
    for _ in 0..1000 {
        s.receive(v.pay().unwrap()).unwrap();
    }
    assert_eq!(
        b.covers(&v.signed.opening, 5),
        Err(TickError::PurseEmpty),
        "no honest seeder would accept it"
    );
    let before = b.funds(&id).unwrap().0;
    let own = b.redeem(&s.close().unwrap(), 5).unwrap();
    assert_eq!(own.unpaid_wins, 1000 - (need / 400) as u32);
    assert!(before - b.funds(&id).unwrap().0 <= need);
    let (w, c) = run(1, 0, 400, 1000);
    let p = b.redeem(&c.unwrap(), 5).unwrap();
    assert_eq!(p.seeder + p.author, u64::from(w) * 400);
}
#[test]
fn a_shortened_copy_of_a_claim_takes_nothing_from_the_real_one() {
    let (mut b, _) = book(1_000_000, 400);
    let (w, c) = run(1, 0, 400, 1000);
    let c = c.unwrap();
    // Anyone can walk a published claim forward and submit the stump first.
    let mut stump = c.clone();
    while stump.verify() != Ok(1) {
        stump.last = link(&stump.last);
        stump.ticks -= 1;
    }
    let first = b.redeem(&stump, 5).unwrap();
    assert_eq!(first.seeder + first.author, 400);
    let rest = b.redeem(&c, 5).unwrap();
    assert_eq!(first.seeder + rest.seeder, u64::from(w) * 100);
    assert_eq!(first.author + rest.author, u64::from(w) * 300);
    assert_eq!(b.redeem(&c, 5), Err(TickError::AlreadyClaimed));
    assert_eq!(b.redeem(&stump, 5), Err(TickError::AlreadyClaimed));
}
#[test]
fn a_cheat_that_reports_itself_still_loses_nine_tenths() {
    let (mut b, id) = book(1_000, 400);
    let (x, _) = setup(1, 0, 400, 9);
    let (y, _) = setup(2, 0, 400, 9);
    let fraud = SlotFraud {
        a: x.signed,
        b: y.signed,
    };
    assert_eq!(b.punish(&fraud, h(77)), Ok(100));
    assert_eq!((b.paid(&h(77)), b.forfeited()), (100, 900));
    assert_eq!(b.funds(&id).unwrap().1, 0);
    // And no seeder serves a caught purse again.
    let (v, _) = setup(3, 5, 400, 9);
    assert_eq!(b.covers(&v.signed.opening, 5), Err(TickError::Punished));
}
#[test]
fn claims_have_a_beginning_and_an_end_and_the_rest_comes_back() {
    let (mut b, id) = book(1_000_000, 400);
    let c = run(1, 0, 400, 600).1.unwrap();
    assert_eq!(b.redeem(&c, 4), Err(TickError::TooEarly));
    let end = 10 + CLAIM_GRACE;
    assert_eq!(b.redeem(&c, end + 1), Err(TickError::Expired));
    let p = b.redeem(&c, end).unwrap();
    assert_eq!(b.close(&id, end), Err(TickError::TooEarly));
    let left = terms(1_000_000, 400).deposit().unwrap() - p.seeder - p.author;
    assert_eq!(b.close(&id, end + 1), Ok(left));
    assert_eq!(b.paid(&h(4)), u128::from(left));
    assert_eq!(b.close(&id, end + 1), Err(TickError::AlreadyClaimed));
    // Refunding the same purse id would let old claims be paid again.
    assert_eq!(b.fund(id, terms(1_000_000, 400)), Err(TickError::BadTerms));
}
#[test]
fn a_claim_for_another_network_is_refused() {
    let mut b = PurseBook::new(h(43));
    b.fund(purse(), terms(1_000_000, 400)).unwrap();
    let c = run(1, 0, 400, 600).1.unwrap();
    assert_eq!(b.redeem(&c, 5), Err(TickError::WrongNetwork));
    assert_eq!(b.covers(&c.signed.opening, 5), Err(TickError::WrongNetwork));
}
#[test]
fn the_largest_numbers_do_not_overflow() {
    let huge = Price {
        seed: u64::MAX,
        view: 0,
    };
    let mut b = PurseBook::new(NET);
    for n in 1..=2u8 {
        let k = key(n);
        let id = purse_id(&k.verifying_key());
        let t = PurseTerms {
            prize: u64::MAX / 2,
            slots: 1,
            ticks_per_slot: 1,
            slot_reserve: u64::MAX / 2,
            bond: u64::MAX / 2,
            first_period: 5,
            last_period: 5,
            refund: h(4),
        };
        assert_eq!(b.fund(id, t), Ok(u64::MAX - 1));
        let secret = SeederSecret::from_random(h(9));
        let o = Opening {
            purse: id,
            price: Price {
                seed: u64::MAX / 2,
                view: 0,
            },
            prize: u64::MAX / 2,
            max_ticks: 1,
            seeder_commit: secret.commit(),
            ..setup(1, 0, 400, 1).0.signed.opening
        };
        let mut v = Viewer::open(&k, &h(5), o).unwrap();
        let price = v.signed.opening.price;
        let mut s = Seeder::accept(v.signed.clone(), secret, &asks(price)).unwrap();
        assert_eq!(s.receive(v.pay().unwrap()), Ok(true));
        b.redeem(&s.close().unwrap(), 5).unwrap();
        b.close(&id, 5 + CLAIM_GRACE + 1).unwrap();
    }
    assert_eq!(b.paid(&h(2)), 2 * u128::from(u64::MAX / 2));
    let (mut v, _) = setup_at(1, 0, huge, u64::MAX, 3);
    for _ in 0..3 {
        v.pay().unwrap();
    }
    assert_eq!(v.paid(), 3 * u128::from(u64::MAX));
    for bad in [
        PurseTerms {
            slot_reserve: u64::MAX / 8,
            bond: u64::MAX / 8,
            ..terms(400, 400)
        },
        PurseTerms {
            last_period: u32::MAX,
            ..terms(400, 400)
        },
        PurseTerms {
            first_period: 11,
            ..terms(400, 400)
        },
        PurseTerms {
            slot_reserve: 399,
            ..terms(400, 400)
        },
        PurseTerms {
            bond: 399,
            ..terms(400, 400)
        },
    ] {
        assert_eq!(b.fund(h(1), bad), Err(TickError::BadTerms));
    }
    assert_eq!(lottery_reserve(u64::MAX, MAX_TICKS, u64::MAX), None);
}
#[test]
fn the_reserve_is_enough_and_its_size_is_stated() {
    // Every draw wins: the reserve is exactly the price.
    assert_eq!(lottery_reserve(400, 10, 400), Some(4000));
    // Never more than every draw winning.
    assert_eq!(lottery_reserve(300, 2, 400), Some(800));
    // One full slot at the plan's 1-in-1000: about 6 prizes held for 1 expected.
    assert_eq!(lottery_reserve(1, 1024, 1000), Some(1024 + 4 * 1012 + 1000));
    // 2 GiB a day over six seeders, 1 in 1000: 22 prizes locked for 2 expected.
    assert_eq!(6 * lottery_reserve(1, 342, 1000).unwrap() / 1000, 22);
}
#[test]
fn a_tiny_author_price_is_rounded_up_to_one_unit_a_chunk() {
    let p = price_per_tick(Kind::Media, 4096 * TICK_BYTES, 0, 1).unwrap();
    assert_eq!(p.for_ticks(4096), 4096);
}

// ------------------------------- what stand-in signatures could not show

#[test]
fn a_post_quantum_or_foreign_key_is_refused_instead_of_panicking() {
    let pq = SigningKey::generate_ml_dsa_65().unwrap();
    let base = setup(1, 0, 400, 10).0.signed.opening;
    let o = Opening {
        purse: purse_id(&pq.verifying_key()),
        ..base.clone()
    };
    assert_eq!(
        Viewer::open(&pq, &h(1), o.clone()).err(),
        Some(TickError::BadSignature)
    );
    let hand_made = SignedOpening {
        signature: pq.sign_ml_dsa_65(&o.session()).unwrap(),
        key: pq.verifying_key(),
        opening: o,
    };
    assert_eq!(hand_made.verify(), Err(TickError::BadSignature));
    assert_eq!(
        Viewer::open(&key(2), &h(1), base).err(),
        Some(TickError::BadSignature)
    );
}
#[test]
fn a_weak_key_cannot_sign_for_everyone() {
    // The identity point verifies anything under loose Ed25519 rules.
    let mut point = [0u8; 32];
    point[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    let weak = VerifyingKey::from_suite_bytes(SignatureSuite::Ed25519, &point).unwrap();
    let forged = SignedOpening {
        opening: Opening {
            purse: purse_id(&weak),
            ..setup(1, 0, 400, 10).0.signed.opening
        },
        signature: Signature::from_suite_bytes(SignatureSuite::Ed25519, &sig).unwrap(),
        key: weak,
    };
    assert!(forged
        .key
        .verify(&forged.opening.session(), &forged.signature)
        .is_ok());
    assert_eq!(forged.verify(), Err(TickError::BadSignature));
}

// --------------------------------------------- experiments from the prototype

#[test]
fn a_film_survives_a_seeder_that_sends_rubbish_and_one_that_vanishes() {
    const CHUNKS: usize = 256;
    let chunk = |i: usize| vec![(i % 251) as u8; 1024];
    let digest = |b: &[u8]| hash("chunk", &[b]);
    let need = lottery_reserve(40, 1024, 4000).unwrap();
    let (mut b, _) = book(need, 4000);
    let mut peers: Vec<_> = (0..6).map(|i| Some(setup(1, i, 4000, 1024))).collect();
    for (v, _) in peers.iter().flatten() {
        assert_eq!(b.covers(&v.signed.opening, 5), Ok(()));
    }
    let (mut got, mut lost, mut at, mut claims) = (0, 0, 0, vec![]);
    while got < CHUNKS {
        at = (at + 1) % 6;
        let Some((v, s)) = peers[at].as_mut() else {
            continue;
        };
        s.receive(v.pay().unwrap()).unwrap();
        let answer = match at {
            4 => Some(vec![0; 100]),
            5 => None,
            _ => Some(chunk(got)),
        };
        if answer.map(|a| digest(&a)) == Some(digest(&chunk(got))) {
            got += 1;
        } else {
            lost += 1;
            claims.extend(peers[at].take().unwrap().1.close());
        }
    }
    assert_eq!(lost, 2, "one tick to each cheat");
    claims.extend(peers.into_iter().flatten().filter_map(|p| p.1.close()));
    assert!(claims.len() <= 6);
    for c in &claims {
        assert_eq!(b.redeem(c, 5).unwrap().unpaid_wins, 0);
    }
}
#[test]
fn quitting_after_a_win_or_after_a_losing_streak_earns_nothing_extra() {
    for quit_after_win in [true, false] {
        let (mut served, mut won) = (0u32, 0u32);
        for i in 0..1500u16 {
            let (mut v, mut s) = setup(i as u8, i, 400, 60);
            let mut dry = 0;
            for _ in 0..60 {
                let w = s.receive(v.pay().unwrap()).unwrap();
                served += 1;
                won += u32::from(w);
                dry = if w { 0 } else { dry + 1 };
                if (quit_after_win && w) || (!quit_after_win && dry == 5) {
                    break;
                }
            }
        }
        // Fair is one win in ten. About 1,000 wins or more, so sd under 3.2%.
        let percent = won * 1000 / served;
        assert!(
            (87..=113).contains(&percent),
            "{percent}% of the fair price"
        );
    }
}
