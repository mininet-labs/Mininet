//! The standing store and function, driven with real signed vouches.
//!
//! Real vouches cost a dozen signature checks each and every import re-verifies
//! the store, so the few tests that need signed bundles use a handful; the
//! network-shape tests (rings, collusion, decay) run the same `compute_book`
//! over verdicts, exactly as `mini-uniqueness`'s own simulator does.

use did_mini::{Capabilities, Controller, Did};
use mini_standing::{
    compute_book, Basis, BetaStandingPolicy, StandingError, StandingStore, VouchBundle, VouchOffer,
    VouchRevocation,
};
use mini_uniqueness::{Standing, VouchVerdict};

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

struct Person {
    root: Controller,
    device: Controller,
}

fn seed(tag: u8, n: u8, part: u8) -> [u8; 32] {
    mini_crypto::HashAlgorithm::Blake3.digest(&[tag, n, part])
}

fn person(tag: u8, n: u8) -> Person {
    let mut root =
        Controller::incept_single_from_seeds(&seed(tag, n, 0), &seed(tag, n, 1)).unwrap();
    let device = Controller::incept_device_single_from_seeds(
        &root.did(),
        &seed(tag, n, 2),
        &seed(tag, n, 3),
    )
    .unwrap();
    root.delegate_device(&device.did(), Capabilities::primary())
        .unwrap();
    Person { root, device }
}

impl Person {
    fn did(&self) -> Did {
        self.root.did()
    }
}

/// The full A-offers, B-accepts, A-countersigns exchange.
fn vouch(a: &Person, b: &Person, at_ms: u64) -> VouchBundle {
    let offer = VouchOffer::create(&a.root, &a.device).unwrap();
    let partial = offer.accept(&b.root, &b.device, at_ms).unwrap();
    partial.countersign(&a.root, &a.device).unwrap()
}

fn store() -> (tempfile::TempDir, StandingStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = StandingStore::at(dir.path().join("standing"));
    (dir, store)
}

fn verdict(a: &Did, b: &Did, at_ms: u64) -> VouchVerdict {
    VouchVerdict {
        a_root: a.clone(),
        b_root: b.clone(),
        at_ms,
    }
}

// ---------------------------------------------------------------- store ----

#[test]
fn a_vouch_round_trips_through_both_homes_and_survives_reopening() {
    let (a, b) = (person(1, 1), person(1, 2));
    let bundle = vouch(&a, &b, NOW);
    let (_da, store_a) = store();
    let (_db, store_b) = store();

    let imported_a = store_a.import_vouch(&bundle.encode(), NOW).unwrap();
    let imported_b = store_b.import_vouch(&bundle.encode(), NOW).unwrap();
    assert_eq!(imported_a.id, imported_b.id);
    assert_eq!(imported_a.verdict.a_root, a.did());
    assert_eq!(imported_a.verdict.b_root, b.did());

    // A fresh handle on the same directory sees the same evidence.
    let reopened = StandingStore::at(store_a.dir());
    let loaded = reopened.load().unwrap();
    assert_eq!(loaded.unreadable, 0);
    assert_eq!(loaded.vouches.len(), 1);
    assert_eq!(loaded.vouches[0].id, imported_a.id);
}

#[test]
fn a_forged_vouch_is_refused_and_nothing_is_stored() {
    let (a, b, c) = (person(2, 1), person(2, 2), person(2, 3));
    let good = vouch(&a, &b, NOW);
    let (_d, store) = store();

    // 1. Tampered transcript: the signatures no longer cover it.
    let mut shifted = good.clone();
    shifted.fields.asserted_at_ms += 1;
    assert!(matches!(
        store.import_vouch(&shifted.encode(), NOW),
        Err(StandingError::Invalid(_))
    ));

    // 2. B's signature replaced by A's: wrong key for the named device.
    let mut swapped = good.clone();
    swapped.b_sig = good.a_sig.clone();
    assert!(matches!(
        store.import_vouch(&swapped.encode(), NOW),
        Err(StandingError::Invalid(_))
    ));

    // 3. A device that belongs to someone else: C's device named in B's slot.
    let mut wrong_device = good.clone();
    wrong_device.b_device = c.device.kel();
    assert!(matches!(
        store.import_vouch(&wrong_device.encode(), NOW),
        Err(StandingError::Invalid(_))
    ));

    // 4. Flipping any single byte of the encoding never yields an accepted vouch.
    let bytes = good.encode();
    for position in (0..bytes.len()).step_by(37) {
        let mut flipped = bytes.clone();
        flipped[position] ^= 0x40;
        assert!(
            store.import_vouch(&flipped, NOW).is_err(),
            "byte {position} flip was accepted"
        );
    }

    // 5. Truncated input.
    assert!(store.import_vouch(&bytes[..bytes.len() - 1], NOW).is_err());
    assert!(store.import_vouch(b"", NOW).is_err());

    assert!(store.load().unwrap().vouches.is_empty());
    // The genuine one still goes in afterwards.
    store.import_vouch(&bytes, NOW).unwrap();
}

#[test]
fn a_root_cannot_vouch_for_itself() {
    let a = person(3, 1);
    // A second device of the same root, so the exchange is mechanically possible.
    let make_root = || {
        let mut root =
            Controller::incept_single_from_seeds(&seed(3, 1, 0), &seed(3, 1, 1)).unwrap();
        root.delegate_device(&a.device.did(), Capabilities::primary())
            .unwrap();
        root
    };
    let mut root = make_root();
    let second =
        Controller::incept_device_single_from_seeds(&root.did(), &seed(3, 9, 2), &seed(3, 9, 3))
            .unwrap();
    root.delegate_device(&second.did(), Capabilities::primary())
        .unwrap();
    let twin = Person {
        root: make_root(),
        device: second,
    };
    let twin_root = root;

    // The exchange refuses at the accepting step...
    let offer = VouchOffer::create(&a.root, &a.device).unwrap();
    assert_eq!(
        offer.accept(&twin_root, &twin.device, NOW).unwrap_err(),
        StandingError::SelfVouch
    );

    // ...and a hand-assembled bundle is refused by verification.
    let fields = mini_uniqueness::VouchFields {
        version: mini_uniqueness::VOUCH_VERSION,
        channel_binding: [0; 32],
        transport: mini_presence::TransportKind::Relay,
        a: mini_uniqueness::VoucherParty {
            device: a.device.did(),
            kel_digest: mini_presence::kel_digest(&a.device.kel()),
            nonce: [1; 32],
        },
        b: mini_uniqueness::VoucherParty {
            device: twin.device.did(),
            kel_digest: mini_presence::kel_digest(&twin.device.kel()),
            nonce: [2; 32],
        },
        asserted_at_ms: NOW,
    };
    let bundle = VouchBundle {
        a_sig: fields.sign(&a.device),
        b_sig: fields.sign(&twin.device),
        fields,
        a_root: twin_root.kel(),
        b_root: twin_root.kel(),
        a_device: a.device.kel(),
        b_device: twin.device.kel(),
    };
    let (_d, store) = store();
    assert_eq!(
        store.import_vouch(&bundle.encode(), NOW).unwrap_err(),
        StandingError::SelfVouch
    );
    assert!(store.load().unwrap().vouches.is_empty());
}

#[test]
fn a_replayed_vouch_is_refused_and_an_offer_cannot_be_spent_twice() {
    let (a, b, c) = (person(4, 1), person(4, 2), person(4, 3));
    let (_d, store) = store();

    let offer = VouchOffer::create(&a.root, &a.device).unwrap();
    let with_b = offer
        .accept(&b.root, &b.device, NOW)
        .unwrap()
        .countersign(&a.root, &a.device)
        .unwrap();
    store.import_vouch(&with_b.encode(), NOW).unwrap();

    // The identical bundle again.
    assert_eq!(
        store.import_vouch(&with_b.encode(), NOW).unwrap_err(),
        StandingError::Replay
    );

    // A different, validly signed vouch that reuses A's offer nonce: C answers
    // the same offer. It verifies on its own, but the nonce is already spent.
    let with_c = offer
        .accept(&c.root, &c.device, NOW)
        .unwrap()
        .countersign(&a.root, &a.device)
        .unwrap();
    assert_ne!(with_b.id(), with_c.id());
    assert_eq!(
        store.import_vouch(&with_c.encode(), NOW).unwrap_err(),
        StandingError::Replay
    );
    assert_eq!(store.load().unwrap().vouches.len(), 1);
}

#[test]
fn a_vouch_with_a_revoked_device_does_not_verify() {
    let (a, mut b) = (person(5, 1), person(5, 2));
    // B's root revokes B's device, then B's (now current) log is used to vouch.
    b.root.revoke_device(&b.device.did()).unwrap();
    let offer = VouchOffer::create(&a.root, &a.device).unwrap();
    let partial = offer.accept(&b.root, &b.device, NOW).unwrap();
    assert!(matches!(
        partial.countersign(&a.root, &a.device),
        Err(StandingError::Invalid(_))
    ));
}

#[test]
fn a_withdrawn_vouch_stops_counting_and_cannot_be_reinstated_or_forged() {
    let (a, b, c) = (person(6, 1), person(6, 2), person(6, 3));
    let bundle = vouch(&a, &b, NOW);
    let (_d, store) = store();
    let id = store.import_vouch(&bundle.encode(), NOW).unwrap().id;
    store.seed_add(&a.did()).unwrap();

    // A third party's device cannot withdraw it.
    let outsider = VouchRevocation::create(id, &c.device, NOW + 1);
    assert_eq!(
        store.import_revocation(&outsider.encode()).unwrap_err(),
        StandingError::NotAParty
    );

    // A forged withdrawal naming B's device but signed by C's key.
    let mut forged = VouchRevocation::create(id, &c.device, NOW + 1);
    forged.device = b.device.did();
    assert!(matches!(
        store.import_revocation(&forged.encode()),
        Err(StandingError::Invalid(_))
    ));

    // A withdrawal for a vouch this store never saw is refused, not parked.
    let unknown = VouchRevocation::create(mini_standing::VouchId([9; 32]), &b.device, NOW + 1);
    assert_eq!(
        store.import_revocation(&unknown.encode()).unwrap_err(),
        StandingError::UnknownVouch
    );

    // B's genuine withdrawal.
    let policy = BetaStandingPolicy::beta();
    let genuine = VouchRevocation::create(id, &b.device, NOW + 1);
    store.import_revocation(&genuine.encode()).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.vouches[0].revoked_at_ms, Some(NOW + 1));
    assert_eq!(loaded.unreadable, 0);
    let book = store.book(&policy, NOW + 2).unwrap();
    assert_eq!(book.edges, 0, "a withdrawn vouch contributes no edge");

    // Withdrawing twice, and re-importing the withdrawn vouch, are both refused.
    assert_eq!(
        store.import_revocation(&genuine.encode()).unwrap_err(),
        StandingError::AlreadyRevoked
    );
    assert_eq!(
        store.import_vouch(&bundle.encode(), NOW + 3).unwrap_err(),
        StandingError::Replay
    );
}

#[test]
fn a_vouch_dated_far_in_the_future_is_refused() {
    let (a, b) = (person(7, 1), person(7, 2));
    let bundle = vouch(&a, &b, NOW + 30 * DAY);
    let (_d, store) = store();
    assert_eq!(
        store.import_vouch(&bundle.encode(), NOW).unwrap_err(),
        StandingError::FutureDated
    );
    store
        .import_vouch(&bundle.encode(), NOW + 30 * DAY)
        .unwrap();
}

#[test]
fn damaged_planted_or_half_written_files_count_for_nothing() {
    let (a, b, c, d) = (person(8, 1), person(8, 2), person(8, 3), person(8, 4));
    let (_dir, store) = store();
    let good = vouch(&a, &b, NOW);
    store.import_vouch(&good.encode(), NOW).unwrap();

    let vouches = store.dir().join("vouches");
    // A truncated copy of a real vouch under its own name (a torn write).
    let planted = vouch(&c, &d, NOW);
    let name = format!("{}.vouch", planted.id().to_hex());
    std::fs::write(vouches.join(&name), &planted.encode()[..100]).unwrap();
    // A valid vouch renamed to the wrong id.
    std::fs::write(
        vouches.join(format!("{}.vouch", "ab".repeat(32))),
        planted.encode(),
    )
    .unwrap();
    // An interrupted-write temporary is not a record.
    std::fs::write(vouches.join(".stage.tmp"), b"junk").unwrap();

    let loaded = store.load().unwrap();
    assert_eq!(loaded.vouches.len(), 1, "only the genuine vouch is trusted");
    assert_eq!(loaded.unreadable, 2);

    // After the damage is cleared the real one can still be imported.
    std::fs::remove_file(vouches.join(&name)).unwrap();
    std::fs::remove_file(vouches.join(format!("{}.vouch", "ab".repeat(32)))).unwrap();
    store.import_vouch(&planted.encode(), NOW).unwrap();
    assert_eq!(store.load().unwrap().vouches.len(), 2);
}

#[test]
fn seeds_persist_and_reject_garbage() {
    let (_d, store) = store();
    let (a, b) = (person(9, 1), person(9, 2));
    assert!(store.seeds().unwrap().is_empty());
    assert!(store.seed_add(&a.did()).unwrap());
    assert!(!store.seed_add(&a.did()).unwrap());
    assert!(store.seed_add(&b.did()).unwrap());
    assert_eq!(StandingStore::at(store.dir()).seeds().unwrap().len(), 2);
    assert!(store.seed_remove(&a.did()).unwrap());
    assert!(!store.seed_remove(&a.did()).unwrap());
    assert_eq!(store.seeds().unwrap(), vec![b.did()]);
    std::fs::write(store.dir().join("seeds.list"), "not-a-did\n").unwrap();
    assert!(store.seeds().is_err());
}

#[test]
fn offers_are_single_use_and_only_for_this_device() {
    let (_d, store) = store();
    let a = person(10, 1);
    let offer = VouchOffer::create(&a.root, &a.device).unwrap();
    assert!(!store.offer_is_pending(&offer.party.nonce));
    assert_eq!(
        store.consume_offer(&offer.party.nonce).unwrap_err(),
        StandingError::UnknownOffer
    );
    store.record_offer(&offer, NOW).unwrap();
    assert!(store.offer_is_pending(&offer.party.nonce));
    store.consume_offer(&offer.party.nonce).unwrap();
    assert!(!store.offer_is_pending(&offer.party.nonce));

    // Countersigning refuses a partial that names some other device.
    let (b, c) = (person(10, 2), person(10, 3));
    let partial = offer.accept(&b.root, &b.device, NOW).unwrap();
    assert_eq!(
        partial.countersign(&c.root, &c.device).unwrap_err(),
        StandingError::UnknownOffer
    );
}

// ------------------------------------------------------------- standing ----

#[test]
fn no_evidence_is_never_full() {
    let policy = BetaStandingPolicy::beta();
    let (_d, store) = store();
    let stranger = person(11, 1).did();
    // Missing directory, no seeds, no vouches.
    let book = store.book(&policy, NOW).unwrap();
    assert_eq!(book.standing_of(&stranger), Standing::Unvouched);
    assert_eq!(book.report_of(&stranger).basis, Basis::NoEvidence);

    // Plenty of vouches but no seeds: nobody is promoted.
    let ids: Vec<Did> = (0..8).map(|n| person(11, n + 10).did()).collect();
    let mut verdicts = Vec::new();
    for i in 0..ids.len() {
        for j in 1..4 {
            verdicts.push(verdict(&ids[i], &ids[(i + j) % ids.len()], NOW - DAY));
        }
    }
    let book = compute_book(&verdicts, &[], &policy, NOW);
    for id in &ids {
        assert_eq!(book.standing_of(id), Standing::Unvouched);
    }
}

fn dids(tag: u8, count: u8) -> Vec<Did> {
    (0..count).map(|n| person(tag, n).did()).collect()
}

/// `members` each vouch for the next `reach` members around a ring.
fn ring(members: &[Did], reach: usize, at: u64) -> Vec<VouchVerdict> {
    let mut out = Vec::new();
    for i in 0..members.len() {
        for j in 1..=reach {
            out.push(verdict(&members[i], &members[(i + j) % members.len()], at));
        }
    }
    out
}

#[test]
fn seed_anchored_newcomers_with_enough_vouches_reach_full_and_fewer_do_not() {
    let policy = BetaStandingPolicy::beta();
    let mut ids = dids(12, 12);
    let seeds: Vec<Did> = ids[..3].to_vec();
    let honest: Vec<Did> = ids.drain(..9).collect();
    let (one, two, three) = (ids[0].clone(), ids[1].clone(), ids[2].clone());

    let mut verdicts = ring(&honest, 4, NOW - DAY);
    verdicts.push(verdict(&one, &honest[3], NOW - DAY));
    for h in [&honest[3], &honest[4]] {
        verdicts.push(verdict(&two, h, NOW - DAY));
    }
    for h in [&honest[3], &honest[4], &honest[5]] {
        verdicts.push(verdict(&three, h, NOW - DAY));
    }
    let book = compute_book(&verdicts, &seeds, &policy, NOW);
    for s in &seeds {
        assert_eq!(book.report_of(s).basis, Basis::Anchor);
        assert_eq!(book.standing_of(s), Standing::Full);
    }
    println!(
        "one={:?} two={:?} three={:?}",
        book.report_of(&one),
        book.report_of(&two),
        book.report_of(&three)
    );
    assert_ne!(
        book.standing_of(&one),
        Standing::Full,
        "one vouch is not Full"
    );
    assert_ne!(
        book.standing_of(&two),
        Standing::Full,
        "two vouches are not Full"
    );
    assert_eq!(book.standing_of(&three), Standing::Full);
    // The floor is the policy's, not an accident of the numbers.
    assert_eq!(book.report_of(&three).vouchers, 3);
}

#[test]
fn a_vouch_ring_with_one_or_two_links_into_the_trusted_region_never_reaches_full() {
    let policy = BetaStandingPolicy::beta();
    let honest_all = dids(13, 12);
    let seeds: Vec<Did> = honest_all[..3].to_vec();
    let sybils: Vec<Did> = (0..10).map(|n| person(14, n).did()).collect();

    for attack_edges in [0usize, 1, 2] {
        // The sybils vouch for each other as densely as they like.
        let mut verdicts = ring(&honest_all, 4, NOW - DAY);
        for i in 0..sybils.len() {
            for j in (i + 1)..sybils.len() {
                verdicts.push(verdict(&sybils[i], &sybils[j], NOW - DAY));
            }
        }
        for e in 0..attack_edges {
            verdicts.push(verdict(&honest_all[5 + e], &sybils[e], NOW - DAY));
        }
        let book = compute_book(&verdicts, &seeds, &policy, NOW);
        let full = sybils
            .iter()
            .filter(|s| book.standing_of(s) == Standing::Full)
            .count();
        println!(
            "attack_edges={attack_edges}: {full} of {} sybils Full",
            sybils.len()
        );
        assert_eq!(full, 0, "{attack_edges} attack edges lifted a ring to Full");
    }
}

#[test]
fn colluding_trusted_roots_can_lift_a_cluster_and_that_is_a_documented_limit() {
    // Three trusted roots that each vouch for one fake identity buy it Full
    // standing: the graph signal alone cannot tell a bought vouch from a real
    // one. This test records the limit honestly (docs/INVARIANTS.md hard
    // limitation; mini-uniqueness adversarial_sim). If it ever starts failing,
    // the model changed: update the documentation, do not delete the test.
    let policy = BetaStandingPolicy::beta();
    let honest = dids(15, 12);
    let seeds: Vec<Did> = honest[..3].to_vec();
    let fake = person(16, 0).did();
    let mut verdicts = ring(&honest, 4, NOW - DAY);
    for colluder in &honest[3..6] {
        verdicts.push(verdict(colluder, &fake, NOW - DAY));
    }
    let book = compute_book(&verdicts, &seeds, &policy, NOW);
    assert_eq!(book.standing_of(&fake), Standing::Full);
}

#[test]
fn evidence_decays_and_votes_are_judged_as_of_their_close() {
    let policy = BetaStandingPolicy::beta();
    let mut ids = dids(17, 12);
    let seeds: Vec<Did> = ids[..3].to_vec();
    let honest: Vec<Did> = ids.drain(..9).collect();
    let newcomer = ids[0].clone();
    let mut verdicts = ring(&honest, 4, NOW - DAY);
    for h in [&honest[3], &honest[4], &honest[5]] {
        verdicts.push(verdict(&newcomer, h, NOW - DAY));
    }
    assert_eq!(
        compute_book(&verdicts, &seeds, &policy, NOW).standing_of(&newcomer),
        Standing::Full
    );
    // Judged as of a close before the vouches existed: nothing counts.
    let before = compute_book(&verdicts, &seeds, &policy, NOW - 2 * DAY);
    assert_eq!(before.standing_of(&newcomer), Standing::Unvouched);
    assert_eq!(before.edges, 0);
    // Judged long after: the evidence has aged out entirely.
    let later = NOW + policy.personhood.zero_after_ms + DAY;
    let book = compute_book(&verdicts, &seeds, &policy, later);
    assert_eq!(book.standing_of(&newcomer), Standing::Unvouched);
}

#[test]
fn real_signed_vouches_feed_the_same_function_through_the_store() {
    // Four people, everyone vouches for everyone (six real vouches): with one
    // seed this is a degenerate tiny network. The point is the plumbing and the
    // conservative floor, not a rich graph: the store must hand the function
    // exactly what it verified.
    let people: Vec<Person> = (0..4).map(|n| person(18, n)).collect();
    let (_d, store) = store();
    for i in 0..4 {
        for j in (i + 1)..4 {
            store
                .import_vouch(&vouch(&people[i], &people[j], NOW - DAY).encode(), NOW)
                .unwrap();
        }
    }
    let policy = BetaStandingPolicy::beta();
    let none = store.book(&policy, NOW).unwrap();
    assert_eq!(none.edges, 6);
    assert_eq!(none.anchors, 0);
    for p in &people {
        assert_ne!(
            none.standing_of(&p.did()),
            Standing::Full,
            "no seeds, no Full"
        );
    }
    store.seed_add(&people[0].did()).unwrap();
    let book = store.book(&policy, NOW).unwrap();
    assert_eq!(book.standing_of(&people[0].did()), Standing::Full);
    assert_eq!(book.report_of(&people[0].did()).basis, Basis::Anchor);
    for p in &people[1..] {
        assert_ne!(book.report_of(&p.did()).basis, Basis::NoEvidence);
    }
}

#[test]
fn the_policy_digest_names_every_parameter() {
    let a = BetaStandingPolicy::beta();
    let mut b = a.clone();
    b.min_degree += 1;
    assert_ne!(a.digest(), b.digest());
    let mut c = a.clone();
    c.reference_percentile -= 1;
    assert_ne!(a.digest(), c.digest());
    assert_eq!(a.digest(), BetaStandingPolicy::beta().digest());
}

// ------------------------------------------------- fail-closed withdrawals ----

#[test]
fn a_damaged_withdrawal_never_reinstates_a_vouch() {
    let (a, b) = (person(30, 1), person(30, 2));
    let (_d, store) = store();
    let bundle = vouch(&a, &b, NOW);
    let id = store.import_vouch(&bundle.encode(), NOW).unwrap().id;
    let rev = VouchRevocation::create(id, &b.device, NOW + 1);
    store.import_revocation(&rev.encode()).unwrap();
    let policy = BetaStandingPolicy::beta();
    assert_eq!(store.book(&policy, NOW + 2).unwrap().edges, 0);

    // Truncate the stored withdrawal: the vouch must stay excluded, even for a
    // timestamp that precedes the (now unreadable) withdrawal time.
    let path = store
        .dir()
        .join("revocations")
        .join(format!("{}.rev", id.to_hex()));
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded.unreadable, 1);
    assert!(loaded.vouches[0].withdrawal_damaged);
    assert_eq!(store.book(&policy, NOW + 2).unwrap().edges, 0);
    assert_eq!(store.book(&policy, NOW).unwrap().edges, 0);
}

#[test]
fn a_withdrawal_applies_only_from_its_own_timestamp() {
    let (a, b) = (person(31, 1), person(31, 2));
    let (_d, store) = store();
    let id = store
        .import_vouch(&vouch(&a, &b, NOW).encode(), NOW)
        .unwrap()
        .id;
    store
        .import_revocation(&VouchRevocation::create(id, &b.device, NOW + 10).encode())
        .unwrap();
    let policy = BetaStandingPolicy::beta();
    assert_eq!(
        store.book(&policy, NOW + 5).unwrap().edges,
        1,
        "a closed vote's standing is not rewritten by a later withdrawal"
    );
    assert_eq!(store.book(&policy, NOW + 10).unwrap().edges, 0);
    assert_eq!(store.book(&policy, NOW + 11).unwrap().edges, 0);
}

#[test]
fn abandoned_offers_expire_and_can_be_cancelled_so_the_store_never_stays_full() {
    let a = person(32, 1);
    let (_d, store) = store();
    for _ in 0..mini_standing::MAX_PENDING_OFFERS {
        let offer = VouchOffer::create(&a.root, &a.device).unwrap();
        store.record_offer(&offer, NOW).unwrap();
    }
    let extra = VouchOffer::create(&a.root, &a.device).unwrap();
    assert_eq!(
        store.record_offer(&extra, NOW + 1).unwrap_err(),
        StandingError::StoreFull
    );
    // After the TTL the abandoned ones are purged and a new offer is accepted.
    store
        .record_offer(&extra, NOW + mini_standing::OFFER_TTL_MS + 1)
        .unwrap();
    assert!(store.offer_is_pending(&extra.party.nonce));
    // Explicit cancel clears whatever is pending.
    assert_eq!(store.cancel_offers().unwrap(), 1);
    assert!(!store.offer_is_pending(&extra.party.nonce));
}
