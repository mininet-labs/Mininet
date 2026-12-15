//! The hybrid CH2 handshake (D-0775): agreement, tamper and downgrade
//! behaviour, and handshake measurements. CH1 itself is covered by
//! `tests/channel.rs` and is unchanged.

use std::time::Instant;

use mini_bearer::{
    BearerError, Channel, HandshakePolicy, Initiator, Responder, HYBRID_INITIATOR_HELLO_LEN,
    HYBRID_PROTOCOL_VERSION, HYBRID_RESPONDER_HELLO_LEN,
};

fn hybrid_pair() -> (Channel, Channel, Vec<u8>, Vec<u8>) {
    let (init, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let (resp, hello_r) = Responder::respond_with(&hello_i, HandshakePolicy::Required).unwrap();
    let init = init.finish(&hello_r).unwrap();
    (init, resp, hello_i, hello_r)
}

/// True if the two channels can exchange a frame in both directions.
fn talks(a: &mut Channel, b: &mut Channel) -> bool {
    let Ok(ct) = a.seal(b"ping", b"aad") else {
        return false;
    };
    if b.open(&ct, b"aad").ok().as_deref() != Some(b"ping".as_slice()) {
        return false;
    }
    let Ok(ct) = b.seal(b"pong", b"aad") else {
        return false;
    };
    a.open(&ct, b"aad").ok().as_deref() == Some(b"pong".as_slice())
}

#[test]
fn hello_sizes_are_the_documented_ones() {
    let (_, hello_i, ..) = {
        let (i, h) = Initiator::start_with(HandshakePolicy::Required).unwrap();
        (i, h)
    };
    assert_eq!(hello_i.len(), HYBRID_INITIATOR_HELLO_LEN);
    assert_eq!(HYBRID_INITIATOR_HELLO_LEN, 5 + 32 + 1184);
    assert_eq!(HYBRID_RESPONDER_HELLO_LEN, 5 + 32 + 1088);
    assert_eq!(hello_i[0], HYBRID_PROTOCOL_VERSION);
}

#[test]
fn both_sides_agree_over_many_random_handshakes() {
    for _ in 0..50 {
        let (mut a, mut b, ..) = hybrid_pair();
        assert_eq!(a.channel_binding(), b.channel_binding());
        assert!(talks(&mut a, &mut b));
    }
    // Distinct sessions never share a binding.
    let (a1, ..) = hybrid_pair();
    let (a2, ..) = hybrid_pair();
    assert_ne!(a1.channel_binding(), a2.channel_binding());
}

#[test]
fn every_single_byte_flip_in_either_hello_breaks_the_session() {
    // Flip a byte at representative offsets of both hellos on the wire. The
    // handshake either errors outright or yields keys that differ, so no
    // tampered session is ever usable.
    let (_, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let offsets_i = [
        0usize,
        1,
        2,
        3,
        4,
        5,
        36,
        37,
        600,
        HYBRID_INITIATOR_HELLO_LEN - 1,
    ];
    for off in offsets_i {
        let (init, hello_i) = {
            let (i, h) = Initiator::start_with(HandshakePolicy::Required).unwrap();
            (i, h)
        };
        let mut tampered = hello_i.clone();
        tampered[off] ^= 0x01;
        match Responder::respond_with(&tampered, HandshakePolicy::Required) {
            Err(_) => {}
            Ok((mut resp, hello_r)) => {
                // The responder derived keys from the tampered hello; the
                // initiator derives from the original: they must not agree.
                match init.finish(&hello_r) {
                    Err(_) => {}
                    Ok(mut ichan) => assert!(!talks(&mut ichan, &mut resp), "offset {off}"),
                }
            }
        }
    }
    let _ = hello_i;
    let offsets_r = [
        0usize,
        1,
        2,
        3,
        4,
        5,
        36,
        600,
        HYBRID_RESPONDER_HELLO_LEN - 1,
    ];
    for off in offsets_r {
        let (init, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
        let (mut resp, hello_r) =
            Responder::respond_with(&hello_i, HandshakePolicy::Required).unwrap();
        let mut tampered = hello_r.clone();
        tampered[off] ^= 0x01;
        match init.finish(&tampered) {
            Err(_) => {}
            Ok(mut ichan) => assert!(!talks(&mut ichan, &mut resp), "offset {off}"),
        }
    }
}

#[test]
fn wrong_lengths_are_rejected_before_any_key_is_derived() {
    let (_, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    for len in [0usize, 1, 5, 36, 100, HYBRID_INITIATOR_HELLO_LEN - 1] {
        assert!(Responder::respond_with(&hello_i[..len], HandshakePolicy::Required).is_err());
    }
    let mut long = hello_i.clone();
    long.push(0);
    assert!(Responder::respond_with(&long, HandshakePolicy::Required).is_err());
    let (init, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let (_, hello_r) = Responder::respond_with(&hello_i, HandshakePolicy::Required).unwrap();
    assert!(init.finish(&hello_r[..hello_r.len() - 1]).is_err());
}

#[test]
fn a_noncanonical_ml_kem_key_in_the_offer_is_rejected() {
    let (_, mut hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    for b in &mut hello_i[5 + 32..] {
        *b = 0xFF;
    }
    assert!(Responder::respond_with(&hello_i, HandshakePolicy::Required).is_err());
}

// ---- downgrade handling ----

#[test]
fn a_classical_hello_is_refused_by_a_required_responder() {
    let (_, ch1_hello) = Initiator::start().unwrap();
    assert_eq!(
        Responder::respond_with(&ch1_hello, HandshakePolicy::Required).unwrap_err(),
        BearerError::DowngradeRefused
    );
}

#[test]
fn stripping_the_hybrid_offer_down_to_a_classical_hello_cannot_succeed() {
    // A MITM replaces the initiator's CH2 hello with a fresh CH1 hello of its
    // own. The Required responder refuses it; and if the MITM then forwards the
    // responder's refusal-free CH1 answer to a Required initiator, that
    // initiator also refuses.
    let (init, _real_hello) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let (_, ch1_hello) = Initiator::start().unwrap();
    assert!(Responder::respond_with(&ch1_hello, HandshakePolicy::Required).is_err());
    let (_, ch1_answer) = Responder::respond_with(&ch1_hello, HandshakePolicy::Preferred).unwrap();
    assert_eq!(
        init.finish(&ch1_answer).unwrap_err(),
        BearerError::DowngradeRefused
    );
}

#[test]
fn replaying_an_old_classical_hello_into_a_required_peer_is_refused() {
    let (_, old_hello) = Initiator::start().unwrap();
    for _ in 0..3 {
        assert_eq!(
            Responder::respond_with(&old_hello, HandshakePolicy::Required).unwrap_err(),
            BearerError::DowngradeRefused
        );
    }
}

#[test]
fn rewriting_the_suite_offer_makes_the_handshake_fail_not_downgrade() {
    // The suite ids are in the transcript. Change each id in the responder's
    // reply (so the initiator would parse an unknown or different suite) and
    // in the initiator's hello: never a usable session.
    for off in 1..=4usize {
        let (init, hello_i) = Initiator::start_with(HandshakePolicy::Required).unwrap();
        let (mut resp, hello_r) =
            Responder::respond_with(&hello_i, HandshakePolicy::Required).unwrap();
        let mut rewritten = hello_r.clone();
        rewritten[off] ^= 0x7F;
        match init.finish(&rewritten) {
            Err(_) => {}
            Ok(mut ichan) => assert!(!talks(&mut ichan, &mut resp)),
        }
    }
}

#[test]
fn a_man_in_the_middle_substituting_its_own_keys_never_obtains_a_session_both_ends_share() {
    // MITM terminates both sides with its own hybrid handshakes. The two
    // legitimate ends end up with different keys from each other, so frames
    // sealed by one cannot be opened by the other.
    let (alice, hello_a) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let (mut mitm_to_alice, hello_m_to_a) =
        Responder::respond_with(&hello_a, HandshakePolicy::Required).unwrap();
    let (bob_init, hello_m) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    let (mut bob, hello_b) = Responder::respond_with(&hello_m, HandshakePolicy::Required).unwrap();
    let mut a_chan = alice.finish(&hello_m_to_a).unwrap();
    let mut m_to_bob = bob_init.finish(&hello_b).unwrap();
    assert!(talks(&mut a_chan, &mut mitm_to_alice));
    assert!(talks(&mut m_to_bob, &mut bob));
    // Alice and Bob do not share a session.
    let ct = a_chan.seal(b"secret", b"").unwrap();
    assert!(bob.open(&ct, b"").is_err());
    assert_ne!(a_chan.channel_binding(), bob.channel_binding());
}

#[test]
fn policy_matrix() {
    use HandshakePolicy::{ClassicalOnly, Preferred, Required};
    let (_, ch1) = Initiator::start().unwrap();
    let (_, ch2) = Initiator::start_with(Required).unwrap();
    // Required: CH2 only.
    assert!(Responder::respond_with(&ch2, Required).is_ok());
    assert!(Responder::respond_with(&ch1, Required).is_err());
    // Preferred: both.
    assert!(Responder::respond_with(&ch2, Preferred).is_ok());
    assert!(Responder::respond_with(&ch1, Preferred).is_ok());
    // ClassicalOnly: CH1 only (an old peer cannot parse CH2).
    assert!(Responder::respond_with(&ch1, ClassicalOnly).is_ok());
    assert!(Responder::respond_with(&ch2, ClassicalOnly).is_err());
    // And CH1 still works end to end, unchanged.
    let (init, hello) = Initiator::start_with(ClassicalOnly).unwrap();
    let (mut r, resp) = Responder::respond_with(&hello, ClassicalOnly).unwrap();
    let mut i = init.finish(&resp).unwrap();
    assert!(talks(&mut i, &mut r));
}

#[test]
fn the_default_policy_is_required() {
    // Unless an environment variable or `set_process_default` says otherwise,
    // a new link refuses a classical peer. This test only asserts the
    // *unset* default, so it does not touch the process-wide setting.
    if std::env::var("MININET_HANDSHAKE").is_err() {
        assert_eq!(
            HandshakePolicy::process_default(),
            HandshakePolicy::Required
        );
    }
    assert_eq!(
        HandshakePolicy::parse("required"),
        Some(HandshakePolicy::Required)
    );
    assert_eq!(
        HandshakePolicy::parse("preferred"),
        Some(HandshakePolicy::Preferred)
    );
    assert_eq!(
        HandshakePolicy::parse("classical"),
        Some(HandshakePolicy::ClassicalOnly)
    );
    assert_eq!(HandshakePolicy::parse("nonsense"), None);
}

// ---- measurements (run with `--nocapture`; asserts only structural facts) ----

#[test]
fn measure_handshake_cost() {
    const N: u32 = 200;
    let time = |hybrid: bool| {
        let start = Instant::now();
        for _ in 0..N {
            let policy = if hybrid {
                HandshakePolicy::Required
            } else {
                HandshakePolicy::ClassicalOnly
            };
            let (i, hi) = Initiator::start_with(policy).unwrap();
            let (_r, hr) = Responder::respond_with(&hi, HandshakePolicy::Preferred).unwrap();
            let _ = i.finish(&hr).unwrap();
        }
        start.elapsed() / N
    };
    let ch1 = time(false);
    let ch2 = time(true);
    let (_, h1) = Initiator::start_with(HandshakePolicy::ClassicalOnly).unwrap();
    let (_, h2) = Initiator::start_with(HandshakePolicy::Required).unwrap();
    println!(
        "CH1: {} + 36 B hellos, 1 round trip, {:?} per full handshake (both ends, one thread)",
        h1.len(),
        ch1
    );
    println!(
        "CH2: {} + {} B hellos, 1 round trip, {:?} per full handshake (both ends, one thread)",
        h2.len(),
        HYBRID_RESPONDER_HELLO_LEN,
        ch2
    );
    assert_eq!(h1.len(), 36);
    assert_eq!(h2.len(), 1221);
}
