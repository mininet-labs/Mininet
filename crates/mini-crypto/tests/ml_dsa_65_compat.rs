//! ML-DSA-65 compatibility across the `fips204` 0.4.6 -> 0.5.2 bump
//! (RUSTSEC-2026-0682 and RUSTSEC-2026-0707).
//!
//! The vectors in `data/ml_dsa_65_fips204_0_4_6.txt` were produced by `fips204`
//! 0.4.6, the version this tree used before the bump. They are not NIST ACVP
//! vectors and are not an independent audit of ML-DSA. What they establish is
//! narrower and is the thing a dependency bump can silently break: a public key
//! and a signature that an older build produced, and that may already be stored
//! in a signed object, still verify through `mini-crypto`'s public API, while a
//! tampered message, a tampered signature and the wrong key are still refused.

use mini_crypto::{Signature, SignatureSuite, VerifyingKey};

const VECTORS: &str = include_str!("data/ml_dsa_65_fips204_0_4_6.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    pk: Vec<u8>,
    sig: Vec<u8>,
    msg: Vec<u8>,
}

fn cases() -> Vec<Case> {
    VECTORS
        .split("--\n")
        .filter_map(|block| {
            let get = |name: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("{name} = ")))
                    .map(unhex)
            };
            Some(Case {
                pk: get("pk")?,
                sig: get("sig")?,
                msg: get("msg")?,
            })
        })
        .collect()
}

fn key(c: &Case) -> VerifyingKey {
    VerifyingKey::from_suite_bytes(SignatureSuite::MlDsa65, &c.pk).unwrap()
}

fn sig(c: &Case) -> Signature {
    Signature::from_suite_bytes(SignatureSuite::MlDsa65, &c.sig).unwrap()
}

#[test]
fn signatures_made_by_the_previous_fips204_still_verify() {
    let cases = cases();
    assert_eq!(cases.len(), 3, "the vector file must carry three cases");
    for c in &cases {
        key(c).verify(&c.msg, &sig(c)).unwrap();
    }
}

#[test]
fn a_tampered_message_is_still_refused() {
    for c in &cases() {
        let mut bad = c.msg.clone();
        bad[0] ^= 1;
        assert!(key(c).verify(&bad, &sig(c)).is_err());
    }
}

#[test]
fn a_tampered_signature_is_still_refused() {
    for c in &cases() {
        for position in [0, c.sig.len() / 2, c.sig.len() - 1] {
            let mut bad = c.sig.clone();
            bad[position] ^= 1;
            // A flipped bit may fail to parse or fail to verify; either way it
            // must never be accepted.
            let accepted = Signature::from_suite_bytes(SignatureSuite::MlDsa65, &bad)
                .ok()
                .map(|s| key(c).verify(&c.msg, &s).is_ok())
                .unwrap_or(false);
            assert!(!accepted, "a tampered signature was accepted");
        }
    }
}

#[test]
fn a_signature_does_not_verify_under_another_cases_key() {
    let cases = cases();
    for (i, c) in cases.iter().enumerate() {
        let other = &cases[(i + 1) % cases.len()];
        assert!(key(other).verify(&c.msg, &sig(c)).is_err());
    }
}
