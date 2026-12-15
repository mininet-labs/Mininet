//! ML-KEM-768 known-answer test against NIST ACVP `ML-KEM-keyGen-FIPS203`
//! vectors (the first three ML-KEM-768 cases, as shipped in the `fips203`
//! crate's own test suite): deterministic key generation from (`d`, `z`) must
//! reproduce the published encapsulation key byte for byte. Encapsulation and
//! decapsulation are covered by round-trip, determinism and tamper tests; this
//! file does not claim independent KATs for them (the upstream crate carries
//! its own).

use mini_crypto::MlKem768DecapsKey;

const VECTORS: &str = include_str!("data/ml_kem_768_acvp_keygen.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn acvp_keygen_vectors_are_reproduced_exactly() {
    let mut cases = 0;
    for block in VECTORS.split("--\n") {
        let get = |name: &str| {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{name} = ")))
                .map(unhex)
        };
        let (Some(d), Some(z), Some(ek)) = (get("d"), get("z"), get("ek")) else {
            continue;
        };
        let (public, secret) = MlKem768DecapsKey::generate_from_seed_for_testing(
            d.try_into().unwrap(),
            z.try_into().unwrap(),
        );
        assert_eq!(public.as_bytes().as_slice(), ek.as_slice());
        // The same key pair agrees on a deterministic encapsulation.
        let (ct, ss) = public
            .encapsulate_from_seed_for_testing(&[7u8; 32])
            .unwrap();
        let (ct2, ss2) = public
            .encapsulate_from_seed_for_testing(&[7u8; 32])
            .unwrap();
        assert_eq!(ct.as_bytes(), ct2.as_bytes());
        assert_eq!(ss.as_bytes(), ss2.as_bytes());
        assert_eq!(secret.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());
        cases += 1;
    }
    assert_eq!(cases, 3);
}
