use mini_crypto::SigningKey;
use mini_settlement::credit_delivery::*;
use mini_settlement::credit_permit::*;

const NETWORK: [u8; 32] = [3; 32];
const NOT_AFTER: u64 = 4_000_000_000_000;
const SPAN: u64 = 10;

fn keys() -> (SigningKey, SigningKey) {
    (
        SigningKey::from_seed(&[1; 32]),
        SigningKey::from_seed(&[2; 32]),
    )
}

fn permit() -> (SignedCreditPermit, VerifiedCreditPermit) {
    let (issuer, borrower) = keys();
    let signed = sign_credit_permit(
        &issuer,
        CreditPermitTerms {
            network_id: NETWORK,
            policy_revision: [4; 32],
            serial: [5; 32],
            borrower_key: borrower.verifying_key().to_bytes().try_into().unwrap(),
            limit_micro: 100,
            issued_height: 10,
            valid_through_height: 20,
        },
        SPAN,
    )
    .unwrap();
    let verified = verify_credit_permit(&signed, &issuer.verifying_key(), &NETWORK, SPAN).unwrap();
    (signed, verified)
}

fn iou(verified: &VerifiedCreditPermit, sequence: u64, amount: u64, payee: u8) -> SignedCreditIou {
    let (_, borrower) = keys();
    sign_credit_iou(
        &borrower,
        verified,
        CreditIouTerms {
            permit_id: *verified.id(),
            sequence,
            payee_commitment: [payee; 32],
            amount_micro: amount,
        },
    )
    .unwrap()
}

fn borrower_key() -> [u8; 32] {
    keys().1.verifying_key().to_bytes().try_into().unwrap()
}

fn permit_envelope() -> Vec<u8> {
    let (signed, _) = permit();
    CreditDeliveryEnvelope::for_permit(&signed, NOT_AFTER)
        .unwrap()
        .encode()
        .unwrap()
}

fn iou_envelope() -> Vec<u8> {
    let (_, verified) = permit();
    CreditDeliveryEnvelope::for_iou(&iou(&verified, 0, 50, 6), NOT_AFTER)
        .unwrap()
        .encode()
        .unwrap()
}

fn as_borrower<'a>(
    issuer: &'a mini_crypto::VerifyingKey,
    network: &'a [u8; 32],
) -> ExpectedRecipient<'a> {
    ExpectedRecipient::Borrower {
        borrower_key: borrower_key(),
        issuer,
        network_id: network,
        max_height_span: SPAN,
    }
}

#[test]
fn a_permit_and_an_iou_open_for_their_recipients_and_are_idempotent() {
    let (_, verified) = permit();
    let issuer = keys().0.verifying_key();
    let got = open_delivery(&permit_envelope(), as_borrower(&issuer, &NETWORK), 1).unwrap();
    assert_eq!(got, VerifiedDelivery::Permit(verified.clone()));
    // The same envelope delivered twice is the same verified delivery.
    let again = open_delivery(&permit_envelope(), as_borrower(&issuer, &NETWORK), 2).unwrap();
    assert_eq!(got, again);

    let payee = ExpectedRecipient::Payee {
        payee_commitment: [6; 32],
        permit: &verified,
        observed_height: 15,
    };
    let first = open_delivery(&iou_envelope(), payee, 1).unwrap();
    let second = open_delivery(&iou_envelope(), payee, 99).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.key(), second.key());
}

#[test]
fn every_refusal_is_a_distinct_typed_error() {
    let (_, verified) = permit();
    let issuer = keys().0.verifying_key();
    let payee = |commitment: u8, height: u64| ExpectedRecipient::Payee {
        payee_commitment: [commitment; 32],
        permit: &verified,
        observed_height: height,
    };
    let env = iou_envelope();

    // Bounds: truncation, trailing bytes, domain, kind, version.
    for len in 0..env.len() {
        assert!(
            open_delivery(&env[..len], payee(6, 15), 1).is_err(),
            "{len}"
        );
    }
    let mut extra = env.clone();
    extra.push(0);
    assert_eq!(
        open_delivery(&extra, payee(6, 15), 1),
        Err(CreditDeliveryError::Malformed)
    );
    let domain = b"mini-settlement/credit-delivery/v1".len();
    let mut bad_kind = env.clone();
    bad_kind[domain + 1] = 9;
    assert_eq!(
        open_delivery(&bad_kind, payee(6, 15), 1),
        Err(CreditDeliveryError::Malformed)
    );
    let mut bad_version = env.clone();
    bad_version[domain] = 2;
    assert_eq!(
        open_delivery(&bad_version, payee(6, 15), 1),
        Err(CreditDeliveryError::UnsupportedVersion)
    );
    let oversize = CreditDeliveryEnvelope {
        version: 1,
        kind: CreditDeliveryKind::Iou,
        intended_payee: [6; 32],
        not_after_ms: NOT_AFTER,
        payload: vec![0; MAX_CREDIT_DELIVERY_PAYLOAD + 1],
        payload_digest: [0; 32],
    };
    assert_eq!(oversize.encode(), Err(CreditDeliveryError::PayloadTooLarge));

    // Digest: flip a payload byte.
    let mut flipped = env.clone();
    flipped[domain + 1 + 1 + 32 + 8 + 2 + 3] ^= 1;
    assert_eq!(
        open_delivery(&flipped, payee(6, 15), 1),
        Err(CreditDeliveryError::DigestMismatch)
    );

    // Payload that is not the declared kind (an IOU frame carrying a permit).
    let (signed, _) = permit();
    let permit_bytes = signed.encode().unwrap();
    let wrong_payload = CreditDeliveryEnvelope {
        version: 1,
        kind: CreditDeliveryKind::Iou,
        intended_payee: [6; 32],
        not_after_ms: NOT_AFTER,
        payload_digest: digest_of(CreditDeliveryKind::Iou, &permit_bytes),
        payload: permit_bytes,
    };
    assert_eq!(
        open_delivery(&wrong_payload.encode().unwrap(), payee(6, 15), 1),
        Err(CreditDeliveryError::PayloadMalformed)
    );

    // Envelope binding that disagrees with the payload.
    let mut mismatched = CreditDeliveryEnvelope::decode(&env).unwrap();
    mismatched.intended_payee = [7; 32];
    assert_eq!(
        open_delivery(&mismatched.encode().unwrap(), payee(6, 15), 1),
        Err(CreditDeliveryError::EnvelopeBindingMismatch)
    );

    // Wrong recipient, wrong kind for the recipient, expired.
    assert_eq!(
        open_delivery(&env, payee(7, 15), 1),
        Err(CreditDeliveryError::WrongRecipient)
    );
    assert_eq!(
        open_delivery(&env, as_borrower(&issuer, &NETWORK), 1),
        Err(CreditDeliveryError::WrongKindForRecipient)
    );
    assert_eq!(
        open_delivery(&env, payee(6, 15), NOT_AFTER + 1),
        Err(CreditDeliveryError::Expired)
    );
    assert!(open_delivery(&env, payee(6, 15), NOT_AFTER).is_ok());

    // The payload's own checks still run: outside the permit window, wrong
    // issuer, wrong network.
    assert_eq!(
        open_delivery(&env, payee(6, 99), 1),
        Err(CreditDeliveryError::Payload(
            CreditSignatureError::OutsideWindow
        ))
    );
    let other_issuer = SigningKey::from_seed(&[8; 32]).verifying_key();
    assert_eq!(
        open_delivery(&permit_envelope(), as_borrower(&other_issuer, &NETWORK), 1),
        Err(CreditDeliveryError::Payload(
            CreditSignatureError::BadSignature
        ))
    );
    assert_eq!(
        open_delivery(&permit_envelope(), as_borrower(&issuer, &[9; 32]), 1),
        Err(CreditDeliveryError::Payload(
            CreditSignatureError::WrongNetwork
        ))
    );
    let stranger = ExpectedRecipient::Borrower {
        borrower_key: [1; 32],
        issuer: &issuer,
        network_id: &NETWORK,
        max_height_span: SPAN,
    };
    assert_eq!(
        open_delivery(&permit_envelope(), stranger, 1),
        Err(CreditDeliveryError::WrongRecipient)
    );
}

/// The documented digest construction, to frame a deliberately inconsistent
/// (kind, payload) pair.
fn digest_of(kind: CreditDeliveryKind, payload: &[u8]) -> [u8; 32] {
    let mut m = b"mini-settlement/credit-delivery-payload/v1".to_vec();
    m.push(match kind {
        CreditDeliveryKind::Permit => 1,
        CreditDeliveryKind::Iou => 2,
    });
    m.extend_from_slice(payload);
    mini_crypto::HashAlgorithm::Blake3.digest(&m)
}

#[test]
fn the_same_iou_twice_is_one_digest_and_different_ious_for_one_slot_conflict() {
    let (_, verified) = permit();
    let a = iou(&verified, 0, 50, 6);
    let again = iou(&verified, 0, 50, 6);
    let other = iou(&verified, 0, 50, 7);
    let payee = |c: u8| ExpectedRecipient::Payee {
        payee_commitment: [c; 32],
        permit: &verified,
        observed_height: 15,
    };
    let open = |signed: &SignedCreditIou, c: u8| {
        let bytes = CreditDeliveryEnvelope::for_iou(signed, NOT_AFTER)
            .unwrap()
            .encode()
            .unwrap();
        match open_delivery(&bytes, payee(c), 1).unwrap() {
            VerifiedDelivery::Iou(i) => i,
            _ => unreachable!(),
        }
    };
    let (da, dagain, dother) = (open(&a, 6), open(&again, 6), open(&other, 7));
    // Same slot, same bytes: the canonical digest is equal (idempotent).
    assert_eq!(da.digest(), dagain.digest());
    // Same (permit, sequence), different signed contents: the digests differ,
    // which is exactly what the accounting engine's comparison turns into a
    // conflict, however the two envelopes arrived.
    assert_eq!(
        (da.terms().permit_id, da.terms().sequence),
        (dother.terms().permit_id, dother.terms().sequence)
    );
    assert_ne!(da.digest(), dother.digest());
}

// ---- golden vectors -------------------------------------------------------------

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors");

#[test]
fn golden_vectors_decode_verify_and_are_byte_stable() {
    let (_, verified) = permit();
    let issuer = keys().0.verifying_key();
    let permit_golden = std::fs::read(format!("{VECTORS}/credit_delivery_permit.bin")).unwrap();
    let iou_golden = std::fs::read(format!("{VECTORS}/credit_delivery_iou.bin")).unwrap();
    assert_eq!(permit_golden, permit_envelope(), "permit vector is stable");
    assert_eq!(iou_golden, iou_envelope(), "iou vector is stable");
    assert!(matches!(
        open_delivery(&permit_golden, as_borrower(&issuer, &NETWORK), 1),
        Ok(VerifiedDelivery::Permit(_))
    ));
    let payee = ExpectedRecipient::Payee {
        payee_commitment: [6; 32],
        permit: &verified,
        observed_height: 15,
    };
    assert!(matches!(
        open_delivery(&iou_golden, payee, 1),
        Ok(VerifiedDelivery::Iou(_))
    ));
}

/// `MINI_REGEN_VECTORS=1 cargo test -p mini-settlement --test credit_delivery
/// regenerate` rewrites the vectors; it does nothing by default.
#[test]
fn regenerate_golden_vectors_only_when_asked() {
    if std::env::var("MINI_REGEN_VECTORS").ok().as_deref() != Some("1") {
        return;
    }
    std::fs::create_dir_all(VECTORS).unwrap();
    std::fs::write(
        format!("{VECTORS}/credit_delivery_permit.bin"),
        permit_envelope(),
    )
    .unwrap();
    std::fs::write(format!("{VECTORS}/credit_delivery_iou.bin"), iou_envelope()).unwrap();
}

#[test]
fn digest_matches_is_the_check_open_delivery_makes_first() {
    let env = CreditDeliveryEnvelope::decode(&iou_envelope()).unwrap();
    assert!(env.digest_matches());
    let mut tampered = env.clone();
    tampered.payload[3] ^= 1;
    assert!(!tampered.digest_matches());
    let mut redigested = env;
    redigested.payload_digest[0] ^= 1;
    assert!(!redigested.digest_matches());
}

// ---- large-value vectors: u64 values above 2^53 must survive display -------------

const BEYOND_F64: u64 = 9_007_199_254_740_993; // 2^53 + 1

fn permit_with(limit: u64, issued: u64) -> (SignedCreditPermit, VerifiedCreditPermit) {
    let (issuer, borrower) = keys();
    let signed = sign_credit_permit(
        &issuer,
        CreditPermitTerms {
            network_id: NETWORK,
            policy_revision: [4; 32],
            serial: [5; 32],
            borrower_key: borrower.verifying_key().to_bytes().try_into().unwrap(),
            limit_micro: limit,
            issued_height: issued,
            valid_through_height: issued + 10,
        },
        SPAN,
    )
    .unwrap();
    let verified = verify_credit_permit(&signed, &issuer.verifying_key(), &NETWORK, SPAN).unwrap();
    (signed, verified)
}

/// limit u64::MAX, heights 10..20, deadline u64::MAX.
fn permit_max_envelope() -> Vec<u8> {
    let (signed, _) = permit_with(u64::MAX, 10);
    CreditDeliveryEnvelope::for_permit(&signed, u64::MAX)
        .unwrap()
        .encode()
        .unwrap()
}

/// An IOU for u64::MAX against that permit, deadline u64::MAX.
fn iou_max_envelope() -> Vec<u8> {
    let (_, verified) = permit_with(u64::MAX, 10);
    CreditDeliveryEnvelope::for_iou(&iou(&verified, u64::MAX, u64::MAX, 6), u64::MAX)
        .unwrap()
        .encode()
        .unwrap()
}

/// limit 2^53+1 and heights 2^53+1 .. 2^53+11 (display-only values).
fn permit_heights_envelope() -> Vec<u8> {
    let (signed, _) = permit_with(BEYOND_F64, BEYOND_F64);
    CreditDeliveryEnvelope::for_permit(&signed, BEYOND_F64)
        .unwrap()
        .encode()
        .unwrap()
}

#[test]
fn the_large_value_vectors_are_stable_and_open() {
    for (name, bytes) in [
        ("credit_delivery_permit_max.bin", permit_max_envelope()),
        ("credit_delivery_iou_max.bin", iou_max_envelope()),
        (
            "credit_delivery_permit_heights.bin",
            permit_heights_envelope(),
        ),
    ] {
        if std::env::var("MINI_REGEN_VECTORS").ok().as_deref() == Some("1") {
            std::fs::create_dir_all(VECTORS).unwrap();
            std::fs::write(format!("{VECTORS}/{name}"), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(format!("{VECTORS}/{name}")).unwrap(),
            bytes,
            "{name}"
        );
    }
    let issuer = keys().0.verifying_key();
    let borrower = as_borrower(&issuer, &NETWORK);
    assert!(matches!(
        open_delivery(&permit_max_envelope(), borrower, 1),
        Ok(VerifiedDelivery::Permit(_))
    ));
    let (_, verified) = permit_with(u64::MAX, 10);
    let payee = ExpectedRecipient::Payee {
        payee_commitment: [6; 32],
        permit: &verified,
        observed_height: 15,
    };
    assert!(matches!(
        open_delivery(&iou_max_envelope(), payee, 1),
        Ok(VerifiedDelivery::Iou(_))
    ));
}
