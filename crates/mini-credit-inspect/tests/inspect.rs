//! The inspector against the golden vectors `mini-settlement` produced, run as
//! the real binary: stdin in, ONE line of JSON out.
use mini_credit_inspect::{error_code, explain_code};
use mini_crypto::SigningKey;
use mini_settlement::credit_delivery::CreditDeliveryError;
use mini_settlement::credit_permit::CreditSignatureError;
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn vector(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../mini-settlement/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(seed: u8) -> String {
    hex(&SigningKey::from_seed(&[seed; 32])
        .verifying_key()
        .to_bytes())
}

struct Run {
    status: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], stdin: &[u8]) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mininet-credit-inspect"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let bytes = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&bytes);
    });
    let out = child.wait_with_output().unwrap();
    let _ = writer.join();
    Run {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// Exactly one JSON line, a closed shape, and settlement can only be pending.
fn parsed(r: &Run) -> Value {
    assert_eq!(r.status, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.matches('\n').count(),
        1,
        "one line: {:?}",
        r.stdout
    );
    assert!(r.stdout.ends_with('\n'));
    let v: Value = serde_json::from_str(r.stdout.trim_end()).unwrap();
    assert_eq!(v["tool"], "mini-credit-inspect");
    assert_eq!(v["version"], 1);
    assert_eq!(v["settlement"]["established"], false);
    assert_eq!(v["settlement"]["state"], "pending");
    assert!(v["settlement"]["explain"]
        .as_str()
        .unwrap()
        .contains("consults no ledger"));
    // No value anywhere is a settlement verdict this tool cannot reach.
    fn walk(v: &Value) {
        match v {
            Value::String(s) => assert!(s != "final" && s != "conflicted", "{s}"),
            Value::Array(a) => a.iter().for_each(walk),
            Value::Object(o) => o.values().for_each(walk),
            _ => {}
        }
    }
    walk(&v);
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["delivery", "mode", "settlement", "tool", "version"]);
    v
}

fn borrower_args<'a>(borrower: &'a str, issuer: &'a str, network: &'a str) -> Vec<&'a str> {
    vec![
        "open-borrower",
        "--borrower-key",
        borrower,
        "--issuer-key",
        issuer,
        "--network-id",
        network,
        "--max-height-span",
        "10",
    ]
}

#[test]
fn structure_mode_describes_the_vectors_and_says_it_is_not_bound_to_you() {
    for (name, kind) in [
        ("credit_delivery_permit.bin", "permit"),
        ("credit_delivery_iou.bin", "iou"),
    ] {
        let v = parsed(&run(&["structure"], &vector(name)));
        let d = &v["delivery"];
        assert_eq!(v["mode"], "structure");
        assert_eq!(d["verdict"], "verified");
        assert_eq!(d["kind"], kind);
        assert_eq!(d["bound_to_recipient"], false);
        assert_eq!(d["signature_checked"], false);
        assert!(d["explain"]
            .as_str()
            .unwrap()
            .contains("does NOT show the object is addressed to you"));
        assert_eq!(d["digest"].as_str().unwrap().len(), 64);
        assert!(d["terms"]["not_after_ms"].is_string());
    }
    let iou = parsed(&run(&["structure"], &vector("credit_delivery_iou.bin")));
    assert_eq!(iou["delivery"]["terms"]["amount_micro"], "50");
    assert_eq!(iou["delivery"]["terms"]["sequence"], "0");
    let permit = parsed(&run(&["structure"], &vector("credit_delivery_permit.bin")));
    assert_eq!(permit["delivery"]["terms"]["limit_micro"], "100");
}

#[test]
fn a_permit_opens_for_its_borrower_and_for_nobody_else() {
    let (borrower, issuer, network) = (key(2), key(1), hex(&[3u8; 32]));
    let permit = vector("credit_delivery_permit.bin");
    let ok = parsed(&run(&borrower_args(&borrower, &issuer, &network), &permit));
    assert_eq!(ok["delivery"]["verdict"], "verified");
    assert_eq!(ok["delivery"]["code"], "ok");
    assert_eq!(ok["delivery"]["bound_to_recipient"], true);
    assert_eq!(ok["delivery"]["signature_checked"], true);
    assert_eq!(ok["delivery"]["terms"]["valid_through_height"], "20");
    // Each way to be wrong is its own stable code.
    for (args, code) in [
        (borrower_args(&key(9), &issuer, &network), "wrong_recipient"),
        (
            borrower_args(&borrower, &key(9), &network),
            "payload_bad_signature",
        ),
        (
            borrower_args(&borrower, &issuer, &hex(&[9u8; 32])),
            "payload_wrong_network",
        ),
    ] {
        let v = parsed(&run(&args, &permit));
        assert_eq!(v["delivery"]["verdict"], "refused", "{code}");
        assert_eq!(v["delivery"]["code"], code);
        assert!(
            v["delivery"]["terms"].is_null(),
            "no terms for a refused object"
        );
        assert!(!v["delivery"]["explain"].as_str().unwrap().is_empty());
    }
    // Expired: one millisecond past the deadline in the vector (4_000_000_000_000).
    let mut args = borrower_args(&borrower, &issuer, &network);
    args.extend(["--now-ms", "4000000000001"]);
    assert_eq!(parsed(&run(&args, &permit))["delivery"]["code"], "expired");
    let mut args = borrower_args(&borrower, &issuer, &network);
    args.extend(["--now-ms", "4000000000000"]);
    assert_eq!(
        parsed(&run(&args, &permit))["delivery"]["verdict"],
        "verified"
    );
    // An IOU is the wrong kind for a borrower.
    let v = parsed(&run(
        &borrower_args(&borrower, &issuer, &network),
        &vector("credit_delivery_iou.bin"),
    ));
    assert_eq!(v["delivery"]["code"], "wrong_kind_for_recipient");
}

#[test]
fn an_iou_opens_for_its_payee_against_the_permit_it_spends() {
    let (issuer, network) = (key(1), hex(&[3u8; 32]));
    let permit_env = hex(&vector("credit_delivery_permit.bin"));
    let payee = hex(&[6u8; 32]);
    let base = |payee: &str, issuer: &str, height: &str| {
        vec![
            "open-payee".to_string(),
            "--payee-commitment".into(),
            payee.to_string(),
            "--permit-envelope-hex".into(),
            permit_env.clone(),
            "--issuer-key".into(),
            issuer.to_string(),
            "--network-id".into(),
            network.clone(),
            "--max-height-span".into(),
            "10".into(),
            "--observed-height".into(),
            height.to_string(),
        ]
    };
    let call = |args: Vec<String>, stdin: &[u8]| {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        parsed(&run(&refs, stdin))
    };
    let iou = vector("credit_delivery_iou.bin");
    let ok = call(base(&payee, &issuer, "15"), &iou);
    assert_eq!(ok["delivery"]["verdict"], "verified");
    assert_eq!(ok["delivery"]["kind"], "iou");
    assert_eq!(ok["delivery"]["terms"]["amount_micro"], "50");
    assert_eq!(ok["delivery"]["signature_checked"], true);
    assert_eq!(
        call(base(&hex(&[7u8; 32]), &issuer, "15"), &iou)["delivery"]["code"],
        "wrong_recipient"
    );
    assert_eq!(
        call(base(&payee, &issuer, "99"), &iou)["delivery"]["code"],
        "payload_outside_window"
    );
    // The permit itself is checked first: the wrong issuer key refuses it.
    assert_eq!(
        call(base(&payee, &key(9), "15"), &iou)["delivery"]["code"],
        "permit_refused"
    );
    // A permit where an IOU is expected.
    assert_eq!(
        call(
            base(&payee, &issuer, "15"),
            &vector("credit_delivery_permit.bin")
        )["delivery"]["code"],
        "wrong_kind_for_recipient"
    );
}

#[test]
fn tampered_malformed_and_oversize_objects_are_refused() {
    let iou = vector("credit_delivery_iou.bin");
    // Tampered payload and tampered digest: both fail the digest check.
    for at in [100, iou.len() - 1] {
        let mut bad = iou.clone();
        bad[at] ^= 1;
        let v = parsed(&run(&["structure"], &bad));
        assert_eq!(v["delivery"]["verdict"], "refused", "byte {at}");
        assert_eq!(v["delivery"]["code"], "digest_mismatch", "byte {at}");
    }
    // A changed recipient binding in the header disagrees with the payload.
    let mut rebound = iou.clone();
    rebound[50] ^= 1;
    let v = parsed(&run(&["structure"], &rebound));
    assert_eq!(v["delivery"]["code"], "envelope_binding_mismatch");
    // Truncation at every length, trailing bytes, empty input, noise.
    for len in 0..iou.len() {
        let v = parsed(&run(&["structure"], &iou[..len]));
        assert_eq!(v["delivery"]["verdict"], "refused", "len {len}");
    }
    let mut extra = iou.clone();
    extra.push(0);
    assert_eq!(
        parsed(&run(&["structure"], &extra))["delivery"]["code"],
        "malformed"
    );
    assert_eq!(
        parsed(&run(&["structure"], &[7u8; 200]))["delivery"]["code"],
        "malformed"
    );
    // Exactly the stdin limit is inspected (and refused as malformed) ...
    let at_limit = vec![0u8; mini_credit_inspect::MAX_STDIN_BYTES];
    assert_eq!(
        parsed(&run(&["structure"], &at_limit))["delivery"]["code"],
        "malformed"
    );
    // ... one byte more is an I/O refusal: nonzero, nothing on stdout.
    let over = vec![0u8; mini_credit_inspect::MAX_STDIN_BYTES + 1];
    let r = run(&["structure"], &over);
    assert_eq!(r.status, 3);
    assert!(r.stdout.is_empty() && r.stderr.contains("larger than"));
}

#[test]
fn bad_usage_is_a_nonzero_exit_with_nothing_on_stdout() {
    let (borrower, issuer, network) = (key(2), key(1), hex(&[3u8; 32]));
    let good = borrower_args(&borrower, &issuer, &network);
    let mut cases: Vec<Vec<&str>> = vec![
        vec![],
        vec!["bogus"],
        vec!["structure", "--extra", "1"],
        vec!["structure", "--now-ms"],
        vec!["structure", "--now-ms", "-1"],
        vec!["structure", "--now-ms", "1", "--now-ms", "2"],
        vec!["open-borrower"],
        vec!["open-payee", "--payee-commitment", "zz"],
    ];
    let mut bad_hex = good.clone();
    bad_hex[2] = "nothex";
    cases.push(bad_hex);
    let mut short = good.clone();
    short[4] = "abcd";
    cases.push(short);
    let mut huge = good.clone();
    huge[8] = "99999999999999999999999999";
    cases.push(huge);
    let mut optionish = good.clone();
    optionish[2] = "--issuer-key";
    cases.push(optionish);
    for args in cases {
        let r = run(&args, b"");
        assert_eq!(r.status, 2, "{args:?}: {}", r.stderr);
        assert!(r.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn every_refusal_has_a_distinct_code_and_a_plain_explanation() {
    let delivery = [
        CreditDeliveryError::Malformed,
        CreditDeliveryError::UnsupportedVersion,
        CreditDeliveryError::PayloadTooLarge,
        CreditDeliveryError::DigestMismatch,
        CreditDeliveryError::PayloadMalformed,
        CreditDeliveryError::WrongKindForRecipient,
        CreditDeliveryError::EnvelopeBindingMismatch,
        CreditDeliveryError::WrongRecipient,
        CreditDeliveryError::Expired,
    ];
    let signature = [
        CreditSignatureError::UnsupportedSuite,
        CreditSignatureError::InvalidTerms,
        CreditSignatureError::WrongNetwork,
        CreditSignatureError::WrongBorrower,
        CreditSignatureError::WrongPermit,
        CreditSignatureError::BadSignature,
        CreditSignatureError::OutsideWindow,
        CreditSignatureError::AllowanceExhausted,
        CreditSignatureError::JournalFailure,
        CreditSignatureError::MalformedEncoding,
    ];
    let mut codes: Vec<&str> = delivery.iter().map(error_code).collect();
    codes.extend(
        signature
            .iter()
            .map(|e| error_code(&CreditDeliveryError::Payload(*e))),
    );
    let unique: std::collections::BTreeSet<&&str> = codes.iter().collect();
    assert_eq!(unique.len(), 19, "{codes:?}");
    for c in &codes {
        assert!(c.chars().all(|ch| ch.is_ascii_lowercase() || ch == '_'));
        assert!(explain_code(c).len() > 20, "{c} has no plain explanation");
    }
}

// ---- honesty: a claim is made only when its check passed --------------------------

/// No refusal may carry any positive binding, signature or terms claim.
fn assert_no_positive_claim(v: &Value, what: &str) {
    let d = &v["delivery"];
    assert_eq!(d["verdict"], "refused", "{what}");
    assert_eq!(
        d["bound_to_recipient"], false,
        "{what}: said it was addressed to you"
    );
    assert_ne!(d["binding"], "verified", "{what}");
    assert_eq!(d["signature_checked"], false, "{what}");
    assert_ne!(d["signature"], "verified", "{what}");
    assert!(d["terms"].is_null(), "{what}: terms of a refused object");
    assert_eq!(d["terms_status"], "none", "{what}");
    assert!(d["object_id"].is_null(), "{what}");
}

#[test]
fn no_refusal_claims_the_object_is_addressed_to_you_or_signed_or_shows_its_terms() {
    let (borrower, issuer, network) = (key(2), key(1), hex(&[3u8; 32]));
    let permit = vector("credit_delivery_permit.bin");
    // Each way a permit can be wrong for you.
    for (what, args, extra) in [
        (
            "different borrower key",
            borrower_args(&key(9), &issuer, &network),
            vec![],
        ),
        (
            "different issuer",
            borrower_args(&borrower, &key(9), &network),
            vec![],
        ),
        (
            "different network",
            borrower_args(&borrower, &issuer, &hex(&[9u8; 32])),
            vec![],
        ),
        (
            "expired",
            borrower_args(&borrower, &issuer, &network),
            vec!["--now-ms", "4000000000001"],
        ),
    ] {
        let mut args = args;
        args.extend(extra);
        let v = parsed(&run(&args, &permit));
        assert_no_positive_claim(&v, what);
    }
    // The refusals say which check refused, not that it passed.
    let wrong_borrower = parsed(&run(&borrower_args(&key(9), &issuer, &network), &permit));
    assert_eq!(wrong_borrower["delivery"]["binding"], "refused");
    let wrong_issuer = parsed(&run(&borrower_args(&borrower, &key(9), &network), &permit));
    assert_eq!(wrong_issuer["delivery"]["signature"], "refused");
    assert_eq!(wrong_issuer["delivery"]["binding"], "not_checked");
    // Wrong kinds and a wrong payee on an IOU.
    let iou = vector("credit_delivery_iou.bin");
    let permit_hex = hex(&permit);
    let payee_args = |payee: &str, issuer: &str, height: &str| -> Vec<String> {
        vec![
            "open-payee".into(),
            "--payee-commitment".into(),
            payee.into(),
            "--permit-envelope-hex".into(),
            permit_hex.clone(),
            "--issuer-key".into(),
            issuer.into(),
            "--network-id".into(),
            network.clone(),
            "--max-height-span".into(),
            "10".into(),
            "--observed-height".into(),
            height.into(),
        ]
    };
    let call = |a: Vec<String>, input: &[u8]| {
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        parsed(&run(&refs, input))
    };
    assert_no_positive_claim(
        &call(payee_args(&hex(&[7u8; 32]), &issuer, "15"), &iou),
        "wrong payee",
    );
    assert_no_positive_claim(
        &call(payee_args(&hex(&[6u8; 32]), &key(9), "15"), &iou),
        "permit refused",
    );
    assert_no_positive_claim(
        &call(payee_args(&hex(&[6u8; 32]), &issuer, "99"), &iou),
        "outside window",
    );
    assert_no_positive_claim(
        &call(payee_args(&hex(&[6u8; 32]), &issuer, "15"), &permit),
        "wrong kind",
    );
    // Malformed and tampered objects likewise.
    let mut tampered = iou.clone();
    tampered[100] ^= 1;
    assert_no_positive_claim(&parsed(&run(&["structure"], &tampered)), "tampered");
    assert_no_positive_claim(&parsed(&run(&["structure"], &[1, 2, 3])), "malformed");
    // A refused object does not even offer its kind or digest unless its digest held.
    let v = parsed(&run(&["structure"], &tampered));
    assert!(v["delivery"]["kind"].is_null() && v["delivery"]["digest"].is_null());

    // The verified cases still claim exactly what was checked.
    let ok = parsed(&run(&borrower_args(&borrower, &issuer, &network), &permit));
    let d = &ok["delivery"];
    assert_eq!(d["verdict"], "verified");
    assert_eq!(d["bound_to_recipient"], true);
    assert_eq!(d["binding"], "verified");
    assert_eq!(d["signature_checked"], true);
    assert_eq!(d["signature"], "verified");
    assert_eq!(d["terms_status"], "verified");
    assert_eq!(d["object_id"].as_str().unwrap().len(), 64);
    // Structure mode checked neither, and says its contents are unverified.
    let s = parsed(&run(&["structure"], &permit));
    let d = &s["delivery"];
    assert_eq!(d["verdict"], "verified");
    assert_eq!(d["bound_to_recipient"], false);
    assert_eq!(d["binding"], "not_checked");
    assert_eq!(d["signature"], "not_checked");
    assert_eq!(d["terms_status"], "unverified");
    assert!(d["object_id"].is_null());
}

// ---- every u64 is a decimal string ---------------------------------------------------

const MAX: &str = "18446744073709551615";
const BEYOND_F64: &str = "9007199254740993";

#[test]
fn u64_values_above_2_pow_53_are_exact_decimal_strings_in_every_mode() {
    // structure
    let permit = parsed(&run(
        &["structure"],
        &vector("credit_delivery_permit_max.bin"),
    ));
    let t = &permit["delivery"]["terms"];
    assert_eq!(t["limit_micro"], MAX);
    assert_eq!(t["not_after_ms"], MAX);
    assert_eq!(t["issued_height"], "10");
    let heights = parsed(&run(
        &["structure"],
        &vector("credit_delivery_permit_heights.bin"),
    ));
    let t = &heights["delivery"]["terms"];
    assert_eq!(t["limit_micro"], BEYOND_F64);
    assert_eq!(t["issued_height"], BEYOND_F64);
    assert_eq!(
        t["valid_through_height"],
        "9007199254740993"
            .parse::<u64>()
            .map(|n| (n + 10).to_string())
            .unwrap()
    );
    assert_eq!(t["not_after_ms"], BEYOND_F64);
    let iou = parsed(&run(&["structure"], &vector("credit_delivery_iou_max.bin")));
    let t = &iou["delivery"]["terms"];
    assert_eq!(t["amount_micro"], MAX);
    assert_eq!(t["sequence"], MAX);
    assert_eq!(t["not_after_ms"], MAX);
    // open modes (verified): same values, still strings
    let (borrower, issuer, network) = (key(2), key(1), hex(&[3u8; 32]));
    let opened = parsed(&run(
        &borrower_args(&borrower, &issuer, &network),
        &vector("credit_delivery_permit_max.bin"),
    ));
    assert_eq!(opened["delivery"]["verdict"], "verified");
    assert_eq!(opened["delivery"]["terms"]["limit_micro"], MAX);
    let permit_hex = hex(&vector("credit_delivery_permit_max.bin"));
    let args: Vec<String> = [
        "open-payee",
        "--payee-commitment",
        &hex(&[6u8; 32]),
        "--permit-envelope-hex",
        &permit_hex,
        "--issuer-key",
        &issuer,
        "--network-id",
        &network,
        "--max-height-span",
        "10",
        "--observed-height",
        "15",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let opened = parsed(&run(&refs, &vector("credit_delivery_iou_max.bin")));
    assert_eq!(opened["delivery"]["verdict"], "verified");
    assert_eq!(opened["delivery"]["terms"]["amount_micro"], MAX);
    assert_eq!(opened["delivery"]["terms"]["sequence"], MAX);
    // No number anywhere in `terms`: every value is a string.
    for v in [&permit, &heights, &iou, &opened] {
        for (k, val) in v["delivery"]["terms"].as_object().unwrap() {
            assert!(val.is_string(), "{k} must be a string, got {val}");
        }
    }
}
