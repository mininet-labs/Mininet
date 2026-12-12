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
        assert!(d["terms"]["not_after_ms"].is_number());
    }
    let iou = parsed(&run(&["structure"], &vector("credit_delivery_iou.bin")));
    assert_eq!(iou["delivery"]["terms"]["amount_micro"], 50);
    assert_eq!(iou["delivery"]["terms"]["sequence"], 0);
    let permit = parsed(&run(&["structure"], &vector("credit_delivery_permit.bin")));
    assert_eq!(permit["delivery"]["terms"]["limit_micro"], 100);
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
    assert_eq!(ok["delivery"]["terms"]["valid_through_height"], 20);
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
    assert_eq!(ok["delivery"]["terms"]["amount_micro"], 50);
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
