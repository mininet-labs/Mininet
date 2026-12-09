//! `mini kel gate` and `mini witness false-attestation ...` (R9, D-0740)
//! through the REAL compiled `mini` binary, one OS process per command, so
//! verifier state (pins, pinned witness keys, recorded proofs) must survive
//! process boundaries to have any effect.

use std::path::PathBuf;
use std::process::Command;

use did_mini::{
    Controller, FalseAttestationProof, WitnessId, WitnessJournal, WitnessObservation,
    WitnessUnavailabilityAttestation,
};
use mini_crypto::SigningKey;
use serde_json::Value;

fn tempdir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "mini-gate-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Out {
    ok: bool,
    json: Value,
}

fn mini(home: &PathBuf, args: &[&str]) -> Out {
    let output = Command::new(env!("CARGO_BIN_EXE_mini"))
        .arg("--json")
        .arg("--home")
        .arg(home)
        .args(args)
        .output()
        .expect("spawn mini");
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let json: Value = serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("not one JSON envelope for {args:?}: {e}: {text:?}"));
    assert_eq!(json["ok"].as_bool().unwrap(), output.status.success());
    Out {
        ok: output.status.success(),
        json,
    }
}

fn ok(home: &PathBuf, args: &[&str]) -> Value {
    let o = mini(home, args);
    assert!(o.ok, "{args:?} failed: {}", o.json);
    o.json
}

fn err_code(home: &PathBuf, args: &[&str]) -> (String, String) {
    let o = mini(home, args);
    assert!(!o.ok, "{args:?} unexpectedly succeeded: {}", o.json);
    (
        o.json["error_code"].as_str().unwrap().to_string(),
        o.json["message"].as_str().unwrap().to_string(),
    )
}

struct Case {
    controller: Controller,
    witness: WitnessId,
    key_hex: String,
    proof_hex: String,
}

/// A controller that falsely (receipt epoch inside) or honestly (outside)
/// attested its single witness unreachable over [0, 200].
fn case(receipt_epoch: u64) -> Case {
    let witness = WitnessId(Controller::incept_single().unwrap().did());
    let key = SigningKey::generate().unwrap();
    let mut c = Controller::incept_single().unwrap();
    c.appoint_witnesses(vec![witness.0.clone()], 1).unwrap();
    let receipt = match WitnessJournal::new()
        .observe_declared(&c.kel(), witness.clone(), &key, receipt_epoch)
        .unwrap()
    {
        WitnessObservation::Accepted(r) => r,
        o => panic!("{o:?}"),
    };
    let kel = c.kel();
    let attesting_sn = kel.events().last().unwrap().sn;
    let att = WitnessUnavailabilityAttestation {
        identity: c.did(),
        witness_id: witness.clone(),
        witness_policy_generation: kel.declared_witness_policy().unwrap().generation,
        first_unreachable_epoch: 0,
        last_attempt_epoch: 200,
    };
    let sigs = att.sign(&c);
    c.retire_witnesses().unwrap();
    let proof = FalseAttestationProof {
        controller_kel: c.kel(),
        attesting_sn,
        attestation: att,
        attestation_signatures: sigs,
        receipt,
    };
    let mut kb = vec![key.verifying_key().suite().tag()];
    kb.extend_from_slice(&key.verifying_key().to_bytes());
    Case {
        controller: c,
        witness,
        key_hex: hex(&kb),
        proof_hex: hex(&proof.encode()),
    }
}

#[test]
fn gate_pins_persist_across_processes_and_refuse_with_typed_codes() {
    let home = tempdir("pins");
    let alice = Controller::incept_single().unwrap();
    let kel_hex = hex(&alice.kel().to_bytes());
    let g = |level: &str| {
        mini(
            &home,
            &["kel", "gate", "--require", level, "--kel-hex", &kel_hex],
        )
    };
    // Default (no gate flag anywhere) is unaffected: freshness still works.
    ok(&home, &["kel", "freshness", "--kel-hex", &kel_hex]);
    let first = g("pinned");
    // The freshness call above already pinned it in this home, so a fresh
    // home is needed to see first-sight behaviour.
    assert!(first.ok, "{}", first.json);
    let fresh = tempdir("pins-fresh");
    let first = mini(
        &fresh,
        &["kel", "gate", "--require", "pinned", "--kel-hex", &kel_hex],
    );
    assert!(!first.ok);
    assert_eq!(first.json["error_code"], "below_required_assurance");
    // The refused process still advanced the verifier's own pin: the next
    // process meets the requirement.
    let second = ok(
        &fresh,
        &["kel", "gate", "--require", "pinned", "--kel-hex", &kel_hex],
    );
    assert_eq!(second["decision"], "admit");
    assert_eq!(second["assurance"], "pinned");
    // A witnessed requirement is unmet by an identity with no witnesses.
    let (code, _) = err_code(
        &fresh,
        &[
            "kel",
            "gate",
            "--require",
            "witnessed",
            "--kel-hex",
            &kel_hex,
        ],
    );
    assert_eq!(code, "below_required_assurance");
    // Garbage level and mutually exclusive flags are usage errors.
    assert!(!mini(&fresh, &["kel", "gate", "--require", "strong"]).ok);
}

#[test]
fn a_stale_kel_is_refused_by_the_gate_in_a_later_process() {
    let home = tempdir("stale");
    let mut alice = Controller::incept_single().unwrap();
    let old = hex(&alice.kel().to_bytes());
    alice.rotate().unwrap();
    let new = hex(&alice.kel().to_bytes());
    ok(
        &home,
        &["kel", "gate", "--require", "direct", "--kel-hex", &new],
    );
    let (code, _) = err_code(
        &home,
        &["kel", "gate", "--require", "direct", "--kel-hex", &old],
    );
    assert_eq!(code, "stale_kel");
}

#[test]
fn a_genuine_false_attestation_is_verified_recorded_and_caps_the_gate() {
    let home = tempdir("false");
    let c = case(100);
    // Without the verifier pinning the witness key nothing verifies.
    let (code, _) = err_code(
        &home,
        &[
            "witness",
            "false-attestation",
            "verify",
            "--proof-hex",
            &c.proof_hex,
        ],
    );
    assert_eq!(code, "false_attestation_not_proven");
    ok(
        &home,
        &[
            "witness",
            "trust",
            "--witness",
            c.witness.0.as_str(),
            "--key",
            &c.key_hex,
        ],
    );
    let v = ok(
        &home,
        &[
            "witness",
            "false-attestation",
            "verify",
            "--proof-hex",
            &c.proof_hex,
        ],
    );
    assert_eq!(v["valid"], true);
    assert_eq!(
        ok(&home, &["witness", "false-attestation", "status"])["proofs"],
        0
    );
    let r = ok(
        &home,
        &[
            "witness",
            "false-attestation",
            "record",
            "--proof-hex",
            &c.proof_hex,
        ],
    );
    assert_eq!(r["outcome"], "recorded");
    let again = ok(
        &home,
        &[
            "witness",
            "false-attestation",
            "record",
            "--proof-hex",
            &c.proof_hex,
        ],
    );
    assert_eq!(again["outcome"], "already_known");
    assert_eq!(
        ok(&home, &["witness", "false-attestation", "status"])["proofs"],
        1
    );

    let kel_hex = hex(&c.controller.kel().to_bytes());
    // Pin it, then a pinned requirement is still refused: capped at direct.
    ok(
        &home,
        &["kel", "gate", "--require", "direct", "--kel-hex", &kel_hex],
    );
    let (code, message) = err_code(
        &home,
        &["kel", "gate", "--require", "pinned", "--kel-hex", &kel_hex],
    );
    assert_eq!(code, "below_required_assurance");
    assert!(
        message.contains("capped_by_false_attestation: true"),
        "{message}"
    );
    // Direct is still met by default; the opt-in stricter flag refuses.
    ok(
        &home,
        &["kel", "gate", "--require", "direct", "--kel-hex", &kel_hex],
    );
    let (code, _) = err_code(
        &home,
        &[
            "kel",
            "gate",
            "--require",
            "direct",
            "--kel-hex",
            &kel_hex,
            "--refuse-proven-false-attesters",
        ],
    );
    assert_eq!(code, "proven_false_attester");
}

#[test]
fn an_honest_attestation_forged_receipt_or_garbage_yields_no_proof() {
    let home = tempdir("honest");
    // Receipt outside the window: honest claim, no proof.
    let honest = case(300);
    ok(
        &home,
        &[
            "witness",
            "trust",
            "--witness",
            honest.witness.0.as_str(),
            "--key",
            &honest.key_hex,
        ],
    );
    let (code, message) = err_code(
        &home,
        &[
            "witness",
            "false-attestation",
            "record",
            "--proof-hex",
            &honest.proof_hex,
        ],
    );
    assert_eq!(code, "false_attestation_not_proven");
    assert!(message.contains("not inside"), "{message}");
    // Within the skew margin of the window edge: still no proof.
    let edge = case(200);
    ok(
        &home,
        &[
            "witness",
            "trust",
            "--witness",
            edge.witness.0.as_str(),
            "--key",
            &edge.key_hex,
        ],
    );
    assert!(
        !mini(
            &home,
            &[
                "witness",
                "false-attestation",
                "verify",
                "--proof-hex",
                &edge.proof_hex
            ]
        )
        .ok
    );
    // A wrong pinned key (forged receipt from the verifier's view).
    let genuine = case(100);
    let wrong = SigningKey::generate().unwrap().verifying_key();
    let mut kb = vec![wrong.suite().tag()];
    kb.extend_from_slice(&wrong.to_bytes());
    ok(
        &home,
        &[
            "witness",
            "trust",
            "--witness",
            genuine.witness.0.as_str(),
            "--key",
            &hex(&kb),
        ],
    );
    assert!(
        !mini(
            &home,
            &[
                "witness",
                "false-attestation",
                "verify",
                "--proof-hex",
                &genuine.proof_hex
            ]
        )
        .ok
    );
    // Garbage and truncated bytes.
    assert!(
        !mini(
            &home,
            &[
                "witness",
                "false-attestation",
                "verify",
                "--proof-hex",
                "00ff"
            ]
        )
        .ok
    );
    assert!(
        !mini(
            &home,
            &[
                "witness",
                "false-attestation",
                "verify",
                "--proof-hex",
                &genuine.proof_hex[..40]
            ]
        )
        .ok
    );
    assert_eq!(
        ok(&home, &["witness", "false-attestation", "status"])["proofs"],
        0
    );
}
