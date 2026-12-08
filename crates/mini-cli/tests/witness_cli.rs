//! `mini witness ...` / `mini kel freshness` driven through the REAL compiled
//! `mini` binary, as separate OS processes over real loopback TCP (D-0680,
//! BETA_INTEGRATION_AUDIT backlog item 17). The witness is its own process
//! with its own home; the verifier is another. Fail-closed negatives use a
//! hostile in-test witness speaking the real wire protocol, so the CLI's
//! receipt checks (not the test) decide the outcome.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;

use did_mini::{
    sign_witness_receipt, Controller, Kel, SubmitEventForWitnessingRequest,
    SubmitEventForWitnessingResponse, WitnessReceipt, WitnessReceiptStatement,
    WitnessReceiptVersion,
};
use mini_bearer::{EncryptedLink, TcpBearer};
use mini_crypto::SigningKey;
use serde_json::Value;

fn tempdir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "mini-witness-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    p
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
    assert_eq!(
        json["ok"].as_bool().unwrap(),
        output.status.success(),
        "exit status must agree with the envelope: {text}"
    );
    Out {
        ok: output.status.success(),
        json,
    }
}

fn ok(home: &PathBuf, args: &[&str]) -> Value {
    let out = mini(home, args);
    assert!(out.ok, "{args:?} failed: {}", out.json);
    out.json
}

fn err_code(home: &PathBuf, args: &[&str]) -> (String, String) {
    let out = mini(home, args);
    assert!(!out.ok, "{args:?} unexpectedly succeeded: {}", out.json);
    (
        out.json["error_code"].as_str().unwrap().to_string(),
        out.json["message"].as_str().unwrap().to_string(),
    )
}

struct Witness {
    child: Child,
    addr: String,
}

impl Witness {
    fn spawn(home: &PathBuf, repeat: u32, epoch: u64) -> Witness {
        Witness::spawn_with(home, repeat, epoch, &[])
    }

    fn spawn_with(home: &PathBuf, repeat: u32, epoch: u64, extra: &[&str]) -> Witness {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mini"))
            .arg("--json")
            .arg("--home")
            .arg(home)
            .args([
                "witness",
                "serve",
                "--addr",
                "127.0.0.1:0",
                "--repeat",
                &repeat.to_string(),
                "--epoch",
                &epoch.to_string(),
            ])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn witness");
        let mut line = String::new();
        BufReader::new(child.stderr.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let addr = line
            .trim()
            .strip_prefix("witness listening on ")
            .unwrap_or_else(|| panic!("unexpected first stderr line: {line:?}"))
            .to_string();
        Witness { child, addr }
    }

    /// Wait for the process to exit after its bounded connections.
    fn finish(mut self) -> Value {
        let mut out = String::new();
        std::io::Read::read_to_string(&mut self.child.stdout.take().unwrap(), &mut out).unwrap();
        let status = self.child.wait().unwrap();
        assert!(status.success(), "witness process failed: {out}");
        serde_json::from_str(out.trim()).unwrap()
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// A fresh witness home: returns (home, witness id, public key hex).
fn witness_home(tag: &str) -> (PathBuf, String, String) {
    let home = tempdir(tag);
    let v = ok(&home, &["witness", "init"]);
    (
        home,
        v["witness_id"].as_str().unwrap().to_string(),
        v["public_key"].as_str().unwrap().to_string(),
    )
}

fn subject_home(tag: &str, witnesses: &[(&str, &str)], threshold: u32) -> PathBuf {
    let home = tempdir(tag);
    for (id, key) in witnesses {
        ok(&home, &["witness", "trust", "--witness", id, "--key", key]);
    }
    let threshold = threshold.to_string();
    let mut args = vec!["witness", "subject", "init", "--threshold", &threshold];
    for (id, _) in witnesses {
        args.push("--witness");
        args.push(id);
    }
    ok(&home, &args);
    home
}

fn verdict(home: &PathBuf, now: u64, max_age: u64) -> Value {
    ok(
        home,
        &[
            "kel",
            "freshness",
            "--now-epoch",
            &now.to_string(),
            "--max-age",
            &max_age.to_string(),
        ],
    )
}

fn submit(home: &PathBuf, addr: &str) -> Value {
    ok(home, &["witness", "submit", "--addr", addr])
}

#[test]
fn a_real_witness_process_receipts_the_head_and_freshness_follows_the_evidence() {
    let (whome, wid, wkey) = witness_home("happy-w");
    let shome = subject_home("happy-s", &[(&wid, &wkey)], 1);

    // Before any evidence: unknown, never fresh.
    let v = verdict(&shome, 1001, 5);
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["fresh"], false);
    assert_eq!(v["reason"], "no_receipts_for_head");

    let w = Witness::spawn(&whome, 1, 1000);
    let r = submit(&shome, &w.addr);
    assert_eq!(r["outcome"], "accepted");
    assert_eq!(r["receipt"]["observed_epoch"], 1000);
    let served = w.finish();
    assert_eq!(served["connections"][0]["outcome"], "accepted");

    let v = verdict(&shome, 1001, 5);
    assert_eq!(v["verdict"], "fresh");
    assert_eq!(v["fresh"], true);
    assert_eq!(v["valid_receipts_for_head"], 1);

    // Same receipt, much later: old evidence is stale, not fresh.
    let v = verdict(&shome, 5000, 5);
    assert_eq!(v["verdict"], "stale");
    assert_eq!(v["reason"], "receipts_too_old");

    // The witness's own status survived the process exit via its journal.
    let status = ok(&whome, &["witness", "status"]);
    assert_eq!(status["journal_available"], true);
    assert_eq!(
        status["journal_identities"][0]["accepted_sequence"],
        r["receipt"]["sequence"]
    );
}

#[test]
fn a_restarted_witness_replays_its_original_receipt_not_a_fresh_epoch() {
    let (whome, wid, wkey) = witness_home("restart-w");
    let shome = subject_home("restart-s", &[(&wid, &wkey)], 1);

    let w1 = Witness::spawn(&whome, 1, 1000);
    let first = submit(&shome, &w1.addr);
    w1.finish();

    // A different process, a later clock: the durable journal answers with
    // the receipt it already issued (original epoch), never a re-signed one.
    let w2 = Witness::spawn(&whome, 1, 9000);
    let again = submit(&shome, &w2.addr);
    w2.finish();
    assert_eq!(again["outcome"], "already_accepted");
    assert_eq!(
        again["receipt"]["receipt_hex"],
        first["receipt"]["receipt_hex"]
    );
    assert_eq!(again["receipt"]["observed_epoch"], 1000);
    assert_eq!(again["stored"], "already_held");

    // So resubmitting cannot launder an old observation into a fresh one.
    assert_eq!(verdict(&shome, 9001, 5)["verdict"], "stale");
}

#[test]
fn fetch_retrieves_an_issued_receipt_without_resubmitting_the_kel() {
    let (whome, wid, wkey) = witness_home("fetch-w");
    let shome = subject_home("fetch-s", &[(&wid, &wkey)], 1);
    let w = Witness::spawn(&whome, 1, 500);
    submit(&shome, &w.addr);
    w.finish();

    let subject = ok(&shome, &["witness", "subject", "show"]);
    let w = Witness::spawn(&whome, 1, 501);
    let fetched = ok(&shome, &["witness", "fetch", "--addr", &w.addr]);
    w.finish();
    assert_eq!(fetched["stored"], "already_held");
    assert_eq!(fetched["receipt"]["observed_epoch"], 500);
    assert_eq!(subject["head_sequence"], fetched["receipt"]["sequence"]);

    // Unknown sequence: the witness has nothing, the CLI fails closed.
    let w = Witness::spawn(&whome, 1, 502);
    let (code, _) = err_code(
        &shome,
        &["witness", "fetch", "--addr", &w.addr, "--sequence", "0"],
    );
    w.finish();
    assert_eq!(code, "receipt_not_found");
}

#[test]
fn an_advanced_head_is_stale_until_witnesses_receipt_the_new_head() {
    let (whome, wid, wkey) = witness_home("advance-w");
    let shome = subject_home("advance-s", &[(&wid, &wkey)], 1);
    let w = Witness::spawn(&whome, 2, 100);
    submit(&shome, &w.addr);
    assert_eq!(verdict(&shome, 101, 5)["verdict"], "fresh");

    ok(&shome, &["witness", "subject", "advance"]);
    let v = verdict(&shome, 101, 5);
    assert_eq!(v["verdict"], "stale");
    assert_eq!(v["reason"], "receipts_only_for_earlier_head");

    submit(&shome, &w.addr);
    w.finish();
    assert_eq!(verdict(&shome, 101, 5)["verdict"], "fresh");
}

#[test]
fn a_regressed_kel_is_stale_against_the_verifiers_pin() {
    let (_whome, wid, wkey) = witness_home("pin-w");
    let shome = subject_home("pin-s", &[(&wid, &wkey)], 1);
    let old_hex = ok(&shome, &["witness", "subject", "show"])["kel_hex"]
        .as_str()
        .unwrap()
        .to_string();
    ok(&shome, &["witness", "subject", "advance"]);
    // Evaluating the advanced KEL pins its sequence.
    assert_eq!(verdict(&shome, 1, 5)["verdict"], "unknown");
    // A replay of the older, validly signed KEL must not be accepted.
    let v = ok(&shome, &["kel", "freshness", "--kel-hex", &old_hex]);
    assert_eq!(v["verdict"], "stale");
    assert_eq!(v["reason"], "kel_behind_pin");
}

#[test]
fn below_threshold_stays_unknown_until_enough_distinct_witnesses_sign() {
    let (w1home, w1, k1) = witness_home("thr-w1");
    let (w2home, w2, k2) = witness_home("thr-w2");
    let shome = subject_home("thr-s", &[(&w1, &k1), (&w2, &k2)], 2);

    let a = Witness::spawn(&w1home, 2, 100);
    submit(&shome, &a.addr);
    // The same witness twice never counts twice.
    submit(&shome, &a.addr);
    a.finish();
    let v = verdict(&shome, 100, 5);
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["reason"], "below_threshold");
    assert_eq!(v["valid_receipts_for_head"], 1);
    assert!(!mini(&shome, &["kel", "freshness", "--require-fresh"]).ok);
    let (code, _) = err_code(&shome, &["kel", "freshness", "--require-fresh"]);
    assert_eq!(code, "freshness_not_established");

    let b = Witness::spawn(&w2home, 1, 101);
    submit(&shome, &b.addr);
    b.finish();
    let v = verdict(&shome, 102, 5);
    assert_eq!(v["verdict"], "fresh");
    assert_eq!(v["valid_receipts_for_head"], 2);
}

#[test]
fn a_witness_the_identity_never_appointed_refuses_and_nothing_is_stored() {
    let (_ahome, wid, wkey) = witness_home("wrong-a");
    let (outsider_home, oid, okey) = witness_home("wrong-o");
    let shome = subject_home("wrong-s", &[(&wid, &wkey)], 1);
    ok(
        &shome,
        &["witness", "trust", "--witness", &oid, "--key", &okey],
    );

    let w = Witness::spawn(&outsider_home, 1, 100);
    let (code, message) = err_code(&shome, &["witness", "submit", "--addr", &w.addr]);
    w.finish();
    assert_eq!(code, "witness_rejected");
    assert!(message.contains("witness_not_in_policy"), "{message}");
    assert_eq!(verdict(&shome, 100, 5)["valid_receipts_for_head"], 0);
}

#[test]
fn an_identity_with_no_appointed_witnesses_is_unknown_even_with_a_pinned_witness() {
    let (_whome, wid, wkey) = witness_home("nopol-w");
    let home = tempdir("nopol-s");
    ok(&home, &["identity", "init"]);
    ok(
        &home,
        &["witness", "trust", "--witness", &wid, "--key", &wkey],
    );
    let v = ok(&home, &["kel", "freshness"]);
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["reason"], "no_witness_policy");
    assert_eq!(v["source"], "home-identity");
}

// ---------------------------------------------------------------------
// Hostile witness: speaks the real protocol, lies in a chosen way.

#[derive(Clone, Copy)]
enum Lie {
    /// Signs a statement naming the pinned witness with someone else's key.
    ForgedSignature,
    /// Returns a genuinely signed receipt for an EARLIER event (replay).
    ReplayedOlderEvent,
    /// Returns a genuinely signed receipt for a different identity.
    OtherIdentity,
}

fn receipt_for(
    kel: &Kel,
    sequence: usize,
    witness: &did_mini::WitnessId,
    key: &SigningKey,
    epoch: u64,
) -> WitnessReceipt {
    let event = &kel.events()[sequence];
    sign_witness_receipt(
        WitnessReceiptStatement {
            version: WitnessReceiptVersion::V1,
            identity: kel.did(),
            sequence: event.sn,
            event_digest: event.digest(),
            prior_event_digest: if event.prior.is_empty() {
                None
            } else {
                Some(event.prior.clone())
            },
            event_kind: (&event.kind).into(),
            witness_policy_generation: kel.declared_witness_policy().unwrap().generation,
            witness_id: witness.clone(),
            observed_epoch: epoch,
        },
        key,
    )
}

fn hostile_witness(
    witness: did_mini::WitnessId,
    pinned_key: SigningKey,
    lie: Lie,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut link = EncryptedLink::accept(TcpBearer::from_stream(stream).unwrap()).unwrap();
        let message = link.recv().unwrap();
        let request = SubmitEventForWitnessingRequest::decode(&message[1..]).unwrap();
        let kel = request.kel;
        let head = kel.events().len() - 1;
        let receipt = match lie {
            Lie::ForgedSignature => {
                let imposter = SigningKey::generate().unwrap();
                receipt_for(&kel, head, &witness, &imposter, 100)
            }
            Lie::ReplayedOlderEvent => receipt_for(&kel, head - 1, &witness, &pinned_key, 100),
            Lie::OtherIdentity => {
                let mut other = Controller::incept_single().unwrap();
                other.appoint_witnesses(vec![witness.0.clone()], 1).unwrap();
                receipt_for(&other.kel(), 1, &witness, &pinned_key, 100)
            }
        };
        let _ = link.send(&SubmitEventForWitnessingResponse::Accepted(receipt).encode());
    });
    (addr, handle)
}

fn pinned_fake_witness() -> (did_mini::WitnessId, SigningKey, String, String) {
    let id = did_mini::WitnessId(Controller::incept_single().unwrap().did());
    let key = SigningKey::generate().unwrap();
    let vk = key.verifying_key();
    let mut bytes = vec![vk.suite().tag()];
    bytes.extend_from_slice(&vk.to_bytes());
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    (id.clone(), key, id.0.as_str().to_string(), hex)
}

fn lie_outcome(tag: &str, lie: Lie, pin: bool) -> (String, Value) {
    let (id, key, id_text, key_hex) = pinned_fake_witness();
    let home = tempdir(tag);
    if pin {
        ok(
            &home,
            &["witness", "trust", "--witness", &id_text, "--key", &key_hex],
        );
    }
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    // Give the subject a head beyond sequence 1 so an older event exists to replay.
    ok(&home, &["witness", "subject", "advance"]);
    let (addr, handle) = hostile_witness(id, key, lie);
    let (code, _) = err_code(&home, &["witness", "submit", "--addr", &addr]);
    handle.join().unwrap();
    let v = verdict(&home, 100, 50);
    (code, v)
}

#[test]
fn a_forged_receipt_is_refused_and_does_not_count() {
    let (code, v) = lie_outcome("forge", Lie::ForgedSignature, true);
    assert_eq!(code, "receipt_invalid");
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["valid_receipts_for_head"], 0);
}

#[test]
fn a_replayed_receipt_for_an_older_event_is_refused() {
    let (code, v) = lie_outcome("replay", Lie::ReplayedOlderEvent, true);
    assert_eq!(code, "receipt_mismatch");
    assert_eq!(v["verdict"], "unknown");
}

#[test]
fn a_receipt_for_another_identity_is_refused() {
    let (code, v) = lie_outcome("otherid", Lie::OtherIdentity, true);
    assert_eq!(code, "receipt_mismatch");
    assert_eq!(v["verdict"], "unknown");
}

#[test]
fn a_valid_head_receipt_from_an_unpinned_witness_is_untrusted() {
    let (id, key, id_text, _key_hex) = pinned_fake_witness();
    let home = tempdir("untrusted");
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let kel_hex = ok(&home, &["witness", "subject", "show"])["kel_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let kel = Kel::from_bytes(&decode_hex(&kel_hex)).unwrap();
    let head = kel.events().len() - 1;
    let receipt = receipt_for(&kel, head, &id, &key, 100);
    let (code, _) = err_code(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&receipt.encode()),
        ],
    );
    assert_eq!(code, "witness_untrusted");
    assert_eq!(verdict(&home, 100, 5)["verdict"], "unknown");
}

fn encode_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn witness_equivocation_is_detected_recorded_and_overrides_freshness() {
    let (id, key, id_text, key_hex) = pinned_fake_witness();
    let home = tempdir("equivocation");
    ok(
        &home,
        &["witness", "trust", "--witness", &id_text, "--key", &key_hex],
    );
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let kel_hex = ok(&home, &["witness", "subject", "show"])["kel_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let kel = Kel::from_bytes(&decode_hex(&kel_hex)).unwrap();
    let head = kel.events().len() - 1;

    let good = receipt_for(&kel, head, &id, &key, 100);
    let imported = ok(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&good.encode()),
        ],
    );
    assert_eq!(imported["outcome"], "stored");
    assert_eq!(verdict(&home, 100, 5)["verdict"], "fresh");

    // The same pinned witness also signed a DIFFERENT event at that sequence.
    let mut lie = good.statement.clone();
    lie.event_digest = vec![0x1e, 0x20, 9, 9, 9, 9];
    let conflicting = sign_witness_receipt(lie, &key);
    let imported = ok(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&conflicting.encode()),
        ],
    );
    assert_eq!(imported["outcome"], "witness_equivocation_detected");

    let v = verdict(&home, 100, 5);
    assert_eq!(v["verdict"], "duplicity_detected");
    assert_eq!(v["reason"], "witness_equivocation");
    assert_eq!(v["fresh"], false);
    assert_eq!(ok(&home, &["witness", "status"])["equivocation_proofs"], 1);
    let (code, _) = err_code(&home, &["kel", "freshness", "--require-fresh"]);
    assert_eq!(code, "freshness_not_established");
}

#[test]
fn a_receipt_for_a_different_identity_in_the_store_is_ignored() {
    let (id, key, id_text, key_hex) = pinned_fake_witness();
    let home = tempdir("ignored");
    ok(
        &home,
        &["witness", "trust", "--witness", &id_text, "--key", &key_hex],
    );
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let mut other = Controller::incept_single().unwrap();
    other.appoint_witnesses(vec![id.0.clone()], 1).unwrap();
    let r = receipt_for(&other.kel(), 1, &id, &key, 100);
    ok(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&r.encode()),
        ],
    );
    let v = verdict(&home, 100, 5);
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["ignored_receipts"], 1);
}

#[test]
fn a_pinned_key_cannot_be_silently_replaced() {
    let (_h, wid, wkey) = witness_home("pinreplace");
    let (_h2, _wid2, other_key) = witness_home("pinreplace2");
    let home = tempdir("pinreplace-v");
    ok(
        &home,
        &["witness", "trust", "--witness", &wid, "--key", &wkey],
    );
    assert_eq!(
        ok(
            &home,
            &["witness", "trust", "--witness", &wid, "--key", &wkey]
        )["action"],
        "already_pinned"
    );
    let (code, _) = err_code(
        &home,
        &["witness", "trust", "--witness", &wid, "--key", &other_key],
    );
    assert_eq!(code, "witness_key_conflict");
    assert_eq!(
        ok(
            &home,
            &[
                "witness",
                "trust",
                "--witness",
                &wid,
                "--key",
                &other_key,
                "--replace"
            ]
        )["action"],
        "replaced"
    );
}

#[test]
fn garbage_in_the_receipt_store_is_counted_and_never_counts_as_evidence() {
    let (whome, wid, wkey) = witness_home("garbage-w");
    let shome = subject_home("garbage-s", &[(&wid, &wkey)], 1);
    let w = Witness::spawn(&whome, 1, 100);
    submit(&shome, &w.addr);
    w.finish();
    let dir = shome.join("witness").join("receipts");
    for entry in std::fs::read_dir(&dir).unwrap() {
        // Truncate the only real receipt: it must stop counting.
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    }
    let v = verdict(&shome, 100, 5);
    assert_eq!(v["verdict"], "unknown");
    assert_eq!(v["unreadable_receipt_files"], 1);
}

#[test]
fn human_output_says_unknown_plainly_and_help_errors_are_usage_errors() {
    let home = tempdir("human");
    let out = Command::new(env!("CARGO_BIN_EXE_mini"))
        .arg("--home")
        .arg(&home)
        .args(["identity", "init"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = Command::new(env!("CARGO_BIN_EXE_mini"))
        .arg("--home")
        .arg(&home)
        .args(["kel", "freshness"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("KEL freshness: UNKNOWN"), "{text}");
    assert!(text.contains("unaudited"), "{text}");
    let (code, _) = err_code(&home, &["witness", "bogus"]);
    assert_eq!(code, "usage");
}

#[test]
fn a_truncated_equivocation_proof_fails_closed_instead_of_restoring_freshness() {
    let (id, key, id_text, key_hex) = pinned_fake_witness();
    let home = tempdir("badproof");
    ok(
        &home,
        &["witness", "trust", "--witness", &id_text, "--key", &key_hex],
    );
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let kel_hex = ok(&home, &["witness", "subject", "show"])["kel_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let kel = Kel::from_bytes(&decode_hex(&kel_hex)).unwrap();
    let head = kel.events().len() - 1;
    let good = receipt_for(&kel, head, &id, &key, 100);
    ok(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&good.encode()),
        ],
    );
    let mut lie = good.statement.clone();
    lie.event_digest = vec![0x1e, 0x20, 9, 9, 9, 9];
    let conflicting = sign_witness_receipt(lie, &key);
    ok(
        &home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&conflicting.encode()),
        ],
    );
    assert_eq!(verdict(&home, 100, 5)["verdict"], "duplicity_detected");
    for entry in std::fs::read_dir(home.join("witness").join("equivocation")).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    }
    let (code, _) = err_code(
        &home,
        &["kel", "freshness", "--now-epoch", "100", "--max-age", "5"],
    );
    assert_eq!(code, "witness_state_corrupt");
}

fn key_hex(key: &SigningKey) -> String {
    let vk = key.verifying_key();
    let mut bytes = vec![vk.suite().tag()];
    bytes.extend_from_slice(&vk.to_bytes());
    encode_hex(&bytes)
}

fn subject_kel(home: &PathBuf) -> Kel {
    let hex = ok(home, &["witness", "subject", "show"])["kel_hex"]
        .as_str()
        .unwrap()
        .to_string();
    Kel::from_bytes(&decode_hex(&hex)).unwrap()
}

fn conflicting(good: &WitnessReceipt, key: &SigningKey, tag: u8) -> WitnessReceipt {
    let mut st = good.statement.clone();
    st.event_digest = vec![0x1e, 0x20, tag, tag, tag];
    sign_witness_receipt(st, key)
}

fn import(home: &PathBuf, r: &WitnessReceipt) -> Value {
    ok(
        home,
        &[
            "witness",
            "import-receipt",
            "--receipt",
            &encode_hex(&r.encode()),
        ],
    )
}

#[test]
fn receipts_from_a_retired_pin_cannot_be_an_equivocation_partner() {
    let (id, old_key, id_text, old_hex) = pinned_fake_witness();
    let new_key = SigningKey::generate().unwrap();
    let home = tempdir("repin");
    ok(
        &home,
        &["witness", "trust", "--witness", &id_text, "--key", &old_hex],
    );
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let kel = subject_kel(&home);
    let head = kel.events().len() - 1;
    let head_receipt_new = receipt_for(&kel, head, &id, &new_key, 100);
    // A stale conflicting receipt signed by the OLD key, imported while pinned.
    let old_conflict = conflicting(&head_receipt_new, &old_key, 1);
    assert_eq!(import(&home, &old_conflict)["outcome"], "stored");
    ok(
        &home,
        &[
            "witness",
            "trust",
            "--witness",
            &id_text,
            "--key",
            &key_hex(&new_key),
            "--replace",
        ],
    );
    // Under the new pin, the old-key receipt must not pair with this one.
    assert_eq!(import(&home, &head_receipt_new)["outcome"], "stored");
    let c2 = conflicting(&head_receipt_new, &new_key, 2);
    assert_eq!(
        import(&home, &c2)["outcome"],
        "witness_equivocation_detected"
    );
    let v = verdict(&home, 100, 5);
    assert_eq!(v["verdict"], "duplicity_detected");
    assert_eq!(v["reason"], "witness_equivocation");
}

#[test]
fn equivocation_on_another_identity_disqualifies_the_witness_for_this_one() {
    let (id, key, id_text, key_hex) = pinned_fake_witness();
    let home = tempdir("crossid");
    ok(
        &home,
        &["witness", "trust", "--witness", &id_text, "--key", &key_hex],
    );
    ok(
        &home,
        &[
            "witness",
            "subject",
            "init",
            "--witness",
            &id_text,
            "--threshold",
            "1",
        ],
    );
    let kel = subject_kel(&home);
    let head = kel.events().len() - 1;
    let good = receipt_for(&kel, head, &id, &key, 100);
    assert_eq!(import(&home, &good)["outcome"], "stored");
    assert_eq!(verdict(&home, 100, 5)["verdict"], "fresh");

    let mut other = Controller::incept_single().unwrap();
    other.appoint_witnesses(vec![id.0.clone()], 1).unwrap();
    let r1 = receipt_for(&other.kel(), 1, &id, &key, 100);
    let r2 = conflicting(&r1, &key, 3);
    import(&home, &r1);
    assert_eq!(
        import(&home, &r2)["outcome"],
        "witness_equivocation_detected"
    );
    assert_eq!(verdict(&home, 100, 5)["verdict"], "duplicity_detected");
}

#[test]
fn a_peer_dripping_bytes_cannot_hold_the_witness_past_the_handshake_deadline() {
    use std::io::Write;
    let (whome, wid, wkey) = witness_home("drip-w");
    let shome = subject_home("drip-s", &[(&wid, &wkey)], 1);
    let w = Witness::spawn_with(
        &whome,
        2,
        100,
        &["--handshake-secs", "1", "--request-secs", "2"],
    );
    let addr = w.addr.clone();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let dripper = thread::spawn(move || {
        let mut s = std::net::TcpStream::connect(&addr).unwrap();
        // Never completes a frame; one byte every 200ms for up to 12 s.
        for _ in 0..60 {
            if flag.load(std::sync::atomic::Ordering::Relaxed) || s.write_all(&[0]).is_err() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(200));
        }
    });
    thread::sleep(std::time::Duration::from_millis(300));
    let started = std::time::Instant::now();
    let r = submit(&shome, &w.addr);
    let elapsed = started.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    dripper.join().unwrap();
    assert_eq!(r["outcome"], "accepted");
    assert!(
        elapsed < std::time::Duration::from_secs(6),
        "legitimate client starved for {elapsed:?}"
    );
    let served = w.finish();
    assert!(served["connections"][0]["outcome"]
        .as_str()
        .unwrap()
        .starts_with("error"));
}
