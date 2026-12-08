//! End-to-end tests that drive the real `mini-v3-wallet` binary as separate
//! processes across separate homes. BETA/testnet-style, simulated ledger.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mini_private_payment::{
    build_v3, quote_fee_micro, InMemoryOutputSet, PaymentPurpose, PaymentRequestV3, RecipientV3,
    SpendableOutputV3, RING_SIZE_V3,
};
use mini_value::{pedersen_commitment_v2, random_scalar_bytes, StealthKeypair};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_mini-v3-wallet");

struct Home(tempfile::TempDir);

impl Home {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
}

fn cmd(home: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.arg("--json").arg("--home").arg(home).args(args);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

fn parse(stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("not one JSON line: {e}: {text}"))
}

/// Run to completion; return (success, parsed JSON envelope).
fn run(home: &Path, args: &[&str]) -> (bool, Value) {
    let out = cmd(home, args).output().unwrap();
    (out.status.success(), parse(&out.stdout))
}

fn ok(home: &Path, args: &[&str]) -> Value {
    let (success, value) = run(home, args);
    assert!(success && value["ok"] == true, "{args:?} failed: {value}");
    value
}

fn fails(home: &Path, args: &[&str], code: &str) -> Value {
    let (success, value) = run(home, args);
    assert!(!success, "{args:?} unexpectedly succeeded: {value}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["error_code"], code, "{args:?}: {value}");
    value
}

fn s(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key} in {value}"))
        .to_string()
}

struct Party {
    home: Home,
    did: String,
    address: String,
}

fn party() -> Party {
    let home = Home::new();
    ok(home.path(), &["init"]);
    let id = ok(home.path(), &["identity", "show"]);
    let address = s(&ok(home.path(), &["address"]), "address");
    Party {
        did: s(&id, "root_did"),
        address,
        home,
    }
}

fn trust_each_other(a: &Party, b: &Party) {
    for (from, to) in [(a, b), (b, a)] {
        let bundle = s(&ok(from.home.path(), &["identity", "export-kel"]), "bundle");
        ok(to.home.path(), &["identity", "trust-kel", &bundle]);
    }
}

fn fee_1x1(p: &Party) -> u64 {
    ok(p.home.path(), &["fees"])["fee_micro"].as_u64().unwrap()
}

/// fund + create + approve + build + submit; returns (intent id, claim id).
fn pay(from: &Party, to: &Party, amount: u64, invoice: &str) -> (String, String) {
    let fee = fee_1x1(from);
    ok(
        from.home.path(),
        &["fund", "--amount", &(amount + fee).to_string()],
    );
    let intent = s(
        &ok(
            from.home.path(),
            &[
                "intent",
                "create",
                "--to",
                &to.address,
                "--amount",
                &amount.to_string(),
                "--invoice",
                invoice,
            ],
        ),
        "intent_id",
    );
    ok(
        from.home.path(),
        &["intent", "approve", "--intent", &intent],
    );
    let claim = s(
        &ok(from.home.path(), &["claim", "build", "--intent", &intent]),
        "claim_id",
    );
    ok(from.home.path(), &["submit", "--intent", &intent]);
    (intent, claim)
}

fn wait_for(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if !text.is_empty() {
                return text;
            }
        }
        assert!(Instant::now() < deadline, "serve never became ready");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Start `serve` in `server`, returning (child, address).
fn start_serve(server: &Party, peer: &Party, ready: &Path) -> (std::process::Child, String) {
    let child = cmd(
        server.home.path(),
        &[
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--peer",
            &peer.did,
            "--ready-file",
            ready.to_str().unwrap(),
            "--max-connections",
            "1",
            "--timeout-secs",
            "60",
        ],
    )
    .spawn()
    .unwrap();
    let address = wait_for(ready);
    (child, address)
}

fn finish(child: std::process::Child) -> Value {
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "serve failed");
    parse(&out.stdout)
}

#[test]
fn a_payment_travels_between_two_homes_and_only_the_recipient_reads_it() {
    let alice = party();
    let bob = party();
    trust_each_other(&alice, &bob);

    let fee = fee_1x1(&alice);
    assert_eq!(
        fee,
        800 + 150 + 75,
        "fee comes from the local registry table"
    );
    let (intent, claim) = pay(&alice, &bob, 5_000, "invoice-1");

    let shown = ok(alice.home.path(), &["intent", "show", "--intent", &intent]);
    assert_eq!(s(&shown, "stage"), "Submitted");
    assert_eq!(shown["fee_micro"], fee, "journaled fee is the registry fee");
    assert_eq!(s(&shown, "claim_id"), claim);

    let ready = alice.home.path().join("ready");
    let (child, address) = start_serve(&alice, &bob, &ready);
    let fetched = ok(
        bob.home.path(),
        &[
            "fetch", "--from", &address, "--peer", &alice.did, "--claim", &claim,
        ],
    );
    assert_eq!(fetched["stored"], serde_json::json!([claim]));
    let served = finish(child);
    assert_eq!(served["claims_sent"], 1);
    assert_eq!(served["failures"], serde_json::json!([]));

    // Bob recognises the payment by view key; Alice (the sender) does not.
    let scanned = ok(bob.home.path(), &["receive", "scan"]);
    assert_eq!(scanned["new"], 1);
    assert_eq!(scanned["total_micro"], 5_000);
    assert_eq!(
        ok(bob.home.path(), &["receive", "scan"])["new"],
        0,
        "idempotent"
    );
    let list = ok(bob.home.path(), &["receive", "list"]);
    assert_eq!(list["payments"][0]["amount_micro"], 5_000);
    assert_eq!(ok(alice.home.path(), &["receive", "scan"])["recognised"], 0);

    // The claim is independently verifiable by the recipient's wallet.
    let verified = ok(bob.home.path(), &["claim", "verify", "--claim-id", &claim]);
    assert_eq!(verified["chain_membership_checked"], false);

    // Status and history are honest: no finality, so the intent stays Submitted.
    let history = ok(alice.home.path(), &["history"]);
    assert_eq!(history["intents"][0]["stage"], "Submitted");
    let status = ok(alice.home.path(), &["status"]);
    assert_eq!(status["live_network"], false);
    assert_eq!(status["unresolved"], 1);
    assert_eq!(
        ok(alice.home.path(), &["balance"])["reserved_micro"],
        5_000 + fee
    );
}

#[test]
fn operation_ids_and_repeats_never_create_a_second_payment() {
    let alice = party();
    let bob = party();
    let fee = fee_1x1(&alice);
    ok(
        alice.home.path(),
        &[
            "fund",
            "--amount",
            &(1_000 + fee).to_string(),
            "--op-id",
            "f1",
        ],
    );
    let again = ok(
        alice.home.path(),
        &[
            "fund",
            "--amount",
            &(1_000 + fee).to_string(),
            "--op-id",
            "f1",
        ],
    );
    assert_eq!(again["replayed"], true, "same op id: no second note");
    assert_eq!(
        ok(alice.home.path(), &["balance"])["unreserved_micro"],
        1_000 + fee
    );
    fails(
        alice.home.path(),
        &["fund", "--amount", "7", "--op-id", "f1"],
        "op_id_reused",
    );

    let create = |op: &str| {
        ok(
            alice.home.path(),
            &[
                "intent",
                "create",
                "--to",
                &bob.address,
                "--amount",
                "1000",
                "--invoice",
                "inv",
                "--expiry-ms",
                "99999999999999",
                "--op-id",
                op,
            ],
        )
    };
    let first = create("c1");
    assert_eq!(create("c1")["replayed"], true);
    let other_op = create("c2");
    assert_eq!(other_op["intent_id"], first["intent_id"]);
    assert_eq!(other_op["already_existed"], true);

    // The same invoice with different terms is refused outright.
    fails(
        alice.home.path(),
        &[
            "intent",
            "create",
            "--to",
            &bob.address,
            "--amount",
            "2000",
            "--invoice",
            "inv",
            "--expiry-ms",
            "99999999999999",
        ],
        "invoice_conflict",
    );

    let id = s(&first, "intent_id");
    ok(alice.home.path(), &["intent", "approve", "--intent", &id]);
    let built = ok(alice.home.path(), &["claim", "build", "--intent", &id]);
    let rebuilt = ok(alice.home.path(), &["claim", "build", "--intent", &id]);
    assert_eq!(rebuilt["already_prepared"], true);
    assert_eq!(
        rebuilt["claim_id"], built["claim_id"],
        "the same claim, never a new one"
    );
    ok(alice.home.path(), &["submit", "--intent", &id]);
    let resubmit = ok(alice.home.path(), &["submit", "--intent", &id]);
    assert_eq!(resubmit["stage"], "Submitted");
    assert_eq!(
        ok(alice.home.path(), &["history"])["intents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn negative_paths_are_refused_with_stable_codes() {
    let alice = party();
    let bob = party();

    // Building before approval.
    let create = |a: &Party, extra: &[&str], invoice: &str| {
        let mut args = vec![
            "intent",
            "create",
            "--to",
            &bob.address,
            "--amount",
            "100",
            "--invoice",
            invoice,
            "--expiry-ms",
            "99999999999999",
        ];
        args.extend_from_slice(extra);
        s(&ok(a.home.path(), &args), "intent_id")
    };
    let draft = create(&alice, &[], "draft");
    fails(
        alice.home.path(),
        &["claim", "build", "--intent", &draft],
        "illegal_transition",
    );
    fails(
        alice.home.path(),
        &["submit", "--intent", &draft],
        "no_claim",
    );

    // Insufficient fee budget: the intent's cap is below the registry fee.
    let capped = create(&alice, &["--max-fee", "1"], "capped");
    ok(
        alice.home.path(),
        &["intent", "approve", "--intent", &capped],
    );
    let refused = fails(
        alice.home.path(),
        &["claim", "build", "--intent", &capped],
        "fee_above_cap",
    );
    assert!(s(&refused, "message").contains("insufficient fee"));

    // No exactly-fitting funding note.
    let unfunded = create(&alice, &[], "unfunded");
    ok(
        alice.home.path(),
        &["intent", "approve", "--intent", &unfunded],
    );
    fails(
        alice.home.path(),
        &["claim", "build", "--intent", &unfunded],
        "no_funding_note",
    );

    // Unknown intent.
    fails(
        alice.home.path(),
        &["intent", "show", "--intent", &"0".repeat(64)],
        "unknown_intent",
    );

    // Wrong network: a wallet on another network refuses this address, and
    // refuses to verify a claim built for this network.
    let other = Home::new();
    ok(other.path(), &["init", "--network", &"ab".repeat(32)]);
    fails(
        other.path(),
        &[
            "intent",
            "create",
            "--to",
            &bob.address,
            "--amount",
            "100",
            "--invoice",
            "x",
        ],
        "wrong_network",
    );
    pay(&alice, &bob, 300, "for-export");
    let intent = s(
        &ok(alice.home.path(), &["history"])["intents"][3],
        "intent_id",
    );
    let file = alice.home.path().join("claim.bin");
    ok(
        alice.home.path(),
        &[
            "claim",
            "export",
            "--intent",
            &intent,
            "--out",
            file.to_str().unwrap(),
        ],
    );
    ok(
        alice.home.path(),
        &["claim", "verify", "--file", file.to_str().unwrap()],
    );
    fails(
        other.path(),
        &["claim", "verify", "--file", file.to_str().unwrap()],
        "wrong_network",
    );

    // Tampered claim bytes never verify (and never silently pass).
    let mut bytes = std::fs::read(&file).unwrap();
    for position in [bytes.len() / 2, bytes.len() - 5, 200] {
        let original = bytes[position];
        bytes[position] ^= 0x40;
        let bad = alice.home.path().join("tampered.bin");
        std::fs::write(&bad, &bytes).unwrap();
        let (success, value) = run(
            alice.home.path(),
            &["claim", "verify", "--file", bad.to_str().unwrap()],
        );
        assert!(
            !success && value["ok"] == false,
            "tamper at {position} was accepted"
        );
        bytes[position] = original;
    }
}

#[test]
fn a_claim_priced_off_the_registry_is_refused_by_verification() {
    let alice = party();
    let policy = hex_to_32(&s(&ok(alice.home.path(), &["fees"]), "fee_policy_id"));
    let network = hex_to_32(&s(&ok(alice.home.path(), &["status"]), "network"));
    let build = |policy: [u8; 32]| -> PathBuf {
        let mut outputs = InMemoryOutputSet::new();
        let filler = |outputs: &mut InMemoryOutputSet, n: usize| {
            for _ in 0..n {
                let key = StealthKeypair::generate().unwrap();
                let blinding = random_scalar_bytes().unwrap();
                let c = pedersen_commitment_v2(1_000, &blinding).unwrap();
                outputs.push(key.spend_public_bytes().to_vec(), c.to_vec());
            }
        };
        filler(&mut outputs, RING_SIZE_V3 * 4);
        let key = StealthKeypair::generate().unwrap();
        let blinding = random_scalar_bytes().unwrap();
        let value = 2_000 + quote_fee_micro(&policy, 1, 1);
        outputs.push(
            key.spend_public_bytes().to_vec(),
            pedersen_commitment_v2(value, &blinding).unwrap().to_vec(),
        );
        let set_index = mini_private_payment::OutputSet::len(&outputs) - 1;
        filler(&mut outputs, 4);
        let to = StealthKeypair::generate().unwrap();
        // Priced by the legacy placeholder, as an old or hostile payer would.
        let (claim, _) = build_v3(
            &PaymentRequestV3 {
                network_id: network,
                fee_policy_id: policy,
                spends: vec![SpendableOutputV3 {
                    set_index,
                    one_time_secret: key.spend_secret_bytes(),
                    value_micro: value,
                    blinding,
                }],
                recipients: vec![RecipientV3 {
                    spend_public: to.spend_public_bytes().to_vec(),
                    view_public: to.view_public_bytes().to_vec(),
                    amount_micro: 2_000,
                    purpose: PaymentPurpose::new(b"x".to_vec()),
                }],
            },
            &outputs,
        )
        .unwrap();
        let path = alice.home.path().join(format!("claim-{}.bin", policy[0]));
        std::fs::write(&path, claim.encode()).unwrap();
        path
    };
    // Under the registry's own policy id but the placeholder (insufficient) fee.
    let underpaid = build(policy);
    fails(
        alice.home.path(),
        &["claim", "verify", "--file", underpaid.to_str().unwrap()],
        "claim_invalid",
    );
    // Under a policy id the registry has never heard of.
    let unknown = build([0x11; 32]);
    let refused = fails(
        alice.home.path(),
        &["claim", "verify", "--file", unknown.to_str().unwrap()],
        "fee_policy_rejected",
    );
    assert!(s(&refused, "message").contains("claim refused"));
}

fn hex_to_32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn an_untrusted_peer_cannot_fetch_and_nothing_is_sent() {
    let alice = party();
    let bob = party();
    let mallory = party();
    trust_each_other(&alice, &bob);
    // Mallory trusts Alice (so she can dial), but Alice only trusts Bob.
    let bundle = s(
        &ok(alice.home.path(), &["identity", "export-kel"]),
        "bundle",
    );
    ok(mallory.home.path(), &["identity", "trust-kel", &bundle]);
    let (_, claim) = pay(&alice, &bob, 700, "invoice-m");

    let ready = alice.home.path().join("ready");
    let (child, address) = start_serve(&alice, &bob, &ready);
    let (success, value) = run(
        mallory.home.path(),
        &[
            "fetch", "--from", &address, "--peer", &alice.did, "--claim", &claim,
        ],
    );
    assert!(!success && value["error_code"] == "transport", "{value}");
    let served = finish(child);
    assert_eq!(served["claims_sent"], 0);
    assert_eq!(served["failures"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok(mallory.home.path(), &["receive", "scan"])["recognised"],
        0
    );

    // A peer that was never imported cannot even be named.
    let stranger = party();
    fails(
        stranger.home.path(),
        &[
            "fetch",
            "--from",
            "127.0.0.1:9",
            "--peer",
            &alice.did,
            "--claim",
            &claim,
        ],
        "peer_not_trusted",
    );
}

#[test]
fn a_restored_or_altered_journal_is_refused_not_trusted() {
    let alice = party();
    let bob = party();
    let fee = fee_1x1(&alice);
    ok(
        alice.home.path(),
        &["fund", "--amount", &(100 + fee).to_string()],
    );
    let id = s(
        &ok(
            alice.home.path(),
            &[
                "intent",
                "create",
                "--to",
                &bob.address,
                "--amount",
                "100",
                "--invoice",
                "j",
                "--expiry-ms",
                "99999999999999",
            ],
        ),
        "intent_id",
    );
    let journal = alice.home.path().join("v3-wallet/journal/journal.mnpj");
    let old = std::fs::read(&journal).unwrap();
    ok(alice.home.path(), &["intent", "approve", "--intent", &id]);
    ok(alice.home.path(), &["claim", "build", "--intent", &id]);
    let current = std::fs::read(&journal).unwrap();

    // Restoring an older snapshot is detected by the rollback anchor.
    std::fs::write(&journal, &old).unwrap();
    fails(alice.home.path(), &["history"], "journal_rollback");

    // A flipped byte is detected by the AEAD seal.
    let mut altered = current.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    std::fs::write(&journal, &altered).unwrap();
    fails(alice.home.path(), &["history"], "journal_unsealable");

    // Putting the real journal back restores service, with the claim intact.
    std::fs::write(&journal, &current).unwrap();
    let shown = ok(alice.home.path(), &["intent", "show", "--intent", &id]);
    assert_eq!(s(&shown, "stage"), "Prepared");
}

#[test]
fn an_uninitialised_home_and_a_second_init_are_refused() {
    let home = Home::new();
    fails(home.path(), &["status"], "not_initialized");
    ok(home.path(), &["init"]);
    fails(home.path(), &["init"], "already_initialized");
    // Output stays labelled test value.
    assert!(s(&ok(home.path(), &["status"]), "label").contains("no real value"));
}
