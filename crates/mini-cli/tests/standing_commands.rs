//! Drives `mini vouch ...` and `mini standing ...` through the real CLI entry
//! point across two separate homes, including the refusals: forged, self,
//! replayed and withdrawn vouches. Identity-root standing only; none of this is
//! verified personhood.

use std::path::{Path, PathBuf};

use serde_json::Value;

fn run(args: &[&str]) -> Result<String, mini_cli::CliError> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    mini_cli::run(&owned)
}

fn json(args: &[&str]) -> Value {
    let mut all = vec!["--json"];
    all.extend_from_slice(args);
    let text = run(&all).unwrap_or_else(|e| panic!("`{}` failed: {e}", args.join(" ")));
    let value: Value = serde_json::from_str(&text).expect("one JSON document");
    assert_eq!(value["ok"], true, "{text}");
    value
}

fn refused(args: &[&str]) -> String {
    match run(args) {
        Ok(out) => panic!("`{}` was accepted: {out}", args.join(" ")),
        Err(e) => e.error_code().to_string(),
    }
}

struct Home {
    path: PathBuf,
    did: String,
}

impl Home {
    fn new(dir: &Path, name: &str) -> Home {
        let path = dir.join(name);
        run(&["--home", path.to_str().unwrap(), "identity", "init"]).unwrap();
        let did = mini_cli::identity::load(&path)
            .unwrap()
            .human_did()
            .to_string();
        Home { path, did }
    }
    fn h(&self) -> &str {
        self.path.to_str().unwrap()
    }
}

fn file(dir: &Path, name: &str) -> String {
    dir.join(name).to_str().unwrap().to_string()
}

/// Run the whole offer/accept/finish exchange, returning (vouch id, bundle file).
fn exchange(dir: &Path, a: &Home, b: &Home, tag: &str) -> (String, String) {
    let (offer, partial, bundle) = (
        file(dir, &format!("{tag}-offer.txt")),
        file(dir, &format!("{tag}-partial.txt")),
        file(dir, &format!("{tag}-bundle.txt")),
    );
    json(&["--home", a.h(), "vouch", "offer", "--out", &offer]);
    json(&[
        "--home",
        b.h(),
        "vouch",
        "accept",
        "--offer",
        &offer,
        "--peer",
        &a.did,
        "--out",
        &partial,
    ]);
    let done = json(&[
        "--home",
        a.h(),
        "vouch",
        "finish",
        "--partial",
        &partial,
        "--peer",
        &b.did,
        "--out",
        &bundle,
    ]);
    (done["vouch_id"].as_str().unwrap().to_string(), bundle)
}

#[test]
fn two_homes_vouch_each_other_over_files_and_both_store_it() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Home::new(dir.path(), "a"), Home::new(dir.path(), "b"));
    let (id, bundle) = exchange(dir.path(), &a, &b, "one");

    // A stored it when it finished; B has not until it imports the bundle.
    let a_list = json(&["--home", a.h(), "vouch", "list"]);
    assert_eq!(a_list["vouches"][0]["vouch_id"], id.as_str());
    assert_eq!(a_list["vouches"][0]["status"], "active");
    assert_eq!(
        json(&["--home", b.h(), "vouch", "list"])["vouches"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let verified = json(&["--home", b.h(), "vouch", "verify", "--bundle", &bundle]);
    assert_eq!(verified["vouch_id"], id.as_str());
    let imported = json(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]);
    assert_eq!(imported["a_root"], a.did.as_str());
    assert_eq!(imported["b_root"], b.did.as_str());
    assert_eq!(
        json(&["--home", b.h(), "vouch", "list"])["vouches"][0]["vouch_id"],
        id.as_str()
    );

    // Human output carries the honest label.
    let human = run(&["--home", b.h(), "standing", "show"]).unwrap();
    assert!(human.contains("not verified personhood"), "{human}");
}

#[test]
fn standing_needs_a_seed_and_a_single_vouch_never_makes_anyone_full() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Home::new(dir.path(), "a"), Home::new(dir.path(), "b"));
    let (_, bundle) = exchange(dir.path(), &a, &b, "one");
    json(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]);

    // No seed on B's device: nobody is full, including A and B.
    let shown = json(&["--home", b.h(), "standing", "show"]);
    assert_eq!(shown["seeds"], 0);
    for row in shown["standings"].as_array().unwrap() {
        assert_ne!(row["standing"], "full", "{row}");
    }
    assert!(shown["policy"]
        .as_str()
        .unwrap()
        .contains("not verified personhood"));
    assert!(shown["notice"]
        .as_str()
        .unwrap()
        .contains("not one human one vote"));

    // An unknown root has no evidence and is unvouched.
    let stranger = Home::new(dir.path(), "stranger");
    let row = &json(&["--home", b.h(), "standing", "show", &stranger.did])["standings"][0];
    assert_eq!(row["standing"], "unvouched");
    assert_eq!(row["basis"], "no-evidence");

    // B trusts A as a seed: A is an anchor, B (one vouch) is still not full.
    let seeded = json(&["--home", b.h(), "standing", "seed", "add", &a.did]);
    assert_eq!(seeded["changed"], true);
    assert_eq!(
        json(&["--home", b.h(), "standing", "seed", "list"])["seeds"][0],
        a.did.as_str()
    );
    let shown = json(&["--home", b.h(), "standing", "show"]);
    let find = |who: &str| {
        shown["standings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["root"] == who)
            .cloned()
            .unwrap()
    };
    assert_eq!(find(&a.did)["standing"], "full");
    assert_eq!(find(&a.did)["basis"], "anchor");
    assert_ne!(find(&b.did)["standing"], "full");
    // `--me` answers for this home's own root.
    let me = &json(&["--home", b.h(), "standing", "show", "--me"])["standings"][0];
    assert_eq!(me["root"], b.did.as_str());
    assert_ne!(me["standing"], "full");

    // Removing the seed takes the anchor away.
    json(&["--home", b.h(), "standing", "seed", "remove", &a.did]);
    let shown = json(&["--home", b.h(), "standing", "show", &a.did]);
    assert_ne!(shown["standings"][0]["standing"], "full");
}

#[test]
fn forged_self_replayed_and_misdirected_vouches_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Home::new(dir.path(), "a"), Home::new(dir.path(), "b"));
    let (_, bundle) = exchange(dir.path(), &a, &b, "one");

    // Forged: change one hex digit in the middle of the bundle.
    let text = std::fs::read_to_string(&bundle).unwrap();
    let middle = text.len() / 2;
    let mut forged: Vec<u8> = text.into_bytes();
    forged[middle] = if forged[middle] == b'0' { b'1' } else { b'0' };
    let forged_path = file(dir.path(), "forged.txt");
    std::fs::write(&forged_path, forged).unwrap();
    let code = refused(&["--home", b.h(), "vouch", "import", "--bundle", &forged_path]);
    assert!(code.starts_with("standing_"), "{code}");
    assert!(
        refused(&["--home", b.h(), "vouch", "verify", "--bundle", &forged_path])
            .starts_with("standing_")
    );
    assert_eq!(
        json(&["--home", b.h(), "vouch", "list"])["vouches"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // The genuine bundle goes in once; the same bundle again is a replay.
    json(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]);
    assert_eq!(
        refused(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]),
        "standing_replay"
    );
    // A already stored it on finish; importing it there again is also a replay.
    assert_eq!(
        refused(&["--home", a.h(), "vouch", "import", "--bundle", &bundle]),
        "standing_replay"
    );

    // Self-vouch: a home answering its own offer.
    let own = file(dir.path(), "own-offer.txt");
    json(&["--home", a.h(), "vouch", "offer", "--out", &own]);
    assert_eq!(
        refused(&[
            "--home",
            a.h(),
            "vouch",
            "accept",
            "--offer",
            &own,
            "--peer",
            &a.did
        ]),
        "standing_self_vouch"
    );

    // Misdirected: naming the wrong peer is refused before anything is signed.
    let c = Home::new(dir.path(), "c");
    assert_eq!(
        refused(&[
            "--home",
            c.h(),
            "vouch",
            "accept",
            "--offer",
            &own,
            "--peer",
            &b.did
        ]),
        "standing_peer_mismatch"
    );

    // An offer is single use: finishing the same partial twice is refused.
    let (offer, partial, again) = (
        file(dir.path(), "o2.txt"),
        file(dir.path(), "p2.txt"),
        file(dir.path(), "b2.txt"),
    );
    json(&["--home", a.h(), "vouch", "offer", "--out", &offer]);
    json(&[
        "--home",
        c.h(),
        "vouch",
        "accept",
        "--offer",
        &offer,
        "--peer",
        &a.did,
        "--out",
        &partial,
    ]);
    json(&[
        "--home",
        a.h(),
        "vouch",
        "finish",
        "--partial",
        &partial,
        "--peer",
        &c.did,
        "--out",
        &again,
    ]);
    assert_eq!(
        refused(&[
            "--home",
            a.h(),
            "vouch",
            "finish",
            "--partial",
            &partial,
            "--peer",
            &c.did
        ]),
        "standing_unknown_offer"
    );

    // And a partial answering an offer this home never issued is not signed.
    let other_offer = file(dir.path(), "o3.txt");
    let other_partial = file(dir.path(), "p3.txt");
    json(&["--home", c.h(), "vouch", "offer", "--out", &other_offer]);
    json(&[
        "--home",
        b.h(),
        "vouch",
        "accept",
        "--offer",
        &other_offer,
        "--peer",
        &c.did,
        "--out",
        &other_partial,
    ]);
    assert_eq!(
        refused(&[
            "--home",
            a.h(),
            "vouch",
            "finish",
            "--partial",
            &other_partial,
            "--peer",
            &b.did
        ]),
        "standing_unknown_offer"
    );
}

#[test]
fn a_withdrawn_vouch_stops_counting_on_both_homes() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Home::new(dir.path(), "a"), Home::new(dir.path(), "b"));
    let (id, bundle) = exchange(dir.path(), &a, &b, "one");
    json(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]);
    let edges = |h: &Home| {
        json(&["--home", h.h(), "standing", "show"])["edges"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(edges(&a), 1);
    assert_eq!(edges(&b), 1);

    // B withdraws; B's own home stops counting it at once.
    let revocation = file(dir.path(), "rev.txt");
    json(&[
        "--home",
        b.h(),
        "vouch",
        "revoke",
        &id,
        "--out",
        &revocation,
    ]);
    assert_eq!(edges(&b), 0);
    assert_eq!(edges(&a), 1, "A has not seen the withdrawal yet");
    assert_eq!(
        json(&["--home", b.h(), "vouch", "list"])["vouches"][0]["status"],
        "withdrawn"
    );

    // A imports it and stops counting too; doing so twice is refused.
    json(&[
        "--home",
        a.h(),
        "vouch",
        "import-revocation",
        "--revocation",
        &revocation,
    ]);
    assert_eq!(edges(&a), 0);
    assert_eq!(
        refused(&[
            "--home",
            a.h(),
            "vouch",
            "import-revocation",
            "--revocation",
            &revocation
        ]),
        "standing_already_revoked"
    );
    // The withdrawn vouch cannot be re-imported to bring it back.
    assert_eq!(
        refused(&["--home", a.h(), "vouch", "import", "--bundle", &bundle]),
        "standing_replay"
    );
    // A third home cannot withdraw it, and cannot even name it.
    let c = Home::new(dir.path(), "c");
    let imported = refused(&["--home", c.h(), "vouch", "revoke", &id]);
    assert_eq!(imported, "standing_unknown_vouch");
    json(&["--home", c.h(), "vouch", "import", "--bundle", &bundle]);
    assert_eq!(
        refused(&["--home", c.h(), "vouch", "revoke", &id]),
        "standing_not_a_party"
    );
}

#[test]
fn json_errors_use_the_shared_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let a = Home::new(dir.path(), "a");
    let error = run(&[
        "--home",
        a.h(),
        "vouch",
        "verify",
        "--bundle",
        "/nonexistent/x",
    ])
    .unwrap_err();
    let envelope: Value =
        serde_json::from_str(&mini_cli::json_error_envelope("vouch.verify", &error)).unwrap();
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["kind"], "vouch.verify");
    assert!(envelope["error_code"].is_string());
    // Unknown subcommands are usage errors, not silent no-ops.
    assert_eq!(refused(&["--home", a.h(), "vouch", "nonsense"]), "usage");
    assert_eq!(refused(&["--home", a.h(), "standing", "nonsense"]), "usage");
}

#[test]
fn a_bad_out_path_fails_before_state_changes_and_stored_artifacts_can_be_re_exported() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (Home::new(dir.path(), "a"), Home::new(dir.path(), "b"));
    let (id, bundle) = exchange(dir.path(), &a, &b, "one");
    json(&["--home", b.h(), "vouch", "import", "--bundle", &bundle]);

    // --out names an existing file: refused up front, so nothing is withdrawn.
    let existing = file(dir.path(), "bundle-one-exists.txt");
    std::fs::write(&existing, "x").unwrap();
    assert_eq!(
        refused(&["--home", b.h(), "vouch", "revoke", &id, "--out", &existing]),
        "usage"
    );
    let missing_dir = file(dir.path(), "no/such/dir/rev.txt");
    assert_eq!(
        refused(&[
            "--home",
            b.h(),
            "vouch",
            "revoke",
            &id,
            "--out",
            &missing_dir
        ]),
        "usage"
    );
    assert_eq!(
        json(&["--home", b.h(), "vouch", "list"])["vouches"][0]["status"],
        "active",
        "the failed export did not commit the withdrawal"
    );

    // A good retry works, and the stored withdrawal can be exported again.
    let rev1 = file(dir.path(), "rev1.txt");
    json(&["--home", b.h(), "vouch", "revoke", &id, "--out", &rev1]);
    let rev2 = file(dir.path(), "rev2.txt");
    json(&[
        "--home",
        b.h(),
        "vouch",
        "export-revocation",
        &id,
        "--out",
        &rev2,
    ]);
    assert_eq!(
        std::fs::read_to_string(&rev1).unwrap(),
        std::fs::read_to_string(&rev2).unwrap()
    );
    // And the stored bundle can be re-exported; offers can be cancelled.
    let again = file(dir.path(), "bundle-again.txt");
    json(&["--home", a.h(), "vouch", "export", &id, "--out", &again]);
    assert_eq!(
        std::fs::read_to_string(&bundle).unwrap(),
        std::fs::read_to_string(&again).unwrap()
    );
    json(&["--home", a.h(), "vouch", "offer"]);
    assert_eq!(
        json(&["--home", a.h(), "vouch", "cancel-offers"])["cancelled"],
        1
    );
}
