//! The UI and the CLI cannot disagree: every typed operation builds the exact
//! argument vector the equivalent `mini` invocation uses, and running it
//! through the operation boundary gives the same result shape as running the
//! real CLI with that argument vector on an equivalent home.
use mini_journey::operation::{
    run, DidText, ExchangeName, HexId, MessageText, Operation, EXCHANGE_DIR,
};
use serde_json::Value;
use std::path::Path;

fn n(s: &str) -> ExchangeName {
    ExchangeName::parse(s).unwrap()
}

/// The same value with every string and number replaced, keeping the keys:
/// two runs of one command differ in ids, never in shape.
fn shape(v: &Value) -> Value {
    match v {
        Value::String(_) => Value::String("_".into()),
        Value::Number(_) => Value::Number(0.into()),
        Value::Array(a) => Value::Array(a.iter().map(shape).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), shape(v))).collect()),
        other => other.clone(),
    }
}

fn cli(home: &Path, argv: &[String]) -> Result<String, String> {
    let mut full = vec![
        "--home".to_string(),
        home.to_str().unwrap().to_string(),
        "--json".to_string(),
    ];
    full.extend(argv.iter().cloned());
    mini_cli::run(&full).map_err(|e| e.to_string())
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn every_operation_builds_the_argv_of_its_cli_command() {
    // A real did:mini id for the distrust operations.
    let scratch = tempfile::tempdir().unwrap();
    let init = run(scratch.path(), &Operation::IdentityInit);
    assert!(init.ok, "{:?}", init.message);
    let v: Value = serde_json::from_str(&init.envelope).unwrap();
    let did = v["result"]["human_did"]
        .as_str()
        .or_else(|| v["human_did"].as_str())
        .unwrap()
        .to_string();

    let x = Path::new("/x/exchange");
    let id = "0123456789abcdef0123456789abcdef";
    let p = |f: &str| format!("/x/exchange/{f}");
    let table: Vec<(Operation, Vec<String>)> = vec![
        (Operation::IdentityShow, s(&["identity", "show"])),
        (Operation::IdentityInit, s(&["identity", "init"])),
        (
            Operation::IdentityBackupExport { file: n("b.esc") },
            vec![
                "identity".into(),
                "backup".into(),
                "--out".into(),
                p("b.esc"),
            ],
        ),
        (
            Operation::IdentityRecover {
                kel_bundle: n("k.kel"),
                escrow: n("b.esc"),
            },
            vec![
                "identity".into(),
                "recover".into(),
                "--bundle".into(),
                p("k.kel"),
                "--escrow".into(),
                p("b.esc"),
            ],
        ),
        (
            Operation::KelExport { file: n("me.kel") },
            s(&["kel", "export"]),
        ),
        (
            Operation::ContactCardCreate { file: n("me.card") },
            vec![
                "contact".into(),
                "card".into(),
                "--out".into(),
                p("me.card"),
            ],
        ),
        (
            Operation::GrantCreate {
                card: n("their.card"),
                budget: 3,
                valid_secs: 3600,
                file: n("g.sealed"),
            },
            vec![
                "contact".into(),
                "grant".into(),
                "--card".into(),
                p("their.card"),
                "--budget".into(),
                "3".into(),
                "--valid-secs".into(),
                "3600".into(),
                "--out".into(),
                p("g.sealed"),
            ],
        ),
        (
            Operation::GrantAccept {
                file: n("g.sealed"),
            },
            vec!["contact".into(), "accept".into(), p("g.sealed")],
        ),
        (
            Operation::GrantRevoke {
                grant: HexId::parse(id).unwrap(),
            },
            s(&["contact", "revoke", id]),
        ),
        (Operation::ContactList, s(&["contact", "list"])),
        (
            Operation::ContactDistrust {
                who: DidText::parse(&did).unwrap(),
                from_sn: 2,
            },
            s(&["contact", "distrust", &did, "--from", "2"]),
        ),
        (
            Operation::ContactDistrustClear {
                who: DidText::parse(&did).unwrap(),
            },
            s(&["contact", "distrust", &did, "--clear"]),
        ),
        (
            Operation::MsgSend {
                grant: HexId::parse(id).unwrap(),
                text: MessageText::parse("hello there").unwrap(),
                file: n("m.sealed"),
            },
            vec![
                "msg".into(),
                "send".into(),
                "--grant".into(),
                id.into(),
                "--text".into(),
                "hello there".into(),
                "--out".into(),
                p("m.sealed"),
            ],
        ),
        (
            Operation::MsgSendRetry {
                message: HexId::parse(id).unwrap(),
                file: n("m.sealed"),
            },
            vec![
                "msg".into(),
                "send".into(),
                "--retry".into(),
                id.into(),
                "--out".into(),
                p("m.sealed"),
            ],
        ),
        (
            Operation::MsgReceive {
                file: n("m.sealed"),
            },
            vec!["msg".into(), "receive".into(), p("m.sealed")],
        ),
        (
            Operation::MsgList {
                after: None,
                limit: 50,
            },
            s(&["msg", "list"]),
        ),
        (
            Operation::MsgRead {
                grant: HexId::parse(id).unwrap(),
                message: HexId::parse(id).unwrap(),
            },
            s(&["msg", "read", id, id]),
        ),
        (Operation::MsgOutbox, s(&["msg", "outbox"])),
    ];
    for (op, expected) in &table {
        assert_eq!(&op.argv(x).unwrap(), expected, "{op:?}");
        // The CLI's parse of that argv and the service's direct construction
        // are the same typed command, so the two cannot disagree.
        let rest = expected[1..].to_vec();
        match expected[0].as_str() {
            "contact" => assert_eq!(
                Some(mini_journey::contact::parse_contact(rest).unwrap()),
                op.contact_cmd(x),
                "{op:?}"
            ),
            "msg" => assert_eq!(
                Some(mini_journey::contact::parse_msg(rest).unwrap()),
                op.msg_cmd(x),
                "{op:?}"
            ),
            _ => {
                assert!(
                    op.contact_cmd(x).is_none() && op.msg_cmd(x).is_none(),
                    "{op:?}"
                )
            }
        }
    }
    // KelTrust passes the file's hex text, as `mini kel trust HEX` does.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("p.kel"), "abcdef\n").unwrap();
    assert_eq!(
        Operation::KelTrust { file: n("p.kel") }
            .argv(dir.path())
            .unwrap(),
        s(&["kel", "trust", "abcdef"])
    );
}

#[test]
fn running_an_operation_is_running_the_cli_with_its_argv() {
    let a = tempfile::tempdir().unwrap(); // through the operation boundary
    let b = tempfile::tempdir().unwrap(); // through the real CLI
    let (ha, hb) = (a.path(), b.path());
    let exch = |h: &Path| h.join(EXCHANGE_DIR);
    let ops = [
        Operation::IdentityInit,
        Operation::IdentityShow,
        Operation::KelExport { file: n("me.kel") },
        Operation::IdentityBackupExport { file: n("me.esc") },
        Operation::ContactCardCreate { file: n("me.card") },
        Operation::ContactList,
        Operation::MsgList {
            after: None,
            limit: 50,
        },
        Operation::MsgOutbox,
    ];
    for op in &ops {
        let through_ops = run(ha, op);
        assert!(through_ops.ok, "{op:?}: {:?}", through_ops.message);
        let argv = op.argv(&exch(hb)).unwrap();
        // The CLI needs the exchange directory to exist (the service makes it).
        std::fs::create_dir_all(exch(hb)).unwrap();
        let envelope = cli(hb, &argv).unwrap_or_else(|e| panic!("{op:?}: {e}"));
        // KelExport is `mini kel export` whose output the service files away.
        let (x, y): (Value, Value) = (
            serde_json::from_str(&through_ops.envelope).unwrap(),
            serde_json::from_str(&envelope).unwrap(),
        );
        assert_eq!(shape(&x), shape(&y), "{op:?}");
        assert_eq!(through_ops.kind, x["kind"].as_str().unwrap(), "{op:?}");
    }
    // Refusals read the same too: the same CLI error text, in a typed result.
    let bad = Operation::IdentityInit;
    let r = run(ha, &bad);
    let e = cli(hb, &bad.argv(&exch(hb)).unwrap()).unwrap_err();
    assert!(!r.ok);
    assert_eq!(r.message.as_deref(), Some(e.as_str()));
}
