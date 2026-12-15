//! Option values are values: a text, a label or a path that spells an option
//! name is never read as that option, in the CLI's parse or in the typed form.
use mini_journey::contact::{parse_contact, parse_msg, ContactCmd, MsgCmd, SendContent};
use mini_journey::operation::{
    exchange_import, exchange_list, run, ExchangeName, HexId, MessageText, Operation,
    MAX_EXCHANGE_FILES,
};

const ID: &str = "0123456789abcdef0123456789abcdef";
const OPTIONS: &[&str] = &[
    "--out",
    "--grant",
    "--retry",
    "--text",
    "--credit-file",
    "--label",
    "--budget",
    "--valid-secs",
    "--from",
    "--card",
    "--bundle",
    "--escrow",
    "--clear",
    "--",
    "-",
    "../x",
    "/etc/passwd",
];

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn id16() -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&ID[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn a_text_equal_to_any_option_name_is_parsed_as_the_text() {
    for text in OPTIONS {
        // Every ordering of the options, so the output option is extracted
        // before and after the text.
        for argv in [
            s(&["send", "--out", "/ex/o", "--grant", ID, "--text", text]),
            s(&["send", "--grant", ID, "--text", text, "--out", "/ex/o"]),
            s(&["send", "--text", text, "--out", "/ex/o", "--grant", ID]),
        ] {
            assert_eq!(
                parse_msg(argv.clone()).unwrap(),
                MsgCmd::Send {
                    id: id16(),
                    content: SendContent::Text(text.to_string()),
                    out: "/ex/o".into()
                },
                "{argv:?}"
            );
        }
    }
}

#[test]
fn option_values_that_spell_options_stay_values_everywhere() {
    for v in OPTIONS {
        // An output path, a credit file and a label named like an option.
        assert_eq!(
            parse_msg(s(&["send", "--text", "t", "--grant", ID, "--out", v])).unwrap(),
            MsgCmd::Send {
                id: id16(),
                content: SendContent::Text("t".into()),
                out: v.to_string()
            }
        );
        assert_eq!(
            parse_msg(s(&[
                "send",
                "--grant",
                ID,
                "--credit-file",
                v,
                "--label",
                v,
                "--out",
                "/o"
            ]))
            .unwrap(),
            MsgCmd::Send {
                id: id16(),
                content: SendContent::CreditFile {
                    label: v.to_string(),
                    file: v.to_string()
                },
                out: "/o".into()
            }
        );
        assert_eq!(
            parse_contact(s(&["card", "--out", v])).unwrap(),
            ContactCmd::Card {
                out: v.to_string(),
                valid_secs: None
            }
        );
        assert_eq!(
            parse_contact(s(&[
                "grant",
                "--card",
                v,
                "--budget",
                "2",
                "--valid-secs",
                "60",
                "--out",
                v
            ]))
            .unwrap(),
            ContactCmd::Grant {
                card_file: v.to_string(),
                budget: 2,
                valid: 60,
                out: v.to_string()
            }
        );
    }
    // The old behaviour is a refusal now, not a mis-parse: a second `--out`.
    assert!(parse_msg(s(&[
        "send", "--out", "/a", "--out", "/b", "--grant", ID, "--text", "t"
    ]))
    .is_err());
}

#[test]
fn a_full_exchange_directory_refuses_every_exporting_operation_first() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    assert!(run(home, &Operation::IdentityInit).ok);
    for i in 0..MAX_EXCHANGE_FILES {
        exchange_import(home, &ExchangeName::parse(&format!("f{i}")).unwrap(), b"x").unwrap();
    }
    let before = exchange_list(home).unwrap();
    assert_eq!(before.len(), MAX_EXCHANGE_FILES, "every file is listed");
    let id = HexId::parse(ID).unwrap();
    let fresh = ExchangeName::parse("fresh").unwrap();
    for op in [
        Operation::IdentityBackupExport {
            file: fresh.clone(),
        },
        Operation::KelExport {
            file: fresh.clone(),
        },
        Operation::ContactCardCreate {
            file: fresh.clone(),
        },
        Operation::GrantCreate {
            card: ExchangeName::parse("f0").unwrap(),
            budget: 1,
            valid_secs: 60,
            file: fresh.clone(),
        },
        Operation::MsgSend {
            grant: id.clone(),
            text: MessageText::parse("hello").unwrap(),
            file: fresh.clone(),
        },
        Operation::MsgSendRetry {
            message: id,
            file: fresh.clone(),
        },
    ] {
        let r = run(home, &op);
        assert!(!r.ok, "{op:?}");
        assert!(
            r.message.as_deref().unwrap_or("").contains("is full"),
            "{op:?}: {:?}",
            r.message
        );
    }
    assert_eq!(
        exchange_list(home).unwrap(),
        before,
        "nothing was written or displaced"
    );
    assert!(!home.join("exchange/fresh").exists());
    assert!(
        !home.join("outbox").exists(),
        "no message budget was consumed"
    );
    // The listing never silently drops entries: an over-full directory is an error.
    for i in 0..4100 {
        let _ = std::fs::write(home.join(format!("exchange/g{i}")), b"x");
    }
    assert!(exchange_list(home).is_err());
}
