//! No operation that writes an exchange file replaces an existing one.
use mini_journey::operation::{
    exchange_import, exchange_read, run, ExchangeName, HexId, MessageText, Operation,
};

fn n(s: &str) -> ExchangeName {
    ExchangeName::parse(s).unwrap()
}

#[test]
fn every_exporting_operation_leaves_an_existing_file_byte_identical() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    assert!(run(home, &Operation::IdentityInit).ok);
    let id = HexId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let existing = n("taken.bin");
    let content = b"precious existing bytes".to_vec();
    let exporting = [
        Operation::IdentityBackupExport {
            file: existing.clone(),
        },
        Operation::KelExport {
            file: existing.clone(),
        },
        Operation::ContactCardCreate {
            file: existing.clone(),
        },
        Operation::GrantCreate {
            card: n("taken.bin"),
            budget: 1,
            valid_secs: 60,
            file: existing.clone(),
        },
        Operation::MsgSend {
            grant: id.clone(),
            text: MessageText::parse("hello").unwrap(),
            file: existing.clone(),
        },
        Operation::MsgSendRetry {
            message: id,
            file: existing.clone(),
        },
    ];
    for op in &exporting {
        assert_eq!(op.output_file(), Some(&existing), "{op:?}");
    }
    exchange_import(home, &existing, &content).unwrap();
    for op in &exporting {
        let r = run(home, op);
        assert!(!r.ok, "{op:?}");
        assert!(
            r.message
                .as_deref()
                .unwrap_or("")
                .contains("already exists"),
            "{op:?}: {:?}",
            r.message
        );
        assert_eq!(exchange_read(home, &existing).unwrap(), content, "{op:?}");
    }
    // Operations that only read exchange files have no output file.
    for op in [
        Operation::IdentityShow,
        Operation::ContactList,
        Operation::MsgList {
            after: None,
            limit: 50,
        },
        Operation::MsgOutbox,
        Operation::MsgReceive {
            file: existing.clone(),
        },
        Operation::GrantAccept { file: existing },
    ] {
        assert!(op.output_file().is_none(), "{op:?}");
    }
}
