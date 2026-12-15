//! A staging file never replaces or removes a file it did not create: a file
//! literally named like the old temporary scheme (`NAME.<pid>.tmp`) survives
//! every writer that goes through the shared helper.
use mini_journey::operation::{
    exchange_import, exchange_list, run, ExchangeName, HexId, MessageText, Operation,
};
use std::fs;
use std::path::{Path, PathBuf};

const DISTINCTIVE: &[u8] = b"A DIFFERENT USER FILE THAT MUST SURVIVE";

fn n(s: &str) -> ExchangeName {
    ExchangeName::parse(s).unwrap()
}

/// Plant `<name>.<this pid>.tmp` in the exchange directory.
fn plant(home: &Path, name: &str) -> PathBuf {
    let path = home
        .join("exchange")
        .join(format!("{name}.{}.tmp", std::process::id()));
    fs::write(&path, DISTINCTIVE).unwrap();
    path
}

fn intact(path: &Path, what: &str) {
    assert_eq!(fs::read(path).unwrap(), DISTINCTIVE, "{what}");
}

fn transfer(from: &Path, name: &str, to: &Path) {
    let bytes = mini_journey::operation::exchange_read(from, &n(name)).unwrap();
    exchange_import(to, &n(name), &bytes).unwrap();
}

#[test]
fn staging_never_removes_a_lookalike_temporary() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, b) = (da.path(), db.path());
    for h in [a, b] {
        assert!(run(h, &Operation::IdentityInit).ok);
        mini_journey::operation::ensure_exchange_dir(h).unwrap();
    }
    // Import under a name whose old-scheme temporary exists.
    let p = plant(a, "imported");
    exchange_import(a, &n("imported"), b"payload").unwrap();
    intact(&p, "import");
    // KEL export, and then everything needed for a grant and a message.
    let p = plant(a, "kel-a");
    assert!(run(a, &Operation::KelExport { file: n("kel-a") }).ok);
    intact(&p, "kel export");
    let p = plant(b, "kel-b");
    assert!(run(b, &Operation::KelExport { file: n("kel-b") }).ok);
    intact(&p, "kel export b");
    transfer(a, "kel-a", b);
    transfer(b, "kel-b", a);
    assert!(run(a, &Operation::KelTrust { file: n("kel-b") }).ok);
    assert!(run(b, &Operation::KelTrust { file: n("kel-a") }).ok);
    let p = plant(b, "bob.card");
    assert!(
        run(
            b,
            &Operation::ContactCardCreate {
                file: n("bob.card")
            }
        )
        .ok
    );
    intact(&p, "card export");
    transfer(b, "bob.card", a);
    let p = plant(a, "g.sealed");
    let g = run(
        a,
        &Operation::GrantCreate {
            card: n("bob.card"),
            budget: 2,
            valid_secs: 600,
            file: n("g.sealed"),
        },
    );
    assert!(g.ok, "{:?}", g.message);
    intact(&p, "grant export");
    transfer(a, "g.sealed", b);
    assert!(
        run(
            b,
            &Operation::GrantAccept {
                file: n("g.sealed")
            }
        )
        .ok
    );
    let grant_id = {
        let line = &run(b, &Operation::ContactList).lines[0];
        line.split_whitespace().nth(1).unwrap().to_string()
    };
    let p = plant(b, "m.sealed");
    let sent = run(
        b,
        &Operation::MsgSend {
            grant: HexId::parse(&grant_id).unwrap(),
            text: MessageText::parse("hello").unwrap(),
            file: n("m.sealed"),
        },
    );
    assert!(sent.ok, "{:?}", sent.message);
    intact(&p, "message export");
    // A backup export (exclusive creation, no temporary) leaves it alone too.
    let p = plant(a, "esc");
    assert!(run(a, &Operation::IdentityBackupExport { file: n("esc") }).ok);
    intact(&p, "backup export");
    // The planted files are not listed (a `.tmp` name is not an exchange name),
    // and the real exports are.
    let listed: Vec<String> = exchange_list(a)
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert!(listed.contains(&"kel-a".to_string()) && listed.iter().all(|f| !f.ends_with(".tmp")));
    // No staging file of ours was left behind.
    for h in [a, b] {
        for entry in fs::read_dir(h.join("exchange")).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".tmp") {
                assert_eq!(
                    fs::read(entry.path()).unwrap(),
                    DISTINCTIVE,
                    "{name} is not ours"
                );
            }
        }
    }
}

#[test]
fn the_shared_helper_makes_fresh_names_and_exports_never_end_in_tmp() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("report");
    let old_scheme = dir
        .path()
        .join(format!("report.{}.tmp", std::process::id()));
    fs::write(&old_scheme, DISTINCTIVE).unwrap();
    mini_journey::identity::replace_seed_file(&target, b"new").unwrap();
    mini_journey::identity::replace_seed_file(&target, b"newer").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"newer");
    intact(&old_scheme, "replace_seed_file");
    // Only the target and the planted file remain: our temporaries are gone.
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    // An exchange name cannot spell a temporary.
    assert!(ExchangeName::parse("x.1.tmp").is_err());
    assert!(ExchangeName::parse("x.tmp").is_err());
}
