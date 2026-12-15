//! The inspector's argument vector is FIXED and built only from validated
//! typed fields; a received credit object is listed from its metadata and read
//! back checked against its recorded digest, never decoded here.
use mini_journey::credit::{
    credit_list, credit_read, inspect, inspector_args, Capability, Hex32, InspectMode, InspectRun,
    InspectRunner, NoInspector,
};
use mini_journey::operation::HexId;
use std::fs;
use std::sync::Mutex;

fn h(c: char) -> String {
    c.to_string().repeat(64)
}

fn id(c: char) -> HexId {
    HexId::parse(&c.to_string().repeat(32)).unwrap()
}

fn k(c: char) -> Hex32 {
    Hex32::parse("k", &h(c)).unwrap()
}

#[test]
fn the_inspector_command_line_is_fixed_for_every_mode() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(
        inspector_args(&InspectMode::Structure, None),
        s(&["structure"])
    );
    assert_eq!(
        inspector_args(
            &InspectMode::Borrower {
                borrower_key: k('a'),
                issuer_key: k('b'),
                network_id: k('c'),
                max_height_span: 10
            },
            None
        ),
        s(&[
            "open-borrower",
            "--borrower-key",
            &h('a'),
            "--issuer-key",
            &h('b'),
            "--network-id",
            &h('c'),
            "--max-height-span",
            "10"
        ])
    );
    assert_eq!(
        inspector_args(
            &InspectMode::Payee {
                payee_commitment: k('d'),
                permit_grant: id('1'),
                permit_message: id('2'),
                issuer_key: k('b'),
                network_id: k('c'),
                max_height_span: 20,
                observed_height: 15
            },
            Some("0a0b")
        ),
        s(&[
            "open-payee",
            "--payee-commitment",
            &h('d'),
            "--permit-envelope-hex",
            "0a0b",
            "--issuer-key",
            &h('b'),
            "--network-id",
            &h('c'),
            "--max-height-span",
            "20",
            "--observed-height",
            "15"
        ])
    );
}

#[test]
fn hex_fields_and_numbers_are_validated_types() {
    for bad in [
        "",
        "A",
        &"A".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
        "--issuer-key",
        &format!("-{}", "a".repeat(63)),
        &format!("{}\0", "a".repeat(63)),
    ] {
        assert!(Hex32::parse("k", bad).is_err(), "{bad:?}");
    }
    for span in [0u64, 1_000_000_000_000_001, u64::MAX] {
        let m = InspectMode::Borrower {
            borrower_key: k('a'),
            issuer_key: k('b'),
            network_id: k('c'),
            max_height_span: span,
        };
        assert!(m.validate().is_err(), "{span}");
    }
}

struct Recording(Mutex<Vec<(Vec<String>, Vec<u8>)>>);
impl InspectRunner for Recording {
    fn run(&self, args: &[String], stdin: &[u8]) -> InspectRun {
        self.0.lock().unwrap().push((args.to_vec(), stdin.to_vec()));
        InspectRun::Output("{}".into())
    }
}

/// Write the files `msg receive` writes for a credit object.
fn plant(home: &std::path::Path, g: char, m: char, bytes: &[u8], sent: u64) {
    let dir = home.join("credit-inbox");
    fs::create_dir_all(&dir).unwrap();
    let stem = format!("{}-{}", g.to_string().repeat(32), m.to_string().repeat(32));
    fs::write(dir.join(format!("{stem}.credit")), bytes).unwrap();
    let sha: String = mini_crypto::HashAlgorithm::Sha256
        .digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(
        dir.join(format!("{stem}.meta")),
        format!(
            "from=did:mini:x\nsigning_sn=1\nsent_at_ms={sent}\nlabel=iou\nbytes={}\nsha256={sha}\n",
            bytes.len()
        ),
    )
    .unwrap();
}

#[test]
fn the_stored_object_goes_to_the_runner_on_stdin_and_a_damaged_one_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    plant(home, '1', '2', b"opaque object bytes", 10);
    plant(home, '3', '4', b"another", 20);
    // Newest first, with the total; contents never in the entries.
    let (list, total) = credit_list(home, 1).unwrap();
    assert_eq!((list.len(), total), (1, 2));
    assert_eq!(list[0].message_id, "4".repeat(32));
    let rec = Recording(Mutex::new(Vec::new()));
    let got = inspect(home, &id('1'), &id('2'), &InspectMode::Structure, &rec).unwrap();
    assert_eq!(got.capability, Capability::Available);
    let calls = rec.0.lock().unwrap();
    assert_eq!(
        calls[0],
        (
            vec!["structure".to_string()],
            b"opaque object bytes".to_vec()
        )
    );
    drop(calls);
    // No runner: an explicit capability, not an error.
    let none = inspect(
        home,
        &id('1'),
        &id('2'),
        &InspectMode::Structure,
        &NoInspector,
    )
    .unwrap();
    assert_eq!(none.capability, Capability::NotInstalled);
    // A changed object never reaches a runner.
    fs::write(
        home.join("credit-inbox")
            .join(format!("{}-{}.credit", "1".repeat(32), "2".repeat(32))),
        b"opaque object bytez",
    )
    .unwrap();
    assert!(credit_read(home, &id('1'), &id('2')).is_err());
    let rec = Recording(Mutex::new(Vec::new()));
    assert!(inspect(home, &id('1'), &id('2'), &InspectMode::Structure, &rec).is_err());
    assert!(rec.0.lock().unwrap().is_empty());
}
