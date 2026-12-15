//! The received-message listing never silently cuts: every message is
//! reachable by paging (newest first) and individually by id, and a page always
//! reports its total.
use mini_journey::contact::{inbox_page, inbox_read, MAX_INBOX_PAGE};
use std::collections::BTreeSet;
use std::fs;

const GRANT: u128 = 0xabcdef;

fn name(i: u32) -> String {
    format!("{GRANT:032x}-{i:032x}")
}

fn fill(home: &std::path::Path, count: u32) {
    fs::create_dir_all(home.join("inbox")).unwrap();
    for i in 0..count {
        fs::write(
            home.join("inbox").join(format!("{}.msg", name(i))),
            // sent_at is NOT in id order, so ordering is by time, not by name.
            format!(
                "from=did:mini:x\nsent_at_ms={}\n\nbody {i}\n",
                1_000_000 + (i as u64 * 7919) % 100_003
            ),
        )
        .unwrap();
    }
}

#[test]
fn more_than_a_thousand_messages_are_all_reachable_by_paging() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fill(home, 1_201);
    let mut seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    let mut previous: Option<(u64, String)> = None;
    loop {
        let page = inbox_page(home, cursor.as_deref(), 100).unwrap();
        assert_eq!(page.total, 1_201, "every page states the total");
        for m in &page.messages {
            // Newest first, strictly.
            let key = (m.sent_at_ms, m.name.clone());
            if let Some(p) = &previous {
                assert!(&key < p, "ordering is stable and strictly descending");
            }
            previous = Some(key);
            assert!(seen.insert(m.name.clone()), "no message appears twice");
            assert_eq!(
                m.text,
                format!("body {}", u32::from_str_radix(&m.message_id, 16).unwrap())
            );
        }
        pages += 1;
        match page.next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(pages, 13);
    assert_eq!(seen.len(), 1_201, "none was cut");
    // The newest message is on the first page.
    let first = inbox_page(home, None, 100).unwrap();
    let newest = (0..1_201u32)
        .max_by_key(|i| (1_000_000 + (*i as u64 * 7919) % 100_003, name(*i)))
        .unwrap();
    assert_eq!(first.messages[0].name, format!("{}.msg", name(newest)));
}

#[test]
fn one_message_is_read_by_its_ids_and_bad_input_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    fill(home, 1_105);
    for i in [0u32, 7, 1_000, 1_104] {
        let m = inbox_read(home, &format!("{GRANT:032x}"), &format!("{i:032x}")).unwrap();
        assert_eq!(m.text, format!("body {i}"));
        assert_eq!(m.from, "did:mini:x");
    }
    assert!(inbox_read(home, &format!("{GRANT:032x}"), &format!("{:032x}", 99_999)).is_err());
    assert!(inbox_read(home, "../x", "y").is_err());
    assert!(inbox_page(home, Some("not a cursor"), 10).is_err());
    assert!(inbox_page(home, Some("1:../../x"), 10).is_err());
    // The limit is clamped, never exceeded.
    assert_eq!(
        inbox_page(home, None, 100_000).unwrap().messages.len(),
        MAX_INBOX_PAGE
    );
    assert_eq!(inbox_page(home, None, 0).unwrap().messages.len(), 1);
}
