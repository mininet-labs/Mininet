//! Own test binary: it sets a process-wide env var lowering the index write
//! limit, which must not leak into the other search tests.
#![cfg(debug_assertions)]

use std::fs;

fn run(home: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let mut v = vec!["--home".to_string(), home.to_str().unwrap().to_string()];
    v.extend(args.iter().map(|a| (*a).to_string()));
    mini_cli::run(&v).map_err(|e| e.to_string())
}

fn intake(home: &std::path::Path, name: &str, text: &str) -> String {
    let p = home.join(name);
    fs::write(&p, text).unwrap();
    let out = run(home, &["intake", "add", p.to_str().unwrap()]).unwrap();
    let id = out
        .split("intake id ")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    run(home, &["intake", "advance", &id, "under-review"]).unwrap();
    run(home, &["intake", "advance", &id, "accepted"]).unwrap();
    id
}

#[test]
fn oversized_index_is_refused_and_previous_index_survives() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    intake(home, "a.txt", "alpha small document");
    run(home, &["search", "index"]).unwrap();
    let index = home.join("search").join("index.v1");
    let before = fs::read(&index).unwrap();

    intake(home, "b.txt", &"bravo words ".repeat(2000));
    std::env::set_var("MINI_SEARCH_TEST_MAX_INDEX_BYTES", "4096");
    let e = run(home, &["search", "index"]).unwrap_err();
    std::env::remove_var("MINI_SEARCH_TEST_MAX_INDEX_BYTES");
    assert!(
        e.contains("load limit") && e.contains("previous index"),
        "{e}"
    );
    assert_eq!(fs::read(&index).unwrap(), before, "old index must be kept");
    run(home, &["search", "status"]).unwrap();
}
