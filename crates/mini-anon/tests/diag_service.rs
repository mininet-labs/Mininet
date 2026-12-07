//! The public-read service records the outcome class of each request when (and
//! only when) a beta build installed a recorder, and never anything about the
//! request or the reader. Own test binary: it installs the process-wide recorder.
#![cfg(feature = "beta-diagnostics")]

use mini_anon::service::serve_one_with;
use mini_anon::ReadBudget;
use mini_bearer::{pair, Bearer};

#[test]
fn outcome_classes_are_recorded_without_request_content() {
    let dir = std::env::temp_dir().join(format!("mini-anon-diag-svc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    mini_diag::install(mini_diag::open_dir(&dir).unwrap());

    // The service is stopped/expired: the reader is told "unavailable".
    let (mut client, mut server) = pair();
    client
        .send(b"some request bytes that must never be logged")
        .unwrap();
    serve_one_with(&mut server, ReadBudget::default(), &mut || None).unwrap();
    let _ = client.recv().unwrap();

    // An oversize request is a bad request.
    let (mut client, mut server) = pair();
    client.send(&vec![7u8; 64 * 1024]).unwrap();
    serve_one_with(&mut server, ReadBudget::default(), &mut || None).unwrap();
    let _ = client.recv().unwrap();

    let report = mini_diag::report(&dir).unwrap();
    assert!(report.contains("public_read: 2"), "{report}");
    assert!(
        report.contains("public_read outcome=unavailable"),
        "{report}"
    );
    assert!(
        report.contains("public_read outcome=bad_request"),
        "{report}"
    );
    assert!(!report.contains("request bytes"), "{report}");
    let _ = std::fs::remove_dir_all(dir);
}
