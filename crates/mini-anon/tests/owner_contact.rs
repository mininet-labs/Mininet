//! `mini-anon-owner link` and `verify-contact`: the tester-facing check of a
//! signed contact file. Drives the real binary against a bundle built with the
//! library. Verifies keys and signatures only; it says nothing about who runs
//! the service and keeps no rollback pins.
#![cfg(unix)]

use std::process::Command;

use did_mini::{Capabilities, Controller};
use mini_anon::{LocatorBundle, OnionV3Endpoint, ServiceLocatorV1, ServiceRole};

const OWNER: &str = env!("CARGO_BIN_EXE_mini-anon-owner");
const NET: [u8; 32] = [7; 32];
const NOW: u64 = 1_000_000;

fn owner(args: &[&str]) -> (bool, String) {
    let out = Command::new(OWNER).args(args).output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn bundle() -> (Vec<u8>, String, OnionV3Endpoint) {
    let mut persona = Controller::incept_single_from_seeds(&[11; 32], &[12; 32]).unwrap();
    let delegate =
        Controller::incept_device_single_from_seeds(&persona.did(), &[13; 32], &[14; 32]).unwrap();
    persona
        .delegate_device(&delegate.did(), Capabilities::SIGN.with(Capabilities::POST))
        .unwrap();
    let endpoint = OnionV3Endpoint::from_public_key([5; 32], 8080).unwrap();
    let locator = ServiceLocatorV1::issue(
        NET,
        &persona.did(),
        &delegate,
        ServiceRole::PublicRead,
        1,
        endpoint.clone(),
        3,
        NOW - 10,
        NOW + 60_000,
    )
    .unwrap();
    let bundle = LocatorBundle::new(&locator, &persona.kel(), &delegate.kel()).unwrap();
    (
        bundle.to_bytes().unwrap(),
        persona.did().as_str().to_string(),
        endpoint,
    )
}

#[test]
fn a_contact_file_is_verified_and_printed_and_bad_ones_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, did, endpoint) = bundle();
    let file = dir.path().join("contact.bin");
    std::fs::write(&file, &bytes).unwrap();
    let (f, net) = (file.to_str().unwrap(), hex(&NET));
    let now = NOW.to_string();

    let (ok, out) = owner(&[
        "verify-contact",
        "--file",
        f,
        "--network-id",
        &net,
        "--now-ms",
        &now,
    ]);
    assert!(ok, "{out}");
    assert!(out.contains("persona: mininet://"), "{out}");
    assert!(out.contains(".mininet.alt/"), "{out}");
    assert!(
        out.contains(&format!("onion: {}:8080", endpoint.hostname())),
        "{out}"
    );
    assert!(out.contains("sequence: 3"), "{out}");
    assert!(out.contains("no rollback pins"), "{out}");

    // The link printed for the persona id matches the one in the contact.
    let (ok, link) = owner(&["link", "--persona", &did]);
    assert!(ok, "{link}");
    assert!(out.contains(link.trim()), "{out} vs {link}");

    // Wrong network, expired, tampered, truncated, missing, oversized: refused.
    let wrong = hex(&[8; 32]);
    let late = (NOW + 1_000_000).to_string();
    for args in [
        vec!["--network-id", &wrong, "--now-ms", &now],
        vec!["--network-id", &net, "--now-ms", &late],
    ] {
        let mut a = vec!["verify-contact", "--file", f];
        a.extend(args);
        let (ok, out) = owner(&a);
        assert!(!ok && out.contains("contact refused"), "{out}");
    }
    let mut tampered = bytes.clone();
    let mid = tampered.len() / 3;
    tampered[mid] ^= 0x55;
    let bad = dir.path().join("bad.bin");
    std::fs::write(&bad, &tampered).unwrap();
    let truncated = dir.path().join("short.bin");
    std::fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    let huge = dir.path().join("huge.bin");
    std::fs::write(&huge, vec![0u8; mini_anon::MAX_BUNDLE_BYTES + 1]).unwrap();
    for path in [&bad, &truncated, &huge, &dir.path().join("missing.bin")] {
        let (ok, out) = owner(&[
            "verify-contact",
            "--file",
            path.to_str().unwrap(),
            "--network-id",
            &net,
            "--now-ms",
            &now,
        ]);
        assert!(!ok, "{}: {out}", path.display());
    }
    let (ok, _) = owner(&["verify-contact", "--file", f, "--network-id", "zz"]);
    assert!(!ok);
    let (ok, _) = owner(&["link", "--persona", "not-a-did"]);
    assert!(!ok);
}
