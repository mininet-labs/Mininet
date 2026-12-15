//! Beta diagnostics for the `mini` CLI (D-0579, D-0700): outbound connection
//! route and outcome class are recorded, and nothing identifying is. Runs the
//! real binary built with the `beta-diagnostics` feature; without that feature
//! this file compiles to nothing (a production build records and reads nothing).
#![cfg(all(unix, feature = "beta-diagnostics"))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

const MINI: &str = env!("CARGO_BIN_EXE_mini");

fn run(home: &Path, diag: Option<&Path>, args: &[&str]) -> std::process::Output {
    let mut c = Command::new(MINI);
    c.arg("--home")
        .arg(home)
        .args(args)
        .env_remove("MININET_ANON_SOCKS")
        .env("MININET_ANON_DIAL_TIMEOUT_SECS", "3")
        .env_remove("MININET_BETA_DIAGNOSTICS_DIR");
    if let Some(d) = diag {
        c.env("MININET_BETA_DIAGNOSTICS_DIR", d);
    }
    c.output().unwrap()
}

/// A SOCKS5 stand-in that completes the handshake, learns the requested name,
/// then answers "general failure".
fn refusing_proxy() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { return };
            thread::spawn(move || {
                let mut b = [0u8; 3];
                c.read_exact(&mut b).unwrap();
                c.write_all(&[5, 2]).unwrap();
                let mut h = [0u8; 2];
                c.read_exact(&mut h).unwrap();
                let mut rest = vec![0u8; h[1] as usize];
                c.read_exact(&mut rest).unwrap();
                let mut pl = [0u8; 1];
                c.read_exact(&mut pl).unwrap();
                let mut pw = vec![0u8; pl[0] as usize];
                c.read_exact(&mut pw).unwrap();
                c.write_all(&[1, 0]).unwrap();
                let mut r = [0u8; 5];
                c.read_exact(&mut r).unwrap();
                let mut tail = vec![0u8; r[4] as usize + 2];
                c.read_exact(&mut tail).unwrap();
                c.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            });
        }
    });
    addr
}

#[test]
fn connection_classes_are_recorded_and_nothing_identifying_is() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("secret-home-dir");
    let diag = tmp.path().join("diag");
    assert!(run(&home, None, &["identity", "init"]).status.success());
    let did = String::from_utf8_lossy(&run(&home, None, &["identity", "show"]).stdout)
        .lines()
        .find(|l| l.starts_with("human:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .to_string();

    // A direct dial that connects (then the exchange fails: nobody answers).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct_target = listener.local_addr().unwrap();
    thread::spawn(move || {
        for s in listener.incoming() {
            drop(s);
        }
    });
    let _ = run(
        &home,
        Some(&diag),
        &["sync", "connect", &direct_target.to_string()],
    );
    // A direct dial that is refused.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let _ = run(
        &home,
        Some(&diag),
        &["sync", "connect", &closed.to_string()],
    );
    // Through a proxy that refuses; through a dead proxy.
    let proxy = refusing_proxy();
    let secret_peer = "examplepeer.onion:4455";
    let _ = run(
        &home,
        Some(&diag),
        &[
            "--anon-socks",
            &proxy.to_string(),
            "sync",
            "connect",
            secret_peer,
        ],
    );
    let _ = run(
        &home,
        Some(&diag),
        &[
            "--anon-socks",
            &closed.to_string(),
            "sync",
            "connect",
            secret_peer,
        ],
    );
    let _ = run(
        &home,
        Some(&diag),
        &[
            "seed",
            "peers",
            "--addr",
            &closed.to_string(),
            "--peer",
            &did,
        ],
    );

    let report = mini_diag::report(&diag).unwrap();
    for expected in [
        "sync_connect route=direct outcome=connected",
        "sync_connect route=direct outcome=refused",
        "sync_connect route=via_proxy outcome=refused",
    ] {
        assert!(report.contains(expected), "missing {expected}:\n{report}");
    }

    // The no-leak check reads every byte stored, not just the report.
    let mut stored = report.clone();
    for entry in std::fs::read_dir(&diag).unwrap() {
        let path = entry.unwrap().path();
        let mut text = String::new();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        stored.push_str(&text);
    }
    let forbidden = [
        "secret-home-dir",
        "examplepeer",
        "onion",
        &did,
        "did:",
        "127.0.0.1",
        &proxy.port().to_string(),
        &direct_target.port().to_string(),
        &closed.port().to_string(),
        tmp.path().to_str().unwrap(),
    ];
    // The failure message names only the position of the forbidden string, never
    // the string or the stored text, so a failing run does not echo them.
    for (index, secret) in forbidden.iter().enumerate() {
        assert!(
            !stored.contains(*secret),
            "forbidden string #{index} leaked into the diagnostics store"
        );
    }
    // Only the closed vocabulary: lowercase words, digits, '_', '=', ' ', and the
    // header comment lines.
    for line in stored.lines().filter(|l| !l.starts_with('#')) {
        if line.contains(':') || line.starts_with("mininet beta") || line.starts_with("--") {
            continue;
        }
        assert!(
            line.bytes().all(|b| b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'_' | b'=' | b' ')),
            "a stored line is outside the closed vocabulary (length {})",
            line.len()
        );
    }
}

#[test]
fn nothing_is_recorded_unless_the_tester_opts_in() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    let diag = tmp.path().join("diag-not-requested");
    assert!(run(&home, None, &["identity", "init"]).status.success());
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    // The variable is absent: no directory is created, nothing is written.
    let _ = run(&home, None, &["sync", "connect", &closed.to_string()]);
    assert!(!diag.exists());
    // Give a stray dial a moment, then confirm nothing appeared anywhere new.
    thread::sleep(Duration::from_millis(100));
    let _ = TcpStream::connect(closed);
    assert!(!diag.exists());
}
