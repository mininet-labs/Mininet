//! The real `mininet-journey` binary: it prints a single-use loopback link, a
//! second instance on the same home is refused, and the page it serves names
//! the profile honestly.
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

#[test]
fn the_binary_serves_one_home_once_and_says_what_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("h");
    let mut first = Command::new(env!("CARGO_BIN_EXE_mininet-journey"))
        .arg("--home")
        .arg(&home)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(first.stdout.take().unwrap()).lines();
    let banner = lines.next().unwrap().unwrap();
    assert!(banner.contains("NOT anonymous"), "{banner}");
    let _ = lines.next().unwrap().unwrap();
    let url = lines.next().unwrap().unwrap();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");

    // A second instance on the same home is refused with a plain message.
    let second = Command::new(env!("CARGO_BIN_EXE_mininet-journey"))
        .arg("--home")
        .arg(&home)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already using this home"));

    // The launch link opens a session and the page says what this profile is.
    let port: u16 = url
        .split(':')
        .nth(2)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let path = url.split(&format!("127.0.0.1:{port}")).nth(1).unwrap();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 303"), "{reply}");
    let cookie = reply
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"
    )
    .unwrap();
    let mut page = String::new();
    s.read_to_string(&mut page).unwrap();
    assert!(
        page.contains("NOT anonymous") && page.contains("Import/Export"),
        "{page}"
    );
    first.kill().unwrap();
    let _ = first.wait();
}
