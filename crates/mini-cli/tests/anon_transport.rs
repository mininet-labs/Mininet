//! Drives the real `mini` binary against a fake SOCKS5 proxy: the anonymous
//! transport (`--anon-socks`, D-0700). The fake proxy is a test fixture, not Tor;
//! this proves the wiring and the fail-closed rules, not anonymity and not
//! anything about real Tor circuits.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MINI: &str = env!("CARGO_BIN_EXE_mini");

fn mini(home: &Path, extra: &[&str], args: &[&str]) -> std::process::Output {
    Command::new(MINI)
        .arg("--home")
        .arg(home)
        .args(extra)
        .args(args)
        .env_remove("MININET_ANON_SOCKS")
        .env("MININET_ANON_DIAL_TIMEOUT_SECS", "3")
        .output()
        .unwrap()
}

fn text(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn new_home(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    let home = dir.path().join(name);
    let out = mini(&home, &[], &["identity", "init"]);
    assert!(out.status.success(), "{}", text(&out));
    home
}

#[derive(Clone, Copy)]
enum Behavior {
    /// Complete the handshake and relay to the target.
    Relay,
    /// Refuse the CONNECT with SOCKS "general failure".
    Refuse,
    /// Accept the TCP connection and say nothing.
    Hang,
}

struct FakeProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(String, u16)>>>,
}

fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).unwrap();
    b
}

fn fake_proxy(behavior: Behavior, target: Option<SocketAddr>) -> FakeProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { return };
            let log = log.clone();
            thread::spawn(move || {
                if matches!(behavior, Behavior::Hang) {
                    thread::sleep(Duration::from_secs(30));
                    return;
                }
                assert_eq!(read_n(&mut c, 3), [5, 1, 2]);
                c.write_all(&[5, 2]).unwrap();
                let h = read_n(&mut c, 2);
                read_n(&mut c, h[1] as usize);
                let pl = read_n(&mut c, 1);
                read_n(&mut c, pl[0] as usize);
                c.write_all(&[1, 0]).unwrap();
                let r = read_n(&mut c, 5);
                assert_eq!(&r[..4], &[5, 1, 0, 3], "domain-name CONNECT only");
                let host = String::from_utf8(read_n(&mut c, r[4] as usize)).unwrap();
                let p = read_n(&mut c, 2);
                log.lock()
                    .unwrap()
                    .push((host, u16::from_be_bytes([p[0], p[1]])));
                if matches!(behavior, Behavior::Refuse) {
                    c.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    return;
                }
                let up = TcpStream::connect(target.unwrap()).unwrap();
                c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let (mut c2, mut up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                let (mut c3, mut up3) = (c, up);
                thread::spawn(move || {
                    let _ = std::io::copy(&mut c2, &mut up2);
                });
                let _ = std::io::copy(&mut up3, &mut c3);
            });
        }
    });
    FakeProxy { addr, seen }
}

/// A listener that only counts connections: any direct dial shows here.
fn tripwire() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    thread::spawn(move || {
        for _ in l.incoming() {
            c.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, n)
}

fn quiet() {
    thread::sleep(Duration::from_millis(250));
}

fn serve_one(home: &Path, store: &Path) -> (Child, SocketAddr) {
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let child = Command::new(MINI)
        .arg("--home")
        .arg(home)
        .arg("--store")
        .arg(store)
        .args(["sync", "listen", "--addr", &addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Do not probe by connecting: the listener serves exactly one connection.
    thread::sleep(Duration::from_millis(700));
    (child, addr)
}

#[test]
fn sync_connect_goes_through_the_proxy_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let a = new_home(&dir, "a");
    let b = new_home(&dir, "b");
    let (mut server, addr) = serve_one(&a, &dir.path().join("a-store"));
    let proxy = fake_proxy(Behavior::Relay, Some(addr));
    let out = mini(
        &b,
        &["--anon-socks", &proxy.addr.to_string()],
        &["sync", "connect", "examplepeer.onion:4455"],
    );
    let _ = server.kill();
    let _ = server.wait();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("accepted"), "{}", text(&out));
    // The proxy was handed the name, unresolved, exactly as typed.
    assert_eq!(
        proxy.seen.lock().unwrap().as_slice(),
        [("examplepeer.onion".to_string(), 4455)]
    );
}

#[test]
fn a_dead_proxy_fails_closed_and_nothing_dials_the_peer_directly() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    // A loopback port nobody listens on.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let out = mini(
        &b,
        &["--anon-socks", &dead.to_string()],
        &["sync", "connect", &target.to_string()],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("anonymous dial"), "{}", text(&out));
    quiet();
    assert_eq!(direct.load(Ordering::SeqCst), 0, "a direct dial happened");
}

#[test]
fn a_non_loopback_proxy_is_refused_and_nothing_is_dialed() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    for bad in ["8.8.8.8:9050", "localhost:9050", "127.0.0.1:0"] {
        let out = mini(
            &b,
            &["--anon-socks", bad],
            &["sync", "connect", &target.to_string()],
        );
        assert!(!out.status.success(), "{bad}: {}", text(&out));
        assert!(text(&out).contains("--anon-socks"), "{}", text(&out));
    }
    // A flag with no value is an error, not a silent direct dial.
    let out = mini(
        &b,
        &[],
        &["sync", "connect", &target.to_string(), "--anon-socks"],
    );
    assert!(!out.status.success(), "{}", text(&out));
    quiet();
    assert_eq!(direct.load(Ordering::SeqCst), 0);
}

#[test]
fn a_proxy_refusal_is_an_error_not_a_direct_dial() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    let proxy = fake_proxy(Behavior::Refuse, None);
    let out = mini(
        &b,
        &["--anon-socks", &proxy.addr.to_string()],
        &["sync", "connect", &target.to_string()],
    );
    assert!(!out.status.success(), "{}", text(&out));
    quiet();
    assert_eq!(direct.load(Ordering::SeqCst), 0);
    assert_eq!(proxy.seen.lock().unwrap().len(), 1);
}

#[test]
fn a_hung_proxy_times_out_and_nothing_dials_directly() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    let proxy = fake_proxy(Behavior::Hang, None);
    let started = Instant::now();
    let out = mini(
        &b,
        &["--anon-socks", &proxy.addr.to_string()],
        &["sync", "connect", &target.to_string()],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(direct.load(Ordering::SeqCst), 0);
}

#[test]
fn the_environment_variable_selects_the_proxy_and_a_bad_one_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    let out = Command::new(MINI)
        .arg("--home")
        .arg(&b)
        .args(["sync", "connect", &target.to_string()])
        .env("MININET_ANON_SOCKS", "203.0.113.5:9050")
        .output()
        .unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    let proxy = fake_proxy(Behavior::Refuse, None);
    let out = Command::new(MINI)
        .arg("--home")
        .arg(&b)
        .args(["sync", "connect", &target.to_string()])
        .env("MININET_ANON_SOCKS", proxy.addr.to_string())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        proxy.seen.lock().unwrap().len(),
        1,
        "env proxy was not used"
    );
    quiet();
    assert_eq!(direct.load(Ordering::SeqCst), 0);
}

#[test]
fn anonymous_mode_refuses_a_public_listener() {
    let dir = tempfile::tempdir().unwrap();
    let a = new_home(&dir, "a");
    let out = mini(
        &a,
        &["--anon-socks", "127.0.0.1:9050"],
        &["sync", "listen", "--addr", "0.0.0.0:0"],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("loopback"), "{}", text(&out));
}

#[test]
fn a_direct_dial_of_an_onion_name_is_refused_never_resolved() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let out = mini(&b, &[], &["sync", "connect", "examplepeer.onion:4455"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("--anon-socks"), "{}", text(&out));
}

#[test]
fn saved_onion_remotes_dial_only_through_the_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let onion = mini_anon::OnionV3Endpoint::from_public_key([7; 32], 80)
        .unwrap()
        .hostname();
    let addr = format!("{onion}:4455");
    let out = mini(&b, &[], &["remote", "add", "hidden", &addr]);
    assert!(out.status.success(), "{}", text(&out));
    // Not an onion at all: still refused when saving.
    let out = mini(&b, &[], &["remote", "add", "bad", "example.com:1"]);
    assert!(!out.status.success());
    // Without the proxy: refused, never resolved.
    let out = mini(&b, &[], &["remote", "sync", "hidden"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("--anon-socks"), "{}", text(&out));
    // With a refusing proxy: the proxy is asked for the onion by name.
    let proxy = fake_proxy(Behavior::Refuse, None);
    let out = mini(
        &b,
        &["--anon-socks", &proxy.addr.to_string()],
        &["remote", "sync", "hidden"],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert_eq!(proxy.seen.lock().unwrap().as_slice(), [(onion, 4455)]);
}

#[test]
fn seed_dials_also_fail_closed_through_a_refusing_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let b = new_home(&dir, "b");
    let (target, direct) = tripwire();
    let proxy = fake_proxy(Behavior::Refuse, None);
    let t = target.to_string();
    let p = proxy.addr.to_string();
    let shown = text(&mini(&b, &[], &["identity", "show"]));
    let did = shown
        .lines()
        .find(|l| l.starts_with("human:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .to_string();
    for args in [vec!["seed", "peers", "--addr", &t, "--peer", &did]] {
        let out = mini(&b, &["--anon-socks", &p], &args);
        assert!(!out.status.success(), "{args:?}: {}", text(&out));
    }
    quiet();
    assert_eq!(direct.load(Ordering::SeqCst), 0);
    assert!(
        !proxy.seen.lock().unwrap().is_empty(),
        "the command should have asked the proxy: {:?}",
        proxy.seen.lock().unwrap()
    );
}

/// A fake Tor control port: accepts one connection, answers the typed requests,
/// records the ADD_ONION line, and notes when the connection closes.
struct FakeControl {
    addr: SocketAddr,
    add_onion: Arc<Mutex<Option<String>>>,
    closed: Arc<AtomicUsize>,
}

fn fake_control(bootstrap: u8, id: String) -> FakeControl {
    use std::io::{BufRead, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let add_onion = Arc::new(Mutex::new(None));
    let closed = Arc::new(AtomicUsize::new(0));
    let (rec, done) = (add_onion.clone(), closed.clone());
    thread::spawn(move || {
        let Ok((s, _)) = listener.accept() else {
            return;
        };
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            if line.starts_with("AUTHENTICATE") {
                w.write_all(b"250 OK\r\n").unwrap();
            } else if line.starts_with("GETINFO status/bootstrap-phase") {
                let m = format!(
                    "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS={bootstrap} TAG=x SUMMARY=\"x\"\r\n250 OK\r\n"
                );
                w.write_all(m.as_bytes()).unwrap();
            } else if line.starts_with("ADD_ONION") {
                *rec.lock().unwrap() = Some(line.trim().to_string());
                w.write_all(format!("250-ServiceID={id}\r\n250 OK\r\n").as_bytes())
                    .unwrap();
            } else {
                w.write_all(b"510 unrecognized\r\n").unwrap();
            }
            line.clear();
        }
        done.fetch_add(1, Ordering::SeqCst);
    });
    FakeControl {
        addr,
        add_onion,
        closed,
    }
}

#[test]
fn sync_listen_through_an_onion_service_prints_the_locator_and_closes_on_exit() {
    use std::io::{BufRead, BufReader};
    let dir = tempfile::tempdir().unwrap();
    let a = new_home(&dir, "a");
    let b = new_home(&dir, "b");
    let endpoint = mini_anon::OnionV3Endpoint::from_public_key([9; 32], 4455).unwrap();
    let id = endpoint.hostname().trim_end_matches(".onion").to_string();
    let control = fake_control(100, id);
    let mut server = Command::new(MINI)
        .arg("--home")
        .arg(&a)
        .arg("--store")
        .arg(dir.path().join("a-store"))
        .args(["sync", "listen", "--onion", "--tor-control"])
        .arg(control.addr.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let first = lines.next().unwrap().unwrap();
    assert_eq!(
        first,
        format!("onion service: {}:4455", endpoint.hostname())
    );
    // The service forwards the virtual port to a loopback listener only.
    let request = control.add_onion.lock().unwrap().clone().unwrap();
    assert!(request.contains("Flags=DiscardPK"), "{request}");
    let target: u16 = request.rsplit(':').next().unwrap().parse().unwrap();
    assert!(request.contains(&format!("Port=4455,127.0.0.1:{target}")));
    // A peer reaches it through a (fake) SOCKS proxy by onion name.
    let proxy = fake_proxy(
        Behavior::Relay,
        Some(format!("127.0.0.1:{target}").parse().unwrap()),
    );
    let out = mini(
        &b,
        &["--anon-socks", &proxy.addr.to_string()],
        &["sync", "connect", &format!("{}:4455", endpoint.hostname())],
    );
    assert!(out.status.success(), "{}", text(&out));
    // One peer served, the command exits, and Tor's control connection closed
    // (which is what removes an ephemeral onion service).
    assert!(server.wait().unwrap().success());
    for _ in 0..40 {
        if control.closed.load(Ordering::SeqCst) == 1 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(control.closed.load(Ordering::SeqCst), 1);
}

#[test]
fn onion_listen_refuses_unbootstrapped_tor_and_bad_options() {
    let dir = tempfile::tempdir().unwrap();
    let a = new_home(&dir, "a");
    let control = fake_control(40, "x".into());
    let out = mini(
        &a,
        &[],
        &[
            "sync",
            "listen",
            "--onion",
            "--tor-control",
            &control.addr.to_string(),
        ],
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("bootstrapped"), "{}", text(&out));
    assert!(control.add_onion.lock().unwrap().is_none());
    // A non-loopback control port, a missing one, --addr alongside --onion,
    // and onion options without --onion.
    for args in [
        vec!["sync", "listen", "--onion", "--tor-control", "8.8.8.8:9051"],
        vec!["sync", "listen", "--onion"],
        vec![
            "sync",
            "listen",
            "--onion",
            "--addr",
            "127.0.0.1:0",
            "--tor-control",
            "127.0.0.1:9051",
        ],
        vec![
            "sync",
            "listen",
            "--addr",
            "127.0.0.1:0",
            "--tor-control",
            "127.0.0.1:9051",
        ],
    ] {
        let out = mini(&a, &[], &args);
        assert!(!out.status.success(), "{args:?}: {}", text(&out));
    }
}
