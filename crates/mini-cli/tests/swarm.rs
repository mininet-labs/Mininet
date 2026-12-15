//! Drives the real `mini` binary: `mini swarm publish | host | fetch` (D-0720)
//! against fake SOCKS5 proxies and in-test misbehaving hosts. The fake proxy is
//! a test fixture, not Tor: this proves wiring, separation of connections,
//! verification and the fail-closed rules, not anonymity.
#![cfg(unix)]

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mini_bearer::{Bearer, Responder, TcpBearer};

const MINI: &str = env!("CARGO_BIN_EXE_mini");
const WIRE_AAD: &[u8] = b"MINI/SWARM1 wire";

fn mini(home: &Path, extra: &[&str], args: &[&str]) -> std::process::Output {
    Command::new(MINI)
        .arg("--home")
        .arg(home)
        .args(extra)
        .args(args)
        .env_remove("MININET_ANON_SOCKS")
        .env_remove("MININET_SWARM_CAPABILITY")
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

/// Pull `"key":"value"` or `"key":number` out of the single-line JSON
/// envelope (no parser needed for these flat fields).
fn field(json: &str, key: &str) -> String {
    let marker = format!("\"{key}\":");
    let start = json
        .find(&marker)
        .unwrap_or_else(|| panic!("{key} in {json}"))
        + marker.len();
    let rest = &json[start..];
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped[..stripped.find('"').unwrap()].to_string()
    } else {
        rest[..rest.find([',', '}']).unwrap()].to_string()
    }
}

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

struct Published {
    manifest_id: String,
    capability: String,
    host_dirs: Vec<PathBuf>,
    plain: Vec<u8>,
    json: String,
}

fn publish(
    dir: &tempfile::TempDir,
    name: &str,
    plain: Vec<u8>,
    data: u32,
    parity: u32,
) -> Published {
    let input = dir.path().join(format!("{name}.in"));
    std::fs::write(&input, &plain).unwrap();
    let out_dir = dir.path().join(format!("{name}-swarm"));
    let home = dir.path().join(format!("{name}-home"));
    let o = mini(
        &home,
        &["--json"],
        &[
            "swarm",
            "publish",
            input.to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--data",
            &data.to_string(),
            "--parity",
            &parity.to_string(),
        ],
    );
    assert!(o.status.success(), "{}", text(&o));
    let json = String::from_utf8(o.stdout).unwrap();
    let hosts: usize = (data + parity) as usize;
    Published {
        manifest_id: field(&json, "manifest_id"),
        capability: field(&json, "capability"),
        host_dirs: (1..=hosts)
            .map(|i| out_dir.join(format!("host-{i}")))
            .collect(),
        plain,
        json,
    }
}

fn free_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

/// A real `mini swarm host` process, ready to accept.
struct Host {
    child: Child,
    addr: SocketAddr,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn real_host(scratch: &Path, name: &str, dir: &Path) -> Host {
    let addr = free_port();
    let home = scratch.join(format!("{name}-host-home"));
    let child = Command::new(MINI)
        .arg("--home")
        .arg(&home)
        .args(["swarm", "host", "--dir"])
        .arg(dir)
        .args(["--addr", &addr.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let up = Instant::now();
    loop {
        if TcpStream::connect(addr).is_ok() {
            break;
        }
        assert!(up.elapsed() < Duration::from_secs(15), "host never came up");
        thread::sleep(Duration::from_millis(50));
    }
    Host { child, addr }
}

/// A host that completes the encrypted handshake, records every decrypted
/// request, and answers with garbage of the requested length (a corrupt
/// piece). It never has any real content.
struct EvilHost {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn evil_host() -> EvilHost {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = requests.clone();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(stream) = conn else { return };
            let log = log.clone();
            thread::spawn(move || {
                let mut b = TcpBearer::from_stream(stream).unwrap();
                let Ok(hello) = b.recv() else { return };
                let (mut c, resp) = Responder::respond_default(&hello).unwrap();
                b.send(&resp).unwrap();
                let Ok(frame) = b.recv() else { return };
                let Ok(plain) = c.open(&frame, WIRE_AAD) else {
                    return;
                };
                log.lock().unwrap().push(plain.clone());
                let max = u32::from_be_bytes(plain[33..37].try_into().unwrap()) as usize;
                let len = max.min(2048);
                let mut header = vec![0u8];
                header.extend_from_slice(&(len as u64).to_be_bytes());
                b.send(&c.seal(&header, WIRE_AAD).unwrap()).unwrap();
                b.send(&c.seal(&vec![0xAB; len], WIRE_AAD).unwrap())
                    .unwrap();
            });
        }
    });
    EvilHost { addr, requests }
}

struct ProxyConn {
    host: String,
    port: u16,
    user: Vec<u8>,
}

struct FakeProxy {
    addr: SocketAddr,
    conns: Arc<Mutex<Vec<ProxyConn>>>,
    /// Every byte the client sent toward any host (still session-encrypted).
    upstream: Arc<Mutex<Vec<u8>>>,
}

fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).unwrap();
    b
}

/// A SOCKS5 proxy that maps the requested *name* to a real loopback address,
/// so peers are given as unresolvable `.onion` names and a direct dial of them
/// cannot succeed.
fn fake_proxy(routes: HashMap<String, SocketAddr>) -> FakeProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(Mutex::new(Vec::new()));
    let upstream = Arc::new(Mutex::new(Vec::new()));
    let (log, capture) = (conns.clone(), upstream.clone());
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { return };
            let (log, capture, routes) = (log.clone(), capture.clone(), routes.clone());
            thread::spawn(move || {
                assert_eq!(read_n(&mut c, 3), [5, 1, 2]);
                c.write_all(&[5, 2]).unwrap();
                let h = read_n(&mut c, 2);
                read_n(&mut c, h[1] as usize);
                let pl = read_n(&mut c, 1);
                let user = read_n(&mut c, pl[0] as usize); // the isolation token is the SOCKS5 password
                c.write_all(&[1, 0]).unwrap();
                let r = read_n(&mut c, 5);
                assert_eq!(&r[..4], &[5, 1, 0, 3], "domain-name CONNECT only");
                let host = String::from_utf8(read_n(&mut c, r[4] as usize)).unwrap();
                let p = read_n(&mut c, 2);
                let port = u16::from_be_bytes([p[0], p[1]]);
                let Some(target) = routes.get(&format!("{host}:{port}")).copied() else {
                    c.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    log.lock().unwrap().push(ProxyConn { host, port, user });
                    return;
                };
                log.lock().unwrap().push(ProxyConn { host, port, user });
                let Ok(up) = TcpStream::connect(target) else {
                    c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    return;
                };
                c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let (mut c2, mut up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                let (mut c3, mut up3) = (c, up);
                thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = c2.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        capture.lock().unwrap().extend_from_slice(&buf[..n]);
                        if up2.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = up2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut up3, &mut c3);
            });
        }
    });
    FakeProxy {
        addr,
        conns,
        upstream,
    }
}

fn name(i: usize) -> String {
    format!("swarmhost{i}.onion:4455")
}

fn routes(addrs: &[SocketAddr]) -> HashMap<String, SocketAddr> {
    addrs
        .iter()
        .enumerate()
        .map(|(i, a)| (name(i + 1), *a))
        .collect()
}

fn peers_args(n: usize) -> Vec<String> {
    (1..=n)
        .flat_map(|i| ["--peer".to_string(), name(i)])
        .collect()
}

struct FetchRun {
    out: std::process::Output,
    out_path: PathBuf,
}

fn fetch(
    scratch: &Path,
    p: &Published,
    proxy: &FakeProxy,
    peers: usize,
    label: &str,
    extra: &[&str],
    capability: Option<&str>,
) -> FetchRun {
    let cap_file = scratch.join(format!("{label}.cap"));
    std::fs::write(&cap_file, capability.unwrap_or(&p.capability)).unwrap();
    let out_path = scratch.join(format!("{label}.out"));
    let home = scratch.join(format!("{label}-fetch-home"));
    let peer_args = peers_args(peers);
    let mut args: Vec<&str> = vec![
        "swarm",
        "fetch",
        "--manifest",
        &p.manifest_id,
        "--capability-file",
        cap_file.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
    ];
    args.extend(peer_args.iter().map(String::as_str));
    args.extend_from_slice(extra);
    let out = mini(
        &home,
        &["--anon-socks", &proxy.addr.to_string(), "--json"],
        &args,
    );
    FetchRun { out, out_path }
}

fn assert_no_key(p: &Published, haystacks: &[(&str, Vec<u8>)]) {
    let raw = unhex(&p.capability["mnswarm-cap1-".len()..]);
    let hexed = p.capability.as_bytes()["mnswarm-cap1-".len()..].to_vec();
    for (what, bytes) in haystacks {
        assert!(
            !bytes.windows(32).any(|w| w == raw.as_slice()),
            "raw key found in {what}"
        );
        assert!(
            !bytes.windows(64).any(|w| w == hexed.as_slice()),
            "hex key found in {what}"
        );
        assert!(
            !bytes
                .windows(p.capability.len())
                .any(|w| w == p.capability.as_bytes()),
            "capability string found in {what}"
        );
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn dir_bytes(dirs: &[PathBuf]) -> Vec<(&'static str, Vec<u8>)> {
    let mut all = Vec::new();
    for d in dirs {
        for e in std::fs::read_dir(d).unwrap() {
            all.push(("a host file", std::fs::read(e.unwrap().path()).unwrap()));
        }
    }
    all
}

#[test]
fn publish_then_fetch_over_separate_proxied_connections_is_byte_identical() {
    let dir = tempfile::tempdir().unwrap();
    // 2.5 MiB: three ciphertext chunks, so two groups at 2-of-3.
    let p = publish(&dir, "e2e", noise(2_621_440, 7), 2, 1);
    // Placement: no host holds `data` pieces of a group.
    assert!(
        field(&p.json, "max_pieces_per_host_per_group")
            .parse::<u32>()
            .unwrap()
            < 2
    );
    assert_eq!(field(&p.json, "groups"), "2");
    let hosts: Vec<Host> = p
        .host_dirs
        .iter()
        .enumerate()
        .map(|(i, d)| real_host(dir.path(), &format!("h{i}"), d))
        .collect();
    let proxy = fake_proxy(routes(&hosts.iter().map(|h| h.addr).collect::<Vec<_>>()));
    let run = fetch(dir.path(), &p, &proxy, 3, "e2e", &[], None);
    let o = &run.out;
    assert!(o.status.success(), "{}", text(o));
    assert_eq!(std::fs::read(&run.out_path).unwrap(), p.plain);
    let json = String::from_utf8_lossy(&o.stdout).to_string();
    assert_eq!(field(&json, "bytes"), "2621440");
    assert_eq!(field(&json, "anonymous_route"), "true");

    // Every request was its own proxy connection, with its own isolation token.
    let conns = proxy.conns.lock().unwrap();
    assert_eq!(conns.len().to_string(), field(&json, "requests"));
    assert!(
        conns.len() >= 5,
        "manifest plus at least two groups of two pieces"
    );
    let tokens: HashSet<&Vec<u8>> = conns.iter().map(|c| &c.user).collect();
    assert_eq!(tokens.len(), conns.len(), "an isolation token was reused");
    assert!(conns.iter().all(|c| !c.user.is_empty()));
    // The proxy was always handed names, never an address, and pieces came
    // from every host.
    let seen: HashSet<String> = conns
        .iter()
        .map(|c| format!("{}:{}", c.host, c.port))
        .collect();
    assert_eq!(seen, (1..=3).map(name).collect::<HashSet<_>>());
    drop(conns);

    // The key never reached a host: not in their stored files, not in anything
    // the fetcher sent (session-encrypted, so this is weak evidence), not in
    // the fetcher's own output.
    let mut hay = dir_bytes(&p.host_dirs);
    hay.push((
        "bytes sent toward hosts",
        proxy.upstream.lock().unwrap().clone(),
    ));
    hay.push(("fetch output", text(o).into_bytes()));
    assert_no_key(&p, &hay);
}

#[test]
fn a_host_that_withholds_everything_is_decoded_around() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "wh", noise(600_000, 11), 2, 1);
    // Host 3 serves an empty directory: it withholds every piece.
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let h1 = real_host(dir.path(), "a", &p.host_dirs[0]);
    let h2 = real_host(dir.path(), "b", &p.host_dirs[1]);
    let h3 = real_host(dir.path(), "c", &empty);
    let proxy = fake_proxy(routes(&[h1.addr, h2.addr, h3.addr]));
    let run = fetch(dir.path(), &p, &proxy, 3, "wh", &[], None);
    assert!(run.out.status.success(), "{}", text(&run.out));
    assert_eq!(std::fs::read(&run.out_path).unwrap(), p.plain);
    let json = String::from_utf8_lossy(&run.out.stdout).to_string();
    assert!(
        field(&json, "missing").parse::<u32>().unwrap() >= 1,
        "{json}"
    );
}

#[test]
fn a_host_serving_corrupt_pieces_is_discarded_and_others_are_asked() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "bad", noise(600_000, 13), 2, 1);
    let evil = evil_host();
    let h2 = real_host(dir.path(), "b", &p.host_dirs[1]);
    let h3 = real_host(dir.path(), "c", &p.host_dirs[2]);
    // The corrupt host is listed first, so it is asked for the manifest and
    // for its planned piece before anyone else.
    let proxy = fake_proxy(routes(&[evil.addr, h2.addr, h3.addr]));
    let run = fetch(dir.path(), &p, &proxy, 3, "bad", &[], None);
    assert!(run.out.status.success(), "{}", text(&run.out));
    assert_eq!(std::fs::read(&run.out_path).unwrap(), p.plain);
    let json = String::from_utf8_lossy(&run.out.stdout).to_string();
    assert!(
        field(&json, "corrupt_rejected").parse::<u32>().unwrap() >= 1,
        "{json}"
    );
    // What the host saw: request type, a piece id and a length. No key.
    let seen = evil.requests.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|r| r.len() == 37 && r[0] == 1));
    let joined: Vec<u8> = seen.iter().flatten().copied().collect();
    assert_no_key(&p, &[("evil host's decrypted requests", joined)]);
}

#[test]
fn fewer_than_k_reachable_pieces_fails_cleanly_with_no_output() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "low", noise(300_000, 17), 2, 1);
    // Only one host exists: one piece per group is below k = 2.
    let h1 = real_host(dir.path(), "a", &p.host_dirs[0]);
    let proxy = fake_proxy(routes(&[h1.addr]));
    let run = fetch(dir.path(), &p, &proxy, 1, "low", &[], None);
    assert!(!run.out.status.success(), "{}", text(&run.out));
    assert!(
        text(&run.out).contains("verified pieces"),
        "{}",
        text(&run.out)
    );
    assert!(!run.out_path.exists());
    let strays = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains("swarm-partial"));
    assert!(!strays, "a partial output file was left behind");
}

#[test]
fn a_wrong_capability_fails_authentication_and_prints_no_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "key", noise(300_000, 19), 2, 1);
    let hosts: Vec<Host> = p
        .host_dirs
        .iter()
        .enumerate()
        .map(|(i, d)| real_host(dir.path(), &format!("h{i}"), d))
        .collect();
    let proxy = fake_proxy(routes(&hosts.iter().map(|h| h.addr).collect::<Vec<_>>()));
    let wrong = format!("mnswarm-cap1-{}", "ab".repeat(32));
    let run = fetch(dir.path(), &p, &proxy, 3, "key", &[], Some(&wrong));
    assert!(!run.out.status.success(), "{}", text(&run.out));
    assert!(
        text(&run.out).contains("did not authenticate"),
        "{}",
        text(&run.out)
    );
    assert!(!run.out_path.exists());
    // A malformed capability is refused before any connection is made.
    let before = proxy.conns.lock().unwrap().len();
    let run = fetch(
        dir.path(),
        &p,
        &proxy,
        3,
        "junk",
        &[],
        Some("not-a-capability"),
    );
    assert!(!run.out.status.success());
    assert_eq!(proxy.conns.lock().unwrap().len(), before);
}

#[test]
fn a_manifest_with_a_lying_payload_digest_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "lie", noise(300_000, 23), 2, 1);
    // Act as the publisher: decrypt the manifest with the capability (the
    // format is documented in swarm.rs), change its tag, re-seal, store.
    let key = unhex(&p.capability["mnswarm-cap1-".len()..]);
    let manifest_key = mini_crypto::KdfSuite::DEFAULT
        .derive_aead_key(
            None,
            &key,
            b"MINI/SWARM1 manifest-key",
            mini_crypto::AeadSuite::DEFAULT,
        )
        .unwrap();
    let nonce = mini_crypto::AeadNonce::from_bytes(&[0u8; 12]).unwrap();
    let blob = std::fs::read(p.host_dirs[0].join(&p.manifest_id)).unwrap();
    let json = manifest_key
        .decrypt(&nonce, &blob, b"MINI/SWARM1 manifest")
        .unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    value["tag"] = serde_json::Value::String("00".repeat(32));
    let forged = manifest_key
        .encrypt(
            &nonce,
            &serde_json::to_vec(&value).unwrap(),
            b"MINI/SWARM1 manifest",
        )
        .unwrap();
    let forged_id = blake3::hash(&forged).to_hex().to_string();
    for d in &p.host_dirs {
        std::fs::write(d.join(&forged_id), &forged).unwrap();
    }
    let hosts: Vec<Host> = p
        .host_dirs
        .iter()
        .enumerate()
        .map(|(i, d)| real_host(dir.path(), &format!("h{i}"), d))
        .collect();
    let proxy = fake_proxy(routes(&hosts.iter().map(|h| h.addr).collect::<Vec<_>>()));
    let lying = Published {
        manifest_id: forged_id,
        capability: p.capability.clone(),
        host_dirs: p.host_dirs.clone(),
        plain: p.plain.clone(),
        json: String::new(),
    };
    let run = fetch(dir.path(), &lying, &proxy, 3, "lie", &[], None);
    assert!(!run.out.status.success(), "{}", text(&run.out));
    assert!(
        text(&run.out).contains("whole-payload check failed"),
        "{}",
        text(&run.out)
    );
    assert!(!run.out_path.exists());
    // The honest manifest still works with the same hosts.
    let run = fetch(dir.path(), &p, &proxy, 3, "honest", &[], None);
    assert!(run.out.status.success(), "{}", text(&run.out));
}

#[test]
fn oversized_manifests_and_payloads_over_the_reader_limit_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "big", noise(300_000, 29), 2, 1);
    // A "manifest" blob of 2 MiB stored under its own hash id.
    let huge = noise(2 * 1024 * 1024, 31);
    let huge_id = blake3::hash(&huge).to_hex().to_string();
    let shelf = dir.path().join("shelf");
    std::fs::create_dir_all(&shelf).unwrap();
    std::fs::write(shelf.join(&huge_id), &huge).unwrap();
    let h1 = real_host(dir.path(), "a", &shelf);
    let proxy = fake_proxy(routes(&[h1.addr]));
    let oversized = Published {
        manifest_id: huge_id,
        capability: p.capability.clone(),
        host_dirs: vec![shelf],
        plain: Vec::new(),
        json: String::new(),
    };
    let run = fetch(dir.path(), &oversized, &proxy, 1, "huge", &[], None);
    assert!(!run.out.status.success(), "{}", text(&run.out));
    assert!(
        text(&run.out).contains("no peer returned the manifest"),
        "{}",
        text(&run.out)
    );
    assert!(!run.out_path.exists());

    // A real manifest whose payload is over the reader's --max-bytes.
    let hosts: Vec<Host> = p
        .host_dirs
        .iter()
        .enumerate()
        .map(|(i, d)| real_host(dir.path(), &format!("g{i}"), d))
        .collect();
    let proxy = fake_proxy(routes(&hosts.iter().map(|h| h.addr).collect::<Vec<_>>()));
    let run = fetch(
        dir.path(),
        &p,
        &proxy,
        3,
        "limit",
        &["--max-bytes", "1000"],
        None,
    );
    assert!(!run.out.status.success(), "{}", text(&run.out));
    assert!(
        text(&run.out).contains("larger than the allowed limit"),
        "{}",
        text(&run.out)
    );
    assert!(!run.out_path.exists());
}

#[test]
fn a_dead_proxy_fails_closed_and_nothing_dials_a_host_directly() {
    let dir = tempfile::tempdir().unwrap();
    let p = publish(&dir, "dead", noise(100_000, 37), 2, 1);
    // A "host" that counts any direct connection.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap();
    let direct = Arc::new(AtomicUsize::new(0));
    let c = direct.clone();
    thread::spawn(move || {
        for _ in l.incoming() {
            c.fetch_add(1, Ordering::SeqCst);
        }
    });
    let dead = free_port();
    let cap_file = dir.path().join("cap");
    std::fs::write(&cap_file, &p.capability).unwrap();
    let out_path = dir.path().join("dead.out");
    let home = dir.path().join("fh");
    let out = mini(
        &home,
        &["--anon-socks", &dead.to_string()],
        &[
            "swarm",
            "fetch",
            "--manifest",
            &p.manifest_id,
            "--capability-file",
            cap_file.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--peer",
            &target.to_string(),
        ],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(!out_path.exists());
    // Without any proxy the command refuses rather than dialing the peer.
    let out = mini(
        &home,
        &[],
        &[
            "swarm",
            "fetch",
            "--manifest",
            &p.manifest_id,
            "--capability-file",
            cap_file.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--peer",
            &target.to_string(),
        ],
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("--anon-socks"), "{}", text(&out));
    thread::sleep(Duration::from_millis(300));
    assert_eq!(direct.load(Ordering::SeqCst), 0, "a direct dial happened");
}

#[test]
fn publish_places_every_piece_on_a_different_host_and_refuses_unsafe_settings() {
    let dir = tempfile::tempdir().unwrap();
    // 3-of-5 over 5 hosts: each host holds one piece per group.
    let p = publish(&dir, "place", noise(3_500_000, 41), 3, 2);
    assert_eq!(field(&p.json, "max_pieces_per_host_per_group"), "1");
    // No host directory alone can rebuild the file: a fetch from any single
    // host fails.
    let h = real_host(dir.path(), "solo", &p.host_dirs[0]);
    let proxy = fake_proxy(routes(&[h.addr]));
    let run = fetch(dir.path(), &p, &proxy, 1, "solo", &[], None);
    assert!(!run.out.status.success(), "{}", text(&run.out));
    // k = 1 (plain replication) and too few hosts are refused.
    let input = dir.path().join("x");
    std::fs::write(&input, b"x").unwrap();
    for (data, parity, hosts, label) in [("1", "2", "3", "k1"), ("3", "2", "4", "few")] {
        let o = mini(
            &dir.path().join("ph"),
            &[],
            &[
                "swarm",
                "publish",
                input.to_str().unwrap(),
                "--out",
                dir.path().join(label).to_str().unwrap(),
                "--data",
                data,
                "--parity",
                parity,
                "--hosts",
                hosts,
            ],
        );
        assert!(!o.status.success(), "{label}: {}", text(&o));
    }
}
