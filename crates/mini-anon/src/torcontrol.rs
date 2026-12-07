//! A narrow Tor control-port client for an **already running** Tor.
//!
//! Why this exists: on a system that owns the network through its own Tor (the
//! Tails case: a firewall that lets only Tor's user out, and a system Tor that
//! already listens for SOCKS), spawning a second pinned `tor` as an ordinary
//! user cannot work. The node then needs two things from the system Tor and
//! nothing else: (1) to know it has bootstrapped, and (2) to create one
//! ephemeral v3 onion service forwarding to the node's loopback listener.
//!
//! This module speaks exactly those. It is **not** a general control client:
//!
//! * There is no "send this text" entry point. Each operation is a typed
//!   method that builds its own fixed command line from validated fields, so
//!   the set of things this process can ask Tor to do is fixed at compile time
//!   (`AUTHENTICATE`, `GETINFO status/bootstrap-phase`, `GETINFO version`,
//!   `ADD_ONION`) and nothing else can be assembled from caller bytes.
//! * The control address must be loopback; anything else is refused before a
//!   socket is created.
//! * Replies are bounded in line length and line count; data (`250+`) and
//!   asynchronous (`6xx`) replies are refused rather than interpreted.
//! * The onion service is created with `DiscardPK` and without `Detach`: Tor
//!   never returns the service's private key, and the service disappears when
//!   this connection closes, so a node that dies leaves no hidden service
//!   behind and nothing persistent to recover from a stopped machine.
//! * One service per connection.
//!
//! What this does NOT protect: a cookie that authenticates to an unfiltered
//! control port gives whoever holds it full control of that Tor. Prefer a
//! filtered control port (Tails ships one); this client's typed requests limit
//! what *this code* sends, not what a compromised process could do with the
//! cookie file it was given. Unaudited; not tested against a live Tor here.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
use std::time::Instant;

use crate::error::{AnonError, Result};
use crate::onion::OnionV3Endpoint;

/// Longest reply line accepted.
const MAX_LINE: usize = 4096;
/// Most lines in one reply.
const MAX_REPLY_LINES: usize = 32;
/// Tor's control cookie is exactly this long.
pub const COOKIE_LEN: usize = 32;

fn io(e: impl std::fmt::Display) -> AnonError {
    AnonError::Io(e.to_string())
}

/// How to authenticate to the control port.
#[derive(Clone)]
pub enum ControlAuth {
    /// No credentials (a filtered or unauthenticated loopback control port).
    Null,
    /// Tor's 32-byte cookie, sent hex-encoded.
    Cookie([u8; COOKIE_LEN]),
}

impl std::fmt::Debug for ControlAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print cookie bytes.
        match self {
            ControlAuth::Null => f.write_str("ControlAuth::Null"),
            ControlAuth::Cookie(_) => f.write_str("ControlAuth::Cookie(..)"),
        }
    }
}

impl ControlAuth {
    /// Read a cookie file. Exactly 32 bytes; anything else is refused (and a
    /// huge or endless file is never read past the limit).
    pub fn cookie_from_file(path: &std::path::Path) -> Result<Self> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(io)?
            .take(COOKIE_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let cookie: [u8; COOKIE_LEN] = bytes.try_into().map_err(|_| AnonError::Malformed)?;
        Ok(ControlAuth::Cookie(cookie))
    }
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

/// A live, authenticated control connection. Dropping it closes the socket,
/// which makes Tor remove the onion service this connection created.
pub struct TorControl {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    onion_created: bool,
    /// Absolute budget for one request/response round trip.
    timeout: Duration,
}

/// A handle that can close the control connection **without** the lock that
/// guards the [`TorControl`] itself, so a shutdown is never stuck behind a
/// round trip in progress: closing the socket makes the outstanding read
/// return at once, and Tor removes the onion service.
pub struct ControlCloser(TcpStream);

impl ControlCloser {
    /// Close the connection now.
    pub fn close(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

impl std::fmt::Debug for TorControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorControl").finish_non_exhaustive()
    }
}

impl TorControl {
    /// Connect to a loopback control port and authenticate.
    pub fn connect(addr: SocketAddr, auth: &ControlAuth, timeout: Duration) -> Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(AnonError::CapabilityDenied);
        }
        let stream = TcpStream::connect_timeout(&addr, timeout).map_err(io)?;
        stream.set_read_timeout(Some(timeout)).map_err(io)?;
        stream.set_write_timeout(Some(timeout)).map_err(io)?;
        let writer = stream.try_clone().map_err(io)?;
        let mut control = Self {
            reader: BufReader::new(stream),
            writer,
            onion_created: false,
            timeout,
        };
        let command = match auth {
            ControlAuth::Null => "AUTHENTICATE\r\n".to_string(),
            ControlAuth::Cookie(cookie) => {
                let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
                format!("AUTHENTICATE {hex}\r\n")
            }
        };
        control.expect_ok(&command)?;
        Ok(control)
    }

    /// A lock-free handle for closing this connection (see [`ControlCloser`]).
    pub fn closer(&self) -> Result<ControlCloser> {
        Ok(ControlCloser(self.writer.try_clone().map_err(io)?))
    }

    /// Cheap liveness check on the connection and on Tor itself.
    pub fn ping(&mut self) -> Result<()> {
        let reply = self.round_trip("GETINFO version\r\n")?;
        if reply.code == 250 {
            Ok(())
        } else {
            Err(io("tor refused a version query"))
        }
    }

    /// Tor's own bootstrap progress, 0 to 100.
    pub fn bootstrap_progress(&mut self) -> Result<u8> {
        let reply = self.round_trip("GETINFO status/bootstrap-phase\r\n")?;
        if reply.code != 250 {
            return Err(io("tor refused a bootstrap query"));
        }
        reply
            .lines
            .iter()
            .find_map(|l| parse_progress(l))
            .ok_or(AnonError::Malformed)
    }

    /// Create **one** ephemeral v3 onion service forwarding `virtual_port` to
    /// the node's loopback listener on `target_port`, and return its endpoint.
    /// The private key is discarded by Tor; the service lasts as long as this
    /// connection.
    pub fn add_onion(&mut self, virtual_port: u16, target_port: u16) -> Result<OnionV3Endpoint> {
        if self.onion_created || virtual_port == 0 || target_port == 0 {
            return Err(AnonError::CapabilityDenied);
        }
        let command = format!(
            "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port={virtual_port},127.0.0.1:{target_port}\r\n"
        );
        let reply = self.round_trip(&command)?;
        if reply.code != 250 {
            return Err(io("tor refused to create the onion service"));
        }
        // A key coming back would mean DiscardPK was not honoured: refuse it
        // rather than hold a long-term secret we did not ask for.
        if reply.lines.iter().any(|l| l.starts_with("PrivateKey=")) {
            return Err(AnonError::Malformed);
        }
        let id = reply
            .lines
            .iter()
            .find_map(|l| l.strip_prefix("ServiceID="))
            .ok_or(AnonError::Malformed)?;
        let endpoint = OnionV3Endpoint::parse(id, virtual_port)?;
        self.onion_created = true;
        Ok(endpoint)
    }

    /// Close the connection now (removing the onion service it created). The
    /// connection is also closed on drop; this is for a holder that is shared
    /// and cannot be dropped until every clone is gone.
    pub fn close(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }

    fn expect_ok(&mut self, command: &str) -> Result<()> {
        let reply = self.round_trip(command)?;
        if reply.code == 250 {
            Ok(())
        } else {
            Err(io(format!(
                "tor control refused the request ({})",
                reply.code
            )))
        }
    }

    fn round_trip(&mut self, command: &str) -> Result<Reply> {
        // One absolute deadline for the whole exchange: a peer that dribbles
        // bytes just inside the per-read timeout cannot hold this open.
        let deadline = Instant::now() + self.timeout;
        self.writer.write_all(command.as_bytes()).map_err(io)?;
        self.writer.flush().map_err(io)?;
        self.read_reply(deadline)
    }

    /// Read one `\n`-terminated line of at most [`MAX_LINE`] bytes, giving up at
    /// `deadline` however the bytes arrive.
    fn read_line(&mut self, deadline: Instant) -> Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| io("tor control reply timed out"))?;
            self.reader
                .get_ref()
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                .map_err(io)?;
            let available = match self.reader.fill_buf() {
                Ok([]) => return Err(io("tor control connection closed")),
                Ok(bytes) => bytes,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(io("tor control reply timed out"));
                }
                Err(e) => return Err(io(e)),
            };
            let (take, done) = match available.iter().position(|b| *b == b'\n') {
                Some(i) => (i + 1, true),
                None => (available.len(), false),
            };
            line.extend_from_slice(&available[..take]);
            self.reader.consume(take);
            if line.len() > MAX_LINE {
                return Err(AnonError::LimitExceeded);
            }
            if done {
                return Ok(line);
            }
        }
    }

    fn read_reply(&mut self, deadline: Instant) -> Result<Reply> {
        let mut lines = Vec::new();
        let mut code = None;
        loop {
            if lines.len() >= MAX_REPLY_LINES {
                return Err(AnonError::LimitExceeded);
            }
            let raw = self.read_line(deadline)?;
            let mut line: &[u8] = &raw;
            while let [rest @ .., b'\r' | b'\n'] = line {
                line = rest;
            }
            // The header is judged as bytes, so a multibyte character in the
            // first four bytes is a malformed reply, never a slicing panic.
            let [d0, d1, d2, sep, rest @ ..] = line else {
                return Err(AnonError::Malformed);
            };
            if ![*d0, *d1, *d2].iter().all(u8::is_ascii_digit) {
                return Err(AnonError::Malformed);
            }
            let this =
                u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0');
            // Asynchronous events are never subscribed to; refuse rather than
            // guess at them.
            if (600..700).contains(&this) {
                return Err(AnonError::Malformed);
            }
            if *code.get_or_insert(this) != this {
                return Err(AnonError::Malformed);
            }
            let rest = std::str::from_utf8(rest)
                .map_err(|_| AnonError::Malformed)?
                .to_string();
            lines.push(rest);
            match sep {
                b' ' => return Ok(Reply { code: this, lines }),
                b'-' => {}
                // `+` introduces a data block, which no request here asks for.
                _ => return Err(AnonError::Malformed),
            }
        }
    }
}

impl Drop for TorControl {
    fn drop(&mut self) {
        // Closing the socket removes the (non-detached) onion service.
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
    }
}

/// `status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done ...`
fn parse_progress(line: &str) -> Option<u8> {
    let value = line
        .strip_prefix("status/bootstrap-phase=")?
        .split_whitespace()
        .find_map(|w| w.strip_prefix("PROGRESS="))?;
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u16 = value.parse().ok()?;
    (n <= 100).then_some(n as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const T: Duration = Duration::from_secs(5);

    fn service_id() -> String {
        let host = OnionV3Endpoint::from_public_key([4; 32], 80)
            .unwrap()
            .hostname();
        host.strip_suffix(".onion").unwrap_or(&host).to_string()
    }

    /// A fake control port: for each `(expect_prefix, reply)` it reads one
    /// command line, asserts its prefix, and writes the reply. It returns the
    /// commands it saw.
    fn fake(script: Vec<(&'static str, String)>) -> (SocketAddr, thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut seen = Vec::new();
            for (prefix, reply) in script {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                assert!(line.starts_with(prefix), "{line:?} vs {prefix:?}");
                seen.push(line.trim_end().to_string());
                writer.write_all(reply.as_bytes()).unwrap();
            }
            seen
        });
        (addr, handle)
    }

    fn ok() -> String {
        "250 OK\r\n".to_string()
    }

    #[test]
    fn authenticates_reports_bootstrap_and_creates_one_ephemeral_service() {
        let id = service_id();
        let (addr, server) = fake(vec![
            ("AUTHENTICATE", ok()),
            (
                "GETINFO status/bootstrap-phase",
                "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n"
                    .to_string(),
            ),
            (
                "ADD_ONION",
                format!("250-ServiceID={id}\r\n250 OK\r\n"),
            ),
            ("GETINFO version", "250-version=0.4.8.0\r\n250 OK\r\n".to_string()),
        ]);
        let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
        assert_eq!(control.bootstrap_progress().unwrap(), 100);
        let endpoint = control.add_onion(80, 4321).unwrap();
        assert_eq!(endpoint.hostname(), format!("{id}.onion"));
        // Only one service per connection.
        assert_eq!(
            control.add_onion(80, 4321).err(),
            Some(AnonError::CapabilityDenied)
        );
        control.ping().unwrap();
        drop(control);
        let seen = server.join().unwrap();
        assert_eq!(seen[0], "AUTHENTICATE");
        assert_eq!(
            seen[2],
            "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=80,127.0.0.1:4321"
        );
        // No Detach flag: the service must not outlive the connection.
        assert!(!seen[2].contains("Detach"));
    }

    #[test]
    fn a_cookie_is_sent_hex_encoded_and_never_printed() {
        let cookie = [0xabu8; COOKIE_LEN];
        let (addr, server) = fake(vec![("AUTHENTICATE", ok())]);
        let auth = ControlAuth::Cookie(cookie);
        assert!(!format!("{auth:?}").contains("ab"));
        TorControl::connect(addr, &auth, T).unwrap();
        let seen = server.join().unwrap();
        assert_eq!(seen[0], format!("AUTHENTICATE {}", "ab".repeat(COOKIE_LEN)));
    }

    #[test]
    fn cookie_files_must_be_exactly_32_bytes() {
        let dir = std::env::temp_dir().join(format!("mini-anon-cookie-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good");
        std::fs::write(&good, [7u8; COOKIE_LEN]).unwrap();
        assert!(matches!(
            ControlAuth::cookie_from_file(&good).unwrap(),
            ControlAuth::Cookie(c) if c == [7u8; COOKIE_LEN]
        ));
        for (name, len) in [("short", 31usize), ("long", 33), ("huge", 100_000)] {
            let p = dir.join(name);
            std::fs::write(&p, vec![1u8; len]).unwrap();
            assert!(ControlAuth::cookie_from_file(&p).is_err(), "{name}");
        }
        assert!(ControlAuth::cookie_from_file(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_non_loopback_control_address_is_refused_before_any_socket() {
        let addr: SocketAddr = "203.0.113.5:9051".parse().unwrap();
        assert_eq!(
            TorControl::connect(addr, &ControlAuth::Null, T).err(),
            Some(AnonError::CapabilityDenied)
        );
    }

    #[test]
    fn a_refused_authentication_is_an_error() {
        let (addr, server) = fake(vec![(
            "AUTHENTICATE",
            "515 Authentication failed\r\n".into(),
        )]);
        assert!(TorControl::connect(addr, &ControlAuth::Null, T).is_err());
        server.join().unwrap();
    }

    #[test]
    fn hostile_replies_are_refused_not_interpreted() {
        let id = service_id();
        let cases: Vec<(&str, String)> = vec![
            // A returned private key means DiscardPK was ignored.
            (
                "ADD_ONION",
                format!("250-ServiceID={id}\r\n250-PrivateKey=ED25519-V3:AAAA\r\n250 OK\r\n"),
            ),
            // Not a valid onion id.
            ("ADD_ONION", "250-ServiceID=notanonion\r\n250 OK\r\n".into()),
            // No ServiceID line at all.
            ("ADD_ONION", "250 OK\r\n".into()),
            // Tor said no.
            ("ADD_ONION", "512 Bad arguments\r\n".into()),
            // A data block, an async event, and a mixed-code reply.
            ("ADD_ONION", "250+data\r\nline\r\n.\r\n250 OK\r\n".into()),
            ("ADD_ONION", "650 CIRC 1 BUILT\r\n".into()),
            ("ADD_ONION", format!("250-ServiceID={id}\r\n512 oops\r\n")),
            // Garbage framing.
            ("ADD_ONION", "ok\r\n".into()),
            ("ADD_ONION", "2x0 OK\r\n".into()),
        ];
        for (n, (prefix, reply)) in cases.into_iter().enumerate() {
            let (addr, server) = fake(vec![("AUTHENTICATE", ok()), (prefix, reply)]);
            let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
            assert!(control.add_onion(80, 4000).is_err(), "case {n}");
            drop(control);
            server.join().unwrap();
        }
    }

    #[test]
    fn oversized_lines_and_replies_are_bounded() {
        let long = format!("250-{}\r\n250 OK\r\n", "x".repeat(MAX_LINE + 10));
        let (addr, server) = fake(vec![("AUTHENTICATE", ok()), ("GETINFO version", long)]);
        let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
        assert_eq!(control.ping().err(), Some(AnonError::LimitExceeded));
        drop(control);
        server.join().unwrap();

        let many: String = (0..MAX_REPLY_LINES + 1)
            .map(|_| "250-a\r\n".to_string())
            .collect::<String>()
            + "250 OK\r\n";
        let (addr, server) = fake(vec![("AUTHENTICATE", ok()), ("GETINFO version", many)]);
        let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
        assert_eq!(control.ping().err(), Some(AnonError::LimitExceeded));
        drop(control);
        server.join().unwrap();
    }

    #[test]
    fn a_multibyte_reply_header_is_malformed_not_a_panic() {
        for reply in [
            "25\u{e9}\r\n",
            "\u{e9}50 OK\r\n",
            "250\u{e9}OK\r\n",
            "\r\n",
            "25\r\n",
        ] {
            let (addr, server) = fake(vec![
                ("AUTHENTICATE", ok()),
                ("GETINFO version", reply.to_string()),
            ]);
            let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
            assert!(control.ping().is_err(), "{reply:?}");
            drop(control);
            server.join().unwrap();
        }
    }

    #[test]
    fn a_dribbled_reply_hits_the_absolute_deadline() {
        // Each byte arrives well inside the per-read budget, but the whole reply
        // takes far longer than the round-trip budget.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            for b in b"250 OK\r\n" {
                if stream.write_all(&[*b]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(60));
            }
        });
        let started = Instant::now();
        let result = TorControl::connect(addr, &ControlAuth::Null, Duration::from_millis(150));
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "{:?}",
            started.elapsed()
        );
        let _ = server.join();
    }

    #[test]
    fn the_closer_interrupts_a_round_trip_in_progress_without_the_lock() {
        let (addr, server) = fake(vec![("AUTHENTICATE", ok())]);
        let mut control =
            TorControl::connect(addr, &ControlAuth::Null, Duration::from_secs(30)).unwrap();
        let closer = control.closer().unwrap();
        server.join().unwrap(); // the fake never answers the ping below
        let started = Instant::now();
        let ping = thread::spawn(move || control.ping().is_err());
        thread::sleep(Duration::from_millis(150));
        closer.close();
        assert!(ping.join().unwrap());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_closed_connection_fails_the_next_ping() {
        let (addr, server) = fake(vec![("AUTHENTICATE", ok())]);
        let mut control = TorControl::connect(addr, &ControlAuth::Null, T).unwrap();
        server.join().unwrap();
        assert!(control.ping().is_err());
    }

    #[test]
    fn bootstrap_progress_parsing_is_strict() {
        assert_eq!(
            parse_progress("status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 TAG=x"),
            Some(45)
        );
        assert_eq!(
            parse_progress("status/bootstrap-phase=NOTICE PROGRESS=101"),
            None
        );
        assert_eq!(
            parse_progress("status/bootstrap-phase=NOTICE PROGRESS="),
            None
        );
        assert_eq!(
            parse_progress("status/bootstrap-phase=NOTICE PROGRESS=-1"),
            None
        );
        assert_eq!(
            parse_progress("status/bootstrap-phase=NOTICE PROGRESS=1000"),
            None
        );
        assert_eq!(parse_progress("other=NOTICE PROGRESS=5"), None);
    }
}
