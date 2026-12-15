//! Optional anonymous (SOCKS5) transport for the outbound `mini` dials.
//!
//! Off by default: every command then dials exactly as before. When the owner
//! passes `--anon-socks HOST:PORT` (or sets `MININET_ANON_SOCKS`, e.g. the
//! system Tor on Tails, `127.0.0.1:9050`), the process is in *anonymous mode*:
//!
//! * the proxy address must be loopback; anything else is refused;
//! * every outbound dial goes through the proxy by **domain name** (the proxy
//!   resolves it, `.onion` included; this process never resolves the target),
//!   using the one `mini-anon` SOCKS5 client rather than a second one;
//! * there is **no fallback** to a direct connection: a refused, dead, hung or
//!   misbehaving proxy is an error, and the command stops;
//! * a command that would listen on a non-loopback address is refused instead
//!   of exposing a direct listener;
//! * a malformed flag or variable is an error, never a silent direct dial.
//!
//! This is not an anonymity claim. Tor itself is not audited here, the proxy is
//! trusted, timing and volume remain visible to it and to the peer, and the
//! encrypted session still carries the owner's identity roots to the peer: it
//! hides the network address, not who is talking.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::RwLock;
use std::time::Duration;

use mini_diag::{ConnectOutcome, Event, SyncRoute};

use crate::error::{CliError, Result};

/// Environment variable naming the loopback SOCKS5 proxy (same meaning as
/// `--anon-socks`; the flag wins).
pub const ENV_SOCKS: &str = "MININET_ANON_SOCKS";

/// Longest a proxied dial (proxy connect plus negotiation, which includes the
/// circuit to the target) may take.
const ANON_DIAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Optional override (whole seconds, 1..=300) of the proxied-dial limit.
pub const ENV_DIAL_TIMEOUT: &str = "MININET_ANON_DIAL_TIMEOUT_SECS";

static MODE: RwLock<Option<(SocketAddr, Duration)>> = RwLock::new(None);

/// Validate a proxy address: a numeric loopback `IP:port`, port non-zero.
pub fn parse_proxy(text: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = text.trim().parse().map_err(|_| {
        CliError::Usage("--anon-socks needs a numeric loopback address like 127.0.0.1:9050".into())
    })?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(CliError::Usage(
            "--anon-socks must be a loopback address with a non-zero port; a remote proxy is refused"
                .into(),
        ));
    }
    Ok(addr)
}

/// Set (or clear) the process-wide mode for this invocation. `flag` is the
/// `--anon-socks` value if given; otherwise the environment variable is used.
pub fn configure(flag: Option<String>) -> Result<()> {
    let chosen = match flag {
        Some(v) => Some(v),
        None => std::env::var(ENV_SOCKS).ok().filter(|v| !v.is_empty()),
    };
    let parsed = chosen.as_deref().map(parse_proxy).transpose()?;
    let timeout = match std::env::var(ENV_DIAL_TIMEOUT) {
        Ok(v) if !v.is_empty() => {
            let secs: u64 = v
                .trim()
                .parse()
                .ok()
                .filter(|s| (1..=300).contains(s))
                .ok_or_else(|| {
                    CliError::Usage(format!(
                        "{ENV_DIAL_TIMEOUT} must be whole seconds, 1 to 300"
                    ))
                })?;
            Duration::from_secs(secs)
        }
        _ => ANON_DIAL_TIMEOUT,
    };
    set_mode(parsed.map(|p| (p, timeout)));
    Ok(())
}

fn set_mode(mode: Option<(SocketAddr, Duration)>) {
    *MODE.write().unwrap_or_else(|p| p.into_inner()) = mode;
}

/// The proxy, when anonymous mode is on.
pub fn proxy() -> Option<SocketAddr> {
    MODE.read()
        .unwrap_or_else(|p| p.into_inner())
        .map(|(p, _)| p)
}

fn dial_timeout() -> Duration {
    MODE.read()
        .unwrap_or_else(|p| p.into_inner())
        .map_or(ANON_DIAL_TIMEOUT, |(_, t)| t)
}

/// Whether anonymous mode is on.
pub fn is_anonymous() -> bool {
    proxy().is_some()
}

/// Split `host:port` (an `[v6]:port` form is accepted) without resolving it.
pub fn split_target(target: &str) -> Result<(String, u16)> {
    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| CliError::Usage("peer address must be HOST:PORT".into()))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .map_err(|_| CliError::Usage("peer address has a bad port".into()))?;
    if host.is_empty() || port == 0 {
        return Err(CliError::Usage("peer address must be HOST:PORT".into()));
    }
    Ok((host.to_string(), port))
}

/// Dial `target` through the proxy when anonymous mode is on.
///
/// `Ok(None)` means anonymous mode is off and the caller must use its own
/// direct path. `Ok(Some(_))` is a connected stream. Any failure in anonymous
/// mode is `Err`: the caller must propagate it and must not dial directly.
pub fn anon_dial(target: &str) -> Result<Option<TcpStream>> {
    let Some(proxy) = proxy() else {
        // Direct mode: an onion name must never reach the system resolver.
        if let Ok((host, _)) = split_target(target) {
            if host.to_ascii_lowercase().ends_with(".onion") {
                return Err(CliError::Usage(
                    ".onion peers can only be dialed with --anon-socks; they are never resolved locally"
                        .into(),
                ));
            }
        }
        return Ok(None);
    };
    let (host, port) = split_target(target)?;
    let dialed = mini_anon::dial_host_via_socks(proxy, &host, port, dial_timeout());
    let outcome = match &dialed {
        Ok(_) => ConnectOutcome::Connected,
        Err(mini_anon::AnonError::Proxy(_)) => ConnectOutcome::Refused,
        Err(mini_anon::AnonError::Expired) => ConnectOutcome::Timeout,
        Err(e) => classify_text(&e.to_string()),
    };
    mini_diag::record(Event::SyncConnect {
        route: SyncRoute::ViaProxy,
        outcome,
    });
    dialed.map(Some).map_err(|e| {
        CliError::Sync(format!(
            "anonymous dial through the SOCKS proxy failed: {e}"
        ))
    })
}

/// Coarse class of an error, from its text. The text itself is never kept.
fn classify_text(text: &str) -> ConnectOutcome {
    let t = text.to_ascii_lowercase();
    if t.contains("refused") {
        ConnectOutcome::Refused
    } else if t.contains("timed out")
        || t.contains("timeout")
        || t.contains("temporarily unavailable")
    {
        ConnectOutcome::Timeout
    } else {
        ConnectOutcome::Failed
    }
}

/// Record the outcome of a **direct** connection attempt (beta diagnostics
/// only; a no-op in a production build) and pass the result through unchanged.
pub fn observe_direct<T, E: std::fmt::Display>(
    result: std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    let outcome = match &result {
        Ok(_) => ConnectOutcome::Connected,
        Err(e) => classify_text(&e.to_string()),
    };
    mini_diag::record(Event::SyncConnect {
        route: SyncRoute::Direct,
        outcome,
    });
    result
}

/// `TcpStream::connect_timeout` for a direct dial, recording the outcome class.
pub fn direct_connect(addr: &SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    observe_direct(TcpStream::connect_timeout(addr, timeout))
}

/// `TcpListener::bind`, except that in anonymous mode only a loopback address
/// is accepted (a direct, publicly reachable listener would defeat the mode).
pub fn bind(addr: &str) -> Result<TcpListener> {
    if is_anonymous() {
        let sock: SocketAddr = addr.parse().map_err(|_| {
            CliError::Usage("in anonymous mode a listener needs a numeric loopback address".into())
        })?;
        if !sock.ip().is_loopback() {
            return Err(CliError::Usage(
                "in anonymous mode a non-loopback listener is refused (use --onion to serve through Tor)"
                    .into(),
            ));
        }
    }
    TcpListener::bind(addr).map_err(|e| CliError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source scan: any file that opens an outbound connection must route it
    /// through `anon_dial` first, so a new direct dial cannot silently bypass
    /// anonymous mode. (It does not see other crates or other processes.)
    #[test]
    fn every_outbound_dial_site_consults_anonymous_mode() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let dial = ["connect", "_timeout("].concat();
        let bearer = ["TcpBearer::", "connect("].concat();
        let direct = ["direct_", "connect("].concat();
        let mut checked = 0;
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().to_string();
                if !name.ends_with(".rs") || name == "transport.rs" || name == "admission_gate.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                if text.contains(&dial) || text.contains(&bearer) || text.contains(&direct) {
                    checked += 1;
                    assert!(
                        text.contains("transport::anon_dial("),
                        "{name} dials without consulting anonymous mode"
                    );
                }
            }
        }
        assert!(checked >= 5, "scan found only {checked} dialing files");
    }

    #[test]
    fn proxy_must_be_numeric_loopback_with_a_port() {
        assert!(parse_proxy("127.0.0.1:9050").is_ok());
        assert!(parse_proxy("[::1]:9050").is_ok());
        for bad in [
            "8.8.8.8:9050",
            "localhost:9050",
            "127.0.0.1:0",
            "127.0.0.1",
            "",
        ] {
            assert!(parse_proxy(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn targets_split_without_resolution() {
        assert_eq!(
            split_target("abc.onion:80").unwrap(),
            ("abc.onion".to_string(), 80)
        );
        assert_eq!(split_target("[::1]:5").unwrap(), ("::1".to_string(), 5));
        assert!(split_target("nohost").is_err());
        assert!(split_target(":5").is_err());
        assert!(split_target("h:0").is_err());
    }
}
