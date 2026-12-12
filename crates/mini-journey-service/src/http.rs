//! A small, strict, loopback-only HTTP surface for the journey service.
//!
//! The hardened pieces are the same ones `mini-anon`'s browser adapter uses
//! (`crates/mini-anon/src/adapter.rs`), reproduced here rather than extracted
//! because that adapter is written against `AnonError`, `MininetLink` and its
//! own `DeadlineGuard`, and extracting it would have changed `mini-anon`. The
//! properties and the negative tests are the same:
//!
//! * loopback bind only (a non-loopback listener is refused);
//! * `Host` must be exactly `127.0.0.1:<port>` or `localhost:<port>`, an
//!   `Origin` on a POST must be exactly this origin, `Sec-Fetch-Site`
//!   `cross-site`/`same-site` is refused (DNS rebinding and cross-site defence);
//! * a single-use launch token, exchanged for an `HttpOnly; SameSite=Strict`
//!   cookie, a per-session CSRF token and an origin-scoped capability that the
//!   page reads from the URL fragment and sends as a header;
//! * a fixed route table (`GET /`, `/app.js`, `/app.css`, `/api/session`,
//!   `/bootstrap`; `POST /api/op`), nothing else, no request can name a route;
//! * strict HTTP: GET and POST only, origin-form targets, no
//!   `Transfer-Encoding`/`Expect`, no duplicate headers, bounded head, body and
//!   connections, an absolute per-request deadline, close after each response;
//! * a strict CSP (no inline script, no remote loads, no framing, no form
//!   posts), `no-store`, `nosniff`.
//!
//! Not provided: authentication against other processes of the same OS user,
//! TLS (loopback), any browser-driven or fuzz testing.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest request head (request line and headers).
pub const MAX_HEAD_BYTES: usize = 8 * 1024;
/// Largest request body: a file of the largest exchange size, hex-encoded in
/// a small JSON object.
pub const MAX_BODY_BYTES: usize = 2 * mini_journey::operation::MAX_EXCHANGE_FILE_BYTES + 1024;
/// Launch token validity (ms).
pub const BOOTSTRAP_TTL_MS: u64 = 120_000;
/// Session validity (ms).
pub const SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;
/// Most concurrent sessions.
pub const MAX_SESSIONS: usize = 4;
const MAX_BOOTSTRAP_FAILURES: u32 = 8;
const MAX_CONNECTIONS: usize = 8;
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

const CSRF_HEADER: &str = "x-csrf-token";
const CAPABILITY_HEADER: &str = "x-capability";

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Why a request could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    Malformed,
    LimitExceeded,
    TrailingBytes,
    Denied,
}

/// A parsed request; fields are already validated by [`parse_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// A response to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parse and validate one HTTP/1.1 request.
pub fn parse_request(bytes: &[u8]) -> Result<Request, ParseError> {
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(ParseError::Truncated)?;
    if split > MAX_HEAD_BYTES {
        return Err(ParseError::LimitExceeded);
    }
    let head = std::str::from_utf8(&bytes[..split]).map_err(|_| ParseError::Malformed)?;
    if !head.is_ascii() || head.contains('\0') || head.contains('\n') && head.contains("\n\n") {
        return Err(ParseError::Malformed);
    }
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(ParseError::Malformed)?;
    let mut parts = request_line.split(' ');
    let (method, target, version) = (
        parts.next().ok_or(ParseError::Malformed)?,
        parts.next().ok_or(ParseError::Malformed)?,
        parts.next().ok_or(ParseError::Malformed)?,
    );
    if parts.next().is_some() || version != "HTTP/1.1" {
        return Err(ParseError::Malformed);
    }
    if method != "GET" && method != "POST" {
        return Err(ParseError::Denied);
    }
    if !target.starts_with('/') || target.starts_with("//") || target.contains('\\') {
        return Err(ParseError::Malformed);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (target, None),
    };
    if path.contains('%') || path.contains("..") || path.contains('#') {
        return Err(ParseError::Malformed);
    }
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(ParseError::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(ParseError::Malformed);
        }
        let name = name.to_ascii_lowercase();
        if headers.insert(name, value.trim().to_string()).is_some() {
            return Err(ParseError::Malformed);
        }
    }
    if headers.contains_key("transfer-encoding") || headers.contains_key("expect") {
        return Err(ParseError::Denied);
    }
    let body = &bytes[split + 4..];
    let declared = match headers.get("content-length") {
        Some(v) => {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || v.len() > 8 {
                return Err(ParseError::Malformed);
            }
            v.parse::<usize>().map_err(|_| ParseError::Malformed)?
        }
        None => 0,
    };
    if declared > MAX_BODY_BYTES {
        return Err(ParseError::LimitExceeded);
    }
    if method == "GET" && declared != 0 {
        return Err(ParseError::Malformed);
    }
    if body.len() < declared {
        return Err(ParseError::Truncated);
    }
    if body.len() > declared {
        return Err(ParseError::TrailingBytes);
    }
    Ok(Request {
        method: method.to_string(),
        path: path.to_string(),
        query,
        headers,
        body: body.to_vec(),
    })
}

fn random_hex() -> Option<String> {
    let bytes = mini_crypto::random_32().ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

struct Session {
    id: String,
    csrf: String,
    capability: String,
    expires_at_ms: u64,
}

struct Bootstrap {
    token: String,
    expires_at_ms: u64,
    failures: u32,
}

#[derive(Default)]
struct State {
    bootstrap: Option<Bootstrap>,
    sessions: Vec<Session>,
}

/// What the page's one API route calls: the body of a `POST /api/op` (already
/// authenticated, CSRF-checked and size-bounded) in, a status and JSON out.
pub trait ApiHandler: Send + Sync + 'static {
    fn op(&self, body: &[u8]) -> (u16, String);
}

/// The static page assets.
#[derive(Debug)]
pub struct Assets {
    pub html: &'static str,
    pub js: &'static str,
    /// The pure part of the credit-inspection panel (served as `/inspect_view.js`).
    pub view_js: &'static str,
    pub css: &'static str,
}

/// Adapter state: one outstanding launch token and a few sessions.
pub struct Adapter<H: ApiHandler> {
    handler: Arc<H>,
    assets: Assets,
    port: u16,
    state: Mutex<State>,
}

impl<H: ApiHandler> std::fmt::Debug for Adapter<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Adapter(port {})", self.port)
    }
}

impl<H: ApiHandler> Adapter<H> {
    /// An adapter for `handler` listening on loopback `port` (non-zero).
    pub fn new(handler: Arc<H>, assets: Assets, port: u16) -> Option<Self> {
        if port == 0 {
            return None;
        }
        Some(Self {
            handler,
            assets,
            port,
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// Mint a fresh single-use launch URL, replacing any unused token.
    pub fn launch_url(&self, now_ms: u64) -> Option<String> {
        let token = random_hex()?;
        self.lock().bootstrap = Some(Bootstrap {
            token: token.clone(),
            expires_at_ms: now_ms + BOOTSTRAP_TTL_MS,
            failures: 0,
        });
        Some(format!(
            "http://127.0.0.1:{}/bootstrap?t={token}",
            self.port
        ))
    }

    /// The session cookie's name. Cookies are scoped to a host, not a port, so
    /// two services on 127.0.0.1 would otherwise overwrite each other's
    /// session; the name carries this service's (non-secret) port.
    pub fn cookie_name(&self) -> String {
        format!("mj_session_{}", self.port)
    }

    fn origin_ok(&self, value: &str) -> bool {
        value == format!("http://127.0.0.1:{}", self.port)
            || value == format!("http://localhost:{}", self.port)
    }

    fn host_ok(&self, value: &str) -> bool {
        value == format!("127.0.0.1:{}", self.port) || value == format!("localhost:{}", self.port)
    }

    fn authenticate(
        &self,
        req: &Request,
        now_ms: u64,
        need_capability: bool,
    ) -> Option<(String, String)> {
        let cookies = req.headers.get("cookie")?;
        let cookie_name = self.cookie_name();
        let id = cookies.split(';').find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == cookie_name).then_some(v)
        })?;
        let state = self.lock();
        let session = state
            .sessions
            .iter()
            .find(|s| s.expires_at_ms > now_ms && ct_eq(&s.id, id))?;
        if need_capability {
            match req.headers.get(CAPABILITY_HEADER) {
                Some(c) if ct_eq(c, &session.capability) => {}
                _ => return None,
            }
        }
        Some((session.csrf.clone(), session.capability.clone()))
    }

    /// Handle one parsed request.
    pub fn handle(&self, req: &Request, now_ms: u64) -> Response {
        match req.headers.get("host") {
            Some(h) if self.host_ok(h) => {}
            _ => return plain(421, "misdirected request"),
        }
        if let Some(site) = req.headers.get("sec-fetch-site") {
            if site != "same-origin" && site != "none" {
                return plain(403, "cross-site request refused");
            }
        }
        if req.method == "POST" {
            match req.headers.get("origin") {
                Some(o) if self.origin_ok(o) => {}
                _ => return plain(403, "origin refused"),
            }
        } else if let Some(o) = req.headers.get("origin") {
            if !self.origin_ok(o) {
                return plain(403, "origin refused");
            }
        }
        self.lock().sessions.retain(|s| s.expires_at_ms > now_ms);

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/bootstrap") => self.bootstrap_route(req, now_ms),
            ("GET", "/") => {
                if self.authenticate(req, now_ms, false).is_none() {
                    return plain(403, "open the launch link printed by mininet journeys");
                }
                asset("text/html; charset=utf-8", self.assets.html)
            }
            ("GET", "/app.js") => asset("application/javascript; charset=utf-8", self.assets.js),
            ("GET", "/inspect_view.js") => {
                asset("application/javascript; charset=utf-8", self.assets.view_js)
            }
            ("GET", "/app.css") => asset("text/css; charset=utf-8", self.assets.css),
            ("GET", "/api/session") => match self.authenticate(req, now_ms, true) {
                Some((csrf, _)) => json(200, &format!("{{\"csrf\":\"{csrf}\"}}")),
                None => plain(403, "no session"),
            },
            ("POST", "/api/op") => self.op(req, now_ms),
            (
                _,
                "/bootstrap" | "/" | "/app.js" | "/inspect_view.js" | "/app.css" | "/api/session"
                | "/api/op",
            ) => plain(405, "method not allowed"),
            _ => plain(404, "not found"),
        }
    }

    fn bootstrap_route(&self, req: &Request, now_ms: u64) -> Response {
        let given = req
            .query
            .as_deref()
            .and_then(|q| q.strip_prefix("t="))
            .unwrap_or("");
        let (Some(id), Some(csrf), Some(capability)) = (random_hex(), random_hex(), random_hex())
        else {
            return plain(500, "internal error");
        };
        let mut state = self.lock();
        // Only a correct, unexpired token is consumed; wrong guesses are
        // counted and the token is withdrawn after a few.
        let Some(b) = state.bootstrap.as_mut() else {
            return plain(403, "invalid or used launch link");
        };
        if now_ms > b.expires_at_ms {
            state.bootstrap = None;
            return plain(403, "invalid or used launch link");
        }
        if !ct_eq(&b.token, given) {
            b.failures += 1;
            if b.failures >= MAX_BOOTSTRAP_FAILURES {
                state.bootstrap = None;
            }
            return plain(403, "invalid or used launch link");
        }
        state.bootstrap = None;
        if state.sessions.len() >= MAX_SESSIONS {
            state.sessions.remove(0);
        }
        state.sessions.push(Session {
            id: id.clone(),
            csrf,
            capability: capability.clone(),
            expires_at_ms: now_ms + SESSION_TTL_MS,
        });
        drop(state);
        let mut r = plain(303, "");
        // The capability travels in the fragment, which browsers never send.
        r.headers
            .push(("Location".into(), format!("/#{capability}")));
        r.headers.push((
            "Set-Cookie".into(),
            format!(
                "{}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800",
                self.cookie_name()
            ),
        ));
        r
    }

    fn op(&self, req: &Request, now_ms: u64) -> Response {
        let Some((csrf, _)) = self.authenticate(req, now_ms, true) else {
            return plain(403, "no session");
        };
        match req.headers.get(CSRF_HEADER) {
            Some(t) if ct_eq(t, &csrf) => {}
            _ => return plain(403, "csrf token required"),
        }
        if req.headers.get("content-type").map(String::as_str) != Some("application/json") {
            return plain(415, "unsupported content type");
        }
        // No adapter lock is held across the handler.
        let (status, body) = self.handler.op(&req.body);
        json(status, &body)
    }
}

fn secure(mut r: Response) -> Response {
    for (k, v) in [
        ("Content-Security-Policy", CSP),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("X-Frame-Options", "DENY"),
        ("Connection", "close"),
    ] {
        r.headers.push((k.into(), v.into()));
    }
    r
}

fn plain(status: u16, text: &str) -> Response {
    secure(Response {
        status,
        headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
        body: text.as_bytes().to_vec(),
    })
}

fn json(status: u16, body: &str) -> Response {
    secure(Response {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    })
}

fn asset(content_type: &str, body: &str) -> Response {
    secure(Response {
        status: 200,
        headers: vec![("Content-Type".into(), content_type.into())],
        body: body.as_bytes().to_vec(),
    })
}

/// Serialise a response.
pub fn write_response(r: &Response) -> Vec<u8> {
    let reason = match r.status {
        200 => "OK",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        _ => "Internal Server Error",
    };
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", r.status);
    for (k, v) in &r.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", r.body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&r.body);
    bytes
}

/// Serve connections on a loopback listener until `stop` returns true. Refuses
/// a listener that is not bound to loopback on the adapter's port.
pub fn serve_loopback<H: ApiHandler>(
    listener: &TcpListener,
    adapter: &Arc<Adapter<H>>,
    now: fn() -> u64,
    mut stop: impl FnMut() -> bool,
) -> std::io::Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() || addr.port() != adapter.port {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the journey service only serves a loopback listener on its own port",
        ));
    }
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !stop() {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
                continue;
            }
            Err(e) => return Err(e),
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (adapter, active) = (adapter.clone(), active.clone());
        std::thread::spawn(move || {
            let _ = handle_connection(&adapter, stream, now);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    let end = Instant::now() + Duration::from_secs(3);
    while active.load(Ordering::SeqCst) > 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn handle_connection<H: ApiHandler>(
    adapter: &Adapter<H>,
    mut stream: std::net::TcpStream,
    now: fn() -> u64,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(REQUEST_DEADLINE))?;
    let response = match read_request(&mut stream) {
        Ok(req) => adapter.handle(&req, now()),
        Err(ParseError::LimitExceeded) => plain(413, "request too large"),
        Err(_) => plain(400, "bad request"),
    };
    stream.write_all(&write_response(&response))
}

fn read_request(stream: &mut std::net::TcpStream) -> Result<Request, ParseError> {
    let end = Instant::now() + REQUEST_DEADLINE;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match parse_request(&buf) {
            Ok(r) => return Ok(r),
            Err(ParseError::Truncated) => {}
            Err(e) => return Err(e),
        }
        if buf.len() > MAX_HEAD_BYTES + MAX_BODY_BYTES + 4 {
            return Err(ParseError::LimitExceeded);
        }
        // An absolute deadline: per-read timeouts alone let a client that
        // dribbles bytes hold a worker indefinitely.
        let left = end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ParseError::Truncated)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| ParseError::Malformed)?;
        let n = stream.read(&mut chunk).map_err(|_| ParseError::Truncated)?;
        if n == 0 {
            return Err(ParseError::Truncated);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
