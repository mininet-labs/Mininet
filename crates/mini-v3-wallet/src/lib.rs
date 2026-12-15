//! `mini-v3-wallet` -- a BETA/testnet-style wallet command for the V3
//! private-payment path (D-0620, beta-integration-audit backlog item 14).
//!
//! **Maturity: experimental, unaudited, NO real value.** Real-value use stays
//! NO-GO behind D-0037/D-0047 (#72). Everything here is test value on a
//! locally simulated ledger.
//!
//! # What it does
//!
//! One real vertical slice over libraries that no binary reached before:
//!
//! 1. `intent create|approve` -- a journaled `PaymentIntent` in
//!    `mini-payment-intent` (sealed, rollback-anchored, crash-safe through
//!    `mini-durable`). Same intent => same id; a second intent for the same
//!    invoice is refused.
//! 2. `claim build` -- builds and verifies a V3 claim (`mini-private-payment`)
//!    priced by the local fee registry (`mini-fee-policy`), persists the exact
//!    claim bytes and the funding-note reservation in the journal *before*
//!    anything is sent, and returns the same claim on every repeat.
//! 3. `submit` + `claim export` -- the claim moves between homes as a FILE.
//!    There is no transport, no network code and no chain dependency in this
//!    binary.
//! 4. `receive import` verifies a claim file and stores it; `receive scan` --
//!    the recipient recognises its own payments by view key.
//!    `claim inspect --file F` verifies a claim file WITHOUT storing it and
//!    reports its network, key images and the outputs this wallet recognises
//!    (paid seeding spawns it; `mini` cannot link the value stack).
//! 5. `fees`, `status`, `intent show`, `history` -- inspection.
//!
//! # Honest limits (read these)
//!
//! - **The ledger is simulated.** Notes are minted into a private, local
//!   output set (`fund`); there is no chain, no canonical membership, no
//!   consensus and no finality. The fee registry cannot run on a live network
//!   yet (`ClaimVerifier` carries no inclusion epoch -- D-0574), so the local
//!   registry here is a built-in, UNCALIBRATED table pinned to `--epoch`
//!   (default 0).
//! - **Terminal states never happen.** `Settled` / `RejectedFinal` need a
//!   finality oracle over node certificates, which does not exist as a
//!   service. An intent stays `Submitted`.
//! - **Exact-fit funding only.** A claim spends one note worth exactly
//!   `amount + fee`; there is no change output and received notes are not
//!   re-spendable.
//! - **Plaintext secrets.** The wallet file holds the journal key, identity
//!   seeds and stealth secrets unencrypted (backlog item 8). The rollback
//!   anchor is a file on the same disk, so it protects nothing against an
//!   attacker who restores the directory.
//! - **No claim expiry**: V3 claims carry no valid-until.
//! - No transport at all (files only), no peer discovery, no anonymity, no BLE.
//!
//! # The wall
//!
//! This crate is the value-side leaf. It never depends on `mini-forge` or
//! `mini-cli`; the `mini` developer CLI reaches it only by spawning this
//! binary (`mini v3 ...`).

#![forbid(unsafe_code)]

mod wallet;

use std::fmt;

use serde_json::{Map, Value};

/// Every user-facing label in this crate repeats this, so no output can be
/// mistaken for money.
pub const LABEL: &str =
    "BETA V3 test wallet (simulated local ledger; unaudited; no real value; not anonymous)";

/// A command failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletError {
    pub code: &'static str,
    pub message: String,
}

impl WalletError {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::new("usage", message)
    }
    pub(crate) fn io(error: impl fmt::Display) -> Self {
        Self::new("io", format!("I/O error: {error}"))
    }
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for WalletError {}

pub type Result<T> = std::result::Result<T, WalletError>;

/// One command's output: human text plus structured fields for `--json`.
#[derive(Debug, Clone, Default)]
pub struct Out {
    pub human: String,
    pub fields: Map<String, Value>,
}

impl Out {
    pub(crate) fn new(human: impl Into<String>) -> Self {
        Self {
            human: format!("{LABEL}\n{}", human.into()),
            fields: Map::new(),
        }
    }
    pub(crate) fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.fields.insert(key.to_string(), value.into());
        self
    }
    fn render(&self, json: bool, kind: &str) -> String {
        if !json {
            return self.human.clone();
        }
        let mut fields = self.fields.clone();
        fields.insert("label".into(), Value::String(LABEL.into()));
        envelope(true, kind, &fields)
    }
}

/// `{"ok":true,"kind":...,...}` / `{"ok":false,"kind":...,"error_code":...}`
/// -- the same single-line shape as `mini --json` (`crates/mini-cli/src/json.rs`).
fn envelope(ok: bool, kind: &str, fields: &Map<String, Value>) -> String {
    let mut text = format!(
        "{{\"ok\":{ok},\"kind\":{}",
        serde_json::to_string(kind).expect("string serializes")
    );
    for (key, value) in fields {
        text.push(',');
        text.push_str(&serde_json::to_string(key).expect("string serializes"));
        text.push(':');
        text.push_str(&serde_json::to_string(value).expect("value serializes"));
    }
    text.push('}');
    text
}

/// The failure envelope for a failed command line.
pub fn error_envelope(args: &[String], error: &WalletError) -> String {
    let mut fields = Map::new();
    fields.insert("error_code".into(), Value::String(error.code.into()));
    fields.insert("message".into(), Value::String(error.message.clone()));
    envelope(false, &kind_of(args), &fields)
}

fn kind_of(args: &[String]) -> String {
    let mut parts = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if arg == "--home" {
            skip = true;
        } else if !arg.starts_with("--") {
            parts.push(arg.as_str());
            if parts.len() == 2 {
                break;
            }
        }
    }
    format!("v3.{}", parts.join("."))
}

/// Run one invocation. `raw_args` is everything after the program name.
pub fn run(raw_args: &[String]) -> Result<String> {
    let mut args = raw_args.to_vec();
    let json = take_bool(&mut args, "--json");
    let home = take_flag(&mut args, "--home")?
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_home);
    let kind = kind_of(&args);
    let out = wallet::dispatch(&home, args)?;
    Ok(out.render(json, &kind))
}

fn default_home() -> std::path::PathBuf {
    std::env::var_os("MININET_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|h| std::path::PathBuf::from(h).join(".mininet"))
        })
        .unwrap_or_else(|| std::path::PathBuf::from(".mininet"))
}

pub(crate) fn take_bool(args: &mut Vec<String>, flag: &str) -> bool {
    match args.iter().position(|a| a == flag) {
        Some(at) => {
            args.remove(at);
            true
        }
        None => false,
    }
}

/// Remove `flag value`; a flag with no value is a usage error, never ignored.
pub(crate) fn take_flag(args: &mut Vec<String>, flag: &str) -> Result<Option<String>> {
    let Some(at) = args.iter().position(|a| a == flag) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(WalletError::usage(format!("{flag} needs a value")));
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

pub(crate) fn require_flag(args: &mut Vec<String>, flag: &str, context: &str) -> Result<String> {
    take_flag(args, flag)?
        .ok_or_else(|| WalletError::usage(format!("{context}: {flag} is required")))
}

pub(crate) fn no_more(args: Vec<String>, context: &str) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(WalletError::usage(format!(
            "{context}: unexpected argument(s): {}",
            args.join(" ")
        )))
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

pub(crate) fn hex32(text: &str, what: &str) -> Result<[u8; 32]> {
    unhex(text.trim())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| WalletError::usage(format!("{what} must be 64 hex characters")))
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
