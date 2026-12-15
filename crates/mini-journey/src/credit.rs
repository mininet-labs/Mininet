//! Received credit objects, as the journey sees them: listed from the metadata
//! `msg receive` recorded, and handed as OPAQUE bytes to a separate value-side
//! inspector process (D-0791).
//!
//! **The wall.** This crate never decodes a credit object and links no value
//! crate. Inspection needs `mini-settlement`, so it happens in the sibling
//! binary `mininet-credit-inspect`; here there is only the typed request
//! ([`InspectMode`], with validated anchors), the fixed argument vector built
//! from it ([`inspector_args`]) and the [`InspectRunner`] seam the service
//! fills with a real process. A shortcut that linked `mini-settlement` into
//! this crate or the service would break the voice/value wall (P1,
//! Directive 16).

use std::fs;
use std::path::Path;

use crate::error::{CliError, Result};
use crate::operation::HexId;

/// Most credit entries one listing returns.
pub const MAX_CREDIT_LISTED: usize = 200;
/// Most `.meta` records a listing scans before it refuses.
pub const MAX_CREDIT_SCAN: usize = 10_000;
/// Longest permit envelope (hex characters) passed as an argument.
pub const MAX_PERMIT_ENVELOPE_HEX: usize = 2048;
/// Largest anchor number accepted for a height or span.
pub const MAX_ANCHOR_NUMBER: u64 = 1_000_000_000_000_000;

fn usage(m: impl Into<String>) -> CliError {
    CliError::Usage(m.into())
}

/// A 32-byte value as 64 lowercase hex characters (a key, a network id, a
/// payee commitment). Never starts with `-`, never anything but hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hex32(String);

impl Hex32 {
    pub fn parse(what: &str, v: &str) -> Result<Self> {
        if v.len() != 64 || !v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(usage(format!("{what} is 64 lowercase hex characters")));
        }
        Ok(Self(v.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What to check a received object against: a closed set carrying validated,
/// typed anchors (what the recipient already trusts, never read from the
/// object).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectMode {
    /// Decode and check the envelope with no recipient expectation.
    Structure,
    /// Open a permit as the borrower.
    Borrower {
        borrower_key: Hex32,
        issuer_key: Hex32,
        network_id: Hex32,
        max_height_span: u64,
    },
    /// Open an IOU as the payee, against a permit received as another credit
    /// object.
    Payee {
        payee_commitment: Hex32,
        permit_grant: HexId,
        permit_message: HexId,
        issuer_key: Hex32,
        network_id: Hex32,
        max_height_span: u64,
        observed_height: u64,
    },
}

impl InspectMode {
    /// The inspector's mode word.
    pub fn name(&self) -> &'static str {
        match self {
            InspectMode::Structure => "structure",
            InspectMode::Borrower { .. } => "open-borrower",
            InspectMode::Payee { .. } => "open-payee",
        }
    }

    /// Bound the numbers (the hex fields are validated where they are made).
    pub fn validate(&self) -> Result<()> {
        let ok = |n: u64| n <= MAX_ANCHOR_NUMBER;
        match self {
            InspectMode::Structure => Ok(()),
            InspectMode::Borrower {
                max_height_span, ..
            } if (1..=MAX_ANCHOR_NUMBER).contains(max_height_span) => Ok(()),
            InspectMode::Payee {
                max_height_span,
                observed_height,
                ..
            } if (1..=MAX_ANCHOR_NUMBER).contains(max_height_span) && ok(*observed_height) => {
                Ok(())
            }
            _ => Err(usage(format!(
                "the height span is 1 to {MAX_ANCHOR_NUMBER} and a height is at most {MAX_ANCHOR_NUMBER}"
            ))),
        }
    }
}

/// The FIXED argument vector for the inspector, built only from validated
/// typed fields. `permit_envelope_hex` is the hex of the permit envelope the
/// service read itself (payee mode only).
pub fn inspector_args(mode: &InspectMode, permit_envelope_hex: Option<&str>) -> Vec<String> {
    let s = |v: &str| v.to_string();
    match mode {
        InspectMode::Structure => vec![s("structure")],
        InspectMode::Borrower {
            borrower_key,
            issuer_key,
            network_id,
            max_height_span,
        } => vec![
            s("open-borrower"),
            s("--borrower-key"),
            s(borrower_key.as_str()),
            s("--issuer-key"),
            s(issuer_key.as_str()),
            s("--network-id"),
            s(network_id.as_str()),
            s("--max-height-span"),
            max_height_span.to_string(),
        ],
        InspectMode::Payee {
            payee_commitment,
            issuer_key,
            network_id,
            max_height_span,
            observed_height,
            ..
        } => vec![
            s("open-payee"),
            s("--payee-commitment"),
            s(payee_commitment.as_str()),
            s("--permit-envelope-hex"),
            s(permit_envelope_hex.unwrap_or("")),
            s("--issuer-key"),
            s(issuer_key.as_str()),
            s("--network-id"),
            s(network_id.as_str()),
            s("--max-height-span"),
            max_height_span.to_string(),
            s("--observed-height"),
            observed_height.to_string(),
        ],
    }
}

/// One received credit object, from the metadata `msg receive` wrote. Its
/// contents are never shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditEntry {
    pub grant_id: String,
    pub message_id: String,
    pub from: String,
    pub signing_sn: u64,
    pub sent_at_ms: u64,
    pub label: String,
    pub bytes: u64,
    pub sha256: String,
}

fn parse_meta(grant: &str, message: &str, text: &str) -> Option<CreditEntry> {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")).map(str::to_string))
    };
    Some(CreditEntry {
        grant_id: grant.to_string(),
        message_id: message.to_string(),
        from: get("from")?,
        signing_sn: get("signing_sn")?.parse().ok()?,
        sent_at_ms: get("sent_at_ms")?.parse().ok()?,
        label: get("label")?,
        bytes: get("bytes")?.parse().ok()?,
        sha256: get("sha256")?,
    })
}

fn split_credit_name(name: &str) -> Option<(&str, &str)> {
    let stem = name.strip_suffix(".meta")?;
    let (g, m) = stem.split_once('-')?;
    let ok = |h: &str| h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (ok(g) && ok(m)).then_some((g, m))
}

/// The received credit objects, newest first, at most `limit` of them, and
/// the total. A page shorter than the total is stated, never silent.
pub fn credit_list(home: &Path, limit: usize) -> Result<(Vec<CreditEntry>, u64)> {
    let limit = limit.clamp(1, MAX_CREDIT_LISTED);
    let Ok(rd) = fs::read_dir(home.join("credit-inbox")) else {
        return Ok((Vec::new(), 0));
    };
    let mut all = Vec::new();
    for entry in rd.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some((g, m)) = split_credit_name(&name) else {
            continue;
        };
        if all.len() >= MAX_CREDIT_SCAN {
            return Err(CliError::Io(format!(
                "the credit inbox holds more than {MAX_CREDIT_SCAN} objects"
            )));
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_file() || meta.len() > 4096 {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(e) = parse_meta(g, m, &text) {
            all.push(e);
        }
    }
    let total = all.len() as u64;
    all.sort_by(|a, b| {
        (b.sent_at_ms, &b.message_id, &b.grant_id).cmp(&(a.sent_at_ms, &a.message_id, &a.grant_id))
    });
    all.truncate(limit);
    Ok((all, total))
}

fn credit_meta(home: &Path, grant: &HexId, message: &HexId) -> Result<CreditEntry> {
    let name = format!("{}-{}", grant.as_str(), message.as_str());
    let path = home.join("credit-inbox").join(format!("{name}.meta"));
    let text = fs::read_to_string(&path).map_err(|_| usage("no such received credit object"))?;
    parse_meta(grant.as_str(), message.as_str(), &text)
        .ok_or_else(|| CliError::Io("that credit record is damaged".into()))
}

/// The stored bytes of one received credit object, checked against the digest
/// recorded when it arrived. Opaque: not decoded here.
pub fn credit_read(home: &Path, grant: &HexId, message: &HexId) -> Result<Vec<u8>> {
    let meta = credit_meta(home, grant, message)?;
    let path =
        home.join("credit-inbox")
            .join(format!("{}-{}.credit", grant.as_str(), message.as_str()));
    let info = fs::symlink_metadata(&path).map_err(|_| usage("no such received credit object"))?;
    if !info.is_file() || info.len() > crate::sealed::MAX_CREDIT_PAYLOAD_BYTES as u64 {
        return Err(CliError::Io(
            "the stored credit object is not a plain file within bounds".into(),
        ));
    }
    let bytes = fs::read(&path).map_err(|e| CliError::Io(e.to_string()))?;
    let digest: String = mini_crypto::HashAlgorithm::Sha256
        .digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if digest != meta.sha256 || bytes.len() as u64 != meta.bytes {
        return Err(CliError::Io(
            "the stored credit object does not match its record: it was changed after it arrived"
                .into(),
        ));
    }
    Ok(bytes)
}

/// What a runner produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectRun {
    /// There is no inspector to run (not installed here).
    NotInstalled,
    /// The inspector's single line of output.
    Output(String),
    /// It ran and failed (timeout, output too large, nonzero exit, ...).
    Failed(String),
}

/// Runs the value-side inspector. The service implements it with a real
/// process; the journey library has none (and so cannot inspect by itself).
pub trait InspectRunner: Send + Sync {
    fn run(&self, args: &[String], stdin: &[u8]) -> InspectRun;
}

/// A runner for a build without an inspector.
#[derive(Debug, Clone, Copy)]
pub struct NoInspector;

impl InspectRunner for NoInspector {
    fn run(&self, _args: &[String], _stdin: &[u8]) -> InspectRun {
        InspectRun::NotInstalled
    }
}

/// Whether an inspector could be run: an explicit capability status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    Available,
    NotInstalled,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Available => "available",
            Capability::NotInstalled => "not_installed",
        }
    }
}

/// The outcome of asking for an inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub capability: Capability,
    /// The inspector's one line of JSON, when it ran.
    pub line: Option<String>,
}

/// Read the stored object (and, in payee mode, the permit it spends against),
/// build the fixed argument vector and ask `runner` to inspect.
pub fn inspect(
    home: &Path,
    grant: &HexId,
    message: &HexId,
    mode: &InspectMode,
    runner: &dyn InspectRunner,
) -> Result<Inspection> {
    mode.validate()?;
    let object = credit_read(home, grant, message)?;
    let permit_hex = match mode {
        InspectMode::Payee {
            permit_grant,
            permit_message,
            ..
        } => {
            let permit = credit_read(home, permit_grant, permit_message)?;
            let hex: String = permit.iter().map(|b| format!("{b:02x}")).collect();
            if hex.len() > MAX_PERMIT_ENVELOPE_HEX {
                return Err(usage("the permit object is too large to be a permit"));
            }
            Some(hex)
        }
        _ => None,
    };
    let args = inspector_args(mode, permit_hex.as_deref());
    match runner.run(&args, &object) {
        InspectRun::NotInstalled => Ok(Inspection {
            capability: Capability::NotInstalled,
            line: None,
        }),
        InspectRun::Output(line) => Ok(Inspection {
            capability: Capability::Available,
            line: Some(line),
        }),
        InspectRun::Failed(why) => Err(CliError::Io(format!("the credit inspector failed: {why}"))),
    }
}
