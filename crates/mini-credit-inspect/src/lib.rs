//! `mini-credit-inspect`: a display-only inspector for a received credit
//! delivery envelope (D-0791, Layer B of
//! `docs/design/confidential-credit-receivables.md`).
//!
//! It exists so the identity-journey UI can show a tester what a received
//! credit object is WITHOUT the journey service linking any value crate: the
//! service passes the opaque bytes on stdin to this separate value-side
//! process (the voice/value wall, P1, Directive 16), which links
//! `mini-settlement` and nothing governance-side.
//!
//! ## What it says, and what it never says
//!
//! Its output separates two things. **Delivery**: the bytes are a well-formed
//! envelope, intact, not expired, addressed as the typed anchors say, and the
//! payload's own signature verifies. **Settlement**: always
//! `established:false, state:"pending"`. This tool consults no ledger,
//! canonical host or journal, so it can never say a permit is registered, an
//! allowance is unspent or an IOU is final. The states `final` and `conflicted`
//! need evidence it does not have and are left to a later reconciliation slice;
//! it cannot emit them.
//!
//! No network, no file arguments for the object (stdin only, bounded), no
//! environment-dependent behaviour (the clock is read unless `--now-ms` is
//! given). Test credit only: amounts are transparent, nothing is anonymous, no
//! real value (D-0037, D-0047). Unaudited.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

use mini_crypto::{SignatureSuite, VerifyingKey};
use mini_settlement::credit_delivery::{
    open_delivery, CreditDeliveryEnvelope, CreditDeliveryError, CreditDeliveryKind,
    ExpectedRecipient, VerifiedDelivery,
};
use mini_settlement::credit_permit::{
    verify_credit_permit, CreditSignatureError, SignedCreditIou, SignedCreditPermit,
    VerifiedCreditPermit,
};

/// Largest envelope read from stdin.
pub const MAX_STDIN_BYTES: usize = 64 * 1024;
/// Longest permit envelope accepted as hex in an argument (hex characters).
pub const MAX_PERMIT_HEX_CHARS: usize = 2048;
/// The output format version.
pub const OUTPUT_VERSION: u64 = 1;

/// The one thing this tool says about settlement. Fixed text, so it cannot be
/// made to say more.
pub const SETTLEMENT_EXPLAIN: &str = "This tool consults no ledger, canonical host or journal. A verified delivery shows who sent these bytes and that they are well-formed and addressed as expected; it does NOT show the permit is registered, the allowance unspent, or the IOU final. Evidence that could change this: canonical host acceptance, journal reconciliation.";

/// What to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Decode and check the envelope without any recipient expectation.
    Structure,
    /// Open a permit as its borrower.
    OpenBorrower {
        borrower_key: [u8; 32],
        issuer_key: [u8; 32],
        network_id: [u8; 32],
        max_height_span: u64,
    },
    /// Open an IOU as its payee, against the permit it spends.
    OpenPayee {
        payee_commitment: [u8; 32],
        permit_envelope: Vec<u8>,
        issuer_key: [u8; 32],
        network_id: [u8; 32],
        max_height_span: u64,
        observed_height: u64,
    },
}

impl Mode {
    fn name(&self) -> &'static str {
        match self {
            Mode::Structure => "structure",
            Mode::OpenBorrower { .. } => "open-borrower",
            Mode::OpenPayee { .. } => "open-payee",
        }
    }
}

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub mode: Mode,
    pub now_ms: Option<u64>,
}

// ---- argument parsing -----------------------------------------------------

fn hex32(flag: &str, v: &str) -> Result<[u8; 32], String> {
    if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{flag} is 64 hex characters"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&v[i * 2..i * 2 + 2], 16).map_err(|_| format!("{flag} is hex"))?;
    }
    Ok(out)
}

fn hex_bytes(flag: &str, v: &str, max_chars: usize) -> Result<Vec<u8>, String> {
    if v.is_empty()
        || v.len() > max_chars
        || !v.len().is_multiple_of(2)
        || !v.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "{flag} is non-empty hex of at most {max_chars} characters"
        ));
    }
    Ok((0..v.len() / 2)
        .map(|i| u8::from_str_radix(&v[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect())
}

fn number(flag: &str, v: &str) -> Result<u64, String> {
    if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{flag} is a whole number"));
    }
    v.parse().map_err(|_| format!("{flag} is a whole number"))
}

/// Take `--flag value` pairs for exactly the `allowed` flags (each once).
fn pairs(rest: &[String], allowed: &[&str]) -> Result<Vec<(String, String)>, String> {
    if !rest.len().is_multiple_of(2) {
        return Err("every option needs a value".into());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in rest.chunks(2) {
        let (flag, value) = (&pair[0], &pair[1]);
        if !allowed.contains(&flag.as_str()) {
            return Err(format!("unknown option {flag:?}"));
        }
        if out.iter().any(|(f, _)| f == flag) {
            return Err(format!("{flag} given twice"));
        }
        out.push((flag.clone(), value.clone()));
    }
    Ok(out)
}

fn need<'a>(got: &'a [(String, String)], flag: &str) -> Result<&'a str, String> {
    got.iter()
        .find(|(f, _)| f == flag)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| format!("{flag} is required"))
}

/// Parse the arguments after the program name.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mode, rest) = args
        .split_first()
        .ok_or("usage: mininet-credit-inspect structure | open-borrower ... | open-payee ...")?;
    match mode.as_str() {
        "structure" => {
            let got = pairs(rest, &["--now-ms"])?;
            Ok(Args {
                mode: Mode::Structure,
                now_ms: got
                    .iter()
                    .find(|(f, _)| f == "--now-ms")
                    .map(|(_, v)| number("--now-ms", v))
                    .transpose()?,
            })
        }
        "open-borrower" => {
            let got = pairs(
                rest,
                &[
                    "--borrower-key",
                    "--issuer-key",
                    "--network-id",
                    "--max-height-span",
                    "--now-ms",
                ],
            )?;
            Ok(Args {
                mode: Mode::OpenBorrower {
                    borrower_key: hex32("--borrower-key", need(&got, "--borrower-key")?)?,
                    issuer_key: hex32("--issuer-key", need(&got, "--issuer-key")?)?,
                    network_id: hex32("--network-id", need(&got, "--network-id")?)?,
                    max_height_span: number("--max-height-span", need(&got, "--max-height-span")?)?,
                },
                now_ms: got
                    .iter()
                    .find(|(f, _)| f == "--now-ms")
                    .map(|(_, v)| number("--now-ms", v))
                    .transpose()?,
            })
        }
        "open-payee" => {
            let got = pairs(
                rest,
                &[
                    "--payee-commitment",
                    "--permit-envelope-hex",
                    "--issuer-key",
                    "--network-id",
                    "--max-height-span",
                    "--observed-height",
                    "--now-ms",
                ],
            )?;
            Ok(Args {
                mode: Mode::OpenPayee {
                    payee_commitment: hex32(
                        "--payee-commitment",
                        need(&got, "--payee-commitment")?,
                    )?,
                    permit_envelope: hex_bytes(
                        "--permit-envelope-hex",
                        need(&got, "--permit-envelope-hex")?,
                        MAX_PERMIT_HEX_CHARS,
                    )?,
                    issuer_key: hex32("--issuer-key", need(&got, "--issuer-key")?)?,
                    network_id: hex32("--network-id", need(&got, "--network-id")?)?,
                    max_height_span: number("--max-height-span", need(&got, "--max-height-span")?)?,
                    observed_height: number("--observed-height", need(&got, "--observed-height")?)?,
                },
                now_ms: got
                    .iter()
                    .find(|(f, _)| f == "--now-ms")
                    .map(|(_, v)| number("--now-ms", v))
                    .transpose()?,
            })
        }
        other => Err(format!("unknown mode {other:?}")),
    }
}

// ---- error codes ----------------------------------------------------------

fn payload_code(e: CreditSignatureError) -> &'static str {
    match e {
        CreditSignatureError::UnsupportedSuite => "payload_unsupported_suite",
        CreditSignatureError::InvalidTerms => "payload_invalid_terms",
        CreditSignatureError::WrongNetwork => "payload_wrong_network",
        CreditSignatureError::WrongBorrower => "payload_wrong_borrower",
        CreditSignatureError::WrongPermit => "payload_wrong_permit",
        CreditSignatureError::BadSignature => "payload_bad_signature",
        CreditSignatureError::OutsideWindow => "payload_outside_window",
        CreditSignatureError::AllowanceExhausted => "payload_allowance_exhausted",
        CreditSignatureError::JournalFailure => "payload_journal_failure",
        CreditSignatureError::MalformedEncoding => "payload_malformed_encoding",
    }
}

/// The stable machine code of a delivery refusal.
pub fn error_code(e: &CreditDeliveryError) -> &'static str {
    match e {
        CreditDeliveryError::Malformed => "malformed",
        CreditDeliveryError::UnsupportedVersion => "unsupported_version",
        CreditDeliveryError::PayloadTooLarge => "payload_too_large",
        CreditDeliveryError::DigestMismatch => "digest_mismatch",
        CreditDeliveryError::PayloadMalformed => "payload_malformed",
        CreditDeliveryError::WrongKindForRecipient => "wrong_kind_for_recipient",
        CreditDeliveryError::EnvelopeBindingMismatch => "envelope_binding_mismatch",
        CreditDeliveryError::WrongRecipient => "wrong_recipient",
        CreditDeliveryError::Expired => "expired",
        CreditDeliveryError::Payload(inner) => payload_code(*inner),
    }
}

/// Plain text for a refusal code.
pub fn explain_code(code: &str) -> &'static str {
    match code {
        "malformed" => "These bytes are not a credit delivery envelope (truncated, too large, trailing bytes, wrong header or unknown kind).",
        "unsupported_version" => "The envelope is a version this tool does not read.",
        "payload_too_large" => "The envelope declares a payload larger than any permit or IOU.",
        "digest_mismatch" => "The payload does not match the digest in the envelope: it was altered or damaged after it was framed.",
        "payload_malformed" => "The payload does not decode as the kind the envelope declares.",
        "wrong_kind_for_recipient" => "This is not the kind of object you asked to open (a permit was opened as a payee, or an IOU as a borrower).",
        "envelope_binding_mismatch" => "The envelope names a recipient that is not the one inside the payload.",
        "wrong_recipient" => "The object is addressed to someone else: its borrower key or payee commitment is not the one you gave.",
        "expired" => "The delivery deadline in the envelope has passed.",
        "payload_unsupported_suite" => "The payload uses a signature suite this tool does not accept.",
        "payload_invalid_terms" => "The payload's own terms are not valid (zero amount, bad window or bad key).",
        "payload_wrong_network" => "The permit is for a different network than the one you gave.",
        "payload_wrong_borrower" => "The signer is not the borrower the permit names.",
        "payload_wrong_permit" => "The IOU names a different permit than the one you supplied.",
        "payload_bad_signature" => "The payload's signature does not verify under the key you gave.",
        "payload_outside_window" => "The height you gave is outside the permit's validity window.",
        "payload_allowance_exhausted" => "The permit's allowance is exhausted.",
        "payload_journal_failure" => "A local signing journal failed.",
        "payload_malformed_encoding" => "The payload bytes are not a valid permit or IOU encoding.",
        "permit_refused" => "The permit you supplied for opening this IOU was itself refused, so the IOU cannot be checked.",
        "ok" => "",
        _ => "The object was refused.",
    }
}

// ---- JSON output ----------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn obj(fields: &[(&str, String)]) -> String {
    let body: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{}:{v}", esc(k)))
        .collect();
    format!("{{{}}}", body.join(","))
}

fn permit_terms(p: &VerifiedCreditPermit, not_after_ms: Option<u64>) -> String {
    let t = p.terms();
    let mut f = vec![
        ("network_id", esc(&hex(&t.network_id))),
        ("policy_revision", esc(&hex(&t.policy_revision))),
        ("serial", esc(&hex(&t.serial))),
        ("borrower_key", esc(&hex(&t.borrower_key))),
        ("limit_micro", t.limit_micro.to_string()),
        ("issued_height", t.issued_height.to_string()),
        ("valid_through_height", t.valid_through_height.to_string()),
    ];
    if let Some(n) = not_after_ms {
        f.push(("not_after_ms", n.to_string()));
    }
    obj(&f)
}

fn kind_name(kind: CreditDeliveryKind) -> &'static str {
    match kind {
        CreditDeliveryKind::Permit => "permit",
        CreditDeliveryKind::Iou => "iou",
    }
}

struct Delivery {
    verdict: &'static str,
    code: String,
    explain: String,
    kind: Option<CreditDeliveryKind>,
    digest: Option<[u8; 32]>,
    bound: bool,
    signature_checked: bool,
    terms: Option<String>,
}

impl Delivery {
    fn refused(code: &str, bytes: &[u8], bound: bool) -> Self {
        let env = CreditDeliveryEnvelope::decode(bytes).ok();
        Self {
            verdict: "refused",
            code: code.to_string(),
            explain: explain_code(code).to_string(),
            kind: env.as_ref().map(|e| e.kind),
            digest: env.as_ref().map(|e| e.payload_digest),
            bound,
            signature_checked: false,
            terms: None,
        }
    }

    fn json(&self) -> String {
        obj(&[
            ("verdict", esc(self.verdict)),
            ("code", esc(&self.code)),
            ("explain", esc(&self.explain)),
            (
                "kind",
                self.kind.map_or("null".into(), |k| esc(kind_name(k))),
            ),
            (
                "digest",
                self.digest.map_or("null".into(), |d| esc(&hex(&d))),
            ),
            ("bound_to_recipient", self.bound.to_string()),
            ("signature_checked", self.signature_checked.to_string()),
            ("terms", self.terms.clone().unwrap_or_else(|| "null".into())),
        ])
    }
}

fn settlement_json() -> String {
    obj(&[
        ("established", "false".into()),
        ("state", esc("pending")),
        ("explain", esc(SETTLEMENT_EXPLAIN)),
    ])
}

fn structure(bytes: &[u8]) -> Delivery {
    let env = match CreditDeliveryEnvelope::decode(bytes) {
        Ok(e) => e,
        Err(e) => return Delivery::refused(error_code(&e), bytes, false),
    };
    if !env.digest_matches() {
        return Delivery::refused("digest_mismatch", bytes, false);
    }
    let terms = match env.kind {
        CreditDeliveryKind::Permit => match SignedCreditPermit::decode(&env.payload) {
            Ok(p) => {
                if p.terms.borrower_key != env.intended_payee {
                    return Delivery::refused("envelope_binding_mismatch", bytes, false);
                }
                let t = &p.terms;
                obj(&[
                    ("network_id", esc(&hex(&t.network_id))),
                    ("policy_revision", esc(&hex(&t.policy_revision))),
                    ("serial", esc(&hex(&t.serial))),
                    ("borrower_key", esc(&hex(&t.borrower_key))),
                    ("limit_micro", t.limit_micro.to_string()),
                    ("issued_height", t.issued_height.to_string()),
                    ("valid_through_height", t.valid_through_height.to_string()),
                    ("not_after_ms", env.not_after_ms.to_string()),
                ])
            }
            Err(_) => return Delivery::refused("payload_malformed", bytes, false),
        },
        CreditDeliveryKind::Iou => match SignedCreditIou::decode(&env.payload) {
            Ok(i) => {
                if i.terms.payee_commitment != env.intended_payee {
                    return Delivery::refused("envelope_binding_mismatch", bytes, false);
                }
                let t = &i.terms;
                obj(&[
                    ("permit_id", esc(&hex(&t.permit_id))),
                    ("sequence", t.sequence.to_string()),
                    ("payee_commitment", esc(&hex(&t.payee_commitment))),
                    ("amount_micro", t.amount_micro.to_string()),
                    ("not_after_ms", env.not_after_ms.to_string()),
                ])
            }
            Err(_) => return Delivery::refused("payload_malformed", bytes, false),
        },
    };
    Delivery {
        verdict: "verified",
        code: "ok".into(),
        explain: format!(
            "The envelope is well-formed, its digest matches its payload, and the payload decodes as a {}. This does NOT show the object is addressed to you, and the payload's own signature was not checked (that needs the issuer key or the permit). Open it with your own anchors to check both.",
            kind_name(env.kind)
        ),
        kind: Some(env.kind),
        digest: Some(env.payload_digest),
        bound: false,
        signature_checked: false,
        terms: Some(terms),
    }
}

fn open_borrower(
    bytes: &[u8],
    borrower_key: [u8; 32],
    issuer_key: &[u8; 32],
    network_id: &[u8; 32],
    max_height_span: u64,
    now_ms: u64,
) -> Delivery {
    let Ok(issuer) = VerifyingKey::from_suite_bytes(SignatureSuite::DEFAULT, issuer_key) else {
        return Delivery::refused("payload_invalid_terms", bytes, true);
    };
    let expected = ExpectedRecipient::Borrower {
        borrower_key,
        issuer: &issuer,
        network_id,
        max_height_span,
    };
    match open_delivery(bytes, expected, now_ms) {
        Ok(VerifiedDelivery::Permit(p)) => {
            let env = CreditDeliveryEnvelope::decode(bytes).ok();
            Delivery {
                verdict: "verified",
                code: "ok".into(),
                explain: "The envelope is intact (digest matches), not expired, addressed to the borrower key you gave, and the permit's signature verifies under the issuer key, network and span you gave. This shows what was delivered and by whom it was signed; it does not show the issuer is authorised, or that the permit is registered.".into(),
                kind: Some(CreditDeliveryKind::Permit),
                digest: Some(p.id().to_owned()),
                bound: true,
                signature_checked: true,
                terms: Some(permit_terms(&p, env.map(|e| e.not_after_ms))),
            }
        }
        Ok(VerifiedDelivery::Iou(_)) => Delivery::refused("wrong_kind_for_recipient", bytes, true),
        Err(e) => Delivery::refused(error_code(&e), bytes, true),
    }
}

/// The typed anchors an IOU is opened against.
struct PayeeAnchors<'a> {
    payee_commitment: [u8; 32],
    permit_envelope: &'a [u8],
    issuer_key: &'a [u8; 32],
    network_id: &'a [u8; 32],
    max_height_span: u64,
    observed_height: u64,
}

fn open_payee(bytes: &[u8], a: &PayeeAnchors<'_>, now_ms: u64) -> Delivery {
    let (
        payee_commitment,
        permit_envelope,
        issuer_key,
        network_id,
        max_height_span,
        observed_height,
    ) = (
        a.payee_commitment,
        a.permit_envelope,
        a.issuer_key,
        a.network_id,
        a.max_height_span,
        a.observed_height,
    );
    let Ok(issuer) = VerifyingKey::from_suite_bytes(SignatureSuite::DEFAULT, issuer_key) else {
        return Delivery::refused("permit_refused", bytes, true);
    };
    // The permit the IOU spends against: its own envelope is checked, and its
    // signature verified under the issuer key given, before it is used.
    let permit = (|| {
        let env = CreditDeliveryEnvelope::decode(permit_envelope).ok()?;
        if env.kind != CreditDeliveryKind::Permit || !env.digest_matches() {
            return None;
        }
        let signed = SignedCreditPermit::decode(&env.payload).ok()?;
        verify_credit_permit(&signed, &issuer, network_id, max_height_span).ok()
    })();
    let Some(permit) = permit else {
        return Delivery::refused("permit_refused", bytes, true);
    };
    let expected = ExpectedRecipient::Payee {
        payee_commitment,
        permit: &permit,
        observed_height,
    };
    match open_delivery(bytes, expected, now_ms) {
        Ok(VerifiedDelivery::Iou(i)) => {
            let t = i.terms();
            let env = CreditDeliveryEnvelope::decode(bytes).ok();
            let mut f = vec![
                ("permit_id", esc(&hex(&t.permit_id))),
                ("sequence", t.sequence.to_string()),
                ("payee_commitment", esc(&hex(&t.payee_commitment))),
                ("amount_micro", t.amount_micro.to_string()),
            ];
            if let Some(e) = env {
                f.push(("not_after_ms", e.not_after_ms.to_string()));
            }
            Delivery {
                verdict: "verified",
                code: "ok".into(),
                explain: "The envelope is intact (digest matches), not expired, addressed to the payee commitment you gave, and the IOU is signed by the borrower of the permit you supplied, within its window. This shows what was delivered; it does not show the permit is registered, the allowance unspent, or that anyone will pay.".into(),
                kind: Some(CreditDeliveryKind::Iou),
                digest: Some(i.digest().to_owned()),
                bound: true,
                signature_checked: true,
                terms: Some(obj(&f)),
            }
        }
        Ok(VerifiedDelivery::Permit(_)) => {
            Delivery::refused("wrong_kind_for_recipient", bytes, true)
        }
        Err(e) => Delivery::refused(error_code(&e), bytes, true),
    }
}

/// Inspect `bytes` and return the ONE line of JSON to print (no newline).
pub fn inspect(mode: &Mode, bytes: &[u8], now_ms: u64) -> String {
    let delivery = match mode {
        Mode::Structure => structure(bytes),
        Mode::OpenBorrower {
            borrower_key,
            issuer_key,
            network_id,
            max_height_span,
        } => open_borrower(
            bytes,
            *borrower_key,
            issuer_key,
            network_id,
            *max_height_span,
            now_ms,
        ),
        Mode::OpenPayee {
            payee_commitment,
            permit_envelope,
            issuer_key,
            network_id,
            max_height_span,
            observed_height,
        } => open_payee(
            bytes,
            &PayeeAnchors {
                payee_commitment: *payee_commitment,
                permit_envelope,
                issuer_key,
                network_id,
                max_height_span: *max_height_span,
                observed_height: *observed_height,
            },
            now_ms,
        ),
    };
    obj(&[
        ("tool", esc("mini-credit-inspect")),
        ("version", OUTPUT_VERSION.to_string()),
        ("mode", esc(mode.name())),
        ("delivery", delivery.json()),
        ("settlement", settlement_json()),
    ])
}
