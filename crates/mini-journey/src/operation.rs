//! The typed operation boundary (D-0790): a CLOSED set of journey operations
//! with validated fields, each of which builds a FIXED command-line argument
//! vector and runs the same dispatch functions the `mini` CLI runs.
//!
//! This is what a local journey service exposes to a browser instead of a
//! command line. There is no variant that carries a free-form argument list,
//! no variant that names a command, and every file a variant mentions is an
//! [`ExchangeName`] resolved under the per-home exchange directory, so a
//! caller cannot point an operation at any other path.
//!
//! **What this is not.** It is not a new implementation (every variant calls
//! `dispatch_contact`, `dispatch_msg` or the identity and KEL functions), not
//! an authorization layer (whoever can run the service can run every
//! operation on its home), and not anonymous: the journey profile signs with
//! the identity root. Unaudited.

use std::fs;
use std::path::{Path, PathBuf};

use crate::contact::{self, InboxMessage};
use crate::credit::{self, CreditEntry, InspectMode, InspectRunner, Inspection};
use crate::error::{CliError, Result};
use crate::{identity, identity_lifecycle, store};

/// Directory (under the home) that holds every file a journey operation reads
/// or writes: cards, grants, sealed messages, KEL bundles and backups.
pub const EXCHANGE_DIR: &str = "exchange";
/// Largest file the exchange directory accepts or an operation reads.
pub const MAX_EXCHANGE_FILE_BYTES: usize = 192 * 1024;
/// Most files the exchange directory may hold.
pub const MAX_EXCHANGE_FILES: usize = 256;
/// Most files an exchange listing will return; beyond this it refuses rather
/// than silently dropping entries.
pub const MAX_EXCHANGE_LISTED: usize = 4096;
/// Longest message text, in bytes (the sealed-message limit).
pub const MAX_TEXT_BYTES: usize = crate::sealed::MAX_MESSAGE_BYTES;

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

/// A file name inside the exchange directory: 1 to 64 characters from
/// `A-Za-z0-9._-`, not starting with `.`, with no `..`. Never a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeName(String);

impl ExchangeName {
    pub fn parse(name: &str) -> Result<Self> {
        let ok = !name.is_empty()
            && name.len() <= 64
            && !name.starts_with('.')
            && !name.contains("..")
            // `.tmp` is the helper's temporary-file suffix: such a name could
            // be mistaken for (or collide with) a staging file.
            && !name.ends_with(".tmp")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(usage(
                "a file name is 1 to 64 characters from letters, digits, '.', '_' and '-', not starting with '.' and not ending in '.tmp'",
            ));
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A message-page cursor, as a previous page returned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsgCursor(String);

impl MsgCursor {
    pub fn parse(cursor: &str) -> Result<Self> {
        if !contact::valid_inbox_cursor(cursor) {
            return Err(usage("not a message page cursor"));
        }
        Ok(Self(cursor.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A 16-byte identifier as 32 lowercase hex characters (grant and message ids).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexId(String);

impl HexId {
    pub fn parse(id: &str) -> Result<Self> {
        if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(usage("an id is 32 lowercase hex characters"));
        }
        Ok(Self(id.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `did:mini:` identifier, checked by `did-mini`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidText(String);

impl DidText {
    pub fn parse(did: &str) -> Result<Self> {
        did_mini::Did::parse(did).map_err(|_| usage("not a did:mini identifier"))?;
        Ok(Self(did.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A message text: 1 to [`MAX_TEXT_BYTES`] bytes, no NUL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageText(String);

impl MessageText {
    pub fn parse(text: &str) -> Result<Self> {
        if text.is_empty() || text.len() > MAX_TEXT_BYTES || text.contains('\0') {
            return Err(usage(format!(
                "a message is 1 to {MAX_TEXT_BYTES} bytes of text"
            )));
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The closed set of journey operations. Each variant is one CLI command with
/// validated fields; see [`Operation::argv`] for the exact command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    IdentityShow,
    IdentityInit,
    /// Write the next-key escrow (a SECRET) to a new exchange file.
    IdentityBackupExport {
        file: ExchangeName,
    },
    /// Recover into an EMPTY home from an imported KEL bundle and escrow.
    IdentityRecover {
        kel_bundle: ExchangeName,
        escrow: ExchangeName,
    },
    /// Write this identity's public KEL bundle (hex) to an exchange file.
    KelExport {
        file: ExchangeName,
    },
    /// Trust the public KEL bundle in an imported exchange file.
    KelTrust {
        file: ExchangeName,
    },
    ContactCardCreate {
        file: ExchangeName,
    },
    GrantCreate {
        card: ExchangeName,
        budget: u32,
        valid_secs: u64,
        file: ExchangeName,
    },
    GrantAccept {
        file: ExchangeName,
    },
    GrantRevoke {
        grant: HexId,
    },
    ContactList,
    ContactDistrust {
        who: DidText,
        from_sn: u64,
    },
    ContactDistrustClear {
        who: DidText,
    },
    MsgSend {
        grant: HexId,
        text: MessageText,
        file: ExchangeName,
    },
    MsgSendRetry {
        message: HexId,
        file: ExchangeName,
    },
    MsgReceive {
        file: ExchangeName,
    },
    /// One page of received messages, newest first.
    MsgList {
        after: Option<MsgCursor>,
        limit: u32,
    },
    /// One received message by its grant id and message id.
    MsgRead {
        grant: HexId,
        message: HexId,
    },
    MsgOutbox,
    /// The received credit objects (from their metadata; never their bytes).
    CreditList {
        limit: u32,
    },
    /// Inspect one received credit object in the separate value-side
    /// inspector process, against typed anchors.
    CreditInspect {
        grant: HexId,
        message: HexId,
        mode: InspectMode,
    },
}

/// The outcome of one operation, typed. `envelope` is the single-line JSON
/// the CLI's `--json` would print for the same command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationResult {
    pub ok: bool,
    pub kind: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
    pub envelope: String,
    /// Listing lines (`contact list`, `msg outbox`), when the operation has them.
    pub lines: Vec<String>,
    /// Received text messages (`msg list` page, `msg read`, `msg receive`).
    pub messages: Vec<InboxMessage>,
    /// For `msg list`: every received text message, so a page can say
    /// "showing N of M".
    pub total: Option<u64>,
    /// For `msg list`: the cursor of the next (older) page, if any.
    pub next: Option<String>,
    /// For `credit list`: the received credit objects shown (newest first);
    /// `total` is how many exist.
    pub credit: Vec<CreditEntry>,
    /// For `credit inspect`: whether the inspector exists and what it said.
    pub inspection: Option<Inspection>,
}

pub fn exchange_dir(home: &Path) -> PathBuf {
    home.join(EXCHANGE_DIR)
}

/// Create the exchange directory (owner-only) if it is missing.
pub fn ensure_exchange_dir(home: &Path) -> Result<PathBuf> {
    let dir = exchange_dir(home);
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if !meta.is_dir() {
            return Err(CliError::Io("the exchange path is not a directory".into()));
        }
        return Ok(dir);
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .map_err(|e| CliError::Io(e.to_string()))?;
    Ok(dir)
}

/// The files in the exchange directory with their sizes, sorted by name.
pub fn exchange_list(home: &Path) -> Result<Vec<(String, u64)>> {
    let dir = ensure_exchange_dir(home)?;
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| CliError::Io(e.to_string()))? {
        let entry = entry.map_err(|e| CliError::Io(e.to_string()))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if ExchangeName::parse(&name).is_err() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.is_file() {
            out.push((name, meta.len()));
        }
    }
    if out.len() > MAX_EXCHANGE_LISTED {
        return Err(CliError::Io(format!(
            "the exchange directory holds more than {MAX_EXCHANGE_LISTED} files; remove files you no longer need"
        )));
    }
    out.sort();
    Ok(out)
}

/// Import a file into the exchange directory. Refuses an existing name and an
/// oversize file, and writes owner-only and atomically.
pub fn exchange_import(home: &Path, name: &ExchangeName, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_EXCHANGE_FILE_BYTES {
        return Err(usage(format!(
            "an imported file is 1 to {MAX_EXCHANGE_FILE_BYTES} bytes"
        )));
    }
    let dir = ensure_exchange_dir(home)?;
    if exchange_list(home)?.len() >= MAX_EXCHANGE_FILES {
        return Err(usage("the exchange directory is full"));
    }
    let path = dir.join(name.as_str());
    if fs::symlink_metadata(&path).is_ok() {
        return Err(usage(format!(
            "{} already exists in the exchange directory: pick another name",
            name.as_str()
        )));
    }
    identity::replace_seed_file(&path, bytes)
}

/// Read one exchange file (bounded, a plain file only).
pub fn exchange_read(home: &Path, name: &ExchangeName) -> Result<Vec<u8>> {
    let path = exchange_dir(home).join(name.as_str());
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        usage(format!(
            "{} is not in the exchange directory",
            name.as_str()
        ))
    })?;
    if !meta.is_file() || meta.len() > MAX_EXCHANGE_FILE_BYTES as u64 {
        return Err(usage(format!(
            "{} is not a plain file within bounds",
            name.as_str()
        )));
    }
    fs::read(&path).map_err(|e| CliError::Io(e.to_string()))
}

fn path_arg(exchange: &Path, name: &ExchangeName) -> String {
    exchange.join(name.as_str()).to_string_lossy().to_string()
}

impl Operation {
    /// The CLI command this operation is, e.g. `contact.card`.
    pub fn kind(&self) -> &'static str {
        match self {
            Operation::IdentityShow => "identity.show",
            Operation::IdentityInit => "identity.init",
            Operation::IdentityBackupExport { .. } => "identity.backup",
            Operation::IdentityRecover { .. } => "identity.recover",
            Operation::KelExport { .. } => "kel.export",
            Operation::KelTrust { .. } => "kel.trust",
            Operation::ContactCardCreate { .. } => "contact.card",
            Operation::GrantCreate { .. } => "contact.grant",
            Operation::GrantAccept { .. } => "contact.accept",
            Operation::GrantRevoke { .. } => "contact.revoke",
            Operation::ContactList => "contact.list",
            Operation::ContactDistrust { .. } | Operation::ContactDistrustClear { .. } => {
                "contact.distrust"
            }
            Operation::MsgSend { .. } | Operation::MsgSendRetry { .. } => "msg.send",
            Operation::MsgReceive { .. } => "msg.receive",
            Operation::MsgList { .. } => "msg.list",
            Operation::MsgRead { .. } => "msg.read",
            Operation::MsgOutbox => "msg.outbox",
            Operation::CreditList { .. } => "credit.list",
            Operation::CreditInspect { .. } => "credit.inspect",
        }
    }

    /// Whether the operation reads or writes exchange files (the UI's
    /// Import/Export operations).
    pub fn uses_exchange_files(&self) -> bool {
        matches!(
            self,
            Operation::IdentityBackupExport { .. }
                | Operation::IdentityRecover { .. }
                | Operation::KelExport { .. }
                | Operation::KelTrust { .. }
                | Operation::ContactCardCreate { .. }
                | Operation::GrantCreate { .. }
                | Operation::GrantAccept { .. }
                | Operation::MsgSend { .. }
                | Operation::MsgSendRetry { .. }
                | Operation::MsgReceive { .. }
        )
    }

    /// The exact command-line arguments (after the global flags `--home PATH
    /// --json`) of the equivalent `mini` invocation. `KelExport` is `mini kel
    /// export` whose output the service writes to its file; `KelTrust` passes
    /// the file's hex text, as `mini kel trust HEX` does.
    pub fn argv(&self, exchange: &Path) -> Result<Vec<String>> {
        let s = |v: &str| v.to_string();
        Ok(match self {
            Operation::IdentityShow => vec![s("identity"), s("show")],
            Operation::IdentityInit => vec![s("identity"), s("init")],
            Operation::IdentityBackupExport { file } => {
                vec![
                    s("identity"),
                    s("backup"),
                    s("--out"),
                    path_arg(exchange, file),
                ]
            }
            Operation::IdentityRecover { kel_bundle, escrow } => vec![
                s("identity"),
                s("recover"),
                s("--bundle"),
                path_arg(exchange, kel_bundle),
                s("--escrow"),
                path_arg(exchange, escrow),
            ],
            Operation::KelExport { .. } => vec![s("kel"), s("export")],
            Operation::KelTrust { file } => {
                let bytes = read_in(exchange, file)?;
                let text =
                    String::from_utf8(bytes).map_err(|_| usage("a KEL bundle file is hex text"))?;
                vec![s("kel"), s("trust"), text.trim().to_string()]
            }
            Operation::ContactCardCreate { file } => {
                vec![
                    s("contact"),
                    s("card"),
                    s("--out"),
                    path_arg(exchange, file),
                ]
            }
            Operation::GrantCreate {
                card,
                budget,
                valid_secs,
                file,
            } => {
                if *budget == 0 || *budget > 16 || *valid_secs == 0 || *valid_secs > 31_536_000 {
                    return Err(usage(
                        "a grant budget is 1 to 16 messages and its validity 1 second to 1 year",
                    ));
                }
                vec![
                    s("contact"),
                    s("grant"),
                    s("--card"),
                    path_arg(exchange, card),
                    s("--budget"),
                    budget.to_string(),
                    s("--valid-secs"),
                    valid_secs.to_string(),
                    s("--out"),
                    path_arg(exchange, file),
                ]
            }
            Operation::GrantAccept { file } => {
                vec![s("contact"), s("accept"), path_arg(exchange, file)]
            }
            Operation::GrantRevoke { grant } => {
                vec![s("contact"), s("revoke"), grant.as_str().to_string()]
            }
            Operation::ContactList => vec![s("contact"), s("list")],
            Operation::ContactDistrust { who, from_sn } => vec![
                s("contact"),
                s("distrust"),
                who.as_str().to_string(),
                s("--from"),
                from_sn.to_string(),
            ],
            Operation::ContactDistrustClear { who } => vec![
                s("contact"),
                s("distrust"),
                who.as_str().to_string(),
                s("--clear"),
            ],
            Operation::MsgSend { grant, text, file } => {
                if text.as_str().starts_with('-') {
                    return Err(usage(
                        "a message text that starts with '-' cannot be written as a command line; the service runs the typed form, which has no such limit",
                    ));
                }
                vec![
                    s("msg"),
                    s("send"),
                    s("--grant"),
                    grant.as_str().to_string(),
                    s("--text"),
                    text.as_str().to_string(),
                    s("--out"),
                    path_arg(exchange, file),
                ]
            }
            Operation::MsgSendRetry { message, file } => vec![
                s("msg"),
                s("send"),
                s("--retry"),
                message.as_str().to_string(),
                s("--out"),
                path_arg(exchange, file),
            ],
            Operation::MsgReceive { file } => {
                vec![s("msg"), s("receive"), path_arg(exchange, file)]
            }
            // The CLI lists every name; the page and cursor are the service's.
            Operation::MsgList { .. } => vec![s("msg"), s("list")],
            Operation::MsgRead { grant, message } => vec![
                s("msg"),
                s("read"),
                grant.as_str().to_string(),
                message.as_str().to_string(),
            ],
            Operation::MsgOutbox => vec![s("msg"), s("outbox")],
            // No CLI command: the service inspects through a separate
            // value-side process (see `credit::inspector_args`).
            Operation::CreditList { .. } | Operation::CreditInspect { .. } => {
                return Err(usage(
                    "credit list and credit inspect have no `mini` command line",
                ))
            }
        })
    }
}

fn read_in(exchange: &Path, name: &ExchangeName) -> Result<Vec<u8>> {
    let path = exchange.join(name.as_str());
    let meta = fs::symlink_metadata(&path).map_err(|_| {
        usage(format!(
            "{} is not in the exchange directory",
            name.as_str()
        ))
    })?;
    if !meta.is_file() || meta.len() > MAX_EXCHANGE_FILE_BYTES as u64 {
        return Err(usage(format!(
            "{} is not a plain file within bounds",
            name.as_str()
        )));
    }
    fs::read(&path).map_err(|e| CliError::Io(e.to_string()))
}

/// Run one operation against `home` and return its typed result. Errors are
/// returned as a result with `ok == false` and the CLI's own error text.
pub fn run(home: &Path, op: &Operation) -> OperationResult {
    run_with(home, op, &credit::NoInspector)
}

/// [`run`] with the runner that executes the value-side credit inspector.
pub fn run_with(home: &Path, op: &Operation, runner: &dyn InspectRunner) -> OperationResult {
    let kind = op.kind().to_string();
    match run_inner(home, op, runner) {
        Ok(out) => OperationResult {
            ok: true,
            kind,
            error_code: None,
            message: None,
            envelope: out.envelope,
            lines: out.lines,
            messages: out.messages,
            total: out.total,
            next: out.next,
            credit: out.credit,
            inspection: out.inspection,
        },
        Err(e) => OperationResult {
            ok: false,
            envelope: crate::json::err_envelope(&kind, e.error_code(), &e.to_string()),
            kind,
            error_code: Some(e.error_code().to_string()),
            message: Some(e.to_string()),
            lines: Vec::new(),
            messages: Vec::new(),
            total: None,
            next: None,
            credit: Vec::new(),
            inspection: None,
        },
    }
}

/// What `run_inner` hands back.
#[derive(Default)]
struct Outcome {
    envelope: String,
    lines: Vec<String>,
    messages: Vec<InboxMessage>,
    total: Option<u64>,
    next: Option<String>,
    credit: Vec<CreditEntry>,
    inspection: Option<Inspection>,
}

impl Outcome {
    fn envelope(envelope: String) -> Self {
        Self {
            envelope,
            ..Self::default()
        }
    }
}

impl Operation {
    /// The exchange file this operation CREATES, if any. Every such operation
    /// refuses an existing name (see [`refuse_existing_output`]).
    pub fn output_file(&self) -> Option<&ExchangeName> {
        match self {
            Operation::IdentityBackupExport { file }
            | Operation::KelExport { file }
            | Operation::ContactCardCreate { file }
            | Operation::GrantCreate { file, .. }
            | Operation::MsgSend { file, .. }
            | Operation::MsgSendRetry { file, .. } => Some(file),
            _ => None,
        }
    }
}

/// An operation that writes an exchange file never replaces one that is
/// already there: exporting a KEL under the name of a recovery escrow must not
/// destroy the escrow. The same plain refusal as an import under a taken name.
fn refuse_existing_output(home: &Path, exchange: &Path, op: &Operation) -> Result<()> {
    if let Some(name) = op.output_file() {
        if fs::symlink_metadata(exchange.join(name.as_str())).is_ok() {
            return Err(usage(format!(
                "{} already exists in the exchange directory: pick another name",
                name.as_str()
            )));
        }
        // Checked BEFORE the operation writes or spends anything (a message
        // send consumes budget), so a full directory never makes a file that
        // the listing cannot show.
        if exchange_list(home)?.len() >= MAX_EXCHANGE_FILES {
            return Err(usage(format!(
                "the exchange directory is full ({MAX_EXCHANGE_FILES} files): nothing was written"
            )));
        }
    }
    Ok(())
}

impl Operation {
    /// The typed `contact` command this operation is, if it is one. The same
    /// value `parse_contact` makes from [`Operation::argv`]: a golden test
    /// holds the two equal, so the CLI and the service cannot disagree.
    pub fn contact_cmd(&self, exchange: &Path) -> Option<contact::ContactCmd> {
        Some(match self {
            Operation::ContactCardCreate { file } => contact::ContactCmd::Card {
                out: path_arg(exchange, file),
                valid_secs: None,
            },
            Operation::GrantCreate {
                card,
                budget,
                valid_secs,
                file,
            } => contact::ContactCmd::Grant {
                card_file: path_arg(exchange, card),
                budget: *budget,
                valid: *valid_secs,
                out: path_arg(exchange, file),
            },
            Operation::GrantAccept { file } => contact::ContactCmd::Accept {
                file: path_arg(exchange, file),
            },
            Operation::GrantRevoke { grant } => contact::ContactCmd::Revoke { id: id16(grant) },
            Operation::ContactList => contact::ContactCmd::List,
            Operation::ContactDistrust { who, from_sn } => contact::ContactCmd::Distrust {
                who: did_mini::Did::parse(who.as_str()).ok()?,
                from: Some(*from_sn),
                clear: false,
            },
            Operation::ContactDistrustClear { who } => contact::ContactCmd::Distrust {
                who: did_mini::Did::parse(who.as_str()).ok()?,
                from: None,
                clear: true,
            },
            _ => return None,
        })
    }

    /// The typed `msg` command this operation is, if it is one.
    pub fn msg_cmd(&self, exchange: &Path) -> Option<contact::MsgCmd> {
        Some(match self {
            Operation::MsgSend { grant, text, file } => contact::MsgCmd::Send {
                id: id16(grant),
                content: contact::SendContent::Text(text.as_str().to_string()),
                out: path_arg(exchange, file),
            },
            Operation::MsgSendRetry { message, file } => contact::MsgCmd::Retry {
                mid: id16(message),
                out: path_arg(exchange, file),
            },
            Operation::MsgReceive { file } => contact::MsgCmd::Receive {
                file: path_arg(exchange, file),
            },
            Operation::MsgList { .. } => contact::MsgCmd::List,
            Operation::MsgRead { grant, message } => contact::MsgCmd::Read {
                grant: grant.as_str().to_string(),
                message: message.as_str().to_string(),
            },
            Operation::MsgOutbox => contact::MsgCmd::Outbox,
            _ => return None,
        })
    }
}

/// A validated 32-hex id as 16 bytes.
fn id16(id: &HexId) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id.as_str()[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}

fn run_inner(home: &Path, op: &Operation, runner: &dyn InspectRunner) -> Result<Outcome> {
    let exchange = ensure_exchange_dir(home)?;
    refuse_existing_output(home, &exchange, op)?;
    match op {
        Operation::CreditList { limit } => {
            let (entries, total) = credit::credit_list(home, *limit as usize)?;
            return Ok(Outcome {
                envelope: crate::json::ok_envelope("credit.list", Vec::new()),
                credit: entries,
                total: Some(total),
                ..Outcome::default()
            });
        }
        Operation::CreditInspect {
            grant,
            message,
            mode,
        } => {
            let inspection = credit::inspect(home, grant, message, mode, runner)?;
            return Ok(Outcome {
                envelope: crate::json::ok_envelope("credit.inspect", Vec::new()),
                inspection: Some(inspection),
                ..Outcome::default()
            });
        }
        _ => {}
    }
    // Every operation runs its typed form directly: no value (a message
    // text, a file name) is ever re-parsed as command-line arguments.
    if let Some(cmd) = op.contact_cmd(&exchange) {
        let envelope = contact::execute_contact(home, cmd, true)?;
        let lines = match op {
            Operation::ContactList => contact::grant_lines(home)?,
            _ => Vec::new(),
        };
        return Ok(Outcome {
            envelope,
            lines,
            ..Outcome::default()
        });
    }
    if let Some(cmd) = op.msg_cmd(&exchange) {
        // Which received messages exist before a receive, so the one it adds
        // can be named in the result whatever page it would fall on.
        let before = matches!(op, Operation::MsgReceive { .. }).then(|| contact::inbox_names(home));
        let envelope = contact::execute_msg(home, cmd, true)?;
        let mut out = Outcome::envelope(envelope);
        match op {
            Operation::MsgOutbox => out.lines = outbox_ids(home),
            Operation::MsgList { after, limit } => {
                let page = contact::inbox_page(
                    home,
                    after.as_ref().map(MsgCursor::as_str),
                    *limit as usize,
                )?;
                out.messages = page.messages;
                out.total = Some(page.total);
                out.next = page.next;
            }
            Operation::MsgRead { grant, message } => {
                out.messages = vec![contact::inbox_read(home, grant.as_str(), message.as_str())?];
            }
            Operation::MsgReceive { .. } => {
                let before = before.unwrap_or_default();
                for name in contact::inbox_names(home).difference(&before) {
                    if let Some((g, m)) = name.strip_suffix(".msg").and_then(|s| s.split_once('-'))
                    {
                        out.messages.push(contact::inbox_read(home, g, m)?);
                    }
                }
            }
            _ => {}
        }
        return Ok(out);
    }
    let rendered = match op {
        Operation::IdentityShow => identity::cmd_show_result(home)?.render(true, "identity.show"),
        Operation::IdentityInit => identity::cmd_init_result(home)?.render(true, "identity.init"),
        Operation::IdentityBackupExport { file } => {
            identity_lifecycle::backup(home, &path_arg(&exchange, file))?
                .render(true, "identity.backup")
        }
        Operation::IdentityRecover { kel_bundle, escrow } => identity_lifecycle::recover(
            home,
            &path_arg(&exchange, kel_bundle),
            &path_arg(&exchange, escrow),
        )?
        .render(true, "identity.recover"),
        Operation::KelExport { file } => {
            let result = identity::cmd_export_kel_result(home)?;
            identity::replace_seed_file(&exchange.join(file.as_str()), result.human.as_bytes())?;
            result.render(true, "kel.export")
        }
        Operation::KelTrust { file } => {
            let bytes = read_in(&exchange, file)?;
            let text =
                String::from_utf8(bytes).map_err(|_| usage("a KEL bundle file is hex text"))?;
            store::cmd_trust_kel_result(home, text.trim(), None)?.render(true, "kel.trust")
        }
        _ => return Err(usage("unsupported operation")),
    };
    Ok(Outcome::envelope(rendered))
}

/// Recorded outbound message ids, as `msg outbox` lists them.
pub fn outbox_ids(home: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(home.join("outbox"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| !n.contains('.'))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_never_paths() {
        for ok in ["card", "a.b-c_d", "bob.card", "x".repeat(64).as_str()] {
            assert!(ExchangeName::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "..",
            "a..b",
            "../x",
            "a/b",
            "a\\b",
            "/etc/passwd",
            "a b",
            "a\0b",
            "é",
            "x".repeat(65).as_str(),
        ] {
            assert!(ExchangeName::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ids_dids_and_texts_are_validated() {
        assert!(HexId::parse(&"a".repeat(32)).is_ok());
        for bad in [
            "",
            "A".repeat(32).as_str(),
            "a".repeat(31).as_str(),
            "g".repeat(32).as_str(),
        ] {
            assert!(HexId::parse(bad).is_err());
        }
        assert!(DidText::parse("not a did").is_err());
        assert!(MessageText::parse("hello").is_ok());
        assert!(MessageText::parse("").is_err());
        assert!(MessageText::parse(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}
