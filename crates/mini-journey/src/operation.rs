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
use crate::error::{CliError, Result};
use crate::{identity, identity_lifecycle, store};

/// Directory (under the home) that holds every file a journey operation reads
/// or writes: cards, grants, sealed messages, KEL bundles and backups.
pub const EXCHANGE_DIR: &str = "exchange";
/// Largest file the exchange directory accepts or an operation reads.
pub const MAX_EXCHANGE_FILE_BYTES: usize = 192 * 1024;
/// Most files the exchange directory may hold.
pub const MAX_EXCHANGE_FILES: usize = 256;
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
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(usage(
                "a file name is 1 to 64 characters from letters, digits, '.', '_' and '-', not starting with '.'",
            ));
        }
        Ok(Self(name.to_string()))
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
    MsgList,
    MsgOutbox,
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
    /// Received text messages (`msg list`, `msg receive`), when applicable.
    pub messages: Vec<InboxMessage>,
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
    out.sort();
    out.truncate(MAX_EXCHANGE_FILES);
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
            Operation::MsgList => "msg.list",
            Operation::MsgOutbox => "msg.outbox",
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
            Operation::MsgSend { grant, text, file } => vec![
                s("msg"),
                s("send"),
                s("--grant"),
                grant.as_str().to_string(),
                s("--text"),
                text.as_str().to_string(),
                s("--out"),
                path_arg(exchange, file),
            ],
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
            Operation::MsgList => vec![s("msg"), s("list")],
            Operation::MsgOutbox => vec![s("msg"), s("outbox")],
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
    let kind = op.kind().to_string();
    match run_inner(home, op) {
        Ok((envelope, lines, messages)) => OperationResult {
            ok: true,
            kind,
            error_code: None,
            message: None,
            envelope,
            lines,
            messages,
        },
        Err(e) => OperationResult {
            ok: false,
            envelope: crate::json::err_envelope(&kind, e.error_code(), &e.to_string()),
            kind,
            error_code: Some(e.error_code().to_string()),
            message: Some(e.to_string()),
            lines: Vec::new(),
            messages: Vec::new(),
        },
    }
}

type Outcome = (String, Vec<String>, Vec<InboxMessage>);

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
fn refuse_existing_output(exchange: &Path, op: &Operation) -> Result<()> {
    if let Some(name) = op.output_file() {
        if fs::symlink_metadata(exchange.join(name.as_str())).is_ok() {
            return Err(usage(format!(
                "{} already exists in the exchange directory: pick another name",
                name.as_str()
            )));
        }
    }
    Ok(())
}

fn run_inner(home: &Path, op: &Operation) -> Result<Outcome> {
    let exchange = ensure_exchange_dir(home)?;
    refuse_existing_output(&exchange, op)?;
    let argv = op.argv(&exchange)?;
    let rest: Vec<String> = argv[1..].to_vec();
    match (argv[0].as_str(), op) {
        ("identity", _) => Ok((identity_command(home, rest)?, Vec::new(), Vec::new())),
        ("kel", Operation::KelExport { file }) => {
            let result = identity::cmd_export_kel_result(home)?;
            identity::replace_seed_file(&exchange.join(file.as_str()), result.human.as_bytes())?;
            Ok((result.render(true, "kel.export"), Vec::new(), Vec::new()))
        }
        ("kel", Operation::KelTrust { .. }) => {
            let result = store::cmd_trust_kel_result(home, &rest[1], None)?;
            Ok((result.render(true, "kel.trust"), Vec::new(), Vec::new()))
        }
        ("contact", _) => {
            let envelope = contact::dispatch_contact(home, rest, true)?;
            let lines = match op {
                Operation::ContactList => contact::grant_lines(home)?,
                _ => Vec::new(),
            };
            Ok((envelope, lines, Vec::new()))
        }
        ("msg", _) => {
            let envelope = contact::dispatch_msg(home, rest, true)?;
            let lines = match op {
                Operation::MsgOutbox => outbox_ids(home),
                _ => Vec::new(),
            };
            let messages = match op {
                Operation::MsgList | Operation::MsgReceive { .. } => contact::inbox_messages(home),
                _ => Vec::new(),
            };
            Ok((envelope, lines, messages))
        }
        _ => Err(usage("unsupported operation")),
    }
}

/// `mini identity ...` for the four identity operations, mirroring the CLI's
/// own dispatch.
fn identity_command(home: &Path, mut args: Vec<String>) -> Result<String> {
    let noun = args.remove(0);
    let result = match noun.as_str() {
        "show" => identity::cmd_show_result(home),
        "init" => identity::cmd_init_result(home),
        "backup" => identity_lifecycle::cmd_backup(home, &mut args),
        "recover" => identity_lifecycle::cmd_recover(home, &mut args),
        _ => Err(usage("unsupported identity operation")),
    }?;
    Ok(result.render(true, &format!("identity.{noun}")))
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
