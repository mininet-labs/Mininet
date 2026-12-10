//! `mini safety block | unblock | list` -- the viewer-local blocklist
//! (`mini-safety`), persisted under `--home`.
//!
//! **What this is, and is not.** Blocking is a statement about what *this
//! device* renders. It is not a network action: it revokes no grant, sends no
//! notice and gives the blocked party no signal. Since D-0778 exactly three
//! places consult it: `remote add --peer`, `remote sync` and `service run
//! --allow-peer` refuse a blocked identity. Nothing else does, because the
//! CLI has no feed, inbox or message command to filter (see
//! `docs/design/pilot-three-phone-journey.md`); a service that is already
//! running keeps the peer list it started with.

use std::path::{Path, PathBuf};

use did_mini::Did;
use mini_safety::{BlockIdentityRequest, SafetyProfile, UnblockIdentityRequest};

use crate::error::{CliError, Result};

const FILE: &str = "safety.lines";

fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

fn load(home: &Path) -> Result<SafetyProfile> {
    match std::fs::read_to_string(path(home)) {
        Ok(text) => SafetyProfile::from_lines(text.lines())
            .map_err(|e| CliError::Usage(format!("corrupt safety list: {e:?}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SafetyProfile::new()),
        Err(e) => Err(CliError::Io(e.to_string())),
    }
}

fn save(home: &Path, profile: &SafetyProfile) -> Result<()> {
    std::fs::create_dir_all(home).map_err(|e| CliError::Io(e.to_string()))?;
    let mut text = profile.to_lines().join("\n");
    text.push('\n');
    mini_durable::atomic_replace(&path(home), text.as_bytes())
        .map_err(|e| CliError::Io(e.to_string()))
}

/// Refuse to pair with an identity this device's own blocklist names. The
/// list is viewer-local (principle 10): this decides only what THIS device
/// will connect to or serve, never anyone's network access, and nothing is
/// sent to the blocked party.
pub(crate) fn refuse_if_blocked(home: &Path, identity: &Did) -> Result<()> {
    if load(home)?.is_blocked(identity) {
        return Err(CliError::Usage(format!(
            "{} is on this device's blocklist (`mini safety list`); `mini safety unblock` it first",
            identity.as_str()
        )));
    }
    Ok(())
}

fn did(arg: &str) -> Result<Did> {
    Did::parse(arg).map_err(|e| CliError::Usage(format!("not a did:mini identifier: {e}")))
}

pub fn dispatch(home: &Path, mut args: Vec<String>) -> Result<String> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "safety needs a command: block DID [--reason TEXT] | unblock DID | list".into(),
        ));
    }
    let noun = args.remove(0);
    let reason = args
        .iter()
        .position(|a| a == "--reason")
        .and_then(|i| (i + 1 < args.len()).then_some(i))
        .map(|i| {
            let r = args.remove(i + 1);
            args.remove(i);
            r
        });
    match noun.as_str() {
        "block" => {
            let [target] = args.as_slice() else {
                return Err(CliError::Usage(
                    "usage: safety block DID [--reason TEXT]".into(),
                ));
            };
            let blocked = did(target)?;
            let mut profile = load(home)?;
            let added = profile.block_identity(BlockIdentityRequest {
                blocked: blocked.clone(),
                reason,
            });
            save(home, &profile)?;
            Ok(format!(
                "{} {} (local to this device; nothing was sent to them)",
                if added { "blocked" } else { "already blocked" },
                blocked.as_str()
            ))
        }
        "unblock" => {
            let [target] = args.as_slice() else {
                return Err(CliError::Usage("usage: safety unblock DID".into()));
            };
            let blocked = did(target)?;
            let mut profile = load(home)?;
            let removed = profile.unblock_identity(UnblockIdentityRequest {
                blocked: blocked.clone(),
            });
            save(home, &profile)?;
            Ok(format!(
                "{} {}",
                if removed {
                    "unblocked"
                } else {
                    "was not blocked"
                },
                blocked.as_str()
            ))
        }
        "list" => {
            if !args.is_empty() {
                return Err(CliError::Usage("usage: safety list".into()));
            }
            let profile = load(home)?;
            let mut out = format!("blocked={}", profile.blocked_count());
            for id in profile.blocked_identities() {
                out.push_str(&format!("\nblock {}", id.as_str()));
            }
            Ok(out)
        }
        other => Err(CliError::Usage(format!(
            "unknown `safety` subcommand: {other:?}"
        ))),
    }
}
