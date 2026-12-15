//! `mini v3 ...`: the BETA V3 private-payment test wallet (D-0620).
//!
//! This command group is a *launcher*, not a library call. The wallet lives in
//! the separate `mini-v3-wallet` binary, which links the value layer
//! (`mini-value`, through `mini-private-payment`). `mini-cli` links the
//! governance layer (`mini-forge`), so it must never gain a dependency path
//! to the value layer (P1, Directive 16; CI checks this). `mini v3` therefore
//! spawns `mini-v3-wallet` as a separate process, exactly as `mini build run`
//! spawns the Wasmtime runner, and relays its output unchanged.
//!
//! Everything the wallet does is BETA/testnet-style, unaudited, on a
//! simulated local ledger, with no real value; see `mini v3 status`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{CliError, Result};

const WALLET_BIN_NAME: &str = if cfg!(windows) {
    "mini-v3-wallet.exe"
} else {
    "mini-v3-wallet"
};

fn wallet_binary_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(WALLET_BIN_NAME);
            if candidate.is_file() {
                return candidate;
            }
            // Cargo test binaries live in `<profile>/deps`; the sibling
            // binaries are one level up.
            if dir.file_name().is_some_and(|n| n == "deps") {
                if let Some(up) = dir.parent() {
                    let candidate = up.join(WALLET_BIN_NAME);
                    if candidate.is_file() {
                        return candidate;
                    }
                }
            }
        }
    }
    PathBuf::from(WALLET_BIN_NAME)
}

/// Forward `mini v3 <args>` to `mini-v3-wallet`, preserving `--json` and
/// `--home`, and relay stdout. A failing wallet becomes `CliError::V3Wallet`
/// carrying the wallet's own stable error code and message.
pub fn dispatch(home: &Path, args: Vec<String>, json: bool) -> Result<String> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "v3 needs a command: init | status | address | fees | fund | balance | intent | claim | submit | identity | receive | history (BETA test wallet, no real value)".into(),
        ));
    }
    let binary = wallet_binary_path();
    let mut command = Command::new(&binary);
    command.arg("--home").arg(home);
    if json {
        command.arg("--json");
    }
    let output = command
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            CliError::V3Wallet(format!(
                "failed to run {binary:?} -- is `mini-v3-wallet` installed next to `mini` or on PATH? ({e})"
            ))
        })?;
    let stdout = String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_string();
    if output.status.success() {
        return Ok(stdout);
    }
    // The wallet reports failures as a JSON envelope on stdout (--json) or a
    // line on stderr; either way keep its stable code and message.
    let detail = serde_json::from_str::<serde_json::Value>(&stdout)
        .ok()
        .and_then(|v| {
            Some(format!(
                "{}: {}",
                v.get("error_code")?.as_str()?,
                v.get("message")?.as_str()?
            ))
        })
        .unwrap_or_else(|| {
            String::from_utf8_lossy(&output.stderr)
                .trim()
                .trim_start_matches("error: ")
                .to_string()
        });
    Err(CliError::V3Wallet(detail))
}
