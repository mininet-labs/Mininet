//! `mini` — the developer spine's command-line tool (Batch 1,
//! `docs/design/self-hosted-forge-spine.md`, D-0066). Wraps already-real
//! library code (`did-mini`, `mini-forge`, `mini-store`, `mini-objects`) so
//! a human can actually drive identity, repo, and governed-review
//! operations without hand-writing Rust against the library API.
//!
//! ## What this proves
//!
//! Batch 1's exit condition: two developers can exchange a signed proposed
//! commit, review the exact commit, and reach a governed canonical branch
//! head without GitHub being the authority. That exchange can use either a
//! shared `--store` path (a synced folder, a USB stick, anything that
//! copies files — content-addressed signed objects are safe to share via
//! any medium) or, as of `mini sync` (Batch 5, `crate::sync`), a real TCP
//! connection between two `mini` homes with no shared filesystem at all.
//! The release-facing `mini release serve`/`retrieve` commands add a bounded
//! exact object closure on that same channel; they still require explicit
//! local KEL trust and the existing governed-release check.
//! `mini build serve`/`dispatch` similarly add one bounded remote build over
//! the encrypted channel while preserving the out-of-process Wasmtime runner
//! boundary and treating every worker result as untrusted evidence.
//!
//! Git snapshot migration and export mirrors (`git`), safe snapshot workspaces
//! (`repo commit --workspace`), structured exact-head reviews (`pr --json`),
//! and saved peer endpoints (`remote`) provide the native developer workflow.
//! See `docs/design/native-forge-migration.md` for the supported boundary.
//!
//! ## Honest limits
//!
//! - No key rotation from the CLI yet (`crate::identity`'s module docs).
//! - `mini service run` now hosts authenticated native synchronization with
//!   bounded workers; it is an owner-invoked foreground process suitable for
//!   supervision. Legacy `mini sync` remains bounded per invocation. There
//!   is no local daemon IPC/event-subscription API or automatic discovery.
//!   Native release serving remains one request per invocation; source sync
//!   never becomes a persistent forced-update service.
//! - The per-home sequence counter (`crate::sequence`) serializes concurrent
//!   invocations with an OS-backed lock, but other files in a home are not a
//!   general transaction boundary.
//! - `repo branch --set` is a raw, ungoverned pointer move (the same
//!   primitive `mini-forge::set_branch` always was) — only `repo status`'s
//!   governed canonical heads (via `resolve_project`) are authoritative.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod admission_gate;
mod beta;
mod beta_grants;
mod beta_identity;
mod beta_wallet;
mod build;
mod cli;
mod coordination;
mod corroboration;
mod git;
mod installer;
mod intake;
mod keystone;
mod maintenance;
mod pr;
mod project;
mod provenance;
mod release;
mod remote;
mod repo;
mod resident;
mod search;
mod seed;
mod selftest;
mod service;
mod standing;
mod storage;
mod swarm;
mod sync;
mod transport;
mod v3;
mod windows;
mod witness;

pub use cli::run;

/// Beta builds only: if the tester set `MININET_BETA_DIAGNOSTICS_DIR`, record
/// coarse local events there (D-0579, D-0700): connection route and outcome
/// class, and storage-guard levels. A production build does not even read the
/// variable, and nothing is ever sent anywhere.
#[cfg(feature = "beta-diagnostics")]
pub fn install_beta_diagnostics() {
    let Some(dir) = std::env::var_os("MININET_BETA_DIAGNOSTICS_DIR") else {
        return;
    };
    match mini_diag::open_dir(std::path::Path::new(&dir)) {
        Ok(diag) => {
            mini_diag::install(diag);
            eprintln!(
                "mini: BETA diagnostics ON: coarse events are stored locally and never sent."
            );
        }
        Err(_) => eprintln!("mini: beta diagnostics directory unusable; continuing without"),
    }
}

/// Production build: diagnostics are not compiled in and nothing is read.
#[cfg(not(feature = "beta-diagnostics"))]
pub fn install_beta_diagnostics() {}
// The identity/contact journey lives in `mini-journey` (D-0789); the CLI
// dispatches over it. `identity` and `store` stay public here because tests and
// embedders reach them as `mini_cli::identity` / `mini_cli::store`.
use mini_journey::{contact, error, identity_lifecycle, json, safety, seal, sequence};
pub use mini_journey::{identity, store};
pub use mini_journey::{CliError, Result};

/// Render a failed command as the same single-line JSON envelope shape
/// [`json::CommandResult::render`] uses on success
/// (`{"ok":false,"kind":...,"error_code":...,"message":...}`) --
/// `crate::cli::run` itself cannot return this: its `Result<String>`
/// contract keeps `Err` meaning "the command failed" for every existing
/// Rust caller (tests, any future in-process embedder), so turning a
/// failure into an `Ok(json_string)` there would silently break that.
/// `main.rs`, which owns the actual process/stdout boundary a scripting
/// caller of `--json` cares about, calls this directly instead.
pub fn json_error_envelope(kind: &str, error: &CliError) -> String {
    json::err_envelope(kind, error.error_code(), &error.to_string())
}

/// Best-effort "what command was this" label for [`json_error_envelope`],
/// computed the same way a human reads a command line: the first two
/// tokens that are neither a recognized global flag nor that flag's
/// value. Never load-bearing for anything but a diagnostic field.
pub fn command_kind(args: &[String]) -> String {
    let mut parts = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--home" || a == "--store" {
            skip_next = true;
            continue;
        }
        if a.starts_with("--") {
            continue;
        }
        parts.push(a.as_str());
        if parts.len() == 2 {
            break;
        }
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join(".")
    }
}
