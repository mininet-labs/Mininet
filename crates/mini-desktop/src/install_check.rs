//! `mininet-desktop --check`: does this copy of the client actually work here?
//!
//! Installing files proves nothing about running them. This walks the first
//! minutes of a tester's life through the real sibling application core: start
//! it, create an identity in the platform vault, publish a profile and a post,
//! stop the core, start it again, unlock, and read the same post back.
//!
//! It runs in a fresh temporary home and never opens the owner's own. It does
//! no networking. A pass says these binaries work together on this machine; it
//! says nothing about a peer, a router, or the window (`--check-window`).

use crate::app_service::{operation_id, Client};
use mini_app_protocol::{AccountStatus, Command, FeedOrder, FeedScope, Reply};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const REPLY_WAIT: Duration = Duration::from_secs(35);
const POST: &str = "Mininet install check";

/// A new, empty home that is removed again when the check ends.
pub struct TemporaryHome(PathBuf);

impl TemporaryHome {
    /// Create it and point this process, and every child it starts, at it.
    /// Must run before any thread starts. The core is also forced to be the
    /// installed sibling: checking some other binary would prove nothing.
    pub fn enter() -> Result<Self, String> {
        let name = mini_crypto::random_32().map_err(|_| "no OS randomness".to_string())?;
        let name: String = name[..8].iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("mininet-check-{name}"));
        std::fs::create_dir(&path)
            .map_err(|error| format!("could not create a temporary home: {error}"))?;
        std::env::set_var("MININET_HOME", &path);
        std::env::remove_var("MININET_APP_SERVICE");
        Ok(Self(path))
    }
}

impl Drop for TemporaryHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ask(client: &Client, command: Command) -> Result<Reply, String> {
    client
        .request(command)?
        .recv_timeout(REPLY_WAIT)
        .map_err(|_| "the application core did not answer".to_string())?
}

fn status(client: &Client, command: Command) -> Result<AccountStatus, String> {
    match ask(client, command)? {
        Reply::Status(status) => Ok(status),
        other => Err(format!("unexpected reply {other:?}")),
    }
}

fn shows_post(client: &Client) -> Result<(), String> {
    let feed = ask(
        client,
        Command::FeedSnapshot {
            order: FeedOrder::Chronological,
            scope: FeedScope::Everyone,
            limit: 10,
        },
    )?;
    match feed {
        Reply::Feed(cards) if cards.iter().filter(|c| c.own && c.body == POST).count() == 1 => {
            Ok(())
        }
        Reply::Feed(cards) => Err(format!("the post is not in a feed of {}", cards.len())),
        other => Err(format!("unexpected reply {other:?}")),
    }
}

fn step<T>(
    out: &mut impl Write,
    name: &str,
    run: impl FnOnce() -> Result<T, String>,
) -> Result<T, ()> {
    match run() {
        Ok(value) => {
            let _ = writeln!(out, "ok    {name}");
            Ok(value)
        }
        Err(error) => {
            let _ = writeln!(out, "FAIL  {name}: {error}");
            Err(())
        }
    }
}

fn walk(out: &mut impl Write) -> Result<(), ()> {
    let client = step(out, "start the application core", Client::spawn)?;
    step(out, "a new home has no identity", || {
        let status = status(&client, Command::Status)?;
        (!status.root_created)
            .then_some(())
            .ok_or_else(|| "it already has one".into())
    })?;
    let did = step(out, "create an identity in the platform vault", || {
        status(&client, Command::CreateRoot)?
            .human_did
            .ok_or_else(|| "no identity was returned".into())
    })?;
    step(out, "publish a profile", || {
        ask(
            &client,
            Command::PublishProfile {
                operation_id: operation_id("check-profile"),
                display_name: "Install check".into(),
                bio: String::new(),
            },
        )
    })?;
    step(out, "publish a post", || {
        ask(
            &client,
            Command::PublishPost {
                operation_id: operation_id("check-post"),
                text: POST.into(),
            },
        )
    })?;
    step(out, "read the post back", || shows_post(&client))?;
    // Dropping the client stops the core and waits for it to exit.
    drop(client);
    let client = step(out, "restart the application core", Client::spawn)?;
    step(out, "the identity is back, and locked", || {
        let status = status(&client, Command::Status)?;
        if status.identity_unlocked {
            return Err("it was unlocked without being asked".into());
        }
        (status.human_did.as_deref() == Some(did.as_str()))
            .then_some(())
            .ok_or_else(|| "it is missing or different".into())
    })?;
    step(out, "unlock it", || {
        status(&client, Command::UnlockIdentity)?
            .identity_unlocked
            .then_some(())
            .ok_or_else(|| "it stayed locked".into())
    })?;
    step(out, "the post survived the restart", || shows_post(&client))
}

/// Run the check, one line per step. `true` only if every step passed.
pub fn run(out: &mut impl Write) -> bool {
    let passed = match step(out, "make a temporary home", TemporaryHome::enter) {
        Ok(_home) => walk(out).is_ok(),
        Err(()) => false,
    };
    let _ = writeln!(
        out,
        "{}",
        if passed {
            "PASS  this installation works on this machine (no network was used)"
        } else {
            "FAIL  this installation does not work; please report the lines above"
        }
    );
    passed
}

/// The window could not open. Say so where a person will see it: a windowed
/// program has no console, so an error written to stderr would simply vanish.
pub fn report_window_failure(home: &Path, error: &str) {
    let text = format!(
        "Mininet could not open its window.\r\n\r\nReason: {error}\r\n\r\n\
         The most common cause is missing OpenGL 2.0 support: on a virtual \
         machine, over Remote Desktop, or with the basic display driver Windows \
         uses before a graphics driver is installed. If this PC has no graphics \
         driver installed, install it and try again.\r\n\r\n\
         Your identity and posts are not affected.\r\n"
    );
    let _ = std::fs::create_dir_all(home);
    let file = home.join("startup-error.txt");
    let _ = writeln!(std::io::stderr(), "{text}");
    #[cfg_attr(not(windows), allow(unused_variables))]
    let written = std::fs::write(&file, text).is_ok();
    // A fixed system program, never one found through PATH.
    #[cfg(windows)]
    if written {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        let _ = std::process::Command::new(root.join("System32").join("notepad.exe"))
            .arg(&file)
            .spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_failure_leaves_a_readable_reason() {
        // On Windows this would open Notepad on the test machine.
        if cfg!(windows) {
            return;
        }
        let home = std::env::temp_dir().join(format!("mininet-window-{}", std::process::id()));
        report_window_failure(&home, "no GL");
        let text = std::fs::read_to_string(home.join("startup-error.txt")).unwrap();
        assert!(text.contains("Reason: no GL") && text.contains("OpenGL 2.0"));
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn a_failed_step_is_named_and_stops_the_walk() {
        let mut out = Vec::new();
        assert!(step(&mut out, "good", || Ok::<_, String>(1)).is_ok());
        assert!(step(&mut out, "bad", || Err::<(), _>("why".to_string())).is_err());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ok    good\nFAIL  bad: why\n"
        );
    }
}
