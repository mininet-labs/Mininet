//! `mini-chain-node` — chain follower. See the library docs for exactly what
//! this is and is not (a follower: not a validator, unaudited, one peer).
//!
//! ```text
//! mini-chain-node follow --state DIR --trust DIR --peer HOST:PORT [--claim-evidence DIR [--claim-verify-bin PATH]]
//!                        [--interval-secs N] [--iterations N]
//! mini-chain-node status --state DIR --trust DIR [--claim-evidence DIR [--claim-verify-bin PATH]] [--key-image HEX]
//! mini-chain-node serve  --state DIR --listen HOST:PORT [--connections N]
//! ```

use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use mini_chain_node::{
    hex, locate_binary, open_archive, unhex, Follower, NodeError, ProcessClaimVerifier, Trust,
};
use mini_consensus::net::serve_state_sync_stream;
use mini_consensus::ConsensusArchive;

struct Args(Vec<String>);

impl Args {
    fn take(&mut self, flag: &str) -> Result<Option<String>, NodeError> {
        match self.0.iter().position(|a| a == flag) {
            None => Ok(None),
            Some(i) => {
                if i + 1 >= self.0.len() {
                    return Err(NodeError::Usage(format!("{flag} needs a value")));
                }
                let v = self.0.remove(i + 1);
                self.0.remove(i);
                Ok(Some(v))
            }
        }
    }

    fn require(&mut self, flag: &str) -> Result<String, NodeError> {
        self.take(flag)?
            .ok_or_else(|| NodeError::Usage(format!("{flag} is required")))
    }

    fn number(&mut self, flag: &str) -> Result<Option<u64>, NodeError> {
        self.take(flag)?
            .map(|v| {
                v.parse()
                    .map_err(|_| NodeError::Usage(format!("{flag} must be a number")))
            })
            .transpose()
    }

    fn finish(self) -> Result<(), NodeError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(NodeError::Usage(format!(
                "unexpected arguments: {:?}",
                self.0
            )))
        }
    }
}

fn resolve(addr: &str) -> Result<SocketAddr, NodeError> {
    addr.to_socket_addrs()
        .map_err(|e| NodeError::Usage(format!("bad address {addr:?}: {e}")))?
        .next()
        .ok_or_else(|| NodeError::Usage(format!("address {addr:?} resolved to nothing")))
}

/// At most this many connections are served at once; further ones are closed
/// immediately (admission limit), so idle or stalled peers cannot queue honest
/// followers behind them beyond this many slots.
const MAX_CONCURRENT: usize = 4;
/// Per read/write timeout, handshake included.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Absolute lifetime of one connection; a watchdog shuts the socket down.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(20);

fn serve_loop(
    archive: &ConsensusArchive,
    listener: &TcpListener,
    connections: Option<u64>,
) -> Result<(), NodeError> {
    let active = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let mut accepted = 0u64;
        while connections.is_none_or(|n| accepted < n) {
            let Ok((stream, _)) = listener.accept() else {
                continue;
            };
            accepted += 1;
            if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
                active.fetch_sub(1, Ordering::SeqCst);
                eprintln!("serve: at capacity, connection refused");
                continue; // dropping the stream closes it
            }
            let active = &active;
            scope.spawn(move || {
                let (done_tx, done_rx) = mpsc::channel::<()>();
                if let Ok(killer) = stream.try_clone() {
                    std::thread::spawn(move || {
                        if done_rx.recv_timeout(CONNECTION_DEADLINE).is_err() {
                            let _ = killer.shutdown(Shutdown::Both);
                        }
                    });
                }
                if let Err(e) = serve_state_sync_stream(archive, stream, IO_TIMEOUT) {
                    eprintln!("serve: connection failed: {e}");
                }
                let _ = done_tx.send(());
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(())
}

/// The weak-subjectivity window for pinned checkpoints (only consulted when the
/// trust directory has a `checkpoints.txt`): `--ws-height-window N`,
/// `--ws-age-secs N`, and `--now-ms N` to pin the local clock (tests).
fn checkpoint_policy(args: &mut Args) -> Result<mini_chain_node::CheckpointPolicy, NodeError> {
    let mut policy = mini_chain_node::CheckpointPolicy::default();
    if let Some(n) = args.number("--ws-height-window")? {
        policy.window.max_height_lag = n;
    }
    if let Some(n) = args.number("--ws-age-secs")? {
        policy.window.max_age_ms = n.saturating_mul(1000);
    }
    policy.now_ms = args.number("--now-ms")?;
    Ok(policy)
}

/// A process verifier from `--claim-evidence`/`--claim-verify-bin`, if asked.
fn verifier(args: &mut Args) -> Result<Option<Arc<dyn mini_execution::ClaimVerifier>>, NodeError> {
    let evidence = args.take("--claim-evidence")?;
    let binary = args.take("--claim-verify-bin")?;
    Ok(match (evidence, binary) {
        (Some(evidence), binary) => Some(Arc::new(ProcessClaimVerifier::new(
            locate_binary(binary.as_deref().map(std::path::Path::new)),
            PathBuf::from(evidence),
        ))),
        (None, Some(_)) => {
            return Err(NodeError::Usage(
                "--claim-verify-bin needs --claim-evidence".to_string(),
            ))
        }
        (None, None) => None,
    })
}

fn run(argv: Vec<String>) -> Result<(), NodeError> {
    let mut it = argv.into_iter();
    let cmd = it.next().ok_or_else(|| {
        NodeError::Usage("expected a command: follow | status | serve".to_string())
    })?;
    let mut args = Args(it.collect());
    match cmd.as_str() {
        "follow" => {
            let state = PathBuf::from(args.require("--state")?);
            let trust = PathBuf::from(args.require("--trust")?);
            let peer = resolve(&args.require("--peer")?)?;
            let interval = args.number("--interval-secs")?.unwrap_or(0);
            let iterations = args.number("--iterations")?;
            let verifier = verifier(&mut args)?;
            let policy = checkpoint_policy(&mut args)?;
            args.finish()?;
            let mut follower = Follower::open_with(&state, Trust::load(&trust)?, verifier, policy)?;
            let mut done = 0u64;
            loop {
                done += 1;
                let result = follower.sync_from(peer);
                let one_shot = interval == 0;
                match result {
                    Ok(outcome) => {
                        println!(
                            "sync=ok\nverified_before={}\nverified_after={}\nrounds={}",
                            outcome.before, outcome.after, outcome.rounds
                        );
                        print!("{}", follower.status().render());
                    }
                    // A bad peer must not kill a watching follower, and must
                    // never move its head; one-shot runs report and fail.
                    // A follower that synced a state contradicting its pinned
                    // checkpoint is not retried: it stops, and a restart refuses.
                    Err(e) if follower.is_quarantined() => {
                        print!("{}", follower.status().render());
                        return Err(e);
                    }
                    Err(e) if !one_shot => {
                        eprintln!("error: {e}");
                        println!("sync=failed");
                        print!("{}", follower.status().render());
                    }
                    Err(e) => {
                        print!("{}", follower.status().render());
                        return Err(e);
                    }
                }
                let _ = std::io::stdout().flush();
                if one_shot || iterations.is_some_and(|n| done >= n) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(interval));
            }
        }
        "status" => {
            let state = PathBuf::from(args.require("--state")?);
            let trust = PathBuf::from(args.require("--trust")?);
            let key_image = args.take("--key-image")?;
            let verifier = verifier(&mut args)?;
            let policy = checkpoint_policy(&mut args)?;
            args.finish()?;
            let follower = Follower::open_with(&state, Trust::load(&trust)?, verifier, policy)?;
            print!("{}", follower.status().render());
            if let Some(key_image) = key_image {
                let key_image = unhex(&key_image)
                    .ok_or_else(|| NodeError::Usage("--key-image must be hex".to_string()))?;
                println!(
                    "claim_digest={}",
                    follower
                        .claim_for_key_image(&key_image)
                        .map_or("none".to_string(), |d| hex(&d))
                );
            }
            Ok(())
        }
        "serve" => {
            let state = PathBuf::from(args.require("--state")?);
            let listen = resolve(&args.require("--listen")?)?;
            let connections = args.number("--connections")?;
            args.finish()?;
            let archive = open_archive(&state)?;
            let listener = TcpListener::bind(listen)
                .map_err(|e| NodeError::Transport(format!("bind {listen}: {e}")))?;
            let local = listener
                .local_addr()
                .map_err(|e| NodeError::Transport(e.to_string()))?;
            println!("listening={local}");
            let _ = std::io::stdout().flush();
            serve_loop(&archive, &listener, connections)
        }
        other => Err(NodeError::Usage(format!("unknown command {other:?}"))),
    }
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
