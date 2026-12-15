//! Beta-only diagnostics for Mininet.
//!
//! The rule this crate exists to enforce: **a production build keeps no logs.**
//!
//! * **Compile-time gate.** The file writer exists only with the `beta` cargo
//!   feature. Without it every function here is a no-op and no sink type is
//!   compiled, so a production binary cannot write diagnostics even by mistake
//!   or by a flag. (`tools/check_no_prod_diagnostics.py` fails CI if a default
//!   build enables the feature.)
//! * **Runtime opt-in.** Even a beta build writes nothing until the tester
//!   passes a directory. Nothing is ever sent anywhere: there is no network
//!   code in this crate and it has no dependencies.
//! * **Closed vocabulary.** An event is a value of the [`Event`] enum made of
//!   small enums and bucketed counts. There is no free-text field, so a caller
//!   cannot log a DID, an onion address, an IP address, an object id, a link,
//!   post text, a file path or an operating-system error string, because the
//!   type has nowhere to put one. Coarsening (deciles, count buckets, relative
//!   seconds) limits what even the allowed fields reveal.
//! * **Bounded and short-lived.** One file per run, hard size cap, a few runs
//!   kept, old runs deleted at start, owner-only permissions on Unix, and a
//!   one-call [`clear`].
//!
//! What this is NOT: it is not a security or audit log, it is not tamper-evident,
//! and it does not make a node anonymous. Timing and event *counts* still say
//! something about what a machine did; that is why it is beta-only, local-only
//! and opt-in. A tester who shares a [`report`] is choosing to share it.

#![forbid(unsafe_code)]

use std::fmt;

/// What the node is doing with the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeMode {
    /// Started offline: no network activity.
    Offline,
    /// Anonymous-only networking enabled.
    Anonymous,
}

/// Where Tor comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorBackend {
    /// A Tor this process started and supervises.
    Spawned,
    /// A Tor the system already runs, reached over loopback.
    External,
}

/// Outcome of a public read served to a reader (never who asked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    /// An answer with content or a listing.
    Served,
    /// Not approved or not present (deliberately not distinguished).
    NotAvailable,
    /// Malformed or over a limit.
    BadRequest,
    /// The service was stopped, revoked or expired.
    Unavailable,
}

/// A count reduced to a bucket so exact volumes are not recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bucket {
    Zero,
    One,
    Few,
    Many,
}

impl Bucket {
    /// Bucket a count: 0, 1, 2 to 9, 10 or more.
    pub fn of(n: usize) -> Self {
        match n {
            0 => Bucket::Zero,
            1 => Bucket::One,
            2..=9 => Bucket::Few,
            _ => Bucket::Many,
        }
    }
}

/// Why the node's Tor went away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossCause {
    /// The supervised Tor process exited.
    ProcessExited,
    /// The control connection to the system Tor failed.
    ControlLost,
}

/// Why the node stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// The owner asked it to stop.
    Owner,
    /// A failure stopped it.
    Failure,
}

/// Which part of the product reported an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    Anon,
    Cli,
}

/// A coarse error class. Never the error's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    Io,
    Malformed,
    LimitExceeded,
    Denied,
    Expired,
    Other,
}

/// Which way a public delivery went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Send,
    Receive,
}

/// How a public delivery ended. Never who it was with or what it carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Delivered,
    /// The peer, the admission gate or a price ceiling refused it.
    Rejected,
    /// The peer could not be reached or the exchange failed.
    Unavailable,
    /// A stop request ended it.
    Interrupted,
}

/// Which beta-wallet operation committed or failed. Never amounts or accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletOp {
    Register,
    Policy,
    Grant,
    Approval,
    Transfer,
}

/// Which route an outbound `mini` connection took. Coarse on purpose: never the
/// proxy address, the target, or the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncRoute {
    /// An ordinary direct connection.
    Direct,
    /// Through the owner's loopback SOCKS5 proxy (anonymous mode).
    ViaProxy,
}

/// How an outbound connection attempt ended. Never the error's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectOutcome {
    Connected,
    /// The peer or the proxy refused it.
    Refused,
    /// It did not complete in time.
    Timeout,
    /// Anything else.
    Failed,
}

/// The storage guard's coarse level: no byte counts, no paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageLevel {
    Ok,
    Low,
    Critical,
}

/// Everything that can be recorded. Closed on purpose: adding a variant is a
/// reviewed edit to this file, which is where the privacy review happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    NodeStarted {
        mode: NodeMode,
    },
    TorBackend {
        kind: TorBackend,
    },
    /// Tor's bootstrap progress in tenths (0 to 10), not the exact percent.
    TorBootstrap {
        decile: u8,
    },
    OnionServiceCreated,
    LocatorIssued {
        renewal: bool,
    },
    PublicRead {
        outcome: ReadOutcome,
    },
    WithdrawalsApplied {
        count: Bucket,
    },
    TorLost {
        cause: LossCause,
    },
    NodeStopped {
        reason: StopReason,
    },
    Error {
        subsystem: Subsystem,
        class: ErrorClass,
    },
    Delivery {
        direction: Direction,
        outcome: DeliveryOutcome,
    },
    WalletCommit {
        op: WalletOp,
        ok: bool,
    },
    /// An outbound `mini` connection attempt (sync, remote, seed, search,
    /// witness, build): the route and how it ended, never who or where.
    SyncConnect {
        route: SyncRoute,
        outcome: ConnectOutcome,
    },
    /// The storage guard's level before and after its housekeeping pass.
    StorageGuard {
        before: StorageLevel,
        after: StorageLevel,
    },
}

impl fmt::Display for Event {
    /// A single line fragment: lowercase words, `=` and digits only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn mode(m: &NodeMode) -> &'static str {
            match m {
                NodeMode::Offline => "offline",
                NodeMode::Anonymous => "anonymous",
            }
        }
        match self {
            Event::NodeStarted { mode: m } => write!(f, "node_started mode={}", mode(m)),
            Event::TorBackend { kind } => write!(
                f,
                "tor_backend kind={}",
                match kind {
                    TorBackend::Spawned => "spawned",
                    TorBackend::External => "external",
                }
            ),
            Event::TorBootstrap { decile } => {
                write!(f, "tor_bootstrap decile={}", (*decile).min(10))
            }
            Event::OnionServiceCreated => write!(f, "onion_service_created"),
            Event::LocatorIssued { renewal } => {
                write!(f, "locator_issued renewal={}", u8::from(*renewal))
            }
            Event::PublicRead { outcome } => write!(
                f,
                "public_read outcome={}",
                match outcome {
                    ReadOutcome::Served => "served",
                    ReadOutcome::NotAvailable => "not_available",
                    ReadOutcome::BadRequest => "bad_request",
                    ReadOutcome::Unavailable => "unavailable",
                }
            ),
            Event::WithdrawalsApplied { count } => write!(
                f,
                "withdrawals_applied count={}",
                match count {
                    Bucket::Zero => "0",
                    Bucket::One => "1",
                    Bucket::Few => "2_9",
                    Bucket::Many => "10_plus",
                }
            ),
            Event::TorLost { cause } => write!(
                f,
                "tor_lost cause={}",
                match cause {
                    LossCause::ProcessExited => "process_exited",
                    LossCause::ControlLost => "control_lost",
                }
            ),
            Event::NodeStopped { reason } => write!(
                f,
                "node_stopped reason={}",
                match reason {
                    StopReason::Owner => "owner",
                    StopReason::Failure => "failure",
                }
            ),
            Event::Delivery { direction, outcome } => write!(
                f,
                "delivery direction={} outcome={}",
                match direction {
                    Direction::Send => "send",
                    Direction::Receive => "receive",
                },
                match outcome {
                    DeliveryOutcome::Delivered => "delivered",
                    DeliveryOutcome::Rejected => "rejected",
                    DeliveryOutcome::Unavailable => "unavailable",
                    DeliveryOutcome::Interrupted => "interrupted",
                }
            ),
            Event::WalletCommit { op, ok } => write!(
                f,
                "wallet_commit op={} ok={}",
                match op {
                    WalletOp::Register => "register",
                    WalletOp::Policy => "policy",
                    WalletOp::Grant => "grant",
                    WalletOp::Approval => "approval",
                    WalletOp::Transfer => "transfer",
                },
                u8::from(*ok)
            ),
            Event::SyncConnect { route, outcome } => write!(
                f,
                "sync_connect route={} outcome={}",
                match route {
                    SyncRoute::Direct => "direct",
                    SyncRoute::ViaProxy => "via_proxy",
                },
                match outcome {
                    ConnectOutcome::Connected => "connected",
                    ConnectOutcome::Refused => "refused",
                    ConnectOutcome::Timeout => "timeout",
                    ConnectOutcome::Failed => "failed",
                }
            ),
            Event::StorageGuard { before, after } => {
                fn level(l: &StorageLevel) -> &'static str {
                    match l {
                        StorageLevel::Ok => "ok",
                        StorageLevel::Low => "low",
                        StorageLevel::Critical => "critical",
                    }
                }
                write!(
                    f,
                    "storage_guard before={} after={}",
                    level(before),
                    level(after)
                )
            }
            Event::Error { subsystem, class } => write!(
                f,
                "error subsystem={} class={}",
                match subsystem {
                    Subsystem::Anon => "anon",
                    Subsystem::Cli => "cli",
                },
                match class {
                    ErrorClass::Io => "io",
                    ErrorClass::Malformed => "malformed",
                    ErrorClass::LimitExceeded => "limit_exceeded",
                    ErrorClass::Denied => "denied",
                    ErrorClass::Expired => "expired",
                    ErrorClass::Other => "other",
                }
            ),
        }
    }
}

#[cfg(feature = "beta")]
mod sink;
#[cfg(feature = "beta")]
pub use sink::{clear, install, open_dir, report, Diag, MAX_RUN_BYTES, MAX_RUN_FILES};

/// Whether this build can write diagnostics at all. A constant, so a
/// production build's callers can see (and the compiler can fold) that it is off.
pub const COMPILED_IN: bool = cfg!(feature = "beta");

/// Record an event on the process-wide recorder, if a beta build installed one.
/// In a production build this is an empty function.
#[inline(always)]
pub fn record(event: Event) {
    #[cfg(feature = "beta")]
    sink::record_global(event);
    #[cfg(not(feature = "beta"))]
    let _ = event;
}

/// Whether anything is currently recording (always false in production).
#[inline(always)]
pub fn enabled() -> bool {
    #[cfg(feature = "beta")]
    {
        sink::enabled_global()
    }
    #[cfg(not(feature = "beta"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_event() -> Vec<Event> {
        let mut v = vec![
            Event::NodeStarted {
                mode: NodeMode::Offline,
            },
            Event::NodeStarted {
                mode: NodeMode::Anonymous,
            },
            Event::TorBackend {
                kind: TorBackend::Spawned,
            },
            Event::TorBackend {
                kind: TorBackend::External,
            },
            Event::TorBootstrap { decile: 0 },
            Event::TorBootstrap { decile: 10 },
            Event::TorBootstrap { decile: 255 },
            Event::OnionServiceCreated,
            Event::LocatorIssued { renewal: false },
            Event::LocatorIssued { renewal: true },
            Event::TorLost {
                cause: LossCause::ProcessExited,
            },
            Event::TorLost {
                cause: LossCause::ControlLost,
            },
            Event::NodeStopped {
                reason: StopReason::Owner,
            },
            Event::NodeStopped {
                reason: StopReason::Failure,
            },
        ];
        for o in [
            ReadOutcome::Served,
            ReadOutcome::NotAvailable,
            ReadOutcome::BadRequest,
            ReadOutcome::Unavailable,
        ] {
            v.push(Event::PublicRead { outcome: o });
        }
        for b in [Bucket::Zero, Bucket::One, Bucket::Few, Bucket::Many] {
            v.push(Event::WithdrawalsApplied { count: b });
        }
        for d in [Direction::Send, Direction::Receive] {
            for o in [
                DeliveryOutcome::Delivered,
                DeliveryOutcome::Rejected,
                DeliveryOutcome::Unavailable,
                DeliveryOutcome::Interrupted,
            ] {
                v.push(Event::Delivery {
                    direction: d,
                    outcome: o,
                });
            }
        }
        for op in [
            WalletOp::Register,
            WalletOp::Policy,
            WalletOp::Grant,
            WalletOp::Approval,
            WalletOp::Transfer,
        ] {
            for ok in [false, true] {
                v.push(Event::WalletCommit { op, ok });
            }
        }
        for route in [SyncRoute::Direct, SyncRoute::ViaProxy] {
            for outcome in [
                ConnectOutcome::Connected,
                ConnectOutcome::Refused,
                ConnectOutcome::Timeout,
                ConnectOutcome::Failed,
            ] {
                v.push(Event::SyncConnect { route, outcome });
            }
        }
        for before in [StorageLevel::Ok, StorageLevel::Low, StorageLevel::Critical] {
            for after in [StorageLevel::Ok, StorageLevel::Low, StorageLevel::Critical] {
                v.push(Event::StorageGuard { before, after });
            }
        }
        for c in [
            ErrorClass::Io,
            ErrorClass::Malformed,
            ErrorClass::LimitExceeded,
            ErrorClass::Denied,
            ErrorClass::Expired,
            ErrorClass::Other,
        ] {
            v.push(Event::Error {
                subsystem: Subsystem::Anon,
                class: c,
            });
        }
        v
    }

    #[test]
    fn every_event_renders_as_plain_lowercase_tokens() {
        for e in every_event() {
            let text = e.to_string();
            assert!(!text.is_empty());
            assert!(
                text.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'_'
                    || b == b'='
                    || b == b' '),
                "{text}"
            );
            assert!(text.len() <= 64, "{text}");
        }
    }

    #[test]
    fn counts_are_bucketed_and_deciles_clamped() {
        assert_eq!(Bucket::of(0), Bucket::Zero);
        assert_eq!(Bucket::of(1), Bucket::One);
        assert_eq!(Bucket::of(2), Bucket::Few);
        assert_eq!(Bucket::of(9), Bucket::Few);
        assert_eq!(Bucket::of(10), Bucket::Many);
        assert_eq!(Bucket::of(usize::MAX), Bucket::Many);
        assert_eq!(
            Event::TorBootstrap { decile: 255 }.to_string(),
            "tor_bootstrap decile=10"
        );
    }

    #[cfg(not(feature = "beta"))]
    #[test]
    fn a_production_build_cannot_record_anything() {
        // A compile-time assertion: this test only exists without the feature.
        const { assert!(!COMPILED_IN) };
        assert!(!enabled());
        record(Event::OnionServiceCreated);
        assert!(!enabled());
    }
}
