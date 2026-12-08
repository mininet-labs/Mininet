//! `serve` / `fetch`: claim evidence over a mutually authenticated TCP session
//! typed `TransportPurpose::ClaimFetch` (`mini-claim-transport`). Both sides
//! must hold the other's identity logs (`identity trust-kel`); an unknown or
//! wrong peer, or a session authenticated for another purpose, moves no claim.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use did_mini::{Did, FreshnessPins};
use mini_bearer::{Bearer, Initiator, Responder, TcpBearer};
use mini_claim_transport::{fetch_claims, serve_claims, QuotaLimits, ServeQuota};
use mini_shielded_verify::exchange::ClaimRequest;
use mini_transport_security::{
    authenticate_established_initiator, authenticate_established_responder, LocalSessionIdentity,
    PeerExpectation, ReplayCache, TransportPurpose,
};
use serde_json::Value;

use crate::wallet::{drop_unverifiable, flags_all, write_atomic, Wallet};
use crate::{hex, hex32, no_more, now_ms, require_flag, take_flag, Out, Result, WalletError};

const SESSION_LEAD_MS: u64 = 5_000;
const SESSION_LIFETIME_MS: u64 = 120_000;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(20);

fn net_err(error: impl std::fmt::Display) -> WalletError {
    WalletError::new("transport", format!("claim transport: {error}"))
}

fn peer_arg(args: &mut Vec<String>, context: &str) -> Result<Did> {
    Did::parse(&require_flag(args, "--peer", context)?)
        .map_err(|e| WalletError::usage(format!("{context}: --peer is not a DID: {e}")))
}

pub(crate) fn serve(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let context = "serve";
    let listen = require_flag(&mut args, "--listen", context)?;
    let peer = peer_arg(&mut args, context)?;
    let ready_file = take_flag(&mut args, "--ready-file")?;
    let max_connections = take_flag(&mut args, "--max-connections")?
        .map(|v| v.parse::<u32>())
        .transpose()
        .map_err(|_| WalletError::usage("--max-connections must be a whole number"))?
        .unwrap_or(1)
        .clamp(1, 64);
    let timeout_secs = take_flag(&mut args, "--timeout-secs")?
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| WalletError::usage("--timeout-secs must be a whole number"))?
        .unwrap_or(60)
        .clamp(1, 3_600);
    no_more(args, context)?;
    let address: SocketAddr = listen
        .parse()
        .map_err(|_| WalletError::usage("--listen must be a numeric ip:port"))?;
    let (peer_root, peer_device) = w.trusted_peer(&peer)?;
    let (human, device) = w.identity()?;
    let pool = w.load_pool("outbox")?;
    let listener = TcpListener::bind(address).map_err(WalletError::io)?;
    listener.set_nonblocking(true).map_err(WalletError::io)?;
    let bound = listener.local_addr().map_err(WalletError::io)?;
    if let Some(path) = ready_file {
        write_atomic(std::path::Path::new(&path), bound.to_string().as_bytes())?;
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut quota = ServeQuota::new(QuotaLimits::default());
    let mut freshness = FreshnessPins::new();
    let mut replay = ReplayCache::new(64).map_err(net_err)?;
    let (mut accepted, mut sent) = (0u64, 0u64);
    let mut failures: Vec<Value> = Vec::new();
    while accepted < u64::from(max_connections) && Instant::now() < deadline {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(POLL);
                continue;
            }
            Err(e) => return Err(WalletError::io(e)),
        };
        accepted += 1;
        let result = (|| -> Result<usize> {
            stream.set_nonblocking(false).map_err(WalletError::io)?;
            stream
                .set_read_timeout(Some(IO_TIMEOUT))
                .map_err(WalletError::io)?;
            stream
                .set_write_timeout(Some(IO_TIMEOUT))
                .map_err(WalletError::io)?;
            let mut bearer = TcpBearer::from_stream(stream).map_err(net_err)?;
            let hello = bearer.recv().map_err(net_err)?;
            let (channel, response) = Responder::respond(&hello).map_err(net_err)?;
            bearer.send(&response).map_err(net_err)?;
            let now = now_ms();
            let mut connection = authenticate_established_responder(
                bearer,
                channel,
                LocalSessionIdentity::new(human.did(), &device, w.routing_key()),
                TransportPurpose::ClaimFetch,
                now.saturating_sub(SESSION_LEAD_MS),
                now + SESSION_LIFETIME_MS,
                now,
                PeerExpectation::identity(&peer_root, &peer_device),
                &mut freshness,
                &mut replay,
            )
            .map_err(net_err)?;
            let outcome = serve_claims(&mut connection, &pool, &mut quota, now).map_err(net_err)?;
            Ok(outcome.claims_sent)
        })();
        match result {
            Ok(n) => sent += n as u64,
            Err(e) => failures.push(Value::String(e.message)),
        }
    }
    Ok(Out::new(format!(
        "served {accepted} connection(s) on {bound}: {sent} claim(s) sent, {} refused or failed",
        failures.len()
    ))
    .with("address", bound.to_string())
    .with("connections", accepted)
    .with("claims_sent", sent)
    .with("failures", Value::Array(failures))
    .with("timed_out", accepted < u64::from(max_connections)))
}

pub(crate) fn fetch(w: &Wallet, mut args: Vec<String>) -> Result<Out> {
    let context = "fetch";
    let from = require_flag(&mut args, "--from", context)?;
    let peer = peer_arg(&mut args, context)?;
    let epoch = take_flag(&mut args, "--epoch")?
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| WalletError::usage("--epoch must be a whole number"))?
        .unwrap_or(0);
    let wanted: Vec<[u8; 32]> = flags_all(&mut args, "--claim")?
        .iter()
        .map(|v| hex32(v, "--claim"))
        .collect::<Result<_>>()?;
    no_more(args, context)?;
    if wanted.is_empty() {
        return Err(WalletError::usage(
            "fetch: at least one --claim <id> is required",
        ));
    }
    let request = ClaimRequest::new(wanted.clone()).map_err(|e| {
        WalletError::usage(format!(
            "fetch: request refused ({e:?}): too many or duplicate ids"
        ))
    })?;
    let address: SocketAddr = from
        .parse()
        .map_err(|_| WalletError::usage("--from must be a numeric ip:port"))?;
    let (peer_root, peer_device) = w.trusted_peer(&peer)?;
    let (human, device) = w.identity()?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(10)).map_err(net_err)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(WalletError::io)?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(WalletError::io)?;
    let mut bearer = TcpBearer::from_stream(stream).map_err(net_err)?;
    let (initiator, hello) = Initiator::start().map_err(net_err)?;
    bearer.send(&hello).map_err(net_err)?;
    let response = bearer.recv().map_err(net_err)?;
    let channel = initiator.finish(&response).map_err(net_err)?;
    let now = now_ms();
    let mut connection = authenticate_established_initiator(
        bearer,
        channel,
        LocalSessionIdentity::new(human.did(), &device, w.routing_key()),
        TransportPurpose::ClaimFetch,
        now.saturating_sub(SESSION_LEAD_MS),
        now + SESSION_LIFETIME_MS,
        now,
        PeerExpectation::identity(&peer_root, &peer_device),
        &mut FreshnessPins::new(),
        &mut ReplayCache::new(16).map_err(net_err)?,
    )
    .map_err(net_err)?;
    let pool = w.load_pool("inbox")?;
    let report = fetch_claims(&mut connection, &pool, &request).map_err(net_err)?;
    // Transport only moves bytes; every stored claim is verified here against
    // this wallet's network and registry, and dropped if it fails.
    let rejected = drop_unverifiable(w, &pool, &report.stored, epoch);
    pool.save(&w.pool_path("inbox")).map_err(WalletError::io)?;
    let kept: Vec<String> = report
        .stored
        .iter()
        .filter(|id| !rejected.iter().any(|(r, _)| r == *id))
        .map(|id| hex(id))
        .collect();
    Ok(Out::new(format!(
        "fetched from {address}: {} verified and kept, {} rejected, {} not available there, {} unsolicited ignored",
        kept.len(),
        rejected.len(),
        report.still_missing.len(),
        report.unsolicited
    ))
    .with("stored", Value::Array(kept.into_iter().map(Value::String).collect()))
    .with(
        "rejected",
        Value::Array(
            rejected
                .iter()
                .map(|(id, why)| serde_json::json!({"claim_id": hex(id), "reason": why}))
                .collect(),
        ),
    )
    .with(
        "still_missing",
        Value::Array(report.still_missing.iter().map(|id| Value::String(hex(id))).collect()),
    )
    .with("unsolicited", report.unsolicited as u64)
    .with("refused", report.refused as u64))
}
