//! Dynamic, identity-gated consensus mesh: the opt-in host layer that wires
//! D-0463 (validator-authenticated links), D-0462 (peer exchange), D-0207
//! (state sync / catch-up) and D-0460 (self-proving equivocation evidence)
//! into one running transport (roadmap R8, D-0730).
//!
//! [`crate::net::TcpMesh::establish`] is unchanged and still the right
//! constructor when every node can be handed one consistent, fully-resolved
//! address list up front. [`DynamicMesh`] is the alternative for a node that
//! starts from a **bootstrap list** only:
//!
//! - **Identity-gated admission (fail closed).** Every link — dialed or
//!   accepted — completes the frozen anonymous [`mini_bearer::Channel`]
//!   handshake (D-0015, untouched) and then the same network-/set-bound
//!   validator attestation [`crate::net`] uses (D-0463), run on a bounded
//!   worker thread. A link is admitted only when the attestation proves a
//!   root in the pinned [`mini_chain::ValidatorSet`] (or the specific
//!   expected root of a bootstrap entry), signed over *this* channel's
//!   binding. A non-validator, a validator replaying another channel's
//!   attestation, a missing attestation, or a wrong network never gets a
//!   link. Consensus messages still self-identify at payload level; nothing
//!   here makes a link's identity a substitute for verifying a vote.
//! - **Dynamic topology.** Addresses come from the bootstrap list, from a
//!   peer's own [`Frame::Announce`] of its listen address (accepted only for
//!   the announcer's own observed IP), and from PEX hints (`mini_net`'s
//!   [`PexMessage`] carried in-band over admitted links). A peer id is
//!   `BLAKE3(root)` and only ids that resolve to a pinned validator are kept,
//!   so the peer table can never exceed the validator set. Deadlock-free
//!   initiator rule: the **lower validator id dials**; bootstrap peers may be
//!   dialed by anyone and a duplicate link is resolved deterministically
//!   (keep the link initiated by the lower id).
//! - **Startup catch-up.** [`run_node`] runs bounded, retried state-sync
//!   requests against admitted peers *before* it starts a round and fails
//!   closed ([`ConsensusError::StartupSyncFailed`]) when it cannot confirm
//!   its height. Every response goes through
//!   [`ConsensusNode::apply_state_sync`], i.e. QCs are verified against the
//!   node's own pinned validator set exactly as before.
//! - **Equivocation evidence.** Detected double votes become
//!   [`mini_chain::EquivocationProof`]s (self-verifying), are deduplicated,
//!   verified again before relay, recorded in a
//!   [`mini_chain::EquivocationRegistry`] and gossiped (bounded). **Nothing
//!   here excludes a validator.** The default [`RecordOnly`] policy only
//!   records and surfaces; a caller-supplied [`ExclusionPolicy`] may ask the
//!   mesh to stop feeding that root's *votes* to the local node, which can
//!   only reduce liveness, never change the validator set or any threshold.
//!   Adopting `ValidatorSet::excluding` is governance (Tier-F territory) and
//!   is deliberately not implemented; see D-0730's recommendation.
//!
//! ## Honest limits
//!
//! - Unaudited, tested protocol slice over loopback, not a deployed network.
//!   Real value stays NO-GO (D-0037/D-0047).
//! - **The validator set and KEL oracle are still pinned and static.**
//!   Membership epochs and KEL freshness remain host duties (D-0463).
//! - **Eclipse/Sybil.** Discovery cannot add a non-validator: ids must
//!   resolve to a pinned validator and every link is attested. A Byzantine
//!   *validator* can still feed wrong address hints (first-seen-wins,
//!   overridden by a root's own announce, bounded per source and by dial
//!   failures) or simply refuse to relay; a node whose every link is
//!   Byzantine is eclipsed exactly as in any gossip system. `mini-net` in
//!   this tree has no IP-prefix-diversity table, so this module applies its
//!   own per-prefix cap on links plus pending handshakes
//!   ([`MeshLimits::max_per_ip_prefix`]); it is a coarse IPv4 /16 (IPv6 /32)
//!   bucket, not a proof against a botnet spread across prefixes.
//! - A PEX/announce address is a **hint**; the dial's attestation is the only
//!   thing that makes it a peer. A validator behind NAT must set
//!   [`MeshLimits::advertise_addr`].
//! - Catch-up serves from the in-memory recent history of the serving node
//!   ([`ConsensusNode::history_since`], bounded). A node further behind than
//!   that history needs the archive/snapshot path
//!   ([`crate::net::state_sync_over_tcp`]) and gets `Unavailable` here, which
//!   fails the startup closed. Catch-up happens at startup only; a node that
//!   falls behind later is not re-synced automatically.
//! - Silence, censorship and invalid proposals are still not self-proving;
//!   only double-voting produces evidence.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use did_mini::{Controller, Did};
use mini_chain::{EquivocationProof, EquivocationRegistry, ValidatorOracle, ValidatorSet, Vote};
use mini_net::{build_response, AddressBook, PeerId, PexMessage, RoutingTable, MAX_PEX_RECORDS};

use crate::error::{ConsensusError, Result};
use crate::evidence::EquivocationEvidence;
use crate::net::{
    authenticate_mesh_link, message_id, Link, MeshAdmission, SeenCache, Timer, MAX_SEEN_MESSAGES,
    TIMEOUT_BASE,
};
use crate::node::{ConsensusNode, Emit};
use crate::state_sync::{StateSyncRequest, StateSyncResponse, MAX_STATE_SYNC_BLOCKS};
use crate::wire::{ConsensusMessage, MAX_MESSAGE_BYTES};

/// Everything a node needs to prove itself on a link. Owned/`Arc`ed because
/// handshakes run on bounded worker threads. The `device` must be a
/// `VOTE`-capable delegate of `local_root` (the caller reconstructs or shares
/// it; [`Controller`] is deliberately not `Clone`).
pub struct MeshIdentity {
    pub network_id: [u8; 32],
    pub local_root: Did,
    pub device: Arc<Controller>,
    pub validators: ValidatorSet,
    pub oracle: Arc<dyn ValidatorOracle + Send + Sync>,
}

impl std::fmt::Debug for MeshIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshIdentity")
            .field("local_root", &self.local_root)
            .field("validators", &self.validators)
            .finish_non_exhaustive()
    }
}

/// Every bound the dynamic mesh enforces. All must be non-zero.
#[derive(Debug, Clone)]
pub struct MeshLimits {
    /// Maximum simultaneously admitted links.
    pub max_links: usize,
    /// Maximum concurrent *inbound* (accepted) handshakes. An unauthenticated
    /// client that stalls its hello can occupy this pool and nothing else.
    pub max_pending_inbound: usize,
    /// Maximum concurrent *outbound* (dialed) handshakes: capacity reserved
    /// for our own dials, never shared with inbound.
    pub max_pending_outbound: usize,
    /// Maximum sockets accepted from the listener per poll; the rest wait in
    /// the kernel backlog.
    pub max_accepts_per_poll: usize,
    /// Minimum spacing between starting two outbound dials.
    pub dial_interval: Duration,
    /// Per-address dial backoff base (doubles per failure, capped at 5 s).
    pub dial_backoff: Duration,
    /// Dial failures after which a PEX/announce address is dropped.
    pub max_dial_failures: u32,
    /// TCP connect bound for a dial.
    pub connect_timeout: Duration,
    /// Bound on the whole anonymous-plus-attestation handshake.
    pub handshake_timeout: Duration,
    /// Links plus pending handshakes allowed per remote IP prefix
    /// (IPv4 /16, IPv6 /32).
    pub max_per_ip_prefix: usize,
    /// PEX hints accepted from one source validator over the mesh lifetime.
    pub max_hints_per_source: usize,
    /// Minimum interval between our PEX requests on one link, and between
    /// PEX requests we will answer on one link.
    pub pex_interval: Duration,
    /// Minimum interval between sync requests answered per link.
    pub sync_serve_interval: Duration,
    /// Served-bytes budget per requesting root: sustained rate (bytes/s) and
    /// burst. A page is charged after it is served and the bucket may go into
    /// debt, so one oversized page is allowed but sustained requests are
    /// throttled regardless of `sync_serve_interval`.
    pub sync_bytes_per_sec_per_root: usize,
    pub sync_burst_bytes_per_root: usize,
    /// The same budget across all requesters combined.
    pub sync_bytes_per_sec_global: usize,
    pub sync_burst_bytes_global: usize,
    /// Fixed work charged for every admitted sync request, so cheap requests
    /// (empty answers) are bounded too.
    pub sync_request_cost: usize,
    /// How many times one root may repeat the same `from_height` (within
    /// `sync_repeat_window`) before it is struck: legitimate requesters retry
    /// once after a dropped answer; a non-advancing hammer does not.
    pub max_sync_repeats: u32,
    pub sync_repeat_window: Duration,
    /// Invalid frames tolerated from one link before it is closed.
    pub max_invalid_frames: u32,
    /// Evidence frames accepted per link per second.
    pub max_evidence_per_second: u32,
    /// Verified proofs retained (the first proof against each offender is
    /// always kept; further ones only below this cap).
    pub max_evidence_retained: usize,
    /// Accept loopback addresses as dialable (tests; a real network should
    /// leave this `false`).
    pub allow_loopback: bool,
    /// Accept an announced address whose IP differs from the link's observed
    /// IP. Off by default: it is the return-address-spoofing guard.
    pub allow_third_party_announce: bool,
    /// Address to announce instead of the listener's local address (needed
    /// behind NAT or when bound to an unspecified address).
    pub advertise_addr: Option<SocketAddr>,
}

impl Default for MeshLimits {
    fn default() -> Self {
        MeshLimits {
            max_links: 64,
            max_pending_inbound: 8,
            max_pending_outbound: 4,
            max_accepts_per_poll: 4,
            dial_interval: Duration::from_millis(20),
            dial_backoff: Duration::from_millis(100),
            max_dial_failures: 6,
            connect_timeout: Duration::from_secs(2),
            handshake_timeout: Duration::from_secs(3),
            max_per_ip_prefix: 8,
            max_hints_per_source: 16,
            pex_interval: Duration::from_millis(250),
            sync_serve_interval: Duration::from_millis(20),
            sync_bytes_per_sec_per_root: 8 * 1024 * 1024,
            sync_burst_bytes_per_root: 16 * 1024 * 1024,
            sync_bytes_per_sec_global: 32 * 1024 * 1024,
            sync_burst_bytes_global: 64 * 1024 * 1024,
            sync_request_cost: 16 * 1024,
            max_sync_repeats: 3,
            sync_repeat_window: Duration::from_secs(10),
            max_invalid_frames: 8,
            max_evidence_per_second: 32,
            max_evidence_retained: 256,
            allow_loopback: false,
            allow_third_party_announce: false,
            advertise_addr: None,
        }
    }
}

impl MeshLimits {
    fn validate(&self) -> Result<()> {
        if self.max_links == 0
            || self.max_pending_inbound == 0
            || self.sync_bytes_per_sec_per_root == 0
            || self.sync_burst_bytes_per_root == 0
            || self.sync_bytes_per_sec_global == 0
            || self.sync_burst_bytes_global == 0
            || self.max_pending_outbound == 0
            || self.max_accepts_per_poll == 0
            || self.max_per_ip_prefix == 0
            || self.max_hints_per_source == 0
            || self.max_invalid_frames == 0
            || self.max_evidence_per_second == 0
            || self.max_evidence_retained == 0
            || self.handshake_timeout.is_zero()
            || self.connect_timeout.is_zero()
        {
            return Err(ConsensusError::MeshConfig);
        }
        Ok(())
    }
}

/// One bootstrap entry: a dialable address and, optionally, the exact root
/// expected there (then any other identity is refused).
#[derive(Debug, Clone)]
pub struct Bootstrap {
    pub addr: SocketAddr,
    pub expected_root: Option<Did>,
}

/// What the caller's [`ExclusionPolicy`] wants done about a verified proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionDecision {
    /// Record and surface the proof only (the default).
    RecordOnly,
    /// Stop feeding this offender's *votes* to the local node. Local-only:
    /// the validator set and every threshold are unchanged, so this can only
    /// cost liveness, never safety, and it is not "exclusion" in the
    /// governance sense.
    SuppressLocalVotes,
}

/// Caller-supplied hook deciding what to do with a verified proof. There is
/// deliberately no way for a policy to change the validator set.
pub trait ExclusionPolicy: Send {
    fn decide(
        &mut self,
        proof: &EquivocationProof,
        registry: &EquivocationRegistry,
    ) -> ExclusionDecision;
}

/// The default: record and surface, exclude nobody.
#[derive(Debug, Clone, Copy, Default)]
pub struct RecordOnly;

impl ExclusionPolicy for RecordOnly {
    fn decide(&mut self, _: &EquivocationProof, _: &EquivocationRegistry) -> ExclusionDecision {
        ExclusionDecision::RecordOnly
    }
}

/// Outcome of offering a proof to the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofOutcome {
    /// New, verified, recorded and (if from us) gossiped.
    Recorded,
    /// Already held.
    Duplicate,
    /// Offender is not a pinned validator, or the retention bound is full.
    Ignored,
}

/// Counters for observing the bounds working.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshStats {
    pub handshakes_refused: u64,
    pub connections_shed: u64,
    pub dials_started: u64,
    pub hints_accepted: u64,
    pub hints_rejected: u64,
    pub invalid_frames: u64,
    pub links_closed_for_misbehaviour: u64,
    pub proofs_recorded: u64,
    pub proofs_relayed: u64,
    pub proofs_rejected: u64,
    pub votes_suppressed: u64,
    pub duplicate_links_dropped: u64,
    pub sync_requests_served: u64,
    pub sync_requests_rejected: u64,
    pub sync_blocks_cloned: u64,
}

/// What the mesh hands its host.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // short-lived values, moved once
pub enum MeshEvent {
    Consensus {
        from: Did,
        msg: ConsensusMessage,
    },
    SyncRequest {
        from: Did,
        request: StateSyncRequest,
    },
    SyncResponse {
        from: Did,
        response: StateSyncResponse,
    },
}

const KIND_CONSENSUS: u8 = 1;
const KIND_ANNOUNCE: u8 = 2;
const KIND_PEX: u8 = 3;
const KIND_EVIDENCE: u8 = 4;
const KIND_SYNC_REQUEST: u8 = 5;
const KIND_SYNC_RESPONSE: u8 = 6;
const MAX_PEX_FRAME: usize = 16 * 1024;
const MAX_SYNC_REQUEST_FRAME: usize = 256;
const PEER_ID_DOMAIN: &[u8] = b"mini-consensus/mesh-peer-id/v1";

/// A multiplexed frame on an admitted link (envelope inside the sealed
/// consensus-AAD plaintext).
#[derive(Debug)]
enum Frame {
    Consensus(ConsensusMessage),
    Announce(SocketAddr),
    Pex(PexMessage),
    Evidence(Vote, Vote),
    SyncRequest(StateSyncRequest),
    SyncResponse(StateSyncResponse),
}

fn encode_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

fn decode_addr(bytes: &[u8]) -> Result<SocketAddr> {
    match bytes.first() {
        Some(4) if bytes.len() == 1 + 4 + 2 => {
            let ip = [bytes[1], bytes[2], bytes[3], bytes[4]];
            let port = u16::from_be_bytes([bytes[5], bytes[6]]);
            Ok(SocketAddr::new(IpAddr::from(ip), port))
        }
        Some(6) if bytes.len() == 1 + 16 + 2 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&bytes[1..17]);
            let port = u16::from_be_bytes([bytes[17], bytes[18]]);
            Ok(SocketAddr::new(IpAddr::from(ip), port))
        }
        _ => Err(ConsensusError::Malformed),
    }
}

fn encode_frame_bytes(frame: &Frame) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match frame {
        Frame::Consensus(msg) => {
            out.push(KIND_CONSENSUS);
            out.extend_from_slice(&msg.to_wire_bytes());
        }
        Frame::Announce(addr) => {
            out.push(KIND_ANNOUNCE);
            out.extend_from_slice(&encode_addr(*addr));
        }
        Frame::Pex(msg) => {
            out.push(KIND_PEX);
            out.extend_from_slice(&msg.encode());
        }
        Frame::Evidence(a, b) => {
            out.push(KIND_EVIDENCE);
            for vote in [a, b] {
                let bytes = vote.to_wire_bytes();
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(&bytes);
            }
        }
        Frame::SyncRequest(req) => {
            out.push(KIND_SYNC_REQUEST);
            out.extend_from_slice(&req.to_wire_bytes());
        }
        Frame::SyncResponse(resp) => {
            out.push(KIND_SYNC_RESPONSE);
            out.extend_from_slice(&resp.to_wire_bytes()?);
        }
    }
    Ok(out)
}

fn decode_frame_bytes(bytes: &[u8]) -> Result<Frame> {
    let (&kind, body) = bytes.split_first().ok_or(ConsensusError::Malformed)?;
    match kind {
        KIND_CONSENSUS => {
            if body.len() > MAX_MESSAGE_BYTES {
                return Err(ConsensusError::TooLarge);
            }
            Ok(Frame::Consensus(ConsensusMessage::from_wire_bytes(body)?))
        }
        KIND_ANNOUNCE => Ok(Frame::Announce(decode_addr(body)?)),
        KIND_PEX => {
            if body.len() > MAX_PEX_FRAME {
                return Err(ConsensusError::TooLarge);
            }
            Ok(Frame::Pex(PexMessage::decode(body)?))
        }
        KIND_EVIDENCE => {
            let mut rest = body;
            let mut votes = Vec::new();
            for _ in 0..2 {
                if rest.len() < 4 {
                    return Err(ConsensusError::Malformed);
                }
                let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                rest = &rest[4..];
                if len > MAX_MESSAGE_BYTES {
                    return Err(ConsensusError::TooLarge);
                }
                if rest.len() < len {
                    return Err(ConsensusError::Malformed);
                }
                votes.push(Vote::from_wire_bytes(&rest[..len]).map_err(ConsensusError::from)?);
                rest = &rest[len..];
            }
            if !rest.is_empty() {
                return Err(ConsensusError::Malformed);
            }
            let second = votes.pop().ok_or(ConsensusError::Malformed)?;
            let first = votes.pop().ok_or(ConsensusError::Malformed)?;
            Ok(Frame::Evidence(first, second))
        }
        KIND_SYNC_REQUEST => {
            if body.len() > MAX_SYNC_REQUEST_FRAME {
                return Err(ConsensusError::TooLarge);
            }
            Ok(Frame::SyncRequest(StateSyncRequest::from_wire_bytes(body)?))
        }
        KIND_SYNC_RESPONSE => Ok(Frame::SyncResponse(StateSyncResponse::from_wire_bytes(
            body,
        )?)),
        _ => Err(ConsensusError::Malformed),
    }
}

fn peer_id_for(root: &Did) -> PeerId {
    let mut data = PEER_ID_DOMAIN.to_vec();
    data.extend_from_slice(root.as_str().as_bytes());
    PeerId(mini_crypto::hash::blake3_256(&data))
}

/// Whether `addr` is acceptable as a dial target under `limits`.
fn address_ok(addr: SocketAddr, limits: &MeshLimits) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_documentation()
                || (ip.is_loopback() && !limits.allow_loopback))
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_multicast()
                || (ip.is_loopback() && !limits.allow_loopback))
        }
    }
}

/// A token bucket that may go into debt: admission needs a positive balance,
/// charging subtracts the work actually done.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate: usize, burst: usize, now: Instant) -> Self {
        TokenBucket {
            tokens: burst as f64,
            rate: rate as f64,
            burst: burst as f64,
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        self.last = self.last.max(now);
    }

    fn available(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens > 0.0
    }

    fn charge(&mut self, amount: usize) {
        self.tokens -= amount as f64;
    }
}

#[derive(Debug)]
struct RootServe {
    bucket: TokenBucket,
    last_from: Option<u64>,
    last_at: Instant,
    repeats: u32,
}

/// Sync-serving budgets and repeat tracking (bounded by the validator set:
/// only admitted roots get an entry).
#[derive(Debug)]
struct SyncServeState {
    global: TokenBucket,
    roots: HashMap<String, RootServe>,
}

impl SyncServeState {
    fn new(limits: &MeshLimits, now: Instant) -> Self {
        SyncServeState {
            global: TokenBucket::new(
                limits.sync_bytes_per_sec_global,
                limits.sync_burst_bytes_global,
                now,
            ),
            roots: HashMap::new(),
        }
    }
}

/// Family discriminator plus the whole prefix: IPv4 /16, IPv6 /32.
fn prefix_key(ip: IpAddr) -> [u8; 5] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

#[derive(Debug, Clone)]
enum Origin {
    Inbound,
    Bootstrap(usize),
    Hint(String),
}

struct Outcome {
    origin: Origin,
    observed: SocketAddr,
    dialed: bool,
    result: Result<(Link, Did)>,
}

struct SlotGuard(Arc<AtomicUsize>);
impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct PeerLink {
    link: Link,
    root: Did,
    initiated_by_us: bool,
    observed: SocketAddr,
    dialed_addr: Option<SocketAddr>,
    last_pex_request: Option<Instant>,
    pex_outstanding: bool,
    /// When an unanswered PEX request expires (a dropped request or response
    /// must not disable later refreshes).
    pex_expires: Option<Instant>,
    last_pex_served: Option<Instant>,
    last_sync_served: Option<Instant>,
    announced: bool,
    invalid_frames: u32,
    evidence_window_start: Instant,
    evidence_in_window: u32,
}

#[derive(Debug, Clone)]
struct PeerEntry {
    addr: SocketAddr,
    announced: bool,
    failures: u32,
    next_dial: Instant,
}

#[derive(Debug)]
struct BootstrapEntry {
    addr: SocketAddr,
    expected: Option<Did>,
    failures: u32,
    next_dial: Instant,
    in_flight: bool,
    /// The root a successful handshake at this address proved. A live link to
    /// it, in either direction, satisfies the entry.
    learned_root: Option<String>,
}

/// The dynamic, identity-gated mesh. See the [module docs](self).
pub struct DynamicMesh {
    identity: Arc<MeshIdentity>,
    listener: TcpListener,
    limits: MeshLimits,
    announce_addr: Option<SocketAddr>,
    links: Vec<PeerLink>,
    bootstrap: Vec<BootstrapEntry>,
    /// scid -> entry, only for pinned validators other than ourselves.
    peers: HashMap<String, PeerEntry>,
    /// PeerId -> validator root (pinned set minus ourselves).
    id_to_root: HashMap<PeerId, Did>,
    hints_from: HashMap<String, usize>,
    sync_serve: SyncServeState,
    in_flight_in: Arc<AtomicUsize>,
    in_flight_out: Arc<AtomicUsize>,
    dialing_roots: HashSet<String>,
    /// Pending handshakes per (prefix, outbound?) so inbound can never
    /// consume the prefix allowance of our own dials.
    pending_prefix: HashMap<([u8; 5], bool), usize>,
    tx: Sender<Outcome>,
    rx: Receiver<Outcome>,
    last_dial: Option<Instant>,
    registry: EquivocationRegistry,
    evidence_seen: HashSet<[u8; 32]>,
    evidence_order: VecDeque<[u8; 32]>,
    suppressed: HashSet<String>,
    policy: Box<dyn ExclusionPolicy>,
    stats: MeshStats,
}

impl std::fmt::Debug for DynamicMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicMesh")
            .field("local_root", &self.identity.local_root)
            .field("links", &self.links.len())
            .finish_non_exhaustive()
    }
}

impl DynamicMesh {
    /// Build a mesh over an already-bound `listener`, dialing `bootstrap`
    /// entries and then whatever discovery yields. Fails closed on an
    /// inconsistent configuration.
    pub fn new(
        identity: MeshIdentity,
        listener: TcpListener,
        bootstrap: Vec<Bootstrap>,
        limits: MeshLimits,
    ) -> Result<Self> {
        limits.validate()?;
        if !identity.validators.contains(&identity.local_root) {
            return Err(ConsensusError::MeshConfig);
        }
        listener
            .set_nonblocking(true)
            .map_err(mini_bearer::BearerError::from)?;
        let local_addr = listener
            .local_addr()
            .map_err(mini_bearer::BearerError::from)?;
        let announce_addr = limits
            .advertise_addr
            .or_else(|| (!local_addr.ip().is_unspecified()).then_some(local_addr));
        let now = Instant::now();
        let mut id_to_root = HashMap::new();
        for root in identity.validators.roots() {
            if root != &identity.local_root {
                id_to_root.insert(peer_id_for(root), root.clone());
            }
        }
        let bootstrap = bootstrap
            .into_iter()
            .filter(|entry| address_ok(entry.addr, &limits) && entry.addr != local_addr)
            .map(|entry| BootstrapEntry {
                addr: entry.addr,
                expected: entry.expected_root,
                failures: 0,
                next_dial: now,
                in_flight: false,
                learned_root: None,
            })
            .collect();
        let (tx, rx) = channel();
        let sync_serve = SyncServeState::new(&limits, now);
        Ok(DynamicMesh {
            identity: Arc::new(identity),
            listener,
            limits,
            announce_addr,
            links: Vec::new(),
            bootstrap,
            peers: HashMap::new(),
            id_to_root,
            hints_from: HashMap::new(),
            sync_serve,
            in_flight_in: Arc::new(AtomicUsize::new(0)),
            in_flight_out: Arc::new(AtomicUsize::new(0)),
            dialing_roots: HashSet::new(),
            pending_prefix: HashMap::new(),
            tx,
            rx,
            last_dial: None,
            registry: EquivocationRegistry::new(),
            evidence_seen: HashSet::new(),
            evidence_order: VecDeque::new(),
            suppressed: HashSet::new(),
            policy: Box::new(RecordOnly),
            stats: MeshStats::default(),
        })
    }

    /// Install a caller-supplied exclusion policy (default: [`RecordOnly`]).
    pub fn with_exclusion_policy(mut self, policy: Box<dyn ExclusionPolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// The address this mesh listens on.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self
            .listener
            .local_addr()
            .map_err(mini_bearer::BearerError::from)?)
    }

    /// Roots with a live admitted link, sorted.
    pub fn link_roots(&self) -> Vec<Did> {
        let mut roots: Vec<Did> = self
            .links
            .iter()
            .filter(|l| !l.link.closed)
            .map(|l| l.root.clone())
            .collect();
        roots.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        roots
    }

    pub fn stats(&self) -> &MeshStats {
        &self.stats
    }

    /// Verified equivocation proofs this mesh holds (local view).
    pub fn equivocations(&self) -> &EquivocationRegistry {
        &self.registry
    }

    /// Whether the installed policy asked that `root`'s votes be dropped
    /// locally. Always `false` under the default policy.
    pub fn is_locally_suppressed(&self, root: &Did) -> bool {
        self.suppressed.contains(root.scid())
    }

    /// What the validator set *would* be without every proven offender.
    /// Informational only: nothing adopts it, and adopting a changed set is
    /// a governance action (D-0460, D-0730).
    pub fn proposed_exclusion_set(&self) -> Result<ValidatorSet> {
        Ok(self
            .identity
            .validators
            .excluding(&self.registry.offenders())?)
    }

    /// Queue a consensus message to every admitted link (best effort).
    pub fn broadcast(&mut self, msg: &ConsensusMessage) {
        self.broadcast_frame(&Frame::Consensus(msg.clone()), None);
    }

    /// Queue a consensus message to the link of one root. `false` if there
    /// is no such live link.
    pub fn send_to(&mut self, root: &Did, msg: &ConsensusMessage) -> bool {
        self.send_frame_to(root, &Frame::Consensus(msg.clone()))
    }

    pub fn send_sync_request(&mut self, root: &Did, request: StateSyncRequest) -> bool {
        self.send_frame_to(root, &Frame::SyncRequest(request))
    }

    pub fn send_sync_response(&mut self, root: &Did, response: StateSyncResponse) -> bool {
        self.send_frame_to(root, &Frame::SyncResponse(response))
    }

    fn send_frame_to(&mut self, root: &Did, frame: &Frame) -> bool {
        let Ok(bytes) = encode_frame_bytes(frame) else {
            return false;
        };
        for peer in &mut self.links {
            if !peer.link.closed && peer.root.scid() == root.scid() {
                // `false` when the link's bounded buffer dropped the frame.
                return peer.link.queue(&bytes);
            }
        }
        false
    }

    fn broadcast_frame(&mut self, frame: &Frame, except: Option<usize>) {
        let Ok(bytes) = encode_frame_bytes(frame) else {
            return;
        };
        for (i, peer) in self.links.iter_mut().enumerate() {
            if Some(i) != except && !peer.link.closed {
                peer.link.queue(&bytes);
            }
        }
    }

    /// Cheap admission for one sync request, done **before** any history is
    /// cloned or serialized: strikes a root repeating the same `from_height`
    /// beyond the bounded retries, and applies the per-root and global
    /// served-bytes budgets. `false` means: serve nothing.
    pub(crate) fn sync_admit(&mut self, to: &Did, from_height: u64) -> bool {
        let now = Instant::now();
        let limits = self.limits.clone();
        let entry = self
            .sync_serve
            .roots
            .entry(to.scid().to_string())
            .or_insert_with(|| RootServe {
                bucket: TokenBucket::new(
                    limits.sync_bytes_per_sec_per_root,
                    limits.sync_burst_bytes_per_root,
                    now,
                ),
                last_from: None,
                last_at: now,
                repeats: 0,
            });
        let repeated = entry.last_from == Some(from_height)
            && now.saturating_duration_since(entry.last_at) < limits.sync_repeat_window;
        if repeated {
            entry.repeats += 1;
        } else {
            entry.last_from = Some(from_height);
            entry.repeats = 0;
        }
        entry.last_at = now;
        let too_many = entry.repeats > limits.max_sync_repeats;
        let root_ok = entry.bucket.available(now);
        let global_ok = self.sync_serve.global.available(now);
        if too_many {
            self.stats.sync_requests_rejected += 1;
            self.strike_root(to);
            return false;
        }
        if !(root_ok && global_ok) {
            self.stats.sync_requests_rejected += 1;
            return false;
        }
        self.sync_charge(to, limits.sync_request_cost);
        true
    }

    /// Charge served work against the requester's and the global budget.
    pub(crate) fn sync_charge(&mut self, to: &Did, bytes: usize) {
        if let Some(entry) = self.sync_serve.roots.get_mut(to.scid()) {
            entry.bucket.charge(bytes);
        }
        self.sync_serve.global.charge(bytes);
    }

    fn strike_root(&mut self, root: &Did) {
        if let Some(idx) = self
            .links
            .iter()
            .position(|l| !l.link.closed && l.root.scid() == root.scid())
        {
            self.strike(idx);
        }
    }

    /// Offer a locally detected [`EquivocationEvidence`] (what
    /// [`Emit::Equivocation`] carries). It is re-verified into an
    /// [`EquivocationProof`] before anything is recorded or gossiped.
    pub fn publish_evidence(&mut self, evidence: &EquivocationEvidence) -> ProofOutcome {
        match EquivocationProof::assemble(
            evidence.first.clone(),
            evidence.second.clone(),
            &*self.identity.oracle,
        ) {
            Ok(proof) => self.publish_proof(proof),
            Err(_) => {
                self.stats.proofs_rejected += 1;
                ProofOutcome::Ignored
            }
        }
    }

    /// Record a proof (already verified by construction), apply the policy,
    /// and gossip it to every link.
    pub fn publish_proof(&mut self, proof: EquivocationProof) -> ProofOutcome {
        let outcome = self.record_proof(&proof);
        if outcome == ProofOutcome::Recorded {
            self.relay_proof(&proof, None);
        }
        outcome
    }

    fn relay_proof(&mut self, proof: &EquivocationProof, except: Option<usize>) {
        let (a, b) = proof.votes();
        let frame = Frame::Evidence(a.clone(), b.clone());
        let before = self.links.len();
        self.broadcast_frame(&frame, except);
        self.stats.proofs_relayed += before.saturating_sub(usize::from(except.is_some())) as u64;
    }

    fn record_proof(&mut self, proof: &EquivocationProof) -> ProofOutcome {
        if !self.identity.validators.contains(proof.offender()) {
            return ProofOutcome::Ignored;
        }
        let digest = proof.digest();
        if self.evidence_seen.contains(&digest) {
            return ProofOutcome::Duplicate;
        }
        if self.registry.len() >= self.limits.max_evidence_retained
            && self.registry.is_proven_faulty(proof.offender())
        {
            return ProofOutcome::Ignored;
        }
        self.evidence_seen.insert(digest);
        self.evidence_order.push_back(digest);
        while self.evidence_order.len() > self.limits.max_evidence_retained * 4 {
            if let Some(old) = self.evidence_order.pop_front() {
                self.evidence_seen.remove(&old);
            }
        }
        self.registry.record(proof.clone());
        self.stats.proofs_recorded += 1;
        if self.policy.decide(proof, &self.registry) == ExclusionDecision::SuppressLocalVotes {
            self.suppressed.insert(proof.offender().scid().to_string());
        }
        ProofOutcome::Recorded
    }

    // ---- maintenance -----------------------------------------------------

    fn prefix_load(&self, key: [u8; 5], outbound: bool) -> usize {
        let linked = self
            .links
            .iter()
            .filter(|l| !l.link.closed && prefix_key(l.observed.ip()) == key)
            .count();
        linked
            + self
                .pending_prefix
                .get(&(key, outbound))
                .copied()
                .unwrap_or(0)
    }

    fn spawn_handshake(
        &mut self,
        origin: Origin,
        stream: Option<TcpStream>,
        dial: Option<SocketAddr>,
        observed: SocketAddr,
        expected: Option<Did>,
    ) {
        let counter = if dial.is_some() {
            &self.in_flight_out
        } else {
            &self.in_flight_in
        };
        counter.fetch_add(1, Ordering::SeqCst);
        *self
            .pending_prefix
            .entry((prefix_key(observed.ip()), dial.is_some()))
            .or_insert(0) += 1;
        let guard = SlotGuard(Arc::clone(counter));
        let identity = Arc::clone(&self.identity);
        let tx = self.tx.clone();
        let connect_timeout = self.limits.connect_timeout;
        let handshake_timeout = self.limits.handshake_timeout;
        let dialed = dial.is_some();
        std::thread::spawn(move || {
            let _guard = guard;
            let result = (|| -> Result<(Link, Did)> {
                let stream = match (stream, dial) {
                    (Some(stream), _) => stream,
                    (None, Some(addr)) => TcpStream::connect_timeout(&addr, connect_timeout)
                        .map_err(mini_bearer::BearerError::from)?,
                    (None, None) => return Err(ConsensusError::MeshConfig),
                };
                stream
                    .set_nonblocking(false)
                    .map_err(mini_bearer::BearerError::from)?;
                let mut link = Link::new_with_timeout(stream, dialed, handshake_timeout)?;
                let expected: Vec<Did> = match expected {
                    Some(root) => vec![root],
                    None => identity
                        .validators
                        .roots()
                        .iter()
                        .filter(|root| **root != identity.local_root)
                        .cloned()
                        .collect(),
                };
                let admission = MeshAdmission {
                    network_id: identity.network_id,
                    local_root: &identity.local_root,
                    device: &identity.device,
                    validators: &identity.validators,
                    oracle: &*identity.oracle,
                    peer_roots: &[],
                };
                let root = authenticate_mesh_link(&mut link, dialed, &admission, &expected)?;
                Ok((link, root))
            })();
            let _ = tx.send(Outcome {
                origin,
                observed,
                dialed,
                result,
            });
        });
    }

    fn drain_outcomes(&mut self) {
        loop {
            let outcome = match self.rx.try_recv() {
                Ok(outcome) => outcome,
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            };
            let key = (prefix_key(outcome.observed.ip()), outcome.dialed);
            if let Some(n) = self.pending_prefix.get_mut(&key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.pending_prefix.remove(&key);
                }
            }
            let now = Instant::now();
            match (&outcome.origin, outcome.result) {
                (origin, Ok((link, root))) => {
                    if let Origin::Bootstrap(i) = origin {
                        let entry = &mut self.bootstrap[*i];
                        entry.in_flight = false;
                        entry.failures = 0;
                        entry.learned_root = Some(root.scid().to_string());
                        // Even if duplicate resolution drops this link, do not
                        // redial immediately.
                        entry.next_dial = now + self.limits.pex_interval * 4;
                    }
                    if let Origin::Hint(scid) = origin {
                        self.dialing_roots.remove(scid);
                    }
                    let dialed_addr = outcome.dialed.then_some(outcome.observed);
                    self.admit(link, root, outcome.dialed, outcome.observed, dialed_addr);
                }
                (origin, Err(_)) => {
                    self.stats.handshakes_refused += 1;
                    match origin {
                        Origin::Bootstrap(i) => {
                            let entry = &mut self.bootstrap[*i];
                            entry.in_flight = false;
                            entry.failures = entry.failures.saturating_add(1);
                            entry.next_dial = now + backoff(&self.limits, entry.failures);
                        }
                        Origin::Hint(scid) => {
                            self.dialing_roots.remove(scid);
                            let mut drop_entry = false;
                            if let Some(entry) = self.peers.get_mut(scid) {
                                entry.failures = entry.failures.saturating_add(1);
                                entry.next_dial = now + backoff(&self.limits, entry.failures);
                                drop_entry = entry.failures >= self.limits.max_dial_failures;
                            }
                            if drop_entry {
                                self.peers.remove(scid);
                            }
                        }
                        Origin::Inbound => {}
                    }
                }
            }
        }
    }

    fn admit(
        &mut self,
        link: Link,
        root: Did,
        initiated: bool,
        observed: SocketAddr,
        dialed_addr: Option<SocketAddr>,
    ) {
        if root == self.identity.local_root || !self.identity.validators.contains(&root) {
            return;
        }
        // The lower validator id is the preferred initiator: of two links
        // between the same pair, keep the one it initiated.
        let initiator_is_lower = if initiated {
            self.identity.local_root.as_str() < root.as_str()
        } else {
            root.as_str() < self.identity.local_root.as_str()
        };
        let existing = self
            .links
            .iter()
            .position(|l| l.root.scid() == root.scid() && !l.link.closed);
        match existing {
            Some(idx) => {
                let existing_preferred = {
                    let e = &self.links[idx];
                    if e.initiated_by_us {
                        self.identity.local_root.as_str() < e.root.as_str()
                    } else {
                        e.root.as_str() < self.identity.local_root.as_str()
                    }
                };
                if initiator_is_lower && !existing_preferred {
                    self.links.remove(idx);
                } else {
                    self.stats.duplicate_links_dropped += 1;
                    return;
                }
            }
            None => {
                if self.links.len() >= self.limits.max_links {
                    return;
                }
            }
        }
        let now = Instant::now();
        let mut peer = PeerLink {
            link,
            root: root.clone(),
            initiated_by_us: initiated,
            observed,
            dialed_addr,
            last_pex_request: None,
            pex_outstanding: false,
            pex_expires: None,
            last_pex_served: None,
            last_sync_served: None,
            announced: false,
            invalid_frames: 0,
            evidence_window_start: now,
            evidence_in_window: 0,
        };
        // A dial that proved a root also confirms that root's address.
        if let Some(addr) = dialed_addr {
            if let Some(entry) = self.peers.get_mut(root.scid()) {
                entry.failures = 0;
            } else if self.id_to_root.contains_key(&peer_id_for(&root)) {
                self.peers.insert(
                    root.scid().to_string(),
                    PeerEntry {
                        addr,
                        announced: true,
                        failures: 0,
                        next_dial: now,
                    },
                );
            }
        }
        if let Some(addr) = self.announce_addr {
            if let Ok(bytes) = encode_frame_bytes(&Frame::Announce(addr)) {
                peer.link.queue(&bytes);
            }
        }
        self.links.push(peer);
        let idx = self.links.len() - 1;
        self.request_pex(idx, now);
    }

    fn request_pex(&mut self, idx: usize, now: Instant) {
        let local_id = peer_id_for(&self.identity.local_root);
        let peer = &mut self.links[idx];
        if let Some(last) = peer.last_pex_request {
            if now.duration_since(last) < self.limits.pex_interval {
                return;
            }
        }
        if let Ok(bytes) = encode_frame_bytes(&Frame::Pex(PexMessage::Request(local_id))) {
            // Only a frame the bounded outbound queue actually took can be
            // awaiting an answer.
            if peer.link.queue(&bytes) {
                peer.last_pex_request = Some(now);
                peer.pex_outstanding = true;
                peer.pex_expires = Some(now + self.limits.pex_interval * 8);
            }
        }
    }

    fn accept_pending(&mut self) {
        for _ in 0..self.limits.max_accepts_per_poll {
            let (stream, observed) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let key = prefix_key(observed.ip());
            if self.in_flight_in.load(Ordering::SeqCst) >= self.limits.max_pending_inbound
                || self.prefix_load(key, false) >= self.limits.max_per_ip_prefix
            {
                self.stats.connections_shed += 1;
                drop(stream);
                continue;
            }
            self.spawn_handshake(Origin::Inbound, Some(stream), None, observed, None);
        }
    }

    fn schedule_dial(&mut self, now: Instant) {
        if self
            .last_dial
            .is_some_and(|t| now.duration_since(t) < self.limits.dial_interval)
            || self.in_flight_out.load(Ordering::SeqCst) >= self.limits.max_pending_outbound
        {
            return;
        }
        let linked: HashSet<String> = self
            .links
            .iter()
            .filter(|l| !l.link.closed)
            .map(|l| l.root.scid().to_string())
            .collect();
        if self.links.len() >= self.limits.max_links {
            return;
        }
        // 1. Discovered validators the *lower* id is responsible for dialing.
        let mut candidate: Option<(Origin, SocketAddr, Option<Did>)> = None;
        let mut roots: Vec<&Did> = self.id_to_root.values().collect();
        roots.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        for root in roots {
            if self.identity.local_root.as_str() >= root.as_str() {
                continue; // the higher id waits for the lower to dial it
            }
            let scid = root.scid();
            if linked.contains(scid) || self.dialing_roots.contains(scid) {
                continue;
            }
            if let Some(entry) = self.peers.get(scid) {
                if entry.next_dial <= now
                    && address_ok(entry.addr, &self.limits)
                    && self.prefix_load(prefix_key(entry.addr.ip()), true)
                        < self.limits.max_per_ip_prefix
                {
                    candidate = Some((
                        Origin::Hint(scid.to_string()),
                        entry.addr,
                        Some(root.clone()),
                    ));
                    break;
                }
            }
        }
        // 2. Bootstrap entries, dialable by anyone.
        if candidate.is_none() {
            for (i, entry) in self.bootstrap.iter().enumerate() {
                if entry.in_flight || entry.next_dial > now {
                    continue;
                }
                let satisfied = self
                    .links
                    .iter()
                    .any(|l| !l.link.closed && l.dialed_addr == Some(entry.addr));
                let learned_live = entry
                    .learned_root
                    .as_ref()
                    .is_some_and(|scid| linked.contains(scid));
                if satisfied || learned_live {
                    continue;
                }
                if self.prefix_load(prefix_key(entry.addr.ip()), true)
                    >= self.limits.max_per_ip_prefix
                {
                    continue;
                }
                if let Some(root) = &entry.expected {
                    if linked.contains(root.scid()) {
                        continue;
                    }
                }
                candidate = Some((Origin::Bootstrap(i), entry.addr, entry.expected.clone()));
                break;
            }
        }
        let Some((origin, addr, expected)) = candidate else {
            return;
        };
        match &origin {
            Origin::Bootstrap(i) => self.bootstrap[*i].in_flight = true,
            Origin::Hint(scid) => {
                self.dialing_roots.insert(scid.clone());
            }
            Origin::Inbound => {}
        }
        self.last_dial = Some(now);
        self.stats.dials_started += 1;
        self.spawn_handshake(origin, None, Some(addr), addr, expected);
    }

    fn maintain(&mut self) {
        let now = Instant::now();
        self.drain_outcomes();
        self.accept_pending();
        self.links.retain(|l| !l.link.closed);
        self.schedule_dial(now);
        // Round-robin PEX refresh on links whose interval has elapsed.
        for idx in 0..self.links.len() {
            if self.links[idx].pex_outstanding
                && self.links[idx].pex_expires.is_some_and(|t| t <= now)
            {
                self.links[idx].pex_outstanding = false;
                self.links[idx].pex_expires = None;
            }
            let due = self.links[idx]
                .last_pex_request
                .is_none_or(|t| now.duration_since(t) >= self.limits.pex_interval * 4);
            if due && !self.links[idx].pex_outstanding {
                self.request_pex(idx, now);
            }
        }
    }

    /// Drive the mesh once (accept, dial, admit, refresh discovery), service
    /// every link, handle discovery/evidence frames internally, and return
    /// the events the host must act on. Never blocks.
    pub fn poll(&mut self) -> Vec<MeshEvent> {
        self.maintain();
        let mut events = Vec::new();
        for idx in 0..self.links.len() {
            let mut plaintexts = Vec::new();
            self.links[idx].link.service_plaintexts(&mut plaintexts);
            for plaintext in plaintexts {
                match decode_frame_bytes(&plaintext) {
                    Ok(frame) => self.handle_frame(idx, frame, &mut events),
                    Err(_) => self.strike(idx),
                }
            }
        }
        events
    }

    fn strike(&mut self, idx: usize) {
        self.stats.invalid_frames += 1;
        let peer = &mut self.links[idx];
        peer.invalid_frames += 1;
        if peer.invalid_frames >= self.limits.max_invalid_frames && !peer.link.closed {
            peer.link.closed = true;
            self.stats.links_closed_for_misbehaviour += 1;
        }
    }

    fn handle_frame(&mut self, idx: usize, frame: Frame, events: &mut Vec<MeshEvent>) {
        let from = self.links[idx].root.clone();
        match frame {
            Frame::Consensus(msg) => {
                if let ConsensusMessage::Vote(vote) = &msg {
                    if self.suppressed.contains(vote.validator_root.scid()) {
                        self.stats.votes_suppressed += 1;
                        return;
                    }
                }
                events.push(MeshEvent::Consensus { from, msg });
            }
            Frame::Announce(addr) => self.handle_announce(idx, addr),
            Frame::Pex(msg) => self.handle_pex(idx, msg),
            Frame::Evidence(a, b) => self.handle_evidence(idx, a, b),
            Frame::SyncRequest(request) => {
                let now = Instant::now();
                let peer = &mut self.links[idx];
                if peer
                    .last_sync_served
                    .is_some_and(|t| now.duration_since(t) < self.limits.sync_serve_interval)
                {
                    return; // rate limited: silently dropped
                }
                peer.last_sync_served = Some(now);
                events.push(MeshEvent::SyncRequest { from, request });
            }
            Frame::SyncResponse(response) => {
                events.push(MeshEvent::SyncResponse { from, response });
            }
        }
    }

    fn handle_announce(&mut self, idx: usize, addr: SocketAddr) {
        let peer = &mut self.links[idx];
        if peer.announced {
            self.strike(idx);
            return;
        }
        peer.announced = true;
        let observed_ip = peer.observed.ip();
        let root = peer.root.clone();
        let acceptable = address_ok(addr, &self.limits)
            && (self.limits.allow_third_party_announce || addr.ip() == observed_ip);
        if !acceptable {
            self.stats.hints_rejected += 1;
            return;
        }
        if !self.id_to_root.contains_key(&peer_id_for(&root)) {
            return;
        }
        // A root's own announce overrides any third-party hint for it.
        self.peers.insert(
            root.scid().to_string(),
            PeerEntry {
                addr,
                announced: true,
                failures: 0,
                next_dial: Instant::now(),
            },
        );
        self.stats.hints_accepted += 1;
    }

    fn handle_pex(&mut self, idx: usize, msg: PexMessage) {
        let now = Instant::now();
        match msg {
            PexMessage::Request(requester) => {
                let peer = &mut self.links[idx];
                if peer
                    .last_pex_served
                    .is_some_and(|t| now.duration_since(t) < self.limits.pex_interval)
                    || requester != peer_id_for(&peer.root)
                {
                    self.strike(idx);
                    return;
                }
                peer.last_pex_served = Some(now);
                let local_id = peer_id_for(&self.identity.local_root);
                let mut routing = RoutingTable::new(local_id);
                let mut book = AddressBook::new();
                for (scid, entry) in &self.peers {
                    if scid == self.links[idx].root.scid() {
                        continue;
                    }
                    if let Some((id, _)) = self
                        .id_to_root
                        .iter()
                        .find(|(_, root)| root.scid() == scid.as_str())
                    {
                        routing.insert(*id);
                        book.insert(*id, entry.addr);
                    }
                }
                let response = build_response(&routing, &book, &requester);
                if let Ok(bytes) = encode_frame_bytes(&Frame::Pex(response)) {
                    self.links[idx].link.queue(&bytes);
                }
            }
            PexMessage::Response(records) => {
                if !self.links[idx].pex_outstanding {
                    self.strike(idx); // unsolicited
                    return;
                }
                self.links[idx].pex_outstanding = false;
                let source = self.links[idx].root.scid().to_string();
                for record in records.iter().take(MAX_PEX_RECORDS) {
                    let Some(root) = self.id_to_root.get(&record.id) else {
                        self.stats.hints_rejected += 1; // not a pinned validator
                        continue;
                    };
                    if !address_ok(record.addr, &self.limits) {
                        self.stats.hints_rejected += 1;
                        continue;
                    }
                    let scid = root.scid().to_string();
                    // First-seen wins and an announced address is never
                    // overridden; a *hint* that has already failed twice to
                    // dial is replaceable, so one poisoned hint cannot pin a
                    // validator unreachable forever.
                    let replaceable = |e: &PeerEntry| !e.announced && e.failures >= 2;
                    let installs = match self.peers.get(&scid) {
                        Some(entry) => replaceable(entry) && entry.addr != record.addr,
                        None => true,
                    };
                    if !installs {
                        // Re-hearing a known address (or one that may not
                        // replace) changes nothing and costs no quota.
                        continue;
                    }
                    // Only a newly installed or replaced hint is charged, so
                    // an honest peer repeating what we know never exhausts its
                    // budget, while a source feeding us changing addresses is
                    // still bounded.
                    let used = self.hints_from.entry(source.clone()).or_insert(0);
                    if *used >= self.limits.max_hints_per_source {
                        self.stats.hints_rejected += 1;
                        continue;
                    }
                    *used += 1;
                    match self.peers.get_mut(&scid) {
                        Some(entry) => {
                            entry.addr = record.addr;
                            entry.failures = 0;
                            entry.next_dial = now;
                        }
                        None => {
                            self.peers.insert(
                                scid,
                                PeerEntry {
                                    addr: record.addr,
                                    announced: false,
                                    failures: 0,
                                    next_dial: now,
                                },
                            );
                        }
                    }
                    self.stats.hints_accepted += 1;
                }
            }
        }
    }

    fn handle_evidence(&mut self, idx: usize, a: Vote, b: Vote) {
        let now = Instant::now();
        {
            let peer = &mut self.links[idx];
            if now.duration_since(peer.evidence_window_start) >= Duration::from_secs(1) {
                peer.evidence_window_start = now;
                peer.evidence_in_window = 0;
            }
            peer.evidence_in_window += 1;
            if peer.evidence_in_window > self.limits.max_evidence_per_second {
                self.strike(idx);
                return;
            }
        }
        // Verify before anything else, and before any relay.
        let proof = match EquivocationProof::assemble(a, b, &*self.identity.oracle) {
            Ok(proof) => proof,
            Err(_) => {
                self.stats.proofs_rejected += 1;
                self.strike(idx);
                return;
            }
        };
        if self.record_proof(&proof) == ProofOutcome::Recorded {
            self.relay_proof(&proof, Some(idx));
        }
    }
}

fn backoff(limits: &MeshLimits, failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    (limits.dial_backoff * (1u32 << shift)).min(Duration::from_secs(5))
}

// ---- driver ---------------------------------------------------------------

/// Bounds for the startup catch-up phase of [`run_node`].
#[derive(Debug, Clone)]
pub struct StartupSync {
    /// Floor for the number of **distinct validator roots** that must each
    /// confirm, with a verified non-advancing response, that there is nothing
    /// further at the node's current height before a round may start. The
    /// effective requirement is `max(confirmations, f + 1)` with
    /// `f = (n - 1) / 3` for the node's `n`-validator set (so at least one
    /// confirmer is honest when at most `f` are Byzantine), capped at the
    /// `n - 1` other validators. Progress resets the count. `0` skips
    /// catch-up (explicitly: a node that is the whole network, or a test).
    pub confirmations: usize,
    /// Admitted links required before a round may start. The mesh has no
    /// durable retransmission, so a round started before links exist can lose
    /// votes a not-yet-connected peer needed; hosts should set this to the
    /// number of peers a quorum needs (counting offline validators out).
    /// Bounded by `overall_timeout`, failing closed.
    pub min_links: usize,
    /// Maximum requests issued, including re-asks after progress.
    pub max_attempts: u32,
    /// Pause before a follow-up request (after progress or a timeout), so a
    /// peer's per-link sync rate limit does not drop an honest re-ask.
    pub followup_interval: Duration,
    /// How long one outstanding request may wait for its response.
    pub request_timeout: Duration,
    /// Overall bound for the whole phase.
    pub overall_timeout: Duration,
    /// Let catch-up finish **degraded** when at least one peer has served
    /// verified data but fewer than the required distinct roots could confirm
    /// freshness (for example only one validator is reachable). This is safe:
    /// every block is verified against the pinned validator set, so a lying
    /// peer can make a node *stale* but never *wrong*, and a stale node
    /// repairs itself during [`NodeRunner::run`] by re-syncing as soon as it
    /// sees an authenticated validator at a higher height. The outcome is
    /// reported by [`NodeRunner::catch_up_outcome`], never hidden. `false`
    /// keeps the strict behaviour: no round starts without full confirmation.
    pub allow_degraded: bool,
    /// How long catch-up waits for full confirmation before it may finish
    /// degraded. Ignored when `allow_degraded` is false.
    pub degraded_after: Duration,
}

/// How a startup catch-up ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchUpOutcome {
    /// Enough distinct roots confirmed there was nothing further.
    Confirmed { confirmations: usize },
    /// Finished with verified data from at least one peer but fewer than the
    /// required distinct confirmations (see [`StartupSync::allow_degraded`]).
    /// The node will re-sync mid-run if it observes a higher height.
    Degraded {
        confirmations: usize,
        required: usize,
    },
}

impl StartupSync {
    /// The number of distinct confirming roots required for `validators`.
    pub fn required_confirmations(&self, validators: &ValidatorSet) -> usize {
        if self.confirmations == 0 {
            return 0;
        }
        let n = validators.len();
        let f = n.saturating_sub(1) / 3;
        self.confirmations.max(f + 1).min(n.saturating_sub(1))
    }
}

impl Default for StartupSync {
    fn default() -> Self {
        StartupSync {
            confirmations: 1,
            min_links: 1,
            max_attempts: 32,
            followup_interval: Duration::from_millis(60),
            request_timeout: Duration::from_secs(2),
            overall_timeout: Duration::from_secs(30),
            allow_degraded: true,
            degraded_after: Duration::from_secs(5),
        }
    }
}

/// Plaintext byte budget for one sync page, including the mesh envelope.
/// Below the channel's ~16 MiB frame limit and half the 8 MiB per-link
/// outbound buffer, so a page is either queued whole or reported dropped.
pub const SYNC_PAGE_BYTES: usize = 4 * 1024 * 1024;
const SYNC_PAGE_BASE_OVERHEAD: usize = 256;
const SYNC_PAGE_BLOCK_OVERHEAD: usize = 16;

/// How many leading blocks, of the given encoded sizes, fit in `budget`
/// (a contiguous prefix, never a gap).
fn page_prefix_len(sizes: &[usize], budget: usize) -> usize {
    let mut used = SYNC_PAGE_BASE_OVERHEAD;
    let mut n = 0;
    for size in sizes {
        used = used.saturating_add(size.saturating_add(SYNC_PAGE_BLOCK_OVERHEAD));
        if used > budget {
            break;
        }
        n += 1;
    }
    n
}

/// Answer one state-sync request from `node`'s bounded in-memory history, one
/// page of at most [`MAX_STATE_SYNC_BLOCKS`] blocks and [`SYNC_PAGE_BYTES`]
/// bytes; the requester pages on. A gap (the requester is older than what is
/// retained) is `Unavailable`, never a non-contiguous run.
pub fn serve_sync_request<O: ValidatorOracle>(
    node: &ConsensusNode<O>,
    mesh: &mut DynamicMesh,
    to: &Did,
    request: StateSyncRequest,
) {
    serve_sync_request_with_budget(node, mesh, to, request, SYNC_PAGE_BYTES);
}

/// [`serve_sync_request`] with an explicit page byte budget.
pub fn serve_sync_request_with_budget<O: ValidatorOracle>(
    node: &ConsensusNode<O>,
    mesh: &mut DynamicMesh,
    to: &Did,
    request: StateSyncRequest,
    budget: usize,
) {
    // Cheap checks first: nothing below clones or serializes a block until the
    // requester has passed its repeat and byte budgets.
    if !mesh.sync_admit(to, request.from_height) {
        return;
    }
    let network_id = node.state().network_id();
    let response = if request.network_id != network_id {
        StateSyncResponse::wrong_network(network_id)
    } else if node.finalized_height() <= request.from_height {
        StateSyncResponse::blocks(network_id, Vec::new())
    } else {
        let tip = node.finalized_height();
        // Clone only the prefix that can be served, never the whole suffix.
        let mut blocks = node.history_page(request.from_height, MAX_STATE_SYNC_BLOCKS);
        mesh.stats.sync_blocks_cloned += blocks.len() as u64;
        // Size lazily and stop as soon as the byte budget is exceeded.
        let mut sizes = Vec::new();
        let mut total = 0usize;
        for block in &blocks {
            let size = block
                .to_wire_bytes()
                .map_or(usize::MAX, |bytes| bytes.len());
            total = total.saturating_add(size);
            sizes.push(size);
            if total > budget {
                break;
            }
        }
        let keep = page_prefix_len(&sizes, budget);
        blocks.truncate(keep);
        let served_bytes: usize = sizes.iter().take(keep).sum();
        mesh.sync_charge(to, served_bytes);
        let contiguous = blocks
            .first()
            .is_some_and(|b| b.header.height == request.from_height.saturating_add(1));
        if contiguous {
            StateSyncResponse::blocks(network_id, blocks)
        } else {
            let earliest = blocks.first().map_or(tip, |b| b.header.height);
            StateSyncResponse::unavailable(network_id, earliest, tip)
        }
    };
    mesh.stats.sync_requests_served += 1;
    mesh.send_sync_response_or_unavailable(to, response);
}

impl DynamicMesh {
    fn send_sync_response_or_unavailable(&mut self, to: &Did, response: StateSyncResponse) -> bool {
        let net = response.network_id;
        if self.send_sync_response(to, response) {
            return true;
        }
        // Too large to encode (or no such link): tell the peer it is unavailable.
        self.send_sync_response(to, StateSyncResponse::unavailable(net, 0, 0))
    }
}

/// Keep a node that has paused consensus useful: answer state-sync requests
/// and relay (dedup-flood) consensus messages until `keep_going` returns
/// `false`. The node itself is not advanced.
pub fn serve_while<O: ValidatorOracle>(
    node: &ConsensusNode<O>,
    mesh: &mut DynamicMesh,
    mut keep_going: impl FnMut() -> bool,
) {
    let mut seen = SeenCache::new(MAX_SEEN_MESSAGES);
    while keep_going() {
        let mut idle = true;
        for event in mesh.poll() {
            idle = false;
            match event {
                MeshEvent::SyncRequest { from, request } => {
                    serve_sync_request(node, mesh, &from, request);
                }
                MeshEvent::Consensus { msg, .. } => {
                    if seen.insert(message_id(&msg)) {
                        mesh.broadcast(&msg);
                    }
                }
                MeshEvent::SyncResponse { .. } => {}
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Persistent driver state for [`DynamicMesh`]: timers, the dedup cache and
/// whether the startup catch-up / round start already happened, so a node can
/// be run, paused (see [`serve_while`]) and run again without re-starting its
/// round or losing its timers.
#[derive(Debug)]
pub struct NodeRunner {
    timers: Vec<Timer>,
    seen: SeenCache,
    stash: Vec<ConsensusMessage>,
    carried_emits: Vec<Emit>,
    caught_up: bool,
    started: bool,
    outcome: Option<CatchUpOutcome>,
    /// Link roots that delivered an authenticated message from a height above
    /// ours, with that height: the evidence that this node is behind.
    ahead: HashMap<String, (Did, u64)>,
    /// One in-flight mid-run re-sync request: the peer and when it was sent.
    resync: Option<(Did, Instant, u64)>,
    resync_failures: HashMap<String, u32>,
    resync_bad: HashSet<String>,
    resync_attempts: u32,
    next_resync_at: Option<Instant>,
}

/// Pause between mid-run re-sync requests, so a lagging node cannot be turned
/// into a request flood and an honest peer's per-link sync limit is respected.
const RESYNC_COOLDOWN: Duration = Duration::from_millis(250);

impl Default for NodeRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeRunner {
    pub fn new() -> Self {
        NodeRunner {
            timers: Vec::new(),
            seen: SeenCache::new(MAX_SEEN_MESSAGES),
            stash: Vec::new(),
            carried_emits: Vec::new(),
            caught_up: false,
            started: false,
            outcome: None,
            ahead: HashMap::new(),
            resync: None,
            resync_failures: HashMap::new(),
            resync_bad: HashSet::new(),
            resync_attempts: 0,
            next_resync_at: None,
        }
    }

    /// How the startup catch-up ended, once it has.
    pub fn catch_up_outcome(&self) -> Option<CatchUpOutcome> {
        self.outcome
    }

    /// Stage a consensus message a host received while it was polling the mesh
    /// itself before [`Self::run`]; staged messages are replayed once the
    /// round has started (bounded at 4096).
    pub fn stage(&mut self, msg: ConsensusMessage) {
        if self.stash.len() < 4096 {
            self.stash.push(msg);
        }
    }

    /// Phase 1, public so a host can observe it: bounded, retried, fail-closed
    /// startup catch-up. Applies only responses that pass
    /// [`ConsensusNode::apply_state_sync`]'s own QC/state verification against
    /// the node's pinned validator set; a peer that is wrong-network, serves a
    /// bad QC, or stays silent is skipped, and when the bounds are exhausted
    /// without enough confirmations this returns
    /// [`ConsensusError::StartupSyncFailed`] **without starting a round**.
    /// Idempotent once it has succeeded.
    pub fn catch_up<O: ValidatorOracle>(
        &mut self,
        node: &mut ConsensusNode<O>,
        mesh: &mut DynamicMesh,
        cfg: &StartupSync,
    ) -> Result<()> {
        if self.caught_up {
            return Ok(());
        }
        if mesh.identity.network_id != node.state().network_id()
            || &mesh.identity.validators != node.validators()
        {
            return Err(ConsensusError::MeshConfig);
        }
        let started = Instant::now();
        let required = cfg.required_confirmations(node.validators());
        // Distinct roots that confirmed "nothing further" at the node's
        // current height; cleared whenever a response advances the node.
        let mut confirmed: HashSet<String> = HashSet::new();
        // Roots that served a response this node verified (progress or not).
        let mut verified_sources: HashSet<String> = HashSet::new();
        let mut attempts = 0u32;
        let mut bad: HashSet<String> = HashSet::new();
        let mut timeouts: HashMap<String, u32> = HashMap::new();
        let mut next_request_at = Instant::now();
        let mut outstanding: Option<(Did, Instant)> = None;
        loop {
            let degraded_ready = cfg.allow_degraded
                && !verified_sources.is_empty()
                && started.elapsed() >= cfg.degraded_after;
            if (confirmed.len() >= required || degraded_ready)
                && mesh.link_roots().len() >= cfg.min_links
            {
                break;
            }
            if started.elapsed() > cfg.overall_timeout || attempts > cfg.max_attempts {
                return Err(ConsensusError::StartupSyncFailed);
            }
            let mut idle = true;
            for event in mesh.poll() {
                idle = false;
                match event {
                    MeshEvent::Consensus { from, msg } => {
                        self.note_ahead(node, &from, &msg);
                        if self.stash.len() < 4096 {
                            self.stash.push(msg);
                        }
                    }
                    MeshEvent::SyncRequest { from, request } => {
                        serve_sync_request(node, mesh, &from, request);
                    }
                    MeshEvent::SyncResponse { from, response } => {
                        let expected = outstanding
                            .as_ref()
                            .is_some_and(|(root, _)| root.scid() == from.scid());
                        if !expected {
                            continue; // unsolicited: ignored
                        }
                        outstanding = None;
                        let before = node.finalized_height();
                        match node.apply_state_sync(response) {
                            Ok(emits) if node.finalized_height() > before => {
                                verified_sources.insert(from.scid().to_string());
                                // apply_state_sync already started the round
                                // for the new height; keep only its last emits.
                                self.carried_emits = emits;
                                self.started = true;
                                // Progress: earlier "nothing further" answers
                                // were about an older height. Start over, and
                                // pace the follow-up.
                                confirmed.clear();
                                next_request_at = Instant::now() + cfg.followup_interval;
                            }
                            Ok(_) => {
                                verified_sources.insert(from.scid().to_string());
                                confirmed.insert(from.scid().to_string());
                                next_request_at = Instant::now() + cfg.followup_interval;
                            }
                            Err(_) => {
                                bad.insert(from.scid().to_string());
                            }
                        }
                    }
                }
            }
            if let Some((_, sent)) = &outstanding {
                if sent.elapsed() > cfg.request_timeout {
                    if let Some((root, _)) = outstanding.take() {
                        // One timeout may be a rate-limited re-ask: retry the
                        // same peer after a cooldown before blacklisting it.
                        let n = timeouts.entry(root.scid().to_string()).or_insert(0);
                        *n += 1;
                        if *n >= 2 {
                            bad.insert(root.scid().to_string());
                        }
                        next_request_at = Instant::now() + cfg.followup_interval;
                    }
                }
            }
            if outstanding.is_none()
                && confirmed.len() < required
                && Instant::now() >= next_request_at
            {
                let candidate = mesh
                    .link_roots()
                    .into_iter()
                    .find(|root| !bad.contains(root.scid()) && !confirmed.contains(root.scid()));
                if let Some(root) = candidate {
                    attempts += 1;
                    let request = StateSyncRequest {
                        network_id: node.state().network_id(),
                        from_height: node.finalized_height(),
                    };
                    if mesh.send_sync_request(&root, request) {
                        outstanding = Some((root, Instant::now()));
                    }
                }
            }
            if idle {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        self.caught_up = true;
        self.outcome = Some(if confirmed.len() >= required {
            CatchUpOutcome::Confirmed {
                confirmations: confirmed.len(),
            }
        } else {
            CatchUpOutcome::Degraded {
                confirmations: confirmed.len(),
                required,
            }
        });
        Ok(())
    }

    /// Record that `from` delivered an authenticated message for a height above
    /// this node's: evidence the node is behind. Only an authenticated author
    /// in the pinned validator set counts, and only the *delivering link* is
    /// remembered, since that is the peer asked for the blocks. Bounded by the
    /// validator-set size.
    fn note_ahead<O: ValidatorOracle>(
        &mut self,
        node: &ConsensusNode<O>,
        from: &Did,
        msg: &ConsensusMessage,
    ) {
        let Some((_, height)) = node.authenticated_participation(msg) else {
            return;
        };
        if height <= node.current_height() {
            return;
        }
        let entry = self
            .ahead
            .entry(from.scid().to_string())
            .or_insert((from.clone(), height));
        if height > entry.1 {
            entry.1 = height;
        }
    }

    /// Mid-run self-repair: when an authenticated validator is seen at a
    /// higher height, ask the delivering peer for the blocks and apply only
    /// what [`ConsensusNode::apply_state_sync`] verifies against the pinned
    /// set. One request in flight, paced, bounded by `startup.max_attempts`,
    /// and a peer whose answer fails verification is not asked again this run.
    fn drive_resync<O: ValidatorOracle>(
        &mut self,
        node: &mut ConsensusNode<O>,
        mesh: &mut DynamicMesh,
        startup: &StartupSync,
    ) {
        let height = node.current_height();
        self.ahead.retain(|_, (_, seen)| *seen > height);
        if let Some((root, sent, _)) = &self.resync {
            if sent.elapsed() > startup.request_timeout {
                // An unresponsive source is deprioritised so the next attempt
                // rotates to another peer that has the blocks.
                *self
                    .resync_failures
                    .entry(root.scid().to_string())
                    .or_insert(0) += 1;
                self.resync = None;
                self.next_resync_at = Some(Instant::now() + RESYNC_COOLDOWN);
            }
            return;
        }
        if self.resync_attempts >= startup.max_attempts
            || self.next_resync_at.is_some_and(|at| Instant::now() < at)
        {
            return;
        }
        let target = self
            .ahead
            .iter()
            .filter(|(scid, _)| !self.resync_bad.contains(*scid))
            .max_by_key(|(scid, (_, seen))| {
                let failures = self.resync_failures.get(*scid).copied().unwrap_or(0);
                (std::cmp::Reverse(failures), *seen)
            })
            .map(|(_, (root, _))| root.clone());
        let Some(root) = target else {
            return;
        };
        let request = StateSyncRequest {
            network_id: node.state().network_id(),
            from_height: node.finalized_height(),
        };
        self.resync_attempts += 1;
        self.next_resync_at = Some(Instant::now() + RESYNC_COOLDOWN);
        if mesh.send_sync_request(&root, request) {
            self.resync = Some((root, Instant::now(), request.from_height));
        } else {
            *self
                .resync_failures
                .entry(root.scid().to_string())
                .or_insert(0) += 1;
        }
    }

    /// Apply a mid-run sync response if it is the one asked for.
    fn on_resync_response<O: ValidatorOracle>(
        &mut self,
        node: &mut ConsensusNode<O>,
        mesh: &mut DynamicMesh,
        from: &Did,
        response: StateSyncResponse,
    ) {
        let expected = self
            .resync
            .as_ref()
            .is_some_and(|(root, _, _)| root.scid() == from.scid());
        if !expected {
            return; // unsolicited: ignored
        }
        let requested_from = self.resync.as_ref().map_or(0, |(_, _, h)| *h);
        self.resync = None;
        match node.apply_state_sync(response) {
            Ok(emits) => {
                if node.finalized_height() == requested_from {
                    // Valid but empty: no progress. Rotate to another source.
                    *self
                        .resync_failures
                        .entry(from.scid().to_string())
                        .or_insert(0) += 1;
                }
                self.handle_emits(emits, mesh);
                // Progress may reveal more to fetch; ask again after a pause.
                self.next_resync_at = Some(Instant::now() + RESYNC_COOLDOWN);
            }
            Err(_) => {
                if node.finalized_height() != requested_from {
                    // Live consensus finalized blocks while this request was
                    // in flight: an honest answer can now overlap the local
                    // chain. That is a race, not evidence against the peer.
                    self.next_resync_at = Some(Instant::now() + RESYNC_COOLDOWN);
                } else {
                    self.resync_bad.insert(from.scid().to_string());
                }
            }
        }
    }

    /// Drive `node` over `mesh` until it finalizes `target_height`.
    ///
    /// 1. [`Self::catch_up`] (once), failing closed;
    /// 2. start the round (once) and run the same dedup-flood consensus loop
    ///    as [`crate::net::run_to_height`];
    /// 3. a detected [`Emit::Equivocation`] becomes a verified proof gossiped
    ///    by the mesh, subject to its [`ExclusionPolicy`]; nothing is
    ///    excluded by default.
    ///
    /// Sync requests from peers are answered throughout.
    pub fn run<O: ValidatorOracle>(
        &mut self,
        node: &mut ConsensusNode<O>,
        mesh: &mut DynamicMesh,
        target_height: u64,
        timeout: Duration,
        startup: &StartupSync,
    ) -> Result<()> {
        self.catch_up(node, mesh, startup)?;
        let deadline = Instant::now() + timeout;
        if !self.started {
            self.carried_emits = node.start()?;
            self.started = true;
        }
        let emits = std::mem::take(&mut self.carried_emits);
        self.handle_emits(emits, mesh);
        for msg in std::mem::take(&mut self.stash) {
            self.process_message(node, mesh, msg)?;
        }
        loop {
            if node.finalized_height() >= target_height {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ConsensusError::Stalled);
            }
            let mut did_work = false;
            for event in mesh.poll() {
                did_work = true;
                match event {
                    MeshEvent::Consensus { from, msg } => {
                        self.note_ahead(node, &from, &msg);
                        self.process_message(node, mesh, msg)?;
                    }
                    MeshEvent::SyncRequest { from, request } => {
                        serve_sync_request(node, mesh, &from, request);
                    }
                    MeshEvent::SyncResponse { from, response } => {
                        self.on_resync_response(node, mesh, &from, response);
                    }
                }
            }
            self.drive_resync(node, mesh, startup);
            let now = Instant::now();
            let timers = std::mem::take(&mut self.timers);
            let (ready, pending): (Vec<Timer>, Vec<Timer>) =
                timers.into_iter().partition(|t| t.fires_at <= now);
            self.timers = pending;
            for t in ready {
                did_work = true;
                let emits = node.on_timeout(t.height, t.round, t.step)?;
                self.handle_emits(emits, mesh);
            }
            if !did_work {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn process_message<O: ValidatorOracle>(
        &mut self,
        node: &mut ConsensusNode<O>,
        mesh: &mut DynamicMesh,
        msg: ConsensusMessage,
    ) -> Result<()> {
        if !self.seen.insert(message_id(&msg)) {
            return Ok(());
        }
        mesh.broadcast(&msg);
        let emits = node.on_message(msg)?;
        self.handle_emits(emits, mesh);
        Ok(())
    }

    fn handle_emits(&mut self, emits: Vec<Emit>, mesh: &mut DynamicMesh) {
        for emit in emits {
            match emit {
                Emit::Broadcast(msg) => {
                    self.seen.insert(message_id(&msg));
                    mesh.broadcast(&msg);
                }
                Emit::ScheduleTimeout {
                    height,
                    round,
                    step,
                } => self.timers.push(Timer {
                    fires_at: Instant::now() + TIMEOUT_BASE * (round + 1),
                    height,
                    round,
                    step,
                }),
                Emit::Committed { .. } => {}
                Emit::Equivocation(evidence) => {
                    mesh.publish_evidence(&evidence);
                }
            }
        }
    }
}

/// One-shot convenience: a fresh [`NodeRunner`] running to `target_height`.
pub fn run_node<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    mesh: &mut DynamicMesh,
    target_height: u64,
    timeout: Duration,
    startup: &StartupSync,
) -> Result<()> {
    NodeRunner::new().run(node, mesh, target_height, timeout, startup)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use did_mini::{Capabilities, Kel};
    use mini_chain::{sign_vote, VoteKind};
    use mini_net::PeerRecord;

    use super::*;
    use crate::net::{handshake_send, mesh_admission_binding, MESH_ADMISSION_AAD};
    use crate::validator_channel::sign_validator_handshake;

    const NET: [u8; 32] = [3; 32];

    #[derive(Default, Clone)]
    struct Directory(BTreeMap<String, Kel>);
    impl ValidatorOracle for Directory {
        fn kel(&self, did: &Did) -> Option<&Kel> {
            self.0.get(did.scid())
        }
    }

    fn seed(i: usize) -> u8 {
        10 + 10 * i as u8
    }

    fn keys(seed: u8) -> (Controller, Controller) {
        let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let device = Controller::incept_device_single_from_seeds(
            &root.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        root.delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        (root, device)
    }

    fn device(seed: u8) -> Controller {
        let root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        Controller::incept_device_single_from_seeds(&root.did(), &[seed + 2; 32], &[seed + 3; 32])
            .unwrap()
    }

    /// Four validators (indices 0..4) plus an outsider (seed 90) in the oracle.
    struct Fx {
        roots: Vec<Did>,
        set: ValidatorSet,
        oracle: Directory,
        outsider: Did,
    }

    fn fx() -> Fx {
        let mut oracle = Directory::default();
        let mut roots = Vec::new();
        for s in (0..4).map(seed).chain([90]) {
            let (r, d) = keys(s);
            oracle.0.insert(r.kel().scid().to_string(), r.kel());
            oracle.0.insert(d.kel().scid().to_string(), d.kel());
            roots.push(r.did());
        }
        let outsider = roots.pop().unwrap();
        let set = ValidatorSet::new(roots.clone()).unwrap();
        Fx {
            roots,
            set,
            oracle,
            outsider,
        }
    }

    fn limits() -> MeshLimits {
        MeshLimits {
            allow_loopback: true,
            max_per_ip_prefix: 64,
            dial_interval: Duration::from_millis(5),
            pex_interval: Duration::from_millis(40),
            handshake_timeout: Duration::from_millis(400),
            ..MeshLimits::default()
        }
    }

    fn mesh(fx: &Fx, i: usize, bootstrap: Vec<SocketAddr>, limits: MeshLimits) -> DynamicMesh {
        DynamicMesh::new(
            MeshIdentity {
                network_id: NET,
                local_root: fx.roots[i].clone(),
                device: Arc::new(device(seed(i))),
                validators: fx.set.clone(),
                oracle: Arc::new(fx.oracle.clone()),
            },
            TcpListener::bind("127.0.0.1:0").unwrap(),
            bootstrap
                .into_iter()
                .map(|addr| Bootstrap {
                    addr,
                    expected_root: None,
                })
                .collect(),
            limits,
        )
        .unwrap()
    }

    fn pump(meshes: &mut [&mut DynamicMesh], until: impl Fn(&[&mut DynamicMesh]) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            for m in meshes.iter_mut() {
                m.poll();
            }
            if until(meshes) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        false
    }

    fn linked_pair(fx: &Fx, a: usize, b: usize, lim: MeshLimits) -> (DynamicMesh, DynamicMesh) {
        let mut ma = mesh(fx, a, vec![], lim.clone());
        let mut mb = mesh(fx, b, vec![ma.local_addr().unwrap()], lim);
        assert!(pump(&mut [&mut ma, &mut mb], |m| m
            .iter()
            .all(|x| x.link_roots().len() == 1)));
        (ma, mb)
    }

    #[test]
    fn configuration_is_validated_fail_closed() {
        let fx = fx();
        let bad_identity = DynamicMesh::new(
            MeshIdentity {
                network_id: NET,
                local_root: fx.outsider.clone(),
                device: Arc::new(device(90)),
                validators: fx.set.clone(),
                oracle: Arc::new(fx.oracle.clone()),
            },
            TcpListener::bind("127.0.0.1:0").unwrap(),
            vec![],
            limits(),
        );
        assert_eq!(bad_identity.unwrap_err(), ConsensusError::MeshConfig);
        let mut zero = limits();
        zero.max_links = 0;
        let r = DynamicMesh::new(
            MeshIdentity {
                network_id: NET,
                local_root: fx.roots[0].clone(),
                device: Arc::new(device(seed(0))),
                validators: fx.set.clone(),
                oracle: Arc::new(fx.oracle.clone()),
            },
            TcpListener::bind("127.0.0.1:0").unwrap(),
            vec![],
            zero,
        );
        assert_eq!(r.unwrap_err(), ConsensusError::MeshConfig);
    }

    /// Run `attack` as a raw dialer against a victim mesh and report whether
    /// the victim admitted anything.
    fn attack_victim(fx: &Fx, attack: impl FnOnce(SocketAddr) + Send + 'static) -> (usize, u64) {
        let mut victim = mesh(fx, 0, vec![], limits());
        let addr = victim.local_addr().unwrap();
        let handle = std::thread::spawn(move || attack(addr));
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end {
            victim.poll();
            std::thread::sleep(Duration::from_millis(2));
        }
        handle.join().unwrap();
        victim.poll();
        (victim.link_roots().len(), victim.stats().handshakes_refused)
    }

    /// The attacker side: anonymous handshake done, real binding computed.
    fn raw_link(addr: SocketAddr) -> Link {
        let stream = TcpStream::connect(addr).unwrap();
        Link::new_with_timeout(stream, true, Duration::from_secs(2)).unwrap()
    }

    fn admission_for<'a>(
        fx: &'a Fx,
        root: &'a Did,
        dev: &'a Controller,
        net: [u8; 32],
        set: &'a ValidatorSet,
    ) -> MeshAdmission<'a> {
        MeshAdmission {
            network_id: net,
            local_root: root,
            device: dev,
            validators: set,
            oracle: &fx.oracle,
            peer_roots: &[],
        }
    }

    fn send_attestation(link: &mut Link, att: &crate::ValidatorHandshakeAttestation) {
        let sealed = link
            .channel
            .seal(&att.to_wire_bytes(), MESH_ADMISSION_AAD)
            .unwrap();
        handshake_send(&link.stream, &sealed).unwrap();
        // Give the victim time to refuse, then hold the socket open briefly.
        std::thread::sleep(Duration::from_millis(600));
    }

    #[test]
    fn a_non_validator_dialer_is_refused() {
        let fx = Arc::new(fx());
        let f = Arc::clone(&fx);
        let (links, refused) = attack_victim(&fx, move |addr| {
            // The outsider is internally consistent: its own set contains it.
            let mut roots = f.roots.clone();
            roots.push(f.outsider.clone());
            let own_set = ValidatorSet::new(roots).unwrap();
            let dev = device(90);
            let mut link = raw_link(addr);
            let _ = authenticate_mesh_link(
                &mut link,
                true,
                &admission_for(&f, &f.outsider, &dev, NET, &own_set),
                &[f.roots[0].clone()],
            );
        });
        assert_eq!(links, 0);
        assert!(refused >= 1);
    }

    #[test]
    fn an_attestation_for_another_channel_is_refused() {
        let fx = Arc::new(fx());
        let f = Arc::clone(&fx);
        let (links, refused) = attack_victim(&fx, move |addr| {
            let dev = device(seed(1));
            let mut link = raw_link(addr);
            // A genuine validator attestation, but over some other channel.
            let att = sign_validator_handshake([7; 32], &f.roots[1], &dev);
            send_attestation(&mut link, &att);
        });
        assert_eq!(links, 0);
        assert!(refused >= 1);
    }

    #[test]
    fn a_replayed_attestation_from_an_earlier_channel_is_refused() {
        let fx = Arc::new(fx());
        let f = Arc::clone(&fx);
        let (links, refused) = attack_victim(&fx, move |addr| {
            let dev = device(seed(1));
            // Channel 1: legitimate binding for THAT channel, captured.
            let first = raw_link(addr);
            let captured = sign_validator_handshake(
                mesh_admission_binding(
                    &first.channel,
                    &admission_for(&f, &f.roots[1], &dev, NET, &f.set),
                ),
                &f.roots[1],
                &dev,
            );
            // Channel 2: replay it.
            let mut second = raw_link(addr);
            send_attestation(&mut second, &captured);
        });
        assert_eq!(links, 0);
        assert!(refused >= 1);
    }

    #[test]
    fn a_validator_impersonating_another_validator_is_refused() {
        let fx = Arc::new(fx());
        let f = Arc::clone(&fx);
        let (links, refused) = attack_victim(&fx, move |addr| {
            let dev = device(seed(1));
            let mut link = raw_link(addr);
            // Correct binding for this very channel, but validator 1's device
            // claims to speak for root 2.
            let binding = mesh_admission_binding(
                &link.channel,
                &admission_for(&f, &f.roots[1], &dev, NET, &f.set),
            );
            let att = sign_validator_handshake(binding, &f.roots[2], &dev);
            send_attestation(&mut link, &att);
        });
        assert_eq!(links, 0);
        assert!(refused >= 1);
    }

    #[test]
    fn a_missing_attestation_and_a_wrong_network_are_refused() {
        let fx = Arc::new(fx());
        let (links, refused) = attack_victim(&fx, move |addr| {
            let _silent = raw_link(addr);
            std::thread::sleep(Duration::from_millis(900));
        });
        assert_eq!((links, refused >= 1), (0, true));

        let f = Arc::clone(&fx);
        let (links, refused) = attack_victim(&fx, move |addr| {
            let dev = device(seed(1));
            let mut link = raw_link(addr);
            let _ = authenticate_mesh_link(
                &mut link,
                true,
                &admission_for(&f, &f.roots[1], &dev, [0x66; 32], &f.set),
                &[f.roots[0].clone()],
            );
        });
        assert_eq!((links, refused >= 1), (0, true));
    }

    #[test]
    fn a_genuine_validator_is_admitted_and_a_duplicate_link_is_resolved() {
        let fx = fx();
        let (a, b) = linked_pair(&fx, 0, 1, limits());
        assert_eq!(a.link_roots(), vec![fx.roots[1].clone()]);
        assert_eq!(b.link_roots(), vec![fx.roots[0].clone()]);
    }

    #[test]
    fn pex_poisoning_is_bounded_and_unroutable_addresses_are_dropped() {
        let fx = fx();
        let mut lim = limits();
        lim.allow_loopback = false;
        let mut victim = mesh(&fx, 0, vec![], lim.clone());
        let mut other = mesh(&fx, 1, vec![victim.local_addr().unwrap()], limits());
        // `victim` rejects loopback *hints*; the inbound link itself is fine.
        assert!(pump(&mut [&mut victim, &mut other], |m| m
            .iter()
            .all(|x| x.link_roots().len() == 1)));
        victim.links[0].pex_outstanding = true;
        let rec = |id: PeerId, addr: &str| PeerRecord {
            id,
            addr: addr.parse().unwrap(),
        };
        let v2 = peer_id_for(&fx.roots[2]);
        let v3 = peer_id_for(&fx.roots[3]);
        let records = vec![
            rec(PeerId([0xEE; 32]), "10.0.0.9:9000"), // not a validator
            rec(v2, "0.0.0.0:9000"),                  // unspecified
            rec(v2, "10.0.0.9:0"),                    // port 0
            rec(v2, "224.0.0.1:9000"),                // multicast
            rec(v2, "127.0.0.1:9000"),                // loopback, disallowed
            rec(v3, "10.0.0.7:9000"),                 // fine
        ];
        victim.handle_pex(0, PexMessage::Response(records));
        assert_eq!(victim.peers.len(), 1, "only the one routable hint is kept");
        assert!(victim.peers.contains_key(fx.roots[3].scid()));
        assert_eq!(victim.stats.hints_rejected, 5);
        assert!(
            victim.peers.len() < fx.set.len(),
            "never exceeds the pinned set"
        );

        // An unsolicited response is a protocol violation, not a hint source.
        victim.links[0].pex_outstanding = false;
        let before = victim.stats.invalid_frames;
        victim.handle_pex(0, PexMessage::Response(vec![rec(v2, "10.0.0.8:9000")]));
        assert_eq!(victim.stats.invalid_frames, before + 1);
        assert!(!victim.peers.contains_key(fx.roots[2].scid()));

        // Per-source quota.
        let mut q = limits();
        q.max_hints_per_source = 1;
        let (mut qa, _qb) = linked_pair(&fx, 0, 1, q);
        qa.links[0].pex_outstanding = true;
        qa.handle_pex(
            0,
            PexMessage::Response(vec![rec(v2, "10.0.0.2:9000"), rec(v3, "10.0.0.3:9000")]),
        );
        assert_eq!(qa.peers.len(), 1);
        assert_eq!(qa.stats.hints_rejected, 1);

        // More than MAX_PEX_RECORDS cannot even be decoded.
        let oversize = PexMessage::Response(
            (0..=MAX_PEX_RECORDS)
                .map(|i| rec(PeerId([i as u8; 32]), "10.0.0.1:1"))
                .collect(),
        );
        let mut bytes = vec![KIND_PEX];
        bytes.extend_from_slice(&oversize.encode());
        assert!(decode_frame_bytes(&bytes).is_err());
        assert!(!address_ok("0.0.0.0:1".parse().unwrap(), &limits()));
        assert!(!address_ok("[::]:1".parse().unwrap(), &limits()));
        assert!(!address_ok("255.255.255.255:1".parse().unwrap(), &limits()));
    }

    #[test]
    fn an_announce_for_a_third_party_address_is_rejected() {
        let fx = fx();
        let (mut a, _b) = linked_pair(&fx, 0, 1, limits());
        a.links[0].announced = false;
        a.handle_announce(0, "10.9.9.9:9000".parse().unwrap());
        assert_eq!(a.stats.hints_rejected, 1);
        // The spoofed address never replaced the real (loopback) one.
        assert!(a
            .peers
            .get(fx.roots[1].scid())
            .is_none_or(|e| e.addr.ip().is_loopback()));
    }

    fn equivocation(fx: &Fx, offender: usize) -> (Vote, Vote) {
        let dev = device(seed(offender));
        let root = &fx.roots[offender];
        (
            sign_vote(VoteKind::Prevote, 1, 0, [0xAA; 32], root, &dev),
            sign_vote(VoteKind::Prevote, 1, 0, [0xBB; 32], root, &dev),
        )
    }

    fn triangle(fx: &Fx, lim: MeshLimits) -> (DynamicMesh, DynamicMesh, DynamicMesh) {
        let mut a = mesh(fx, 0, vec![], lim.clone());
        let mut b = mesh(fx, 1, vec![a.local_addr().unwrap()], lim.clone());
        let mut c = mesh(fx, 2, vec![a.local_addr().unwrap()], lim);
        assert!(pump(&mut [&mut a, &mut b, &mut c], |m| m
            .iter()
            .all(|x| x.link_roots().len() == 2)));
        (a, b, c)
    }

    #[test]
    fn valid_evidence_is_verified_recorded_relayed_and_deduplicated() {
        let fx = fx();
        let (mut a, mut b, mut c) = triangle(&fx, limits());
        let (v1, v2) = equivocation(&fx, 3);
        let proof = EquivocationProof::assemble(v1, v2, &fx.oracle).unwrap();
        assert_eq!(a.publish_proof(proof.clone()), ProofOutcome::Recorded);
        assert_eq!(a.publish_proof(proof), ProofOutcome::Duplicate);
        assert!(pump(&mut [&mut a, &mut b, &mut c], |m| m
            .iter()
            .all(|x| x.equivocations().is_proven_faulty(&fx.roots[3]))));
        // Default policy: recorded and surfaced, nobody suppressed or excluded.
        for m in [&a, &b, &c] {
            assert!(!m.is_locally_suppressed(&fx.roots[3]));
            assert_eq!(m.identity.validators.len(), 4);
            assert_eq!(m.equivocations().len(), 1);
        }
        assert_eq!(b.proposed_exclusion_set().unwrap().len(), 3);
    }

    #[test]
    fn fabricated_evidence_is_rejected_not_recorded_not_relayed() {
        let fx = fx();
        let mut lim = limits();
        lim.max_invalid_frames = 3;
        let (mut a, mut b, mut c) = triangle(&fx, lim);
        let (v1, v2) = equivocation(&fx, 3);
        // b (the attacker here) injects: a single vote twice, votes of two
        // different roots, and a vote forged by a non-delegated device.
        let (w1, _) = equivocation(&fx, 2);
        let forged = sign_vote(
            VoteKind::Prevote,
            1,
            0,
            [0xBB; 32],
            &fx.roots[3],
            &device(seed(1)),
        );
        let a_root = fx.roots[0].clone();
        assert!(b.send_frame_to(&a_root, &Frame::Evidence(v1.clone(), v1.clone())));
        assert!(b.send_frame_to(&a_root, &Frame::Evidence(v1.clone(), w1)));
        assert!(b.send_frame_to(&a_root, &Frame::Evidence(v1, forged)));
        assert!(pump(&mut [&mut a, &mut b, &mut c], |m| m[0]
            .stats
            .proofs_rejected
            >= 3));
        assert!(a.equivocations().is_empty());
        assert!(c.equivocations().is_empty(), "never relayed");
        assert_eq!(a.stats.proofs_relayed, 0);
        // The sender is shut off after max_invalid_frames strikes.
        assert!(pump(&mut [&mut a, &mut b, &mut c], |m| m[0]
            .stats
            .links_closed_for_misbehaviour
            >= 1));
        // And a genuine one-vote "proof" cannot even be assembled.
        let (_, only) = equivocation(&fx, 3);
        assert!(EquivocationProof::assemble(only.clone(), only, &fx.oracle).is_err());
        let _ = v2;
    }

    struct Suppress;
    impl ExclusionPolicy for Suppress {
        fn decide(&mut self, _: &EquivocationProof, _: &EquivocationRegistry) -> ExclusionDecision {
            ExclusionDecision::SuppressLocalVotes
        }
    }

    #[test]
    fn a_caller_policy_may_suppress_local_votes_but_never_changes_the_set() {
        let fx = fx();
        let (mut a, b) = linked_pair(&fx, 0, 1, limits());
        let mut b = b.with_exclusion_policy(Box::new(Suppress));
        let (v1, v2) = equivocation(&fx, 3);
        let proof = EquivocationProof::assemble(v1, v2, &fx.oracle).unwrap();
        a.publish_proof(proof);
        assert!(pump(&mut [&mut a, &mut b], |m| m[1]
            .is_locally_suppressed(&fx.roots[3])));
        // A vote from the offender is now dropped locally...
        let late = sign_vote(
            VoteKind::Prevote,
            9,
            0,
            [1; 32],
            &fx.roots[3],
            &device(seed(3)),
        );
        a.send_to(&fx.roots[1], &ConsensusMessage::Vote(late));
        assert!(pump(&mut [&mut a, &mut b], |m| m[1].stats.votes_suppressed >= 1));
        // ...but the validator set and its quorum threshold are untouched.
        assert_eq!(b.identity.validators.len(), 4);
        assert_eq!(
            b.identity.validators.quorum_threshold(),
            fx.set.quorum_threshold()
        );
    }

    #[test]
    fn a_sync_page_is_a_contiguous_prefix_bounded_by_bytes() {
        let big = 1_000;
        assert_eq!(page_prefix_len(&[], 10_000), 0);
        // Everything fits.
        assert_eq!(page_prefix_len(&[big, big, big], 10_000), 3);
        // Only a prefix fits; never a gap.
        assert_eq!(page_prefix_len(&[big, big, big], 2 * big), 1);
        // The first block alone does not fit: nothing (served as Unavailable).
        assert_eq!(page_prefix_len(&[big * 100], big), 0);
        // A small block after a big one is not skipped into.
        assert_eq!(page_prefix_len(&[big * 3, 1, 1], big * 3), 0);
    }

    fn mesh_on(
        fx: &Fx,
        i: usize,
        listener: TcpListener,
        bootstrap: Vec<SocketAddr>,
        limits: MeshLimits,
    ) -> DynamicMesh {
        DynamicMesh::new(
            MeshIdentity {
                network_id: NET,
                local_root: fx.roots[i].clone(),
                device: Arc::new(device(seed(i))),
                validators: fx.set.clone(),
                oracle: Arc::new(fx.oracle.clone()),
            },
            listener,
            bootstrap
                .into_iter()
                .map(|addr| Bootstrap {
                    addr,
                    expected_root: None,
                })
                .collect(),
            limits,
        )
        .unwrap()
    }

    #[test]
    fn mutually_bootstrapped_validators_do_not_redial_forever() {
        let fx = fx();
        let (l0, l1) = (
            TcpListener::bind("127.0.0.1:0").unwrap(),
            TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let (a0, a1) = (l0.local_addr().unwrap(), l1.local_addr().unwrap());
        let mut m0 = mesh_on(&fx, 0, l0, vec![a1], limits());
        let mut m1 = mesh_on(&fx, 1, l1, vec![a0], limits());
        assert!(pump(&mut [&mut m0, &mut m1], |m| m
            .iter()
            .all(|x| x.link_roots().len() == 1)));
        // Let any duplicate-resolution churn settle, then measure.
        for _ in 0..100 {
            m0.poll();
            m1.poll();
            std::thread::sleep(Duration::from_millis(3));
        }
        let before = (m0.stats.dials_started, m1.stats.dials_started);
        for _ in 0..150 {
            m0.poll();
            m1.poll();
            std::thread::sleep(Duration::from_millis(3));
        }
        let after = (m0.stats.dials_started, m1.stats.dials_started);
        assert_eq!(
            before, after,
            "a live link in either direction satisfies a bootstrap entry"
        );
        assert_eq!(m0.link_roots().len(), 1);
        assert_eq!(m1.link_roots().len(), 1);
    }

    #[test]
    fn a_prefix_saturated_candidate_does_not_block_other_candidates() {
        let fx = fx();
        // The victim must be the lowest id so it is the one that dials.
        let mut order: Vec<usize> = (0..4).collect();
        order.sort_by(|a, b| fx.roots[*a].as_str().cmp(fx.roots[*b].as_str()));
        let (v, p, a, b) = (order[0], order[1], order[2], order[3]);
        let mut lim = limits();
        lim.max_per_ip_prefix = 1;
        lim.connect_timeout = Duration::from_millis(100);
        let (mut victim, mut other) = {
            let mut ma = mesh(&fx, v, vec![], lim.clone());
            let mut mb = mesh(&fx, p, vec![ma.local_addr().unwrap()], lim.clone());
            assert!(pump(&mut [&mut ma, &mut mb], |m| m
                .iter()
                .all(|x| x.link_roots().len() == 1)));
            (ma, mb)
        };
        let now = Instant::now();
        let entry = |addr: &str| PeerEntry {
            addr: addr.parse().unwrap(),
            announced: true,
            failures: 0,
            next_dial: now,
        };
        // First candidate sits in the saturated loopback prefix, the second
        // in a free one.
        victim
            .peers
            .insert(fx.roots[a].scid().to_string(), entry("127.0.0.1:9"));
        victim
            .peers
            .insert(fx.roots[b].scid().to_string(), entry("10.0.0.5:9"));
        victim.last_dial = None;
        let dials = victim.stats.dials_started;
        victim.schedule_dial(Instant::now());
        assert_eq!(victim.stats.dials_started, dials + 1);
        assert!(victim.dialing_roots.contains(fx.roots[b].scid()));
        assert!(!victim.dialing_roots.contains(fx.roots[a].scid()));
        let _ = other.poll();
    }

    #[test]
    fn stalled_inbound_handshakes_cannot_starve_outbound_dials() {
        let fx = fx();
        let mut lim = limits();
        lim.max_pending_inbound = 2;
        lim.handshake_timeout = Duration::from_secs(8);
        let mut peer = mesh(&fx, 1, vec![], lim.clone());
        let peer_addr = peer.local_addr().unwrap();
        let mut victim = mesh(&fx, 0, vec![], lim.clone());
        let victim_addr = victim.local_addr().unwrap();
        // Two unauthenticated clients that withhold the Channel hello fill
        // the inbound pool.
        let _stall1 = TcpStream::connect(victim_addr).unwrap();
        let _stall2 = TcpStream::connect(victim_addr).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end && victim.in_flight_in.load(Ordering::SeqCst) < 2 {
            victim.poll();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(victim.in_flight_in.load(Ordering::SeqCst), 2);
        // A third inbound is shed, not queued...
        let _stall3 = TcpStream::connect(victim_addr).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end && victim.stats.connections_shed < 1 {
            victim.poll();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(victim.stats.connections_shed >= 1);
        // ...and our own dial still goes through: bootstrap to `peer`.
        victim.bootstrap.push(BootstrapEntry {
            addr: peer_addr,
            expected: None,
            failures: 0,
            next_dial: Instant::now(),
            in_flight: false,
            learned_root: None,
        });
        assert!(pump(&mut [&mut victim, &mut peer], |m| m[0]
            .link_roots()
            .len()
            == 1));
        assert_eq!(
            victim.in_flight_in.load(Ordering::SeqCst),
            2,
            "pool stayed full"
        );
    }

    #[test]
    fn prefix_keys_carry_the_whole_ipv6_32_and_ipv4_16_prefix() {
        let k = |s: &str| prefix_key(s.parse::<IpAddr>().unwrap());
        // IPv6: differing only in the 4th octet => different /32 buckets.
        assert_ne!(k("2001:db8:aa00::1"), k("2001:db9:aa00::1"));
        assert_ne!(k("2001:0d01::1"), k("2001:0d02::1"));
        assert_ne!(k("2001:0d00:0100::1"), k("2001:0d01:0100::1"));
        // Same /32 => same bucket.
        assert_eq!(k("2001:db8:1::1"), k("2001:db8:ffff::9"));
        // IPv4 /16 unchanged, and families never collide.
        assert_eq!(k("10.1.2.3"), k("10.1.200.9"));
        assert_ne!(k("10.1.2.3"), k("10.2.2.3"));
        assert_ne!(k("10.1.2.3"), k("a01:0:0:0::1"));
    }

    #[test]
    fn repeating_known_hints_does_not_exhaust_the_source_quota() {
        let fx = fx();
        let mut lim = limits();
        lim.max_hints_per_source = 2;
        let (mut a, _b) = linked_pair(&fx, 0, 1, lim);
        let rec = |id: PeerId, addr: &str| PeerRecord {
            id,
            addr: addr.parse().unwrap(),
        };
        let v2 = peer_id_for(&fx.roots[2]);
        let v3 = peer_id_for(&fx.roots[3]);
        for _ in 0..10 {
            a.links[0].pex_outstanding = true;
            a.handle_pex(0, PexMessage::Response(vec![rec(v2, "10.0.0.2:9000")]));
        }
        assert_eq!(
            a.hints_from.values().copied().sum::<usize>(),
            1,
            "charged once"
        );
        // A later newcomer is still learned.
        a.links[0].pex_outstanding = true;
        a.handle_pex(0, PexMessage::Response(vec![rec(v3, "10.0.0.3:9000")]));
        assert!(a.peers.contains_key(fx.roots[3].scid()));
        // Flooding with new bogus ids stays bounded: none is installed, none
        // charged.
        for i in 0..20u8 {
            a.links[0].pex_outstanding = true;
            a.handle_pex(
                0,
                PexMessage::Response(vec![rec(PeerId([i + 100; 32]), "10.0.1.1:9")]),
            );
        }
        assert!(a.peers.len() < fx.set.len());
        assert_eq!(a.hints_from.values().copied().sum::<usize>(), 2);
    }

    #[test]
    fn pex_is_not_marked_outstanding_when_the_queue_drops_it_and_expires_when_unanswered() {
        let fx = fx();
        let mut lim = limits();
        lim.max_invalid_frames = u32::MAX;
        lim.pex_interval = Duration::from_millis(40);
        let (mut a, mut b) = linked_pair(&fx, 0, 1, lim);
        // Fill a's bounded outbound buffer toward a peer that is not polled.
        let junk = {
            let mut v = vec![0xFFu8];
            v.resize(1024 * 1024, 0);
            v
        };
        let mut full = false;
        for _ in 0..200 {
            if !a.links[0].link.queue(&junk) {
                full = true;
                break;
            }
        }
        assert!(full, "the outbound queue must fill");
        // Top up with small frames until even a PEX-sized frame no longer fits.
        while a.links[0].link.queue(&[0xFFu8; 16]) {}
        a.links[0].pex_outstanding = false;
        a.links[0].last_pex_request = None;
        a.request_pex(0, Instant::now());
        assert!(
            !a.links[0].pex_outstanding,
            "a dropped request is not outstanding"
        );
        assert!(a.links[0].last_pex_request.is_none());
        // Drain: b reads and discards the junk; a's PEX then resumes.
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end && a.links[0].last_pex_request.is_none() {
            a.poll();
            b.poll();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            a.links[0].last_pex_request.is_some(),
            "PEX resumed after the drain"
        );
        // An unanswered exchange expires instead of disabling PEX forever.
        a.links[0].pex_outstanding = true;
        a.links[0].pex_expires = Some(Instant::now() - Duration::from_millis(1));
        a.maintain();
        assert!(
            !a.links[0].pex_outstanding
                || a.links[0].pex_expires.is_some_and(|t| t > Instant::now())
        );
    }

    #[test]
    fn sync_budgets_throttle_sustained_work_and_recover_over_time() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(1000, 2000, t0);
        assert!(b.available(t0));
        b.charge(5000); // one oversized page is allowed, into debt
        assert!(!b.available(t0));
        assert!(!b.available(t0 + Duration::from_secs(2)));
        // Debt 3000 at 1000 B/s: positive again after > 3 s.
        assert!(b.available(t0 + Duration::from_millis(3500)));
        // Never exceeds the burst.
        let mut c = TokenBucket::new(1000, 2000, t0);
        c.charge(10);
        assert!(c.available(t0 + Duration::from_secs(3600)));
        assert!(c.tokens <= c.burst);
    }
}
