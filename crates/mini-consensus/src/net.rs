//! Real multi-process/multi-machine transport for consensus: a full mesh of
//! [`mini_bearer::TcpBearer`] connections (real sockets), plus the loop that
//! drives a [`ConsensusNode`] over it until a target height finalizes.
//!
//! This is the layer that takes consensus off a single machine for the first
//! time. Everything above it ([`crate::round`], [`crate::node`]) is pure and
//! transport-agnostic; this module is where those decisions actually cross a
//! process boundary on a wire.
//!
//! ## Honest limits
//!
//! - **Mandatory static validator admission.** Every mesh link completes an
//!   encrypted channel handshake followed by a validator signature binding
//!   that session, network ID, and pinned validator set. Dialers verify the
//!   expected root; listeners admit each configured inbound root only once.
//!   Consensus messages remain independently verified. Dynamic membership
//!   epochs and freshness of the configured public KELs remain host duties.
//! - **No discovery, no NAT traversal, no reconnect.** Every peer's address
//!   must be known up front and the mesh is built once, before consensus
//!   starts. It need not be *fully connected*, though: [`TcpMesh::establish_topology`]
//!   builds an arbitrary edge set, and [`run_to_height`] dedup-floods
//!   (re-gossips) every message across those edges, so any **connected** graph
//!   is live — a vote reaches a non-adjacent peer via relay. Overlay peer
//!   *discovery* (`mini-net`) and a bearer that redials are still separate,
//!   later work. D-0207 state sync is available over a separately selected
//!   one-shot encrypted TCP peer, but discovery, peer selection, retry,
//!   multi-peer comparison, and background serving remain host responsibilities.
//! - **Best-effort, non-blocking broadcast.** Every link is a non-blocking
//!   socket with a bounded per-link outbound buffer. A broadcast queues bytes
//!   and flushes whatever the socket accepts right now; a slow or wedged peer
//!   simply lets its buffer fill and then drops further frames — it can
//!   **never back-pressure or block an honest node** (the gap the round-0
//!   slice's blocking sends left open). Safety never depends on any single
//!   message arriving.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use did_mini::{Controller, Did};
use mini_bearer::{encode_frame, Bearer, Channel, FrameReader, Initiator, Responder, TcpBearer};
use mini_chain::{ValidatorOracle, ValidatorSet};

use crate::catchup::{CatchupRequest, CatchupResponse};
use crate::consequence::EquivocatorRegistry;
use crate::error::{ConsensusError, Result};
use crate::node::{ConsensusNode, Emit};
use crate::state_sync::{StateSyncPayload, StateSyncRequest, StateSyncResponse};
use crate::store::ConsensusArchive;
use crate::wire::ConsensusMessage;

/// AEAD associated data for catch-up request/response frames — distinct from
/// [`CONSENSUS_AAD`] so a catch-up ciphertext can never be replayed as if it
/// meant a live-round message, the same domain-separation discipline every
/// sealed transcript in this tree follows.
const CATCHUP_AAD: &[u8] = b"mini-consensus/catchup-channel/v1";

/// Pull already-finalized blocks for every height after `node`'s own current
/// tip from `peer_addr`, over a real, freshly-handshaken, encrypted
/// connection (the same [`Channel`] construction — ephemeral X25519 +
/// HKDF-SHA256 + ChaCha20-Poly1305 — every other consensus link in this
/// module uses), and apply them via [`ConsensusNode::catch_up`]. Returns how
/// many blocks were applied.
///
/// One request/response round trip, then the connection closes — this is a
/// point-to-point pull, not a standing link. Repeat against the same or a
/// different peer if the response doesn't reach the height a caller needs
/// (see [`crate::catchup`]'s "no peer selection or retry policy" honest
/// limit: that choice belongs to the caller).
pub fn catch_up_over_tcp<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    peer_addr: SocketAddr,
) -> Result<usize> {
    let stream = TcpStream::connect(peer_addr).map_err(mini_bearer::BearerError::from)?;
    let mut bearer = TcpBearer::from_stream(stream)?;

    let (initiator, hello) = Initiator::start_default()?;
    bearer.send(&hello)?;
    let response = bearer.recv()?;
    let mut channel = initiator.finish(&response)?;

    let request = CatchupRequest {
        from_height: node.finalized_height(),
    };
    let sealed_request = channel.seal(&request.to_wire_bytes(), CATCHUP_AAD)?;
    bearer.send(&sealed_request)?;

    let sealed_response = bearer.recv()?;
    let plaintext = channel.open(&sealed_response, CATCHUP_AAD)?;
    let catchup_response = CatchupResponse::from_wire_bytes(&plaintext)?;
    let applied = catchup_response.blocks.len();
    node.catch_up(catchup_response.blocks)?;
    Ok(applied)
}

/// Accept one connection on `listener` and serve a single catch-up request
/// from `node`'s own finalized history (see [`ConsensusNode::history_since`]),
/// over the same encrypted [`Channel`] construction [`catch_up_over_tcp`]
/// expects. Blocks until a peer connects and completes the round trip.
pub fn serve_catch_up_over_tcp<O: ValidatorOracle>(
    node: &ConsensusNode<O>,
    listener: &TcpListener,
) -> Result<()> {
    let (stream, _) = listener.accept().map_err(mini_bearer::BearerError::from)?;
    let mut bearer = TcpBearer::from_stream(stream)?;

    let hello = bearer.recv()?;
    let (mut channel, hello_response) = Responder::respond_default(&hello)?;
    bearer.send(&hello_response)?;

    let sealed_request = bearer.recv()?;
    let plaintext = channel.open(&sealed_request, CATCHUP_AAD)?;
    let request = CatchupRequest::from_wire_bytes(&plaintext)?;

    let response = CatchupResponse {
        blocks: node.history_since(request.from_height),
    };
    let sealed_response = channel.seal(&response.to_wire_bytes(), CATCHUP_AAD)?;
    bearer.send(&sealed_response)?;
    Ok(())
}

/// AEAD associated data for authenticated-snapshot state sync. It is distinct
/// from live consensus and legacy block-only catch-up, preventing ciphertext
/// cross-protocol replay even though all three reuse the same Channel primitive.
const STATE_SYNC_AAD: &[u8] = b"mini-consensus/state-sync-channel/v1";

/// Maximum time one selected/accepted state-sync peer may spend on any
/// connect/read/write step. Peer selection and retry remain host policy, but a
/// malicious peer cannot hold this synchronous helper forever.
const STATE_SYNC_IO_TIMEOUT: Duration = Duration::from_secs(120);

fn configure_state_sync_stream(stream: &TcpStream, timeout: Duration) -> Result<()> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(mini_bearer::BearerError::from)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(mini_bearer::BearerError::from)?;
    Ok(())
}

fn open_state_sync_client(
    peer_addr: SocketAddr,
    timeout: Duration,
) -> Result<(TcpBearer, Channel)> {
    let stream =
        TcpStream::connect_timeout(&peer_addr, timeout).map_err(mini_bearer::BearerError::from)?;
    configure_state_sync_stream(&stream, timeout)?;
    let mut bearer = TcpBearer::from_stream(stream)?;
    let (initiator, hello) = Initiator::start_default()?;
    bearer.send(&hello)?;
    let response = bearer.recv()?;
    let channel = initiator.finish(&response)?;
    Ok((bearer, channel))
}

fn accept_state_sync_server(
    listener: &TcpListener,
    timeout: Duration,
) -> Result<(TcpBearer, Channel)> {
    let (stream, _) = listener.accept().map_err(mini_bearer::BearerError::from)?;
    configure_state_sync_stream(&stream, timeout)?;
    let mut bearer = TcpBearer::from_stream(stream)?;
    let hello = bearer.recv()?;
    let (channel, hello_response) = Responder::respond_default(&hello)?;
    bearer.send(&hello_response)?;
    Ok((bearer, channel))
}

/// Pull one bounded blocks-or-snapshot response from an explicitly selected
/// peer and apply it only after local QC/state verification. The peer supplies
/// bytes, never trust. Repeat if the archive tip is more than one response away.
pub fn state_sync_over_tcp<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    peer_addr: SocketAddr,
) -> Result<usize> {
    state_sync_over_tcp_with_timeout(node, peer_addr, STATE_SYNC_IO_TIMEOUT)
}

fn state_sync_over_tcp_with_timeout<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    peer_addr: SocketAddr,
    timeout: Duration,
) -> Result<usize> {
    let before = node.finalized_height();
    let (mut bearer, mut channel) = open_state_sync_client(peer_addr, timeout)?;

    let request = StateSyncRequest {
        network_id: node.state().network_id(),
        from_height: before,
    };
    bearer.send(&channel.seal(&request.to_wire_bytes(), STATE_SYNC_AAD)?)?;
    let sealed_response = bearer.recv()?;
    let plaintext = channel.open(&sealed_response, STATE_SYNC_AAD)?;
    let response = StateSyncResponse::from_wire_bytes(&plaintext)?;
    let applied = match &response.payload {
        StateSyncPayload::Blocks(blocks) => blocks.len(),
        StateSyncPayload::Snapshot { snapshot, blocks } => {
            let target = blocks
                .last()
                .map_or(snapshot.height(), |block| block.header.height);
            let delta = target.saturating_sub(before);
            usize::try_from(delta).map_err(|_| ConsensusError::TooLarge)?
        }
        StateSyncPayload::WrongNetwork | StateSyncPayload::Unavailable { .. } => 0,
    };
    node.apply_state_sync(response)?;
    Ok(applied)
}

/// Fetch one state-sync response WITHOUT applying it, so a host can apply its
/// own policy first (for example, refusing a snapshot jump for an already
/// established head) and then call [`ConsensusNode::apply_state_sync`], which
/// still performs every certificate and state verification. Nothing in the
/// returned value is trusted.
pub fn fetch_state_sync_over_tcp(
    network_id: [u8; 32],
    from_height: u64,
    peer_addr: SocketAddr,
) -> Result<StateSyncResponse> {
    let (mut bearer, mut channel) = open_state_sync_client(peer_addr, STATE_SYNC_IO_TIMEOUT)?;
    let request = StateSyncRequest {
        network_id,
        from_height,
    };
    bearer.send(&channel.seal(&request.to_wire_bytes(), STATE_SYNC_AAD)?)?;
    let sealed_response = bearer.recv()?;
    let plaintext = channel.open(&sealed_response, STATE_SYNC_AAD)?;
    StateSyncResponse::from_wire_bytes(&plaintext)
}

/// Serve one state-sync request on an ALREADY ACCEPTED `stream`, with
/// `io_timeout` applied to every read and write (including the handshake). The
/// host owns accept policy, concurrency limits and any absolute per-connection
/// deadline (for example by shutting the socket down from a watchdog); this
/// function alone does not bound a peer that trickles bytes within each timeout.
pub fn serve_state_sync_stream(
    archive: &ConsensusArchive,
    stream: TcpStream,
    io_timeout: Duration,
) -> Result<()> {
    configure_state_sync_stream(&stream, io_timeout)?;
    let mut bearer = TcpBearer::from_stream(stream)?;
    let hello = bearer.recv()?;
    let (mut channel, hello_response) = Responder::respond_default(&hello)?;
    bearer.send(&hello_response)?;
    let sealed_request = bearer.recv()?;
    let plaintext = channel.open(&sealed_request, STATE_SYNC_AAD)?;
    let request = StateSyncRequest::from_wire_bytes(&plaintext)?;
    let response = archive.response(request)?;
    bearer.send(&channel.seal(&response.to_wire_bytes()?, STATE_SYNC_AAD)?)?;
    Ok(())
}

/// Serve one bounded state-sync request from a local non-authoritative archive.
/// The encrypted, anonymous transport does not authenticate the peer; it does
/// not need to, because the receiver independently verifies every payload.
pub fn serve_state_sync_over_tcp(archive: &ConsensusArchive, listener: &TcpListener) -> Result<()> {
    serve_state_sync_over_tcp_with_timeout(archive, listener, STATE_SYNC_IO_TIMEOUT)
}

fn serve_state_sync_over_tcp_with_timeout(
    archive: &ConsensusArchive,
    listener: &TcpListener,
    timeout: Duration,
) -> Result<()> {
    let (mut bearer, mut channel) = accept_state_sync_server(listener, timeout)?;
    let sealed_request = bearer.recv()?;
    let plaintext = channel.open(&sealed_request, STATE_SYNC_AAD)?;
    let request = StateSyncRequest::from_wire_bytes(&plaintext)?;
    let response = archive.response(request)?;
    bearer.send(&channel.seal(&response.to_wire_bytes()?, STATE_SYNC_AAD)?)?;
    Ok(())
}

/// AEAD associated data for chunked-snapshot transfer — distinct from every
/// other protocol domain on this link so a ciphertext sealed for this
/// purpose can never be replayed as if it meant something else.
const CHUNK_SYNC_AAD: &[u8] = b"mini-consensus/chunk-sync-channel/v1";

/// Fetch `peer_addr`'s current chunked-transfer manifest and every one of
/// its chunks over one real, freshly-handshaken, encrypted connection —
/// verifying the manifest's QC before requesting any chunk, and each chunk
/// against the manifest's own Merkle root as it arrives
/// ([`crate::chunked_snapshot::SnapshotAssembler`]'s own discipline) — then
/// hands the fully reassembled, structurally-checked `ConsensusSnapshot` to
/// `node` via [`ConsensusNode::apply_state_sync`], so archive persistence,
/// history replacement, and round-restart all happen exactly as they
/// already do for an ordinary (non-chunked) state-sync snapshot.
///
/// `chunk_size` is this call's own choice — a weak/lossy-linked caller picks
/// something small (down to [`crate::chunked_snapshot::MIN_CHUNK_BYTES`]);
/// it only bounds how a caller *requests* the manifest be split, and has no
/// bearing on trust. Returns `Ok(None)` if the peer reports
/// `WrongNetwork`/`Unavailable` (nothing requested or applied), or
/// `Ok(Some(height))` for the height actually reached.
///
/// One peer, one pass, no retry across peers or chunks — see
/// [`crate::chunked_snapshot`]'s own honest limits: multi-peer sourcing and
/// retry policy remain a host decision, exactly as they already are for
/// [`state_sync_over_tcp`]. A single bad or missing chunk fails the whole
/// call; a caller wanting resilience retries against this or another peer.
pub fn chunk_sync_over_tcp<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    peer_addr: SocketAddr,
    chunk_size: usize,
) -> Result<Option<u64>> {
    chunk_sync_over_tcp_with_timeout(node, peer_addr, chunk_size, STATE_SYNC_IO_TIMEOUT)
}

fn chunk_sync_over_tcp_with_timeout<O: ValidatorOracle>(
    node: &mut ConsensusNode<O>,
    peer_addr: SocketAddr,
    chunk_size: usize,
    timeout: Duration,
) -> Result<Option<u64>> {
    let (mut bearer, mut channel) = open_state_sync_client(peer_addr, timeout)?;
    let network_id = node.state().network_id();

    let chunk_size = u32::try_from(chunk_size).map_err(|_| ConsensusError::TooLarge)?;
    let manifest_request = crate::chunked_snapshot::ManifestRequest {
        network_id,
        chunk_size,
    };
    bearer.send(&channel.seal(&manifest_request.to_wire_bytes(), CHUNK_SYNC_AAD)?)?;
    let sealed = bearer.recv()?;
    let plaintext = channel.open(&sealed, CHUNK_SYNC_AAD)?;
    let manifest = match crate::chunked_snapshot::ManifestResponse::from_wire_bytes(&plaintext)? {
        crate::chunked_snapshot::ManifestResponse::WrongNetwork
        | crate::chunked_snapshot::ManifestResponse::Unavailable => return Ok(None),
        crate::chunked_snapshot::ManifestResponse::Manifest(manifest) => *manifest,
    };
    let height = manifest.header.height;

    let mut assembler = crate::chunked_snapshot::SnapshotAssembler::new(
        manifest,
        node.validators(),
        node.oracle(),
    )?;
    for index in assembler.missing_indices() {
        let request = crate::chunked_snapshot::ChunkRequest {
            network_id,
            height,
            index,
        };
        bearer.send(&channel.seal(&request.to_wire_bytes(), CHUNK_SYNC_AAD)?)?;
        let sealed = bearer.recv()?;
        let plaintext = channel.open(&sealed, CHUNK_SYNC_AAD)?;
        let response = crate::chunked_snapshot::ChunkResponse::from_wire_bytes(&plaintext)?;
        assembler.accept_chunk(&response)?;
    }
    if !assembler.is_complete() {
        return Err(ConsensusError::Malformed);
    }
    let snapshot = assembler.finish()?;
    let response = StateSyncResponse::snapshot(network_id, snapshot, Vec::new());
    node.apply_state_sync(response)?;
    Ok(Some(height))
}

/// Accept one connection and serve one chunked-transfer round: a
/// [`crate::chunked_snapshot::ManifestRequest`] for `archive`'s current
/// [`ConsensusArchive::latest_snapshot`], then every
/// [`crate::chunked_snapshot::ChunkRequest`] the peer sends over the same
/// connection until it disconnects. The encrypted, anonymous transport does
/// not authenticate the peer; it does not need to, because the receiver
/// independently verifies every payload — the same trust posture
/// [`serve_state_sync_over_tcp`] already takes.
pub fn serve_chunk_sync_over_tcp(archive: &ConsensusArchive, listener: &TcpListener) -> Result<()> {
    serve_chunk_sync_over_tcp_with_timeout(archive, listener, STATE_SYNC_IO_TIMEOUT)
}

fn serve_chunk_sync_over_tcp_with_timeout(
    archive: &ConsensusArchive,
    listener: &TcpListener,
    timeout: Duration,
) -> Result<()> {
    let (mut bearer, mut channel) = accept_state_sync_server(listener, timeout)?;
    let sealed_request = bearer.recv()?;
    let plaintext = channel.open(&sealed_request, CHUNK_SYNC_AAD)?;
    let request = crate::chunked_snapshot::ManifestRequest::from_wire_bytes(&plaintext)?;
    if request.network_id != archive.network_id() {
        let response = crate::chunked_snapshot::ManifestResponse::WrongNetwork;
        bearer.send(&channel.seal(&response.to_wire_bytes()?, CHUNK_SYNC_AAD)?)?;
        return Ok(());
    }
    let Some(snapshot) = archive.latest_snapshot()? else {
        let response = crate::chunked_snapshot::ManifestResponse::Unavailable;
        bearer.send(&channel.seal(&response.to_wire_bytes()?, CHUNK_SYNC_AAD)?)?;
        return Ok(());
    };
    let chunker =
        crate::chunked_snapshot::SnapshotChunker::new(&snapshot, request.chunk_size as usize)?;
    let response =
        crate::chunked_snapshot::ManifestResponse::Manifest(Box::new(chunker.manifest().clone()));
    bearer.send(&channel.seal(&response.to_wire_bytes()?, CHUNK_SYNC_AAD)?)?;

    // Serve chunk requests over this same connection until the peer cleanly
    // disconnects (it has everything it needs); any other transport error
    // still propagates rather than being silently swallowed.
    loop {
        let sealed_request = match bearer.recv() {
            Ok(bytes) => bytes,
            Err(mini_bearer::BearerError::Closed) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let plaintext = channel.open(&sealed_request, CHUNK_SYNC_AAD)?;
        let request = crate::chunked_snapshot::ChunkRequest::from_wire_bytes(&plaintext)?;
        let Some(chunk_response) = chunker.chunk(request.index) else {
            return Err(ConsensusError::Malformed);
        };
        bearer.send(&channel.seal(&chunk_response.to_wire_bytes()?, CHUNK_SYNC_AAD)?)?;
    }
}

/// AEAD associated data for every consensus frame sealed over a link's
/// [`Channel`] — domain separation so a ciphertext produced for this purpose
/// can never be replayed as if it meant something else, the same discipline
/// `mini-sync`'s `SYNC_AAD` already follows for its own channel traffic.
pub(crate) const CONSENSUS_AAD: &[u8] = b"mini-consensus/channel/v1";

/// Bound on how long the initial (blocking) `Channel` handshake may take
/// before a link gives up — a peer that connects but never completes the
/// handshake must not hang `TcpMesh::establish`/`establish_topology`
/// forever. Generous for a real network; instant on loopback.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// AEAD tag (16 bytes, ChaCha20-Poly1305) plus the `u32` frame length prefix
/// [`encode_frame`] adds — the fixed overhead a sealed plaintext gains before
/// it reaches the wire. Used to size-check *before* calling [`Channel::seal`],
/// never after: [`Channel`] requires messages to be processed in the exact
/// order they were sealed, so sealing a message and then discarding it (e.g.
/// for lack of buffer room) would silently desynchronize the two sides'
/// counters and permanently break every later frame on the link. Checking
/// capacity first means a message is either sealed *and* queued, or neither.
const CIPHERTEXT_FRAME_OVERHEAD: usize = 16 + 4;

/// Hard cap on a single link's outbound buffer. A peer that stops reading
/// fills this and then has further frames dropped — the bound is what turns a
/// wedged peer from a source of back-pressure into a harmless best-effort
/// drop. Generous enough that a briefly-slow honest peer never loses traffic.
const MAX_LINK_OUTBOUND_BYTES: usize = 8 * 1024 * 1024;

/// How many recently-seen message ids the re-gossip dedup remembers. Bounded
/// so a flood of distinct messages cannot grow it without limit (the same
/// stance `mini-net`'s `GossipRouter` takes toward its own seen-cache).
pub(crate) const MAX_SEEN_MESSAGES: usize = 65_536;

/// A content id for a consensus message: the BLAKE3 digest of its canonical
/// wire bytes. Re-encoding is deterministic, so two copies of the same message
/// — whoever relayed it — hash identically and dedup.
pub(crate) fn message_id(msg: &ConsensusMessage) -> [u8; 32] {
    mini_crypto::HashAlgorithm::Blake3.digest(&msg.to_wire_bytes())
}

/// A bounded set of recently-seen message ids for dedup-flooding gossip.
/// Returns whether an id is *new* (should be forwarded and processed) or a
/// repeat (dropped). Oldest ids are evicted once the cap is reached — the same
/// "forward once, then drop duplicates" shape gossipsub's message cache uses.
#[derive(Debug)]
pub(crate) struct SeenCache {
    seen: std::collections::HashSet<[u8; 32]>,
    order: std::collections::VecDeque<[u8; 32]>,
    capacity: usize,
}

impl SeenCache {
    pub(crate) fn new(capacity: usize) -> Self {
        SeenCache {
            seen: std::collections::HashSet::new(),
            order: std::collections::VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Record `id`. Returns `true` the first time (forward it), `false` on a
    /// repeat (already gossiped — drop it).
    pub(crate) fn insert(&mut self, id: [u8; 32]) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

/// Read-chunk size for draining a socket per syscall.
const READ_CHUNK_BYTES: usize = 16 * 1024;

/// One non-blocking, buffered, encrypted TCP link to a peer. Sends never
/// block: bytes are framed into `outbound` and flushed as far as the socket
/// will take them, with the remainder kept for the next flush. Reads are
/// non-blocking too. Every payload crossing the wire is sealed/opened
/// through `channel`, established by a blocking handshake in [`Link::new`]
/// before the socket ever switches to non-blocking mode.
#[derive(Debug)]
pub(crate) struct Link {
    pub(crate) stream: TcpStream,
    reader: FrameReader,
    pub(crate) channel: Channel,
    /// Pending outbound bytes, already sealed and frame-encoded; `out_pos`
    /// is how many from the front have been written.
    outbound: Vec<u8>,
    out_pos: usize,
    /// Set once the link is unusable (peer closed, hard I/O error, or a
    /// frame that failed to open, which desynchronizes the AEAD counters).
    /// The static mesh ignores this; the dynamic mesh ([`crate::mesh`])
    /// uses it to drop dead links and allow a redial.
    pub(crate) closed: bool,
}

impl Link {
    /// Complete a [`Channel`] handshake over `stream` (blocking, bounded by
    /// [`HANDSHAKE_TIMEOUT`]) and switch to non-blocking mode for ordinary
    /// operation. `is_initiator` must match the same dial/accept asymmetry
    /// [`TcpMesh::establish_topology`] already uses (the dialer is the
    /// handshake initiator, the accepter is the responder) — both sides
    /// must agree, or the handshake deadlocks each waiting for the other's
    /// hello.
    fn new(stream: TcpStream, is_initiator: bool) -> Result<Self> {
        Self::new_with_timeout(stream, is_initiator, HANDSHAKE_TIMEOUT)
    }

    /// [`Link::new`] with a caller-chosen handshake read/write bound (the
    /// dynamic mesh uses a tighter one so a silent dialer holds a bounded
    /// handshake slot only briefly).
    pub(crate) fn new_with_timeout(
        stream: TcpStream,
        is_initiator: bool,
        handshake_timeout: Duration,
    ) -> Result<Self> {
        let _ = stream.set_nodelay(true);
        stream
            .set_write_timeout(Some(handshake_timeout))
            .map_err(mini_bearer::BearerError::from)?;
        stream
            .set_read_timeout(Some(handshake_timeout))
            .map_err(mini_bearer::BearerError::from)?;
        let mut reader = FrameReader::new();
        let channel = if is_initiator {
            let (initiator, hello) = Initiator::start_default()?;
            handshake_send(&stream, &hello)?;
            let response = handshake_recv(&stream, &mut reader)?;
            initiator.finish(&response)?
        } else {
            let hello = handshake_recv(&stream, &mut reader)?;
            let (channel, response) = Responder::respond_default(&hello)?;
            handshake_send(&stream, &response)?;
            channel
        };
        stream
            .set_nonblocking(true)
            .map_err(mini_bearer::BearerError::from)?;
        Ok(Link {
            stream,
            reader,
            channel,
            outbound: Vec::new(),
            out_pos: 0,
            closed: false,
        })
    }

    /// Returns `false` when the message was dropped (buffer full or
    /// unsealable). Seal one message for the peer, then queue it and make a non-blocking
    /// flush attempt. Drops the message (best-effort) if the outbound buffer
    /// is already at capacity, so a peer that stopped reading can never grow
    /// us without bound or block us — sized *before* sealing (see
    /// [`CIPHERTEXT_FRAME_OVERHEAD`]'s doc), so a dropped message is never
    /// sealed at all and the channel's ordered counters never desync.
    pub(crate) fn queue(&mut self, frame: &[u8]) -> bool {
        let pending = self.outbound.len() - self.out_pos;
        if pending + frame.len() + CIPHERTEXT_FRAME_OVERHEAD > MAX_LINK_OUTBOUND_BYTES {
            return false;
        }
        let Ok(ciphertext) = self.channel.seal(frame, CONSENSUS_AAD) else {
            return false; // oversized — never happens for our bounded messages
        };
        let Ok(encoded) = encode_frame(&ciphertext) else {
            return false; // unreachable given the size check above
        };
        self.outbound.extend_from_slice(&encoded);
        self.flush();
        true
    }

    /// Write as much buffered data as the socket accepts right now. Partial
    /// writes and `WouldBlock` leave the remainder for later; a hard error
    /// discards the buffer (the link is effectively gone) without propagating.
    fn flush(&mut self) {
        while self.out_pos < self.outbound.len() {
            match self.stream.write(&self.outbound[self.out_pos..]) {
                Ok(0) => break,
                Ok(n) => self.out_pos += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.outbound.clear();
                    self.out_pos = 0;
                    self.closed = true;
                    return;
                }
            }
        }
        if self.out_pos == self.outbound.len() {
            self.outbound.clear();
            self.out_pos = 0;
        } else if self.out_pos > READ_CHUNK_BYTES {
            // Reclaim the written prefix so the buffer doesn't grow unbounded
            // while a peer drains slowly.
            self.outbound.drain(..self.out_pos);
            self.out_pos = 0;
        }
    }

    /// Flush pending outbound, then drain every complete frame available right
    /// now (non-blocking) into `out`, opening each through `channel` first.
    fn service(&mut self, out: &mut Vec<ConsensusMessage>) {
        let mut plaintexts = Vec::new();
        self.service_plaintexts(&mut plaintexts);
        for plaintext in plaintexts {
            if let Ok(msg) = ConsensusMessage::from_wire_bytes(&plaintext) {
                out.push(msg);
            }
        }
    }

    /// Like [`Link::service`] but hands back each opened plaintext frame
    /// undecoded, for callers (the dynamic mesh) that multiplex more than one
    /// message kind over a link.
    pub(crate) fn service_plaintexts(&mut self, out: &mut Vec<Vec<u8>>) {
        self.flush();
        loop {
            match self.reader.next_frame() {
                Ok(Some(frame)) => {
                    // `Channel::open` requires strict in-order processing; a
                    // single failure (garbage, a desynced/replayed peer)
                    // permanently desyncs this link's counters, so there is
                    // nothing recoverable left to do but stop servicing it —
                    // the same fate a peer that goes silent already has.
                    // Safety never depends on this: consensus payloads are
                    // still independently self-authenticating.
                    let Ok(plaintext) = self.channel.open(&frame, CONSENSUS_AAD) else {
                        self.closed = true;
                        break;
                    };
                    out.push(plaintext);
                    continue;
                }
                Ok(None) => {}
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
            let mut buf = [0u8; READ_CHUNK_BYTES];
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.closed = true;
                    break; // peer closed
                }
                Ok(n) => {
                    if self.reader.push(&buf[..n]).is_err() {
                        self.closed = true;
                        break;
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
    }
}

/// Locally pinned credentials and admission policy for a mesh. `peer_roots`
/// maps each address index to the expected root, including the local node.
/// The fixed validator set and public KEL oracle must come from the same
/// deployment configuration as the consensus node. This does not establish
/// dynamic membership epochs or prove freshness of an externally supplied KEL.
pub struct MeshAdmission<'a> {
    pub network_id: [u8; 32],
    pub local_root: &'a Did,
    pub device: &'a Controller,
    pub validators: &'a ValidatorSet,
    pub oracle: &'a dyn ValidatorOracle,
    pub peer_roots: &'a [Did],
}

impl std::fmt::Debug for MeshAdmission<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshAdmission")
            .field("network_id", &self.network_id)
            .field("local_root", self.local_root)
            .field("validators", self.validators)
            .field("peer_roots", &self.peer_roots)
            .finish_non_exhaustive()
    }
}

pub(crate) const MESH_ADMISSION_AAD: &[u8] = b"mini-consensus/mesh-admission/v1";

pub(crate) fn mesh_admission_binding(channel: &Channel, admission: &MeshAdmission<'_>) -> [u8; 32] {
    let mut transcript = MESH_ADMISSION_AAD.to_vec();
    transcript.extend_from_slice(&channel.channel_binding());
    transcript.extend_from_slice(&admission.network_id);
    transcript.extend_from_slice(&(admission.validators.len() as u32).to_be_bytes());
    for root in admission.validators.roots() {
        transcript.extend_from_slice(&(root.as_str().len() as u32).to_be_bytes());
        transcript.extend_from_slice(root.as_str().as_bytes());
    }
    mini_crypto::hash::blake3_256(&transcript)
}

pub(crate) fn authenticate_mesh_link(
    link: &mut Link,
    initiator: bool,
    admission: &MeshAdmission<'_>,
    expected: &[Did],
) -> Result<Did> {
    use crate::validator_channel::{
        sign_validator_handshake, verify_validator_handshake, ValidatorHandshakeAttestation,
    };
    link.stream
        .set_nonblocking(false)
        .map_err(mini_bearer::BearerError::from)?;
    link.stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(mini_bearer::BearerError::from)?;
    let binding = mesh_admission_binding(&link.channel, admission);
    let own = sign_validator_handshake(binding, admission.local_root, admission.device);
    // Check the local configuration too, before advertising any identity.
    let root_kel = admission
        .oracle
        .kel(admission.local_root)
        .ok_or(ConsensusError::ValidatorHandshakeIdentityMismatch)?;
    let device_kel = admission
        .oracle
        .kel(&admission.device.did())
        .ok_or(ConsensusError::ValidatorHandshakeIdentityMismatch)?;
    verify_validator_handshake(&own, binding, admission.validators, root_kel, device_kel)?;
    if initiator {
        handshake_send(
            &link.stream,
            &link
                .channel
                .seal(&own.to_wire_bytes(), MESH_ADMISSION_AAD)?,
        )?;
    }
    let ciphertext = handshake_recv(&link.stream, &mut link.reader)?;
    let bytes = link.channel.open(&ciphertext, MESH_ADMISSION_AAD)?;
    let peer = ValidatorHandshakeAttestation::from_wire_bytes(&bytes)?;
    let root_kel = admission
        .oracle
        .kel(&peer.validator_root)
        .ok_or(ConsensusError::ValidatorHandshakeIdentityMismatch)?;
    let device_kel = admission
        .oracle
        .kel(&peer.validator_device)
        .ok_or(ConsensusError::ValidatorHandshakeIdentityMismatch)?;
    let root =
        verify_validator_handshake(&peer, binding, admission.validators, root_kel, device_kel)?;
    if !expected.contains(&root) {
        return Err(ConsensusError::ValidatorHandshakeIdentityMismatch);
    }
    if !initiator {
        handshake_send(
            &link.stream,
            &link
                .channel
                .seal(&own.to_wire_bytes(), MESH_ADMISSION_AAD)?,
        )?;
    }
    link.stream
        .set_nonblocking(true)
        .map_err(mini_bearer::BearerError::from)?;
    Ok(root)
}

/// A mesh whose links authenticate the expected admitted validator before
/// exchanging consensus messages.
#[derive(Debug)]
pub struct TcpMesh {
    links: Vec<Link>,
    network_id: [u8; 32],
    validators: ValidatorSet,
}

impl TcpMesh {
    /// Build the local node's links into an already-bound mesh.
    ///
    /// Connection convention (deterministic, deadlock-free): node `i` dials
    /// every node `j > i` and accepts one inbound connection from every node
    /// `j < i`. Every node therefore ends with exactly `n - 1` links. Because
    /// a TCP `connect` to a bound listener completes in the kernel's accept
    /// backlog without waiting for the peer's `accept()` call, no ordering of
    /// dials-vs-accepts across the nodes can deadlock.
    ///
    /// Every listener in the mesh must already be bound (its address present
    /// in `addrs`) before any node calls this — the caller binds all
    /// listeners first, then hands each node its own listener and the shared
    /// address list.
    pub fn establish(
        local_index: usize,
        addrs: &[SocketAddr],
        listener: &TcpListener,
        admission: &MeshAdmission<'_>,
    ) -> Result<Self> {
        // A full mesh: adjacent to every other node.
        let neighbors: Vec<usize> = (0..addrs.len()).filter(|&j| j != local_index).collect();
        Self::establish_topology(local_index, addrs, listener, &neighbors, admission)
    }

    /// Build the local node's links for an arbitrary **partial** topology:
    /// `neighbors` is the set of peer indices this node shares an edge with (a
    /// full mesh is just "everyone else", which [`TcpMesh::establish`] passes).
    ///
    /// The same deadlock-free convention as the full mesh, restricted to edges
    /// that exist: node `i` dials each neighbor `j > i` and accepts one inbound
    /// connection for each neighbor `j < i`. The topology must be *consistent*
    /// (if `i` lists `j`, then `j` must list `i`) or a node will wait forever
    /// for an accept that never comes — the caller owns that; a well-formed
    /// undirected graph always satisfies it.
    ///
    /// A partial mesh only stays *live* if the graph is **connected**: a vote
    /// reaches a non-adjacent node only because [`run_to_height`] re-gossips
    /// (dedup-floods) every message it has not seen before across its own
    /// edges. On a disconnected graph a partition simply cannot hear each
    /// other, exactly as on any real network.
    ///
    /// Every link now also completes a blocking [`mini_bearer::Channel`]
    /// handshake before this function returns for it (see [`Link::new`]):
    /// the dialer is always the handshake initiator, the accepter always the
    /// responder, matching the dial/accept asymmetry itself. Unlike a bare
    /// TCP `connect` (which returns once the kernel's backlog accepts it,
    /// without waiting for the peer's own `accept()` call), a handshake
    /// genuinely waits on the peer's application-level response — but since
    /// dialing only ever targets *higher*-indexed peers, the wait graph is
    /// still acyclic (the highest-indexed node dials nobody and reaches its
    /// accept loop immediately), so this remains deadlock-free, just no
    /// longer instant-return.
    pub fn establish_topology(
        local_index: usize,
        addrs: &[SocketAddr],
        listener: &TcpListener,
        neighbors: &[usize],
        admission: &MeshAdmission<'_>,
    ) -> Result<Self> {
        if admission.peer_roots.len() != addrs.len()
            || admission.peer_roots.get(local_index) != Some(admission.local_root)
            || admission
                .peer_roots
                .iter()
                .any(|root| !admission.validators.contains(root))
            || neighbors
                .iter()
                .any(|&j| j >= addrs.len() || j == local_index)
        {
            return Err(ConsensusError::ValidatorHandshakeIdentityMismatch);
        }
        let unique_roots: std::collections::HashSet<_> = admission.peer_roots.iter().collect();
        let unique_neighbors: std::collections::HashSet<_> = neighbors.iter().collect();
        if unique_roots.len() != admission.peer_roots.len()
            || unique_neighbors.len() != neighbors.len()
        {
            return Err(ConsensusError::ValidatorHandshakeIdentityMismatch);
        }
        let mut links = Vec::with_capacity(neighbors.len());
        // Dial each higher-indexed neighbor -- we are the handshake initiator.
        let mut higher: Vec<usize> = neighbors
            .iter()
            .copied()
            .filter(|&j| j > local_index)
            .collect();
        higher.sort_unstable();
        for j in higher {
            let mut link = Link::new(connect_with_retry(&addrs[j])?, true)?;
            authenticate_mesh_link(
                &mut link,
                true,
                admission,
                &[admission.peer_roots[j].clone()],
            )?;
            links.push(link);
        }
        // Accept one inbound connection for each lower-indexed neighbor --
        // we are the handshake responder.
        let mut expected: Vec<_> = neighbors
            .iter()
            .filter(|&&j| j < local_index)
            .map(|&j| admission.peer_roots[j].clone())
            .collect();
        while !expected.is_empty() {
            let (stream, _) = listener.accept().map_err(mini_bearer::BearerError::from)?;
            let mut link = Link::new(stream, false)?;
            let root = authenticate_mesh_link(&mut link, false, admission, &expected)?;
            expected.retain(|candidate| candidate != &root);
            links.push(link);
        }
        Ok(TcpMesh {
            links,
            network_id: admission.network_id,
            validators: admission.validators.clone(),
        })
    }

    /// Queue a message to every peer and flush what the sockets accept now.
    /// Best-effort and non-blocking: a peer that is slow or gone has its frame
    /// buffered (up to a cap, then dropped), never blocking this node.
    pub fn broadcast(&mut self, msg: &ConsensusMessage) -> Result<()> {
        let bytes = msg.to_wire_bytes();
        for link in &mut self.links {
            link.queue(&bytes);
        }
        Ok(())
    }

    /// Flush pending outbound and drain whatever has arrived on any link right
    /// now, without blocking. Frames that fail to decode are dropped (a peer
    /// that speaks garbage cannot crash this node); closed links are skipped.
    pub fn poll(&mut self) -> Vec<ConsensusMessage> {
        let mut out = Vec::new();
        for link in &mut self.links {
            link.service(&mut out);
        }
        out
    }
}

/// Send one handshake message (blocking, length-prefixed via [`encode_frame`]
/// — the exact framing [`mini_bearer::TcpBearer`] uses, applied directly to
/// the raw stream since a [`Link`] does not construct a `TcpBearer` of its
/// own). `stream` must still be in blocking mode (before [`Link::new`]
/// switches it to non-blocking).
pub(crate) fn handshake_send(mut stream: &TcpStream, msg: &[u8]) -> Result<()> {
    let encoded = encode_frame(msg)?;
    stream
        .write_all(&encoded)
        .map_err(mini_bearer::BearerError::from)?;
    Ok(())
}

/// Receive one handshake message (blocking, bounded by whatever read timeout
/// the caller already set on `stream` — [`Link::new`] sets
/// [`HANDSHAKE_TIMEOUT`] before calling this). The link retains this reader
/// across anonymous handshake, admission, and application frames so a TCP read
/// coalescing adjacent phases cannot discard bytes or desynchronize AEAD counters.
pub(crate) fn handshake_recv(mut stream: &TcpStream, reader: &mut FrameReader) -> Result<Vec<u8>> {
    loop {
        if let Some(frame) = reader.next_frame()? {
            return Ok(frame);
        }
        let mut buf = [0u8; READ_CHUNK_BYTES];
        let n = stream
            .read(&mut buf)
            .map_err(mini_bearer::BearerError::from)?;
        if n == 0 {
            return Err(ConsensusError::Transport(mini_bearer::BearerError::Closed));
        }
        reader.push(&buf[..n])?;
    }
}

fn connect_with_retry(addr: &SocketAddr) -> Result<TcpStream> {
    let mut last = None;
    for _ in 0..50 {
        match TcpStream::connect(addr) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                last = Some(e);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    Err(ConsensusError::Transport(mini_bearer::BearerError::from(
        last.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect retries exhausted")
        }),
    )))
}

/// The base timeout unit. Each step's timeout for a round is this scaled by
/// `round + 1`, so a partitioned or proposer-starved height keeps widening its
/// timeouts until it makes progress — the standard Tendermint liveness knob.
/// Tuned short here for loopback tests; a real deployment would pick larger,
/// network-appropriate values.
pub(crate) const TIMEOUT_BASE: Duration = Duration::from_millis(300);

/// A pending consensus timer the mesh driver is holding.
#[derive(Debug)]
pub(crate) struct Timer {
    pub(crate) fires_at: Instant,
    pub(crate) height: u64,
    pub(crate) round: u32,
    pub(crate) step: crate::round::Step,
}

/// Drive `node` over `mesh` until its finalized height reaches
/// `target_height`, returning [`ConsensusError::Stalled`] if `timeout`
/// elapses first. Unlike the round-0-only predecessor, a silent or crashed
/// proposer no longer stalls the height: the node's [`Emit::ScheduleTimeout`]s
/// are armed here as real timers, and firing them drives the height to the
/// next round and a fresh proposer (Tendermint view-change).
///
/// The body a node proposes when it is a height's proposer comes from the
/// `body_source` it was built with (see [`crate::NodeConfig`]).
///
/// Any [`Emit::Equivocation`] the node reports is independently re-verified
/// and recorded in `equivocators` — no longer silently dropped (founder
/// review's `consensus-evidence` P0 finding).
pub fn run_to_height<O>(
    node: &mut ConsensusNode<O>,
    mesh: &mut TcpMesh,
    target_height: u64,
    timeout: Duration,
    equivocators: &mut EquivocatorRegistry,
) -> Result<()>
where
    O: ValidatorOracle,
{
    if mesh.network_id != node.state().network_id() || &mesh.validators != node.validators() {
        return Err(ConsensusError::ValidatorHandshakeIdentityMismatch);
    }
    let deadline = Instant::now() + timeout;
    let mut timers: Vec<Timer> = Vec::new();
    let mut seen = SeenCache::new(MAX_SEEN_MESSAGES);

    // Kick off round 0 of the first height.
    let start_emits = node.start()?;
    handle_emits(
        start_emits,
        mesh,
        &mut timers,
        &mut seen,
        equivocators,
        node.oracle(),
    );

    loop {
        if node.finalized_height() >= target_height {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(ConsensusError::Stalled);
        }

        let mut did_work = false;

        for msg in mesh.poll() {
            did_work = true;
            // Dedup-flood re-gossip: the first time this node sees a message,
            // it re-broadcasts it across its own edges (so a non-adjacent peer
            // hears it via relay) and processes it; a repeat is dropped. This
            // is what makes a *partial* mesh — any connected graph — live, and
            // what lets a peer that missed a directly-sent vote still get it.
            if !seen.insert(message_id(&msg)) {
                continue;
            }
            let _ = mesh.broadcast(&msg);
            let emits = node.on_message(msg)?;
            handle_emits(
                emits,
                mesh,
                &mut timers,
                &mut seen,
                equivocators,
                node.oracle(),
            );
        }

        // Fire any elapsed timers. Stale ones (for a finished height) are no-ops
        // inside the node; we simply drop them here either way.
        let now = Instant::now();
        let mut still_pending = Vec::with_capacity(timers.len());
        let ready: Vec<Timer> = {
            let mut ready = Vec::new();
            for t in timers.drain(..) {
                if t.fires_at <= now {
                    ready.push(t);
                } else {
                    still_pending.push(t);
                }
            }
            ready
        };
        timers = still_pending;
        for t in ready {
            did_work = true;
            let emits = node.on_timeout(t.height, t.round, t.step)?;
            handle_emits(
                emits,
                mesh,
                &mut timers,
                &mut seen,
                equivocators,
                node.oracle(),
            );
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn handle_emits<O: ValidatorOracle>(
    emits: Vec<Emit>,
    mesh: &mut TcpMesh,
    timers: &mut Vec<Timer>,
    seen: &mut SeenCache,
    equivocators: &mut EquivocatorRegistry,
    oracle: &O,
) {
    for emit in emits {
        match emit {
            Emit::Broadcast(msg) => {
                // Mark our own outgoing message as seen so a copy flooded back
                // by a peer is deduped rather than re-flooded again.
                seen.insert(message_id(&msg));
                // Best-effort; a dropped link is not fatal (gossip semantics).
                let _ = mesh.broadcast(&msg);
            }
            Emit::ScheduleTimeout {
                height,
                round,
                step,
            } => {
                timers.push(Timer {
                    fires_at: Instant::now() + TIMEOUT_BASE * (round + 1),
                    height,
                    round,
                    step,
                });
            }
            Emit::Committed { .. } => {}
            // Detected double-signing is independently re-verified and
            // recorded — no longer silently dropped (founder review's
            // `consensus-evidence` P0 finding). This is a role-only
            // consequence: it does not remove the root from `mesh`'s or
            // `node`'s static validator set, only makes the evidence
            // durably queryable for whatever consumes it next.
            Emit::Equivocation(evidence) => {
                equivocators.record(&evidence, oracle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesced_handshake_and_application_frames_are_retained() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let first = encode_frame(b"admission").unwrap();
        let second = encode_frame(b"first consensus frame").unwrap();
        let mut coalesced = first;
        coalesced.extend_from_slice(&second);
        sender.write_all(&coalesced).unwrap();
        drop(sender);
        let mut reader = FrameReader::new();
        assert_eq!(
            handshake_recv(&receiver, &mut reader).unwrap(),
            b"admission"
        );
        assert_eq!(
            handshake_recv(&receiver, &mut reader).unwrap(),
            b"first consensus frame"
        );
    }
    #[test]
    fn a_state_sync_client_is_not_held_forever_by_a_silent_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(250));
        });
        let started = Instant::now();
        assert!(open_state_sync_client(address, Duration::from_millis(30)).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        server.join().unwrap();
    }

    #[test]
    fn a_state_sync_server_is_not_held_forever_after_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let _stream = TcpStream::connect(address).unwrap();
            std::thread::sleep(Duration::from_millis(250));
        });
        let started = Instant::now();
        assert!(accept_state_sync_server(&listener, Duration::from_millis(30)).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        client.join().unwrap();
    }

    #[test]
    fn a_peer_that_never_reads_cannot_block_us_or_grow_our_buffer_past_the_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // The server completes a real handshake (Responder) so the client's
        // Channel is genuinely established, then is dropped without ever
        // servicing the link again -- a wedged/hung peer whose receive
        // window fills up.
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            Link::new(stream, false).unwrap()
        });

        let client_stream = TcpStream::connect(addr).unwrap();
        let mut link = Link::new(client_stream, true).unwrap();
        let _server_link = server.join().unwrap();

        // Offer far more than the cap plus any kernel send buffer. With the old
        // blocking send this loop would wedge once the peer's window filled;
        // that it completes at all is the liveness assertion.
        let frame = vec![0u8; 1024 * 1024]; // 1 MiB each
        let mut dropped = false;
        for _ in 0..64 {
            // 64 MiB offered to a peer reading none of it.
            dropped |= !link.queue(&frame);
        }
        assert!(dropped, "a frame the buffer cannot take must report false");

        let pending = link.outbound.len() - link.out_pos;
        assert!(
            pending <= MAX_LINK_OUTBOUND_BYTES,
            "a peer that never reads must not grow our outbound buffer past the cap \
             (pending {pending}, cap {MAX_LINK_OUTBOUND_BYTES})"
        );
    }

    #[test]
    fn queued_frames_cross_the_wire_as_ciphertext_never_plaintext() {
        // The core regression this task closes (founder review 2026-07-12,
        // 5.3/5.4: "wire authenticated encrypted channels into consensus
        // now"): before this change, a `Link` was a dumb cleartext pipe --
        // whatever bytes `queue()` was given crossed the wire verbatim,
        // length-prefixed only. Prove a distinctive marker no longer
        // appears anywhere in what actually crosses the socket, then prove
        // that isn't just corruption by recovering it intact through the
        // real channel.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            Link::new(stream, false).unwrap()
        });
        let client_stream = TcpStream::connect(addr).unwrap();
        let mut sender = Link::new(client_stream, true).unwrap();
        let mut receiver = server.join().unwrap();

        let plaintext =
            b"MARKER a real vote or proposal's signed bytes would look exactly this readable";
        sender.queue(plaintext);

        // Read whatever actually arrived on the raw socket, bypassing
        // Channel/Link entirely -- this is what a passive on-path observer
        // would see. Loopback is fast but not synchronous with a
        // non-blocking socket, so poll briefly.
        let mut raw = Vec::new();
        for _ in 0..200 {
            let mut buf = [0u8; 4096];
            match receiver.stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    break;
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected read error: {e}"),
            }
        }
        assert!(!raw.is_empty(), "expected ciphertext to have arrived");
        assert!(
            !raw.windows(plaintext.len())
                .any(|window| window == plaintext.as_slice()),
            "the plaintext marker must never appear verbatim in what crosses the wire"
        );

        // Not corruption: decode the frame and open it through the real
        // channel, recovering the exact original bytes.
        let mut reader = FrameReader::new();
        reader.push(&raw).unwrap();
        let frame = reader
            .next_frame()
            .unwrap()
            .expect("a complete frame arrived");
        let recovered = receiver.channel.open(&frame, CONSENSUS_AAD).unwrap();
        assert_eq!(recovered, plaintext);
    }
}
