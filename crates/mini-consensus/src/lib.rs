//! # mini-consensus
//!
//! The piece every other consensus crate in this tree has deliberately left
//! for later: the **networked round protocol** that actually carries
//! [`mini_chain`]'s finality math and [`mini_execution`]'s state machine off
//! a single machine.
//!
//! [`mini_chain`]'s own docs name its non-goals precisely — "proposer
//! rotation, round timeouts/view-change, vote gossip/networking, and
//! state-machine execution — the actual networked consensus protocol."
//! [`mini_execution`] inherits that boundary, applying a `(header, body, qc)`
//! triple handed to it "from *somewhere* (a real network, eventually)." This
//! crate is that *somewhere*: separate processes, on separate sockets,
//! propose a settlement block, exchange signed [`mini_chain::Vote`]s over a
//! real transport, form a [`mini_chain::QuorumCertificate`] out of what they
//! receive, and each feed it independently into their own
//! [`mini_execution::LedgerChain`] — reaching bit-identical state without ever
//! sharing memory or a filesystem.
//!
//! The round engine is a faithful implementation of the published, peer-
//! reviewed Tendermint algorithm (Buchman/Kwon/Milosevic, arXiv:1807.04938,
//! Algorithm 1 — what CometBFT runs): **multi-round with view-change**, so a
//! crashed or silent proposer no longer stalls a height, and **signed
//! proposals**, so only a round's designated proposer can get a value
//! considered.
//!
//! ## What this crate is
//!
//! - [`wire`] — a canonical, domain-tagged, length-prefixed, *bounded* codec
//!   for the two messages a round puts on the wire: a signed [`wire::Proposal`]
//!   (round, `valid_round`, block header + body, and the proposer's signature)
//!   and a signed [`mini_chain::Vote`]. Same hand-rolled discipline as
//!   `did_mini`'s codec and every content hash in this tree — no serialization
//!   framework on the security-critical path, the exact same bytes on every
//!   platform. [`wire::sign_proposal`]/[`wire::verify_proposal`] are the typed
//!   proposal-authentication primitive (never a generic `sign(bytes)`).
//! - [`round`] — [`round::Round`], a pure, deterministic, **order-insensitive,
//!   multi-round** Tendermint driver: proposer rotation ([`round::proposer_for`]),
//!   the propose/prevote/precommit steps, `nil` votes ([`round::NIL`]),
//!   `lockedValue`/`validValue` locking, POLC re-proposal, the `f+1` round
//!   skip, and round timeouts surfaced as clock-free [`round::Action::ScheduleTimeout`]
//!   intents. Driven by messages and timer fires arriving in *any* order, it
//!   emits the votes this node should broadcast and, once `>2/3` distinct
//!   validators precommit the same block, a verified
//!   [`mini_chain::QuorumCertificate`]. No sockets, no threads, no clock —
//!   fully unit-tested in isolation.
//! - [`node`] — [`node::ConsensusNode`], the integration point: a [`round::Round`]
//!   per height wired to a [`mini_execution::LedgerChain`]. It authenticates
//!   every incoming proposal ([`round::proposer_for`] + [`wire::verify_proposal`]),
//!   signs its own votes and proposals, honors round timers, and advances to
//!   the next height only behind a real quorum certificate its own
//!   [`mini_execution`] layer re-verifies. This is where "consensus decided
//!   block N" becomes "the canonical ledger advanced to height N."
//! - [`net`] — [`net::TcpMesh`], a real full-mesh transport over
//!   [`mini_bearer::TcpBearer`] (real sockets), plus [`net::run_to_height`],
//!   the loop that drives a [`node::ConsensusNode`] across a live network —
//!   polling messages and firing the widening per-round timers the node asks
//!   for — until a target height finalizes. This is the multi-process/
//!   multi-machine layer the crate exists for.
//!
//! ## Honest limits (read before trusting this with anything)
//!
//! Safety — never two conflicting decisions at one height — is implemented in
//! full via Tendermint locking, and finality is still exactly
//! [`mini_chain::verify_finality`]'s `>2/3`-distinct-roots rule. The remaining
//! gaps are liveness/DoS, endpoint authentication/discovery, and deployment,
//! not finality correctness:
//!
//! - **Dedup-flooded gossip, not durable retransmission.** D-0205 re-gossips
//!   each newly seen proposal/vote across any connected topology, but there is
//!   no acknowledgement, retry queue, or historical replay after a partition.
//!   A genuinely dropped message may still require a later round to recover.
//! - **No equivocation slashing.** A validator that double-signs is counted
//!   at most once per root (P2) and cannot manufacture a quorum; the attempt
//!   *is* detected, verified, and recorded ([`verify_equivocation`],
//!   [`EquivocatorRegistry`]), but nothing yet acts on that record — no
//!   exclusion from a future validator epoch, no economic penalty, no
//!   governance-visible strike.
//! - **Static validator set.** The set is fixed for a run; on-chain
//!   validator-set changes are separate, later work.
//! - **State sync is bounded and persistent, but deliberately static-set.**
//!   D-0207 adds QC-bound exact execution snapshots, a local journaled archive,
//!   bounded recent history, pruning, restart recovery, and encrypted
//!   snapshot-plus-suffix transfer. The receiver verifies every QC and state
//!   commitment locally; the peer/archive has no authority. One
//!   [`snapshot::ConsensusSnapshot`] response is still limited to one bearer
//!   frame and one exact state is capped at 8 MiB, but [`chunked_snapshot`]
//!   now gives a receiver a second, chunked path for exactly that case:
//!   a [`chunked_snapshot::SnapshotManifest`] plus Merkle-authenticated
//!   [`chunked_snapshot::ChunkResponse`]s let a weak/lossy-linked device
//!   verify and reassemble a state one small piece at a time, re-fetching
//!   only a single bad chunk rather than the whole transfer, at a chunk size
//!   the *requester* picks. [`net::chunk_sync_over_tcp`]/[`net::
//!   serve_chunk_sync_over_tcp`] carry the whole exchange over the same real,
//!   encrypted, one-shot connection every other state-sync helper here uses,
//!   ending in the same [`node::ConsensusNode::apply_state_sync`] call an
//!   ordinary snapshot response already goes through — one peer, one pass,
//!   no retry across peers or chunks. Historical validator-set transitions,
//!   long-range/weak-subjectivity rules, multi-peer chunk sourcing/retry,
//!   and physical weakest-device benchmarks remain
//!   separate work.
//! - **[`net::TcpMesh`] is transport, not discovery.** It still assumes
//!   every peer's address is known and the mesh is fully connected (or
//!   connected via [`net::TcpMesh::establish_topology`]'s partial-mesh
//!   support) before consensus starts. [`discovery::pex_over_tcp`]/
//!   [`discovery::serve_pex_over_tcp`] give a node a real, encrypted way to
//!   learn peers it was never handed — `mini-net`'s already-tested
//!   [`mini_net::pex`] logic carried over a real socket — but they are not
//!   wired into [`net::TcpMesh::establish`] itself, whose deadlock-free
//!   dial/accept convention still needs one consistent, fully-resolved
//!   address list agreed by every node up front; turning a discovered
//!   [`mini_net::AddressBook`] into that list is still a host decision.
//!   Every link *is* now confidential and tamper-evident: each one runs a
//!   [`mini_bearer::Channel`] handshake before any consensus byte crosses
//!   the wire (D-0206), the same construction `mini-sync`/`mini-cli`'s
//!   `sync connect`/`listen` already use. `Channel`'s handshake is
//!   deliberately anonymous, though — it proves nothing about *which*
//!   validator is on the other end by itself. Consensus payloads still
//!   carry the real identity (every vote and proposal is a real `did:mini`
//!   signature), so a tampering, lying, or merely silent peer can stall the
//!   protocol but never forge a finalized block — do not put a bare mesh on
//!   a hostile network expecting anything beyond confidentiality and
//!   liveness under an honest majority. [`validator_channel`] adds an
//!   *opt-in* way to prove which validator is on the other end of one
//!   already-established `Channel` — signing over `Channel::channel_binding`
//!   with an already-delegated, `VOTE`-capable device key, the same
//!   construction `mini-presence` already uses for device co-presence — but
//!   it is not required by or wired into `TcpMesh` itself, whose links stay
//!   anonymous by the same design just described.
//! - **[`mesh`] is the opt-in alternative (D-0730).** [`mesh::DynamicMesh`]
//!   composes the validator attestation, PEX discovery, startup catch-up and
//!   equivocation-evidence gossip described above into one bootstrap-list
//!   mesh; it is unaudited, loopback-tested, and excludes nobody by default.
//!   The bullet above still describes `TcpMesh` itself.
//! - **Not gated behind D-0047.** No new cryptography: this composes
//!   `mini-chain`'s existing vote/finality verification, `did_mini`'s
//!   delegation/signing, and `mini-settlement`'s claim verification. The only
//!   new content is deterministic protocol bookkeeping and message framing.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod catchup;
mod chunked_snapshot;
mod consequence;
mod discovery;
mod error;
mod evidence;
mod node;
mod round;
mod snapshot;
mod state_sync;
mod store;
mod validator_channel;
mod wire;

#[cfg(test)]
mod snapshot_sync_tests;

pub mod mesh;
pub mod net;

pub use catchup::{CatchupRequest, CatchupResponse, FinalizedBlock, MAX_CATCHUP_BLOCKS};
pub use chunked_snapshot::{
    ChunkProof, ChunkRequest, ChunkResponse, ManifestRequest, ManifestResponse, SnapshotAssembler,
    SnapshotChunker, SnapshotManifest, MAX_CHUNKS, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES,
};
pub use consequence::{EquivocatorRegistry, RecordOutcome};
pub use discovery::{pex_over_tcp, serve_pex_over_tcp};
pub use error::{ConsensusError, Result};
pub use evidence::{verify_equivocation, EquivocationEvidence};
pub use node::{ConsensusNode, Emit, NodeConfig};
pub use round::{proposer_for, Action, Round, Step, NIL};
pub use snapshot::ConsensusSnapshot;
pub use state_sync::{
    StateSyncPayload, StateSyncRequest, StateSyncResponse, MAX_STATE_SYNC_BLOCKS,
};
pub use store::{ConsensusArchive, ConsensusArchiveConfig};
pub use validator_channel::{
    recv_validator_handshake, send_validator_handshake, sign_validator_handshake,
    verify_validator_handshake, ValidatorHandshakeAttestation,
};
pub use wire::{sign_proposal, verify_proposal, ConsensusMessage, Proposal, MAX_MESSAGE_BYTES};
