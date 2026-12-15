//! [`ConsensusNode`]: the integration point where a networked Tendermint round
//! becomes a canonical ledger advance. It wires a [`crate::round::Round`] per
//! height to a [`mini_execution::LedgerChain`], turning "consensus decided
//! block N" into "the ledger advanced to height N" — only ever behind a real
//! quorum certificate its own [`mini_execution`] layer re-verifies.
//!
//! The node owns exactly a validator's authority and no more: it signs
//! prevotes/precommits (including `nil`) with its delegated `VOTE` device
//! ([`mini_chain::sign_vote`], a typed request — never a generic `sign(bytes)`),
//! validates every proposal against its own chain state before prevoting it,
//! builds or re-proposes values when it is the round's proposer, and advances
//! only through [`mini_execution::LedgerChain::apply_finalized_block`].
//!
//! It is transport- and clock-agnostic: it consumes [`ConsensusMessage`]s and
//! timer fires ([`ConsensusNode::on_timeout`]) and emits [`Emit`]s — messages
//! to broadcast, timers to arm, heights committed. [`crate::net`] is one host
//! that drives it over real sockets and a real clock.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use did_mini::{Controller, Did};
use mini_chain::{
    sign_vote, BlockHeader, QuorumCertificate, ValidatorOracle, ValidatorSet, VoteKind,
};
use mini_execution::{apply_block_with_verifier, LedgerChain, SettlementBlockBody};

use crate::catchup::{FinalizedBlock, MAX_CATCHUP_BLOCKS};
use crate::error::{ConsensusError, Result};
use crate::round::{proposer_for, Action, Round, Step};
use crate::state_sync::{StateSyncPayload, StateSyncRequest, StateSyncResponse};
use crate::store::ConsensusArchive;
use crate::wire::{sign_proposal, verify_proposal, ConsensusMessage, Proposal};

/// Builds the block body this node proposes when it is a height's proposer and
/// has no `validValue` to re-propose. Called with the height being proposed.
pub type BodySource = Box<dyn FnMut(u64) -> SettlementBlockBody + Send>;

/// Everything needed to stand up a validator node.
pub struct NodeConfig<O> {
    /// This node's validator identity root.
    pub root: Did,
    /// A `VOTE`-capable device the root delegated, used to sign this node's
    /// prevotes and precommits.
    pub device: Controller,
    /// The (static, for this run) validator set.
    pub validators: ValidatorSet,
    /// Verified KELs for every validator root and device.
    pub oracle: O,
    /// Supplies a fresh block body when this node must build a proposal.
    pub body_source: BodySource,
}

impl<O> core::fmt::Debug for NodeConfig<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("root", &self.root)
            .field("validators", &self.validators)
            .field("body_source", &"<fn>")
            .finish_non_exhaustive()
    }
}

/// Something the node wants its host transport/clock to do or know about.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Emit {
    /// Send this message to every peer.
    Broadcast(ConsensusMessage),
    /// Arm a timer for `(height, round, step)`; call [`ConsensusNode::on_timeout`]
    /// with the same triple when it fires. The host chooses the duration
    /// (growing it with `round` keeps a partitioned network live).
    ScheduleTimeout {
        /// The height the timer belongs to.
        height: u64,
        /// The round the timer belongs to.
        round: u32,
        /// The step whose timeout this is.
        step: Step,
    },
    /// A height finalized and was applied. Carries the new finalized height and
    /// the resulting [`mini_execution::LedgerState`] commitment — the value
    /// every honest node must agree on (Directive 4).
    Committed {
        /// The height that just finalized.
        height: u64,
        /// The post-application state commitment.
        commitment: [u8; 32],
    },
    /// A validator root was caught double-signing. The evidence is surfaced
    /// for a future slashing/governance layer; the current node takes no action
    /// on it beyond reporting (the equivocator was already counted at most
    /// once, so finality is unaffected).
    Equivocation(crate::evidence::EquivocationEvidence),
}

/// A validator node: a chain, plus the Tendermint driver for its next height.
pub struct ConsensusNode<O> {
    root: Did,
    device: Controller,
    validators: ValidatorSet,
    oracle: O,
    body_source: BodySource,
    chain: LedgerChain,
    round: Round,
    /// Every valid block value this node has learned for the current height,
    /// by block hash — so it can re-propose its `validValue` and apply the
    /// decided block. Cleared on every height advance.
    values: HashMap<[u8; 32], Proposal>,
    /// Messages for heights beyond the current one, buffered and replayed on
    /// advance (a faster peer routinely runs a height ahead).
    pending: Vec<ConsensusMessage>,
    /// Recent finalized blocks available for the compatibility catch-up
    /// endpoint. The deque is strictly capped; durable history/snapshots live
    /// in `archive` when configured.
    history: VecDeque<FinalizedBlock>,
    /// Optional local, non-authoritative persistent recovery archive.
    archive: Option<ConsensusArchive>,
    /// Required to process shielded bodies or checkpoints on any live or
    /// recovery path. Without one, this node can apply only bodies with no shielded spend or mint.
    claim_verifier: Option<Arc<dyn mini_execution::ClaimVerifier>>,
}

impl<O> core::fmt::Debug for ConsensusNode<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsensusNode")
            .field("root", &self.root)
            .field("finalized_height", &self.chain.height())
            .field("round", &self.round.round())
            .finish_non_exhaustive()
    }
}

impl<O: ValidatorOracle> ConsensusNode<O> {
    /// Stand up a node at genesis (height 0; the first consensus height is 1).
    /// Call [`ConsensusNode::start`] to begin round 0.
    pub fn new(config: NodeConfig<O>) -> Self {
        let chain = LedgerChain::genesis();
        let round = Round::new(
            chain.height() + 1,
            config.validators.clone(),
            config.root.clone(),
        );
        ConsensusNode {
            root: config.root,
            device: config.device,
            validators: config.validators,
            oracle: config.oracle,
            body_source: config.body_source,
            chain,
            round,
            values: HashMap::new(),
            pending: Vec::new(),
            history: VecDeque::new(),
            archive: None,
            claim_verifier: None,
        }
    }

    /// Start from an explicitly configured genesis. This does not import an
    /// arbitrary checkpoint: only height zero is accepted, and all shielded
    /// genesis allocations are independently verified before the node starts.
    pub fn new_with_genesis(
        config: NodeConfig<O>,
        genesis: LedgerChain,
        verifier: Option<Arc<dyn mini_execution::ClaimVerifier>>,
    ) -> Result<Self> {
        if genesis.height() != 0 {
            return Err(mini_execution::ExecutionError::WrongHeight {
                expected: 0,
                got: genesis.height(),
            }
            .into());
        }
        genesis
            .state()
            .verify_shielded_claims(verifier.as_deref())?;
        let mut node = Self::new(config);
        node.chain = genesis;
        node.claim_verifier = verifier;
        Ok(node)
    }

    /// Configure independent shielded validity verification for live consensus
    /// and recovery. Missing evidence rejects the candidate without state changes.
    pub fn with_claim_verifier(mut self, verifier: Arc<dyn mini_execution::ClaimVerifier>) -> Self {
        self.claim_verifier = Some(verifier);
        self
    }

    /// Stand up a node and independently recover the best locally retained
    /// snapshot/suffix. The archive is storage, never a trust oracle: every
    /// checkpoint QC and every suffix block are verified through the same
    /// validator set, KEL oracle, and execution path as network state sync.
    pub fn new_with_archive(config: NodeConfig<O>, archive: ConsensusArchive) -> Result<Self> {
        Self::new_with_archive_and_verifier(config, archive, None)
    }

    /// Configure shielded verification before recovering a durable archive.
    pub fn new_with_archive_and_verifier(
        config: NodeConfig<O>,
        archive: ConsensusArchive,
        verifier: Option<Arc<dyn mini_execution::ClaimVerifier>>,
    ) -> Result<Self> {
        let mut node = Self::new(config);
        node.claim_verifier = verifier;
        node.recover_archive(archive)
    }

    /// Recover using this node's configured genesis and verifier. Archive
    /// snapshots cannot replace that genesis or bypass missing claim evidence.
    pub fn recover_archive(mut self, archive: ConsensusArchive) -> Result<Self> {
        if archive.network_id() != self.state().network_id() {
            return Err(ConsensusError::StateSyncWrongNetwork);
        }
        self.archive = Some(archive.clone());
        loop {
            let before = self.finalized_height();
            let response = archive.response(StateSyncRequest {
                network_id: self.state().network_id(),
                from_height: before,
            })?;
            self.apply_state_sync_internal(response, false, false)?;
            if self.finalized_height() == before {
                break;
            }
        }
        Ok(self)
    }

    /// The height currently being decided (one past the finalized tip).
    pub fn current_height(&self) -> u64 {
        self.chain.height() + 1
    }

    /// The finalized tip height.
    pub fn finalized_height(&self) -> u64 {
        self.chain.height()
    }

    /// A read-only view of the finalized ledger state.
    pub fn state(&self) -> &mini_execution::LedgerState {
        self.chain.state()
    }

    /// The commitment to the current finalized state.
    pub fn commitment(&self) -> [u8; 32] {
        self.chain.state().commitment()
    }

    /// This node's validator KEL oracle — what a host driving this node
    /// (e.g. [`crate::net::run_to_height`]) needs to independently re-verify
    /// an [`Emit::Equivocation`] before recording it anywhere.
    pub fn oracle(&self) -> &O {
        &self.oracle
    }

    /// This node's static validator set — what [`crate::net::
    /// chunk_sync_over_tcp`] needs, alongside [`Self::oracle`], to verify a
    /// chunked-transfer manifest's QC before requesting any chunk.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// Serve a catch-up request: every block this node has finalized after
    /// `from_height`, in ascending order, capped at
    /// [`MAX_CATCHUP_BLOCKS`] (a caller behind by more than that makes
    /// repeated requests — see [`crate::catchup`]'s honest limits).
    pub fn history_since(&self, from_height: u64) -> Vec<FinalizedBlock> {
        self.history
            .iter()
            .filter(|b| b.header.height > from_height)
            .take(MAX_CATCHUP_BLOCKS)
            .cloned()
            .collect()
    }

    /// At most `max_blocks` retained finalized blocks after `from_height`,
    /// cloning only that prefix (unlike [`Self::history_since`], which clones
    /// up to [`MAX_CATCHUP_BLOCKS`]). Used by the dynamic mesh so a hostile
    /// request cannot force a large clone before it is bounded.
    pub fn history_page(&self, from_height: u64, max_blocks: usize) -> Vec<FinalizedBlock> {
        self.history
            .iter()
            .filter(|b| b.header.height > from_height)
            .take(max_blocks)
            .cloned()
            .collect()
    }

    /// Begin consensus: enter round 0 of the current height.
    pub fn start(&mut self) -> Result<Vec<Emit>> {
        let actions = self.round.start();
        let mut emits = Vec::new();
        self.drive(actions, &mut emits)?;
        Ok(emits)
    }

    /// Catch up on already-finalized blocks a peer supplied (see
    /// [`crate::catchup`]), instead of re-running Tendermint rounds for
    /// heights that already decided. Call this **before** [`Self::start`]
    /// once a node knows it is behind — after catching up, this resumes
    /// exactly where `start` would have, at round 0 of the new current
    /// height.
    ///
    /// `blocks` must be exactly the contiguous run starting at
    /// [`Self::current_height`] — an out-of-order, duplicate, or gapped
    /// block is rejected as [`ConsensusError::CatchupOutOfOrder`] and
    /// nothing past it is applied. Each block is independently re-verified
    /// by [`mini_execution::LedgerChain::apply_finalized_block`] exactly as
    /// live consensus does — a peer cannot use catch-up to hand this node
    /// a state no real quorum ever decided.
    pub fn catch_up(&mut self, blocks: Vec<FinalizedBlock>) -> Result<Vec<Emit>> {
        self.apply_state_sync(StateSyncResponse::blocks(self.state().network_id(), blocks))
    }

    /// Apply one peer/archive response all-or-nothing. Every block is first
    /// executed against a cloned chain; a late failure leaves live state and
    /// persistent state unchanged. A snapshot replaces state only after its
    /// QC and state commitment verify against this node's own validator data.
    pub fn apply_state_sync(&mut self, response: StateSyncResponse) -> Result<Vec<Emit>> {
        self.apply_state_sync_internal(response, true, true)
    }

    fn apply_state_sync_internal(
        &mut self,
        response: StateSyncResponse,
        start_round: bool,
        persist: bool,
    ) -> Result<Vec<Emit>> {
        if response.network_id != self.state().network_id() {
            return Err(ConsensusError::StateSyncWrongNetwork);
        }
        let before = self.finalized_height();
        let (candidate, mut emits, retained, replace_history) =
            self.verify_state_sync(&response)?;
        if candidate.height() == before {
            return Ok(Vec::new());
        }

        if persist {
            if let Some(archive) = self.archive.clone() {
                archive.install_verified_response(&response, candidate.state())?;
            }
        }

        self.chain = candidate;
        if replace_history {
            self.history.clear();
        }
        for block in retained {
            self.remember_history(block);
        }
        self.round = Round::new(
            self.current_height(),
            self.validators.clone(),
            self.root.clone(),
        );
        self.values.clear();
        // Buffered live-round messages were collected relative to the old tip.
        // Re-gossip can repopulate them; replaying them after a state jump is a
        // larger ambiguity than dropping them.
        self.pending.clear();
        if start_round {
            let actions = self.round.start();
            self.drive(actions, &mut emits)?;
        }
        Ok(emits)
    }

    fn verify_state_sync(
        &self,
        response: &StateSyncResponse,
    ) -> Result<(LedgerChain, Vec<Emit>, Vec<FinalizedBlock>, bool)> {
        match &response.payload {
            StateSyncPayload::WrongNetwork => Err(ConsensusError::StateSyncWrongNetwork),
            StateSyncPayload::Unavailable {
                earliest_height,
                tip_height,
            } => Err(ConsensusError::StateSyncUnavailable {
                earliest_height: *earliest_height,
                tip_height: *tip_height,
            }),
            StateSyncPayload::Blocks(blocks) => {
                let mut candidate = self.chain.clone();
                let mut emits = Vec::new();
                for block in blocks {
                    let expected = candidate
                        .height()
                        .checked_add(1)
                        .ok_or(ConsensusError::TooLarge)?;
                    if block.header.height != expected {
                        return Err(ConsensusError::CatchupOutOfOrder {
                            expected,
                            got: block.header.height,
                        });
                    }
                    let commitment = candidate.apply_finalized_block_with_verifier(
                        &block.header,
                        &block.body,
                        &block.qc,
                        &self.validators,
                        &self.oracle,
                        self.claim_verifier.as_deref(),
                    )?;
                    emits.push(Emit::Committed {
                        height: block.header.height,
                        commitment,
                    });
                }
                Ok((candidate, emits, blocks.clone(), false))
            }
            StateSyncPayload::Snapshot { snapshot, blocks } => {
                if snapshot.height() <= self.finalized_height() {
                    return Err(ConsensusError::SnapshotNotNewer {
                        current: self.finalized_height(),
                        got: snapshot.height(),
                    });
                }
                let mut candidate = snapshot.as_ref().clone().into_chain_with_verifier(
                    response.network_id,
                    &self.validators,
                    &self.oracle,
                    self.state().shielded_genesis_commitment(),
                    self.claim_verifier.as_deref(),
                )?;
                let mut emits = vec![Emit::Committed {
                    height: snapshot.height(),
                    commitment: candidate.state().commitment(),
                }];
                for block in blocks {
                    let expected = candidate
                        .height()
                        .checked_add(1)
                        .ok_or(ConsensusError::TooLarge)?;
                    if block.header.height != expected {
                        return Err(ConsensusError::CatchupOutOfOrder {
                            expected,
                            got: block.header.height,
                        });
                    }
                    let commitment = candidate.apply_finalized_block_with_verifier(
                        &block.header,
                        &block.body,
                        &block.qc,
                        &self.validators,
                        &self.oracle,
                        self.claim_verifier.as_deref(),
                    )?;
                    emits.push(Emit::Committed {
                        height: block.header.height,
                        commitment,
                    });
                }
                Ok((candidate, emits, blocks.clone(), true))
            }
        }
    }

    fn remember_history(&mut self, block: FinalizedBlock) {
        self.history.push_back(block);
        while self.history.len() > MAX_CATCHUP_BLOCKS {
            self.history.pop_front();
        }
    }

    /// Feed one message (peer's or this node's own) into the node.
    pub fn on_message(&mut self, msg: ConsensusMessage) -> Result<Vec<Emit>> {
        let mut emits = Vec::new();
        self.ingest(msg, &mut emits)?;
        Ok(emits)
    }

    /// A `(height, round, step)` timer the host armed has fired. Stale ones
    /// (for a height already finalized) are ignored.
    pub fn on_timeout(&mut self, height: u64, round: u32, step: Step) -> Result<Vec<Emit>> {
        let mut emits = Vec::new();
        if height == self.current_height() {
            let actions = self.round.on_timeout(step, round);
            self.drive(actions, &mut emits)?;
        }
        Ok(emits)
    }

    fn ingest(&mut self, msg: ConsensusMessage, emits: &mut Vec<Emit>) -> Result<()> {
        let height = match &msg {
            ConsensusMessage::Proposal(p) => p.header.height,
            ConsensusMessage::Vote(v) => v.height,
        };
        let current = self.current_height();
        if height > current {
            self.pending.push(msg);
            return Ok(());
        }
        if height < current {
            return Ok(()); // stale: already finalized
        }
        match msg {
            ConsensusMessage::Proposal(p) => {
                // Authenticate the sender first: a proposal not signed by the
                // designated proposer for its `(height, round)` is dropped
                // outright — this is what closes the front-running gap. Only
                // then is the value validated against our own state.
                if !self.proposal_is_authentic(&p) {
                    return Ok(());
                }
                let (hash, valid) = self.validate_proposal(&p);
                let (round, valid_round) = (p.round, p.valid_round);
                if valid {
                    self.values.entry(hash).or_insert(p);
                }
                let actions = self.round.on_proposal(round, hash, valid_round, valid);
                self.drive(actions, emits)?;
            }
            ConsensusMessage::Vote(v) => {
                let actions = self.round.on_vote(v, &self.oracle);
                self.drive(actions, emits)?;
            }
        }
        Ok(())
    }

    /// Who authentically authored `msg`, and the height it is for: a pure
    /// check that reads only the pinned validator set and the oracle and
    /// changes no state.
    ///
    /// A proposal counts only if it comes from the designated proposer for its
    /// `(height, round)`; a vote only if its validator root is in the pinned
    /// set and its signature verifies for a delegated device of that root. This
    /// is what lets a node that is behind *notice* it is behind (an
    /// authenticated validator participating at a higher height) without
    /// trusting any single peer: the observation only prompts a verified state
    /// sync, never changes the chain.
    pub fn authenticated_participation(&self, msg: &ConsensusMessage) -> Option<(Did, u64)> {
        match msg {
            ConsensusMessage::Proposal(p) => self
                .proposal_is_authentic(p)
                .then(|| (p.proposer_root.clone(), p.header.height)),
            ConsensusMessage::Vote(v) => {
                if !self.validators.contains(&v.validator_root) {
                    return None;
                }
                let root_kel = self.oracle.kel(&v.validator_root)?;
                let device_kel = self.oracle.kel(&v.validator_device)?;
                mini_chain::verify_vote(v, root_kel, device_kel)
                    .ok()
                    .map(|()| (v.validator_root.clone(), v.height))
            }
        }
    }

    /// Whether `p` really comes from `(height, round)`'s designated proposer:
    /// its `proposer_root` is exactly [`proposer_for`]'s selection for that
    /// slot, and its signature verifies as a `VOTE`-capable device of that
    /// root ([`verify_proposal`]). A proposal that fails either check is not
    /// this round's business and is dropped, so a Byzantine node cannot inject
    /// a value to waste the round.
    fn proposal_is_authentic(&self, p: &Proposal) -> bool {
        let expected = proposer_for(p.header.height, p.round, &self.validators);
        if p.proposer_root.scid() != expected.scid() {
            return false;
        }
        let (Some(root_kel), Some(device_kel)) = (
            self.oracle.kel(&p.proposer_root),
            self.oracle.kel(&p.proposer_device),
        ) else {
            return false;
        };
        verify_proposal(p, root_kel, device_kel).is_ok()
    }

    /// Validate a proposal's *value* against this node's own chain state:
    /// right height, right parent, deterministic logical timestamp, and a
    /// exact `body_root` and a `state_root` this node can reproduce by applying
    /// that body. Returns
    /// the value's block hash and whether it is valid. An authentic
    /// proposal whose value is invalid is still reported (with
    /// `valid = false`) so the round can prevote `nil` for it.
    fn validate_proposal(&self, p: &Proposal) -> ([u8; 32], bool) {
        let header = &p.header;
        let hash = header.hash();
        if header.height != self.current_height() || header.prev_hash != self.chain.tip_hash() {
            return (hash, false);
        }
        // `timestamp_ms` is deterministic logical time, not proposer-supplied
        // wall time (roadmap #44's timestamp-attack finding): a signature
        // only proves who proposed a value, never that it reflects real
        // time, so the proposer gets no discretion over it at all — it must
        // equal the height exactly. Rejected here, at prevote time, before
        // the round wastes a step on it; `LedgerChain::apply_finalized_block`
        // enforces the identical rule unconditionally, so this is a cheap
        // early filter, not the authoritative check.
        if header.timestamp_ms != header.height {
            return (hash, false);
        }
        if header.body_root != p.body.hash() {
            return (hash, false);
        }
        match apply_block_with_verifier(self.chain.state(), &p.body, self.claim_verifier.as_deref())
        {
            Ok(next) if next.commitment() == header.state_root => (hash, true),
            _ => (hash, false),
        }
    }

    /// Execute the round driver's intents to a fixed point, feeding this node's
    /// own votes back in so the round counts them.
    fn drive(&mut self, actions: Vec<Action>, emits: &mut Vec<Emit>) -> Result<()> {
        let mut work: VecDeque<Action> = actions.into();
        while let Some(action) = work.pop_front() {
            match action {
                Action::Propose {
                    round,
                    reuse,
                    valid_round,
                } => {
                    let proposal = self.build_proposal(round, reuse, valid_round)?;
                    let msg = ConsensusMessage::Proposal(proposal.clone());
                    emits.push(Emit::Broadcast(msg));
                    // Feed our own proposal back so we prevote it like everyone.
                    let hash = proposal.header.hash();
                    self.values.entry(hash).or_insert(proposal);
                    work.extend(self.round.on_proposal(round, hash, valid_round, true));
                }
                Action::SignPrevote { round, target } => {
                    let vote = sign_vote(
                        VoteKind::Prevote,
                        self.current_height(),
                        round,
                        target,
                        &self.root,
                        &self.device,
                    );
                    emits.push(Emit::Broadcast(ConsensusMessage::Vote(vote.clone())));
                    work.extend(self.round.on_vote(vote, &self.oracle));
                }
                Action::SignPrecommit { round, target } => {
                    let vote = sign_vote(
                        VoteKind::Precommit,
                        self.current_height(),
                        round,
                        target,
                        &self.root,
                        &self.device,
                    );
                    emits.push(Emit::Broadcast(ConsensusMessage::Vote(vote.clone())));
                    work.extend(self.round.on_vote(vote, &self.oracle));
                }
                Action::ScheduleTimeout { step, round } => {
                    emits.push(Emit::ScheduleTimeout {
                        height: self.current_height(),
                        round,
                        step,
                    });
                }
                Action::Equivocation(evidence) => {
                    emits.push(Emit::Equivocation(evidence));
                }
                Action::Decided(qc) => {
                    self.commit(qc, emits)?;
                    // After committing we advanced height; the remaining
                    // actions (if any) belonged to the finished height and are
                    // safely dropped — the new height starts fresh via `start`.
                    work.clear();
                }
            }
        }
        Ok(())
    }

    /// Build a proposal for `round`: either re-propose a cached `validValue`
    /// (`reuse`) stamped with `valid_round`, or build a fresh value from the
    /// body source with `valid_round = -1`.
    fn build_proposal(
        &mut self,
        round: u32,
        reuse: Option<[u8; 32]>,
        valid_round: i64,
    ) -> Result<Proposal> {
        let (header, body) = if let Some(hash) = reuse {
            // Re-propose the exact value verbatim, only re-stamping (and
            // re-signing, below) the consensus round metadata.
            let cached = self
                .values
                .get(&hash)
                .ok_or(ConsensusError::Stalled)?
                .clone();
            (cached.header, cached.body)
        } else {
            let height = self.current_height();
            let body = (self.body_source)(height);
            let next = apply_block_with_verifier(
                self.chain.state(),
                &body,
                self.claim_verifier.as_deref(),
            )?;
            let header = BlockHeader {
                height,
                prev_hash: self.chain.tip_hash(),
                state_root: next.commitment(),
                body_root: body.hash(),
                timestamp_ms: height, // deterministic logical time, enforced below
                proposer: self.root.clone(),
            };
            (header, body)
        };
        // Sign as this round's proposer (a typed request over the transcript,
        // never a generic sign(bytes)); receivers authenticate it before the
        // value is even considered.
        Ok(sign_proposal(
            round,
            valid_round,
            header,
            body,
            &self.root,
            &self.device,
        ))
    }

    /// Apply a decided height's block behind its certificate, then advance and
    /// replay buffered messages.
    fn commit(&mut self, qc: QuorumCertificate, emits: &mut Vec<Emit>) -> Result<()> {
        let value = self
            .values
            .get(&qc.block_hash)
            .ok_or(ConsensusError::Stalled)?
            .clone();
        let mut candidate = self.chain.clone();
        let commitment = candidate.apply_finalized_block_with_verifier(
            &value.header,
            &value.body,
            &qc,
            &self.validators,
            &self.oracle,
            self.claim_verifier.as_deref(),
        )?;
        let finalized = FinalizedBlock {
            header: value.header.clone(),
            body: value.body.clone(),
            qc,
        };
        if let Some(archive) = self.archive.clone() {
            archive.record_verified_batch(core::slice::from_ref(&finalized), candidate.state())?;
        }
        self.chain = candidate;
        self.remember_history(finalized);
        emits.push(Emit::Committed {
            height: value.header.height,
            commitment,
        });

        self.round = Round::new(
            self.current_height(),
            self.validators.clone(),
            self.root.clone(),
        );
        self.values.clear();
        let start_actions = self.round.start();
        self.drive(start_actions, emits)?;
        let replay = core::mem::take(&mut self.pending);
        for msg in replay {
            self.ingest(msg, emits)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use did_mini::{Capabilities, Kel};
    use mini_execution::{apply_block, ClaimVerifier, NullifierRecord};

    use super::*;
    use crate::wire::sign_proposal;

    fn validator(seed: u8) -> (Controller, Controller) {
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

    #[derive(Default, Clone)]
    struct Directory(BTreeMap<String, Kel>);
    impl Directory {
        fn insert(&mut self, kel: Kel) {
            self.0.insert(kel.scid().to_string(), kel);
        }
    }
    impl ValidatorOracle for Directory {
        fn kel(&self, did: &Did) -> Option<&Kel> {
            self.0.get(did.scid())
        }
    }

    fn body() -> SettlementBlockBody {
        // Needs no verifier: a body of shielded spends cannot be applied by a
        // node without one, and these tests are about consensus, not validity.
        SettlementBlockBody::default()
    }

    struct Fx {
        signers: Vec<(Controller, Controller)>,
        validators: ValidatorSet,
        oracle: Directory,
    }

    fn fixture() -> Fx {
        let signers: Vec<(Controller, Controller)> =
            (0..4u8).map(|i| validator(10 + i * 10)).collect();
        let mut oracle = Directory::default();
        for (r, d) in &signers {
            oracle.insert(r.kel());
            oracle.insert(d.kel());
        }
        let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
        Fx {
            signers,
            validators,
            oracle,
        }
    }

    fn a_node(fx: &Fx, idx: usize) -> ConsensusNode<Directory> {
        let seed = 10 + (idx as u8) * 10;
        let device = Controller::incept_device_single_from_seeds(
            &fx.signers[idx].0.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        ConsensusNode::new(NodeConfig {
            root: fx.signers[idx].0.did(),
            device,
            validators: fx.validators.clone(),
            oracle: fx.oracle.clone(),
            body_source: Box::new(|_| body()),
        })
    }

    fn proposer_index(fx: &Fx, height: u64, round: u32) -> usize {
        let did = proposer_for(height, round, &fx.validators);
        fx.signers
            .iter()
            .position(|(r, _)| r.did().scid() == did.scid())
            .unwrap()
    }

    /// A signed, valid height-1 proposal built by fixture signer `by_idx`,
    /// claiming to be round 0's proposer.
    fn proposal_from(fx: &Fx, by_idx: usize) -> ConsensusMessage {
        let genesis = LedgerChain::genesis();
        let b = body();
        let next = apply_block(genesis.state(), &b).unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: 1,
            proposer: fx.signers[by_idx].0.did(),
        };
        let (root, device) = &fx.signers[by_idx];
        ConsensusMessage::Proposal(sign_proposal(0, -1, header, b, &root.did(), device))
    }

    fn prevoted(emits: &[Emit]) -> bool {
        emits.iter().any(|e| {
            matches!(e, Emit::Broadcast(ConsensusMessage::Vote(v))
                if v.height == 1 && v.kind == VoteKind::Prevote)
        })
    }

    #[test]
    fn compatibility_history_is_strictly_capped() {
        let fx = fixture();
        let mut node = a_node(&fx, 0);
        for height in 1..=(MAX_CATCHUP_BLOCKS as u64 + 5) {
            let header = BlockHeader {
                height,
                prev_hash: [0; 32],
                state_root: [0; 32],
                body_root: SettlementBlockBody::default().hash(),
                timestamp_ms: height,
                proposer: fx.signers[0].0.did(),
            };
            node.remember_history(FinalizedBlock {
                qc: QuorumCertificate {
                    height,
                    round: 0,
                    block_hash: header.hash(),
                    votes: Vec::new(),
                },
                header,
                body: SettlementBlockBody::default(),
            });
        }
        assert_eq!(node.history.len(), MAX_CATCHUP_BLOCKS);
        assert_eq!(node.history.front().unwrap().header.height, 6);
        assert_eq!(
            node.history.back().unwrap().header.height,
            MAX_CATCHUP_BLOCKS as u64 + 5
        );
    }

    #[test]
    fn a_proposal_from_the_designated_proposer_is_prevoted() {
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        // The receiver is some other validator.
        let mut node = a_node(&fx, (p_idx + 1) % 4);
        let _ = node.start().unwrap();
        let emits = node.on_message(proposal_from(&fx, p_idx)).unwrap();
        assert!(
            prevoted(&emits),
            "a valid proposal from the round proposer must be prevoted"
        );
    }

    #[test]
    fn a_signed_proposal_from_the_wrong_proposer_is_dropped() {
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let wrong_idx = (p_idx + 1) % 4;
        let mut node = a_node(&fx, (p_idx + 2) % 4);
        let _ = node.start().unwrap();
        // A perfectly-signed proposal — but by a validator who is NOT round 0's
        // proposer. Front-running defense: it is dropped, no prevote.
        let emits = node.on_message(proposal_from(&fx, wrong_idx)).unwrap();
        assert!(
            !prevoted(&emits),
            "a proposal from a non-designated proposer must be dropped, not prevoted"
        );
    }

    #[test]
    fn a_proposal_with_a_forged_signature_is_dropped() {
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let mut node = a_node(&fx, (p_idx + 1) % 4);
        let _ = node.start().unwrap();

        // Correct proposer_root, but the value is signed by a *different*
        // validator's device (a forgery of the sender). verify_proposal fails.
        let genesis = LedgerChain::genesis();
        let b = body();
        let next = apply_block(genesis.state(), &b).unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: 1,
            proposer: fx.signers[p_idx].0.did(),
        };
        // Signer is the wrong validator's device, but we claim the right root.
        let wrong_device = &fx.signers[(p_idx + 1) % 4].1;
        let forged = sign_proposal(
            0,
            -1,
            header,
            b,
            &fx.signers[p_idx].0.did(), // claims the designated proposer's root
            wrong_device,               // ...but signed by someone else's device
        );
        let emits = node.on_message(ConsensusMessage::Proposal(forged)).unwrap();
        assert!(
            !prevoted(&emits),
            "a proposal whose signer is not a delegated device of the claimed root must be dropped"
        );
    }

    #[test]
    fn a_proposal_whose_timestamp_is_not_deterministic_is_prevoted_nil() {
        // Timestamp-attack finding (roadmap #44): `timestamp_ms` is
        // deterministic logical time, not proposer-supplied wall time -- at
        // height 1 the only valid value is 1. It is still an authentic
        // proposal (correct signature, correct designated proposer), so per
        // the round driver's own rules it is prevoted `nil` rather than
        // silently dropped -- exactly like a wrong height or wrong parent
        // hash's value already is, never the proposal's own (invalid) hash.
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let mut node = a_node(&fx, (p_idx + 1) % 4);
        let _ = node.start().unwrap();

        let genesis = LedgerChain::genesis();
        let b = body();
        let next = apply_block(genesis.state(), &b).unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: 0, // does not equal the required height, 1
            proposer: fx.signers[p_idx].0.did(),
        };
        let bad_hash = header.hash();
        let (root, device) = &fx.signers[p_idx];
        let proposal = sign_proposal(0, -1, header, b, &root.did(), device);

        let emits = node
            .on_message(ConsensusMessage::Proposal(proposal))
            .unwrap();
        let prevote_target = emits.iter().find_map(|e| match e {
            Emit::Broadcast(ConsensusMessage::Vote(v))
                if v.height == 1 && v.kind == VoteKind::Prevote =>
            {
                Some(v.block_hash)
            }
            _ => None,
        });
        assert_eq!(
            prevote_target,
            Some(crate::round::NIL),
            "a proposal whose timestamp is not the required deterministic value must be \
             prevoted nil, never for its own (invalid) hash: {bad_hash:?}"
        );
    }

    #[test]
    fn a_proposer_cannot_use_an_increasing_timestamp_to_evade_the_deterministic_check() {
        // A merely-monotonic check (timestamp must exceed the previous
        // block's) would let a proposer jump straight to `u64::MAX` -- still
        // "increasing," so it would slip through. Deterministic logical time
        // gives the proposer no discretion at all: only `height` is valid.
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let mut node = a_node(&fx, (p_idx + 1) % 4);
        let _ = node.start().unwrap();

        let genesis = LedgerChain::genesis();
        let b = body();
        let next = apply_block(genesis.state(), &b).unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: u64::MAX, // increasing, but not the required value
            proposer: fx.signers[p_idx].0.did(),
        };
        let (root, device) = &fx.signers[p_idx];
        let proposal = sign_proposal(0, -1, header, b, &root.did(), device);

        let emits = node
            .on_message(ConsensusMessage::Proposal(proposal))
            .unwrap();
        let prevote_target = emits.iter().find_map(|e| match e {
            Emit::Broadcast(ConsensusMessage::Vote(v))
                if v.height == 1 && v.kind == VoteKind::Prevote =>
            {
                Some(v.block_hash)
            }
            _ => None,
        });
        assert_eq!(
            prevote_target,
            Some(crate::round::NIL),
            "an increasing but non-deterministic timestamp must still be prevoted nil"
        );
    }

    // --- ClaimVerifier gating a live prevote (D-0474, roadmap R8) ---

    const SHIELDED_CLAIM: [u8; 32] = [0x5c; 32];

    struct AllowListVerifier {
        allowed: Vec<[u8; 32]>,
    }
    impl ClaimVerifier for AllowListVerifier {
        fn verify_claim(
            &self,
            _network: &[u8; 32],
            digest: &[u8; 32],
            _group: &[NullifierRecord],
        ) -> Option<mini_execution::ShieldedClaimEffects> {
            self.allowed.contains(digest).then(|| test_effects(digest))
        }
        fn verify_genesis_allocation(
            &self,
            _network: &[u8; 32],
            _allocation: &mini_execution::ShieldedGenesisAllocation,
        ) -> bool {
            true
        }
    }

    fn test_effects(digest: &[u8; 32]) -> mini_execution::ShieldedClaimEffects {
        mini_execution::ShieldedClaimEffects {
            ring_members: vec![mini_execution::ShieldedOutput {
                public_key: vec![7; 32],
                amount_commitment: vec![8; 32],
            }],
            outputs: vec![mini_execution::ShieldedOutput {
                public_key: digest.to_vec(),
                amount_commitment: vec![8; 32],
            }],
            fee_micro: 0,
        }
    }
    fn shielded_genesis() -> mini_execution::LedgerChain {
        mini_execution::LedgerChain::genesis_with_shielded_allocations(
            mini_settlement::MININET_NETWORK_ID,
            vec![mini_execution::ShieldedGenesisAllocation {
                output: mini_execution::ShieldedOutput {
                    public_key: vec![7; 32],
                    amount_commitment: vec![8; 32],
                },
                amount_micro: 1_000,
            }],
            &AllowListVerifier { allowed: vec![] },
        )
        .unwrap()
    }
    fn body_with_shielded_spend() -> SettlementBlockBody {
        SettlementBlockBody::default()
            .with_nullifiers(vec![NullifierRecord::new(vec![0x5c; 32], SHIELDED_CLAIM)])
    }

    /// A proposal containing a shielded spend the proposer never verified
    /// (a plain [`apply_block`] header, unconditionally trusting it) is
    /// authentic and structurally fine, but a receiving validator running
    /// [`ConsensusNode::with_claim_verifier`] cannot reproduce its
    /// `state_root` — its own recomputation drops the unverified group.
    /// It must still be prevoted `nil`, exactly like the deterministic-
    /// timestamp cases above, never silently dropped.
    #[test]
    fn a_proposal_with_an_unverifiable_shielded_spend_is_prevoted_nil() {
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let seed = 10 + (((p_idx + 1) % 4) as u8) * 10;
        let receiver_idx = (p_idx + 1) % 4;
        let device = Controller::incept_device_single_from_seeds(
            &fx.signers[receiver_idx].0.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        let mut node = ConsensusNode::new(NodeConfig {
            root: fx.signers[receiver_idx].0.did(),
            device,
            validators: fx.validators.clone(),
            oracle: fx.oracle.clone(),
            body_source: Box::new(|_| body_with_shielded_spend()),
        })
        .with_claim_verifier(Arc::new(AllowListVerifier { allowed: vec![] }));
        node.chain = shielded_genesis();
        let _ = node.start().unwrap();

        // The proposer signs a header trusting the claim unconditionally
        // (plain apply_block) -- exactly what an unverifying proposer does.
        let genesis = shielded_genesis();
        let b = body_with_shielded_spend();
        let next = apply_block_with_verifier(
            genesis.state(),
            &b,
            Some(&AllowListVerifier {
                allowed: vec![SHIELDED_CLAIM],
            }),
        )
        .unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: 1,
            proposer: fx.signers[p_idx].0.did(),
        };
        let (root, device) = &fx.signers[p_idx];
        let proposal = sign_proposal(0, -1, header, b, &root.did(), device);

        let emits = node
            .on_message(ConsensusMessage::Proposal(proposal))
            .unwrap();
        let prevote_target = emits.iter().find_map(|e| match e {
            Emit::Broadcast(ConsensusMessage::Vote(v))
                if v.height == 1 && v.kind == VoteKind::Prevote =>
            {
                Some(v.block_hash)
            }
            _ => None,
        });
        assert_eq!(
            prevote_target,
            Some(crate::round::NIL),
            "a validator that cannot verify a proposal's shielded spend must prevote nil"
        );
    }

    /// The mirror case: the same proposal, but the receiving validator's
    /// verifier approves the claim — it reproduces the proposer's
    /// `state_root` exactly and prevotes the real proposal hash, not nil.
    #[test]
    fn a_proposal_with_a_verifiable_shielded_spend_is_prevoted_normally() {
        let fx = fixture();
        let p_idx = proposer_index(&fx, 1, 0);
        let receiver_idx = (p_idx + 1) % 4;
        let seed = 10 + (receiver_idx as u8) * 10;
        let device = Controller::incept_device_single_from_seeds(
            &fx.signers[receiver_idx].0.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        let mut node = ConsensusNode::new(NodeConfig {
            root: fx.signers[receiver_idx].0.did(),
            device,
            validators: fx.validators.clone(),
            oracle: fx.oracle.clone(),
            body_source: Box::new(|_| body_with_shielded_spend()),
        })
        .with_claim_verifier(Arc::new(AllowListVerifier {
            allowed: vec![SHIELDED_CLAIM],
        }));
        node.chain = shielded_genesis();
        let _ = node.start().unwrap();

        let genesis = shielded_genesis();
        let b = body_with_shielded_spend();
        let next = apply_block_with_verifier(
            genesis.state(),
            &b,
            Some(&AllowListVerifier {
                allowed: vec![SHIELDED_CLAIM],
            }),
        )
        .unwrap();
        let header = BlockHeader {
            height: 1,
            prev_hash: genesis.tip_hash(),
            state_root: next.commitment(),
            body_root: b.hash(),
            timestamp_ms: 1,
            proposer: fx.signers[p_idx].0.did(),
        };
        let proposal_hash = header.hash();
        let (root, device) = &fx.signers[p_idx];
        let proposal = sign_proposal(0, -1, header, b, &root.did(), device);

        let emits = node
            .on_message(ConsensusMessage::Proposal(proposal))
            .unwrap();
        let prevote_target = emits.iter().find_map(|e| match e {
            Emit::Broadcast(ConsensusMessage::Vote(v))
                if v.height == 1 && v.kind == VoteKind::Prevote =>
            {
                Some(v.block_hash)
            }
            _ => None,
        });
        assert_eq!(
            prevote_target,
            Some(proposal_hash),
            "a validator that can verify the shielded spend must prevote the real proposal"
        );
    }
}
