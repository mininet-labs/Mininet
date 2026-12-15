# Catch-up freshness without a single-peer lockout, and anonymous evidence delivery (D-0773)

Founder direction (D-0770 items 4 and 6): do not lock a node out because only
one validator is reachable; deliver claim evidence in the way that keeps the most
privacy and anonymity. This note records what was built and what was not.

## 1. What "fresh" can and cannot mean

A sync response is verified against the node's **pinned** validator set: every
block must carry a quorum certificate from that set, and the resulting state must
match the header's state root. So a lying peer can make a node **stale** (leave
out newer blocks) but never **wrong**. Freshness, "there is nothing newer", cannot
be proven by any single peer, because a peer can always omit. The only things that
make a node fresh are several independent sources or live traffic it can verify.

The first version (D-0730) therefore required confirmations from at least `f + 1`
distinct roots before a round could start, which is safe but locks a node out when
fewer validators are reachable (for example one, in a four-validator set). The
Founder rejected that trade-off. Starting at a stale height is **safe**: finality
needs a quorum certificate, and honest validators that have already finalized a
height do not vote on it again, so a stale node's votes are simply ignored; it can
cost liveness, never safety.

## 2. What was built

- **Degraded catch-up (`StartupSync::allow_degraded`, default on).** Once at least
  one peer has served data this node verified, and full confirmation is not
  reachable, catch-up may finish after `degraded_after` instead of failing. The
  result is reported, never hidden: `NodeRunner::catch_up_outcome()` is
  `Confirmed { confirmations }` or `Degraded { confirmations, required }`. A peer
  that is silent, unavailable, wrong-network or serves a bad QC never becomes a
  verified source, so degraded mode cannot be used to skip catch-up. `false`
  restores the strict behaviour.
- **Self-repair during the run.** `ConsensusNode::authenticated_participation`
  is a pure check that names the author and height of a signed proposal or vote
  (designated proposer for a proposal; pinned-set root with a valid delegated
  device signature for a vote). When the delivering peer relays an authenticated
  message for a height above the node's, the runner asks **that peer** for the
  blocks and applies only what the node's own state-sync verification accepts,
  one request at a time, paced (250 ms), bounded by `max_attempts`, and a peer
  whose answer fails verification is not asked again this run. A node that was
  deliberately started stale now catches up by itself and finalizes with the
  quorum, bit for bit (`a_node_that_starts_stale_repairs_itself_by_resyncing_...`;
  with the re-sync disabled that test stalls and fails).

## 3. Claim evidence delivery

The node reads each claim's evidence from `<claim id>.claim` files in an operator
directory and verifies them through the separate `mini-claim-verify` process. The
decision is to keep it that way and to **deliver the files by content id over the
anonymous swarm path (D-0720)**, not to give the node a network evidence fetcher:

- evidence is public ciphertext of a claim that is itself anonymous (ring
  signature, stealth outputs), so the content id is the only thing a host learns;
- fetching with `mini swarm fetch` uses a fresh isolated SOCKS5 circuit per piece
  request, verifies every piece's hash, tolerates withheld or corrupt pieces and
  reassembles only after authentication, so no host or observer links a validator
  to the set of claims it wants beyond the request pattern;
- the node stays free of networking code for evidence and links no value crate.

**Not built:** automatic pull (the operator or a small script runs the fetch into
the evidence directory); padding or batching of evidence requests to blunt
size and timing patterns; a gossip carrier for evidence that never names the
requester. Nothing was run against a real Tor or Tails.

## 4. Limits stated

Degraded mode starts a round on possibly stale state, which can waste a round and
delay the node until the mid-run repair fires; a Byzantine validator that
authenticates at a high height can make the node issue a bounded number of sync
requests to the peer that delivered it, which a peer's own sync rate limit and the
node's attempt bound contain. A node that is the only one reachable and has not
seen any higher authenticated traffic will start on whatever that one peer served.
Nothing here is audited.
