# Validator admission and checkpoint trust: what a client believes, and what is missing

**Status:** analysis only (pilot milestone 2, D-0765). It implements nothing and
decides no policy; it records what the code does today, what it assumes, what
is unstated, and the options for the Founder. Statements are grounded in the
cited source at this commit. "Unstated" means the repository does not say.
Nothing here is audited and real value stays NO-GO (D-0037, D-0047).

## 1. What a fresh client trusts today, and why

A fresh client (a `mini-chain-node` follower, or a `ConsensusNode` started by a
host) believes exactly one thing it did not verify itself: **a pinned validator
set and the public KELs behind it**.

- `crates/mini-chain-node/src/lib.rs`, `Trust::load`: reads `validators.txt`
  (one `did:mini` root per line) and `kels/*.kel` from an operator-supplied
  directory, builds `ValidatorSet::new(roots)` and a KEL directory. The module
  docs say it plainly: "Whoever writes the trust directory chooses which
  quorum the follower believes", and "The static validator set and the KELs
  behind it are an operator-supplied trust root that is read once at start:
  there is no validator-set epoch change, no KEL freshness or revocation
  tracking (invariant M3's stale-KEL gap is unchanged) and no
  weak-subjectivity or long-range defence."
- Everything else is verified locally. `ConsensusNode::apply_state_sync`
  (`crates/mini-consensus/src/node.rs`) re-verifies every `>2/3` quorum
  certificate with `mini_chain::verify_finality` against *its own* pinned set
  and KEL oracle, and re-executes every block body so the state commitment is
  recomputed, not believed. A snapshot is accepted only after its QC and state
  commitment verify against that same pinned data. The serving peer supplies
  bytes, never trust.
- Genesis is also trusted configuration: `LedgerChain::genesis*` is chosen by
  the host (shielded genesis allocations are verified by the configured
  verifier, but *which* genesis is canonical is not proven by anything in the
  protocol). `ConsensusArchive`-backed nodes start from the default genesis
  only.
- The new dynamic mesh (D-0730) adds the same posture at the network layer:
  admission requires a validator attestation for a root in the *pinned* set,
  and startup catch-up needs confirmations from at least `max(configured,
  f + 1)` distinct pinned roots, `f = (n - 1) / 3`
  (`StartupSync::required_confirmations`). That is a freshness rule against a
  single lying peer, not a replacement for the pinned set.

Why it is this way: the identity layer is ledger-independent (SPEC-01 G8), and
no on-chain mechanism yet exists to change the set (`ValidatorSet::excluding`
computes a set; nothing adopts it, D-0460). A pinned set is the smallest
construction that makes safety checkable offline.

## 2. What is missing for a client returning after a long absence

All of these are named gaps in the source, not new findings:

1. **Validator-set transitions and epochs.** There is no epoch counter, no
   authenticated set change, and no rule for which set certified which height.
   `validator_channel.rs` says membership freshness "is the caller's own
   responsibility". `net.rs` calls dynamic membership epochs a "host duty".
2. **Checkpoints.** `ConsensusSnapshot` is QC-bound, but "bound" is to the
   *pinned* set. A client returning after years holding a set that has since
   rotated would reject genuine history, and one holding an old set would
   accept anything an old (since-retired or compromised) quorum signed.
3. **Weak subjectivity / long-range.** `lib.rs` lists "long-range/weak-
   subjectivity rules" as separate work. With a static set there is no
   unbonding concept at all (Mininet has no stake, D-0460), so the usual
   proof-of-stake window argument does not transfer; the analogue is "how old
   may a trust directory be before it must be re-confirmed", and **that bound
   is unstated**.
4. **KEL freshness (invariant M3).** A stale validator KEL (a revoked
   validator device still believed current) is an acknowledged open gap
   (`validator_channel.rs`: "No revocation check beyond the KEL a caller
   already has").
5. **Peer selection and eclipse.** The follower is "one peer at a time, no
   retry across peers"; the mesh catch-up uses distinct pinned roots but a
   node whose every peer is Byzantine is eclipsed (D-0730 limits).
6. **A returning client's own rollback anchor.** The follower's head record
   detects a truncated or older archive *alone*; "nothing external anchors
   the head".

## 3. The assumptions behind each safety and liveness claim

| Claim | Assumption | Where stated | Status |
|---|---|---|---|
| Never two conflicting finalized blocks at one height | Strictly more than 2/3 of the validator set (`floor(2n/3)+1`) signs, and fewer than 1/3 are Byzantine; each root counts once | `ValidatorSet::quorum_threshold`; Tendermint locking in `round.rs`; `lib.rs`: "Safety ... is implemented in full via Tendermint locking" | The `f < n/3` assumption is the standard one and is implied by the threshold, but **no document states the Byzantine bound in terms of identity roots** or who may control them |
| A double-signer cannot manufacture a quorum | One root is counted at most once per slot at every layer | `evidence.rs` module docs (P2) | Stated and tested |
| A round eventually decides | Partial synchrony: after some unknown time messages arrive within a bound; timeouts widen with the round (`TIMEOUT_BASE` times `round + 1`) | `net.rs` (the Tendermint liveness knob) | **The synchrony model is not named anywhere**; only the mechanism is |
| A follower never accepts a state no pinned quorum certified | The pinned set and KELs are the genuine ones and still current | `mini-chain-node/src/lib.rs` docs | Stated, with the freshness gap above |
| Catch-up cannot be satisfied by one liar | At most `f` of the pinned validators are Byzantine, so `f + 1` distinct confirmers include an honest one | D-0730 | New; a node that is wrong about *which* set is pinned is not helped |
| Equal weight per identity root | Each root is one vote | `INVARIANTS.md` V1, P1 | Frozen. **Not** one human, one vote |
| Network timing for evidence and relay | None; dedup-flood relay with no retransmission | D-0730 limits | Stated as a limit, not a bound |

## 4. The capture-of-electorate risk

The case study names this risk, and it is real in the code as written. The
validator set is a list of identity roots, each with equal weight. The
temporary limitation at the top of `docs/INVARIANTS.md` says that every
"verified identity" in the tree is a verified identity **root**, not a
verified human, and that "Nothing currently prevents one human from
controlling multiple roots except cost", with the cost question open
(roadmap #18). Combined with equal weight and a quorum of `floor(2n/3)+1`:

- Whoever can admit roots to the pinned set (today: whoever writes the trust
  directory) controls the electorate. There is no in-protocol admission rule
  to capture, because there is no in-protocol admission rule.
- If admission is later opened (through governance or a QC-finalized
  transition), an actor who can mint cheap roots can reach `> 1/3` to stop
  finality or `> 2/3` to rewrite the future set. Equal weight per root removes
  the wealth lever (P1, Directive 16) but exposes exactly this Sybil lever,
  because root creation is not scarce.
- The defences available are not cryptographic: a high cost per admitted root
  (personhood, #18), a slow and reviewable admission process, and a quorum
  that is deliberately small and known at first. None is implemented; the
  founder-guarded bootstrap phase is the current stand-in (governance records
  under `governance/`).

## 5. Options, with trade-offs

**Option 1: pinned genesis plus signed checkpoints.** The client pins a
genesis hash and a set; new checkpoints (height, state commitment, set hash)
are signed by the current quorum and distributed out of band or by gossip.
*For:* a returning client needs one fresh checkpoint rather than the whole set
history; reuses `ConsensusSnapshot`'s QC binding. *Against:* a checkpoint is
only as trustworthy as the set that signed it, so a client holding a very old
set still cannot judge it; adds a checkpoint distribution channel to attack.

**Option 2: social checkpoint (weak subjectivity by human confirmation).** A
returning client obtains a recent trust directory (validator list, KELs,
a recent checkpoint hash) from sources it chooses, for example two friends or
a published, widely mirrored value, and pins it. *For:* honest about what
cannot be proven; simple to build and to explain; no new crypto. *Against:*
depends on human choice and on the user's sources being independent; a
phishing and social-engineering surface; ties safety to a freshness bound
(how old may a directory be) that is currently unstated.

**Option 3: set transitions through QC-finalized blocks.** A block carries a
set change (and, per the D-0730 recommendation, may carry an
`EquivocationProof`); the change takes effect at a stated height and the
*previous* set's quorum certifies it, so any client holding any earlier set
can follow a chain of transitions (each certified by the set before it).
*For:* the only option that lets a client with an old set catch up without a
human, and the same mechanism could adopt a proven exclusion. *Against:* it
changes what the protocol is (epochs, activation delay, re-admission,
downgrade and long-range handling) and touches Tier-F ground (V1, P2
interplay), so it needs the lawful amendment path and a Decision of its own;
it still needs a trusted starting set, so it composes with Options 1 or 2
rather than replacing them; and a transition rule is exactly where
capture-of-electorate (section 4) would be attacked.

**Recommendation (for the Founder to accept or reject).** Do not build
anything for the three-phone pilot beyond what exists: the pilot is a small,
known quorum under founder-guarded bootstrap and a pinned directory is
honest. For the open test-money stage, pair **Option 2 now** (a documented,
dated, human-confirmed trust directory with a stated maximum age) with
**Option 3 designed, reviewed and not yet implemented**, and treat Option 1 as
an optimization of Option 3's output. Make "maximum trust-directory age" and
"who may admit a root" explicit written policy before any real-value
discussion. This is a recommendation about sequencing, not a design.

## 6. Questions for the Founder

1. Who writes the trust directory for each pilot stage, and who may change it?
2. What is the maximum age of a trust directory a returning client may accept
   (the weak-subjectivity window), and how is it communicated to the user?
3. Is a validator-set change a protocol operation (a QC-finalized block) or a
   governance operation outside the protocol, and who decides re-admission of
   an excluded root?
4. Which synchrony and Byzantine-fraction assumptions are officially claimed,
   and in what words, given that quorums count identity roots and not humans?
5. What is the minimum cost or evidence for a root to be admitted to the
   validator set before personhood (#18) exists?
6. Is genesis a hash the user is expected to verify, and against what?

## 7. What is not proven

This document reads source and prior documents. It does not model an
adversary, measure a network, or prove any liveness property. The Byzantine
and timing assumptions in section 3 are the standard ones the algorithms need;
the repository does not itself prove they hold for Mininet's population.

## 8. Status update (D-0779)

Option 1 (pinned genesis plus signed checkpoints, with a weak-subjectivity window)
is now implemented as `mini-chain::checkpoint` and the optional `checkpoints.txt`
in `mini-chain-node`'s trust directory. It anchors a returning node and refuses
stale, replayed, wrong-network, forged, sub-threshold and conflicting checkpoints;
it does not move the head, distribute checkpoints or admit anyone. Option 3
(set transitions in QC-finalized blocks) remains design-only. Questions 1 and 2 of
section 6 are still open; the window defaults are placeholders.
