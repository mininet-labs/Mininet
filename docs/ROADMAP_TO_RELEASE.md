# The road to release

**Status: no release date is set, and none should be inferred from this
document.** Most of what remains is not code — it is external audit, legal
review, real hardware, and one open research question nobody has solved. Those
close when an outside party actually does the work, not when engineering
finishes preparing for them. A roadmap that promised a date would be the first
dishonest thing in this repository.

What this document *is*: the single ordered account of what stands between
today and a public release that real people can trust with real money, real
identity, and real speech. Every item says what it is, why it blocks release,
what would actually close it, and who can close it. Nothing here is closed by
writing more Rust unless the "Closed by" line says so.

This file is the detail. The [README](../README.md#the-road-to-release) carries
the summary, and the two are kept consistent by `tools/check_roadmap.py`, which
fails CI if they drift.

## How to read the status marks

| Mark | Meaning |
|---|---|
| `done` | Closed. Cites the D-number or merged PR that closed it. |
| `active` | Being worked now. |
| `ready` | Nothing blocks starting it; nobody has. |
| `blocked` | Waits on another row, named in `Blocked by`. |
| `outside` | **Cannot be closed by this repository.** Needs an auditor, counsel, a researcher, real hardware, or a founder decision. |

`outside` is the important one. Six of the rows below are `outside`, and they
include the largest gate of all. Engineering's job for those is to prepare the
scope package under [`docs/gates/`](gates/) and then stop — never to quietly
downgrade a gate into something code can satisfy.

## Rule for keeping this current

A pull request that advances or closes a roadmap item **updates its row in the
same pull request**, with the D-number or PR that justifies the change. Not
afterwards, not in a follow-up. A roadmap updated in arrears is a roadmap that
describes the past.

`tools/check_roadmap.py` enforces what it can mechanically: every row has a
valid status, every `done` row cites a decision that actually exists in
`docs/DECISION_LOG.md`, every `blocked` row names a row that exists, and the
README's summary counts match this file. It cannot check that a row is
*honest*; that stays a review question.

---

# Phase 1 — Get the tree trustworthy again

Small, unglamorous, and first, because everything downstream is measured by
CI and by the governance validators. While these are red, no other claim in
this repository can be checked cheaply.

### R1 — Governance validator reads data, not commentary · `done`
The exceptions scan counted a commented-out template example as a live
governance exception, turning `governance-policy` on `main` red and
`canonical-governance` red on every open pull request. Also gave that check
its first tests in either direction.
**Closed by:** D-0452 / PR #309, merged 2026-09-04. `governance-policy` on
`main` is green again on the two merge commits since, and the validator suite
passes there (111 tests).

### R2 — A green, meaningful CI baseline on `main` · `done`
A **scheduled** run has now passed end to end on `main`, which is what this
row actually named — push-triggered green was never sufficient, because the
scheduled run is what caught both prior failures days after a merge.
**Closed by:** D-0461. Scheduled `ci` run 860 (2026-09-05 08:22 UTC) passed on
head `01ad0ce`, and every other workflow is green on that same head:
`governance-policy` 734, `reproducibility` 636, `android-ci` 505,
`android-reproducibility` 496, and CodeQL's default-setup "Push on main" 904.
`governance-canonical` has no run on that head **by design** — it triggers on
`pull_request_target`, so it only ever runs against pull requests; it was green
on #313, #314 and #316.
**The surviving exception, recorded rather than tolerated:** `dependency-audit`
reports advisories without gating (D-0441/D-0450). That is a deliberate,
already-decided split — the scanner failing to *run* is a hard failure, while
an advisory against a pinned dependency is a loud warning — and it stays a
warning until this workspace has a triage process for one. R2 is closed with
that exception named, not with it hidden.

---

# Phase 2 — Finish the money layer so it can be audited as one thing

The external cryptography audit (R12) is the single largest gate before any
real value moves. It is worth much more if what it reviews is a *complete*
path rather than a promising set of pieces. These rows exist to make the audit
scope a whole system.

### R3 — Retire the transparent payment path · `done`
`mini_settlement::PaymentClaim` (a stable payer key, a cleartext amount, a
per-payer `sequence` counter) and its V2 sibling were a complete public
transaction graph, and `mini-execution`, `mini-consensus`, `mini-chain-node`,
`mini-cli`, `mini-engagement`, `mini-contribution`, `mini-attest` and
`mini-airdrop-treasury` settled through it. (The row originally named
`mini-bounty` and `mini-chain`; neither ever did.)
**Why it blocked:** D-0451 established that if both a transparent and a private
format exist, *choosing* the private one is itself a signal. Until the
transparent path was gone, privacy was opt-in, and opt-in privacy is privacy for
nobody.
**Founder call (2026-12-09):** delete outright, no deprecation period, because
Mininet follows Monero's privacy model. No live network or persisted real-value
claim exists (real value is NO-GO), so there was nothing to migrate.
**Closed by:** D-0710 (decision, survey, design and what each crate lost or
kept), D-0711 (public-amount zero-blinding mints; shielded records on the
consensus wire), D-0712 (an opaque `SettlementRef` and one shared key-image
reconciliation rule for the coordination crates), D-0713 (shielded-only
execution; the process-boundary verifier a chain follower spawns), D-0714 (the
`mini-settlement` trim and the M1/M2/M3 Enforced-by update). Exit criterion
met: no crate settles through anything but `mini-private-payment`, and a search
of the tree finds no transparent claim type, signing function, balance map or
sequence counter. M1/M2/M3 rule text is unchanged; each shielded enforcement was
seen failing against a deliberately broken version.
**What it did not close:** the offline credit receivables
(`mini_settlement::credit_permit`) are still transparent (a stable issuer key
and a cleartext limit); a mint's amount and one-time key, genesis amounts, and a
claim's fee and input/output counts are public by construction; **who may mint was
open here and is now closed by D-0772** (a mint needs an unlock signed by a
standing allocation key configured in the pinned genesis, bounded per unlock
period, which opens once per finalized monetary epoch; with no allowance
configured, no mint is accepted; the allocation holders themselves and the
epoch cadence remain network configuration for the Founder to set); a follower gets claim evidence as operator-supplied
files, not over the network; and none of it is audited (R12). Real value stays
NO-GO.

### R4 — Fees, change, and multi-output claims · `done`
A private claim now spends up to 16 inputs and creates up to 16 outputs, and
proves `Σ inputs = Σ outputs + fee` without opening a single amount. Change is
an output paying yourself, built by the same code path as any other, so
nothing on the wire says which output was the payment.
**Why it blocked:** R3 cannot happen without it, and a transparent fee attached
to a shielded payment reintroduces exactly the linkable value the shielded
path removes.
**Closed by:** D-0455 — a two-column MLSAG in `mini-value` binding each
pseudo-output commitment to the ring member the signer actually controls, the
balance check in `mini_private_payment::verify`, and the commitment opening
carried in the sealed memo so a received payment is immediately spendable.
Claim format v2; v1 claims do not decode, because a v1 claim proved no
balance.
**What it did not close:** the fee is public, and so are a claim's input and
output counts — each is a fingerprint, stated in the crate docs rather than
papered over. What a fee *should be*, and who collects it, is an economics
decision this makes possible and does not make. The construction is standard
RingCT; this implementation of it is still unaudited and still gated behind
R12.

### R5 — Chain-backed private ledger view · `done`
`PrivateLedgerView` had one implementation — a test double that finalized
whatever it was told to — so no private payment could reach `Finalized` on
anything but its say-so. The chain now finalizes shielded spends and
`reconcile` reads real canonical state.
**Closed by:** D-0457. `mini-execution` finalizes opaque
`(key_image, claim_digest)` records with the transparent path's own
first-wins/M3 discipline, all-or-nothing per claim; `mini-private-payment`'s
`ChainBackedPrivateLedger` adapts any key-image lookup into a
`PrivateLedgerView`. The two crates deliberately do **not** depend on each
other: that edge would have been the first path in this tree from a value
crate to the crate that counts votes (P1, Directive 16).
**What it did not close:** the chain finalizes a key image on a proposer's
say-so. It cannot check that a valid claim produced one — that is the
cryptography it deliberately cannot see — so a Byzantine proposer can burn
an output that is not theirs. The *ordering* is real; the ledger's
*contents* are not yet trustworthy. That validity rule is R8's.

### R6 — Amount disclosure for accounts that choose it · `done`
A view key made income enumerable and left it un-addable. An account can now
publish `(amount, blinding)` openings for chosen outputs, and anyone
recomputes the commitment to check them.
**Closed by:** D-0458. `AmountDisclosure` plus `audit_amounts`, which returns
`AuditedIncome` — the opened total **beside** the count of recognized
payments left unopened — rather than a bare number. Openings are chosen and
no cryptography can force the choice, so a sum reported without that count
would quietly mean "the part they decided to show". Recognition comes from
the view key, so the auditor learns the payment count from cryptography
rather than from the discloser's cooperation, which is what makes a withheld
opening visible.
**What it did not close:** completeness in the direction that matters. A
disclosure covers one account and nothing proves it is the only one its
holder controls. An audit still sees income only — never a balance.

### R7 — Decoy weights fitted to real traffic · `blocked`
`AGE_WEIGHTS` (D-0449) is a legible starting shape, not a distribution fitted
to measured spend ages, because no such traffic exists yet. `MIN_RING_SIZE`
should be revisited on the same evidence.
**Blocked by:** R17 — there is no traffic to fit until something real runs.

---

# Phase 3 — Make the network a network

### R8 — Consensus production gaps · `active`
The consensus slices are tested protocol work, not a production network. Four
named gaps: no state sync for a node that missed a whole height; no slashing
layer; peers are supplied rather than discovered; and `mini_bearer::Channel`'s
handshake is anonymous, so it proves nothing about *which* validator is on the
other end.
**Why it blocks:** each is a liveness or accountability hole that only appears
under real adversarial load.
**The accountability gap is closed by D-0460.** A validator that signs two
conflicting votes at one `(phase, height, round)` now convicts itself:
`EquivocationProof` carries both votes, anyone can check it, and
`ValidatorSet::excluding` computes the set without the offender. The sanction
is exclusion, never an economic penalty — Mininet has no stake, and a penalty
denominated in value would make validator behaviour a function of wealth in
exactly the direction P1 and Directive 16 forbid. **What that did not
close:** nothing *detects* equivocation without vote gossip, nothing ejects
automatically (adopting an exclusion is a governance action, or fabricating a
removal becomes the attack), and only double-voting is covered — silence,
censorship and invalid proposals are not self-proving in the same way.
**The peer-discovery gap is closed by D-0462.**
`mini-consensus::discovery::pex_over_tcp`/`serve_pex_over_tcp` carry
`mini-net`'s already-tested PEX logic over the same anonymous, encrypted
`mini_bearer::Channel` handshake `catch_up_over_tcp`/`state_sync_over_tcp`
already use, so a node can learn peers it was never handed, with no
directory server.
**The validator-authenticated-handshake gap is closed by D-0463.**
`mini_consensus::validator_channel` lets a validator device sign
`mini_bearer::Channel::channel_binding` with an already-delegated,
`VOTE`-capable key — the same construction `mini-presence` already uses for
device co-presence, no new cryptography — so a caller can learn *which*
validator is on the other end of an already-established channel.
**The state-sync gap was already substantially closed by D-0207's**
catch-up/state-sync primitives: QC-bound exact execution snapshots, a local
journaled archive, bounded recent history, and encrypted snapshot-plus-suffix
transfer.
**What the four did not do on their own, and what D-0730 now wires (opt-in):**
`net::TcpMesh::establish` and `establish_topology` are unchanged and still need
one agreed, fully-resolved address list. D-0730 adds `mini_consensus::mesh`
(`DynamicMesh`, `NodeRunner`), an opt-in alternative that starts from a
bootstrap list: every link runs the D-0463 attestation and is admitted only for
a pinned validator (fail closed); topology grows from PEX and announced
addresses with a lower-id-dials rule and bounded tables, dial rates and
handshakes; a node runs bounded, verified, fail-closed state-sync catch-up
before it takes part in a round; and detected double-votes become
self-verifying `EquivocationProof`s that are verified, deduplicated and
gossiped. **Adopting an exclusion is still not automatic:** the default
`RecordOnly` policy excludes nobody, a caller policy can at most stop feeding
an offender's votes to the local node, and the validator-set change itself
(recommended: a QC-finalized block carrying the proof) is a governance and
Tier-F matter left to the Founder. Loopback-tested, unaudited; no mid-run
re-sync, no retransmission, pinned static set.
**R8 remains active.** These primitives and the D-0730 wiring do not close deployed admission,
freshness, recovery and accountability requirements. PR #332 follow-up makes
shielded verification fail closed: a missing verifier rejects a shielded body.
Verification checks canonical key/commitment membership and applies outputs,
nullifiers and fees atomically. Quorum-backed tests exercise a funded payment,
recipient re-spend and Byzantine invented/rebound inputs. Snapshot replay binds
the configured genesis and independently supplied claim evidence.

A bounded-admission proposal adds local entry, aggregate-wire-byte and per-claim
budgets to `mini-shielded-verify::ClaimEvidencePool`, with atomic admission and
no implicit eviction. This is retained-wire evidence hardening, not a complete
memory bound, persistence, or historical retention/recovery policy.
Evidence gossip, safe historical retention, audited issuance/withdrawal, approved
state migration and external cryptographic review remain open. Validator admission
and weak-device/partition evidence must be assessed separately. The
[current audit matrix](audits/PR332_REMEDIATION_STATUS.md) records the actual
PARTIAL findings; the existence of helpers is not their closure.

### R9 — KEL freshness and witnesses (M3) · `done`
The stale-KEL revocation gap, audit #12 finding F4. A device whose delegation
was revoked can still be accepted by a peer holding an old key event log.
**Why it blocks:** it is a live identity-security hole, not a design question —
revocation that does not propagate is revocation in name only.
**Progress:** `FreshnessPins` (D-0088) closes the replay case for a verifier
that has seen the identity before. Phases 1-3 of
[`docs/design/kel-witness-receipts-and-duplicity-gossip.md`](design/kel-witness-receipts-and-duplicity-gossip.md)
built the receipt types, the witness state machine, duplicity proofs and
`KelAssurance`. **D-0459** closed the hole that made every level above
`Pinned` decorative: the `WitnessPolicy` was caller-supplied, so an attacker
could name witnesses they controlled and earn the strongest assurance level
for a forged branch. It now comes from the identity's own signed KEL.
**More progress:** **D-0464** ships Phase 4's typed receipt-collection
protocol (`did-mini::witness_protocol`) — pure request/response messages
and handlers, no network yet — and extends D-0459's fix to the signing
side: `WitnessJournal::observe_declared` reads the policy from a
submitted KEL's own history rather than accepting one as a parameter, so
`SubmitEventForWitnessingRequest` has no field a forged policy could live
in. **D-0465** ships Phase 6: new crate `mini-witness-service`'s
`PersistentWitnessJournal` gives `WitnessJournal` durable,
crash-recoverable state by replaying accepted observations through
`WitnessJournal::observe_declared` on open, plus an identity-count quota.
**D-0466** ships Phase 5's first slice: `did-mini::gossip`'s
`KelHeadSummary` (a compact, unsigned claim about an identity's current
head) and `compare_head_summaries` (a pure `Agrees`/`Disagreement`/
`Ahead`/`Behind` classification) — resolving a disagreement reuses
D-0464's existing receipt-collection protocol rather than adding a new
fetch type. **D-0467 closes Phase 5's second half and the phase itself:**
`mini_sync::gossip_summary_carrier` wraps a `KelHeadSummary` as an
ordinary object riding the existing MINI/SYNC1 sync protocol — zero new
wire messages — and `compare_gossip_carrier` compares an ingested one
against the receiver's own `KelCache`.
**D-0468** ships Phase 7's first slice: `did-mini::witness_rotation`'s
`WitnessJournal::certify_policy_transition` lets a witness certify, under
its own *old* retained policy generation, that a witness-set-changing
rotation is legitimate — closing the hole where a compromised controller
could otherwise drop every honest witness in one unwitnessed, self-signed
rotation. `verify_policy_transition` checks a threshold of such receipts
against the old policy, reusing Phase 1's `WitnessedEventCertificate`
unchanged.
**D-0471 closes Phase 7's second slice (§17.3):** `verify_witness_rotation`
AND-composes that same old-policy check with a new-policy readiness
threshold — enough new witnesses' own ordinary first receipts for the
same rotation event, checked the same unchanged way. No new receipt type:
a new witness's first observation already signs under the new generation,
so existing Phase 1-4 machinery already produces what §17.3 needs.
**D-0475 closes Phase 7's last slice (§17.4) and the phase itself:**
`verify_dead_witness_recovery` is the deliberately opposite case from
§17.2/§17.3 — it works *without* old-witness cooperation, so a witness
set that has gone permanently dark can never hold an identity hostage.
The controller self-signs a typed `WitnessUnavailabilityAttestation`
while its pre-rotation keys are still current, documenting a
minimum-length unreachability window for a named old witness; the
verifier checks that signature against exactly that prior key state,
requires a caller-set minimum number of distinct attested-unreachable
witnesses, and — unless the recovery retires witnessing outright — still
requires the successor policy's own readiness certificate exactly as
§17.3 already does. This is accountability, not unforgeability, and says
so plainly: nothing can cryptographically prove a third party is
unreachable from outside that party's own cooperation, so the honest
tradeoff is a durable, non-repudiable, historically-anchored controller
claim rather than a stronger guarantee this codebase cannot actually
make. **Closed by D-0740:** both remaining items are built as mechanism
with conservative, opt-in, reversible defaults. `AssurancePolicy` gates one
real authority decision, counting a release attester toward the
independent-attester quorum (`mini_forge::verify_governed_release_gated`),
with typed, explainable refusals; the default is no gate, today's behaviour.
`FalseAttestationProof` (the controller's signed unavailability claim plus
that witness's own receipt inside the claimed window) caps the identity's
assurance at `Direct` and refuses its dead-witness recovery: a loss of
assurance only, never a penalty (D-0460). **Read before treating this as
safe:** every default (gated decision, levels, actions, cap, 1-epoch skew
margin, registry bounds, permanence) was **confirmed by the Founder on
2026-12-09** (D-0740 items 1-11, recorded in D-0770); the gate is opt-in and not yet exposed on
`mini release verify`/`mini installer`; a compromised witness or a leaked
retired key can frame a controller (stated limit, no rebuttal path); the
registry is local; and it is unaudited (D-0047), so the stale-KEL replay
case is still closed only by pins unless a project opts in.

### R10 — BLE and local-radio transport · `outside`
Needs real phone hardware and Kotlin radio wiring. The BLE-first bootstrap
story is central to the "works without infrastructure" claim and is currently
unproven on any physical device.
**Progress (D-0502/D-0503/D-0504/D-0505):** the Kotlin radio wiring named
above is now real code — `BlePeripheralServer`/`BleCentralRadio` (real
`BluetoothGattServer`/`BluetoothGattCallback`/`BluetoothGatt` APIs, multiple
simultaneous connections) and `BleMeshService` (advertises-and-serves
*and* scans-and-connects at once, feeding a shared `mini-mesh` relay so
messages hop across devices that aren't directly in range of each other,
not just pairwise). **What this does not close:** none of it has run on
real phone hardware in this development environment (no JDK/Android SDK,
no radios) — Android CI's `assembleDebug` is the first real compile
check, and the actual gap this row names (proof on physical devices)
stays exactly as open as before. The multi-hop relay *algorithm*
underneath it is separately, fully proven hardware-free (real loopback
TCP sockets, `mini-mesh`'s own tests) — that de-risks the logic, not the
radio.
**Closed by:** the T1–T6 matrix in `docs/gates/hardware-test-protocol.md` run
on real hardware (#97).

### R11 — A client application people can actually use · `ready`
`mini-keystone`'s two-device demo exists, but two physical devices have not
completed the full acceptance path, and the encrypted keystone/range/reward
path is still separate.
**Why it blocks:** a protocol nobody can run is not a released network.
**Closed by:** the acceptance path completed on two real devices, end to end.

---

# Phase 4 — The gates code cannot close

These are the reason there is no date. Each is tracked in
[#99](../../issues/99) with a scope package under [`docs/gates/`](gates/).
**A passing test suite, a founder review, and an AI review do not close any of
them.**

### R12 — External cryptography audit · `outside`
Scope: `mini-value`, `mini-treasury`, `mini-settlement`, `mini-bounty`, and now
`mini-private-payment`. Three founder-overridden AI-authored prototype
constructions (stealth addresses, ring signatures, Bulletproofs) compose into
one object, plus a protocol decoy-sampling rule and a disclosure path.
**Why it blocks:** it gates everything value-bearing (D-0047). A privacy
failure does not announce itself — it produces payments that look private and
are not.
**Closed by:** a real applied-cryptography auditor engaged and signed off
(#72, `docs/gates/crypto-audit-scope.md`). Founder action, at day 0.

### R13 — FROST DKG audit · `outside`
The DKG and resharing are implemented and tested (D-0059/D-0060); the audit is
not done. A DKG bug can permanently expose treasury and bridge keys — not one
transaction, the keys themselves.
**Closed by:** #93, `docs/gates/dkg-audit-scope.md`. Founder action, at day 0.

### R14 — Legal counsel review · `outside`
Contribution rails and treasury, before either touches real funds.
**Closed by:** #96, `docs/gates/legal-review-brief.md`. Founder action, at day 0.

### R15 — Sybil resistance and personhood · `outside`
**The sharpest open question in the project** (#18, #21). Everything today
counts identity roots. An identity root is not a verified human, and nothing
in this repository may ever be described as "one human, one vote" until
SPEC-02 personhood actually lands.
**Why it blocks:** equal-weight-per-root governance is only meaningful if roots
are scarce. Today they are not.
**Closed by:** funded research on the tracks named in D-0075 —
private TLS predicates, sensor provenance, blind uniqueness credentials,
private co-presence diversity, coercion modeling. This is open research, not
engineering debt.

### R16 — Tokenomics validation · `outside`
D-0073/D-0074 are decided and a 576-scenario simulation harness has been run,
but calibration authority is not something this repository can hold.
**Closed by:** a mechanism-design specialist validating the calibration
(#47, #50).

---

# Phase 5 — Release engineering

### R17 — Adversarial testing at real-world scale · `blocked`
**Blocked by:** R8, R11.
Everything above is tested against fixtures and local processes. Nothing has
faced a hostile internet.
**Closed by:** a sustained public test network with results published, however
unflattering.

### R18 — Genesis, validator set, and activation · `blocked`
**Blocked by:** R8, R12.
Nobody has chosen genesis, the initial validator set, activation time, or
release state. D-0443 deliberately left all four out of scope.
**Closed by:** a founder decision recorded as a D-number, with the reasoning
public.

### R19 — Release, install, and rollback on real targets · `ready`
The spine exists end to end (D-0066 Batches 1–5) and
`tools/no_github_outage_demo.sh` proves the lifecycle with GitHub never named.
What has not happened is that path running on real target machines, repeatedly,
including a deliberately broken release rolling itself back.
**Closed by:** the Debian appliance profile (D-0446) exercised on real
hardware, with the rollback path proven under failure.

### R20 — The honest launch statement · `blocked`
**Blocked by:** R12, R13, R14, R15, R16, R17, R18 — every gate whose outcome
the statement has to report. It is written last on purpose: it is an account
of what actually happened, not a plan.
Before release, one document states plainly what is proven, what is audited by
whom, what is still assumed, and what a user is trusting when they install
this. Every "not built", "not audited", "not anonymous" statement in the tree
gets re-checked against reality on that day.
**Why it matters:** the entire project is a bet that honesty is a feature. The
launch statement is where that bet is settled.

---

## What is deliberately *not* on this list

- **Extreme-environment and DTN operation** (#28) — real domain expertise
  needed, explicitly not launch-blocking.
- **Local Wi-Fi data bearer** (#98) — connectivity, not a security signal;
  lower urgency than R10.
- **Automatic recruitment, contributor directories, working-group
  delegations** — coordination conveniences, not release requirements.
- **Anything that would weaken a frozen invariant to ship sooner.** There is
  no row for that and there never will be. If a gate cannot be closed
  honestly, the answer is that the network is not ready, not that the
  invariant was too strict.
