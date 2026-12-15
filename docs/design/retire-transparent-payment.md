# Retiring the transparent payment path (roadmap R3, D-0710)

Status: **implemented** (D-0710 final, D-0711..D-0714). This began as the survey
and migration design written before any code changed, so the migration could be
done crate by crate against a written inventory and each stop condition judged
on evidence; sections 7 and 8 below now record what was actually done.

Founder direction (2026-12-09, given in chat; task authorization, not protocol
authority): delete the transparent path outright, with no deprecation period,
because Mininet follows Monero's privacy model and privacy must not be opt-in
(D-0451). Real-value release stays NO-GO (D-0037, D-0047).

## 1. What "the transparent path" is

`mini_settlement::PaymentClaim` (and its V2 sibling `PaymentClaimV2`) is a
signed promise with a stable payer key, a stable payee key, a cleartext
`amount_micro`, and a per-payer `sequence`. Settlement state is keyed on
`(payer, sequence)`. Every claim therefore appends to a public transaction
graph, which is the property D-0451 rules out.

`mini-private-payment` already provides the replacement: a claim that hides
payer, payee and amount, is keyed on key images, and balances `Σ inputs =
Σ outputs + fee` in zero knowledge (R4). R5 gave it a chain-backed ledger view,
and `mini-execution` already finalizes `(key_image, claim_digest)` records with
the same first-wins discipline.

## 2. Survey: every use, by crate

Counts are for the whole workspace at `origin/main` 6698d09. "Real" means code
that constructs, verifies, stores or settles a transparent claim, as opposed to
a doc comment or a forbidden-name list.

| Crate | Real use | Notes |
|---|---|---|
| `mini-settlement` | Defines it: `claim.rs`, `claim_v2.rs`, `reconcile.rs`, `ledger.rs` (`CanonicalLedgerView`, `InMemoryLedgerView`), `watcher.rs` (`ClaimWatcher`, keyed on payer and sequence) | Also holds `state.rs` (`SettlementState`, `WalletLabel`), `CanonicalRejection`, `MININET_NETWORK_ID`, `credit_permit`, `credit_journal` |
| `mini-private-payment` | Reads only `SettlementState` and `CanonicalRejection` | Keeps `mini-settlement` as a dependency for the shared vocabulary |
| `mini-execution` | Heavy. `SettlementBlockBody::claims`, `LedgerState` (`finalized`, `rejected`, `balances`, `allocated_circulating`), `apply_one_claim`, `PaymentAdmissionPool`, `impl CanonicalLedgerView for LedgerState`, snapshot encoding of all of it | The shielded half (`nullifiers`, `ShieldedLedger`) already sits beside it |
| `mini-consensus` | `wire.rs` encodes and decodes the claim list; `catchup`, `node`, `state_sync` tests and fixtures build bodies from signed claims | **The wire does not carry `nullifiers` today**: `encode_body` writes claims and monetary epochs only, so a shielded spend cannot cross the networked consensus yet |
| `mini-chain-node` | `Follower::claim_view` reads `finalized_sequence`/`finalized_claim_digest`; `devnet_main` signs a claim per block | The just-merged follower that syncs ledger state |
| `mini-cli` | `seed.rs`: paid fetch takes `--payment-claim`, verifies the signature, checks amount/payee/network/validity against the quote, and reserves the `(network, payer, sequence)` slot; `tests/seed_network.rs` signs claims | CI forbids `mini-cli` from linking `mini-private-payment`, `mini-shielded-verify`, `mini-v3-wallet` (value stack is spawned, not linked) |
| `mini-selftest` | `checks.rs`: two settlement checks that sign and tamper a claim | Coverage rows name them |
| `mini-engagement` | `Engagement::escrow_claim: PaymentClaim`; `canonical_completion_status` calls `reconcile` over a `CanonicalLedgerView`; `released_micromini` is bounded by the claim's cleartext amount | Leaf; reverse deps are `mini-attest`, `mini-contribution` |
| `mini-contribution` | `settle_completed_engagement` signs one `PaymentClaim` per payee share | Leaf |
| `mini-attest` | Tier-0 receipts and reviews bind `claim_digest(escrow_claim)` and read a `CanonicalLedgerView` | Leaf |
| `mini-airdrop-treasury` | `payout_journal.rs`: crash-safe journal of a pending `PaymentClaim`, resolved by `finalized_claim_digest` | Leaf. `mini-airdrop` itself never builds a claim (doc references only) |
| `mini-economy` | Uses only `credit_permit` (offline credit receivables) | Not a `PaymentClaim` consumer |
| `mini-dtn`, `mini-pq-anchor`, `mini-chain`, `mini-airdrop`, `mini-resource-pricing`, `mini-econ-sim`, `mini-desktop`, `mini-chain-observer` | Doc comments, a forbidden-name list or a crate map only | `mini-econ-sim` has no settlement dependency at all |
| `mini-bounty`, `mini-beta`, `mini-beta-exec`, `mini-beta-grants` | None. The beta crates assert in `dependency_wall.rs` that they do **not** depend on `mini-settlement` | Untouched, as instructed. `mini-bounty` never used `PaymentClaim` |

The roadmap names `mini-contribution`, `mini-engagement`, `mini-bounty`,
`mini-execution` and `mini-chain`. The survey corrects that list: `mini-bounty`
and `mini-chain` do not settle through `PaymentClaim` (the latter has one doc
reference), while `mini-consensus`, `mini-chain-node`, `mini-cli`,
`mini-selftest`, `mini-attest` and `mini-airdrop-treasury` do.

## 3. Verification that no real value exists

- Real-value release is NO-GO (D-0037, D-0047): no external cryptography audit
  has closed (#72, #93) and no release gate has passed.
- No genesis file, deployment manifest or persisted ledger with value exists in
  the tree. A search for the transparent funding constructors
  (`with_genesis_balances`, `genesis_with_balances`) finds them only inside test
  code; no binary or library path funds a transparent account, so
  `mini-chain-node`'s devnet claims land on zero balances and are rejected as
  unaffordable. `mini-cli`'s seed journal (`seed-payment-claims/`) stores
  tester-signed claims under a tester's own home directory.
- `mini-chain-node` and `mini-consensus` are tested protocol slices, not a
  deployed network (R8 is still `active`; peers are supplied, not discovered).
- Consequence: there are no already-settled claims to preserve. Nothing needs a
  migration of balances, a snapshot converter or a compatibility reader.
  Persisted tester artifacts (a `seed-payment-claims/` directory, an old
  execution snapshot) simply stop decoding, and the decision says so.

## 4. Issuance: how value enters a shielded-only ledger

Once `balances` is gone, value can enter the shielded pool in two ways. Both use
primitives that are already in the tree; no new cryptography is introduced.

1. **Genesis.** `LedgerState::with_shielded_genesis` already takes
   `ShieldedGenesisAllocation { output, amount_micro }`. `ClaimVerifier::
   verify_genesis_allocation` checks that the output's commitment equals the
   public amount with **zero blinding**, so the amount is auditable and the
   pool total is the sum of public numbers. This is the Monero coinbase shape: a
   deterministic blinding for an output whose amount is public at creation.
2. **Post-genesis mints (new).** A block body gains a `mints` list. Each entry
   is `ShieldedMint { output, amount_micro }`. Execution applies it only when
   all of these hold:
   - the injected verifier confirms the commitment is the public amount with
     zero blinding (the same check as genesis, exposed as `verify_mint`);
   - `amount_micro` does not exceed `unallocated_circulating`, which grows only
     through a finalized D-0074 monetary epoch or a collected fee;
   - the output key is not already in the pool.
   A mint debits `unallocated_circulating` and credits the shielded pool by the
   same amount, so `verify_supply_conservation` (`shielded pool + unallocated ==
   circulating supply`) holds before and after, and the sum of all public mints
   plus genesis is the audited issuance.

What this answers and what it does not:

- Rewards from `mini-economy`/`mini-reward`, treasury and airdrop payouts all
  enter as mints against finalized issuance, and then move only as private
  claims.
- **Who may mint, and when, is policy and is not decided here.** The mechanism
  bounds a mint by finalized, unallocated issuance and makes it publicly
  auditable; it does not decide Human Share beneficiaries (personhood is
  unsolved, so Human Share stays unallocated and fails closed), vesting
  schedules (P4 stays `partial`; a shielded output cannot carry a vesting
  clock), or which proposer may include a mint. Until a governed rule binds
  mints to epoch grants, mint inclusion is a validator-set decision and the
  decision log records that as an open item rather than closing it.
- A mint reveals its amount and its one-time output key at creation. That is the
  same public-at-creation disclosure Monero's coinbase has, and it is the price
  of keeping supply auditable. After creation the output is indistinguishable
  from any other.
- Fees collected on private claims already flow to `unallocated_circulating`;
  recycling them is the same mint path.

## 5. Frozen-invariant equivalence (stop condition 1)

The rule text of M1, M2 and M3 is not touched. Only the **Enforced by** cells
change, and only after the shielded enforcement is shown to fail when removed.

| Row | Transparent enforcement being deleted | Shielded equivalent (already in tree) | Evidence that fails without it |
|---|---|---|---|
| M1 money does not merge | `mini-settlement` exposes no merge function; `apply_block` drops a conflicting claim whole | `mini_private_payment::reconcile` returns only `RejectedConflict`; `mini-execution::apply_nullifiers` takes a claim's key images **all or nothing** | `shielded_ordering::a_claim_that_overlaps_on_one_input_takes_none_of_them`; `chain_backed::a_partial_overlap_still_loses_against_the_chain`; `account::partial_multi_input_finality_is_an_error_not_money` |
| M2 never final until canonical inclusion; pending/accepted/finalized | `SettlementState`/`WalletLabel`, `LedgerChain` gates state behind a verified QC | The same `SettlementState`/`WalletLabel` (kept in `mini-settlement`), returned by the private `reconcile`; `LedgerChain` is unchanged | `chain_backed::a_payment_the_chain_has_not_seen_is_pending_not_final`; `unity.rs` label assertions; `end_to_end::an_unfinalized_block_is_never_applied`; `canonical_chain*::a_real_qc_finalizes_*` |
| M3 canonical ordering alone decides double-spends | `reconcile` reads `CanonicalLedgerView`; `LedgerState` first-wins on `(payer, sequence)`; two nodes converge | `reconcile` reads `PrivateLedgerView`; `LedgerState` first-wins on key image; same QC-gated chain | `shielded_ordering::the_first_claim_to_take_a_key_image_keeps_it_permanently`; `canonical_chain_v3::t03_two_valid_claims_spending_one_output_finalize_at_most_once_in_either_order`; `chain_backed::the_loser_of_a_real_double_spend_is_rejected_by_the_chains_answer` |

Two gaps in that table are closed as part of the code stage rather than assumed:

- The convergence property ("two independent chains fed the same finalized
  blocks reach identical state") is proven today only with a transparent body
  (`end_to_end::two_independent_chains_...`). It must be ported to a shielded
  body, with a test verifier, before the transparent test is deleted.
- Each cited test is to be run against a deliberately broken enforcement
  (first-wins removed, all-or-nothing removed, QC gate removed) and shown to
  fail, with the result recorded in the code-stage PR. A citation that has not
  been seen failing is not evidence.

If any row cannot be shown, the code that enforces it is **not** deleted and the
migration stops there.

Other Tier-F rows read: P1 (section 6), P4 (unchanged, `partial`), X1/P5
(unchanged; disclosure stays a party's choice, D-0451/D-0458).

## 6. Voice/value wall (stop condition 2)

The wall's rule is: no dependency **edge** between value crates (`mini-value`,
`mini-bounty`, `mini-treasury`) and governance/review crates (`mini-forge`,
`mini-chain` voting), in either direction, and CI additionally asserts that
`mini-cli`, `mini-selftest`, `mini-desktop`, `mini-app-service` and others do
not link both layers, and that none of `mini-cli`/`mini-selftest`/`mini-desktop`/
`mini-app-service` links `mini-private-payment`, `mini-shielded-verify`,
`mini-claim-transport`, `mini-payment-intent` or `mini-v3-wallet`.

Design rules that keep it true:

- `mini-execution`, `mini-consensus` and `mini-chain-node` migrate **without**
  gaining a `mini-private-payment` edge. They already meet shielded spends
  through opaque `NullifierRecord` and the injected `ClaimVerifier`; the same
  seam carries mints (`verify_mint`). `mini-shielded-verify` remains the single
  bridge crate that links both sides, as it does today.
- The leaf crates (`mini-engagement`, `mini-contribution`, `mini-attest`,
  `mini-airdrop-treasury`) are not asked to link `mini-private-payment` to
  *build* claims. They carry only opaque, typed settlement references (an
  amount in the parties' agreed terms, a claim digest, key images) and read
  finality through a narrow view trait. Wallets build the claims. This keeps
  `mini-contribution -> mini-execution -> mini-chain` from also reaching
  `mini-value`.
- `mini-cli` must not link the value stack. Paid seeding therefore cannot
  verify a private claim in-process; it spawns `mini-v3-wallet` as `mini v3`
  already does.

`cargo tree` for each changed crate and the CI wall step are re-run in every
code PR. If a design needs a forbidden edge, that part stops.

## 7. Migration design, crate by crate

Planned order is leaves first, root last, so every PR is green on its own and
`mini-settlement` is trimmed only when nothing names the deleted types.

1. **Execution core (additive).** Add `mints` to `SettlementBlockBody`,
   `ClaimVerifier::verify_mint`, `apply_mints`, snapshot/commitment coverage,
   and a shielded convergence test. Encode `nullifiers` and `mints` in the
   consensus wire (today they are dropped on the wire). No deletion yet.
2. **Leaves.** `mini-engagement` replaces `escrow_claim: PaymentClaim` with an
   `EscrowTerms` (network id, amount, validity, and a settlement reference);
   `reconcile` is replaced by a `FinalityView` over key images and claim
   digests. `mini-contribution::settle_completed_engagement` returns payment
   *instructions* (payee, amount) for a wallet to turn into private claims,
   instead of signing claims. `mini-attest` binds the settlement digest it is
   given. `mini-airdrop-treasury::PayoutJournal` journals an opaque,
   already-built private claim (wire bytes, digest, key images) and resolves it
   through a key-image view.
3. **Chain stack.** Delete `claims`, `finalized`, `rejected`, `balances`,
   `PaymentAdmissionPool`, and `impl CanonicalLedgerView for LedgerState` from
   `mini-execution`; bump snapshot and body-hash domains. Update
   `mini-consensus` wire, tests and fixtures, and `mini-chain-node` (`claim_view`
   became a key-image lookup; the devnet funds a shielded genesis). As built, the
   follower verifies through a spawned `mini-claim-verify` process, because a node that
   links neither value nor bridge crates has no other way to check a spend (D-0713).
4. **CLI and diagnostics.** (Implemented.) `mini seed fetch --payment-claim` pays
   with a V3 claim file verified by spawning `mini-v3-wallet claim inspect`; the
   provider's own wallet recognises the payment and reports the amount, and replay
   protection reserves key images. `mini-selftest` replaces the
   two settlement checks with a delegated value-layer check (the value layer
   already runs in `mini-value-selftest`), and the coverage rows are updated.
5. **Root.** Delete `PaymentClaim`, `PaymentClaimV2`, `ChainAnchorV2`, their
   signing/verification/digest functions, `reconcile`, `reconcile_v2`,
   `evaluate_local_acceptance*`, `LocalAcceptancePolicy`, `CanonicalLedgerView`,
   `InMemoryLedgerView`, `ClaimWatcher` from `mini-settlement`. **Kept:**
   `SettlementState`, `WalletLabel`, the `CanonicalRejection` reasons the
   shielded path uses, `SettlementError`, `MININET_NETWORK_ID`, `credit_permit`,
   `credit_journal`.

Roadmap R3's exit criterion ("the crates settle only through
`mini-private-payment`") is met only when step 5 lands with steps 1-4. Until
then R3 stays `ready`/`active` and says what is left.

## 8. What remains transparent, and why

- **`credit_permit`/`credit_journal` (offline credit receivables).** A signed
  credit permit names a stable issuer key and a cleartext limit. It is not a
  `PaymentClaim` and does not move value: M2/M3 treat it as a receivable that
  must be redeemed through the ledger. It is kept, flagged as a transparent
  artifact, and is a follow-up for the same privacy argument.
- **The mint amount and one-time key** are public at creation (section 4).
- **The fee, input count and output count** of a private claim are public (R4's
  stated limits, unchanged).
- **Genesis amounts** are public by construction.

## 9. Honest limits

Unaudited. The shielded path's construction is standard RingCT and this
implementation of it is still gated behind the external audit (R12, #72, #93).
Deleting the transparent path removes a code path; it does not make the private
path audited, and it does not make the chain a deployed network. Real value
remains NO-GO.

## 10. Mutation evidence (final tree, run during D-0714)

Each enforcement was deliberately broken, the named crates' tests run with
`--no-fail-fast`, and the source restored. Every row failed as listed; a
citation that has not been seen failing is not evidence.

| Row | Break | Tests that failed |
|---|---|---|
| M3 | first-wins removed in `apply_nullifiers` | 7: `a_claim_that_overlaps_on_one_input_takes_none_of_them`, `a_qc_cannot_be_reused_for_different_body_bytes_...`, `a_shielded_double_spend_resolves_to_exactly_one_winner_through_real_blocks`, `a_verified_conflicting_group_cannot_steal_a_finalized_key_image`, `the_finalized_map_is_the_one_the_shielded_side_expects`, `the_first_claim_to_take_a_key_image_keeps_it_permanently`, `the_same_holds_when_the_collision_arrives_in_a_later_block` |
| M1 | all-or-nothing relaxed to any | 4: the overlap, double-spend, finalized-map and later-block tests |
| M2 | QC gate removed in `LedgerChain` | 2: `an_unfinalized_shielded_block_is_never_applied`, `a_mint_cannot_bypass_finality_either` |
| M3 | shared rule ignores a conflict | 8 across `mini-settlement`, `mini-private-payment`, `mini-engagement` |
| M2 | shared rule treats pending as final | 15 across the same crates |
| M1 | shared rule turns partial finalization into money | 2: `a_view_that_finalized_only_some_inputs_is_an_error_not_money`, `partial_multi_input_finality_is_an_error_not_money` |



## 11. Update (D-0772): mints are authorized by allocation keys

Section 4 left "who may mint" as a validator-set decision. The Founder answered
(D-0770): issuance is epoch-based and bound to allocations, so no proposer can
place unallocated issuance at a key of its choosing, and the recipient of every
mint stays a one-time stealth key. Built as follows.

- **Standing allowance.** The pinned genesis configures zero or more
  `MintAllocation { key, per_epoch_micro }` (`mint-allowance KEYHEX N` lines in
  `genesis.txt`). The key is a bare Ed25519 key unrelated to any identity root.
  With none configured no mint is ever accepted.
- **Unlock.** A mint carries `MintUnlock { allocation_key, epoch, signature }`,
  the key's signature over a typed `MintUnlockRequest` (network, key, period,
  amount, output key, output commitment). The signature binds the exact output
  and amount, so a proposer that sees a mint cannot redirect or inflate it.
- **Periods.** Period 0 is the genesis period; period n + 1 opens when monetary
  epoch n is finalized, so an allowance accrues once per epoch (weekly or
  monthly: `SettlementCadence::weekly` / `monthly`) and cannot be drawn ahead of
  it. Within a period the allocation may unlock up to `per_epoch_micro`,
  across blocks, remembered in snapshots.
- **Still bounded by supply.** Every mint also remains bounded by finalized,
  unallocated issuance and by the public-amount, zero-blinding commitment check
  that the separate verifier process performs. The unlock is checked by
  execution itself with `mini-crypto`'s Ed25519; no value crate is linked.
- **What it does not do.** It does not decide who the allocation holders are or
  how large the allowances are (network configuration); amounts of mints and
  genesis allocations stay public for supply audit; unlocking reveals which
  allocation key signed, which is a pseudonymous key, not an identity.
