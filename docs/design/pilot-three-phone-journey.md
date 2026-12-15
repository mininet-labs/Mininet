# The three-phone pilot: stage plan, journey, and observer matrix

**Status:** planning and evidence document (pilot milestone 1, D-0761 and
D-0762). It decides no policy. Every factual statement below was checked
against the repository at this commit; where a founder case study made a claim
that the repository does not support, the correction is stated plainly in
section 7. Nothing here is audited, nothing is anonymous, and real value stays
NO-GO (D-0037, D-0047).

The idea being tested: build the first release around a promise that three
people can verify on their own phones. The three people are two friends and
one newcomer who knows nobody and owns no money. The promise is deliberately
small: **a person can join without a sponsor, post, be contacted by consent,
exchange a private message, block a sender, lose a device and come back, and
a payment between two of them reaches one agreed final state or stays pending
and never silently diverges.**

## 1. Stage plan and acceptance evidence

Each stage has the evidence that would let it be called done, and the part of
that evidence that cannot be produced in this environment.

| Stage | What it is | Acceptance evidence | Testable in this environment | Not testable here |
|---|---|---|---|---|
| 1. Three-phone social pilot | Fresh identity, pseudonymous post, contact by consent, private message, block, device loss and recovery, conflicting offline payments | The journey in section 2 passes on three real phones for a week; the offline-payment convergence suite (section 3) passes; every gap in section 2 is either closed or accepted by the Founder in writing | Process-level journey for what the CLI supports; the convergence suite; the inbox-policy simulation | Physical phones, low-end devices, battery drain, intermittent links, OS push delivery, real user comprehension |
| 2. Open test-money network | More participants, test money only, the consensus network running across machines | Multi-machine runs of the consensus mesh with admitted validators (R8 and its follow-ups), follower processes agreeing, a documented failure drill | Loopback and in-process multi-node tests (D-0730 and the existing follower process tests) | Real internet latency and partitions, hostile operators, real churn |
| 3. Abuse and anonymity field trial | Spam, harassment and traffic-analysis pressure on a small real population | Measured unwanted-message and newcomer-first-contact rates under a real flood; an independent traffic-analysis review; the chosen first-contact policy shown to meet the Founder's thresholds on real data | The inbox-policy **simulation** (labelled a simulation, not field evidence) | Real attackers and real newcomers; real Tor and Tails (`not testable here`); any anonymity claim |
| 4. Quantum migration rehearsal | Rehearse hybrid key exchange and ML-DSA identity migration on test identities | A hybrid handshake implemented to FIPS 203 and a KEL hybrid rotation per the existing plan, reviewed independently; a rehearsal that recovers a test identity | Primitive tests and design review only (`docs/design/crypto-and-quantum-inventory.md`) | Anything involving an independent reviewer, or a real CRQC claim |
| 5. Real-value decision | A Founder decision whether any real value may move | The external audit (D-0047, #72, #93) complete; the stage 1-4 evidence accepted; the validator-admission and genesis trust questions answered | None. This is a human governance decision | All of it |

Nothing in stages 1-3 may be presented to participants as private, anonymous,
post-quantum safe or audited.

## 2. The journey as the `mini` CLI actually supports it

`crates/mini-cli/tests/pilot_journey.rs` drives the real `mini` binary, one
process per command, in throwaway homes. The `mini` command set was surveyed
(`crates/mini-cli/src/cli.rs`): it has `identity init|show`, `kel
export|inspect|trust|freshness`, repository and review commands, `intake`
(including `publish-post`), `sync`, `swarm`, `v3` (a launcher for the separate
wallet binary), and the BETA coordination commands. It has no contact,
message, block or recovery subcommand.

| Journey step | Status | Evidence |
|---|---|---|
| Fresh identity, **no sponsor** | **Works.** `mini identity init` takes no sponsor, invite, balance or network. A repeat `init` is refused and the identity is stable across processes. The seed file is owner-only on Unix. | `a_fresh_identity_joins_without_a_sponsor_and_is_stable_across_processes` |
| Publish a post | **Works through the intake bridge only.** `intake add`, `advance`, `publish-post` produces a signed `mini-social` post. It is authored by the home identity, so it is **not a pseudonymous post**; nothing in this path derives a pairwise or independent persona. The identity's secret seeds appear nowhere in the store. | `a_published_post_reaches_the_store_and_no_secret_does` |
| Contact grant (consent to be contacted) | **Closed in D-0780 (files only): `mini contact card|grant|accept|list|revoke`, sealed to one-time prekeys; no relay mailbox store exists, revocation and budgets are enforced on the issuer's device. Original gap text:** The library pieces exist (`mini-objects` capability grants, `mini-relay` mailbox grants) and `mini-inbox-policy` models budgets and queues (D-0761), but no `mini` command issues or redeems one, and no networked runtime consumes the inbox policy. Two homes exchanging a grant needs a decided carrier (a signed grant object over `mini sync`, or an out-of-band file) and a holder-proof step; the repository has the objects but not that choice. | `losing_the_device_loses_the_identity_there_is_no_cli_recovery_yet` (unknown-command checks) |
| Private message or object exchange | **Closed in D-0780 (files only): `mini msg send|receive|list|outbox`; see `docs/design/cli-journey-carriers.md` section 7 for the secrecy account. Original gap text:** `mini-messaging` is a library over v2 envelopes and says itself that "callers must supply an already-authenticated conversation key": the pairwise prekey/session protocol that would distribute that key does not exist. A CLI that invented a key-exchange would be inventing a protocol. | same |
| Block a sender | **Partly closed.** `mini safety block\|unblock\|list` (viewer-local `mini-safety` list, persisted under `--home`, `--json` refused cleanly). It is local only: it revokes nothing, sends nothing, and, since D-0778, only `remote add --peer`, `remote sync` and `service run --allow-peer` consult it (they refuse a blocked identity; a running service keeps the peer list it started with). Nothing else does, because the CLI has no feed, inbox or message command to filter. Recipient-side revocation of a grant, and the sender seeing a degraded signal, depend on the contact-grant gap above. | `a_viewer_local_blocklist_persists_across_processes_and_is_honest_about_scope` |
| Pseudonymous post | **Gap, with the reason.** `derive_scoped_pseudonym` yields a per-scope pseudonym `Controller`, but a post is signed by a *delegated device of its author root*, and the CLI persists no per-scope device delegation, no KEL for a pseudonym and no verification path that does not name the identity root. Wiring it means choosing a persistence format for scoped personas, which is a design decision, not a wiring task. | `losing_the_device_loses_the_identity_there_is_no_cli_recovery_yet` (`post` is unknown) |
| Lose a device and recover | **Closed in D-0780: `identity backup`, `identity recover`, `identity rotate`, `identity replace-device` over a persisted full KEL. Recovery needs the escrow. Original gap text:** `did-mini` has `recover_from_kel` and `revoke_device`, but the CLI identity file stores only the two original seeds and rebuilds the identity by replaying inception and delegation. A rotated or recovered identity cannot be represented, so recovery from the stored KEL needs the full KEL persisted: a format decision. Deleting the home loses the identity; a new `init` is a different identity. `kel export` writes the *public* KEL only, which is not a recovery artifact for the keys. | `losing_the_device_loses_the_identity_there_is_no_cli_recovery_yet` |
| Payment between two of the three | **Works as a library and wallet-process path.** The convergence suite below drives real V3 claims, real quorum-certified blocks and real wallet journals. `mini v3` launches the separate wallet binary. | section 3 |

These gaps are recorded, not faked: closing them is the work of stage 1, and
the journey test asserts the gaps so that closing one will fail the test and
force this table to be updated.

## 3. The offline-payment convergence suite (deliverable A)

Location: `crates/mini-shielded-verify/tests/canonical_chain_v3.rs`, module
`offline_conflict`. It reuses the existing V3 harness (real MLSAG and
Bulletproofs claims, real `ConsensusNode` finalization against a pinned
validator set) and the existing `mini-payment-intent` wallet journal, which
already provides the typed wallet-facing status.

**Correction to the brief.** The brief assumed the repository lacked a small
typed wallet status derived only from finality evidence. It already exists:
`mini_payment_intent::Stage` (`Draft`, `Approved`, `Prepared`, `Submitted`,
`Pending`, `Settled`, `RejectedFinal`, `ExpiredFinal`) driven only by a
`FinalityView` through `ChainOracle`, with immutable terminal states, no local
clock decision for a prepared claim, and a sealed, rollback-anchored journal.
"Conflicted" is `RejectedFinal` (another claim finalized the contested
nullifier). No new status crate was added.

Which scenarios already existed and which were added:

| Scenario | Before | Added here |
|---|---|---|
| Two valid claims on one output finalize at most once, either order (`t03`) | existed (state level) | |
| Wallet settles from real finality after a restart, rival learns `RejectedFinal` | existed (`wallet_journal`, one order) | |
| Supply conservation after a payment (`t28`) | existed | |
| Missing or unknown evidence never passes verification (`t14`) | existed | |
| Both recipients pending; **every delivery order** of (block, evidence) per wallet, wallets reading different replicas; restart and reconcile after each partial delivery; either claim may win; at most one `Settled`; every wallet converges; chain-side key image and conservation agree | | **added** |
| No quorum: a block certified by 2 of 4 validators is refused, both claims stay pending, repeated reconciliation changes nothing, and a prepared claim cannot be expired by a local clock | | **added** |
| A follower with an exhausted evidence pool cannot verify the finalized block: it stays behind, and wallets read `Pending` (never `RejectedFinal`) for both the winning and the losing claim until evidence arrives, then resolve identically | | **added** |
| Fee and change: a two-output spend (payment plus change) conserves value from chain state (pool shrinks by exactly the fee; unallocated equals the fee; output count grows by two), and a losing rival adds no outputs or fees | | **added** |
| Verifier-version boundary (epoch-pinned verifier, fee registry) | existed (the epoch tests near the end of the file) | not extended |

Not covered by this suite, and not claimed: real separate OS processes for the
conflicting-spend case (the existing `mini-chain-node` follower tests run real
processes but do not drive a conflicting spend); real network delivery between
wallets; wallet-to-wallet claim transport; any user interface.

## 4. Observer matrix

What each party can learn **today**, citing the code. "Today" means the
repository at this commit; nothing below is a guarantee for a deployed
network, and nothing here is an anonymity claim.

| Observer | Can learn | Cannot learn (by design, today) | Code path |
|---|---|---|---|
| **Direct peer** (the other end of a bearer link) | The peer's IP and port; message sizes and timing; the plaintext of what is sent to it, including any identity the application payload carries. After the D-0463 attestation on a consensus mesh link, the validator root. | Who else the sender talks to; the sender's identity at the *transport* layer for an ordinary bearer link (the handshake is anonymous, D-0015) | `crates/mini-bearer/src/channel.rs` (ephemeral X25519 only, "no identities"); `crates/mini-consensus/src/validator_channel.rs` |
| **Relay** (entry, rendezvous, delivery) | The entry relay: the client's address and that it is a client, not the destination. The rendezvous relay: a mailbox capability, not the client's address. The delivery relay: the next hop. Ciphertext length and timing at each. | The application plaintext; both endpoints at once. The relay-mailbox path never exposes a global `did:mini` root in transport headers (pairwise relay identities). Role separation is enforced so one provider cannot hold two roles for a delivery. | `crates/mini-relay` (`build_onion`, `MailboxGrant`, `derive_relay_identity`, `enforce_role_separation`); the crate states it is not Sphinx and makes no traffic-analysis claim |
| **Validator** | Everything in a finalized block body that is not shielded: transparent payments and account state in the clear; for shielded V3 spends, the key images, one-time output addresses, commitments and the ring membership of each claim, and the verification of the proofs ("whoever cares" verifier). Votes and proposals are signed with the validator's own identity. | Amounts and the real signer inside a V3 claim (hidden by the ring and the commitments) | `crates/mini-execution`, `crates/mini-shielded-verify`, `crates/mini-private-payment/src/claim_v3.rs` |
| **Storage host** | For a v2 envelope: a version tag, an AEAD suite, an opaque routing tag, coarse retention metadata, a nonce and ciphertext; for swarm hosting: piece ids it was asked for and the ciphertext it holds. | Object type, author, device, timestamp, sequence and links (all inside the AEAD); the swarm content (chunk-by-chunk AEAD under a capability the host does not hold) | `crates/mini-objects/src/envelope_v2.rs` (module docs: "does not hide source IP, timing, ciphertext length, or access-pattern correlation"); `crates/mini-cli/src/swarm.rs` (D-0720) |
| **Push provider** | **Nothing, because there is no push integration in the repository.** A search for push tokens or push services found none. This row is a design requirement, not a description: when push is added, the token is a stable identifier that links a device to every notification and must be treated as one (section 5). | n/a | none |
| **Observer of both network edges** | By timing and size correlation, who is talking to whom, **even through Tor or a relay chain**; anonymity networks do not defeat an end-to-end observer. | n/a | Stated limit in `crates/mini-anon/src/lib.rs` ("no anonymity claim"), `crates/mini-cli/src/transport.rs` and D-0700 (a SOCKS5 handshake with a loopback proxy is all that "via_proxy" means) |
| **Compromised handset** | Everything on it: the identity seed files (`human.seed`, `device.seed`, owner-only but not hardware-backed), the wallet keys and journal key as far as the OS lets the attacker reach them, decrypted messages, the contact set and local blocklist. | n/a. There is no hardware-keystore integration in the CLI path; the Android keystore adapter exists only as a design (`docs/design/android-keystore-signer-adapter.md`) | `crates/mini-cli/src/identity.rs` ("no OS keychain integration yet") |

## 5. Cross-context linking: a checklist of identifiers to audit

The risk: a payment proof verifies, a post uses an encrypted envelope, and
yet a shared relay, a push token, a synchronized upload or a backup still ties
the wallet to the social persona. The audit checklist, each item to be
answered yes or no with the file or code path that decides it:

1. **Logs and crash reports.** Does any log line, panic message, diagnostic
   event (`mini-diag`) or crash report contain a DID, a wallet address, an
   output address, a claim id or a peer address? (The CLI tests already
   deliberately avoid echoing arguments for this reason.)
2. **Push tokens.** Is one push token ever registered against both a wallet
   and a social inbox? (None exists today.)
3. **Contact discovery.** Is any phone number, address book hash or contact
   list uploaded to find peers? (None exists in the repository.)
4. **Transport identifiers.** Do the wallet and the social persona reach the
   network from the same IP, the same relay entry, the same mailbox or the
   same Tor circuit within a timing window?
5. **Backups and synchronized upload.** Does a backup, an export or a
   sync-to-cloud feature put persona seed material and wallet state in one
   archive or under one account? (`kel export` is public data only; the wallet
   journal is sealed under its own key.)
6. **Recovery exports.** Does one recovery phrase or file restore both the
   persona and the wallet, thereby linking them for anyone who holds it?
7. **Shared keys and shared stores.** Does any key, store path, database or
   cache directory serve both contexts?
8. **Content style and timing.** Out of the code's reach; a behavioural audit
   item for stage 3.

An automated check exists for item 7 as far as files the CLI writes:
`persona_and_wallet_homes_share_no_identifier` in `pilot_journey.rs`. It
initializes a persona home and a wallet home with the real binaries and
asserts that the persona's identifier appears in no wallet file and that
wallet bytes appear in no persona file. It needs the separate `mini-v3-wallet`
binary (it is deliberately not linked into `mini`; P1, Directive 16), so it is
`#[ignore]`d and run explicitly; it does not cover items 1-6 and 8. A pass
means "no shared bytes in these files for this run", nothing stronger.

## 6. What is not proven

- No physical-device behaviour (low-end phones, battery, intermittent links)
  was tested.
- No real Tor, Tails or onion-service run was made; "not testable here".
- The inbox-policy numbers (D-0761) are a **simulation** with stated
  assumptions, not field evidence.
- The conflict-convergence suite proves the shielded ordering rule and the
  wallet journal against a pinned validator set in one process; it does not
  prove liveness, networking, or that a real population behaves this way.
- The observer matrix is a reading of code and documents; it was not
  validated by an adversarial experiment.
- Nothing was audited. Real value remains NO-GO.

## 7. Corrections to the case study

- A wallet status derivation driven only by finality evidence **already
  exists** (`mini-payment-intent`); it was not missing.
- The CLI has no contact grant, message, block or recovery command; the
  journey in the brief is therefore only partly runnable and the rest is
  listed as gaps (section 2).
- A post through the CLI is **not pseudonymous** today.
- Bulletproofs and FROST are no longer wholly in-house; see
  `docs/design/crypto-and-quantum-inventory.md` section 6.
- There is no push-notification integration, so the push-provider row is a
  requirement, not an observation.


## 8. The acceptance harness (D-0783)

`crates/mini-cli/tests/pilot_acceptance.rs` runs the journey with **three
separate `mini` homes** (Alice, Bob, a Newcomer) and a fourth **observer** that
is given only what would sit on a relay (the shared store), never a seed. Each
command is its own process, so a "restart" is a fresh process. It writes a JSON
evidence report (`MININET_ACCEPTANCE_REPORT`, else a temp file) and prints it.

Statuses: `works` (exercised and passed), `gap` (the CLI has no such command;
the exact refusal is recorded), `available` (a gap's command now exists but the
harness has no scenario for it: `needs_update` is set so this table cannot rot
silently), `not_run_here` (needs hardware, a second binary or a network, and
says which).

`tools/pilot_acceptance.sh` runs it on a device and prepends host facts (kernel,
CPUs, memory, commit, elapsed seconds). **Run it on the actual low-end device
once the CLI slices land and attach the output.** It is the evidence harness,
not the acceptance result: it shows nothing about phones, radios, anonymity or
a real network.

Exercised today: join without a sponsor, identity stable across processes, seed
files sealed at rest (no passphrase and a wrong passphrase refused, the right one
restores the same identity, no plaintext seed in any home), a published post
(the observer can read the text and the author's identity, so it is not
pseudonymous, and finds no seed), and a block that persists across processes and
is consulted by `remote add --peer`. Recorded as gaps: contact grant, private
message, device recovery, pseudonymous post. Recorded as not run here: newcomer
first contact (the policy lives in `mini-inbox-policy`, measured by simulation),
a disconnected recipient's pending state (needs the separate wallet binary and a
network), and real hardware.

## Addendum: the isolated low-end newcomer (D-0781)

D-0777 left the isolated low-end class at 0.00-0.10 against the 0.50 floor. D-0781
compared welcome desks, a reserved first-time share, a longer retry horizon and
(as a model) assisted passes under identical traffic: only well-staffed desks plus
a longer low-end retry horizon clear the floor in a persistent campaign, a
fresh-identity flood and an adaptive one, and only under a staffing precondition
(a desk screens more requests per tick than the abuse it faces and catches nearly
all of it) that was set after the modest specification failed. Without it the
class stays short. See D-0781 for the table.
