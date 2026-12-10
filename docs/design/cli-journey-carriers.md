# CLI journey gaps: carrier and persistence designs, and what is not built

**Status: sections 1, 2 and 4 are built (D-0780, with the changes noted under each);
section 3 (pseudonymous posts) is not built; section 5 is built (D-0778).** Founder directive D-0770 asked the
agent to take ownership of design choices; this note makes them concrete so each gap
in `docs/design/pilot-three-phone-journey.md` can be built next, one at a time. No new
cryptography: every construction below is existing `mini-crypto`, `mini-objects`,
`mini-relay` and `did-mini` machinery.

## 1. Contact grant exchange

**Choice:** a grant travels as a **signed `mini-objects` capability grant, delivered as
a sealed object to the recipient's relay mailbox**, with an out-of-band file as the
offline fallback (`mini contact grant --to DID --out FILE`, `mini contact accept FILE`).

- *Why not `mini sync`:* sync replicates public objects between peers that already
  trust each other; a grant must reach someone who has not yet been added.
- *Holder proof:* the grant names its holder key; redemption presents a signature over
  the grant id and the recipient's current nonce, so a copied file is useless to a
  third party (this is what `mini-relay` mailbox grants already require).
- *Policy:* a redeemed grant lands in the `Invited` lane of `mini-inbox-policy` with
  the grant's own budget; revocation is the existing `revoke_grant`.
- *Not built:* the two commands, the nonce exchange, and a networked consumer of the
  inbox policy.

## 2. Private messages

**Choice:** pairwise sessions from the **existing X25519 + AEAD primitives**, with the
conversation key derived once per pair from the two parties' device keys and the grant
id as context, then ratcheted per message with a hash chain (no new ratchet design:
the simplest forward-secret chain that `mini-messaging` can already carry). Delivery is
a sealed object through the relay mailbox. `mini-messaging` stays a library; the CLI
adds `mini msg send|receive`.

- *Honest limit:* a hash-chain ratchet gives forward secrecy but not post-compromise
  security. A full double ratchet is the published construction to adopt if that is
  wanted; it must be implemented end to end from the published spec with test vectors,
  not paraphrased.
- *Quantum:* the initial key agreement should reuse the hybrid X25519 + ML-KEM-768
  combiner of D-0775 rather than X25519 alone.
- *Not built.*

## 3. Pseudonymous posts under per-scope delegation

**Choice:** persist, per scope, `<home>/personas/<scope-hash>/` holding the scope's
seed pair (sealed with the same passphrase as the identity seeds, `seal.rs`), the
pseudonym's own KEL, and the device delegation KEL. A post is signed by the scope
device and verified through the persona's KEL; **the human root never appears**, which
is the point. Unlinkability is only as good as what the post itself and the transport
reveal (timing, relay, writing style): no anonymity claim beyond key separation.

- *Not built.* The format needs a unit test that deleting the personas directory loses
  only the personas, never the root.

## 4. Persisted full KEL for recovery

**Choice:** store the **full signed KEL bytes** next to the seeds
(`<home>/human.kel`, `<home>/device.kel`, written with the same atomic, owner-only
replace as the seeds) and reconstruct with `did-mini`'s `recover_from_kel` instead of
replaying inception only. Add `mini identity rotate` and `mini identity revoke-device`
on top. A load must verify the stored KEL against the seeds before use and refuse a KEL
whose current key the seeds do not control.

- *Why now it matters:* with seed encryption shipped (D-0778) the seed file is no longer
  the whole identity; a rotated identity needs the KEL.
- *Not built.* Until it is, losing the home loses the identity and `kel export` is a
  public artifact, not a backup.

## 5. Blocklist wiring (built)

`remote add --peer`, `remote sync` and `service run --allow-peer` refuse an identity on
the device's own `mini safety` list. It is local policy only: nothing is sent to the
blocked party, a running service keeps the peer list it started with, and no feed or
inbox exists to filter. Process-level test: `crates/mini-cli/tests/safety_wiring_cli.rs`.

## 6. Order of work

KEL persistence (4) first, because rotation and recovery change what a seed file means;
then grants (1), since messages (2) and persona posts (3) need an addressable,
consenting counterpart. Items 2 and 3 can proceed in parallel after 4.

## 7. What D-0780 built, and where it differs from the sketch above

- **Section 4 (full KEL, rotate, recover): built**, but not as "write the seeds, then
  write the KEL": that leaves a window in which they belong to different generations.
  Every change writes a complete numbered generation and switches with one atomic
  `identity.gen` commit; interruption is tested at every write boundary.
- **Sections 1 and 2 (grants and messages): built as one mechanism**, with two
  changes. (a) The carrier is a file: there is **no relay mailbox store** in the tree,
  so nothing is delivered through a mailbox. (b) The hash-chain ratchet sketched in
  section 2 was **not** used: a ratchet seeded from a static key leaves every recorded
  message readable after a later compromise of that key, so deleting chain keys would
  protect nothing. Objects are sealed to **one-time prekeys** (ephemeral-ephemeral
  hybrid X25519 + ML-KEM-768 with static-key authentication through the signed card),
  erased after delivery. The exact account (what is generated, where it is erased,
  what binds the session to the contact, what a relay can and cannot do) is in the
  module docs of `crates/mini-cli/src/sealed.rs` and in D-0780. The CH2 bearer
  handshake protects a link only and is not end-to-end protection.
- **Section 3 (pseudonymous posts): not built.**

### Review changes (#500)

- **Journal before reserving.** A send records the message in the outbox first, then
  reserves the prekey under the message's id; the budget is the count of outbox
  records. No interruption can spend the only prekey of a budget-1 grant without
  leaving a record to resume from.
- **Revocation and receipt share one lock** (`contacts.lock`), so a stale receipt
  cannot undo a revocation.
- **Card lifetimes.** `mini contact retire` erases unused prekey secrets of cards
  that are expired, spent (one-correspondent cards whose grant was accepted) or tied
  to a grant that has ended; a full prekey cap reclaims automatically.
- **Cards across key rotation.** A card binds the KEL sequence number of its signing
  key state and a signed expiry. A card offered to us needs the owner's current key
  (`CurrentKey`); a stored, already accepted card is verified against its recorded
  historical key state (`StoredHistorical`, `Kel::verify_message_at`), accepted only
  inside its signed validity window and only because it was authenticated while
  current. The holder must still refresh its trusted KEL after the issuer rotates.
- **Second review round.** Reservation markers are committed atomically and a partial
  one is rebuilt from the outbox under the contacts lock; card and grant creation
  are single transactions under that lock (a grant with no ledger yet counts as
  live); generation cleanup matches only the exact file names the code writes, so
  an escrow such as `<home>/human.seed.escrow` is never touched.
- **Third review round.** Directory entries of prekeys are flushed before a card is
  published; an unpublished card or grant is rolled back; `contact retire` erases
  nothing unless the whole card inventory parsed; a lifecycle change that would push
  the KEL past the loader's bounds is refused before it touches the current
  generation.
- **Fourth review round.** A damaged generation record is an error, never a fall back
  to the legacy layout. A sealed message binds its sender's signing key-state
  sequence and is verified at that state (queued messages survive a sender
  rotation after a KEL refresh); `contact distrust` is the explicit input that marks
  compromised states. `identity recover` keeps the pre-recovery key history so the
  author sequence continues above the retained store, and `repo branch --set` refuses
  to report an ignored update as success.
- **Recovery credential on the device.** The default plaintext `human.seed` holds the
  next key that `identity recover` accepts, so a stolen unprotected device is stolen
  recovery authority (a competing branch is the standing witness problem). The CLI
  now reports `seed_storage` and warns on plaintext homes; sealing (`identity
  encrypt`) and an off-device escrow mitigate it. An off-device recovery credential
  is not built and needs a Founder-level design.
