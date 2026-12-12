# First-contact requests: reaching the inbox policy from a stranger

Status: **design (D-0792).** Nothing here is built. No anonymity claim, no audit,
and nothing here moves value (D-0037/D-0047). Wording follows the repository's
honesty rules: where something is a limit, it says so.

## 1. The problem

`mini-inbox-policy` (D-0761, D-0777, D-0781) is a recipient-controlled first-contact
policy: lanes (invited, pass, open), per-sender caps, introducers, grants, blocks,
welcome desks. It is measured by simulation. It has **no runtime caller**, so the
beta UI cannot show a newcomer being queued or refused, and the matrix rows for
first contact (14 and 15) are gaps.

Two facts block simply "wiring it in":

1. **A stranger has no way to reach a recipient today.** The sealed carrier (D-0780)
   needs a contact grant first, and a grant is the recipient's consent. Strangers have
   no object to send. The policy's `Credential` values (`Invitation`, `Introduced`,
   `Pass`, none) describe a request that does not exist in the carrier.
2. **The state is in memory.** `Inbox` holds queues, grants, invitations, introducers
   and blocks in process memory. A restarted service would forget a queued newcomer.

A third constraint comes from the secrecy account in `sealed.rs`: every sealed object
spends one **one-time prekey** from the recipient's card, which is what gives the
carrier forward secrecy. A stranger holds only the recipient's *public* card, so if
requests used the one-time prekeys, anyone could exhaust a card's 16 prekeys with
requests, and a real contact could no longer be sealed to.

## 2. Decision (D-0792)

1. **A new sealed kind, `ContactRequest`**, with its own inner domain and kind byte
   (next after the credit object), typed like every other object: a request id, a sent
   time, a closed credential, a short note, and the sender's self-contained KEL so the
   recipient can verify the signature without having trusted the sender before. The
   credential is a closed enum mirroring `mini_inbox_policy::Credential`: none,
   invitation token, a signed **introduction**, or pass. An introduction is a typed
   record signed by the introducer's identity root that binds the introducer, the
   sender, the recipient and an expiry (its own domain, so it cannot be replayed as
   anything else). The recipient verifies it against the introducer's KEL it already
   trusts and checks that it names this sender and this recipient and is unexpired;
   only then is `Introduced { introducer }` given to the policy. An introducer's DID
   alone is never accepted: the policy library leaves credential authentication to
   its caller, so a bare DID would let anyone burn a registered introducer's budget. **Passes are not
   built** (the RFC 9497 vectors the VOPRF needs were unobtainable, D-0777), so a
   request carrying a pass is refused with a plain "anonymous passes are not built"
   and `accept_passes` stays false.
2. **Requests are sealed to a dedicated request key, not to a one-time prekey.** The
   card gains one extra signed hybrid entry (X25519 plus ML-KEM-768), the *request
   key*, that is reusable for a bounded period and rotated on a schedule (default seven
   days, the previous key kept for one overlap period so in-flight requests still
   open). Requests therefore never consume prekeys, and the prekey-exhaustion attack
   in section 1 does not exist. This reuses the existing hybrid sealed box; there is no
   new cryptographic construction.
3. **Honest secrecy account for the request key.** Because the key outlives one
   object, compromising it exposes the requests received while it was live. That is
   accepted because a request is deliberately small and low-sensitivity (a note of at
   most 256 bytes, a credential, a card) and the first real message goes to a grant
   that uses a one-time prekey. A request is **not** anonymous: it is signed by the
   sender's identity root, and the recipient sees the sender's DID.
4. **The policy becomes durable.** The `Inbox` state is journaled under
   `<home>/inbox-policy/` (an append-only journal plus a periodic snapshot, written
   crash-safely like the credit journal) so a restart restores queues, grants,
   invitations, introducers and blocks. `Tick` is defined as seconds on a clock that
   never goes backwards (a rollback is clamped, not trusted). `SenderId` is a
   domain-separated BLAKE3 hash of the sender's DID; **it identifies an identity
   root, not a person** (the Sybil limit in `INVARIANTS.md` is unchanged).
5. **Closed typed operations** in the journey service (no free-form commands): create
   a request (export a file), receive a request (import), list the queue by lane with
   counts and degraded lanes, accept (this issues a contact grant through the existing
   grant path and adds the sender as a contact), decline, block (the existing block
   store), issue an invitation, register or remove an introducer. The page shows the
   policy outcome and its reason, never a bare success: queued in a lane, refused with
   the typed `Reject` reason, or degraded with `LaneFull`.
6. **What the sender learns.** With file delivery there is no network reply, so a
   sender sees nothing until the recipient accepts and sends a grant. This is stated in
   the UI; a "your request was refused or queued" signal needs a relay and is a later
   transport.

## 3. What this does not do

- **No anonymity and no personhood.** An identity root is not a verified human, and a
  flood from many roots is limited only by lane sizing, per-sender caps and the open
  lane's drain rate (D-0777/D-0781). The conditional selection in D-0781 (welcome
  desks clear the newcomer floor only under a staffing precondition) is unchanged and
  not enforced here.
- **Welcome desks are not wired.** `desk` is a separate stage; this decision only
  gives the lanes a runtime caller.
- **No relay mailbox.** Everything travels as files.
- **No abuse economics beyond lane limits.** Moderation economics (D-0777) are
  specified but not built.

## 4. Alternatives rejected

| Alternative | Why not |
|---|---|
| Seal requests to the card's one-time prekeys | Any holder of the public card can exhaust the prekeys; real contacts then cannot be sealed to. |
| One permanent static request key | A single key compromise would expose every request ever received; a rotated key bounds the exposure window. |
| Plaintext (unsealed) requests | Leaks who is trying to reach whom to anything that can read the file or relay. |
| Let the sender choose the lane | The policy is recipient-controlled by design (D-0761); the credential is evidence for the recipient's policy, not a claim the sender can grant itself. |

## 5. Acceptance tests (when built)

- A request from a stranger with no credential lands in the open lane, one per sender;
  a second request from the same sender is refused `SenderAlreadyQueued`.
- Invitation, introduced and blocked senders land in or are refused from the right
  lane with the typed reason; a request carrying a pass is refused as not built.
- An introduction that is unsigned, signed by an unregistered or untrusted introducer,
  names a different sender or recipient, is expired, or is replayed after the introducer's
  budget is spent is refused, and none of these consume the introducer's budget.
- Queue, grants, invitations, introducers and blocks survive a restart at every write
  boundary; a clock rollback never re-opens an expired grant or invitation.
- A flood of requests never consumes a one-time prekey and never blocks an established
  contact's messages; the request key rotates and the previous key still opens
  in-flight requests, then stops.
- Accepting a request issues exactly one grant and the sender can then message through
  the existing path; declining or blocking creates none.
- A request's note and credential cannot be re-parsed as options or paths (typed
  boundary, as in D-0790); an oversize note, a bad KEL or a replayed request id is
  refused.

## 6. Follow-up

Implement behind the journey service (a request kind in `mini-journey`, a persisted
policy store, the operations and page above), add the two table rows for any new crate,
then instrument the welcome-desk staffing assumption from D-0781 in the same runtime.
