# Confidential credit receivables: design, and what is not built

**Status: design only (D-0778). Nothing in this note is implemented. Unaudited, no
cryptography invented.** It answers the Founder's direction (D-0770, anonymity
priority) that offline-credit receivables should stop being a readable ledger of who
owes whom, in the way Monero's outputs are not.

## 1. What leaks today

`mini-settlement::credit_permit` and `credit_journal` (D-0529) are signed, transparent
objects, and the module says so: "This experimental encoding is NOT confidential".

| Object | Visible to anyone who holds or relays it |
|---|---|
| `SignedCreditPermit` | network id, policy revision, serial, **borrower key**, limit, issue and expiry height |
| `SignedCreditIou` | the permit id, a sequence number, a **payee commitment**, the **amount** |
| `FileCreditJournal` outbox | nothing at rest (the file `credit.enc` is ChaCha20-Poly1305 under a caller-supplied key, D-0529); every IOU is readable by whoever holds the key, and in the clear once sent to a payee or host |

The borrower key links every IOU of one permit together and the amount is public. (An
earlier revision of this note called the journal file plaintext; it is not, and
D-0782 corrects that.) Conflicting-use detection works
precisely because a canonical host can read these fields (M3 in `docs/INVARIANTS.md`).
Any confidentiality design must keep that detection.

## 2. Three layers, in the order they can be built

**Layer A: at rest (corrected, D-0782).** *Already built:* `FileCreditJournal` seals its
file with ChaCha20-Poly1305 under a caller-supplied key, binds the permit id as
associated data, takes an exclusive lock, replaces the file atomically and refuses a
missing, truncated, wrong-key or wrong-permit file (tests in
`crates/mini-settlement/tests/credit_permit.rs`). *What was missing was key custody,
now added:* `credit_journal::derive_journal_key(device_secret, permit_id)` derives the
journal key with HKDF-SHA256 from a 32-byte device secret, domain-separated and bound
to one permit, so no new passphrase prompt is needed. *Rotation and restore (D-0784):* `JournalKey` is a typed key; `rekey` re-seals under a
successor key with a verified staged copy; `open_restored` refuses to sign until the
caller reconciles with the canonical host, because AEAD authenticates a snapshot but
not its freshness. *Still not built:* the identity-and-journal shared recovery
boundary (waits on PR-G's generation record), a caller that
wires it (no shipped binary opens a credit journal today; only the example and tests
do), and encryption of the permit and IOU wire objects themselves. It protects a
copied or backed-up file only; the issuer, the payee and a canonical host still read
the IOU.

**Layer B: in transit (built, D-0787).** Permits and IOUs are delivered only inside
the sealed-object carrier (`mini msg send --credit-file`, a `CreditObject` kind with an
opaque payload of at most 16 KiB) instead of as bare bytes, framed by
`mini-settlement::credit_delivery` (a typed, digest-bound envelope that `open_delivery`
checks for kind, binding, recipient, deadline and the payload's own signature). The
existing module comment already required "deliver only over an encrypted channel"; this
makes it structural. **What it does not do:** it hides nothing from the payee, the
issuer or the canonical host and gives no anonymity; there is no relay mailbox (objects
travel as files); amounts remain transparent; no caller yet opens a credit journal from a
received object (`mini-cli` must not link a value crate, so it stores the bytes and the
envelope is opened elsewhere); Layer C below is still specification only and unreviewed.
Delivery is encrypted in transit and at rest in the carrier; it is not confidential from
the parties.

**Layer C: confidential amounts and payees (large, the actual Monero-style step, not
built).** Replace plaintext amount and borrower key with:

- a Pedersen commitment to the amount and a range proof, reusing the Bulletproofs and
  ring machinery already in `mini-value` (D-0036/D-0040) rather than a new proof system;
- a per-IOU one-time stealth payee address (V3 stealth, as `mini-private-payment` does);
- a **linkable** per-permit allowance tag so the host can still detect that one permit
  is being spent twice, without learning the borrower: this is a key image over the
  permit key, the same construction already used to stop shielded double spends.

The hard part is not the primitives; it is the *aggregate debt cap*. Today the host
caps total debt by summing public amounts per permit. Under hidden amounts it can only
bound the sum if each IOU carries a range proof against a committed running balance,
which is a new statement (a balance-update proof) that has not been designed or
reviewed. That is a genuinely novel composition. Per the repository's no-invented-
cryptography rule it needs a written spec and external review before any code, and it
must stay out of `mini-cli` until then.

## 3. Voice/value wall

All three layers sit on the value side (`mini-settlement`, `mini-value`). None may be
reached from `mini-forge`, `mini-chain` voting or the inbox-policy crate, in either
direction. A `cargo tree` check on `mini-cli`, `mini-execution`, `mini-consensus` and
`mini-chain-node` stays part of every PR that touches them.

## 4. Decision requested

1. Layer A is done as stated above (key derived from a device secret, no passphrase
   prompt, which the Founder can still override). Layer B (deliver permits and IOUs only
   inside the sealed-object carrier) is built (D-0787), files only.
2. Treat Layer C as a research item: write the balance-update statement as a spec,
   commission external review, then build. Until then offline credit remains a
   **transparent receivable**, and every surface that shows one says so.

## 5. What this does not claim

No anonymity for credit today. Layer A does not stop the issuer, the payee or the host
reading an IOU. Layer C is not designed to the point of a threat analysis, and a
confidential receivable does not by itself solve issuer over-issuance, which is a
policy problem (D-0529) and not a privacy one.
