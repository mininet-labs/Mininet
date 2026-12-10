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
| `FileCreditJournal` outbox | every IOU the device ever issued, in the clear, at rest |

The borrower key links every IOU of one permit together, the amount is public, and the
journal is a plaintext history of the device's credit. Conflicting-use detection works
precisely because a canonical host can read these fields (M3 in `docs/INVARIANTS.md`).
Any confidentiality design must keep that detection.

## 2. Three layers, in the order they can be built

**Layer A: at rest (small, buildable, not built here).** Seal the journal file with an
AEAD key wrapped by the device's own secret, using the passphrase-or-key pattern of
`mini-cli/src/seal.rs` (D-0778). It protects a copied or backed-up file. It changes no
wire format, protects nothing in transit and nothing once a canonical host has read the
IOU. It belongs in `mini-settlement`'s `FileCreditJournal`, which would then take a typed
`JournalKey`; that is a value-side change and must not add a dependency from a
governance crate. **Not built** because it needs a key-custody decision for the journal
key (device key derivation versus a user passphrase) that interacts with the seed
encryption just shipped, and an on-disk migration for existing journals.

**Layer B: in transit (small, mostly composition, not built here).** Deliver permits and
IOUs only inside the sealed-object relay path (section 4 of
`docs/design/cli-journey-carriers.md`) instead of as bare bytes. The existing module
comment already requires "deliver only over an encrypted channel"; this makes it
structural. It hides nothing from the payee or the canonical host.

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

1. Approve Layer A and Layer B as the next buildable step, with the journal key derived
   from the device signing key by a domain-separated KDF (so no new passphrase prompt)
   unless the Founder prefers a user passphrase.
2. Treat Layer C as a research item: write the balance-update statement as a spec,
   commission external review, then build. Until then offline credit remains a
   **transparent receivable**, and every surface that shows one says so.

## 5. What this does not claim

No anonymity for credit today. Layer A does not stop the issuer, the payee or the host
reading an IOU. Layer C is not designed to the point of a threat analysis, and a
confidential receivable does not by itself solve issuer over-issuance, which is a
policy problem (D-0529) and not a privacy one.
