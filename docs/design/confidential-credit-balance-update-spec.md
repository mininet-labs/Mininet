# Layer C proof statement: hidden credit amounts under a permit cap (specification, no code)

**Status:** written specification for external review (D-0786). **Nothing here is
implemented, nothing is audited, no cryptography is invented by this note.** It
states what would have to be proved and what it would leak, so that a reviewer can
decide whether the statement is sound *before* anyone writes code. Offline credit
stays a transparent receivable until that review exists. Real value stays NO-GO
(D-0037, D-0047). It builds on `confidential-credit-receivables.md` (Layers A and B).

## 1. Setting and parties

- **Issuer** I signs a permit: permit key `P` (borrower's key), a **limit** `L`
  (micro-units, `L < 2^63`), validity heights, a network id (today's
  `SignedCreditPermit`, D-0529).
- **Borrower** B holds the permit key and issues **IOUs** offline to payees. Today each
  IOU carries `(permit id, sequence k, payee commitment, amount a_k)` in the clear.
- **Payee** R receives an IOU and later redeems it.
- **Canonical host** H is whoever reconciles IOUs (M3). H enforces: **(1)** the sum of
  amounts under one permit never exceeds `L`; **(2)** two different IOUs never share a
  `(permit, k)` (conflicting use). H must keep doing both after Layer C.

## 2. What is public today, and the two separable goals

| Field | Today | Goal C1 (this spec) | Goal C2 (not specified here) |
|---|---|---|---|
| amount `a_k` | public | **hidden** (commitment) | hidden |
| payee | public commitment | **one-time stealth address** | same |
| permit id, sequence `k`, borrower key `P` | public | public to H | **hidden from H** |
| limit `L`, validity | public | public | public or committed |

**C1 is the proposal.** It hides amounts and payees from relays, observers and later
holders while H still sees the permit, the sequence and the borrower key, so H's
conflicting-use rule and the limit check keep working with no new statement about
*who*. **C2** (H cannot tell which borrower, only that a valid permit was used) needs an
anonymous-credential style proof that the permit signature is held without revealing
`P`. That is a separate, larger, genuinely novel composition; it is explicitly **out of
scope** and is not requested for review here.

## 3. The C1 statement

Notation: `Com(v, r) = v*H1 + r*G` (Pedersen, the same group and generators as
`mini-value`'s Bulletproofs, D-0036/D-0040). Running balance `S_k = a_1 + ... + a_k`,
`S_0 = 0`.

Each IOU `k` under permit `P` carries public values and a proof:

- `A_k = Com(a_k, rho_k)`, the **amount commitment**;
- `C_k = C_{k-1} + A_k`, the **balance commitment**, with `C_0 = Com(0, 0)`;
  H computes it itself from the previous accepted IOU's `C_{k-1}`, so the borrower
  cannot choose it independently;
- `Rg_k`: a range proof that `a_k` lies in `[1, 2^64)`, i.e. a proof of knowledge of an
  opening of `A_k - 1*H1` (derived by the verifier) to a value in `[0, 2^64)`. Strictly
  positive amounts mean a gapless chain of IOUs consumes `L`, so one permit cannot be
  used to emit unlimited zero-value IOUs that cost H two proof verifications and storage
  each. As a second bound, H enforces a **maximum accepted-IOU count per permit**
  (a protocol constant fixed before Layer C implementation, with a reviewer question on
  its value), so the count of IOUs is bounded even at the smallest amount unit;
- `Cap_k`: a range proof that `L - S_k` lies in `[0, 2^64)`, i.e. a proof of knowledge of
  an opening of `L*H1 - C_k` to a value in range (the verifier derives that commitment
  itself from public `L` and `C_k`);
- a one-time stealth payee key and a **sequence tag** `T = f(P, k)` bound into the
  signed transcript (below) so two IOUs with the same `(P, k)` collide visibly;
- a signature by `P` over a typed, domain-separated transcript:
  `domain || network || permit id || k || C_{k-1} || A_k || C_k || payee key || T`.

**H accepts IOU `k` iff:** the signature verifies under `P`; the permit is valid and
`C_{k-1}` equals the balance commitment of the already accepted IOU `k-1` (or `k = 1`);
both range proofs verify; and no different IOU with the same `(permit, k)` exists. It
stores `(permit, k, C_k, T, D)` where `D` is a digest of the **whole signed transcript and
signature** (domain-separated hash). Two IOUs can share `(permit, k, C_k, T)` and still
differ, for example in the one-time payee key, so the tuple alone cannot tell a replay from
a conflicting use: an arrival with the same `D` is a replay and is accepted idempotently;
one with a different `D` under the same `(permit, k)` is conflicting use and is refused and
recorded (the same comparison the transparent `HumanShareCredit::accept_iou` makes with its
IOU digest). The payee `R` receives `(a_k, rho_k)` **inside the sealed
object** (Layer B) so it can open `A_k`; H never learns them.

**Why this should be sound (claim to be reviewed, not proved here):** by the homomorphism,
`C_k` commits to `S_k` with blinding `sum rho_i`; `Cap_k` shows `L - S_k >= 0` without
revealing `S_k`; `Rg_k` stops a negative `a_k` from *lowering* the balance (the standard
reason amounts need range proofs); binding of Pedersen commitments means the borrower
cannot open the same `C_k` to a different sum. So `S_k <= L` for every accepted prefix.

### 3.1 Predecessor delivery (so one lost IOU does not stall the rest)

H's acceptance rule needs `C_{k-1}`. If it required the earlier **payee** to redeem
first, a payee that lost its copy would block every later IOU under the permit. It
does not, because what H needs is the **public part** of each earlier IOU, which
holds no amount, no payee and no opening:

- *Public part of IOU `j`:* `(permit id, j, C_{j-1}, A_j, C_j, Rg_j, Cap_j, T_j,
  payee key, borrower signature)`. It is not secret from the borrower, the host or
  any payee who has the chain.
- **At issue time** the borrower puts into the sealed object for payee `k` the public
  parts of **all earlier IOUs under the permit** (the chain up to `k-1`) alongside the
  IOU itself and `(a_k, rho_k)`. Payee `k` **verifies the chain on receipt** (each
  link's signature, proofs and `C_j = C_{j-1} + A_j`, gapless from `C_0`) and refuses
  an IOU whose chain has a hole. A borrower cannot then hand a payee an IOU that H
  could never accept for want of a predecessor.
- **At redemption** payee `k` sends H its IOU plus that chain. H accepts any public
  part it has not seen, so payee `k` can redeem without any earlier payee's help.
- **Size:** the chain grows with `k`. To bound it, the borrower may attach only the
  public parts since a checkpoint, but only against a **host-signed receipt** `(permit
  id, j, C_j, H's signature)` that the payee verifies against H's key. The payee then
  verifies the suffix gaplessly from the authenticated `C_j` instead of from `C_0`, and
  the receipt is part of what H already saw, so the independent-redemption guarantee is
  unchanged. Without a verifiable receipt the full chain from `C_0` is required; an
  unauthenticated "accepted up to `j`" claim is never enough.
- **What payees learn:** the number of IOUs before theirs and their balance
  commitments and tags, not their amounts, payees or openings. This is a deliberate
  addition to the section 6 leakage table.
- **If the borrower withholds a predecessor:** payee `k` refuses at receipt (it cannot
  verify the chain), so the hole is the borrower's own problem and costs only the
  borrower the ability to pay.

## 4. What is genuinely new, and what is not

*Not new:* Pedersen commitments, their homomorphism, Bulletproofs range proofs, stealth
payee addresses, the sequence-tag idea (a key image over the permit key is the same
construction used against shielded double spends). All exist in-tree and are the
published, deployed constructions.

*New (this is what review is for):* **the composition**: a per-permit running balance
that the host maintains as a chain of commitments, the cap check as a range proof over
`L*H1 - C_k`, and the binding of `C_{k-1}` and `T` into the permit key's signature.
No new primitive and no new assumption is intended, but the statement has not been
analysed as a whole, which is why it needs external review before code.

## 5. Hard cases the statement must answer

1. **Concurrent offline branches.** Two IOUs both extending `C_{k-1}` with the same `k`
   each pass the cap proof alone. The host catches them only when both arrive
   (same `(permit, k)`, different content), exactly as the transparent system does
   today. So hiding amounts does **not** weaken conflicting-use detection, but it also
   cannot *bound* the damage of a branch before it is detected: the loss is bounded by
   `L` only for the branch H accepts first, and a borrower who branches `m` ways can
   attach up to `m` times the cap in IOUs across payees before settlement. Today's
   transparent design has the same exposure; state it, don't hide it.
2. **Out-of-order arrival and missing predecessors.** IOU `k` may reach H before `k-1`,
   and an earlier payee may never redeem at all. Section 3.1 delivers the public chain
   with every IOU so no payee depends on another; H still holds a *reordered* IOU
   pending, bounded and expiring, only for the short window before the chain arrives
   (a memory and DoS question, section 7).
3. **Replay across permits and networks.** Fixed by the domain, network id and permit id
   inside the signed transcript; to be confirmed by review.
4. **Wraparound and range.** `L < 2^63` and 64-bit proofs: confirm `S_k + a_{k+1}` cannot
   wrap the group order, and that a negative `a` is impossible (range proof).
5. **Failure to settle.** A borrower who never settles leaves a committed balance H
   cannot read. Issuer exposure is still `<= L` per branch, but H cannot see *how much*
   of the cap is used without the borrower's help; define what H may require (an opened
   total at redemption or expiry) and who can compel it.
6. **Blinding discipline.** The borrower must track the cumulative blinding `sum rho_i`
   across restarts and key rotation (D-0784's journal); a lost blinding factor means the
   borrower cannot prove `Cap_{k+1}`. Specify journal contents and recovery.
7. **Redemption.** The payee redeems against the issuer or host and must reveal
   `(a_k, rho_k)` to the party that pays out. Confidentiality here is against relays,
   observers and later holders, **not** against the payee, the issuer's settlement
   party or H at redemption.

## 6. Leakage model for C1

| Observer | Learns | Does not learn |
|---|---|---|
| Relay / network observer | sealed object size and timing | amounts, payee, permit |
| Later holder of an IOU copy | (with the sealed layer) nothing | amount, payee |
| Canonical host H **as reconciler only** (checks and stores IOUs, pays nothing) | permit id, borrower key `P`, number and order of IOUs, timing, that every prefix is `<= L`, balance commitments, transcript digests | amounts, payees, running total |
| **Any party that pays out an IOU** (H when it pays, or the issuer's settlement party) | for **each IOU it redeems**, the opening `(a_k, rho_k)` and so the amount (section 5.7); it can **sum** them, and if every IOU under a permit is redeemed through it, it learns the **entire running total and every amount** | amounts of IOUs it was never shown, until they are redeemed through it |
| Issuer | its own permits and limits, plus what it learns as a payout party | use of a permit beyond what H shares or what it redeems |
| Payee | its own `(a_k, rho_k)`; **the permit id and borrower key `P`** (needed to verify signatures), **every earlier one-time payee key, and the count, order, balance commitments and tags of the earlier IOUs under the permit** (section 3.1). Payees of different IOUs under one permit can therefore **correlate them to the same borrower `P`**, and a payee holding the chain can link the earlier IOUs to each other | any earlier or later amount, payee or opening |
| Anyone, from the chain of commitments | the **count** of IOUs per permit and their ordering | the sum or any single amount |

Confidentiality here is against relays, observers and later holders. It is **not** against
the party that pays: redemption discloses the amount to it by construction, so a host that
both reconciles and pays out holds, over time, the same information as today's transparent
ledger for every IOU it pays. A design that wants a reconciler that never learns amounts
must keep payout elsewhere, and that choice is a question for the reviewer.

The count of IOUs and their timing are leaked to H by design; a sequence tag that
collides is the whole point of the conflicting-use rule.

## 7. Cost and denial of service (to be measured, not asserted)

Two 64-bit range proofs per IOU (about 1.5 kB each in the existing Bulletproofs
encoding, plus verification time) versus today's few dozen bytes. H must bound pending
out-of-order IOUs per permit, bound permits per source, and batch-verify. These numbers
are placeholders until measured on the in-tree implementation.

## 8. What would be asked of an external reviewer

1. Is the C1 statement sound as written (section 3), including the binding of
   `C_{k-1}`, `T` and the domain into the signed transcript?
2. Does composing the cap proof as a range proof over `L*H1 - C_k` leak anything beyond
   section 6, in particular across many IOUs under one permit?
3. Is the predecessor delivery of section 3.1 sufficient (chain verified by each payee on receipt, redemption independent of earlier payees), and is its leakage to later payees acceptable?
4. Are sections 5.1 and 5.5 stated honestly, and is there a cheap mitigation (for
   example a cap on branches via a required, host-issued sequence ticket)?
5. Is the blinding-factor chain safe under crash, restart and rotation?
6. Should C2 be specified at all, or is C1 plus the sealed carrier the right stopping
   point for a first release?

## 9. Where code would live, and what it must not do

Only on the value side (`mini-settlement` and `mini-value`/`mini-private-payment`
dependencies as they exist), **never** in `mini-cli` or reachable from governance or
review crates (P1, Directive 16). Acceptance for any implementation: the full test
list implied by section 5, known-answer vectors for the transcript, a failing-first
test for each hard case, and the external review's sign-off recorded in a decision.

## 10. What this note does not claim

No anonymity for credit exists today. This note does not claim C1 is secure, does not
design C2, does not solve issuer over-issuance (a policy problem, D-0529), and does not
make a credit receivable equal to cash. It is a question put to reviewers.
