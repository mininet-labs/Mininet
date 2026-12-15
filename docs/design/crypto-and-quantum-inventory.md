# Cryptographic dependency and quantum-exposure inventory

**Status:** inventory and recommendation only (pilot milestone 1, D-0762).
Nothing here is implemented by this document, nothing is audited, and no part
of it changes a frozen invariant. It was written from `Cargo.toml` files and
source at the commit of this branch; where an earlier brief (a founder case
study) made a claim, the claim was treated as a hypothesis and checked. The
checks and their results are in section 6.

How to read the columns. **Verified** means the statement was confirmed by
reading the cited manifest or source in this repository. **Asserted** means it
is what a document or comment says, not something re-derived here. Quantum
exposure is stated for a cryptographically relevant quantum computer (CRQC)
running Shor's algorithm (breaks discrete-log and factoring) and Grover's
algorithm (halves symmetric and hash security levels); the usual practical
reading is that 256-bit symmetric keys and 256-bit hashes remain acceptable.

## 1. Inventory

| # | Primitive | Where (manifest / source) | Activation state | Quantum adversary can | Recorded traffic exposed? | Migration path | Verified or asserted |
|---|---|---|---|---|---|---|---|
| 1 | **Ed25519 identity signatures** (RFC 8032) via `ed25519-dalek 3` | `crates/mini-crypto/Cargo.toml`; `SignatureSuite::DEFAULT = Ed25519` in `crates/mini-crypto/src/suite.rs`; every `did-mini` KEL event, vote, proposal, attestation | **Active; the only suite any identity actually uses** | Forge any signature from a public key (Shor on the curve). A KEL whose current public key is visible can be taken over. Pre-rotation (next-key digest) limits this only while the next key has never been revealed. | Not confidentiality; but historical signatures stay verifiable and a captured key history can be forged forward from the first exposure | Suite-tagged keys and signatures (SPEC-01 section 13) allow a new suite without a wire change; the dual-authorised KEL hybrid rotation is designed (Option C) but not built | Verified (manifest, suite.rs) |
| 2 | **ML-DSA-65 signatures** (FIPS 204) via `fips204 0.4` (feature `ml-dsa-65`) | `crates/mini-crypto/Cargo.toml`, `src/suite.rs`, `src/keys.rs`; `crates/mini-pq-anchor`; mentioned in `mini-custody` | **Primitive exists and is exercised in `mini-crypto`/`mini-pq-anchor`; NOT activated in identity.** `SigningKey::generate_ml_dsa_65` and `sign_ml_dsa_65` exist (Phase 2). `did-mini` contains no `MlDsa65` reference, so no KEL can be created with it, rotated to it, or recovered through it. `mini-pq-anchor` generates a dormant keypair and holds it in memory only; the secret is not persisted across restarts. | Resists Shor (lattice based); no known quantum forgery | Not applicable to signatures (no confidentiality) | Phase 3 (KEL activation, hybrid dual-signed rotation, downgrade prevention, witness and device migration) is unstarted and gated on external review (D-0047) | Verified (grep: `MlDsa65` appears only in `mini-crypto`, `mini-pq-anchor`, `mini-custody`; `docs/design/post-quantum-identity-migration.md` says Phase 3 is deferred) |
| 3 | **Bearer channel key agreement: X25519** via `x25519-dalek 3` | `crates/mini-bearer/src/channel.rs` (`KA_SUITE = X25519`) | **CH1 (this row) is now the legacy handshake**: since D-0775 every encrypted link defaults to the hybrid CH2 (row 3b) and uses CH1 only when an operator selects `--handshake preferred` (listener) or `classical` | Recover the ephemeral shared secret from a recorded handshake (Shor on Curve25519), then decrypt the recorded session | **Yes: harvest-now, decrypt-later applies.** The forward secrecy of ephemeral keys protects against later key theft, not against a CRQC that solves the discrete log of the recorded public values | Hybrid X25519 + ML-KEM-768 (FIPS 203) with suite negotiation bound into the transcript | Verified: the hello is `version | ka_suite | kdf_suite | aead_suite | ephemeral_public(32)`, but version 1 hard-codes one suite per slot (`const KA_SUITE`); there is **no negotiation and no alternative suite** to downgrade to or from, so migration is a new protocol version, not a switch |
| 3b | **Bearer hybrid key exchange CH2: X25519 + ML-KEM-768 (FIPS 203)** via `x25519-dalek 3` and `fips203 0.5` | `crates/mini-bearer/src/hybrid.rs`, `crates/mini-crypto/src/kem.rs` | **Default for every link that uses `Initiator::start_default` / `Responder::respond_default`** (D-0775): bearer sessions, consensus links, sync, swarm hosts, `mini` transports; policy `Required` unless an operator allows classical | Must break **both** X25519 and ML-KEM-768 to read a recorded session (concatenation combiner, full-transcript KDF) | **No**, provided ML-KEM-768 holds: a recorded CH2 session resists a future X25519 break | Already the migration for this row; CH1 remains for old peers | Verified (source, tests, ACVP keygen vectors for the ML-KEM wrapper); `fips203` is not audited here |
| 4 | **Bearer KDF: HKDF-SHA256** via `hkdf 0.12` | `channel.rs` (`KDF_SUITE`, salt `MINI/CH1 v1 handshake`, info `MINI/CH1 v1 traffic` plus transcript) | Active | Grover reduces SHA-256 collision/preimage margins but does not break HKDF in practice | Only through item 3 | Keep; feed it the hybrid shared secret | Verified |
| 5 | **Bearer AEAD: ChaCha20-Poly1305** (RFC 8439) via `chacha20poly1305 0.10` | `channel.rs`, `mini-crypto/src/aead.rs`; also envelope v2, mailbox and swarm chunk encryption | Active | Grover halves key strength to about 128 bits for a 256-bit key; acceptable | Only if the key was derived classically (item 3) | Keep | Verified |
| 6 | **Hashing: BLAKE3** (14 crates) and **SHA-256** (`sha2 0.10`, Git interop), **SHA3** (`sha3 0.10`, `mini-anon` checksum only) | `Cargo.toml` files; `mini-crypto` content addressing | Active | Grover: about 128-bit preimage, 85-bit-class collision margins for 256-bit outputs; acceptable | No | Keep; widen only if policy later demands | Verified |
| 7 | **Passphrase KDF: Argon2** (`argon2 0.5`) | `crates/mini-custody/Cargo.toml` | Active in custody share storage | Grover gives a modest speedup against guessing; memory-hardness is not a quantum issue | At-rest only | Keep | Verified (manifest); usage depth asserted |
| 8 | **Stealth addresses** (CryptoNote-style one-time outputs), V2 and V3 | `crates/mini-value/src/stealth_impl.rs`, `stealth_v3.rs` over `curve25519-dalek 5` (Ristretto/Edwards) | V3 is the active path on the BETA ledger (`mini-private-payment`, `mini-v3-wallet`) | Shor recovers the recipient's view and spend secrets from public keys; **every recorded output becomes linkable to its recipient and the recipient's balance history becomes readable** | **Yes, retroactively, for all outputs on the (public) ledger** | Ledger ownership and privacy migration is a new design: post-quantum stealth addressing and a lattice or hash-based membership proof are open research; needs independent review | Verified (source, manifests); in-house construction, AI-authored under D-0036/D-0037 |
| 9 | **Linkable ring signatures: MLSAG** (`mlsag.rs`, `mlsag_v3.rs`) | `crates/mini-value/src/mlsag_v3.rs`; `RING_SIZE_V3` is the single ring size | Active on the V3 BETA path | Shor lets an adversary recover the real signer's secret key from a ring (and forge spends): both **forgery** (steal any output whose key is public) and **de-anonymization** | Yes for anonymity (recorded rings); forgery needs the key to be unspent | As item 8: a post-quantum replacement is a research and review item, not a swap | Verified; in-house, unaudited (gates #72, #93, D-0047) |
| 10 | **Pedersen commitments and Bulletproofs range proofs** | `mini-value/src/bp_range_v2.rs` composing the external `bulletproofs =5.0.0` crate with `merlin 3`; the older hand-rolled `bp_range.rs`/`bp_ipa.rs` also remain in the tree | V2 range proofs (external crate) active on the V3 path; older in-house ones retained | Pedersen hiding is information-theoretic (amounts stay hidden); **binding** is computational and Shor breaks it, so a CRQC could open a commitment to a different amount: **inflation/forgery risk**, not disclosure | Amounts stay hidden; soundness (supply integrity) is what is at risk | New commitment and range-proof system required; research item | Verified (manifest and `use bulletproofs` in `bp_range_v2.rs`) |
| 11 | **Key images / nullifiers** | derived inside `mlsag_v3`, finalized by `mini-execution` | Active | A CRQC that recovers secret keys can compute any user's key images and so **link spends to outputs** | Yes | With item 9 | Verified (design); inherits item 9 |
| 12 | **FROST threshold signatures (Ristretto255)** | `crates/mini-custody/Cargo.toml` (`frost-ristretto255 =3.0.0`, the production DKG ceremony); `mini-treasury` also carries a hand-rolled FROST path kept off the default production path | Gated (treasury custody; external audit #93 open) | Shor breaks the group key and shares' public parts | Not confidentiality | Threshold signatures from a post-quantum scheme are immature; treat as a long-term item | Verified (manifests and comments) |
| 13 | **Randomness** (`getrandom`, `rand_core` OS RNG) | `mini-crypto`, `mini-value`, `mini-custody` | Active | Not quantum-specific | n/a | n/a | Verified (manifests) |
| 14 | **KEL witness receipts, duplicity proofs, vote and proposal signatures** | `did-mini`, `mini-chain`, `mini-consensus` | Active, all Ed25519 (item 1) | As item 1 | n/a | With item 1 | Verified (consensus uses `did-mini` signatures) |
| 15 | **Reed-Solomon, Merkle trees, PoRep sealing (SDR-style)** | `mini-erasure`, `mini-spacetime`, `mini-porep` (hash based) | Prototype | Grover only on the underlying hash | No | Keep | Asserted from design docs (not re-derived here) |

## 2. What a quantum adversary changes, by capability

- **Forge identity or votes.** Anyone who can see an Ed25519 public key can
  forge that identity's signatures. Validator votes (`mini-chain`) and
  release attestations (`mini-forge`) are exposed the moment their public keys
  are known, which is always. The defence is the migration in section 4, done
  before the adversary exists; Mininet's own docs state that an identity with
  no pre-break unbroken anchor "cannot be cryptographically distinguished from
  an attacker" (PQ recovery Class C in `docs/design/post-quantum-identity-migration.md`).
- **Read recorded traffic.** Everything carried over the bearer channel
  (item 3) is decryptable later if the handshake was recorded. This includes
  message payloads, sync traffic and swarm hosting traffic. Tor, where used
  (D-0700), adds its own, separately-analysed exposure and is not modelled here.
- **Link and de-anonymize private payments.** Items 8, 9 and 11 together mean
  the shielded payment path is not post-quantum private. A CRQC could link
  recorded spends to outputs and recipients on the public ledger, and the
  Pedersen binding weakness (item 10) endangers supply integrity itself.
- **Not exposed beyond Grover:** hashes, ChaCha20-Poly1305 keys, Argon2.

## 2b. What the hybrid handshake does and does not change (D-0775)

CH2 closes the **harvest-now-decrypt-later exposure of link confidentiality**
for links that complete it: a recorded CH2 session is no longer readable by an
adversary that only breaks X25519. It changes nothing else. **Still classical
and still quantum-exposed:** Ed25519 identity, vote and release signatures
(row 1); the V3 stealth addresses, MLSAG ring signatures, Pedersen commitments
and range proofs, and key images (rows 8-11); FROST (row 12). CH2 is anonymous
like CH1 (no identity, no signature), so it adds no authentication; endpoint
authenticity remains a payload concern. Links to a peer that only speaks CH1
are classical when an operator allows it. This is not an anonymity claim and
not an audit.

## 3. Verified versus asserted, summarized

Verified in this pass by reading source or manifests: items 1-14 (the
deployed set above). Asserted only: the in-tree design documents' claims about
Class C recovery and phase plans; item 15; any statement about external-crate
internals (`fips204`, `bulletproofs`, `frost-ristretto255`) beyond their
published parameter sets. No test in this repository demonstrates quantum
resistance or breakage of anything; none was added here.

## 4. Recommendation: one reviewed construction per requirement

These are recommendations for the Founder and for independent review. None is
implemented by this work, and none is a novel design: each is a standardized
construction.

1. **Confidentiality of links (harvest-now-decrypt-later).** A **hybrid key
   exchange of X25519 with ML-KEM-768 (FIPS 203)**, with both shared secrets
   fed into the existing HKDF-SHA256, and with **suite negotiation bound into
   the handshake transcript** so a downgrade changes the transcript and the
   keys. Today's channel carries suite bytes but has a single hard-coded
   suite, so this is a new protocol version with an explicit downgrade rule
   (accept the hybrid only; legacy accepted only where policy says so). The
   frozen anonymous-handshake rule (D-0015) is unaffected: ML-KEM encapsulation
   keys are ephemeral and identity-free.
2. **Long-lived identity and release signing.** **ML-DSA (FIPS 204)** through
   the existing `SignatureSuite` tag, activated by the `did-mini` KEL hybrid
   (dual-signed) rotation already designed as Option C, with downgrade
   prevention and witness and device migration. This is Phase 3 of the
   existing plan, gated on external review. Pre-provisioning dormant anchors
   (`mini-pq-anchor`) should be encouraged **before** a break, since Class C
   identities cannot be recovered after one.
3. **Ledger ownership and privacy.** No single reviewed construction can be
   named here with confidence. Replacing stealth addresses, MLSAG rings,
   Pedersen commitments and range proofs with post-quantum equivalents is open
   research; the responsible recommendation is an **independent cryptographic
   review and a migration design before any real-value use**, which is
   already the D-0037/D-0047 gate. Until then, the BETA ledger must be
   described as not post-quantum private.

## 5. Stage placement

Quantum migration is a rehearsal stage, not a launch blocker for the
test-money pilot, **provided no claim of long-term confidentiality or
post-quantum safety is made** to testers. See
`docs/design/pilot-three-phone-journey.md`.

## 6. Checks of the case study's specific claims

| Claim | Result |
|---|---|
| "The bearer handshake is classical." | **Confirmed.** X25519 + HKDF-SHA256 + ChaCha20-Poly1305, one suite, no negotiation (`channel.rs`). |
| "There is ML-DSA-65 key and signature work." | **Confirmed, but not activated.** Verify, key generation and signing exist in `mini-crypto`; a dormant anchor exists in `mini-pq-anchor`; `did-mini` cannot create, rotate to or recover with ML-DSA-65. The default suite is Ed25519. |
| "The payment path uses ring signatures." | **Confirmed.** V3 uses in-house MLSAG over Ristretto with stealth addresses and key images, plus Bulletproofs range proofs. |
| (implicit) "Bulletproofs are in-house." | **Partly outdated.** `bp_range_v2` composes the external `bulletproofs =5.0.0` crate; the older hand-rolled implementation remains in the tree. MLSAG and stealth are still in-house. (`CLAUDE.md` still says Bulletproofs are done in-house; that file was not edited here.) |
| (implicit) "FROST is in-house." | **Mostly outdated.** `mini-custody` uses the external `frost-ristretto255 =3.0.0`; a hand-rolled path remains in `mini-treasury` off the default production path. |

## 7. What is not proven here

No cryptographic property was proven or measured. The inventory reads
manifests and source; it does not audit any implementation, run any
side-channel analysis, or evaluate the exact parameters of any external crate.
The quantum statements are the standard public understanding of Shor and
Grover applied to the primitives named, not a result of this work.
