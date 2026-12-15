//! # mini-execution
//!
//! The smallest deterministic state machine that turns [`mini_chain`]'s
//! finality verification into a real, chain-backed ledger of **shielded**
//! payments (roadmap #40, R3, D-0710). There is no transparent claim, no
//! payer, no per-payer sequence and no cleartext balance anywhere in it.
//!
//! ## What this crate is
//!
//! - [`body::SettlementBlockBody`] — the ordered shielded spends
//!   ([`NullifierRecord`]), at most one monetary epoch, and post-genesis
//!   [`ShieldedMint`]s proposed at one height; order is the canonical order
//!   M3 requires.
//! - [`state::LedgerState`] — the nullifier set (key image -> the claim that
//!   took it first), the shielded output set, the monetary ledger and the
//!   unallocated issuance. It implements [`mini_settlement::FinalityView`], the
//!   whole surface a wallet reads from canonical state.
//! - [`state::apply_block_with_verifier`] — the state-transition function: a
//!   claim keeps a key image only if it was the first to take it, all or
//!   nothing (M1); validity of the claim itself is established by an injected
//!   [`ClaimVerifier`], never by the chain's own say-so.
//! - [`chain::LedgerChain`] — state only ever advances behind a *real,
//!   verified* [`mini_chain::QuorumCertificate`]
//!   ([`mini_chain::verify_finality`]). There is no path to apply a block
//!   without first proving it final (M2).
//!
//! ## How value enters
//!
//! Only as a public-amount, zero-blinding output: at genesis
//! ([`ShieldedGenesisAllocation`]) or afterwards through a [`ShieldedMint`],
//! which is checked by the verifier, bounded by finalized unallocated
//! issuance, and moves value between two buckets that supply conservation
//! already counts. *Who may mint, and when, is not decided here* (D-0710).
//!
//! ## What this crate is not
//!
//! - **Not networked consensus.** No proposer rotation, no vote gossip, no
//!   round timeouts/view-change — [`mini_chain`]'s own docs name these as
//!   its explicit non-goals.
//! - **Not cryptography.** It links neither `mini-value` nor
//!   `mini-private-payment` (P1, Directive 16): validity of a spend crosses
//!   the wall as opaque records and the injected verifier. A missing
//!   verifier rejects every body that carries a spend or a mint.
//! - **Not mint authority.** Monetary epochs are accepted only after block
//!   finality and checked against D-0074 supply/vesting rules, but this crate
//!   does not decide genesis, personhood, service evidence, or validator
//!   legitimacy.
//! - **Not audited.** Real-value release stays NO-GO (D-0037, D-0047).

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

mod body;
mod chain;
mod error;
mod nullifier;
pub mod process_wire;
mod shielded;
mod snapshot;
mod state;

pub use body::{SettlementBlockBody, MAX_MINTS_PER_BLOCK, MAX_MONETARY_EPOCHS_PER_BLOCK};
pub use chain::LedgerChain;
pub use error::{ExecutionError, Result};
pub use nullifier::{
    ClaimVerifier, NullifierRecord, MAX_KEY_IMAGE_BYTES, MAX_NULLIFIERS_PER_BLOCK,
};
pub use snapshot::{MAX_LEDGER_SNAPSHOT_BYTES, MAX_LEDGER_SNAPSHOT_ENTRIES};
pub use state::{apply_block, apply_block_with_verifier, LedgerState};

pub use shielded::{
    MintAllocation, MintUnlock, MintUnlockRequest, ShieldedClaimEffects, ShieldedGenesisAllocation,
    ShieldedMint, ShieldedOutput, MAX_MINT_ALLOCATIONS, MINT_UNLOCK_DOMAIN,
};
