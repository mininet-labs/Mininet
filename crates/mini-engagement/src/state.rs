//! The engagement: an escrowed unit of work, and the state it moves through.

use did_mini::Did;
use mini_objects::ObjectId;
use mini_settlement::SettlementRef;

/// Which side of an engagement raised a dispute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    Payer,
    Performer,
}

/// Deliberately generic. There is no `CardIssuance` variant, no `Courier`
/// variant, no per-industry logic (FD-18 non-negotiable #10) -- every edge
/// service that needs escrowed work uses this same state shape.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngagementState {
    Offered,
    Accepted {
        by: Did,
        at_ms: u64,
    },
    /// Partial performance, partial release -- the primitive that makes
    /// MINI a currency rather than a scoreboard.
    Milestone {
        index: u16,
        released_micromini: u64,
    },
    Completed {
        at_ms: u64,
    },
    Disputed {
        raised_by: Party,
        arbiters: Vec<Did>,
    },
    /// No counterparty cooperation required -- the default good outcome
    /// when a provider disappears mid-engagement (FD-02, FD-06).
    TimedOut {
        refunded_to: Did,
    },
}

impl EngagementState {
    /// `true` once the engagement can never transition again.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            EngagementState::Completed { .. } | EngagementState::TimedOut { .. }
        )
    }
}

/// What the parties agreed to escrow, and the opaque handle on the shielded
/// payment that settles it.
///
/// The amount is the parties' own agreed term: a private payment hides its
/// amounts from everyone else, so it cannot be read back from the claim, and
/// this crate never needs to. `settlement` carries only what the canonical
/// ledger keys on (claim digest and key images), derived by the payer's wallet
/// from a claim it built. This crate cannot build, sign or verify a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowTerms {
    amount_micro: u64,
    settlement: SettlementRef,
}

impl EscrowTerms {
    /// Refuses a zero amount: an escrow must move real value.
    pub fn new(amount_micro: u64, settlement: SettlementRef) -> Option<Self> {
        (amount_micro > 0).then_some(EscrowTerms {
            amount_micro,
            settlement,
        })
    }

    pub fn amount_micro(&self) -> u64 {
        self.amount_micro
    }

    pub fn settlement(&self) -> &SettlementRef {
        &self.settlement
    }
}

/// One escrowed engagement: the general work primitive FD-18 Part II.2
/// builds settlement on top of.
///
/// `escrow` names a shielded payment by its [`SettlementRef`] -- FD-05
/// applies unchanged here: **a signed promise is never final ownership.**
/// This type never invents ownership; it only tracks how much of the agreed
/// amount has been released so far and through which state transitions.
/// [`crate::settlement::canonical_completion_status`] reconciles the
/// reference against a real [`mini_settlement::FinalityView`] so a caller
/// can tell a locally-recorded release from a canonically settled one --
/// this crate is the state machine plus that read-only bridge, not a
/// settlement executor that submits anything toward consensus itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Engagement {
    /// Content id of the engagement's terms document.
    pub terms: ObjectId,
    pub payer: Did,
    pub performer: Did,
    pub escrow: EscrowTerms,
    /// If `state` has not reached a terminal variant by this device-clock
    /// time, [`crate::transitions::timeout`] refunds the unreleased
    /// balance to `payer`. Every state has this edge -- FD-18 Part II.2's
    /// first obligation: "a provider that disappears cannot strand
    /// funds."
    pub deadline_ms: u64,
    /// Running total already released across every `Milestone` transition
    /// so far. Never exceeds `escrow.amount_micro()` --
    /// [`crate::transitions::release_milestone`] enforces this.
    pub released_micromini: u64,
    pub state: EngagementState,
}

impl Engagement {
    /// Offer a new engagement. Starts in [`EngagementState::Offered`] with
    /// nothing released yet.
    pub fn offer(
        terms: ObjectId,
        payer: Did,
        performer: Did,
        escrow: EscrowTerms,
        deadline_ms: u64,
    ) -> Self {
        Engagement {
            terms,
            payer,
            performer,
            escrow,
            deadline_ms,
            released_micromini: 0,
            state: EngagementState::Offered,
        }
    }

    /// How much of the escrowed amount has not yet been released.
    pub fn remaining_micromini(&self) -> u64 {
        self.escrow
            .amount_micro()
            .saturating_sub(self.released_micromini)
    }
}
