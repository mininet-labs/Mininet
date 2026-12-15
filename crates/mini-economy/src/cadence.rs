//! Deterministic *target* schedule, not a wall-clock consensus rule.
//! A driver may aim for short settlement rounds while Human Share release uses
//! a slower cadence. Only finalized rounds advance canonical state; elapsed time
//! alone must never fabricate blocks, maturity, issuance or payment finality.

use crate::{EconomyError, Result, YEAR_MS};

/// One week, in milliseconds.
pub const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Thirty days, in milliseconds: the monthly issuance period.
pub const MONTH_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementCadence {
    target_round_ms: u64,
    rounds_per_issuance: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementTarget {
    pub round: u64,
    /// Target elapsed time since the host's monotonic scheduling origin.
    pub elapsed_ms: u64,
    /// Zero-based issuance epoch proposed at this finalized-round boundary.
    pub issuance_epoch: Option<u64>,
}

impl SettlementCadence {
    pub fn new(target_round_ms: u64, rounds_per_issuance: u64) -> Result<Self> {
        let duration = target_round_ms
            .checked_mul(rounds_per_issuance)
            .ok_or(EconomyError::Overflow)?;
        if target_round_ms == 0 || rounds_per_issuance == 0 || duration > YEAR_MS {
            return Err(EconomyError::InvalidDuration);
        }
        Ok(Self {
            target_round_ms,
            rounds_per_issuance,
        })
    }
    /// A cadence whose issuance epoch lasts `period_ms` (for instance
    /// [`WEEK_MS`] or [`MONTH_MS`]) with settlement rounds of `target_round_ms`.
    /// The period must be a whole number of rounds, so an epoch boundary always
    /// lands on a finalized-round boundary and never between two blocks.
    pub fn with_issuance_period(target_round_ms: u64, period_ms: u64) -> Result<Self> {
        if target_round_ms == 0 || !period_ms.is_multiple_of(target_round_ms) {
            return Err(EconomyError::InvalidDuration);
        }
        Self::new(target_round_ms, period_ms / target_round_ms)
    }

    /// One issuance epoch per week (D-0770, D-0772).
    pub fn weekly(target_round_ms: u64) -> Result<Self> {
        Self::with_issuance_period(target_round_ms, WEEK_MS)
    }

    /// One issuance epoch per 30 days (D-0770, D-0772).
    pub fn monthly(target_round_ms: u64) -> Result<Self> {
        Self::with_issuance_period(target_round_ms, MONTH_MS)
    }

    pub fn target_round_ms(self) -> u64 {
        self.target_round_ms
    }
    pub fn issuance_duration_ms(self) -> u64 {
        self.target_round_ms * self.rounds_per_issuance
    }
    /// One next target, never a loop that mints missed epochs after an outage.
    /// Governance must separately approve any mapping to canonical policy time.
    pub fn next_after(self, finalized_round: u64) -> Result<SettlementTarget> {
        let round = finalized_round
            .checked_add(1)
            .ok_or(EconomyError::Overflow)?;
        let elapsed_ms = round
            .checked_mul(self.target_round_ms)
            .ok_or(EconomyError::Overflow)?;
        let issuance_epoch = if round % self.rounds_per_issuance == 0 {
            Some(round / self.rounds_per_issuance - 1)
        } else {
            None
        };
        Ok(SettlementTarget {
            round,
            elapsed_ms,
            issuance_epoch,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn weekly_and_monthly_epochs_land_on_round_boundaries() {
        let weekly = SettlementCadence::weekly(4_000).unwrap();
        assert_eq!(weekly.issuance_duration_ms(), WEEK_MS);
        let monthly = SettlementCadence::monthly(4_000).unwrap();
        assert_eq!(monthly.issuance_duration_ms(), MONTH_MS);
        // The first epoch closes on the round that completes the week, and
        // not one round earlier.
        let rounds = WEEK_MS / 4_000;
        assert_eq!(weekly.next_after(rounds - 2).unwrap().issuance_epoch, None);
        assert_eq!(
            weekly.next_after(rounds - 1).unwrap().issuance_epoch,
            Some(0)
        );
        // A round length that does not divide the period is refused, not rounded.
        assert!(SettlementCadence::weekly(7_000_001).is_err());
        assert!(SettlementCadence::weekly(0).is_err());
    }

    #[test]
    fn fast_settlement_does_not_mint_every_round() {
        let cadence = SettlementCadence::new(4_000, 21_600).unwrap();
        assert_eq!(
            cadence.next_after(0).unwrap(),
            SettlementTarget {
                round: 1,
                elapsed_ms: 4_000,
                issuance_epoch: None
            }
        );
        assert_eq!(cadence.issuance_duration_ms(), 86_400_000);
        assert_eq!(cadence.next_after(21_599).unwrap().issuance_epoch, Some(0));
        assert_eq!(cadence.next_after(43_199).unwrap().issuance_epoch, Some(1));
        assert_eq!(cadence.next_after(21_600).unwrap().issuance_epoch, None);
    }
    #[test]
    fn invalid_and_overflow_schedules_fail_closed() {
        assert!(SettlementCadence::new(0, 1).is_err());
        assert!(SettlementCadence::new(1, 0).is_err());
        assert!(SettlementCadence::new(YEAR_MS, 2).is_err());
        assert!(SettlementCadence::new(u64::MAX, 2).is_err());
        assert!(SettlementCadence::new(4_000, 1)
            .unwrap()
            .next_after(u64::MAX)
            .is_err());
        assert!(SettlementCadence::new(4_000, 1)
            .unwrap()
            .next_after(u64::MAX / 4_000)
            .is_err());
    }
}
