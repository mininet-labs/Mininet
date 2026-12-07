//! A finality oracle over a canonical-ledger view of nullifiers.
//!
//! The chain finalizes opaque facts: *this nullifier was first spent by this
//! claim, certified by this evidence*. That is all the wallet needs, and it is
//! all this module reads -- no dependency on `mini-execution`/`mini-chain`
//! (they sit on the governance side of the wall); the caller implements
//! [`FinalityView`] over its chain state and finality certificates.

use crate::record::{OracleOutcome, PreparedClaim, SettlementOracle};

/// A finalized spend of one nullifier.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FinalizedSpend {
    /// The claim that first spent the nullifier.
    pub claim_id: [u8; 32],
    /// Digest of the finality evidence (e.g. block header + quorum
    /// certificate) the caller verified for that finalization.
    pub evidence: [u8; 32],
}

pub trait FinalityView {
    /// Who first spent `nullifier`, if the canonical ledger finalized it.
    /// Must answer only from verified finality evidence.
    fn finalized_spend(&self, nullifier: &[u8]) -> Option<FinalizedSpend>;

    /// Evidence that the canonical ledger rejected this exact claim.
    fn rejection(&self, _claim_id: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }
}

/// [`SettlementOracle`] over a [`FinalityView`].
///
/// - Every input is asked about; a claim is all-or-nothing (M1).
/// - Any nullifier finalized under a *different* claim means this claim can
///   never settle: `Rejected`, with that finalization's evidence.
/// - All nullifiers finalized under this claim, with one common evidence
///   digest: `Finalized`.
/// - Anything else -- none finalized, only some finalized under this claim,
///   or evidence that disagrees -- is `Unknown`. It never guesses.
/// - It never returns `Expired`: a claim with no expiry binding can still be
///   included at any later time, so absence of finality proves nothing.
///   (V3 claims carry no expiry field; see D-0573 on this gap.)
pub struct ChainOracle<V: FinalityView>(pub V);

impl<V: FinalityView> SettlementOracle for ChainOracle<V> {
    fn outcome(&self, claim: &PreparedClaim) -> OracleOutcome {
        if let Some(evidence) = self.0.rejection(&claim.claim_id) {
            return OracleOutcome::Rejected { evidence };
        }
        let mut mine: Vec<FinalizedSpend> = Vec::new();
        for marker in &claim.spend_markers {
            match self.0.finalized_spend(marker) {
                None => {}
                Some(s) if s.claim_id == claim.claim_id => mine.push(s),
                Some(other) => {
                    return OracleOutcome::Rejected {
                        evidence: other.evidence,
                    }
                }
            }
        }
        if mine.len() == claim.spend_markers.len()
            && mine.iter().all(|s| s.evidence == mine[0].evidence)
        {
            OracleOutcome::Finalized {
                evidence: mine[0].evidence,
            }
        } else {
            OracleOutcome::Unknown
        }
    }
}
