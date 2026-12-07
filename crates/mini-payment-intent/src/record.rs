use crate::codec::{Reader, Writer};
use crate::error::{IntentError, Result};
use crate::intent::PaymentIntent;

pub const MAX_CLAIM_BYTES: usize = 1 << 20;
pub const MAX_RESERVED_NOTES: usize = 64;
pub const MAX_SPEND_MARKER_BYTES: usize = 256;
const MAGIC: &[u8; 4] = b"MNPI";
const RECORD_VERSION: u8 = 1;
const MAX_INTENT_BYTES: usize = 8 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    Draft,
    Approved,
    Prepared,
    Submitted,
    Pending,
    Settled,
    RejectedFinal,
    ExpiredFinal,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Draft => "Draft",
            Stage::Approved => "Approved",
            Stage::Prepared => "Prepared",
            Stage::Submitted => "Submitted",
            Stage::Pending => "Pending",
            Stage::Settled => "Settled",
            Stage::RejectedFinal => "RejectedFinal",
            Stage::ExpiredFinal => "ExpiredFinal",
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Stage::Settled | Stage::RejectedFinal | Stage::ExpiredFinal
        )
    }
    /// A claim exists that could still settle.
    pub fn is_unresolved_with_claim(self) -> bool {
        matches!(self, Stage::Prepared | Stage::Submitted | Stage::Pending)
    }
    fn tag(self) -> u8 {
        self as u8
    }
    fn from_tag(t: u8) -> Result<Self> {
        Ok(match t {
            0 => Stage::Draft,
            1 => Stage::Approved,
            2 => Stage::Prepared,
            3 => Stage::Submitted,
            4 => Stage::Pending,
            5 => Stage::Settled,
            6 => Stage::RejectedFinal,
            7 => Stage::ExpiredFinal,
            _ => return Err(IntentError::Malformed("unknown stage")),
        })
    }
}

/// The exact claim the wallet authorized and will (re)broadcast, and what
/// funds it. Built by the wallet from the intent; the bytes are opaque here.
///
/// `claim_id` is the network-facing identity of the claim (for V3, its
/// `claim_id`) and `spend_markers` are the nullifiers it consumes -- the keys
/// a finality source is asked about. Use [`crate::prepared_from_v3`] so both
/// are derived from the claim itself rather than supplied separately.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PreparedClaim {
    pub claim_id: [u8; 32],
    pub claim_bytes: Vec<u8>,
    pub fee_atoms: u64,
    pub reserved_notes: Vec<[u8; 32]>,
    pub spend_markers: Vec<Vec<u8>>,
}

impl PreparedClaim {
    pub fn digest(&self) -> [u8; 32] {
        self.claim_id
    }
    fn validate(&self) -> Result<()> {
        if self.claim_bytes.is_empty() {
            return Err(IntentError::InvalidClaim("empty claim"));
        }
        if self.claim_bytes.len() > MAX_CLAIM_BYTES {
            return Err(IntentError::InvalidClaim("claim too large"));
        }
        if self.reserved_notes.is_empty() {
            return Err(IntentError::InvalidClaim("no funding notes reserved"));
        }
        if self.reserved_notes.len() > MAX_RESERVED_NOTES {
            return Err(IntentError::InvalidClaim("too many notes"));
        }
        let mut sorted = self.reserved_notes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != self.reserved_notes.len() {
            return Err(IntentError::InvalidClaim("duplicate note"));
        }
        if self.spend_markers.is_empty() || self.spend_markers.len() > MAX_RESERVED_NOTES {
            return Err(IntentError::InvalidClaim("bad spend marker count"));
        }
        if self
            .spend_markers
            .iter()
            .any(|m| m.is_empty() || m.len() > MAX_SPEND_MARKER_BYTES)
        {
            return Err(IntentError::InvalidClaim("bad spend marker"));
        }
        let mut markers = self.spend_markers.clone();
        markers.sort_unstable();
        markers.dedup();
        if markers.len() != self.spend_markers.len() {
            return Err(IntentError::InvalidClaim("duplicate spend marker"));
        }
        Ok(())
    }
}

/// What canonical finality evidence says about one claim digest. Each
/// resolution carries the digest of the evidence that proves it; producing
/// that evidence (and verifying it) is the oracle's job, never this crate's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OracleOutcome {
    /// No conclusive evidence. Never a reason to change state.
    Unknown,
    Finalized {
        evidence: [u8; 32],
    },
    /// Canonical rejection: this claim can never settle.
    Rejected {
        evidence: [u8; 32],
    },
    /// Canonical time passed the claim's expiry without it settling, so it
    /// can no longer settle.
    Expired {
        evidence: [u8; 32],
    },
}

/// The wallet's view of canonical finality. Implementations must answer from
/// verified finality evidence only -- not from a peer's say-so, a timeout or
/// the local clock.
pub trait SettlementOracle {
    fn outcome(&self, claim: &PreparedClaim) -> OracleOutcome;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PaymentRecord {
    intent: PaymentIntent,
    stage: Stage,
    prepared: Option<PreparedClaim>,
    /// Digest of the evidence that ended the intent, if any.
    resolution: Option<[u8; 32]>,
}

impl PaymentRecord {
    pub fn new(intent: PaymentIntent) -> Result<Self> {
        intent.validate()?;
        Ok(Self {
            intent,
            stage: Stage::Draft,
            prepared: None,
            resolution: None,
        })
    }
    pub fn intent(&self) -> &PaymentIntent {
        &self.intent
    }
    pub fn stage(&self) -> Stage {
        self.stage
    }
    pub fn prepared(&self) -> Option<&PreparedClaim> {
        self.prepared.as_ref()
    }
    pub fn resolution_evidence(&self) -> Option<&[u8; 32]> {
        self.resolution.as_ref()
    }

    fn illegal<T>(&self, action: &'static str) -> Result<T> {
        Err(IntentError::IllegalTransition {
            from: self.stage.name(),
            action,
        })
    }

    /// Draft -> Approved. The only place the local clock is consulted for a
    /// live intent: an already-expired intent must not be approved.
    pub fn approve(&mut self, now_ms: u64) -> Result<()> {
        if self.stage != Stage::Draft {
            return self.illegal("approve");
        }
        if now_ms >= self.intent.expiry_ms {
            return Err(IntentError::Expired);
        }
        self.stage = Stage::Approved;
        Ok(())
    }

    /// Approved -> Prepared. Fixes the claim bytes for the life of the intent.
    pub fn prepare(&mut self, claim: PreparedClaim) -> Result<()> {
        if self.stage != Stage::Approved {
            return self.illegal("prepare");
        }
        claim.validate()?;
        if claim.fee_atoms > self.intent.maximum_fee_atoms {
            return Err(IntentError::FeeAboveCap);
        }
        self.prepared = Some(claim);
        self.stage = Stage::Prepared;
        Ok(())
    }

    /// Prepared -> Submitted: the bytes were handed to the network.
    pub fn mark_submitted(&mut self) -> Result<()> {
        if self.stage != Stage::Prepared {
            return self.illegal("mark submitted");
        }
        self.stage = Stage::Submitted;
        Ok(())
    }

    /// Submitted -> Pending: some peer acknowledged receipt. Provisional only.
    pub fn mark_pending(&mut self) -> Result<()> {
        if self.stage != Stage::Submitted {
            return self.illegal("mark pending");
        }
        self.stage = Stage::Pending;
        Ok(())
    }

    /// The exact bytes to rebroadcast after a disconnect or restart. Never a
    /// fresh claim: this is what keeps a retry from being a second payment.
    pub fn claim_for_resubmission(&self) -> Option<&[u8]> {
        if self.stage.is_unresolved_with_claim() {
            self.prepared.as_ref().map(|c| c.claim_bytes.as_slice())
        } else {
            None
        }
    }

    /// Draft | Approved -> ExpiredFinal, local clock, only because nothing
    /// was ever prepared and so nothing exists that could settle.
    pub fn expire_unprepared(&mut self, now_ms: u64) -> Result<()> {
        if !matches!(self.stage, Stage::Draft | Stage::Approved) {
            return self.illegal("expire unprepared");
        }
        if now_ms < self.intent.expiry_ms {
            return Err(IntentError::IllegalTransition {
                from: self.stage.name(),
                action: "expire before expiry",
            });
        }
        self.stage = Stage::ExpiredFinal;
        Ok(())
    }

    /// Ask the oracle about the prepared claim and move to a terminal state
    /// only on conclusive canonical evidence. Returns whether the stage
    /// changed. A terminal record is never re-opened.
    pub fn reconcile(&mut self, oracle: &impl SettlementOracle) -> Result<bool> {
        if !self.stage.is_unresolved_with_claim() {
            return self.illegal("reconcile");
        }
        let claim = self.prepared.as_ref().expect("prepared stage has a claim");
        let (stage, evidence) = match oracle.outcome(claim) {
            OracleOutcome::Unknown => return Ok(false),
            OracleOutcome::Finalized { evidence } => (Stage::Settled, evidence),
            OracleOutcome::Rejected { evidence } => (Stage::RejectedFinal, evidence),
            OracleOutcome::Expired { evidence } => (Stage::ExpiredFinal, evidence),
        };
        self.stage = stage;
        self.resolution = Some(evidence);
        Ok(true)
    }

    // ---- persistence format ----

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::default();
        w.raw(MAGIC);
        w.u8(RECORD_VERSION);
        w.bytes(&self.intent.encode()?);
        w.u8(self.stage.tag());
        match &self.prepared {
            None => w.u8(0),
            Some(c) => {
                w.u8(1);
                w.raw(&c.claim_id);
                w.u64(c.fee_atoms);
                w.bytes(&c.claim_bytes);
                w.u32(c.reserved_notes.len() as u32);
                for n in &c.reserved_notes {
                    w.raw(n);
                }
                w.u32(c.spend_markers.len() as u32);
                for m in &c.spend_markers {
                    w.bytes(m);
                }
            }
        }
        match &self.resolution {
            None => w.u8(0),
            Some(e) => {
                w.u8(1);
                w.raw(e);
            }
        }
        Ok(w.0)
    }

    /// Strict decode that also rejects internally inconsistent records
    /// (a Settled record with no claim, a Draft with a claim, ...).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.raw(4)? != MAGIC || r.u8()? != RECORD_VERSION {
            return Err(IntentError::Malformed("bad magic or version"));
        }
        let intent = PaymentIntent::decode(r.bytes(MAX_INTENT_BYTES)?)?;
        let stage = Stage::from_tag(r.u8()?)?;
        let prepared = match r.u8()? {
            0 => None,
            1 => {
                let claim_id = r.arr32()?;
                let fee_atoms = r.u64()?;
                let claim_bytes = r.bytes(MAX_CLAIM_BYTES)?.to_vec();
                let n = r.u32()? as usize;
                if n > MAX_RESERVED_NOTES {
                    return Err(IntentError::Malformed("too many notes"));
                }
                let mut reserved_notes = Vec::with_capacity(n);
                for _ in 0..n {
                    reserved_notes.push(r.arr32()?);
                }
                let m = r.u32()? as usize;
                if m > MAX_RESERVED_NOTES {
                    return Err(IntentError::Malformed("too many spend markers"));
                }
                let mut spend_markers = Vec::with_capacity(m);
                for _ in 0..m {
                    spend_markers.push(r.bytes(MAX_SPEND_MARKER_BYTES)?.to_vec());
                }
                Some(PreparedClaim {
                    claim_id,
                    claim_bytes,
                    fee_atoms,
                    reserved_notes,
                    spend_markers,
                })
            }
            _ => return Err(IntentError::Malformed("bad prepared flag")),
        };
        let resolution = match r.u8()? {
            0 => None,
            1 => Some(r.arr32()?),
            _ => return Err(IntentError::Malformed("bad resolution flag")),
        };
        r.finish()?;
        let rec = Self {
            intent,
            stage,
            prepared,
            resolution,
        };
        rec.check_consistent()?;
        Ok(rec)
    }

    fn check_consistent(&self) -> Result<()> {
        let bad = |m| Err(IntentError::Malformed(m));
        if let Some(c) = &self.prepared {
            if c.validate().is_err() || c.fee_atoms > self.intent.maximum_fee_atoms {
                return bad("invalid prepared claim");
            }
        }
        let want_prepared = match self.stage {
            Stage::Draft | Stage::Approved => false,
            Stage::Prepared | Stage::Submitted | Stage::Pending | Stage::Settled => true,
            // An expired intent has a claim iff one was prepared.
            Stage::RejectedFinal => true,
            Stage::ExpiredFinal => self.prepared.is_some(),
        };
        if self.prepared.is_some() != want_prepared {
            return bad("claim presence inconsistent with stage");
        }
        let want_resolution = match self.stage {
            Stage::Settled | Stage::RejectedFinal => true,
            Stage::ExpiredFinal => self.prepared.is_some(),
            _ => false,
        };
        if self.resolution.is_some() != want_resolution {
            return bad("evidence presence inconsistent with stage");
        }
        Ok(())
    }
}
