//! Crash-safe payout reconciliation for a designated, already configured
//! settlement network. This module holds no key and builds no payment.
//! A caller supplies an approved, **already built** private claim as opaque
//! bytes plus its settlement reference; retries dispatch identical bytes.
//! Finalized is established only from a QC-backed LedgerChain, never a send ACK.
//!
//! Since D-0710 there is no transparent claim: a payout is a shielded claim
//! whose payee and amount are hidden, so this journal **cannot** check that the
//! claim pays the approved recipient the approved amount. That check belongs to
//! the wallet that built it (it recognises its own outputs); the journal checks
//! what it can see -- network, bounds, one payout per journal, and that the
//! recorded bytes never change once dispatched.
use crate::{payout_message, TreasuryApprovedPayout};
use mini_airdrop::ClaimOutcome;
use mini_crypto::hash::blake3_256;
use mini_execution::LedgerChain;
use mini_settlement::{SettlementRef, SettlementState};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Largest private claim a journal will hold (the evidence pool's own cap).
pub const MAX_PAYOUT_CLAIM_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutPhase {
    Pending,
    Authorized,
    Submitted,
    Finalized,
}

/// An already-built private claim, as opaque wire bytes, with the settlement
/// reference (digest and key images) its builder derived from it.
///
/// Constructing one asserts the caller's wallet built the claim to pay the
/// approved payout; nothing here can check that, by design (see the module
/// docs). Equality is over both fields, so a changed claim is a different
/// payout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltPayout {
    settlement: SettlementRef,
    wire: Vec<u8>,
}

impl BuiltPayout {
    pub fn new(settlement: SettlementRef, wire: Vec<u8>) -> io::Result<Self> {
        if wire.is_empty() || wire.len() > MAX_PAYOUT_CLAIM_BYTES {
            return Err(invalid("payout claim bytes are empty or oversized"));
        }
        Ok(Self { settlement, wire })
    }
    pub fn settlement(&self) -> &SettlementRef {
        &self.settlement
    }
    pub fn wire_bytes(&self) -> &[u8] {
        &self.wire
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.settlement.network_id());
        out.extend_from_slice(self.settlement.claim_digest());
        out.extend_from_slice(&self.settlement.valid_until_ms().to_be_bytes());
        out.push(self.settlement.key_images().len() as u8);
        for image in self.settlement.key_images() {
            out.push(image.len() as u8);
            out.extend_from_slice(image);
        }
        out.extend_from_slice(&(self.wire.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.wire);
        out
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        fn take<'a>(bytes: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
            if bytes.len() < n {
                return Err(invalid("truncated payout claim"));
            }
            let (head, rest) = bytes.split_at(n);
            *bytes = rest;
            Ok(head)
        }
        let mut rest = bytes;
        let network: [u8; 32] = take(&mut rest, 32)?.try_into().unwrap();
        let digest: [u8; 32] = take(&mut rest, 32)?.try_into().unwrap();
        let valid_until = u64::from_be_bytes(take(&mut rest, 8)?.try_into().unwrap());
        let count = take(&mut rest, 1)?[0] as usize;
        let mut images = Vec::new();
        for _ in 0..count {
            let len = take(&mut rest, 1)?[0] as usize;
            images.push(take(&mut rest, len)?.to_vec());
        }
        let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().unwrap()) as usize;
        if len > MAX_PAYOUT_CLAIM_BYTES {
            return Err(invalid("oversized payout claim"));
        }
        let wire = take(&mut rest, len)?.to_vec();
        if !rest.is_empty() {
            return Err(invalid("trailing bytes in payout claim"));
        }
        let settlement = SettlementRef::new(network, digest, images, valid_until)
            .map_err(|e| invalid(&e.to_string()))?;
        Self::new(settlement, wire)
    }
}

#[derive(Debug)]
pub struct PayoutJournal {
    path: PathBuf,
    binding: Vec<u8>,
    campaign: Vec<u8>,
    outcome: ClaimOutcome,
    network: [u8; 32],
    _lock: File,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Longest journal file: header, one claim, checksum.
const MAX_JOURNAL_BYTES: usize = MAX_PAYOUT_CLAIM_BYTES + 4096;

impl PayoutJournal {
    /// The configured network is a local trust input, not inferred from an
    /// untrusted payment. Campaign+identity select one stable journal forever.
    pub fn open(
        directory: &Path,
        campaign: &[u8],
        outcome: ClaimOutcome,
        network: [u8; 32],
    ) -> io::Result<Self> {
        if campaign.len() > mini_airdrop::MAX_CAMPAIGN_ID_BYTES
            || outcome.recipient.len() > mini_airdrop::MAX_RECIPIENT_BYTES
            || outcome.amount_micro == 0
        {
            return Err(invalid("invalid payout configuration"));
        }
        mini_durable::create_dir_all(directory)?;
        let mut key = b"mini-airdrop-treasury/payout-key/v2".to_vec();
        key.extend_from_slice(&(campaign.len() as u32).to_be_bytes());
        key.extend_from_slice(campaign);
        key.extend_from_slice(outcome.identity_root.as_str().as_bytes());
        let name: String = blake3_256(&key)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let lock = mini_durable::try_lock_exclusive(&directory.join(format!("{name}.lock")))?;
        let path = directory.join(format!("{name}.payout"));
        let mut binding = b"mini-airdrop-treasury/payout-journal/v2".to_vec();
        binding.extend_from_slice(&network);
        binding.extend_from_slice(&payout_message(campaign, &outcome));
        let journal = Self {
            path,
            binding,
            campaign: campaign.to_vec(),
            outcome,
            network,
            _lock: lock,
        };
        if !journal.path.try_exists()? {
            journal.write(PayoutPhase::Pending, None)?;
        }
        journal.read()?;
        Ok(journal)
    }

    /// Locally recorded progress, not independently authenticated finality.
    pub fn phase(&self) -> io::Result<PayoutPhase> {
        Ok(self.read()?.0)
    }
    pub fn pending_claim(&self) -> io::Result<Option<BuiltPayout>> {
        Ok(self.read()?.1)
    }

    pub fn authorize(&mut self, approval: &TreasuryApprovedPayout) -> io::Result<()> {
        self.check_approval(approval)?;
        let (phase, claim) = self.read()?;
        if phase == PayoutPhase::Pending {
            self.write(PayoutPhase::Authorized, None)?;
        } else {
            self.write(phase, claim.as_ref())?;
        }
        Ok(())
    }

    /// Persist Submitted *before* dispatch. Submission can be attempted more
    /// than once after an ambiguous failure, but always with the exact same
    /// built claim; the chain's key-image first-wins rule enforces idempotence.
    pub fn submit(
        &mut self,
        approval: &TreasuryApprovedPayout,
        claim: &BuiltPayout,
        dispatch: impl FnOnce(&BuiltPayout) -> io::Result<()>,
    ) -> io::Result<()> {
        self.check_approval(approval)?;
        self.check_claim(claim)?;
        let (phase, prior) = self.read()?;
        if phase == PayoutPhase::Pending {
            return Err(invalid("payout is not authorized"));
        }
        if let Some(prior) = &prior {
            if prior != claim {
                return Err(invalid("cannot replace an already submitted payment"));
            }
        }
        if phase == PayoutPhase::Finalized {
            return Ok(());
        }
        self.write(PayoutPhase::Submitted, Some(claim))?;
        dispatch(claim)
    }

    /// Returns true only when the supplied canonical chain proves this exact
    /// claim finalized (M2, M3). A claim whose key images another payment took
    /// first, a canonical rejection, or a partially finalized view fails closed.
    pub fn reconcile(&mut self, chain: &LedgerChain) -> io::Result<bool> {
        if chain.state().network_id() != self.network {
            return Err(invalid("wrong settlement network"));
        }
        let (_, claim) = self.read()?;
        let Some(claim) = claim else {
            return Ok(false);
        };
        // The deadline is a device-clock judgement; a payout stays pending
        // until the chain says otherwise, so time is pinned at zero here.
        match claim
            .settlement()
            .reconcile(chain.state(), 0)
            .map_err(|e| invalid(&e.to_string()))?
        {
            SettlementState::Finalized => {
                self.write(PayoutPhase::Finalized, Some(&claim))?;
                Ok(true)
            }
            SettlementState::RejectedConflict => Err(invalid(
                "canonical key images were consumed by another payment",
            )),
            SettlementState::RejectedCanonical(_) => Err(invalid(
                "canonical payment rejection; manual reconciliation required",
            )),
            _ => Ok(false),
        }
    }

    fn check_approval(&self, approval: &TreasuryApprovedPayout) -> io::Result<()> {
        if approval.campaign_id() != self.campaign || approval.outcome() != &self.outcome {
            return Err(invalid("approval does not bind this campaign and payout"));
        }
        Ok(())
    }
    fn check_claim(&self, claim: &BuiltPayout) -> io::Result<()> {
        if claim.settlement().network_id() != &self.network {
            return Err(invalid("payment does not match the authorized network"));
        }
        Ok(())
    }
    fn write(&self, phase: PayoutPhase, claim: Option<&BuiltPayout>) -> io::Result<()> {
        let mut bytes = self.binding.clone();
        bytes.push(match phase {
            PayoutPhase::Pending => 0,
            PayoutPhase::Authorized => 1,
            PayoutPhase::Submitted => 2,
            PayoutPhase::Finalized => 3,
        });
        let wire = claim.map(BuiltPayout::encode).unwrap_or_default();
        bytes.extend_from_slice(&(wire.len() as u32).to_be_bytes());
        bytes.extend(wire);
        let checksum = blake3_256(&bytes);
        bytes.extend_from_slice(&checksum);
        mini_durable::atomic_replace(&self.path, &bytes)
    }
    fn read(&self) -> io::Result<(PayoutPhase, Option<BuiltPayout>)> {
        let mut bytes = Vec::new();
        File::open(&self.path)?
            .take(MAX_JOURNAL_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let start = self.binding.len();
        if bytes.len() > MAX_JOURNAL_BYTES
            || bytes.len() < start + 37
            || !bytes.starts_with(&self.binding)
        {
            return Err(invalid("corrupt or transplanted payout journal"));
        }
        let phase = match bytes[start] {
            0 => PayoutPhase::Pending,
            1 => PayoutPhase::Authorized,
            2 => PayoutPhase::Submitted,
            3 => PayoutPhase::Finalized,
            _ => return Err(invalid("unknown payout phase")),
        };
        let len = u32::from_be_bytes(bytes[start + 1..start + 5].try_into().unwrap()) as usize;
        if len > MAX_JOURNAL_BYTES
            || bytes.len() != start + 5 + len + 32
            || blake3_256(&bytes[..bytes.len() - 32]) != bytes[bytes.len() - 32..]
        {
            return Err(invalid("corrupt payout record"));
        }
        let requires_claim = matches!(phase, PayoutPhase::Submitted | PayoutPhase::Finalized);
        if requires_claim != (len != 0) {
            return Err(invalid("inconsistent payout phase"));
        }
        let claim = if len == 0 {
            None
        } else {
            let claim = BuiltPayout::decode(&bytes[start + 5..start + 5 + len])?;
            self.check_claim(&claim)?;
            Some(claim)
        };
        Ok((phase, claim))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_mini::{Capabilities, Controller, Did, Kel};
    use mini_chain::{
        sign_vote, BlockHeader, QuorumCertificate, ValidatorOracle, ValidatorSet, VoteKind,
    };
    use mini_execution::{
        ClaimVerifier, NullifierRecord, SettlementBlockBody, ShieldedClaimEffects,
        ShieldedGenesisAllocation, ShieldedOutput,
    };
    use mini_settlement::MININET_NETWORK_ID;
    use mini_treasury::TreasurySignerSet;
    use std::collections::BTreeMap;

    struct Directory(BTreeMap<String, Kel>);
    impl ValidatorOracle for Directory {
        fn kel(&self, did: &Did) -> Option<&Kel> {
            self.0.get(did.scid())
        }
    }

    const IMAGE: [u8; 32] = [0x31; 32];
    const OTHER_IMAGE: [u8; 32] = [0x32; 32];
    const DIGEST: [u8; 32] = [0xd1; 32];
    const OTHER_DIGEST: [u8; 32] = [0xd2; 32];

    fn funding() -> ShieldedOutput {
        ShieldedOutput {
            public_key: vec![7; 32],
            amount_commitment: vec![8; 32],
        }
    }

    /// Stands in for `mini-shielded-verify` (this crate keeps off the value
    /// stack): vouches for the two digests this test builds.
    struct StandIn;
    impl ClaimVerifier for StandIn {
        fn verify_claim(
            &self,
            _: &[u8; 32],
            digest: &[u8; 32],
            _: &[NullifierRecord],
        ) -> Option<ShieldedClaimEffects> {
            [DIGEST, OTHER_DIGEST]
                .contains(digest)
                .then(|| ShieldedClaimEffects {
                    ring_members: vec![funding()],
                    outputs: vec![ShieldedOutput {
                        public_key: digest.to_vec(),
                        amount_commitment: vec![9; 32],
                    }],
                    fee_micro: 0,
                })
        }
        fn verify_genesis_allocation(&self, _: &[u8; 32], _: &ShieldedGenesisAllocation) -> bool {
            true
        }
    }

    fn built(digest: [u8; 32], image: [u8; 32]) -> BuiltPayout {
        BuiltPayout::new(
            SettlementRef::new(MININET_NETWORK_ID, digest, vec![image.to_vec()], 10_000).unwrap(),
            vec![0xcc; 64],
        )
        .unwrap()
    }

    fn genesis() -> LedgerChain {
        LedgerChain::genesis_with_shielded_allocations(
            MININET_NETWORK_ID,
            vec![ShieldedGenesisAllocation {
                output: funding(),
                amount_micro: 100,
            }],
            &StandIn,
        )
        .unwrap()
    }

    fn finalize(chain: &mut LedgerChain, claim: &BuiltPayout) {
        let mut directory = Directory(BTreeMap::new());
        let signers: Vec<_> = (0..4)
            .map(|_| {
                let mut root = Controller::incept_single().unwrap();
                let device = Controller::incept_device_single_from_seeds(
                    &root.did(),
                    &mini_crypto::random::random_32().unwrap(),
                    &mini_crypto::random::random_32().unwrap(),
                )
                .unwrap();
                root.delegate_device(&device.did(), Capabilities::primary())
                    .unwrap();
                directory.0.insert(root.did().scid().into(), root.kel());
                directory.0.insert(device.did().scid().into(), device.kel());
                (root, device)
            })
            .collect();
        let validators = ValidatorSet::new(signers.iter().map(|(r, _)| r.did()).collect()).unwrap();
        let body = SettlementBlockBody::default().with_nullifiers(
            claim
                .settlement()
                .key_images()
                .iter()
                .map(|i| NullifierRecord::new(i.clone(), *claim.settlement().claim_digest()))
                .collect(),
        );
        let next = mini_execution::apply_block_with_verifier(chain.state(), &body, Some(&StandIn))
            .unwrap();
        let height = chain.height() + 1;
        let header = BlockHeader {
            height,
            prev_hash: chain.tip_hash(),
            state_root: next.commitment(),
            body_root: body.hash(),
            timestamp_ms: height,
            proposer: signers[0].0.did(),
        };
        let hash = header.hash();
        let qc = QuorumCertificate {
            height,
            round: 0,
            block_hash: hash,
            votes: signers[..3]
                .iter()
                .map(|(r, d)| sign_vote(VoteKind::Precommit, height, 0, hash, &r.did(), d))
                .collect(),
        };
        chain
            .apply_finalized_block_with_verifier(
                &header,
                &body,
                &qc,
                &validators,
                &directory,
                Some(&StandIn),
            )
            .unwrap();
    }

    fn approved(campaign: &[u8], outcome: &ClaimOutcome) -> TreasuryApprovedPayout {
        let signer = Controller::incept_single().unwrap();
        let signer_set = TreasurySignerSet::new(vec![signer.did()], 1).unwrap();
        let kel = signer.kel();
        let signatures = signer.sign_message(&payout_message(campaign, outcome));
        crate::verify_payout_approvals(campaign, outcome, &signer_set, &[(&kel, &signatures)])
            .unwrap()
    }
    fn fixture() -> (PathBuf, ClaimOutcome) {
        let root = std::env::temp_dir().join(format!(
            "payout-journal-{}-{}",
            std::process::id(),
            mini_crypto::random::random_32()
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let outcome = ClaimOutcome {
            identity_root: Controller::incept_single().unwrap().did(),
            amount_micro: 100,
            // An opaque shielded recipient address, not a ledger account.
            recipient: vec![0x55; 64],
        };
        (root, outcome)
    }

    #[test]
    fn failed_submission_reopens_and_finalizes_exact_payment_with_real_quorum() {
        let (root, outcome) = fixture();
        let approval = approved(b"campaign", &outcome);
        let claim = built(DIGEST, IMAGE);
        let mut chain = genesis();
        let mut journal =
            PayoutJournal::open(&root, b"campaign", outcome.clone(), MININET_NETWORK_ID).unwrap();
        assert!(journal
            .submit(&approval, &claim, |_| panic!(
                "must not dispatch before authorization"
            ))
            .is_err());
        journal.authorize(&approval).unwrap();
        assert!(journal
            .submit(&approval, &claim, |_| Err(io::Error::other(
                "connection lost"
            )))
            .is_err());
        assert_eq!(journal.phase().unwrap(), PayoutPhase::Submitted);
        assert!(!journal.reconcile(&chain).unwrap());
        drop(journal);
        let mut journal =
            PayoutJournal::open(&root, b"campaign", outcome, MININET_NETWORK_ID).unwrap();
        assert_eq!(journal.pending_claim().unwrap(), Some(claim.clone()));
        journal
            .submit(&approval, &claim, |actual| {
                finalize(&mut chain, actual);
                Ok(())
            })
            .unwrap();
        assert!(journal.reconcile(&chain).unwrap());
        assert_eq!(journal.phase().unwrap(), PayoutPhase::Finalized);
        journal
            .submit(&approval, &claim, |_| {
                panic!("must not re-dispatch finalized payout")
            })
            .unwrap();
        drop(journal);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cross_campaign_approval_and_changed_submitted_claim_are_refused() {
        let (root, outcome) = fixture();
        let mut journal =
            PayoutJournal::open(&root, b"campaign", outcome.clone(), MININET_NETWORK_ID).unwrap();
        assert!(journal.authorize(&approved(b"other", &outcome)).is_err());
        let approval = approved(b"campaign", &outcome);
        journal.authorize(&approval).unwrap();
        let first = built(DIGEST, IMAGE);
        journal.submit(&approval, &first, |_| Ok(())).unwrap();
        let second = built(OTHER_DIGEST, OTHER_IMAGE);
        assert!(journal
            .submit(&approval, &second, |_| panic!(
                "second payment must not escape"
            ))
            .is_err());
        assert_eq!(journal.pending_claim().unwrap(), Some(first));
        drop(journal);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_payment_whose_key_images_another_claim_took_first_fails_closed() {
        // M3: the canonical ordering, not the journal, decides a conflict.
        // The journal never reports Finalized for a payment that lost.
        let (root, outcome) = fixture();
        let approval = approved(b"campaign", &outcome);
        let mut chain = genesis();
        finalize(&mut chain, &built(OTHER_DIGEST, IMAGE));
        let mut journal =
            PayoutJournal::open(&root, b"campaign", outcome, MININET_NETWORK_ID).unwrap();
        journal.authorize(&approval).unwrap();
        journal
            .submit(&approval, &built(DIGEST, IMAGE), |_| Ok(()))
            .unwrap();
        assert!(journal.reconcile(&chain).is_err());
        assert_eq!(journal.phase().unwrap(), PayoutPhase::Submitted);
        drop(journal);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_claim_for_another_network_is_refused_and_a_tampered_journal_is_detected() {
        let (root, outcome) = fixture();
        let approval = approved(b"campaign", &outcome);
        let mut journal =
            PayoutJournal::open(&root, b"campaign", outcome.clone(), MININET_NETWORK_ID).unwrap();
        journal.authorize(&approval).unwrap();
        let foreign = BuiltPayout::new(
            SettlementRef::new([0xee; 32], DIGEST, vec![IMAGE.to_vec()], 10_000).unwrap(),
            vec![1; 8],
        )
        .unwrap();
        assert!(journal.submit(&approval, &foreign, |_| Ok(())).is_err());
        journal
            .submit(&approval, &built(DIGEST, IMAGE), |_| Ok(()))
            .unwrap();
        let path = journal.path.clone();
        drop(journal);
        let mut bytes = std::fs::read(&path).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(
            PayoutJournal::open(&root, b"campaign", outcome, MININET_NETWORK_ID).is_err(),
            "a journal edited after the fact is refused, never trusted"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
