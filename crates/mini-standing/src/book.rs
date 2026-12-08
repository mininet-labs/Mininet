//! The beta standing function: stored, verified vouches in, a
//! [`Standing`] per identity root out.
//!
//! Nothing here is a new scoring theory. It composes, in order, the pieces
//! `mini-uniqueness` already ships and its adversarial simulator already
//! measures:
//!
//! 1. every non-withdrawn, unexpired verified vouch becomes one undirected edge
//!    in a [`VouchGraph`], with the policy's per-root degree cap;
//! 2. [`trust_scores`] propagates trust outward from the **device-local seed
//!    set** (the roots this device's owner chose to trust);
//! 3. [`vouch_strengths`] turns mass into a 0..=100 strength;
//! 4. one `VouchingGraph` [`SignalEvidence`] per root is fed to
//!    [`PersonhoodPolicy::standing`], which decides Full / Provisional /
//!    Unvouched exactly as published.
//!
//! On top of that the beta applies three **conservative guards**, each of which
//! can only lower a standing, never raise one:
//!
//! - no seeds, or no reached root with at least `min_degree` vouches (so no
//!   meaningful reference for "typical established member"), means nobody but
//!   the seeds themselves has standing: `vouch_strengths` would otherwise
//!   score every reached root 100 against an empty reference;
//! - a root with fewer than `min_degree` distinct vouchers is never Full (the
//!   simulator's finding: fewer than three vouches must never reach Full);
//! - a root with no evidence at all is `Unvouched`, never Full.
//!
//! ## What this is not
//!
//! This is **identity-root standing from a device-local web of trust**, not
//! verified personhood and not one-human-one-vote. One person can hold many
//! roots; a handful of colluding trusted roots can lift a cluster (the
//! simulator records this as a documented limit); the seed set is each
//! device's own choice, so two devices can legitimately disagree; and
//! physical-presence evidence is not collected by this store at all. Sybil
//! resistance is the project's open question (roadmap #18) and this does not
//! answer it.

use std::collections::{HashMap, HashSet};

use did_mini::Did;
use mini_uniqueness::{
    recommended_iterations, trust_scores, vouch_strengths, HumanRecord, PersonhoodPolicy,
    SignalEvidence, SignalSource, Standing, VouchGraph, VouchVerdict,
};

/// The label every surface must show next to a standing computed here.
pub const POLICY_LABEL: &str = "beta identity-root standing (device-local seeds, vouching graph only; not verified personhood)";

/// The beta policy: the published personhood policy plus the conservative
/// floor parameters. Plain data; the digest names exactly these values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BetaStandingPolicy {
    /// The `mini-uniqueness` policy that decides Full / Provisional / Unvouched.
    pub personhood: PersonhoodPolicy,
    /// Vouches a root needs to be Full, and the divisor floor in
    /// `vouch_strengths` (the simulator's `MIN_DEGREE` scale).
    pub min_degree: u32,
    /// Which percentile of established roots defines strength 100.
    pub reference_percentile: u32,
}

impl BetaStandingPolicy {
    /// The beta defaults: `PersonhoodPolicy::starting_point()`, three vouches,
    /// 75th percentile reference (the simulator uses 6 and 75 at a larger scale;
    /// 3 is the smallest value for which its "fewer than 3 never Full" bound
    /// holds, chosen so a small tester group can reach Full).
    pub fn beta() -> Self {
        BetaStandingPolicy {
            personhood: PersonhoodPolicy::starting_point(),
            min_degree: 3,
            reference_percentile: 75,
        }
    }

    /// A digest naming exactly this policy.
    pub fn digest(&self) -> [u8; 32] {
        let mut input = b"mininet/standing/beta-policy/v1\0".to_vec();
        input.extend_from_slice(&self.personhood.digest());
        input.extend_from_slice(&self.min_degree.to_be_bytes());
        input.extend_from_slice(&self.reference_percentile.to_be_bytes());
        mini_crypto::HashAlgorithm::Blake3.digest(&input)
    }
}

/// Why a root has the standing it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// A root this device's owner configured as a trust anchor.
    Anchor,
    /// Judged by `PersonhoodPolicy::standing` over seed-anchored vouching evidence.
    Evidence,
    /// Reached by the graph but fewer than `min_degree` vouchers: capped below Full.
    BelowDegreeFloor,
    /// Not enough established roots to define a reference: nobody is promoted.
    NoReference,
    /// No stored evidence names this root.
    NoEvidence,
}

impl Basis {
    /// A short stable label.
    pub fn label(self) -> &'static str {
        match self {
            Basis::Anchor => "anchor",
            Basis::Evidence => "evidence",
            Basis::BelowDegreeFloor => "below-degree-floor",
            Basis::NoReference => "no-reference",
            Basis::NoEvidence => "no-evidence",
        }
    }
}

/// One identity root's computed standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandingReport {
    /// The graded standing.
    pub standing: Standing,
    /// Seed-anchored vouching strength, 0..=100.
    pub vouch_strength: u8,
    /// Distinct vouching identity roots counted.
    pub vouchers: u32,
    /// Why.
    pub basis: Basis,
}

impl StandingReport {
    const NONE: StandingReport = StandingReport {
        standing: Standing::Unvouched,
        vouch_strength: 0,
        vouchers: 0,
        basis: Basis::NoEvidence,
    };
}

/// A snapshot of every root the evidence mentions, at one moment.
#[derive(Debug, Clone)]
pub struct StandingBook {
    entries: HashMap<Did, StandingReport>,
    /// The instant the book was computed for (ms).
    pub as_of_ms: u64,
    /// Digest of the [`BetaStandingPolicy`] used.
    pub policy_digest: [u8; 32],
    /// Vouch edges that counted.
    pub edges: usize,
    /// Trust anchors configured.
    pub anchors: usize,
}

impl StandingBook {
    /// The standing of `root`: `Unvouched` when nothing names it. Never Full by default.
    pub fn standing_of(&self, root: &Did) -> Standing {
        self.report_of(root).standing
    }

    /// The full report for `root`.
    pub fn report_of(&self, root: &Did) -> StandingReport {
        self.entries
            .get(root)
            .copied()
            .unwrap_or(StandingReport::NONE)
    }

    /// Every root with a report, sorted by DID for stable output.
    pub fn reports(&self) -> Vec<(&Did, StandingReport)> {
        let mut all: Vec<_> = self.entries.iter().map(|(d, r)| (d, *r)).collect();
        all.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        all
    }
}

/// Compute standings from verified, non-withdrawn vouches.
///
/// `now_ms` is both the decay clock and a cut-off: a vouch asserted after
/// `now_ms` is ignored, so evaluating "as of a vote's close" does not count
/// evidence from after the close.
pub fn compute_book(
    verdicts: &[VouchVerdict],
    seeds: &[Did],
    policy: &BetaStandingPolicy,
    now_ms: u64,
) -> StandingBook {
    let personhood = &policy.personhood;
    let mut edges: Vec<&VouchVerdict> = verdicts
        .iter()
        .filter(|v| v.at_ms <= now_ms && now_ms - v.at_ms < personhood.zero_after_ms)
        .collect();
    edges.sort_by_key(|a| (a.at_ms, a.pair_key()));

    let mut graph = VouchGraph::new();
    let mut latest: HashMap<Did, u64> = HashMap::new();
    let mut counted = 0usize;
    for v in edges {
        let fresh = !graph.neighbors(&v.a_root).any(|n| *n == v.b_root);
        if graph.add_verdict_capped(v, personhood.max_vouch_degree as usize) {
            if fresh {
                counted += 1;
            }
            for root in [&v.a_root, &v.b_root] {
                let at = latest.entry(root.clone()).or_insert(0);
                *at = (*at).max(v.at_ms);
            }
        }
    }

    let anchors: HashSet<&Did> = seeds.iter().collect();
    let min_degree = policy.min_degree.max(1);
    let iterations = recommended_iterations(graph.node_count());
    let trust = trust_scores(&graph, seeds, iterations);
    let strengths = vouch_strengths(&graph, &trust, min_degree, policy.reference_percentile);
    // `vouch_strengths` scores everything 100 against an empty reference; refuse
    // to promote anyone unless a real set of established roots exists.
    let has_reference = trust
        .iter()
        .any(|(n, m)| *m > 0 && graph.degree(n) as u32 >= min_degree);

    let mut entries: HashMap<Did, StandingReport> = HashMap::new();
    for node in graph.nodes() {
        let vouchers = graph.degree(node) as u32;
        let strength = strengths.get(node).copied().unwrap_or(0);
        let report = if anchors.contains(node) {
            StandingReport {
                standing: Standing::Full,
                vouch_strength: strength,
                vouchers,
                basis: Basis::Anchor,
            }
        } else if !has_reference {
            StandingReport {
                standing: Standing::Unvouched,
                vouch_strength: 0,
                vouchers,
                basis: Basis::NoReference,
            }
        } else if strength == 0 {
            StandingReport {
                standing: Standing::Unvouched,
                vouch_strength: 0,
                vouchers,
                basis: Basis::NoEvidence,
            }
        } else {
            let mut record = HumanRecord::new();
            record.record(SignalEvidence {
                source: SignalSource::VouchingGraph,
                strength: u32::from(strength),
                recorded_at_ms: latest.get(node).copied().unwrap_or(0),
            });
            let judged = personhood.standing(&record, now_ms, false);
            if judged == Standing::Full && vouchers < min_degree {
                StandingReport {
                    standing: Standing::Provisional,
                    vouch_strength: strength,
                    vouchers,
                    basis: Basis::BelowDegreeFloor,
                }
            } else {
                StandingReport {
                    standing: judged,
                    vouch_strength: strength,
                    vouchers,
                    basis: Basis::Evidence,
                }
            }
        };
        entries.insert(node.clone(), report);
    }
    // Anchors that no vouch mentions are still anchors.
    for anchor in &anchors {
        entries.entry((*anchor).clone()).or_insert(StandingReport {
            standing: Standing::Full,
            vouch_strength: 0,
            vouchers: 0,
            basis: Basis::Anchor,
        });
    }

    StandingBook {
        entries,
        as_of_ms: now_ms,
        policy_digest: policy.digest(),
        edges: counted,
        anchors: anchors.len(),
    }
}

/// A short human label for a [`Standing`].
pub fn standing_label(standing: Standing) -> &'static str {
    match standing {
        Standing::Full => "full",
        Standing::Provisional => "provisional",
        Standing::Unvouched => "unvouched",
    }
}
