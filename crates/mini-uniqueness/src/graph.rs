//! Signal (a): the social-vouching graph, and a SybilRank-style trust
//! propagation over it (whitepaper SS5: "a well-studied family of
//! techniques... because authentic human social graphs have a shape that
//! manufactured ones struggle to imitate").
//!
//! The graph is built from verified [`crate::verify::VouchVerdict`]s: an
//! edge exists between two identity roots only once **both** devices signed
//! one mutual transcript (there is no wire shape for a one-sided "I vouch
//! for you but you never agreed" claim — see [`crate::vouch`]), which
//! structurally rules out unilaterally fabricating vouches for real humans
//! who never participated.
//!
//! ## Why trust propagation, not just an edge count
//!
//! A Sybil farm can manufacture arbitrarily many internal edges among its
//! own fake identities, but it cannot manufacture edges *from* genuine
//! humans who never met it. Propagating trust outward from a small seed set
//! (the founding cohort, whitepaper SS12) for a small, bounded number of
//! rounds means a node's score reflects how well-connected it is *to the
//! trusted region*, not how many edges it has in total — a dense inbred
//! Sybil cluster with only one or two edges into the honest graph receives
//! almost no trust no matter how large it grows internally. This is the
//! well-known SybilRank technique (Cao et al., 2012); what follows is a
//! from-scratch, integer-only reimplementation of that algorithm's shape,
//! not a port of any specific codebase.
//!
//! ## Honest limits
//!
//! This is the core propagation primitive, not a calibrated production
//! defense: seed-set governance (who counts as a trusted seed, and how that
//! set changes as the founding cohort's position dilutes — whitepaper SS5),
//! a real acceptance threshold, and the exact iteration count for a
//! network of real size are all `pending` tuning decisions, deliberately
//! left as caller-supplied parameters rather than hardcoded here.

use std::collections::{HashMap, HashSet};

use did_mini::Did;

use crate::verify::VouchVerdict;

/// Fixed-point scale for trust mass. All arithmetic here is integer, so a
/// computation over the same graph always produces exactly the same scores
/// on every device — the same "all integer, so exactly reproducible"
/// convention `mini-reward` uses for accrual.
pub const TRUST_SCALE: u64 = 1_000_000;

/// An undirected graph of verified mutual vouches between identity roots.
#[derive(Debug, Default)]
pub struct VouchGraph {
    edges: HashMap<Did, HashSet<Did>>,
}

impl VouchGraph {
    /// A new, empty graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a verified vouch as one undirected edge.
    pub fn add_verdict(&mut self, verdict: &VouchVerdict) {
        self.edges
            .entry(verdict.a_root.clone())
            .or_default()
            .insert(verdict.b_root.clone());
        self.edges
            .entry(verdict.b_root.clone())
            .or_default()
            .insert(verdict.a_root.clone());
    }

    /// Record a verified vouch only if neither side would exceed `max_degree`
    /// distinct vouches. Returns whether the edge is now present. Capping
    /// degree raises the cost of a farm pumping one root with many cheap
    /// vouches and bounds how much trust any one root can fan out. Re-adding
    /// an existing edge is idempotent and always allowed.
    pub fn add_verdict_capped(&mut self, verdict: &VouchVerdict, max_degree: usize) -> bool {
        let exists = self
            .edges
            .get(&verdict.a_root)
            .is_some_and(|n| n.contains(&verdict.b_root));
        if !exists
            && (self.degree(&verdict.a_root) >= max_degree
                || self.degree(&verdict.b_root) >= max_degree)
        {
            return false;
        }
        self.add_verdict(verdict);
        true
    }

    /// How many distinct identity roots have vouched for `node`.
    pub fn degree(&self, node: &Did) -> usize {
        self.edges.get(node).map(HashSet::len).unwrap_or(0)
    }

    /// Every identity root with at least one recorded vouch.
    pub fn nodes(&self) -> impl Iterator<Item = &Did> {
        self.edges.keys()
    }

    /// The identity roots `node` has a mutual vouch with.
    pub fn neighbors(&self, node: &Did) -> impl Iterator<Item = &Did> {
        self.edges.get(node).into_iter().flatten()
    }

    /// Total distinct identity roots in the graph.
    pub fn node_count(&self) -> usize {
        self.edges.len()
    }
}

/// Turn raw trust mass into a 0..=100 vouching strength per node.
///
/// Raw mass is proportional to how many vouches a node holds, which would
/// shut honest newcomers out; dividing by the bare degree instead would make
/// a fake identity with a single vouch from a colluder look perfect. The
/// middle path: divide by `max(degree, min_degree)`, so a newcomer with a few
/// vouches earns proportional strength while an attacker needs about
/// `min_degree` vouches *per fake identity* to look established. The reference
/// (what 100 means) is the `reference_percentile`-th value of that quantity
/// over reached nodes of degree at least `min_degree`, so a flood of
/// low-trust fake nodes cannot drag the reference down.
pub fn vouch_strengths(
    graph: &VouchGraph,
    trust: &HashMap<Did, u64>,
    min_degree: u32,
    reference_percentile: u32,
) -> HashMap<Did, u8> {
    let d0 = u64::from(min_degree.max(1));
    let per = |node: &Did, mass: u64| mass / (graph.degree(node) as u64).max(d0);
    let mut established: Vec<u64> = trust
        .iter()
        .filter(|(n, m)| **m > 0 && graph.degree(n) as u64 >= d0)
        .map(|(n, m)| per(n, *m))
        .collect();
    established.sort_unstable();
    let reference = if established.is_empty() {
        1
    } else {
        let idx = (established.len() - 1) * reference_percentile.min(100) as usize / 100;
        established[idx].max(1)
    };
    trust
        .iter()
        .map(|(n, m)| (n.clone(), (per(n, *m) * 100 / reference).min(100) as u8))
        .collect()
}

/// Per-epoch cap on how many new vouches one identity root may form, so a
/// farm cannot mint a dense web of vouches quickly. Pure bookkeeping; the
/// caller picks the cap from the stage in force and the epoch from consensus.
#[derive(Debug, Default)]
pub struct VouchQuota {
    used: HashMap<(Did, u64), u32>,
}

impl VouchQuota {
    /// An empty quota ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Spend one vouch for `root` in `epoch` if under `cap`; both parties of a
    /// vouch should be charged (call once per side). Returns whether allowed.
    pub fn try_spend(&mut self, root: &Did, epoch: u64, cap: u32) -> bool {
        let used = self.used.entry((root.clone(), epoch)).or_insert(0);
        if *used >= cap {
            return false;
        }
        *used += 1;
        true
    }

    /// Drop bookkeeping for epochs before `epoch`.
    pub fn forget_before(&mut self, epoch: u64) {
        self.used.retain(|(_, e), _| *e >= epoch);
    }
}

/// A reasonable default iteration count for a graph of `node_count` nodes:
/// twice `ceil(log2(node_count))`, computed on integers.
///
/// SybilRank's guidance is O(log n) steps. The factor of two is there because
/// [`trust_scores`] is a lazy walk: only half the mass moves per step, so it
/// needs about twice as many steps to reach as far. In the adversarial
/// measurements this count reaches the same honest roots as the earlier
/// non-lazy walk did in `ceil(log2 n)` steps, and gives a Sybil cluster no more
/// than that walk gave it. Fewer steps would give a cluster somewhat less and
/// leave some honest roots at the edge of the graph below full strength.
/// Callers may always supply their own; this is a starting point, not a frozen
/// parameter.
pub fn recommended_iterations(node_count: usize) -> u32 {
    if node_count < 2 {
        return 1;
    }
    let ceil_log2 = usize::BITS - (node_count - 1).leading_zeros();
    2 * ceil_log2
}

/// Propagate trust outward from `seeds` for `iterations` rounds, returning
/// every reached node's accumulated trust mass. Nodes with no path to any
/// seed within `iterations` hops score zero.
///
/// Each round, a node keeps half of its trust and splits the other half evenly
/// across its edges. Whatever does not divide evenly also stays with the node,
/// so the total is exactly [`TRUST_SCALE`] per distinct seed after every round:
/// trust is neither fabricated nor lost. A seed with no vouches keeps its own.
///
/// Keeping half (a *lazy* walk) is what makes the result stable. When a node
/// passed everything on, a graph with two sides — organisers on one, the
/// members they vouch for on the other — swung its whole mass from side to side
/// each round. Whether members had full standing then depended on the parity of
/// `iterations`, and one person joining could take it from everyone else.
///
/// Seed nodes are not re-injected each round (this is a bounded power
/// iteration, not a random walk with restart): after few rounds, distance from
/// the trusted seed set dominates the score, which is exactly the property that
/// discounts Sybil clusters.
pub fn trust_scores(graph: &VouchGraph, seeds: &[Did], iterations: u32) -> HashMap<Did, u64> {
    let mut trust: HashMap<Did, u64> = HashMap::new();
    for seed in seeds {
        trust.insert(seed.clone(), TRUST_SCALE);
    }

    for _ in 0..iterations {
        let mut next: HashMap<Did, u64> = HashMap::new();
        for (node, mass) in &trust {
            let degree = graph.degree(node) as u64;
            let share = (mass / 2).checked_div(degree).unwrap_or(0);
            *next.entry(node.clone()).or_insert(0) += mass - share * degree;
            if share == 0 {
                continue;
            }
            for neighbor in graph.neighbors(node) {
                *next.entry(neighbor.clone()).or_insert(0) += share;
            }
        }
        trust = next;
    }

    trust
}

#[cfg(test)]
mod tests {
    use super::*;
    use did_mini::Controller;

    fn did(seed: u8) -> Did {
        let c = seed;
        Controller::incept_single_from_seeds(&[c; 32], &[c.wrapping_add(1); 32])
            .unwrap()
            .did()
    }

    fn verdict(a: &Did, b: &Did) -> VouchVerdict {
        VouchVerdict {
            a_root: a.clone(),
            b_root: b.clone(),
            at_ms: 0,
        }
    }

    #[test]
    fn vouch_quota_is_per_root_per_epoch() {
        let (a, b) = (did(1), did(2));
        let mut q = VouchQuota::new();
        assert!(q.try_spend(&a, 5, 2));
        assert!(q.try_spend(&a, 5, 2));
        assert!(!q.try_spend(&a, 5, 2));
        assert!(q.try_spend(&b, 5, 2));
        assert!(q.try_spend(&a, 6, 2));
        q.forget_before(6);
        assert!(q.try_spend(&a, 5, 2));
    }

    #[test]
    fn degree_cap_blocks_new_edges_but_allows_idempotent_readds() {
        let hub = did(1);
        let (a, b, c) = (did(2), did(3), did(4));
        let mut graph = VouchGraph::new();
        assert!(graph.add_verdict_capped(&verdict(&hub, &a), 2));
        assert!(graph.add_verdict_capped(&verdict(&hub, &b), 2));
        assert!(!graph.add_verdict_capped(&verdict(&hub, &c), 2));
        assert_eq!(graph.degree(&hub), 2);
        assert_eq!(graph.degree(&c), 0);
        assert!(graph.add_verdict_capped(&verdict(&a, &hub), 2));
        assert_eq!(graph.degree(&hub), 2);
    }

    #[test]
    fn add_verdict_creates_an_undirected_edge() {
        let a = did(1);
        let b = did(2);
        let mut graph = VouchGraph::new();
        graph.add_verdict(&verdict(&a, &b));

        assert_eq!(graph.degree(&a), 1);
        assert_eq!(graph.degree(&b), 1);
        assert!(graph.neighbors(&a).any(|n| n == &b));
        assert!(graph.neighbors(&b).any(|n| n == &a));
    }

    #[test]
    fn degree_of_unknown_node_is_zero() {
        let graph = VouchGraph::new();
        assert_eq!(graph.degree(&did(9)), 0);
    }

    #[test]
    fn trust_propagates_outward_from_seed_along_a_chain() {
        // seed -- b -- c
        let seed = did(1);
        let b = did(2);
        let c = did(3);
        let mut graph = VouchGraph::new();
        graph.add_verdict(&verdict(&seed, &b));
        graph.add_verdict(&verdict(&b, &c));

        let scores = trust_scores(&graph, std::slice::from_ref(&seed), 2);
        // Round 1: the seed (degree 1) keeps half and gives half to b.
        // Round 2: the seed keeps 1/4 and gives b 1/4; b (degree 2) keeps 1/4
        // and gives the seed and c 1/8 each.
        let of = |node: &Did| scores.get(node).copied().unwrap_or(0);
        assert_eq!(of(&seed), TRUST_SCALE * 3 / 8);
        assert_eq!(of(&b), TRUST_SCALE / 2);
        assert_eq!(of(&c), TRUST_SCALE / 8);
    }

    #[test]
    fn a_sybil_cluster_with_one_bridge_edge_scores_far_below_the_honest_region() {
        // Honest region: seed densely connected to h1..h4.
        let seed = did(1);
        let honest: Vec<Did> = (2..=5).map(did).collect();
        let mut graph = VouchGraph::new();
        for h in &honest {
            graph.add_verdict(&verdict(&seed, h));
        }
        for i in 0..honest.len() {
            for j in (i + 1)..honest.len() {
                graph.add_verdict(&verdict(&honest[i], &honest[j]));
            }
        }

        // Sybil cluster: densely connected among themselves, with exactly
        // one bridge edge from the honest region (h1 -- sy1).
        let sybils: Vec<Did> = (10..=19).map(did).collect();
        for i in 0..sybils.len() {
            for j in (i + 1)..sybils.len() {
                graph.add_verdict(&verdict(&sybils[i], &sybils[j]));
            }
        }
        graph.add_verdict(&verdict(&honest[0], &sybils[0]));

        let iterations = recommended_iterations(graph.node_count());
        let scores = trust_scores(&graph, std::slice::from_ref(&seed), iterations);

        let honest_avg: u64 = honest
            .iter()
            .map(|h| scores.get(h).copied().unwrap_or(0))
            .sum::<u64>()
            / honest.len() as u64;
        let sybil_avg: u64 = sybils
            .iter()
            .map(|s| scores.get(s).copied().unwrap_or(0))
            .sum::<u64>()
            / sybils.len() as u64;

        assert!(
            sybil_avg < honest_avg / 4,
            "sybil cluster should score far below the honest region: honest_avg={honest_avg} sybil_avg={sybil_avg}"
        );
    }

    #[test]
    fn recommended_iterations_grows_with_graph_size() {
        assert_eq!(recommended_iterations(0), 1);
        assert_eq!(recommended_iterations(1), 1);
        assert!(recommended_iterations(1000) > recommended_iterations(10));
        // Integer ceil(log2 n), doubled, exact at and around powers of two.
        for (nodes, steps) in [(2, 2), (3, 4), (4, 4), (5, 6), (32, 10), (33, 12)] {
            assert_eq!(recommended_iterations(nodes), steps, "{nodes} nodes");
        }
    }

    /// The first four people are organisers who each vouch for every other
    /// person and not for each other. The first one is the only anchor.
    fn organiser_cell(all: &[Did]) -> VouchGraph {
        let mut graph = VouchGraph::new();
        for organiser in &all[..4] {
            for member in &all[4..] {
                graph.add_verdict(&verdict(organiser, member));
            }
        }
        graph
    }

    #[test]
    fn standing_stays_calm_while_a_group_grows() {
        // With a walk that passed everything on, 29 of 32 people reached the
        // full-standing strength (40) and only 4 of 33 did.
        let everyone: Vec<Did> = (1..=70).map(did).collect();
        for people in 8..=everyone.len() {
            let all = &everyone[..people];
            let graph = organiser_cell(all);
            let steps = recommended_iterations(graph.node_count());
            for iterations in [steps, steps + 1] {
                let trust = trust_scores(&graph, &all[..1], iterations);
                let strengths = vouch_strengths(&graph, &trust, 3, 75);
                let full = all.iter().filter(|p| strengths[*p] >= 40).count();
                assert_eq!(full, people, "{people} people, {iterations} steps");
            }
        }
    }

    #[test]
    fn trust_is_conserved_exactly_every_round() {
        let all: Vec<Did> = (1..=23).map(did).collect();
        let graph = organiser_cell(&all);
        let unvouched_seed = did(200);
        let seeds = [all[0].clone(), all[9].clone(), unvouched_seed.clone()];
        for iterations in 0..40 {
            let trust = trust_scores(&graph, &seeds, iterations);
            assert_eq!(trust.values().sum::<u64>(), 3 * TRUST_SCALE);
            assert_eq!(trust[&unvouched_seed], TRUST_SCALE);
        }
    }

    #[test]
    fn an_isolated_sybil_cluster_gets_nothing_however_long_the_walk() {
        let all: Vec<Did> = (1..=20).map(did).collect();
        let mut graph = organiser_cell(&all);
        let sybils: Vec<Did> = (100..160).map(did).collect();
        for (i, a) in sybils.iter().enumerate() {
            for b in &sybils[i + 1..] {
                graph.add_verdict(&verdict(a, b));
            }
        }
        for iterations in [1, recommended_iterations(graph.node_count()), 500] {
            let trust = trust_scores(&graph, &all[..1], iterations);
            let strengths = vouch_strengths(&graph, &trust, 3, 75);
            for sybil in &sybils {
                assert_eq!(trust.get(sybil).copied().unwrap_or(0), 0);
                assert_eq!(strengths.get(sybil).copied().unwrap_or(0), 0);
            }
        }
    }
}
