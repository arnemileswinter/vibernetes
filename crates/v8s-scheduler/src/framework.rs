//! One scheduling decision: which nodes can take a pod, which of them is best, and how to
//! say why none can. Pure: the cluster comes in as a [`Snapshot`], randomness as a seed.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::model::{NodeInfo, Pod, PodInfo, Snapshot};
use crate::plugins::volume_binding::{PodClaims, PodVolumes};
use crate::plugins::{
    Plugin, Rejection, deferred_pod_scheduling, dynamic_resources, image_locality,
    inter_pod_affinity, node_affinity, node_declared_features, node_name, node_ports,
    node_resources, node_unschedulable, node_volume_limits, taint_toleration, topology_spread,
    volume_binding, volume_restrictions, volume_zone,
};

pub const NO_NODES_AVAILABLE: &str = "no nodes available to schedule pods";

/// The state shared by the filters of one pod over one snapshot.
#[derive(Debug, Clone)]
pub struct Cycle<'a> {
    pub pod: &'a Pod,
    pub snapshot: &'a Snapshot,
    /// The only nodes worth filtering, when the pod names its nodes.
    candidates: Option<BTreeSet<Box<str>>>,
    restrictions: volume_restrictions::State,
    /// `None` for a pod without claims.
    claims: Option<PodClaims>,
    zones: Vec<volume_zone::Topology>,
    /// `None` for a pod without resource claims.
    devices: Option<dynamic_resources::State>,
    affinity: inter_pod_affinity::State,
    spread: topology_spread::State,
}

impl<'a> Cycle<'a> {
    /// # Errors
    /// When the pod can go nowhere, whatever the nodes look like.
    pub fn new(pod: &'a Pod, snapshot: &'a Snapshot) -> Result<Self, Rejection> {
        if pod.resize.is_some() {
            return Ok(Self::for_resize(pod, snapshot));
        }
        let candidates = node_affinity::candidate_nodes(pod)?;
        let restrictions = volume_restrictions::State::new(&pod.info, snapshot)?;
        let claims = volume_binding::pre_filter(&pod.info, &snapshot.volumes)?;
        let zones = volume_zone::pre_filter(&pod.info, &snapshot.volumes)?;
        let devices = dynamic_resources::pre_filter(pod, &snapshot.devices)?;
        Ok(Self {
            pod,
            snapshot,
            candidates,
            restrictions,
            claims,
            zones,
            devices,
            affinity: inter_pod_affinity::State::new(&pod.info, snapshot),
            spread: topology_spread::State::new(pod, snapshot),
        })
    }

    // The pod is where it is; only the room on its node counts.
    fn for_resize(pod: &'a Pod, snapshot: &'a Snapshot) -> Self {
        Self {
            pod,
            snapshot,
            candidates: None,
            restrictions: volume_restrictions::State::default(),
            claims: None,
            zones: Vec::new(),
            devices: None,
            affinity: inter_pod_affinity::State::default(),
            spread: topology_spread::State::default(),
        }
    }

    fn is_candidate(&self, node: &NodeInfo) -> bool {
        self.candidates
            .as_ref()
            .is_none_or(|names| names.contains(node.name()))
    }

    /// Whether the pod fits the node as given, which may differ from the node's state in
    /// the snapshot by pods announced through [`Cycle::add_pod`] and [`Cycle::remove_pod`].
    ///
    /// # Errors
    /// The first rule the node breaks.
    pub fn filter(&self, node: &NodeInfo) -> Result<(), Rejection> {
        let pod = self.pod;
        if let Some(desired) = &pod.resize {
            deferred_pod_scheduling::filter(pod, node)?;
            let has_class = |name: &str| self.snapshot.devices.device_class(name).is_some();
            return node_resources::filter_resize(pod, desired, node, has_class);
        }
        node_name::filter(pod, node)?;
        node_unschedulable::filter(pod, node)?;
        taint_toleration::filter(pod, node)?;
        node_affinity::filter(pod, node)?;
        node_ports::filter(pod, node)?;
        let delegated = self.devices.as_ref().map_or(&[][..], |d| d.delegated());
        node_resources::filter(pod, node, delegated)?;
        self.restrictions.filter(&pod.info, node)?;
        node_volume_limits::filter(&pod.info, node, &self.snapshot.volumes)?;
        if let Some(claims) = &self.claims {
            volume_binding::filter(claims, node, &self.snapshot.volumes)?;
        }
        volume_zone::filter(&self.zones, node)?;
        self.spread.filter(pod, node)?;
        self.affinity.filter(&pod.info, node, self.snapshot)?;
        if let Some(devices) = &self.devices {
            devices.filter(node)?;
        }
        node_declared_features::filter(pod, node)
    }

    /// The pod's resource claims, if it has any.
    #[must_use]
    pub fn devices(&self) -> Option<&dynamic_resources::State> {
        self.devices.as_ref()
    }

    /// What placing the pod on `node` binds and provisions; `None` for a pod without
    /// claims and for a node that cannot serve them.
    #[must_use]
    pub fn pod_volumes(&self, node: &NodeInfo) -> Option<PodVolumes> {
        let claims = self.claims.as_ref()?;
        volume_binding::filter(claims, node, &self.snapshot.volumes).ok()
    }

    /// Tells the cross-node rules that `existing` is now on `node`.
    pub fn add_pod(&mut self, existing: &PodInfo, node: &NodeInfo) {
        if self.pod.resize.is_some() {
            return;
        }
        self.restrictions.update(&self.pod.info, existing, 1);
        self.affinity
            .update(&self.pod.info, existing, node, self.snapshot, 1);
        self.spread.update(self.pod, existing, node, 1);
    }

    /// Tells the cross-node rules that `existing` has left `node`.
    pub fn remove_pod(&mut self, existing: &PodInfo, node: &NodeInfo) {
        if self.pod.resize.is_some() {
            return;
        }
        self.restrictions.update(&self.pod.info, existing, -1);
        self.affinity
            .update(&self.pod.info, existing, node, self.snapshot, -1);
        self.spread.update(self.pod, existing, node, -1);
    }

    /// Filters with the pods nominated to the node counted in, if they matter to this pod:
    /// a pod must fit both with them, since they may arrive first, and without them, since
    /// they may never arrive.
    ///
    /// # Errors
    /// As [`Cycle::filter`].
    pub fn filter_with_nominated(&self, node: &NodeInfo) -> Result<(), Rejection> {
        let nominated: Vec<&Arc<PodInfo>> = self
            .snapshot
            .nominated
            .get(node.name())
            .into_iter()
            .flatten()
            .filter(|p| p.priority >= self.pod.info.priority && p.meta.uid != self.pod.meta().uid)
            .collect();
        if !nominated.is_empty() {
            let mut cycle = self.clone();
            let mut with_nominated = node.clone();
            for pod in nominated {
                cycle.add_pod(pod, node);
                with_nominated.add_pod(Arc::clone(pod));
            }
            cycle.filter(&with_nominated)?;
        }
        self.filter(node)
    }
}

/// Why a pod fits no node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FitError {
    pub nodes: usize,
    /// Set when the pod was rejected before any node was looked at.
    pub pre_filter: Option<Rejection>,
    pub rejections: BTreeMap<Box<str>, Rejection>,
    /// What holds for the nodes without an entry in `rejections`.
    pub absent: Option<Rejection>,
    /// What preemption had to say.
    pub post_filter: String,
}

impl FitError {
    /// What kept a plugin from judging, if that is what ended the attempt.
    #[must_use]
    pub fn failure(&self) -> Option<&Rejection> {
        let mut rejections = self.pre_filter.iter().chain(self.rejections.values());
        rejections.find(|rejection| rejection.failed)
    }

    /// The plugins that turned the pod down; a change in what they look at may let it in.
    #[must_use]
    pub fn plugins(&self) -> BTreeSet<Plugin> {
        self.pre_filter
            .iter()
            .chain(self.rejections.values())
            .chain(&self.absent)
            .map(|r| r.plugin)
            .collect()
    }
}

impl fmt::Display for FitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.nodes == 0 {
            return f.write_str(NO_NODES_AVAILABLE);
        }
        write!(f, "0/{} nodes are available:", self.nodes)?;
        if let Some(pre_filter) = &self.pre_filter {
            write!(f, " {}.", pre_filter.message())?;
        } else {
            let mut histogram: BTreeMap<&str, usize> = BTreeMap::new();
            for rejection in self.rejections.values() {
                for reason in &rejection.reasons {
                    *histogram.entry(reason).or_default() += 1;
                }
            }
            let unexplained = self.nodes.saturating_sub(self.rejections.len());
            if unexplained > 0 {
                for reason in self.absent.iter().flat_map(|r| &r.reasons) {
                    *histogram.entry(reason).or_default() += unexplained;
                }
            }
            let mut reasons: Vec<String> = histogram
                .into_iter()
                .map(|(reason, count)| format!("{count} {reason}"))
                .collect();
            reasons.sort();
            if !reasons.is_empty() {
                write!(f, " {}.", reasons.join(", "))?;
            }
        }
        if !self.post_filter.is_empty() {
            write!(f, " {}", self.post_filter)?;
        }
        Ok(())
    }
}

/// Filters every node. On success the feasible nodes, in snapshot order.
///
/// # Errors
/// When no node is feasible.
pub fn feasible_nodes<'a>(cycle: &Cycle<'a>) -> Result<Vec<&'a NodeInfo>, FitError> {
    let snapshot = cycle.snapshot;
    let mut error = FitError {
        nodes: snapshot.nodes.len(),
        ..FitError::default()
    };
    // Preemption made room on the nominated node; it is the place to go if it still fits.
    let nominated = &cycle.pod.nominated_node_name;
    if !nominated.is_empty()
        && let Some(node) = snapshot.node(nominated)
        && cycle.is_candidate(node)
        && cycle.filter_with_nominated(node).is_ok()
    {
        return Ok(vec![node]);
    }
    let mut feasible = Vec::new();
    for node in &snapshot.nodes {
        if !cycle.is_candidate(node) {
            continue;
        }
        match cycle.filter_with_nominated(node) {
            Ok(()) => feasible.push(&**node),
            Err(rejection) => {
                let failed = rejection.failed;
                error.rejections.insert(node.name().into(), rejection);
                if failed {
                    return Err(error);
                }
            }
        }
    }
    if !feasible.is_empty() {
        return Ok(feasible);
    }
    if cycle.candidates.is_some() {
        error.absent = Some(Rejection::unresolvable(
            Plugin::NodeAffinity,
            Cow::Borrowed("node(s) didn't satisfy plugin(s) [NodeAffinity]"),
        ));
    }
    Err(error)
}

/// A small deterministic generator for breaking ties: the same seed and the same inputs
/// give the same placement.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`, which must not be zero.
    pub fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % bound as u64).unwrap_or(0)
    }
}

const WEIGHT_TAINT_TOLERATION: i64 = 3;
const WEIGHT_NODE_AFFINITY: i64 = 2;
const WEIGHT_NODE_RESOURCES_FIT: i64 = 1;
const WEIGHT_POD_TOPOLOGY_SPREAD: i64 = 2;
const WEIGHT_INTER_POD_AFFINITY: i64 = 2;
const WEIGHT_BALANCED_ALLOCATION: i64 = 1;
const WEIGHT_IMAGE_LOCALITY: i64 = 1;
const WEIGHT_DYNAMIC_RESOURCES: i64 = 2;

/// The weighted sum of every score for each of the `feasible` nodes.
#[must_use]
pub fn scores(cycle: &Cycle<'_>, feasible: &[&NodeInfo]) -> Vec<i64> {
    let (pod, snapshot) = (cycle.pod, cycle.snapshot);
    let mut total = vec![0; feasible.len()];
    let mut add = |scores: &[i64], weight: i64| {
        for (total, score) in total.iter_mut().zip(scores) {
            *total += score * weight;
        }
    };
    let per_node = |score: &dyn Fn(&NodeInfo) -> i64| -> Vec<i64> {
        feasible.iter().map(|node| score(node)).collect()
    };

    let mut taints = per_node(&|node| taint_toleration::score(pod, node));
    taint_toleration::normalize_scores(&mut taints);
    add(&taints, WEIGHT_TAINT_TOLERATION);

    if !pod.node_affinity.preferred.is_empty() {
        let mut affinity = per_node(&|node| node_affinity::score(pod, node));
        node_affinity::normalize_scores(&mut affinity);
        add(&affinity, WEIGHT_NODE_AFFINITY);
    }

    add(
        &per_node(&|node| node_resources::least_allocated_score(pod, node)),
        WEIGHT_NODE_RESOURCES_FIT,
    );

    if let Some(state) = topology_spread::ScoreState::new(pod, snapshot, feasible) {
        let raw: Vec<Option<i64>> = feasible.iter().map(|node| state.score(node)).collect();
        add(
            &topology_spread::normalize_scores(&raw),
            WEIGHT_POD_TOPOLOGY_SPREAD,
        );
    }

    if let Some(state) = inter_pod_affinity::ScoreState::new(&pod.info, snapshot) {
        let mut affinity = per_node(&|node| state.score(node));
        state.normalize_scores(&mut affinity);
        add(&affinity, WEIGHT_INTER_POD_AFFINITY);
    }

    add(
        &per_node(&|node| node_resources::balanced_allocation_score(pod, node).unwrap_or(0)),
        WEIGHT_BALANCED_ALLOCATION,
    );
    add(
        &per_node(&|node| image_locality::score(pod, node, snapshot)),
        WEIGHT_IMAGE_LOCALITY,
    );

    if let Some(devices) = cycle.devices().filter(|devices| devices.scores()) {
        let mut raw = per_node(&|node| devices.score(node));
        crate::plugins::normalize(&mut raw, false);
        add(&raw, WEIGHT_DYNAMIC_RESOURCES);
    }

    let scoring = &snapshot.volumes.scoring;
    if cycle.claims.is_some() && scoring.shape.is_some() {
        add(
            &per_node(&|node| {
                cycle
                    .pod_volumes(node)
                    .map_or(0, |volumes| volume_binding::score(&volumes, scoring))
            }),
            scoring.weight,
        );
    }
    total
}

/// The outcome of one attempt to place a pod.
#[derive(Debug)]
pub enum Decision<'a> {
    Node(&'a NodeInfo),
    Unschedulable(Box<NoFit<'a>>),
}

#[derive(Debug)]
pub struct NoFit<'a> {
    pub error: FitError,
    /// The filter state, for a pod that got as far as having its nodes looked at.
    pub cycle: Option<Cycle<'a>>,
}

/// One whole attempt.
pub fn place<'a>(pod: &'a Pod, snapshot: &'a Snapshot, rng: &mut Rng) -> Decision<'a> {
    let nodes = snapshot.nodes.len();
    if nodes == 0 {
        return Decision::Unschedulable(Box::new(NoFit {
            error: FitError::default(),
            cycle: None,
        }));
    }
    let cycle = match Cycle::new(pod, snapshot) {
        Ok(cycle) => cycle,
        Err(rejection) => {
            return Decision::Unschedulable(Box::new(NoFit {
                error: FitError {
                    nodes,
                    pre_filter: Some(rejection),
                    ..FitError::default()
                },
                cycle: None,
            }));
        }
    };
    match schedule(&cycle, rng) {
        Ok(node) => Decision::Node(node),
        Err(error) => Decision::Unschedulable(Box::new(NoFit {
            error,
            cycle: Some(cycle),
        })),
    }
}

/// Places the pod: the feasible node with the highest score, a seeded choice among equals.
///
/// # Errors
/// When no node is feasible.
pub fn schedule<'a>(cycle: &Cycle<'a>, rng: &mut Rng) -> Result<&'a NodeInfo, FitError> {
    let feasible = feasible_nodes(cycle)?;
    if let [only] = feasible[..] {
        return Ok(only);
    }
    let scores = scores(cycle, &feasible);
    let best = scores.iter().copied().max().unwrap_or(0);
    let top: Vec<&NodeInfo> = feasible
        .iter()
        .zip(&scores)
        .filter(|(_, score)| **score == best)
        .map(|(node, _)| *node)
        .collect();
    Ok(top[rng.below(top.len())])
}
