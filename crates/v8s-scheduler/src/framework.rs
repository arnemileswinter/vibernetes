//! One scheduling decision: which nodes can take a pod, which of them is best, and how to
//! say why none can. Pure: the cluster comes in as a [`Snapshot`], randomness as a seed.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use crate::model::{NodeInfo, Pod, PodInfo, Snapshot};
use crate::plugins::device_room::DeviceRoom;
use crate::plugins::volume_binding::{PodClaims, PodVolumes};
use crate::plugins::{
    Plugin, Rejection, deferred_pod_scheduling, dynamic_resources, image_locality,
    inter_pod_affinity, node_affinity, node_declared_features, node_name, node_ports,
    node_resources, node_unschedulable, node_volume_limits, normalize, taint_toleration,
    topology_spread, volume_binding, volume_restrictions, volume_zone,
};
use crate::resources::Resources;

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
            // The pod is where it is; only the room on its node counts.
            return Ok(Self::without_state(pod, snapshot));
        }
        let profile = &snapshot.profile;
        let mut cycle = Self::without_state(pod, snapshot);
        if profile.judges(Plugin::NodeAffinity) {
            cycle.candidates = node_affinity::candidate_nodes(pod)?;
        }
        if profile.judges(Plugin::VolumeRestrictions) {
            cycle.restrictions = volume_restrictions::State::new(&pod.info, snapshot)?;
        }
        if profile.judges(Plugin::VolumeBinding) {
            cycle.claims = volume_binding::pre_filter(&pod.info, &snapshot.volumes)?;
        }
        if profile.judges(Plugin::VolumeZone) {
            cycle.zones = volume_zone::pre_filter(&pod.info, &snapshot.volumes)?;
        }
        if profile.judges(Plugin::DynamicResources) {
            let args = &profile.args.devices;
            cycle.devices = dynamic_resources::pre_filter(pod, &snapshot.devices, args)?;
        }
        if profile.judges(Plugin::InterPodAffinity) {
            cycle.affinity = inter_pod_affinity::State::new(&pod.info, snapshot);
        }
        if profile.judges(Plugin::PodTopologySpread) {
            cycle.spread = topology_spread::State::new(pod, snapshot);
        }
        Ok(cycle)
    }

    fn without_state(pod: &'a Pod, snapshot: &'a Snapshot) -> Self {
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
        if node.holds_unread {
            return Err(Rejection::unresolvable(
                Plugin::NodeResourcesFit,
                "node(s) held an object that the scheduler cannot read",
            ));
        }
        for plugin in &self.snapshot.profile.filters {
            match &self.pod.resize {
                Some(desired) => self.judge_resize(*plugin, desired, node)?,
                None => self.judge(*plugin, node)?,
            }
        }
        Ok(())
    }

    fn judge_resize(
        &self,
        plugin: Plugin,
        desired: &Resources,
        node: &NodeInfo,
    ) -> Result<(), Rejection> {
        match plugin {
            Plugin::DeferredPodScheduling => deferred_pod_scheduling::filter(self.pod, node),
            Plugin::NodeResourcesFit => {
                let has_class = |name: &str| self.snapshot.devices.device_class(name).is_some();
                let args = &self.snapshot.profile.args.fit;
                node_resources::filter_resize(self.pod, desired, node, has_class, args)
            }
            _ => Ok(()),
        }
    }

    fn judge(&self, plugin: Plugin, node: &NodeInfo) -> Result<(), Rejection> {
        let (pod, snapshot) = (self.pod, self.snapshot);
        let args = &snapshot.profile.args;
        match plugin {
            Plugin::NodeName => node_name::filter(pod, node),
            Plugin::NodeUnschedulable => node_unschedulable::filter(pod, node),
            Plugin::TaintToleration => taint_toleration::filter(pod, node),
            Plugin::NodeAffinity => {
                node_affinity::filter_added(&args.added_affinity, node)?;
                node_affinity::filter(pod, node)
            }
            Plugin::NodePorts => node_ports::filter(pod, node),
            Plugin::NodeResourcesFit => {
                let delegated = self.devices.as_ref().map_or(&[][..], |d| d.delegated());
                node_resources::filter(pod, node, delegated, &args.fit)
            }
            Plugin::VolumeRestrictions => self.restrictions.filter(&pod.info, node),
            Plugin::NodeVolumeLimits => {
                node_volume_limits::filter(&pod.info, node, &snapshot.volumes)
            }
            Plugin::VolumeBinding => match &self.claims {
                Some(claims) => volume_binding::filter(claims, node, &snapshot.volumes).map(drop),
                None => Ok(()),
            },
            Plugin::VolumeZone => volume_zone::filter(&self.zones, node),
            Plugin::PodTopologySpread => self.spread.filter(pod, node),
            Plugin::InterPodAffinity => self.affinity.filter(&pod.info, node, snapshot),
            Plugin::DynamicResources => match &self.devices {
                Some(devices) => devices.filter(node),
                None => Ok(()),
            },
            Plugin::NodeDeclaredFeatures => node_declared_features::filter(pod, node),
            Plugin::DefaultBinder
            | Plugin::DefaultPreemption
            | Plugin::DeferredPodScheduling
            | Plugin::Extender
            | Plugin::ImageLocality
            | Plugin::NodeResourcesBalancedAllocation
            | Plugin::PrioritySort
            | Plugin::SchedulingGates => Ok(()),
        }
    }

    /// The pod's resource claims, if it has any.
    #[must_use]
    pub fn devices(&self) -> Option<&dynamic_resources::State> {
        self.devices.as_ref()
    }

    // The room on nodes for the pod in the resources `names`, devices counted in.
    fn room<'n>(&'n self, names: impl Iterator<Item = &'n str>) -> DeviceRoom<'n> {
        let filters = &self.snapshot.profile.filters;
        let claims = self.devices.as_ref();
        let claims = claims.filter(|_| filters.contains(&Plugin::DynamicResources));
        DeviceRoom::new(self.pod, self.snapshot, claims, names)
    }

    /// What placing the pod on `node` binds and provisions; `None` for a pod without
    /// claims, for a node that cannot serve them and where nobody looks for volumes.
    #[must_use]
    pub fn pod_volumes(&self, node: &NodeInfo) -> Option<PodVolumes> {
        let filters = &self.snapshot.profile.filters;
        let claims = self
            .claims
            .as_ref()
            .filter(|_| filters.contains(&Plugin::VolumeBinding))?;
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

/// The node that preemption made room on for the pod, if it still fits: the place to go.
pub(crate) fn nominated_node<'a>(cycle: &Cycle<'a>) -> Option<&'a NodeInfo> {
    let nominated = &cycle.pod.nominated_node_name;
    if nominated.is_empty() {
        return None;
    }
    let node = cycle.snapshot.node(nominated)?;
    (cycle.is_candidate(node) && cycle.filter_with_nominated(node).is_ok()).then_some(&**node)
}

/// Filters the nodes, all of them or as many as the profile wants to choose from. The
/// second value says why the others do not fit.
pub(crate) fn search<'a>(cycle: &Cycle<'a>) -> (Vec<&'a NodeInfo>, FitError) {
    let snapshot = cycle.snapshot;
    let mut error = FitError {
        nodes: snapshot.nodes.len(),
        ..FitError::default()
    };
    let mut nodes: Vec<&'a NodeInfo> = snapshot
        .nodes
        .iter()
        .map(|node| &**node)
        .filter(|node| cycle.is_candidate(node))
        .collect();
    let enough = snapshot.profile.nodes_to_find(nodes.len());
    if !nodes.is_empty() {
        let start = snapshot.start % nodes.len();
        nodes.rotate_left(start);
    }
    let mut feasible = Vec::new();
    for node in nodes {
        match cycle.filter_with_nominated(node) {
            Ok(()) => feasible.push(node),
            Err(rejection) => {
                let failed = rejection.failed;
                error.rejections.insert(node.name().into(), rejection);
                if failed {
                    return (Vec::new(), error);
                }
            }
        }
        if feasible.len() >= enough {
            break;
        }
    }
    (feasible, error)
}

/// Filters the nodes. On success the feasible ones the pod may choose from.
///
/// # Errors
/// When no node is feasible.
pub fn feasible_nodes<'a>(cycle: &Cycle<'a>) -> Result<Vec<&'a NodeInfo>, FitError> {
    if let Some(node) = nominated_node(cycle) {
        return Ok(vec![node]);
    }
    let (feasible, error) = search(cycle);
    if feasible.is_empty() {
        Err(infeasible(cycle, error))
    } else {
        Ok(feasible)
    }
}

/// Completes the error with what holds for the nodes that were not looked at.
pub(crate) fn infeasible(cycle: &Cycle<'_>, mut error: FitError) -> FitError {
    if error.failure().is_none() && cycle.candidates.is_some() {
        error.absent = Some(Rejection::unresolvable(
            Plugin::NodeAffinity,
            Cow::Borrowed("node(s) didn't satisfy plugin(s) [NodeAffinity]"),
        ));
    }
    error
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

/// The weighted sum of the profile's scores for each of the `feasible` nodes.
#[must_use]
pub fn scores(cycle: &Cycle<'_>, feasible: &[&NodeInfo]) -> Vec<i64> {
    let mut total = vec![0; feasible.len()];
    for (plugin, weight) in &cycle.snapshot.profile.scores {
        let scores = scores_by(*plugin, cycle, feasible).unwrap_or_default();
        for (total, score) in total.iter_mut().zip(scores) {
            *total += score * weight;
        }
    }
    total
}

/// What one plugin makes of the nodes; `None` if it does not tell them apart.
fn scores_by(plugin: Plugin, cycle: &Cycle<'_>, feasible: &[&NodeInfo]) -> Option<Vec<i64>> {
    let (pod, snapshot) = (cycle.pod, cycle.snapshot);
    let args = &snapshot.profile.args;
    let per_node = |score: &dyn Fn(&NodeInfo) -> i64| -> Vec<i64> {
        feasible.iter().map(|node| score(node)).collect()
    };
    Some(match plugin {
        Plugin::TaintToleration => {
            let mut taints = per_node(&|node| taint_toleration::score(pod, node));
            taint_toleration::normalize_scores(&mut taints);
            taints
        }
        Plugin::NodeAffinity => {
            let added = &args.added_affinity;
            if pod.node_affinity.preferred.is_empty() && added.preferred.is_empty() {
                return None;
            }
            let mut affinity = per_node(&|node| {
                node_affinity::preference(added, node) + node_affinity::score(pod, node)
            });
            node_affinity::normalize_scores(&mut affinity);
            affinity
        }
        Plugin::NodeResourcesFit => {
            let room = cycle.room(args.fit.resources.iter().map(|(name, _)| &**name));
            per_node(&|node| node_resources::score(&room.asked(node), &room.node(node), &args.fit))
        }
        Plugin::PodTopologySpread => {
            let state = topology_spread::ScoreState::new(pod, snapshot, feasible)?;
            let raw: Vec<Option<i64>> = feasible.iter().map(|node| state.score(node)).collect();
            topology_spread::normalize_scores(&raw)
        }
        Plugin::InterPodAffinity => {
            let state = inter_pod_affinity::ScoreState::new(&pod.info, snapshot)?;
            let mut affinity = per_node(&|node| state.score(node));
            state.normalize_scores(&mut affinity);
            affinity
        }
        Plugin::NodeResourcesBalancedAllocation => {
            let resources = &args.balanced;
            let room = cycle.room(resources.iter().map(|name| &**name));
            let asked: Vec<_> = feasible.iter().map(|node| room.asked(node)).collect();
            if !asked
                .iter()
                .any(|asked| node_resources::changes_balance(asked, resources))
            {
                return None;
            }
            let nodes = asked.iter().zip(feasible);
            nodes
                .map(|(asked, node)| {
                    node_resources::balanced_allocation_score(asked, &room.node(node), resources)
                })
                .collect()
        }
        Plugin::ImageLocality => per_node(&|node| image_locality::score(pod, node, snapshot)),
        Plugin::DynamicResources => {
            let devices = cycle.devices().filter(|devices| devices.scores())?;
            let mut raw = per_node(&|node| devices.score(node));
            normalize(&mut raw, false);
            raw
        }
        Plugin::VolumeBinding => {
            let scoring = &args.volume_scoring;
            if cycle.claims.is_none() || scoring.shape.is_none() {
                return None;
            }
            per_node(&|node| {
                cycle
                    .pod_volumes(node)
                    .map_or(0, |volumes| volume_binding::score(&volumes, scoring))
            })
        }
        _ => return None,
    })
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

/// The filter state for the pod.
///
/// # Errors
/// When there is no node, and when the pod can go to none whatever it looks like.
pub(crate) fn begin<'a>(pod: &'a Pod, snapshot: &'a Snapshot) -> Result<Cycle<'a>, FitError> {
    let nodes = snapshot.nodes.len();
    if nodes == 0 {
        return Err(FitError::default());
    }
    Cycle::new(pod, snapshot).map_err(|rejection| FitError {
        nodes,
        pre_filter: Some(rejection),
        ..FitError::default()
    })
}

/// One whole attempt.
pub fn place<'a>(pod: &'a Pod, snapshot: &'a Snapshot, rng: &mut Rng) -> Decision<'a> {
    let cycle = match begin(pod, snapshot) {
        Ok(cycle) => cycle,
        Err(error) => {
            return Decision::Unschedulable(Box::new(NoFit { error, cycle: None }));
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
    Ok(best(&feasible, &scores, rng))
}

/// The node with the highest score, a seeded choice among equals. There is at least one.
pub(crate) fn best<'a>(feasible: &[&'a NodeInfo], scores: &[i64], rng: &mut Rng) -> &'a NodeInfo {
    let best = scores.iter().copied().max().unwrap_or(0);
    let top: Vec<&NodeInfo> = feasible
        .iter()
        .zip(scores)
        .filter(|(_, score)| **score == best)
        .map(|(node, _)| *node)
        .collect();
    top[rng.below(top.len())]
}
