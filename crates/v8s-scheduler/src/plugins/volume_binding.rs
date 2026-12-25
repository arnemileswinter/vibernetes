//! Volume binding: a pod goes where its bound volumes can be reached and where its claims
//! that wait for a consumer can be satisfied, by a volume that exists or by provisioning.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use v8s_api::quantity::Quantity;

use super::{MAX_NODE_SCORE, Plugin, Rejection};
use crate::model::{NodeInfo, PodInfo};
use crate::volumes::{Capacity, Claim, Settled, Volume, Volumes};

pub const BIND_CONFLICT: &str = "node(s) didn't find available persistent volumes to bind";
pub const NODE_CONFLICT: &str = "node(s) didn't match PersistentVolume's node affinity";
pub const NOT_ENOUGH_SPACE: &str = "node(s) did not have enough free storage";
pub const VOLUME_NOT_EXIST: &str =
    "node(s) unavailable due to one or more pvc(s) bound to non-existent pv(s)";
pub const UNBOUND_IMMEDIATE: &str = "pod has unbound immediate PersistentVolumeClaims";

const NO_PROVISIONER: &str = "kubernetes.io/no-provisioner";
const MAX_UTILIZATION: i64 = 100;
const MAX_CUSTOM_SCORE: i64 = 10;

/// How nodes are scored by the storage a pod would use on them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scoring {
    /// Points of utilization in percent and the score from 0 to 10 it earns, by rising
    /// utilization; between points the score is interpolated. `None` scores only pods
    /// that bind to existing volumes, and those by how well the volume fits.
    pub shape: Option<Vec<(i64, i64)>>,
    pub weight: i64,
}

impl Default for Scoring {
    /// Prefers the node whose storage is used least.
    fn default() -> Self {
        Self {
            shape: Some(vec![(0, MAX_CUSTOM_SCORE), (MAX_UTILIZATION, 0)]),
            weight: 1,
        }
    }
}

/// The claims of a pod, sorted by what placement has to do about them.
#[derive(Debug, Clone, Default)]
pub struct PodClaims {
    pub bound: Vec<Arc<Claim>>,
    /// Unbound claims of classes that wait for the first consumer.
    pub delayed: Vec<Arc<Claim>>,
    /// By class of the delayed claims, the volumes of that class.
    candidates: BTreeMap<Box<str>, Vec<Arc<Volume>>>,
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub volume: Arc<Volume>,
    pub claim: Arc<Claim>,
}

#[derive(Debug, Clone)]
pub struct Provision {
    pub claim: Arc<Claim>,
    /// The published capacity the claim was found to fit in.
    pub capacity: Option<Arc<Capacity>>,
}

/// What placing the pod on one node does to its delayed claims.
#[derive(Debug, Clone, Default)]
pub struct PodVolumes {
    pub bindings: Vec<Binding>,
    pub provisions: Vec<Provision>,
}

fn unresolvable(reason: String) -> Rejection {
    Rejection::unresolvable(Plugin::VolumeBinding, reason)
}

/// Whether the claim was made for the pod from one of its ephemeral volumes.
pub(crate) fn owned_by(claim: &Claim, pod: &PodInfo) -> Result<(), String> {
    if claim
        .meta
        .controller()
        .is_some_and(|owner| owner.uid == pod.meta.uid)
    {
        return Ok(());
    }
    Err(format!(
        "PVC {}/{} was not created for pod {}/{} (pod is not owner)",
        claim.meta.namespace, claim.meta.name, pod.meta.namespace, pod.meta.name
    ))
}

/// Sorts the pod's claims. `None` for a pod without claims.
///
/// # Errors
/// When a claim rules out every node.
pub fn pre_filter(pod: &PodInfo, volumes: &Volumes) -> Result<Option<PodClaims>, Rejection> {
    if pod.claims.is_empty() {
        return Ok(None);
    }
    let namespace = &*pod.meta.namespace;
    let mut found = Vec::with_capacity(pod.claims.len());
    for wanted in &pod.claims {
        let name = &*wanted.name;
        let Some(claim) = volumes.claim(namespace, name) else {
            return Err(unresolvable(if wanted.ephemeral {
                format!(
                    "waiting for ephemeral volume controller to create the persistentvolumeclaim {name:?}"
                )
            } else {
                format!("persistentvolumeclaim {name:?} not found")
            }));
        };
        if claim.lost {
            return Err(unresolvable(format!(
                "persistentvolumeclaim {name:?} bound to non-existent persistentvolume {:?}",
                claim.volume_name
            )));
        }
        if claim.meta.is_deleting() {
            return Err(unresolvable(format!(
                "persistentvolumeclaim {name:?} is being deleted"
            )));
        }
        if wanted.ephemeral {
            owned_by(claim, pod).map_err(unresolvable)?;
        }
        found.push(claim);
    }

    let mut claims = PodClaims::default();
    let mut immediate = false;
    for claim in found {
        if claim.is_bound() {
            claims.bound.push(Arc::clone(claim));
            continue;
        }
        let delayed = match volumes.class(&claim.class) {
            None => false,
            Some(class) => class.wait_for_first_consumer.ok_or_else(|| {
                unresolvable(format!(
                    "VolumeBindingMode not set for StorageClass {:?}",
                    claim.class
                ))
            })?,
        };
        if delayed && claim.volume_name.is_empty() {
            claims.delayed.push(Arc::clone(claim));
        } else {
            immediate = true;
        }
    }
    if immediate {
        return Err(unresolvable(UNBOUND_IMMEDIATE.to_owned()));
    }
    for claim in &claims.delayed {
        if !claims.candidates.contains_key(&claim.class) {
            claims
                .candidates
                .insert(claim.class.clone(), volumes.volumes_of_class(&claim.class));
        }
    }
    Ok(Some(claims))
}

/// The smallest volume that can serve the claim, or the one reserved for it. With a node
/// the volume must be reachable from it; without one, claims of classes that wait for a
/// consumer (`delay_binding`) match only volumes reserved for them.
#[must_use]
pub fn find_matching_volume<'a>(
    claim: &Claim,
    volumes: impl IntoIterator<Item = &'a Arc<Volume>>,
    node: Option<&NodeInfo>,
    excluded: &BTreeSet<Box<str>>,
    delay_binding: bool,
) -> Option<&'a Arc<Volume>> {
    let requested = claim.requested();
    let mut smallest: Option<&Arc<Volume>> = None;
    for volume in volumes {
        if excluded.contains(volume.name()) {
            continue;
        }
        let reserved = volume.is_bound_to(claim);
        if (volume.claim_ref.is_some() && !reserved)
            || volume.capacity < requested
            || volume.block != claim.block
            || volume.attributes_class != claim.attributes_class
            || volume.meta.is_deleting()
        {
            continue;
        }
        let reachable = node.is_none_or(|node| volume.fits_node(node));
        if reserved {
            return reachable.then_some(volume);
        }
        if (node.is_none() && delay_binding)
            || !volume.available
            || claim
                .selector
                .as_ref()
                .is_some_and(|s| !s.matches(&volume.meta.labels))
            || volume.class != claim.class
            || !reachable
            || (node.is_some() && !volume.access_modes.contains(claim.access_modes))
        {
            continue;
        }
        if smallest.is_none_or(|s| s.capacity > volume.capacity) {
            smallest = Some(volume);
        }
    }
    smallest
}

/// Published capacity of the class that the node can use and the claim fits in. `Ok(None)`
/// when capacity is not tracked for the provisioner.
fn capacity_for<'a>(
    provisioner: &str,
    claim: &Claim,
    node: &NodeInfo,
    volumes: &'a Volumes,
) -> Result<Option<&'a Arc<Capacity>>, ()> {
    let Some(requested) = &claim.request else {
        return Ok(None);
    };
    if !volumes
        .csi_driver(provisioner)
        .is_some_and(|driver| driver.storage_capacity)
    {
        return Ok(None);
    }
    volumes
        .capacities()
        .find(|capacity| {
            capacity.class == claim.class
                && capacity.limit().is_some_and(|limit| requested <= limit)
                && capacity
                    .node_topology
                    .as_ref()
                    .is_some_and(|topology| topology.matches(node.labels()))
        })
        .map(Some)
        .ok_or(())
}

/// What placing the pod on `node` would bind and provision.
///
/// # Errors
/// When the node cannot reach the pod's volumes or satisfy its unbound claims.
pub fn filter(
    claims: &PodClaims,
    node: &NodeInfo,
    volumes: &Volumes,
) -> Result<PodVolumes, Rejection> {
    let mut reasons = Vec::new();
    let mut reject = |reason: &'static str| {
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    };
    let mut pod_volumes = PodVolumes::default();

    for claim in &claims.bound {
        match volumes.volume(&claim.volume_name) {
            None => {
                reject(VOLUME_NOT_EXIST);
                break;
            }
            Some(volume) if !volume.fits_node(node) => {
                reject(NODE_CONFLICT);
                break;
            }
            Some(_) => {}
        }
    }

    'delayed: {
        let mut provision: Vec<&Arc<Claim>> = Vec::new();
        let mut matching: Vec<&Arc<Claim>> = Vec::new();
        for claim in &claims.delayed {
            match &claim.selected_node {
                Some(selected) if **selected != *node.name() => {
                    reject(BIND_CONFLICT);
                    break 'delayed;
                }
                Some(_) => provision.push(claim),
                None => matching.push(claim),
            }
        }
        matching.sort_by_key(|claim| claim.requested());
        let mut chosen = BTreeSet::new();
        for claim in matching {
            let candidates = claims.candidates.get(&claim.class);
            match find_matching_volume(
                claim,
                candidates.into_iter().flatten(),
                Some(node),
                &chosen,
                true,
            ) {
                Some(volume) => {
                    chosen.insert(volume.name().into());
                    pod_volumes.bindings.push(Binding {
                        volume: Arc::clone(volume),
                        claim: Arc::clone(claim),
                    });
                }
                None => provision.push(claim),
            }
        }
        for claim in provision {
            let provisioner = volumes
                .class(&claim.class)
                .filter(|class| class.allows(node))
                .map(|class| &*class.provisioner)
                .filter(|p| !p.is_empty() && *p != NO_PROVISIONER);
            let Some(provisioner) = provisioner else {
                reject(BIND_CONFLICT);
                pod_volumes.provisions.clear();
                break 'delayed;
            };
            let Ok(capacity) = capacity_for(provisioner, claim, node, volumes) else {
                reject(NOT_ENOUGH_SPACE);
                pod_volumes.provisions.clear();
                break 'delayed;
            };
            pod_volumes.provisions.push(Provision {
                claim: Arc::clone(claim),
                capacity: capacity.cloned(),
            });
        }
    }

    if reasons.is_empty() {
        return Ok(pod_volumes);
    }
    // In the order upstream reports them.
    let order = [
        NODE_CONFLICT,
        BIND_CONFLICT,
        NOT_ENOUGH_SPACE,
        VOLUME_NOT_EXIST,
    ];
    Err(Rejection {
        plugin: Plugin::VolumeBinding,
        unresolvable: true,
        failed: false,
        reasons: order
            .into_iter()
            .filter(|reason| reasons.contains(reason))
            .map(Into::into)
            .collect(),
    })
}

fn shape_score(shape: &[(i64, i64)], utilization: i64) -> i64 {
    let scale = MAX_NODE_SCORE / MAX_CUSTOM_SCORE;
    let mut previous: Option<(i64, i64)> = None;
    for &(at, score) in shape {
        let score = score.saturating_mul(scale);
        if utilization <= at {
            return match previous {
                Some((before, earlier)) if at != before => {
                    earlier + (score - earlier) * (utilization - before) / (at - before)
                }
                _ => score,
            };
        }
        previous = Some((at, score));
    }
    previous.map_or(0, |(_, score)| score)
}

/// The node's score by the utilization of its storage, per class, once the pod is on it.
#[must_use]
pub fn score(pod_volumes: &PodVolumes, scoring: &Scoring) -> i64 {
    let Some(shape) = &scoring.shape else {
        return 0;
    };
    // By class: requested and capacity in bytes.
    let mut classes: BTreeMap<&str, (i64, i64)> = BTreeMap::new();
    if pod_volumes.bindings.is_empty() {
        for provision in &pod_volumes.provisions {
            let Some(capacity) = &provision.capacity else {
                continue;
            };
            let class = classes.entry(&provision.claim.class).or_default();
            class.0 = class.0.saturating_add(provision.claim.requested().value());
            class.1 = capacity.capacity.as_ref().map_or(0, Quantity::value);
        }
    } else {
        for binding in &pod_volumes.bindings {
            let class = classes.entry(&binding.volume.class).or_default();
            class.0 = class.0.saturating_add(binding.claim.requested().value());
            class.1 = class.1.saturating_add(binding.volume.capacity.value());
        }
    }
    if classes.is_empty() {
        return 0;
    }
    let total: i64 = classes
        .values()
        .map(|&(requested, capacity)| {
            if capacity == 0 || requested > capacity {
                shape_score(shape, MAX_UTILIZATION)
            } else {
                shape_score(shape, requested.saturating_mul(MAX_UTILIZATION) / capacity)
            }
        })
        .sum();
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        reason = "scores are at most 100 per class"
    )]
    let mean = (total as f64 / classes.len() as f64).round() as i64;
    mean
}

/// How far the bindings a pod waits for have come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    Bound,
    Waiting,
    Failed(String),
}

/// Checks the bindings and provisionings written for a pod placed on the node called
/// `node_name`, which is `node` unless it is gone.
#[must_use]
pub fn check_bindings(
    pod_volumes: &PodVolumes,
    node_name: &str,
    node: Option<&NodeInfo>,
    volumes: &Volumes,
) -> Progress {
    let Some(node) = node else {
        return Progress::Failed(format!("failed to get node {node_name:?}: node not found"));
    };
    let affinity_mismatch = |volume: &Volume| {
        Progress::Failed(format!(
            "pv {:?} node affinity doesn't match node {:?}: no matching NodeSelectorTerms",
            volume.name(),
            node.name()
        ))
    };
    let mut waiting = false;
    for binding in &pod_volumes.bindings {
        let name = binding.volume.name();
        let volume = match volumes.settled_volume(name) {
            Settled::Gone => {
                return Progress::Failed(format!(
                    "failed to check binding: persistentvolume {name:?} not found"
                ));
            }
            Settled::Pending => None,
            Settled::Is(volume) => Some(volume),
        };
        let claim = match volumes.settled_claim(&binding.claim.key()) {
            Settled::Gone => {
                return Progress::Failed(format!(
                    "failed to check binding: persistentvolumeclaim {:?} not found",
                    binding.claim.meta.name
                ));
            }
            Settled::Pending => None,
            Settled::Is(claim) => Some(claim),
        };
        let Some(volume) = volume else {
            waiting = true;
            continue;
        };
        if !volume.fits_node(node) {
            return affinity_mismatch(volume);
        }
        if volume.claim_ref.as_ref().is_none_or(|r| r.uid.is_empty()) {
            return Progress::Failed(format!("ClaimRef got reset for pv {name:?}"));
        }
        waiting |= !claim.is_some_and(|claim| claim.is_bound());
    }
    for provision in &pod_volumes.provisions {
        let name = &*provision.claim.meta.name;
        let claim = match volumes.settled_claim(&provision.claim.key()) {
            Settled::Gone => {
                return Progress::Failed(format!(
                    "failed to check provisioning pvc: persistentvolumeclaim {name:?} not found"
                ));
            }
            Settled::Pending => {
                waiting = true;
                continue;
            }
            Settled::Is(claim) => claim,
        };
        if !claim.has_annotations {
            return Progress::Failed(format!("selectedNode annotation reset for PVC {name:?}"));
        }
        if claim.selected_node.as_deref() != Some(node.name()) {
            return Progress::Failed(format!("provisioning failed for PVC {name:?}"));
        }
        if !claim.volume_name.is_empty() {
            match volumes.settled_volume(&claim.volume_name) {
                Settled::Is(volume) if !volume.fits_node(node) => {
                    return affinity_mismatch(volume);
                }
                Settled::Is(_) => {}
                Settled::Gone | Settled::Pending => {
                    waiting = true;
                    continue;
                }
            }
        }
        waiting |= !claim.is_bound();
    }
    if waiting {
        Progress::Waiting
    } else {
        Progress::Bound
    }
}

/// Whether every claim of the pod is bound, so that nothing is left to do before binding
/// the pod.
#[must_use]
pub fn all_bound(pod: &PodInfo, volumes: &Volumes) -> bool {
    pod.claims.iter().all(|wanted| {
        volumes
            .claim(&pod.meta.namespace, &wanted.name)
            .is_some_and(|claim| claim.is_bound())
    })
}
