//! What a DaemonSet's pods should become: which to create and delete so that every eligible
//! node runs one, how a rolling update proceeds, and the numbers the status reports.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use v8s_api::intstr::IntOrString;

use super::pod::{UNIQUE_LABEL, is_pod_updated};
use crate::framework::{Error, is_pod_available, is_pod_ready, pod_phase};

/// The daemon pods of one DaemonSet by the node they are on or meant for.
pub(super) type NodePods = BTreeMap<String, Vec<Pod>>;

pub(super) fn pod_name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

fn is_deleting(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
}

fn is_scheduled(pod: &Pod) -> bool {
    pod.spec
        .as_ref()
        .and_then(|spec| spec.node_name.as_deref())
        .is_some_and(|node| !node.is_empty())
}

/// Scheduled pods before unscheduled ones, then the oldest first.
fn oldest_first(a: &Pod, b: &Pod) -> Ordering {
    is_scheduled(b)
        .cmp(&is_scheduled(a))
        .then_with(|| {
            a.metadata
                .creation_timestamp
                .as_ref()
                .map(|time| time.0)
                .cmp(&b.metadata.creation_timestamp.as_ref().map(|time| time.0))
        })
        .then_with(|| pod_name(a).cmp(pod_name(b)))
}

fn one() -> Option<IntOrString> {
    Some(IntOrString::Int(1))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RollingUpdate {
    #[serde(default = "one")]
    pub(super) max_unavailable: Option<IntOrString>,
    #[serde(default)]
    pub(super) max_surge: Option<IntOrString>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct UpdateStrategy {
    #[serde(default, rename = "type")]
    pub(super) type_: Option<String>,
    #[serde(default)]
    pub(super) rolling_update: Option<RollingUpdate>,
}

fn scaled(value: Option<&IntOrString>, total: usize, what: &str) -> Result<usize, Error> {
    let Some(value) = value else {
        return Ok(0);
    };
    let total = i32::try_from(total).unwrap_or(i32::MAX);
    let scaled = value
        .scaled_value(total, true)
        .map_err(|error| Error::Invalid(format!("invalid value for {what}: {error}")))?;
    Ok(usize::try_from(scaled).unwrap_or(0))
}

impl UpdateStrategy {
    pub(super) fn is_rolling_update(&self) -> bool {
        matches!(self.type_.as_deref(), None | Some("" | "RollingUpdate"))
    }

    fn rolling(&self) -> Option<&RollingUpdate> {
        self.rolling_update
            .as_ref()
            .filter(|_| self.is_rolling_update())
    }

    /// How many of `to_schedule` nodes may run a second pod during an update.
    fn surge_count(&self, to_schedule: usize) -> Result<usize, Error> {
        scaled(
            self.rolling()
                .and_then(|rolling| rolling.max_surge.as_ref()),
            to_schedule,
            "MaxSurge",
        )
    }

    fn unavailable_count(&self, to_schedule: usize) -> Result<usize, Error> {
        scaled(
            self.rolling()
                .and_then(|rolling| rolling.max_unavailable.as_ref()),
            to_schedule,
            "MaxUnavailable",
        )
    }

    /// Whether a node may run more than one pod of the set.
    pub(super) fn allows_surge(&self) -> bool {
        self.surge_count(1).is_ok_and(|surge| surge > 0)
    }
}

/// What every decision about the pods of one DaemonSet depends on.
#[derive(Debug, Clone)]
pub(super) struct Revision<'a> {
    /// Names the current revision on its pods.
    pub(super) hash: &'a str,
    pub(super) template_generation: Option<i64>,
    pub(super) min_ready_seconds: i32,
    pub(super) now: Timestamp,
}

impl Revision<'_> {
    fn is_updated(&self, pod: &Pod) -> bool {
        is_pod_updated(pod, self.hash, self.template_generation)
    }

    fn is_available(&self, pod: &Pod) -> bool {
        is_pod_available(pod, self.min_ready_seconds, self.now)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct NodePlan {
    /// The node needs a new pod.
    pub(super) create: bool,
    pub(super) delete: Vec<String>,
}

/// What to do on one node. `on_node` is `None` when no pod of the set is on the node or
/// meant for it. `delete_finished` is asked about every pod that failed or succeeded and
/// tells whether to delete it now.
pub(super) fn pods_should_be_on_node(
    (should_run, should_continue_running): (bool, bool),
    on_node: Option<&[Pod]>,
    allows_surge: bool,
    revision: &Revision<'_>,
    delete_finished: &mut dyn FnMut(&Pod) -> bool,
) -> NodePlan {
    let mut plan = NodePlan::default();
    let Some(pods) = on_node else {
        plan.create = should_run;
        return plan;
    };
    if !should_continue_running {
        plan.delete = pods
            .iter()
            .filter(|pod| !is_deleting(pod))
            .map(|pod| pod_name(pod).to_owned())
            .collect();
        return plan;
    }

    let mut running = Vec::new();
    for pod in pods.iter().filter(|pod| !is_deleting(pod)) {
        if matches!(pod_phase(pod), "Failed" | "Succeeded") {
            if delete_finished(pod) {
                plan.delete.push(pod_name(pod).to_owned());
            }
        } else {
            running.push(pod);
        }
    }
    running.sort_by(|a, b| oldest_first(a, b));

    if !allows_surge {
        // The replacement for a finished pod comes with the next sync, once it is gone.
        plan.delete
            .extend(running.iter().skip(1).map(|pod| pod_name(pod).to_owned()));
        return plan;
    }
    if running.len() <= 1 {
        plan.create = running.is_empty() && should_run;
        return plan;
    }

    // While surging a node keeps its oldest old pod next to its oldest new one until the new
    // one can take over; every other pod goes.
    let (mut oldest_new, mut oldest_old) = (None, None);
    for pod in running {
        let slot = if pod
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(UNIQUE_LABEL))
            .is_some_and(|hash| hash == revision.hash)
        {
            &mut oldest_new
        } else {
            &mut oldest_old
        };
        if slot.is_none() {
            *slot = Some(pod);
        } else {
            plan.delete.push(pod_name(pod).to_owned());
        }
    }
    if let (Some(new), Some(old)) = (oldest_new, oldest_old)
        && (!is_pod_ready(old) || revision.is_available(new))
    {
        plan.delete.push(pod_name(old).to_owned());
    }
    plan
}

/// Unscheduled pods meant for nodes that are gone. Nothing else would ever remove them.
pub(super) fn unscheduled_pods_without_node(
    nodes: &BTreeSet<&str>,
    node_pods: &NodePods,
) -> Vec<String> {
    node_pods
        .iter()
        .filter(|(node, _)| !nodes.contains(node.as_str()))
        .flat_map(|(_, pods)| pods)
        .filter(|pod| !is_scheduled(pod))
        .map(|pod| pod_name(pod).to_owned())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Limits {
    pub(super) max_surge: usize,
    pub(super) max_unavailable: usize,
    pub(super) desired: usize,
}

/// The surge and unavailability an update may use on `desired` nodes.
pub(super) fn update_limits(strategy: &UpdateStrategy, desired: usize) -> Result<Limits, Error> {
    let mut max_unavailable = strategy.unavailable_count(desired)?;
    let max_surge = strategy.surge_count(desired)?;
    // An update that may neither surge nor lose a pod would never move.
    if desired > 0 && max_unavailable == 0 && max_surge == 0 {
        max_unavailable = 1;
    }
    Ok(Limits {
        max_surge,
        max_unavailable,
        desired,
    })
}

/// The one updated and the one outdated pod of a node that are not being deleted, or `None`
/// when there is more than one of either: such a node is for the node plan to tidy first.
fn updated_pods_on_node<'a>(
    pods: &'a [Pod],
    revision: &Revision<'_>,
) -> Option<(Option<&'a Pod>, Option<&'a Pod>)> {
    let (mut new, mut old) = (None, None);
    for pod in pods.iter().filter(|pod| !is_deleting(pod)) {
        let slot = if revision.is_updated(pod) {
            &mut new
        } else {
            &mut old
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(pod);
    }
    Some((new, old))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct UpdatePlan {
    /// Nodes that get a pod of the current revision next to their old one.
    pub(super) create: Vec<String>,
    pub(super) delete: Vec<String>,
}

/// The next step of a rolling update. `node_pods` holds every node that should run a pod,
/// with no pods if it has none, and every node that has pods. `should_run` is `None` for a
/// node that is gone.
///
/// Without surge, old pods are deleted as far as `max_unavailable` allows and the node plan
/// replaces them. With surge, new pods are created next to old ones as far as `max_surge`
/// allows, and an old pod goes once its successor is available.
pub(super) fn rolling_update(
    node_pods: &NodePods,
    limits: Limits,
    revision: &Revision<'_>,
    should_run: &dyn Fn(&str) -> Option<bool>,
) -> Result<UpdatePlan, Error> {
    if limits.max_surge == 0 {
        let mut unavailable = 0;
        let mut replace = Vec::new();
        let mut candidates = Vec::new();
        for pods in node_pods.values() {
            match updated_pods_on_node(pods, revision) {
                // The node plan creates or deletes a pod here; until then the node counts
                // as unavailable.
                None | Some((None, None) | (Some(_), Some(_))) => unavailable += 1,
                Some((Some(new), None)) => {
                    if !revision.is_available(new) {
                        unavailable += 1;
                    }
                }
                Some((None, Some(old))) => {
                    if !revision.is_available(old) {
                        // Nothing is lost by replacing it.
                        replace.push(pod_name(old).to_owned());
                        unavailable += 1;
                    } else if unavailable < limits.max_unavailable {
                        candidates.push(pod_name(old).to_owned());
                    }
                }
            }
        }
        let remaining = limits
            .max_unavailable
            .saturating_sub(unavailable)
            .min(candidates.len());
        replace.extend(candidates.into_iter().take(remaining));
        return Ok(UpdatePlan {
            create: Vec::new(),
            delete: replace,
        });
    }

    let mut delete = Vec::new();
    // Old available pods on nodes that should no longer run one.
    let mut misplaced = Vec::new();
    let mut create = Vec::new();
    let mut candidates = Vec::new();
    let mut surging = 0;
    let mut available: usize = 0;
    let node_should_run = |node: &str| {
        should_run(node)
            .ok_or_else(|| Error::Invalid(format!("couldn't get node for nodeName {node:?}")))
    };
    for (node, pods) in node_pods {
        let Some((new, old)) = updated_pods_on_node(pods, revision) else {
            surging += 1;
            continue;
        };
        if old.or(new).is_some_and(|pod| revision.is_available(pod)) {
            available += 1;
        }
        match (new, old) {
            (_, None) => {}
            (None, Some(old)) => {
                if !revision.is_available(old) {
                    if node_should_run(node)? {
                        // Nothing is lost by replacing it.
                        create.push(node.clone());
                    } else {
                        delete.push(pod_name(old).to_owned());
                    }
                } else if !node_should_run(node)? {
                    misplaced.push(pod_name(old).to_owned());
                } else if surging < limits.max_surge {
                    candidates.push(node.clone());
                }
            }
            (Some(new), Some(old)) => {
                if revision.is_available(new) {
                    delete.push(pod_name(old).to_owned());
                } else {
                    surging += 1;
                }
            }
        }
    }

    // Surge promises full availability: when the nodes to run on change, a pod on a node that
    // is left goes only once more pods are available than are needed.
    let deletable = available.saturating_sub(limits.desired);
    delete.extend(misplaced.into_iter().take(deletable));

    let remaining = limits
        .max_surge
        .saturating_sub(surging)
        .min(candidates.len());
    create.extend(candidates.into_iter().take(remaining));
    Ok(UpdatePlan { create, delete })
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) desired_number_scheduled: i32,
    pub(super) current_number_scheduled: i32,
    pub(super) number_misscheduled: i32,
    pub(super) number_ready: i32,
    pub(super) updated_number_scheduled: i32,
    pub(super) number_available: i32,
}

impl Counts {
    pub(super) const fn number_unavailable(&self) -> i32 {
        self.desired_number_scheduled - self.number_available
    }
}

/// Counts nodes: each by whether it should run a pod and by the oldest pod it has.
pub(super) fn count<'a>(
    nodes: impl IntoIterator<Item = (&'a str, bool)>,
    node_pods: &NodePods,
    revision: &Revision<'_>,
) -> Counts {
    let mut counts = Counts::default();
    for (node, should_run) in nodes {
        let oldest = node_pods
            .get(node)
            .and_then(|pods| pods.iter().min_by(|a, b| oldest_first(a, b)));
        if !should_run {
            counts.number_misscheduled += i32::from(oldest.is_some());
            continue;
        }
        counts.desired_number_scheduled += 1;
        let Some(pod) = oldest else {
            continue;
        };
        counts.current_number_scheduled += 1;
        if is_pod_ready(pod) {
            counts.number_ready += 1;
            counts.number_available += i32::from(revision.is_available(pod));
        }
        counts.updated_number_scheduled += i32::from(revision.is_updated(pod));
    }
    counts
}

#[cfg(test)]
mod tests;
