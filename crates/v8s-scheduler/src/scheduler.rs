//! The scheduler's I/O: watching pods, nodes and claims, running the decision for each
//! pending pod, and writing the outcome back as a binding, a condition and an event.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey, Store, reflect};
use v8s_api::client::{
    Client, DeleteOptions, ListOptions, ListWatch, ListWatchOptions, Object, Patch, Preconditions,
    WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::{ObjectMeta, StringMap};
use v8s_api::selector::labels::{LabelSelector, LabelSelectorRequirement, Selector};
use v8s_api::status::Status;

use crate::cache::Cache;
use crate::events::{EventType, Recorder, wall_clock};
use crate::framework::{Decision, FitError, NoFit, Rng, place};
use crate::model::{DEFAULT_SCHEDULER_NAME, NodeInfo, Pod, selector_or_nothing};
use crate::plugins::volume_binding::Claim;
use crate::preemption::{Candidate, DisruptionBudget, Outcome, preempt};
use crate::queue::{ClusterEvent, Queue};
use crate::view;

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
const NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");
const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
const REPLICATION_CONTROLLERS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "replicationcontrollers");
const REPLICA_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "replicasets");
const STATEFUL_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "statefulsets");
const BUDGETS: GroupVersionResource =
    GroupVersionResource::from_static("policy", "v1", "poddisruptionbudgets");

/// Changes a reflector may have waiting for the scheduler; beyond it the reflector stops
/// reading its watch until the scheduler catches up.
const CHANGE_BUFFER: usize = 1024;
/// Attempts at a status write that loses against concurrent writers.
const STATUS_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
pub struct Config {
    /// Seeds the choice among equally good nodes.
    pub seed: u64,
    /// Identifies this scheduler in the events it reports.
    pub instance: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seed: 0,
            instance: DEFAULT_SCHEDULER_NAME.to_owned(),
        }
    }
}

/// Schedules the pods of the default scheduler until the future is dropped. All state is
/// derived from the API, so dropping it at any point loses nothing.
pub async fn run(client: Arc<dyn Client>, config: Config) {
    let pods = Store::default();
    let nodes = Store::default();
    let claims = Store::default();
    let (pod_tx, pod_rx) = mpsc::channel(CHANGE_BUFFER);
    let (node_tx, node_rx) = mpsc::channel(CHANGE_BUFFER);
    let (claim_tx, claim_rx) = mpsc::channel(CHANGE_BUFFER);
    let source = |resource: GroupVersionResource| {
        ListWatch::new(
            Arc::clone(&client),
            ResourceScope::all(resource),
            ListWatchOptions::default(),
        )
    };
    let mut scheduler = Scheduler {
        client: Arc::clone(&client),
        pods: &pods,
        nodes: &nodes,
        claims: &claims,
        cache: Cache::default(),
        queue: Queue::default(),
        rng: Rng::new(config.seed),
        events: Recorder::new(Arc::clone(&client), config.instance),
    };
    tokio::select! {
        () = reflect(source(PODS), &pods, pod_tx) => {}
        () = reflect(source(NODES), &nodes, node_tx) => {}
        () = reflect(source(CLAIMS), &claims, claim_tx) => {}
        () = scheduler.run(pod_rx, node_rx, claim_rx) => {}
    }
}

#[derive(Debug, thiserror::Error)]
enum AttemptError {
    #[error(transparent)]
    Api(#[from] Status),
}

/// What to do about the node a pending pod is nominated to.
enum Nomination<'a> {
    Keep,
    Clear,
    Set(&'a str),
}

struct Condition<'a> {
    kind: &'static str,
    status: &'static str,
    reason: &'static str,
    message: &'a str,
}

#[derive(Deserialize)]
struct SpecSlice<'a> {
    #[serde(borrow, default)]
    spec: Option<&'a RawValue>,
}

// Whether two versions of a pod differ in what placement depends on, as opposed to status.
fn spec_or_labels_differ(old: &Object, new: &Object) -> bool {
    if old.meta.labels != new.meta.labels {
        return true;
    }
    let spec = |object: &'_ Object| -> Option<Box<str>> {
        let slice: SpecSlice<'_> = serde_json::from_slice(&object.bytes).ok()?;
        slice.spec.map(|s| s.get().into())
    };
    spec(old) != spec(new)
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct StatusSlice {
    conditions: Option<Vec<Value>>,
    nominated_node_name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PodStatusSlice {
    status: Option<StatusSlice>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SelectorSpec<T: Default> {
    selector: Option<T>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Selected<T: Default> {
    spec: Option<SelectorSpec<T>>,
}

impl<T: Default> Selected<T> {
    fn selector(self) -> Option<T> {
        self.spec.and_then(|s| s.selector)
    }
}

// Sets the condition in `conditions` and says whether that changed anything.
fn set_condition(conditions: &mut Vec<Value>, condition: &Condition<'_>, generation: i64) -> bool {
    let now = wall_clock().time().to_string();
    let mut wanted = json!({
        "type": condition.kind,
        "status": condition.status,
        "lastProbeTime": null,
        "lastTransitionTime": now,
        "reason": condition.reason,
        "message": condition.message,
    });
    if generation > 0 {
        wanted["observedGeneration"] = generation.into();
    }
    let Some(existing) = conditions
        .iter_mut()
        .find(|c| c.get("type").and_then(Value::as_str) == Some(condition.kind))
    else {
        conditions.push(wanted);
        return true;
    };
    let field =
        |c: &Value, name: &str| c.get(name).and_then(Value::as_str).unwrap_or("").to_owned();
    if field(existing, "status") == condition.status {
        wanted["lastTransitionTime"] = existing
            .get("lastTransitionTime")
            .cloned()
            .unwrap_or(Value::Null);
    }
    let same = ["status", "reason", "message"]
        .iter()
        .all(|name| field(existing, name) == field(&wanted, name))
        && existing.get("lastTransitionTime") == wanted.get("lastTransitionTime")
        && existing.get("observedGeneration") == wanted.get("observedGeneration");
    *existing = wanted;
    !same
}

struct Scheduler<'a> {
    client: Arc<dyn Client>,
    pods: &'a Store<ObjectKey>,
    nodes: &'a Store<ObjectKey>,
    claims: &'a Store<ObjectKey>,
    cache: Cache,
    queue: Queue,
    rng: Rng,
    events: Recorder,
}

impl Scheduler<'_> {
    async fn run(
        &mut self,
        mut pods: mpsc::Receiver<Change<ObjectKey>>,
        mut nodes: mpsc::Receiver<Change<ObjectKey>>,
        mut claims: mpsc::Receiver<Change<ObjectKey>>,
    ) {
        loop {
            // Decide on the freshest state there is: nodes before the pods on them.
            while let Ok(change) = nodes.try_recv() {
                self.on_node(change);
            }
            while let Ok(change) = pods.try_recv() {
                self.on_pod(change);
            }
            while claims.try_recv().is_ok() {
                self.queue
                    .cluster_changed(ClusterEvent::ClaimChanged, Instant::now());
            }
            let synced =
                self.pods.has_synced() && self.nodes.has_synced() && self.claims.has_synced();
            if synced && let Some((uid, key)) = self.queue.pop(Instant::now()) {
                if let Err(error) = self.attempt(&uid, &key).await {
                    tracing::warn!(pod = %key, %error, "scheduling attempt failed");
                    self.queue.done_error(&uid, Instant::now());
                }
                continue;
            }
            let wake = async {
                match self.queue.next_wake().filter(|_| synced) {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some(change) = nodes.recv() => self.on_node(change),
                Some(change) = pods.recv() => self.on_pod(change),
                Some(_) = claims.recv() => {
                    self.queue.cluster_changed(ClusterEvent::ClaimChanged, Instant::now());
                }
                () = self.pods.wait_synced(), if !self.pods.has_synced() => {}
                () = self.nodes.wait_synced(), if !self.nodes.has_synced() => {}
                () = self.claims.wait_synced(), if !self.claims.has_synced() => {}
                () = wake => {}
                else => return,
            }
        }
    }

    fn on_node(&mut self, change: Change<ObjectKey>) {
        let now = Instant::now();
        match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                let node = match NodeInfo::decode(&new) {
                    Ok(node) => node,
                    Err(error) => {
                        tracing::warn!(node = %new.meta.name, %error, "ignoring node");
                        return;
                    }
                };
                let changed = self.cache.node(node.name()).is_none_or(|known| {
                    known.labels() != node.labels()
                        || known.taints != node.taints
                        || known.unschedulable != node.unschedulable
                        || known.allocatable != node.allocatable
                        || known.allowed_pods != node.allowed_pods
                });
                self.cache.set_node(node);
                if changed {
                    self.queue.cluster_changed(ClusterEvent::NodeChanged, now);
                }
            }
            Change::Deleted { old, .. } => {
                self.cache.remove_node(&old.meta.name);
                self.queue
                    .cluster_changed(ClusterEvent::AssignedPodChanged, now);
            }
        }
    }

    fn on_pod(&mut self, change: Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => self.pod_set(None, &new),
            Change::Updated { old, new, .. } => {
                if old.meta.uid != new.meta.uid {
                    self.pod_gone(&old.meta);
                    self.pod_set(None, &new);
                } else {
                    self.pod_set(Some(&old), &new);
                }
            }
            Change::Deleted { old, .. } => self.pod_gone(&old.meta),
        }
    }

    fn pod_gone(&mut self, meta: &ObjectMeta) {
        let now = Instant::now();
        let uid = &*meta.uid;
        self.queue.remove(uid);
        let held_room = self.cache.remove_pod(uid).is_some() | self.cache.clear_nomination(uid);
        if held_room {
            self.queue
                .cluster_changed(ClusterEvent::AssignedPodRemoved, now);
        }
    }

    fn pod_set(&mut self, old: Option<&Object>, new: &Object) {
        let now = Instant::now();
        let pod = match Pod::decode(new) {
            Ok(pod) => pod,
            Err(error) => {
                tracing::warn!(pod = %ObjectKey::of(new), %error, "ignoring pod");
                self.pod_gone(&new.meta);
                return;
            }
        };
        let uid = &*new.meta.uid;
        if pod.terminal {
            self.pod_gone(&new.meta);
        } else if !pod.node_name.is_empty() {
            self.queue.remove(uid);
            self.cache.clear_nomination(uid);
            let previous = self.cache.remove_pod(uid);
            self.cache.set_pod(&pod.node_name, Arc::clone(&pod.info));
            let event = match previous {
                Some(previous) if previous.requests != pod.info.requests => {
                    Some(ClusterEvent::AssignedPodRemoved)
                }
                Some(previous) if previous.meta.labels == pod.info.meta.labels => None,
                _ => Some(ClusterEvent::AssignedPodChanged),
            };
            if let Some(event) = event {
                self.queue.cluster_changed(event, now);
            }
        } else if !pod.is_ours() || self.cache.is_assumed(uid) {
            // Another scheduler's pod, or an echo from before our own binding.
        } else if new.meta.is_deleting() {
            self.pod_gone(&new.meta);
        } else {
            if !pod.nominated_node_name.is_empty() {
                self.cache
                    .nominate(&pod.nominated_node_name, Arc::clone(&pod.info));
            } else if old.is_some_and(|old| {
                Pod::decode(old).is_ok_and(|old| !old.nominated_node_name.is_empty())
            }) {
                self.cache.clear_nomination(uid);
            }
            let known = self.queue.contains(uid);
            if !known || old.is_none_or(|old| spec_or_labels_differ(old, new)) {
                self.queue.upsert(
                    uid,
                    ObjectKey::of(new),
                    pod.info.priority,
                    !pod.scheduling_gates.is_empty(),
                    now,
                );
            }
        }
    }

    fn claim_states(&self, pod: &Pod) -> Vec<Claim> {
        pod.volume_claims
            .iter()
            .map(|name| {
                let key = ObjectKey::new(&pod.meta().namespace, name);
                match self.claims.get(&key) {
                    None => Claim::Missing,
                    Some(claim) if claim.meta.is_deleting() => Claim::Deleting,
                    Some(claim) => match claim.decode::<view::PersistentVolumeClaim>() {
                        Ok(claim) if !claim.spec.volume_name.is_empty() => Claim::Bound,
                        _ => Claim::Unbound,
                    },
                }
            })
            .collect()
    }

    async fn namespace_labels(&self) -> Result<BTreeMap<Box<str>, StringMap>, Status> {
        let scope = ResourceScope::all(NAMESPACES);
        let list = self.client.list(&scope, &ListOptions::default()).await?;
        Ok(list
            .items
            .into_iter()
            .map(|namespace| (namespace.meta.name.clone(), namespace.meta.labels.clone()))
            .collect())
    }

    // What the pods of this pod's services and controller have in common.
    async fn default_spread_selector(&self, pod: &Pod) -> Option<Selector> {
        let meta = pod.meta();
        let namespace = &*meta.namespace;
        let mut selector = LabelSelector::default();
        let services = ResourceScope::namespaced(SERVICES, namespace);
        if let Ok(list) = self.client.list(&services, &ListOptions::default()).await {
            for service in &list.items {
                let labels = service
                    .decode::<Selected<BTreeMap<String, String>>>()
                    .ok()
                    .and_then(Selected::selector)
                    .unwrap_or_default();
                if labels.iter().all(|(k, v)| meta.labels.get(k) == Some(v)) {
                    selector.match_labels.extend(labels);
                }
            }
        }
        if let Some(owner) = meta.controller() {
            let resource = match (&*owner.api_version, &*owner.kind) {
                ("v1", "ReplicationController") => Some(REPLICATION_CONTROLLERS),
                ("apps/v1", "ReplicaSet") => Some(REPLICA_SETS),
                ("apps/v1", "StatefulSet") => Some(STATEFUL_SETS),
                _ => None,
            };
            if let Some(resource) = resource {
                let is_map = resource == REPLICATION_CONTROLLERS;
                let target = ResourceRef::namespaced(resource, namespace, &*owner.name);
                if let Ok(object) = self.client.get(&target).await {
                    let theirs = if is_map {
                        object
                            .decode::<Selected<BTreeMap<String, String>>>()
                            .ok()
                            .and_then(Selected::selector)
                            .map(|match_labels| LabelSelector {
                                match_labels,
                                ..LabelSelector::default()
                            })
                    } else {
                        object
                            .decode::<Selected<LabelSelector>>()
                            .ok()
                            .and_then(Selected::selector)
                    };
                    // Requirements add up; a key both sides name must satisfy both.
                    for (key, value) in theirs.iter().flat_map(|s| &s.match_labels) {
                        selector.match_expressions.push(LabelSelectorRequirement {
                            key: key.clone(),
                            operator: "In".to_owned(),
                            values: vec![value.clone()],
                        });
                    }
                    selector
                        .match_expressions
                        .extend(theirs.into_iter().flat_map(|s| s.match_expressions));
                }
            }
        }
        if selector.match_labels.is_empty() && selector.match_expressions.is_empty() {
            return None;
        }
        selector.as_selector().ok()
    }

    async fn budgets(&self) -> Result<Vec<DisruptionBudget>, Status> {
        let scope = ResourceScope::all(BUDGETS);
        let list = self.client.list(&scope, &ListOptions::default()).await?;
        Ok(list
            .items
            .iter()
            .filter_map(|object| {
                let budget: view::PodDisruptionBudget = object.decode().ok()?;
                Some(DisruptionBudget {
                    namespace: object.meta.namespace.clone(),
                    selector: selector_or_nothing(budget.spec.selector.as_ref()).ok()?,
                    disruptions_allowed: budget.status.disruptions_allowed,
                    disrupted_pods: budget
                        .status
                        .disrupted_pods
                        .into_keys()
                        .map(String::into_boxed_str)
                        .collect(),
                })
            })
            .collect())
    }

    async fn attempt(&mut self, uid: &str, key: &ObjectKey) -> Result<(), AttemptError> {
        let Some(object) = self.pods.get(key).filter(|o| &*o.meta.uid == uid) else {
            self.queue.remove(uid);
            return Ok(());
        };
        let mut pod = match Pod::decode(&object) {
            Ok(pod) if pod.node_name.is_empty() && !object.meta.is_deleting() => pod,
            _ => {
                self.queue.remove(uid);
                return Ok(());
            }
        };
        if pod.spread.is_empty() {
            pod.default_spread_selector = self.default_spread_selector(&pod).await;
        }
        let claims = self.claim_states(&pod);
        let mut snapshot = self.cache.snapshot();
        let selects_namespaces = pod
            .info
            .affinity
            .as_ref()
            .is_some_and(|a| a.terms().any(|t| t.has_namespace_selector));
        if selects_namespaces || self.cache.needs_namespace_labels() {
            snapshot.namespace_labels = self.namespace_labels().await?;
        }
        match place(&pod, &snapshot, &claims, &mut self.rng) {
            Decision::Node(node) => {
                let node = node.name().to_owned();
                self.bind(&pod, &node).await
            }
            Decision::Unschedulable(no_fit) => {
                let NoFit { mut error, cycle } = *no_fit;
                let mut nomination = Nomination::Keep;
                let mut preempted = None;
                if error.nodes > 0 {
                    let helpable = error.rejections.values().any(|r| !r.unresolvable);
                    let budgets = if helpable && !pod.preemption_never {
                        self.budgets().await?
                    } else {
                        Vec::new()
                    };
                    let outcome = preempt(&pod, &snapshot, cycle.as_ref(), &error, &budgets);
                    error.post_filter = outcome.message();
                    match outcome {
                        Outcome::NotEligible(_) => {}
                        Outcome::NoCandidate(_) => nomination = Nomination::Clear,
                        Outcome::Preempt(candidate) => preempted = Some(candidate),
                    }
                }
                drop(cycle);
                if let Some(candidate) = &preempted {
                    match self.evict(&pod, candidate).await {
                        Ok(()) => nomination = Nomination::Set(&candidate.node),
                        Err(status) => error.post_filter = format!("preemption: {status}"),
                    }
                }
                self.unschedulable(&pod, &error, &nomination).await;
                Ok(())
            }
        }
    }

    async fn bind(&mut self, pod: &Pod, node: &str) -> Result<(), AttemptError> {
        let meta = pod.meta();
        let uid = &*meta.uid;
        let now = Instant::now();
        self.cache.assume(node, Arc::clone(&pod.info));
        let binding = json!({
            "apiVersion": "v1",
            "kind": "Binding",
            "metadata": {"name": &*meta.name, "namespace": &*meta.namespace, "uid": uid},
            "target": {"apiVersion": "v1", "kind": "Node", "name": node},
        });
        let target =
            ResourceRef::namespaced(PODS, &*meta.namespace, &*meta.name).subresource("binding");
        let bound = self
            .client
            .create_subresource(
                &target,
                Bytes::from(binding.to_string()),
                &WriteOptions::default(),
            )
            .await;
        match bound {
            Ok(_) => {
                self.queue.done_scheduled(uid);
                self.cache.clear_nomination(uid);
                self.queue
                    .cluster_changed(ClusterEvent::AssignedPodChanged, now);
                let note = format!(
                    "Successfully assigned {}/{} to {node}",
                    meta.namespace, meta.name
                );
                self.events
                    .record(meta, None, EventType::Normal, "Scheduled", "Binding", &note)
                    .await;
            }
            Err(status) => {
                self.cache.remove_pod(uid);
                self.queue
                    .cluster_changed(ClusterEvent::AssignedPodRemoved, now);
                if status.is_not_found() {
                    self.queue.remove(uid);
                    return Ok(());
                }
                let message =
                    format!("binding rejected: running Bind plugin \"DefaultBinder\": {status}");
                self.events
                    .record(
                        meta,
                        None,
                        EventType::Warning,
                        "FailedScheduling",
                        "Scheduling",
                        &message,
                    )
                    .await;
                let condition = Condition {
                    kind: "PodScheduled",
                    status: "False",
                    reason: "SchedulerError",
                    message: &message,
                };
                self.cache.clear_nomination(uid);
                if let Err(status) = self
                    .update_status(meta, Some(&condition), &Nomination::Clear)
                    .await
                {
                    tracing::warn!(pod = %meta.name, %status, "updating pod status");
                }
                self.queue.done_error(uid, Instant::now());
            }
        }
        Ok(())
    }

    async fn unschedulable(&mut self, pod: &Pod, error: &FitError, nomination: &Nomination<'_>) {
        let meta = pod.meta();
        let uid = &*meta.uid;
        match nomination {
            Nomination::Keep => {}
            Nomination::Clear => {
                self.cache.clear_nomination(uid);
            }
            Nomination::Set(node) => self.cache.nominate(node, Arc::clone(&pod.info)),
        }
        self.queue
            .done_unschedulable(uid, error.plugins(), Instant::now());
        let message = error.to_string();
        self.events
            .record(
                meta,
                None,
                EventType::Warning,
                "FailedScheduling",
                "Scheduling",
                &message,
            )
            .await;
        let condition = Condition {
            kind: "PodScheduled",
            status: "False",
            reason: "Unschedulable",
            message: &message,
        };
        if let Err(status) = self.update_status(meta, Some(&condition), nomination).await {
            tracing::warn!(pod = %meta.name, %status, "updating pod status");
        }
    }

    /// Writes a condition and the nominated node to the pod's status, unless the pod is
    /// gone or already says so.
    async fn update_status(
        &self,
        pod: &ObjectMeta,
        condition: Option<&Condition<'_>>,
        nomination: &Nomination<'_>,
    ) -> Result<(), Status> {
        let target = ResourceRef::namespaced(PODS, &*pod.namespace, &*pod.name);
        let status_target = target.clone().subresource("status");
        let mut outcome = Ok(());
        for _ in 0..STATUS_ATTEMPTS {
            let current = match self.client.get(&target).await {
                Ok(current) if current.meta.uid == pod.uid => current,
                Ok(_) => return Ok(()),
                Err(status) if status.is_not_found() => return Ok(()),
                Err(status) => return Err(status),
            };
            let status = current
                .decode::<PodStatusSlice>()
                .ok()
                .and_then(|p| p.status)
                .unwrap_or_default();
            let mut change = Map::new();
            let mut conditions = status.conditions.unwrap_or_default();
            if let Some(condition) = condition
                && set_condition(&mut conditions, condition, current.meta.generation)
            {
                change.insert("conditions".to_owned(), conditions.into());
            }
            let nominated = status.nominated_node_name.unwrap_or_default();
            match nomination {
                Nomination::Set(node) if nominated != *node => {
                    change.insert("nominatedNodeName".to_owned(), (*node).into());
                }
                Nomination::Clear if !nominated.is_empty() => {
                    change.insert("nominatedNodeName".to_owned(), Value::Null);
                }
                _ => {}
            }
            if change.is_empty() {
                return Ok(());
            }
            let patch = json!({
                "metadata": {"resourceVersion": &*current.meta.resource_version},
                "status": change,
            });
            outcome = self
                .client
                .patch(
                    &status_target,
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await
                .map(drop);
            match &outcome {
                Err(status) if status.is_conflict() => {}
                Err(status) if status.is_not_found() => return Ok(()),
                _ => break,
            }
        }
        outcome
    }

    /// Evicts the candidate's victims and withdraws the nominations of less important pods
    /// that were waiting for the same node.
    async fn evict(&mut self, pod: &Pod, candidate: &Candidate) -> Result<(), Status> {
        let preemptor = pod.meta();
        let message =
            format!("{DEFAULT_SCHEDULER_NAME}: preempting to accommodate a higher priority pod");
        let condition = Condition {
            kind: "DisruptionTarget",
            status: "True",
            reason: "PreemptionByScheduler",
            message: &message,
        };
        for victim in &candidate.victims {
            let meta = &victim.meta;
            self.update_status(meta, Some(&condition), &Nomination::Keep)
                .await?;
            let target = ResourceRef::namespaced(PODS, &*meta.namespace, &*meta.name);
            let options = DeleteOptions {
                preconditions: Preconditions {
                    uid: Some(meta.uid.to_string()),
                    resource_version: None,
                },
                ..DeleteOptions::default()
            };
            match self.client.delete(&target, &options).await {
                Ok(_) => {}
                Err(status) if status.is_not_found() || status.is_conflict() => continue,
                Err(status) => return Err(status),
            }
            let note = format!(
                "Preempted by pod {} on node {}",
                preemptor.uid, candidate.node
            );
            self.events
                .record(
                    meta,
                    Some(preemptor),
                    EventType::Normal,
                    "Preempted",
                    "Preempting",
                    &note,
                )
                .await;
        }
        let outranked: Vec<Arc<crate::model::PodInfo>> = self
            .cache
            .nominated_on(&candidate.node)
            .iter()
            .filter(|p| p.priority < pod.info.priority)
            .cloned()
            .collect();
        for waiting in outranked {
            self.cache.clear_nomination(&waiting.meta.uid);
            if let Err(status) = self
                .update_status(&waiting.meta, None, &Nomination::Clear)
                .await
            {
                tracing::warn!(pod = %waiting.meta.name, %status, "clearing nominated node");
            }
        }
        Ok(())
    }
}
