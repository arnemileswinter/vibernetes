//! The scheduler's I/O: watching pods, nodes and claims, running the decision for each
//! pending pod, and writing the outcome back as a binding, a condition and an event.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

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
use crate::framework::{Cycle, Decision, FitError, NoFit, Rng, place};
use crate::model::{DEFAULT_SCHEDULER_NAME, NodeInfo, Pod, selector_or_nothing};
use crate::plugins::volume_binding::{self, PodVolumes, Progress, Scoring};
use crate::preemption::{Candidate, DisruptionBudget, Outcome, preempt};
use crate::queue::{ClusterEvent, Queue};
use crate::view;
use crate::volumes::{ANN_BOUND_BY_CONTROLLER, ANN_SELECTED_NODE, Resource, Volumes};

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
/// The storage resources placement depends on.
const STORAGE: [(Resource, GroupVersionResource); 7] = [
    (
        Resource::Claim,
        GroupVersionResource::from_static("", "v1", "persistentvolumeclaims"),
    ),
    (
        Resource::Volume,
        GroupVersionResource::from_static("", "v1", "persistentvolumes"),
    ),
    (
        Resource::StorageClass,
        GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses"),
    ),
    (
        Resource::CsiNode,
        GroupVersionResource::from_static("storage.k8s.io", "v1", "csinodes"),
    ),
    (
        Resource::CsiDriver,
        GroupVersionResource::from_static("storage.k8s.io", "v1", "csidrivers"),
    ),
    (
        Resource::Capacity,
        GroupVersionResource::from_static("storage.k8s.io", "v1", "csistoragecapacities"),
    ),
    (
        Resource::Attachment,
        GroupVersionResource::from_static("storage.k8s.io", "v1", "volumeattachments"),
    ),
];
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
    /// How long a placed pod may wait for its volumes to be bound before it is placed anew.
    pub bind_timeout: Duration,
    pub volume_scoring: Scoring,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seed: 0,
            instance: DEFAULT_SCHEDULER_NAME.to_owned(),
            bind_timeout: Duration::from_secs(600),
            volume_scoring: Scoring::default(),
        }
    }
}

/// Schedules the pods of the default scheduler until the future is dropped. All state is
/// derived from the API, so dropping it at any point loses nothing.
pub async fn run(client: Arc<dyn Client>, config: Config) {
    let pods = Store::default();
    let nodes = Store::default();
    let storage: [Store<ObjectKey>; 7] = std::array::from_fn(|_| Store::default());
    let (pod_tx, pod_rx) = mpsc::channel(CHANGE_BUFFER);
    let (node_tx, node_rx) = mpsc::channel(CHANGE_BUFFER);
    let source = |resource: GroupVersionResource| {
        ListWatch::new(
            Arc::clone(&client),
            ResourceScope::all(resource),
            ListWatchOptions::default(),
        )
    };
    let mut storage_rx = Vec::with_capacity(STORAGE.len());
    let mut storage_tx = Vec::with_capacity(STORAGE.len());
    for (resource, _) in &STORAGE {
        let (tx, rx) = mpsc::channel(CHANGE_BUFFER);
        storage_tx.push(tx);
        storage_rx.push((*resource, rx));
    }
    let [s0, s1, s2, s3, s4, s5, s6] = &storage;
    let mut senders = storage_tx.into_iter();
    let mut reflector = |store| {
        let (index, sender) = (STORAGE.len() - senders.len(), senders.next());
        async move {
            if let Some(sender) = sender {
                reflect(source(STORAGE[index].1.clone()), store, sender).await;
            }
        }
    };
    let reflect_storage = async {
        tokio::join!(
            reflector(s0),
            reflector(s1),
            reflector(s2),
            reflector(s3),
            reflector(s4),
            reflector(s5),
            reflector(s6),
        );
    };
    let mut scheduler = Scheduler {
        client: Arc::clone(&client),
        pods: &pods,
        nodes: &nodes,
        storage: &storage,
        cache: Cache::default(),
        volumes: Volumes::new(config.volume_scoring),
        waiting: BTreeMap::new(),
        bind_timeout: config.bind_timeout,
        queue: Queue::default(),
        rng: Rng::new(config.seed),
        events: Recorder::new(Arc::clone(&client), config.instance),
    };
    tokio::select! {
        () = reflect(source(PODS), &pods, pod_tx) => {}
        () = reflect(source(NODES), &nodes, node_tx) => {}
        () = reflect_storage => {}
        () = scheduler.run(pod_rx, node_rx, storage_rx) => {}
    }
}

type StorageChanges = Vec<(Resource, mpsc::Receiver<Change<ObjectKey>>)>;

async fn next_storage_change(
    changes: &mut StorageChanges,
) -> Option<(Resource, Change<ObjectKey>)> {
    poll_fn(|cx| {
        let mut open = false;
        for (resource, receiver) in changes.iter_mut() {
            match receiver.poll_recv(cx) {
                Poll::Ready(Some(change)) => return Poll::Ready(Some((*resource, change))),
                Poll::Ready(None) => {}
                Poll::Pending => open = true,
            }
        }
        if open {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    })
    .await
}

/// A pod placed on a node that waits there for its volumes to be bound.
struct Waiting {
    pod: Pod,
    node: Box<str>,
    volumes: PodVolumes,
    deadline: Instant,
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
    storage: &'a [Store<ObjectKey>],
    cache: Cache,
    volumes: Volumes,
    /// By pod UID. Each holds a place in the cache, so there are no more than pending pods.
    waiting: BTreeMap<Box<str>, Waiting>,
    bind_timeout: Duration,
    queue: Queue,
    rng: Rng,
    events: Recorder,
}

impl Scheduler<'_> {
    async fn run(
        &mut self,
        mut pods: mpsc::Receiver<Change<ObjectKey>>,
        mut nodes: mpsc::Receiver<Change<ObjectKey>>,
        mut storage: StorageChanges,
    ) {
        loop {
            // Decide on the freshest state there is: nodes before the pods on them.
            while let Ok(change) = nodes.try_recv() {
                self.on_node(change);
            }
            while let Ok(change) = pods.try_recv() {
                self.on_pod(change);
            }
            for (resource, changes) in &mut storage {
                while let Ok(change) = changes.try_recv() {
                    self.on_storage(*resource, &change);
                }
            }
            let synced = self.pods.has_synced()
                && self.nodes.has_synced()
                && self.storage.iter().all(Store::has_synced);
            if synced {
                self.check_waiting().await;
            }
            if synced && let Some((uid, key)) = self.queue.pop(Instant::now()) {
                if let Err(error) = self.attempt(&uid, &key).await {
                    tracing::warn!(pod = %key, %error, "scheduling attempt failed");
                    self.queue.done_error(&uid, Instant::now());
                }
                continue;
            }
            let wake = async {
                let timeout = self.waiting.values().map(|w| w.deadline).min();
                let next = match (self.queue.next_wake(), timeout) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                match next.filter(|_| synced) {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let unsynced = async {
                let waits = self
                    .storage
                    .iter()
                    .filter(|store| !store.has_synced())
                    .map(Store::wait_synced);
                match waits.into_iter().next() {
                    Some(wait) => wait.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some(change) = nodes.recv() => self.on_node(change),
                Some(change) = pods.recv() => self.on_pod(change),
                Some((resource, change)) = next_storage_change(&mut storage) => {
                    self.on_storage(resource, &change);
                }
                () = self.pods.wait_synced(), if !self.pods.has_synced() => {}
                () = self.nodes.wait_synced(), if !self.nodes.has_synced() => {}
                () = unsynced => {}
                () = wake => {}
                else => return,
            }
        }
    }

    fn on_storage(&mut self, resource: Resource, change: &Change<ObjectKey>) {
        let event = match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                if let Err(error) = self.volumes.set(resource, new) {
                    tracing::warn!(object = %ObjectKey::of(new), %error, "ignoring object");
                }
                match resource {
                    Resource::Claim => Some(ClusterEvent::ClaimChanged),
                    Resource::Volume => Some(ClusterEvent::VolumeChanged),
                    Resource::StorageClass => Some(ClusterEvent::StorageClassChanged),
                    Resource::CsiNode | Resource::CsiDriver => Some(ClusterEvent::CsiDriverChanged),
                    Resource::Capacity => Some(ClusterEvent::CapacityChanged),
                    Resource::Attachment => None,
                }
            }
            Change::Deleted { old, .. } => {
                self.volumes.remove(resource, &old.meta);
                (resource == Resource::Attachment).then_some(ClusterEvent::AttachmentRemoved)
            }
        };
        if let Some(event) = event {
            self.queue.cluster_changed(event, Instant::now());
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
        if let Some(waiting) = self.waiting.remove(uid) {
            self.revert(&waiting.volumes);
        }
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
        let mut snapshot = self.cache.snapshot();
        snapshot.volumes = self.volumes.clone();
        let selects_namespaces = pod
            .info
            .affinity
            .as_ref()
            .is_some_and(|a| a.terms().any(|t| t.has_namespace_selector));
        if selects_namespaces || self.cache.needs_namespace_labels() {
            snapshot.namespace_labels = self.namespace_labels().await?;
        }
        match place(&pod, &snapshot, &mut self.rng) {
            Decision::Node(node) => {
                let volumes = if volume_binding::all_bound(&pod.info, &snapshot.volumes) {
                    None
                } else {
                    Cycle::new(&pod, &snapshot)
                        .ok()
                        .and_then(|cycle| cycle.pod_volumes(node))
                };
                let node = node.name().to_owned();
                match volumes {
                    Some(volumes) => self.bind_volumes(pod, &node, volumes).await,
                    None => self.bind(&pod, &node).await,
                }
                Ok(())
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

    fn revert(&mut self, volumes: &PodVolumes) {
        for binding in &volumes.bindings {
            self.volumes.restore_volume(binding.volume.name());
        }
        for provision in &volumes.provisions {
            self.volumes.restore_claim(&provision.claim.key());
        }
    }

    /// Writes what the placement binds and provisions.
    async fn write_volumes(&mut self, volumes: &PodVolumes, node: &str) -> Result<(), Status> {
        let options = WriteOptions::default();
        for binding in &volumes.bindings {
            let (volume, claim) = (&binding.volume, &binding.claim);
            let Some(bound) = self.volumes.assume_binding(volume, claim) else {
                continue;
            };
            let mut metadata = json!({"resourceVersion": &*volume.meta.resource_version});
            if bound.bound_by_controller && !volume.bound_by_controller {
                metadata["annotations"] = json!({ANN_BOUND_BY_CONTROLLER: "yes"});
            }
            let patch = json!({
                "metadata": metadata,
                "spec": {"claimRef": {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "namespace": &*claim.meta.namespace,
                    "name": &*claim.meta.name,
                    "uid": &*claim.meta.uid,
                    "resourceVersion": &*claim.meta.resource_version,
                }},
            });
            let target = ResourceRef::cluster(STORAGE[1].1.clone(), volume.name());
            let written = self
                .client
                .patch(&target, Patch::merge(patch.to_string()), &options)
                .await?;
            self.volumes.written(Resource::Volume, &written.meta);
        }
        for provision in &volumes.provisions {
            let meta = &provision.claim.meta;
            self.volumes.assume_selected_node(&provision.claim, node);
            let patch = json!({"metadata": {
                "resourceVersion": &*meta.resource_version,
                "annotations": {ANN_SELECTED_NODE: node},
            }});
            let target =
                ResourceRef::namespaced(STORAGE[0].1.clone(), &*meta.namespace, &*meta.name);
            let written = self
                .client
                .patch(&target, Patch::merge(patch.to_string()), &options)
                .await?;
            self.volumes.written(Resource::Claim, &written.meta);
        }
        Ok(())
    }

    /// Reserves the node for the pod and asks for its volumes; the pod is bound to the
    /// node once they are.
    async fn bind_volumes(&mut self, pod: Pod, node: &str, volumes: PodVolumes) {
        self.cache.assume(node, Arc::clone(&pod.info));
        if let Err(status) = self.write_volumes(&volumes, node).await {
            self.revert(&volumes);
            self.volumes_failed(&pod, &status.to_string()).await;
            return;
        }
        self.waiting.insert(
            pod.meta().uid.clone(),
            Waiting {
                pod,
                node: node.into(),
                volumes,
                deadline: Instant::now() + self.bind_timeout,
            },
        );
    }

    async fn volumes_failed(&mut self, pod: &Pod, reason: &str) {
        let uid = &*pod.meta().uid;
        self.cache.remove_pod(uid);
        self.queue
            .cluster_changed(ClusterEvent::AssignedPodRemoved, Instant::now());
        let message = format!("running PreBind plugin \"VolumeBinding\": {reason}");
        self.failed(pod.meta(), &message).await;
    }

    /// Binds the waiting pods whose volumes are bound and gives up on those whose
    /// volumes will not be.
    async fn check_waiting(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let now = Instant::now();
        let settled: Vec<(Box<str>, Progress)> = self
            .waiting
            .iter()
            .filter_map(|(uid, waiting)| {
                let node = self.cache.node(&waiting.node).map(|node| &**node);
                let progress = match volume_binding::check_bindings(
                    &waiting.volumes,
                    &waiting.node,
                    node,
                    &self.volumes,
                ) {
                    Progress::Waiting if waiting.deadline <= now => {
                        Progress::Failed("timed out waiting for the condition".to_owned())
                    }
                    Progress::Waiting => return None,
                    progress => progress,
                };
                Some((uid.clone(), progress))
            })
            .collect();
        for (uid, progress) in settled {
            let Some(waiting) = self.waiting.remove(&uid) else {
                continue;
            };
            match progress {
                Progress::Failed(reason) => {
                    self.revert(&waiting.volumes);
                    self.volumes_failed(&waiting.pod, &format!("binding volumes: {reason}"))
                        .await;
                }
                _ => self.bind(&waiting.pod, &waiting.node).await,
            }
        }
    }

    /// Reports an attempt that failed for a reason that is not the pod's and queues the
    /// pod for another.
    async fn failed(&mut self, meta: &ObjectMeta, message: &str) {
        let uid = &*meta.uid;
        self.events
            .record(
                meta,
                None,
                EventType::Warning,
                "FailedScheduling",
                "Scheduling",
                message,
            )
            .await;
        let condition = Condition {
            kind: "PodScheduled",
            status: "False",
            reason: "SchedulerError",
            message,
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

    async fn bind(&mut self, pod: &Pod, node: &str) {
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
                    return;
                }
                let message =
                    format!("binding rejected: running Bind plugin \"DefaultBinder\": {status}");
                self.failed(meta, &message).await;
            }
        }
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
