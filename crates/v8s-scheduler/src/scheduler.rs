//! The scheduler's I/O: watching pods, nodes and claims, running the decision for each
//! pending pod, and writing the outcome back as a binding, a condition and an event.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinError, JoinSet};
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
use crate::config::{Configuration, Profile};
use crate::dra;
use crate::dra::extra_resources::Entry;
use crate::events::{Event, EventType, Recorder, wall_clock};
use crate::extender::{Interested, binder};
use crate::framework::{Cycle, Decision, FitError, NoFit, Rng, place};
use crate::metrics;
use crate::model::{
    DEFAULT_SCHEDULER_NAME, ModelError, NodeInfo, Pod, PodInfo, RESIZE_EVALUATED,
    selector_or_nothing,
};
use crate::plugins::dynamic_resources::{ExtendedClaim, Placement, Reservation, State};
use crate::plugins::volume_binding::{self, PodVolumes, Progress};
use crate::plugins::{Plugin, Rejection};
use crate::preemption::{Candidate, DisruptionBudget, Outcome, candidates, preempt};
use crate::queue::{ClusterEvent, History, Queue};
use crate::unread::{UnreadPod, requests_of, text_at};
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
const CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
/// The device resources placement depends on.
const DEVICES: [(dra::Resource, GroupVersionResource); 4] = [
    (dra::Resource::Claim, CLAIMS),
    (
        dra::Resource::Slice,
        GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceslices"),
    ),
    (
        dra::Resource::Class,
        GroupVersionResource::from_static("resource.k8s.io", "v1", "deviceclasses"),
    ),
    (
        dra::Resource::TaintRule,
        GroupVersionResource::from_static("resource.k8s.io", "v1", "devicetaintrules"),
    ),
];
/// Keeps a claim from going away while its devices are allocated.
const CLAIM_FINALIZER: &str = "resource.kubernetes.io/delete-protection";
/// Attempts at a claim write that loses against concurrent writers.
const CLAIM_ATTEMPTS: usize = 5;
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
/// Bindings under way beyond which no further pod is placed until one is through.
const MAX_BINDS: usize = 256;
/// Attempts at a status write that loses against concurrent writers.
const STATUS_ATTEMPTS: usize = 3;
/// How long the scheduler waits before it builds its model anew: twice as long each time,
/// from the first of these up to the last. A model that lasted for longer than the last
/// starts over.
const REBUILD_PAUSE: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(10)];

#[derive(Debug, Clone)]
pub struct Config {
    /// Seeds the choice among equally good nodes.
    pub seed: u64,
    /// Identifies this scheduler in the events it reports.
    pub instance: String,
    pub configuration: Configuration,
    /// Told whether the scheduler has read the pods, nodes and volumes it decides on.
    pub synced: watch::Sender<bool>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seed: 0,
            instance: DEFAULT_SCHEDULER_NAME.to_owned(),
            configuration: Configuration::default(),
            synced: watch::Sender::new(false),
        }
    }
}

/// Schedules the pods of the configured profiles until the future is dropped. All state is
/// derived from the API, so dropping it at any point loses nothing.
pub async fn run(client: Arc<dyn Client>, config: Config) {
    let mut left_out = LeftOut::new();
    let [first, longest] = REBUILD_PAUSE;
    let mut pause = first;
    let mut started = Instant::now();
    while let Err(HalfDone) = schedule(Arc::clone(&client), config.clone(), &mut left_out).await {
        config.synced.send_replace(false);
        if started.elapsed() > longest {
            pause = first;
        }
        tokio::time::sleep(pause).await;
        pause = longest.min(pause * 2);
        started = Instant::now();
    }
}

/// The objects that broke off a change, by UID, each with the resource version it had.
type LeftOut = BTreeMap<Box<str>, Box<str>>;

/// Schedules from an empty model, without the objects in `left_out`.
async fn schedule(
    client: Arc<dyn Client>,
    config: Config,
    left_out: &mut LeftOut,
) -> Result<(), HalfDone> {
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
    let device_stores: [Store<ObjectKey>; 4] = std::array::from_fn(|_| Store::default());
    let [(d0, r0), (d1, r1), (d2, r2), (d3, r3)] =
        std::array::from_fn(|_| mpsc::channel(CHANGE_BUFFER));
    let device_rx = [r0, r1, r2, r3]
        .into_iter()
        .zip(&DEVICES)
        .map(|(rx, (resource, _))| (*resource, rx))
        .collect();
    let reflect_devices = async {
        let reflector = |index: usize, sender| {
            reflect(
                source(DEVICES[index].1.clone()),
                &device_stores[index],
                sender,
            )
        };
        tokio::join!(
            reflector(0, d0),
            reflector(1, d1),
            reflector(2, d2),
            reflector(3, d3),
        );
    };
    let configuration = config.configuration;
    let mut scheduler = Scheduler {
        client: Arc::clone(&client),
        pods: &pods,
        nodes: &nodes,
        storage: &storage,
        device_stores: &device_stores,
        cache: Cache::default(),
        volumes: Volumes::default(),
        devices: dra::Resources::default(),
        counted_on: BTreeMap::new(),
        reserved: BTreeMap::new(),
        extra_resources: BTreeMap::new(),
        binding: BTreeMap::new(),
        binds: JoinSet::new(),
        waiting: BTreeMap::new(),
        synced: config.synced,
        queue: Queue::new(configuration.initial_backoff, configuration.max_backoff),
        configuration,
        rng: Rng::new(config.seed),
        events: Recorder::new(Arc::clone(&client), config.instance),
        left_out,
    };
    tokio::select! {
        () = reflect(source(PODS), &pods, pod_tx) => Ok(()),
        () = reflect(source(NODES), &nodes, node_tx) => Ok(()),
        () = reflect_storage => Ok(()),
        () = reflect_devices => Ok(()),
        ended = scheduler.run(pod_rx, node_rx, storage_rx, device_rx) => ended,
    }
}

type Changes<R> = Vec<(R, mpsc::Receiver<Change<ObjectKey>>)>;
type StorageChanges = Changes<Resource>;

async fn next_storage_change<R: Copy>(changes: &mut Changes<R>) -> Option<(R, Change<ObjectKey>)> {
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

/// What an object is to the scheduler.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Node,
    Pod,
    Storage(Resource),
    Device(dra::Resource),
}

/// A change broke off while the model took it in: that has to be built anew.
#[derive(Debug)]
struct HalfDone;

/// A pod placed on a node that waits there for its volumes to be bound.
struct Waiting {
    pod: Pod,
    node: Box<str>,
    volumes: PodVolumes,
    deadline: Instant,
}

/// What a pod between its placement and its binding holds of one claim.
struct ReservedClaim {
    namespace: Box<str>,
    name: Box<str>,
    uid: Box<str>,
    /// The devices this placement allocates; `None` for a claim that had its devices.
    allocation: Option<dra::api::AllocationResult>,
    /// The claim says that the pod uses it.
    written: bool,
    /// For the claim this placement makes for the pod's extended resources, which has
    /// no name until it is made.
    extended: Option<ExtendedClaim>,
}

/// A pod placed on a node whose devices have yet to meet their binding conditions.
struct Binding {
    pod: Pod,
    node: Box<str>,
    deadline: Instant,
}

/// A pod whose binding is through.
struct Bound {
    pod: Pod,
    node: Box<str>,
    history: Option<History>,
    outcome: Result<(), BindError>,
}

#[derive(Debug, thiserror::Error)]
enum BindError {
    #[error("the pod is gone")]
    Gone,
    #[error("binding rejected: {0}")]
    Rejected(String),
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
    /// Empty for none.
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
    });
    if !condition.message.is_empty() {
        wanted["message"] = condition.message.into();
    }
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

async fn write_binding(client: &dyn Client, pod: &ObjectMeta, node: &str) -> Result<(), BindError> {
    let binding = json!({
        "apiVersion": "v1",
        "kind": "Binding",
        "metadata": {"name": &*pod.name, "namespace": &*pod.namespace, "uid": &*pod.uid},
        "target": {"apiVersion": "v1", "kind": "Node", "name": node},
    });
    let target = ResourceRef::namespaced(PODS, &*pod.namespace, &*pod.name).subresource("binding");
    let options = WriteOptions::default();
    let body = Bytes::from(binding.to_string());
    match client.create_subresource(&target, body, &options).await {
        Ok(_) => Ok(()),
        Err(status) if status.is_not_found() => Err(BindError::Gone),
        Err(status) => {
            let reason = format!("running Bind plugin \"DefaultBinder\": {status}");
            Err(BindError::Rejected(reason))
        }
    }
}

/// Evaluates an object. A panic is a failure of that object alone: the scheduler goes on
/// with the others.
fn contained<T>(evaluate: impl FnOnce() -> T) -> Result<T, String> {
    catch_unwind(AssertUnwindSafe(evaluate)).map_err(|_| "the evaluation panicked".to_owned())
}

fn read<T>(
    object: &Object,
    decode: impl FnOnce(&Object) -> Result<T, ModelError>,
) -> Result<T, String> {
    let read = contained(|| {
        #[cfg(test)]
        tests::trip(object, "read");
        decode(object)
    })?;
    read.map_err(|error| error.to_string())
}

/// What the pod does to its claims on the node it goes to, by the points at which the
/// profile looks after devices.
fn place_claims(devices: &State, profile: &Profile, node: &NodeInfo) -> Result<Placement, String> {
    let reserves = profile.reserves(Plugin::DynamicResources);
    let failed = |rejection: Rejection| {
        let reason = rejection.message();
        format!("running Reserve plugin \"DynamicResources\": {reason}")
    };
    if !profile.filters.contains(&Plugin::DynamicResources) {
        return devices.reserve_unseen(reserves).map_err(failed);
    }
    let placement = devices.reserve(node).map_err(failed)?;
    if reserves {
        return Ok(placement);
    }
    if placement.extended.is_some() && profile.prepares(Plugin::DynamicResources) {
        return Err(
            "running PreBind plugin \"DynamicResources\": the devices for the extended \
             resources are not reserved"
                .to_owned(),
        );
    }
    let unseen = devices.reserve_unseen(false).map_err(failed)?;
    Ok(Placement {
        extra_resources: placement.extra_resources,
        ..unseen
    })
}

struct Scheduler<'a> {
    client: Arc<dyn Client>,
    pods: &'a Store<ObjectKey>,
    nodes: &'a Store<ObjectKey>,
    storage: &'a [Store<ObjectKey>],
    device_stores: &'a [Store<ObjectKey>],
    cache: Cache,
    volumes: Volumes,
    devices: dra::Resources,
    /// By pod UID, for pods between placement and binding: the volumes they count on that
    /// nobody writes down.
    counted_on: BTreeMap<Box<str>, PodVolumes>,
    /// By pod UID, for pods with claims between placement and binding: each holds a
    /// place in the cache.
    reserved: BTreeMap<Box<str>, Vec<ReservedClaim>>,
    /// By pod UID, for pods between placement and binding whose devices take resources
    /// of the node: what the pod's status is to say, and whether it says so.
    extra_resources: BTreeMap<Box<str>, (Vec<Entry>, bool)>,
    /// By pod UID; a subset of `reserved`.
    binding: BTreeMap<Box<str>, Binding>,
    /// The pods that are being bound, each of which holds a place in the cache.
    binds: JoinSet<Bound>,
    /// By pod UID. Each holds a place in the cache, so there are no more than pending pods.
    waiting: BTreeMap<Box<str>, Waiting>,
    synced: watch::Sender<bool>,
    configuration: Configuration,
    queue: Queue,
    rng: Rng,
    events: Recorder,
    left_out: &'a mut LeftOut,
}

impl<'a> Scheduler<'a> {
    /// The extenders that have a say about the pod.
    fn extenders(&self, pod: &Object) -> Option<Interested<'a>> {
        Interested::of(&self.configuration.extenders, pod, self.nodes, self.pods)
    }
}

impl Scheduler<'_> {
    async fn run(
        &mut self,
        mut pods: mpsc::Receiver<Change<ObjectKey>>,
        mut nodes: mpsc::Receiver<Change<ObjectKey>>,
        mut storage: StorageChanges,
        mut devices: Changes<dra::Resource>,
    ) -> Result<(), HalfDone> {
        loop {
            // Decide on the freshest state there is: nodes before the pods on them.
            while let Ok(change) = nodes.try_recv() {
                self.take_in(Kind::Node, change).await?;
            }
            while let Ok(change) = pods.try_recv() {
                self.take_in(Kind::Pod, change).await?;
            }
            for (resource, changes) in &mut storage {
                while let Ok(change) = changes.try_recv() {
                    self.take_in(Kind::Storage(*resource), change).await?;
                }
            }
            for (resource, changes) in &mut devices {
                while let Ok(change) = changes.try_recv() {
                    self.take_in(Kind::Device(*resource), change).await?;
                }
            }
            // Clusters without the device API go on without it; only pods with claims wait.
            let devices_synced = self.device_stores.iter().all(Store::has_synced);
            if devices_synced != self.devices.synced {
                self.devices.synced = devices_synced;
                self.queue
                    .cluster_changed(ClusterEvent::DevicesChanged, Instant::now());
            }
            let synced = self.pods.has_synced()
                && self.nodes.has_synced()
                && self.storage.iter().all(Store::has_synced);
            self.synced
                .send_if_modified(|told| std::mem::replace(told, synced) != synced);
            while let Some(bound) = self.binds.try_join_next() {
                self.finish_bind(bound).await;
            }
            if synced {
                self.check_waiting().await;
                self.check_binding().await;
            }
            let may_place = synced && self.binds.len() < MAX_BINDS;
            if may_place && let Some((uid, key)) = self.queue.pop(Instant::now()) {
                if let Err(error) = self.attempt(&uid, &key).await {
                    tracing::warn!(pod = %key, %error, "scheduling attempt failed");
                    let pod = self
                        .pods
                        .get(&key)
                        .and_then(|pod| read(&pod, Pod::decode).ok());
                    let profile = pod.as_ref().map_or(DEFAULT_SCHEDULER_NAME, Pod::scheduler);
                    metrics::failed(profile, self.queue.history(&uid).as_ref());
                    self.queue.done_error(&uid, Instant::now());
                }
                metrics::pending(&self.queue.counts());
                continue;
            }
            let wake = async {
                let volumes = self.waiting.values().map(|w| w.deadline);
                let timeout = volumes
                    .chain(self.binding.values().map(|b| b.deadline))
                    .min();
                let queue = self.queue.next_wake().filter(|_| may_place);
                let next = match (queue, timeout) {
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
                    .chain(self.device_stores)
                    .filter(|store| !store.has_synced())
                    .map(Store::wait_synced);
                match waits.into_iter().next() {
                    Some(wait) => wait.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some(change) = nodes.recv() => self.take_in(Kind::Node, change).await?,
                Some(change) = pods.recv() => self.take_in(Kind::Pod, change).await?,
                Some((resource, change)) = next_storage_change(&mut storage) => {
                    self.take_in(Kind::Storage(resource), change).await?;
                }
                Some((resource, change)) = next_storage_change(&mut devices) => {
                    self.take_in(Kind::Device(resource), change).await?;
                }
                Some(bound) = self.binds.join_next() => self.finish_bind(bound).await,
                () = self.pods.wait_synced(), if !self.pods.has_synced() => {}
                () = self.nodes.wait_synced(), if !self.nodes.has_synced() => {}
                () = unsynced => {}
                () = wake => {}
                else => return Ok(()),
            }
        }
    }

    /// Brings the model up to date with a change. What an object that cannot be read may
    /// hold is given to nobody else. One that breaks this off is not read again until it
    /// changes.
    async fn take_in(&mut self, kind: Kind, change: Change<ObjectKey>) -> Result<(), HalfDone> {
        let (gone, object) = match &change {
            Change::Added { new, .. } => (None, new),
            Change::Updated { old, new, .. } => {
                ((old.meta.uid != new.meta.uid).then_some(old), new)
            }
            Change::Deleted { old, .. } => (Some(old), old),
        };
        let was_left_out = gone.is_some_and(|gone| {
            self.release(&gone.meta.uid);
            self.left_out.remove(&gone.meta.uid).is_some()
        });
        let object = object.clone();
        if was_left_out && matches!(change, Change::Deleted { .. }) {
            if matches!(kind, Kind::Pod) {
                self.pod_gone(&object.meta);
            }
            return Ok(());
        }
        let (uid, version) = (&object.meta.uid, &object.meta.resource_version);
        if self.left_out.get(uid) == Some(version) {
            self.withhold(kind, &object);
            return Ok(());
        }
        self.left_out.remove(uid);
        let taken = contained(|| {
            let taken = match kind {
                Kind::Node => self.on_node(change),
                Kind::Pod => self.on_pod(change),
                Kind::Storage(resource) => self.on_storage(resource, &change),
                Kind::Device(resource) => self.on_device(resource, &change),
            };
            #[cfg(test)]
            tests::trip(&object, "taken in");
            taken
        });
        let key = ObjectKey::of(&object);
        match taken {
            Ok(Ok(())) => {
                self.release(&object.meta.uid);
                Ok(())
            }
            Ok(Err(error)) => {
                tracing::warn!(?kind, object = %key, %error, "leaving the object out");
                self.withhold(kind, &object);
                self.report_unread(kind, &object, &error).await;
                Ok(())
            }
            Err(error) => {
                tracing::error!(
                    ?kind, object = %key, %error, "leaving the object out and starting anew"
                );
                self.left_out.insert(uid.clone(), version.clone());
                self.report_unread(kind, &object, &error).await;
                Err(HalfDone)
            }
        }
    }

    /// Takes the object out of the model, except for what others must not be given.
    fn withhold(&mut self, kind: Kind, object: &Object) {
        let meta = &object.meta;
        let node = match kind {
            Kind::Node => {
                self.cache.remove_node(&meta.name);
                return;
            }
            Kind::Device(resource) => {
                if self.devices.withhold(resource, object) {
                    self.queue
                        .cluster_changed(ClusterEvent::DevicesChanged, Instant::now());
                }
                return;
            }
            Kind::Storage(resource) => {
                self.volumes.remove(resource, meta);
                match resource {
                    Resource::CsiNode => Some(meta.name.to_string()),
                    Resource::Attachment => object
                        .decode::<Value>()
                        .ok()
                        .and_then(|attachment| text_at(&attachment, "/spec/nodeName")),
                    _ => None,
                }
            }
            Kind::Pod => self.count_unread(object),
        };
        if let Some(node) = node {
            if self.cache.withhold(&meta.uid, &node) {
                self.queue
                    .cluster_changed(ClusterEvent::NodeChanged, Instant::now());
            }
        } else {
            self.release(&meta.uid);
        }
    }

    /// Counts a pod that cannot be read on its node: as it was when it last could be, or
    /// by its requests. Returns the node if it is to take no more pods.
    fn count_unread(&mut self, object: &Object) -> Option<String> {
        let meta = &object.meta;
        let pod = UnreadPod::of(object);
        let known = self.cache.node_of(&meta.uid).map(str::to_owned);
        let is_known = known.is_some();
        let Some(node) = pod.node.or(known).filter(|_| !pod.is_over) else {
            self.pod_gone(meta);
            return None;
        };
        self.queue.remove(&meta.uid);
        self.cache.clear_nomination(&meta.uid);
        if !is_known && let Ok(Ok(bare)) = contained(|| Pod::decode(&requests_of(object))) {
            self.cache.set_pod(&node, bare.info);
        }
        pod.is_taken.then_some(node)
    }

    /// Gives free what was withheld for the object.
    fn release(&mut self, uid: &str) {
        let now = Instant::now();
        if self.cache.release(uid) {
            self.queue.cluster_changed(ClusterEvent::NodeChanged, now);
        }
        if self.devices.release(uid) {
            self.queue
                .cluster_changed(ClusterEvent::DevicesChanged, now);
        }
    }

    /// Tells whoever made the pod that it cannot be read.
    async fn report_unread(&mut self, kind: Kind, object: &Object, error: &str) {
        if !matches!(kind, Kind::Pod) {
            return;
        }
        let pod = UnreadPod::of(object);
        let scheduler = pod.scheduler.as_deref().unwrap_or(DEFAULT_SCHEDULER_NAME);
        if pod.node.is_none() && self.configuration.profile(scheduler).is_none() {
            return;
        }
        let effect = match pod.node {
            Some(node) if pod.is_taken => format!(", so node {node} takes no further pods"),
            Some(node) => format!(", so only its requests count on node {node}"),
            None => String::new(),
        };
        let note = format!("the scheduler cannot read the pod{effect}: {error}");
        self.events
            .record(Event {
                reporter: scheduler,
                regarding: &object.meta,
                related: None,
                kind: EventType::Warning,
                reason: "FailedScheduling",
                action: "Scheduling",
                note: &note,
            })
            .await;
    }

    fn on_storage(&mut self, resource: Resource, change: &Change<ObjectKey>) -> Result<(), String> {
        let mut taken = Ok(());
        let event = match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                taken = read(new, |new| self.volumes.set(resource, new));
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
        taken
    }

    fn on_device(
        &mut self,
        resource: dra::Resource,
        change: &Change<ObjectKey>,
    ) -> Result<(), String> {
        let mut taken = Ok(());
        match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                taken = read(new, |new| self.devices.set(resource, new));
            }
            Change::Deleted { old, .. } => self.devices.remove(resource, &old.meta),
        }
        let event = match resource {
            dra::Resource::Class => ClusterEvent::DeviceClassChanged,
            _ => ClusterEvent::DevicesChanged,
        };
        self.queue.cluster_changed(event, Instant::now());
        taken
    }

    fn on_node(&mut self, change: Change<ObjectKey>) -> Result<(), String> {
        let now = Instant::now();
        match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                let node = read(&new, NodeInfo::decode)?;
                let changed = self.cache.node(node.name()).is_none_or(|known| {
                    known.labels() != node.labels()
                        || known.taints != node.taints
                        || known.unschedulable != node.unschedulable
                        || known.allocatable != node.allocatable
                        || known.allowed_pods != node.allowed_pods
                        || known.declared_features != node.declared_features
                        || known.forbids_resize_preemption != node.forbids_resize_preemption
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
        Ok(())
    }

    fn on_pod(&mut self, change: Change<ObjectKey>) -> Result<(), String> {
        match change {
            Change::Added { new, .. } => self.pod_set(None, &new),
            Change::Updated { old, new, .. } => {
                if old.meta.uid != new.meta.uid {
                    self.pod_gone(&old.meta);
                    self.pod_set(None, &new)
                } else {
                    self.pod_set(Some(&old), &new)
                }
            }
            Change::Deleted { old, .. } => {
                self.pod_gone(&old.meta);
                Ok(())
            }
        }
    }

    fn pod_gone(&mut self, meta: &ObjectMeta) {
        let now = Instant::now();
        let uid = &*meta.uid;
        self.queue.remove(uid);
        if let Some(waiting) = self.waiting.remove(uid) {
            self.revert(&waiting.volumes);
        }
        // The claims' own controller takes a pod that is gone out of their consumers.
        self.binding.remove(uid);
        self.forget_claims(uid);
        if let Some(volumes) = self.counted_on.remove(uid) {
            self.revert(&volumes);
        }
        let held_room = self.cache.remove_pod(uid).is_some() | self.cache.clear_nomination(uid);
        if held_room {
            self.queue
                .cluster_changed(ClusterEvent::AssignedPodRemoved, now);
        }
    }

    fn pod_set(&mut self, old: Option<&Object>, new: &Object) -> Result<(), String> {
        let now = Instant::now();
        let pod = read(new, Pod::decode)?;
        let uid = &*new.meta.uid;
        if pod.terminal {
            self.pod_gone(&new.meta);
        } else if !pod.node_name.is_empty() {
            let resize = pod.resize.is_some()
                && self
                    .configuration
                    .profile(pod.scheduler())
                    .is_some_and(|profile| profile.evaluates_resizes);
            if !resize {
                self.queue.remove(uid);
            }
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
            if resize
                && (!self.queue.contains(uid)
                    || old.is_none_or(|old| spec_or_labels_differ(old, new)))
            {
                let (key, priority) = (ObjectKey::of(new), pod.info.priority);
                self.queue.upsert(uid, key, priority, false, now);
            }
        } else if !self.is_ours(&pod) || self.cache.is_assumed(uid) {
            // Another scheduler's pod, or an echo from before our own binding.
        } else if new.meta.is_deleting() {
            self.pod_gone(&new.meta);
        } else {
            if !pod.nominated_node_name.is_empty() {
                self.cache
                    .nominate(&pod.nominated_node_name, Arc::clone(&pod.info));
            } else if old.is_some_and(|old| {
                read(old, Pod::decode).is_ok_and(|old| !old.nominated_node_name.is_empty())
            }) {
                self.cache.clear_nomination(uid);
            }
            let known = self.queue.contains(uid);
            // The claims made from a pod's templates are named in its status.
            let claims_named = pod.has_resource_claims
                && old.is_some_and(|old| {
                    read(old, Pod::decode)
                        .is_ok_and(|old| old.resource_claims != pod.resource_claims)
                });
            if !known || claims_named || old.is_none_or(|old| spec_or_labels_differ(old, new)) {
                let gated = !pod.scheduling_gates.is_empty() && self.profile(&pod).holds_gated_pods;
                let priority = pod.info.priority;
                self.queue
                    .upsert(uid, ObjectKey::of(new), priority, gated, now);
            }
        }
        Ok(())
    }

    fn is_ours(&self, pod: &Pod) -> bool {
        self.configuration.profile(pod.scheduler()).is_some()
    }

    /// The rules the pod is placed by.
    fn profile(&self, pod: &Pod) -> Arc<Profile> {
        let profile = self.configuration.profile(pod.scheduler());
        profile.cloned().unwrap_or_default()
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
        let mut pod = match read(&object, Pod::decode) {
            Ok(pod) if self.is_ours(&pod) && pod.resize.is_some() => {
                if let Err(reason) = self.attempt_resize(&pod, &object).await {
                    self.report_failure(&pod, &reason).await;
                    self.queue.done_error(uid, Instant::now());
                }
                return Ok(());
            }
            Ok(pod) if pod.node_name.is_empty() && !object.meta.is_deleting() => pod,
            _ => {
                self.queue.remove(uid);
                return Ok(());
            }
        };
        if pod.spread.is_empty() {
            pod.default_spread_selector = self.default_spread_selector(&pod).await;
        }
        let profile = self.profile(&pod);
        let mut snapshot = self.cache.snapshot(Arc::clone(&profile));
        if profile.may_stop_early() {
            snapshot.start = self.rng.below(snapshot.nodes.len().max(1));
        }
        snapshot.volumes = self.volumes.clone();
        let uses_devices = pod.has_resource_claims || !pod.device_requests.is_empty();
        if uses_devices {
            self.devices.now = wall_clock().unix();
            self.devices.seed = self.rng.next_u64();
            snapshot.devices = self.devices.clone();
        }
        let selects_namespaces = pod
            .info
            .affinity
            .as_ref()
            .is_some_and(|a| a.terms().any(|t| t.has_namespace_selector));
        if selects_namespaces || self.cache.needs_namespace_labels() {
            snapshot.namespace_labels = self.namespace_labels().await?;
        }
        let algorithm = Instant::now();
        let extenders = self.extenders(&object);
        let decision = match &extenders {
            Some(extenders) => extenders.place(&pod, &snapshot, &mut self.rng).await,
            None => contained(|| place(&pod, &snapshot, &mut self.rng)),
        };
        metrics::placed(algorithm.elapsed());
        let decision = match decision {
            Ok(decision) => decision,
            Err(reason) => {
                self.failed(&pod, &reason).await;
                return Ok(());
            }
        };
        match decision {
            Decision::Node(node) => {
                let all_bound = volume_binding::all_bound(&pod.info, &snapshot.volumes);
                let cycle = if all_bound && !uses_devices {
                    None
                } else {
                    Cycle::new(&pod, &snapshot).ok()
                };
                let volumes = cycle
                    .as_ref()
                    .filter(|_| !all_bound && profile.reserves(Plugin::VolumeBinding))
                    .and_then(|cycle| cycle.pod_volumes(node));
                let devices = cycle.as_ref().and_then(|cycle| cycle.devices());
                let placement = devices.map(|devices| place_claims(devices, &profile, node));
                drop(cycle);
                let node = node.name().to_owned();
                let mut placement = match placement {
                    None => Placement::default(),
                    Some(Ok(placement)) => placement,
                    Some(Err(message)) => {
                        self.failed(&pod, &message).await;
                        return Ok(());
                    }
                };
                let entries = std::mem::take(&mut placement.extra_resources);
                if let Some(shape) = pod.extra_resources.clone()
                    && (!entries.is_empty() || shape.has_recorded())
                {
                    // The pod holds its place in the cache with what its devices take.
                    let mut info = PodInfo::clone(&pod.info);
                    let demand = shape.demand(&info.requests.requests, &entries);
                    info.requests = info.requests.with(demand);
                    pod.info = Arc::new(info);
                    self.extra_resources
                        .insert(pod.meta().uid.clone(), (entries, false));
                }
                self.reserve_claims(&pod, placement);
                match volumes {
                    Some(volumes) if profile.prepares(Plugin::VolumeBinding) => {
                        self.bind_volumes(pod, &node, volumes).await;
                    }
                    Some(volumes) => {
                        self.count_on(&volumes, &node);
                        self.counted_on.insert(pod.meta().uid.clone(), volumes);
                        self.bind_devices(&pod, &node).await;
                    }
                    None => self.bind_devices(&pod, &node).await,
                }
                Ok(())
            }
            Decision::Unschedulable(no_fit) => {
                let NoFit { mut error, cycle } = *no_fit;
                if let Some(failure) = error.failure() {
                    let message = format!(
                        "running {:?} filter plugin: {}",
                        failure.plugin.to_string(),
                        failure.message()
                    );
                    drop(cycle);
                    self.failed(&pod, &message).await;
                    return Ok(());
                }
                let mut nomination = Nomination::Keep;
                let mut preempted = None;
                if error.nodes > 0 {
                    let helpable = error.rejections.values().any(|r| !r.unresolvable);
                    let preempts = profile.makes_room_by(Plugin::DefaultPreemption);
                    let evaluation = preempts.then(|| metrics::Evaluation::begin(false));
                    let budgets = if preempts && helpable && !pod.preemption_never {
                        self.budgets().await?
                    } else {
                        Vec::new()
                    };
                    let cycle_state = cycle.as_ref();
                    let outcome = match &extenders {
                        _ if !preempts => None,
                        Some(extenders) => {
                            let placeholders = extenders.preempts();
                            let found = candidates(
                                &pod,
                                &snapshot,
                                cycle_state,
                                &error,
                                &budgets,
                                placeholders,
                            );
                            Some(match found {
                                Ok(found) => extenders.preempt(found, &snapshot).await,
                                Err(outcome) => outcome,
                            })
                        }
                        None => {
                            let preempting =
                                || preempt(&pod, &snapshot, cycle_state, &error, &budgets);
                            match contained(preempting) {
                                Ok(outcome) => Some(outcome),
                                Err(reason) => {
                                    self.failed(&pod, &reason).await;
                                    return Ok(());
                                }
                            }
                        }
                    };
                    if let Some((evaluation, outcome)) = evaluation.zip(outcome.as_ref()) {
                        evaluation.found(outcome);
                    }
                    let mut notes: Vec<String> = outcome.iter().map(Outcome::message).collect();
                    let devices = cycle
                        .as_ref()
                        .filter(|_| profile.makes_room_by(Plugin::DynamicResources))
                        .and_then(|cycle| cycle.devices());
                    let stuck = devices.and_then(|devices| {
                        let by_devices = |node: &&Arc<NodeInfo>| {
                            let rejection = error.rejections.get(node.name());
                            rejection
                                .or(error.absent.as_ref())
                                .is_some_and(|r| r.plugin == Plugin::DynamicResources)
                        };
                        let nodes = snapshot.nodes.iter().filter(by_devices);
                        devices.to_deallocate(nodes.map(|node| &**node), uid)
                    });
                    let stale = devices
                        .and_then(|devices| devices.stale_extended())
                        .cloned();
                    if let Some(claim) = stuck.cloned() {
                        match self.deallocate(&claim).await {
                            Ok(()) => {
                                let note = "deallocation of ResourceClaim completed";
                                notes.insert(0, note.to_owned());
                            }
                            Err(status) => {
                                tracing::warn!(claim = %claim.meta.name, %status, "deallocating");
                            }
                        }
                    } else if let Some(claim) = stale {
                        let meta = &claim.meta;
                        match self
                            .delete_claim(&meta.namespace, &meta.name, &meta.uid)
                            .await
                        {
                            Ok(()) => {
                                let note = "deletion of ResourceClaim completed";
                                notes.insert(0, note.to_owned());
                            }
                            Err(status) => {
                                tracing::warn!(claim = %meta.name, %status, "deleting");
                            }
                        }
                    }
                    error.post_filter = notes.join(", ");
                    match outcome {
                        None | Some(Outcome::NotEligible(_) | Outcome::Failed(_)) => {}
                        Some(Outcome::NoCandidate(_)) => nomination = Nomination::Clear,
                        Some(Outcome::Preempt(candidate)) => preempted = Some(candidate),
                    }
                }
                drop(cycle);
                // What an attempt that failed left in the pod's status counts against
                // quota for as long as it stays.
                if pod
                    .extra_resources
                    .as_ref()
                    .is_some_and(|s| s.has_recorded())
                    && let Err(reason) = self.write_extra_resources(pod.meta(), &[]).await
                {
                    tracing::warn!(pod = %pod.meta().name, %reason, "clearing stale extra resources");
                }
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

    /// Looks whether the pod's node has room by now for the resize it has put off, and
    /// makes room if it may. The resize itself is up to the node, once it is told.
    async fn attempt_resize(&mut self, pod: &Pod, object: &Object) -> Result<(), String> {
        let meta = pod.meta();
        let uid = &*meta.uid;
        let is_this = |p: &Arc<PodInfo>| {
            p.meta.uid == meta.uid && p.meta.resource_version == meta.resource_version
        };
        let node = self.cache.node(&pod.node_name);
        if !node.is_some_and(|node| node.pods.iter().any(is_this)) {
            // The node must count the pod as it is judged.
            self.pod_set(Some(object), object)?;
        }
        let profile = self.profile(pod);
        let mut snapshot = self.cache.snapshot(Arc::clone(&profile));
        snapshot.nodes.retain(|node| *node.name() == *pod.node_name);
        if snapshot.nodes.is_empty() {
            return Err(format!(
                "getting node {:?} from snapshot for deferred resize pod {}/{}: not found",
                pod.node_name, meta.namespace, meta.name
            ));
        }
        if !pod.device_requests.is_empty() {
            snapshot.devices = self.devices.clone();
        }
        let NoFit { mut error, cycle } = match contained(|| place(pod, &snapshot, &mut self.rng))? {
            Decision::Node(_) => {
                self.resize_fits(meta).await.map_err(|s| s.to_string())?;
                self.queue.remove(uid);
                return Ok(());
            }
            Decision::Unschedulable(no_fit) => *no_fit,
        };
        let helpable = error.rejections.values().any(|r| !r.unresolvable);
        let preempts = profile.makes_room_by(Plugin::DefaultPreemption);
        let evaluation = preempts.then(|| metrics::Evaluation::begin(true));
        let budgets = if preempts && helpable && !pod.preemption_never {
            self.budgets().await.map_err(|s| s.to_string())?
        } else {
            Vec::new()
        };
        let preempting = || preempt(pod, &snapshot, cycle.as_ref(), &error, &budgets);
        let outcome = preempts.then(|| contained(preempting)).transpose()?;
        drop(cycle);
        if let Some((evaluation, outcome)) = evaluation.zip(outcome.as_ref()) {
            evaluation.found(outcome);
        }
        let waits = self.pods.get(&ObjectKey::of(object)).is_some_and(|now| {
            now.meta.uid == meta.uid && Pod::decode(&now).is_ok_and(|pod| pod.resize.is_some())
        });
        if !waits {
            self.queue.remove(uid);
            return Ok(());
        }
        if let Some(outcome) = &outcome {
            error.post_filter = outcome.message();
        }
        if let Some(Outcome::Preempt(candidate)) = &outcome {
            let victims = candidate.victims.len();
            error.post_filter = match self.evict(pod, candidate).await {
                Ok(()) => format!(
                    "preemption: found potential victims for pod resize on node {}, preempting \
                     {victims} victims",
                    candidate.node
                ),
                Err(status) => format!("preemption: {status}"),
            };
        }
        self.queue
            .done_unschedulable(uid, error.plugins(), Instant::now());
        self.report_failure(pod, &error.to_string()).await;
        Ok(())
    }

    /// Tells the pod's node that there is room for the resize, unless the pod has changed
    /// since that was found.
    async fn resize_fits(&self, pod: &ObjectMeta) -> Result<(), Status> {
        let condition = Condition {
            kind: RESIZE_EVALUATED.0,
            status: "True",
            reason: RESIZE_EVALUATED.1,
            message: "",
        };
        let generation = pod.generation;
        let unchanged = |current: &Object| {
            current.meta.generation == generation
                && Pod::decode(current).is_ok_and(|pod| pod.resize.is_some())
        };
        self.update_status_if(pod, Some(&condition), &Nomination::Keep, unchanged)
            .await
    }

    fn revert(&mut self, volumes: &PodVolumes) {
        for binding in &volumes.bindings {
            self.volumes.restore_volume(binding.volume.name());
        }
        for provision in &volumes.provisions {
            self.volumes.restore_claim(&provision.claim.key());
        }
    }

    fn count_on(&mut self, volumes: &PodVolumes, node: &str) {
        for binding in &volumes.bindings {
            self.volumes.assume_binding(&binding.volume, &binding.claim);
        }
        for provision in &volumes.provisions {
            self.volumes.assume_selected_node(&provision.claim, node);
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
        let timeout = self.profile(&pod).args.volume_bind_timeout;
        self.waiting.insert(
            pod.meta().uid.clone(),
            Waiting {
                pod,
                node: node.into(),
                volumes,
                deadline: Instant::now() + timeout,
            },
        );
    }

    async fn volumes_failed(&mut self, pod: &Pod, reason: &str) {
        let uid = &*pod.meta().uid;
        self.unreserve_claims(pod.meta()).await;
        self.cache.remove_pod(uid);
        self.queue
            .cluster_changed(ClusterEvent::AssignedPodRemoved, Instant::now());
        let message = format!("running PreBind plugin \"VolumeBinding\": {reason}");
        self.failed(pod, &message).await;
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
                _ => self.bind_devices(&waiting.pod, &waiting.node).await,
            }
        }
    }

    /// Counts the devices the placement allocates as taken.
    fn reserve_claims(&mut self, pod: &Pod, placement: Placement) {
        let meta = pod.meta();
        let mut claims: Vec<ReservedClaim> = placement
            .claims
            .into_iter()
            .map(|Reservation { claim, allocation }| ReservedClaim {
                namespace: claim.meta.namespace.clone(),
                name: claim.meta.name.clone(),
                uid: claim.meta.uid.clone(),
                allocation,
                written: false,
                extended: None,
            })
            .collect();
        if let Some(extended) = placement.extended {
            claims.push(ReservedClaim {
                namespace: meta.namespace.clone(),
                name: Box::default(),
                // Stands in for the claim's UID until the claim is made.
                uid: format!("extended-resources/{}", meta.uid).into(),
                allocation: Some(extended.allocation.clone()),
                written: false,
                extended: Some(extended),
            });
        }
        if claims.is_empty() {
            return;
        }
        for claim in &claims {
            if let Some(allocation) = &claim.allocation {
                self.devices.assume(&claim.uid, allocation.clone());
            }
        }
        self.reserved.insert(meta.uid.clone(), claims);
    }

    /// Makes the claim for the pod's extended resources.
    async fn create_extended(
        &mut self,
        pod: &ObjectMeta,
        claim: &mut ReservedClaim,
    ) -> Result<(), String> {
        let Some(extended) = &claim.extended else {
            return Ok(());
        };
        let requests: Vec<Value> = extended
            .requests
            .iter()
            .map(|request| {
                json!({"name": request.name, "exactly": {
                    "deviceClassName": &*request.class,
                    "allocationMode": "ExactCount",
                    "count": request.count,
                }})
            })
            .collect();
        let body = json!({
            "apiVersion": "resource.k8s.io/v1",
            "kind": "ResourceClaim",
            "metadata": {
                "namespace": &*pod.namespace,
                "generateName": format!("{}-extended-resources-", pod.name),
                "ownerReferences": [{
                    "apiVersion": "v1", "kind": "Pod", "name": &*pod.name, "uid": &*pod.uid,
                    "controller": true,
                }],
                "annotations": {"resource.kubernetes.io/extended-resource-claim": "true"},
                "finalizers": [CLAIM_FINALIZER],
            },
            "spec": {"devices": {"requests": requests}},
        });
        let scope = ResourceScope::namespaced(CLAIMS, &*pod.namespace);
        let created = self
            .client
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map_err(|status| format!("create claim for extended resources: {status}"))?;
        self.devices.forget(&claim.uid);
        if let Some(allocation) = &claim.allocation {
            self.devices.assume(&created.meta.uid, allocation.clone());
        }
        if let Err(error) = self.devices.set(dra::Resource::Claim, &created) {
            tracing::warn!(claim = %created.meta.name, %error, "reading a created claim");
        }
        claim.name = created.meta.name.clone();
        claim.uid = created.meta.uid.clone();
        Ok(())
    }

    /// Tells the pod which claim serves its extended resources.
    async fn write_extended_status(
        &self,
        pod: &ObjectMeta,
        claim: &ReservedClaim,
    ) -> Result<(), String> {
        let Some(extended) = &claim.extended else {
            return Ok(());
        };
        let mappings: Vec<Value> = extended
            .mappings
            .iter()
            .map(|mapping| {
                json!({
                    "containerName": &*mapping.container,
                    "resourceName": &*mapping.resource,
                    "requestName": mapping.request,
                })
            })
            .collect();
        let patch = json!({"status": {"extendedResourceClaimStatus": {
            "resourceClaimName": &*claim.name,
            "requestMappings": mappings,
        }}});
        let target =
            ResourceRef::namespaced(PODS, &*pod.namespace, &*pod.name).subresource("status");
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(|status| format!("update pod extended resource claim status: {status}"))
    }

    /// Has the pod's status say what its devices take of the node; nothing, when
    /// `entries` is empty. The patch names the pod's UID, so that it cannot land on
    /// another pod of the same name.
    async fn write_extra_resources(
        &self,
        pod: &ObjectMeta,
        entries: &[Entry],
    ) -> Result<(), String> {
        let entries: Vec<Value> = entries.iter().map(Entry::json).collect();
        let patch = json!({
            "metadata": {"uid": &*pod.uid},
            "status": {"extraNodeAllocatableResources": entries},
        });
        let target =
            ResourceRef::namespaced(PODS, &*pod.namespace, &*pod.name).subresource("status");
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(|status| format!("update pod extra node allocatable resources: {status}"))
    }

    // Writes what the pod's devices take of the node, or clears what an earlier
    // attempt left, before anything is allocated: a quota may refuse it.
    async fn record_extra_resources(&mut self, pod: &Pod) -> Result<(), String> {
        let meta = pod.meta();
        let Some((entries, _)) = self.extra_resources.get(&meta.uid) else {
            return Ok(());
        };
        self.write_extra_resources(meta, entries).await?;
        match self.extra_resources.get_mut(&meta.uid) {
            Some((entries, _)) if entries.is_empty() => {
                self.extra_resources.remove(&meta.uid);
            }
            Some((_, written)) => *written = true,
            None => {}
        }
        Ok(())
    }

    /// Deletes a claim made for extended resources, whatever it has allocated.
    async fn delete_claim(&mut self, namespace: &str, name: &str, uid: &str) -> Result<(), Status> {
        let target = ResourceRef::namespaced(CLAIMS, namespace, name);
        for _ in 0..CLAIM_ATTEMPTS {
            let current = match self.client.get(&target).await {
                Ok(current) if &*current.meta.uid == uid => current,
                Ok(_) => return Ok(()),
                Err(status) if status.is_not_found() => return Ok(()),
                Err(status) => return Err(status),
            };
            let finalizers = &current.meta.finalizers;
            if !finalizers.iter().any(|f| &**f == CLAIM_FINALIZER) {
                break;
            }
            let others: Vec<&str> = finalizers
                .iter()
                .map(|f| &**f)
                .filter(|f| *f != CLAIM_FINALIZER)
                .collect();
            let patch = json!({"metadata": {
                "resourceVersion": &*current.meta.resource_version,
                "finalizers": others,
            }});
            match self.patch_claim(&target, "", &patch).await {
                Ok(_) => break,
                Err(status) if status.is_conflict() => {}
                Err(status) if status.is_not_found() => return Ok(()),
                Err(status) => return Err(status),
            }
        }
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(uid.to_owned()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Err(status) if !status.is_not_found() => Err(status),
            _ => Ok(()),
        }
    }

    // Gives up what the pod holds of its claims, as far as this scheduler remembers it.
    fn forget_claims(&mut self, pod_uid: &str) -> Vec<ReservedClaim> {
        self.extra_resources.remove(pod_uid);
        let claims = self.reserved.remove(pod_uid).unwrap_or_default();
        for claim in claims.iter().filter(|claim| claim.allocation.is_some()) {
            self.devices.forget(&claim.uid);
        }
        claims
    }

    /// Takes the pod out of the consumers of the claims it was written into. The
    /// devices stay allocated; the claims' controller frees those nobody uses.
    async fn unreserve_claims(&mut self, pod: &ObjectMeta) {
        self.binding.remove(&pod.uid);
        if let Some(volumes) = self.counted_on.remove(&pod.uid) {
            self.revert(&volumes);
        }
        let written = self.extra_resources.remove(&pod.uid);
        if written.is_some_and(|(_, written)| written)
            && let Err(reason) = self.write_extra_resources(pod, &[]).await
        {
            tracing::warn!(pod = %pod.name, %reason, "taking back the pod's extra resources");
        }
        for claim in self.forget_claims(&pod.uid) {
            let outcome = if claim.extended.is_some() && !claim.name.is_empty() {
                self.delete_claim(&claim.namespace, &claim.name, &claim.uid)
                    .await
            } else if claim.written {
                self.remove_consumer(&claim, &pod.uid).await
            } else {
                Ok(())
            };
            if let Err(status) = outcome {
                tracing::warn!(claim = %claim.name, %status, "taking the pod out of a claim");
            }
        }
    }

    async fn remove_consumer(
        &mut self,
        claim: &ReservedClaim,
        pod_uid: &str,
    ) -> Result<(), Status> {
        let target = ResourceRef::namespaced(CLAIMS, &*claim.namespace, &*claim.name);
        for _ in 0..CLAIM_ATTEMPTS {
            let current = match self.client.get(&target).await {
                Ok(current) if current.meta.uid == claim.uid => current,
                Ok(_) => return Ok(()),
                Err(status) if status.is_not_found() => return Ok(()),
                Err(status) => return Err(status),
            };
            let Ok(known) = dra::Claim::decode(&current) else {
                return Ok(());
            };
            if !known.is_reserved_for(pod_uid) {
                return Ok(());
            }
            let others: Vec<_> = known
                .status
                .reserved_for
                .iter()
                .filter(|consumer| consumer.uid != pod_uid)
                .collect();
            let patch = json!({
                "metadata": {"resourceVersion": &*current.meta.resource_version},
                "status": {"reservedFor": others},
            });
            match self.patch_claim(&target, "status", &patch).await {
                Err(status) if status.is_conflict() => {}
                Err(status) if status.is_not_found() => return Ok(()),
                other => return other.map(drop),
            }
        }
        Ok(())
    }

    // Writes to a claim and takes in what the API answers.
    async fn patch_claim(
        &mut self,
        target: &ResourceRef,
        subresource: &'static str,
        patch: &Value,
    ) -> Result<Object, Status> {
        let target = if subresource.is_empty() {
            target.clone()
        } else {
            target.clone().subresource(subresource)
        };
        let written = self
            .client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        if let Err(error) = self.devices.set(dra::Resource::Claim, &written) {
            tracing::warn!(claim = %written.meta.name, %error, "reading a written claim");
        }
        Ok(written)
    }

    /// Gives up the claim's devices, for a pod that they keep from being placed.
    async fn deallocate(&mut self, claim: &dra::Claim) -> Result<(), Status> {
        let meta = &claim.meta;
        let target = ResourceRef::namespaced(CLAIMS, &*meta.namespace, &*meta.name);
        let patch = json!({
            "metadata": {"uid": &*meta.uid, "resourceVersion": &*meta.resource_version},
            "status": {"allocation": null, "reservedFor": null, "devices": null},
        });
        self.patch_claim(&target, "status", &patch).await.map(drop)
    }

    /// Writes the allocation of one claim and the pod as its consumer.
    async fn write_claim(&mut self, pod: &ObjectMeta, claim: &ReservedClaim) -> Result<(), String> {
        let name = format!("{}/{}", claim.namespace, claim.name);
        let target = ResourceRef::namespaced(CLAIMS, &*claim.namespace, &*claim.name);
        let mut current = self
            .devices
            .claim(&claim.namespace, &claim.name)
            .filter(|known| known.meta.uid == claim.uid)
            .map(|known| dra::Claim::clone(known));
        let mut failure = String::new();
        for _ in 0..CLAIM_ATTEMPTS {
            let known = match current.take() {
                Some(known) => known,
                None => {
                    let fresh = self.client.get(&target).await.map_err(|status| {
                        format!("get updated claim {name} after conflict: {status}")
                    })?;
                    dra::Claim::decode(&fresh).map_err(|error| format!("claim {name}: {error}"))?
                }
            };
            if known.meta.is_deleting() || known.meta.uid != claim.uid {
                return Err(format!("claim {name} got deleted in the meantime"));
            }
            let mut meta = Arc::clone(&known.meta);
            if claim.allocation.is_some() {
                if known.status.allocation.is_some() {
                    return Err(format!(
                        "claim {name} got allocated elsewhere in the meantime"
                    ));
                }
                if !meta.finalizers.iter().any(|f| &**f == CLAIM_FINALIZER) {
                    let mut finalizers: Vec<&str> = meta.finalizers.iter().map(|f| &**f).collect();
                    finalizers.push(CLAIM_FINALIZER);
                    let patch = json!({"metadata": {
                        "resourceVersion": &*meta.resource_version,
                        "finalizers": finalizers,
                    }});
                    match self.patch_claim(&target, "", &patch).await {
                        Ok(written) => meta = written.meta,
                        Err(status) if status.is_conflict() => {
                            failure = format!("add finalizer to claim {name}: {status}");
                            continue;
                        }
                        Err(status) => {
                            return Err(format!("add finalizer to claim {name}: {status}"));
                        }
                    }
                }
            } else if known.status.allocation.is_none() {
                return Err(format!(
                    "claim {name} got deallocated elsewhere in the meantime"
                ));
            }
            let now = wall_clock().time();
            let mut status = Map::new();
            match &claim.allocation {
                Some(allocation) => {
                    let mut allocation = allocation.clone();
                    allocation.allocation_timestamp.get_or_insert(now);
                    status.insert("allocation".to_owned(), json!(allocation));
                }
                None => {
                    let stamped = known
                        .status
                        .allocation
                        .as_ref()
                        .is_some_and(|a| a.allocation_timestamp.is_some());
                    if !stamped {
                        status.insert("allocation".to_owned(), json!({"allocationTimestamp": now}));
                    }
                }
            }
            if !known.is_reserved_for(&pod.uid) {
                let mut consumers = json!(known.status.reserved_for);
                if let Some(consumers) = consumers.as_array_mut() {
                    consumers.push(json!({
                        "resource": "pods",
                        "name": &*pod.name,
                        "uid": &*pod.uid,
                    }));
                }
                status.insert("reservedFor".to_owned(), consumers);
            }
            if status.is_empty() {
                return Ok(());
            }
            let patch = json!({
                "metadata": {"uid": &*meta.uid, "resourceVersion": &*meta.resource_version},
                "status": status,
            });
            let what = if claim.allocation.is_some() {
                "allocation and reservation"
            } else {
                "reservation"
            };
            match self.patch_claim(&target, "status", &patch).await {
                Ok(_) => return Ok(()),
                Err(status) if status.is_conflict() => {
                    failure = format!("add {what} to claim {name}: {status}");
                }
                Err(status) => return Err(format!("add {what} to claim {name}: {status}")),
            }
        }
        Err(failure)
    }

    /// Writes what the pod's placement means for its claims, then binds the pod, at
    /// once or when the devices have met their binding conditions.
    async fn bind_devices(&mut self, pod: &Pod, node: &str) {
        let meta = pod.meta();
        if !self.profile(pod).prepares(Plugin::DynamicResources) {
            return self.bind(pod, node);
        }
        self.cache.assume(node, Arc::clone(&pod.info));
        if let Err(reason) = self.record_extra_resources(pod).await {
            return self.devices_failed(pod, &reason).await;
        }
        let Some(mut claims) = self.reserved.remove(&meta.uid) else {
            return self.bind(pod, node);
        };
        let mut outcome = Ok(());
        for claim in &mut claims {
            if claim.name.is_empty() {
                outcome = self.create_extended(meta, claim).await;
            }
            if outcome.is_ok() {
                outcome = self.write_claim(meta, claim).await;
            }
            if outcome.is_ok() {
                claim.written = true;
                outcome = self.write_extended_status(meta, claim).await;
            }
            if outcome.is_err() {
                break;
            }
        }
        self.reserved.insert(meta.uid.clone(), claims);
        if let Err(reason) = outcome {
            return self.devices_failed(pod, &reason).await;
        }
        match self.binding_progress(pod) {
            Progress::Bound => self.bind(pod, node),
            Progress::Failed(reason) => self.devices_failed(pod, &reason).await,
            Progress::Waiting => {
                let note = format!("waiting for binding conditions for device on node {node}");
                self.events
                    .record(Event {
                        reporter: pod.scheduler(),
                        regarding: meta,
                        related: None,
                        kind: EventType::Normal,
                        reason: "BindingConditionsPending",
                        action: "Scheduling",
                        note: &note,
                    })
                    .await;
                let timeout = self.profile(pod).args.devices.binding_timeout;
                self.binding.insert(
                    meta.uid.clone(),
                    Binding {
                        pod: pod.clone(),
                        node: node.into(),
                        deadline: Instant::now() + timeout,
                    },
                );
            }
        }
    }

    // Whether the devices of the pod's claims have met their binding conditions.
    fn binding_progress(&self, pod: &Pod) -> Progress {
        let now = wall_clock().unix();
        let timeout = self.profile(pod).args.devices.binding_seconds();
        let mut progress = Progress::Bound;
        for reserved in self.reserved.get(&pod.meta().uid).into_iter().flatten() {
            let claim = self.devices.claim(&reserved.namespace, &reserved.name);
            let Some(claim) = claim.filter(|claim| claim.meta.uid == reserved.uid) else {
                return Progress::Failed(format!("claim {} got deleted", reserved.name));
            };
            match claim.ready_for_binding() {
                Err(failed) => return Progress::Failed(failed.to_string()),
                Ok(true) => {}
                Ok(false) if claim.binding_timed_out(now, timeout) => {
                    return Progress::Failed(format!(
                        "device binding timeout: claim={}",
                        reserved.name
                    ));
                }
                Ok(false) => progress = Progress::Waiting,
            }
        }
        progress
    }

    /// Binds the pods whose devices are ready and gives up on those whose devices will
    /// not be.
    async fn check_binding(&mut self) {
        if self.binding.is_empty() {
            return;
        }
        let now = Instant::now();
        let settled: Vec<(Box<str>, Progress)> = self
            .binding
            .iter()
            .filter_map(|(uid, binding)| match self.binding_progress(&binding.pod) {
                Progress::Waiting if binding.deadline <= now => Some((
                    uid.clone(),
                    Progress::Failed("device binding timeout".to_owned()),
                )),
                Progress::Waiting => None,
                progress => Some((uid.clone(), progress)),
            })
            .collect();
        for (uid, progress) in settled {
            let Some(binding) = self.binding.remove(&uid) else {
                continue;
            };
            match progress {
                Progress::Failed(reason) => self.devices_failed(&binding.pod, &reason).await,
                _ => self.bind(&binding.pod, &binding.node),
            }
        }
    }

    async fn devices_failed(&mut self, pod: &Pod, reason: &str) {
        let uid = &*pod.meta().uid;
        self.unreserve_claims(pod.meta()).await;
        self.cache.remove_pod(uid);
        self.queue
            .cluster_changed(ClusterEvent::AssignedPodRemoved, Instant::now());
        let message = format!("running PreBind plugin \"DynamicResources\": {reason}");
        self.failed(pod, &message).await;
    }

    async fn report_failure(&mut self, pod: &Pod, message: &str) {
        self.events
            .record(Event {
                reporter: pod.scheduler(),
                regarding: pod.meta(),
                related: None,
                kind: EventType::Warning,
                reason: "FailedScheduling",
                action: "Scheduling",
                note: message,
            })
            .await;
    }

    /// Counts and reports an attempt that failed for a reason that is not the pod's and
    /// queues the pod for another.
    async fn failed(&mut self, pod: &Pod, message: &str) {
        let history = self.queue.history(&pod.meta().uid);
        metrics::failed(pod.scheduler(), history.as_ref());
        self.retry(pod, message).await;
    }

    /// Reports why the pod was not placed or bound and queues it for another attempt.
    async fn retry(&mut self, pod: &Pod, message: &str) {
        let meta = pod.meta();
        let uid = &*meta.uid;
        self.report_failure(pod, message).await;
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

    /// Has the pod bound to the node; [`Self::finish_bind`] sees to what comes of it, so
    /// that who binds the pod holds up no other.
    fn bind(&mut self, pod: &Pod, node: &str) {
        let meta = pod.meta();
        self.cache.assume(node, Arc::clone(&pod.info));
        let current = self
            .pods
            .get(&ObjectKey::new(&meta.namespace, &meta.name))
            .filter(|object| object.meta.uid == meta.uid);
        let binder = current.and_then(|object| binder(&self.configuration.extenders, &object));
        let history = self.queue.history(&meta.uid);
        let client = Arc::clone(&self.client);
        let (pod, node) = (pod.clone(), Box::<str>::from(node));
        self.binds.spawn(async move {
            let by_extender = match &binder {
                Some(binder) => binder.bind(pod.meta(), &node).await,
                None => None,
            };
            let outcome = match by_extender {
                Some(bound) => bound.map_err(BindError::Rejected),
                None => write_binding(&*client, pod.meta(), &node).await,
            };
            Bound {
                pod,
                node,
                history,
                outcome,
            }
        });
    }

    async fn finish_bind(&mut self, bound: Result<Bound, JoinError>) {
        let Bound {
            pod,
            node,
            history,
            outcome,
        } = match bound {
            Ok(bound) => bound,
            Err(error) => match error.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => return,
            },
        };
        let meta = pod.meta();
        let uid = &*meta.uid;
        match outcome {
            Ok(()) => {
                self.settle(uid);
                metrics::scheduled(pod.scheduler(), history.as_ref());
                self.queue.done_scheduled(uid);
                self.cache.clear_nomination(uid);
                self.queue
                    .cluster_changed(ClusterEvent::AssignedPodChanged, Instant::now());
                let note = format!(
                    "Successfully assigned {}/{} to {node}",
                    meta.namespace, meta.name
                );
                self.events
                    .record(Event {
                        reporter: pod.scheduler(),
                        regarding: meta,
                        related: None,
                        kind: EventType::Normal,
                        reason: "Scheduled",
                        action: "Binding",
                        note: &note,
                    })
                    .await;
            }
            Err(error) => {
                metrics::failed(pod.scheduler(), history.as_ref());
                let key = ObjectKey::new(&meta.namespace, &meta.name);
                let current = self
                    .pods
                    .get(&key)
                    .filter(|object| object.meta.uid == meta.uid);
                let bound = current
                    .as_ref()
                    .is_some_and(|object| UnreadPod::of(object).node.is_some());
                if bound {
                    // Who bound the pod failed to say so. It keeps what it was given.
                    self.settle(uid);
                    self.queue.done_scheduled(uid);
                    return;
                }
                self.unbound(meta).await;
                if current.is_none() || matches!(error, BindError::Gone) {
                    self.queue.remove(uid);
                    return;
                }
                self.retry(&pod, &error.to_string()).await;
            }
        }
        metrics::pending(&self.queue.counts());
    }

    // The pod is bound: its claims show what was written. Devices for which no claim was
    // made are the pod's until it is gone.
    fn settle(&mut self, uid: &str) {
        if let Some(mut claims) = self.reserved.remove(uid) {
            claims.retain(|claim| claim.extended.is_some() && !claim.written);
            if !claims.is_empty() {
                self.reserved.insert(uid.into(), claims);
            }
        }
        self.extra_resources.remove(uid);
        self.counted_on.remove(uid);
    }

    /// Gives back what a pod held that was not bound to the node it was placed on.
    async fn unbound(&mut self, pod: &ObjectMeta) {
        self.unreserve_claims(pod).await;
        self.cache.remove_pod(&pod.uid);
        self.queue
            .cluster_changed(ClusterEvent::AssignedPodRemoved, Instant::now());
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
        metrics::unschedulable(pod.scheduler(), self.queue.history(uid).as_ref());
        self.queue
            .done_unschedulable(uid, error.plugins(), Instant::now());
        let message = error.to_string();
        self.report_failure(pod, &message).await;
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
        self.update_status_if(pod, condition, nomination, |_| true)
            .await
    }

    /// As [`Self::update_status`], if the pod as it is now `applies`.
    async fn update_status_if(
        &self,
        pod: &ObjectMeta,
        condition: Option<&Condition<'_>>,
        nomination: &Nomination<'_>,
        applies: impl Fn(&Object) -> bool,
    ) -> Result<(), Status> {
        let target = ResourceRef::namespaced(PODS, &*pod.namespace, &*pod.name);
        let status_target = target.clone().subresource("status");
        let mut outcome = Ok(());
        for _ in 0..STATUS_ATTEMPTS {
            let current = match self.client.get(&target).await {
                Ok(current) if current.meta.uid == pod.uid && applies(&current) => current,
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
        let resize = pod.resize.is_some();
        metrics::preempting(resize, candidate);
        let began = Instant::now();
        let evicted = self.make_room(pod, candidate).await;
        metrics::preempted(resize, evicted.is_ok(), began.elapsed());
        evicted
    }

    async fn make_room(&mut self, pod: &Pod, candidate: &Candidate) -> Result<(), Status> {
        let preemptor = pod.meta();
        let message = format!(
            "{}: preempting to accommodate a higher priority pod",
            pod.scheduler()
        );
        let condition = Condition {
            kind: "DisruptionTarget",
            status: "True",
            reason: "PreemptionByScheduler",
            message: &message,
        };
        for victim in candidate.victims.iter().filter(|v| !v.is_terminating()) {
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
                .record(Event {
                    reporter: pod.scheduler(),
                    regarding: meta,
                    related: Some(preemptor),
                    kind: EventType::Normal,
                    reason: "Preempted",
                    action: "Preempting",
                    note: &note,
                })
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

#[cfg(test)]
mod tests {
    use v8s_api::client::fake::FakeClient;

    use super::*;

    /// Panics for an object whose label `panics` names the step.
    pub(super) fn trip(object: &Object, step: &str) {
        assert_ne!(object.meta.labels.get("panics"), Some(step), "a bug");
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_that_panics_leaves_out_its_object() {
        let client: Arc<dyn Client> = Arc::new(FakeClient::new());
        let create = async |resource: &GroupVersionResource, object: Value| {
            let scope = match object["kind"].as_str() {
                Some("Pod") => ResourceScope::namespaced(resource.clone(), "default"),
                _ => ResourceScope::all(resource.clone()),
            };
            let body = Bytes::from(object.to_string());
            let created = client.create(&scope, body, &WriteOptions::default()).await;
            created.expect("the object is created");
        };
        let node = |name: &str, panics: &str, cpu: &str| {
            json!({"apiVersion": "v1", "kind": "Node",
                "metadata": {"name": name, "labels": {"panics": panics}},
                "status": {"allocatable": {"cpu": cpu, "memory": "8Gi", "pods": "10"}}})
        };
        let pod = |name: &str, panics: &str, node: Option<&str>| {
            json!({"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": name, "labels": {"panics": panics}},
                "spec": {"nodeName": node, "containers":
                    [{"name": "c", "resources": {"requests": {"cpu": "1"}}}]}})
        };
        create(&NODES, node("shared", "", "1")).await;
        let synced = watch::Sender::new(false);
        let config = Config {
            synced: synced.clone(),
            ..Config::default()
        };
        let scheduler = tokio::spawn(run(Arc::clone(&client), config));
        let mut ready = synced.subscribe();
        ready.wait_for(|synced| *synced).await.expect("synced");

        create(&NODES, node("unreadable", "read", "1")).await;
        create(&NODES, node("half", "taken in", "1")).await;
        create(&PODS, pod("unreadable", "read", None)).await;
        create(&PODS, pod("wanted", "", None)).await;
        let placed = async |name: &str, seconds: u32| {
            let target = ResourceRef::namespaced(PODS, "default", name);
            for _ in 0..seconds * 10 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let pod = client.get(&target).await.expect("the pod exists");
                let pod: Value = pod.decode().expect("JSON");
                if let Some(node) = pod["spec"]["nodeName"].as_str() {
                    return Some(node.to_owned());
                }
            }
            None
        };
        assert_eq!(placed("wanted", 100).await.as_deref(), Some("shared"));

        // Nobody knows what the first two take of their nodes. The others may never have
        // been let in there.
        for (step, name, is_taken) in [
            ("read", "a", true),
            ("taken in", "b", true),
            ("read", "c", false),
            ("taken in", "d", false),
        ] {
            create(&NODES, node(name, "", "2")).await;
            let mut on_node = pod(&format!("on-{name}"), step, Some(name));
            if is_taken {
                on_node["status"] = json!({"startTime": "2024-01-01T00:00:00Z"});
            }
            create(&PODS, on_node).await;
        }
        let mut beside = Vec::new();
        for name in ["beside", "beside-too"] {
            create(&PODS, pod(name, "", None)).await;
            beside.push(placed(name, 100).await.expect("a node has room"));
        }
        beside.sort();
        assert_eq!(beside, ["c", "d"]);
        create(&PODS, pod("late", "", None)).await;
        assert_eq!(placed("late", 100).await, None);
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            "events.k8s.io",
            "v1",
            "events",
        ));
        let events = client.list(&scope, &ListOptions::default()).await;
        let events = events.expect("the events are listed").items;
        let told = |name: &str, effect: &str| {
            events.iter().any(|event| {
                let event: Value = event.decode().expect("JSON");
                let note = event["note"].as_str().unwrap_or_default();
                event["regarding"]["name"] == name
                    && note.contains(&format!("cannot read the pod{effect}: "))
            })
        };
        assert!(told("unreadable", ""));
        for (name, effect) in [
            ("on-a", ", so node a takes no further pods"),
            ("on-b", ", so node b takes no further pods"),
            ("on-c", ", so only its requests count on node c"),
            ("on-d", ", so only its requests count on node d"),
        ] {
            assert!(told(name, effect), "{name}");
        }

        // One that broke off a change is looked at again once it is another.
        let target = ResourceRef::namespaced(PODS, "default", "on-b");
        let mended = Patch::merge(json!({"metadata": {"labels": {"panics": ""}}}).to_string());
        let patched = client
            .patch(&target, mended, &WriteOptions::default())
            .await;
        patched.expect("the pod is changed");
        assert_eq!(placed("late", 600).await.as_deref(), Some("b"));

        create(&PODS, pod("last", "", None)).await;
        assert_eq!(placed("last", 100).await, None);
        let target = ResourceRef::namespaced(PODS, "default", "on-d");
        let deleted = client.delete(&target, &DeleteOptions::default()).await;
        deleted.expect("the pod is deleted");
        assert_eq!(placed("last", 600).await.as_deref(), Some("d"));
        scheduler.abort();
    }

    #[test]
    fn a_hold_that_moves_gives_the_node_before_free() {
        let mut cache = Cache::default();
        assert!(!cache.withhold("u", "a"));
        assert!(!cache.withhold("u", "a"));
        assert!(cache.withhold("u", "b"));
        assert!(cache.release("u"));
        assert!(!cache.release("u"));
    }

    #[test]
    fn a_panic_ends_the_evaluation_of_one_pod() {
        assert_eq!(contained(|| 1), Ok(1));
        let broken = contained(|| -> u8 { panic!("a bug") });
        assert_eq!(broken, Err("the evaluation panicked".to_owned()));
    }
}
