//! Feeds the pod workers: pods bound to this node from the API, static pods from the
//! node's manifests, container events from the runtime, and a periodic comparison of the
//! pods with the runtime that also clears away what no pod claims any more.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{Node, Pod};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::{ListWatch, ListWatchEvent, ListWatchOptions, Object, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};

use super::admission::{NodeFacts, Obstacle, Rejection, admit, asks_for_more};
use super::allocation::Pending;
use super::declared_features;
use super::directory::PodDirectory;
use super::extra_resources;
use super::generate::is_pod_dir;
use super::preemption;
use super::publish;
use super::resize::{self, feasibility};
use super::resources::{QosClass, qos_class};
use super::runtime_pod::{
    self, POD_UID_LABEL, describe, is_generated_uid, is_pod_uid, name, namespace, uid,
};
use super::security::wants_strict_groups;
use super::static_pods::{self, Manifests, StaticPod};
use super::sync::{ORPHAN_GRACE_SECONDS, Syncer};
use super::worker::{PodUpdate, Shared, Worker};
use crate::api::{NODES, PODS};
use crate::cri::{Runtime, RuntimeError};
use crate::events::{NORMAL, WARNING, pod_reference};
use crate::slices::{PodSlice, SliceError, Slices, spelled};
use crate::{supervision, sys};

/// How often the runtime's containers are compared with what the workers know, while
/// the runtime's event stream is connected and while it is not.
const RELIST_WITH_EVENTS: Duration = Duration::from_secs(10);
const RELIST_WITHOUT_EVENTS: Duration = Duration::from_secs(2);
const EVENT_RETRY: Duration = Duration::from_secs(10);
/// Pod changes waiting to be dispatched; the reader of the API stops reading beyond.
const UPDATE_QUEUE: usize = 64;
const LIST_RETRY: Duration = Duration::from_secs(1);
/// How often resource changes that found no room are tried again without another cause.
const PENDING_RETRY: Duration = Duration::from_secs(180);
/// How often the mirror pods are compared with the static pods without another cause,
/// and how long one comparison may take.
const MIRROR_RETRY: Duration = Duration::from_secs(30);
const MIRROR_TIMEOUT: Duration = Duration::from_secs(10);

struct Handle {
    updates: watch::Sender<PodUpdate>,
    poke: Arc<Notify>,
    rejected: bool,
}

enum Finished {
    Worker(String),
    /// The worker of this pod ended by a panic.
    Crashed(String),
    /// The pause after a crash is over: the pod gets a new worker.
    Restart(String),
    Cleanup(String),
    /// The slices without a pod have been gone through.
    Swept,
    /// The pods stopped to make room for this critical pod have had their time.
    Room(String),
    Reader,
}

/// Under which a panic in the work of the manager itself is counted.
const TASK: &str = "pod manager";

/// The reason of a resource change that is not tried again until the pod changes.
const INFEASIBLE: &str = "Infeasible";

/// What the node says to a pod bound to it.
enum Admission {
    Admitted,
    Rejected(Rejection),
    /// Pods are being stopped to make room; they have this many seconds to stop.
    Waiting(i64),
}

/// A critical pod that waits for the room of pods that are being stopped.
struct WaitingForRoom {
    pod: Arc<Pod>,
    /// From then on the pod is admitted or turned away with what room there is.
    until: Instant,
}

/// How much longer than their grace periods a critical pod waits for the pods stopped
/// for it.
const ROOM_MARGIN: Duration = Duration::from_secs(10);

pub(crate) struct PodManager<R> {
    shared: Arc<Shared<R>>,
    kernel_release: String,
    apparmor: bool,
    workers: HashMap<String, Handle>,
    /// Pods of the runtime that no worker owns and that are being removed.
    cleaning: HashSet<String>,
    /// Slices of pods nobody knows are being removed.
    sweeping: bool,
    /// What the runtime held per pod at the last comparison.
    fingerprints: HashMap<String, u64>,
    /// The pods of this node have been listed at least once.
    synced: bool,
    /// Pods whose worker crashed, waiting for a new one, and how often each crashed.
    restarting: HashMap<String, Arc<Pod>>,
    crashes: HashMap<String, u32>,
    /// Critical pods not admitted yet, by uid; bounded by the pods bound to the node.
    waiting_for_room: HashMap<String, WaitingForRoom>,
    /// The static pods by uid, as the manifests describe them.
    statics: HashMap<String, StaticPod>,
    /// Static pods that start once the earlier pod of their name has left the node.
    waiting_statics: Vec<StaticPod>,
    /// The mirror pods of this node in the API, by namespace and name.
    mirrors: HashMap<(String, String), Arc<Pod>>,
    /// Told when the node has a new identity in the cluster.
    identity: Option<watch::Receiver<()>>,
    tasks: JoinSet<Finished>,
}

fn is_terminal(pod: &Pod) -> bool {
    matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    )
}

/// Passes on the uid of every pod the runtime reports a change for. A full queue loses
/// nothing: the periodic comparison with the runtime finds what an event would have told.
async fn read_events<R: Runtime>(
    runtime: Arc<R>,
    changed: mpsc::Sender<String>,
    connected: Arc<AtomicBool>,
) -> Finished {
    loop {
        if let Ok(mut events) = runtime.container_events().await {
            connected.store(true, Ordering::Relaxed);
            while let Some(Ok(event)) = poll_fn(|context| events.as_mut().poll_next(context)).await
            {
                let uid = event
                    .pod_sandbox_status
                    .and_then(|s| s.metadata)
                    .map(|m| m.uid);
                if let Some(uid) = uid {
                    match changed.try_send(uid) {
                        Err(TrySendError::Closed(_)) => return Finished::Reader,
                        Err(TrySendError::Full(_)) | Ok(()) => {}
                    }
                }
            }
            connected.store(false, Ordering::Relaxed);
        }
        tokio::time::sleep(EVENT_RETRY).await;
    }
}

async fn read_pods(mut pods: ListWatch, updates: mpsc::Sender<ListWatchEvent>) -> Finished {
    loop {
        match pods.next().await {
            Ok(event) => {
                if updates.send(event).await.is_err() {
                    return Finished::Reader;
                }
            }
            Err(error) => {
                tracing::warn!(%error, "reading pods failed");
                tokio::time::sleep(LIST_RETRY).await;
            }
        }
    }
}

/// Resolves with the next change of `identity`; never when nobody is left to tell of one.
async fn next_change(identity: &mut Option<watch::Receiver<()>>) {
    if let Some(identity) = identity
        && identity.changed().await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

impl<R: Runtime> PodManager<R> {
    /// `apparmor` is whether the kernel enforces AppArmor profiles.
    pub(crate) fn new(shared: Arc<Shared<R>>, kernel_release: String, apparmor: bool) -> Self {
        Self {
            shared,
            kernel_release,
            apparmor,
            workers: HashMap::new(),
            cleaning: HashSet::new(),
            sweeping: false,
            fingerprints: HashMap::new(),
            synced: false,
            restarting: HashMap::new(),
            crashes: HashMap::new(),
            waiting_for_room: HashMap::new(),
            statics: HashMap::new(),
            waiting_statics: Vec::new(),
            mirrors: HashMap::new(),
            identity: None,
            tasks: JoinSet::new(),
        }
    }

    /// Gives the pods new tokens at once whenever `identity` changes.
    pub(crate) fn with_identity(mut self, identity: Option<watch::Receiver<()>>) -> Self {
        self.identity = identity;
        self
    }

    pub(crate) async fn run(mut self) {
        let syncer = self.shared.syncer.clone();
        let options = ListWatchOptions {
            field_selector: Some(format!("spec.nodeName={}", syncer.config.node_name)),
            ..ListWatchOptions::default()
        };
        let pods = ListWatch::new(syncer.client.clone(), ResourceScope::all(PODS), options);
        let (sender, mut updates) = mpsc::channel(UPDATE_QUEUE);
        self.tasks.spawn(read_pods(pods, sender));
        let (changed, mut events) = mpsc::channel(UPDATE_QUEUE);
        syncer.dra.poke_pods_through(changed.clone());
        syncer.devices.poke_pods_through(changed.clone());
        let connected = Arc::new(AtomicBool::new(false));
        self.tasks.spawn(read_events(
            syncer.runtime.clone(),
            changed,
            connected.clone(),
        ));
        // Without a manifest directory the sender is kept and never used.
        let (static_sender, mut static_updates) = mpsc::channel(1);
        let manifests = syncer
            .config
            .pod_manifest_path
            .as_ref()
            .zip(syncer.static_pod_check);
        let _no_manifests = match manifests {
            Some((dir, check)) => {
                let manifests = Manifests::new(dir.clone(), &syncer.config.node_name, check);
                let (clock, events) = (syncer.clock, syncer.events.clone());
                self.tasks.spawn(async move {
                    static_pods::watch(manifests, clock, events, static_sender).await;
                    Finished::Reader
                });
                None
            }
            None => Some(static_sender),
        };
        let mut pending_retry = tokio::time::interval(PENDING_RETRY);
        let mut mirror_retry = tokio::time::interval(MIRROR_RETRY);
        // A deadline and not a wait: other events do not put the comparison off.
        let mut compared = Instant::now();
        loop {
            let relist = if connected.load(Ordering::Relaxed) {
                RELIST_WITH_EVENTS
            } else {
                RELIST_WITHOUT_EVENTS
            };
            tokio::select! {
                update = updates.recv() => match update {
                    Some(ListWatchEvent::Replace(objects)) => {
                        self.replace(&objects).await;
                        self.retry_waiting_for_room().await;
                        self.retry_pending().await;
                    }
                    Some(ListWatchEvent::Apply(object)) => {
                        self.apply(&object).await;
                        self.retry_waiting_for_room().await;
                        self.retry_pending().await;
                    }
                    Some(ListWatchEvent::Delete(object)) => {
                        let before = self.mirrors.len();
                        self.mirrors.retain(|_, mirror| uid(mirror) != &*object.meta.uid);
                        if self.mirrors.len() == before {
                            self.remove(&object.meta.uid);
                            self.retry_waiting_for_room().await;
                            self.retry_pending().await;
                        } else {
                            self.reconcile_mirrors().await;
                        }
                    }
                    None => return,
                },
                Some(pods) = static_updates.recv() => {
                    self.replace_statics(pods).await;
                    self.reconcile_mirrors().await;
                }
                _ = pending_retry.tick() => self.retry_pending().await,
                _ = mirror_retry.tick() => self.reconcile_mirrors().await,
                () = next_change(&mut self.identity) => {
                    syncer.volumes.identity_changed();
                    for handle in self.workers.values() {
                        handle.poke.notify_one();
                    }
                }
                Some(uid) = events.recv() => {
                    if let Some(handle) = self.workers.get(&uid) {
                        handle.poke.notify_one();
                    }
                }
                Some(finished) = self.tasks.join_next() => match finished {
                    Ok(Finished::Worker(uid)) => {
                        if !self.restarting.contains_key(&uid) {
                            extra_resources::forget(&uid);
                        }
                        self.shared.view.forget(&uid);
                        self.workers.remove(&uid);
                        self.fingerprints.remove(&uid);
                        self.crashes.remove(&uid);
                        self.retry_pending().await;
                        self.shared.pods.remove(&uid);
                        self.retry_waiting_for_room().await;
                        self.start_waiting_statics().await;
                    }
                    Ok(Finished::Room(uid)) => {
                        if let Some(waiting) = self.waiting_for_room.get(&uid) {
                            self.dispatch(waiting.pod.clone()).await;
                        }
                    }
                    Ok(Finished::Crashed(uid)) => self.worker_crashed(uid),
                    Ok(Finished::Restart(uid)) => {
                        if let Some(pod) = self.restarting.remove(&uid) {
                            self.dispatch(pod).await;
                        }
                    }
                    Ok(Finished::Cleanup(uid)) => {
                        self.cleaning.remove(&uid);
                    }
                    Ok(Finished::Swept) => self.sweeping = false,
                    // Without its readers the manager would sit on the pods it knows
                    // for ever; whoever runs it starts everything afresh.
                    Ok(Finished::Reader) => {
                        tracing::error!("a reader of the pod manager ended");
                        return;
                    }
                    Err(error) => {
                        supervision::crashed(TASK, "a reader or a timer", &error);
                        return;
                    }
                },
                () = tokio::time::sleep_until(compared + relist) => {
                    let comparing = crate::metrics::relist(self.compare_with_runtime());
                    supervision::contained(TASK, "comparison with the runtime", comparing).await;
                    compared = Instant::now();
                }
            }
        }
    }

    async fn replace(&mut self, objects: &[Object]) {
        let mut mirrors: Vec<Arc<Pod>> = Vec::new();
        let mut pods: Vec<Arc<Pod>> = Vec::new();
        for object in objects {
            let decoding = async { extra_resources::decode(object).ok() };
            let decoded = supervision::contained(TASK, &object.meta.name, decoding).await;
            let Some(pod) = decoded.flatten().map(Arc::new) else {
                continue;
            };
            if static_pods::is_mirror(&pod) {
                mirrors.push(pod);
            } else {
                self.shared.view.feed().know(&pod, &object.bytes);
                pods.push(pod);
            }
        }
        self.mirrors = mirrors
            .into_iter()
            .map(|mirror| (static_pods::key(&mirror), mirror))
            .collect();
        pods.sort_by(|a, b| {
            let created = |p: &Pod| p.metadata.creation_timestamp.as_ref().map(|t| t.0);
            created(a).cmp(&created(b))
        });
        // One that cannot be decoded is there all the same: what runs of it stays.
        let listed: HashSet<&str> = objects.iter().map(|object| &*object.meta.uid).collect();
        let gone: Vec<String> = self
            .workers
            .keys()
            .chain(self.restarting.keys())
            .chain(self.waiting_for_room.keys())
            .filter(|uid| !listed.contains(uid.as_str()) && !self.statics.contains_key(*uid))
            .cloned()
            .collect();
        for uid in gone {
            self.remove(&uid);
        }
        self.shared
            .syncer
            .allocations
            .retain(|uid| listed.contains(uid) || self.workers.contains_key(uid));
        for pod in &pods {
            self.dispatch(pod.clone()).await;
        }
        // Whether a pod may have more is decided with all pods of the node in view.
        if !self.synced {
            for pod in &pods {
                self.allocate(pod).await;
            }
        }
        self.synced = true;
        self.shared.pods.mark_synced();
        self.reconcile_mirrors().await;
    }

    async fn apply(&mut self, object: &Object) {
        supervision::contained(TASK, &object.meta.name, self.take_in(object)).await;
    }

    async fn take_in(&mut self, object: &Object) {
        match extra_resources::decode(object) {
            Ok(pod) if static_pods::is_mirror(&pod) => {
                let key = static_pods::key(&pod);
                // The static pod it shows has a status to write into it.
                let mut statics = self.statics.values().map(|it| &it.pod);
                let shown = statics.find(|pod| static_pods::key(pod) == key);
                if let Some(handle) = shown.and_then(|pod| self.workers.get(uid(pod))) {
                    handle.poke.notify_one();
                }
                self.mirrors.insert(key, Arc::new(pod));
                self.reconcile_mirrors().await;
            }
            Ok(pod) => {
                let pod = Arc::new(pod);
                self.shared.view.feed().know(&pod, &object.bytes);
                self.dispatch(pod).await;
            }
            Err(error) => tracing::warn!(%error, "undecodable pod"),
        }
    }

    /// Takes the pod of a crashed worker out of the workers and gives it a new one after
    /// a pause. One pod's worker crashing is no reason to stop the others.
    fn worker_crashed(&mut self, pod_uid: String) {
        let Some(handle) = self.workers.remove(&pod_uid) else {
            return;
        };
        self.fingerprints.remove(&pod_uid);
        let pod = match &*handle.updates.borrow() {
            PodUpdate::Present(pod) => Some(pod.clone()),
            PodUpdate::Removed(_) => None,
        };
        let Some(pod) = pod else {
            // The pod is gone from the API; what it left is removed as an orphan.
            self.crashes.remove(&pod_uid);
            self.shared.view.forget(&pod_uid);
            self.shared.pods.remove(&pod_uid);
            return;
        };
        supervision::restarted("pod worker");
        self.start_later(pod_uid, pod);
    }

    /// Gives the pod a worker after a pause that grows with every crash over it.
    fn start_later(&mut self, pod_uid: String, pod: Arc<Pod>) {
        self.waiting_for_room.remove(&pod_uid);
        let crashes = self.crashes.entry(pod_uid.clone()).or_insert(0);
        *crashes = crashes.saturating_add(1);
        let pause = supervision::restart_delay(*crashes);
        tracing::error!(pod = %pod_uid, ?pause, "a crash over the pod; it gets a new worker");
        self.restarting.insert(pod_uid.clone(), pod);
        self.tasks.spawn(async move {
            tokio::time::sleep(pause).await;
            Finished::Restart(pod_uid)
        });
    }

    /// Tries again to admit the critical pods that wait for room.
    async fn retry_waiting_for_room(&mut self) {
        let waiting: Vec<Arc<Pod>> = self
            .waiting_for_room
            .values()
            .map(|waiting| waiting.pod.clone())
            .collect();
        for pod in waiting {
            self.dispatch(pod).await;
        }
    }

    /// Makes `pods` the static pods of the node: those no manifest describes any more
    /// are stopped, new ones start.
    async fn replace_statics(&mut self, pods: Vec<StaticPod>) {
        let wanted: HashSet<&str> = pods.iter().map(|it| uid(&it.pod)).collect();
        let gone: Vec<String> = self
            .statics
            .keys()
            .filter(|uid| !wanted.contains(uid.as_str()))
            .cloned()
            .collect();
        self.waiting_statics
            .retain(|it| wanted.contains(uid(&it.pod)));
        for uid in gone {
            self.statics.remove(&uid);
            self.remove(&uid);
        }
        for pod in pods {
            if self
                .statics
                .insert(uid(&pod.pod).to_owned(), pod.clone())
                .is_none()
            {
                self.waiting_statics.push(pod);
            }
        }
        self.start_waiting_statics().await;
    }

    /// Starts the static pods whose name no other pod of the node holds any more: a
    /// changed manifest is a new pod, and it follows the old one.
    async fn start_waiting_statics(&mut self) {
        for waiting in std::mem::take(&mut self.waiting_statics) {
            let pod = &waiting.pod;
            let key = static_pods::key(pod);
            let held = self.workers.iter().any(|(other, handle)| {
                other != uid(pod) && static_pods::key(handle.updates.borrow().pod()) == key
            });
            if held {
                self.waiting_statics.push(waiting);
            } else {
                self.shared.view.feed().know(pod, &waiting.object);
                self.dispatch(waiting.pod).await;
            }
        }
    }

    /// Makes the mirror pods in the API show the static pods: creates the missing ones
    /// and removes those that show no static pod, an earlier manifest, or are being
    /// deleted. What cannot be done now, without an API server or before the node has
    /// registered, is done by a later call.
    async fn reconcile_mirrors(&mut self) {
        if self.statics.is_empty() && self.mirrors.is_empty() {
            return;
        }
        let syncer = self.shared.syncer.clone();
        let statics: HashMap<(String, String), StaticPod> = self
            .statics
            .values()
            .map(|it| (static_pods::key(&it.pod), it.clone()))
            .collect();
        let stale: Vec<Arc<Pod>> = self
            .mirrors
            .iter()
            .filter(|(key, mirror)| {
                mirror.metadata.deletion_timestamp.is_some()
                    || statics
                        .get(*key)
                        .is_none_or(|it| !static_pods::is_mirror_of(mirror, &it.pod))
            })
            .map(|(_, mirror)| mirror.clone())
            .collect();
        let missing: Vec<StaticPod> = statics
            .iter()
            .filter(|(key, _)| !self.mirrors.contains_key(*key))
            .map(|(_, it)| it.clone())
            .collect();
        let work = async {
            for mirror in &stale {
                if let Err(error) = publish::delete(&*syncer.client, mirror).await {
                    tracing::debug!(pod = %describe(mirror), %error, "deleting mirror pod failed");
                }
            }
            if missing.is_empty() {
                return;
            }
            let node_name = syncer.config.node_name.as_str();
            let target = ResourceRef::cluster(NODES, node_name);
            // A mirror pod belongs to the node object, which has to exist first.
            let Ok(node) = syncer.client.get(&target).await else {
                return;
            };
            for shown in &missing {
                let Some(body) = static_pods::mirror(shown, node_name, &node.meta.uid) else {
                    continue;
                };
                let pod = &shown.pod;
                let scope = ResourceScope::namespaced(PODS, namespace(pod));
                let body = Bytes::from(body.to_string());
                match syncer
                    .client
                    .create(&scope, body, &WriteOptions::default())
                    .await
                {
                    Ok(_) => tracing::info!(pod = name(pod), "created mirror pod"),
                    Err(error) if error.is_already_exists() => {}
                    Err(error) => {
                        tracing::warn!(pod = %describe(pod), %error, "creating mirror pod failed");
                    }
                }
            }
        };
        let work = supervision::contained(TASK, "mirror pods", work);
        let _ = tokio::time::timeout(MIRROR_TIMEOUT, work).await;
    }

    fn remove(&mut self, pod_uid: &str) {
        self.waiting_for_room.remove(pod_uid);
        // A pod that never got a worker has nothing left to stop.
        if !self.workers.contains_key(pod_uid) {
            extra_resources::forget(pod_uid);
            self.shared.view.forget(pod_uid);
            self.crashes.remove(pod_uid);
        }
        if self.restarting.remove(pod_uid).is_some() {
            self.shared.view.forget(pod_uid);
            self.shared.pods.remove(pod_uid);
        }
        if let Some(handle) = self.workers.get(pod_uid) {
            let last = handle.updates.borrow().pod().clone();
            handle.updates.send_replace(PodUpdate::Removed(last));
        }
    }

    async fn admit(&self, pod: &Pod) -> Option<Rejection> {
        match self.admit_making_room(pod, false).await {
            Admission::Rejected(rejection) => Some(rejection),
            Admission::Admitted | Admission::Waiting(_) => None,
        }
    }

    /// Decides on the pod; with `make_room`, a critical pod the node lacks resources for
    /// is not turned away while pods that give way to it hold them: those are stopped
    /// and the pod waits for them.
    async fn admit_making_room(&self, pod: &Pod, make_room: bool) -> Admission {
        let syncer = &self.shared.syncer;
        let target = ResourceRef::cluster(NODES, syncer.config.node_name.as_str());
        let node = match syncer.client.get(&target).await.map(|o| o.decode::<Node>()) {
            Ok(Ok(node)) => node,
            // Without the node object only what the agent knows itself is checked.
            _ => Node::default(),
        };
        // The others count with what they are granted, not with what they ask for.
        let current: Vec<Arc<Pod>> = self
            .workers
            .values()
            .filter(|h| !h.rejected)
            .filter_map(|h| match &*h.updates.borrow() {
                PodUpdate::Present(other) if !is_terminal(other) && uid(other) != uid(pod) => {
                    Some(syncer.allocations.allocated_pod(other))
                }
                _ => None,
            })
            .collect();
        let running: Vec<&Pod> = current.iter().map(AsRef::as_ref).collect();
        // The room a critical pod waits for is taken, as far as others are concerned.
        let reserved: Vec<&Pod> = self
            .waiting_for_room
            .values()
            .map(|waiting| &*waiting.pod)
            .filter(|waiting| uid(waiting) != uid(pod) && !preemption::outranks(pod, waiting))
            .collect();
        let others: Vec<&Pod> = running.iter().chain(&reserved).copied().collect();
        // A runtime that does not answer is asked again before the pod's sandbox is made.
        let strict_groups = !wants_strict_groups(pod)
            || syncer.strict_groups().await.unwrap_or_else(|error| {
                tracing::warn!(%error, "runtime features not told");
                true
            });
        let facts = NodeFacts {
            node: &node,
            allocatable: &syncer.allocatable,
            allowed_unsafe_sysctls: &syncer.config.allowed_unsafe_sysctls,
            kernel_release: &self.kernel_release,
            strict_groups,
            apparmor: self.apparmor,
        };
        let admitted = admit(pod, &others, &facts);
        if make_room
            && let Err(lacking) = &admitted
            && let Some(victims) = preemption::victims(pod, &running, &reserved, &facts)
        {
            let mut grace_seconds = 0;
            for victim in victims.into_iter().map(|index| running[index]) {
                let order = preemption::order(victim);
                grace_seconds = grace_seconds.max(order.grace_seconds);
                // A pod already told to stop is waited for and not told again.
                if self.shared.pods.terminate(uid(victim), order) {
                    let resource = lacking.reason.strip_prefix("OutOf").unwrap_or_default();
                    crate::metrics::preempted(resource);
                    tracing::info!(
                        pod = uid(victim),
                        critical = uid(pod),
                        "stopping a pod to admit a critical pod"
                    );
                    syncer.events.record(
                        &pod_reference(victim, None),
                        WARNING,
                        "Preempting",
                        "Preempted in order to admit critical pod",
                    );
                }
            }
            return Admission::Waiting(grace_seconds);
        }
        let rejections = [
            crate::eviction::admit(pod, &self.shared.alerts),
            admitted.err(),
            crate::shutdown::admit(&self.shared.alerts),
        ];
        if let Some(rejection) = Rejection::weightiest(rejections.into_iter().flatten()) {
            return Admission::Rejected(rejection);
        }
        let active: Vec<&str> = running.iter().map(|other| uid(other)).collect();
        let placed = syncer.resources.admit(pod, &active).await;
        placed.err().map_or(Admission::Admitted, |refusal| {
            Admission::Rejected(Rejection {
                obstacle: refusal.obstacle(),
                reason: refusal.reason.to_owned(),
                message: refusal.message,
            })
        })
    }

    /// Grants the pod the resources it asks for if they differ from those it holds and
    /// the node has room for them; says so in the pod's conditions if it has not.
    async fn allocate(&self, pod: &Arc<Pod>) {
        supervision::contained(TASK, uid(pod), self.grant_or_put_off(pod)).await;
    }

    async fn grant_or_put_off(&self, pod: &Arc<Pod>) {
        let syncer = &self.shared.syncer;
        let allocations = &syncer.allocations;
        let pod_uid = uid(pod);
        if !allocations.has(pod_uid) || is_terminal(pod) {
            return;
        }
        let granted = allocations.allocated_pod(pod);
        if Arc::ptr_eq(&granted, pod) {
            allocations.set_pending(pod_uid, None);
            return;
        }
        let generation = pod.metadata.generation.unwrap_or(0);
        let object = pod_reference(pod, None);
        let (pins_cpus, pins_memory) = syncer.resources.pins();
        let modes = feasibility::Modes {
            shared_swap_bytes: syncer.shared_swap_bytes,
            pins_cpus,
            pins_memory,
        };
        let refusal = feasibility::admit(pod, &granted, modes);
        let rejection = match refusal {
            Some(refusal) => Some(refusal.into()),
            None => self.admit(pod).await,
        };
        match rejection {
            None => {
                if let Err(error) = allocations.grant(pod) {
                    tracing::warn!(pod = pod_uid, %error, "granted resources not recorded");
                    return;
                }
                allocations.set_pending(pod_uid, None);
                if let Some(handle) = self.workers.get(pod_uid) {
                    handle.poke.notify_one();
                }
                if allocations.start(pod_uid) {
                    syncer.events.record(
                        &object,
                        NORMAL,
                        "ResizeStarted",
                        resize::event_message("Pod resize started", pod, generation, ""),
                    );
                }
            }
            Some(rejection) => {
                let (reason, event) = match rejection.obstacle {
                    Obstacle::Infeasible => (INFEASIBLE, "ResizeInfeasible"),
                    _ => ("Deferred", "ResizeDeferred"),
                };
                let pending = Pending {
                    reason,
                    message: rejection.message.clone(),
                    generation,
                    since: syncer.clock.unix_nanos(),
                };
                if allocations.set_pending(pod_uid, Some(pending)) {
                    if rejection.obstacle == Obstacle::Infeasible {
                        let detail = refusal.map_or(rejection.reason.as_str(), |r| r.detail);
                        resize::record_infeasible(detail, pod, &granted);
                    }
                    let prefix = format!("Pod resize {}", rejection.reason);
                    syncer.events.record(
                        &object,
                        WARNING,
                        event,
                        resize::event_message(&prefix, pod, generation, &rejection.message),
                    );
                }
                if rejection.obstacle == Obstacle::Shortage && publish::is_evaluated(pod) {
                    allocations.refute_evaluation(pod_uid);
                    if let Some(handle) = self.workers.get(pod_uid) {
                        handle.poke.notify_one();
                    }
                }
            }
        }
    }

    /// Tries the resource changes that were put off again: first those that ask for no
    /// more than before, then by priority, pods that may have made the room by preemption
    /// before those that never do, guaranteed pods first, the longest wait first.
    async fn retry_pending(&self) {
        let allocations = &self.shared.syncer.allocations;
        let mut waiting: Vec<(Arc<Pod>, i64)> = allocations
            .pending_pods()
            .into_iter()
            .filter_map(|pod_uid| {
                let pending = allocations.pending(&pod_uid);
                let since = pending.filter(|p| p.reason != INFEASIBLE)?.since;
                match &*self.workers.get(&pod_uid)?.updates.borrow() {
                    PodUpdate::Present(pod) => Some((pod.clone(), since)),
                    PodUpdate::Removed(_) => None,
                }
            })
            .collect();
        waiting.sort_by_key(|(pod, since)| {
            let spec = pod.spec.as_ref();
            let priority = spec.and_then(|s| s.priority).unwrap_or(0);
            (
                asks_for_more(pod, &allocations.allocated_pod(pod)),
                std::cmp::Reverse(priority),
                spec.and_then(|s| s.preemption_policy.as_deref()) == Some("Never"),
                qos_class(pod) != QosClass::Guaranteed,
                *since,
            )
        });
        for (pod, _) in waiting {
            self.allocate(&pod).await;
        }
    }

    /// Hands the pod to its worker, or decides on it and gives it one. A panic over it
    /// keeps nothing from the other pods.
    async fn dispatch(&mut self, pod: Arc<Pod>) {
        let handing_over = self.hand_over(pod.clone());
        let handed_over = supervision::contained(TASK, uid(&pod), handing_over).await;
        if handed_over.is_some() {
            return;
        }
        let pod_uid = uid(&pod).to_owned();
        if let Some(handle) = self.workers.get(&pod_uid) {
            // What is new may be that the pod is to end.
            handle.updates.send_replace(PodUpdate::Present(pod));
        } else {
            self.start_later(pod_uid, pod);
        }
    }

    async fn hand_over(&mut self, pod: Arc<Pod>) {
        let seen = Instant::now();
        let pod_uid = uid(&pod).to_owned();
        // A newer version of a pod that waits for a new worker gets that worker now.
        self.restarting.remove(&pod_uid);
        if let Some(handle) = self.workers.get(&pod_uid) {
            if !handle.rejected {
                let warning = match &*handle.updates.borrow() {
                    PodUpdate::Present(old) => {
                        resize::record_volume_requests(old, &pod);
                        declared_features::update_warning(old, &pod)
                    }
                    PodUpdate::Removed(_) => None,
                };
                if let Some(warning) = warning {
                    self.shared.syncer.events.record(
                        &pod_reference(&pod, None),
                        WARNING,
                        "FailedNodeDeclaredFeaturesCheck",
                        warning,
                    );
                }
                self.shared.pods.put(&pod_uid, pod.clone(), &handle.poke);
                self.allocate(&pod).await;
            }
            if let Some(handle) = self.workers.get(&pod_uid) {
                handle.updates.send_replace(PodUpdate::Present(pod));
            }
            return;
        }
        let syncer = self.shared.syncer.clone();
        let allocations = &syncer.allocations;
        let rejection = if is_terminal(&pod) {
            None
        } else {
            // A pod that has waited its time is decided on with the room there is.
            let waited_out = self
                .waiting_for_room
                .get(&pod_uid)
                .is_some_and(|waiting| waiting.until <= Instant::now());
            // A pod met again after a restart is admitted with what it was granted.
            let granted = allocations.allocated_pod(&pod);
            let unsupported = declared_features::admit(extra_resources::used_by(&pod_uid));
            let admission = match unsupported {
                Some(rejection) => Admission::Rejected(rejection),
                None => self.admit_making_room(&granted, !waited_out).await,
            };
            let rejection = match admission {
                Admission::Admitted => None,
                Admission::Rejected(rejection) => Some(rejection),
                Admission::Waiting(grace_seconds) => {
                    self.wait_for_room(pod_uid, pod, grace_seconds);
                    return;
                }
            };
            if rejection.is_none()
                && let Err(error) = allocations.grant_admitted(&pod)
            {
                tracing::warn!(pod = %pod_uid, %error, "granted resources not recorded");
            }
            rejection
        };
        if let Some(rejection) = &rejection {
            self.shared.syncer.events.record(
                &pod_reference(&pod, None),
                WARNING,
                &rejection.reason,
                &*rejection.message,
            );
        }
        self.waiting_for_room.remove(&pod_uid);
        let poke = Arc::new(Notify::new());
        let rejected = rejection.is_some();
        if !rejected {
            self.shared.pods.put(&pod_uid, pod.clone(), &poke);
        }
        let (updates, receiver) = watch::channel(PodUpdate::Present(pod));
        let worker = Worker::new(self.shared.clone(), receiver, poke.clone(), rejection, seen);
        let crashed = pod_uid.clone();
        self.tasks.spawn(async move {
            match supervision::isolated(worker.run()).await {
                Ok(pod_uid) => Finished::Worker(pod_uid),
                Err(error) => {
                    supervision::crashed("pod worker", &crashed, &error);
                    Finished::Crashed(crashed)
                }
            }
        });
        self.workers.insert(
            pod_uid,
            Handle {
                updates,
                poke,
                rejected,
            },
        );
    }

    /// Keeps a critical pod without a worker until the pods stopped for it are gone or
    /// have had their grace periods.
    fn wait_for_room(&mut self, pod_uid: String, pod: Arc<Pod>, grace_seconds: i64) {
        if let Some(waiting) = self.waiting_for_room.get_mut(&pod_uid) {
            waiting.pod = pod;
            return;
        }
        let grace = Duration::from_secs(u64::try_from(grace_seconds).unwrap_or(0));
        let until = Instant::now() + grace + ROOM_MARGIN;
        self.waiting_for_room
            .insert(pod_uid.clone(), WaitingForRoom { pod, until });
        self.tasks.spawn(async move {
            tokio::time::sleep_until(until).await;
            Finished::Room(pod_uid)
        });
    }

    /// Whether the pod is to get a worker that it does not have at the moment.
    fn is_awaited(&self, pod_uid: &str) -> bool {
        self.restarting.contains_key(pod_uid) || self.waiting_for_room.contains_key(pod_uid)
    }

    /// Has the slices removed that belong neither to a pod the node knows nor to one of
    /// `seen`, those the runtime or the node's directories hold.
    fn sweep_slices<'a>(&mut self, seen: impl Iterator<Item = &'a String>) {
        if !self.synced || self.sweeping {
            return;
        }
        let slices = self.shared.syncer.slices.clone();
        let mut orphans = slices.of_pods();
        if orphans.is_empty() {
            return;
        }
        let own = self
            .workers
            .keys()
            .chain(&self.cleaning)
            .chain(self.restarting.keys())
            .chain(self.waiting_for_room.keys());
        let mut known: HashSet<String> = own.map(|uid| spelled(uid)).collect();
        known.extend(seen.map(|uid| spelled(uid)));
        orphans.retain(|slice| !known.contains(&slice.uid));
        if orphans.is_empty() {
            return;
        }
        self.sweeping = true;
        let pods = self.shared.pods.clone();
        self.tasks.spawn(async move {
            let sweep = async move { remove_slices(&slices, &pods, orphans).await };
            if let Err(error) = supervision::isolated(sweep).await {
                supervision::crashed("slice removal", "all pods", &error);
            }
            Finished::Swept
        });
    }

    /// Wakes the workers whose containers changed without an event, and removes pods the
    /// runtime or the node's directories still hold although no pod claims them.
    async fn compare_with_runtime(&mut self) {
        let syncer = self.shared.syncer.clone();
        let listing = async {
            let sandboxes = syncer.runtime.list_pod_sandbox(None).await?;
            let containers = syncer.runtime.list_containers(None).await?;
            Ok::<_, RuntimeError>((sandboxes, containers))
        };
        syncer.health.comparing();
        let listed = listing.await;
        syncer.health.compared(&listed);
        let (sandboxes, containers) = match listed {
            Ok(listed) => listed,
            Err(error) => {
                tracing::warn!(%error, "the runtime does not list its pods and containers");
                return;
            }
        };
        let mut seen: HashMap<String, Vec<(String, i32)>> = HashMap::new();
        for sandbox in sandboxes {
            if let Some(uid) = sandbox.labels.get(POD_UID_LABEL) {
                seen.entry(uid.clone())
                    .or_default()
                    .push((sandbox.id, sandbox.state));
            }
        }
        for container in containers {
            if let Some(uid) = container.labels.get(POD_UID_LABEL) {
                seen.entry(uid.clone())
                    .or_default()
                    .push((container.id, container.state));
            }
        }
        let pods_dir = syncer.config.root_dir.join("pods");
        // What a link leads to may hold the files of others too.
        let is_strange = sys::is_behind_link(&pods_dir);
        let is_of_pod = |name: &str| is_generated_uid(name) && is_pod_dir(&pods_dir.join(name));
        let on_disk = std::fs::read_dir(&pods_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| is_pod_uid(name))
            .filter(|name| !is_strange || is_of_pod(name));
        for uid in on_disk {
            seen.entry(uid).or_default();
        }
        self.sweep_slices(seen.keys());
        for (uid, mut parts) in seen {
            if let Some(handle) = self.workers.get(&uid) {
                parts.sort();
                let mut hasher = DefaultHasher::new();
                parts.hash(&mut hasher);
                let fingerprint = hasher.finish();
                if self.fingerprints.insert(uid, fingerprint) != Some(fingerprint) {
                    handle.poke.notify_one();
                }
            } else if self.synced && !self.is_awaited(&uid) && self.cleaning.insert(uid.clone()) {
                let syncer = syncer.clone();
                self.tasks.spawn(async move {
                    let orphan = uid.clone();
                    let removal = async move { remove_orphan(&syncer, &orphan).await };
                    if let Err(error) = supervision::isolated(removal).await {
                        supervision::crashed("orphan removal", &uid, &error);
                    }
                    Finished::Cleanup(uid)
                });
            }
        }
    }
}

/// Removes slices without a pod, unless their pod has come meanwhile.
async fn remove_slices(slices: &Slices, pods: &PodDirectory, orphans: Vec<PodSlice>) {
    for slice in orphans {
        if pods.has_slice(&slice.uid) {
            continue;
        }
        let removed = slices.remove(&slice.path);
        match crate::metrics::cgroup_operation("destroy", removed).await {
            Ok(()) => tracing::info!(slice = %slice.path.display(), "slice without a pod removed"),
            Err(error) => {
                tracing::warn!(slice = %slice.path.display(), %error, "slice without a pod stays");
                // The others would fare no better.
                if matches!(error, SliceError::Systemd(_)) {
                    return;
                }
            }
        }
    }
}

/// Stops and removes what is left of a pod that is not in the API any more.
async fn remove_orphan<R: Runtime>(syncer: &Arc<Syncer<R>>, pod_uid: &str) {
    let Ok(status) = runtime_pod::fetch(&*syncer.runtime, pod_uid).await else {
        return;
    };
    if let Err(error) = syncer
        .kill_pod(None, &status, Some(ORPHAN_GRACE_SECONDS))
        .await
    {
        tracing::warn!(pod = pod_uid, %error, "stopping orphaned pod failed");
        return;
    }
    let Ok(status) = runtime_pod::fetch(&*syncer.runtime, pod_uid).await else {
        return;
    };
    tracing::info!(pod = pod_uid, "removing orphaned pod");
    syncer.remove_pod(pod_uid, &status, None).await;
}
