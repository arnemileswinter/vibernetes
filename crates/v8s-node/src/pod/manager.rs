//! Feeds the pod workers: pods bound to this node from the API, container events from
//! the runtime, and a periodic comparison of the two that also clears away what no pod
//! claims any more.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, Pod};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use v8s_api::client::{ListWatch, ListWatchEvent, ListWatchOptions, Object};
use v8s_api::ident::{ResourceRef, ResourceScope};

use super::admission::{NodeFacts, Rejection, admit, asks_for_more};
use super::allocation::Pending;
use super::preemption;
use super::resize;
use super::resources::{QosClass, qos_class};
use super::runtime_pod::{self, POD_UID_LABEL, uid};
use super::sync::{ORPHAN_GRACE_SECONDS, Syncer};
use super::worker::{PodUpdate, Shared, Worker};
use crate::api::{NODES, PODS};
use crate::cri::Runtime;
use crate::events::{NORMAL, WARNING, pod_reference};
use crate::supervision;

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
    Reader,
}

pub(crate) struct PodManager<R> {
    shared: Arc<Shared<R>>,
    kernel_release: String,
    workers: HashMap<String, Handle>,
    /// Pods of the runtime that no worker owns and that are being removed.
    cleaning: HashSet<String>,
    /// What the runtime held per pod at the last comparison.
    fingerprints: HashMap<String, u64>,
    /// The pods of this node have been listed at least once.
    synced: bool,
    /// Pods whose worker crashed, waiting for a new one, and how often each crashed.
    restarting: HashMap<String, Arc<Pod>>,
    crashes: HashMap<String, u32>,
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

impl<R: Runtime> PodManager<R> {
    pub(crate) fn new(shared: Arc<Shared<R>>, kernel_release: String) -> Self {
        Self {
            shared,
            kernel_release,
            workers: HashMap::new(),
            cleaning: HashSet::new(),
            fingerprints: HashMap::new(),
            synced: false,
            restarting: HashMap::new(),
            crashes: HashMap::new(),
            tasks: JoinSet::new(),
        }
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
        let connected = Arc::new(AtomicBool::new(false));
        self.tasks.spawn(read_events(
            syncer.runtime.clone(),
            changed,
            connected.clone(),
        ));
        let mut pending_retry = tokio::time::interval(PENDING_RETRY);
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
                        self.retry_pending().await;
                    }
                    Some(ListWatchEvent::Apply(object)) => {
                        self.apply(&object).await;
                        self.retry_pending().await;
                    }
                    Some(ListWatchEvent::Delete(object)) => {
                        self.remove(&object.meta.uid);
                        self.retry_pending().await;
                    }
                    None => return,
                },
                _ = pending_retry.tick() => self.retry_pending().await,
                Some(uid) = events.recv() => {
                    if let Some(handle) = self.workers.get(&uid) {
                        handle.poke.notify_one();
                    }
                }
                Some(finished) = self.tasks.join_next() => match finished {
                    Ok(Finished::Worker(uid)) => {
                        self.shared.view.forget(&uid);
                        self.workers.remove(&uid);
                        self.fingerprints.remove(&uid);
                        self.crashes.remove(&uid);
                        self.retry_pending().await;
                        self.shared.pods.remove(&uid);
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
                    // Without its readers the manager would sit on the pods it knows
                    // for ever; whoever runs it starts everything afresh.
                    Ok(Finished::Reader) => {
                        tracing::error!("a reader of the pod manager ended");
                        return;
                    }
                    Err(error) => {
                        supervision::crashed("pod manager", "a reader or a timer", &error);
                        return;
                    }
                },
                () = tokio::time::sleep(relist) => {
                    crate::metrics::relist(self.compare_with_runtime()).await;
                }
            }
        }
    }

    async fn replace(&mut self, objects: &[Object]) {
        let mut pods: Vec<Arc<Pod>> = objects
            .iter()
            .filter_map(|o| o.decode().ok().map(Arc::new))
            .collect();
        pods.sort_by(|a, b| {
            let created = |p: &Pod| p.metadata.creation_timestamp.as_ref().map(|t| t.0);
            created(a).cmp(&created(b))
        });
        let listed: HashSet<&str> = pods.iter().map(|p| uid(p)).collect();
        let gone: Vec<String> = self
            .workers
            .keys()
            .filter(|uid| !listed.contains(uid.as_str()))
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
    }

    async fn apply(&mut self, object: &Object) {
        match object.decode::<Pod>() {
            Ok(pod) => self.dispatch(Arc::new(pod)).await,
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
        let crashes = self.crashes.entry(pod_uid.clone()).or_insert(0);
        *crashes = crashes.saturating_add(1);
        let pause = supervision::restart_delay(*crashes);
        tracing::error!(pod = %pod_uid, ?pause, "the pod's worker crashed; it gets a new one");
        supervision::restarted("pod worker");
        self.restarting.insert(pod_uid.clone(), pod);
        self.tasks.spawn(async move {
            tokio::time::sleep(pause).await;
            Finished::Restart(pod_uid)
        });
    }

    fn remove(&mut self, pod_uid: &str) {
        if self.restarting.remove(pod_uid).is_some() {
            self.crashes.remove(pod_uid);
            self.shared.view.forget(pod_uid);
            self.shared.pods.remove(pod_uid);
        }
        if let Some(handle) = self.workers.get(pod_uid) {
            let last = handle.updates.borrow().pod().clone();
            handle.updates.send_replace(PodUpdate::Removed(last));
        }
    }

    async fn admit(&self, pod: &Pod) -> Option<Rejection> {
        self.admit_making_room(pod, false).await
    }

    /// Admits the pod; with `make_room`, a critical pod the node lacks resources for is
    /// admitted at the cost of pods that give way to it, which are stopped.
    async fn admit_making_room(&self, pod: &Pod, make_room: bool) -> Option<Rejection> {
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
        let others: Vec<&Pod> = current.iter().map(AsRef::as_ref).collect();
        let facts = NodeFacts {
            node: &node,
            allocatable: &syncer.allocatable,
            allowed_unsafe_sysctls: &syncer.config.allowed_unsafe_sysctls,
            kernel_release: &self.kernel_release,
        };
        let mut admitted = admit(pod, &others, &facts);
        if make_room
            && admitted.is_err()
            && let Some(victims) = preemption::victims(pod, &others, &facts)
        {
            for victim in victims.into_iter().map(|index| others[index]) {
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
                self.shared
                    .pods
                    .terminate(uid(victim), preemption::order(victim));
            }
            admitted = Ok(());
        }
        admitted
            .err()
            .or_else(|| crate::shutdown::admit(&self.shared.alerts))
            .or_else(|| crate::eviction::admit(pod, &self.shared.alerts))
    }

    /// Grants the pod the resources it asks for if they differ from those it holds and
    /// the node has room for them; says so in the pod's conditions if it has not.
    async fn allocate(&self, pod: &Arc<Pod>) {
        let syncer = &self.shared.syncer;
        let allocations = &syncer.allocations;
        let pod_uid = uid(pod);
        if !allocations.has(pod_uid) || is_terminal(pod) {
            return;
        }
        if Arc::ptr_eq(&allocations.allocated_pod(pod), pod) {
            allocations.set_pending(pod_uid, None);
            return;
        }
        let generation = pod.metadata.generation.unwrap_or(0);
        let object = pod_reference(pod, None);
        match self.admit(pod).await {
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
                let pending = Pending {
                    reason: "Deferred",
                    message: rejection.message.clone(),
                    generation,
                    since: syncer.clock.unix_nanos(),
                };
                if allocations.set_pending(pod_uid, Some(pending)) {
                    let prefix = format!("Pod resize {}", rejection.reason);
                    syncer.events.record(
                        &object,
                        WARNING,
                        "ResizeDeferred",
                        resize::event_message(&prefix, pod, generation, &rejection.message),
                    );
                }
            }
        }
    }

    /// Tries the resource changes that found no room again: first those that ask for no
    /// more than before, then by priority, guaranteed pods first, the longest wait first.
    async fn retry_pending(&self) {
        let allocations = &self.shared.syncer.allocations;
        let mut waiting: Vec<(Arc<Pod>, i64)> = allocations
            .pending_pods()
            .into_iter()
            .filter_map(|pod_uid| {
                let since = allocations.pending(&pod_uid)?.since;
                match &*self.workers.get(&pod_uid)?.updates.borrow() {
                    PodUpdate::Present(pod) => Some((pod.clone(), since)),
                    PodUpdate::Removed(_) => None,
                }
            })
            .collect();
        waiting.sort_by_key(|(pod, since)| {
            let priority = pod.spec.as_ref().and_then(|s| s.priority).unwrap_or(0);
            (
                asks_for_more(pod, &allocations.allocated_pod(pod)),
                std::cmp::Reverse(priority),
                qos_class(pod) != QosClass::Guaranteed,
                *since,
            )
        });
        for (pod, _) in waiting {
            self.allocate(&pod).await;
        }
    }

    async fn dispatch(&mut self, pod: Arc<Pod>) {
        let pod_uid = uid(&pod).to_owned();
        // A newer version of a pod that waits for a new worker gets that worker now.
        self.restarting.remove(&pod_uid);
        if let Some(handle) = self.workers.get(&pod_uid) {
            if !handle.rejected {
                self.shared.pods.put(&pod_uid, pod.clone(), &handle.poke);
                self.allocate(&pod).await;
            }
            if let Some(handle) = self.workers.get(&pod_uid) {
                handle.updates.send_replace(PodUpdate::Present(pod));
            }
            return;
        }
        let allocations = &self.shared.syncer.allocations;
        let rejection = if is_terminal(&pod) {
            None
        } else {
            // A pod met again after a restart is admitted with what it was granted.
            let rejection = self
                .admit_making_room(&allocations.allocated_pod(&pod), true)
                .await;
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
        let poke = Arc::new(Notify::new());
        let rejected = rejection.is_some();
        if !rejected {
            self.shared.pods.put(&pod_uid, pod.clone(), &poke);
        }
        let (updates, receiver) = watch::channel(PodUpdate::Present(pod));
        let worker = Worker::new(self.shared.clone(), receiver, poke.clone(), rejection);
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

    /// Wakes the workers whose containers changed without an event, and removes pods the
    /// runtime or the node's directories still hold although no pod claims them.
    async fn compare_with_runtime(&mut self) {
        let syncer = self.shared.syncer.clone();
        let (Ok(sandboxes), Ok(containers)) = (
            syncer.runtime.list_pod_sandbox(None).await,
            syncer.runtime.list_containers(None).await,
        ) else {
            return;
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
        let on_disk = std::fs::read_dir(syncer.config.root_dir.join("pods"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok());
        for uid in on_disk {
            seen.entry(uid).or_default();
        }
        for (uid, mut parts) in seen {
            if let Some(handle) = self.workers.get(&uid) {
                parts.sort();
                let mut hasher = DefaultHasher::new();
                parts.hash(&mut hasher);
                let fingerprint = hasher.finish();
                if self.fingerprints.insert(uid, fingerprint) != Some(fingerprint) {
                    handle.poke.notify_one();
                }
            } else if self.synced && self.cleaning.insert(uid.clone()) {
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
