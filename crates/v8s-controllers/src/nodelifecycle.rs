//! Node lifecycle: turns node conditions into taints, declares nodes whose kubelet stopped
//! renewing its lease unreachable, and marks the pods of such nodes not ready.
//!
//! All nodes form one zone: the protections against evicting from a cluster that has lost
//! most of its nodes apply to the cluster as a whole.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{NodeCondition, PodCondition, Taint};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, Time as MetaTime};
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::{Client, Object, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::framework::resource::{NODES, PODS};
use crate::framework::{Clock, Context, EventRecorder, EventType, Informer, Owner, Shutdown};

static LEASES: GroupVersionResource =
    GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");
const COMPONENT: &str = "node-controller";
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

const NOT_READY: &str = "node.kubernetes.io/not-ready";
const UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const UNSCHEDULABLE: &str = "node.kubernetes.io/unschedulable";
const NO_SCHEDULE: &str = "NoSchedule";
const NO_EXECUTE: &str = "NoExecute";

const EXCLUDE_DISRUPTION_LABEL: &str = "node.kubernetes.io/exclude-disruption";

/// Labels kept equal to their stable successors.
const MIRRORED_LABELS: [(&str, &str); 2] = [
    ("kubernetes.io/os", "beta.kubernetes.io/os"),
    ("kubernetes.io/arch", "beta.kubernetes.io/arch"),
];

/// The conditions a silent kubelet can no longer vouch for.
const KUBELET_CONDITIONS: [&str; 4] = ["Ready", "MemoryPressure", "DiskPressure", "PIDPressure"];

const TAINT_RETRIES: u32 = 5;
const TAINT_RETRY_PAUSE: Duration = Duration::from_millis(100);
/// How soon a node is looked at again when it could not be tainted.
const TAINTER_RETRY: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NodeLifecycleConfig {
    pub monitor_period: Duration,
    /// How long a node may go without a sign of life before it is declared unreachable.
    pub monitor_grace: Duration,
    /// The same for a node that has never reported a status.
    pub startup_grace: Duration,
    /// Nodes per second that get a `NoExecute` taint while the cluster is healthy.
    pub eviction_rate: f32,
    /// The rate while a large part of a big cluster is unhealthy.
    pub secondary_eviction_rate: f32,
    /// Clusters up to this size stop tainting altogether while largely unhealthy.
    pub large_cluster_threshold: usize,
    /// The fraction of not ready nodes, of at least three, that makes the cluster unhealthy.
    pub unhealthy_threshold: f32,
}

impl Default for NodeLifecycleConfig {
    fn default() -> Self {
        Self {
            monitor_period: Duration::from_secs(5),
            monitor_grace: Duration::from_secs(50),
            startup_grace: Duration::from_secs(60),
            eviction_rate: 0.1,
            secondary_eviction_rate: 0.01,
            large_cluster_threshold: 50,
            unhealthy_threshold: 0.55,
        }
    }
}

/// The `NoSchedule` taint a condition in the given state stands for.
fn condition_taint(type_: &str, status: &str) -> Option<&'static str> {
    Some(match (type_, status) {
        ("Ready", "False") => NOT_READY,
        ("Ready", "Unknown") => UNREACHABLE,
        ("MemoryPressure", "True") => "node.kubernetes.io/memory-pressure",
        ("DiskPressure", "True") => "node.kubernetes.io/disk-pressure",
        ("NetworkUnavailable", "True") => "node.kubernetes.io/network-unavailable",
        ("PIDPressure", "True") => "node.kubernetes.io/pid-pressure",
        _ => return None,
    })
}

fn is_condition_taint(key: &str) -> bool {
    matches!(
        key,
        NOT_READY
            | UNREACHABLE
            | UNSCHEDULABLE
            | "node.kubernetes.io/memory-pressure"
            | "node.kubernetes.io/disk-pressure"
            | "node.kubernetes.io/network-unavailable"
            | "node.kubernetes.io/pid-pressure"
    )
}

/// The `NoSchedule` taint keys to add to and remove from a node so that they mirror its
/// conditions and `spec.unschedulable`.
fn no_schedule_changes(node: &NodeView) -> (Vec<&'static str>, Vec<String>) {
    let mut wanted: Vec<&'static str> = node
        .status
        .conditions
        .iter()
        .filter_map(|c| condition_taint(&c.type_, &c.status))
        .collect();
    if node.spec.unschedulable {
        wanted.push(UNSCHEDULABLE);
    }
    let present: Vec<&str> = node
        .spec
        .taints
        .iter()
        .filter(|t| t.effect == NO_SCHEDULE && is_condition_taint(&t.key))
        .map(|t| t.key.as_str())
        .collect();
    let mut add = Vec::new();
    for key in &wanted {
        if !present.contains(key) && !add.contains(key) {
            add.push(*key);
        }
    }
    let mut remove = Vec::new();
    for key in present {
        if !wanted.contains(&key) && !remove.iter().any(|r| r == key) {
            remove.push(key.to_owned());
        }
    }
    (add, remove)
}

fn label_changes(labels: &v8s_api::meta::StringMap) -> Vec<(&'static str, String)> {
    MIRRORED_LABELS
        .iter()
        .filter_map(|(stable, legacy)| {
            let value = labels.get(stable)?;
            (labels.get(legacy) != Some(value)).then(|| (*legacy, value.to_owned()))
        })
        .collect()
}

#[derive(Deserialize, Default)]
struct NodeSpec {
    #[serde(default, deserialize_with = "nullable")]
    taints: Vec<Taint>,
    #[serde(default, deserialize_with = "nullable")]
    unschedulable: bool,
}

#[derive(Deserialize, Default)]
struct NodeStatus {
    #[serde(default, deserialize_with = "nullable")]
    conditions: Vec<NodeCondition>,
}

#[derive(Deserialize, Default)]
struct NodeView {
    #[serde(default)]
    spec: NodeSpec,
    #[serde(default)]
    status: NodeStatus,
}

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

impl NodeView {
    fn of(node: &Object) -> Self {
        node.decode().unwrap_or_default()
    }

    fn ready(&self) -> Option<&NodeCondition> {
        self.status.conditions.iter().find(|c| c.type_ == "Ready")
    }

    fn has_taint(&self, key: &str, effect: &str) -> bool {
        self.spec
            .taints
            .iter()
            .any(|t| t.key == key && t.effect == effect)
    }
}

fn meta_time(time: Time) -> MetaTime {
    MetaTime(Timestamp::from_second(time.unix()).unwrap_or(Timestamp::UNIX_EPOCH))
}

/// What the controller remembers of a node between two looks at it.
#[derive(Debug, Clone, PartialEq)]
struct Health {
    /// When the node last gave a sign of life, as far as this controller saw.
    probe: Time,
    ready: Option<NodeCondition>,
    lease_renewed: Option<Timestamp>,
}

#[derive(Debug, PartialEq)]
struct Probe {
    health: Health,
    /// The node's `Ready` condition, or what stands in for it while there is none.
    observed: NodeCondition,
    /// The node has been silent for longer than its grace period.
    silent: bool,
}

/// Compares a node with what was remembered of it. A changed heartbeat or a renewed lease is
/// a sign of life.
fn probe(
    saved: Option<Health>,
    ready: Option<&NodeCondition>,
    created: Time,
    lease_renewed: Option<Timestamp>,
    now: Time,
    config: &NodeLifecycleConfig,
) -> Probe {
    let saved_lease = saved.as_ref().and_then(|h| h.lease_renewed);
    let fresh = |ready: Option<&NodeCondition>, probe| Health {
        probe,
        ready: ready.cloned(),
        lease_renewed: None,
    };
    let (observed, grace, mut health) = match ready {
        None => {
            let observed = NodeCondition {
                type_: "Ready".to_owned(),
                status: "Unknown".to_owned(),
                last_heartbeat_time: Some(meta_time(created)),
                last_transition_time: Some(meta_time(created)),
                ..NodeCondition::default()
            };
            let health = match saved {
                Some(saved) => Health {
                    ready: None,
                    ..saved
                },
                None => fresh(None, created),
            };
            (observed, config.startup_grace, health)
        }
        Some(ready) => {
            let health = match saved {
                None => fresh(Some(ready), now),
                Some(saved) => match &saved.ready {
                    None => fresh(Some(ready), now),
                    Some(known) if known.last_heartbeat_time != ready.last_heartbeat_time => {
                        fresh(Some(ready), now)
                    }
                    Some(_) => saved,
                },
            };
            (ready.clone(), config.monitor_grace, health)
        }
    };
    if let Some(renewed) = lease_renewed
        && saved_lease.is_none_or(|saved| saved < renewed)
    {
        health.lease_renewed = Some(renewed);
        health.probe = now;
    }
    let grace = i64::try_from(grace.as_secs()).unwrap_or(i64::MAX);
    let silent = now.unix() > health.probe.unix().saturating_add(grace);
    Probe {
        health,
        observed,
        silent,
    }
}

/// Sets the conditions only a kubelet can vouch for to `Unknown` in a node's JSON.
fn mark_unknown(node: &mut Value, created: Time, now: Time) {
    if !node["status"].is_object() {
        node["status"] = json!({});
    }
    let conditions = &mut node["status"]["conditions"];
    if !conditions.is_array() {
        *conditions = json!([]);
    }
    let Some(conditions) = conditions.as_array_mut() else {
        return;
    };
    for type_ in KUBELET_CONDITIONS {
        match conditions.iter_mut().find(|c| c["type"] == type_) {
            None => conditions.push(json!({
                "type": type_,
                "status": "Unknown",
                "reason": "NodeStatusNeverUpdated",
                "message": "Kubelet never posted node status.",
                "lastHeartbeatTime": created.to_string(),
                "lastTransitionTime": now.to_string(),
            })),
            Some(condition) if condition["status"] != "Unknown" => {
                condition["status"] = "Unknown".into();
                condition["reason"] = "NodeStatusUnknown".into();
                condition["message"] = "Kubelet stopped posting node status.".into();
                condition["lastTransitionTime"] = now.to_string().into();
            }
            Some(_) => {}
        }
    }
}

/// How the share of not ready nodes limits tainting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disruption {
    Initial,
    Normal,
    Partial,
    Full,
}

/// `ready` holds, per node, whether its `Ready` condition is true.
fn disruption(ready: &[bool], unhealthy_threshold: f32) -> Disruption {
    let ready_nodes = ready.iter().filter(|r| **r).count();
    let not_ready = ready.len() - ready_nodes;
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts are far below the precision of f32"
    )]
    let share = not_ready as f32 / ready.len().max(1) as f32;
    if ready_nodes == 0 && not_ready > 0 {
        Disruption::Full
    } else if not_ready > 2 && share >= unhealthy_threshold {
        Disruption::Partial
    } else {
        Disruption::Normal
    }
}

/// One token at a time, refilled at a fixed rate; a rate of zero never grants any.
#[derive(Debug)]
struct Limiter {
    qps: f32,
    /// When the next token is there.
    ready_at: Instant,
}

impl Limiter {
    fn new(qps: f32, now: Instant) -> Self {
        Self { qps, ready_at: now }
    }

    fn ready_at(&self) -> Option<Instant> {
        (self.qps > 0.0).then_some(self.ready_at)
    }

    fn try_accept(&mut self, now: Instant) -> bool {
        if self.qps <= 0.0 || now < self.ready_at {
            return false;
        }
        self.ready_at = now + Duration::from_secs_f32(1.0 / self.qps);
        true
    }

    /// Changes the rate. A limiter that had no token to give does not gain one by this.
    fn swap(&mut self, qps: f32, now: Instant) {
        #[expect(
            clippy::float_cmp,
            reason = "rates are configured values, compared for identity"
        )]
        if self.qps == qps {
            return;
        }
        let exhausted = self.qps <= 0.0 || now < self.ready_at;
        *self = Self::new(qps, now);
        if exhausted {
            self.try_accept(now);
        }
    }
}

/// The nodes waiting for their `NoExecute` taint, served at the limiter's rate. A node that
/// was served stays known until it is removed, so that it is not queued twice.
#[derive(Debug)]
struct Tainter {
    limiter: Limiter,
    known: HashSet<Box<str>>,
    waiting: Vec<(Instant, Box<str>)>,
}

impl Tainter {
    fn new(qps: f32, now: Instant) -> Self {
        Self {
            limiter: Limiter::new(qps, now),
            known: HashSet::new(),
            waiting: Vec::new(),
        }
    }

    fn add(&mut self, node: &str, now: Instant) -> bool {
        if !self.known.insert(node.into()) {
            return false;
        }
        self.waiting.push((now, node.into()));
        true
    }

    fn remove(&mut self, node: &str) -> bool {
        self.waiting.retain(|(_, waiting)| &**waiting != node);
        self.known.remove(node)
    }

    fn head(&self) -> Option<usize> {
        (0..self.waiting.len()).min_by_key(|i| self.waiting[*i].0)
    }

    /// When the next node can be served, if any is waiting and the limiter ever grants.
    fn due(&self) -> Option<Instant> {
        let (process_at, _) = &self.waiting[self.head()?];
        Some((*process_at).max(self.limiter.ready_at()?))
    }

    /// The next node to serve now, if one is due and the limiter grants it.
    fn next(&mut self, now: Instant) -> Option<Box<str>> {
        let head = self.head()?;
        if self.waiting[head].0 > now || !self.limiter.try_accept(now) {
            return None;
        }
        Some(self.waiting.remove(head).1)
    }

    fn retry(&mut self, node: Box<str>, at: Instant) {
        self.waiting.push((at, node));
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    #[serde(default)]
    node_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct PodStatus {
    #[serde(default, deserialize_with = "nullable")]
    conditions: Vec<PodCondition>,
}

#[derive(Deserialize, Default)]
struct PodView {
    #[serde(default)]
    spec: PodSpec,
    #[serde(default)]
    status: PodStatus,
}

fn pod_node(pod: &Object) -> Option<String> {
    pod.decode::<PodView>()
        .unwrap_or_default()
        .spec
        .node_name
        .filter(|node| !node.is_empty())
}

/// Whether the pod claims to be ready, which a pod on a dead node must not.
fn claims_ready(pod: &Object) -> bool {
    pod.decode::<PodView>()
        .unwrap_or_default()
        .status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status != "False")
}

/// Sets the pod's `Ready` condition to false in its JSON. Returns whether that changed it.
fn mark_not_ready(pod: &mut Value, now: Time) -> bool {
    let Some(conditions) = pod["status"]["conditions"].as_array_mut() else {
        return false;
    };
    match conditions.iter_mut().find(|c| c["type"] == "Ready") {
        Some(ready) if ready["status"] != "False" => {
            ready["status"] = "False".into();
            ready["lastTransitionTime"] = now.to_string().into();
            true
        }
        _ => false,
    }
}

/// The node's taints with `add` put in place of whatever has the same key and effect, and
/// `remove` taken out. `None` when that changes nothing.
fn swapped_taints(current: &[Value], add: &[Value], remove: &[(&str, &str)]) -> Option<Vec<Value>> {
    let same =
        |taint: &Value, key: &str, effect: &str| taint["key"] == key && taint["effect"] == effect;
    let mut taints = current.to_vec();
    for new in add {
        let (key, effect) = (
            new["key"].as_str().unwrap_or_default(),
            new["effect"].as_str().unwrap_or_default(),
        );
        match taints.iter_mut().find(|t| same(t, key, effect)) {
            Some(old) => *old = new.clone(),
            None => taints.push(new.clone()),
        }
    }
    taints.retain(|t| !remove.iter().any(|(key, effect)| same(t, key, effect)));
    (taints != current).then_some(taints)
}

#[derive(Default)]
struct State {
    known: HashSet<Box<str>>,
    health: HashMap<Box<str>, Health>,
    /// Nodes whose pods still have to be marked not ready.
    retry: HashSet<Box<str>>,
}

/// What the caches have reported and the loop has not looked at yet, plus the index the
/// reports keep current. Every set holds a node or pod at most once.
#[derive(Default)]
struct Inbox {
    changed_nodes: BTreeSet<Box<str>>,
    removed_nodes: BTreeSet<Box<str>>,
    /// Pods newly assigned to a node.
    landed_pods: BTreeSet<ObjectKey>,
    /// The pods assigned to each node. One entry per assigned pod.
    by_node: HashMap<Box<str>, BTreeSet<ObjectKey>>,
}

pub struct NodeLifecycleController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    recorder: EventRecorder,
    nodes: Arc<Informer>,
    pods: Arc<Informer>,
    leases: Arc<Informer>,
    config: NodeLifecycleConfig,
    inbox: Mutex<Inbox>,
    reported: Notify,
}

impl NodeLifecycleController {
    #[must_use]
    pub fn new(ctx: &Context, config: NodeLifecycleConfig) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("node-controller"),
            clock: ctx.clock.clone(),
            recorder: ctx.recorder(COMPONENT),
            nodes: ctx.informers.informer(&NODES),
            pods: ctx.informers.informer(&PODS),
            leases: ctx.informers.informer(&LEASES),
            config,
            inbox: Mutex::default(),
            reported: Notify::new(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.nodes.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_node_change(change);
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_pod_change(change);
            }
        });
        controller
    }

    fn inbox(&self) -> MutexGuard<'_, Inbox> {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Time {
        Time::from_unix(self.clock.now().as_second())
    }

    fn on_node_change(&self, change: &Change<ObjectKey>) {
        let mut inbox = self.inbox();
        match change {
            Change::Added { key, .. } | Change::Updated { key, .. } => {
                inbox.changed_nodes.insert(key.name.clone());
            }
            Change::Deleted { key, .. } => {
                inbox.changed_nodes.remove(&key.name);
                inbox.removed_nodes.insert(key.name.clone());
            }
        }
        drop(inbox);
        self.reported.notify_one();
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        let (key, old, new) = match change {
            Change::Added { key, new } => (key, None, pod_node(new)),
            Change::Updated { key, old, new } => (key, pod_node(old), pod_node(new)),
            Change::Deleted { key, old } => (key, pod_node(old), None),
        };
        if old == new {
            return;
        }
        let mut inbox = self.inbox();
        if let Some(old) = &old
            && let Some(pods) = inbox.by_node.get_mut(old.as_str())
        {
            pods.remove(key);
            if pods.is_empty() {
                inbox.by_node.remove(old.as_str());
            }
        }
        match new {
            Some(node) => {
                inbox
                    .by_node
                    .entry(node.as_str().into())
                    .or_default()
                    .insert(key.clone());
                inbox.landed_pods.insert(key.clone());
            }
            None => {
                inbox.landed_pods.remove(key);
                return;
            }
        }
        drop(inbox);
        self.reported.notify_one();
    }

    /// Watches over the nodes until shutdown.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        let deciding = async {
            tokio::join!(
                self.nodes.wait_synced(),
                self.pods.wait_synced(),
                self.leases.wait_synced()
            );
            let mut state = State::default();
            let mut tainter = Tainter::new(self.config.eviction_rate, Instant::now());
            let mut zone = Disruption::Initial;
            let mut tick = tokio::time::interval(self.config.monitor_period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let due = tainter.due();
                let tainting = async {
                    match due {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    () = self.reported.notified() => self.take_in(&mut state).await,
                    _ = tick.tick() => self.monitor(&mut state, &mut tainter, &mut zone).await,
                    () = tainting => self.taint_next(&mut tainter).await,
                }
            }
        };
        tokio::select! {
            () = deciding => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
    }

    fn record(&self, node: &ObjectMeta, reason: &str, message: String) {
        let regarding = Owner {
            resource: &NODES,
            api_version: "v1",
            kind: "Node",
            meta: node,
        };
        self.recorder
            .event(&regarding, EventType::Normal, reason, message);
    }

    /// Acts on what the caches reported since the last look.
    async fn take_in(&self, state: &mut State) {
        let (removed, changed, landed) = {
            let mut inbox = self.inbox();
            (
                std::mem::take(&mut inbox.removed_nodes),
                std::mem::take(&mut inbox.changed_nodes),
                std::mem::take(&mut inbox.landed_pods),
            )
        };
        for name in removed {
            state.retry.remove(&name);
        }
        for name in changed {
            self.node_changed(&name).await;
        }
        for pod in landed {
            self.pod_landed(state, &pod).await;
        }
    }

    async fn node_changed(&self, name: &str) {
        let Some(node) = self.nodes.get("", name) else {
            return;
        };
        let (add, remove) = no_schedule_changes(&NodeView::of(&node));
        if !add.is_empty() || !remove.is_empty() {
            let remove: Vec<(&str, &str)> = remove
                .iter()
                .map(|key| (key.as_str(), NO_SCHEDULE))
                .collect();
            let add: Vec<(&str, &str)> = add.iter().map(|key| (*key, NO_SCHEDULE)).collect();
            if let Err(error) = self.swap_taints(name, &add, &remove).await {
                tracing::warn!(node = name, %error, "updating condition taints");
            }
        }
        let labels = label_changes(&node.meta.labels);
        if !labels.is_empty() {
            let labels: serde_json::Map<String, Value> = labels
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value.into()))
                .collect();
            let patch = json!({"metadata": {"labels": labels}});
            let result = self
                .client
                .patch(
                    &ResourceRef::cluster(NODES.clone(), name),
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await;
            if let Err(error) = result {
                tracing::warn!(node = name, %error, "reconciling node labels");
            }
        }
    }

    /// A pod that lands on a node already known to be down must not look ready.
    async fn pod_landed(&self, state: &State, key: &ObjectKey) {
        let Some(pod) = self.pods.get_key(key) else {
            return;
        };
        let Some(node) = pod_node(&pod) else {
            return;
        };
        let down = state
            .health
            .get(node.as_str())
            .and_then(|health| health.ready.as_ref())
            .is_some_and(|ready| ready.status != "True");
        if down
            && self.nodes.get("", &node).is_some()
            && let Err(error) = self.mark_pods_not_ready(std::slice::from_ref(&pod)).await
        {
            tracing::warn!(pod = %key, %error, "marking pod not ready");
        }
    }

    async fn monitor(&self, state: &mut State, tainter: &mut Tainter, zone: &mut Disruption) {
        let nodes = self.nodes.list();
        let present: HashSet<&str> = nodes.iter().map(|n| &*n.meta.name).collect();
        let removed: Vec<Box<str>> = state
            .known
            .iter()
            .filter(|name| !present.contains(&***name))
            .cloned()
            .collect();
        for name in removed {
            let gone = ObjectMeta {
                name: name.clone(),
                ..ObjectMeta::default()
            };
            self.record(
                &gone,
                "RemovingNode",
                format!("Node {name} event: Removing Node {name} from Controller"),
            );
            state.known.remove(&name);
            state.health.remove(&name);
            tainter.remove(&name);
        }

        let mut zone_ready = Vec::new();
        for node in &nodes {
            let name = &*node.meta.name;
            if state.known.insert(name.into()) {
                self.record(
                    &node.meta,
                    "RegisteredNode",
                    format!("Node {name} event: Registered Node {name} in Controller"),
                );
                self.mark_reachable(tainter, node).await;
            }
            let Some((observed, current)) = self.update_health(state, node).await else {
                continue;
            };
            if !node.meta.labels.contains_key(EXCLUDE_DISRUPTION_LABEL) {
                zone_ready.push(current.as_ref().is_some_and(|c| c.status == "True"));
            }
            let Some(current) = current else {
                state.retry.remove(name);
                continue;
            };
            self.taint_by_readiness(tainter, node, &current.status)
                .await;
            let went_down = current.status != "True" && observed.status == "True";
            if went_down {
                self.record(
                    &node.meta,
                    "NodeNotReady",
                    format!("Node {name} status is now: NodeNotReady"),
                );
            }
            if went_down || (state.retry.contains(name) && observed.status != "True") {
                let assigned: Vec<ObjectKey> = self
                    .inbox()
                    .by_node
                    .get(name)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                let pods: Vec<Object> = assigned
                    .iter()
                    .filter_map(|key| self.pods.get_key(key))
                    .collect();
                if let Err(error) = self.mark_pods_not_ready(&pods).await {
                    tracing::warn!(node = name, %error, "marking pods not ready; will retry");
                    state.retry.insert(name.into());
                    continue;
                }
            }
            state.retry.remove(name);
        }
        self.handle_disruption(state, tainter, zone, &nodes, &zone_ready)
            .await;
    }

    /// Looks at one node. Returns its `Ready` condition as observed and as it is after this
    /// look, which differ when the node was just declared unreachable. `None` when the node
    /// could not be judged this time.
    async fn update_health(
        &self,
        state: &mut State,
        node: &Object,
    ) -> Option<(NodeCondition, Option<NodeCondition>)> {
        let name = &*node.meta.name;
        let view = NodeView::of(node);
        let created = node.meta.creation_timestamp.unwrap_or(Time::from_unix(0));
        let now = self.now();
        let lease = self
            .leases
            .get(NODE_LEASE_NAMESPACE, name)
            .and_then(|lease| lease_renewed(&lease));
        let saved = state.health.get(name).cloned();
        let mut probed = probe(saved, view.ready(), created, lease, now, &self.config);

        if probed.silent {
            // The lease cache may be behind: the API has the last word before a node is
            // declared unreachable.
            let target = ResourceRef::namespaced(LEASES.clone(), NODE_LEASE_NAMESPACE, name);
            match self.client.get(&target).await {
                Ok(live) => {
                    if let Some(renewed) = lease_renewed(&live)
                        && probed
                            .health
                            .lease_renewed
                            .is_none_or(|seen| seen < renewed)
                    {
                        probed.health.lease_renewed = Some(renewed);
                        probed.health.probe = now;
                        probed.silent = false;
                    }
                }
                Err(status) if status.is_not_found() => {}
                Err(error) => {
                    tracing::warn!(node = name, %error, "looking up lease to verify node");
                    state.health.insert(name.into(), probed.health);
                    return None;
                }
            }
        }
        if !probed.silent {
            state.health.insert(name.into(), probed.health);
            return Some((probed.observed, view.ready().cloned()));
        }

        match self.declare_unknown(name, &view, created, now).await {
            Ok(Some(ready)) => {
                state.health.insert(
                    name.into(),
                    Health {
                        probe: probed.health.probe,
                        ready: Some(ready.clone()),
                        lease_renewed: lease,
                    },
                );
                Some((probed.observed, Some(ready)))
            }
            Ok(None) => {
                state.health.insert(name.into(), probed.health);
                Some((probed.observed, view.ready().cloned()))
            }
            Err(error) => {
                tracing::warn!(node = name, %error, "updating node health");
                state.health.insert(name.into(), probed.health);
                None
            }
        }
    }

    /// Writes the `Unknown` conditions of a silent node. Returns its new `Ready` condition,
    /// or `None` when nothing had to be written.
    async fn declare_unknown(
        &self,
        name: &str,
        seen: &NodeView,
        created: Time,
        now: Time,
    ) -> Result<Option<NodeCondition>, Status> {
        let target = ResourceRef::cluster(NODES.clone(), name);
        let live = self.client.get(&target).await?;
        let live_view = NodeView::of(&live);
        if live_view.ready() != seen.ready() {
            // The node spoke after all; the next look judges what it said.
            return Err(Status::conflict(
                &NODES.group_resource(),
                name,
                "node status changed while it was being judged",
            ));
        }
        let mut value: Value = live
            .decode()
            .map_err(|e| Status::internal_error(format_args!("decoding node: {e}")))?;
        mark_unknown(&mut value, created, now);
        let conditions: Vec<NodeCondition> =
            serde_json::from_value(value["status"]["conditions"].clone())
                .map_err(|e| Status::internal_error(format_args!("decoding conditions: {e}")))?;
        let ready = conditions.into_iter().find(|c| c.type_ == "Ready");
        if ready.as_ref() == live_view.ready() {
            return Ok(None);
        }
        let body = serde_json::to_vec(&value)
            .map_err(|e| Status::internal_error(format_args!("encoding node: {e}")))?;
        self.client
            .update(
                &target.subresource("status"),
                Bytes::from(body),
                &WriteOptions::default(),
            )
            .await?;
        Ok(ready)
    }

    /// Queues a node that is not ready for its `NoExecute` taint, or replaces the taint at
    /// once when it has the one for the other kind of trouble; frees a ready node of both.
    async fn taint_by_readiness(&self, tainter: &mut Tainter, node: &Object, ready: &str) {
        let name = &*node.meta.name;
        let view = NodeView::of(node);
        let (wanted, other) = match ready {
            "False" => (NOT_READY, UNREACHABLE),
            "Unknown" => (UNREACHABLE, NOT_READY),
            _ => {
                self.mark_reachable(tainter, node).await;
                return;
            }
        };
        if view.has_taint(other, NO_EXECUTE) {
            let swapped = self
                .swap_taints(name, &[(wanted, NO_EXECUTE)], &[(other, NO_EXECUTE)])
                .await;
            if let Err(error) = swapped {
                tracing::warn!(node = name, %error, "swapping not-ready and unreachable taints");
            }
            return;
        }
        if !view.has_taint(wanted, NO_EXECUTE) {
            tainter.remove(name);
        }
        tainter.add(name, Instant::now());
    }

    async fn mark_reachable(&self, tainter: &mut Tainter, node: &Object) {
        let name = &*node.meta.name;
        let view = NodeView::of(node);
        let present: Vec<(&str, &str)> = [UNREACHABLE, NOT_READY]
            .into_iter()
            .filter(|key| view.has_taint(key, NO_EXECUTE))
            .map(|key| (key, NO_EXECUTE))
            .collect();
        if !present.is_empty()
            && let Err(error) = self.swap_taints(name, &[], &present).await
        {
            tracing::warn!(node = name, %error, "removing taints from a reachable node");
            return;
        }
        tainter.remove(name);
    }

    async fn taint_next(&self, tainter: &mut Tainter) {
        let now = Instant::now();
        let Some(name) = tainter.next(now) else {
            return;
        };
        // Asked of the API, not the cache, which may not show yet why the node was queued.
        let node = match self
            .client
            .get(&ResourceRef::cluster(NODES.clone(), &*name))
            .await
        {
            Ok(node) => node,
            Err(status) if status.is_not_found() => return,
            Err(error) => {
                tracing::warn!(node = &*name, %error, "reading node to taint");
                tainter.retry(name, now + TAINTER_RETRY);
                return;
            }
        };
        let view = NodeView::of(&node);
        let (wanted, other) = match view.ready().map(|c| c.status.as_str()) {
            Some("False") => (NOT_READY, UNREACHABLE),
            Some("Unknown") => (UNREACHABLE, NOT_READY),
            Some(_) => return,
            None => {
                tainter.retry(name, now + TAINTER_RETRY);
                return;
            }
        };
        let swapped = self
            .swap_taints(&name, &[(wanted, NO_EXECUTE)], &[(other, NO_EXECUTE)])
            .await;
        if let Err(error) = swapped {
            tracing::warn!(node = &*name, %error, "tainting node");
            tainter.retry(name, now);
        }
    }

    async fn handle_disruption(
        &self,
        state: &mut State,
        tainter: &mut Tainter,
        zone: &mut Disruption,
        nodes: &[Object],
        zone_ready: &[bool],
    ) {
        if zone_ready.is_empty() {
            *zone = Disruption::Initial;
            return;
        }
        let new = disruption(zone_ready, self.config.unhealthy_threshold);
        let (is_full, was_full) = (new == Disruption::Full, *zone == Disruption::Full);
        if is_full && was_full {
            return;
        }
        let now = Instant::now();
        if is_full {
            // Nothing answers: more likely this controller is cut off than every node down.
            for node in nodes {
                self.mark_reachable(tainter, node).await;
            }
            tainter.limiter.swap(0.0, now);
            *zone = Disruption::Full;
            return;
        }
        if was_full {
            // Every node gets a full grace period again before it is judged.
            let wall = self.now();
            for health in state.health.values_mut() {
                health.probe = wall;
            }
        }
        if *zone != new {
            let qps = match new {
                Disruption::Partial if zone_ready.len() <= self.config.large_cluster_threshold => {
                    0.0
                }
                Disruption::Partial => self.config.secondary_eviction_rate,
                _ => self.config.eviction_rate,
            };
            tainter.limiter.swap(qps, now);
            *zone = new;
        }
    }

    async fn mark_pods_not_ready(&self, pods: &[Object]) -> Result<(), Status> {
        let mut failure = None;
        for pod in pods.iter().filter(|pod| claims_ready(pod)) {
            match self.mark_pod_not_ready(pod).await {
                Ok(()) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => failure = Some(status),
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn mark_pod_not_ready(&self, pod: &Object) -> Result<(), Status> {
        let target = ResourceRef::namespaced(PODS.clone(), &*pod.meta.namespace, &*pod.meta.name);
        let live = self.client.get(&target).await?;
        let mut value: Value = live
            .decode()
            .map_err(|e| Status::internal_error(format_args!("decoding pod: {e}")))?;
        if !mark_not_ready(&mut value, self.now()) {
            return Ok(());
        }
        let body = serde_json::to_vec(&value)
            .map_err(|e| Status::internal_error(format_args!("encoding pod: {e}")))?;
        self.client
            .update(
                &target.subresource("status"),
                Bytes::from(body),
                &WriteOptions::default(),
            )
            .await?;
        let regarding = Owner {
            resource: &PODS,
            api_version: "v1",
            kind: "Pod",
            meta: &pod.meta,
        };
        self.recorder.event(
            &regarding,
            EventType::Warning,
            "NodeNotReady",
            "Node is not ready",
        );
        Ok(())
    }

    /// Adds and removes taints, each given as key and effect, on the node as the API has it.
    async fn swap_taints(
        &self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<(), Status> {
        let added_at = self.now().to_string();
        let add: Vec<Value> = add
            .iter()
            .map(|(key, effect)| json!({"key": key, "effect": effect, "timeAdded": added_at}))
            .collect();
        let target = ResourceRef::cluster(NODES.clone(), name);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let live = self.client.get(&target).await?;
            let value: Value = live
                .decode()
                .map_err(|e| Status::internal_error(format_args!("decoding node: {e}")))?;
            let current = value["spec"]["taints"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let Some(taints) = swapped_taints(&current, &add, remove) else {
                return Ok(());
            };
            let taints = if taints.is_empty() {
                Value::Null
            } else {
                taints.into()
            };
            let patch = json!({
                "metadata": {"resourceVersion": &*live.meta.resource_version},
                "spec": {"taints": taints},
            });
            match self
                .client
                .patch(
                    &target,
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(status) if status.is_conflict() && attempt < TAINT_RETRIES => {
                    tokio::time::sleep(TAINT_RETRY_PAUSE).await;
                }
                Err(status) => return Err(status),
            }
        }
    }
}

fn lease_renewed(lease: &Object) -> Option<Timestamp> {
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct LeaseSpec {
        #[serde(default)]
        renew_time: Option<MicroTime>,
    }
    #[derive(Deserialize, Default)]
    struct Lease {
        #[serde(default)]
        spec: LeaseSpec,
    }
    let lease: Lease = lease.decode().unwrap_or_default();
    lease.spec.renew_time.map(|time| time.0)
}

#[cfg(test)]
mod tests;
