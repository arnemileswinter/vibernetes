//! Taint eviction: deletes pods from nodes whose `NoExecute` taints they do not tolerate, at
//! once or when the shortest matching `tolerationSeconds` has run out.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{Taint, Toleration};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::{Client, DeleteOptions, Object, WriteOptions};
use v8s_api::contain::contained;
use v8s_api::ident::ResourceRef;
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::framework::resource::{NODES, PODS};
use crate::framework::{
    Clock, Context, EventRecorder, EventType, Informer, Informers, Owner, Shutdown,
};

const COMPONENT: &str = "taint-eviction-controller";

const NO_EXECUTE: &str = "NoExecute";

/// Attempts to delete one pod before giving up on it.
const DELETE_RETRIES: u32 = 5;
const DELETE_RETRY_PAUSE: Duration = Duration::from_millis(10);
/// When an eviction that failed is tried again, unless the pod may stay by then.
const EVICTION_RETRY: Duration = Duration::from_secs(10);

/// Whether the toleration accepts the taint. The numeric comparison operators belong to a
/// feature that is off, so a toleration using them matches nothing.
pub(crate) fn tolerates(toleration: &Toleration, taint: &Taint) -> bool {
    if toleration
        .effect
        .as_deref()
        .is_some_and(|effect| !effect.is_empty() && effect != taint.effect)
    {
        return false;
    }
    if toleration
        .key
        .as_deref()
        .is_some_and(|key| !key.is_empty() && key != taint.key)
    {
        return false;
    }
    match toleration.operator.as_deref() {
        None | Some("" | "Equal") => {
            toleration.value.as_deref().unwrap_or_default()
                == taint.value.as_deref().unwrap_or_default()
        }
        Some("Exists") => true,
        Some(_) => false,
    }
}

fn no_execute(taints: &[Taint]) -> Vec<Taint> {
    taints
        .iter()
        .filter(|taint| taint.effect == NO_EXECUTE)
        .cloned()
        .collect()
}

/// How long a pod may stay on a node with the given `NoExecute` taints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stay {
    Forever,
    /// Evict after this long; zero when a taint is not tolerated at all.
    For(Duration),
}

/// The first toleration matching each taint decides: the shortest of their
/// `tolerationSeconds` is how long the pod stays, none set means forever.
fn stay(taints: &[Taint], tolerations: &[Toleration]) -> Stay {
    let mut shortest: Option<i64> = None;
    for taint in taints {
        let Some(used) = tolerations.iter().find(|t| tolerates(t, taint)) else {
            return Stay::For(Duration::ZERO);
        };
        if let Some(seconds) = used.toleration_seconds {
            if seconds <= 0 {
                return Stay::For(Duration::ZERO);
            }
            shortest = Some(shortest.map_or(seconds, |s| s.min(seconds)));
        }
    }
    match shortest {
        Some(seconds) => Stay::For(Duration::from_secs(seconds.unsigned_abs())),
        None => Stay::Forever,
    }
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    #[serde(default)]
    node_name: Option<String>,
    #[serde(default)]
    tolerations: Option<Vec<Toleration>>,
}

#[derive(Deserialize, Default)]
struct Spec<T> {
    #[serde(default)]
    spec: T,
}

fn pod_spec(pod: &Object) -> PodSpec {
    pod.decode::<Spec<PodSpec>>().unwrap_or_default().spec
}

#[derive(Deserialize, Default)]
struct NodeSpec {
    #[serde(default)]
    taints: Option<Vec<Taint>>,
}

fn node_taints(node: &Object) -> Vec<Taint> {
    let spec = node.decode::<Spec<NodeSpec>>().unwrap_or_default().spec;
    no_execute(&spec.taints.unwrap_or_default())
}

/// Sets the pod's `DisruptionTarget` condition in `pod`. Returns whether that changed it.
pub(crate) fn set_disruption_target(
    pod: &mut Value,
    reason: &str,
    message: &str,
    now: Time,
) -> bool {
    let generation = pod["metadata"]["generation"].as_i64().unwrap_or(0);
    let mut condition = json!({
        "type": "DisruptionTarget",
        "status": "True",
        "reason": reason,
        "message": message,
        "lastTransitionTime": now.to_string(),
    });
    if generation != 0 {
        condition["observedGeneration"] = generation.into();
    }
    if !pod["status"].is_object() {
        pod["status"] = json!({});
    }
    let conditions = &mut pod["status"]["conditions"];
    if !conditions.is_array() {
        *conditions = json!([]);
    }
    let Some(conditions) = conditions.as_array_mut() else {
        return false;
    };
    let Some(old) = conditions
        .iter_mut()
        .find(|c| c["type"] == "DisruptionTarget")
    else {
        conditions.push(condition);
        return true;
    };
    if old["status"] == condition["status"] {
        condition["lastTransitionTime"] = old["lastTransitionTime"].clone();
    }
    let same = ["status", "reason", "message", "observedGeneration"]
        .iter()
        .all(|field| old[*field] == condition[*field]);
    if !same {
        if !old["lastProbeTime"].is_null() {
            condition["lastProbeTime"] = old["lastProbeTime"].clone();
        }
        *old = condition;
    }
    !same
}

struct Scheduled {
    created_at: Instant,
    fire_at: Instant,
}

#[derive(Default)]
struct State {
    /// The `NoExecute` taints of each node that has any.
    tainted: HashMap<Box<str>, Vec<Taint>>,
    /// The pods assigned to each node. One entry per assigned pod.
    by_node: HashMap<Box<str>, BTreeSet<ObjectKey>>,
    /// Pending evictions. One entry per pod at most.
    scheduled: HashMap<ObjectKey, Scheduled>,
    timers: BTreeSet<(Instant, ObjectKey)>,
}

impl State {
    fn cancel(&mut self, pod: &ObjectKey) -> bool {
        match self.scheduled.remove(pod) {
            Some(scheduled) => {
                self.timers.remove(&(scheduled.fire_at, pod.clone()));
                true
            }
            None => false,
        }
    }

    fn schedule(&mut self, pod: ObjectKey, created_at: Instant, fire_at: Instant) {
        self.timers.insert((fire_at, pod.clone()));
        self.scheduled.insert(
            pod,
            Scheduled {
                created_at,
                fire_at,
            },
        );
    }

    fn assign(&mut self, pod: &ObjectKey, old: Option<&str>, new: Option<&str>) {
        if old == new {
            return;
        }
        if let Some(node) = old
            && let Some(pods) = self.by_node.get_mut(node)
        {
            pods.remove(pod);
            if pods.is_empty() {
                self.by_node.remove(node);
            }
        }
        if let Some(node) = new {
            self.by_node
                .entry(node.into())
                .or_default()
                .insert(pod.clone());
        }
    }
}

pub struct TaintEvictionController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    recorder: EventRecorder,
    pods: Arc<Informer>,
    nodes: Arc<Informer>,
    informers: Arc<Informers>,
    state: Mutex<State>,
    /// Tells the loop that the earliest eviction may have changed.
    rescheduled: Notify,
}

impl TaintEvictionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("node-controller"),
            clock: ctx.clock.clone(),
            recorder: ctx.recorder(COMPONENT),
            pods: ctx.informers.informer(&PODS),
            nodes: ctx.informers.informer(&NODES),
            informers: ctx.informers.clone(),
            state: Mutex::default(),
            rescheduled: Notify::new(),
        });
        // Whichever of a node and its pods is seen first, the pod is judged once both are
        // known: a node change looks at the pods assigned to it, a pod change at the taints
        // of its node.
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.nodes.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.node_changed(change);
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.pod_changed(change);
            }
        });
        controller
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Evicts pods as their time on a tainted node runs out, until shutdown.
    pub async fn run(self: Arc<Self>, shutdown: Shutdown) {
        let telling = async {
            tokio::join!(self.pods.wait_synced(), self.nodes.wait_synced());
            self.informers.begin(COMPONENT);
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = self.evict_when_due(shutdown) => {}
            () = telling => {}
        }
    }

    async fn evict_when_due(&self, mut shutdown: Shutdown) {
        loop {
            let next = self.state().timers.first().map(|(fire_at, _)| *fire_at);
            let timer = async {
                match next {
                    Some(fire_at) => tokio::time::sleep_until(fire_at).await,
                    None => std::future::pending().await,
                }
            };
            let fired = tokio::select! {
                () = timer => true,
                () = self.rescheduled.notified() => false,
                _ = shutdown.wait_for(|stop| *stop) => return,
            };
            if !fired {
                continue;
            }
            let due = {
                let mut state = self.state();
                let due = state.timers.pop_first().map(|(_, pod)| pod);
                if let Some(pod) = &due {
                    state.scheduled.remove(pod);
                }
                due
            };
            if let Some(pod) = due {
                self.evict(&pod).await;
            }
        }
    }

    fn record(&self, pod: &ObjectKey, message: &str) {
        let meta = self.pods.get_key(pod).map_or_else(
            || {
                Arc::new(ObjectMeta {
                    namespace: pod.namespace.clone(),
                    name: pod.name.clone(),
                    ..ObjectMeta::default()
                })
            },
            |pod| pod.meta,
        );
        let regarding = Owner {
            resource: &PODS,
            api_version: "v1",
            kind: "Pod",
            meta: &meta,
        };
        self.recorder.event(
            &regarding,
            EventType::Normal,
            "TaintManagerEviction",
            format!("{message} {pod}"),
        );
    }

    fn cancel(&self, state: &mut State, pod: &ObjectKey) {
        if state.cancel(pod) {
            self.record(pod, "Cancelling deletion of Pod");
        }
    }

    fn node_changed(&self, change: &Change<ObjectKey>) {
        let mut state = self.state();
        let (name, taints) = match change {
            Change::Deleted { key, .. } => {
                state.tainted.remove(&key.name);
                return;
            }
            Change::Added { key, new } => (&key.name, node_taints(new)),
            Change::Updated { key, old, new } => {
                let taints = node_taints(new);
                if node_taints(old) == taints {
                    return;
                }
                (&key.name, taints)
            }
        };
        if taints.is_empty() {
            state.tainted.remove(name);
        } else {
            state.tainted.insert(name.clone(), taints.clone());
        }
        let assigned: Vec<ObjectKey> = state
            .by_node
            .get(name)
            .map(|pods| pods.iter().cloned().collect())
            .unwrap_or_default();
        if taints.is_empty() {
            for pod in &assigned {
                self.cancel(&mut state, pod);
            }
            return;
        }
        let now = Instant::now();
        for key in assigned {
            if let Some(pod) = self.pods.get_key(&key) {
                let tolerations = pod_spec(&pod).tolerations.unwrap_or_default();
                self.judge(&mut state, key, &tolerations, &taints, now);
            }
        }
    }

    fn pod_changed(&self, change: &Change<ObjectKey>) {
        let (key, old, new) = match change {
            Change::Added { key, new } => (key, None, Some(pod_spec(new))),
            Change::Updated { key, old, new } => (key, Some(pod_spec(old)), Some(pod_spec(new))),
            Change::Deleted { key, old } => (key, Some(pod_spec(old)), None),
        };
        let node_of = |spec: &Option<PodSpec>| {
            spec.as_ref()
                .and_then(|s| s.node_name.clone())
                .filter(|n| !n.is_empty())
        };
        let (old_node, new_node) = (node_of(&old), node_of(&new));
        let mut state = self.state();
        state.assign(key, old_node.as_deref(), new_node.as_deref());
        let Some(new) = new else {
            self.cancel(&mut state, key);
            return;
        };
        if old.is_some_and(|old| old == new) {
            return;
        }
        let Some(node) = new_node else {
            return;
        };
        let Some(taints) = state.tainted.get(node.as_str()).cloned() else {
            return;
        };
        let tolerations = new.tolerations.unwrap_or_default();
        self.judge(
            &mut state,
            key.clone(),
            &tolerations,
            &taints,
            Instant::now(),
        );
    }

    /// Decides the fate of one pod on a node with `taints`, which is not empty.
    fn judge(
        &self,
        state: &mut State,
        pod: ObjectKey,
        tolerations: &[Toleration],
        taints: &[Taint],
        now: Instant,
    ) {
        match stay(taints, tolerations) {
            Stay::Forever => self.cancel(state, &pod),
            Stay::For(Duration::ZERO) => {
                self.cancel(state, &pod);
                state.schedule(pod, now, now);
            }
            Stay::For(time) => {
                let mut created_at = now;
                if let Some(scheduled) = state.scheduled.get(&pod) {
                    // An eviction already under way is never postponed.
                    if scheduled.created_at < now {
                        return;
                    }
                    created_at = scheduled.created_at;
                    self.cancel(state, &pod);
                }
                // A stay longer than the clock can tell is one without end.
                if let Some(due) = now.checked_add(time) {
                    state.schedule(pod, created_at, due);
                }
            }
        }
        self.rescheduled.notify_one();
    }

    async fn evict(&self, pod: &ObjectKey) {
        self.record(pod, "Marking for deletion Pod");
        let mut failure = None;
        for _ in 0..DELETE_RETRIES {
            let deleted = contained(self.mark_and_delete(pod)).await;
            match deleted.unwrap_or_else(|panicked| Err(Status::internal_error(panicked))) {
                Ok(()) => return,
                Err(status) if status.is_not_found() => return,
                Err(status) => failure = Some(status),
            }
            tokio::time::sleep(DELETE_RETRY_PAUSE).await;
        }
        if let Some(error) = failure {
            tracing::warn!(%pod, %error, "taint eviction failed");
            let Some(spec) = self.pods.get_key(pod).map(|pod| pod_spec(&pod)) else {
                return;
            };
            let mut state = self.state();
            let node = spec.node_name.unwrap_or_default();
            let has_to_go = state.tainted.get(node.as_str()).is_some_and(|taints| {
                let tolerations = spec.tolerations.unwrap_or_default();
                !matches!(stay(taints, &tolerations), Stay::Forever)
            });
            if has_to_go && !state.scheduled.contains_key(pod) {
                let now = Instant::now();
                state.schedule(pod.clone(), now, now + EVICTION_RETRY);
            }
        }
    }

    async fn mark_and_delete(&self, pod: &ObjectKey) -> Result<(), Status> {
        let target = ResourceRef::namespaced(PODS.clone(), &*pod.namespace, &*pod.name);
        let current = self.client.get(&target).await?;
        let mut value: Value = current
            .decode()
            .map_err(|e| Status::internal_error(format_args!("decoding pod: {e}")))?;
        if set_disruption_target(
            &mut value,
            "DeletionByTaintManager",
            "Taint manager: deleting due to NoExecute taint",
            Time::from_unix(self.clock.now().as_second()),
        ) {
            let body = serde_json::to_vec(&value)
                .map_err(|e| Status::internal_error(format_args!("encoding pod: {e}")))?;
            self.client
                .update(
                    &target.clone().subresource("status"),
                    Bytes::from(body),
                    &WriteOptions::default(),
                )
                .await?;
        }
        self.client
            .delete(&target, &DeleteOptions::default())
            .await
            .map(drop)
    }
}

#[cfg(test)]
mod tests;
