//! ReplicaSet and ReplicationController: keep `spec.replicas` pods alive and report on them.
//!
//! Both kinds are one controller. They differ in where they live, in the shape of the
//! selector, and in that only a ReplicaSet reports terminating replicas.

use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time};
use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object};
use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::{ObjectMeta, StringMap};
use v8s_api::selector::labels::Selector;

use crate::framework::resource::{PODS, REPLICA_SETS, REPLICATION_CONTROLLERS};
use crate::framework::{
    Clock, Context, Error, Informer, Owner, PodControl, Reconciler, RefManager,
    UidTrackingExpectations, is_controlled_by, is_pod_active, is_pod_available, is_pod_ready,
    is_pod_terminating, next_availability_check, selector, slow_start_batch, sort_for_deletion,
    update_status,
};

/// The most pods created or deleted in one sync.
const BURST_REPLICAS: usize = 500;
const SLOW_START_INITIAL_BATCH: usize = 1;
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    ReplicaSet,
    ReplicationController,
}

impl Kind {
    fn resource(self) -> &'static GroupVersionResource {
        match self {
            Self::ReplicaSet => &REPLICA_SETS,
            Self::ReplicationController => &REPLICATION_CONTROLLERS,
        }
    }

    const fn kind(self) -> &'static str {
        match self {
            Self::ReplicaSet => "ReplicaSet",
            Self::ReplicationController => "ReplicationController",
        }
    }

    const fn api_version(self) -> &'static str {
        match self {
            Self::ReplicaSet => "apps/v1",
            Self::ReplicationController => "v1",
        }
    }

    const fn component(self) -> &'static str {
        match self {
            Self::ReplicaSet => "replicaset-controller",
            Self::ReplicationController => "replication-controller",
        }
    }

    const fn reports_terminating(self) -> bool {
        matches!(self, Self::ReplicaSet)
    }

    fn selector(self, spec: &Spec) -> Result<Selector, Error> {
        match self {
            Self::ReplicaSet => {
                let typed: Option<LabelSelector> = serde_json::from_value(spec.selector.clone())?;
                selector(typed.as_ref())
            }
            Self::ReplicationController => {
                let set: Option<std::collections::BTreeMap<String, String>> =
                    serde_json::from_value(spec.selector.clone())?;
                Ok(set.map_or_else(Selector::nothing, |set| {
                    Selector::from_set(set.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                }))
            }
        }
    }
}

fn one() -> i32 {
    1
}

/// What both kinds have in common.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default = "one")]
    replicas: i32,
    #[serde(default)]
    min_ready_seconds: i32,
    #[serde(default)]
    selector: Value,
    #[serde(default)]
    template: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Condition {
    #[serde(rename = "type")]
    type_: String,
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_transition_time: Option<Time>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    replicas: i32,
    #[serde(default)]
    fully_labeled_replicas: i32,
    #[serde(default)]
    ready_replicas: i32,
    #[serde(default)]
    available_replicas: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminating_replicas: Option<i32>,
    #[serde(default)]
    observed_generation: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct View {
    #[serde(default)]
    spec: Spec,
    #[serde(default)]
    status: Status,
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// How many pods to create (positive) or delete (negative) in this sync.
fn replica_diff(replicas: i32, active: usize) -> isize {
    let wanted = usize::try_from(replicas).unwrap_or(0);
    if wanted >= active {
        isize::try_from((wanted - active).min(BURST_REPLICAS)).unwrap_or(0)
    } else {
        -isize::try_from((active - wanted).min(BURST_REPLICAS)).unwrap_or(0)
    }
}

/// Picks `count` of the active pods for deletion, preferring the least valuable.
fn pods_to_delete(mut active: Vec<Pod>, related: &[Pod], count: usize, now: Timestamp) -> Vec<Pod> {
    if count < active.len() {
        sort_for_deletion(&mut active, related, now);
    }
    active.truncate(count);
    active
}

/// The status the pods at hand amount to. `failure` is the error of this sync's creations
/// or deletions; it sets the `ReplicaFailure` condition, and its absence clears it.
fn calculate_status(
    view: &View,
    template_labels: &Selector,
    active: &[(StringMap, Pod)],
    terminating: Option<usize>,
    failure: Option<&str>,
    now: Timestamp,
) -> Status {
    let mut status = view.status.clone();
    status.replicas = count(active.len());
    status.fully_labeled_replicas = count(
        active
            .iter()
            .filter(|(labels, _)| template_labels.matches(labels))
            .count(),
    );
    status.ready_replicas = count(active.iter().filter(|(_, pod)| is_pod_ready(pod)).count());
    status.available_replicas = count(
        active
            .iter()
            .filter(|(_, pod)| is_pod_available(pod, view.spec.min_ready_seconds, now))
            .count(),
    );
    status.terminating_replicas = terminating.map(count);

    let failing = status
        .conditions
        .iter()
        .any(|c| c.type_ == "ReplicaFailure");
    match failure {
        Some(message) if !failing => {
            let diff = i64::from(status.replicas) - i64::from(view.spec.replicas);
            let reason = match diff {
                ..0 => "FailedCreate",
                0 => "",
                1.. => "FailedDelete",
            };
            status.conditions.push(Condition {
                type_: "ReplicaFailure".into(),
                status: "True".into(),
                last_transition_time: Some(Time(now)),
                reason: reason.into(),
                message: message.into(),
            });
        }
        None if failing => status.conditions.retain(|c| c.type_ != "ReplicaFailure"),
        _ => {}
    }
    status
}

fn status_unchanged(view: &View, generation: i64, new: &Status) -> bool {
    let old = &view.status;
    old.replicas == new.replicas
        && old.fully_labeled_replicas == new.fully_labeled_replicas
        && old.ready_replicas == new.ready_replicas
        && old.available_replicas == new.available_replicas
        && old.terminating_replicas == new.terminating_replicas
        && old.observed_generation == generation
        && old.conditions == new.conditions
}

pub struct ReplicaSetController {
    kind: Kind,
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    sets: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    expectations: UidTrackingExpectations,
    pod_control: PodControl,
}

fn pod_key(meta: &ObjectMeta) -> String {
    format!("{}/{}", meta.namespace, meta.name)
}

fn labels_selector(labels: &Value) -> Selector {
    let set: std::collections::BTreeMap<String, String> =
        serde_json::from_value(labels.clone()).unwrap_or_default();
    Selector::from_set(set.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

impl ReplicaSetController {
    #[must_use]
    pub fn new(ctx: &Context, kind: Kind) -> Arc<Self> {
        let controller = Arc::new(Self {
            kind,
            client: ctx.client_for(kind.component()),
            clock: ctx.clock.clone(),
            sets: ctx.informers.informer(kind.resource()),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::default(),
            expectations: UidTrackingExpectations::new(ctx.clock.clone()),
            pod_control: ctx.pod_control(kind.component(), kind.component()),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.sets.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_set_change(change);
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

    fn owner<'a>(&self, meta: &'a ObjectMeta) -> Owner<'a> {
        Owner {
            resource: self.kind.resource(),
            api_version: self.kind.api_version(),
            kind: self.kind.kind(),
            meta,
        }
    }

    fn on_set_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, .. } => self.queue.add(key.clone()),
            Change::Updated { key, old, new } => {
                if old.meta.uid != new.meta.uid {
                    self.expectations.delete(&key.to_string());
                }
                self.queue.add(key.clone());
            }
            Change::Deleted { key, .. } => {
                self.expectations.delete(&key.to_string());
                self.queue.add(key.clone());
            }
        }
    }

    /// The set a controller reference points at, if it is one of ours and still the same
    /// object.
    fn resolve(&self, pod: &ObjectMeta) -> Option<Object> {
        let reference = pod.controller()?;
        if &*reference.kind != self.kind.kind() {
            return None;
        }
        self.sets
            .get(&pod.namespace, &reference.name)
            .filter(|set| set.meta.uid == reference.uid)
    }

    /// Orphans wake every set whose selector matches them, so that one may adopt.
    fn enqueue_matching(&self, pod: &ObjectMeta) {
        for set in self.sets.in_namespace(&pod.namespace) {
            let matches = set
                .decode::<View>()
                .ok()
                .and_then(|view| self.kind.selector(&view.spec).ok())
                .is_some_and(|selector| !selector.is_empty() && selector.matches(&pod.labels));
            if matches {
                self.queue.add(ObjectKey::of(&set));
            }
        }
    }

    fn on_pod_deleted(&self, pod: &ObjectMeta) {
        if let Some(set) = self.resolve(pod) {
            let key = ObjectKey::of(&set);
            self.expectations
                .deletion_observed(&key.to_string(), &pod_key(pod));
            self.queue.add(key);
        }
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => {
                // A restart shows pods that are already on their way out.
                if new.meta.is_deleting() {
                    self.on_pod_deleted(&new.meta);
                } else if new.meta.controller().is_some() {
                    if let Some(set) = self.resolve(&new.meta) {
                        let key = ObjectKey::of(&set);
                        self.expectations.creation_observed(&key.to_string());
                        self.queue.add(key);
                    }
                } else {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Updated { old, new, .. } => {
                let labels_changed = old.meta.labels != new.meta.labels;
                if new.meta.is_deleting() {
                    // The deletion timestamp is the first sign of a deletion the set waits
                    // for; the removal itself comes a grace period later.
                    self.on_pod_deleted(&new.meta);
                    if labels_changed {
                        self.on_pod_deleted(&old.meta);
                    }
                    return;
                }
                let controller_changed = old.meta.controller() != new.meta.controller();
                if controller_changed
                    && old.meta.controller().is_some()
                    && let Some(set) = self.resolve(&old.meta)
                {
                    self.queue.add(ObjectKey::of(&set));
                }
                if new.meta.controller().is_some() {
                    let Some(set) = self.resolve(&new.meta) else {
                        return;
                    };
                    let key = ObjectKey::of(&set);
                    self.queue.add(key.clone());
                    // The pod turns available later without any event.
                    let ready = |object: &Object| {
                        object.decode::<Pod>().is_ok_and(|pod| is_pod_ready(&pod))
                    };
                    let min_ready = set
                        .decode::<View>()
                        .map_or(0, |view| view.spec.min_ready_seconds);
                    if min_ready > 0 && !ready(old) && ready(new) {
                        let delay = Duration::from_secs(u64::try_from(min_ready).unwrap_or(0));
                        self.queue.add_after(key, delay);
                    }
                } else if labels_changed || controller_changed {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Deleted { old, .. } => self.on_pod_deleted(&old.meta),
        }
    }

    /// Active pods of all sets that share this set's controller: a Deployment's old and new
    /// ReplicaSets. Scaling one down prefers nodes where the others have pods too.
    fn related_pods(&self, set: &Object) -> Vec<Pod> {
        let Some(controller) = set.meta.controller() else {
            return Vec::new();
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut related = Vec::new();
        for sibling in self.sets.controlled_by(&controller.uid) {
            let Some(selector) = sibling
                .decode::<View>()
                .ok()
                .and_then(|view| self.kind.selector(&view.spec).ok())
            else {
                continue;
            };
            for pod in self.pods.select(&sibling.meta.namespace, &selector) {
                if seen.insert(pod.meta.uid.clone())
                    && let Ok(pod) = pod.decode::<Pod>()
                {
                    related.push(pod);
                }
            }
        }
        related
    }

    async fn manage_replicas(
        &self,
        set: &Object,
        view: &View,
        active: &[(Object, Pod)],
    ) -> Result<(), Error> {
        let key = ObjectKey::of(set).to_string();
        let owner = self.owner(&set.meta);
        let diff = replica_diff(view.spec.replicas, active.len());
        if diff > 0 {
            let wanted = diff.unsigned_abs();
            self.expectations
                .expect_creations(&key, i64::try_from(wanted).unwrap_or(i64::MAX));
            let (created, failure) =
                slow_start_batch(wanted, SLOW_START_INITIAL_BATCH, |_| async {
                    match self
                        .pod_control
                        .create(&owner, &view.spec.template, |_| {})
                        .await
                    {
                        // The namespace is going away; there is nothing to retry.
                        Err(Error::Api(status))
                            if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() =>
                        {
                            Ok(())
                        }
                        result => result.map(drop),
                    }
                })
                .await;
            // Creations that were not attempted or failed will never be observed.
            self.expectations
                .creation_failed(&key, i64::try_from(wanted - created).unwrap_or(0));
            failure.map_or(Ok(()), Err)
        } else if diff < 0 {
            let related = self.related_pods(set);
            let pods = active.iter().map(|(_, pod)| pod.clone()).collect();
            let victims = pods_to_delete(pods, &related, diff.unsigned_abs(), self.clock.now());
            let victim_key = |pod: &Pod| {
                format!(
                    "{}/{}",
                    set.meta.namespace,
                    pod.metadata.name.as_deref().unwrap_or_default()
                )
            };
            self.expectations
                .expect_deletions(&key, victims.iter().map(victim_key));
            let mut failure = None;
            for pod in &victims {
                let name = pod.metadata.name.as_deref().unwrap_or_default();
                if let Err(error) = self.pod_control.delete(&owner, name).await {
                    self.expectations.deletion_observed(&key, &victim_key(pod));
                    let gone = matches!(&error, Error::Api(status) if status.is_not_found());
                    if !gone {
                        failure = failure.or(Some(error));
                    }
                }
            }
            failure.map_or(Ok(()), Err)
        } else {
            Ok(())
        }
    }

    async fn write_status(&self, set: &Object, status: &Status) -> Result<(), Error> {
        let mut status = status.clone();
        status.observed_generation = set.meta.generation;
        match update_status(&*self.client, self.kind.resource(), set, &status).await {
            Ok(_) => Ok(()),
            Err(_) => {
                // Once more against the current object; the cache may be a write behind.
                let fresh = self.client.get(&self.owner(&set.meta).target()).await?;
                status.observed_generation = fresh.meta.generation;
                update_status(&*self.client, self.kind.resource(), &fresh, &status).await?;
                Ok(())
            }
        }
    }

    async fn sync_set(&self, key: &ObjectKey) -> Result<(), Error> {
        let key_string = key.to_string();
        let Some(set) = self.sets.get_key(key) else {
            self.expectations.delete(&key_string);
            return Ok(());
        };
        let view: View = set.decode()?;
        let needs_sync = self.expectations.satisfied(&key_string);
        let Ok(selector) = self.kind.selector(&view.spec) else {
            // Validation lets no such selector through; retrying would not mend it.
            return Ok(());
        };

        let mut mine = Vec::new();
        for object in self.pods.in_namespace(&set.meta.namespace) {
            if object.meta.controller().is_none() || is_controlled_by(&object.meta, &set.meta.uid) {
                let pod: Pod = object.decode()?;
                mine.push((object, pod));
            }
        }
        let terminating = self.kind.reports_terminating().then(|| {
            mine.iter()
                .filter(|(object, pod)| {
                    is_pod_terminating(pod)
                        && is_controlled_by(&object.meta, &set.meta.uid)
                        && selector.matches(&object.meta.labels)
                })
                .count()
        });
        mine.retain(|(_, pod)| is_pod_active(pod));

        let owner = self.owner(&set.meta);
        let manager = RefManager::new(&*self.client, owner, &PODS);
        let candidates = mine.iter().map(|(object, _)| object.clone()).collect();
        let claimed = manager
            .claim(candidates, |object| selector.matches(&object.meta.labels))
            .await?;
        let mut active = Vec::with_capacity(claimed.len());
        for object in claimed {
            let pod = match mine
                .iter()
                .find(|(known, _)| known.meta.uid == object.meta.uid)
            {
                Some((known, pod))
                    if known.meta.resource_version == object.meta.resource_version =>
                {
                    pod.clone()
                }
                _ => object.decode()?,
            };
            active.push((object, pod));
        }

        let managed = if needs_sync && !set.meta.is_deleting() {
            self.manage_replicas(&set, &view, &active).await
        } else {
            Ok(())
        };

        let now = self.clock.now();
        let template_labels = labels_selector(
            view.spec
                .template
                .pointer("/metadata/labels")
                .unwrap_or(&Value::Null),
        );
        let labelled: Vec<(StringMap, Pod)> = active
            .into_iter()
            .map(|(object, pod)| (object.meta.labels.clone(), pod))
            .collect();
        let failure = managed.as_ref().err().map(ToString::to_string);
        let status = calculate_status(
            &view,
            &template_labels,
            &labelled,
            terminating,
            failure.as_deref(),
            now,
        );
        if !status_unchanged(&view, set.meta.generation, &status) {
            self.write_status(&set, &status).await?;
        }
        managed?;

        if view.spec.min_ready_seconds > 0 && status.ready_replicas != status.available_replicas {
            let pods: Vec<Pod> = labelled.into_iter().map(|(_, pod)| pod).collect();
            let min_ready = u64::try_from(view.spec.min_ready_seconds).unwrap_or(0);
            let wait = next_availability_check(&pods, view.spec.min_ready_seconds, now)
                .unwrap_or(Duration::from_secs(min_ready));
            self.queue.add_after(key.clone(), wait);
        }
        Ok(())
    }
}

impl Reconciler for ReplicaSetController {
    fn name(&self) -> &'static str {
        self.kind.component()
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.sets]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_set(key))
    }
}

#[cfg(test)]
mod tests;
