//! DaemonSet: one pod on every node the pod template may run on, updated node by node, with
//! the revisions of the template kept as ControllerRevisions.
//!
//! Daemon pods are scheduled by the scheduler: each is created without a node name and with a
//! required node affinity that names its node.

mod backoff;
mod plan;
mod pod;
mod revision;
mod scheduling;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::apps::v1::ControllerRevision;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::selector::labels::Selector;

use self::backoff::Backoff;
use self::plan::{Counts, NodePods, Revision, UpdateStrategy};
use self::pod::{Node, Placement, UNIQUE_LABEL};
use crate::framework::resource::{CONTROLLER_REVISIONS, DAEMON_SETS, NODES, PODS};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Expectations, History, Informer, Owner,
    PodControl, Reconciler, RefManager, is_controlled_by, is_pod_ready, is_pod_terminal, pod_phase,
    selector, slow_start_batch, template_hash, update_status,
};

const COMPONENT: &str = "daemonset-controller";
const KIND: &str = "DaemonSet";
/// The most pods created, and the most deleted, in one step.
const BURST_REPLICAS: usize = 250;
const SLOW_START_INITIAL_BATCH: usize = 1;
const DEFAULT_REVISION_HISTORY_LIMIT: i32 = 10;
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default)]
    selector: Option<LabelSelector>,
    #[serde(default)]
    template: Value,
    #[serde(default)]
    update_strategy: Option<UpdateStrategy>,
    #[serde(default)]
    min_ready_seconds: Option<i32>,
    #[serde(default)]
    revision_history_limit: Option<i32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    desired_number_scheduled: i32,
    #[serde(default)]
    current_number_scheduled: i32,
    #[serde(default)]
    number_misscheduled: i32,
    #[serde(default)]
    number_ready: i32,
    #[serde(default)]
    updated_number_scheduled: i32,
    #[serde(default)]
    number_available: i32,
    #[serde(default)]
    number_unavailable: i32,
    #[serde(default)]
    observed_generation: i64,
    #[serde(default)]
    collision_count: Option<i32>,
}

impl Status {
    const fn counts(&self) -> Counts {
        Counts {
            desired_number_scheduled: self.desired_number_scheduled,
            current_number_scheduled: self.current_number_scheduled,
            number_misscheduled: self.number_misscheduled,
            number_ready: self.number_ready,
            updated_number_scheduled: self.updated_number_scheduled,
            number_available: self.number_available,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(default)]
    annotations: Value,
}

#[derive(Debug, Default, Deserialize)]
struct View {
    #[serde(default)]
    metadata: Metadata,
    #[serde(default)]
    spec: Spec,
    #[serde(default)]
    status: Option<Status>,
}

/// A DaemonSet as one sync sees it.
struct DaemonSet {
    object: Object,
    spec: Spec,
    status: Status,
    annotations: Value,
    selector: Selector,
}

impl DaemonSet {
    fn owner(&self) -> Owner<'_> {
        owner(&self.object.meta)
    }

    fn namespace(&self) -> &str {
        &self.object.meta.namespace
    }

    /// The generation of the template as DaemonSets counted it before revisions had hashes.
    fn template_generation(&self) -> Option<i64> {
        self.annotations
            .get(pod::TEMPLATE_GENERATION_ANNOTATION)?
            .as_str()?
            .parse()
            .ok()
    }

    fn strategy(&self) -> UpdateStrategy {
        self.spec.update_strategy.clone().unwrap_or_default()
    }

    fn min_ready_seconds(&self) -> i32 {
        self.spec.min_ready_seconds.unwrap_or(0)
    }
}

fn owner(meta: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &DAEMON_SETS,
        api_version: "apps/v1",
        kind: KIND,
        meta,
    }
}

/// One sync of a DaemonSet whose current revision is known.
struct Sync<'a> {
    set: &'a DaemonSet,
    key: String,
    /// Names the current revision on its pods.
    hash: String,
    /// What daemon pods are created from.
    pod_template: Value,
    /// Every node with whether a daemon pod should be started on it and may stay on it.
    nodes: Vec<(Node, (bool, bool))>,
}

impl Sync<'_> {
    fn revision(&self, now: Timestamp) -> Revision<'_> {
        Revision {
            hash: &self.hash,
            template_generation: self.set.template_generation(),
            min_ready_seconds: self.set.min_ready_seconds(),
            now,
        }
    }
}

/// The status with the counts written into it. Fields the API leaves out when zero are left
/// out here too.
fn status_with(mut status: Value, counts: &Counts, observed_generation: Option<i64>) -> Value {
    if !status.is_object() {
        status = Value::Object(Map::new());
    }
    if let Some(generation) = observed_generation {
        status["observedGeneration"] = generation.into();
    }
    status["desiredNumberScheduled"] = counts.desired_number_scheduled.into();
    status["currentNumberScheduled"] = counts.current_number_scheduled.into();
    status["numberMisscheduled"] = counts.number_misscheduled.into();
    status["numberReady"] = counts.number_ready.into();
    let optional = [
        ("updatedNumberScheduled", counts.updated_number_scheduled),
        ("numberAvailable", counts.number_available),
        ("numberUnavailable", counts.number_unavailable()),
    ];
    for (field, number) in optional {
        if number == 0 {
            if let Some(status) = status.as_object_mut() {
                status.remove(field);
            }
        } else {
            status[field] = number.into();
        }
    }
    status
}

fn taints_or_labels_changed(old: &Object, new: &Object) -> bool {
    if old.meta.labels != new.meta.labels {
        return true;
    }
    match (Node::of(old), Node::of(new)) {
        (Ok(old), Ok(new)) => old.taints != new.taints,
        _ => true,
    }
}

type Handle = fn(&DaemonSetController, &Change<ObjectKey>);

pub struct DaemonSetController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    sets: Arc<Informer>,
    pods: Arc<Informer>,
    nodes: Arc<Informer>,
    revisions: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    expectations: Expectations,
    pod_control: PodControl,
    events: EventRecorder,
    history: History,
    failed_pods: Backoff,
}

impl DaemonSetController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let revisions = ctx.informers.informer(&CONTROLLER_REVISIONS);
        let controller = Arc::new(Self {
            client: ctx.client_for("daemon-set-controller"),
            clock: ctx.clock.clone(),
            sets: ctx.informers.informer(&DAEMON_SETS),
            pods: ctx.informers.informer(&PODS),
            nodes: ctx.informers.informer(&NODES),
            history: History::new(ctx.client_for("daemon-set-controller"), revisions.clone()),
            revisions,
            queue: WorkQueue::default(),
            expectations: Expectations::new(ctx.clock.clone()),
            pod_control: ctx.pod_control("daemon-set-controller", COMPONENT),
            events: ctx.recorder(COMPONENT),
            failed_pods: Backoff::default(),
        });
        let handlers: [(&Arc<Informer>, Handle); 4] = [
            (&controller.sets, Self::on_set_change),
            (&controller.revisions, Self::on_revision_change),
            (&controller.pods, Self::on_pod_change),
            (&controller.nodes, Self::on_node_change),
        ];
        for (informer, handle) in handlers {
            let weak: Weak<Self> = Arc::downgrade(&controller);
            informer.on_change(move |change| {
                if let Some(controller) = weak.upgrade() {
                    handle(&controller, change);
                }
            });
        }
        controller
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

    /// The DaemonSet a controller reference points at, if it is still the same object.
    fn resolve(&self, dependent: &ObjectMeta) -> Option<Object> {
        let reference = dependent.controller()?;
        if &*reference.kind != KIND {
            return None;
        }
        self.sets
            .get(&dependent.namespace, &reference.name)
            .filter(|set| set.meta.uid == reference.uid)
    }

    /// Orphans wake every DaemonSet whose selector matches them, so that one may adopt.
    fn enqueue_matching(&self, orphan: &ObjectMeta) {
        if orphan.labels.is_empty() {
            return;
        }
        for set in self.sets.in_namespace(&orphan.namespace) {
            let matches = set
                .decode::<View>()
                .ok()
                .and_then(|view| selector(view.spec.selector.as_ref()).ok())
                .is_some_and(|selector| !selector.is_empty() && selector.matches(&orphan.labels));
            if matches {
                self.queue.add(ObjectKey::of(&set));
            }
        }
    }

    fn enqueue_owner(&self, dependent: &ObjectMeta) {
        if let Some(set) = self.resolve(dependent) {
            self.queue.add(ObjectKey::of(&set));
        }
    }

    fn on_revision_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => {
                if new.meta.is_deleting() {
                    self.enqueue_owner(&new.meta);
                } else if new.meta.controller().is_none() {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Updated { old, new, .. } => {
                let controller_changed = old.meta.controller() != new.meta.controller();
                if controller_changed {
                    self.enqueue_owner(&old.meta);
                }
                if new.meta.controller().is_some() {
                    self.enqueue_owner(&new.meta);
                } else if controller_changed || old.meta.labels != new.meta.labels {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Deleted { old, .. } => self.enqueue_owner(&old.meta),
        }
    }

    fn on_pod_deleted(&self, pod: &ObjectMeta) {
        if let Some(set) = self.resolve(pod) {
            let key = ObjectKey::of(&set);
            self.expectations.deletion_observed(&key.to_string());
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
                if new.meta.is_deleting() {
                    // The deletion timestamp is the first sign of a deletion the set waits
                    // for; the removal itself comes a grace period later.
                    self.on_pod_deleted(&new.meta);
                    return;
                }
                let controller_changed = old.meta.controller() != new.meta.controller();
                if controller_changed {
                    self.enqueue_owner(&old.meta);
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
                        .ok()
                        .and_then(|view| view.spec.min_ready_seconds)
                        .and_then(|seconds| u64::try_from(seconds).ok())
                        .unwrap_or(0);
                    if min_ready > 0 && !ready(old) && ready(new) {
                        self.queue
                            .add_after(key, Duration::from_secs(min_ready + 1));
                    }
                } else if controller_changed || old.meta.labels != new.meta.labels {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Deleted { old, .. } => self.on_pod_deleted(&old.meta),
        }
    }

    /// A node that appears, goes, or changes in what decides whether pods run on it concerns
    /// every DaemonSet.
    fn on_node_change(&self, change: &Change<ObjectKey>) {
        if let Change::Updated { old, new, .. } = change
            && !taints_or_labels_changed(old, new)
        {
            return;
        }
        for set in self.sets.list() {
            self.queue.add(ObjectKey::of(&set));
        }
    }

    fn event(&self, set: &DaemonSet, event_type: EventType, reason: &str, message: String) {
        self.events.event(&set.owner(), event_type, reason, message);
    }

    /// The pods that belong to the set: those it controls and its selector matches, with
    /// matching orphans adopted and controlled pods that stopped matching released.
    async fn claim_pods(&self, set: &DaemonSet) -> Result<Vec<Object>, Error> {
        let uid = &set.object.meta.uid;
        let mut candidates = self.pods.in_namespace(set.namespace());
        candidates
            .retain(|pod| pod.meta.controller().is_none() || is_controlled_by(&pod.meta, uid));
        RefManager::new(&*self.client, set.owner(), &PODS)
            .claim(candidates, |pod| set.selector.matches(&pod.meta.labels))
            .await
    }

    /// The set's pods by the node they are on or meant for. A finished pod that is being
    /// deleted is left out unless asked for: nothing is left to do about it.
    async fn node_pods(
        &self,
        set: &DaemonSet,
        include_deleted_terminal: bool,
    ) -> Result<NodePods, Error> {
        let mut node_pods = NodePods::new();
        for object in self.claim_pods(set).await? {
            let pod: Pod = object.decode()?;
            if !include_deleted_terminal && is_pod_terminal(&pod) && object.meta.is_deleting() {
                continue;
            }
            if let Some(node) = pod::target_node_name(&pod) {
                node_pods.entry(node.to_owned()).or_default().push(pod);
            }
        }
        Ok(node_pods)
    }

    async fn claim_revisions(&self, set: &DaemonSet) -> Result<Vec<Object>, Error> {
        let uid = &set.object.meta.uid;
        let mut candidates = self.revisions.in_namespace(set.namespace());
        candidates.retain(|revision| {
            revision.meta.controller().is_none() || is_controlled_by(&revision.meta, uid)
        });
        RefManager::new(&*self.client, set.owner(), &CONTROLLER_REVISIONS)
            .claim(candidates, |revision| {
                set.selector.matches(&revision.meta.labels)
            })
            .await
    }

    /// Stores the set's template as a new revision named by the template's hash. When the
    /// name is taken by another template, the set's collision count is raised so that the
    /// next sync tries another name, and this one fails.
    async fn snapshot(&self, set: &DaemonSet, number: i64) -> Result<ControllerRevision, Error> {
        let template = &set.spec.template;
        let collision_count = set.status.collision_count;
        let hash = template_hash(template, collision_count);
        let body = revision::new_revision(&set.owner(), template, &set.annotations, &hash, number);
        let scope = ResourceScope::namespaced(CONTROLLER_REVISIONS.clone(), set.namespace());
        let name = format!("{}-{hash}", set.object.meta.name);
        let taken = match self
            .client
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(created) => return Ok(created.decode()?),
            Err(status) if status.is_already_exists() => status,
            Err(status) => return Err(status.into()),
        };
        let existing: ControllerRevision = self
            .client
            .get(&scope.object(name.as_str()))
            .await?
            .decode()?;
        if revision::holds(&existing, &revision::template_patch(template)) {
            return Ok(existing);
        }
        // Count the collision against the set as it is now: the cached count may be behind.
        let fresh = self.client.get(&set.owner().target()).await?;
        let mut fresh_value: Value = fresh.decode()?;
        let fresh_count = fresh_value
            .pointer("/status/collisionCount")
            .and_then(Value::as_i64)
            .and_then(|count| i32::try_from(count).ok());
        if fresh_count != collision_count {
            return Err(Error::Invalid(format!(
                "found a stale collision count ({}, expected {}) of DaemonSet {:?} while \
                 processing; will retry until it is updated",
                collision_count.unwrap_or(0),
                fresh_count.unwrap_or(0),
                &*set.object.meta.name,
            )));
        }
        let mut status = fresh_value
            .get_mut("status")
            .map(Value::take)
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        status["collisionCount"] = fresh_count.unwrap_or(0).saturating_add(1).into();
        update_status(&*self.client, &DAEMON_SETS, &fresh, &status).await?;
        Err(taken.into())
    }

    /// Leaves one revision for the current template: pods named after the others are
    /// renamed to it, and the others are deleted.
    async fn dedup(
        &self,
        set: &DaemonSet,
        keep: &ControllerRevision,
        current: &[ControllerRevision],
    ) -> Result<(), Error> {
        let hash = revision::hash(keep);
        for pod in self.claim_pods(set).await? {
            if pod.meta.labels.get(UNIQUE_LABEL) != Some(hash) {
                let patch = json!({"metadata": {"labels": {UNIQUE_LABEL: hash}}});
                self.pod_control
                    .patch(set.namespace(), &pod.meta.name, &patch)
                    .await?;
            }
        }
        for duplicate in current {
            if revision::name(duplicate) != revision::name(keep) {
                self.history.delete(duplicate).await?;
            }
        }
        Ok(())
    }

    /// The revision of the set's current template, created if there is none and numbered
    /// above all others, and the revisions of earlier templates. Restoring an earlier
    /// template makes its revision the current one again.
    async fn construct_history(
        &self,
        set: &DaemonSet,
    ) -> Result<(ControllerRevision, Vec<ControllerRevision>), Error> {
        let patch = revision::template_patch(&set.spec.template);
        let mut current = Vec::new();
        let mut old = Vec::new();
        for mut object in self.claim_revisions(set).await? {
            if !object.meta.labels.contains_key(UNIQUE_LABEL) {
                // A revision from before revisions were labelled is known by its name.
                let label = json!({"metadata": {"labels": {UNIQUE_LABEL: &*object.meta.name}}});
                let target = ResourceRef::namespaced(
                    CONTROLLER_REVISIONS.clone(),
                    set.namespace(),
                    &*object.meta.name,
                );
                object = self
                    .client
                    .patch(
                        &target,
                        Patch::merge(label.to_string()),
                        &WriteOptions::default(),
                    )
                    .await?;
            }
            let revision: ControllerRevision = object.decode()?;
            if revision::holds(&revision, &patch) {
                current.push(revision);
            } else {
                old.push(revision);
            }
        }
        let number = revision::max_number(&old).saturating_add(1);
        let Some(keep) = revision::keeper(&current).cloned() else {
            return Ok((self.snapshot(set, number).await?, old));
        };
        if current.len() > 1 {
            self.dedup(set, &keep, &current).await?;
        }
        if revision::number(&keep) < number {
            self.history.update_revision(&keep, number).await?;
        }
        Ok((keep, old))
    }

    /// Whether to delete a pod that failed or succeeded now. A failed pod is replaced with a
    /// growing delay per node.
    fn delete_finished(&self, sync: &Sync<'_>, node: &str, pod: &Pod, now: Timestamp) -> bool {
        let set = sync.set;
        let name = format!("{}/{}", set.namespace(), plan::pod_name(pod));
        if pod_phase(pod) != "Failed" {
            self.event(
                set,
                EventType::Normal,
                "SucceededDaemonPod",
                format!("Found succeeded daemon pod {name} on node {node}, will try to delete it"),
            );
            return true;
        }
        let backoff_key = format!(
            "{}/{}/{node}",
            set.object.meta.uid, set.status.observed_generation
        );
        if self.failed_pods.is_in_backoff(&backoff_key, now) {
            self.queue.add_after(
                ObjectKey::of(&set.object),
                self.failed_pods.delay(&backoff_key),
            );
            return false;
        }
        self.failed_pods.next(&backoff_key, now);
        self.event(
            set,
            EventType::Warning,
            "FailedDaemonPod",
            format!("Found failed daemon pod {name} on node {node}, will try to kill it"),
        );
        true
    }

    /// Creates a pod of the current revision for each node and deletes the pods, and records
    /// how many of each the set now waits to see.
    async fn sync_nodes(
        &self,
        sync: &Sync<'_>,
        delete: &[String],
        create: &[String],
    ) -> Result<(), Error> {
        let owner = sync.set.owner();
        let creations = create.len().min(BURST_REPLICAS);
        let deletions = delete.len().min(BURST_REPLICAS);
        let expected = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        self.expectations
            .set(&sync.key, expected(creations), expected(deletions));

        let (created, mut failure) =
            slow_start_batch(creations, SLOW_START_INITIAL_BATCH, |index| {
                let node = &create[index];
                async move {
                    let created = self
                        .pod_control
                        .create(&owner, &sync.pod_template, |pod| {
                            pod::pin_to_node(&mut pod["spec"], node);
                        })
                        .await;
                    match created {
                        // The namespace is going away; there is nothing to retry.
                        Err(Error::Api(status))
                            if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() =>
                        {
                            Ok(())
                        }
                        result => result.map(drop),
                    }
                }
            })
            .await;
        // Creations that failed or were not attempted will never be observed.
        self.expectations
            .lower(&sync.key, expected(creations - created), 0);

        for name in &delete[..deletions] {
            if let Err(error) = self.pod_control.delete(&owner, name).await {
                self.expectations.deletion_observed(&sync.key);
                let gone = matches!(&error, Error::Api(status) if status.is_not_found());
                if !gone {
                    failure = failure.or(Some(error));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Gives every node that should run a daemon pod one, and removes pods from nodes that
    /// should not, surplus pods and finished pods.
    async fn manage(&self, sync: &Sync<'_>) -> Result<(), Error> {
        let set = sync.set;
        let node_pods = self.node_pods(set, false).await?;
        let now = self.clock.now();
        let revision = sync.revision(now);
        let allows_surge = set.strategy().allows_surge();
        let mut create = Vec::new();
        let mut delete = Vec::new();
        for (node, should_run) in &sync.nodes {
            let plan = plan::pods_should_be_on_node(
                *should_run,
                node_pods.get(&node.name).map(Vec::as_slice),
                allows_surge,
                &revision,
                &mut |pod| self.delete_finished(sync, &node.name, pod, now),
            );
            if plan.create {
                create.push(node.name.clone());
            }
            delete.extend(plan.delete);
        }
        let names: BTreeSet<&str> = sync.nodes.iter().map(|(node, _)| &*node.name).collect();
        delete.extend(plan::unscheduled_pods_without_node(&names, &node_pods));
        self.sync_nodes(sync, &delete, &create).await
    }

    async fn rolling_update(&self, sync: &Sync<'_>) -> Result<(), Error> {
        let set = sync.set;
        let mut node_pods = self.node_pods(set, false).await?;
        let mut should_run = BTreeMap::new();
        let mut desired = 0;
        for (node, (run, _)) in &sync.nodes {
            should_run.insert(node.name.as_str(), *run);
            if *run {
                desired += 1;
                node_pods.entry(node.name.clone()).or_default();
            }
        }
        let limits = plan::update_limits(&set.strategy(), desired)?;
        let plan = plan::rolling_update(
            &node_pods,
            limits,
            &sync.revision(self.clock.now()),
            &|node| should_run.get(node).copied(),
        )?;
        self.sync_nodes(sync, &plan.delete, &plan.create).await
    }

    /// Deletes the oldest revisions beyond the history limit that no pod was made from.
    async fn cleanup_history(
        &self,
        set: &DaemonSet,
        old: &[ControllerRevision],
    ) -> Result<(), Error> {
        let limit = set
            .spec
            .revision_history_limit
            .unwrap_or(DEFAULT_REVISION_HISTORY_LIMIT);
        let limit = usize::try_from(limit).unwrap_or(0);
        if old.len() <= limit {
            return Ok(());
        }
        let live_hashes: BTreeSet<String> = self
            .node_pods(set, true)
            .await?
            .values()
            .flatten()
            .filter_map(|pod| pod.metadata.labels.as_ref()?.get(UNIQUE_LABEL))
            .filter(|hash| !hash.is_empty())
            .cloned()
            .collect();
        for revision in revision::surplus(old, &live_hashes, limit) {
            self.history.delete(revision).await?;
        }
        Ok(())
    }

    async fn update_daemon_set(
        &self,
        sync: &Sync<'_>,
        old: &[ControllerRevision],
    ) -> Result<(), Error> {
        self.manage(sync).await?;
        // An update step waits until the pods of the step before are seen.
        if self.expectations.satisfied(&sync.key) && sync.set.strategy().is_rolling_update() {
            self.rolling_update(sync).await?;
        }
        self.cleanup_history(sync.set, old).await
    }

    /// Writes the counts unless the status already shows them for this generation. A failed
    /// write is tried once more against the set as it is now.
    async fn store_status(
        &self,
        set: &DaemonSet,
        counts: &Counts,
        update_observed_generation: bool,
    ) -> Result<(), Error> {
        let generation = set.object.meta.generation;
        if set.status.counts() == *counts
            && set.status.number_unavailable == counts.number_unavailable()
            && set.status.observed_generation >= generation
        {
            return Ok(());
        }
        let observed = update_observed_generation.then_some(generation);
        let mut target = set.object.clone();
        let mut retried = false;
        loop {
            let mut value: Value = target.decode()?;
            let current = value.get_mut("status").map(Value::take).unwrap_or_default();
            let status = status_with(current, counts, observed);
            match update_status(&*self.client, &DAEMON_SETS, &target, &status).await {
                Ok(_) => return Ok(()),
                Err(error) if retried => return Err(error),
                Err(_) => {
                    retried = true;
                    target = self.client.get(&set.owner().target()).await?;
                }
            }
        }
    }

    async fn update_status(
        &self,
        sync: &Sync<'_>,
        update_observed_generation: bool,
    ) -> Result<(), Error> {
        let set = sync.set;
        let node_pods = self.node_pods(set, false).await?;
        let counts = plan::count(
            sync.nodes
                .iter()
                .map(|(node, (should_run, _))| (node.name.as_str(), *should_run)),
            &node_pods,
            &sync.revision(self.clock.now()),
        );
        self.store_status(set, &counts, update_observed_generation)
            .await?;
        // A ready pod turns available without any event.
        if let Ok(min_ready) = u64::try_from(set.min_ready_seconds())
            && min_ready > 0
            && counts.number_ready != counts.number_available
        {
            self.queue
                .add_after(ObjectKey::of(&set.object), Duration::from_secs(min_ready));
        }
        Ok(())
    }

    async fn sync_set(&self, key: &ObjectKey) -> Result<(), Error> {
        let key_string = key.to_string();
        let Some(object) = self.sets.get_key(key) else {
            self.expectations.delete(&key_string);
            return Ok(());
        };
        let view: View = object.decode()?;
        let nodes = self
            .nodes
            .list()
            .iter()
            .map(Node::of)
            .collect::<Result<Vec<Node>, Error>>()?;
        let set = DaemonSet {
            selector: selector(view.spec.selector.as_ref())?,
            object,
            spec: view.spec,
            status: view.status.unwrap_or_default(),
            annotations: view.metadata.annotations,
        };
        if set.spec.selector == Some(LabelSelector::default()) {
            self.event(
                &set,
                EventType::Warning,
                "SelectingAll",
                "This daemon set is selecting all pods. A non-empty selector is required.".into(),
            );
            return Ok(());
        }
        // The revisions of a set that is being deleted may already be gone, and without them
        // neither its pods nor its status can be judged.
        if set.object.meta.is_deleting() {
            return Ok(());
        }

        let (current, old) = self.construct_history(&set).await?;
        let hash = revision::hash(&current).to_owned();
        let pod_template = pod::pod_template(&set.spec.template, set.template_generation(), &hash);
        let placement = Placement::of(&pod_template)?;
        let sync = Sync {
            set: &set,
            key: key_string,
            hash,
            pod_template,
            nodes: nodes
                .into_iter()
                .map(|node| {
                    let should_run = placement.node_should_run(&node);
                    (node, should_run)
                })
                .collect(),
        };

        if !self.expectations.satisfied(&sync.key) {
            // Nothing of this generation was acted on, so the status does not claim it.
            return self.update_status(&sync, false).await;
        }
        let updated = self.update_daemon_set(&sync, &old).await;
        let status = self.update_status(&sync, true).await;
        updated.and(status)
    }
}

impl Reconciler for DaemonSetController {
    fn name(&self) -> &'static str {
        COMPONENT
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_set(key))
    }
}

#[cfg(test)]
mod tests;
