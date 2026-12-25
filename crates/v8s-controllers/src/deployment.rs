//! Deployment: rolls a pod template out through ReplicaSets, one per template revision.

mod model;
mod status;

use std::sync::{Arc, Weak};

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;

use self::model::{
    Deployment, POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION, REVISION_HISTORY_LIMIT_CHARS,
    ROLLBACK_TO_ANNOTATION, ReplicaSet, actual_replicas, available_replicas, by_revision,
    cleanup_unhealthy_replicas, equal_ignore_hash, find_new_replica_set, find_old_replica_sets,
    is_scaling_event, last_revision, max_revision, max_scale_down, new_set_new_replicas,
    replica_set_name, replicas_annotations_need_update, rollback_annotations,
    scale_down_old_replica_sets, scale_plan, set_new_replica_set_annotations,
    set_replicas_annotations, spec_replicas,
};
use self::status::{
    FAILED_RS_CREATE, FOUND_NEW_RS, NEW_REPLICA_SET, PAUSED, PROGRESSING, RESUMED, TIMED_OUT,
    calculate_status, deployment_complete, get_condition, new_condition, rollout_status,
    set_condition, stuck_recheck,
};
use crate::framework::resource::{DEPLOYMENTS, PODS, REPLICA_SETS};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, RefManager,
    pod_phase, selector, template_hash, update_status,
};

/// How often a failing Deployment is retried before it waits for the next change.
const MAX_RETRIES: u32 = 15;
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

pub struct DeploymentController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    deployments: Arc<Informer>,
    sets: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    events: EventRecorder,
}

fn owner(meta: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &DEPLOYMENTS,
        api_version: "apps/v1",
        kind: "Deployment",
        meta,
    }
}

fn set_target(namespace: &str, name: &str) -> ResourceRef {
    ResourceRef::namespaced(REPLICA_SETS.clone(), namespace, name)
}

/// Whether pods of old ReplicaSets still exist or run. `pods` holds, per ReplicaSet UID,
/// the phases of the pods it controls.
fn old_pods_running(
    new: Option<&ReplicaSet>,
    old: &[ReplicaSet],
    pods: &[(String, Vec<String>)],
) -> bool {
    if actual_replicas(old) > 0 {
        return true;
    }
    pods.iter()
        .filter(|(uid, _)| new.is_none_or(|new| new.uid != *uid))
        .flat_map(|(_, phases)| phases)
        .any(|phase| !matches!(phase.as_str(), "Failed" | "Succeeded"))
}

impl DeploymentController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("deployment-controller"),
            clock: ctx.clock.clone(),
            deployments: ctx.informers.informer(&DEPLOYMENTS),
            sets: ctx.informers.informer(&REPLICA_SETS),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::default(),
            events: ctx.recorder("deployment-controller"),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.deployments.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.queue.add(change.key().clone());
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.sets.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_set_change(change);
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            if let (Some(controller), Change::Deleted { old, .. }) = (weak.upgrade(), change) {
                controller.on_pod_deleted(&old.meta);
            }
        });
        controller
    }

    fn resolve(&self, dependent: &ObjectMeta) -> Option<Object> {
        let reference = dependent.controller()?;
        if &*reference.kind != "Deployment" {
            return None;
        }
        self.deployments
            .get(&dependent.namespace, &reference.name)
            .filter(|deployment| deployment.meta.uid == reference.uid)
    }

    fn enqueue_owner(&self, set: &ObjectMeta) {
        if let Some(deployment) = self.resolve(set) {
            self.queue.add(ObjectKey::of(&deployment));
        }
    }

    /// An orphan ReplicaSet wakes every Deployment whose selector matches it.
    fn enqueue_matching(&self, set: &ObjectMeta) {
        if set.labels.is_empty() {
            return;
        }
        for deployment in self.deployments.in_namespace(&set.namespace) {
            let matches = Deployment::decode(&deployment)
                .ok()
                .and_then(|d| selector(d.spec.selector.as_ref()).ok())
                .is_some_and(|selector| !selector.is_empty() && selector.matches(&set.labels));
            if matches {
                self.queue.add(ObjectKey::of(&deployment));
            }
        }
    }

    fn on_set_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => {
                if new.meta.is_deleting() || new.meta.controller().is_some() {
                    self.enqueue_owner(&new.meta);
                } else {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Updated { old, new, .. } => {
                let controller_changed = old.meta.controller() != new.meta.controller();
                if controller_changed && old.meta.controller().is_some() {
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

    /// A Recreate rollout waits for old pods to be gone; their removal is its signal.
    fn on_pod_deleted(&self, pod: &ObjectMeta) {
        let Some(reference) = pod.controller().filter(|r| &*r.kind == "ReplicaSet") else {
            return;
        };
        let Some(set) = self
            .sets
            .get(&pod.namespace, &reference.name)
            .filter(|set| set.meta.uid == reference.uid)
        else {
            return;
        };
        let Some(deployment) = self.resolve(&set.meta) else {
            return;
        };
        let recreate = Deployment::decode(&deployment).is_ok_and(|d| !d.is_rolling_update());
        if recreate {
            self.queue.add(ObjectKey::of(&deployment));
        }
    }

    async fn sync_deployment(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.deployments.get_key(key) else {
            return Ok(());
        };
        let deployment = Deployment::decode(&object)?;
        let mut sync = Sync {
            controller: self,
            key,
            object,
            d: deployment,
        };
        sync.run().await
    }
}

/// One pass over one Deployment. `object` follows the writes this pass makes, so that a
/// later write in the same pass does not conflict with an earlier one.
struct Sync<'a> {
    controller: &'a DeploymentController,
    key: &'a ObjectKey,
    object: Object,
    d: Deployment,
}

impl Sync<'_> {
    fn client(&self) -> &dyn Client {
        &*self.controller.client
    }

    fn event(&self, event_type: EventType, reason: &str, message: impl Into<String>) {
        self.controller
            .events
            .event(&owner(&self.object.meta), event_type, reason, message);
    }

    async fn write_status(&mut self) -> Result<(), Error> {
        self.object =
            update_status(self.client(), &DEPLOYMENTS, &self.object, &self.d.status).await?;
        Ok(())
    }

    /// Records the revision of the new ReplicaSet on the Deployment.
    async fn set_revision(&mut self, revision: &str) -> Result<(), Error> {
        if self
            .d
            .annotations
            .get(REVISION_ANNOTATION)
            .map(String::as_str)
            == Some(revision)
        {
            return Ok(());
        }
        self.d
            .annotations
            .insert(REVISION_ANNOTATION.to_owned(), revision.to_owned());
        let patch = json!({"metadata": {
            "resourceVersion": &*self.object.meta.resource_version,
            "annotations": {REVISION_ANNOTATION: revision},
        }});
        self.object = self
            .client()
            .patch(
                &owner(&self.object.meta).target(),
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }

    async fn run(&mut self) -> Result<(), Error> {
        if self.d.spec.selector == Some(LabelSelector::default()) {
            self.event(
                EventType::Warning,
                "SelectingAll",
                "This deployment is selecting all pods. A non-empty selector is required.",
            );
            if self.d.status.observed_generation < self.d.generation {
                self.d.status.observed_generation = self.d.generation;
                self.write_status().await?;
            }
            return Ok(());
        }
        let sets = self.claim_replica_sets().await?;
        if self.object.meta.is_deleting() {
            return self.sync_status_only(&sets).await;
        }
        self.check_paused_conditions().await?;
        if self.d.spec.paused {
            return self.sync_scale(&sets).await;
        }
        if self.d.rollback_to().is_some() {
            return self.rollback(&sets).await;
        }
        let (new, old) = self.all_replica_sets(&sets, false).await?;
        let all: Vec<&ReplicaSet> = old.iter().chain(&new).collect();
        if is_scaling_event(&self.d, &all) {
            return self.sync_scale(&sets).await;
        }
        if self.d.is_rolling_update() {
            self.rollout_rolling(&sets).await
        } else if self.d.spec.strategy.type_.as_deref() == Some("Recreate") {
            self.rollout_recreate(&sets).await
        } else {
            Err(Error::Invalid(format!(
                "unexpected deployment strategy type: {}",
                self.d.spec.strategy.type_.as_deref().unwrap_or_default()
            )))
        }
    }

    /// The ReplicaSets of the Deployment: owned ones that match its selector, plus matching
    /// orphans, which are adopted.
    async fn claim_replica_sets(&self) -> Result<Vec<ReplicaSet>, Error> {
        let selector = selector(self.d.spec.selector.as_ref()).map_err(|error| {
            Error::Invalid(format!(
                "deployment {} has invalid label selector: {error}",
                self.key
            ))
        })?;
        let candidates = self
            .controller
            .sets
            .in_namespace(&self.object.meta.namespace);
        let manager = RefManager::new(self.client(), owner(&self.object.meta), &REPLICA_SETS);
        let claimed = manager
            .claim(candidates, |set| selector.matches(&set.meta.labels))
            .await?;
        claimed.iter().map(ReplicaSet::decode).collect()
    }

    /// The new ReplicaSet, brought up to date or created if asked, and the old ones.
    async fn all_replica_sets(
        &mut self,
        sets: &[ReplicaSet],
        create: bool,
    ) -> Result<(Option<ReplicaSet>, Vec<ReplicaSet>), Error> {
        let old = find_old_replica_sets(&self.d, sets);
        let new = self.new_replica_set(sets, &old, create).await?;
        Ok((new, old))
    }

    async fn update_set(
        &self,
        set: &ReplicaSet,
        change: impl FnOnce(&mut Value),
    ) -> Result<ReplicaSet, Error> {
        let Some(object) = &set.object else {
            return Err(Error::Invalid(format!(
                "replica set {} was never stored",
                set.name
            )));
        };
        let mut body: Value = object.decode()?;
        change(&mut body);
        let target = set_target(&object.meta.namespace, &set.name);
        let updated = self
            .client()
            .update(
                &target,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        ReplicaSet::decode(&updated)
    }

    async fn new_replica_set(
        &mut self,
        sets: &[ReplicaSet],
        old: &[ReplicaSet],
        create: bool,
    ) -> Result<Option<ReplicaSet>, Error> {
        let now = self.controller.clock.now();
        let new_revision = max_revision(old).saturating_add(1).to_string();
        if let Some(existing) = find_new_replica_set(&self.d, sets) {
            let mut annotations = existing.annotations.clone();
            let annotations_updated = set_new_replica_set_annotations(
                &self.d,
                &mut annotations,
                &new_revision,
                true,
                REVISION_HISTORY_LIMIT_CHARS,
            );
            let min_ready = self.d.spec.min_ready_seconds;
            if annotations_updated || existing.spec.min_ready_seconds != min_ready {
                let updated = self
                    .update_set(existing, |body| {
                        body["metadata"]["annotations"] = json!(annotations);
                        body["spec"]["minReadySeconds"] = min_ready.into();
                    })
                    .await?;
                return Ok(Some(updated));
            }
            let revision = existing
                .annotations
                .get(REVISION_ANNOTATION)
                .cloned()
                .unwrap_or_default();
            self.set_revision(&revision).await?;
            if self.d.progress_deadline().is_some()
                && get_condition(&self.d.status, PROGRESSING).is_none()
            {
                let message = format!("Found new replica set \"{}\"", existing.name);
                set_condition(
                    &mut self.d.status,
                    new_condition(PROGRESSING, "True", FOUND_NEW_RS, message, now),
                );
                self.write_status().await?;
            }
            return Ok(Some(existing.clone()));
        }
        if !create {
            return Ok(None);
        }

        let mut template = self.d.spec.template.clone();
        let hash = template_hash(&template, self.d.status.collision_count);
        template["metadata"]["labels"][POD_TEMPLATE_HASH_LABEL] = hash.clone().into();
        let mut selector: Value = self.object.decode::<Value>()?["spec"]["selector"].take();
        selector["matchLabels"][POD_TEMPLATE_HASH_LABEL] = hash.clone().into();
        let name = replica_set_name(&self.d.name, &hash);
        let all: Vec<&ReplicaSet> = old.iter().collect();
        let replicas = new_set_new_replicas(&self.d, &all, 0);
        let mut annotations = model::Annotations::new();
        set_new_replica_set_annotations(
            &self.d,
            &mut annotations,
            &new_revision,
            false,
            REVISION_HISTORY_LIMIT_CHARS,
        );
        let mut body = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": name,
                "namespace": &*self.object.meta.namespace,
                "ownerReferences": [owner(&self.object.meta).controller_reference()],
                "labels": template["metadata"]["labels"],
                "annotations": annotations,
            },
            "spec": {"replicas": replicas, "selector": selector, "template": template},
        });
        if self.d.spec.min_ready_seconds != 0 {
            body["spec"]["minReadySeconds"] = self.d.spec.min_ready_seconds.into();
        }

        let scope = ResourceScope::namespaced(REPLICA_SETS.clone(), &*self.object.meta.namespace);
        let created = self
            .client()
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await;
        let (created, already_exists) = match created {
            Ok(created) => (ReplicaSet::decode(&created)?, false),
            Err(status) if status.is_already_exists() => {
                // The cache may lag behind a create of an earlier pass; then the set there
                // is ours. Anything else under this name is a hash collision.
                let Some(cached) = self.controller.sets.get(&self.object.meta.namespace, &name)
                else {
                    return Err(status.into());
                };
                let existing = ReplicaSet::decode(&cached)?;
                let ours = cached
                    .meta
                    .controller()
                    .is_some_and(|reference| reference.uid == self.object.meta.uid);
                if ours && equal_ignore_hash(&self.d.spec.template, &existing.spec.template) {
                    (existing, true)
                } else {
                    self.d.status.collision_count =
                        Some(self.d.status.collision_count.unwrap_or(0).saturating_add(1));
                    // The next pass computes a new hash; the conflict is the error either way.
                    if let Err(error) = self.write_status().await {
                        tracing::warn!(%error, "the collision count was not recorded; the next pass meets the same collision");
                    }
                    return Err(status.into());
                }
            }
            Err(status) if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() => {
                return Err(status.into());
            }
            Err(status) => {
                let message = format!("Failed to create new replica set \"{name}\": {status}");
                if self.d.progress_deadline().is_some() {
                    set_condition(
                        &mut self.d.status,
                        new_condition(PROGRESSING, "False", FAILED_RS_CREATE, message.clone(), now),
                    );
                    // The create failure is what the caller must see.
                    if let Err(error) = self.write_status().await {
                        tracing::warn!(%error, "the failed create was not recorded in the Deployment's conditions");
                    }
                }
                self.event(EventType::Warning, FAILED_RS_CREATE, message);
                return Err(status.into());
            }
        };
        if !already_exists && replicas > 0 {
            self.event(
                EventType::Normal,
                "ScalingReplicaSet",
                format!(
                    "Scaled up replica set {} from 0 to {replicas}",
                    created.name
                ),
            );
        }
        self.set_revision(&new_revision).await?;
        if !already_exists && self.d.progress_deadline().is_some() {
            let message = format!("Created new replica set \"{}\"", created.name);
            set_condition(
                &mut self.d.status,
                new_condition(PROGRESSING, "True", NEW_REPLICA_SET, message, now),
            );
            self.write_status().await?;
        }
        Ok(Some(created))
    }

    /// Sets the size of a ReplicaSet and the annotations that record what the Deployment
    /// wanted at that moment. Tells whether the size changed.
    async fn scale_replica_set(
        &self,
        set: &ReplicaSet,
        replicas: i32,
        force: bool,
    ) -> Result<(bool, ReplicaSet), Error> {
        if !force && set.spec.replicas == replicas {
            return Ok((false, set.clone()));
        }
        let desired = self.d.spec.replicas;
        let max = self.d.max_replicas();
        let size_changes = set.spec.replicas != replicas;
        if !size_changes && !replicas_annotations_need_update(&set.annotations, desired, max) {
            return Ok((false, set.clone()));
        }
        let mut annotations = set.annotations.clone();
        set_replicas_annotations(&mut annotations, desired, max);
        let updated = self
            .update_set(set, |body| {
                body["spec"]["replicas"] = replicas.into();
                body["metadata"]["annotations"] = json!(annotations);
            })
            .await?;
        if size_changes {
            let direction = if set.spec.replicas < replicas {
                "up"
            } else {
                "down"
            };
            self.event(
                EventType::Normal,
                "ScalingReplicaSet",
                format!(
                    "Scaled {direction} replica set {} from {} to {replicas}",
                    set.name, set.spec.replicas
                ),
            );
        }
        Ok((size_changes, updated))
    }

    async fn sync_status_only(&mut self, sets: &[ReplicaSet]) -> Result<(), Error> {
        let (new, old) = self.all_replica_sets(sets, false).await?;
        self.sync_deployment_status(&old, new.as_ref()).await
    }

    /// Scaling and pausing: sizes follow `spec.replicas`, nothing is rolled out.
    async fn sync_scale(&mut self, sets: &[ReplicaSet]) -> Result<(), Error> {
        let (new, old) = self.all_replica_sets(sets, false).await?;
        self.scale(new.as_ref(), &old).await?;
        if self.d.spec.paused && self.d.rollback_to().is_none() {
            self.cleanup(&old).await?;
        }
        self.sync_deployment_status(&old, new.as_ref()).await
    }

    async fn scale(&self, new: Option<&ReplicaSet>, old: &[ReplicaSet]) -> Result<(), Error> {
        for resize in scale_plan(&self.d, new, old) {
            if let Some(set) = old.iter().chain(new).find(|set| set.name == resize.name) {
                self.scale_replica_set(set, resize.replicas, resize.force)
                    .await?;
            }
        }
        Ok(())
    }

    /// Deletes the oldest ReplicaSets beyond the history limit that are scaled down and
    /// empty.
    async fn cleanup(&self, old: &[ReplicaSet]) -> Result<(), Error> {
        let Some(limit) = self.d.history_limit() else {
            return Ok(());
        };
        let mut cleanable: Vec<&ReplicaSet> = old.iter().filter(|set| !set.deleting).collect();
        let surplus = cleanable
            .len()
            .saturating_sub(usize::try_from(limit).unwrap_or(0));
        cleanable.sort_by(|a, b| by_revision(a, b));
        for set in cleanable.into_iter().take(surplus) {
            if set.status.replicas != 0
                || set.spec.replicas != 0
                || set.generation > set.status.observed_generation
            {
                continue;
            }
            let target = set_target(&self.object.meta.namespace, &set.name);
            match self
                .client()
                .delete(&target, &DeleteOptions::default())
                .await
            {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status.into()),
            }
        }
        Ok(())
    }

    async fn sync_deployment_status(
        &mut self,
        old: &[ReplicaSet],
        new: Option<&ReplicaSet>,
    ) -> Result<(), Error> {
        let all: Vec<&ReplicaSet> = old.iter().chain(new).collect();
        let status = calculate_status(&all, new, &self.d, self.controller.clock.now());
        if status == self.d.status {
            return Ok(());
        }
        self.d.status = status;
        self.write_status().await
    }

    async fn sync_rollout_status(
        &mut self,
        reconciled: Result<(), Error>,
        old: &[ReplicaSet],
        new: Option<&ReplicaSet>,
    ) -> Result<(), Error> {
        let now = self.controller.clock.now();
        let all: Vec<&ReplicaSet> = old.iter().chain(new).collect();
        let status = rollout_status(&all, new, &self.d, now);
        let written = if status == self.d.status {
            match stuck_recheck(&self.d, &status, now) {
                Some(delay) if delay.is_zero() => {
                    self.controller.queue.add_rate_limited(self.key.clone());
                }
                Some(delay) => self.controller.queue.add_after(self.key.clone(), delay),
                None => {}
            }
            Ok(())
        } else {
            self.d.status = status;
            self.write_status().await
        };
        reconciled.and(written)
    }

    async fn rollout_rolling(&mut self, sets: &[ReplicaSet]) -> Result<(), Error> {
        let (new, old) = self.all_replica_sets(sets, true).await?;
        let Some(new) = new else {
            return Err(Error::Invalid("the new replica set was not created".into()));
        };
        let reconciled = self.reconcile_rolling(&new, &old).await;
        self.sync_rollout_status(reconciled, &old, Some(&new)).await
    }

    async fn reconcile_rolling(&self, new: &ReplicaSet, old: &[ReplicaSet]) -> Result<(), Error> {
        if self.reconcile_new_replica_set(new, old).await? {
            return Ok(());
        }
        if self.reconcile_old_replica_sets(new, old).await? {
            return Ok(());
        }
        if deployment_complete(&self.d, &self.d.status) {
            self.cleanup(old).await?;
        }
        Ok(())
    }

    async fn reconcile_new_replica_set(
        &self,
        new: &ReplicaSet,
        old: &[ReplicaSet],
    ) -> Result<bool, Error> {
        let wanted = self.d.spec.replicas;
        if new.spec.replicas == wanted {
            return Ok(false);
        }
        let size = if new.spec.replicas > wanted {
            wanted
        } else {
            let all: Vec<&ReplicaSet> = old.iter().chain(Some(new)).collect();
            new_set_new_replicas(&self.d, &all, new.spec.replicas)
        };
        Ok(self.scale_replica_set(new, size, false).await?.0)
    }

    async fn reconcile_old_replica_sets(
        &self,
        new: &ReplicaSet,
        old: &[ReplicaSet],
    ) -> Result<bool, Error> {
        let mut old: Vec<ReplicaSet> = old
            .iter()
            .filter(|set| set.spec.replicas > 0)
            .cloned()
            .collect();
        if spec_replicas(&old) == 0 {
            return Ok(false);
        }
        let all: Vec<&ReplicaSet> = old.iter().chain(Some(new)).collect();
        let max_down = max_scale_down(&self.d, &all, new);
        if max_down <= 0 {
            return Ok(false);
        }

        // Unhealthy replicas first: taking them away costs no availability.
        let mut scaled = false;
        let unhealthy: Vec<&ReplicaSet> = old.iter().collect();
        for (name, size) in cleanup_unhealthy_replicas(&unhealthy, max_down) {
            if let Some(set) = old.iter_mut().find(|set| set.name == name) {
                let (changed, updated) = self.scale_replica_set(set, size, false).await?;
                scaled |= changed;
                *set = updated;
            }
        }

        let all: Vec<&ReplicaSet> = old.iter().chain(Some(new)).collect();
        let available = available_replicas(all.iter().copied());
        let min_available = self.d.spec.replicas - self.d.max_unavailable();
        let candidates: Vec<&ReplicaSet> = old.iter().collect();
        for (name, size) in scale_down_old_replica_sets(&candidates, available, min_available) {
            if let Some(set) = old.iter().find(|set| set.name == name) {
                scaled |= self.scale_replica_set(set, size, false).await?.0;
            }
        }
        Ok(scaled)
    }

    async fn rollout_recreate(&mut self, sets: &[ReplicaSet]) -> Result<(), Error> {
        let (mut new, mut old) = self.all_replica_sets(sets, false).await?;

        let mut scaled_down = false;
        let mut failure = None;
        for set in old.iter_mut().filter(|set| set.spec.replicas > 0) {
            match self.scale_replica_set(set, 0, false).await {
                Ok((changed, updated)) => {
                    scaled_down |= changed;
                    *set = updated;
                }
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        let pods: Vec<(String, Vec<String>)> = sets
            .iter()
            .map(|set| {
                let phases = self
                    .controller
                    .pods
                    .controlled_by(&set.uid)
                    .iter()
                    .filter_map(|pod| pod.decode::<Pod>().ok())
                    .map(|pod| pod_phase(&pod).to_owned())
                    .collect();
                (set.uid.clone(), phases)
            })
            .collect();
        if failure.is_some() || scaled_down || old_pods_running(new.as_ref(), &old, &pods) {
            return self
                .sync_rollout_status(failure.map_or(Ok(()), Err), &old, new.as_ref())
                .await;
        }

        if new.is_none() {
            (new, old) = self.all_replica_sets(sets, true).await?;
        }
        let Some(new) = new else {
            return Err(Error::Invalid("the new replica set was not created".into()));
        };
        let scaled_up = self
            .scale_replica_set(&new, self.d.spec.replicas, false)
            .await
            .map(drop);
        if scaled_up.is_ok() && deployment_complete(&self.d, &self.d.status) {
            self.cleanup(&old).await?;
        }
        self.sync_rollout_status(scaled_up, &old, Some(&new)).await
    }

    async fn check_paused_conditions(&mut self) -> Result<(), Error> {
        if self.d.progress_deadline().is_none() {
            return Ok(());
        }
        let current = get_condition(&self.d.status, PROGRESSING);
        if current.is_some_and(|condition| condition.reason == TIMED_OUT) {
            // A timed out rollout stays timed out until the template changes.
            return Ok(());
        }
        let paused_recorded = current.is_some_and(|condition| condition.reason == PAUSED);
        let (reason, message) = match (self.d.spec.paused, paused_recorded) {
            (true, false) => (PAUSED, "Deployment is paused"),
            (false, true) => (RESUMED, "Deployment is resumed"),
            _ => return Ok(()),
        };
        let now = self.controller.clock.now();
        set_condition(
            &mut self.d.status,
            new_condition(PROGRESSING, "Unknown", reason, message, now),
        );
        self.write_status().await
    }

    /// The legacy rollback: put the template of the wanted revision back into the
    /// Deployment and let the rollout do the rest.
    async fn rollback(&mut self, sets: &[ReplicaSet]) -> Result<(), Error> {
        let (new, old) = self.all_replica_sets(sets, true).await?;
        let all: Vec<&ReplicaSet> = old.iter().chain(&new).collect();
        let mut revision = self.d.rollback_to().unwrap_or(0);
        if revision == 0 {
            revision = last_revision(all.iter().copied());
            if revision == 0 {
                self.event(
                    EventType::Warning,
                    "DeploymentRollbackRevisionNotFound",
                    "Unable to find last revision.",
                );
                return self.update_and_clear_rollback(None).await;
            }
        }
        let Some(target) = all.iter().find(|set| set.revision() == Some(revision)) else {
            self.event(
                EventType::Warning,
                "DeploymentRollbackRevisionNotFound",
                "Unable to find the revision to rollback to.",
            );
            return self.update_and_clear_rollback(None).await;
        };
        if equal_ignore_hash(&self.d.spec.template, &target.spec.template) {
            self.event(
                EventType::Warning,
                "DeploymentRollbackTemplateUnchanged",
                format!(
                    "The rollback revision contains the same template as current deployment \"{}\"",
                    self.d.name
                ),
            );
            return self.update_and_clear_rollback(None).await;
        }
        self.update_and_clear_rollback(Some(target)).await?;
        self.event(
            EventType::Normal,
            "DeploymentRollback",
            format!(
                "Rolled back deployment \"{}\" to revision {revision}",
                self.d.name
            ),
        );
        Ok(())
    }

    async fn update_and_clear_rollback(&mut self, to: Option<&ReplicaSet>) -> Result<(), Error> {
        let mut body: Value = self.object.decode()?;
        let mut annotations = self.d.annotations.clone();
        if let Some(set) = to {
            let mut template = set.spec.template.clone();
            if let Some(Value::Object(labels)) = template.pointer_mut("/metadata/labels") {
                labels.remove(POD_TEMPLATE_HASH_LABEL);
            }
            body["spec"]["template"] = template;
            annotations = rollback_annotations(&annotations, &set.annotations);
        }
        annotations.remove(ROLLBACK_TO_ANNOTATION);
        body["metadata"]["annotations"] = json!(annotations);
        self.object = self
            .client()
            .update(
                &owner(&self.object.meta).target(),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }
}

impl Reconciler for DeploymentController {
    fn name(&self) -> &'static str {
        "deployment-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            match self.sync_deployment(key).await {
                // The namespace is going away; nothing to retry.
                Err(Error::Api(status)) if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() => {
                    Ok(())
                }
                Err(error) if self.queue.num_requeues(key) >= MAX_RETRIES => {
                    tracing::warn!(%key, %error, "giving up on deployment until it changes");
                    Ok(())
                }
                result => result,
            }
        })
    }
}

#[cfg(test)]
mod tests;
