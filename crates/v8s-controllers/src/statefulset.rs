//! StatefulSet: pods with a stable name and ordinal each, created and removed in order,
//! updated revision by revision, each with its own claims.

mod claims;
mod control;
mod revisions;
mod set;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::apps::v1::ControllerRevision;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::jiff::Timestamp;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::selector::labels::Selector;

use self::claims::{
    ClaimPod, Claims, claims_match_retention_policy, has_unexpected_controller,
    is_claim_owner_up_to_date, updated_owner_refs,
};
use self::control::{
    Action, Observed, Plan, RECREATE_IN_PROGRESS, Revision, complete_update, inconsistent_status,
    plan, set_progressing,
};
pub use self::revisions::SetDefaults;
use self::revisions::{
    Choice, choose, expired, propose, restores_template, revision_name, template_of,
};
use self::set::{Set, Status, min_ready_seconds, ordinal, pod_name, pod_revision};
use crate::framework::resource::{
    CONTROLLER_REVISIONS, PERSISTENT_VOLUME_CLAIMS, PODS, STATEFUL_SETS,
};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, History, Informer, Owner, Reconciler,
    RefManager, is_controlled_by, is_pod_ready, next_availability_check, next_revision, pod_phase,
    selector, slow_start_batch, sort_revisions, update_status,
};

const KIND: &str = "StatefulSet";
const API_VERSION: &str = "apps/v1";
const COMPONENT: &str = "statefulset-controller";

pub struct StatefulSetController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    sets: Arc<Informer>,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
    history: History,
    queue: WorkQueue<ObjectKey>,
    events: EventRecorder,
    defaults: SetDefaults,
}

fn owner(meta: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &STATEFUL_SETS,
        api_version: API_VERSION,
        kind: KIND,
        meta,
    }
}

fn title(verb: &str) -> String {
    let mut chars = verb.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn aggregate(mut errors: Vec<String>) -> Result<(), Error> {
    match errors.len() {
        0 => Ok(()),
        1 => Err(Error::Invalid(errors.remove(0))),
        _ => Err(Error::Invalid(format!("[{}]", errors.join(", ")))),
    }
}

impl StatefulSetController {
    #[must_use]
    pub fn new(ctx: &Context, defaults: SetDefaults) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("statefulset-controller"),
            clock: ctx.clock.clone(),
            sets: ctx.informers.informer(&STATEFUL_SETS),
            pods: ctx.informers.informer(&PODS),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            history: History::new(
                ctx.client_for("statefulset-controller"),
                ctx.informers.informer(&CONTROLLER_REVISIONS),
            ),
            queue: WorkQueue::default(),
            events: ctx.recorder(COMPONENT),
            defaults,
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.sets.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.queue.add(change.key().clone());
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

    /// The set a controller reference points at, if it is still the same object.
    fn resolve(&self, pod: &ObjectMeta) -> Option<Object> {
        let reference = pod.controller()?;
        if &*reference.kind != KIND {
            return None;
        }
        self.sets
            .get(&pod.namespace, &reference.name)
            .filter(|set| set.meta.uid == reference.uid)
    }

    fn enqueue_controller(&self, pod: &ObjectMeta) -> Option<Object> {
        let set = self.resolve(pod)?;
        self.queue.add(ObjectKey::of(&set));
        Some(set)
    }

    /// Orphans wake every set whose selector matches them, so that one may adopt.
    fn enqueue_matching(&self, pod: &ObjectMeta) {
        for set in self.sets.in_namespace(&pod.namespace) {
            let matches = Set::decode(&set)
                .ok()
                .and_then(|view| selector(view.spec.selector.as_ref()).ok())
                .is_some_and(|selector| !selector.is_empty() && selector.matches(&pod.labels));
            if matches {
                self.queue.add(ObjectKey::of(&set));
            }
        }
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => {
                if new.meta.is_deleting() || new.meta.controller().is_some() {
                    self.enqueue_controller(&new.meta);
                } else {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Updated { old, new, .. } => {
                let labels_changed = old.meta.labels != new.meta.labels;
                let controller_changed = old.meta.controller() != new.meta.controller();
                if controller_changed && old.meta.controller().is_some() {
                    self.enqueue_controller(&old.meta);
                }
                if new.meta.controller().is_some() {
                    let Some(set) = self.enqueue_controller(&new.meta) else {
                        return;
                    };
                    // The pod turns available later without any event.
                    let min_ready = min_ready_seconds(&set);
                    let ready = |object: &Object| {
                        object.decode::<Pod>().is_ok_and(|pod| is_pod_ready(&pod))
                    };
                    if min_ready > 0 && !ready(old) && ready(new) {
                        let delay = Duration::from_secs(u64::try_from(min_ready).unwrap_or(0));
                        self.queue.add_after(ObjectKey::of(&set), delay);
                    }
                } else if labels_changed || controller_changed {
                    self.enqueue_matching(&new.meta);
                }
            }
            Change::Deleted { old, .. } => {
                self.enqueue_controller(&old.meta);
            }
        }
    }

    async fn adopt_orphan_revisions(
        &self,
        owner: Owner<'_>,
        selector: &Selector,
    ) -> Result<(), Error> {
        let mut orphans = self.history.list(&owner, selector);
        orphans.retain(|revision| revision.meta.controller().is_none());
        if !orphans.is_empty() {
            RefManager::new(&*self.client, owner, &CONTROLLER_REVISIONS)
                .claim(orphans, |_| true)
                .await?;
        }
        Ok(())
    }

    /// The pods that are the set's by selector and name: its own, and orphans it adopts.
    async fn claim_pods(
        &self,
        object: &Object,
        set: &Set,
        selector: &Selector,
    ) -> Result<Vec<(Object, Pod)>, Error> {
        let mut candidates = self.pods.in_namespace(&object.meta.namespace);
        candidates.retain(|pod| {
            pod.meta.controller().is_none() || is_controlled_by(&pod.meta, &object.meta.uid)
        });
        let claimed = RefManager::new(&*self.client, owner(&object.meta), &PODS)
            .claim(candidates, |pod| {
                selector.matches(&pod.meta.labels) && set.is_member(&pod.meta.name)
            })
            .await?;
        claimed
            .into_iter()
            .map(|object| {
                let mut pod: Pod = object.decode()?;
                if pod_phase(&pod).is_empty() {
                    // What the API defaults a stored pod's phase to.
                    pod.status.get_or_insert_default().phase = Some("Pending".into());
                }
                Ok((object, pod))
            })
            .collect()
    }

    /// The set's current and update revisions and its collision count. The update revision
    /// is the stored one that holds the set's template, made the newest, or a new one. The
    /// newest one also holds it when only defaults tell the two apart.
    async fn set_revisions(
        &self,
        object: &Object,
        set: &Set,
        revisions: &[ControllerRevision],
    ) -> Result<(ControllerRevision, ControllerRevision, i32), Error> {
        let owner = owner(&object.meta);
        let mut collision_count = set.status.collision_count.unwrap_or(0);
        let annotations = v8s_api::meta::annotations(&object.bytes)
            .map_err(|error| Error::Invalid(error.to_string()))?;
        let proposed = propose(
            &owner,
            set,
            &annotations,
            next_revision(revisions),
            collision_count,
        )?;
        let update = match (choose(revisions, &proposed), revisions.last()) {
            (Choice::Newest, Some(newest)) => newest.clone(),
            (Choice::Renumber(index), _) => {
                let number = proposed.revision.unwrap_or_default();
                self.history
                    .update_revision(&revisions[index], number)
                    .await?
            }
            (_, Some(newest)) if restores_template(newest, object.decode()?, self.defaults) => {
                newest.clone()
            }
            _ => {
                self.history
                    .create(&owner, &proposed, &mut collision_count)
                    .await?
            }
        };
        let current = revisions
            .iter()
            .find(|revision| revision_name(revision) == set.status.current_revision)
            .cloned()
            .unwrap_or_else(|| update.clone());
        Ok((current, update, collision_count))
    }

    async fn write_status(&self, object: &Object, status: &Status) -> Result<(), Error> {
        if update_status(&*self.client, &STATEFUL_SETS, object, status)
            .await
            .is_ok()
        {
            return Ok(());
        }
        // Once more against the current object; the cache may be a write behind.
        let fresh = self.client.get(&owner(&object.meta).target()).await?;
        update_status(&*self.client, &STATEFUL_SETS, &fresh, status).await?;
        Ok(())
    }

    /// Runs one step of the rollout and reports it. Returns the names of the current and
    /// update revisions once known, and the status reported.
    async fn update_set(
        &self,
        object: &Object,
        set: &Set,
        pods: &[(Object, Pod)],
        revisions: &[ControllerRevision],
        now: Timestamp,
    ) -> (Option<(String, String)>, Result<Status, Error>) {
        let (current, update, collision_count) =
            match self.set_revisions(object, set, revisions).await {
                Ok(found) => found,
                Err(error) => return (None, Err(error)),
            };
        let names = (
            revision_name(&current).to_owned(),
            revision_name(&update).to_owned(),
        );
        let claims: Claims = if set.spec.volume_claim_templates.is_empty() {
            Claims::new()
        } else {
            self.claims
                .in_namespace(&object.meta.namespace)
                .into_iter()
                .map(|claim| (claim.meta.name.to_string(), claim))
                .collect()
        };
        let typed: Vec<Pod> = pods.iter().map(|(_, pod)| pod.clone()).collect();
        let plan = plan(&Observed {
            set,
            current: &names.0,
            update: &names.1,
            collision_count,
            pods: &typed,
            claims: &claims,
            now,
        });
        let rollout = Rollout {
            controller: self,
            set,
            owner: owner(&object.meta),
            pods,
            claims: Mutex::new(claims),
            current: (&names.0, template_of(&current)),
            update: (&names.1, template_of(&update)),
        };
        let (mut status, outcome) = rollout.run(plan, now).await;
        drop(rollout);
        complete_update(set, &mut status, now);
        let written = if inconsistent_status(set, &status) {
            self.write_status(object, &status).await
        } else {
            Ok(())
        };
        (Some(names), outcome.and(written).map(|()| status))
    }

    /// Deletes the oldest revisions beyond the history limit that no pod runs and the set
    /// does not point at.
    async fn truncate_history(
        &self,
        set: &Set,
        pods: &[(Object, Pod)],
        revisions: &[ControllerRevision],
        names: Option<&(String, String)>,
    ) -> Result<(), Error> {
        let mut live: BTreeSet<&str> = pods.iter().map(|(_, pod)| pod_revision(pod)).collect();
        if let Some((current, update)) = names {
            live.insert(current);
            live.insert(update);
        }
        for revision in expired(revisions, &live, set.revision_history_limit()) {
            self.history.delete(revision).await?;
        }
        Ok(())
    }

    async fn sync_set(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.sets.get_key(key) else {
            return Ok(());
        };
        let set = Set::decode(&object)?;
        let Ok(selector) = selector(set.spec.selector.as_ref()) else {
            // Validation lets no such selector through; retrying would not mend it.
            return Ok(());
        };
        let owner = owner(&object.meta);
        self.adopt_orphan_revisions(owner, &selector).await?;
        let pods = self.claim_pods(&object, &set, &selector).await?;

        let mut revisions = self
            .history
            .list(&owner, &selector)
            .iter()
            .map(Object::decode)
            .collect::<Result<Vec<ControllerRevision>, _>>()?;
        sort_revisions(&mut revisions);

        let now = self.clock.now();
        let (names, outcome) = self.update_set(&object, &set, &pods, &revisions, now).await;
        let truncated = self
            .truncate_history(&set, &pods, &revisions, names.as_ref())
            .await;
        let status = outcome?;
        truncated?;

        let min_ready = set.spec.min_ready_seconds;
        if min_ready > 0 && status.ready_replicas != status.available_replicas {
            let typed: Vec<Pod> = pods.into_iter().map(|(_, pod)| pod).collect();
            let wait = next_availability_check(&typed, min_ready, now)
                .unwrap_or(Duration::from_secs(u64::try_from(min_ready).unwrap_or(0)));
            self.queue.add_after(key.clone(), wait);
        }
        Ok(())
    }
}

/// One sync's writes: the plan's actions against the API.
struct Rollout<'a> {
    controller: &'a StatefulSetController,
    set: &'a Set,
    owner: Owner<'a>,
    pods: &'a [(Object, Pod)],
    /// The claims as cached when the sync began, plus what this sync wrote.
    claims: Mutex<Claims>,
    /// Name and pod template of the revisions.
    current: (&'a str, Value),
    update: (&'a str, Value),
}

impl Rollout<'_> {
    async fn run(&self, plan: Plan, now: Timestamp) -> (Status, Result<(), Error>) {
        let mut status = plan.status;
        for phase in &plan.phases {
            if phase.burst {
                let units = &phase.units;
                let (_, failure) =
                    slow_start_batch(units.len(), 1, |index| self.unit(&units[index])).await;
                if let Some(error) = failure {
                    return (status, Err(error));
                }
                continue;
            }
            for action in phase.units.iter().flatten() {
                if let Action::Progressing { message } = action {
                    set_progressing(&mut status, "True", RECREATE_IN_PROGRESS, message, now);
                    continue;
                }
                if let Err(error) = self.act(action).await {
                    return (status, Err(error));
                }
                if let Action::Delete {
                    for_update: true, ..
                } = action
                {
                    status.current_replicas -= 1;
                }
            }
        }
        (
            status,
            plan.failure.map_or(Ok(()), |m| Err(Error::Invalid(m))),
        )
    }

    async fn unit(&self, actions: &[Action]) -> Result<(), Error> {
        for action in actions {
            self.act(action).await?;
        }
        Ok(())
    }

    async fn act(&self, action: &Action) -> Result<(), Error> {
        match action {
            Action::Create { ordinal, revision } => self.create_pod(*ordinal, *revision).await,
            Action::Delete { pod, .. } => self.delete_pod(pod).await,
            Action::CreateClaims { pod } => {
                let (_, pod) = self.pod(pod)?;
                let pod = ClaimPod::of(pod);
                self.create_claims(pod).await?;
                self.update_claim_owners(pod)
                    .await
                    .inspect_err(|error| self.pod_event("update", pod.name, Some(error)))
            }
            Action::UpdateClaimOwners { pod } => {
                let (_, pod) = self.pod(pod)?;
                self.update_claim_owners(ClaimPod::of(pod)).await
            }
            Action::Update { pod } => self.update_pod(pod).await,
            Action::Progressing { .. } => Ok(()),
        }
    }

    fn pod(&self, name: &str) -> Result<&(Object, Pod), Error> {
        self.pods
            .iter()
            .find(|(_, pod)| pod_name(pod) == name)
            .ok_or_else(|| Error::Invalid(format!("pod {name} is not one of the set's")))
    }

    fn claim(&self, name: &str) -> Option<Object> {
        self.claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    fn remember_claim(&self, claim: Object) {
        self.claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(claim.meta.name.to_string(), claim);
    }

    fn pod_event(&self, verb: &str, pod: &str, error: Option<&Error>) {
        let (verb, set) = (title(verb), self.set.name());
        match error {
            None => self.controller.events.event(
                &self.owner,
                EventType::Normal,
                &format!("Successful{verb}"),
                format!("{verb} Pod {pod} in StatefulSet {set} successful"),
            ),
            Some(error) => self.controller.events.event(
                &self.owner,
                EventType::Warning,
                &format!("Failed{verb}"),
                format!("{verb} Pod {pod} in StatefulSet {set} failed error: {error}"),
            ),
        }
    }

    fn claim_event(&self, claim: &str, pod: &str, error: Option<&Error>) {
        let set = self.set.name();
        match error {
            None => self.controller.events.event(
                &self.owner,
                EventType::Normal,
                "SuccessfulCreate",
                format!("Create Claim {claim} Pod {pod} in StatefulSet {set} success"),
            ),
            Some(error) => self.controller.events.event(
                &self.owner,
                EventType::Warning,
                "FailedCreate",
                format!(
                    "Create Claim {claim} for Pod {pod} in StatefulSet {set} failed error: {error}"
                ),
            ),
        }
    }

    /// Creates the pod's claims that do not exist. A claim on its way out fails the pod: it
    /// must be gone before a new one of its name can be made.
    async fn create_claims(&self, pod: ClaimPod<'_>) -> Result<(), Error> {
        let namespace = &*self.owner.meta.namespace;
        let scope = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS.clone(), namespace);
        let mut errors = Vec::new();
        for (template, claim) in self.set.claims(pod.ordinal) {
            let name = self.set.claim_name(&template, pod.ordinal);
            match self.claim(&name) {
                Some(existing) if existing.meta.is_deleting() => {
                    errors.push(format!("pvc {name} is being deleted"));
                }
                Some(_) => {}
                None => {
                    let body = Bytes::from(claim.to_string());
                    let created = self
                        .controller
                        .client
                        .create(&scope, body, &WriteOptions::default())
                        .await;
                    match created {
                        Ok(created) => {
                            self.remember_claim(created);
                            self.claim_event(&name, pod.name, None);
                        }
                        Err(status) => {
                            let exists = status.is_already_exists();
                            let error = Error::from(status);
                            errors.push(format!("failed to create PVC {name}: {error}"));
                            if !exists {
                                self.claim_event(&name, pod.name, Some(&error));
                            }
                        }
                    }
                }
            }
        }
        aggregate(errors)
    }

    /// Gives the pod's claims the owners the retention policy asks for.
    async fn update_claim_owners(&self, pod: ClaimPod<'_>) -> Result<(), Error> {
        let names: Vec<String> = self
            .set
            .claim_template_names()
            .map(|template| self.set.claim_name(template, pod.ordinal))
            .collect();
        for name in names {
            let Some(claim) = self.claim(&name) else {
                continue;
            };
            if has_unexpected_controller(&claim.meta, self.set, pod) {
                self.controller.events.event(
                    &self.owner,
                    EventType::Warning,
                    "ConflictingController",
                    format!(
                        "PersistentVolumeClaim {name} has a conflicting OwnerReference that acts \
                         as a manging controller, the retention policy is ignored for this claim"
                    ),
                );
            }
            if is_claim_owner_up_to_date(&claim.meta, self.set, pod) {
                continue;
            }
            let patch = json!({"metadata": {
                "uid": &*claim.meta.uid,
                "resourceVersion": &*claim.meta.resource_version,
                "ownerReferences": updated_owner_refs(&claim, self.set, pod)?,
            }});
            let target = ResourceRef::namespaced(
                PERSISTENT_VOLUME_CLAIMS.clone(),
                &*claim.meta.namespace,
                name.as_str(),
            );
            let updated = self
                .controller
                .client
                .patch(
                    &target,
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await
                .map_err(|status| {
                    Error::Invalid(format!(
                        "could not update claim {name} for delete policy ownerRefs: {status}"
                    ))
                })?;
            self.remember_claim(updated);
        }
        Ok(())
    }

    async fn create_pod(&self, ordinal: i32, revision: Revision) -> Result<(), Error> {
        let (revision, template) = match revision {
            Revision::Current => &self.current,
            Revision::Update => &self.update,
        };
        let name = self.set.pod_name(ordinal);
        let claim_pod = ClaimPod {
            name: &name,
            uid: "",
            ordinal,
        };
        let pod = self.set.new_pod(&self.owner, template, ordinal, revision)?;
        if let Err(error) = self.create_claims(claim_pod).await {
            self.pod_event("create", &name, Some(&error));
            return Err(error);
        }
        let scope = ResourceScope::namespaced(PODS.clone(), &*self.owner.meta.namespace);
        let created = self
            .controller
            .client
            .create(
                &scope,
                Bytes::from(pod.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(Error::from);
        if matches!(&created, Err(Error::Api(status)) if status.is_already_exists()) {
            return created;
        }
        if let Err(error) = self.update_claim_owners(claim_pod).await {
            self.pod_event("update", &name, Some(&error));
            return Err(error);
        }
        self.pod_event("create", &name, created.as_ref().err());
        created
    }

    async fn delete_pod(&self, name: &str) -> Result<(), Error> {
        let target = ResourceRef::namespaced(PODS.clone(), &*self.owner.meta.namespace, name);
        match self
            .controller
            .client
            .delete(&target, &DeleteOptions::default())
            .await
        {
            Err(status) if !status.is_not_found() => {
                let error = Error::from(status);
                self.pod_event("delete", name, Some(&error));
                Err(error)
            }
            _ => {
                self.pod_event("delete", name, None);
                Ok(())
            }
        }
    }

    /// Restores what the set dictates of a pod: its identity labels, the volumes of its
    /// claims, and the owners of those claims.
    async fn update_pod(&self, name: &str) -> Result<(), Error> {
        let (object, pod) = self.pod(name)?;
        let claim_pod = ClaimPod::of(pod);
        let ordinal = ordinal(pod);
        let mut value: Value = object.decode()?;
        let mut consistent = true;
        if !self.set.identity_matches(pod) {
            self.set.update_identity(&mut value, ordinal)?;
            consistent = false;
        }
        let report = |error: &Error| self.pod_event("update", name, Some(error));
        if !self.set.storage_matches(pod) {
            self.set.update_storage(&mut value, ordinal)?;
            consistent = false;
            self.create_claims(claim_pod).await.inspect_err(report)?;
        }
        let claims_match = {
            let claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
            claims_match_retention_policy(self.set, &claims, claim_pod)
        };
        if !claims_match {
            self.update_claim_owners(claim_pod)
                .await
                .inspect_err(report)?;
            consistent = false;
        }
        if consistent {
            return Ok(());
        }
        let target = ResourceRef::namespaced(PODS.clone(), &*self.owner.meta.namespace, name);
        let updated = self
            .controller
            .client
            .update(
                &target,
                Bytes::from(value.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(Error::from);
        self.pod_event("update", name, updated.as_ref().err());
        updated
    }
}

impl Reconciler for StatefulSetController {
    fn name(&self) -> &'static str {
        COMPONENT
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
