//! Job: runs pods until enough of them have succeeded, or until the job has failed.
//!
//! Every pod of a job carries a finalizer until the job's status has counted it. A finished
//! pod is first listed in `status.uncountedTerminatedPods`, then loses the finalizer, then
//! moves from the list into the counters; so no pod is lost or counted twice whenever the
//! controller stops in between.
//!
//! [`JobController`] reconciles jobs. [`OrphanPods`] takes the finalizer off pods whose job
//! is finished or gone; run both.

mod api;
mod backoff;
mod decide;
mod failure_policy;
mod indexed;
pub mod metrics;
mod success_policy;
mod tracking;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde_json::json;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::{RateLimit, WorkQueue};
use v8s_api::client::{BoxFuture, Client, Object};
use v8s_api::ident::ResourceRef;
use v8s_api::meta::{ObjectMeta, OwnerReference};

use self::api::{
    Brief, COMPLETE, Condition, Job, SUSPENDED, Spec, Status, TRACKING_FINALIZER,
    add_tracking_finalizer, name as pod_name, uid as pod_uid,
};
use self::backoff::{BackoffRecord, BackoffStore};
use self::decide::{Manage, Tally};
use self::indexed::{add_completion_index_env, new_index_failure_counts, set_completion_index};
use self::metrics::{Action, Counters};
use self::tracking::FinalizerExpectations;
use crate::framework::resource::{JOBS, PODS};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Expectations, Informer, Owner, PodControl,
    Reconciler, RefManager, is_controlled_by, is_pod_ready, selector, slow_start_batch,
    update_status,
};

/// Pod events of a job are gathered for this long before the job is synced.
const SYNC_BATCH_PERIOD: Duration = Duration::from_secs(1);
const SLOW_START_INITIAL_BATCH: usize = 1;
const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

/// Failed syncs retry after 1 s, doubling up to a minute, with no limit across keys.
const fn api_backoff() -> RateLimit {
    RateLimit {
        base: Duration::from_secs(1),
        max: Duration::from_secs(60),
        qps: 1e9,
        burst: u32::MAX,
    }
}

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

fn expected(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn owner(job: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &JOBS,
        api_version: "batch/v1",
        kind: "Job",
        meta: job,
    }
}

fn has_tracking_finalizer(pod: &ObjectMeta) -> bool {
    pod.finalizers
        .iter()
        .any(|finalizer| &**finalizer == TRACKING_FINALIZER)
}

/// What it takes to rewrite a pod's finalizers.
struct PodRef<'a> {
    namespace: &'a str,
    name: &'a str,
    uid: &'a str,
    resource_version: &'a str,
    finalizers: Vec<&'a str>,
}

impl<'a> From<&'a Pod> for PodRef<'a> {
    fn from(pod: &'a Pod) -> Self {
        let meta = &pod.metadata;
        Self {
            namespace: meta.namespace.as_deref().unwrap_or_default(),
            name: meta.name.as_deref().unwrap_or_default(),
            uid: meta.uid.as_deref().unwrap_or_default(),
            resource_version: meta.resource_version.as_deref().unwrap_or_default(),
            finalizers: meta
                .finalizers
                .iter()
                .flatten()
                .map(String::as_str)
                .collect(),
        }
    }
}

impl<'a> From<&'a ObjectMeta> for PodRef<'a> {
    fn from(meta: &'a ObjectMeta) -> Self {
        Self {
            namespace: &meta.namespace,
            name: &meta.name,
            uid: &meta.uid,
            resource_version: &meta.resource_version,
            finalizers: meta.finalizers.iter().map(|f| &**f).collect(),
        }
    }
}

pub struct JobController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    jobs: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    /// Pods that may carry the tracking finalizer without a job that would remove it.
    orphan_queue: WorkQueue<ObjectKey>,
    expectations: Expectations,
    finalizer_expectations: FinalizerExpectations,
    backoff: BackoffStore,
    /// UIDs of jobs this controller has marked finished and not yet seen so in its cache.
    /// At most one entry per job that exists.
    finished: Mutex<BTreeSet<Box<str>>>,
    pod_control: PodControl,
    events: EventRecorder,
}

impl JobController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("job-controller"),
            clock: ctx.clock.clone(),
            jobs: ctx.informers.informer(&JOBS),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::new(api_backoff()),
            orphan_queue: WorkQueue::new(api_backoff()),
            expectations: Expectations::new(ctx.clock.clone()),
            finalizer_expectations: FinalizerExpectations::default(),
            backoff: BackoffStore::default(),
            finished: Mutex::default(),
            pod_control: ctx.pod_control("job-controller", "job-controller"),
            events: ctx.recorder("job-controller"),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.jobs.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_job_change(change);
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

    /// The second work loop of the controller.
    #[must_use]
    pub fn orphan_pods(self: &Arc<Self>) -> Arc<OrphanPods> {
        Arc::new(OrphanPods(self.clone()))
    }

    fn finished(&self) -> MutexGuard<'_, BTreeSet<Box<str>>> {
        self.finished.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enqueue_batched(&self, job: &Object) {
        self.queue.add_after(ObjectKey::of(job), SYNC_BATCH_PERIOD);
    }

    /// Queues every pod the job's selector matches for a look at its finalizer.
    fn enqueue_selected_pods(&self, job: &Object) {
        let Ok(selector) = job
            .decode::<Brief>()
            .map_err(Error::from)
            .and_then(|brief| selector(brief.spec.selector.as_ref()))
        else {
            return;
        };
        for pod in self.pods.select(&job.meta.namespace, &selector) {
            self.orphan_queue.add(ObjectKey::of(&pod));
        }
    }

    fn on_job_deleted(&self, key: &ObjectKey, job: &Object) {
        self.queue.add(key.clone());
        self.finished().remove(&job.meta.uid);
        self.enqueue_selected_pods(job);
        // A job that takes over the name starts clean.
        let job_key = key.to_string();
        self.expectations.delete(&job_key);
        self.backoff.remove(&job_key);
    }

    fn on_job_updated(&self, key: &ObjectKey, old: &Object, new: &Object) {
        let Ok(brief) = new.decode::<Brief>() else {
            return;
        };
        if brief.status.is_finished() {
            // No pod of a finished job should still have its finalizer; this is the net below.
            self.enqueue_selected_pods(new);
            return;
        }
        if new.meta.generation == old.meta.generation {
            // A status change, typically after pod events: gather more of them.
            self.enqueue_batched(new);
        } else {
            self.queue.add(key.clone());
        }
        if let (Some(started), Some(deadline)) =
            (&brief.status.start_time, brief.spec.active_deadline_seconds)
        {
            let before = old
                .decode::<Brief>()
                .ok()
                .and_then(|old| old.spec.active_deadline_seconds);
            if before != Some(deadline) {
                let left = SignedDuration::from_secs(deadline)
                    .checked_sub(self.clock.now().duration_since(started.0))
                    .unwrap_or(SignedDuration::ZERO);
                self.queue
                    .add_after(key.clone(), Duration::try_from(left).unwrap_or_default());
            }
        }
    }

    fn on_job_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, .. } => self.queue.add(key.clone()),
            Change::Updated { key, old, new } if old.meta.uid != new.meta.uid => {
                self.on_job_deleted(key, old);
                self.queue.add(key.clone());
            }
            Change::Updated { key, old, new } => self.on_job_updated(key, old, new),
            Change::Deleted { key, old } => self.on_job_deleted(key, old),
        }
    }

    /// The job a controller reference points at, if it is still the same object.
    fn resolve(&self, namespace: &str, reference: &OwnerReference) -> Option<Object> {
        if &*reference.kind != "Job" {
            return None;
        }
        self.jobs
            .get(namespace, &reference.name)
            .filter(|job| job.meta.uid == reference.uid)
    }

    /// Wakes the jobs whose selector matches an orphan, so that one may adopt it.
    fn enqueue_matching_jobs(&self, pod: &ObjectMeta) {
        if pod.labels.is_empty() {
            return;
        }
        for job in self.jobs.in_namespace(&pod.namespace) {
            let matches = job
                .decode::<Brief>()
                .ok()
                .and_then(|brief| selector(brief.spec.selector.as_ref()).ok())
                .is_some_and(|selector| selector.matches(&pod.labels));
            if matches {
                self.enqueue_batched(&job);
            }
        }
    }

    fn enqueue_orphan(&self, pod: &ObjectMeta) {
        if has_tracking_finalizer(pod) {
            self.orphan_queue
                .add(ObjectKey::new(&pod.namespace, &pod.name));
        }
    }

    /// `gone` tells the removal of the pod from one more step of its deletion.
    fn on_pod_deleted(&self, pod: &ObjectMeta, gone: bool) {
        let Some(reference) = pod.controller() else {
            // The garbage collector may have taken the reference off a job's pod.
            self.enqueue_orphan(pod);
            return;
        };
        let job = self.resolve(&pod.namespace, reference).filter(|job| {
            job.decode::<Brief>()
                .is_ok_and(|brief| !brief.status.is_finished())
        });
        let Some(job) = job else {
            // No sync will remove this finalizer.
            self.enqueue_orphan(pod);
            return;
        };
        let job_key = ObjectKey::of(&job).to_string();
        self.expectations.deletion_observed(&job_key);
        if gone || !has_tracking_finalizer(pod) {
            self.finalizer_expectations
                .removal_observed(&job_key, &pod.uid);
        }
        self.enqueue_batched(&job);
    }

    fn on_pod_added(&self, pod: &ObjectMeta) {
        if pod.is_deleting() {
            // A restart shows pods that are already on their way out.
            self.on_pod_deleted(pod, false);
            return;
        }
        if let Some(reference) = pod.controller() {
            if let Some(job) = self.resolve(&pod.namespace, reference) {
                self.expectations
                    .creation_observed(&ObjectKey::of(&job).to_string());
                self.enqueue_batched(&job);
            }
            return;
        }
        self.enqueue_orphan(pod);
        self.enqueue_matching_jobs(pod);
    }

    fn on_pod_updated(&self, old: &ObjectMeta, new: &ObjectMeta) {
        if new.is_deleting() {
            // The deletion timestamp is the first sign of a deletion; the job should replace
            // the pod now, not when the kubelet is done with it.
            self.on_pod_deleted(new, false);
            return;
        }
        let finalizer_removed = !has_tracking_finalizer(new);
        let observe = |job: &Object| {
            if finalizer_removed {
                self.finalizer_expectations
                    .removal_observed(&ObjectKey::of(job).to_string(), &new.uid);
            }
            self.enqueue_batched(job);
        };
        let controller_changed = old.controller() != new.controller();
        if controller_changed
            && let Some(reference) = old.controller()
            && let Some(job) = self.resolve(&old.namespace, reference)
        {
            observe(&job);
        }
        if let Some(reference) = new.controller() {
            if let Some(job) = self.resolve(&new.namespace, reference) {
                observe(&job);
            }
            return;
        }
        self.enqueue_orphan(new);
        if controller_changed || old.labels != new.labels {
            self.enqueue_matching_jobs(new);
        }
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { new, .. } => {
                metrics::pod_changed(None, Some(new));
                self.on_pod_added(&new.meta);
            }
            Change::Updated { old, new, .. } => {
                metrics::pod_changed(Some(old), Some(new));
                self.on_pod_updated(&old.meta, &new.meta);
            }
            Change::Deleted { old, .. } => {
                metrics::pod_changed(Some(old), None);
                self.on_pod_deleted(&old.meta, true);
            }
        }
    }

    /// Removes the tracking finalizer. Returns whether a pod was changed, which its update
    /// will show; `false` if the pod is gone or has no such finalizer.
    async fn remove_tracking_finalizer(&self, pod: PodRef<'_>) -> Result<bool, Error> {
        if !pod.finalizers.contains(&TRACKING_FINALIZER) {
            return Ok(false);
        }
        let patch = |resource_version: &str, finalizers: &[&str]| {
            let rest: Vec<&str> = finalizers
                .iter()
                .copied()
                .filter(|finalizer| *finalizer != TRACKING_FINALIZER)
                .collect();
            json!({"metadata": {
                "uid": pod.uid,
                "resourceVersion": resource_version,
                "finalizers": rest,
            }})
        };
        let first = patch(pod.resource_version, &pod.finalizers);
        match self
            .pod_control
            .patch(pod.namespace, pod.name, &first)
            .await
        {
            Ok(_) => return Ok(true),
            Err(Error::Api(status)) if status.is_not_found() => return Ok(false),
            // The cached pod is behind; look at the current one.
            Err(Error::Api(status)) if status.is_conflict() || status.is_invalid() => {}
            Err(error) => return Err(error),
        }
        let target = ResourceRef::namespaced(PODS.clone(), pod.namespace, pod.name);
        let fresh = match self.client.get(&target).await {
            Ok(fresh) if &*fresh.meta.uid == pod.uid && has_tracking_finalizer(&fresh.meta) => {
                fresh
            }
            Ok(_) => return Ok(false),
            Err(status) if status.is_not_found() => return Ok(false),
            Err(status) => return Err(status.into()),
        };
        let current = PodRef::from(&*fresh.meta);
        let second = patch(current.resource_version, &current.finalizers);
        match self
            .pod_control
            .patch(pod.namespace, pod.name, &second)
            .await
        {
            Ok(_) => Ok(true),
            Err(Error::Api(status)) if status.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn sync_orphan_pod(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(pod) = self.pods.get_key(key) else {
            return Ok(());
        };
        if let Some(reference) = pod.meta.controller() {
            if &*reference.kind != "Job" || &*reference.api_version != "batch/v1" {
                return Ok(());
            }
            if let Some(job) = self.resolve(&pod.meta.namespace, reference) {
                let brief: Brief = job.decode()?;
                // Another controller's job keeps its finalizers; an unfinished job of ours
                // removes them itself.
                if brief.spec.managed_externally() || !brief.status.is_finished() {
                    return Ok(());
                }
            }
        }
        self.remove_tracking_finalizer(PodRef::from(&*pod.meta))
            .await?;
        Ok(())
    }

    /// The pods of a job: those it controls and still selects, plus matching orphans, which
    /// it adopts with the tracking finalizer.
    async fn pods_for_job(&self, job: &Object, spec: &Spec) -> Result<Vec<Pod>, Error> {
        let selector = selector(spec.selector.as_ref())?;
        let candidates = self
            .pods
            .in_namespace(&job.meta.namespace)
            .into_iter()
            .filter(|pod| {
                pod.meta.controller().is_none() || is_controlled_by(&pod.meta, &job.meta.uid)
            })
            .collect();
        let finalizers = [TRACKING_FINALIZER];
        let claimed = RefManager::new(&*self.client, owner(&job.meta), &PODS)
            .with_finalizers(&finalizers)
            .claim(candidates, |pod| selector.matches(&pod.meta.labels))
            .await?;
        Ok(claimed
            .iter()
            .map(Object::decode::<Pod>)
            .collect::<Result<_, _>>()?)
    }

    /// Deletes pods of a job that is finishing. They keep their finalizer and are counted
    /// before they go. Returns how many ready pods and how many pods in all were deleted.
    async fn delete_active_pods(
        &self,
        job: &Owner<'_>,
        pods: &[&Pod],
    ) -> (i32, i32, Result<(), Error>) {
        let (mut deleted_ready, mut deleted, mut result) = (0, 0, Ok(()));
        for pod in pods {
            match self.pod_control.delete(job, pod_name(pod)).await {
                Err(error) if !matches!(&error, Error::Api(status) if status.is_not_found()) => {
                    result = result.and(Err(error));
                }
                _ => {
                    deleted += 1;
                    deleted_ready += i32::from(is_pod_ready(pod));
                }
            }
        }
        (deleted_ready, deleted, result)
    }

    /// Deletes pods a job no longer wants, finalizer first: they are not counted. Returns
    /// how many ready pods and how many pods in all were deleted.
    async fn delete_job_pods(
        &self,
        job: &Owner<'_>,
        job_key: &str,
        pods: &[&Pod],
    ) -> (i32, i32, Result<(), Error>) {
        let (mut deleted_ready, mut deleted, mut result) = (0, 0, Ok(()));
        for pod in pods {
            let removal = match self.remove_tracking_finalizer(PodRef::from(*pod)).await {
                Ok(_) => self.pod_control.delete(job, pod_name(pod)).await,
                Err(error) => Err(error),
            };
            let gone = matches!(&removal, Err(Error::Api(status)) if status.is_not_found());
            if removal.is_err() {
                // No event will tell of this deletion.
                self.expectations.deletion_observed(job_key);
            }
            match removal {
                Err(error) if !gone => result = result.and(Err(error)),
                _ => {
                    deleted += 1;
                    deleted_ready += i32::from(is_pod_ready(pod));
                }
            }
        }
        (deleted_ready, deleted, result)
    }

    async fn create_pod(
        &self,
        job: &Owner<'_>,
        spec: &Spec,
        index: Option<i32>,
        replaced: Option<&Pod>,
    ) -> Result<(), Error> {
        let failure_counts = spec
            .backoff_limit_per_index
            .map(|_| new_index_failure_counts(spec, replaced));
        let created = self
            .pod_control
            .create(job, &spec.template, |pod| {
                add_tracking_finalizer(pod);
                if spec.is_indexed() {
                    add_completion_index_env(pod);
                }
                if let Some(index) = index {
                    set_completion_index(pod, &job.meta.name, index, failure_counts);
                }
            })
            .await;
        match created {
            // The namespace is going away; there is nothing to retry.
            Err(Error::Api(status)) if status.cause(NAMESPACE_TERMINATING_CAUSE).is_some() => {
                Ok(())
            }
            created => created.map(drop),
        }
    }

    /// Brings the number of active pods to what the job wants. Returns that number as it is
    /// afterwards, and what was done.
    async fn manage(
        &self,
        job: &ObjectMeta,
        spec: &Spec,
        tally: &mut Tally<'_>,
        backoff: &BackoffRecord,
        now: Timestamp,
    ) -> (i32, Action, Result<(), Error>) {
        let key = ObjectKey::new(&job.namespace, &job.name);
        let job_key = key.to_string();
        let owner = owner(job);
        let active = count(tally.active.len());
        match decide::manage(spec, tally, backoff, now) {
            Manage::Delete(pods) => {
                self.expectations
                    .expect_deletions(&job_key, expected(pods.len()));
                let (removed_ready, removed, result) =
                    self.delete_job_pods(&owner, &job_key, &pods).await;
                tally.terminating += removed;
                tally.ready -= removed_ready;
                (active - removed, Action::PodsDeleted, result)
            }
            Manage::Wait(wait) => {
                self.queue.add_after(key, wait.max(SYNC_BATCH_PERIOD));
                (active, Action::PodsCreated, Ok(()))
            }
            Manage::Create {
                count: wanted,
                indexes,
            } => {
                self.expectations
                    .expect_creations(&job_key, expected(wanted));
                let (indexes, delayed) = (&indexes, &tally.delayed_deletion);
                let owner = &owner;
                let (created, failure) =
                    slow_start_batch(wanted, SLOW_START_INITIAL_BATCH, |n| async move {
                        let index = indexes.get(n).copied();
                        let replaced = index.and_then(|index| delayed.get(&index).copied());
                        self.create_pod(owner, spec, index, replaced).await
                    })
                    .await;
                // Creations that failed or were not attempted will never be observed.
                self.expectations
                    .lower(&job_key, expected(wanted - created), 0);
                (
                    active.saturating_add(count(created)),
                    Action::PodsCreated,
                    failure.map_or(Ok(()), Err),
                )
            }
            Manage::Nothing => (active, Action::Tracking, Ok(())),
        }
    }

    fn record_finished(&self, job: &ObjectMeta, spec: &Spec, status: &Status, with: &Condition) {
        metrics::finished(spec, with);
        let job = owner(job);
        if with.type_ == COMPLETE {
            if spec
                .completions()
                .is_some_and(|completions| status.succeeded > completions)
            {
                self.events.event(
                    &job,
                    EventType::Warning,
                    "TooManySucceededPods",
                    "Too many succeeded pods running after completion count reached",
                );
            }
            self.events
                .event(&job, EventType::Normal, "Completed", "Job completed");
        } else {
            self.events
                .event(&job, EventType::Warning, &with.reason, &*with.message);
        }
    }

    /// Counts finished pods in the status and removes their finalizers, in the order that
    /// survives a crash at any point, and declares the job finished when that is due.
    async fn track(
        &self,
        job: &mut Object,
        spec: &Spec,
        status: &mut Status,
        tally: &mut Tally<'_>,
        backoff: BackoffRecord,
        needs_flush: bool,
    ) -> Result<(), Error> {
        let job_key = ObjectKey::of(job).to_string();
        let now = self.clock.now();
        let mut counters = Counters::of(status);
        let mut tracking = decide::track(
            spec,
            job.meta.is_deleting(),
            tally,
            status,
            needs_flush,
            now,
        );
        let mut needs_flush = tracking.needs_flush;
        if needs_flush {
            *job = update_status(&*self.client, &JOBS, job, status).await?;
            self.backoff.update(&job_key, backoff);
            counters.advance(spec, status);
            needs_flush = false;
        }
        metrics::failures_handled(&tracking.failures_by_action);
        let mut removal = Ok(());
        if !tracking.remove_finalizer.is_empty() {
            self.finalizer_expectations.expect_removed(
                &job_key,
                tracking.remove_finalizer.iter().map(|pod| pod_uid(pod)),
            );
            for pod in &tracking.remove_finalizer {
                let removed = self.remove_tracking_finalizer(PodRef::from(*pod)).await;
                if !matches!(removed, Ok(true)) {
                    // No update of the pod will follow.
                    self.finalizer_expectations
                        .removal_observed(&job_key, pod_uid(pod));
                }
                match removed {
                    Ok(_) => {
                        tracking.uids_with_finalizer.remove(pod_uid(pod));
                    }
                    Err(error) => removal = removal.and(Err(error)),
                }
            }
        }
        needs_flush |=
            decide::clean_uncounted_pods_without_finalizers(status, &tracking.uids_with_finalizer);
        if let Err(error) = removal {
            if needs_flush {
                // Keep the progress made with the other pods.
                update_status(&*self.client, &JOBS, job, status).await?;
            }
            return Err(error);
        }
        let finished =
            !tracking.reached_max_uncounted && decide::enact_job_finished(tally, status, now);
        if finished || needs_flush {
            *job = update_status(&*self.client, &JOBS, job, status).await?;
            if let (true, Some(with)) = (finished, &tally.finished) {
                self.record_finished(&job.meta, spec, status, with);
                self.finished().insert(job.meta.uid.clone());
            }
            counters.advance(spec, status);
        }
        Ok(())
    }

    async fn sync_job(&self, key: &ObjectKey) -> Result<(), Error> {
        let started = Instant::now();
        let job_key = key.to_string();
        let Some(job) = self.jobs.get_key(key) else {
            self.expectations.delete(&job_key);
            self.finalizer_expectations.delete(&job_key);
            self.backoff.remove(&job_key);
            return Ok(());
        };
        let Job { spec, status } = job.decode::<Job>()?;
        // A job queued before it was replaced by one that another controller manages may
        // still get here.
        if spec.managed_externally() {
            return Ok(());
        }
        if status.is_finished() {
            self.backoff.remove(&job_key);
            self.finished().remove(&job.meta.uid);
            return Ok(());
        }
        if self.finished().contains(&job.meta.uid) {
            return Ok(());
        }
        if spec.has_unknown_completion_mode() {
            self.events.event(
                &owner(&job.meta),
                EventType::Warning,
                "UnknownCompletionMode",
                "Skipped Job sync because completion mode is unknown",
            );
            return Ok(());
        }
        let mut action = Action::Reconciling;
        let result = self.reconcile(key, job, &spec, status, &mut action).await;
        metrics::synced(&spec, result.is_ok(), action, started.elapsed());
        result
    }

    /// Syncs a job that is this controller's and not finished.
    async fn reconcile(
        &self,
        key: &ObjectKey,
        mut job: Object,
        spec: &Spec,
        mut status: Status,
        action: &mut Action,
    ) -> Result<(), Error> {
        let job_key = key.to_string();
        let meta = job.meta.clone();
        status.uncounted_terminated_pods.get_or_insert_default();

        // Before the pods are listed: a pod that shows up in between would otherwise be
        // counted without its expectation.
        let satisfied = self.expectations.satisfied(&job_key);
        let pods = self.pods_for_job(&job, spec).await?;
        let now = self.clock.now();
        let mut tally = decide::tally(
            spec,
            &status,
            &pods,
            self.finalizer_expectations.expected(&job_key),
        );
        let mut active = count(tally.active.len());
        if status.start_time.is_none() && !spec.suspended() {
            status.start_time = Some(Time(now));
        }
        let backoff = self
            .backoff
            .get(&job_key)
            .after(&tally.new_succeeded, &tally.new_failed);
        if let Some(until_deadline) = decide::evaluate(spec, &status, &mut tally, now) {
            self.queue.add_after(key.clone(), until_deadline);
        }

        let mut suspend_changed = false;
        let managed = if tally.finished.is_some() {
            let (deleted_ready, deleted, result) =
                self.delete_active_pods(&owner(&meta), &tally.active).await;
            if deleted != active || !satisfied {
                // Pods remain, or the cache does not show all of them yet.
                tally.finished = None;
            }
            active -= deleted;
            tally.terminating += deleted;
            tally.ready -= deleted_ready;
            result
        } else {
            let acted = satisfied && !meta.is_deleting();
            let result = if acted {
                let (now_active, done, result) =
                    self.manage(&meta, spec, &mut tally, &backoff, now).await;
                active = now_active;
                *action = done;
                result
            } else {
                Ok(())
            };
            if decide::is_complete(spec, tally.succeeded, active) {
                tally.finished = Some(decide::completions_reached(now));
            } else if acted {
                suspend_changed = self.note_suspension(&meta, spec, &mut status, now);
            }
            result
        };

        let counters_changed =
            decide::set_pod_counters(&mut status, active, tally.ready, tally.terminating);
        self.track(
            &mut job,
            spec,
            &mut status,
            &mut tally,
            backoff,
            suspend_changed || counters_changed,
        )
        .await?;
        managed
    }

    /// Keeps the `Suspended` condition in step with `spec.suspend`. Returns whether it
    /// changed.
    fn note_suspension(
        &self,
        job: &ObjectMeta,
        spec: &Spec,
        status: &mut Status,
        now: Timestamp,
    ) -> bool {
        let conditions = &mut status.conditions;
        if spec.suspended() {
            let changed = decide::ensure_condition_status(
                conditions,
                SUSPENDED,
                "True",
                "JobSuspended",
                "Job suspended",
                now,
            );
            if changed {
                self.events
                    .event(&owner(job), EventType::Normal, "Suspended", "Job suspended");
                status.start_time = None;
            }
            changed
        } else {
            let changed = decide::ensure_condition_status(
                conditions,
                SUSPENDED,
                "False",
                "JobResumed",
                "Job resumed",
                now,
            );
            if changed {
                self.events
                    .event(&owner(job), EventType::Normal, "Resumed", "Job resumed");
                // The deadline counts the time a job is continuously active.
                status.start_time = Some(Time(now));
            }
            changed
        }
    }
}

impl Reconciler for JobController {
    fn name(&self) -> &'static str {
        "job-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.jobs]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_job(key))
    }
}

/// Takes the tracking finalizer off pods that no unfinished job will count: pods of a
/// finished or deleted job, and pods that lost their controller reference. Its keys are
/// pods.
pub struct OrphanPods(Arc<JobController>);

impl Reconciler for OrphanPods {
    fn name(&self) -> &'static str {
        "job-orphan-pod"
    }

    #[expect(
        clippy::misnamed_getters,
        reason = "this loop's queue is the controller's second one"
    )]
    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.0.orphan_queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.0.pods]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.0.sync_orphan_pod(key))
    }
}

#[cfg(test)]
mod tests;
