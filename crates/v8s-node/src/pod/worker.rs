//! One worker per pod: it alone drives the pod's containers and reports its status, from
//! the first sync until the pod has terminated and left the API.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Pod, PodCondition, PodStatus};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;
use v8s_api::status::Status;

use super::actions;
use super::admission::Rejection;
use super::directory::{PodDirectory, TERMINATION_BY_KUBELET, Termination, time_to_kill};
use super::generate::pod_log_dir;
use super::host::PodView;
use super::probe::ProbeManager;
use super::publish::{self, Published, is_terminal};
use super::runtime_pod::{self, RuntimePod, State, describe, uid};
use super::static_pods;
use super::status::{self, Inputs, StartFailure, is_owned_condition};
use super::sync::{ORPHAN_GRACE_SECONDS, SyncError, Synced, Syncer, is_host_network};
use crate::api;
use crate::cri::{ErrorKind, Runtime};
use crate::events::{WARNING, pod_reference};
use crate::metrics::Startup;
use crate::node::Alerts;
use crate::volume::{PodVolumes, may_be_abandoned};

/// A pod without news is synced again after this long.
const RESYNC: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(10);
/// How soon a worker that waits for a sandbox sees that the machine is going down.
const SHUTDOWN_CHECK: Duration = Duration::from_secs(1);
/// How long the API may take to answer, and when it is told again, on a machine that is
/// going down and has no time for more.
const LAST_REPORT_WITHIN: Duration = Duration::from_secs(3);
const LAST_REPORT_RETRY: Duration = Duration::from_secs(1);
/// How many pods' networks are taken down side by side on a machine that is going down:
/// the plugins need its processors, and so do the pods that have yet to stop.
pub(crate) const CLEARED_AT_ONCE: usize = 4;
/// How long a pod waits at most for the API to take its addresses before it goes on.
const ADDRESSES_WITHIN: Duration = Duration::from_secs(3);
/// How long after the API was seen to say something else than the agent reported that is put
/// right. The news may be older than the last write, whose own is then on the way.
const SETTLING: Duration = Duration::from_secs(1);
/// The least time between two writes of a status that has not changed: another writer who
/// insists on something else is not written against more often.
const CORRECTION_PERIOD: Duration = Duration::from_secs(10);
/// How long a pod may wait for another volume to leave a node that takes no more; then it
/// fails, so that its owner can place it elsewhere.
const ATTACH_LIMIT_PATIENCE: Duration = Duration::from_secs(123);

pub(crate) struct Shared<R> {
    pub syncer: Arc<Syncer<R>>,
    pub probes: Arc<ProbeManager<R>>,
    pub pods: Arc<PodDirectory>,
    pub alerts: Arc<Alerts>,
    /// The runtime's name, the scheme of container ids in pod statuses.
    pub runtime_name: String,
    /// What the kubelet API is shown of the pods.
    pub view: Arc<PodView>,
    /// Places for [`CLEARED_AT_ONCE`].
    pub clearing: Semaphore,
}

impl<R: Runtime> Shared<R> {
    /// What the runtime holds of the pod. `None` when it does not say: then the pod can
    /// only be looked at again later.
    async fn fetch(&self, pod: &Pod) -> Option<RuntimePod> {
        let syncer = &self.syncer;
        match Box::pin(runtime_pod::fetch(&*syncer.runtime, uid(pod))).await {
            Ok(runtime) => Some(runtime),
            Err(error) => {
                // A runtime that is gone is a matter of the node, not of each of its pods.
                if error.kind != ErrorKind::Unavailable {
                    syncer.events.record(
                        &pod_reference(pod, None),
                        WARNING,
                        "FailedSync",
                        format!("error determining status: {error}"),
                    );
                }
                None
            }
        }
    }
}

#[derive(Clone)]
pub(crate) enum PodUpdate {
    Present(Arc<Pod>),
    /// The pod left the API; this is how it looked last.
    Removed(Arc<Pod>),
}

impl PodUpdate {
    pub(crate) fn pod(&self) -> &Arc<Pod> {
        match self {
            Self::Present(pod) | Self::Removed(pod) => pod,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Containers are started and kept running.
    Syncing,
    /// Containers are being stopped.
    Terminating,
    /// Every container has stopped for good.
    Terminated,
}

enum Next {
    Done,
    Again,
    Wait(Duration),
}

fn is_alive(runtime: &RuntimePod) -> bool {
    runtime.containers.iter().any(|c| c.state != State::Exited) || runtime.has_ready_sandbox()
}

fn has_addresses(status: &PodStatus, ips: &[String]) -> bool {
    status.pod_ips.iter().flatten().map(|ip| &ip.ip).eq(ips)
}

/// Whether the pod changed in something the node acts on. Writes of the status the
/// agent itself reports come back as updates and are none.
fn calls_for_sync(old: &PodUpdate, new: &PodUpdate) -> bool {
    let (PodUpdate::Present(old), PodUpdate::Present(new)) = (old, new) else {
        return true;
    };
    let acted_on = |pod: &Pod| {
        let mut metadata = pod.metadata.clone();
        metadata.resource_version = None;
        metadata.managed_fields = None;
        let status = pod.status.as_ref();
        let foreign_conditions: Vec<_> = status
            .and_then(|s| s.conditions.as_ref())
            .into_iter()
            .flatten()
            .filter(|c| !is_owned_condition(&c.type_))
            .map(|c| (c.type_.clone(), c.status.clone()))
            .collect();
        let terminal = is_terminal(status.and_then(|s| s.phase.as_deref()));
        (metadata, foreign_conditions, terminal)
    };
    old.spec != new.spec || acted_on(old) != acted_on(new)
}

/// Waits until a running pod is to stop. That ends what is under way for it, which may be
/// waiting for a registry, a volume or an API server that is out of reach.
async fn told_to_stop(mut updates: watch::Receiver<PodUpdate>, pods: &PodDirectory, pod_uid: &str) {
    let deleted = async {
        let ended = updates.wait_for(|update| match update {
            PodUpdate::Removed(_) => true,
            PodUpdate::Present(pod) => pod.metadata.deletion_timestamp.is_some(),
        });
        if ended.await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        () = deleted => {}
        () = pods.ordered(pod_uid) => {}
    }
}

pub(crate) struct Worker<R> {
    shared: Arc<Shared<R>>,
    updates: watch::Receiver<PodUpdate>,
    poke: Arc<Notify>,
    phase: Phase,
    failures: HashMap<String, StartFailure>,
    /// The status generated last; before the first, the one found in the API.
    last_status: PodStatus,
    published: Option<Arc<PodStatus>>,
    /// When the agent last tried to write the published status again because the API had
    /// another one.
    corrected: Option<Instant>,
    /// Why the agent failed the pod, if it did.
    failed: Option<(String, String)>,
    /// Set when another part of the agent ordered the pod to terminate: the grace its
    /// containers get at most, and the message of its `DisruptionTarget` condition.
    kill_grace: Option<i64>,
    /// When the containers should have stopped by, until an event told that they had not.
    kill_deadline: Option<Instant>,
    disruption: Option<String>,
    delete_requested: bool,
    startup: Startup,
    /// Since when a volume is kept from being attached by the node's limit.
    attach_limit_since: Option<Instant>,
}

impl<R: Runtime> Worker<R> {
    pub(crate) fn new(
        shared: Arc<Shared<R>>,
        updates: watch::Receiver<PodUpdate>,
        poke: Arc<Notify>,
        rejection: Option<Rejection>,
        seen: Instant,
    ) -> Self {
        let last_status = updates.borrow().pod().status.clone().unwrap_or_default();
        let startup = Startup::new(updates.borrow().pod(), seen);
        Self {
            shared,
            updates,
            poke,
            phase: if rejection.is_some() {
                Phase::Terminated
            } else {
                Phase::Syncing
            },
            failures: HashMap::new(),
            last_status,
            published: None,
            corrected: None,
            failed: rejection.map(|r| (r.reason, format!("Pod was rejected: {}", r.message))),
            kill_grace: None,
            kill_deadline: None,
            disruption: None,
            delete_requested: false,
            startup,
            attach_limit_since: None,
        }
    }

    /// Runs until the pod is gone from the API and from the node; returns its uid.
    pub(crate) async fn run(mut self) -> String {
        let pod_uid = uid(self.updates.borrow().pod()).to_owned();
        let mut cause = "create";
        self.startup.worker_started();
        'pod: loop {
            let update = self.updates.borrow_and_update().clone();
            let operation = match (&update, self.phase) {
                (_, Phase::Terminated) => "terminated",
                (PodUpdate::Removed(_), _) => "kill",
                _ => std::mem::replace(&mut cause, "sync"),
            };
            // Here and below the large steps are boxed: unboxed, each would have all that it
            // leads to on the stack, down to the calls to the runtime.
            let step = Box::pin(self.step(&update));
            let wait = match crate::metrics::pod_worker(operation, step).await {
                Next::Done => break,
                Next::Again => continue,
                Next::Wait(wait) => wait,
            };
            let resync = Instant::now() + wait;
            let sleep = tokio::time::sleep_until(resync);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    changed = self.updates.changed() => {
                        if changed.is_err() {
                            break 'pod;
                        }
                        if !calls_for_sync(&update, &self.updates.borrow()) {
                            let again = if self.is_contradicted() {
                                let settled = Instant::now() + SETTLING;
                                resync.min(self.correction_due().map_or(settled, |due| due.max(settled)))
                            } else {
                                resync
                            };
                            sleep.as_mut().reset(again);
                            continue;
                        }
                        cause = "update";
                    }
                    () = self.poke.notified() => {}
                    () = &mut sleep => {}
                }
                break;
            }
        }
        self.shared.probes.forget(&pod_uid);
        pod_uid
    }

    /// Whether the pod in the API says something else than the agent reported last.
    fn is_contradicted(&self) -> bool {
        self.published.is_some()
            && match &*self.updates.borrow() {
                PodUpdate::Present(pod) => {
                    !static_pods::is_static(pod) && publish::is_contradicted(pod, &self.last_status)
                }
                PodUpdate::Removed(_) => false,
            }
    }

    /// When a status that has not changed may be written again; `None` for at once.
    fn correction_due(&self) -> Option<Instant> {
        self.corrected
            .map(|at| at + CORRECTION_PERIOD)
            .filter(|due| *due > Instant::now())
    }

    /// Seconds until the pod's active deadline, if it has one and has started.
    fn deadline_in(&self, pod: &Pod) -> Option<i64> {
        let deadline = pod.spec.as_ref()?.active_deadline_seconds?;
        let started = self.last_status.start_time.as_ref()?.0.as_second();
        Some(
            started
                .saturating_add(deadline)
                .saturating_sub(self.shared.syncer.clock.unix_seconds()),
        )
    }

    /// Makes the pod fail as another part of the agent ordered.
    fn obey(&mut self, order: Termination) {
        if self.last_status.phase.as_deref() != Some("Succeeded") {
            self.failed = Some((order.reason, order.message));
        }
        let grace = order.grace_seconds;
        self.kill_grace = Some(self.kill_grace.map_or(grace, |given| given.min(grace)));
        self.kill_deadline = Instant::now().checked_add(time_to_kill(grace));
        if order.disruption.is_some() {
            self.disruption = order.disruption;
        }
    }

    /// Seconds the pod's containers get to stop: what its deletion or an order of the
    /// agent leaves them, whichever is less, or else what the pod asks for.
    fn stopping_grace(&self, pod: &Pod) -> Option<i64> {
        let deletion = pod.metadata.deletion_grace_period_seconds;
        let given = self.kill_grace.into_iter().chain(deletion).min();
        given.or_else(|| pod.spec.as_ref()?.termination_grace_period_seconds)
    }

    /// Stops the pod's containers. `None` when that calls for starting over: the pod left
    /// the API, or it is given less time than before.
    async fn terminate(&mut self, pod: &Arc<Pod>, status: &RuntimePod) -> Option<bool> {
        let syncer = self.shared.syncer.clone();
        let grace = self.stopping_grace(pod);
        let containers_only = self.shared.alerts.is_shutting_down();
        let mut kill = Box::pin(async {
            let stopped = syncer.stop_containers(Some(pod), status, grace).await;
            if containers_only {
                return stopped;
            }
            stopped.and(syncer.stop_sandboxes(status).await)
        });
        let overdue = tokio::time::sleep_until(self.kill_deadline.unwrap_or_else(Instant::now));
        tokio::pin!(overdue);
        let is_shorter = |new: Option<i64>| match (new, grace) {
            (Some(new), Some(old)) => new < old,
            (Some(_), None) => true,
            _ => false,
        };
        let mut watching = true;
        loop {
            tokio::select! {
                biased;
                () = &mut overdue, if self.kill_deadline.is_some() => {
                    self.kill_deadline = None;
                    self.shared.syncer.events.record(
                        &pod_reference(pod, None),
                        WARNING,
                        "ExceededGracePeriod",
                        "Container runtime did not kill the pod within specified grace period.",
                    );
                }
                killed = &mut kill => {
                    if let Err(error) = &killed {
                        self.shared.syncer.events.record(
                            &pod_reference(pod, None),
                            WARNING,
                            "FailedKillPod",
                            format!("error killing pod: {error}"),
                        );
                    }
                    return Some(killed.is_ok());
                }
                changed = self.updates.changed(), if watching => {
                    if changed.is_err() {
                        watching = false;
                        continue;
                    }
                    let impatient = match &*self.updates.borrow() {
                        PodUpdate::Removed(_) => true,
                        PodUpdate::Present(new) => is_shorter(self.stopping_grace(new)),
                    };
                    if impatient {
                        return None;
                    }
                }
                () = self.poke.notified() => {
                    if let Some(order) = self.shared.pods.take_order(uid(pod)) {
                        self.obey(order);
                        if is_shorter(self.stopping_grace(pod)) {
                            return None;
                        }
                        if let Some(deadline) = self.kill_deadline {
                            overdue.as_mut().reset(deadline);
                        }
                    }
                }
            }
        }
    }

    /// The status of the pod with what the runtime holds of it.
    fn generate(
        &self,
        pod: &Pod,
        runtime: &RuntimePod,
        restarting_all: bool,
        recursive_read_only: Option<bool>,
    ) -> PodStatus {
        let shared = &self.shared;
        let syncer = &shared.syncer;
        let mut status = status::generate(&Inputs {
            pod,
            runtime,
            old: &self.last_status,
            terminal: self.phase == Phase::Terminated,
            probes: &*shared.probes,
            start_failures: &self.failures,
            host_ips: syncer.host_ips(),
            runtime_name: &shared.runtime_name,
            failed: self
                .failed
                .as_ref()
                .map(|(reason, message)| (reason.as_str(), message.as_str())),
            allocations: Some(&syncer.allocations),
            restarting_all,
            recursive_read_only,
        });
        syncer.devices.update_status(pod, &mut status);
        syncer.dra.update_status(pod, &mut status);
        if let Some(message) = &self.disruption {
            let conditions = status.conditions.get_or_insert_default();
            conditions.retain(|c| c.type_ != "DisruptionTarget");
            let previous = self
                .last_status
                .conditions
                .iter()
                .flatten()
                .find(|c| c.type_ == "DisruptionTarget" && c.status == "True");
            conditions.push(PodCondition {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
                reason: Some(TERMINATION_BY_KUBELET.to_owned()),
                message: Some(message.clone()),
                observed_generation: pod.metadata.generation,
                last_transition_time: previous
                    .and_then(|c| c.last_transition_time.clone())
                    .or_else(|| Some(api::time(syncer.clock.unix_seconds()))),
                ..PodCondition::default()
            });
        }
        status::finalize(
            &mut status,
            &self.last_status,
            pod.metadata.generation,
            &api::time(syncer.clock.unix_seconds()),
        );
        status
    }

    /// The last status with the phase the API knows, when that is not an end and the last
    /// status is one.
    fn not_ended(&self, pod: &Pod) -> Option<PodStatus> {
        let known = self.published.as_deref().or(pod.status.as_ref());
        let is_ended =
            |status: Option<&PodStatus>| is_terminal(status.and_then(|s| s.phase.as_deref()));
        if !is_ended(Some(&self.last_status)) || is_ended(known) || is_ended(pod.status.as_ref()) {
            return None;
        }
        let known_phase = known.and_then(|s| s.phase.clone());
        Some(PodStatus {
            phase: known_phase.or_else(|| Some("Pending".to_owned())),
            reason: known.and_then(|s| s.reason.clone()),
            message: known.and_then(|s| s.message.clone()),
            ..self.last_status.clone()
        })
    }

    /// Tells the API which addresses the pod has while the pass that changed them goes on.
    /// Until the API knows, other nodes take an address for that of the pod whose status
    /// names it. When it does not answer the end of the pass tells it.
    async fn report_addresses(
        &mut self,
        pod: &Arc<Pod>,
        runtime: &RuntimePod,
        restarting_all: bool,
    ) {
        let syncer = self.shared.syncer.clone();
        let recursive_read_only = syncer.recursive_read_only(pod).await.ok();
        let status = self.generate(pod, runtime, restarting_all, recursive_read_only);
        // Whether the pod has ended is known at the end of the pass.
        if is_terminal(status.phase.as_deref()) {
            return;
        }
        let publishing = publish::publish(&*syncer.client, pod, &status, false);
        match tokio::time::timeout(ADDRESSES_WITHIN, publishing).await {
            Ok(Ok(Published::Written | Published::UpToDate)) => {
                self.published = Some(Arc::new(status.clone()));
                self.last_status = status;
            }
            // The end of the pass finds that as well.
            Ok(Ok(Published::Gone | Published::Ended(_))) => {}
            Ok(Err(error)) => {
                tracing::debug!(pod = %describe(pod), %error, "publishing pod addresses failed");
            }
            Err(_) => {
                tracing::debug!(pod = %describe(pod), "the API does not take the pod's addresses");
            }
        }
    }

    /// Starts what the pod lacks, now that its volumes are there. Returns when to sync again
    /// if something was left undone.
    async fn start(
        &mut self,
        pod: &Arc<Pod>,
        runtime: &RuntimePod,
        restarting_all: bool,
        volumes: &PodVolumes,
    ) -> Result<Option<Duration>, SyncError> {
        let shared = self.shared.clone();
        let syncer = &shared.syncer;
        if let Err(error) = syncer.dra.prepare(pod).await {
            syncer.events.record(
                &pod_reference(pod, None),
                WARNING,
                "FailedPrepareDynamicResources",
                format!("Failed to prepare dynamic resources: {error}"),
            );
            return Err(SyncError::new(error.to_string()));
        }
        let restart_all = restarting_all && !actions::all_containers_removed(pod, runtime);
        let failures = &mut self.failures;
        let sync = syncer.sync(pod, runtime, &*shared.probes, failures, restart_all);
        let prepared = match Box::pin(sync).await? {
            Synced::Done(retry) => return Ok(retry),
            Synced::Sandbox(prepared) => prepared,
        };
        if !is_host_network(pod)
            && !has_addresses(&self.last_status, prepared.pod_ips())
            && let Some(runtime) = shared.fetch(pod).await
        {
            Box::pin(self.report_addresses(pod, &runtime, restarting_all)).await;
        }
        let failures = &mut self.failures;
        Box::pin(syncer.start(pod, runtime, volumes, *prepared, failures)).await
    }

    /// Starts what the pod lacks and keeps it running. Returns when to look again. Tells
    /// `mounted` when no mount for the pod is under way any more.
    async fn keep_running(
        &mut self,
        pod: &Arc<Pod>,
        runtime: &RuntimePod,
        restarting_all: bool,
        mounted: &Notify,
    ) -> Duration {
        let shared = self.shared.clone();
        let syncer = &shared.syncer;
        let mut wait = RESYNC;
        // The worker does not see what the mirror pod of a static pod says.
        let is_unknown = static_pods::is_static(pod) && self.published.is_none();
        if !is_host_network(pod)
            && runtime.ips.is_empty()
            && (is_unknown || !has_addresses(&self.last_status, &[]))
        {
            Box::pin(self.report_addresses(pod, runtime, restarting_all)).await;
        }
        let set_up = Box::pin(syncer.volumes.set_up(pod)).await;
        mounted.notify_one();
        match set_up {
            Ok(volumes) => {
                self.attach_limit_since = None;
                let reference = pod_reference(pod, None);
                for notice in &volumes.notices {
                    for object in std::iter::once(&reference).chain(&notice.claim) {
                        syncer.events.record(
                            object,
                            notice.type_,
                            notice.reason,
                            notice.message.clone(),
                        );
                    }
                }
                if let Some(refresh) = volumes.refresh_in {
                    wait = wait.min(refresh);
                }
                let start = self.start(pod, runtime, restarting_all, &volumes);
                match Box::pin(start).await {
                    Ok(Some(retry)) => wait = wait.min(retry),
                    Ok(None) => {}
                    Err(error) => {
                        tracing::debug!(pod = %describe(pod), %error, "pod sync failed");
                        wait = RETRY;
                    }
                }
            }
            Err((volume, error)) => {
                if let Some((volume, message)) = error.filesystem_mismatch() {
                    let reason = "FailedMountOnFilesystemMismatch";
                    syncer.events.record(volume, WARNING, reason, message);
                }
                let (reason, message) = error.event(&volume, false);
                syncer
                    .events
                    .record(&pod_reference(pod, None), WARNING, reason, message);
                if error.is_attach_limit() {
                    let since = *self.attach_limit_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= ATTACH_LIMIT_PATIENCE {
                        self.failed = Some((
                            "VolumeAttachmentLimitExceeded".to_owned(),
                            format!(
                                "Node has reached its volume attachment limit, rejecting \
                                 pod. unmounted volumes=[{volume}]: {error}"
                            ),
                        ));
                        self.phase = Phase::Terminating;
                        return wait;
                    }
                } else {
                    self.attach_limit_since = None;
                }
                wait = RETRY;
            }
        }
        wait
    }

    #[expect(clippy::too_many_lines, reason = "one pass over the pod's lifecycle")]
    async fn step(&mut self, update: &PodUpdate) -> Next {
        let shared = self.shared.clone();
        let syncer = &shared.syncer;
        // The pod runs with what it is granted, whatever it asks for meanwhile.
        let pod = &syncer.allocations.allocated_pod(update.pod());
        let pod_uid = uid(pod);
        // A sandbox that the pod's last pass did not wait for has to be seen by this one,
        // unless the machine goes down.
        while !shared.alerts.is_shutting_down() {
            let made = syncer.runtime.sandboxes_are_made(pod_uid);
            if tokio::time::timeout(SHUTDOWN_CHECK, made).await.is_ok() {
                break;
            }
        }
        let Some(mut runtime) = shared.fetch(pod).await else {
            return Next::Wait(RETRY);
        };
        shared.view.observe(pod, &runtime);

        if matches!(update, PodUpdate::Removed(_)) {
            shared.probes.forget(pod_uid);
            if is_alive(&runtime) {
                let kill = syncer.kill_pod(Some(pod), &runtime, Some(ORPHAN_GRACE_SECONDS));
                if let Err(error) = Box::pin(kill).await {
                    tracing::warn!(pod = %describe(pod), %error, "stopping removed pod failed");
                    return Next::Wait(RETRY);
                }
                match shared.fetch(pod).await {
                    Some(fetched) => runtime = fetched,
                    None => return Next::Wait(RETRY),
                }
            }
            if let Err(error) = syncer.dra.unprepare(pod).await {
                tracing::warn!(pod = %describe(pod), %error, "removed pod keeps its claims");
                return Next::Wait(RETRY);
            }
            let log_dir = pod_log_dir(&syncer.config.pod_logs_dir, pod);
            Box::pin(syncer.remove_pod(pod_uid, &runtime, Some(&log_dir))).await;
            return Next::Done;
        }

        if self.phase != Phase::Terminated
            && let Some(order) = shared.pods.take_order(pod_uid)
        {
            self.obey(order);
        }
        if self.phase == Phase::Syncing {
            if self.deadline_in(pod).is_some_and(|left| left <= 0) {
                self.failed = Some((
                    "DeadlineExceeded".to_owned(),
                    "Pod was active on the node longer than the specified deadline".to_owned(),
                ));
                syncer.events.record(
                    &pod_reference(pod, None),
                    "Normal",
                    "DeadlineExceeded",
                    "Pod was active on the node longer than the specified deadline",
                );
            }
            let api_phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
            if self.failed.is_some()
                || pod.metadata.deletion_timestamp.is_some()
                || is_terminal(api_phase)
                || is_terminal(self.last_status.phase.as_deref())
            {
                self.phase = Phase::Terminating;
            }
        }

        let host_ips = syncer.host_ips();
        let probe_host = |runtime: &RuntimePod| {
            runtime
                .ips
                .first()
                .cloned()
                .or_else(|| host_ips.first().map(ToString::to_string))
        };
        let restarting_all = self.phase == Phase::Syncing
            && actions::should_restart_all(pod, &runtime, &self.last_status);
        let mut wait = RESYNC;
        let mut to_be_cleared = false;
        let going_down = shared.alerts.is_shutting_down();
        let retry = if going_down { LAST_REPORT_RETRY } else { RETRY };
        match self.phase {
            Phase::Syncing => {
                tokio::select! {
                    biased;
                    () = told_to_stop(self.updates.clone(), &shared.pods, pod_uid) => {
                        return Next::Again;
                    }
                    () = std::future::ready(()) => {}
                }
                let mounted = Notify::new();
                if may_be_abandoned(pod) {
                    mounted.notify_one();
                }
                let updates = self.updates.clone();
                let stop = async {
                    mounted.notified().await;
                    told_to_stop(updates, &shared.pods, pod_uid).await;
                };
                let running = Box::pin(self.keep_running(pod, &runtime, restarting_all, &mounted));
                tokio::select! {
                    biased;
                    () = stop => return Next::Again,
                    next = running => {
                        wait = next;
                    }
                }
                if self.phase != Phase::Syncing {
                    return Next::Again;
                }
            }
            Phase::Terminating => {
                shared.probes.reconcile(
                    pod,
                    &runtime,
                    probe_host(&runtime).as_deref(),
                    true,
                    &self.poke,
                );
                match Box::pin(self.terminate(pod, &runtime)).await {
                    None => return Next::Again,
                    // Claims are let go of before the pod is reported as stopped: whoever
                    // waits for that may hand its devices to the next pod.
                    Some(true) => match syncer.dra.unprepare(pod).await {
                        Ok(()) => {
                            self.phase = Phase::Terminated;
                            // The pods that are stopped after this one do not wait for the API.
                            if shared.alerts.is_shutting_down() {
                                return Next::Again;
                            }
                        }
                        Err(error) => {
                            tracing::warn!(pod = %describe(pod), %error, "stopped pod keeps its claims");
                            wait = retry;
                        }
                    },
                    Some(false) => wait = retry,
                }
            }
            // The pods that stop after this one need its volumes gone, and the API is to know
            // how it ended, but not before that is so. Its network takes longest and matters
            // least.
            Phase::Terminated if going_down && !shared.pods.is_over(pod_uid) => {
                let grace = Some(ORPHAN_GRACE_SECONDS);
                let stop = syncer.stop_containers(Some(pod), &runtime, grace);
                if let Err(error) = Box::pin(stop).await {
                    tracing::warn!(pod = %describe(pod), %error, "stopping an ended pod failed");
                    return Next::Wait(retry);
                }
                if let Err(error) = Box::pin(syncer.volumes.release(pod_uid)).await {
                    tracing::warn!(pod = %describe(pod), %error, "releasing volumes failed");
                    return Next::Wait(retry);
                }
                // One that was only created is not stopped, and a start that was given up may
                // still go through.
                let is_running = |runtime: RuntimePod| {
                    runtime.containers.iter().any(|c| c.state == State::Running)
                };
                if shared.fetch(pod).await.is_none_or(is_running) {
                    return Next::Wait(retry);
                }
                shared.pods.settle(pod_uid);
                to_be_cleared = true;
            }
            Phase::Terminated => {
                // The runtime may finish a sandbox or a container although the sync that asked
                // for it was given up.
                let stopped = if is_alive(&runtime) {
                    let grace = Some(ORPHAN_GRACE_SECONDS);
                    let stop = syncer.stop_containers(Some(pod), &runtime, grace);
                    let stopped = Box::pin(stop).await;
                    let _place = if going_down {
                        shared.clearing.acquire().await.ok()
                    } else {
                        None
                    };
                    stopped.and(Box::pin(syncer.stop_sandboxes(&runtime)).await)
                } else {
                    Ok(())
                };
                // Other pods and nodes may have the persistent volumes, and the node the
                // space of the others, however long the pod stays in the API.
                if let Err(error) = stopped {
                    tracing::warn!(pod = %describe(pod), %error, "stopping an ended pod failed");
                    wait = retry;
                } else if let Err(error) = Box::pin(syncer.volumes.release(pod_uid)).await {
                    tracing::debug!(pod = %describe(pod), %error, "releasing volumes failed");
                    wait = retry;
                } else if let Err(error) = syncer.release_slice(pod_uid).await {
                    tracing::warn!(pod = %describe(pod), %error, "removing the pod's slice failed");
                    wait = retry;
                } else {
                    shared.pods.settle(pod_uid);
                    shared.pods.clear(pod_uid);
                }
            }
        }

        match shared.fetch(pod).await {
            Some(fetched) => runtime = fetched,
            None => return Next::Wait(RETRY),
        }
        shared.view.observe(pod, &runtime);
        match self.phase {
            Phase::Syncing => shared.probes.reconcile(
                pod,
                &runtime,
                probe_host(&runtime).as_deref(),
                false,
                &self.poke,
            ),
            Phase::Terminating => {}
            Phase::Terminated => shared.probes.forget(pod_uid),
        }
        let recursive_read_only = match syncer.recursive_read_only(pod).await {
            Ok(supported) => Some(supported),
            Err(error) => {
                tracing::debug!(pod = %describe(pod), %error, "asking about mounts failed");
                wait = wait.min(RETRY);
                None
            }
        };
        let status = self.generate(pod, &runtime, restarting_all, recursive_read_only);
        self.last_status = status;
        // That a pod has ended is told once it uses nothing any more.
        let in_use = self.phase != Phase::Terminated
            && (shared.alerts.is_shutting_down()
                || runtime.containers.iter().any(|c| c.state != State::Exited));
        let withheld = in_use.then(|| self.not_ended(pod)).flatten();
        let told = withheld.as_ref().unwrap_or(&self.last_status);
        self.startup.generated(told);
        let ended = self.phase == Phase::Terminated;
        let generated = shared.view.feed().generated(update.pod(), told, ended);

        let refuted = syncer.allocations.is_evaluation_refuted(uid(pod));
        let is_new = refuted
            || publish::evaluation_outlived(pod, told)
            || self.published.as_deref() != Some(told);
        // The worker does not see the mirror pod of a static pod, so that one is looked at
        // every time.
        let mut correcting = !is_new && (static_pods::is_static(pod) || self.is_contradicted());
        if correcting && let Some(due) = self.correction_due() {
            correcting = false;
            wait = wait.min(due.saturating_duration_since(Instant::now()));
        }
        if is_new || correcting {
            let publishing = async {
                let publishing = publish::publish(&*syncer.client, pod, told, refuted);
                if !shared.alerts.is_shutting_down() {
                    return publishing.await;
                }
                tokio::time::timeout(LAST_REPORT_WITHIN, publishing)
                    .await
                    .unwrap_or_else(|_| Err(Status::timeout("the API does not answer", 1)))
            };
            let published = tokio::select! {
                biased;
                published = publishing => published,
                () = told_to_stop(self.updates.clone(), &shared.pods, pod_uid),
                    if self.phase == Phase::Syncing => return Next::Again,
            };
            if correcting && matches!(published, Ok(Published::Written) | Err(_)) {
                self.corrected = Some(Instant::now());
            }
            match published {
                Ok(Published::Written | Published::UpToDate) => {
                    self.startup.published(pod, told, syncer.clock.unix_nanos());
                    self.published = Some(generated);
                    if refuted {
                        syncer.allocations.evaluation_withdrawn(uid(pod));
                    }
                }
                // The removal arrives as an update of its own.
                Ok(Published::Gone) => shared.pods.report(pod_uid),
                // The pod this pass works on is older than that. The next one stops it.
                Ok(Published::Ended(end)) => {
                    self.last_status.phase = Some(end.phase);
                    self.last_status.reason = end.reason;
                    self.last_status.message = end.message;
                    // Stopping it has just failed.
                    if self.phase == Phase::Terminating {
                        return Next::Wait(retry);
                    }
                    return Next::Again;
                }
                Err(error) => {
                    tracing::debug!(pod = %describe(pod), %error, "publishing pod status failed");
                    wait = wait.min(if shared.alerts.is_shutting_down() {
                        LAST_REPORT_RETRY
                    } else {
                        RETRY
                    });
                }
            }
        }
        if ended && self.published.as_deref() == Some(&self.last_status) {
            shared.pods.report(pod_uid);
        }
        if to_be_cleared && shared.pods.is_over(pod_uid) {
            return Next::Again;
        }
        if self.phase == Phase::Syncing && is_terminal(self.last_status.phase.as_deref()) {
            return Next::Again;
        }
        if self.phase == Phase::Terminated
            && pod.metadata.deletion_timestamp.is_some()
            && self.published.as_deref() == Some(&self.last_status)
            && !self.delete_requested
        {
            match publish::delete(&*syncer.client, pod).await {
                Ok(()) => self.delete_requested = true,
                Err(error) => {
                    tracing::debug!(pod = %describe(pod), %error, "deleting terminated pod failed");
                    wait = wait.min(RETRY);
                }
            }
        }
        if self.phase == Phase::Syncing
            && let Some(left) = self.deadline_in(pod)
        {
            wait = wait.min(Duration::from_secs(left.unsigned_abs().max(1)));
        }
        Next::Wait(wait)
    }
}
