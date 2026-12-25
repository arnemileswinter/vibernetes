//! The pod status the agent reports, computed from the pod, what the runtime holds for it,
//! probe results and the previous status.

use std::collections::HashMap;
use std::net::IpAddr;

use k8s_openapi::api::core::v1::{
    Container, ContainerState, ContainerStateRunning, ContainerStateTerminated,
    ContainerStateWaiting, ContainerStatus, HostIP, Pod, PodCondition, PodIP, PodSpec, PodStatus,
    ResourceRequirements, VolumeMount, VolumeMountStatus,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use v8s_api::quantity::{Format, Quantity};

use super::actions::{
    ProbeOutcome, ProbeView, all_containers_removed, could_restart_all,
    has_any_active_regular_container_started, has_any_regular_container_created,
    is_restartable_init, restarts_after_exit, sandbox_changed, should_container_be_restarted,
};
use super::allocation::Allocations;
use super::resources::{MIN_LIMIT_MILLI, MIN_SHARES_MILLI, effective_pod_resources, qos_class};
use super::runtime_pod::{ContainerRecord, RuntimePod, State, uid};
use crate::api;
use crate::volume::recursive_read_only;

/// Longest pod status message kept.
const MAX_MESSAGE_BYTES: usize = 12 * 1024;

const RESTARTING_ALL: &str = "RestartingAllContainers";
const RESTARTING_ALL_MESSAGE: &str =
    "The container is removed because RestartAllContainers in place";

/// Condition types whose value the agent computes; all others belong to their writers.
const OWNED_CONDITIONS: [&str; 8] = [
    "AllContainersRestarting",
    "PodScheduled",
    "Ready",
    "Initialized",
    "ContainersReady",
    "PodReadyToStartContainers",
    "PodResizeInProgress",
    "PodResizePending",
];

pub(crate) fn is_owned_condition(type_: &str) -> bool {
    OWNED_CONDITIONS.contains(&type_)
}

/// Why a container that should run is not running, from the last attempt to start it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StartFailure {
    pub reason: String,
    pub message: String,
}

pub(crate) struct Inputs<'a> {
    pub pod: &'a Pod,
    pub runtime: &'a RuntimePod,
    /// The status generated last, or the one in the API when there is none yet.
    pub old: &'a PodStatus,
    /// The pod's containers have been stopped for good.
    pub terminal: bool,
    pub probes: &'a dyn ProbeView,
    pub start_failures: &'a HashMap<String, StartFailure>,
    pub host_ips: &'a [IpAddr],
    /// The runtime's name, the scheme of container ids.
    pub runtime_name: &'a str,
    /// Set when the agent itself failed the pod: reason and message.
    pub failed: Option<(&'a str, &'a str)>,
    /// What the pod is granted and runs with; `pod` carries the granted resources.
    pub allocations: Option<&'a Allocations>,
    /// All containers of the pod start over because one of them exited.
    pub restarting_all: bool,
    /// Whether the runtime can make the pod's mounts read-only recursively; `None` while
    /// it could not be asked.
    pub recursive_read_only: Option<bool>,
}

fn waiting(reason: &str, message: &str) -> ContainerState {
    ContainerState {
        waiting: Some(ContainerStateWaiting {
            reason: Some(reason.to_owned()).filter(|r| !r.is_empty()),
            message: Some(message.to_owned()).filter(|m| !m.is_empty()),
        }),
        ..ContainerState::default()
    }
}

fn terminated(exit_code: i32, reason: &str, message: &str) -> ContainerStateTerminated {
    ContainerStateTerminated {
        exit_code,
        reason: Some(reason.to_owned()).filter(|r| !r.is_empty()),
        message: Some(message.to_owned()).filter(|m| !m.is_empty()),
        ..ContainerStateTerminated::default()
    }
}

fn nanos_time(nanos: i64) -> Option<Time> {
    (nanos != 0).then(|| api::time_from_nanos(nanos))
}

fn convert(
    record: &ContainerRecord,
    old: Option<&ContainerStatus>,
    runtime: &str,
) -> ContainerStatus {
    let container_id = format!("{runtime}://{}", record.id);
    let mut status = ContainerStatus {
        name: record.name.clone(),
        restart_count: record.restart_count,
        image: record.image.clone(),
        image_id: record.image_ref.clone(),
        container_id: Some(container_id.clone()),
        ..ContainerStatus::default()
    };
    let old_running = old.is_some_and(|o| o.state.as_ref().is_some_and(|s| s.running.is_some()));
    status.state = Some(match record.state {
        State::Running => ContainerState {
            running: Some(ContainerStateRunning {
                started_at: nanos_time(record.started_at),
            }),
            ..ContainerState::default()
        },
        State::Exited => ContainerState {
            terminated: Some(ContainerStateTerminated {
                started_at: nanos_time(record.started_at),
                finished_at: nanos_time(record.finished_at),
                container_id: Some(container_id),
                ..terminated(record.exit_code, &record.reason, &record.message)
            }),
            ..ContainerState::default()
        },
        State::Unknown if old_running => {
            status.restart_count = old.map_or(0, |o| o.restart_count).saturating_add(1);
            ContainerState {
                terminated: Some(terminated(
                    137,
                    "ContainerStatusUnknown",
                    "The container could not be located when the pod was terminated",
                )),
                ..ContainerState::default()
            }
        }
        State::Created | State::Unknown => waiting("", ""),
    });
    status
}

/// Where the container has its volumes and how. Nothing is told as long as it is not
/// known what the runtime can do.
fn mount_statuses(
    container: &Container,
    recursive_read_only: Option<bool>,
) -> Option<Vec<VolumeMountStatus>> {
    let mounts = container.volume_mounts.as_ref().filter(|m| !m.is_empty())?;
    let supported = recursive_read_only?;
    let status = |mount: &VolumeMount| {
        let read_only = mount.read_only == Some(true);
        let recursive = match recursive_read_only::resolve(mount, supported) {
            Ok(true) => "Enabled",
            Ok(false) | Err(_) => "Disabled",
        };
        VolumeMountStatus {
            name: mount.name.clone(),
            mount_path: mount.mount_path.clone(),
            read_only: read_only.then_some(true),
            recursive_read_only: read_only.then(|| recursive.to_owned()),
            ..VolumeMountStatus::default()
        }
    };
    Some(mounts.iter().map(status).collect())
}

fn milli(list: Option<&std::collections::BTreeMap<String, QuantityText>>, name: &str) -> i64 {
    list.and_then(|list| list.get(name))
        .and_then(|text| text.0.parse::<Quantity>().ok())
        .map_or(0, |q| q.milli_value())
}

fn milli_text(milli: i64) -> QuantityText {
    QuantityText(Quantity::new_milli(milli, Format::DecimalSI).to_string())
}

fn bytes_text(bytes: i64) -> QuantityText {
    QuantityText(Quantity::new(bytes, Format::BinarySI).to_string())
}

/// The resources a container's status shows: what it is granted, and for a running
/// container what it runs with wherever that is known.
fn container_resources(
    inputs: &Inputs<'_>,
    container: &Container,
    record: &ContainerRecord,
    status: &ContainerStatus,
    old: Option<&ContainerStatus>,
) -> Option<ResourceRequirements> {
    let mut resources = container.resources.clone().unwrap_or_default();
    if record.state != State::Running {
        return Some(resources);
    }
    // Where the runtime tells nothing, a container that keeps running keeps what its
    // status showed before.
    let old = old
        .filter(|old| state_of(old).running.is_some() && old.container_id == status.container_id)
        .and_then(|old| old.resources.as_ref());
    let old_requests = old.and_then(|old| old.requests.as_ref());
    let old_limits = old.and_then(|old| old.limits.as_ref());
    let reported = record.resources.unwrap_or_default();
    let actuated = inputs
        .allocations
        .and_then(|a| a.actuated(uid(inputs.pod), &container.name));
    if let Some(requests) = resources.requests.as_mut() {
        if reported.cpu_request > 0 {
            if reported.cpu_request > MIN_SHARES_MILLI
                || milli(Some(requests), "cpu") > MIN_SHARES_MILLI
            {
                requests.insert("cpu".to_owned(), milli_text(reported.cpu_request));
            }
        } else if let Some(kept) = old_requests.and_then(|old| old.get("cpu")) {
            requests.insert("cpu".to_owned(), kept.clone());
        }
        match actuated
            .map(|a| a.memory_request)
            .filter(|bytes| *bytes != 0)
        {
            Some(bytes) => {
                requests.insert("memory".to_owned(), bytes_text(bytes));
            }
            None => {
                if let Some(kept) = old_requests.and_then(|old| old.get("memory")) {
                    requests.insert("memory".to_owned(), kept.clone());
                }
            }
        }
    }
    if let Some(limits) = resources.limits.as_mut() {
        if reported.cpu_limit > 0 {
            if reported.cpu_limit > MIN_LIMIT_MILLI || milli(Some(limits), "cpu") > MIN_LIMIT_MILLI
            {
                limits.insert("cpu".to_owned(), milli_text(reported.cpu_limit));
            }
        } else if let Some(kept) = old_limits.and_then(|old| old.get("cpu")) {
            limits.insert("cpu".to_owned(), kept.clone());
        }
        if reported.memory_limit > 0 {
            limits.insert("memory".to_owned(), bytes_text(reported.memory_limit));
        } else if let Some(kept) = old_limits.and_then(|old| old.get("memory")) {
            limits.insert("memory".to_owned(), kept.clone());
        }
    }
    Some(resources)
}

/// The resources the pod's status shows for the pod as a whole: what it is granted, and
/// for a running pod what its cgroup is set to.
fn pod_resources(inputs: &Inputs<'_>, phase: &str) -> ResourceRequirements {
    let mut resources = effective_pod_resources(inputs.pod);
    let cgroup = inputs
        .allocations
        .filter(|_| phase == "Running")
        .and_then(|a| a.cgroup(uid(inputs.pod)));
    let Some(cgroup) = cgroup else {
        return resources;
    };
    let old = inputs
        .old
        .resources
        .as_ref()
        .filter(|_| inputs.old.phase.as_deref() == Some("Running"));
    let requests = resources.requests.get_or_insert_with(Default::default);
    let allocated = milli(Some(requests), "cpu");
    match cgroup
        .cpu_request_milli(allocated)
        .filter(|milli| *milli > 0)
    {
        Some(set) => {
            if set > MIN_SHARES_MILLI || allocated > MIN_SHARES_MILLI {
                requests.insert("cpu".to_owned(), milli_text(set));
            }
        }
        None => {
            if let Some(kept) = old.and_then(|o| o.requests.as_ref()?.get("cpu")) {
                requests.insert("cpu".to_owned(), kept.clone());
            }
        }
    }
    let limits = resources.limits.get_or_insert_with(Default::default);
    match cgroup.cpu_limit_milli() {
        Some(set) => {
            if set > MIN_LIMIT_MILLI || milli(Some(limits), "cpu") > MIN_LIMIT_MILLI {
                limits.insert("cpu".to_owned(), milli_text(set));
            }
        }
        None => {
            if let Some(kept) = old.and_then(|o| o.limits.as_ref()?.get("cpu")) {
                limits.insert("cpu".to_owned(), kept.clone());
            }
        }
    }
    match cgroup.memory_max.filter(|bytes| *bytes > 0) {
        Some(bytes) => {
            limits.insert("memory".to_owned(), bytes_text(bytes));
        }
        None => {
            if let Some(kept) = old.and_then(|o| o.limits.as_ref()?.get("memory")) {
                limits.insert("memory".to_owned(), kept.clone());
            }
        }
    }
    resources
}

/// The conditions that tell of a change of the pod's resources that is not granted or
/// not in force yet.
fn resize_conditions(inputs: &Inputs<'_>) -> Vec<PodCondition> {
    let Some(allocations) = inputs.allocations else {
        return Vec::new();
    };
    let pod_uid = uid(inputs.pod);
    let mut conditions = Vec::new();
    if let Some(pending) = allocations.pending(pod_uid) {
        conditions.push(condition(
            "PodResizePending",
            true,
            pending.reason,
            pending.message,
            Some(pending.generation),
        ));
    }
    if let Some(error) = allocations.in_progress(pod_uid) {
        conditions.push(condition(
            "PodResizeInProgress",
            true,
            if error.is_empty() { "" } else { "Error" },
            error,
            allocations.generation(inputs.pod),
        ));
    }
    conditions
}

fn state_of(status: &ContainerStatus) -> ContainerState {
    status.state.clone().unwrap_or_default()
}

fn container_statuses(
    inputs: &Inputs<'_>,
    containers: &[Container],
    previous: &[ContainerStatus],
    init: bool,
) -> Vec<ContainerStatus> {
    let default_spec = PodSpec::default();
    let spec = inputs.pod.spec.as_ref().unwrap_or(&default_spec);
    let has_init = spec.init_containers.as_ref().is_some_and(|i| !i.is_empty());
    let default_reason = if has_init {
        "PodInitializing"
    } else {
        "ContainerCreating"
    };
    let old: HashMap<&str, &ContainerStatus> =
        previous.iter().map(|s| (s.name.as_str(), s)).collect();

    let mut statuses: HashMap<&str, ContainerStatus> = HashMap::new();
    for container in containers {
        let mut status = ContainerStatus {
            name: container.name.clone(),
            image: container.image.clone().unwrap_or_default(),
            state: Some(waiting(default_reason, "")),
            volume_mounts: mount_statuses(container, inputs.recursive_read_only),
            ..ContainerStatus::default()
        };
        if let Some(old) = old.get(container.name.as_str()) {
            if state_of(old).terminated.is_some() {
                status = (*old).clone();
            } else {
                status.restart_count = old.restart_count;
                status.last_state.clone_from(&old.last_state);
            }
        }
        statuses.insert(&container.name, status);
    }

    // A container that was running and is gone from the runtime did not end normally.
    for container in containers {
        if inputs.runtime.find(&container.name).is_some() {
            continue;
        }
        let Some(old) = old.get(container.name.as_str()) else {
            continue;
        };
        if inputs.restarting_all && state_of(old).waiting.is_none() {
            if let Some(status) = statuses.get_mut(container.name.as_str()) {
                status.state = Some(waiting(RESTARTING_ALL, RESTARTING_ALL_MESSAGE));
                status.last_state = Some(ContainerState {
                    terminated: Some(terminated(137, RESTARTING_ALL, RESTARTING_ALL_MESSAGE)),
                    ..ContainerState::default()
                });
                status.restart_count = old.restart_count.saturating_add(1);
            }
            continue;
        }
        if state_of(old).running.is_none() {
            continue;
        }
        let Some(status) = statuses.get_mut(container.name.as_str()) else {
            continue;
        };
        if status
            .last_state
            .as_ref()
            .is_some_and(|s| s.terminated.is_some())
        {
            continue;
        }
        status.last_state = Some(ContainerState {
            terminated: Some(terminated(
                137,
                "ContainerStatusUnknown",
                "The container could not be located when the pod was deleted.  The container used to be Running",
            )),
            ..ContainerState::default()
        });
        if inputs.pod.metadata.deletion_timestamp.is_none() {
            status.restart_count += 1;
        }
    }

    // The newest record of a name is its state, the one before it its last state.
    let mut seen: HashMap<&str, u32> = HashMap::new();
    for record in &inputs.runtime.containers {
        let Some(slot) = statuses.get_mut(record.name.as_str()) else {
            continue;
        };
        let count = seen.entry(&record.name).or_default();
        if *count >= 2 {
            continue;
        }
        let previous = old.get(record.name.as_str()).copied();
        let mut status = convert(record, previous, inputs.runtime_name);
        if record.state == State::Running
            && let Some(previous) = previous
            && previous.container_id == status.container_id
        {
            status.started = previous.started;
        }
        if let Some(container) = containers.iter().find(|c| c.name == record.name) {
            // What was found for a container holds for as long as it exists.
            let known = previous
                .filter(|previous| previous.container_id == status.container_id)
                .and_then(|previous| previous.volume_mounts.clone());
            status.volume_mounts =
                known.or_else(|| mount_statuses(container, inputs.recursive_read_only));
            status.resources = container_resources(inputs, container, record, &status, previous);
            status.allocated_resources = container
                .resources
                .as_ref()
                .and_then(|r| r.requests.clone());
        }
        status.user = record.api_user();
        status.stop_signal.clone_from(&record.stop_signal);
        if *count == 0 {
            *slot = status;
        } else {
            slot.last_state = status.state;
        }
        *count += 1;
    }

    for container in containers {
        let newest = inputs.runtime.find(&container.name);
        if init {
            if newest.is_some_and(|r| r.state == State::Exited && r.exit_code == 0) {
                continue;
            }
            if newest.is_none()
                && has_any_regular_container_created(spec, inputs.runtime)
                && !is_restartable_init(container)
                && let Some(status) = statuses.get_mut(container.name.as_str())
                && state_of(status).waiting.is_some()
            {
                status.state = Some(ContainerState {
                    terminated: Some(terminated(
                        0,
                        "Completed",
                        "Unable to get init container status from container runtime and pod has been initialized, treat it as exited normally",
                    )),
                    ..ContainerState::default()
                });
                continue;
            }
        }
        if !should_container_be_restarted(container, inputs.pod, inputs.runtime) {
            continue;
        }
        let Some(failure) = inputs.start_failures.get(&container.name) else {
            continue;
        };
        if let Some(status) = statuses.get_mut(container.name.as_str()) {
            if state_of(status).terminated.is_some() {
                status.last_state.clone_from(&status.state);
            }
            status.state = Some(waiting(&failure.reason, &failure.message));
        }
    }

    let mut result: Vec<ContainerStatus> = containers
        .iter()
        .filter_map(|c| statuses.remove(c.name.as_str()))
        .collect();
    if !init {
        result.sort_by(|a, b| a.name.cmp(&b.name));
    }
    result
}

fn container_id(status: &ContainerStatus) -> &str {
    let id = status.container_id.as_deref().unwrap_or_default();
    id.split_once("://").map_or(id, |(_, id)| id)
}

fn is_running(status: &ContainerStatus) -> bool {
    status.state.as_ref().is_some_and(|s| s.running.is_some())
}

fn was_ready(previous: Option<&Vec<ContainerStatus>>, current: &ContainerStatus) -> bool {
    previous
        .into_iter()
        .flatten()
        .find(|o| o.name == current.name && o.container_id == current.container_id)
        .is_some_and(|o| o.ready)
}

fn is_started(
    probes: &dyn ProbeView,
    container: Option<&Container>,
    status: &ContainerStatus,
) -> bool {
    if !is_running(status) {
        return false;
    }
    match probes.startup(container_id(status)) {
        Some(outcome) => outcome == ProbeOutcome::Success,
        None => status.started == Some(true) || container.is_none_or(|c| c.startup_probe.is_none()),
    }
}

fn is_ready(
    probes: &dyn ProbeView,
    container: &Container,
    status: &ContainerStatus,
    previous: Option<&Vec<ContainerStatus>>,
) -> bool {
    if !is_running(status) {
        return false;
    }
    match probes.readiness(container_id(status)) {
        Some(outcome) => outcome == ProbeOutcome::Success,
        None => container.readiness_probe.is_none() || was_ready(previous, status),
    }
}

/// Fills `started` and `ready` of every status from the probe results.
fn apply_probes(inputs: &Inputs<'_>, spec: &PodSpec, status: &mut PodStatus) {
    let probes = inputs.probes;
    for current in status.container_statuses.iter_mut().flatten() {
        let container = spec.containers.iter().find(|c| c.name == current.name);
        let started = is_started(probes, container, current);
        current.started = Some(started);
        current.ready = started
            && container.is_some_and(|c| {
                is_ready(probes, c, current, inputs.old.container_statuses.as_ref())
            });
    }
    for current in status.init_container_statuses.iter_mut().flatten() {
        let container = spec
            .init_containers
            .iter()
            .flatten()
            .find(|c| c.name == current.name);
        let started = is_started(probes, container, current);
        current.started = Some(started);
        let Some(container) = container else { continue };
        current.ready = if is_restartable_init(container) {
            started
                && is_ready(
                    probes,
                    container,
                    current,
                    inputs.old.init_container_statuses.as_ref(),
                )
        } else {
            current
                .state
                .as_ref()
                .and_then(|s| s.terminated.as_ref())
                .is_some_and(|t| t.exit_code == 0)
        };
    }
    for current in status.ephemeral_container_statuses.iter_mut().flatten() {
        current.started = Some(is_running(current));
    }
}

fn find<'a>(statuses: &'a [&ContainerStatus], name: &str) -> Option<&'a ContainerStatus> {
    statuses.iter().find(|s| s.name == name).copied()
}

fn last_terminated(status: &ContainerStatus) -> Option<&ContainerStateTerminated> {
    status.last_state.as_ref()?.terminated.as_ref()
}

/// Whether a container that ended this way runs again: by its rules and policies, or
/// because it was removed for all containers to start over.
fn runs_again(container: &Container, spec: &PodSpec, ended: &ContainerStateTerminated) -> bool {
    restarts_after_exit(container, spec, ended.exit_code)
        || ended.reason.as_deref() == Some(RESTARTING_ALL)
}

pub(crate) fn phase(
    spec: &PodSpec,
    statuses: &[&ContainerStatus],
    terminal: bool,
    initialized: bool,
) -> &'static str {
    let mut pending_init = 0;
    let mut pending_sidecars = 0;
    let mut failed_init_for_good = 0;
    for container in spec.init_containers.iter().flatten() {
        if is_restartable_init(container) {
            continue;
        }
        let Some(status) = find(statuses, &container.name) else {
            pending_init += 1;
            continue;
        };
        let state = state_of(status);
        if state.running.is_some() {
            pending_init += 1;
        } else if let Some(terminated) = &state.terminated {
            if terminated.exit_code != 0 && !runs_again(container, spec, terminated) {
                failed_init_for_good += 1;
            }
        } else if state.waiting.is_some() {
            match last_terminated(status) {
                Some(ended) if ended.exit_code == 0 => {}
                Some(ended) => {
                    if !runs_again(container, spec, ended) {
                        failed_init_for_good += 1;
                    }
                }
                None => pending_init += 1,
            }
        } else {
            pending_init += 1;
        }
    }

    let (mut unknown, mut running, mut waiting, mut stopped, mut stopped_for_good, mut succeeded) =
        (0, 0, 0, 0, 0, 0);
    for container in spec.init_containers.iter().flatten() {
        if !is_restartable_init(container) {
            continue;
        }
        let Some(status) = find(statuses, &container.name) else {
            unknown += 1;
            continue;
        };
        let state = state_of(status);
        if state.running.is_some() {
            if status.started != Some(true) {
                pending_sidecars += 1;
            }
            running += 1;
        } else if state.terminated.is_some() {
            // A stopped sidecar neither holds the pod back nor keeps it running.
        } else if state.waiting.is_some() {
            if last_terminated(status).is_none() {
                pending_sidecars += 1;
                waiting += 1;
            }
        } else {
            pending_sidecars += 1;
            unknown += 1;
        }
    }
    for container in &spec.containers {
        let Some(status) = find(statuses, &container.name) else {
            unknown += 1;
            continue;
        };
        let state = state_of(status);
        if state.running.is_some() {
            running += 1;
        } else if let Some(terminated) = &state.terminated {
            stopped += 1;
            if !runs_again(container, spec, terminated) {
                stopped_for_good += 1;
            }
            if terminated.exit_code == 0 {
                succeeded += 1;
            }
        } else if state.waiting.is_some() {
            match last_terminated(status) {
                Some(ended) => {
                    stopped += 1;
                    if !runs_again(container, spec, ended) {
                        stopped_for_good += 1;
                    }
                }
                None => waiting += 1,
            }
        } else {
            unknown += 1;
        }
    }

    if failed_init_for_good > 0 {
        return "Failed";
    }
    if pending_init > 0 || (pending_sidecars > 0 && !initialized) || waiting > 0 {
        return "Pending";
    }
    if running > 0 && unknown == 0 {
        return "Running";
    }
    if running == 0 && stopped > 0 && unknown == 0 {
        if !terminal && stopped != stopped_for_good {
            return "Running";
        }
        return if stopped == succeeded {
            "Succeeded"
        } else {
            "Failed"
        };
    }
    "Pending"
}

fn condition(
    type_: &str,
    status: bool,
    reason: &str,
    message: String,
    generation: Option<i64>,
) -> PodCondition {
    PodCondition {
        type_: type_.to_owned(),
        status: if status { "True" } else { "False" }.to_owned(),
        reason: Some(reason.to_owned()).filter(|r| !r.is_empty()),
        message: Some(message).filter(|m| !m.is_empty()),
        observed_generation: generation,
        ..PodCondition::default()
    }
}

fn list(names: &[&str]) -> String {
    format!("[{}]", names.join(" "))
}

/// The reason when nothing is known of any container.
const UNKNOWN_STATUSES: &str = "UnknownContainerStatuses";

fn containers_ready(
    spec: &PodSpec,
    statuses: &[&ContainerStatus],
    phase: &str,
    type_: &str,
    generation: Option<i64>,
) -> PodCondition {
    if statuses.is_empty() {
        return condition(type_, false, UNKNOWN_STATUSES, String::new(), generation);
    }
    let mut unknown = Vec::new();
    let mut unready = Vec::new();
    let sidecars = spec
        .init_containers
        .iter()
        .flatten()
        .filter(|c| is_restartable_init(c));
    for container in sidecars.chain(&spec.containers) {
        match find(statuses, &container.name) {
            Some(status) if status.ready => {}
            Some(_) => unready.push(container.name.as_str()),
            None => unknown.push(container.name.as_str()),
        }
    }
    if phase == "Failed" {
        return condition(type_, false, "PodFailed", String::new(), generation);
    }
    if phase == "Succeeded" && unknown.is_empty() {
        return condition(type_, false, "PodCompleted", String::new(), generation);
    }
    let mut messages = Vec::new();
    if !unknown.is_empty() {
        messages.push(format!(
            "containers with unknown status: {}",
            list(&unknown)
        ));
    }
    if !unready.is_empty() {
        messages.push(format!(
            "containers with unready status: {}",
            list(&unready)
        ));
    }
    if messages.is_empty() {
        condition(type_, true, "", String::new(), generation)
    } else {
        condition(
            type_,
            false,
            "ContainersNotReady",
            messages.join(", "),
            generation,
        )
    }
}

fn pod_ready(
    spec: &PodSpec,
    conditions: &[PodCondition],
    statuses: &[&ContainerStatus],
    phase: &str,
    generation: Option<i64>,
) -> PodCondition {
    let ready = containers_ready(spec, statuses, phase, "Ready", generation);
    if ready.status != "True" {
        return ready;
    }
    let mut messages = Vec::new();
    for gate in spec.readiness_gates.iter().flatten() {
        match conditions.iter().find(|c| c.type_ == gate.condition_type) {
            None => messages.push(format!(
                "corresponding condition of pod readiness gate {:?} does not exist.",
                gate.condition_type
            )),
            Some(c) if c.status != "True" => messages.push(format!(
                "the status of pod readiness gate {:?} is not \"True\", but {}",
                gate.condition_type, c.status
            )),
            Some(_) => {}
        }
    }
    if messages.is_empty() {
        ready
    } else {
        condition(
            "Ready",
            false,
            "ReadinessGatesNotReady",
            messages.join(", "),
            generation,
        )
    }
}

fn initialized(
    spec: &PodSpec,
    statuses: &[&ContainerStatus],
    phase: &str,
    generation: Option<i64>,
) -> PodCondition {
    let type_ = "Initialized";
    if statuses.is_empty() && spec.init_containers.iter().flatten().next().is_some() {
        return condition(type_, false, UNKNOWN_STATUSES, String::new(), generation);
    }
    let mut unknown = Vec::new();
    let mut incomplete = Vec::new();
    for container in spec.init_containers.iter().flatten() {
        let Some(status) = find(statuses, &container.name) else {
            unknown.push(container.name.as_str());
            continue;
        };
        let done = if is_restartable_init(container) {
            status.started == Some(true)
        } else {
            status.ready
        };
        if !done {
            incomplete.push(container.name.as_str());
        }
    }
    if phase == "Succeeded" && unknown.is_empty() {
        return condition(type_, true, "PodCompleted", String::new(), generation);
    }
    let regular_started = spec.containers.iter().any(|c| {
        find(statuses, &c.name).is_some_and(|s| {
            let state = state_of(s);
            state.running.is_some() || state.terminated.is_some()
        })
    });
    if regular_started {
        return condition(type_, true, "", String::new(), generation);
    }
    let mut messages = Vec::new();
    if !unknown.is_empty() {
        messages.push(format!(
            "containers with unknown status: {}",
            list(&unknown)
        ));
    }
    if !incomplete.is_empty() {
        messages.push(format!(
            "containers with incomplete status: {}",
            list(&incomplete)
        ));
    }
    if messages.is_empty() {
        condition(type_, true, "", String::new(), generation)
    } else {
        condition(
            type_,
            false,
            "ContainersNotInitialized",
            messages.join(", "),
            generation,
        )
    }
}

/// The status of the pod as of now.
pub(crate) fn generate(inputs: &Inputs<'_>) -> PodStatus {
    let default_spec = PodSpec::default();
    let pod = inputs.pod;
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let empty = Vec::new();
    let api_status = pod.status.clone().unwrap_or_default();
    let generation = pod.metadata.generation;

    let pod_ips: Vec<PodIP> = inputs
        .runtime
        .ips
        .iter()
        .map(|ip| PodIP { ip: ip.clone() })
        .collect();
    let mut status = PodStatus {
        pod_ips: Some(pod_ips).filter(|ips| !ips.is_empty()),
        pod_ip: inputs.runtime.ips.first().cloned(),
        qos_class: Some(qos_class(pod).as_str().to_owned()),
        container_statuses: Some(container_statuses(
            inputs,
            &spec.containers,
            inputs.old.container_statuses.as_ref().unwrap_or(&empty),
            false,
        )),
        init_container_statuses: spec.init_containers.as_ref().map(|init| {
            container_statuses(
                inputs,
                init,
                inputs
                    .old
                    .init_container_statuses
                    .as_ref()
                    .unwrap_or(&empty),
                true,
            )
        }),
        ..PodStatus::default()
    };
    if let Some(ephemeral) = &spec.ephemeral_containers {
        // An ephemeral container has the fields of a container plus its target.
        let containers: Vec<Container> = ephemeral
            .iter()
            .filter_map(|e| serde_json::to_value(e).ok())
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect();
        status.ephemeral_container_statuses = Some(container_statuses(
            inputs,
            &containers,
            inputs
                .old
                .ephemeral_container_statuses
                .as_ref()
                .unwrap_or(&empty),
            false,
        ));
    }
    apply_probes(inputs, spec, &mut status);

    let all: Vec<&ContainerStatus> = status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(status.container_statuses.iter().flatten())
        .collect();
    let mut phase = phase(
        spec,
        &all,
        inputs.terminal,
        has_any_active_regular_container_started(spec, inputs.runtime),
    );
    // A terminal phase is final, whoever set it.
    let old_phase = inputs.old.phase.as_deref().unwrap_or_default();
    let api_phase = api_status.phase.as_deref().unwrap_or_default();
    for previous in [old_phase, api_phase] {
        if phase != "Failed" && previous == "Failed" {
            phase = "Failed";
        } else if phase != "Failed" && previous == "Succeeded" {
            phase = "Succeeded";
        }
    }
    if phase == old_phase {
        status.reason = inputs.old.reason.clone().or(api_status.reason.clone());
        status.message = inputs.old.message.clone().or(api_status.message.clone());
    }
    if let Some((reason, message)) = inputs.failed {
        phase = "Failed";
        status.reason = Some(reason.to_owned());
        status.message = Some(message.to_owned());
    }
    status.phase = Some(phase.to_owned());
    status.allocated_resources = effective_pod_resources(pod).requests;
    status.resources = Some(pod_resources(inputs, phase));

    let mut conditions: Vec<PodCondition> = api_status
        .conditions
        .iter()
        .flatten()
        .filter(|c| !is_owned_condition(&c.type_))
        .cloned()
        .collect();
    let sandbox = sandbox_changed(pod, inputs.runtime);
    conditions.push(condition(
        "PodReadyToStartContainers",
        !sandbox.changed,
        if sandbox.changed {
            "PodSandboxNotReady"
        } else {
            ""
        },
        sandbox.message.to_owned(),
        generation,
    ));
    conditions.push(initialized(spec, &all, phase, generation));
    conditions.push(pod_ready(spec, &conditions, &all, phase, generation));
    conditions.push(containers_ready(
        spec,
        &all,
        phase,
        "ContainersReady",
        generation,
    ));
    conditions.push(condition(
        "PodScheduled",
        true,
        "",
        String::new(),
        generation,
    ));
    if could_restart_all(spec) {
        let (restarting, reason, message) = match phase {
            "Succeeded" => (false, "PodCompleted", ""),
            "Failed" => (false, "PodFailed", ""),
            _ if inputs.restarting_all && !all_containers_removed(pod, inputs.runtime) => (
                true,
                "RestartAllContainersStarted",
                "container exited with restart policy rule",
            ),
            _ => (false, "", ""),
        };
        conditions.push(condition(
            "AllContainersRestarting",
            restarting,
            reason,
            message.to_owned(),
            None,
        ));
    }
    conditions.extend(resize_conditions(inputs));
    status.conditions = Some(conditions);

    if let Some(first) = inputs.host_ips.first() {
        status.host_ip = Some(first.to_string());
        status.host_ips = Some(
            inputs
                .host_ips
                .iter()
                .take(2)
                .map(|ip| HostIP { ip: ip.to_string() })
                .collect(),
        );
        if spec.host_network == Some(true) && status.pod_ip.is_none() {
            status.pod_ip = Some(first.to_string());
            status.pod_ips = Some(vec![PodIP {
                ip: first.to_string(),
            }]);
        }
    }
    status
}

/// Completes a generated status with what depends on its predecessor: transition times,
/// the start time, the observed generation.
pub(crate) fn finalize(
    status: &mut PodStatus,
    old: &PodStatus,
    generation: Option<i64>,
    now: &Time,
) {
    for condition in status.conditions.iter_mut().flatten() {
        if !is_owned_condition(&condition.type_) {
            continue;
        }
        let previous = old
            .conditions
            .iter()
            .flatten()
            .find(|c| c.type_ == condition.type_);
        let resize = condition.type_.starts_with("PodResize");
        condition.last_transition_time = match previous {
            Some(p)
                if p.status == condition.status
                    && p.last_transition_time.is_some()
                    && (!resize || p.reason == condition.reason) =>
            {
                p.last_transition_time.clone()
            }
            _ => Some(now.clone()),
        };
    }
    status.start_time = old.start_time.clone().or_else(|| Some(now.clone()));
    status.observed_generation = generation;
    if let Some(message) = &mut status.message
        && message.len() > MAX_MESSAGE_BYTES
    {
        let mut end = MAX_MESSAGE_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    // The agent does not decide these; they survive from the previous status.
    status
        .nominated_node_name
        .clone_from(&old.nominated_node_name);
    status
        .resource_claim_statuses
        .clone_from(&old.resource_claim_statuses);
}

#[cfg(test)]
mod tests;
