//! The pod status the agent reports, computed from the pod, what the runtime holds for it,
//! probe results and the previous status.

use std::collections::HashMap;
use std::net::IpAddr;

use k8s_openapi::api::core::v1::{
    Container, ContainerState, ContainerStateRunning, ContainerStateTerminated,
    ContainerStateWaiting, ContainerStatus, HostIP, Pod, PodCondition, PodIP, PodSpec, PodStatus,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

use super::actions::{
    ProbeOutcome, ProbeView, has_any_active_regular_container_started,
    has_any_regular_container_created, is_restartable_init, restarts_after_exit, sandbox_changed,
    should_container_be_restarted,
};
use super::resources::qos_class;
use super::runtime_pod::{ContainerRecord, RuntimePod, State};
use crate::api;

/// Longest pod status message kept.
const MAX_MESSAGE_BYTES: usize = 12 * 1024;

/// Condition types whose value the agent computes; all others belong to their writers.
const OWNED_CONDITIONS: [&str; 7] = [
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
        volume_mounts: old.and_then(|o| o.volume_mounts.clone()),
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
            status.restart_count = old.map_or(0, |o| o.restart_count) + 1;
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
            status.resources.clone_from(&container.resources);
            status.allocated_resources = container
                .resources
                .as_ref()
                .and_then(|r| r.requests.clone());
        }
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

fn last_exit_code(status: &ContainerStatus) -> Option<i32> {
    status
        .last_state
        .as_ref()
        .and_then(|s| s.terminated.as_ref())
        .map(|t| t.exit_code)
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
            if terminated.exit_code != 0
                && !restarts_after_exit(container, spec, terminated.exit_code)
            {
                failed_init_for_good += 1;
            }
        } else if state.waiting.is_some() {
            match last_exit_code(status) {
                Some(0) => {}
                Some(code) => {
                    if !restarts_after_exit(container, spec, code) {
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
            if last_exit_code(status).is_none() {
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
            if !restarts_after_exit(container, spec, terminated.exit_code) {
                stopped_for_good += 1;
            }
            if terminated.exit_code == 0 {
                succeeded += 1;
            }
        } else if state.waiting.is_some() {
            match last_exit_code(status) {
                Some(code) => {
                    stopped += 1;
                    if !restarts_after_exit(container, spec, code) {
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

fn containers_ready(
    spec: &PodSpec,
    statuses: &[&ContainerStatus],
    phase: &str,
    type_: &str,
    generation: Option<i64>,
) -> PodCondition {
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
        condition.last_transition_time = match previous {
            Some(p) if p.status == condition.status && p.last_transition_time.is_some() => {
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
