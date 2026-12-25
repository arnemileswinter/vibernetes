//! The decision at the core of a pod sync: given the pod and what the runtime holds for
//! it, which sandbox and containers to create and which to kill.

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec, PodStatus};

use super::runtime_pod::{ContainerRecord, RuntimePod, State, container_hash};
use crate::cri::v1::{NamespaceMode, PodSandboxState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    Success,
    Failure,
}

/// The latest liveness and startup probe results by container id.
pub(crate) trait ProbeView: Send + Sync {
    fn liveness(&self, container_id: &str) -> Option<ProbeOutcome>;
    fn startup(&self, container_id: &str) -> Option<ProbeOutcome>;
    fn readiness(&self, container_id: &str) -> Option<ProbeOutcome>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillReason {
    Unspecified,
    LivenessProbe,
    StartupProbe,
    FailedPostStartHook,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kill {
    pub id: String,
    pub name: String,
    pub message: String,
    pub reason: KillReason,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PodActions {
    /// Stop every container and the sandbox.
    pub kill_pod: bool,
    pub create_sandbox: bool,
    /// The sandbox to work in, or the one being replaced.
    pub sandbox_id: String,
    /// Attempt number of the sandbox to create.
    pub attempt: u32,
    /// Indexes into `spec.initContainers`, in start order.
    pub init_containers_to_start: Vec<usize>,
    /// Indexes into `spec.containers`.
    pub containers_to_start: Vec<usize>,
    /// Indexes into `spec.ephemeralContainers`.
    pub ephemeral_containers_to_start: Vec<usize>,
    pub containers_to_kill: Vec<Kill>,
    /// Containers to remove so that the pod starts over, in this order.
    pub containers_to_reset: Vec<Reset>,
}

/// A container that goes when all containers of the pod restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reset {
    pub id: String,
    /// It has not exited yet.
    pub kill: bool,
}

pub(crate) const SANDBOX_NOT_READY_NO_SANDBOX: &str = "Pod sandbox not found";
const SANDBOX_NOT_READY_MULTIPLE: &str = "Pod has more than one ready sandbox";
const SANDBOX_NOT_READY: &str = "Pod sandbox not ready";
const SANDBOX_NOT_READY_NETNS: &str = "Pod sandbox network namespace mode changed";
const SANDBOX_NOT_READY_NO_IP: &str = "Pod sandbox has no IP address";

pub(crate) struct SandboxChange {
    pub changed: bool,
    pub attempt: u32,
    pub sandbox_id: String,
    pub message: &'static str,
}

/// Whether the pod needs a new sandbox.
pub(crate) fn sandbox_changed(pod: &Pod, status: &RuntimePod) -> SandboxChange {
    let change = |attempt, sandbox_id: &str, message| SandboxChange {
        changed: true,
        attempt,
        sandbox_id: sandbox_id.to_owned(),
        message,
    };
    let Some(newest) = status.sandboxes.first() else {
        return change(0, "", SANDBOX_NOT_READY_NO_SANDBOX);
    };
    let ready = i32::from(PodSandboxState::SandboxReady);
    let attempt = newest.metadata.as_ref().map_or(0, |m| m.attempt);
    if status.sandboxes.iter().filter(|s| s.state == ready).count() > 1 {
        return change(attempt + 1, &newest.id, SANDBOX_NOT_READY_MULTIPLE);
    }
    if newest.state != ready {
        return change(attempt + 1, &newest.id, SANDBOX_NOT_READY);
    }
    let network_mode = newest
        .linux
        .as_ref()
        .and_then(|l| l.namespaces.as_ref())
        .and_then(|n| n.options.as_ref())
        .map_or(0, |o| o.network);
    let host_network = pod.spec.as_ref().and_then(|s| s.host_network) == Some(true);
    let wanted_mode = if host_network {
        NamespaceMode::Node
    } else {
        NamespaceMode::Pod
    };
    if network_mode != i32::from(wanted_mode) {
        return change(attempt + 1, "", SANDBOX_NOT_READY_NETNS);
    }
    if !host_network && newest.network.as_ref().is_some_and(|n| n.ip.is_empty()) {
        return change(attempt + 1, &newest.id, SANDBOX_NOT_READY_NO_IP);
    }
    SandboxChange {
        changed: false,
        attempt,
        sandbox_id: newest.id.clone(),
        message: "",
    }
}

/// An init container that keeps running next to the regular containers.
pub(crate) fn is_restartable_init(container: &Container) -> bool {
    container.restart_policy.as_deref() == Some("Always")
}

const RESTART_ALL: &str = "RestartAllContainers";

/// The action of the first restart rule of `container` that covers `exit_code`.
fn matching_rule_action(container: &Container, exit_code: i32) -> Option<&str> {
    container
        .restart_policy_rules
        .iter()
        .flatten()
        .find(|rule| {
            rule.exit_codes.as_ref().is_some_and(|codes| {
                let listed = codes.values.iter().flatten().any(|v| *v == exit_code);
                match codes.operator.as_str() {
                    "In" => listed,
                    "NotIn" => !listed,
                    _ => false,
                }
            })
        })
        .map(|rule| rule.action.as_str())
}

fn init_and_regular(spec: &PodSpec) -> impl Iterator<Item = &Container> {
    spec.init_containers
        .iter()
        .flatten()
        .chain(&spec.containers)
}

/// Whether any container of the pod has a rule that makes all of them start over.
pub(crate) fn could_restart_all(spec: &PodSpec) -> bool {
    init_and_regular(spec).any(|c| {
        c.restart_policy_rules
            .iter()
            .flatten()
            .any(|rule| rule.action == RESTART_ALL)
    })
}

/// Whether an exit of one container makes all containers of the pod start over: the pod
/// is in the middle of that already, or a container exited with a code for which its
/// rules say so. `old` is the pod's status as generated last.
pub(crate) fn should_restart_all(pod: &Pod, status: &RuntimePod, old: &PodStatus) -> bool {
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    if !could_restart_all(spec) {
        return false;
    }
    let under_way = old
        .conditions
        .iter()
        .flatten()
        .any(|c| c.type_ == "AllContainersRestarting" && c.status == "True");
    if under_way {
        return true;
    }
    let old_statuses = || {
        old.init_container_statuses
            .iter()
            .flatten()
            .chain(old.container_statuses.iter().flatten())
    };
    init_and_regular(spec).any(|container| {
        let exited_now = status
            .find(&container.name)
            .filter(|record| record.state == State::Exited)
            .map(|record| record.exit_code);
        let exited_before = old_statuses()
            .find(|s| s.name == container.name)
            .and_then(|s| s.state.as_ref()?.terminated.as_ref())
            .map(|terminated| terminated.exit_code);
        [exited_now, exited_before]
            .into_iter()
            .flatten()
            .any(|code| matching_rule_action(container, code) == Some(RESTART_ALL))
    })
}

/// Whether nothing of the pod's containers is left in the runtime.
pub(crate) fn all_containers_removed(pod: &Pod, status: &RuntimePod) -> bool {
    pod.spec
        .as_ref()
        .is_none_or(|spec| init_and_regular(spec).all(|c| status.find(&c.name).is_none()))
}

/// What a sync does while all containers of the pod start over: every instance of every
/// container goes, the ones that caused it last.
pub(crate) fn reset(pod: &Pod, status: &RuntimePod) -> PodActions {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let sandbox = sandbox_changed(pod, status);
    let split = |containers: &[Container]| {
        let (mut sources, mut targets) = (Vec::new(), Vec::new());
        for container in containers {
            for record in status
                .containers
                .iter()
                .filter(|r| r.name == container.name)
            {
                let exited = record.state == State::Exited;
                let reset = Reset {
                    id: record.id.clone(),
                    kill: !exited,
                };
                if exited && matching_rule_action(container, record.exit_code) == Some(RESTART_ALL)
                {
                    sources.push(reset);
                } else {
                    targets.push(reset);
                }
            }
        }
        (sources, targets)
    };
    let (init_sources, init_targets) = split(spec.init_containers.as_deref().unwrap_or_default());
    let (sources, targets) = split(&spec.containers);
    PodActions {
        kill_pod: sandbox.changed,
        create_sandbox: sandbox.changed,
        sandbox_id: sandbox.sandbox_id,
        attempt: sandbox.attempt,
        containers_to_reset: [targets, init_targets, sources, init_sources].concat(),
        ..PodActions::default()
    }
}

/// Whether the restart rules and policies say that a container which exited with
/// `exit_code` runs again: the container's rules first, then its own policy, then the pod's.
pub(crate) fn restarts_after_exit(container: &Container, spec: &PodSpec, exit_code: i32) -> bool {
    if let Some(policy) = container.restart_policy.as_deref() {
        let action = matching_rule_action(container, exit_code);
        if matches!(action, Some("Restart" | RESTART_ALL)) {
            return true;
        }
        match policy {
            "Always" => return true,
            "OnFailure" => return exit_code != 0,
            "Never" => return false,
            _ => {}
        }
    }
    match spec.restart_policy.as_deref() {
        Some("OnFailure") => exit_code != 0,
        Some("Never") => false,
        _ => true,
    }
}

pub(crate) fn should_container_be_restarted(
    container: &Container,
    pod: &Pod,
    status: &RuntimePod,
) -> bool {
    if pod.metadata.deletion_timestamp.is_some() {
        return false;
    }
    let Some(record) = status.find(&container.name) else {
        return true;
    };
    match record.state {
        State::Running => false,
        State::Unknown | State::Created => true,
        State::Exited => pod
            .spec
            .as_ref()
            .is_none_or(|spec| restarts_after_exit(container, spec, record.exit_code)),
    }
}

fn is_regular(spec: &PodSpec, name: &str) -> bool {
    !spec
        .init_containers
        .iter()
        .flatten()
        .any(|c| c.name == name)
        && !spec
            .ephemeral_containers
            .iter()
            .flatten()
            .any(|c| c.name == name)
}

/// Whether any regular container was ever created, which means the init containers are
/// done even when the runtime no longer knows them.
pub(crate) fn has_any_regular_container_created(spec: &PodSpec, status: &RuntimePod) -> bool {
    let mut seen: Vec<&str> = Vec::new();
    for record in &status.containers {
        if seen.contains(&record.name.as_str()) {
            continue;
        }
        seen.push(&record.name);
        if is_regular(spec, &record.name) && record.state != State::Unknown {
            return true;
        }
    }
    false
}

/// Whether a regular container is running in the newest sandbox.
pub(crate) fn has_any_active_regular_container_started(
    spec: &PodSpec,
    status: &RuntimePod,
) -> bool {
    let Some(active) = status.sandboxes.first() else {
        return false;
    };
    status.containers.iter().any(|c| {
        c.sandbox_id == active.id && c.state == State::Running && is_regular(spec, &c.name)
    })
}

fn init_container_failed(record: &ContainerRecord) -> bool {
    record.reason == "OOMKilled"
        || (record.state == State::Exited && record.exit_code != 0)
        || record.state == State::Unknown
}

fn kill(record: &ContainerRecord, message: String, reason: KillReason) -> Kill {
    Kill {
        id: record.id.clone(),
        name: record.name.clone(),
        message,
        reason,
    }
}

/// Decides which init containers to start. Returns whether initialisation is complete.
fn compute_init_actions(
    pod: &Pod,
    spec: &PodSpec,
    status: &RuntimePod,
    probes: &dyn ProbeView,
    actions: &mut PodActions,
) -> bool {
    let init = spec.init_containers.as_deref().unwrap_or_default();
    if init.is_empty() {
        return true;
    }
    let mut initialized = has_any_active_regular_container_started(spec, status);
    let mut previously_initialized = initialized;
    let last = init.len() - 1;
    for (i, container) in init.iter().enumerate().rev() {
        let sidecar = is_restartable_init(container);
        let Some(record) = status.find_active(&container.name) else {
            if previously_initialized && sidecar {
                actions.init_containers_to_start.push(i);
            }
            continue;
        };
        if previously_initialized && !sidecar {
            continue;
        }
        match record.state {
            State::Created => actions.init_containers_to_start.push(i),
            State::Running if !sidecar => {}
            State::Running => 'running: {
                if container.startup_probe.is_some() {
                    match probes.startup(&record.id) {
                        None => break 'running,
                        Some(ProbeOutcome::Failure) => {
                            actions.containers_to_kill.push(kill(
                                record,
                                format!("Init container {} failed startup probe", container.name),
                                KillReason::StartupProbe,
                            ));
                            actions.init_containers_to_start.push(i);
                            break 'running;
                        }
                        Some(ProbeOutcome::Success) => {}
                    }
                }
                if i == last {
                    initialized = true;
                } else if !previously_initialized {
                    actions.init_containers_to_start.push(i + 1);
                }
                if record.hash != container_hash(container) {
                    actions.containers_to_kill.push(kill(
                        record,
                        format!("Init container {} definition changed", container.name),
                        KillReason::Unspecified,
                    ));
                    actions.init_containers_to_start.push(i);
                    break 'running;
                }
                if container.liveness_probe.is_some()
                    && probes.liveness(&record.id) == Some(ProbeOutcome::Failure)
                {
                    actions.containers_to_kill.push(kill(
                        record,
                        format!("Init container {} failed liveness probe", container.name),
                        KillReason::LivenessProbe,
                    ));
                    actions.init_containers_to_start.push(i);
                }
            }
            State::Exited if sidecar => actions.init_containers_to_start.push(i),
            State::Exited => {
                if init_container_failed(record) {
                    if !should_container_be_restarted(container, pod, status) {
                        actions.kill_pod = true;
                        actions.init_containers_to_start.clear();
                        return false;
                    }
                    actions.init_containers_to_start.push(i);
                } else if i == last {
                    initialized = true;
                } else {
                    actions.init_containers_to_start.push(i + 1);
                }
            }
            State::Unknown => {
                let restart = match container.restart_policy.as_deref() {
                    Some(policy) => policy != "Never",
                    None => spec.restart_policy.as_deref() != Some("Never"),
                };
                if !sidecar && !restart {
                    actions.kill_pod = true;
                    actions.init_containers_to_start.clear();
                    return false;
                }
                actions.containers_to_kill.push(kill(
                    record,
                    "Init container is in \"unknown\" state, try killing it before restart"
                        .to_owned(),
                    KillReason::Unknown,
                ));
                actions.init_containers_to_start.push(i);
            }
        }
        previously_initialized = true;
    }
    if !previously_initialized {
        actions.init_containers_to_start.push(0);
    }
    actions.init_containers_to_start.reverse();
    initialized
}

pub(crate) fn compute(pod: &Pod, status: &RuntimePod, probes: &dyn ProbeView) -> PodActions {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let sandbox = sandbox_changed(pod, status);
    let mut actions = PodActions {
        kill_pod: sandbox.changed,
        create_sandbox: sandbox.changed,
        sandbox_id: sandbox.sandbox_id,
        attempt: sandbox.attempt,
        ..PodActions::default()
    };
    let restart_on_failure = spec.restart_policy.as_deref() != Some("Never");

    if sandbox.changed {
        if !restart_on_failure && sandbox.attempt != 0 && !status.containers.is_empty() {
            // The sandbox of a pod that never restarts died: its containers are not run again.
            actions.create_sandbox = false;
            return actions;
        }
        let succeeded = |c: &Container| {
            status
                .find(&c.name)
                .is_some_and(|r| r.state == State::Exited && r.exit_code == 0)
        };
        let to_start: Vec<usize> = spec
            .containers
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let run_once = match c.restart_policy.as_deref() {
                    Some(policy) => policy == "OnFailure",
                    None => spec.restart_policy.as_deref() == Some("OnFailure"),
                };
                !(run_once && succeeded(c))
            })
            .map(|(i, _)| i)
            .collect();
        if to_start.is_empty() && has_any_regular_container_created(spec, status) {
            actions.create_sandbox = false;
            return actions;
        }
        if spec.init_containers.as_ref().is_some_and(|i| !i.is_empty()) {
            actions.init_containers_to_start = vec![0];
            return actions;
        }
        actions.containers_to_start = to_start;
        return actions;
    }

    for (i, container) in spec.ephemeral_containers.iter().flatten().enumerate() {
        if status.find(&container.name).is_none() {
            actions.ephemeral_containers_to_start.push(i);
        }
    }

    let initialized = compute_init_actions(pod, spec, status, probes, &mut actions);
    if actions.kill_pod || !initialized {
        return actions;
    }

    let mut keep = 0;
    for (i, container) in spec.containers.iter().enumerate() {
        let record = status.find(&container.name);
        let Some(record) = record.filter(|r| r.state == State::Running) else {
            if should_container_be_restarted(container, pod, status) {
                if let Some(unknown) = record.filter(|r| r.state == State::Unknown) {
                    actions.containers_to_kill.push(kill(
                        unknown,
                        "Container is in \"unknown\" state, try killing it before restart"
                            .to_owned(),
                        KillReason::Unknown,
                    ));
                }
                actions.containers_to_start.push(i);
            }
            continue;
        };
        let mut restart = match container.restart_policy.as_deref() {
            Some(policy) => policy != "Never",
            None => restart_on_failure,
        };
        let (mut message, reason) = if record.hash != container_hash(container) {
            restart = true;
            (
                format!("Container {} definition changed", container.name),
                KillReason::Unspecified,
            )
        } else if probes.liveness(&record.id) == Some(ProbeOutcome::Failure) {
            (
                format!("Container {} failed liveness probe", container.name),
                KillReason::LivenessProbe,
            )
        } else if probes.startup(&record.id) == Some(ProbeOutcome::Failure) {
            (
                format!("Container {} failed startup probe", container.name),
                KillReason::StartupProbe,
            )
        } else {
            keep += 1;
            continue;
        };
        if restart {
            message.push_str(", will be restarted");
            actions.containers_to_start.push(i);
        }
        actions
            .containers_to_kill
            .push(kill(record, message, reason));
    }

    if keep == 0 && actions.containers_to_start.is_empty() {
        actions.kill_pod = true;
        actions.init_containers_to_start.clear();
    }
    actions
}

#[cfg(test)]
mod tests;
