//! The table row of a pod, with the status text `kubectl get pods` shows.

use v8s_api::time::Time;
use v8s_api::value::Value;

use super::super::access::{boolean, field, int, list, string};
use super::super::{AGE_COLUMN, Column, NAME_COLUMN, human_duration};
use super::{has_condition, is_restartable_init, metadata, spec, status};

pub(super) const COLUMNS: [Column; 9] = [
    NAME_COLUMN,
    Column::new(
        "Ready",
        "string",
        "The aggregate readiness state of this pod for accepting traffic.",
    ),
    Column::new(
        "Status",
        "string",
        "The aggregate status of the containers in this pod.",
    ),
    Column::new(
        "Restarts",
        "string",
        "The number of times the containers in this pod have been restarted and when the last \
         container in this pod has restarted.",
    ),
    AGE_COLUMN,
    Column::new(
        "IP",
        "string",
        "podIP address allocated to the pod. Routable at least within the cluster. Empty if not \
         yet allocated.",
    )
    .wide(),
    Column::new(
        "Node",
        "string",
        "NodeName indicates in which node this pod is scheduled.",
    )
    .wide(),
    Column::new(
        "Nominated Node",
        "string",
        "nominatedNodeName is set only when this pod preempts other pods on the node, but it \
         cannot be scheduled right away as preemption victims receive their graceful termination \
         periods.",
    )
    .wide(),
    Column::new(
        "Readiness Gates",
        "string",
        "If specified, all readiness gates will be evaluated for pod readiness. A pod is ready \
         when all its containers are ready AND all conditions specified in the readiness gates \
         have status equal to \"True\"",
    )
    .wide(),
];

fn state<'a>(container_status: &'a Value, kind: &str) -> Option<&'a Value> {
    container_status.get("state").and_then(|s| field(s, kind))
}

fn finished_at(container_status: &Value) -> Option<Time> {
    container_status
        .get("lastState")
        .and_then(|s| field(s, "terminated"))
        .and_then(|t| string(t, "finishedAt").parse().ok())
}

fn terminated_reason(terminated: &Value, prefix: &str) -> String {
    let reason = string(terminated, "reason");
    if !reason.is_empty() {
        return format!("{prefix}{reason}");
    }
    match int(terminated, "signal").unwrap_or(0) {
        0 => format!(
            "{prefix}ExitCode:{}",
            int(terminated, "exitCode").unwrap_or(0)
        ),
        signal => format!("{prefix}Signal:{signal}"),
    }
}

fn or_none(text: &str) -> Value {
    if text.is_empty() { "<none>" } else { text }.into()
}

pub(super) fn cells(pod: &Value, now: Time) -> Vec<Value> {
    let (pod_spec, pod_status) = (spec(pod), status(pod));
    let phase = string(pod_status, "phase");
    let mut reason = match string(pod_status, "reason") {
        "" => phase.to_owned(),
        reason => reason.to_owned(),
    };
    if list(pod_status, "conditions")
        .iter()
        .any(|c| string(c, "type") == "PodScheduled" && string(c, "reason") == "SchedulingGated")
    {
        reason = "SchedulingGated".to_owned();
    }

    let init_containers = list(pod_spec, "initContainers");
    let restartable = |name: &str| {
        init_containers
            .iter()
            .any(|c| string(c, "name") == name && is_restartable_init(c))
    };
    let total = list(pod_spec, "containers").len()
        + init_containers
            .iter()
            .filter(|c| is_restartable_init(c))
            .count();
    let (mut ready, mut restarts, mut sidecar_restarts) = (0, 0, 0);
    let (mut last_restart, mut last_sidecar_restart): (Option<Time>, Option<Time>) = (None, None);
    let mut initializing = false;
    for (i, container) in list(pod_status, "initContainerStatuses").iter().enumerate() {
        let count = int(container, "restartCount").unwrap_or(0);
        let sidecar = restartable(string(container, "name"));
        restarts += count;
        last_restart = last_restart.max(finished_at(container));
        if sidecar {
            sidecar_restarts += count;
            last_sidecar_restart = last_sidecar_restart.max(finished_at(container));
        }
        let terminated = state(container, "terminated");
        let waiting_reason = state(container, "waiting").map_or("", |w| string(w, "reason"));
        if terminated.is_some_and(|t| int(t, "exitCode").unwrap_or(0) == 0) {
            continue;
        }
        if sidecar && boolean(container, "started") == Some(true) {
            if boolean(container, "ready") == Some(true) {
                ready += 1;
            }
            continue;
        }
        reason = match terminated {
            Some(terminated) => terminated_reason(terminated, "Init:"),
            None if !waiting_reason.is_empty() && waiting_reason != "PodInitializing" => {
                format!("Init:{waiting_reason}")
            }
            None => format!("Init:{i}/{}", init_containers.len()),
        };
        initializing = true;
        break;
    }

    if !initializing || has_condition(pod, "Initialized", "True") {
        restarts = sidecar_restarts;
        last_restart = last_sidecar_restart;
        let mut has_running = false;
        let mut error_reason = String::new();
        for container in list(pod_status, "containerStatuses").iter().rev() {
            restarts += int(container, "restartCount").unwrap_or(0);
            last_restart = last_restart.max(finished_at(container));
            let waiting_reason = state(container, "waiting").map_or("", |w| string(w, "reason"));
            if !waiting_reason.is_empty() {
                reason = waiting_reason.to_owned();
            } else if let Some(terminated) = state(container, "terminated") {
                reason = terminated_reason(terminated, "");
                if int(terminated, "exitCode").unwrap_or(0) != 0 {
                    error_reason.clone_from(&reason);
                }
            } else if boolean(container, "ready") == Some(true)
                && state(container, "running").is_some()
            {
                has_running = true;
                ready += 1;
            }
        }
        if reason == "Completed" {
            if has_running && has_condition(pod, "Ready", "True") {
                reason = "Running".to_owned();
            } else if !error_reason.is_empty() {
                reason = error_reason;
            } else if has_running {
                reason = "NotReady".to_owned();
            }
        }
    }
    if field(metadata(pod), "deletionTimestamp").is_some() {
        if string(pod_status, "reason") == "NodeLost" {
            reason = "Unknown".to_owned();
        } else if phase != "Succeeded" && phase != "Failed" {
            reason = "Terminating".to_owned();
        }
    }
    let restarts_text = match last_restart {
        Some(at) if restarts != 0 => {
            format!(
                "{restarts} ({} ago)",
                human_duration(now.unix() - at.unix())
            )
        }
        _ => restarts.to_string(),
    };

    let gates = list(pod_spec, "readinessGates");
    let readiness_gates = if gates.is_empty() {
        "<none>".to_owned()
    } else {
        let met = gates
            .iter()
            .filter(|gate| has_condition(pod, string(gate, "conditionType"), "True"))
            .count();
        format!("{met}/{}", gates.len())
    };
    let pod_ip = list(pod_status, "podIPs")
        .first()
        .map_or("", |ip| string(ip, "ip"));
    vec![
        format!("{ready}/{total}").into(),
        reason.into(),
        restarts_text.into(),
        or_none(pod_ip),
        or_none(string(pod_spec, "nodeName")),
        or_none(string(pod_status, "nominatedNodeName")),
        readiness_gates.into(),
    ]
}
