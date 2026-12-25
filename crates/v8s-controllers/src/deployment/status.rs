//! What a Deployment reports: replica counts summed over its ReplicaSets, and the
//! `Available`, `Progressing` and `ReplicaFailure` conditions.

use std::time::Duration;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};

use super::model::{
    Condition, Deployment, DeploymentStatus, ReplicaSet, actual_replicas, available_replicas,
    spec_replicas,
};

pub(super) const AVAILABLE: &str = "Available";
pub(super) const PROGRESSING: &str = "Progressing";
pub(super) const REPLICA_FAILURE: &str = "ReplicaFailure";

pub(super) const REPLICA_SET_UPDATED: &str = "ReplicaSetUpdated";
pub(super) const FAILED_RS_CREATE: &str = "ReplicaSetCreateError";
pub(super) const NEW_REPLICA_SET: &str = "NewReplicaSetCreated";
pub(super) const FOUND_NEW_RS: &str = "FoundNewReplicaSet";
pub(super) const NEW_RS_AVAILABLE: &str = "NewReplicaSetAvailable";
pub(super) const TIMED_OUT: &str = "ProgressDeadlineExceeded";
pub(super) const PAUSED: &str = "DeploymentPaused";
pub(super) const RESUMED: &str = "DeploymentResumed";
const MINIMUM_REPLICAS_AVAILABLE: &str = "MinimumReplicasAvailable";
const MINIMUM_REPLICAS_UNAVAILABLE: &str = "MinimumReplicasUnavailable";

pub(super) fn new_condition(
    type_: &str,
    status: &str,
    reason: &str,
    message: impl Into<String>,
    now: Timestamp,
) -> Condition {
    Condition {
        type_: type_.into(),
        status: status.into(),
        last_update_time: Some(Time(now)),
        last_transition_time: Some(Time(now)),
        reason: reason.into(),
        message: message.into(),
    }
}

pub(super) fn get_condition<'a>(
    status: &'a DeploymentStatus,
    type_: &str,
) -> Option<&'a Condition> {
    status
        .conditions
        .iter()
        .find(|condition| condition.type_ == type_)
}

/// Sets a condition unless one with the same status and reason is there already. The
/// transition time survives a change of reason alone.
pub(super) fn set_condition(status: &mut DeploymentStatus, mut condition: Condition) {
    if let Some(current) = get_condition(status, &condition.type_) {
        if current.status == condition.status && current.reason == condition.reason {
            return;
        }
        if current.status == condition.status {
            condition
                .last_transition_time
                .clone_from(&current.last_transition_time);
        }
    }
    remove_condition(status, &condition.type_);
    status.conditions.push(condition);
}

pub(super) fn remove_condition(status: &mut DeploymentStatus, type_: &str) {
    status
        .conditions
        .retain(|condition| condition.type_ != type_);
}

/// All pods updated, all available, no old pods, and the controller has seen the latest
/// spec.
pub(super) fn deployment_complete(deployment: &Deployment, new: &DeploymentStatus) -> bool {
    new.updated_replicas == deployment.spec.replicas
        && new.replicas == deployment.spec.replicas
        && new.available_replicas == deployment.spec.replicas
        && new.observed_generation >= deployment.generation
}

/// Whether the new status shows progress over the stored one: more updated, ready or
/// available pods, or fewer old ones.
pub(super) fn deployment_progressing(deployment: &Deployment, new: &DeploymentStatus) -> bool {
    let old = &deployment.status;
    new.updated_replicas > old.updated_replicas
        || new.replicas - new.updated_replicas < old.replicas - old.updated_replicas
        || new.ready_replicas > old.ready_replicas
        || new.available_replicas > old.available_replicas
}

/// Whether the Deployment has made no progress for longer than its deadline.
pub(super) fn deployment_timed_out(
    deployment: &Deployment,
    new: &DeploymentStatus,
    now: Timestamp,
) -> bool {
    let Some(deadline) = deployment.progress_deadline() else {
        return false;
    };
    let Some(condition) = get_condition(new, PROGRESSING) else {
        return false;
    };
    match condition.reason.as_str() {
        NEW_RS_AVAILABLE => false,
        TIMED_OUT => true,
        _ => {
            let from = condition
                .last_update_time
                .as_ref()
                .map_or(Timestamp::UNIX_EPOCH, |time| time.0);
            from.checked_add(SignedDuration::from_secs(i64::from(deadline)))
                .is_ok_and(|due| due < now)
        }
    }
}

/// Terminating pods over all ReplicaSets; unknown as soon as one that has been observed
/// does not report them.
fn terminating_replicas(sets: &[&ReplicaSet]) -> Option<i32> {
    let mut total = 0i32;
    for set in sets {
        match set.status.terminating_replicas {
            Some(terminating) => total = total.saturating_add(terminating),
            None if set.status.observed_generation == 0 => {}
            None => return None,
        }
    }
    Some(total)
}

/// The counts and the `Available` condition; the other conditions are carried over.
pub(super) fn calculate_status(
    all: &[&ReplicaSet],
    new: Option<&ReplicaSet>,
    deployment: &Deployment,
    now: Timestamp,
) -> DeploymentStatus {
    let available = available_replicas(all.iter().copied());
    let total = spec_replicas(all.iter().copied());
    let mut status = DeploymentStatus {
        observed_generation: deployment.generation,
        replicas: actual_replicas(all.iter().copied()),
        updated_replicas: new.map_or(0, |set| set.status.replicas),
        ready_replicas: all.iter().map(|set| set.status.ready_replicas).sum(),
        available_replicas: available,
        unavailable_replicas: total.saturating_sub(available).max(0),
        terminating_replicas: terminating_replicas(all),
        conditions: deployment.status.conditions.clone(),
        collision_count: deployment.status.collision_count,
    };
    let condition = if available >= deployment.spec.replicas - deployment.max_unavailable() {
        new_condition(
            AVAILABLE,
            "True",
            MINIMUM_REPLICAS_AVAILABLE,
            "Deployment has minimum availability.",
            now,
        )
    } else {
        new_condition(
            AVAILABLE,
            "False",
            MINIMUM_REPLICAS_UNAVAILABLE,
            "Deployment does not have minimum availability.",
            now,
        )
    };
    set_condition(&mut status, condition);
    status
}

/// The first `ReplicaFailure` condition of the new ReplicaSet, or failing that of any
/// ReplicaSet, as a Deployment condition.
fn replica_failure(all: &[&ReplicaSet], new: Option<&ReplicaSet>) -> Option<Condition> {
    new.into_iter()
        .chain(all.iter().copied())
        .flat_map(|set| &set.status.conditions)
        .find(|condition| condition.type_ == REPLICA_FAILURE)
        .map(|condition| Condition {
            type_: condition.type_.clone(),
            status: condition.status.clone(),
            last_update_time: condition.last_transition_time.clone(),
            last_transition_time: condition.last_transition_time.clone(),
            reason: condition.reason.clone(),
            message: condition.message.clone(),
        })
}

/// The status during a rollout: the counts, and `Progressing` saying whether the rollout
/// completed, moved, or ran out of time.
pub(super) fn rollout_status(
    all: &[&ReplicaSet],
    new: Option<&ReplicaSet>,
    deployment: &Deployment,
    now: Timestamp,
) -> DeploymentStatus {
    let mut status = calculate_status(all, new, deployment, now);
    if deployment.progress_deadline().is_none() {
        remove_condition(&mut status, PROGRESSING);
    }
    let current = get_condition(&deployment.status, PROGRESSING);
    let already_complete = status.replicas == status.updated_replicas
        && current.is_some_and(|condition| condition.reason == NEW_RS_AVAILABLE);
    if deployment.progress_deadline().is_some() && !already_complete {
        let subject = match new {
            Some(set) => format!("ReplicaSet \"{}\"", set.name),
            None => format!("Deployment \"{}\"", deployment.name),
        };
        if deployment_complete(deployment, &status) {
            let message = format!("{subject} has successfully progressed.");
            set_condition(
                &mut status,
                new_condition(PROGRESSING, "True", NEW_RS_AVAILABLE, message, now),
            );
        } else if deployment_progressing(deployment, &status) {
            let message = format!("{subject} is progressing.");
            let mut condition =
                new_condition(PROGRESSING, "True", REPLICA_SET_UPDATED, message, now);
            // Progress refreshes the update time, which the deadline counts from, but the
            // condition has been true since it first turned so.
            if let Some(current) = current {
                if current.status == "True" {
                    condition
                        .last_transition_time
                        .clone_from(&current.last_transition_time);
                }
                remove_condition(&mut status, PROGRESSING);
            }
            set_condition(&mut status, condition);
        } else if deployment_timed_out(deployment, &status, now) {
            let message = format!("{subject} has timed out progressing.");
            set_condition(
                &mut status,
                new_condition(PROGRESSING, "False", TIMED_OUT, message, now),
            );
        }
    }
    match replica_failure(all, new) {
        Some(condition) => set_condition(&mut status, condition),
        None => remove_condition(&mut status, REPLICA_FAILURE),
    }
    status
}

/// When to look at a Deployment again that is neither complete nor timed out and whose
/// status did not change: when its progress deadline passes. `Some(ZERO)` means the
/// deadline is due now.
pub(super) fn stuck_recheck(
    deployment: &Deployment,
    new: &DeploymentStatus,
    now: Timestamp,
) -> Option<Duration> {
    let deadline = deployment.progress_deadline()?;
    let current = get_condition(&deployment.status, PROGRESSING)?;
    if deployment_complete(deployment, new) || current.reason == TIMED_OUT {
        return None;
    }
    let from = current
        .last_update_time
        .as_ref()
        .map_or(Timestamp::UNIX_EPOCH, |time| time.0);
    let after = from
        .checked_add(SignedDuration::from_secs(i64::from(deadline)))
        .unwrap_or(Timestamp::MAX)
        .duration_since(now);
    if after < SignedDuration::from_secs(1) {
        return Some(Duration::ZERO);
    }
    Some(Duration::try_from(after).unwrap_or(Duration::ZERO) + Duration::from_secs(1))
}
