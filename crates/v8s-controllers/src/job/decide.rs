//! What one sync concludes from a job and its pods, without touching the API.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};

use super::api::{
    COMPLETE, Condition, FAILED, FAILURE_TARGET, SUCCESS_CRITERIA_MET, Spec, Status,
    has_tracking_finalizer, is_pod_failed, uid,
};
use super::backoff::{BackoffRecord, remaining_time_per_index};
use super::failure_policy::match_pod_failure_policy;
use super::indexed::{
    Intervals, calculate_failed_indexes, calculate_succeeded_indexes, completion_index,
    first_pending_indexes, index_order, pods_with_delayed_deletion_per_index,
    split_duplicated_indexes,
};
use super::success_policy::match_success_policy;
use crate::framework::{
    deletion_order, is_pod_active, is_pod_ready, is_pod_terminating, pod_phase,
};

/// The most pod UIDs `status.uncountedTerminatedPods` holds at once, which keeps the status
/// small and one big job from starving the others.
pub(super) const MAX_UNCOUNTED_PODS: usize = 500;
/// The most pods created or deleted in one sync.
pub(super) const MAX_POD_CREATE_DELETE_PER_SYNC: usize = 500;

fn count(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// What a sync knows about a job's pods.
#[derive(Debug, Default)]
pub(super) struct Tally<'a> {
    pub pods: &'a [Pod],
    pub active: Vec<&'a Pod>,
    /// UIDs the status lists as finished but not yet counted, as the sync found them.
    pub uncounted_succeeded: BTreeSet<String>,
    pub uncounted_failed: BTreeSet<String>,
    /// UIDs of pods whose finalizer removal is under way.
    pub expected_rm_finalizers: BTreeSet<String>,
    pub succeeded: i32,
    pub failed: i32,
    pub prev_succeeded_indexes: Intervals,
    pub succeeded_indexes: Intervals,
    pub failed_indexes: Option<Intervals>,
    pub delayed_deletion: BTreeMap<i32, &'a Pod>,
    /// The condition the job is about to finish with.
    pub finished: Option<Condition>,
    pub terminating: i32,
    pub ready: i32,
    /// Pods that finished since the last sync, for the backoff.
    pub new_succeeded: Vec<&'a Pod>,
    pub new_failed: Vec<&'a Pod>,
}

/// The pods that still count: they have the finalizer, are not listed in `uncounted`, their
/// finalizer is not being removed and, in an indexed job, they have a valid index.
pub(super) fn valid_pods<'a, 't>(
    spec: &'t Spec,
    tally: &'t Tally<'a>,
    uncounted: Option<&'t BTreeSet<String>>,
) -> impl Iterator<Item = &'a Pod> + 't {
    let completions = spec.completions().unwrap_or(0);
    tally.pods.iter().filter(move |pod| {
        has_tracking_finalizer(pod)
            && !uncounted.is_some_and(|uncounted| uncounted.contains(uid(pod)))
            && !tally.expected_rm_finalizers.contains(uid(pod))
            && (!spec.is_indexed() || completion_index(pod).is_some_and(|ix| ix < completions))
    })
}

/// Counts the pods of a job against its status.
pub(super) fn tally<'a>(
    spec: &Spec,
    status: &Status,
    pods: &'a [Pod],
    expected_rm_finalizers: BTreeSet<String>,
) -> Tally<'a> {
    let active: Vec<&Pod> = pods.iter().filter(|pod| is_pod_active(pod)).collect();
    let uncounted = status.uncounted_terminated_pods.as_ref();
    let set = |uids: Option<&Vec<String>>| -> BTreeSet<String> {
        uids.into_iter().flatten().cloned().collect()
    };
    let mut tally = Tally {
        pods,
        ready: count(active.iter().filter(|pod| is_pod_ready(pod)).count()),
        active,
        uncounted_succeeded: set(uncounted.map(|uncounted| &uncounted.succeeded)),
        uncounted_failed: set(uncounted.map(|uncounted| &uncounted.failed)),
        expected_rm_finalizers,
        terminating: count(pods.iter().filter(|pod| is_pod_terminating(pod)).count()),
        ..Tally::default()
    };
    tally.new_succeeded = valid_pods(spec, &tally, Some(&tally.uncounted_succeeded))
        .filter(|pod| pod_phase(pod) == "Succeeded")
        .collect();
    tally.new_failed = valid_pods(spec, &tally, Some(&tally.uncounted_failed))
        .filter(|pod| is_pod_failed(pod, spec))
        .collect();
    let counted_failures = tally
        .new_failed
        .iter()
        .filter(|pod| match_pod_failure_policy(spec.pod_failure_policy.as_ref(), pod).count_failed)
        .count();
    tally.succeeded = status
        .succeeded
        .saturating_add(count(tally.new_succeeded.len()))
        .saturating_add(count(tally.uncounted_succeeded.len()));
    tally.failed = status
        .failed
        .saturating_add(count(counted_failures))
        .saturating_add(count(tally.uncounted_failed.len()));
    tally
}

fn failure_target(reason: &str, message: &str, now: Timestamp) -> Condition {
    Condition::new(FAILURE_TARGET, "True", reason, message, now)
}

/// The container restarts of a job whose pods restart in place count against the backoff
/// limit like failed pods do.
fn past_backoff_limit_on_failure(spec: &Spec, pods: &[Pod]) -> bool {
    if spec.restart_policy() != "OnFailure" {
        return false;
    }
    let restarts: i64 = pods
        .iter()
        .filter(|pod| matches!(pod_phase(pod), "Running" | "Pending"))
        .filter_map(|pod| pod.status.as_ref())
        .flat_map(|status| {
            status
                .init_container_statuses
                .iter()
                .chain(&status.container_statuses)
                .flatten()
        })
        .map(|container| i64::from(container.restart_count))
        .sum();
    match spec.backoff_limit() {
        0 => restarts > 0,
        limit => restarts >= i64::from(limit),
    }
}

/// How long the job has left of `activeDeadlineSeconds`; `None` without a deadline, before
/// the start, or while suspended.
fn deadline_left(spec: &Spec, status: &Status, now: Timestamp) -> Option<SignedDuration> {
    let deadline = spec.active_deadline_seconds?;
    let started = status.start_time.as_ref()?;
    if spec.suspended() {
        return None;
    }
    Some(SignedDuration::from_secs(deadline).saturating_sub(now.duration_since(started.0)))
}

fn fail_job_message(spec: &Spec, pods: &[Pod]) -> Option<String> {
    let policy = spec.pod_failure_policy.as_ref()?;
    pods.iter()
        .filter(|pod| is_pod_failed(pod, spec))
        .find_map(|pod| match_pod_failure_policy(Some(policy), pod).fail_job_message)
}

/// Decides whether the job is to finish and with which condition, in this order: what an
/// earlier sync already decided, then the ways to fail, then the success policy. Also
/// works out the succeeded and failed indexes. Returns how long until the deadline, when
/// one is still ahead.
pub(super) fn evaluate(
    spec: &Spec,
    status: &Status,
    tally: &mut Tally<'_>,
    now: Timestamp,
) -> Option<Duration> {
    let mut until_deadline = None;
    tally.finished = status.true_condition(SUCCESS_CRITERIA_MET).cloned();
    if tally.finished.is_none() {
        if let Some(target) = status.true_condition(FAILURE_TARGET) {
            tally.finished = Some(Condition::new(
                FAILED,
                "True",
                &target.reason,
                &target.message,
                now,
            ));
        } else if let Some(message) = fail_job_message(spec, tally.pods) {
            tally.finished = Some(failure_target("PodFailurePolicy", &message, now));
        }
    }
    if tally.finished.is_none() {
        let left = deadline_left(spec, status, now);
        if tally.failed > spec.backoff_limit() || past_backoff_limit_on_failure(spec, tally.pods) {
            tally.finished = Some(failure_target(
                "BackoffLimitExceeded",
                "Job has reached the specified backoff limit",
                now,
            ));
        } else if left.is_some_and(|left| left <= SignedDuration::ZERO) {
            tally.finished = Some(failure_target(
                "DeadlineExceeded",
                "Job was active longer than specified deadline",
                now,
            ));
        } else {
            until_deadline = left.and_then(|left| Duration::try_from(left).ok());
        }
    }
    if spec.is_indexed() {
        let completions = spec.completions().unwrap_or(0);
        let (previous, succeeded) = calculate_succeeded_indexes(status, completions, tally.pods);
        tally.succeeded = succeeded.total();
        tally.prev_succeeded_indexes = previous;
        tally.succeeded_indexes = succeeded;
        if spec.backoff_limit_per_index.is_some() {
            let failed = calculate_failed_indexes(spec, status, tally.pods);
            let failed_total = failed.total();
            tally.failed_indexes = Some(failed);
            if tally.finished.is_none() {
                if spec
                    .max_failed_indexes
                    .is_some_and(|max| failed_total > max)
                {
                    tally.finished = Some(failure_target(
                        "MaxFailedIndexesExceeded",
                        "Job has exceeded the specified maximal number of failed indexes",
                        now,
                    ));
                } else if failed_total > 0
                    && i64::from(failed_total) + i64::from(tally.succeeded_indexes.total())
                        >= i64::from(completions)
                {
                    tally.finished = Some(failure_target(
                        "FailedIndexes",
                        "Job has failed indexes",
                        now,
                    ));
                }
            }
            tally.delayed_deletion = pods_with_delayed_deletion_per_index(spec, tally);
        }
        if tally.finished.is_none()
            && let Some(message) = match_success_policy(
                spec.success_policy.as_ref(),
                completions,
                &tally.succeeded_indexes,
            )
        {
            tally.finished = Some(Condition::new(
                SUCCESS_CRITERIA_MET,
                "True",
                "SuccessPolicy",
                &message,
                now,
            ));
        }
    }
    until_deadline
}

pub(super) fn completions_reached(now: Timestamp) -> Condition {
    Condition::new(
        SUCCESS_CRITERIA_MET,
        "True",
        "CompletionsReached",
        "Reached expected number of succeeded pods",
        now,
    )
}

/// Whether the job has all the successes it asks for and nothing left running.
pub(super) fn is_complete(spec: &Spec, succeeded: i32, active: i32) -> bool {
    match spec.completions() {
        // Any pod's success is the job's; the others are left to finish.
        None => succeeded > 0 && active == 0,
        Some(completions) => succeeded >= completions && active == 0,
    }
}

/// What to do about the number of running pods.
#[derive(Debug, PartialEq)]
pub(super) enum Manage<'a> {
    /// Delete these pods, without counting them as failed.
    Delete(Vec<&'a Pod>),
    /// Pods are due, but only after the backoff.
    Wait(Duration),
    /// Create this many pods, for these indexes if the job is indexed; none when every
    /// index that is missing a pod has failed.
    Create {
        count: usize,
        indexes: Vec<i32>,
    },
    Nothing,
}

/// The active pods to remove when `at_least` must go: in an indexed job first those with a
/// repeated, missing or out-of-range index, then the ones furthest from done.
fn active_pods_for_removal<'a>(spec: &Spec, active: &[&'a Pod], at_least: usize) -> Vec<&'a Pod> {
    let (mut remove, mut keep) = if spec.is_indexed() {
        split_duplicated_indexes(active.to_vec(), spec.completions().unwrap_or(0))
    } else {
        (Vec::new(), active.to_vec())
    };
    if remove.len() < at_least {
        keep.sort_by(|a, b| deletion_order((a, 0), (b, 0), None));
        let more = (at_least - remove.len()).min(keep.len());
        remove.extend_from_slice(&keep[..more]);
    }
    remove
}

pub(super) fn manage<'a>(
    spec: &Spec,
    tally: &Tally<'a>,
    backoff: &BackoffRecord,
    now: Timestamp,
) -> Manage<'a> {
    let active = count(tally.active.len());
    if spec.suspended() {
        return Manage::Delete(active_pods_for_removal(
            spec,
            &tally.active,
            tally.active.len(),
        ));
    }
    let parallelism = spec.parallelism();
    let want_active = match spec.completions() {
        // Once a pod has succeeded, whatever runs is left running and nothing is added.
        None if tally.succeeded > 0 => active,
        None => parallelism,
        Some(completions) => completions
            .saturating_sub(tally.succeeded)
            .min(parallelism)
            .max(0),
    };
    let surplus = usize::try_from(active.saturating_sub(want_active)).unwrap_or(0);
    let mut to_delete = active_pods_for_removal(spec, &tally.active, surplus);
    to_delete.truncate(MAX_POD_CREATE_DELETE_PER_SYNC);
    if !to_delete.is_empty() {
        // An indexed job may need both deletions and creations; deletions go first and the
        // creations wait for the next sync.
        return Manage::Delete(to_delete);
    }
    let terminating = if spec.only_replace_failed_pods() {
        tally.terminating
    } else {
        0
    };
    let missing = want_active
        .saturating_sub(terminating)
        .saturating_sub(active);
    let Ok(missing @ 1..) = usize::try_from(missing) else {
        return Manage::Nothing;
    };
    let per_index = spec.backoff_limit_per_index.is_some();
    if !per_index {
        let remaining = backoff.remaining_time(now);
        if !remaining.is_zero() {
            return Manage::Wait(remaining);
        }
    }
    let missing = missing.min(MAX_POD_CREATE_DELETE_PER_SYNC);
    if !spec.is_indexed() {
        return Manage::Create {
            count: missing,
            indexes: Vec::new(),
        };
    }
    let mut indexes = first_pending_indexes(spec, tally, missing, spec.completions().unwrap_or(0));
    if per_index {
        let wait =
            |index: &i32| remaining_time_per_index(tally.delayed_deletion.get(index).copied(), now);
        let shortest_wait = indexes.iter().map(wait).min();
        indexes.retain(|index| wait(index).is_zero());
        if let (true, Some(wait)) = (indexes.is_empty(), shortest_wait)
            && !wait.is_zero()
        {
            return Manage::Wait(wait);
        }
    }
    Manage::Create {
        count: indexes.len(),
        indexes,
    }
}

/// Sets a condition to the given state, replacing one of the same type that differs. A
/// condition that does not exist is not created as `False`. Returns whether anything
/// changed.
pub(super) fn ensure_condition_status(
    conditions: &mut Vec<Condition>,
    type_: &str,
    status: &str,
    reason: &str,
    message: &str,
    now: Timestamp,
) -> bool {
    let new = || Condition::new(type_, status, reason, message, now);
    match conditions
        .iter_mut()
        .find(|condition| condition.type_ == type_)
    {
        Some(condition) => {
            let changed = condition.status != status
                || condition.reason != reason
                || condition.message != message;
            if changed {
                *condition = new();
            }
            changed
        }
        None if status != "False" => {
            conditions.push(new());
            true
        }
        None => false,
    }
}

/// Records the pod counters and reports whether any changed.
pub(super) fn set_pod_counters(
    status: &mut Status,
    active: i32,
    ready: i32,
    terminating: i32,
) -> bool {
    let changed = status.active != active
        || status.ready != Some(ready)
        || status.terminating != Some(terminating);
    status.active = active;
    status.ready = Some(ready);
    status.terminating = Some(terminating);
    changed
}

/// The finalizer of a pod may go when the whole job ends or is deleted, when the pod
/// succeeded, or when it failed and its index does not need it to hand its failure count
/// to a replacement.
fn can_remove_finalizer(
    spec: &Spec,
    job_deleting: bool,
    tally: &Tally<'_>,
    pod: &Pod,
    considered_failed: bool,
) -> bool {
    if job_deleting || tally.finished.is_some() || pod_phase(pod) == "Succeeded" {
        return true;
    }
    if !considered_failed {
        return false;
    }
    let delayed = spec.backoff_limit_per_index.is_some()
        && completion_index(pod)
            .and_then(|index| tally.delayed_deletion.get(&index))
            .is_some_and(|delayed| uid(delayed) == uid(pod));
    !delayed
}

/// Moves the UIDs of pods that lost their finalizer from the uncounted lists into the
/// counters. Returns whether the status changed.
pub(super) fn clean_uncounted_pods_without_finalizers(
    status: &mut Status,
    uids_with_finalizer: &BTreeSet<String>,
) -> bool {
    let Some(uncounted) = &mut status.uncounted_terminated_pods else {
        return false;
    };
    let clean = |uids: &mut Vec<String>, counter: &mut i32| {
        let before = uids.len();
        uids.retain(|uid| uids_with_finalizer.contains(uid));
        *counter = counter.saturating_add(count(before - uids.len()));
        before != uids.len()
    };
    let succeeded = clean(&mut uncounted.succeeded, &mut status.succeeded);
    let failed = clean(&mut uncounted.failed, &mut status.failed);
    succeeded || failed
}

/// The first half of counting finished pods.
#[derive(Debug)]
pub(super) struct Tracking<'a> {
    /// Pods now listed as uncounted, or already counted, whose finalizer is to go.
    pub remove_finalizer: Vec<&'a Pod>,
    pub uids_with_finalizer: BTreeSet<String>,
    /// Whether the status must be written before any finalizer is removed.
    pub needs_flush: bool,
    /// The newly failed pods that matched a rule of the failure policy, by its action.
    pub failures_by_action: BTreeMap<&'static str, u64>,
    /// More pods finished than one sync counts; the job cannot be declared finished yet.
    pub reached_max_uncounted: bool,
}

/// Lists the finished pods that are not counted yet in `status.uncountedTerminatedPods`
/// and picks the pods whose finalizer can go. The status must reach the API before the
/// finalizers are removed: a pod is counted exactly once because it is either listed, or
/// has its finalizer, or is in the counters. Also puts the interim `FailureTarget` or
/// `SuccessCriteriaMet` condition into the status and turns `tally.finished` into the
/// final `Failed` or `Complete`.
pub(super) fn track<'a>(
    spec: &Spec,
    job_deleting: bool,
    tally: &mut Tally<'a>,
    status: &mut Status,
    mut needs_flush: bool,
    now: Timestamp,
) -> Tracking<'a> {
    let indexed = spec.is_indexed();
    let completions = spec.completions().unwrap_or(0);
    let mut pods: Vec<&'a Pod> = tally.pods.iter().collect();
    if indexed {
        // Completed indexes are introduced in order.
        pods.sort_by_key(|pod| index_order(pod));
    }
    pods.retain(|pod| {
        has_tracking_finalizer(pod) && !tally.expected_rm_finalizers.contains(uid(pod))
    });
    let uids_with_finalizer: BTreeSet<String> =
        pods.iter().map(|pod| uid(pod).to_owned()).collect();
    needs_flush |= clean_uncounted_pods_without_finalizers(status, &uids_with_finalizer);

    let uncounted = status.uncounted_terminated_pods.get_or_insert_default();
    let mut remove_finalizer = Vec::new();
    let mut new_succeeded_indexes = Vec::new();
    let mut failures_by_action = BTreeMap::new();
    let mut reached_max_uncounted = false;
    for pod in pods {
        let considered_failed = is_pod_failed(pod, spec);
        if !can_remove_finalizer(spec, job_deleting, tally, pod, considered_failed) {
            continue;
        }
        remove_finalizer.push(pod);
        let pod_uid = uid(pod);
        let index = completion_index(pod).filter(|index| *index < completions);
        if pod_phase(pod) == "Succeeded" && !tally.uncounted_failed.contains(pod_uid) {
            if indexed {
                // The index says enough; a succeeded pod of an indexed job needs no UID.
                if let Some(index) = index
                    && !tally.prev_succeeded_indexes.has(index)
                {
                    new_succeeded_indexes.push(index);
                    needs_flush = true;
                }
            } else if !tally.uncounted_succeeded.contains(pod_uid) {
                needs_flush = true;
                uncounted.succeeded.push(pod_uid.to_owned());
            }
        } else if (considered_failed
            // Once the job has failed, every pod that has not finished counts as failed.
            || tally
                .finished
                .as_ref()
                .is_some_and(|condition| !condition.is_true(SUCCESS_CRITERIA_MET)))
            && !tally.uncounted_failed.contains(pod_uid)
            && (!indexed || index.is_some())
        {
            let matched = match_pod_failure_policy(spec.pod_failure_policy.as_ref(), pod);
            if let Some(action) = matched.action {
                *failures_by_action.entry(action.as_str()).or_default() += 1;
            }
            if matched.count_failed {
                needs_flush = true;
                uncounted.failed.push(pod_uid.to_owned());
            }
        }
        if new_succeeded_indexes.len() + uncounted.succeeded.len() + uncounted.failed.len()
            >= MAX_UNCOUNTED_PODS
        {
            reached_max_uncounted = true;
            break;
        }
    }
    if indexed {
        tally.succeeded_indexes = tally.succeeded_indexes.with_indexes(new_succeeded_indexes);
        let completed = tally.succeeded_indexes.to_string();
        needs_flush |= completed != status.completed_indexes;
        status.succeeded = tally.succeeded_indexes.total();
        status.completed_indexes = completed;
        let failed = tally.failed_indexes.as_ref().map(ToString::to_string);
        if status.failed_indexes != failed {
            status.failed_indexes = failed;
            needs_flush = true;
        }
    }
    if let Some(finished) = tally.finished.clone() {
        let final_type = if finished.type_ == FAILURE_TARGET {
            status.conditions.push(finished.clone());
            needs_flush = true;
            Some(FAILED)
        } else if finished.is_true(SUCCESS_CRITERIA_MET) {
            if status.true_condition(SUCCESS_CRITERIA_MET).is_none() {
                status.conditions.push(finished.clone());
                needs_flush = true;
            }
            Some(COMPLETE)
        } else {
            None
        };
        if let Some(final_type) = final_type {
            tally.finished = Some(Condition::new(
                final_type,
                "True",
                &finished.reason,
                &finished.message,
                now,
            ));
        }
    }
    Tracking {
        remove_finalizer,
        uids_with_finalizer,
        needs_flush,
        failures_by_action,
        reached_max_uncounted,
    }
}

/// Puts the final condition into the status once every pod is counted and gone. Returns
/// whether the job is finished.
pub(super) fn enact_job_finished(tally: &Tally<'_>, status: &mut Status, now: Timestamp) -> bool {
    let Some(finished) = &tally.finished else {
        return false;
    };
    let uncounted = status
        .uncounted_terminated_pods
        .as_ref()
        .map_or(0, |uncounted| {
            uncounted.succeeded.len() + uncounted.failed.len()
        });
    if uncounted > 0 || tally.terminating > 0 {
        return false;
    }
    ensure_condition_status(
        &mut status.conditions,
        &finished.type_,
        &finished.status,
        &finished.reason,
        &finished.message,
        now,
    );
    if finished.type_ == COMPLETE {
        status.completion_time = finished.last_transition_time.clone().or(Some(Time(now)));
    }
    true
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::job::api::{SUSPENDED, uid};
    use crate::job::tests::{P, at, pod, spec, spec as spec_from, status, status as status_from};

    const NOW: i64 = 1_000_000;

    fn finalized(uid: &str, phase: &str) -> P {
        pod().uid(uid).phase(phase).tracking_finalizer()
    }

    fn condition(type_: &str) -> Condition {
        Condition::new(type_, "True", "", "", at(NOW))
    }

    /// A status as JSON, with only the type of each condition.
    fn summary(status: &Status) -> Value {
        let mut value = serde_json::to_value(status).unwrap();
        if let Some(conditions) = value.get_mut("conditions") {
            *conditions = conditions
                .as_array()
                .unwrap()
                .iter()
                .map(|condition| condition["type"].clone())
                .collect();
        }
        if let Some(time) = value.get_mut("completionTime") {
            *time = true.into();
        }
        value
    }

    struct TrackCase {
        name: &'static str,
        spec: Value,
        deleting: bool,
        status: Value,
        pods: Vec<Pod>,
        finished: Option<Condition>,
        expected_rm: &'static [&'static str],
        needs_flush: bool,
        want_rm: usize,
        /// The status as written before the finalizers go, and after.
        want: Vec<Value>,
    }

    impl Default for TrackCase {
        fn default() -> Self {
            Self {
                name: "",
                spec: json!({}),
                deleting: false,
                status: json!({}),
                pods: Vec::new(),
                finished: None,
                expected_rm: &[],
                needs_flush: false,
                want_rm: 0,
                want: Vec::new(),
            }
        }
    }

    /// Runs the tracking of one sync in which every finalizer removal succeeds.
    fn run_track(case: &TrackCase) -> (usize, Vec<Value>) {
        let now = at(NOW);
        let spec = spec(case.spec.clone());
        let mut status = status(case.status.clone());
        status.uncounted_terminated_pods.get_or_insert_default();
        let expected = case
            .expected_rm
            .iter()
            .map(|uid| (*uid).to_owned())
            .collect();
        let mut tally = tally(&spec, &status, &case.pods, expected);
        if spec.is_indexed() {
            let completions = spec.completions().unwrap();
            let previous = Intervals::parse(&status.completed_indexes, completions);
            tally.prev_succeeded_indexes = previous.clone();
            tally.succeeded_indexes = previous;
            if spec.backoff_limit_per_index.is_some() {
                tally.failed_indexes = Some(calculate_failed_indexes(&spec, &status, &case.pods));
                tally.delayed_deletion = pods_with_delayed_deletion_per_index(&spec, &tally);
            }
        }
        tally.finished.clone_from(&case.finished);
        let mut updates = Vec::new();
        let tracking = track(
            &spec,
            case.deleting,
            &mut tally,
            &mut status,
            case.needs_flush,
            now,
        );
        if tracking.needs_flush {
            updates.push(summary(&status));
        }
        let mut with_finalizer = tracking.uids_with_finalizer.clone();
        for pod in &tracking.remove_finalizer {
            with_finalizer.remove(uid(pod));
        }
        let cleaned = clean_uncounted_pods_without_finalizers(&mut status, &with_finalizer);
        let finished =
            !tracking.reached_max_uncounted && enact_job_finished(&tally, &mut status, now);
        if cleaned || finished {
            updates.push(summary(&status));
        }
        (tracking.remove_finalizer.len(), updates)
    }

    #[test]
    fn finished_pods_are_listed_then_lose_the_finalizer_then_are_counted() {
        let indexed =
            |completions: i32| json!({"completionMode": "Indexed", "completions": completions});
        let cases = vec![
            TrackCase {
                name: "no updates",
                ..TrackCase::default()
            },
            TrackCase {
                name: "new active",
                status: json!({"active": 1}),
                needs_flush: true,
                want: vec![json!({"active": 1, "uncountedTerminatedPods": {}})],
                ..TrackCase::default()
            },
            TrackCase {
                name: "track finished pods",
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Succeeded").deleted_at(at(NOW)).build(),
                    finalized("d", "Failed").deleted_at(at(NOW)).build(),
                    finalized("e", "Pending").deleted_at(at(NOW)).build(),
                    finalized("f", "Pending").build(),
                    finalized("g", "Running").build(),
                ],
                want_rm: 5,
                want: vec![
                    json!({"uncountedTerminatedPods": {
                        "succeeded": ["a", "c"], "failed": ["b", "d", "e"],
                    }}),
                    json!({"uncountedTerminatedPods": {}, "succeeded": 2, "failed": 3}),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "past and new finished pods",
                status: json!({
                    "active": 1, "succeeded": 2, "failed": 3,
                    "uncountedTerminatedPods": {"succeeded": ["a", "e"], "failed": ["b", "f"]},
                }),
                pods: vec![
                    pod().uid("e").phase("Succeeded").build(),
                    pod().uid("x").phase("Failed").build(),
                    pod().uid("y").phase("Pending").build(),
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Succeeded").build(),
                    finalized("d", "Failed").build(),
                ],
                want_rm: 4,
                want: vec![
                    json!({
                        "active": 1, "succeeded": 3, "failed": 4,
                        "uncountedTerminatedPods": {"succeeded": ["a", "c"], "failed": ["b", "d"]},
                    }),
                    json!({
                        "active": 1, "succeeded": 5, "failed": 6, "uncountedTerminatedPods": {},
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "expecting removed finalizers",
                status: json!({
                    "succeeded": 2, "failed": 3,
                    "uncountedTerminatedPods": {"succeeded": ["a", "g"], "failed": ["b", "h"]},
                }),
                expected_rm: &["c", "d", "g", "h"],
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Succeeded").build(),
                    finalized("d", "Failed").build(),
                    finalized("e", "Succeeded").build(),
                    finalized("f", "Failed").build(),
                    finalized("g", "Succeeded").build(),
                    finalized("h", "Failed").build(),
                ],
                want_rm: 4,
                want: vec![
                    json!({
                        "succeeded": 3, "failed": 4,
                        "uncountedTerminatedPods": {"succeeded": ["a", "e"], "failed": ["b", "f"]},
                    }),
                    json!({"succeeded": 5, "failed": 6, "uncountedTerminatedPods": {}}),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "succeeding job by success policy",
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Pending").build(),
                ],
                finished: Some(condition(SUCCESS_CRITERIA_MET)),
                want_rm: 3,
                want: vec![
                    json!({
                        "uncountedTerminatedPods": {"succeeded": ["a"], "failed": ["b"]},
                        "conditions": ["SuccessCriteriaMet"],
                    }),
                    json!({
                        "uncountedTerminatedPods": {}, "succeeded": 1, "failed": 1,
                        "conditions": ["SuccessCriteriaMet", "Complete"],
                        "completionTime": true,
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "completing job",
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                ],
                finished: Some(condition(COMPLETE)),
                want_rm: 2,
                want: vec![
                    json!({"uncountedTerminatedPods": {"succeeded": ["a"], "failed": ["b"]}}),
                    json!({
                        "uncountedTerminatedPods": {}, "succeeded": 1, "failed": 1,
                        "conditions": ["Complete"], "completionTime": true,
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "failing job: the running pod counts as failed",
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Running").build(),
                ],
                finished: Some(condition(FAILED)),
                want_rm: 3,
                want: vec![
                    json!({"uncountedTerminatedPods": {"succeeded": ["a"], "failed": ["b", "c"]}}),
                    json!({
                        "uncountedTerminatedPods": {}, "succeeded": 1, "failed": 2,
                        "conditions": ["Failed"],
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "failure target: the condition goes in before the finalizers go",
                pods: vec![finalized("a", "Failed").build()],
                finished: Some(condition(FAILURE_TARGET)),
                want_rm: 1,
                want: vec![
                    json!({
                        "uncountedTerminatedPods": {"failed": ["a"]},
                        "conditions": ["FailureTarget"],
                    }),
                    json!({
                        "uncountedTerminatedPods": {}, "failed": 1,
                        "conditions": ["FailureTarget", "Failed"],
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "deleted job: the running pod loses its finalizer uncounted",
                deleting: true,
                status: json!({"active": 1}),
                pods: vec![
                    finalized("a", "Succeeded").build(),
                    finalized("b", "Failed").build(),
                    finalized("c", "Running").build(),
                ],
                want_rm: 3,
                want: vec![
                    json!({
                        "active": 1,
                        "uncountedTerminatedPods": {"succeeded": ["a"], "failed": ["b"]},
                    }),
                    json!({
                        "active": 1, "succeeded": 1, "failed": 1, "uncountedTerminatedPods": {},
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "indexed job new successful pods",
                spec: indexed(6),
                status: json!({"active": 1}),
                pods: vec![
                    finalized("a", "Succeeded").index("1").build(),
                    finalized("b", "Succeeded").index("3").build(),
                    finalized("c", "Succeeded").index("3").build(),
                    finalized("d", "Running").index("5").build(),
                    finalized("e", "Succeeded").build(),
                ],
                want_rm: 4,
                want: vec![json!({
                    "active": 1, "succeeded": 2, "completedIndexes": "1,3",
                    "uncountedTerminatedPods": {},
                })],
                ..TrackCase::default()
            },
            TrackCase {
                name: "indexed job, completed index now out of range, nothing new",
                spec: json!({"completionMode": "Indexed", "completions": 2, "parallelism": 2}),
                status: json!({"active": 2, "succeeded": 1, "completedIndexes": "3"}),
                pods: vec![
                    finalized("a", "Running").index("0").build(),
                    finalized("b", "Running").index("1").build(),
                ],
                want: vec![json!({"active": 2, "uncountedTerminatedPods": {}})],
                ..TrackCase::default()
            },
            TrackCase {
                name: "indexed job, completed index now out of range, a new one in range",
                spec: json!({"completionMode": "Indexed", "completions": 2, "parallelism": 2}),
                status: json!({"active": 2, "succeeded": 1, "completedIndexes": "3"}),
                pods: vec![
                    finalized("a", "Running").index("0").build(),
                    finalized("b", "Succeeded").index("1").build(),
                ],
                want_rm: 1,
                want: vec![json!({
                    "active": 2, "succeeded": 1, "completedIndexes": "1",
                    "uncountedTerminatedPods": {},
                })],
                ..TrackCase::default()
            },
            TrackCase {
                name: "indexed job new failed pods",
                spec: indexed(6),
                status: json!({"active": 1}),
                pods: vec![
                    finalized("a", "Failed").index("1").build(),
                    finalized("b", "Failed").index("3").build(),
                    finalized("c", "Failed").index("3").build(),
                    finalized("d", "Running").index("5").build(),
                    finalized("e", "Failed").build(),
                ],
                want_rm: 4,
                want: vec![
                    json!({"active": 1, "uncountedTerminatedPods": {"failed": ["a", "b", "c"]}}),
                    json!({"active": 1, "failed": 3, "uncountedTerminatedPods": {}}),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "indexed job past and new pods",
                spec: indexed(7),
                status: json!({"failed": 2, "succeeded": 5, "completedIndexes": "0-2,4,6,7"}),
                pods: vec![
                    pod().uid("p").phase("Succeeded").index("0").build(),
                    pod().uid("q").phase("Failed").index("1").build(),
                    finalized("r", "Succeeded").index("1").build(),
                    finalized("s", "Succeeded").index("3").build(),
                    finalized("a", "Failed").index("2").build(),
                    finalized("b", "Failed").index("5").build(),
                ],
                want_rm: 4,
                want: vec![
                    json!({
                        "succeeded": 6, "failed": 2, "completedIndexes": "0-4,6",
                        "uncountedTerminatedPods": {"failed": ["a", "b"]},
                    }),
                    json!({
                        "succeeded": 6, "failed": 4, "completedIndexes": "0-4,6",
                        "uncountedTerminatedPods": {},
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "pod flips from failed to succeeded",
                spec: json!({"completions": 2, "parallelism": 2}),
                status: json!({"uncountedTerminatedPods": {"failed": ["a", "b"]}}),
                pods: vec![
                    finalized("a", "Failed").build(),
                    finalized("b", "Succeeded").build(),
                ],
                finished: Some(condition(FAILED)),
                want_rm: 2,
                want: vec![json!({
                    "uncountedTerminatedPods": {}, "failed": 2, "conditions": ["Failed"],
                })],
                ..TrackCase::default()
            },
            TrackCase {
                name: "a terminating pod delays the Failed condition",
                spec: json!({"completions": 1, "parallelism": 1}),
                status: json!({
                    "uncountedTerminatedPods": {"failed": ["a"]},
                    "conditions": [{"type": "FailureTarget", "status": "True"}],
                }),
                pods: vec![pod().uid("a").phase("Running").deleted_at(at(NOW)).build()],
                finished: Some(condition(FAILED)),
                want: vec![json!({
                    "uncountedTerminatedPods": {}, "failed": 1, "conditions": ["FailureTarget"],
                })],
                ..TrackCase::default()
            },
            TrackCase {
                name: "a terminating pod delays the Complete condition",
                spec: json!({"completions": 1, "parallelism": 1}),
                status: json!({
                    "uncountedTerminatedPods": {"failed": ["a"], "succeeded": ["b"]},
                    "conditions": [{"type": "SuccessCriteriaMet", "status": "True"}],
                }),
                pods: vec![pod().uid("a").phase("Running").deleted_at(at(NOW)).build()],
                finished: Some(condition(COMPLETE)),
                want: vec![json!({
                    "uncountedTerminatedPods": {}, "succeeded": 1, "failed": 1,
                    "conditions": ["SuccessCriteriaMet"],
                })],
                ..TrackCase::default()
            },
            TrackCase {
                name: "per index: the failed pod awaits its replacement and is not counted",
                spec: json!({
                    "completionMode": "Indexed", "completions": 6, "backoffLimitPerIndex": 1,
                }),
                pods: vec![
                    finalized("a", "Failed")
                        .index_failure_count("0")
                        .index("1")
                        .build(),
                ],
                want: vec![json!({"uncountedTerminatedPods": {}, "failedIndexes": ""})],
                ..TrackCase::default()
            },
            TrackCase {
                name: "per index: the failed pod is replaced by a running one and is counted",
                spec: json!({
                    "completionMode": "Indexed", "completions": 6, "backoffLimitPerIndex": 1,
                }),
                status: json!({"active": 1}),
                pods: vec![
                    finalized("a", "Failed")
                        .index_failure_count("0")
                        .index("1")
                        .build(),
                    finalized("b", "Running")
                        .index_failure_count("1")
                        .index("1")
                        .build(),
                ],
                want_rm: 1,
                want: vec![
                    json!({
                        "active": 1, "failedIndexes": "",
                        "uncountedTerminatedPods": {"failed": ["a"]},
                    }),
                    json!({
                        "active": 1, "failed": 1, "failedIndexes": "",
                        "uncountedTerminatedPods": {},
                    }),
                ],
                ..TrackCase::default()
            },
            TrackCase {
                name: "per index: the pod that failed its index is counted",
                spec: json!({
                    "completionMode": "Indexed", "completions": 6, "backoffLimitPerIndex": 1,
                }),
                pods: vec![
                    finalized("a", "Failed")
                        .index_failure_count("1")
                        .index("1")
                        .build(),
                ],
                want_rm: 1,
                want: vec![
                    json!({
                        "failedIndexes": "1", "uncountedTerminatedPods": {"failed": ["a"]},
                    }),
                    json!({"failed": 1, "failedIndexes": "1", "uncountedTerminatedPods": {}}),
                ],
                ..TrackCase::default()
            },
        ];
        for case in &cases {
            let (removed, updates) = run_track(case);
            assert_eq!(removed, case.want_rm, "{}", case.name);
            assert_eq!(updates, case.want, "{}", case.name);
        }
    }

    #[test]
    fn one_sync_counts_no_more_than_the_maximum() {
        let mut pods: Vec<Pod> = (0..500)
            .map(|n| finalized(&n.to_string(), "Succeeded").build())
            .collect();
        pods.push(finalized("b", "Failed").build());
        let case = TrackCase {
            status: json!({"uncountedTerminatedPods": {"failed": ["a", "b"]}}),
            pods,
            ..TrackCase::default()
        };
        let (removed, updates) = run_track(&case);
        assert_eq!(removed, 499);
        let uids: Vec<String> = (0..499).map(|n| n.to_string()).collect();
        assert_eq!(
            updates,
            [
                json!({
                    "failed": 1,
                    "uncountedTerminatedPods": {"succeeded": uids, "failed": ["b"]},
                }),
                json!({
                    "succeeded": 499, "failed": 1, "uncountedTerminatedPods": {"failed": ["b"]},
                }),
            ]
        );

        let pods: Vec<Pod> = (0..501)
            .map(|n| {
                finalized(&n.to_string(), "Succeeded")
                    .index(&n.to_string())
                    .build()
            })
            .collect();
        let case = TrackCase {
            spec: json!({"completionMode": "Indexed", "completions": 501}),
            pods,
            // The job would be complete, but not before the last pod is counted.
            finished: Some(condition(COMPLETE)),
            ..TrackCase::default()
        };
        let (removed, updates) = run_track(&case);
        assert_eq!(removed, 500);
        assert_eq!(
            updates,
            [json!({
                "succeeded": 500, "completedIndexes": "0-499", "uncountedTerminatedPods": {},
            })]
        );
    }

    #[test]
    fn new_finished_pods_are_those_with_finalizer_that_are_not_listed() {
        let pods = vec![
            finalized("a", "Succeeded").build(),
            finalized("b", "Succeeded").build(),
            finalized("c", "Succeeded").build(),
            pod().uid("d").phase("Succeeded").build(),
            finalized("e", "Failed").build(),
            finalized("f", "Failed").build(),
            finalized("g", "Failed").build(),
            pod().uid("h").phase("Failed").build(),
            finalized("i", "Running").build(),
            finalized("j", "Running").deleted_at(at(NOW)).build(),
        ];
        let status = status(json!({
            "succeeded": 4, "failed": 1,
            "uncountedTerminatedPods": {"succeeded": ["a"], "failed": ["e"]},
        }));
        let expected = ["b".to_owned(), "f".to_owned()].into();
        let spec = spec(json!({"completions": 9, "parallelism": 3}));
        let tally = tally(&spec, &status, &pods, expected);
        let uids =
            |pods: &[&Pod]| -> Vec<String> { pods.iter().map(|pod| uid(pod).to_owned()).collect() };
        assert_eq!(uids(&tally.new_succeeded), ["c"]);
        assert_eq!(uids(&tally.new_failed), ["g", "j"]);
        assert_eq!(uids(&tally.active), ["i"]);
        assert_eq!((tally.succeeded, tally.failed), (6, 4));
        assert_eq!((tally.terminating, tally.ready), (1, 0));

        // A terminating pod has not failed yet when only failed pods are replaced.
        let failed_only = spec_from(json!({"podReplacementPolicy": "Failed"}));
        let tally = super::tally(&failed_only, &status, &pods, BTreeSet::new());
        assert_eq!(uids(&tally.new_failed), ["f", "g"]);
    }

    #[test]
    fn ignored_failures_do_not_count() {
        let spec = spec(json!({"podFailurePolicy": {"rules": [{
            "action": "Ignore",
            "onPodConditions": [{"type": "DisruptionTarget", "status": "True"}],
        }]}}));
        let pods = vec![
            finalized("a", "Failed")
                .condition("DisruptionTarget", "True", None)
                .build(),
            finalized("b", "Failed").build(),
        ];
        let tally = tally(&spec, &Status::default(), &pods, BTreeSet::new());
        assert_eq!(tally.new_failed.len(), 2);
        assert_eq!(tally.failed, 1);
    }

    fn evaluated(
        spec: &Spec,
        status: &Status,
        pods: &[Pod],
        now: Timestamp,
    ) -> (Option<(String, String, String)>, Option<Duration>) {
        let mut tally = tally(spec, status, pods, BTreeSet::new());
        let until_deadline = evaluate(spec, status, &mut tally, now);
        let finished = tally
            .finished
            .map(|condition| (condition.type_, condition.reason, condition.message));
        (finished, until_deadline)
    }

    fn verdict(type_: &str, reason: &str, message: &str) -> Option<(String, String, String)> {
        Some((type_.into(), reason.into(), message.into()))
    }

    #[test]
    fn a_job_fails_by_backoff_limit_deadline_or_policy() {
        let now = at(NOW);
        let started = |ago: i64| status(json!({"startTime": Time(at(NOW - ago))}));
        let plain = spec(json!({"completions": 5, "parallelism": 2, "backoffLimit": 1}));
        let failed = |n: usize| -> Vec<Pod> {
            (0..n)
                .map(|n| finalized(&format!("f{n}"), "Failed").build())
                .collect()
        };
        assert_eq!(
            evaluated(&plain, &started(5), &failed(1), now),
            (None, None)
        );
        assert_eq!(
            evaluated(&plain, &started(5), &failed(2), now).0,
            verdict(
                "FailureTarget",
                "BackoffLimitExceeded",
                "Job has reached the specified backoff limit"
            )
        );
        // Failures already counted in the status count too.
        let counted = status(json!({"failed": 2}));
        assert_eq!(
            evaluated(&plain, &counted, &[], now).0.unwrap().1,
            "BackoffLimitExceeded"
        );

        let with_deadline = spec(json!({"activeDeadlineSeconds": 10}));
        assert_eq!(
            evaluated(&with_deadline, &started(4), &[], now),
            (None, Some(Duration::from_secs(6)))
        );
        for ago in [10, 11] {
            assert_eq!(
                evaluated(&with_deadline, &started(ago), &[], now),
                (
                    verdict(
                        "FailureTarget",
                        "DeadlineExceeded",
                        "Job was active longer than specified deadline"
                    ),
                    None
                )
            );
        }
        let suspended = spec(json!({"activeDeadlineSeconds": 10, "suspend": true}));
        assert_eq!(evaluated(&suspended, &started(20), &[], now), (None, None));
        assert_eq!(
            evaluated(&with_deadline, &Status::default(), &[], now),
            (None, None),
            "not started"
        );

        let with_policy = spec(json!({"podFailurePolicy": {"rules": [{
            "action": "FailJob",
            "onExitCodes": {"operator": "In", "values": [42]},
        }]}}));
        let pods = vec![finalized("a", "Failed").exited("main", 42).build()];
        assert_eq!(
            evaluated(&with_policy, &started(1), &pods, now).0,
            verdict(
                "FailureTarget",
                "PodFailurePolicy",
                "Container main for pod default/a failed with exit code 42 matching FailJob rule at index 0"
            )
        );
    }

    #[test]
    fn an_earlier_verdict_stands() {
        let now = at(NOW);
        let spec = spec(json!({"completions": 1, "backoffLimit": 0}));
        let failed_pods = vec![
            finalized("a", "Failed").build(),
            finalized("b", "Failed").build(),
        ];
        let targeted = status(json!({"conditions": [{
            "type": "FailureTarget", "status": "True", "reason": "DeadlineExceeded",
            "message": "Job was active longer than specified deadline",
        }]}));
        assert_eq!(
            evaluated(&spec, &targeted, &failed_pods, now).0,
            verdict(
                "Failed",
                "DeadlineExceeded",
                "Job was active longer than specified deadline"
            )
        );
        let met = status(json!({"conditions": [{
            "type": "SuccessCriteriaMet", "status": "True", "reason": "CompletionsReached",
            "message": "Reached expected number of succeeded pods",
        }]}));
        assert_eq!(
            evaluated(&spec, &met, &failed_pods, now).0,
            verdict(
                "SuccessCriteriaMet",
                "CompletionsReached",
                "Reached expected number of succeeded pods"
            )
        );
        // A condition that is not true decides nothing.
        let not_met = status(json!({"conditions": [
            {"type": "SuccessCriteriaMet", "status": "False"},
            {"type": "FailureTarget", "status": "False"},
        ]}));
        assert_eq!(evaluated(&spec, &not_met, &[], now).0, None);
    }

    #[test]
    fn container_restarts_count_against_the_backoff_limit_when_pods_restart_in_place() {
        let job = |policy: &str, limit: i32| {
            spec(json!({
                "backoffLimit": limit,
                "template": {"spec": {"restartPolicy": policy}},
            }))
        };
        let pods = |phase: &str, restarts: &[i32]| -> Vec<Pod> {
            restarts
                .iter()
                .enumerate()
                .map(|(n, restarts)| {
                    finalized(&format!("p{n}"), phase)
                        .restarts(*restarts)
                        .build()
                })
                .collect()
        };
        for (name, policy, limit, phase, restarts, want) in [
            (
                "1 restart, limit 1",
                "OnFailure",
                1,
                "Running",
                &[1][..],
                true,
            ),
            (
                "0 restarts, limit 1",
                "OnFailure",
                1,
                "Running",
                &[0][..],
                false,
            ),
            (
                "1 restart, limit 0",
                "OnFailure",
                0,
                "Running",
                &[1][..],
                true,
            ),
            (
                "0 restarts, limit 0",
                "OnFailure",
                0,
                "Running",
                &[0][..],
                false,
            ),
            (
                "restarts add up",
                "OnFailure",
                2,
                "Running",
                &[1, 1][..],
                true,
            ),
            (
                "pending pods count",
                "OnFailure",
                2,
                "Pending",
                &[2][..],
                true,
            ),
            (
                "finished pods do not",
                "OnFailure",
                1,
                "Succeeded",
                &[5][..],
                false,
            ),
            (
                "restart policy Never",
                "Never",
                1,
                "Running",
                &[5][..],
                false,
            ),
        ] {
            assert_eq!(
                past_backoff_limit_on_failure(&job(policy, limit), &pods(phase, restarts)),
                want,
                "{name}"
            );
        }
    }

    #[test]
    fn failed_indexes_end_an_indexed_job() {
        let now = at(NOW);
        let job = |max_failed: Option<i32>| {
            spec(json!({
                "completionMode": "Indexed", "completions": 3, "parallelism": 3,
                "backoffLimitPerIndex": 0, "maxFailedIndexes": max_failed,
            }))
        };
        let failed = |uid: &str, index: &str| {
            finalized(uid, "Failed")
                .index(index)
                .index_failure_count("0")
                .build()
        };
        let succeeded = |uid: &str, index: &str| finalized(uid, "Succeeded").index(index).build();
        let running = |uid: &str, index: &str| finalized(uid, "Running").index(index).build();
        let status = Status::default();

        let pods = vec![failed("a", "0"), running("b", "1"), running("c", "2")];
        assert_eq!(evaluated(&job(None), &status, &pods, now).0, None);
        assert_eq!(evaluated(&job(Some(1)), &status, &pods, now).0, None);
        assert_eq!(
            evaluated(&job(Some(0)), &status, &pods, now).0,
            verdict(
                "FailureTarget",
                "MaxFailedIndexesExceeded",
                "Job has exceeded the specified maximal number of failed indexes"
            )
        );
        let pods = vec![failed("a", "0"), succeeded("b", "1"), succeeded("c", "2")];
        assert_eq!(
            evaluated(&job(None), &status, &pods, now).0,
            verdict("FailureTarget", "FailedIndexes", "Job has failed indexes")
        );
    }

    #[test]
    fn a_success_policy_ends_an_indexed_job_early() {
        let now = at(NOW);
        let spec = spec(json!({
            "completionMode": "Indexed", "completions": 5, "parallelism": 5,
            "successPolicy": {"rules": [{"succeededIndexes": "0,2"}, {"succeededCount": 3}]},
        }));
        let succeeded = |index: &str| finalized(index, "Succeeded").index(index).build();
        let status = Status::default();
        assert_eq!(evaluated(&spec, &status, &[succeeded("0")], now).0, None);
        assert_eq!(
            evaluated(&spec, &status, &[succeeded("0"), succeeded("2")], now).0,
            verdict(
                "SuccessCriteriaMet",
                "SuccessPolicy",
                "Matched rules at index 0"
            )
        );
        let from_status = status_from(json!({"completedIndexes": "1,3"}));
        assert_eq!(
            evaluated(&spec, &from_status, &[succeeded("4")], now).0,
            verdict(
                "SuccessCriteriaMet",
                "SuccessPolicy",
                "Matched rules at index 1"
            )
        );
    }

    fn managed<'a>(
        spec: &Spec,
        status: &Status,
        pods: &'a [Pod],
        backoff: BackoffRecord,
    ) -> Manage<'a> {
        let now = at(NOW);
        let mut tally = tally(spec, status, pods, BTreeSet::new());
        evaluate(spec, status, &mut tally, now);
        manage(spec, &tally, &backoff, now)
    }

    fn create(count: usize) -> Manage<'static> {
        Manage::Create {
            count,
            indexes: Vec::new(),
        }
    }

    fn uids<'a>(manage: &Manage<'a>) -> Vec<&'a str> {
        match manage {
            Manage::Delete(pods) => pods.iter().map(|pod| uid(pod)).collect(),
            other => panic!("not a deletion: {other:?}"),
        }
    }

    #[test]
    fn the_number_of_pods_follows_parallelism_and_remaining_completions() {
        let none = BackoffRecord::default();
        let status = Status::default();
        let job = |parallelism: i32, completions: Option<i32>| {
            spec(json!({"parallelism": parallelism, "completions": completions}))
        };
        let running = |n: usize| -> Vec<Pod> {
            (0..n)
                .map(|n| finalized(&format!("r{n}"), "Running").build())
                .collect()
        };
        assert_eq!(managed(&job(2, Some(5)), &status, &[], none), create(2));
        assert_eq!(managed(&job(2, None), &status, &[], none), create(2));
        assert_eq!(
            managed(&job(2, Some(5)), &status, &running(2), none),
            Manage::Nothing
        );
        assert_eq!(
            managed(&job(2, Some(5)), &status, &running(1), none),
            create(1)
        );
        // Four of five are done: only one more may run.
        let four_done = status_from(json!({"succeeded": 4}));
        assert_eq!(managed(&job(3, Some(5)), &four_done, &[], none), create(1));
        assert_eq!(
            uids(&managed(&job(3, Some(5)), &four_done, &running(3), none)).len(),
            2
        );
        assert_eq!(
            uids(&managed(&job(2, Some(5)), &status, &running(10), none)).len(),
            8
        );
        // Without completions nothing is added once a pod has succeeded.
        let one_done = status_from(json!({"succeeded": 1}));
        assert_eq!(
            managed(&job(2, None), &one_done, &running(1), none),
            Manage::Nothing
        );
        assert_eq!(
            managed(&job(0, Some(5)), &status, &[], none),
            Manage::Nothing
        );
        assert_eq!(
            managed(&job(1000, Some(1000)), &status, &[], none),
            create(500)
        );
    }

    #[test]
    fn the_least_advanced_pods_are_deleted_first() {
        let pods = vec![
            finalized("ready", "Running").ready().build(),
            finalized("pending", "Pending").build(),
            finalized("running", "Running").build(),
        ];
        let job = spec(json!({"parallelism": 1, "completions": 5}));
        assert_eq!(
            uids(&managed(
                &job,
                &Status::default(),
                &pods,
                BackoffRecord::default()
            )),
            ["pending", "running"]
        );
    }

    #[test]
    fn a_suspended_job_deletes_all_its_active_pods() {
        let pods = vec![
            finalized("a", "Running").build(),
            finalized("b", "Pending").build(),
            finalized("c", "Succeeded").build(),
        ];
        let job = spec(json!({"parallelism": 2, "completions": 5, "suspend": true}));
        let mut deleted = uids(&managed(
            &job,
            &Status::default(),
            &pods,
            BackoffRecord::default(),
        ));
        deleted.sort_unstable();
        assert_eq!(deleted, ["a", "b"]);
    }

    #[test]
    fn replacements_wait_for_the_backoff() {
        let job = spec(json!({"parallelism": 1, "completions": 1}));
        let status = Status::default();
        let failed_ago = |failures: i32, ago: i64| BackoffRecord {
            failures_after_last_success: failures,
            last_failure_time: Some(at(NOW - ago)),
        };
        assert_eq!(
            managed(&job, &status, &[], failed_ago(1, 0)),
            Manage::Wait(Duration::from_secs(10))
        );
        assert_eq!(
            managed(&job, &status, &[], failed_ago(2, 5)),
            Manage::Wait(Duration::from_secs(15))
        );
        assert_eq!(managed(&job, &status, &[], failed_ago(1, 10)), create(1));
        assert_eq!(managed(&job, &status, &[], failed_ago(0, 0)), create(1));
        // The backoff holds back creations only.
        let pods = vec![
            finalized("a", "Running").build(),
            finalized("b", "Running").build(),
        ];
        assert_eq!(
            uids(&managed(&job, &status, &pods, failed_ago(1, 0))).len(),
            1
        );
    }

    #[test]
    fn terminating_pods_are_replaced_at_once_or_once_failed() {
        let pods = vec![finalized("a", "Running").deleted_at(at(NOW)).build()];
        let job = |policy: &str| {
            spec(json!({"parallelism": 2, "completions": 5, "podReplacementPolicy": policy}))
        };
        let none = BackoffRecord::default();
        let status = Status::default();
        assert_eq!(managed(&job("Failed"), &status, &pods, none), create(1));
        // The terminating pod counts as failed, which starts the backoff in the caller;
        // without one both pods are due.
        assert_eq!(
            managed(&job("TerminatingOrFailed"), &status, &pods, none),
            create(2)
        );
    }

    #[test]
    fn an_indexed_job_creates_the_first_pending_indexes() {
        let none = BackoffRecord::default();
        let job = spec(json!({"completionMode": "Indexed", "parallelism": 3, "completions": 6}));
        let status = status_from(json!({"completedIndexes": "0,4"}));
        let pods = vec![
            finalized("a", "Running").index("1").build(),
            finalized("b", "Succeeded").index("2").build(),
        ];
        assert_eq!(
            managed(&job, &status, &pods, none),
            Manage::Create {
                count: 2,
                indexes: vec![3, 5],
            }
        );
        // A repeated index and a pod without index go before anything is created.
        let pods = vec![
            finalized("a", "Running").index("1").build(),
            finalized("b", "Pending").index("1").build(),
            finalized("c", "Running").build(),
        ];
        assert_eq!(uids(&managed(&job, &status, &pods, none)), ["c", "b"]);
    }

    #[test]
    fn each_index_has_its_own_backoff() {
        let job = spec(json!({
            "completionMode": "Indexed", "parallelism": 3, "completions": 3,
            "backoffLimitPerIndex": 3,
        }));
        let status = Status::default();
        let failed = |uid: &str, index: &str, ago: i64| {
            finalized(uid, "Failed")
                .index(index)
                .index_failure_count("0")
                .condition("Ready", "False", Some(at(NOW - ago)))
                .build()
        };
        // The job-wide backoff does not apply.
        let job_wide = BackoffRecord {
            failures_after_last_success: 5,
            last_failure_time: Some(at(NOW)),
        };
        let pods = vec![failed("a", "0", 2), failed("b", "1", 4)];
        assert_eq!(
            managed(&job, &status, &pods, job_wide),
            Manage::Create {
                count: 1,
                indexes: vec![2],
            }
        );
        let pods = vec![
            failed("a", "0", 2),
            failed("b", "1", 4),
            finalized("c", "Running").index("2").build(),
        ];
        assert_eq!(
            managed(&job, &status, &pods, job_wide),
            Manage::Wait(Duration::from_secs(6))
        );
        let pods = vec![
            failed("a", "0", 2),
            failed("b", "1", 10),
            finalized("c", "Running").index("2").build(),
        ];
        assert_eq!(
            managed(&job, &status, &pods, job_wide),
            Manage::Create {
                count: 1,
                indexes: vec![1],
            }
        );
    }

    #[test]
    fn conditions_change_only_when_they_differ() {
        let now = at(NOW);
        let later = at(NOW + 60);
        let mut conditions = Vec::new();
        assert!(!ensure_condition_status(
            &mut conditions,
            SUSPENDED,
            "False",
            "JobResumed",
            "Job resumed",
            now
        ));
        assert!(conditions.is_empty(), "nothing to False means nothing");
        assert!(ensure_condition_status(
            &mut conditions,
            SUSPENDED,
            "True",
            "JobSuspended",
            "Job suspended",
            now
        ));
        assert!(!ensure_condition_status(
            &mut conditions,
            SUSPENDED,
            "True",
            "JobSuspended",
            "Job suspended",
            later
        ));
        assert_eq!(conditions[0].last_transition_time, Some(Time(now)));
        assert!(ensure_condition_status(
            &mut conditions,
            SUSPENDED,
            "False",
            "JobResumed",
            "Job resumed",
            later
        ));
        assert_eq!(
            conditions,
            [Condition::new(
                SUSPENDED,
                "False",
                "JobResumed",
                "Job resumed",
                later
            )]
        );
        assert!(ensure_condition_status(
            &mut conditions,
            COMPLETE,
            "True",
            "CompletionsReached",
            "done",
            later
        ));
        assert_eq!(conditions.len(), 2);
        assert!(ensure_condition_status(
            &mut conditions,
            COMPLETE,
            "True",
            "CompletionsReached",
            "other message",
            later
        ));
    }

    #[test]
    fn completion_needs_all_successes_and_no_active_pod() {
        let fixed = spec(json!({"completions": 3, "parallelism": 2}));
        assert!(is_complete(&fixed, 3, 0));
        assert!(!is_complete(&fixed, 3, 1));
        assert!(!is_complete(&fixed, 2, 0));
        let any = spec(json!({"parallelism": 2}));
        assert!(is_complete(&any, 1, 0));
        assert!(!is_complete(&any, 1, 1));
        assert!(!is_complete(&any, 0, 0));
    }
}
