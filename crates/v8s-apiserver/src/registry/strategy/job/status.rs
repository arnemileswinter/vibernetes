//! What the job controller may report in `status`, and how it may change.

use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::super::access::{boolean, field, int, list, opt_string, string};
use super::super::apimachinery::nonnegative;
use super::{
    condition_is, is_indexed, parse_index_interval, spec, status, validate_indexes_format,
};

fn is_true(job: &Value, kind: &str) -> bool {
    condition_is(job, kind, "True")
}

fn is_finished(job: &Value) -> bool {
    is_true(job, "Complete") || is_true(job, "Failed")
}

fn time(job: &Value, key: &str) -> Option<Time> {
    string(status(job), key).parse().ok()
}

fn conditions_error(detail: impl Into<String>) -> Error {
    Error::invalid(
        &Path::new("status").child("conditions"),
        BadValue::Omitted,
        detail,
    )
}

/// The first index both lists hold, if any. Intervals that do not parse are skipped:
/// the format check reports them.
fn overlap(completed: &str, failed: &str, completions: i64) -> Option<i64> {
    if completed.is_empty() || failed.is_empty() {
        return None;
    }
    let parse = |text: &str| -> Vec<(i64, i64)> {
        text.split(',')
            .filter_map(|interval| parse_index_interval(interval, completions).ok())
            .collect()
    };
    let (completed, failed) = (parse(completed), parse(failed));
    let (mut c, mut f) = (0, 0);
    while c < completed.len() && f < failed.len() {
        let ((c_first, c_last), (f_first, f_last)) = (completed[c], failed[f]);
        if c_first <= f_last && f_first <= c_last {
            return Some(c_first.max(f_first));
        }
        if c_first <= f_first {
            c += 1;
        } else {
            f += 1;
        }
    }
    None
}

/// Which checks an update runs: those on what it changes, so that a status written
/// before a rule existed can still be updated.
struct Changed {
    finished: bool,
    complete: bool,
    failed: bool,
    failure_target: bool,
    success_criteria_met: bool,
    completed_indexes: bool,
    failed_indexes: bool,
    active: bool,
    start_time: bool,
    completion_time: bool,
    uncounted: bool,
    ready: bool,
    terminating: bool,
}

impl Changed {
    fn between(job: &Value, old: &Value) -> Self {
        let differs = |key: &str| field(status(job), key) != field(status(old), key);
        let condition = |kind: &str| is_true(job, kind) != is_true(old, kind);
        Self {
            finished: is_finished(job) != is_finished(old),
            complete: condition("Complete"),
            failed: condition("Failed"),
            failure_target: condition("FailureTarget"),
            success_criteria_met: condition("SuccessCriteriaMet"),
            completed_indexes: string(status(job), "completedIndexes")
                != string(status(old), "completedIndexes"),
            failed_indexes: differs("failedIndexes"),
            active: int(status(job), "active").unwrap_or(0)
                != int(status(old), "active").unwrap_or(0),
            start_time: time(job, "startTime") != time(old, "startTime"),
            completion_time: time(job, "completionTime") != time(old, "completionTime"),
            uncounted: !super::semantic_eq(
                field(status(job), "uncountedTerminatedPods"),
                field(status(old), "uncountedTerminatedPods"),
            ),
            ready: differs("ready"),
            terminating: differs("terminating"),
        }
    }
}

fn validate_uncounted(uncounted: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for key in ["succeeded", "failed"] {
        for (i, uid) in list(uncounted, key).iter().enumerate() {
            let at = path.child(key).index(i);
            let uid = uid.as_str().unwrap_or_default();
            if uid.is_empty() {
                errors.push(Error::invalid(&at, uid, "must not be empty"));
            } else if !seen.insert(uid) {
                errors.push(Error::duplicate(&at, uid));
            }
        }
    }
    errors
}

fn validate(job: &Value, changed: &Changed) -> ErrorList {
    let path = Path::new("status");
    let (job_spec, state) = (spec(job), status(job));
    let count = |key: &str| int(state, key).unwrap_or(0);
    let mut errors = ErrorList::new();
    for key in ["active", "succeeded", "failed"] {
        errors.append(nonnegative(count(key), &path.child(key)));
    }
    for key in ["ready", "terminating"] {
        if let Some(value) = int(state, key) {
            errors.append(nonnegative(value, &path.child(key)));
        }
    }
    let uncounted = field(state, "uncountedTerminatedPods");
    if let Some(uncounted) = uncounted {
        errors.append(validate_uncounted(
            uncounted,
            &path.child("uncountedTerminatedPods"),
        ));
    }

    let complete = is_true(job, "Complete");
    let failed = is_true(job, "Failed");
    let failure_target = is_true(job, "FailureTarget");
    let success_criteria_met = is_true(job, "SuccessCriteriaMet");
    let finished = complete || failed;
    let start_time = time(job, "startTime");
    let completion_time = time(job, "completionTime");
    let shown_completion_time = string(state, "completionTime");

    if (changed.complete || changed.failed) && complete && failed {
        errors.push(conditions_error(
            "cannot set Complete=True and Failed=true conditions",
        ));
    }
    if (changed.complete || changed.failure_target) && complete && failure_target {
        errors.push(conditions_error(
            "cannot set Complete=True and FailureTarget=true conditions",
        ));
    }
    if changed.complete || changed.completion_time {
        if completion_time.is_some() && !complete {
            errors.push(Error::invalid(
                &path.child("completionTime"),
                shown_completion_time,
                "cannot set completionTime when there is no Complete=True condition",
            ));
        }
        if completion_time.is_none() && complete {
            errors.push(Error::required(
                &path.child("completionTime"),
                "completionTime is required for Complete jobs",
            ));
        }
    }
    if (changed.start_time || changed.completion_time)
        && let (Some(start), Some(completion)) = (start_time, completion_time)
        && completion < start
    {
        errors.push(Error::invalid(
            &path.child("completionTime"),
            shown_completion_time,
            "must be equal to or after `startTime`",
        ));
    }
    if (changed.failed || changed.failed_indexes) && failed && !failure_target {
        errors.push(conditions_error(
            "cannot set Failed=True condition without the FailureTarget=true condition",
        ));
    }
    if (changed.complete || changed.success_criteria_met) && complete && !success_criteria_met {
        errors.push(conditions_error(
            "cannot set Complete=True condition without the SuccessCriteriaMet=true condition",
        ));
    }
    if (changed.finished || changed.active) && count("active") > 0 && finished {
        errors.push(Error::invalid(
            &path.child("active"),
            count("active"),
            "active>0 is invalid for finished job",
        ));
    }
    let suspended_without_work =
        boolean(job_spec, "suspend") == Some(true) && int(job_spec, "completions") == Some(0);
    if (changed.finished || changed.start_time)
        && !suspended_without_work
        && start_time.is_none()
        && finished
    {
        errors.push(Error::required(
            &path.child("startTime"),
            "startTime is required for finished job",
        ));
    }
    if (changed.finished || changed.uncounted)
        && finished
        && let Some(uncounted) = uncounted
        && !(list(uncounted, "failed").is_empty() && list(uncounted, "succeeded").is_empty())
    {
        errors.push(Error::invalid(
            &path.child("uncountedTerminatedPods"),
            BadValue::Json(uncounted.clone()),
            "must be empty for finished job",
        ));
    }

    let completions = int(job_spec, "completions");
    let completed_indexes = string(state, "completedIndexes");
    let failed_indexes = opt_string(state, "failedIndexes");
    if changed.completed_indexes
        && let Some(completions) = completions
        && let Err(error) = validate_indexes_format(completed_indexes, completions)
    {
        errors.push(Error::invalid(
            &path.child("completedIndexes"),
            completed_indexes,
            format!("error parsing completedIndexes: {error}"),
        ));
    }
    let per_index = int(job_spec, "backoffLimitPerIndex").is_some();
    if changed.failed_indexes
        && per_index
        && let (Some(completions), Some(failed_indexes)) = (completions, failed_indexes)
        && let Err(error) = validate_indexes_format(failed_indexes, completions)
    {
        errors.push(Error::invalid(
            &path.child("failedIndexes"),
            failed_indexes,
            format!("error parsing failedIndexes: {error}"),
        ));
    }
    if changed.completed_indexes && !completed_indexes.is_empty() && !is_indexed(job_spec) {
        errors.push(Error::invalid(
            &path.child("completedIndexes"),
            completed_indexes,
            "cannot set non-empty completedIndexes when non-indexed completion mode",
        ));
    }
    if changed.failed_indexes
        && !per_index
        && let Some(failed_indexes) = failed_indexes
    {
        errors.push(Error::invalid(
            &path.child("failedIndexes"),
            failed_indexes,
            "cannot set non-null failedIndexes when backoffLimitPerIndex is null",
        ));
    }
    if (changed.failed_indexes || changed.completed_indexes)
        && let (Some(completions), Some(failed_indexes)) = (completions, failed_indexes)
        && let Some(index) = overlap(completed_indexes, failed_indexes, completions)
    {
        errors.push(Error::invalid(
            &path.child("failedIndexes"),
            failed_indexes,
            format!("failedIndexes and completedIndexes overlap at index: {index}"),
        ));
    }
    if (changed.finished || changed.terminating)
        && finished
        && let Some(terminating) = int(state, "terminating").filter(|t| *t > 0)
    {
        errors.push(Error::invalid(
            &path.child("terminating"),
            terminating,
            "terminating>0 is invalid for finished job",
        ));
    }
    if (changed.ready || changed.active)
        && let Some(ready) = int(state, "ready").filter(|ready| *ready > count("active"))
    {
        errors.push(Error::invalid(
            &path.child("ready"),
            ready,
            "cannot set more ready pods than active",
        ));
    }
    if success_criteria_met && failed {
        errors.push(conditions_error(
            "cannot set SuccessCriteriaMet=True and Failed=true conditions",
        ));
    }
    if success_criteria_met && failure_target {
        errors.push(conditions_error(
            "cannot set SuccessCriteriaMet=True and FailureTarget=true conditions",
        ));
    }
    if field(job_spec, "successPolicy").is_some() && !success_criteria_met && complete {
        errors.push(conditions_error(
            "cannot set Complete=True for Job with SuccessPolicy unless SuccessCriteriaMet=True",
        ));
    }
    errors
}

pub(super) fn validate_update(job: &Value, old: &Value) -> ErrorList {
    let path = Path::new("status");
    let changed = Changed::between(job, old);
    let mut errors = validate(job, &changed);
    let count = |job: &Value, key: &str| int(status(job), key).unwrap_or(0);

    for kind in ["Failed", "Complete", "FailureTarget"] {
        if is_true(old, kind) && !is_true(job, kind) {
            errors.push(conditions_error(format!(
                "cannot disable the terminal {kind}=True condition"
            )));
        }
    }
    if count(job, "failed") < count(old, "failed") {
        errors.push(Error::invalid(
            &path.child("failed"),
            count(job, "failed"),
            "cannot decrease the failed counter",
        ));
    }
    let job_spec = spec(job);
    let elastic =
        is_indexed(job_spec) && field(job_spec, "completions") == field(job_spec, "parallelism");
    if !elastic && count(job, "succeeded") < count(old, "succeeded") {
        errors.push(Error::invalid(
            &path.child("succeeded"),
            count(job, "succeeded"),
            "cannot decrease the succeeded counter",
        ));
    }
    let (completion, old_completion) = (time(job, "completionTime"), time(old, "completionTime"));
    if completion.is_some() && old_completion.is_some() && completion != old_completion {
        errors.push(Error::invalid(
            &path.child("completionTime"),
            string(status(job), "completionTime"),
            "field is immutable",
        ));
    }
    let resuming = is_true(old, "Suspended") && condition_is(job, "Suspended", "False");
    if changed.start_time
        && !resuming
        && time(old, "startTime").is_some()
        && boolean(job_spec, "suspend") != Some(true)
    {
        errors.push(Error::invalid(
            &path.child("startTime"),
            string(status(job), "startTime"),
            "field is immutable for unsuspended job once set",
        ));
    }
    if is_true(old, "SuccessCriteriaMet") && !is_true(job, "SuccessCriteriaMet") {
        errors.push(conditions_error(
            "cannot disable the SuccessCriteriaMet=True condition",
        ));
    }
    if is_true(old, "Complete")
        && !is_true(old, "SuccessCriteriaMet")
        && is_true(job, "SuccessCriteriaMet")
    {
        errors.push(conditions_error(
            "cannot set SuccessCriteriaMet=True for Job already has Complete=true conditions",
        ));
    }
    errors
}
