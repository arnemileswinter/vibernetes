//! Job: the generated selector and its labels, what a suspended job may still change,
//! and the transitions of the status the job controller reports.

mod status;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::meta::StringMap;
use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain};
use v8s_api::selector::labels::label_selector_as_selector;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::{Map, Value};

use super::access::{
    at, boolean, child_mut, default_to, existing_mut, field, int, is_true, list, list_mut, map,
    opt_string, remove, semantic_eq, set, string, string_map,
};
use super::apimachinery::{
    self, IMMUTABLE, immutable, label_selector, nonnegative, parse_label_selector, qualified_name,
    regex_error,
};
use super::podspec::{self, Options};
use super::{
    AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, features, field_at,
    human_duration,
};

pub struct Job;

const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";
const CONTROLLER_UID_LABEL: &str = "batch.kubernetes.io/controller-uid";
const LEGACY_JOB_NAME_LABEL: &str = "job-name";
const LEGACY_CONTROLLER_UID_LABEL: &str = "controller-uid";
const WORKLOAD_NAME_ANNOTATION: &str = "scheduling.k8s.io/workload-name";
const GROUP_TEMPLATE_NAME_ANNOTATION: &str = "scheduling.k8s.io/group-template-name";
const PARENT_COMPOSITE_POD_GROUP_ANNOTATION: &str = "scheduling.k8s.io/parent-compositepodgroup";
const DELEGATION_ANNOTATIONS: [&str; 2] =
    [WORKLOAD_NAME_ANNOTATION, GROUP_TEMPLATE_NAME_ANNOTATION];

const INDEXED: &str = "Indexed";
const MAX_PARALLELISM_FOR_INDEXED: i64 = 100_000;
const MAX_FAILED_INDEXES_FOR_INDEXED: i64 = 100_000;
const COMPLETIONS_SOFT_LIMIT: i64 = 100_000;
const PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS: i64 = 10_000;
const MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS: i64 = 10_000;
const MAX_POD_FAILURE_POLICY_RULES: usize = 20;
const MAX_ON_EXIT_CODES_VALUES: usize = 255;
const MAX_ON_POD_CONDITIONS_PATTERNS: usize = 20;
const MAX_MANAGED_BY_LENGTH: usize = 63;
const MAX_SUCCEEDED_INDEXES_LENGTH: usize = 64 * 1024;
const MAX_SUCCESS_POLICY_RULES: usize = 20;
const POD_FAILURE_POLICY_ACTIONS: [&str; 4] = ["Count", "FailIndex", "FailJob", "Ignore"];
const ON_EXIT_CODES_OPERATORS: [&str; 2] = ["In", "NotIn"];
const CONDITION_STATUSES: [&str; 3] = ["False", "True", "Unknown"];
const POD_REPLACEMENT_POLICIES: [&str; 2] = ["Failed", "TerminatingOrFailed"];

pub(super) const SELECTOR_DESCRIPTION: &str = "selector is a label query over pods that should \
    match the pod count. Normally, the system sets this field for you. More info: \
    https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors";

const COLUMNS: [Column; 8] = [
    NAME_COLUMN,
    Column::new("Status", "string", "Status of the job."),
    Column::new(
        "Completions",
        "string",
        "The number of pods which reached phase Succeeded. The value increases monotonically for \
         a given spec. However, it may decrease in reaction to scale down of elastic indexed \
         jobs.",
    ),
    Column::new("Duration", "string", "Time required to complete the job."),
    AGE_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    )
    .wide(),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    )
    .wide(),
    Column::new("Selector", "string", SELECTOR_DESCRIPTION).wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn metadata(object: &Value) -> &Value {
    object.get("metadata").unwrap_or(&Value::Null)
}

fn status(object: &Value) -> &Value {
    object.get("status").unwrap_or(&Value::Null)
}

fn is_indexed(spec: &Value) -> bool {
    string(spec, "completionMode") == INDEXED
}

fn condition_is(job: &Value, kind: &str, state: &str) -> bool {
    list(status(job), "conditions")
        .iter()
        .any(|c| string(c, "type") == kind && string(c, "status") == state)
}

fn quoted_list(values: &[&str]) -> String {
    let quoted: Vec<String> = values.iter().map(|v| format!("{v:?}")).collect();
    format!("[{}]", quoted.join(" "))
}

/// The defaults of a `JobSpec` wherever it appears: those of its pod template and of its
/// pod failure policy.
pub(super) fn set_spec_defaults(spec: &mut Value, old: Option<&Value>) {
    if let Some(template) = existing_mut(spec, "template") {
        podspec::set_template_defaults(template, old.and_then(|old| field(old, "template")));
    }
    if let Some(policy) = existing_mut(spec, "podFailurePolicy") {
        for rule in list_mut(policy, "rules") {
            for pattern in list_mut(rule, "onPodConditions") {
                if string(pattern, "status").is_empty() {
                    set(pattern, "status", "True");
                }
            }
        }
    }
}

fn set_defaults(job: &mut Value, old: Option<&Value>) {
    let labels = at(job, "spec/template/metadata/labels").cloned();
    if let Some(spec) = child_mut(job, "spec") {
        if int(spec, "completions").is_none() && int(spec, "parallelism").is_none() {
            set(spec, "completions", 1);
        }
        default_to(spec, "parallelism", 1);
        let backoff_limit = if int(spec, "backoffLimitPerIndex").is_some() {
            i64::from(i32::MAX)
        } else {
            6
        };
        default_to(spec, "backoffLimit", backoff_limit);
        default_to(spec, "completionMode", "NonIndexed");
        default_to(spec, "suspend", false);
        let replacement = if field(spec, "podFailurePolicy").is_some() {
            "Failed"
        } else {
            "TerminatingOrFailed"
        };
        default_to(spec, "podReplacementPolicy", replacement);
        default_to(spec, "manualSelector", false);
        set_spec_defaults(spec, old.and_then(|old| field(old, "spec")));
    }
    if let Some(labels) = labels
        && let Some(metadata) = child_mut(job, "metadata")
        && map(metadata, "labels").is_empty()
    {
        set(metadata, "labels", labels);
    }
}

/// Removes the fields of gates that are off, unless the stored spec uses them.
pub(super) fn drop_disabled_fields(spec: &mut Value, old_spec: Option<&Value>) {
    if !features::WORKLOAD_WITH_JOB && old_spec.and_then(|old| field(old, "scheduling")).is_none() {
        remove(spec, "scheduling");
    }
    let names_in_use = old_spec
        .and_then(|old| field(old, "podFailurePolicy"))
        .is_some_and(|policy| {
            list(policy, "rules")
                .iter()
                .any(|rule| field(rule, "name").is_some())
        });
    if !features::POD_FAILURE_POLICY_NAME
        && !names_in_use
        && let Some(policy) = existing_mut(spec, "podFailurePolicy")
    {
        for rule in list_mut(policy, "rules") {
            remove(rule, "name");
        }
    }
}

fn object_entry<'a>(parent: &'a mut Value, key: &str) -> Option<&'a mut Map<String, Value>> {
    let parent = parent.as_object_mut()?;
    let entry = parent
        .entry(key)
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry.as_object_mut()
}

/// Labels the template with the job's name and UID and selects on the UID.
fn generate_selector(job: &mut Value) {
    let name = string(metadata(job), "name").to_owned();
    let uid = string(metadata(job), "uid").to_owned();
    let Some(spec) = child_mut(job, "spec") else {
        return;
    };
    if let Some(labels) = child_mut(spec, "template")
        .and_then(|template| child_mut(template, "metadata"))
        .and_then(|meta| object_entry(meta, "labels"))
    {
        for (key, value) in [
            (LEGACY_JOB_NAME_LABEL, &name),
            (JOB_NAME_LABEL, &name),
            (LEGACY_CONTROLLER_UID_LABEL, &uid),
            (CONTROLLER_UID_LABEL, &uid),
        ] {
            // A name that is still to be generated has left an empty label behind.
            let label = labels.entry(key).or_insert(Value::Null);
            if matches!(label.as_str(), None | Some("")) {
                *label = Value::from(value.as_str());
            }
        }
    }
    if let Some(match_labels) =
        child_mut(spec, "selector").and_then(|selector| object_entry(selector, "matchLabels"))
    {
        match_labels
            .entry(CONTROLLER_UID_LABEL)
            .or_insert_with(|| Value::from(uid));
    }
}

fn selector_matches<'a>(
    selector: Option<&Value>,
    labels: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<bool> {
    let labels: StringMap = labels.collect();
    label_selector_as_selector(parse_label_selector(selector).as_ref())
        .ok()
        .map(|selector| selector.matches(&labels))
}

fn validate_has_label(template_meta: &Value, path: &Path, key: &str, expected: &str) -> ErrorList {
    let labels = map(template_meta, "labels");
    let at = path.child("labels").key(key);
    match labels.get(key) {
        None => Error::required(&at, format!("must be '{expected}'")).into(),
        Some(actual) if actual.as_str() != Some(expected) => Error::invalid(
            &at,
            BadValue::Json(Value::Object(labels.clone())),
            format!("must be '{expected}'"),
        )
        .into(),
        Some(_) => ErrorList::new(),
    }
}

fn validate_generated_selector(job: &Value, require_prefixed_labels: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    let job_spec = spec(job);
    let Some(selector) = field(job_spec, "selector") else {
        return errors;
    };
    if is_true(job_spec, "manualSelector") {
        return errors;
    }
    let (name, uid) = (string(metadata(job), "name"), string(metadata(job), "uid"));
    if uid.is_empty() {
        errors.push(Error::required(&Path::new("metadata").child("uid"), ""));
    }
    let template_meta = at(job, "spec/template/metadata").unwrap_or(&Value::Null);
    let path = Path::new("spec").child("template").child("metadata");
    let mut expected = vec![
        (LEGACY_CONTROLLER_UID_LABEL, uid),
        (LEGACY_JOB_NAME_LABEL, name),
    ];
    if require_prefixed_labels {
        expected.extend([(CONTROLLER_UID_LABEL, uid), (JOB_NAME_LABEL, name)]);
    }
    for (key, value) in &expected {
        errors.append(validate_has_label(template_meta, &path, key, value));
    }
    if selector_matches(Some(selector), expected.into_iter()) == Some(false) {
        errors.push(Error::invalid(
            &Path::new("spec").child("selector"),
            BadValue::Json(selector.clone()),
            "`selector` not auto-generated",
        ));
    }
    errors
}

fn validate_name_allows_completions(job: &Value) -> ErrorList {
    let job_spec = spec(job);
    let name = string(metadata(job), "name");
    match int(job_spec, "completions") {
        Some(completions) if is_indexed(job_spec) && completions > 0 => {
            let hostname = format!("{name}-{}", completions - 1);
            if is_dns1123_label(&hostname).is_empty() {
                return ErrorList::new();
            }
            Error::invalid(
                &Path::new("metadata").child("name"),
                name,
                format!("will not able to create pod with invalid DNS label: {hostname}"),
            )
            .into()
        }
        _ => ErrorList::new(),
    }
}

fn validate_domain_prefixed_path(path: &Path, value: &str) -> ErrorList {
    const INVALID: &str = "must be a domain-prefixed path (such as \"acme.io/foo\")";
    if value.is_empty() {
        return Error::required(path, "").into();
    }
    let Some((host, rest)) = value
        .split_once('/')
        .filter(|(h, r)| !h.is_empty() && !r.is_empty())
    else {
        return Error::invalid(path, value, INVALID).into();
    };
    let errors: ErrorList = is_dns1123_subdomain(host)
        .into_iter()
        .map(|message| Error::invalid(path, host, message))
        .collect();
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"/-._~%!$&'()*+,;=:".contains(&b);
    if !rest.bytes().all(allowed) {
        return Error::invalid(
            path,
            rest,
            regex_error("Invalid path", "[A-Za-z0-9/\\-._~%!$&'()*+,;=:]+", &[]),
        )
        .into();
    }
    errors
}

fn validate_on_exit_codes(
    requirement: &Value,
    path: &Path,
    container_names: &BTreeSet<&str>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let operator = string(requirement, "operator");
    let operator_path = path.child("operator");
    if operator.is_empty() {
        errors.push(Error::required(
            &operator_path,
            format!("valid values: {}", quoted_list(&ON_EXIT_CODES_OPERATORS)),
        ));
    } else if !ON_EXIT_CODES_OPERATORS.contains(&operator) {
        errors.push(Error::not_supported(
            &operator_path,
            operator,
            &ON_EXIT_CODES_OPERATORS,
        ));
    }
    if let Some(name) = opt_string(requirement, "containerName")
        && !container_names.contains(name)
    {
        errors.push(Error::invalid(
            &path.child("containerName"),
            name,
            "must be one of the container or initContainer names in the pod template",
        ));
    }
    let values_path = path.child("values");
    let values: Vec<i64> = list(requirement, "values")
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    let shown = || BadValue::Json(json!(values));
    if values.is_empty() {
        errors.push(Error::invalid(
            &values_path,
            shown(),
            "at least one value is required",
        ));
    } else if values.len() > MAX_ON_EXIT_CODES_VALUES {
        errors.push(Error::too_many(
            &values_path,
            values.len(),
            MAX_ON_EXIT_CODES_VALUES,
        ));
    }
    let mut seen = BTreeSet::new();
    for (i, value) in values.iter().enumerate() {
        let at = values_path.index(i);
        if operator == "In" && *value == 0 {
            errors.push(Error::invalid(
                &at,
                *value,
                "must not be 0 for the In operator",
            ));
        }
        if !seen.insert(*value) {
            errors.push(Error::duplicate(&at, *value));
        }
    }
    if !values.is_sorted() {
        errors.push(Error::invalid(&values_path, shown(), "must be ordered"));
    }
    errors
}

fn validate_on_pod_conditions(patterns: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if patterns.len() > MAX_ON_POD_CONDITIONS_PATTERNS {
        errors.push(Error::too_many(
            path,
            patterns.len(),
            MAX_ON_POD_CONDITIONS_PATTERNS,
        ));
    }
    for (i, pattern) in patterns.iter().enumerate() {
        let at = path.index(i);
        errors.append(qualified_name(string(pattern, "type"), &at.child("type")));
        let state = string(pattern, "status");
        if state.is_empty() {
            errors.push(Error::required(
                &at.child("status"),
                format!("valid values: {}", quoted_list(&CONDITION_STATUSES)),
            ));
        } else if !CONDITION_STATUSES.contains(&state) {
            errors.push(Error::not_supported(
                &at.child("status"),
                state,
                &CONDITION_STATUSES,
            ));
        }
    }
    errors
}

fn validate_pod_failure_policy(spec: &Value, policy: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let rules = list(policy, "rules");
    let rules_path = path.child("rules");
    if rules.len() > MAX_POD_FAILURE_POLICY_RULES {
        errors.push(Error::too_many(
            &rules_path,
            rules.len(),
            MAX_POD_FAILURE_POLICY_RULES,
        ));
    }
    let pod_spec = at(spec, "template/spec").unwrap_or(&Value::Null);
    let container_names: BTreeSet<&str> = ["containers", "initContainers"]
        .iter()
        .flat_map(|kind| list(pod_spec, kind))
        .map(|container| string(container, "name"))
        .collect();
    let mut names = BTreeSet::new();
    for (i, rule) in rules.iter().enumerate() {
        let rule_path = rules_path.index(i);
        let action = string(rule, "action");
        let action_path = rule_path.child("action");
        if action.is_empty() {
            errors.push(Error::required(
                &action_path,
                format!("valid values: {}", quoted_list(&POD_FAILURE_POLICY_ACTIONS)),
            ));
        } else if action == "FailIndex" {
            if int(spec, "backoffLimitPerIndex").is_none() {
                errors.push(Error::invalid(
                    &action_path,
                    action,
                    "requires the backoffLimitPerIndex to be set",
                ));
            }
        } else if !POD_FAILURE_POLICY_ACTIONS.contains(&action) {
            errors.push(Error::not_supported(
                &action_path,
                action,
                &POD_FAILURE_POLICY_ACTIONS,
            ));
        }
        let on_exit_codes = field(rule, "onExitCodes");
        let on_pod_conditions = list(rule, "onPodConditions");
        if let Some(requirement) = on_exit_codes {
            errors.append(validate_on_exit_codes(
                requirement,
                &rule_path.child("onExitCodes"),
                &container_names,
            ));
        }
        if !on_pod_conditions.is_empty() {
            errors.append(validate_on_pod_conditions(
                on_pod_conditions,
                &rule_path.child("onPodConditions"),
            ));
        }
        if on_exit_codes.is_some() && !on_pod_conditions.is_empty() {
            errors.push(Error::invalid(
                &rule_path,
                BadValue::Omitted,
                "specifying both OnExitCodes and OnPodConditions is not supported",
            ));
        }
        if on_exit_codes.is_none() && on_pod_conditions.is_empty() {
            errors.push(Error::invalid(
                &rule_path,
                BadValue::Omitted,
                "specifying one of OnExitCodes and OnPodConditions is required",
            ));
        }
        if let Some(name) = opt_string(rule, "name") {
            for message in is_dns1123_label(name) {
                errors.push(Error::invalid(&rule_path.child("name"), name, message));
            }
            if !names.insert(name) {
                errors.push(Error::duplicate(&rule_path.child("name"), name));
            }
        }
    }
    errors
}

fn parse_index(text: &str, completions: i64) -> Result<i64, String> {
    let index: i64 = text
        .parse()
        .map_err(|_| format!("cannot convert string to integer for index: {text:?}"))?;
    if index >= completions {
        return Err(format!("too large index: {text:?}"));
    }
    Ok(index)
}

fn parse_index_interval(interval: &str, completions: i64) -> Result<(i64, i64), String> {
    let limits: Vec<&str> = interval.split('-').collect();
    if limits.len() > 2 {
        return Err(format!(
            "the fragment {interval:?} violates the requirement that an index interval can have \
             at most two parts separated by '-'"
        ));
    }
    let first = parse_index(limits[0], completions)?;
    let Some(last) = limits.get(1) else {
        return Ok((first, first));
    };
    let last = parse_index(last, completions)?;
    if first >= last {
        return Err(format!(
            "non-increasing order, previous: {first}, current: {last}"
        ));
    }
    Ok((first, last))
}

/// The number of indexes in a list such as `1,3-5,7`, which must be increasing and below
/// `completions`.
fn validate_indexes_format(indexes: &str, completions: i64) -> Result<i64, String> {
    if indexes.is_empty() {
        return Ok(0);
    }
    let mut previous: Option<i64> = None;
    let mut total = 0;
    for interval in indexes.split(',') {
        let (first, last) = parse_index_interval(interval, completions)?;
        if let Some(previous) = previous.filter(|previous| *previous >= first) {
            return Err(format!(
                "non-increasing order, previous: {previous}, current: {first}"
            ));
        }
        total += last - first + 1;
        previous = Some(last);
    }
    Ok(total)
}

fn validate_success_policy(spec: &Value, policy: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let rules = list(policy, "rules");
    let rules_path = path.child("rules");
    if rules.is_empty() {
        errors.push(Error::required(
            &rules_path,
            "at least one rules must be specified when the successPolicy is specified",
        ));
    }
    if rules.len() > MAX_SUCCESS_POLICY_RULES {
        errors.push(Error::too_many(
            &rules_path,
            rules.len(),
            MAX_SUCCESS_POLICY_RULES,
        ));
    }
    let completions = int(spec, "completions").unwrap_or(0);
    for (i, rule) in rules.iter().enumerate() {
        let rule_path = rules_path.index(i);
        let count = int(rule, "succeededCount");
        let indexes = opt_string(rule, "succeededIndexes");
        if count.is_none() && indexes.is_none() {
            errors.push(Error::required(
                &rule_path,
                "at least one of succeededCount or succeededIndexes must be specified",
            ));
        }
        let mut total = 0;
        if let Some(indexes) = indexes {
            let at = rule_path.child("succeededIndexes");
            if indexes.len() > MAX_SUCCEEDED_INDEXES_LENGTH {
                errors.push(Error::too_long(&at, MAX_SUCCEEDED_INDEXES_LENGTH));
            }
            match validate_indexes_format(indexes, completions) {
                Ok(count) => total = count,
                Err(error) => errors.push(Error::invalid(
                    &at,
                    indexes,
                    format!("error parsing succeededIndexes: {error}"),
                )),
            }
        }
        if let Some(count) = count {
            let at = rule_path.child("succeededCount");
            errors.append(nonnegative(count, &at));
            if count > completions {
                errors.push(Error::invalid(
                    &at,
                    count,
                    format!(
                        "must be less than or equal to {completions} (the number of specified \
                         completions)"
                    ),
                ));
            }
            if indexes.is_some() && count > total {
                errors.push(Error::invalid(
                    &at,
                    count,
                    format!(
                        "must be less than or equal to {total} (the number of indexes in the \
                         specified succeededIndexes field)"
                    ),
                ));
            }
        }
    }
    errors
}

fn validate_indexed(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let completions = int(spec, "completions");
    let parallelism = int(spec, "parallelism");
    let max_failed = int(spec, "maxFailedIndexes");
    if completions.is_none() {
        errors.push(Error::required(
            &path.child("completions"),
            format!("when completion mode is {INDEXED}"),
        ));
    }
    if let Some(parallelism) = parallelism.filter(|p| *p > MAX_PARALLELISM_FOR_INDEXED) {
        errors.push(Error::invalid(
            &path.child("parallelism"),
            parallelism,
            format!(
                "must be less than or equal to {MAX_PARALLELISM_FOR_INDEXED} when completion \
                 mode is {INDEXED}"
            ),
        ));
    }
    if let (Some(completions), Some(max_failed)) = (completions, max_failed)
        && max_failed > completions
    {
        errors.push(Error::invalid(
            &path.child("maxFailedIndexes"),
            max_failed,
            "must be less than or equal to completions",
        ));
    }
    if let Some(max_failed) = max_failed.filter(|m| *m > MAX_FAILED_INDEXES_FOR_INDEXED) {
        errors.push(Error::invalid(
            &path.child("maxFailedIndexes"),
            max_failed,
            format!("must be less than or equal to {MAX_FAILED_INDEXES_FOR_INDEXED}"),
        ));
    }
    if completions.is_some_and(|c| c > COMPLETIONS_SOFT_LIMIT)
        && int(spec, "backoffLimitPerIndex").is_some()
    {
        if max_failed.is_none() {
            errors.push(Error::required(
                &path.child("maxFailedIndexes"),
                format!("must be specified when completions is above {COMPLETIONS_SOFT_LIMIT}"),
            ));
        }
        if let Some(parallelism) =
            parallelism.filter(|p| *p > PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS)
        {
            errors.push(Error::invalid(
                &path.child("parallelism"),
                parallelism,
                format!(
                    "must be less than or equal to {PARALLELISM_LIMIT_FOR_HIGH_COMPLETIONS} when \
                     completions are above {COMPLETIONS_SOFT_LIMIT} and used with backoff limit \
                     per index"
                ),
            ));
        }
        if let Some(max_failed) =
            max_failed.filter(|m| *m > MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS)
        {
            errors.push(Error::invalid(
                &path.child("maxFailedIndexes"),
                max_failed,
                format!(
                    "must be less than or equal to \
                     {MAX_FAILED_INDEXES_LIMIT_FOR_HIGH_COMPLETIONS} when completions are above \
                     {COMPLETIONS_SOFT_LIMIT} and used with backoff limit per index"
                ),
            ));
        }
    }
    errors
}

/// A `JobSpec` wherever it appears, without what only a `Job` has: its selector.
pub(super) fn validate_spec_fields(spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    for key in [
        "parallelism",
        "completions",
        "activeDeadlineSeconds",
        "backoffLimit",
        "ttlSecondsAfterFinished",
        "backoffLimitPerIndex",
    ] {
        if let Some(value) = int(spec, key) {
            errors.append(nonnegative(value, &path.child(key)));
        }
    }
    if let Some(max_failed) = int(spec, "maxFailedIndexes") {
        errors.append(nonnegative(max_failed, &path.child("maxFailedIndexes")));
        if int(spec, "backoffLimitPerIndex").is_none() {
            errors.push(Error::required(
                &path.child("backoffLimitPerIndex"),
                "when maxFailedIndexes is specified",
            ));
        }
    }
    if let Some(managed_by) = opt_string(spec, "managedBy") {
        errors.append(validate_domain_prefixed_path(
            &path.child("managedBy"),
            managed_by,
        ));
        if managed_by.len() > MAX_MANAGED_BY_LENGTH {
            errors.push(Error::too_long(
                &path.child("managedBy"),
                MAX_MANAGED_BY_LENGTH,
            ));
        }
    }
    let mode = opt_string(spec, "completionMode");
    if let Some(mode) = mode {
        if mode != "NonIndexed" && mode != INDEXED {
            errors.push(Error::not_supported(
                &path.child("completionMode"),
                mode,
                &["NonIndexed", INDEXED],
            ));
        }
        if mode == INDEXED {
            errors.append(validate_indexed(spec, path));
        }
    }
    if mode.is_none_or(|mode| mode == "NonIndexed") {
        for key in ["backoffLimitPerIndex", "maxFailedIndexes"] {
            if let Some(value) = int(spec, key) {
                errors.push(Error::invalid(
                    &path.child(key),
                    value,
                    "requires indexed completion mode",
                ));
            }
        }
    }

    let failure_policy = field(spec, "podFailurePolicy");
    if let Some(policy) = failure_policy {
        errors.append(validate_pod_failure_policy(
            spec,
            policy,
            &path.child("podFailurePolicy"),
        ));
    }
    if let Some(policy) = field(spec, "successPolicy") {
        let at = path.child("successPolicy");
        if is_indexed(spec) {
            errors.append(validate_success_policy(spec, policy, &at));
        } else {
            errors.push(Error::invalid(
                &at,
                BadValue::Json(policy.clone()),
                "requires indexed completion mode",
            ));
        }
    }
    if let Some(replacement) = opt_string(spec, "podReplacementPolicy") {
        let at = path.child("podReplacementPolicy");
        if failure_policy.is_some() {
            if replacement != "Failed" {
                errors.push(Error::not_supported(&at, replacement, &["Failed"]));
            }
        } else if !POD_REPLACEMENT_POLICIES.contains(&replacement) {
            errors.push(Error::not_supported(
                &at,
                replacement,
                &POD_REPLACEMENT_POLICIES,
            ));
        }
    }

    let template_path = path.child("template");
    let template = field(spec, "template").unwrap_or(&Value::Null);
    errors.append(podspec::validate_template(
        template,
        &template_path,
        options,
    ));
    let restart_path = template_path.child("spec").child("restartPolicy");
    match at(template, "spec/restartPolicy")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "" | "Always" => errors.push(Error::required(
            &restart_path,
            "valid values: \"OnFailure\", \"Never\"",
        )),
        "Never" => {}
        "OnFailure" if failure_policy.is_none() => {}
        "OnFailure" => errors.push(Error::invalid(
            &restart_path,
            "OnFailure",
            "only \"Never\" is supported when podFailurePolicy is specified",
        )),
        other => errors.push(Error::not_supported(
            &restart_path,
            other,
            &["OnFailure", "Never"],
        )),
    }
    errors
}

fn validate_spec(spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = validate_spec_fields(spec, path, options);
    let selector = field(spec, "selector");
    if selector.is_none() {
        errors.push(Error::required(&path.child("selector"), ""));
    } else {
        errors.append(label_selector(
            selector,
            &path.child("selector"),
            options.allow_invalid_label_value_in_selector,
        ));
    }
    let template_meta = at(spec, "template/metadata").unwrap_or(&Value::Null);
    if selector_matches(selector, string_map(template_meta, "labels")) == Some(false) {
        errors.push(Error::invalid(
            &path.child("template").child("metadata").child("labels"),
            BadValue::Json(Value::Object(map(template_meta, "labels").clone())),
            "`selector` does not match template `labels`",
        ));
    }
    errors
}

/// Both delegation annotations or neither, each with a value. A pair an update leaves as
/// it was is not judged again.
pub(super) fn validate_delegation_annotations(
    meta: &Value,
    old_meta: Option<&Value>,
    path: &Path,
) -> ErrorList {
    let annotations = map(meta, "annotations");
    if !DELEGATION_ANNOTATIONS
        .iter()
        .any(|key| annotations.contains_key(*key))
    {
        return ErrorList::new();
    }
    if let Some(old_meta) = old_meta
        && DELEGATION_ANNOTATIONS
            .iter()
            .all(|key| annotations.get(*key) == map(old_meta, "annotations").get(*key))
    {
        return ErrorList::new();
    }
    DELEGATION_ANNOTATIONS
        .iter()
        .filter(|key| {
            annotations
                .get(**key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .is_empty()
        })
        .map(|key| {
            Error::required(
                &path.key(key),
                format!(
                    "must be set to a non-empty value when {WORKLOAD_NAME_ANNOTATION} or \
                     {GROUP_TEMPLATE_NAME_ANNOTATION} is set"
                ),
            )
        })
        .collect()
}

fn validate_delegation_annotations_update(job: &Value, old: &Value) -> ErrorList {
    let path = Path::new("metadata").child("annotations");
    let (new, old) = (
        map(metadata(job), "annotations"),
        map(metadata(old), "annotations"),
    );
    [
        WORKLOAD_NAME_ANNOTATION,
        GROUP_TEMPLATE_NAME_ANNOTATION,
        PARENT_COMPOSITE_POD_GROUP_ANNOTATION,
    ]
    .iter()
    .filter(|key| new.get(**key) != old.get(**key))
    .map(|key| {
        let value = new.get(*key).and_then(Value::as_str).unwrap_or_default();
        Error::invalid(&path.key(key), value, IMMUTABLE)
    })
    .collect()
}

fn validate_create(job: &Value) -> ErrorList {
    let options = Options::for_template(at(job, "spec/template"), None);
    let mut errors = validate_generated_selector(job, true);
    errors.append(validate_spec(spec(job), &Path::new("spec"), &options));
    errors.append(validate_delegation_annotations(
        metadata(job),
        None,
        &Path::new("metadata").child("annotations"),
    ));
    errors.append(validate_name_allows_completions(job));
    errors
}

/// A suspended job that has not started, or was stopped again, has no pods its template
/// would have to keep describing.
fn allows_mutable_pod_template(old: &Value) -> bool {
    let not_started = field(status(old), "startTime").is_none();
    is_true(spec(old), "suspend")
        && (not_started || condition_is(old, "Suspended", "True"))
        && int(status(old), "active").unwrap_or(0) == 0
}

fn immutable_semantic(new: Option<&Value>, old: Option<&Value>, path: &Path) -> ErrorList {
    if semantic_eq(new, old) {
        return ErrorList::new();
    }
    let shown = new.map_or(BadValue::Json(Value::Null), |v| BadValue::Json(v.clone()));
    Error::invalid(path, shown, IMMUTABLE).into()
}

fn copy_field(target: &mut Value, source: &Value, key: &str) {
    match field(source, key) {
        Some(value) => set(target, key, value.clone()),
        None => remove(target, key),
    }
}

/// The old template with every scheduling directive taken from the new one.
fn with_scheduling_directives_of(old_template: &Value, template: &Value) -> Value {
    let mut expected = old_template.clone();
    let new_spec = template.get("spec").unwrap_or(&Value::Null);
    let new_affinity = field(new_spec, "affinity");
    if let Some(expected_spec) = child_mut(&mut expected, "spec") {
        let old_affinity = field(expected_spec, "affinity").cloned();
        match (new_affinity, old_affinity) {
            (None, Some(mut old_affinity)) => {
                remove(&mut old_affinity, "nodeAffinity");
                if old_affinity.as_object().is_some_and(Map::is_empty) {
                    remove(expected_spec, "affinity");
                } else {
                    set(expected_spec, "affinity", old_affinity);
                }
            }
            (Some(new_affinity), None) => {
                let mut affinity = json!({});
                copy_field(&mut affinity, new_affinity, "nodeAffinity");
                set(expected_spec, "affinity", affinity);
            }
            (Some(new_affinity), Some(mut old_affinity)) => {
                copy_field(&mut old_affinity, new_affinity, "nodeAffinity");
                set(expected_spec, "affinity", old_affinity);
            }
            (None, None) => {}
        }
        for key in ["nodeSelector", "tolerations", "schedulingGates"] {
            copy_field(expected_spec, new_spec, key);
        }
    }
    let new_meta = template.get("metadata").unwrap_or(&Value::Null);
    if let Some(expected_meta) = child_mut(&mut expected, "metadata") {
        for key in ["annotations", "labels"] {
            copy_field(expected_meta, new_meta, key);
        }
    }
    expected
}

/// The old pod spec with the container resources of the new one, where the containers
/// still line up.
fn with_container_resources_of(old_spec: &Value, new_spec: &Value) -> Value {
    let mut expected = old_spec.clone();
    for kind in ["containers", "initContainers"] {
        let new = list(new_spec, kind);
        if new.len() != list(&expected, kind).len() {
            continue;
        }
        for (container, new) in list_mut(&mut expected, kind).iter_mut().zip(new) {
            if string(container, "name") == string(new, "name") {
                copy_field(container, new, "resources");
            }
        }
    }
    expected
}

fn validate_pod_template_update(spec: &Value, old: &Value, path: &Path) -> ErrorList {
    let old_spec = self::spec(old);
    let null = Value::Null;
    let template = field(spec, "template").unwrap_or(&null);
    let mut old_template = field(old_spec, "template").unwrap_or(&null).clone();
    let mutable = allows_mutable_pod_template(old);
    if mutable {
        old_template = with_scheduling_directives_of(&old_template, template);
    }
    if !mutable {
        return immutable_semantic(Some(template), Some(&old_template), &path.child("template"));
    }
    let new_pod_spec = template.get("spec").unwrap_or(&null);
    let expected =
        with_container_resources_of(old_template.get("spec").unwrap_or(&null), new_pod_spec);
    immutable_semantic(
        Some(new_pod_spec),
        Some(&expected),
        &path.child("template.spec"),
    )
}

fn validate_completions(spec: &Value, old_spec: &Value, path: &Path) -> ErrorList {
    let (new, old) = (field(spec, "completions"), field(old_spec, "completions"));
    if !is_indexed(spec) {
        return immutable(new, old, path);
    }
    let Some(completions) = int(spec, "completions").filter(|_| new != old) else {
        return ErrorList::new();
    };
    if Some(completions) == int(spec, "parallelism") {
        return ErrorList::new();
    }
    Error::invalid(
        path,
        completions,
        "can only be modified in tandem with spec.parallelism",
    )
    .into()
}

fn validate_update(job: &Value, old: &Value) -> ErrorList {
    let path = Path::new("spec");
    let (job_spec, old_spec) = (spec(job), spec(old));
    let mut options = Options::for_template(at(job, "spec/template"), at(old, "spec/template"));
    options.allow_invalid_label_value_in_selector |=
        !label_selector(field(old_spec, "selector"), &path, false).is_empty();

    let mut errors = validate_spec(job_spec, &path, &options);
    errors.append(validate_completions(
        job_spec,
        old_spec,
        &path.child("completions"),
    ));
    errors.append(immutable_semantic(
        field(job_spec, "selector"),
        field(old_spec, "selector"),
        &path.child("selector"),
    ));
    errors.append(validate_pod_template_update(job_spec, old, &path));
    for key in [
        "completionMode",
        "podFailurePolicy",
        "backoffLimitPerIndex",
        "managedBy",
        "successPolicy",
    ] {
        errors.append(immutable_semantic(
            field(job_spec, key),
            field(old_spec, key),
            &path.child(key),
        ));
    }
    errors.append(validate_delegation_annotations_update(job, old));
    errors.append(validate_name_allows_completions(job));
    errors
}

fn has_condition(job: &Value, kind: &str) -> bool {
    condition_is(job, kind, "True")
}

fn seconds_between(job: &Value, now: Time) -> Option<i64> {
    let time = |key: &str| string(status(job), key).parse::<Time>().ok();
    let start = time("startTime")?;
    Some(time("completionTime").unwrap_or(now).unix() - start.unix())
}

impl Strategy for Job {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["status.successful"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "status.successful" => int(status(object), "succeeded").unwrap_or(0).to_string(),
            _ => field_at(object, name),
        }
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let job_spec = spec(object);
        let succeeded = int(status(object), "succeeded").unwrap_or(0);
        let completions = match (int(job_spec, "completions"), int(job_spec, "parallelism")) {
            (Some(completions), _) => format!("{succeeded}/{completions}"),
            (None, Some(parallelism)) if parallelism > 1 => {
                format!("{succeeded}/1 of {parallelism}")
            }
            (None, _) => format!("{succeeded}/1"),
        };
        let state = if has_condition(object, "Complete") {
            "Complete"
        } else if has_condition(object, "Failed") {
            "Failed"
        } else if field(metadata(object), "deletionTimestamp").is_some() {
            "Terminating"
        } else if has_condition(object, "Suspended") {
            "Suspended"
        } else if has_condition(object, "FailureTarget") {
            "FailureTarget"
        } else if has_condition(object, "SuccessCriteriaMet") {
            "SuccessCriteriaMet"
        } else {
            "Running"
        };
        let duration = seconds_between(object, crate::registry::now())
            .map_or_else(String::new, human_duration);
        let (names, images) =
            podspec::container_cells(field(job_spec, "template").unwrap_or(&Value::Null));
        vec![
            state.into(),
            completions.into(),
            duration.into(),
            names.into(),
            images.into(),
            apimachinery::format_label_selector(field(job_spec, "selector")).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object, None);
        if let Some(spec) = existing_mut(object, "spec") {
            drop_disabled_fields(spec, None);
        }
        if boolean(spec(object), "manualSelector") != Some(true) {
            generate_selector(object);
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource == Some("status") {
            return;
        }
        set_defaults(object, Some(old));
        if let Some(spec) = existing_mut(object, "spec") {
            drop_disabled_fields(spec, old.get("spec"));
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_create(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            let mut errors = validate_delegation_annotations_update(object, old);
            errors.append(status::validate_update(object, old));
            return errors;
        }
        validate_update(object, old)
    }
}
