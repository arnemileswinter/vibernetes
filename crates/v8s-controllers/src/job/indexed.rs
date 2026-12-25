//! Completion indexes: which have succeeded or failed, which to start next, and what a pod
//! of an index carries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use k8s_openapi::api::core::v1::Pod;
use serde_json::{Map, Value, json};

use super::api::{Spec, Status, annotation, has_tracking_finalizer, is_pod_failed};
use super::backoff::finished_time;
use super::decide::{Tally, valid_pods};
use super::failure_policy::{Action, match_pod_failure_policy};
use crate::framework::{deletion_order, is_pod_terminating, pod_phase};

pub(super) const COMPLETION_INDEX_ANNOTATION: &str = "batch.kubernetes.io/job-completion-index";
pub(super) const INDEX_FAILURE_COUNT_ANNOTATION: &str =
    "batch.kubernetes.io/job-index-failure-count";
pub(super) const INDEX_IGNORED_FAILURE_COUNT_ANNOTATION: &str =
    "batch.kubernetes.io/job-index-ignored-failure-count";
const COMPLETION_INDEX_ENV: &str = "JOB_COMPLETION_INDEX";
/// The longest prefix the API server appends its random suffix to.
const MAX_GENERATED_NAME_LENGTH: usize = 58;

/// Disjoint, non-adjacent, ascending closed intervals of indexes, as `status.completedIndexes`
/// writes them: `1,3-5,7`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Intervals(pub(super) Vec<(i32, i32)>);

impl Intervals {
    /// Reads the text form, dropping what lies at or beyond `completions` and skipping
    /// what is not a number.
    pub(super) fn parse(indexes: &str, completions: i32) -> Self {
        let mut result: Vec<(i32, i32)> = Vec::new();
        if indexes.is_empty() {
            return Self(result);
        }
        let number = |text: &str| text.parse::<i64>().ok();
        for part in indexes.split(',') {
            let mut limits = part.split('-');
            let Some(first) = limits.next().and_then(number) else {
                continue;
            };
            if first >= i64::from(completions) {
                break;
            }
            let last = match limits.next() {
                Some(text) => match number(text) {
                    Some(last) => last.min(i64::from(completions) - 1),
                    None => continue,
                },
                None => first,
            };
            let (Ok(first), Ok(last)) = (i32::try_from(first), i32::try_from(last)) else {
                continue;
            };
            match result.last_mut() {
                Some(previous) if previous.1 == first - 1 => previous.1 = last,
                _ => result.push((first, last)),
            }
        }
        Self(result)
    }

    /// These intervals plus `indexes`, which must ascend.
    pub(super) fn with_indexes(&self, indexes: impl IntoIterator<Item = i32>) -> Self {
        self.merge(&Self(indexes.into_iter().map(|ix| (ix, ix)).collect()))
    }

    pub(super) fn merge(&self, other: &Self) -> Self {
        let mut result: Vec<(i32, i32)> = Vec::with_capacity(self.0.len() + other.0.len());
        let mut push = |interval: (i32, i32)| match result.last_mut() {
            Some(last) if interval.0 <= last.1.saturating_add(1) => {
                last.1 = last.1.max(interval.1);
            }
            _ => result.push(interval),
        };
        let (mut i, mut j) = (0, 0);
        while i < self.0.len() && j < other.0.len() {
            if self.0[i].0 < other.0[j].0 {
                push(self.0[i]);
                i += 1;
            } else {
                push(other.0[j]);
                j += 1;
            }
        }
        self.0[i..].iter().copied().for_each(&mut push);
        other.0[j..].iter().copied().for_each(&mut push);
        Self(result)
    }

    /// How many indexes the intervals hold.
    pub(super) fn total(&self) -> i32 {
        let total: i64 = self
            .0
            .iter()
            .map(|(first, last)| i64::from(*last) - i64::from(*first) + 1)
            .sum();
        i32::try_from(total).unwrap_or(i32::MAX)
    }

    pub(super) fn has(&self, index: i32) -> bool {
        let at = self.0.partition_point(|(_, last)| *last < index);
        self.0.get(at).is_some_and(|(first, _)| *first <= index)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Intervals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, (first, last)) in self.0.iter().enumerate() {
            if n > 0 {
                f.write_str(",")?;
            }
            write!(f, "{first}")?;
            if last > first {
                let separator = if *last == first + 1 { ',' } else { '-' };
                write!(f, "{separator}{last}")?;
            }
        }
        Ok(())
    }
}

/// The index a pod's annotation states, if it is a number that is not negative.
pub(super) fn completion_index(pod: &Pod) -> Option<i32> {
    let index: i64 = annotation(pod, COMPLETION_INDEX_ANNOTATION)?.parse().ok()?;
    (index >= 0).then(|| i32::try_from(index).unwrap_or(i32::MAX))
}

fn valid_index(pod: &Pod, completions: i32) -> Option<i32> {
    completion_index(pod).filter(|index| *index < completions)
}

/// Sort key that puts pods without an index first.
pub(super) fn index_order(pod: &Pod) -> i32 {
    completion_index(pod).unwrap_or(-1)
}

/// The indexes the status records as succeeded, and those plus the ones whose succeeded
/// pods are not counted yet.
pub(super) fn calculate_succeeded_indexes(
    status: &Status,
    completions: i32,
    pods: &[Pod],
) -> (Intervals, Intervals) {
    let previous = Intervals::parse(&status.completed_indexes, completions);
    let new: BTreeSet<i32> = pods
        .iter()
        .filter(|pod| pod_phase(pod) == "Succeeded" && has_tracking_finalizer(pod))
        .filter_map(|pod| valid_index(pod, completions))
        .collect();
    let all = previous.with_indexes(new);
    (previous, all)
}

/// The indexes the status records as failed plus those that failed since.
pub(super) fn calculate_failed_indexes(spec: &Spec, status: &Status, pods: &[Pod]) -> Intervals {
    let completions = spec.completions().unwrap_or(0);
    let previous = status
        .failed_indexes
        .as_deref()
        .map(|indexes| Intervals::parse(indexes, completions))
        .unwrap_or_default();
    let new: BTreeSet<i32> = pods
        .iter()
        .filter(|pod| has_tracking_finalizer(pod) && is_index_failed(spec, pod))
        .filter_map(|pod| valid_index(pod, completions))
        .collect();
    previous.with_indexes(new)
}

/// Whether this pod's failure ends its index: a `FailIndex` rule matched, or the failure
/// counts and the index has used up `backoffLimitPerIndex`.
pub(super) fn is_index_failed(spec: &Spec, pod: &Pod) -> bool {
    if !is_pod_failed(pod, spec) {
        return false;
    }
    let counted = match &spec.pod_failure_policy {
        Some(policy) => {
            let matched = match_pod_failure_policy(Some(policy), pod);
            if matched.action == Some(Action::FailIndex) {
                return true;
            }
            matched.count_failed
        }
        None => true,
    };
    counted && index_failure_count(pod) >= spec.backoff_limit_per_index.unwrap_or(i32::MAX)
}

fn indexes<'a>(pods: impl IntoIterator<Item = &'a Pod>) -> BTreeSet<i32> {
    pods.into_iter().filter_map(completion_index).collect()
}

/// The first `count` indexes below `completions` that have neither succeeded nor failed
/// and have no active pod, nor a terminating one if terminating pods are not replaced.
pub(super) fn first_pending_indexes(
    spec: &Spec,
    tally: &Tally<'_>,
    count: usize,
    completions: i32,
) -> Vec<i32> {
    if count == 0 {
        return Vec::new();
    }
    let mut non_pending = tally
        .succeeded_indexes
        .with_indexes(indexes(tally.active.iter().copied()));
    if spec.only_replace_failed_pods() {
        let terminating = tally.pods.iter().filter(|pod| is_pod_terminating(pod));
        non_pending = non_pending.with_indexes(indexes(terminating));
    }
    if let Some(failed) = &tally.failed_indexes {
        non_pending = non_pending.merge(failed);
    }
    let mut result = Vec::with_capacity(count.min(usize::try_from(completions).unwrap_or(0)));
    let mut candidate = 0;
    for (first, last) in &non_pending.0 {
        while candidate < completions && result.len() < count && candidate < *first {
            result.push(candidate);
            candidate += 1;
        }
        candidate = candidate.max(last.saturating_add(1));
    }
    while candidate < completions && result.len() < count {
        result.push(candidate);
        candidate += 1;
    }
    result
}

/// Splits active pods into those to remove and those to keep: of the pods that share an
/// index all but the most valuable go, as do pods without an index or with one at or
/// beyond `completions`.
pub(super) fn split_duplicated_indexes<'a>(
    mut pods: Vec<&'a Pod>,
    completions: i32,
) -> (Vec<&'a Pod>, Vec<&'a Pod>) {
    pods.sort_by_key(|pod| index_order(pod));
    let mut remove = Vec::new();
    let mut keep = Vec::new();
    let mut settle = |group: &[&'a Pod], index: i32| {
        if index < 0 {
            remove.extend_from_slice(group);
            return;
        }
        let mut group = group.to_vec();
        group.sort_by(|a, b| deletion_order((a, 0), (b, 0), None));
        if let Some(last) = group.pop() {
            remove.append(&mut group);
            keep.push(last);
        }
    };
    let mut start = 0;
    let mut current = -1;
    let mut in_range = pods.len();
    for (position, pod) in pods.iter().enumerate() {
        let index = index_order(pod);
        if index >= completions {
            in_range = position;
            break;
        }
        if index != current {
            settle(&pods[start..position], current);
            start = position;
            current = index;
        }
    }
    settle(&pods[start..in_range], current);
    remove.extend_from_slice(&pods[in_range..]);
    (remove, keep)
}

/// Per index, the failed pod whose finalizer stays until its replacement exists, so that
/// the replacement can take over the index's failure count from it.
pub(super) fn pods_with_delayed_deletion_per_index<'a>(
    spec: &Spec,
    tally: &Tally<'a>,
) -> BTreeMap<i32, &'a Pod> {
    let completions = spec.completions().unwrap_or(0);
    let active = indexes(tally.active.iter().copied());
    let failed_indexes = tally.failed_indexes.as_ref();
    let mut delayed: BTreeMap<i32, &'a Pod> = BTreeMap::new();
    for pod in valid_pods(spec, tally, None) {
        if !is_pod_failed(pod, spec) {
            continue;
        }
        let Some(index) = valid_index(pod, completions) else {
            continue;
        };
        if tally.succeeded_indexes.has(index)
            || failed_indexes.is_some_and(|failed| failed.has(index))
            || active.contains(&index)
        {
            continue;
        }
        let later = delayed.get(&index).is_none_or(|kept| {
            index_absolute_failure_count(kept) <= index_absolute_failure_count(pod)
                && finished_time(pod) >= finished_time(kept)
        });
        if later {
            delayed.insert(index, pod);
        }
    }
    delayed
}

fn parse_count(pod: &Pod, key: &str) -> i32 {
    annotation(pod, key)
        .and_then(|value| value.parse::<i64>().ok())
        .and_then(|count| i32::try_from(count).ok())
        .filter(|count| *count >= 0)
        .unwrap_or(0)
}

/// Failures counted against the pod's index before this pod; 0 when the annotation is
/// missing or not a count.
pub(super) fn index_failure_count(pod: &Pod) -> i32 {
    parse_count(pod, INDEX_FAILURE_COUNT_ANNOTATION)
}

/// Counted plus ignored failures of the pod's index before this pod.
pub(super) fn index_absolute_failure_count(pod: &Pod) -> i32 {
    index_failure_count(pod)
        .saturating_add(parse_count(pod, INDEX_IGNORED_FAILURE_COUNT_ANNOTATION))
}

/// The counted and the ignored failures the replacement of `replaced` starts with.
pub(super) fn new_index_failure_counts(spec: &Spec, replaced: Option<&Pod>) -> (i32, i32) {
    let Some(replaced) = replaced else {
        return (0, 0);
    };
    let counted = index_failure_count(replaced);
    let ignored = parse_count(replaced, INDEX_IGNORED_FAILURE_COUNT_ANNOTATION);
    if match_pod_failure_policy(spec.pod_failure_policy.as_ref(), replaced).count_failed {
        (counted.saturating_add(1), ignored)
    } else {
        (counted, ignored.saturating_add(1))
    }
}

/// `<job>-<index>-`, with the job name cut so that the generated name still fits.
pub(super) fn pod_generate_name_with_index(job_name: &str, index: i32) -> String {
    let suffix = format!("-{index}-");
    if job_name.len() + suffix.len() > MAX_GENERATED_NAME_LENGTH {
        let keep = MAX_GENERATED_NAME_LENGTH.saturating_sub(suffix.len());
        let cut = (0..=keep.min(job_name.len()))
            .rev()
            .find(|at| job_name.is_char_boundary(*at))
            .unwrap_or(0);
        format!("{}{suffix}", &job_name[..cut])
    } else {
        format!("{job_name}{suffix}")
    }
}

/// The object at `path` below `value`, created where it is missing.
fn object_at<'a>(value: &'a mut Value, path: &[&str]) -> Option<&'a mut Map<String, Value>> {
    let mut current = value;
    for key in path {
        let entry = current.as_object_mut()?.entry(*key).or_insert(Value::Null);
        if entry.is_null() {
            *entry = json!({});
        }
        current = entry;
    }
    current.as_object_mut()
}

/// Gives every container of an indexed job's pod its index in `JOB_COMPLETION_INDEX`,
/// unless it sets that variable itself.
pub(super) fn add_completion_index_env(pod: &mut Value) {
    let variable = json!({
        "name": COMPLETION_INDEX_ENV,
        "valueFrom": {"fieldRef": {
            "fieldPath": format!("metadata.labels['{COMPLETION_INDEX_ANNOTATION}']"),
        }},
    });
    for list in ["initContainers", "containers"] {
        let Some(containers) = pod
            .pointer_mut(&format!("/spec/{list}"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for container in containers {
            let Some(container) = container.as_object_mut() else {
                continue;
            };
            let env = container.entry("env").or_insert(Value::Null);
            if env.is_null() {
                *env = json!([]);
            }
            if let Some(env) = env.as_array_mut()
                && !env.iter().any(|v| v["name"] == COMPLETION_INDEX_ENV)
            {
                env.push(variable.clone());
            }
        }
    }
}

/// Marks a pod as the one for `index`: annotation, label, hostname and name prefix, and
/// with `failure_counts` the counted and ignored failures of the index so far.
pub(super) fn set_completion_index(
    pod: &mut Value,
    job_name: &str,
    index: i32,
    failure_counts: Option<(i32, i32)>,
) {
    let text = index.to_string();
    if let Some(metadata) = object_at(pod, &["metadata"]) {
        metadata.insert(
            "generateName".into(),
            pod_generate_name_with_index(job_name, index).into(),
        );
    }
    if let Some(labels) = object_at(pod, &["metadata", "labels"]) {
        labels.insert(COMPLETION_INDEX_ANNOTATION.into(), text.clone().into());
    }
    if let Some(annotations) = object_at(pod, &["metadata", "annotations"]) {
        annotations.insert(COMPLETION_INDEX_ANNOTATION.into(), text.into());
        if let Some((counted, ignored)) = failure_counts {
            annotations.insert(
                INDEX_FAILURE_COUNT_ANNOTATION.into(),
                counted.to_string().into(),
            );
            if ignored > 0 {
                annotations.insert(
                    INDEX_IGNORED_FAILURE_COUNT_ANNOTATION.into(),
                    ignored.to_string().into(),
                );
            }
        }
    }
    if let Some(spec) = object_at(pod, &["spec"]) {
        spec.insert("hostname".into(), format!("{job_name}-{index}").into());
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::jiff::SignedDuration;
    use serde_json::json;

    use super::*;
    use crate::job::api::{Status, TRACKING_FINALIZER};
    use crate::job::decide::tally;
    use crate::job::tests::{at, index_phase_pods, index_phases, pod, spec, status};

    fn intervals(list: &[(i32, i32)]) -> Intervals {
        Intervals(list.to_vec())
    }

    #[test]
    fn intervals_print_as_the_status_writes_them() {
        for (list, want) in [
            (vec![], ""),
            (vec![(2, 2)], "2"),
            (vec![(0, 1)], "0,1"),
            (vec![(0, 0), (2, 5), (7, 8), (10, 10)], "0,2-5,7,8,10"),
        ] {
            assert_eq!(intervals(&list).to_string(), want);
            assert_eq!(Intervals::parse(want, 100), intervals(&list), "{want}");
        }
    }

    #[test]
    fn intervals_know_their_indexes() {
        for (name, list, index, want) in [
            ("empty", vec![], 4, false),
            ("before all", vec![(2, 4), (5, 7)], 1, false),
            ("after all", vec![(2, 4), (6, 8)], 9, false),
            ("in between", vec![(2, 4), (6, 8)], 5, false),
            ("in first", vec![(2, 4), (6, 8)], 2, true),
            ("in second", vec![(2, 4), (6, 8)], 8, true),
        ] {
            assert_eq!(intervals(&list).has(index), want, "{name}");
        }
    }

    #[test]
    fn succeeded_indexes_join_the_status_with_uncounted_pods() {
        struct Case {
            name: &'static str,
            previous: &'static str,
            pods: Vec<(Option<&'static str>, &'static str)>,
            completions: i32,
            want_status: Vec<(i32, i32)>,
            want: Vec<(i32, i32)>,
        }
        let s = |index: &'static str| (Some(index), "Succeeded");
        let cases = [
            Case {
                name: "one index",
                previous: "",
                pods: vec![s("1")],
                completions: 2,
                want_status: vec![],
                want: vec![(1, 1)],
            },
            Case {
                name: "two separate",
                previous: "",
                pods: vec![
                    (Some("2"), "Failed"),
                    s("5"),
                    s("5"),
                    (Some("10"), "Failed"),
                    s("10"),
                ],
                completions: 11,
                want_status: vec![],
                want: vec![(5, 5), (10, 10)],
            },
            Case {
                name: "two intervals",
                previous: "",
                pods: vec![
                    (Some("0"), "Running"),
                    (Some("1"), "Pending"),
                    s("2"),
                    s("3"),
                    s("5"),
                    s("6"),
                    s("7"),
                ],
                completions: 8,
                want_status: vec![],
                want: vec![(2, 3), (5, 7)],
            },
            Case {
                name: "one index and one interval",
                previous: "",
                pods: vec![
                    s("0"),
                    (Some("1"), "Failed"),
                    s("2"),
                    s("3"),
                    s("4"),
                    s("5"),
                    (None, "Succeeded"),
                    s("-2"),
                ],
                completions: 6,
                want_status: vec![],
                want: vec![(0, 0), (2, 5)],
            },
            Case {
                name: "out of range",
                previous: "",
                pods: vec![
                    s("0"),
                    s("1"),
                    s("2"),
                    (Some("3"), "Failed"),
                    s("4"),
                    s("5"),
                    (None, "Succeeded"),
                    s("-2"),
                ],
                completions: 5,
                want_status: vec![],
                want: vec![(0, 2), (4, 4)],
            },
            Case {
                name: "prev interval out of range",
                previous: "0-5,8-10",
                pods: vec![],
                completions: 8,
                want_status: vec![(0, 5)],
                want: vec![(0, 5)],
            },
            Case {
                name: "prev interval partially out of range",
                previous: "0-5,8-10",
                pods: vec![],
                completions: 10,
                want_status: vec![(0, 5), (8, 9)],
                want: vec![(0, 5), (8, 9)],
            },
            Case {
                name: "prev and new separate",
                previous: "0,4,5,10-12",
                pods: vec![s("2"), s("7"), s("8")],
                completions: 13,
                want_status: vec![(0, 0), (4, 5), (10, 12)],
                want: vec![(0, 0), (2, 2), (4, 5), (7, 8), (10, 12)],
            },
            Case {
                name: "prev between new",
                previous: "3,4,6",
                pods: vec![s("2"), s("7"), s("8")],
                completions: 9,
                want_status: vec![(3, 4), (6, 6)],
                want: vec![(2, 4), (6, 8)],
            },
            Case {
                name: "new between prev",
                previous: "2,7,8",
                pods: vec![s("3"), s("4"), s("6")],
                completions: 9,
                want_status: vec![(2, 2), (7, 8)],
                want: vec![(2, 4), (6, 8)],
            },
            Case {
                name: "new within prev",
                previous: "2-7",
                pods: vec![s("0"), s("3"), s("5"), s("9")],
                completions: 10,
                want_status: vec![(2, 7)],
                want: vec![(0, 0), (2, 7), (9, 9)],
            },
            Case {
                name: "corrupted interval",
                previous: "0,1-foo,bar",
                pods: vec![s("3")],
                completions: 4,
                want_status: vec![(0, 0)],
                want: vec![(0, 0), (3, 3)],
            },
        ];
        for case in cases {
            let mut pods = index_phase_pods(&case.pods);
            for pod in &mut pods {
                pod.metadata.finalizers = Some(vec![TRACKING_FINALIZER.into()]);
            }
            let status = status(json!({"completedIndexes": case.previous}));
            let (previous, all) = calculate_succeeded_indexes(&status, case.completions, &pods);
            assert_eq!(previous, intervals(&case.want_status), "{}", case.name);
            assert_eq!(all, intervals(&case.want), "{}", case.name);
        }
    }

    fn failed(uid: &str, index: &str, failures: &str) -> crate::job::tests::P {
        pod()
            .uid(uid)
            .index_failure_count(failures)
            .phase("Failed")
            .index(index)
            .tracking_finalizer()
    }

    #[test]
    fn an_index_fails_by_its_backoff_limit_or_a_fail_index_rule() {
        let per_index = |limit: i32| spec(json!({"completions": 2, "backoffLimitPerIndex": limit}));
        assert!(is_index_failed(
            &per_index(0),
            &failed("a", "0", "0").build()
        ));
        assert!(is_index_failed(
            &per_index(1),
            &failed("a", "1", "1").build()
        ));
        assert!(!is_index_failed(
            &per_index(1),
            &failed("a", "1", "0").build()
        ));
        let with_rule = spec(json!({
            "completions": 2,
            "backoffLimitPerIndex": 1,
            "podFailurePolicy": {"rules": [{
                "action": "FailIndex",
                "onExitCodes": {"operator": "In", "values": [3]},
            }]},
        }));
        assert!(is_index_failed(
            &with_rule,
            &failed("a", "0", "0").exited("main", 3).build()
        ));
        assert!(!is_index_failed(
            &with_rule,
            &failed("a", "0", "0").exited("main", 4).build()
        ));
    }

    #[test]
    fn failed_indexes_join_the_status_with_uncounted_pods() {
        let job = |limit: i32| spec(json!({"completions": 2, "backoffLimitPerIndex": limit}));
        struct Case {
            name: &'static str,
            limit: i32,
            previous: Option<&'static str>,
            pods: Vec<Pod>,
            want: Vec<(i32, i32)>,
        }
        let cases = [
            Case {
                name: "one new index failed",
                limit: 1,
                previous: None,
                pods: vec![failed("a", "0", "0").build(), failed("b", "1", "1").build()],
                want: vec![(1, 1)],
            },
            Case {
                name: "pod without finalizer is ignored",
                limit: 0,
                previous: None,
                pods: vec![
                    pod()
                        .index_failure_count("0")
                        .phase("Failed")
                        .index("0")
                        .build(),
                ],
                want: vec![],
            },
            Case {
                name: "pod outside completions is ignored",
                limit: 0,
                previous: None,
                pods: vec![failed("a", "3", "0").build()],
                want: vec![],
            },
            Case {
                name: "extend the failed indexes",
                limit: 0,
                previous: Some("0"),
                pods: vec![failed("a", "1", "0").build()],
                want: vec![(0, 1)],
            },
            Case {
                name: "prev failed indexes empty",
                limit: 0,
                previous: Some(""),
                pods: vec![failed("a", "1", "0").build()],
                want: vec![(1, 1)],
            },
            Case {
                name: "prev failed indexes outside the completions",
                limit: 0,
                previous: Some("9"),
                pods: vec![failed("a", "1", "0").build()],
                want: vec![(1, 1)],
            },
        ];
        for case in cases {
            let status = status(json!({"failedIndexes": case.previous}));
            assert_eq!(
                calculate_failed_indexes(&job(case.limit), &status, &case.pods),
                intervals(&case.want),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn the_last_failed_pod_of_a_pending_index_keeps_its_finalizer() {
        let now = at(1_000_000);
        struct Case {
            name: &'static str,
            completions: i32,
            limit: i32,
            pods: Vec<Pod>,
            expected_rm: Vec<&'static str>,
            want: Vec<&'static str>,
        }
        let cases = [
            Case {
                name: "failed pods of indexes that have not failed are kept",
                completions: 3,
                limit: 1,
                pods: vec![
                    failed("a", "0", "0").build(),
                    failed("b", "1", "1").build(),
                    failed("c", "2", "0").build(),
                ],
                expected_rm: vec![],
                want: vec!["a", "c"],
            },
            Case {
                name: "without finalizer the deletion has already started",
                completions: 2,
                limit: 0,
                pods: vec![
                    pod()
                        .uid("a")
                        .index_failure_count("0")
                        .phase("Failed")
                        .index("0")
                        .build(),
                ],
                expected_rm: vec![],
                want: vec![],
            },
            Case {
                name: "with the finalizer removal under way the deletion has already started",
                completions: 2,
                limit: 0,
                pods: vec![failed("a", "0", "0").build()],
                expected_rm: vec!["a"],
                want: vec![],
            },
            Case {
                name: "index outside of completions",
                completions: 2,
                limit: 0,
                pods: vec![failed("a", "4", "0").build()],
                expected_rm: vec![],
                want: vec![],
            },
            Case {
                name: "active index: already replaced",
                completions: 2,
                limit: 1,
                pods: vec![
                    failed("a1", "0", "0").build(),
                    failed("a2", "0", "1").phase("Running").build(),
                ],
                expected_rm: vec![],
                want: vec![],
            },
            Case {
                name: "succeeded index: already replaced",
                completions: 2,
                limit: 1,
                pods: vec![
                    failed("a1", "0", "0").build(),
                    failed("a2", "0", "1").phase("Succeeded").build(),
                ],
                expected_rm: vec![],
                want: vec![],
            },
            Case {
                name: "only the pod with the highest failure count is kept",
                completions: 2,
                limit: 4,
                pods: vec![
                    failed("a1", "0", "0").build(),
                    failed("a3", "0", "2").build(),
                    failed("a2", "0", "1").build(),
                ],
                expected_rm: vec![],
                want: vec!["a3"],
            },
            Case {
                name: "only the last failed pod is kept",
                completions: 2,
                limit: 4,
                pods: vec![
                    failed("a1", "0", "1")
                        .deleted_at(now - SignedDuration::from_secs(1))
                        .build(),
                    failed("a3", "0", "1").deleted_at(now).build(),
                    failed("a2", "0", "1")
                        .deleted_at(now - SignedDuration::from_secs(2))
                        .build(),
                ],
                expected_rm: vec![],
                want: vec!["a3"],
            },
        ];
        for case in cases {
            let spec = spec(json!({
                "completions": case.completions,
                "backoffLimitPerIndex": case.limit,
                "completionMode": "Indexed",
                "podReplacementPolicy": "TerminatingOrFailed",
            }));
            let status = Status::default();
            let expected = case
                .expected_rm
                .iter()
                .map(|uid| (*uid).to_owned())
                .collect();
            let mut tally = tally(&spec, &status, &case.pods, expected);
            tally.failed_indexes = Some(calculate_failed_indexes(&spec, &status, &case.pods));
            tally.succeeded_indexes =
                calculate_succeeded_indexes(&status, case.completions, &case.pods).1;
            let delayed = pods_with_delayed_deletion_per_index(&spec, &tally);
            let uids: Vec<&str> = delayed
                .values()
                .map(|pod| crate::job::api::uid(pod))
                .collect();
            assert_eq!(uids, case.want, "{}", case.name);
        }
    }

    #[test]
    fn a_replacement_takes_over_the_failure_counts() {
        let plain = spec(json!({}));
        assert_eq!(new_index_failure_counts(&plain, None), (0, 0));
        assert_eq!(
            new_index_failure_counts(&plain, Some(&failed("a", "0", "0").build())),
            (1, 0)
        );
        assert_eq!(
            new_index_failure_counts(&plain, Some(&failed("a", "0", "3").build())),
            (4, 0)
        );
        let ignoring = spec(json!({"podFailurePolicy": {"rules": [{
            "action": "Ignore",
            "onPodConditions": [{"type": "DisruptionTarget", "status": "True"}],
        }]}}));
        let disrupted = failed("a", "3", "3")
            .condition("DisruptionTarget", "True", None)
            .build();
        assert_eq!(
            new_index_failure_counts(&ignoring, Some(&disrupted)),
            (3, 1)
        );
    }

    #[test]
    fn pending_indexes_skip_active_succeeded_and_failed_ones() {
        struct Case {
            name: &'static str,
            count: usize,
            completions: i32,
            active: Vec<(Option<&'static str>, &'static str)>,
            succeeded: Vec<(i32, i32)>,
            failed: Option<Vec<(i32, i32)>>,
            want: Vec<i32>,
        }
        let cases = [
            Case {
                name: "cnt greater than completions",
                count: 5,
                completions: 3,
                active: vec![],
                succeeded: vec![],
                failed: None,
                want: vec![0, 1, 2],
            },
            Case {
                name: "cnt less than completions",
                count: 2,
                completions: 5,
                active: vec![],
                succeeded: vec![],
                failed: None,
                want: vec![0, 1],
            },
            Case {
                name: "first pods active",
                count: 3,
                completions: 10,
                active: vec![(Some("0"), "Running"), (Some("1"), "Pending")],
                succeeded: vec![],
                failed: None,
                want: vec![2, 3, 4],
            },
            Case {
                name: "last pods active or succeeded",
                count: 6,
                completions: 6,
                active: vec![(Some("6"), "Pending")],
                succeeded: vec![(4, 5)],
                failed: None,
                want: vec![0, 1, 2, 3],
            },
            Case {
                name: "mixed",
                count: 5,
                completions: 20,
                active: vec![
                    (Some("3"), "Pending"),
                    (Some("5"), "Running"),
                    (Some("8"), "Pending"),
                    (None, "Running"),
                    (Some("-3"), "Running"),
                ],
                succeeded: vec![(2, 4), (9, 9)],
                failed: None,
                want: vec![0, 1, 6, 7, 10],
            },
            Case {
                name: "with failed indexes",
                count: 5,
                completions: 20,
                active: vec![(Some("3"), "Pending"), (Some("9"), "Pending")],
                succeeded: vec![(1, 1), (5, 5), (9, 9)],
                failed: Some(vec![(2, 2), (6, 7)]),
                want: vec![0, 4, 8, 10, 11],
            },
        ];
        let spec = spec(json!({"completionMode": "Indexed", "completions": 1, "parallelism": 1}));
        for case in cases {
            let pods = index_phase_pods(&case.active);
            let tally = Tally {
                pods: &pods,
                active: pods.iter().collect(),
                succeeded_indexes: intervals(&case.succeeded),
                failed_indexes: case.failed.as_deref().map(intervals),
                ..Tally::default()
            };
            assert_eq!(
                first_pending_indexes(&spec, &tally, case.count, case.completions),
                case.want,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn terminating_pods_hold_their_index_when_only_failed_pods_are_replaced() {
        let pods = vec![
            pod().index("0").phase("Running").deleted_at(at(5)).build(),
            pod().index("1").phase("Running").build(),
        ];
        let tally = Tally {
            pods: &pods,
            active: vec![&pods[1]],
            ..Tally::default()
        };
        let failed_only =
            spec(json!({"completionMode": "Indexed", "podReplacementPolicy": "Failed"}));
        assert_eq!(first_pending_indexes(&failed_only, &tally, 2, 4), [2, 3]);
        let either = spec(json!({"completionMode": "Indexed"}));
        assert_eq!(first_pending_indexes(&either, &tally, 2, 4), [0, 2]);
    }

    #[test]
    fn repeated_missing_and_out_of_range_indexes_are_removed() {
        type Pods = Vec<(Option<&'static str>, &'static str)>;
        let cases: [(&str, Pods, Pods, Pods); 3] = [
            (
                "all unique",
                vec![
                    (None, "Pending"),
                    (Some("2"), "Pending"),
                    (Some("5"), "Running"),
                    (Some("6"), "Running"),
                ],
                vec![(None, "Pending"), (Some("6"), "Running")],
                vec![(Some("2"), "Pending"), (Some("5"), "Running")],
            ),
            (
                "all with index",
                vec![
                    (Some("5"), "Pending"),
                    (Some("0"), "Running"),
                    (Some("3"), "Pending"),
                    (Some("0"), "Running"),
                    (Some("3"), "Running"),
                    (Some("0"), "Pending"),
                    (Some("6"), "Running"),
                    (Some("6"), "Pending"),
                ],
                vec![
                    (Some("0"), "Pending"),
                    (Some("0"), "Running"),
                    (Some("3"), "Pending"),
                    (Some("6"), "Running"),
                    (Some("6"), "Pending"),
                ],
                vec![
                    (Some("0"), "Running"),
                    (Some("3"), "Running"),
                    (Some("5"), "Pending"),
                ],
            ),
            (
                "mixed",
                vec![
                    (None, "Pending"),
                    (Some("invalid"), "Running"),
                    (Some("-2"), "Running"),
                    (Some("0"), "Pending"),
                    (Some("1"), "Pending"),
                    (Some("1"), "Pending"),
                    (Some("1"), "Running"),
                ],
                vec![
                    (None, "Pending"),
                    (Some("invalid"), "Running"),
                    (Some("-2"), "Running"),
                    (Some("1"), "Pending"),
                    (Some("1"), "Pending"),
                ],
                vec![(Some("0"), "Pending"), (Some("1"), "Running")],
            ),
        ];
        let owned = |pods: &Pods| -> Vec<(Option<String>, String)> {
            pods.iter()
                .map(|(index, phase)| (index.map(str::to_owned), (*phase).to_owned()))
                .collect()
        };
        for (name, pods, want_remove, want_keep) in cases {
            let pods = index_phase_pods(&pods);
            let (remove, keep) = split_duplicated_indexes(pods.iter().collect(), 6);
            assert_eq!(index_phases(&remove), owned(&want_remove), "{name}");
            assert_eq!(index_phases(&keep), owned(&want_keep), "{name}");
        }
    }

    #[test]
    fn generated_names_carry_the_index_and_fit() {
        let long = "hhhhhooooo".repeat(7);
        for (job, want) in [
            ("indexed-job", "indexed-job-1-".to_owned()),
            (long.as_str(), format!("{}-1-", &long[..55])),
            (&long[..57], format!("{}-1-", &long[..55])),
        ] {
            assert_eq!(pod_generate_name_with_index(job, 1), want);
        }
    }

    #[test]
    fn a_failure_count_that_is_no_count_reads_as_zero() {
        assert_eq!(index_failure_count(&pod().build()), 0);
        for (value, want) in [
            ("2", 2),
            ("2147483647", i32::MAX),
            ("2147483648", 0),
            ("-1", 0),
            ("xyz", 0),
        ] {
            let pod = pod().index_failure_count(value).build();
            assert_eq!(index_failure_count(&pod), want, "{value}");
        }
    }

    #[test]
    fn a_pod_of_an_index_carries_it_everywhere() {
        let mut pod = json!({
            "metadata": {"generateName": "job-", "labels": {"app": "x"}},
            "spec": {
                "initContainers": [{"name": "init"}],
                "containers": [
                    {"name": "a", "env": [{"name": "OTHER", "value": "1"}]},
                    {"name": "b", "env": [{"name": "JOB_COMPLETION_INDEX", "value": "mine"}]},
                ],
            },
        });
        add_completion_index_env(&mut pod);
        set_completion_index(&mut pod, "job", 3, Some((2, 1)));
        let variable = json!({
            "name": "JOB_COMPLETION_INDEX",
            "valueFrom": {"fieldRef": {
                "fieldPath": "metadata.labels['batch.kubernetes.io/job-completion-index']",
            }},
        });
        assert_eq!(
            pod,
            json!({
                "metadata": {
                    "generateName": "job-3-",
                    "labels": {"app": "x", "batch.kubernetes.io/job-completion-index": "3"},
                    "annotations": {
                        "batch.kubernetes.io/job-completion-index": "3",
                        "batch.kubernetes.io/job-index-failure-count": "2",
                        "batch.kubernetes.io/job-index-ignored-failure-count": "1",
                    },
                },
                "spec": {
                    "hostname": "job-3",
                    "initContainers": [{"name": "init", "env": [variable]}],
                    "containers": [
                        {"name": "a", "env": [{"name": "OTHER", "value": "1"}, variable]},
                        {"name": "b", "env": [{"name": "JOB_COMPLETION_INDEX", "value": "mine"}]},
                    ],
                },
            })
        );
        let mut first = json!({"metadata": {}, "spec": {}});
        set_completion_index(&mut first, "job", 0, Some((0, 0)));
        assert_eq!(
            first["metadata"]["annotations"],
            json!({
                "batch.kubernetes.io/job-completion-index": "0",
                "batch.kubernetes.io/job-index-failure-count": "0",
            })
        );
    }
}
