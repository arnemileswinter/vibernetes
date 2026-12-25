//! `spec.podFailurePolicy`: what a failed pod means for its job.

use k8s_openapi::api::batch::v1::{
    PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement,
    PodFailurePolicyOnPodConditionsPattern,
};
use k8s_openapi::api::core::v1::{ContainerStatus, Pod, PodCondition};

use super::api::name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Ignore,
    FailIndex,
    Count,
    FailJob,
}

impl Action {
    fn parse(action: &str) -> Option<Self> {
        match action {
            "Ignore" => Some(Self::Ignore),
            "FailIndex" => Some(Self::FailIndex),
            "Count" => Some(Self::Count),
            "FailJob" => Some(Self::FailJob),
            _ => None,
        }
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "Ignore",
            Self::FailIndex => "FailIndex",
            Self::Count => "Count",
            Self::FailJob => "FailJob",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Match {
    /// Set when the pod matched a `FailJob` rule.
    pub fail_job_message: Option<String>,
    /// Whether the failure counts towards the backoff limits; not so for `Ignore`.
    pub count_failed: bool,
    pub action: Option<Action>,
}

impl Match {
    const fn of(action: Action) -> Self {
        Self {
            fail_job_message: None,
            count_failed: !matches!(action, Action::Ignore),
            action: Some(action),
        }
    }
}

/// Matches a failed pod against the rules in order; the first rule that applies decides.
pub(super) fn match_pod_failure_policy(policy: Option<&PodFailurePolicy>, pod: &Pod) -> Match {
    let unmatched = Match {
        fail_job_message: None,
        count_failed: true,
        action: None,
    };
    let Some(policy) = policy else {
        return unmatched;
    };
    let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
    for (index, rule) in policy.rules.iter().enumerate() {
        let message = if let Some(requirement) = &rule.on_exit_codes {
            let Some((container, exit_code)) = match_on_exit_codes(pod, requirement) else {
                continue;
            };
            format!(
                "Container {} for pod {namespace}/{} failed with exit code {exit_code} matching {} rule at index {index}",
                container.name,
                name(pod),
                rule.action,
            )
        } else if let Some(patterns) = &rule.on_pod_conditions {
            let Some(condition) = match_on_pod_conditions(pod, patterns) else {
                continue;
            };
            format!(
                "Pod {namespace}/{} has condition {} matching {} rule at index {index}",
                name(pod),
                condition.type_,
                rule.action,
            )
        } else {
            continue;
        };
        match Action::parse(&rule.action) {
            Some(Action::FailJob) => {
                return Match {
                    fail_job_message: Some(message),
                    ..Match::of(Action::FailJob)
                };
            }
            Some(action) => return Match::of(action),
            None => {}
        }
    }
    unmatched
}

fn match_on_exit_codes<'a>(
    pod: &'a Pod,
    requirement: &PodFailurePolicyOnExitCodesRequirement,
) -> Option<(&'a ContainerStatus, i32)> {
    let status = pod.status.as_ref()?;
    [&status.container_statuses, &status.init_container_statuses]
        .into_iter()
        .find_map(|statuses| matching_container(statuses.as_deref()?, requirement))
}

fn matching_container<'a>(
    statuses: &'a [ContainerStatus],
    requirement: &PodFailurePolicyOnExitCodesRequirement,
) -> Option<(&'a ContainerStatus, i32)> {
    statuses.iter().find_map(|status| {
        // A container that is still terminating has no exit code yet.
        let exit_code = status.state.as_ref()?.terminated.as_ref()?.exit_code;
        let named = requirement
            .container_name
            .as_ref()
            .is_none_or(|name| *name == status.name);
        let listed = requirement.values.contains(&exit_code);
        let matches = match requirement.operator.as_str() {
            "In" => listed,
            "NotIn" => !listed,
            _ => false,
        };
        (named && exit_code != 0 && matches).then_some((status, exit_code))
    })
}

fn match_on_pod_conditions<'a>(
    pod: &'a Pod,
    patterns: &[PodFailurePolicyOnPodConditionsPattern],
) -> Option<&'a PodCondition> {
    pod.status
        .as_ref()?
        .conditions
        .as_ref()?
        .iter()
        .find(|condition| {
            patterns.iter().any(|pattern| {
                condition.type_ == pattern.type_
                    && condition.status == pattern.status.as_deref().unwrap_or("True")
            })
        })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::job::tests::pod;

    fn policy(rules: &Value) -> PodFailurePolicy {
        serde_json::from_value(json!({"rules": rules})).unwrap()
    }

    fn exit_codes(action: &str, operator: &str, values: &[i32]) -> Value {
        json!({"action": action, "onExitCodes": {"operator": operator, "values": values}})
    }

    fn conditions(action: &str, status: &str) -> Value {
        json!({
            "action": action,
            "onPodConditions": [{"type": "DisruptionTarget", "status": status}],
        })
    }

    fn no_match() -> Match {
        Match {
            fail_job_message: None,
            count_failed: true,
            action: None,
        }
    }

    fn fail_job(message: &str) -> Match {
        Match {
            fail_job_message: Some(message.into()),
            count_failed: true,
            action: Some(Action::FailJob),
        }
    }

    fn failed() -> crate::job::tests::P {
        pod().phase("Failed")
    }

    #[test]
    fn exit_code_rules() {
        let main = |code: i32| failed().exited("main-container", code).build();
        let cases = [
            (
                "unknown action is skipped",
                json!([
                    exit_codes("UnknownAction", "In", &[1, 2]),
                    exit_codes("FailJob", "In", &[2, 3]),
                ]),
                main(2),
                fail_job(
                    "Container main-container for pod default/mypod failed with exit code 2 matching FailJob rule at index 1",
                ),
            ),
            (
                "unknown operator is skipped",
                json!([
                    exit_codes("FailJob", "UnknownOperator", &[1, 2]),
                    exit_codes("FailJob", "In", &[2, 3]),
                ]),
                main(2),
                fail_job(
                    "Container main-container for pod default/mypod failed with exit code 2 matching FailJob rule at index 1",
                ),
            ),
            ("no rules", json!([]), main(2), no_match()),
            (
                "ignore",
                json!([exit_codes("Ignore", "In", &[1, 2, 3])]),
                main(2),
                Match::of(Action::Ignore),
            ),
            (
                "ignore on negative exit codes",
                json!([exit_codes("Ignore", "In", &[-1073741676, -1073741510])]),
                main(-1_073_741_510),
                Match::of(Action::Ignore),
            ),
            (
                "fail job",
                json!([exit_codes("FailJob", "In", &[1, 2, 3])]),
                main(2),
                fail_job(
                    "Container main-container for pod default/mypod failed with exit code 2 matching FailJob rule at index 0",
                ),
            ),
            (
                "successful containers are skipped",
                json!([exit_codes("FailJob", "NotIn", &[111])]),
                failed()
                    .init_exited("init-container", 0)
                    .exited("main-container", 111)
                    .exited("suppport-container", 0)
                    .build(),
                no_match(),
            ),
            (
                "fail index",
                json!([exit_codes("FailIndex", "In", &[1, 2, 3])]),
                main(2),
                Match::of(Action::FailIndex),
            ),
            (
                "NotIn with value 0",
                json!([exit_codes("FailJob", "NotIn", &[0])]),
                failed()
                    .exited("main-container", 1)
                    .exited("suppport-container", 0)
                    .build(),
                fail_job(
                    "Container main-container for pod default/mypod failed with exit code 1 matching FailJob rule at index 0",
                ),
            ),
            (
                "second fail job rule",
                json!([
                    exit_codes("Count", "In", &[1, 2, 3]),
                    exit_codes("FailJob", "In", &[4, 5, 6]),
                ]),
                main(6),
                fail_job(
                    "Container main-container for pod default/mypod failed with exit code 6 matching FailJob rule at index 1",
                ),
            ),
            (
                "count",
                json!([exit_codes("Count", "In", &[1, 2, 3])]),
                main(2),
                Match::of(Action::Count),
            ),
            (
                "init containers are looked at after the others",
                json!([
                    exit_codes("Ignore", "In", &[5]),
                    exit_codes("FailJob", "In", &[7])
                ]),
                failed()
                    .init_exited("init", 7)
                    .exited("main-container", 5)
                    .build(),
                Match::of(Action::Ignore),
            ),
            (
                "no rule matched",
                json!([
                    exit_codes("Ignore", "In", &[8]),
                    conditions("Count", "True")
                ]),
                main(32),
                no_match(),
            ),
        ];
        for (name, rules, pod, want) in cases {
            assert_eq!(
                match_pod_failure_policy(Some(&policy(&rules)), &pod),
                want,
                "{name}"
            );
        }
    }

    #[test]
    fn a_rule_may_name_the_container() {
        let rules = json!([{
            "action": "Ignore",
            "onExitCodes": {"containerName": "main", "operator": "In", "values": [2]},
        }]);
        let other = failed().exited("other", 2).build();
        assert_eq!(
            match_pod_failure_policy(Some(&policy(&rules)), &other),
            no_match()
        );
        let named = failed().exited("other", 3).exited("main", 2).build();
        assert_eq!(
            match_pod_failure_policy(Some(&policy(&rules)), &named),
            Match::of(Action::Ignore)
        );
    }

    #[test]
    fn pod_condition_rules() {
        let disrupted = |status: &str| {
            failed()
                .condition("PodScheduled", "True", None)
                .condition("DisruptionTarget", status, None)
                .build()
        };
        let cases = [
            (
                "unknown action is skipped",
                json!([
                    conditions("UnknownAction", "True"),
                    conditions("FailJob", "True")
                ]),
                disrupted("True"),
                fail_job(
                    "Pod default/mypod has condition DisruptionTarget matching FailJob rule at index 1",
                ),
            ),
            (
                "fail index",
                json!([conditions("FailIndex", "True")]),
                disrupted("True"),
                Match::of(Action::FailIndex),
            ),
            (
                "ignore",
                json!([conditions("Ignore", "True")]),
                disrupted("True"),
                Match::of(Action::Ignore),
            ),
            (
                "ignore by status False",
                json!([conditions("Ignore", "False")]),
                disrupted("False"),
                Match::of(Action::Ignore),
            ),
            (
                "ignore by status Unknown",
                json!([conditions("Ignore", "Unknown")]),
                disrupted("Unknown"),
                Match::of(Action::Ignore),
            ),
            (
                "pattern False, condition True",
                json!([conditions("Ignore", "False")]),
                disrupted("True"),
                no_match(),
            ),
            (
                "pattern True, condition False",
                json!([conditions("Ignore", "True")]),
                disrupted("False"),
                no_match(),
            ),
            (
                "a pattern without status wants True",
                json!([{"action": "Ignore", "onPodConditions": [{"type": "DisruptionTarget"}]}]),
                disrupted("False"),
                no_match(),
            ),
            (
                "fail job",
                json!([conditions("FailJob", "True")]),
                disrupted("True"),
                fail_job(
                    "Pod default/mypod has condition DisruptionTarget matching FailJob rule at index 0",
                ),
            ),
            (
                "count",
                json!([conditions("Count", "True")]),
                disrupted("True"),
                Match::of(Action::Count),
            ),
        ];
        for (name, rules, pod, want) in cases {
            assert_eq!(
                match_pod_failure_policy(Some(&policy(&rules)), &pod),
                want,
                "{name}"
            );
        }
        assert_eq!(
            match_pod_failure_policy(None, &disrupted("True")),
            no_match()
        );
    }
}
