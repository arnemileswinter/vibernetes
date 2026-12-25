//! The parts of a Job and of its pods the controller reads and writes.

use k8s_openapi::api::batch::v1::{PodFailurePolicy, SuccessPolicy};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time};
use k8s_openapi::jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::framework::pod_phase;

pub(super) const TRACKING_FINALIZER: &str = "batch.kubernetes.io/job-tracking";
/// The `spec.managedBy` value that names this controller.
const CONTROLLER_NAME: &str = "kubernetes.io/job-controller";

pub(super) const COMPLETE: &str = "Complete";
pub(super) const FAILED: &str = "Failed";
pub(super) const SUSPENDED: &str = "Suspended";
pub(super) const FAILURE_TARGET: &str = "FailureTarget";
pub(super) const SUCCESS_CRITERIA_MET: &str = "SuccessCriteriaMet";

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's signature")]
const fn is_zero(n: &i32) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Spec {
    pub parallelism: Option<i32>,
    pub completions: Option<i32>,
    pub active_deadline_seconds: Option<i64>,
    pub pod_failure_policy: Option<PodFailurePolicy>,
    pub success_policy: Option<SuccessPolicy>,
    pub backoff_limit: Option<i32>,
    pub backoff_limit_per_index: Option<i32>,
    pub max_failed_indexes: Option<i32>,
    pub selector: Option<LabelSelector>,
    pub suspend: Option<bool>,
    pub completion_mode: Option<String>,
    pub pod_replacement_policy: Option<String>,
    pub managed_by: Option<String>,
    #[serde(default)]
    pub template: Value,
}

impl Spec {
    pub(super) fn parallelism(&self) -> i32 {
        self.parallelism.unwrap_or(1)
    }

    /// `None` for a job that is complete as soon as one pod succeeds.
    pub(super) fn completions(&self) -> Option<i32> {
        match (self.completions, self.parallelism) {
            (None, None) => Some(1),
            (completions, _) => completions,
        }
    }

    pub(super) fn backoff_limit(&self) -> i32 {
        self.backoff_limit
            .unwrap_or(if self.backoff_limit_per_index.is_some() {
                i32::MAX
            } else {
                6
            })
    }

    pub(super) fn is_indexed(&self) -> bool {
        self.completion_mode.as_deref() == Some("Indexed")
    }

    pub(super) fn has_unknown_completion_mode(&self) -> bool {
        !matches!(
            self.completion_mode.as_deref(),
            None | Some("NonIndexed" | "Indexed")
        )
    }

    pub(super) fn suspended(&self) -> bool {
        self.suspend == Some(true)
    }

    /// Whether a terminating pod is replaced only once it has failed.
    pub(super) fn only_replace_failed_pods(&self) -> bool {
        self.pod_replacement_policy
            .as_deref()
            .map_or(self.pod_failure_policy.is_some(), |policy| {
                policy == "Failed"
            })
    }

    /// Whether the job is left to another controller.
    pub(super) fn managed_externally(&self) -> bool {
        self.managed_by
            .as_deref()
            .is_some_and(|name| name != CONTROLLER_NAME)
    }

    pub(super) fn restart_policy(&self) -> &str {
        self.template
            .pointer("/spec/restartPolicy")
            .and_then(Value::as_str)
            .unwrap_or("Always")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Condition {
    #[serde(rename = "type")]
    pub type_: String,
    pub status: String,
    #[serde(default)]
    pub last_probe_time: Option<Time>,
    #[serde(default)]
    pub last_transition_time: Option<Time>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub reason: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub message: String,
}

impl Condition {
    pub(super) fn new(
        type_: &str,
        status: &str,
        reason: &str,
        message: &str,
        now: Timestamp,
    ) -> Self {
        Self {
            type_: type_.into(),
            status: status.into(),
            last_probe_time: Some(Time(now)),
            last_transition_time: Some(Time(now)),
            reason: reason.into(),
            message: message.into(),
        }
    }

    pub(super) fn is_true(&self, type_: &str) -> bool {
        self.type_ == type_ && self.status == "True"
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Uncounted {
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub succeeded: Vec<String>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Status {
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub conditions: Vec<Condition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Time>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_time: Option<Time>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_zero"
    )]
    pub active: i32,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_zero"
    )]
    pub succeeded: i32,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "is_zero"
    )]
    pub failed: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminating: Option<i32>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub completed_indexes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_indexes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncounted_terminated_pods: Option<Uncounted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<i32>,
}

impl Status {
    pub(super) fn condition(&self, type_: &str) -> Option<&Condition> {
        self.conditions
            .iter()
            .find(|condition| condition.type_ == type_)
    }

    pub(super) fn true_condition(&self, type_: &str) -> Option<&Condition> {
        self.condition(type_)
            .filter(|condition| condition.status == "True")
    }

    pub(super) fn is_finished(&self) -> bool {
        self.conditions
            .iter()
            .any(|condition| condition.is_true(COMPLETE) || condition.is_true(FAILED))
    }
}

/// What the event handlers read of a job: everything but the pod template.
#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Brief {
    #[serde(default)]
    pub spec: BriefSpec,
    #[serde(default)]
    pub status: Status,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BriefSpec {
    pub selector: Option<LabelSelector>,
    pub active_deadline_seconds: Option<i64>,
    pub managed_by: Option<String>,
}

impl BriefSpec {
    pub(super) fn managed_externally(&self) -> bool {
        self.managed_by
            .as_deref()
            .is_some_and(|name| name != CONTROLLER_NAME)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(super) struct Job {
    #[serde(default)]
    pub spec: Spec,
    #[serde(default)]
    pub status: Status,
}

pub(super) fn uid(pod: &Pod) -> &str {
    pod.metadata.uid.as_deref().unwrap_or_default()
}

pub(super) fn name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

pub(super) fn annotation<'a>(pod: &'a Pod, key: &str) -> Option<&'a str> {
    pod.metadata
        .annotations
        .as_ref()?
        .get(key)
        .map(String::as_str)
}

pub(super) fn has_tracking_finalizer(pod: &Pod) -> bool {
    pod.metadata
        .finalizers
        .iter()
        .flatten()
        .any(|finalizer| finalizer == TRACKING_FINALIZER)
}

/// A pod that has failed, or that is being deleted and so will never succeed: an orphan
/// may never get to report a phase.
pub(super) fn is_pod_failed(pod: &Pod, spec: &Spec) -> bool {
    if pod_phase(pod) == "Failed" {
        return true;
    }
    if spec.only_replace_failed_pods() {
        return false;
    }
    pod.metadata.deletion_timestamp.is_some() && pod_phase(pod) != "Succeeded"
}

/// Gives a pod that is about to be created the finalizer that keeps it until it is counted.
pub(super) fn add_tracking_finalizer(pod: &mut Value) {
    let Some(metadata) = pod.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let finalizers = metadata.entry("finalizers").or_insert(Value::Null);
    if finalizers.is_null() {
        *finalizers = json!([]);
    }
    if let Some(finalizers) = finalizers.as_array_mut()
        && !finalizers
            .iter()
            .any(|present| present == TRACKING_FINALIZER)
    {
        finalizers.push(TRACKING_FINALIZER.into());
    }
}
