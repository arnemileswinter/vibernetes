use std::time::Duration;

use k8s_openapi::api::core::v1::{
    ContainerState, ContainerStateTerminated, ContainerStatus, PodCondition, PodStatus,
};
use serde_json::{Value, json};

use super::*;
use crate::framework::testing::{Harness, metric, pod_template};

pub(super) fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).unwrap()
}

pub(super) fn spec(spec: Value) -> Spec {
    serde_json::from_value(spec).unwrap()
}

pub(super) fn status(status: Value) -> Status {
    serde_json::from_value(status).unwrap()
}

/// A pod under construction.
pub(super) struct P(Pod);

pub(super) fn pod() -> P {
    let mut pod = Pod::default();
    pod.metadata.namespace = Some("default".into());
    pod.metadata.name = Some("mypod".into());
    pod.status = Some(PodStatus::default());
    P(pod)
}

impl P {
    pub(super) fn uid(mut self, uid: &str) -> Self {
        self.0.metadata.uid = Some(uid.into());
        self.0.metadata.name = Some(uid.into());
        self
    }

    pub(super) fn phase(mut self, phase: &str) -> Self {
        self.status().phase = Some(phase.into());
        self
    }

    fn status(&mut self) -> &mut PodStatus {
        self.0.status.get_or_insert_default()
    }

    fn annotate(mut self, key: &str, value: &str) -> Self {
        self.0
            .metadata
            .annotations
            .get_or_insert_default()
            .insert(key.into(), value.into());
        self
    }

    pub(super) fn index(self, index: &str) -> Self {
        self.annotate(indexed::COMPLETION_INDEX_ANNOTATION, index)
    }

    pub(super) fn index_failure_count(self, count: &str) -> Self {
        self.annotate(indexed::INDEX_FAILURE_COUNT_ANNOTATION, count)
    }

    pub(super) fn index_ignored_failure_count(self, count: &str) -> Self {
        self.annotate(indexed::INDEX_IGNORED_FAILURE_COUNT_ANNOTATION, count)
    }

    pub(super) fn tracking_finalizer(mut self) -> Self {
        self.0
            .metadata
            .finalizers
            .get_or_insert_default()
            .push(TRACKING_FINALIZER.into());
        self
    }

    pub(super) fn deleted_at(mut self, time: Timestamp) -> Self {
        self.0.metadata.deletion_timestamp = Some(Time(time));
        self
    }

    pub(super) fn grace(mut self, seconds: i64) -> Self {
        self.0.metadata.deletion_grace_period_seconds = Some(seconds);
        self
    }

    pub(super) fn created_at(mut self, time: Timestamp) -> Self {
        self.0.metadata.creation_timestamp = Some(Time(time));
        self
    }

    pub(super) fn condition(mut self, type_: &str, status: &str, since: Option<Timestamp>) -> Self {
        self.status()
            .conditions
            .get_or_insert_default()
            .push(PodCondition {
                type_: type_.into(),
                status: status.into(),
                last_transition_time: since.map(Time),
                ..PodCondition::default()
            });
        self
    }

    pub(super) fn ready(self) -> Self {
        self.condition("Ready", "True", None)
    }

    fn container_status(
        name: &str,
        terminated: Option<(i32, Option<Timestamp>)>,
        restarts: i32,
    ) -> ContainerStatus {
        ContainerStatus {
            name: name.into(),
            restart_count: restarts,
            state: Some(ContainerState {
                terminated: terminated.map(|(exit_code, finished_at)| ContainerStateTerminated {
                    exit_code,
                    finished_at: finished_at.map(Time),
                    ..ContainerStateTerminated::default()
                }),
                ..ContainerState::default()
            }),
            ..ContainerStatus::default()
        }
    }

    /// A container that ended with `exit_code`.
    pub(super) fn exited(mut self, name: &str, exit_code: i32) -> Self {
        self.status()
            .container_statuses
            .get_or_insert_default()
            .push(Self::container_status(name, Some((exit_code, None)), 0));
        self
    }

    pub(super) fn init_exited(mut self, name: &str, exit_code: i32) -> Self {
        self.status()
            .init_container_statuses
            .get_or_insert_default()
            .push(Self::container_status(name, Some((exit_code, None)), 0));
        self
    }

    /// A container that ended at `time`, or one that still runs.
    pub(super) fn container(mut self, name: &str, finished_at: Option<Timestamp>) -> Self {
        let terminated = finished_at.map(|time| (0, Some(time)));
        self.status()
            .container_statuses
            .get_or_insert_default()
            .push(Self::container_status(name, terminated, 0));
        self
    }

    pub(super) fn restarts(mut self, restarts: i32) -> Self {
        self.status()
            .container_statuses
            .get_or_insert_default()
            .push(Self::container_status("main", None, restarts));
        self
    }

    pub(super) fn build(self) -> Pod {
        self.0
    }
}

/// Pods with the given completion index annotation (`None` for none) and phase.
pub(super) fn index_phase_pods(pods: &[(Option<&str>, &str)]) -> Vec<Pod> {
    pods.iter()
        .map(|(index, phase)| {
            let pod = pod().phase(phase);
            match index {
                Some(index) => pod.index(index),
                None => pod,
            }
            .build()
        })
        .collect()
}

pub(super) fn index_phases(pods: &[&Pod]) -> Vec<(Option<String>, String)> {
    pods.iter()
        .map(|pod| {
            (
                api::annotation(pod, indexed::COMPLETION_INDEX_ANNOTATION).map(str::to_owned),
                crate::framework::pod_phase(pod).to_owned(),
            )
        })
        .collect()
}

const NS: &str = "ns";

fn job(name: &str, spec: &Value) -> Value {
    let labels = json!({"job-name": name});
    let mut template = pod_template(&labels);
    template["spec"]["restartPolicy"] = "Never".into();
    let mut body = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "namespace": NS},
        "spec": {"selector": {"matchLabels": labels}, "template": template},
    });
    for (field, value) in spec.as_object().unwrap() {
        body["spec"][field] = value.clone();
    }
    body
}

fn start() -> Harness {
    let mut h = Harness::new();
    let controller = JobController::new(&h.ctx);
    h.start(controller.orphan_pods());
    h.start(controller);
    h
}

async fn create(h: &Harness, name: &str, spec: Value) {
    h.create(&JOBS, NS, &job(name, &spec)).await;
    h.settle().await;
}

async fn tick(h: &Harness, seconds: u64) {
    h.advance(Duration::from_secs(seconds)).await;
}

async fn job_status(h: &Harness, name: &str) -> Value {
    h.get::<Value>(&JOBS, NS, name).await["status"].clone()
}

fn n(status: &Value, field: &str) -> i64 {
    status[field].as_i64().unwrap_or_default()
}

/// `(type, status, reason)` of each condition, in order.
fn conditions(status: &Value) -> Vec<(String, String, String)> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    status["conditions"]
        .as_array()
        .map(|conditions| {
            conditions
                .iter()
                .map(|c| (text(&c["type"]), text(&c["status"]), text(&c["reason"])))
                .collect()
        })
        .unwrap_or_default()
}

fn finished_as(type_: &str, reason: &str) -> Vec<(String, String, String)> {
    let target = if type_ == api::COMPLETE {
        api::SUCCESS_CRITERIA_MET
    } else {
        api::FAILURE_TARGET
    };
    vec![
        (target.into(), "True".into(), reason.into()),
        (type_.into(), "True".into(), reason.into()),
    ]
}

async fn pods(h: &Harness) -> Vec<Pod> {
    h.list_as(&PODS, NS).await
}

fn tracked(pod: &Pod) -> bool {
    pod.metadata
        .finalizers
        .iter()
        .flatten()
        .any(|finalizer| finalizer == api::TRACKING_FINALIZER)
}

fn phase(pod: &Pod) -> &str {
    pod.status
        .as_ref()
        .and_then(|status| status.phase.as_deref())
        .unwrap_or_default()
}

fn annotated_index(pod: &Pod) -> Option<&str> {
    pod.metadata
        .annotations
        .as_ref()?
        .get(indexed::COMPLETION_INDEX_ANNOTATION)
        .map(String::as_str)
}

/// Names of the pods that neither finished nor are being deleted.
async fn active(h: &Harness) -> Vec<String> {
    pods(h)
        .await
        .iter()
        .filter(|pod| {
            !matches!(phase(pod), "Succeeded" | "Failed")
                && pod.metadata.deletion_timestamp.is_none()
        })
        .filter_map(|pod| pod.metadata.name.clone())
        .collect()
}

/// The name of the active pod with completion index `index`.
async fn active_at(h: &Harness, index: &str) -> String {
    pods(h)
        .await
        .iter()
        .find(|pod| {
            annotated_index(pod) == Some(index) && !matches!(phase(pod), "Succeeded" | "Failed")
        })
        .and_then(|pod| pod.metadata.name.clone())
        .unwrap_or_else(|| panic!("no active pod with index {index}"))
}

async fn finish_all(h: &Harness, phase: &str) {
    for name in active(h).await {
        h.finish_pod(NS, &name, phase).await;
    }
}

async fn exit(h: &Harness, name: &str, code: i32) {
    let now = Time(h.now());
    let patch = json!({"status": {
        "phase": "Failed",
        "conditions": [{"type": "Ready", "status": "False", "lastTransitionTime": now}],
        "containerStatuses": [{
            "name": "main", "image": "registry.example/app:1", "imageID": "", "ready": false,
            "restartCount": 0,
            "state": {"terminated": {"exitCode": code, "finishedAt": now}},
        }],
    }});
    h.patch(&PODS, NS, name, &patch).await;
}

fn has_event(events: &[(String, String)], reason: &str, message: &str) -> bool {
    events.iter().any(|(r, m)| r == reason && m == message)
}

#[tokio::test(start_paused = true)]
async fn a_job_runs_its_pods_to_completion() {
    let h = start();
    create(&h, "work", json!({"parallelism": 2, "completions": 3})).await;

    let created = pods(&h).await;
    assert_eq!(created.len(), 2);
    for pod in &created {
        assert!(tracked(pod));
        assert!(pod.metadata.name.as_deref().unwrap().starts_with("work-"));
        let owner = &pod.metadata.owner_references.as_ref().unwrap()[0];
        assert_eq!((owner.kind.as_str(), owner.name.as_str()), ("Job", "work"));
        assert_eq!(owner.controller, Some(true));
        assert_eq!(annotated_index(pod), None);
    }
    let status = job_status(&h, "work").await;
    assert_eq!((n(&status, "active"), n(&status, "ready")), (2, 0));
    assert_eq!(status["ready"], 0);
    assert_eq!(status["terminating"], 0);
    assert!(status["startTime"].is_string());
    assert_eq!(status["uncountedTerminatedPods"], json!({}));

    h.run_pending_pods(NS).await;
    tick(&h, 2).await;
    assert_eq!(job_status(&h, "work").await["ready"], 2);

    finish_all(&h, "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "work").await;
    assert_eq!((n(&status, "succeeded"), n(&status, "active")), (2, 1));
    assert_eq!(status["uncountedTerminatedPods"], json!({}));
    assert!(conditions(&status).is_empty());
    let all = pods(&h).await;
    assert_eq!(all.len(), 3, "one more pod for the third completion");
    assert_eq!(all.iter().filter(|pod| tracked(pod)).count(), 1);

    finish_all(&h, "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "work").await;
    assert_eq!(
        conditions(&status),
        finished_as("Complete", "CompletionsReached")
    );
    assert_eq!(
        status["conditions"][1]["message"],
        "Reached expected number of succeeded pods"
    );
    assert_eq!((n(&status, "succeeded"), n(&status, "active")), (3, 0));
    assert!(status["completionTime"].is_string());
    let all = pods(&h).await;
    assert_eq!(all.len(), 3);
    assert!(!all.iter().any(tracked));
    assert!(has_event(&h.events().await, "Completed", "Job completed"));

    // A finished job is left alone.
    h.patch(
        &JOBS,
        NS,
        "work",
        &json!({"metadata": {"labels": {"touched": "yes"}}}),
    )
    .await;
    tick(&h, 2).await;
    assert_eq!(pods(&h).await.len(), 3);
    assert_eq!(job_status(&h, "work").await, status);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_job_without_completions_is_done_when_one_pod_succeeds_and_none_runs() {
    let h = start();
    create(&h, "queue", json!({"parallelism": 2, "completions": null})).await;
    h.run_pending_pods(NS).await;
    let running = active(&h).await;
    assert_eq!(running.len(), 2);

    h.finish_pod(NS, &running[0], "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "queue").await;
    assert_eq!((n(&status, "succeeded"), n(&status, "active")), (1, 1));
    assert!(conditions(&status).is_empty());
    assert_eq!(pods(&h).await.len(), 2, "no pod is added after a success");

    h.finish_pod(NS, &running[1], "Failed").await;
    tick(&h, 2).await;
    let status = job_status(&h, "queue").await;
    assert_eq!(
        conditions(&status),
        finished_as("Complete", "CompletionsReached")
    );
    assert_eq!((n(&status, "succeeded"), n(&status, "failed")), (1, 1));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_pods_are_replaced_after_a_backoff_until_the_limit_is_passed() {
    let h = start();
    create(&h, "flaky", json!({"backoffLimit": 1})).await;
    let first = active(&h).await;
    assert_eq!(first.len(), 1);
    h.run_pending_pods(NS).await;

    h.finish_pod(NS, &first[0], "Failed").await;
    tick(&h, 2).await;
    let status = job_status(&h, "flaky").await;
    assert_eq!((n(&status, "failed"), n(&status, "active")), (1, 0));
    assert!(conditions(&status).is_empty());
    tick(&h, 5).await;
    assert!(active(&h).await.is_empty(), "the replacement waits 10s");
    tick(&h, 4).await;
    let second = active(&h).await;
    assert_eq!(second.len(), 1);
    assert_eq!(n(&job_status(&h, "flaky").await, "active"), 1);

    h.finish_pod(NS, &second[0], "Failed").await;
    tick(&h, 2).await;
    let status = job_status(&h, "flaky").await;
    assert_eq!(
        conditions(&status),
        finished_as("Failed", "BackoffLimitExceeded")
    );
    assert_eq!((n(&status, "failed"), n(&status, "active")), (2, 0));
    assert!(status["completionTime"].is_null());
    assert!(!pods(&h).await.iter().any(tracked));
    assert!(has_event(
        &h.events().await,
        "BackoffLimitExceeded",
        "Job has reached the specified backoff limit"
    ));
    tick(&h, 30).await;
    assert_eq!(pods(&h).await.len(), 2, "a failed job creates nothing");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_success_resets_the_backoff() {
    let h = start();
    create(&h, "mixed", json!({"parallelism": 2, "completions": 4})).await;
    h.run_pending_pods(NS).await;
    let running = active(&h).await;
    h.finish_pod(NS, &running[0], "Failed").await;
    tick(&h, 2).await;
    assert_eq!(active(&h).await.len(), 1);
    h.finish_pod(NS, &running[1], "Succeeded").await;
    tick(&h, 2).await;
    // The success came after the failure: both pods are replaced without waiting.
    assert_eq!(active(&h).await.len(), 2);
    let status = job_status(&h, "mixed").await;
    assert_eq!(
        (
            n(&status, "succeeded"),
            n(&status, "failed"),
            n(&status, "active")
        ),
        (1, 1, 2)
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_job_active_past_its_deadline_fails_and_loses_its_pods() {
    let h = start();
    create(
        &h,
        "slow",
        json!({"parallelism": 2, "completions": 5, "activeDeadlineSeconds": 30}),
    )
    .await;
    h.run_pending_pods(NS).await;
    tick(&h, 20).await;
    let status = job_status(&h, "slow").await;
    assert_eq!(n(&status, "active"), 2);
    assert!(conditions(&status).is_empty());

    tick(&h, 12).await;
    let status = job_status(&h, "slow").await;
    assert_eq!(
        conditions(&status),
        finished_as("Failed", "DeadlineExceeded")
    );
    assert_eq!(
        status["conditions"][1]["message"],
        "Job was active longer than specified deadline"
    );
    assert_eq!((n(&status, "failed"), n(&status, "active")), (2, 0));
    assert!(pods(&h).await.is_empty());
    assert!(has_event(
        &h.events().await,
        "DeadlineExceeded",
        "Job was active longer than specified deadline"
    ));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_suspended_job_has_no_pods_until_it_is_resumed() {
    let h = start();
    create(
        &h,
        "held",
        json!({"parallelism": 2, "completions": 4, "suspend": true}),
    )
    .await;
    assert!(pods(&h).await.is_empty());
    let status = job_status(&h, "held").await;
    assert_eq!(
        conditions(&status),
        [("Suspended".into(), "True".into(), "JobSuspended".into())]
    );
    assert!(status["startTime"].is_null());

    h.patch(&JOBS, NS, "held", &json!({"spec": {"suspend": false}}))
        .await;
    tick(&h, 2).await;
    assert_eq!(active(&h).await.len(), 2);
    let status = job_status(&h, "held").await;
    assert_eq!(
        conditions(&status),
        [("Suspended".into(), "False".into(), "JobResumed".into())]
    );
    assert!(status["startTime"].is_string());
    assert_eq!(n(&status, "active"), 2);

    h.run_pending_pods(NS).await;
    h.patch(&JOBS, NS, "held", &json!({"spec": {"suspend": true}}))
        .await;
    tick(&h, 2).await;
    assert!(pods(&h).await.is_empty());
    let status = job_status(&h, "held").await;
    assert_eq!(
        conditions(&status),
        [("Suspended".into(), "True".into(), "JobSuspended".into())]
    );
    assert!(status["startTime"].is_null());
    assert_eq!((n(&status, "active"), n(&status, "failed")), (0, 0));
    let events = h.events().await;
    assert!(has_event(&events, "Suspended", "Job suspended"));
    assert!(has_event(&events, "Resumed", "Job resumed"));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn lowering_parallelism_deletes_the_surplus() {
    let h = start();
    create(&h, "wide", json!({"parallelism": 3, "completions": 9})).await;
    assert_eq!(active(&h).await.len(), 3);
    h.patch(&JOBS, NS, "wide", &json!({"spec": {"parallelism": 1}}))
        .await;
    tick(&h, 2).await;
    assert_eq!(pods(&h).await.len(), 1);
    let status = job_status(&h, "wide").await;
    assert_eq!((n(&status, "active"), n(&status, "failed")), (1, 0));

    h.patch(&JOBS, NS, "wide", &json!({"spec": {"parallelism": 0}}))
        .await;
    tick(&h, 2).await;
    assert!(pods(&h).await.is_empty());
    assert!(conditions(&job_status(&h, "wide").await).is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_indexed_job_runs_one_pod_per_index() {
    let h = start();
    create(
        &h,
        "idx",
        json!({"parallelism": 2, "completions": 3, "completionMode": "Indexed"}),
    )
    .await;
    let mut created = pods(&h).await;
    created.sort_by_key(|pod| annotated_index(pod).map(str::to_owned));
    assert_eq!(created.len(), 2);
    for (index, pod) in created.iter().enumerate() {
        let index = index.to_string();
        assert_eq!(annotated_index(pod), Some(index.as_str()));
        assert_eq!(
            pod.metadata.labels.as_ref().unwrap()[indexed::COMPLETION_INDEX_ANNOTATION],
            index
        );
        let name = pod.metadata.name.as_deref().unwrap();
        assert!(name.starts_with(&format!("idx-{index}-")), "{name}");
        let spec = pod.spec.as_ref().unwrap();
        assert_eq!(
            spec.hostname.as_deref(),
            Some(format!("idx-{index}").as_str())
        );
        let env = spec.containers[0].env.as_ref().unwrap();
        assert_eq!(env[0].name, "JOB_COMPLETION_INDEX");
        assert_eq!(
            env[0]
                .value_from
                .as_ref()
                .and_then(|from| from.field_ref.as_ref())
                .map(|field| field.field_path.as_str()),
            Some("metadata.labels['batch.kubernetes.io/job-completion-index']")
        );
    }

    h.run_pending_pods(NS).await;
    let one = active_at(&h, "1").await;
    h.finish_pod(NS, &one, "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "idx").await;
    assert_eq!(status["completedIndexes"], "1");
    assert_eq!((n(&status, "succeeded"), n(&status, "active")), (1, 2));
    let two = active_at(&h, "2").await;

    // A failed index is retried under the same index.
    h.run_pending_pods(NS).await;
    let zero = active_at(&h, "0").await;
    h.finish_pod(NS, &zero, "Failed").await;
    tick(&h, 12).await;
    let retried = active_at(&h, "0").await;
    assert_ne!(retried, zero);

    h.finish_pod(NS, &retried, "Succeeded").await;
    h.finish_pod(NS, &two, "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "idx").await;
    assert_eq!(status["completedIndexes"], "0-2");
    assert_eq!(
        conditions(&status),
        finished_as("Complete", "CompletionsReached")
    );
    assert_eq!((n(&status, "succeeded"), n(&status, "failed")), (3, 1));
    assert!(!pods(&h).await.iter().any(tracked));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_index_fails_alone_when_it_has_its_own_backoff_limit() {
    let h = start();
    create(
        &h,
        "per",
        json!({
            "parallelism": 3, "completions": 3, "completionMode": "Indexed",
            "backoffLimitPerIndex": 1,
        }),
    )
    .await;
    h.run_pending_pods(NS).await;
    let zero = active_at(&h, "0").await;
    h.finish_pod(NS, &zero, "Failed").await;
    tick(&h, 2).await;
    let status = job_status(&h, "per").await;
    assert_eq!(status["failedIndexes"], "");
    // The failed pod keeps its finalizer until its replacement exists.
    assert_eq!(n(&status, "failed"), 0);

    tick(&h, 10).await;
    let retried = active_at(&h, "0").await;
    let retry: Pod = h.get(&PODS, NS, &retried).await;
    assert_eq!(
        retry.metadata.annotations.as_ref().unwrap()[indexed::INDEX_FAILURE_COUNT_ANNOTATION],
        "1"
    );
    assert_eq!(n(&job_status(&h, "per").await, "failed"), 1);

    h.finish_pod(NS, &retried, "Failed").await;
    tick(&h, 12).await;
    let status = job_status(&h, "per").await;
    assert_eq!(status["failedIndexes"], "0");
    assert_eq!((n(&status, "failed"), n(&status, "active")), (2, 2));
    assert!(conditions(&status).is_empty(), "the other indexes go on");

    finish_all(&h, "Succeeded").await;
    tick(&h, 2).await;
    let status = job_status(&h, "per").await;
    assert_eq!(conditions(&status), finished_as("Failed", "FailedIndexes"));
    assert_eq!(status["conditions"][1]["message"], "Job has failed indexes");
    assert_eq!(status["completedIndexes"], "1,2");
    assert_eq!(n(&status, "succeeded"), 2);
    assert!(!pods(&h).await.iter().any(tracked));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn too_many_failed_indexes_fail_the_job_at_once() {
    let h = start();
    create(
        &h,
        "strict",
        json!({
            "parallelism": 3, "completions": 3, "completionMode": "Indexed",
            "backoffLimitPerIndex": 0, "maxFailedIndexes": 0,
        }),
    )
    .await;
    h.run_pending_pods(NS).await;
    let one = active_at(&h, "1").await;
    h.finish_pod(NS, &one, "Failed").await;
    tick(&h, 3).await;
    let status = job_status(&h, "strict").await;
    assert_eq!(
        conditions(&status),
        finished_as("Failed", "MaxFailedIndexesExceeded")
    );
    assert_eq!(status["failedIndexes"], "1");
    assert_eq!((n(&status, "failed"), n(&status, "active")), (3, 0));
    assert_eq!(pods(&h).await.len(), 1, "the running pods are deleted");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_failure_policy_fails_the_job_ignores_a_failure_or_fails_the_index() {
    let h = start();
    let policy = json!({"rules": [
        {"action": "FailJob", "onExitCodes": {"operator": "In", "values": [42]}},
        {"action": "FailIndex", "onExitCodes": {"operator": "In", "values": [3]}},
        {"action": "Ignore", "onPodConditions": [{"type": "DisruptionTarget", "status": "True"}]},
    ]});
    create(
        &h,
        "ruled",
        json!({"parallelism": 2, "completions": 4, "backoffLimit": 0, "podFailurePolicy": policy}),
    )
    .await;
    h.run_pending_pods(NS).await;
    let running = active(&h).await;

    let disrupted = json!({"status": {"phase": "Failed", "conditions": [
        {"type": "Ready", "status": "False", "lastTransitionTime": Time(h.now())},
        {"type": "DisruptionTarget", "status": "True", "lastTransitionTime": Time(h.now())},
    ]}});
    h.patch(&PODS, NS, &running[0], &disrupted).await;
    tick(&h, 12).await;
    let status = job_status(&h, "ruled").await;
    assert_eq!((n(&status, "failed"), n(&status, "active")), (0, 2));
    assert!(
        conditions(&status).is_empty(),
        "an ignored failure does not count"
    );

    exit(&h, &running[1], 42).await;
    tick(&h, 3).await;
    let status = job_status(&h, "ruled").await;
    assert_eq!(
        conditions(&status),
        finished_as("Failed", "PodFailurePolicy")
    );
    assert_eq!(
        status["conditions"][1]["message"],
        format!(
            "Container main for pod {NS}/{} failed with exit code 42 matching FailJob rule at index 0",
            running[1]
        )
    );
    h.stop().await;

    let h = start();
    create(
        &h,
        "ruled-idx",
        json!({
            "parallelism": 2, "completions": 2, "completionMode": "Indexed",
            "backoffLimitPerIndex": 3, "podFailurePolicy": policy,
        }),
    )
    .await;
    h.run_pending_pods(NS).await;
    let zero = active_at(&h, "0").await;
    exit(&h, &zero, 3).await;
    tick(&h, 12).await;
    let status = job_status(&h, "ruled-idx").await;
    assert_eq!(status["failedIndexes"], "0");
    assert_eq!((n(&status, "failed"), n(&status, "active")), (1, 1));
    assert_eq!(pods(&h).await.len(), 2, "the index is not retried");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_failed_condition_waits_for_terminating_pods() {
    let h = start();
    let policy = json!({"rules": [
        {"action": "FailJob", "onExitCodes": {"operator": "In", "values": [42]}},
    ]});
    create(
        &h,
        "ruled",
        json!({"parallelism": 2, "completions": 4, "podFailurePolicy": policy}),
    )
    .await;
    h.run_pending_pods(NS).await;
    let running = active(&h).await;
    // Stands in for the kubelet, which takes its time to stop a pod.
    let held = json!({"metadata": {"finalizers": [api::TRACKING_FINALIZER, "example.com/hold"]}});
    h.patch(&PODS, NS, &running[1], &held).await;
    exit(&h, &running[0], 42).await;
    tick(&h, 3).await;
    let status = job_status(&h, "ruled").await;
    assert_eq!(
        conditions(&status),
        [(
            "FailureTarget".into(),
            "True".into(),
            "PodFailurePolicy".into()
        )]
    );
    assert_eq!(
        (
            n(&status, "failed"),
            n(&status, "active"),
            n(&status, "terminating")
        ),
        (2, 0, 1)
    );
    let other: Pod = h.get(&PODS, NS, &running[1]).await;
    assert!(other.metadata.deletion_timestamp.is_some());
    assert!(!tracked(&other));

    h.patch(
        &PODS,
        NS,
        &running[1],
        &json!({"metadata": {"finalizers": []}}),
    )
    .await;
    tick(&h, 3).await;
    let status = job_status(&h, "ruled").await;
    assert_eq!(
        conditions(&status),
        finished_as("Failed", "PodFailurePolicy")
    );
    assert_eq!((n(&status, "failed"), n(&status, "terminating")), (2, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_success_policy_completes_the_job_early() {
    let h = start();
    create(
        &h,
        "lead",
        json!({
            "parallelism": 3, "completions": 3, "completionMode": "Indexed",
            "successPolicy": {"rules": [{"succeededIndexes": "0"}]},
        }),
    )
    .await;
    h.run_pending_pods(NS).await;
    let one = active_at(&h, "1").await;
    h.finish_pod(NS, &one, "Succeeded").await;
    tick(&h, 2).await;
    assert!(conditions(&job_status(&h, "lead").await).is_empty());

    let zero = active_at(&h, "0").await;
    h.finish_pod(NS, &zero, "Succeeded").await;
    tick(&h, 4).await;
    let status = job_status(&h, "lead").await;
    assert_eq!(
        conditions(&status),
        finished_as("Complete", "SuccessPolicy")
    );
    assert_eq!(
        status["conditions"][0]["message"],
        "Matched rules at index 0"
    );
    assert_eq!(status["completedIndexes"], "0,1");
    assert_eq!((n(&status, "succeeded"), n(&status, "active")), (2, 0));
    assert!(status["completionTime"].is_string());
    assert_eq!(pods(&h).await.len(), 2, "the remaining pod is deleted");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_pod_is_replaced_at_once_or_only_when_it_has_failed() {
    let h = start();
    create(&h, "eager", json!({})).await;
    create(&h, "patient", json!({"podReplacementPolicy": "Failed"})).await;
    h.run_pending_pods(NS).await;
    let of = |job: &'static str, names: Vec<String>| -> Vec<String> {
        names
            .into_iter()
            .filter(|name| name.starts_with(job))
            .collect()
    };
    let eager = of("eager", active(&h).await).remove(0);
    let patient = of("patient", active(&h).await).remove(0);
    h.delete(&PODS, NS, &eager).await;
    h.delete(&PODS, NS, &patient).await;
    tick(&h, 2).await;

    // The pod of the eager job counts as failed while it terminates.
    assert!(h.try_get(&PODS, NS, &eager).await.is_none());
    let status = job_status(&h, "eager").await;
    assert_eq!((n(&status, "failed"), n(&status, "terminating")), (1, 0));
    let status = job_status(&h, "patient").await;
    assert_eq!(
        (
            n(&status, "failed"),
            n(&status, "terminating"),
            n(&status, "active")
        ),
        (0, 1, 0)
    );
    tick(&h, 12).await;
    assert_eq!(of("eager", active(&h).await).len(), 1);
    assert!(of("patient", active(&h).await).is_empty());

    h.finish_pod(NS, &patient, "Failed").await;
    tick(&h, 12).await;
    assert_eq!(of("patient", active(&h).await).len(), 1);
    let status = job_status(&h, "patient").await;
    assert_eq!(
        (
            n(&status, "failed"),
            n(&status, "terminating"),
            n(&status, "active")
        ),
        (1, 0, 1)
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn matching_orphans_are_adopted_and_pods_that_stop_matching_are_released() {
    let h = start();
    let mut orphan = pod_template(&json!({"job-name": "team"}));
    orphan["metadata"]["name"] = "stray".into();
    h.create(&PODS, NS, &orphan).await;
    create(&h, "team", json!({"parallelism": 2, "completions": 4})).await;
    tick(&h, 2).await;

    let all = pods(&h).await;
    assert_eq!(all.len(), 2, "the adopted pod counts");
    let stray: Pod = h.get(&PODS, NS, "stray").await;
    assert!(tracked(&stray));
    assert_eq!(
        stray.metadata.owner_references.as_ref().unwrap()[0].name,
        "team"
    );

    h.patch(
        &PODS,
        NS,
        "stray",
        &json!({"metadata": {"labels": {"job-name": "other"}}}),
    )
    .await;
    tick(&h, 2).await;
    let stray: Pod = h.get(&PODS, NS, "stray").await;
    assert!(!tracked(&stray));
    assert!(
        stray
            .metadata
            .owner_references
            .is_none_or(|owners| owners.is_empty())
    );
    assert_eq!(active(&h).await.len(), 3, "and is replaced");
    let status = job_status(&h, "team").await;
    assert_eq!((n(&status, "active"), n(&status, "failed")), (2, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_pods_of_a_deleted_job_lose_the_finalizer() {
    let h = start();
    create(&h, "gone", json!({"parallelism": 2, "completions": 4})).await;
    let mut held = job("held", &json!({"parallelism": 2, "completions": 4}));
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    h.create(&JOBS, NS, &held).await;
    h.settle().await;
    h.run_pending_pods(NS).await;
    assert_eq!(pods(&h).await.iter().filter(|pod| tracked(pod)).count(), 4);

    h.delete(&JOBS, NS, "gone").await;
    h.delete(&JOBS, NS, "held").await;
    tick(&h, 3).await;
    let all = pods(&h).await;
    assert_eq!(
        all.len(),
        4,
        "deleting the pods is the garbage collector's work"
    );
    assert!(!all.iter().any(tracked));
    assert_eq!(n(&job_status(&h, "held").await, "failed"), 0);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_job_managed_by_another_controller_is_left_alone() {
    let h = start();
    create(&h, "theirs", json!({"managedBy": "example.com/other"})).await;
    create(
        &h,
        "ours",
        json!({"managedBy": "kubernetes.io/job-controller"}),
    )
    .await;
    tick(&h, 2).await;
    let all = pods(&h).await;
    assert_eq!(all.len(), 1);
    assert!(
        all[0]
            .metadata
            .name
            .as_deref()
            .unwrap()
            .starts_with("ours-")
    );
    assert!(job_status(&h, "theirs").await.is_null());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_creations_are_retried() {
    let h = start();
    h.fail_creates(Some((
        &PODS,
        v8s_api::status::Status::internal_error("boom"),
    )));
    create(&h, "retry", json!({"parallelism": 2, "completions": 2})).await;
    tick(&h, 2).await;
    assert!(pods(&h).await.is_empty());
    assert_eq!(n(&job_status(&h, "retry").await, "active"), 0);

    h.fail_creates(None);
    tick(&h, 120).await;
    assert_eq!(pods(&h).await.len(), 2);
    assert_eq!(n(&job_status(&h, "retry").await, "active"), 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_job_with_an_unknown_completion_mode_is_skipped() {
    let h = start();
    create(&h, "odd", json!({"completionMode": "Sideways"})).await;
    tick(&h, 2).await;
    assert!(pods(&h).await.is_empty());
    assert!(has_event(
        &h.events().await,
        "UnknownCompletionMode",
        "Skipped Job sync because completion mode is unknown"
    ));
    h.stop().await;
}

type Labels = [(&'static str, &'static str)];

/// Readings of `job_controller_*` series that a test expects to rise by at least one.
struct Rising(Vec<(&'static str, &'static Labels, f64)>);

impl Rising {
    fn read(name: &str, labels: &Labels) -> f64 {
        let name = format!("job_controller_{name}");
        metric(&metrics::METRICS, &name, labels)
    }

    fn new(series: &[(&'static str, &'static Labels)]) -> Self {
        Self(
            series
                .iter()
                .map(|(name, labels)| (*name, *labels, Self::read(name, labels)))
                .collect(),
        )
    }

    fn check(self) {
        for (name, labels, before) in self.0 {
            assert!(
                Self::read(name, labels) >= before + 1.0,
                "{name} {labels:?}"
            );
        }
    }
}

const INDEXED: (&str, &str) = ("completion_mode", "Indexed");
const NON_INDEXED: (&str, &str) = ("completion_mode", "NonIndexed");
const SUCCESS: (&str, &str) = ("result", "success");
const SUCCEEDED: (&str, &str) = ("result", "succeeded");
const HAS_FAILED: (&str, &str) = ("result", "failed");

#[tokio::test(start_paused = true)]
async fn the_syncs_of_a_job_and_its_end_are_measured() {
    let rising = Rising::new(&[
        (
            "job_syncs_total",
            &[INDEXED, SUCCESS, ("action", "pods_created")],
        ),
        (
            "job_sync_duration_seconds_count",
            &[INDEXED, SUCCESS, ("action", "pods_created")],
        ),
        (
            "job_syncs_total",
            &[INDEXED, SUCCESS, ("action", "tracking")],
        ),
        (
            "jobs_finished_total",
            &[INDEXED, SUCCEEDED, ("reason", "CompletionsReached")],
        ),
        ("job_pods_finished_total", &[INDEXED, SUCCEEDED]),
        (
            "terminated_pods_tracking_finalizer_total",
            &[("event", "add")],
        ),
        (
            "terminated_pods_tracking_finalizer_total",
            &[("event", "delete")],
        ),
    ]);
    let h = start();
    create(
        &h,
        "one",
        json!({"completionMode": "Indexed", "completions": 1}),
    )
    .await;
    h.run_pending_pods(NS).await;
    finish_all(&h, "Succeeded").await;
    tick(&h, 2).await;
    assert_eq!(
        conditions(&job_status(&h, "one").await),
        finished_as("Complete", "CompletionsReached")
    );
    rising.check();
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_job_and_syncs_that_delete_pods_or_fail_are_measured() {
    let rising = Rising::new(&[
        (
            "job_syncs_total",
            &[NON_INDEXED, SUCCESS, ("action", "reconciling")],
        ),
        (
            "job_syncs_total",
            &[NON_INDEXED, SUCCESS, ("action", "pods_deleted")],
        ),
        (
            "job_syncs_total",
            &[NON_INDEXED, ("result", "error"), ("action", "pods_created")],
        ),
        (
            "jobs_finished_total",
            &[NON_INDEXED, HAS_FAILED, ("reason", "BackoffLimitExceeded")],
        ),
        ("job_pods_finished_total", &[NON_INDEXED, HAS_FAILED]),
    ]);
    let h = start();
    create(&h, "idle", json!({"suspend": true})).await;
    create(&h, "failing", json!({"backoffLimit": 0})).await;
    h.run_pending_pods(NS).await;
    finish_all(&h, "Failed").await;
    tick(&h, 2).await;
    assert_eq!(
        conditions(&job_status(&h, "failing").await),
        finished_as("Failed", "BackoffLimitExceeded")
    );
    h.fail_creates(Some((
        &PODS,
        v8s_api::status::Status::internal_error("boom"),
    )));
    create(&h, "refused", json!({})).await;
    tick(&h, 2).await;
    rising.check();
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failures_the_policy_handled_are_counted_by_action() {
    let handled = "pod_failures_handled_by_failure_policy_total";
    let rising = Rising::new(&[
        (handled, &[("action", "Ignore")]),
        (handled, &[("action", "FailJob")]),
    ]);
    let h = start();
    let policy = json!({"rules": [
        {"action": "FailJob", "onExitCodes": {"operator": "In", "values": [42]}},
        {"action": "Ignore", "onExitCodes": {"operator": "In", "values": [7]}},
    ]});
    create(
        &h,
        "judged",
        json!({"parallelism": 2, "completions": 2, "podFailurePolicy": policy}),
    )
    .await;
    h.run_pending_pods(NS).await;
    let running = active(&h).await;
    exit(&h, &running[0], 7).await;
    tick(&h, 2).await;
    exit(&h, &running[1], 42).await;
    tick(&h, 2).await;
    rising.check();
    h.stop().await;
}
