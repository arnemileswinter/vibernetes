use std::time::Duration;

use k8s_openapi::api::core::v1::{PodCondition, PodSpec, PodStatus};
use serde_json::json;
use v8s_api::client::{DeleteOptions, PropagationPolicy};
use v8s_api::ident::GroupResource;
use v8s_api::status::Status as ApiStatus;

use super::*;
use crate::framework::testing::{Harness, pod_template};

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).unwrap()
}

fn labels(pairs: &[(&str, &str)]) -> StringMap {
    let json = serde_json::to_string(
        &pairs
            .iter()
            .copied()
            .collect::<std::collections::BTreeMap<_, _>>(),
    )
    .unwrap();
    serde_json::from_str(&json).unwrap()
}

fn typed_pod(phase: &str, ready_since: Option<i64>) -> Pod {
    Pod {
        spec: Some(PodSpec {
            node_name: Some("node".into()),
            ..PodSpec::default()
        }),
        status: Some(PodStatus {
            phase: Some(phase.into()),
            conditions: Some(vec![PodCondition {
                type_: "Ready".into(),
                status: if phase == "Running" { "True" } else { "False" }.into(),
                last_transition_time: ready_since.map(|t| Time(at(t))),
                ..PodCondition::default()
            }]),
            ..PodStatus::default()
        }),
        ..Pod::default()
    }
}

fn view(replicas: i32, min_ready_seconds: i32) -> View {
    View {
        spec: Spec {
            replicas,
            min_ready_seconds,
            ..Spec::default()
        },
        status: Status::default(),
    }
}

const NOW: i64 = 10_000;

#[test]
fn status_counts_labelled_ready_and_available_pods() {
    let full = [("name", "foo"), ("type", "production")];
    let partial = [("name", "foo")];
    let template = Selector::from_set(full);
    let running = |l: &[(&str, &str)]| (labels(l), typed_pod("Running", None));
    struct Case {
        name: &'static str,
        min_ready: i32,
        active: Vec<(StringMap, Pod)>,
        terminating: Option<usize>,
        // replicas, fully labelled, ready, available, terminating
        want: (i32, i32, i32, i32, Option<i32>),
    }
    let cases = [
        Case {
            name: "1 fully labelled pod",
            min_ready: 0,
            active: vec![running(&full)],
            terminating: None,
            want: (1, 1, 1, 1, None),
        },
        Case {
            name: "1 not fully labelled pod",
            min_ready: 0,
            active: vec![running(&partial)],
            terminating: None,
            want: (1, 0, 1, 1, None),
        },
        Case {
            name: "2 fully labelled pods",
            min_ready: 0,
            active: vec![running(&full), running(&full)],
            terminating: Some(0),
            want: (2, 2, 2, 2, Some(0)),
        },
        Case {
            name: "2 not fully labelled pods",
            min_ready: 0,
            active: vec![running(&partial), running(&partial)],
            terminating: None,
            want: (2, 0, 2, 2, None),
        },
        Case {
            name: "1 fully labelled pod, 1 not",
            min_ready: 0,
            active: vec![running(&partial), running(&full)],
            terminating: None,
            want: (2, 1, 2, 2, None),
        },
        Case {
            name: "1 non-ready pod",
            min_ready: 0,
            active: vec![(labels(&full), typed_pod("Pending", None))],
            terminating: None,
            want: (1, 1, 0, 0, None),
        },
        Case {
            name: "1 ready but non-available pod",
            min_ready: 3600,
            active: vec![(labels(&full), typed_pod("Running", Some(NOW)))],
            terminating: None,
            want: (1, 1, 1, 0, None),
        },
        Case {
            name: "1 available pod with minReadySeconds",
            min_ready: 3600,
            active: vec![(labels(&full), typed_pod("Running", Some(NOW - 3600)))],
            terminating: None,
            want: (1, 1, 1, 1, None),
        },
        Case {
            name: "1 long available pod with minReadySeconds",
            min_ready: 3600,
            active: vec![(labels(&full), typed_pod("Running", Some(NOW - 7200)))],
            terminating: None,
            want: (1, 1, 1, 1, None),
        },
        Case {
            name: "1 active and 2 terminating",
            min_ready: 0,
            active: vec![running(&full)],
            terminating: Some(2),
            want: (1, 1, 1, 1, Some(2)),
        },
    ];
    for case in cases {
        let status = calculate_status(
            &view(2, case.min_ready),
            &template,
            &case.active,
            case.terminating,
            None,
            at(NOW),
        );
        let got = (
            status.replicas,
            status.fully_labeled_replicas,
            status.ready_replicas,
            status.available_replicas,
            status.terminating_replicas,
        );
        assert_eq!(got, case.want, "{}", case.name);
        assert!(status.conditions.is_empty(), "{}", case.name);
    }
}

#[test]
fn the_failure_condition_follows_the_sync_error() {
    let template = Selector::everything();
    let pods = |n: usize| vec![(StringMap::default(), typed_pod("Running", None)); n];
    let failing = Condition {
        type_: "ReplicaFailure".into(),
        status: "True".into(),
        last_transition_time: None,
        reason: String::new(),
        message: String::new(),
    };
    let condition = |reason: &str| Condition {
        last_transition_time: Some(Time(at(NOW))),
        reason: reason.into(),
        message: "fake manageReplicasErr".into(),
        ..failing.clone()
    };
    let mut failed = view(10, 0);
    failed.status.conditions = vec![failing.clone()];
    let error = Some("fake manageReplicasErr");

    let cases = [
        (
            "error, no condition, too few pods",
            view(2, 0),
            1,
            error,
            vec![condition("FailedCreate")],
        ),
        (
            "error, no condition, too many pods",
            view(2, 0),
            3,
            error,
            vec![condition("FailedDelete")],
        ),
        ("no error, condition", failed.clone(), 1, None, vec![]),
        (
            "error, condition stays as it is",
            failed,
            1,
            error,
            vec![failing.clone()],
        ),
        ("no error, no condition", view(2, 0), 1, None, vec![]),
    ];
    for (name, view, active, failure, want) in cases {
        let status = calculate_status(&view, &template, &pods(active), None, failure, at(NOW));
        assert_eq!(status.conditions, want, "{name}");
    }
}

#[test]
fn the_diff_is_capped_at_the_burst() {
    assert_eq!(replica_diff(3, 3), 0);
    assert_eq!(replica_diff(5, 3), 2);
    assert_eq!(replica_diff(1, 3), -2);
    assert_eq!(replica_diff(0, 3), -3);
    assert_eq!(replica_diff(-1, 3), -3);
    assert_eq!(replica_diff(2000, 0), 500);
    assert_eq!(replica_diff(0, 2000), -500);
}

#[test]
fn victims_are_the_least_valuable_pods() {
    let named = |name: &str, mut pod: Pod| {
        pod.metadata.name = Some(name.into());
        pod
    };
    let mut unscheduled = typed_pod("Pending", None);
    unscheduled.spec = Some(PodSpec::default());
    let pods = vec![
        named("ready", typed_pod("Running", Some(0))),
        named("pending", typed_pod("Pending", None)),
        named("unscheduled", unscheduled),
    ];
    let names = |pods: Vec<Pod>| -> Vec<String> {
        pods.into_iter()
            .map(|pod| pod.metadata.name.unwrap())
            .collect()
    };
    assert_eq!(
        names(pods_to_delete(pods.clone(), &[], 1, at(NOW))),
        ["unscheduled"]
    );
    assert_eq!(
        names(pods_to_delete(pods.clone(), &[], 2, at(NOW))),
        ["unscheduled", "pending"]
    );
    // Everything goes: no need to rank.
    assert_eq!(
        names(pods_to_delete(pods.clone(), &[], 3, at(NOW))),
        ["ready", "pending", "unscheduled"]
    );

    // Of two ready pods the one sharing its node with a related pod goes first.
    let on = |name: &str, node: &str| {
        let mut pod = named(name, typed_pod("Running", Some(0)));
        pod.spec.as_mut().unwrap().node_name = Some(node.into());
        pod
    };
    let related = vec![on("a", "n1"), on("b", "n2"), on("other", "n2")];
    assert_eq!(
        names(pods_to_delete(
            vec![on("a", "n1"), on("b", "n2")],
            &related,
            1,
            at(NOW)
        )),
        ["b"]
    );
}

fn set(kind: Kind, name: &str, replicas: i32) -> serde_json::Value {
    let selector = match kind {
        Kind::ReplicaSet => json!({"matchLabels": {"app": "web"}}),
        Kind::ReplicationController => json!({"app": "web"}),
    };
    json!({
        "apiVersion": kind.api_version(),
        "kind": kind.kind(),
        "metadata": {"name": name},
        "spec": {
            "replicas": replicas,
            "selector": selector,
            "template": pod_template(&json!({"app": "web", "tier": "front"})),
        },
    })
}

async fn status(h: &Harness, kind: Kind, name: &str) -> Status {
    h.get::<View>(kind.resource(), "ns", name).await.status
}

async fn start(kind: Kind) -> Harness {
    let mut h = Harness::new();
    h.start(ReplicaSetController::new(&h.ctx, kind));
    h
}

#[tokio::test(start_paused = true)]
async fn both_kinds_create_scale_and_report() {
    for kind in [Kind::ReplicaSet, Kind::ReplicationController] {
        let h = start(kind).await;
        h.create(kind.resource(), "ns", &set(kind, "web", 3)).await;
        h.settle().await;

        let pods = h.pods("ns").await;
        assert_eq!(pods.len(), 3, "{kind:?}");
        for pod in &pods {
            assert!(pod.meta.name.starts_with("web-"));
            let owner = pod.meta.controller().unwrap();
            assert_eq!(
                (&*owner.kind, &*owner.api_version),
                (kind.kind(), kind.api_version())
            );
            assert!(owner.block_owner_deletion);
            assert_eq!(pod.meta.labels.get("tier"), Some("front"));
        }
        let observed = status(&h, kind, "web").await;
        assert_eq!(
            (
                observed.replicas,
                observed.fully_labeled_replicas,
                observed.ready_replicas
            ),
            (3, 3, 0)
        );
        assert_eq!(observed.observed_generation, 1);
        assert_eq!(
            observed.terminating_replicas,
            kind.reports_terminating().then_some(0)
        );

        h.run_pending_pods("ns").await;
        h.settle().await;
        let observed = status(&h, kind, "web").await;
        assert_eq!(
            (observed.ready_replicas, observed.available_replicas),
            (3, 3)
        );

        // Scale down: the pod that is not ready goes first.
        let unready = pods[1].meta.name.to_string();
        h.unready_pod("ns", &unready).await;
        h.patch(
            kind.resource(),
            "ns",
            "web",
            &json!({"spec": {"replicas": 2}}),
        )
        .await;
        h.settle().await;
        let left: Vec<String> = h
            .pods("ns")
            .await
            .iter()
            .map(|p| p.meta.name.to_string())
            .collect();
        assert_eq!(left.len(), 2);
        assert!(!left.contains(&unready));
        let observed = status(&h, kind, "web").await;
        assert_eq!(
            (
                observed.replicas,
                observed.ready_replicas,
                observed.observed_generation
            ),
            (2, 2, 2)
        );

        // A pod that dies or disappears is replaced.
        h.finish_pod("ns", &left[0], "Failed").await;
        h.delete(&PODS, "ns", &left[1]).await;
        h.settle().await;
        let pods: Vec<Pod> = h.list_as(&PODS, "ns").await;
        assert_eq!(pods.iter().filter(|pod| is_pod_active(pod)).count(), 2);
        assert_eq!(pods.len(), 3, "the failed pod is left alone");

        h.patch(
            kind.resource(),
            "ns",
            "web",
            &json!({"spec": {"replicas": 0}}),
        )
        .await;
        h.settle().await;
        assert_eq!(h.pods("ns").await.len(), 1);
        assert_eq!(status(&h, kind, "web").await.replicas, 0);

        let events = h.events().await;
        assert_eq!(
            events
                .iter()
                .filter(|(reason, _)| reason == "SuccessfulCreate")
                .count(),
            5
        );
        assert_eq!(
            events
                .iter()
                .filter(|(reason, _)| reason == "SuccessfulDelete")
                .count(),
            3
        );
        h.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn matching_orphans_are_adopted_and_strays_released() {
    let h = start(Kind::ReplicaSet).await;
    let orphan = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "orphan", "labels": {"app": "web"}}});
    h.create(&PODS, "ns", &orphan).await;
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "web", 1))
        .await;
    h.settle().await;

    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 1, "the orphan counts; nothing is created");
    let rs = h.try_get(&REPLICA_SETS, "ns", "web").await.unwrap();
    assert!(is_controlled_by(&pods[0].meta, &rs.meta.uid));
    let observed = status(&h, Kind::ReplicaSet, "web").await;
    assert_eq!((observed.replicas, observed.fully_labeled_replicas), (1, 0));

    // The label goes: the pod is released and replaced.
    h.patch(
        &PODS,
        "ns",
        "orphan",
        &json!({"metadata": {"labels": {"app": "other"}}}),
    )
    .await;
    h.settle().await;
    let released = h.try_get(&PODS, "ns", "orphan").await.unwrap();
    assert!(released.meta.owner_references.is_empty());
    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 2);
    assert_eq!(status(&h, Kind::ReplicaSet, "web").await.replicas, 1);

    // The label returns: one pod too many, and the surplus is deleted.
    h.patch(
        &PODS,
        "ns",
        "orphan",
        &json!({"metadata": {"labels": {"app": "web"}}}),
    )
    .await;
    h.settle().await;
    assert_eq!(h.pods("ns").await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_of_another_controller_are_left_alone() {
    let h = start(Kind::ReplicaSet).await;
    let foreign = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": "foreign", "labels": {"app": "web"},
        "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "x", "uid": "x", "controller": true}],
    }});
    h.create(&PODS, "ns", &foreign).await;
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "web", 1))
        .await;
    h.settle().await;
    assert_eq!(h.pods("ns").await.len(), 2);
    let foreign = h.try_get(&PODS, "ns", "foreign").await.unwrap();
    assert_eq!(&*foreign.meta.controller().unwrap().uid, "x");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_creates_set_the_failure_condition_until_they_work() {
    let h = start(Kind::ReplicationController).await;
    let quota = ApiStatus::forbidden(
        &GroupResource::new("", "pods"),
        "",
        "exceeded quota: pods=0",
    );
    h.fail_creates(Some((&PODS, quota)));
    let kind = Kind::ReplicationController;
    h.create(kind.resource(), "ns", &set(kind, "web", 4)).await;
    h.settle().await;

    assert!(h.pods("ns").await.is_empty());
    let observed = status(&h, kind, "web").await;
    assert_eq!(observed.replicas, 0);
    assert_eq!(observed.conditions.len(), 1);
    let condition = &observed.conditions[0];
    assert_eq!(
        (
            condition.type_.as_str(),
            condition.status.as_str(),
            condition.reason.as_str()
        ),
        ("ReplicaFailure", "True", "FailedCreate")
    );
    assert!(
        condition.message.contains("exceeded quota"),
        "{}",
        condition.message
    );
    let events = h.events().await;
    assert!(events.iter().all(|(reason, _)| reason == "FailedCreate") && !events.is_empty());
    assert!(events[0].1.starts_with("Error creating: "));

    h.fail_creates(None);
    h.advance(Duration::from_secs(30)).await;
    assert_eq!(h.pods("ns").await.len(), 4);
    let observed = status(&h, kind, "web").await;
    assert_eq!((observed.replicas, observed.conditions.len()), (4, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn slow_start_stops_creating_after_the_first_failed_batch() {
    let h = start(Kind::ReplicaSet).await;
    h.fail_creates(Some((&PODS, ApiStatus::bad_request("no"))));
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "web", 50))
        .await;
    h.settle().await;
    // One attempt per sync, and the sync is retried with backoff.
    let failures: u64 = h
        .list_as::<serde_json::Value>(&crate::framework::resource::EVENTS, "ns")
        .await
        .iter()
        .map(|event| event["count"].as_u64().unwrap())
        .sum();
    assert!((1..10).contains(&failures), "{failures} failed creates");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn availability_follows_min_ready_seconds_without_further_events() {
    let h = start(Kind::ReplicaSet).await;
    let mut rs = set(Kind::ReplicaSet, "web", 2);
    rs["spec"]["minReadySeconds"] = 30.into();
    h.create(&REPLICA_SETS, "ns", &rs).await;
    h.settle().await;
    h.run_pending_pods("ns").await;
    h.settle().await;
    let observed = status(&h, Kind::ReplicaSet, "web").await;
    assert_eq!(
        (observed.ready_replicas, observed.available_replicas),
        (2, 0)
    );

    h.advance(Duration::from_secs(20)).await;
    assert_eq!(
        status(&h, Kind::ReplicaSet, "web").await.available_replicas,
        0
    );
    h.advance(Duration::from_secs(10)).await;
    assert_eq!(
        status(&h, Kind::ReplicaSet, "web").await.available_replicas,
        2
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn terminating_pods_are_counted_and_replaced() {
    let h = start(Kind::ReplicaSet).await;
    let mut rs = set(Kind::ReplicaSet, "web", 1);
    rs["spec"]["template"]["metadata"]["finalizers"] = json!(["example.com/hold"]);
    h.create(&REPLICA_SETS, "ns", &rs).await;
    h.settle().await;
    let first = h.pods("ns").await[0].meta.name.to_string();

    h.delete(&PODS, "ns", &first).await;
    h.settle().await;
    let observed = status(&h, Kind::ReplicaSet, "web").await;
    assert_eq!(
        (observed.replicas, observed.terminating_replicas),
        (1, Some(1))
    );
    assert_eq!(h.pods("ns").await.len(), 2);

    h.patch(
        &PODS,
        "ns",
        &first,
        &json!({"metadata": {"finalizers": null}}),
    )
    .await;
    h.settle().await;
    let observed = status(&h, Kind::ReplicaSet, "web").await;
    assert_eq!(
        (observed.replicas, observed.terminating_replicas),
        (1, Some(0))
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_set_being_deleted_neither_creates_nor_adopts() {
    let h = start(Kind::ReplicaSet).await;
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "web", 1))
        .await;
    h.settle().await;
    let options = DeleteOptions {
        propagation_policy: Some(PropagationPolicy::Foreground),
        ..DeleteOptions::default()
    };
    let target = v8s_api::ident::ResourceRef::namespaced(REPLICA_SETS.clone(), "ns", "web");
    h.client.delete(&target, &options).await.unwrap();
    let pod = h.pods("ns").await[0].meta.name.to_string();
    h.delete(&PODS, "ns", &pod).await;
    let orphan = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "orphan", "labels": {"app": "web"}}});
    h.create(&PODS, "ns", &orphan).await;
    h.settle().await;

    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 1);
    assert!(pods[0].meta.controller().is_none());
    assert_eq!(status(&h, Kind::ReplicaSet, "web").await.replicas, 0);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn overlapping_sets_each_keep_their_own_pods() {
    let h = start(Kind::ReplicaSet).await;
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "a", 2))
        .await;
    h.settle().await;
    h.create(&REPLICA_SETS, "ns", &set(Kind::ReplicaSet, "b", 1))
        .await;
    h.settle().await;
    assert_eq!(h.pods("ns").await.len(), 3);
    assert_eq!(status(&h, Kind::ReplicaSet, "a").await.replicas, 2);
    assert_eq!(status(&h, Kind::ReplicaSet, "b").await.replicas, 1);
    h.stop().await;
}
