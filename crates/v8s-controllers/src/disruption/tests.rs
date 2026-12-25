use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelectorRequirement, ObjectMeta as Meta,
};
use v8s_api::status::Reason;

use super::*;
use crate::framework::testing::{Harness, START};

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

const NOW: i64 = 1_000_000;

fn pod(name: &str, ready: bool) -> Pod {
    Pod {
        metadata: Meta {
            name: Some(name.into()),
            ..Meta::default()
        },
        status: Some(PodStatus {
            phase: Some("Running".into()),
            conditions: Some(vec![PodCondition {
                type_: "Ready".into(),
                status: if ready { "True" } else { "False" }.into(),
                ..PodCondition::default()
            }]),
            ..PodStatus::default()
        }),
        ..Pod::default()
    }
}

fn deleting(mut pod: Pod) -> Pod {
    pod.metadata.deletion_timestamp = Some(Time(at(NOW)));
    pod
}

fn pdb(
    spec: PodDisruptionBudgetSpec,
    status: Option<PodDisruptionBudgetStatus>,
) -> PodDisruptionBudget {
    PodDisruptionBudget {
        metadata: Meta {
            name: Some("foobar".into()),
            namespace: Some("default".into()),
            generation: Some(3),
            ..Meta::default()
        },
        spec: Some(spec),
        status,
    }
}

fn min_available(value: IntOrString) -> PodDisruptionBudgetSpec {
    PodDisruptionBudgetSpec {
        min_available: Some(value),
        ..PodDisruptionBudgetSpec::default()
    }
}

fn max_unavailable(value: IntOrString) -> PodDisruptionBudgetSpec {
    PodDisruptionBudgetSpec {
        max_unavailable: Some(value),
        ..PodDisruptionBudgetSpec::default()
    }
}

fn percent(value: &str) -> IntOrString {
    IntOrString::String(value.into())
}

fn counts(expected: i32, desired_healthy: i32) -> PodCounts {
    PodCounts {
        expected,
        desired_healthy,
    }
}

#[test]
fn counts_resolve_integers_and_percentages() {
    let cases = [
        // minAvailable as an integer counts the matching pods and ignores the scale.
        (
            min_available(IntOrString::Int(3)),
            4,
            100,
            false,
            Some((4, 3)),
        ),
        (
            min_available(IntOrString::Int(0)),
            0,
            0,
            false,
            Some((0, 0)),
        ),
        // Percentages round up.
        (min_available(percent("28%")), 1, 11, true, Some((11, 4))),
        (min_available(percent("28%")), 1, 22, true, Some((22, 7))),
        (min_available(percent("20%")), 1, 10, true, Some((10, 2))),
        (min_available(percent("34%")), 1, 3, true, Some((3, 2))),
        (min_available(percent("1%")), 2, 1, true, Some((1, 1))),
        (min_available(percent("100%")), 2, 5, true, Some((5, 5))),
        (min_available(percent("0%")), 2, 5, true, Some((5, 0))),
        (min_available(percent("28")), 1, 11, true, None),
        (
            max_unavailable(IntOrString::Int(2)),
            1,
            7,
            true,
            Some((7, 5)),
        ),
        (
            max_unavailable(IntOrString::Int(2)),
            1,
            5,
            true,
            Some((5, 3)),
        ),
        (
            max_unavailable(IntOrString::Int(9)),
            1,
            5,
            true,
            Some((5, 0)),
        ),
        (max_unavailable(percent("30%")), 1, 7, true, Some((7, 4))),
        (max_unavailable(percent("30%")), 1, 3, true, Some((3, 2))),
        (max_unavailable(percent("thirty")), 1, 3, true, None),
        (
            PodDisruptionBudgetSpec::default(),
            5,
            5,
            false,
            Some((0, 0)),
        ),
    ];
    for (spec, pods, scale, scaled, want) in cases {
        assert_eq!(needs_scale(&spec), scaled, "{spec:?}");
        let got = pod_counts(&spec, pods, scale)
            .ok()
            .map(|counts| (counts.expected, counts.desired_healthy));
        assert_eq!(got, want, "{spec:?}");
    }
    // maxUnavailable wins when both are set.
    let both = PodDisruptionBudgetSpec {
        min_available: Some(IntOrString::Int(1)),
        ..max_unavailable(IntOrString::Int(1))
    };
    assert_eq!(pod_counts(&both, 9, 4).unwrap(), counts(4, 3));
}

fn summary(status: &PodDisruptionBudgetStatus) -> (i32, i32, i32, i32) {
    (
        status.disruptions_allowed.unwrap_or_default(),
        status.current_healthy.unwrap_or_default(),
        status.desired_healthy.unwrap_or_default(),
        status.expected_pods.unwrap_or_default(),
    )
}

fn condition(status: &PodDisruptionBudgetStatus) -> (&str, &str, &str) {
    let condition = status
        .conditions
        .iter()
        .flatten()
        .find(|c| c.type_ == DISRUPTION_ALLOWED)
        .unwrap();
    (&condition.status, &condition.reason, &condition.message)
}

#[test]
fn budget_counts_healthy_pods() {
    let ready = |n: usize| {
        (0..n)
            .map(|i| pod(&format!("p{i}"), true))
            .collect::<Vec<_>>()
    };
    let spec = min_available(IntOrString::Int(3));
    let cases = vec![
        (vec![], counts(0, 3), (0, 0, 3, 0)),
        (ready(1), counts(1, 3), (0, 1, 3, 1)),
        (ready(3), counts(3, 3), (0, 3, 3, 3)),
        (ready(4), counts(4, 3), (1, 4, 3, 4)),
        (ready(7), counts(7, 3), (4, 7, 3, 7)),
        // Unready and deleting pods are not healthy.
        (
            vec![pod("a", true), pod("b", false), deleting(pod("c", true))],
            counts(3, 1),
            (0, 1, 1, 3),
        ),
        // Nothing may be disrupted where nothing is expected.
        (ready(4), counts(0, 0), (0, 4, 0, 0)),
        (ready(4), counts(-1, 0), (0, 4, 0, -1)),
        (ready(2), counts(10, 5), (0, 2, 5, 10)),
    ];
    for (pods, counts, want) in cases {
        let budget = budget(&pdb(spec.clone(), None), &pods, counts, at(NOW));
        assert_eq!(summary(&budget.status), want);
        assert_eq!(budget.status.observed_generation, Some(3));
        assert_eq!(budget.status.disrupted_pods, None);
        assert_eq!(budget.recheck_at, None);
        let want_condition = if want.0 > 0 {
            ("True", SUFFICIENT_PODS, "")
        } else {
            ("False", INSUFFICIENT_PODS, "")
        };
        assert_eq!(condition(&budget.status), want_condition);
        assert_eq!(
            budget.status.conditions.as_ref().unwrap()[0].observed_generation,
            Some(3)
        );
        assert_eq!(
            budget.status.conditions.as_ref().unwrap()[0].last_transition_time,
            Time(at(NOW))
        );
    }
}

#[test]
fn granted_evictions_stay_recorded_until_deletion_or_timeout() {
    let recorded: BTreeMap<String, Time> = [
        ("p1", NOW),       // Dropped: deletion started.
        ("p2", NOW - 180), // Dropped: timed out.
        ("p3", NOW - 60),  // Stays.
        ("p4", NOW - 120), // Stays, on the edge: recorded and healthy at once.
        ("notthere", NOW), // Dropped: the pod is gone.
    ]
    .into_iter()
    .map(|(name, time)| (name.to_owned(), Time(at(time))))
    .collect();
    let status = PodDisruptionBudgetStatus {
        disrupted_pods: Some(recorded),
        ..PodDisruptionBudgetStatus::default()
    };
    let pods = [
        deleting(pod("p1", true)),
        pod("p2", true),
        pod("p3", true),
        pod("p4", true),
    ];
    let budget = budget(
        &pdb(min_available(IntOrString::Int(1)), Some(status)),
        &pods,
        counts(4, 1),
        at(NOW),
    );
    assert_eq!(summary(&budget.status), (1, 2, 1, 4));
    assert_eq!(
        budget.status.disrupted_pods,
        Some(BTreeMap::from([
            ("p3".to_owned(), Time(at(NOW - 60))),
            ("p4".to_owned(), Time(at(NOW - 120))),
        ]))
    );
    assert_eq!(budget.not_deleted, ["p2"]);
    assert_eq!(budget.recheck_at, Some(at(NOW)));
}

#[test]
fn conditions_keep_their_transition_time_and_their_neighbours() {
    let other = Condition {
        type_: "Other".into(),
        status: "True".into(),
        reason: "Because".into(),
        message: "kept".into(),
        observed_generation: None,
        last_transition_time: Time(at(5)),
    };
    let before = budget(
        &pdb(
            min_available(IntOrString::Int(1)),
            Some(PodDisruptionBudgetStatus {
                conditions: Some(vec![other.clone()]),
                ..PodDisruptionBudgetStatus::default()
            }),
        ),
        &[pod("a", true), pod("b", true)],
        counts(2, 1),
        at(NOW),
    )
    .status;
    assert_eq!(before.conditions.as_ref().unwrap()[0], other);
    assert_eq!(condition(&before), ("True", SUFFICIENT_PODS, ""));

    // Still allowed later: the time of the transition stays.
    let current = pdb(min_available(IntOrString::Int(1)), Some(before.clone()));
    let same = budget(
        &current,
        &[pod("a", true), pod("b", true)],
        counts(2, 1),
        at(NOW + 50),
    );
    assert_eq!(same.status, before);
    assert!(status_is_current(&current, &same.status));

    let fewer = budget(&current, &[pod("a", true)], counts(1, 1), at(NOW + 50)).status;
    assert_eq!(condition(&fewer), ("False", INSUFFICIENT_PODS, ""));
    assert_eq!(
        fewer.conditions.as_ref().unwrap()[1].last_transition_time,
        Time(at(NOW + 50))
    );
    assert!(!status_is_current(&current, &fewer));
}

#[test]
fn a_status_is_current_only_for_its_generation_and_condition() {
    let spec = min_available(IntOrString::Int(1));
    let pods = [pod("a", true), pod("b", true)];
    let wanted = budget(&pdb(spec.clone(), None), &pods, counts(2, 1), at(NOW)).status;
    assert!(!status_is_current(&pdb(spec.clone(), None), &wanted));
    assert!(status_is_current(
        &pdb(spec.clone(), Some(wanted.clone())),
        &wanted
    ));

    let mut newer = pdb(spec.clone(), Some(wanted.clone()));
    newer.metadata.generation = Some(4);
    assert!(!status_is_current(&newer, &wanted));

    let mut without_condition = wanted.clone();
    without_condition.conditions = None;
    assert!(!status_is_current(
        &pdb(spec.clone(), Some(without_condition)),
        &wanted
    ));

    let failed = fail_safe(
        &pdb(spec.clone(), Some(wanted.clone())),
        &Error::Invalid("found no controllers for pod \"a\"".into()),
        at(NOW + 9),
    );
    assert_eq!(failed.disruptions_allowed, Some(0));
    assert_eq!(failed.current_healthy, Some(2));
    assert_eq!(
        condition(&failed),
        ("False", SYNC_FAILED, "found no controllers for pod \"a\"")
    );
    assert_eq!(
        failed.conditions.as_ref().unwrap()[0].last_transition_time,
        Time(at(NOW + 9))
    );
    // A sync that works again has to write, whatever the numbers say.
    let mut recovered = wanted.clone();
    recovered.disruptions_allowed = Some(0);
    assert!(!status_is_current(&pdb(spec, Some(failed)), &recovered));
}

fn evictable(allowed: i32, healthy: i32, desired: i32) -> PodDisruptionBudget {
    let mut status = PodDisruptionBudgetStatus {
        disruptions_allowed: Some(allowed),
        current_healthy: Some(healthy),
        desired_healthy: Some(desired),
        expected_pods: Some(healthy),
        observed_generation: Some(3),
        ..PodDisruptionBudgetStatus::default()
    };
    update_disruption_allowed_condition(&mut status, at(NOW - 500));
    pdb(min_available(IntOrString::Int(desired)), Some(status))
}

fn cause(status: &Status) -> &str {
    let causes = &status.details.as_ref().unwrap().causes;
    assert_eq!(causes.len(), 1);
    assert_eq!(causes[0].cause_type, DISRUPTION_BUDGET_CAUSE);
    &causes[0].message
}

#[test]
fn an_eviction_spends_one_disruption() {
    let mut pdb = evictable(2, 5, 3);
    check_and_decrement(&mut pdb, "p1", at(NOW), false).unwrap();
    let status = pdb.status.as_ref().unwrap();
    assert_eq!(status.disruptions_allowed, Some(1));
    assert_eq!(
        status.disrupted_pods,
        Some(BTreeMap::from([("p1".to_owned(), Time(at(NOW)))]))
    );
    assert_eq!(condition(status), ("True", SUFFICIENT_PODS, ""));

    // The last one flips the condition.
    check_and_decrement(&mut pdb, "p2", at(NOW + 1), false).unwrap();
    let status = pdb.status.as_ref().unwrap();
    assert_eq!(status.disruptions_allowed, Some(0));
    assert_eq!(status.disrupted_pods.as_ref().unwrap().len(), 2);
    assert_eq!(condition(status), ("False", INSUFFICIENT_PODS, ""));
    assert_eq!(
        status.conditions.as_ref().unwrap()[0].last_transition_time,
        Time(at(NOW + 1))
    );

    let refused = check_and_decrement(&mut pdb, "p3", at(NOW + 2), false).unwrap_err();
    assert_eq!(refused.code, 429);
    assert_eq!(refused.reason, Reason::TooManyRequests);
    assert_eq!(
        refused.message,
        "Cannot evict pod as it would violate the pod's disruption budget."
    );
    assert_eq!(refused.details.as_ref().unwrap().retry_after_seconds, 0);
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar does not allow evicting pods currently"
    );
    assert_eq!(
        pdb.status
            .as_ref()
            .unwrap()
            .disrupted_pods
            .as_ref()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn a_dry_run_checks_without_spending() {
    let mut pdb = evictable(1, 4, 3);
    let before = pdb.clone();
    check_and_decrement(&mut pdb, "p1", at(NOW), true).unwrap();
    assert_eq!(pdb, before);
    let mut exhausted = evictable(0, 3, 3);
    assert!(check_and_decrement(&mut exhausted, "p1", at(NOW), true).is_err());
}

#[test]
fn refused_evictions_say_why() {
    let mut exhausted = evictable(0, 3, 3);
    let refused = check_and_decrement(&mut exhausted, "p", at(NOW), false).unwrap_err();
    assert_eq!(refused.code, 429);
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar needs 3 healthy pods and has 3 currently"
    );

    let mut failed = evictable(1, 4, 3);
    failed.status = Some(fail_safe(
        &failed,
        &Error::Invalid("it broke".into()),
        at(NOW),
    ));
    let refused = check_and_decrement(&mut failed, "p", at(NOW), false).unwrap_err();
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar does not allow evicting pods currently because it failed sync: it broke"
    );

    let mut explained = evictable(0, 4, 3);
    let status = explained.status.as_mut().unwrap();
    status.conditions.as_mut().unwrap()[0].message = "wait for it".into();
    let refused = check_and_decrement(&mut explained, "p", at(NOW), false).unwrap_err();
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar does not allow evicting pods currently (InsufficientPods): wait for it"
    );

    // The status is older than the spec.
    let mut stale = evictable(5, 9, 3);
    stale.metadata.generation = Some(4);
    let refused = check_and_decrement(&mut stale, "p", at(NOW), false).unwrap_err();
    assert_eq!(refused, budget_still_processed("foobar"));
    assert_eq!(refused.code, 429);
    assert_eq!(refused.details.as_ref().unwrap().retry_after_seconds, 10);
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar is still being processed by the server."
    );
    assert_eq!(stale.status.as_ref().unwrap().disruptions_allowed, Some(5));

    // No status at all is a status for generation zero.
    let mut fresh = pdb(min_available(IntOrString::Int(1)), None);
    let refused = check_and_decrement(&mut fresh, "p", at(NOW), false).unwrap_err();
    assert_eq!(refused, budget_still_processed("foobar"));

    let mut negative = evictable(-1, 3, 3);
    let refused = check_and_decrement(&mut negative, "p", at(NOW), false).unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "poddisruptionbudget.policy \"foobar\" is forbidden: pdb disruptions allowed is negative"
    );
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar does not allow evicting pods currently: pdb disruptions allowed is negative"
    );

    let mut crowded = evictable(5, 9, 3);
    let pending = |n: usize| {
        (0..n)
            .map(|i| (format!("pod-{i}"), Time(at(NOW))))
            .collect::<BTreeMap<_, _>>()
    };
    crowded.status.as_mut().unwrap().disrupted_pods = Some(pending(MAX_DISRUPTED_PODS));
    check_and_decrement(&mut crowded, "one-more", at(NOW), false).unwrap();
    let refused = check_and_decrement(&mut crowded, "p", at(NOW), false).unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "poddisruptionbudget.policy \"foobar\" is forbidden: DisruptedPods map too big - too many evictions not confirmed by PDB controller"
    );
    assert_eq!(
        cause(&refused),
        "The disruption budget foobar does not allow evicting pods currently: too many pending evictions not confirmed by PDB controller"
    );
}

#[test]
fn unhealthy_pods_and_pods_that_do_not_run_bypass_the_budget() {
    let phase = |phase: &str| {
        let mut pod = pod("p", true);
        pod.status.as_mut().unwrap().phase = Some(phase.into());
        pod
    };
    assert!(can_ignore_budget(&phase("Pending")));
    assert!(can_ignore_budget(&phase("Succeeded")));
    assert!(can_ignore_budget(&phase("Failed")));
    assert!(!can_ignore_budget(&phase("Running")));
    assert!(!can_ignore_budget(&phase("Unknown")));
    assert!(can_ignore_budget(&deleting(phase("Running"))));

    // IfHealthyBudget, the default: only while the healthy pods alone meet a real budget.
    assert!(unhealthy_pod_evictable(&evictable(0, 3, 3)));
    assert!(unhealthy_pod_evictable(&evictable(1, 4, 3)));
    assert!(!unhealthy_pod_evictable(&evictable(0, 2, 3)));
    assert!(!unhealthy_pod_evictable(&evictable(0, 2, 0)));
    assert!(!unhealthy_pod_evictable(&pdb(
        min_available(IntOrString::Int(1)),
        None
    )));
    let mut explicit = evictable(0, 2, 3);
    explicit
        .spec
        .as_mut()
        .unwrap()
        .unhealthy_pod_eviction_policy = Some("IfHealthyBudget".into());
    assert!(!unhealthy_pod_evictable(&explicit));
    let mut always = evictable(0, 2, 3);
    always.spec.as_mut().unwrap().unhealthy_pod_eviction_policy = Some("AlwaysAllow".into());
    assert!(unhealthy_pod_evictable(&always));
}

#[test]
fn selectors_print_the_way_events_expect() {
    assert_eq!(go_selector(None), "nil");
    assert_eq!(
        go_selector(Some(&LabelSelector::default())),
        "&LabelSelector{MatchLabels:map[string]string{},MatchExpressions:[]LabelSelectorRequirement{},}"
    );
    let selector = LabelSelector {
        match_labels: Some(BTreeMap::from([
            ("foo".to_owned(), "bar".to_owned()),
            ("a".to_owned(), "b".to_owned()),
        ])),
        match_expressions: Some(vec![LabelSelectorRequirement {
            key: "tier".into(),
            operator: "In".into(),
            values: Some(vec!["web".into(), "api".into()]),
        }]),
    };
    assert_eq!(
        go_selector(Some(&selector)),
        "&LabelSelector{MatchLabels:map[string]string{a: b,foo: bar,},MatchExpressions:[]LabelSelectorRequirement{LabelSelectorRequirement{Key:tier,Operator:In,Values:[web api],},},}"
    );
}

#[test]
fn builtin_owner_kinds_resolve() {
    let targets = BuiltinScaleTargets;
    let scalable = |api_version, kind| {
        targets
            .resolve(api_version, kind)
            .map(|target| (target.resource.to_string(), target.scalable))
    };
    assert_eq!(
        scalable("apps/v1", "Deployment"),
        Some((DEPLOYMENTS.to_string(), true))
    );
    assert_eq!(
        scalable("apps/v1", "ReplicaSet"),
        Some((REPLICA_SETS.to_string(), true))
    );
    assert_eq!(
        scalable("apps/v1", "StatefulSet"),
        Some((STATEFUL_SETS.to_string(), true))
    );
    assert_eq!(
        scalable("v1", "ReplicationController"),
        Some((REPLICATION_CONTROLLERS.to_string(), true))
    );
    assert_eq!(
        scalable("apps/v1", "DaemonSet"),
        Some((DAEMON_SETS.to_string(), false))
    );
    assert_eq!(scalable("batch/v1", "Job"), Some((JOBS.to_string(), false)));
    assert_eq!(scalable("apps/v1beta1", "Deployment"), None);
    assert_eq!(scalable("apps.test.io/v1", "TestWorkload"), None);
}

#[test]
fn disruption_conditions_go_stale_after_two_minutes() {
    let target = |status: &str, reason: &str, since: i64| {
        let mut pod = pod("p", true);
        pod.status
            .as_mut()
            .unwrap()
            .conditions
            .as_mut()
            .unwrap()
            .push(PodCondition {
                type_: DISRUPTION_TARGET.into(),
                status: status.into(),
                reason: Some(reason.into()),
                last_transition_time: Some(Time(at(since))),
                ..PodCondition::default()
            });
        pod
    };
    let wait = |pod: &Pod| stale_disruption_wait(pod, at(NOW)).map(|wait| wait.as_secs());
    assert_eq!(wait(&pod("p", true)), None);
    assert_eq!(
        wait(&target("True", "EvictionByEvictionAPI", NOW)),
        Some(120)
    );
    assert_eq!(
        wait(&target("True", "EvictionByEvictionAPI", NOW - 30)),
        Some(90)
    );
    assert_eq!(
        wait(&target("True", "EvictionByEvictionAPI", NOW - 120)),
        Some(0)
    );
    assert_eq!(
        wait(&target("True", "EvictionByEvictionAPI", NOW - 500)),
        Some(0)
    );
    assert_eq!(
        wait(&target("False", "EvictionByEvictionAPI", NOW - 500)),
        None
    );
    assert_eq!(
        wait(&target("True", "TerminationByKubelet", NOW - 500)),
        None
    );
    assert_eq!(
        wait(&deleting(target(
            "True",
            "EvictionByEvictionAPI",
            NOW - 500
        ))),
        None
    );
    let mut finished = target("True", "EvictionByEvictionAPI", NOW - 500);
    finished.status.as_mut().unwrap().phase = Some("Failed".into());
    assert_eq!(wait(&finished), None);
}

const NS: &str = "default";

fn start(h: &mut Harness) {
    let controller = DisruptionController::new(&h.ctx, Arc::new(BuiltinScaleTargets));
    h.start(controller);
}

fn budget_json(name: &str, spec: &Value) -> Value {
    let mut spec = spec.clone();
    if spec.get("selector").is_none() {
        spec["selector"] = json!({"matchLabels": {"foo": "bar"}});
    }
    json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": NS},
        "spec": spec,
    })
}

fn workload(
    api_version: &str,
    kind: &str,
    name: &str,
    replicas: i32,
    owner: Option<&Value>,
) -> Value {
    json!({
        "apiVersion": api_version,
        "kind": kind,
        "metadata": {
            "name": name,
            "namespace": NS,
            "ownerReferences": owner.map(|owner| json!([owner])),
        },
        "spec": {"replicas": replicas, "selector": {"matchLabels": {"foo": "bar"}}},
    })
}

fn controller_ref(api_version: &str, kind: &str, object: &Object) -> Value {
    json!({
        "apiVersion": api_version,
        "kind": kind,
        "name": &*object.meta.name,
        "uid": &*object.meta.uid,
        "controller": true,
    })
}

/// Creates a pod with the selected label and makes it ready.
async fn ready_pod(h: &Harness, name: &str, owner: Option<&Value>) {
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": NS,
            "labels": {"foo": "bar"},
            "ownerReferences": owner.map(|owner| json!([owner])),
        },
        "spec": {"containers": [{"name": "main", "image": "registry.example/app:1"}]},
    });
    h.create(&PODS, NS, &pod).await;
    h.run_pod(NS, name).await;
}

async fn status_of(h: &Harness, name: &str) -> PodDisruptionBudgetStatus {
    h.get::<PodDisruptionBudget>(&POD_DISRUPTION_BUDGETS, NS, name)
        .await
        .status
        .unwrap_or_default()
}

async fn reasons(h: &Harness) -> Vec<String> {
    h.events()
        .await
        .into_iter()
        .map(|(reason, _)| reason)
        .collect()
}

async fn message(h: &Harness, reason: &str) -> String {
    let events = h.events().await;
    let found = events.into_iter().find(|(r, _)| r == reason);
    found.unwrap_or_else(|| panic!("no {reason} event")).1
}

#[tokio::test(start_paused = true)]
async fn a_budget_follows_the_pods_of_its_replica_set() {
    let mut h = Harness::new();
    start(&mut h);
    let rs = h
        .create(
            &REPLICA_SETS,
            NS,
            &workload("apps/v1", "ReplicaSet", "rs", 3, None),
        )
        .await;
    let owner = controller_ref("apps/v1", "ReplicaSet", &rs);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"maxUnavailable": 1})),
    )
    .await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 0, 0, 0));
    assert_eq!(status.observed_generation, Some(1));
    assert_eq!(condition(&status), ("False", INSUFFICIENT_PODS, ""));
    assert_eq!(message(&h, "NoPods").await, "No matching pods found");

    for (i, want) in [(0, 1, 2, 3), (0, 2, 2, 3), (1, 3, 2, 3)]
        .into_iter()
        .enumerate()
    {
        ready_pod(&h, &format!("pod-{i}"), Some(&owner)).await;
        h.settle().await;
        let status = status_of(&h, "foobar").await;
        assert_eq!(summary(&status), want);
    }
    let status = status_of(&h, "foobar").await;
    assert_eq!(condition(&status), ("True", SUFFICIENT_PODS, ""));
    assert_eq!(status.disrupted_pods, None);

    h.unready_pod(NS, "pod-1").await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 2, 2, 3));
    assert_eq!(condition(&status), ("False", INSUFFICIENT_PODS, ""));

    // A new spec is observed.
    h.patch(
        &POD_DISRUPTION_BUDGETS,
        NS,
        "foobar",
        &json!({"spec": {"maxUnavailable": "34%"}}),
    )
    .await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (1, 2, 1, 3));
    assert_eq!(status.observed_generation, Some(2));

    h.delete(&PODS, NS, "pod-0").await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 1, 1, 3));
    assert!(!reasons(&h).await.contains(&"UnmanagedPods".to_owned()));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn scale_comes_from_the_deployment_behind_a_replica_set() {
    let mut h = Harness::new();
    start(&mut h);
    let deployment = h
        .create(
            &DEPLOYMENTS,
            NS,
            &workload("apps/v1", "Deployment", "web", 5, None),
        )
        .await;
    let rs = h
        .create(
            &REPLICA_SETS,
            NS,
            &workload(
                "apps/v1",
                "ReplicaSet",
                "web-1",
                2,
                Some(&controller_ref("apps/v1", "Deployment", &deployment)),
            ),
        )
        .await;
    let stateful = h
        .create(
            &STATEFUL_SETS,
            NS,
            &workload("apps/v1", "StatefulSet", "db", 3, None),
        )
        .await;
    let rc = h
        .create(
            &REPLICATION_CONTROLLERS,
            NS,
            &workload("v1", "ReplicationController", "old", 4, None),
        )
        .await;
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"minAvailable": "50%"})),
    )
    .await;
    ready_pod(
        &h,
        "web-1-a",
        Some(&controller_ref("apps/v1", "ReplicaSet", &rs)),
    )
    .await;
    ready_pod(
        &h,
        "web-1-b",
        Some(&controller_ref("apps/v1", "ReplicaSet", &rs)),
    )
    .await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 2, 3, 5));

    ready_pod(
        &h,
        "db-0",
        Some(&controller_ref("apps/v1", "StatefulSet", &stateful)),
    )
    .await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 3, 4, 8));

    let owner = controller_ref("v1", "ReplicationController", &rc);
    for name in ["old-a", "old-b", "old-c", "old-d"] {
        ready_pod(&h, name, Some(&owner)).await;
    }
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (1, 7, 6, 12));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_integer_minimum_needs_no_controllers() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"minAvailable": 3, "selector": {}})),
    )
    .await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 0, 3, 0));
    for i in 0..4 {
        ready_pod(&h, &format!("yo-yo-yo-{i}"), None).await;
        h.settle().await;
    }
    assert_eq!(summary(&status_of(&h, "foobar").await), (1, 4, 3, 4));
    h.unready_pod(NS, "yo-yo-yo-0").await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 3, 3, 4));
    assert!(!reasons(&h).await.contains(&"UnmanagedPods".to_owned()));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_without_a_controller_are_reported() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"minAvailable": "28%"})),
    )
    .await;
    ready_pod(&h, "naked", None).await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 1, 0, 0));
    assert_eq!(condition(&status), ("False", INSUFFICIENT_PODS, ""));
    assert_eq!(
        message(&h, "UnmanagedPods").await,
        "Pods selected by this PodDisruptionBudget (selector: &LabelSelector{MatchLabels:map[string]string{foo: bar,},MatchExpressions:[]LabelSelectorRequirement{},}) were found to be unmanaged. As a result, the status of the PDB cannot be calculated correctly, which may result in undefined behavior. To account for these pods please set \".spec.minAvailable\" field of the PDB to an integer value."
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_sync_allows_no_disruption() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"minAvailable": 1})),
    )
    .await;
    let unknown = json!({
        "apiVersion": "apps.test.io/v1",
        "kind": "TestWorkload",
        "name": "fake-controller",
        "uid": "b7329742-8daa-493a-8881-6ca07139172b",
        "controller": true,
    });
    ready_pod(&h, "a", Some(&unknown)).await;
    ready_pod(&h, "b", Some(&unknown)).await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (1, 2, 1, 2));

    h.patch(
        &POD_DISRUPTION_BUDGETS,
        NS,
        "foobar",
        &json!({"spec": {"minAvailable": "28%"}}),
    )
    .await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(status.disruptions_allowed, Some(0));
    let error = "no matches for kind \"TestWorkload\" in version \"apps.test.io/v1\"";
    assert_eq!(condition(&status), ("False", SYNC_FAILED, error));
    assert_eq!(
        message(&h, "CalculateExpectedPodCountFailed").await,
        format!("Failed to calculate the number of expected pods: {error}")
    );

    // An owner whose resource has no scale.
    let daemon_set = h
        .create(
            &DAEMON_SETS,
            NS,
            &workload("apps/v1", "DaemonSet", "agent", 0, None),
        )
        .await;
    h.delete(&PODS, NS, "a").await;
    h.delete(&PODS, NS, "b").await;
    ready_pod(
        &h,
        "agent-x",
        Some(&controller_ref("apps/v1", "DaemonSet", &daemon_set)),
    )
    .await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(
        condition(&status),
        (
            "False",
            SYNC_FAILED,
            "daemonsets.apps does not implement the scale subresource"
        )
    );

    // An owner that is gone.
    h.delete(&PODS, NS, "agent-x").await;
    let gone = json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "gone", "uid": "u-gone", "controller": true});
    ready_pod(&h, "orphan", Some(&gone)).await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(
        condition(&status),
        (
            "False",
            SYNC_FAILED,
            "found no controllers for pod \"orphan\""
        )
    );

    // Back to a spec that needs no scale: the budget recovers.
    h.patch(
        &POD_DISRUPTION_BUDGETS,
        NS,
        "foobar",
        &json!({"spec": {"minAvailable": 0}}),
    )
    .await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (1, 1, 0, 1));
    assert_eq!(condition(&status), ("True", SUFFICIENT_PODS, ""));
    h.stop().await;
}

struct TestWorkloads;

impl ScaleTargets for TestWorkloads {
    fn resolve(&self, api_version: &str, kind: &str) -> Option<ScaleTarget> {
        (api_version == "apps.test.io/v1" && kind == "TestWorkload").then(|| ScaleTarget {
            resource: GroupVersionResource::new("apps.test.io", "v1", "testworkloads"),
            scalable: true,
        })
    }
}

#[tokio::test(start_paused = true)]
async fn other_owners_are_scaled_through_their_scale_subresource() {
    let mut h = Harness::new();
    h.start(DisruptionController::new(&h.ctx, Arc::new(TestWorkloads)));
    let uid = "b7329742-8daa-493a-8881-6ca07139172b";
    let resource = GroupVersionResource::new("apps.test.io", "v1", "testworkloads");
    h.serve_scale(ResourceRef::namespaced(resource, NS, "custom"), uid, 10);
    let owner = json!({
        "apiVersion": "apps.test.io/v1",
        "kind": "TestWorkload",
        "name": "custom",
        "uid": uid,
        "controller": true,
    });
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"maxUnavailable": 5})),
    )
    .await;
    for i in 0..4 {
        ready_pod(&h, &format!("pod-{i}"), Some(&owner)).await;
    }
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (0, 4, 5, 10));
    for i in 4..7 {
        ready_pod(&h, &format!("pod-{i}"), Some(&owner)).await;
    }
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (2, 7, 5, 10));

    // Same name, another object: not the pods' controller.
    let stranger = json!({
        "apiVersion": "apps.test.io/v1",
        "kind": "TestWorkload",
        "name": "custom",
        "uid": "someone-else",
        "controller": true,
    });
    ready_pod(&h, "strange", Some(&stranger)).await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(
        condition(&status),
        (
            "False",
            SYNC_FAILED,
            "found no controllers for pod \"strange\""
        )
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_granted_eviction_counts_until_the_pod_goes_or_time_runs_out() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("foobar", &json!({"minAvailable": 2})),
    )
    .await;
    for name in ["p1", "p2", "p3"] {
        ready_pod(&h, name, None).await;
    }
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (1, 3, 2, 3));

    // What an eviction does.
    let evict = async |pod: &str| {
        let object = h
            .try_get(&POD_DISRUPTION_BUDGETS, NS, "foobar")
            .await
            .unwrap();
        let mut pdb: PodDisruptionBudget = object.decode().unwrap();
        check_and_decrement(&mut pdb, pod, h.now(), false)?;
        update_status(
            &*h.ctx.client,
            &POD_DISRUPTION_BUDGETS,
            &object,
            &pdb.status,
        )
        .await
        .unwrap();
        Ok::<(), Status>(())
    };
    evict("p1").await.unwrap();
    let granted = Time(Timestamp::from_second(h.now().as_second()).unwrap());
    assert_eq!(evict("p2").await.unwrap_err().code, 429);
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 2, 2, 3));
    assert_eq!(
        status.disrupted_pods,
        Some(BTreeMap::from([("p1".to_owned(), granted)]))
    );

    // The pod goes: its replacement restores the budget, the record is dropped.
    h.delete(&PODS, NS, "p1").await;
    h.settle().await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 2, 2, 2));
    assert_eq!(status.disrupted_pods, None);
    ready_pod(&h, "p4", None).await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "foobar").await), (1, 3, 2, 3));

    // The pod stays: after two minutes it counts again.
    evict("p2").await.unwrap();
    h.advance(Duration::from_secs(119)).await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (0, 2, 2, 3));
    assert_eq!(status.disrupted_pods.as_ref().map(BTreeMap::len), Some(1));
    h.advance(Duration::from_secs(2)).await;
    let status = status_of(&h, "foobar").await;
    assert_eq!(summary(&status), (1, 3, 2, 3));
    assert_eq!(status.disrupted_pods, None);
    assert_eq!(
        message(&h, "NotDeleted").await,
        "Pod was expected by PDB default/default to be deleted but it wasn't"
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_wake_every_budget_that_selects_or_selected_them() {
    let mut h = Harness::new();
    start(&mut h);
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("first", &json!({"minAvailable": 0})),
    )
    .await;
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json("second", &json!({"minAvailable": 0})),
    )
    .await;
    h.create(
        &POD_DISRUPTION_BUDGETS,
        NS,
        &budget_json(
            "other",
            &json!({"minAvailable": 0, "selector": {"matchLabels": {"foo": "baz"}}}),
        ),
    )
    .await;
    ready_pod(&h, "p", None).await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "first").await), (1, 1, 0, 1));
    assert_eq!(summary(&status_of(&h, "second").await), (1, 1, 0, 1));
    assert_eq!(summary(&status_of(&h, "other").await), (0, 0, 0, 0));
    assert_eq!(
        message(&h, "MultiplePodDisruptionBudgets").await,
        "Pod \"default\"/\"p\" matches multiple PodDisruptionBudgets [\"first\" \"second\"]. Overlapping PDBs are unsupported for eviction."
    );

    h.patch(
        &PODS,
        NS,
        "p",
        &json!({"metadata": {"labels": {"foo": "baz"}}}),
    )
    .await;
    h.settle().await;
    assert_eq!(summary(&status_of(&h, "first").await), (0, 0, 0, 0));
    assert_eq!(summary(&status_of(&h, "second").await), (0, 0, 0, 0));
    assert_eq!(summary(&status_of(&h, "other").await), (1, 1, 0, 1));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_disruption_that_never_came_is_taken_back() {
    let mut h = Harness::new();
    h.start(StaleDisruptionCleaner::new(&h.ctx));
    let target = |reason: &str| {
        json!({"status": {"conditions": [
            {"type": "Ready", "status": "True"},
            {
                "type": DISRUPTION_TARGET,
                "status": "True",
                "reason": reason,
                "message": "going away",
                "lastTransitionTime": Time(at(START)),
            },
        ]}})
    };
    for (name, reason) in [
        ("evicted", "EvictionByEvictionAPI"),
        ("kubelet", "TerminationByKubelet"),
    ] {
        ready_pod(&h, name, None).await;
        h.patch(&PODS, NS, name, &target(reason)).await;
    }
    ready_pod(&h, "untouched", None).await;

    let disruption_target = async |name: &str| {
        let pod: Value = h.get(&PODS, NS, name).await;
        let conditions = pod["status"]["conditions"].as_array().unwrap().clone();
        conditions
            .into_iter()
            .find(|c| c["type"] == DISRUPTION_TARGET)
    };
    h.advance(Duration::from_secs(119)).await;
    assert_eq!(
        disruption_target("evicted").await.unwrap()["status"],
        "True"
    );

    h.advance(Duration::from_secs(2)).await;
    let cleared = disruption_target("evicted").await.unwrap();
    assert_eq!(cleared["status"], "False");
    assert_eq!(cleared.get("reason"), None);
    assert_eq!(cleared.get("message"), None);
    assert_ne!(cleared["lastTransitionTime"], json!(Time(at(START))));
    let pod: Value = h.get(&PODS, NS, "evicted").await;
    assert_eq!(cleared["observedGeneration"], pod["metadata"]["generation"]);
    assert_eq!(pod["status"]["conditions"][0]["type"], "Ready");
    assert_eq!(pod["status"]["phase"], "Running");

    assert_eq!(
        disruption_target("kubelet").await.unwrap()["status"],
        "True"
    );
    assert_eq!(disruption_target("untouched").await, None);
    h.stop().await;
}
