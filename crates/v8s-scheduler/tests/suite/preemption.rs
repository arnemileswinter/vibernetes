use serde_json::{Value, json};
use v8s_api::selector::labels::Selector;
use v8s_scheduler::framework::{Cycle, feasible_nodes};
use v8s_scheduler::model::{Pod, Snapshot};
use v8s_scheduler::preemption::{
    Candidate, DisruptionBudget, NOT_ELIGIBLE_NEVER, NOT_ELIGIBLE_TERMINATING, Outcome, pick,
    preempt, select_victims,
};

use crate::support::{full_pod, node, object, pod, snapshot, with_pods};

fn workload(name: &str, priority: i32, cpu: &str, start: &str) -> Pod {
    full_pod(
        "default",
        name,
        json!({"app": name}),
        json!({
            "priority": priority,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": cpu}}}],
        }),
        json!({"startTime": start}),
    )
}

fn preemptor(priority: i32, cpu: &str, extra: Value) -> Pod {
    let mut spec = json!({
        "priority": priority,
        "containers": [{"name": "c", "resources": {"requests": {"cpu": cpu}}}],
    });
    for (name, value) in extra.as_object().unwrap() {
        spec[name] = value.clone();
    }
    pod("preemptor", json!({}), spec)
}

fn machine(name: &str, cpu: &str, pods: &[&Pod]) -> v8s_scheduler::model::NodeInfo {
    with_pods(
        node(
            name,
            json!({}),
            json!({}),
            json!({"cpu": cpu, "pods": "10"}),
        ),
        pods,
    )
}

fn budget(app: &str, allowed: i32) -> DisruptionBudget {
    DisruptionBudget {
        namespace: "default".into(),
        selector: Selector::from_set([("app", app)]),
        disruptions_allowed: allowed,
        disrupted_pods: Default::default(),
    }
}

fn run(pod: &Pod, cluster: &Snapshot, budgets: &[DisruptionBudget]) -> Outcome {
    let cycle = Cycle::new(pod, cluster).unwrap();
    let error = feasible_nodes(&cycle).unwrap_err();
    preempt(pod, cluster, Some(&cycle), &error, budgets)
}

fn victims(outcome: &Outcome) -> (String, Vec<String>) {
    match outcome {
        Outcome::Preempt(candidate) => (
            candidate.node.to_string(),
            candidate
                .victims
                .iter()
                .map(|v| v.meta.name.to_string())
                .collect(),
        ),
        other => panic!("expected a candidate, got {}", other.message()),
    }
}

const T1: &str = "2026-01-01T00:00:00Z";
const T2: &str = "2026-01-02T00:00:00Z";
const T3: &str = "2026-01-03T00:00:00Z";

#[test]
fn only_as_many_victims_as_needed_and_the_least_important() {
    let low = workload("low", 1, "2", T1);
    let mid = workload("mid", 5, "2", T1);
    let high = workload("high", 50, "2", T1);
    let cluster = snapshot(vec![machine("a", "6", &[&low, &mid, &high])]);
    let outcome = run(&preemptor(10, "2", json!({})), &cluster, &[]);
    assert_eq!(victims(&outcome), ("a".to_owned(), vec!["low".to_owned()]));
    assert_eq!(
        outcome.message(),
        "preemption: found a potential placement for pod on node a, preempting 1 victims"
    );

    let outcome = run(&preemptor(10, "4", json!({})), &cluster, &[]);
    assert_eq!(
        victims(&outcome).1,
        ["mid", "low"],
        "most important victim first"
    );
}

#[test]
fn among_equal_priorities_the_newest_goes() {
    let old = workload("old", 1, "2", T1);
    let new = workload("new", 1, "2", T3);
    let unstarted = pod(
        "unstarted",
        json!({}),
        json!({
            "priority": 1,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}],
        }),
    );
    let cluster = snapshot(vec![machine("a", "4", &[&old, &new])]);
    assert_eq!(
        victims(&run(&preemptor(10, "2", json!({})), &cluster, &[])).1,
        ["new"]
    );
    let cluster = snapshot(vec![machine("a", "6", &[&old, &new, &unstarted])]);
    assert_eq!(
        victims(&run(&preemptor(10, "2", json!({})), &cluster, &[])).1,
        ["unstarted"]
    );
}

#[test]
fn pods_of_equal_or_higher_priority_are_safe() {
    let peer = workload("peer", 10, "2", T1);
    let cluster = snapshot(vec![machine("a", "2", &[&peer])]);
    let outcome = run(&preemptor(10, "2", json!({})), &cluster, &[]);
    assert_eq!(
        outcome.message(),
        "preemption: 0/1 nodes are available: 1 No preemption victims found for incoming pod."
    );
    assert!(matches!(outcome, Outcome::NoCandidate(_)));
}

#[test]
fn nodes_that_eviction_cannot_fix_are_not_tried() {
    let low = workload("low", 1, "2", T1);
    let cluster = snapshot(vec![
        with_pods(
            node(
                "tainted",
                json!({}),
                json!({"taints": [{"key": "k", "effect": "NoSchedule"}]}),
                json!({"cpu": "2", "pods": "10"}),
            ),
            &[&low],
        ),
        machine("small", "1", &[]),
    ]);
    let outcome = run(&preemptor(10, "2", json!({})), &cluster, &[]);
    assert_eq!(
        outcome.message(),
        "preemption: 0/2 nodes are available: 2 Preemption is not helpful for scheduling."
    );
}

#[test]
fn eviction_that_still_leaves_no_room_reports_why() {
    let low = workload("low", 1, "1", T1);
    let high = workload("high", 100, "2", T1);
    let cluster = snapshot(vec![
        machine("a", "3", &[&low, &high]),
        machine("b", "1", &[]),
    ]);
    let outcome = run(&preemptor(10, "2", json!({})), &cluster, &[]);
    assert_eq!(
        outcome.message(),
        "preemption: 0/2 nodes are available: 1 Insufficient cpu, \
         1 Preemption is not helpful for scheduling."
    );
}

#[test]
fn a_pod_that_never_preempts_does_not() {
    let low = workload("low", 1, "2", T1);
    let cluster = snapshot(vec![machine("a", "2", &[&low])]);
    let outcome = run(
        &preemptor(10, "2", json!({"preemptionPolicy": "Never"})),
        &cluster,
        &[],
    );
    assert!(matches!(outcome, Outcome::NotEligible(NOT_ELIGIBLE_NEVER)));
    assert_eq!(
        outcome.message(),
        "preemption: not eligible due to preemptionPolicy=Never."
    );
}

#[test]
fn a_pod_waits_for_victims_already_on_their_way_out() {
    let dying = Pod::decode(&object(&json!({
        "metadata": {
            "name": "dying", "namespace": "default", "uid": "dying",
            "deletionTimestamp": T2,
        },
        "spec": {
            "nodeName": "a", "priority": 1,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}],
        },
        "status": {"conditions": [
            {"type": "DisruptionTarget", "status": "True", "reason": "PreemptionByScheduler"},
        ]},
    })))
    .unwrap();
    assert!(dying.info.preempted);
    let cluster = snapshot(vec![machine("a", "2", &[&dying])]);
    let waiting = full_pod(
        "default",
        "preemptor",
        json!({}),
        json!({"priority": 10, "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}]}),
        json!({"nominatedNodeName": "a"}),
    );
    let outcome = run(&waiting, &cluster, &[]);
    assert!(matches!(
        outcome,
        Outcome::NotEligible(NOT_ELIGIBLE_TERMINATING)
    ));

    // Without a nomination it looks for victims as usual.
    assert_eq!(
        victims(&run(&preemptor(10, "2", json!({})), &cluster, &[])).1,
        ["dying"]
    );
}

#[test]
fn disruption_budgets_are_spared_where_possible() {
    let guarded = workload("guarded", 1, "2", T1);
    let free = workload("free", 1, "2", T1);
    let cluster = snapshot(vec![machine("a", "4", &[&guarded, &free])]);
    let budgets = [budget("guarded", 0)];
    let outcome = run(&preemptor(10, "2", json!({})), &cluster, &budgets);
    assert_eq!(victims(&outcome).1, ["free"]);
    let Outcome::Preempt(candidate) = &outcome else {
        unreachable!()
    };
    assert_eq!(candidate.budget_violations, 0);

    // When both must go, the violation is counted.
    let outcome = run(&preemptor(10, "4", json!({})), &cluster, &budgets);
    let Outcome::Preempt(candidate) = &outcome else {
        panic!()
    };
    assert_eq!(candidate.victims.len(), 2);
    assert_eq!(candidate.budget_violations, 1);

    // A budget with room left, or one that already counts the pod as disrupted, is not
    // violated.
    let mut counted = budget("guarded", 0);
    counted.disrupted_pods.insert("guarded".into());
    for budgets in [[budget("guarded", 1)], [counted]] {
        let Outcome::Preempt(candidate) = run(&preemptor(10, "4", json!({})), &cluster, &budgets)
        else {
            panic!()
        };
        assert_eq!(candidate.budget_violations, 0);
    }
}

#[test]
fn the_node_with_fewer_budget_violations_wins() {
    let guarded = workload("guarded", 1, "2", T1);
    let free = workload("free", 5, "2", T1);
    let cluster = snapshot(vec![
        machine("a", "2", &[&guarded]),
        machine("b", "2", &[&free]),
    ]);
    let outcome = run(
        &preemptor(10, "2", json!({})),
        &cluster,
        &[budget("guarded", 0)],
    );
    assert_eq!(victims(&outcome), ("b".to_owned(), vec!["free".to_owned()]));
    // Without the budget the lower-priority victim is the cheaper one.
    assert_eq!(
        victims(&run(&preemptor(10, "2", json!({})), &cluster, &[])).0,
        "a"
    );
}

#[test]
fn the_node_with_the_least_important_victim_wins() {
    const DEVICE: &str = "example.com/device";
    let holder = |name: &str, priority: i32, start: &str| {
        full_pod(
            "default",
            name,
            json!({}),
            json!({
                "priority": priority,
                "containers": [{"name": "c", "resources": {"requests": {DEVICE: "2"}}}],
            }),
            json!({"startTime": start}),
        )
    };
    let bystander = |name: &str| {
        full_pod(
            "default",
            name,
            json!({}),
            json!({"containers": [{"name": "c"}]}),
            json!({"startTime": T1}),
        )
    };
    let host = |name: &str, pods: &[&Pod]| {
        with_pods(
            node(
                name,
                json!({}),
                json!({}),
                json!({"cpu": "4", "pods": "10", DEVICE: "5"}),
            ),
            pods,
        )
    };
    let low = holder("low", 1, T1);
    let peer = holder("peer", 100, T2);
    let first = holder("first", 100, T1);
    let second = holder("second", 100, T2);
    let (idle_a, idle_b) = (bystander("idle-a"), bystander("idle-b"));
    let cluster = snapshot(vec![
        host("agent", &[&low, &peer, &idle_a]),
        host("server", &[&first, &second, &idle_b]),
    ]);
    let critical = pod(
        "critical",
        json!({}),
        json!({
            "priority": 2_000_000_000,
            "containers": [{"name": "c", "resources": {"requests": {DEVICE: "2"}}}],
        }),
    );
    assert_eq!(
        victims(&run(&critical, &cluster, &[])),
        ("agent".to_owned(), vec!["low".to_owned()])
    );
}

fn candidate(node: &str, victims: &[&Pod], budget_violations: usize) -> Candidate {
    Candidate {
        node: node.into(),
        victims: victims
            .iter()
            .map(|p| std::sync::Arc::clone(&p.info))
            .collect(),
        budget_violations,
    }
}

#[test]
fn candidates_are_ranked_by_how_little_they_hurt() {
    let p = |name: &str, priority: i32, start: &str| workload(name, priority, "1", start);
    let chosen = |candidates: Vec<Candidate>| pick(candidates).unwrap().node.to_string();

    // The lowest highest-priority victim.
    assert_eq!(
        chosen(vec![
            candidate("a", &[&p("a1", 5, T1)], 0),
            candidate("b", &[&p("b1", 3, T1), &p("b2", 3, T1)], 0),
        ]),
        "b"
    );
    // Then the lowest sum of priorities.
    assert_eq!(
        chosen(vec![
            candidate("a", &[&p("a1", 5, T1), &p("a2", 4, T1)], 0),
            candidate("b", &[&p("b1", 5, T1), &p("b2", 1, T1)], 0),
        ]),
        "b"
    );
    // A negative priority still counts as a victim in the sum.
    assert_eq!(
        chosen(vec![
            candidate(
                "a",
                &[&p("a1", 5, T1), &p("a2", -10, T1), &p("a3", -10, T1)],
                0
            ),
            candidate("b", &[&p("b1", 5, T1), &p("b2", -3, T1)], 0),
        ]),
        "b"
    );
    // Then the fewest victims; sums equal here.
    assert_eq!(
        chosen(vec![
            candidate("a", &[&p("a1", 5, T1), &p("a2", 0, T1)], 1),
            candidate("b", &[&p("b1", 9, T1)], 0),
        ]),
        "b",
        "but budget violations come first of all"
    );
    // Then the node whose top victims started last.
    assert_eq!(
        chosen(vec![
            candidate("a", &[&p("a1", 5, T1), &p("a2", 3, T3)], 0),
            candidate("b", &[&p("b1", 5, T2), &p("b2", 3, T1)], 0),
        ]),
        "b"
    );
    // And finally the first.
    assert_eq!(
        chosen(vec![
            candidate("a", &[&p("a1", 5, T1)], 0),
            candidate("b", &[&p("b1", 5, T1)], 0)
        ]),
        "a"
    );
    assert!(pick(Vec::new()).is_none());
}

#[test]
fn victims_are_chosen_with_anti_affinity_in_mind() {
    let rival = full_pod(
        "default",
        "rival",
        json!({"app": "db"}),
        json!({"priority": 1, "containers": [{"name": "c"}]}),
        json!({"startTime": T1}),
    );
    let bystander = workload("bystander", 1, "1", T1);
    let cluster = snapshot(vec![with_pods(
        node(
            "a",
            json!({"host": "a"}),
            json!({}),
            json!({"cpu": "8", "pods": "10"}),
        ),
        &[&rival, &bystander],
    )]);
    let exclusive = preemptor(
        10,
        "1",
        json!({"affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"labelSelector": {"matchLabels": {"app": "db"}}, "topologyKey": "host"},
        ]}}}),
    );
    let cycle = Cycle::new(&exclusive, &cluster).unwrap();
    let (victims, violations) = select_victims(&cycle, &cluster.nodes[0], &[]).unwrap();
    assert_eq!(victims.len(), 1);
    assert_eq!(&*victims[0].meta.name, "rival");
    assert_eq!(violations, 0);
}
