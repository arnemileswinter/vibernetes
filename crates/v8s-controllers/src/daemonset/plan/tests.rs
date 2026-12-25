use k8s_openapi::jiff::SignedDuration;
use serde_json::{Value, json};

use super::*;

const NOW: i64 = 10_000;
const HASH: &str = "new";

fn now() -> Timestamp {
    Timestamp::from_second(NOW).unwrap()
}

fn rfc3339(seconds: i64) -> String {
    Timestamp::from_second(seconds).unwrap().to_string()
}

#[derive(Clone)]
struct P(Value);

/// A scheduled, running pod of the revision `hash`, created at second 0.
fn p(name: &str, hash: &str) -> P {
    P(json!({
        "metadata": {
            "name": name,
            "creationTimestamp": rfc3339(0),
            "labels": {"controller-revision-hash": hash},
        },
        "spec": {"nodeName": "bound"},
        "status": {"phase": "Running"},
    }))
}

impl P {
    fn created(mut self, seconds: i64) -> Self {
        self.0["metadata"]["creationTimestamp"] = rfc3339(seconds).into();
        self
    }

    fn ready_since(mut self, seconds: i64) -> Self {
        self.0["status"]["conditions"] = json!([{
            "type": "Ready", "status": "True", "lastTransitionTime": rfc3339(seconds),
        }]);
        self
    }

    fn ready(self) -> Self {
        self.ready_since(0)
    }

    fn deleting(mut self) -> Self {
        self.0["metadata"]["deletionTimestamp"] = rfc3339(NOW).into();
        self
    }

    fn unscheduled(mut self) -> Self {
        self.0["spec"] = json!({});
        self
    }

    fn phase(mut self, phase: &str) -> Self {
        self.0["status"]["phase"] = phase.into();
        self
    }

    fn generation(mut self, generation: &str) -> Self {
        self.0["metadata"]["labels"] = json!({"pod-template-generation": generation});
        self
    }

    fn build(self) -> Pod {
        serde_json::from_value(self.0).unwrap()
    }
}

fn pods(pods: &[P]) -> Vec<Pod> {
    pods.iter().cloned().map(P::build).collect()
}

fn node_pods(nodes: &[(&str, &[P])]) -> NodePods {
    nodes
        .iter()
        .map(|(node, on_node)| ((*node).to_owned(), pods(on_node)))
        .collect()
}

fn revision(min_ready_seconds: i32) -> Revision<'static> {
    Revision {
        hash: HASH,
        template_generation: None,
        min_ready_seconds,
        now: now(),
    }
}

fn strategy(value: Value) -> UpdateStrategy {
    serde_json::from_value(value).unwrap()
}

fn rolling(field: &str, value: Value) -> UpdateStrategy {
    let mut rolling = json!({"maxUnavailable": 0, "maxSurge": 0});
    rolling[field] = value;
    strategy(json!({"type": "RollingUpdate", "rollingUpdate": rolling}))
}

fn max_unavailable(value: Value) -> UpdateStrategy {
    rolling("maxUnavailable", value)
}

fn max_surge(value: Value) -> UpdateStrategy {
    rolling("maxSurge", value)
}

type NodeCase = (&'static str, (bool, bool), Option<Vec<P>>, NodePlan);
type SurgeCase = (&'static str, (bool, bool), i32, Vec<P>, NodePlan);

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn an_absent_strategy_is_a_rolling_update_losing_one_pod_at_a_time() {
    let absent = UpdateStrategy::default();
    assert!(absent.is_rolling_update() && !absent.allows_surge());
    assert_eq!(
        update_limits(&absent, 5).unwrap(),
        Limits {
            max_surge: 0,
            max_unavailable: 1,
            desired: 5
        }
    );
    let defaulted = strategy(json!({"type": "RollingUpdate", "rollingUpdate": {}}));
    assert_eq!(update_limits(&defaulted, 5).unwrap().max_unavailable, 1);
    let on_delete = strategy(json!({
        "type": "OnDelete", "rollingUpdate": {"maxUnavailable": 3, "maxSurge": 2},
    }));
    assert!(!on_delete.is_rolling_update() && !on_delete.allows_surge());
    assert!(max_surge(json!(1)).allows_surge());
    assert!(max_surge(json!("10%")).allows_surge());
    assert!(!max_surge(json!(0)).allows_surge());
    assert!(!max_surge(json!("bogus")).allows_surge());
}

#[test]
fn surge_and_unavailability_scale_with_the_nodes_to_schedule() {
    let cases = [
        ("no nodes", max_unavailable(json!(0)), 0, (0, 0)),
        ("two nodes", max_unavailable(json!(1)), 2, (0, 1)),
        (
            "neither surge nor unavailability",
            max_unavailable(json!(0)),
            2,
            (0, 1),
        ),
        (
            "no surge, no unavailability",
            max_surge(json!(0)),
            2,
            (0, 1),
        ),
        (
            "unavailable in percent",
            max_unavailable(json!("50%")),
            2,
            (0, 1),
        ),
        ("surge in percent", max_surge(json!("50%")), 2, (1, 0)),
        ("surge everything", max_surge(json!("100%")), 2, (2, 0)),
        (
            "percent rounds up",
            max_unavailable(json!("50%")),
            3,
            (0, 2),
        ),
        ("surge percent rounds up", max_surge(json!("1%")), 3, (1, 0)),
        (
            "both",
            strategy(json!({"rollingUpdate": {"maxUnavailable": "25%", "maxSurge": 3}})),
            10,
            (3, 3),
        ),
    ];
    for (name, strategy, desired, (surge, unavailable)) in cases {
        assert_eq!(
            update_limits(&strategy, desired).unwrap(),
            Limits {
                max_surge: surge,
                max_unavailable: unavailable,
                desired
            },
            "{name}"
        );
    }
    let error = update_limits(&max_unavailable(json!("half")), 2).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("invalid value for MaxUnavailable")
    );
    let error = update_limits(&max_surge(json!("half")), 2).unwrap_err();
    assert!(error.to_string().starts_with("invalid value for MaxSurge"));
}

fn node_plan(
    should: (bool, bool),
    on_node: Option<&[P]>,
    allows_surge: bool,
    min_ready_seconds: i32,
) -> (NodePlan, Vec<String>) {
    let on_node = on_node.map(pods);
    let mut asked = Vec::new();
    let plan = pods_should_be_on_node(
        should,
        on_node.as_deref(),
        allows_surge,
        &revision(min_ready_seconds),
        &mut |pod| {
            asked.push(pod_name(pod).to_owned());
            true
        },
    );
    (plan, asked)
}

fn create() -> NodePlan {
    NodePlan {
        create: true,
        delete: Vec::new(),
    }
}

fn delete(pods: &[&str]) -> NodePlan {
    NodePlan {
        create: false,
        delete: names(pods),
    }
}

#[test]
fn a_node_gets_one_pod_and_loses_the_rest() {
    let run = (true, true);
    let stay = (false, true);
    let leave = (false, false);
    let cases: Vec<NodeCase> = vec![
        (
            "an empty node that should run a pod gets one",
            run,
            None,
            create(),
        ),
        (
            "an empty node that should not stays empty",
            leave,
            None,
            delete(&[]),
        ),
        (
            "an empty node that only keeps pods stays empty",
            stay,
            None,
            delete(&[]),
        ),
        (
            "one pod is enough",
            run,
            Some(vec![p("a", "old")]),
            delete(&[]),
        ),
        (
            "a pod may stay where none would start",
            stay,
            Some(vec![p("a", HASH)]),
            delete(&[]),
        ),
        (
            "pods leave a node they may not stay on",
            leave,
            Some(vec![
                p("a", HASH),
                p("b", HASH).deleting(),
                p("c", HASH).phase("Failed"),
            ]),
            delete(&["a", "c"]),
        ),
        (
            "all but the oldest pod go",
            run,
            Some(vec![
                p("c", HASH).created(30),
                p("a", HASH).created(10),
                p("b", HASH).created(20),
            ]),
            delete(&["b", "c"]),
        ),
        (
            "a scheduled pod is kept before an older unscheduled one",
            run,
            Some(vec![
                p("a", HASH).created(10).unscheduled(),
                p("b", HASH).created(20),
            ]),
            delete(&["a"]),
        ),
        (
            "pods created together are told apart by name",
            run,
            Some(vec![p("b", HASH), p("a", HASH)]),
            delete(&["b"]),
        ),
        (
            "a pod being deleted does not count",
            run,
            Some(vec![p("a", HASH).deleting(), p("b", HASH).created(20)]),
            delete(&[]),
        ),
        (
            "only a pod being deleted: wait for it to go",
            run,
            Some(vec![p("a", HASH).deleting()]),
            delete(&[]),
        ),
        (
            "a failed pod is deleted, its successor comes later",
            run,
            Some(vec![p("a", HASH).phase("Failed")]),
            delete(&["a"]),
        ),
        (
            "a succeeded pod is deleted",
            run,
            Some(vec![p("a", HASH).phase("Succeeded"), p("b", HASH)]),
            delete(&["a"]),
        ),
    ];
    for (name, should, on_node, want) in cases {
        let (plan, _) = node_plan(should, on_node.as_deref(), false, 0);
        assert_eq!(plan, want, "{name}");
    }
}

#[test]
fn finished_pods_are_deleted_only_when_the_caller_agrees() {
    let on_node = pods(&[
        p("failed", HASH).phase("Failed"),
        p("done", HASH).phase("Succeeded"),
        p("gone", HASH).phase("Failed").deleting(),
        p("running", HASH),
    ]);
    let mut asked = Vec::new();
    let plan = pods_should_be_on_node(
        (true, true),
        Some(&on_node),
        false,
        &revision(0),
        &mut |pod| {
            asked.push(pod_name(pod).to_owned());
            pod_name(pod) == "done"
        },
    );
    assert_eq!(asked, ["failed", "done"]);
    assert_eq!(plan, delete(&["done"]));

    // Nobody is asked about pods on a node that keeps none.
    let (plan, asked) = node_plan(
        (false, false),
        Some(&[p("a", HASH).phase("Failed")]),
        false,
        0,
    );
    assert_eq!(plan, delete(&["a"]));
    assert!(asked.is_empty());
}

#[test]
fn while_surging_a_node_keeps_an_old_pod_next_to_a_new_one() {
    let run = (true, true);
    let cases: Vec<SurgeCase> = vec![
        (
            "one old pod stays",
            run,
            0,
            vec![p("old", "old").ready()],
            delete(&[]),
        ),
        (
            "an empty node gets a pod",
            run,
            0,
            vec![p("old", "old").deleting()],
            create(),
        ),
        (
            "an empty node that should not run stays empty",
            (false, true),
            0,
            vec![p("old", "old").deleting()],
            delete(&[]),
        ),
        (
            "a failed pod is replaced at once",
            run,
            0,
            vec![p("old", "old").phase("Failed")],
            NodePlan {
                create: true,
                delete: names(&["old"]),
            },
        ),
        (
            "a ready old pod waits for the new one to turn ready",
            run,
            0,
            vec![p("old", "old").ready(), p("new", HASH)],
            delete(&[]),
        ),
        (
            "an unready old pod goes",
            run,
            0,
            vec![p("old", "old"), p("new", HASH)],
            delete(&["old"]),
        ),
        (
            "an old pod goes once the new one is available",
            run,
            0,
            vec![p("old", "old").ready(), p("new", HASH).ready()],
            delete(&["old"]),
        ),
        (
            "a ready new pod is not yet available",
            run,
            15,
            vec![
                p("old", "old").ready(),
                p("new", HASH).ready_since(NOW - 10),
            ],
            delete(&[]),
        ),
        (
            "a new pod ready for long enough takes over",
            run,
            15,
            vec![
                p("old", "old").ready(),
                p("new", HASH).ready_since(NOW - 15),
            ],
            delete(&["old"]),
        ),
        (
            "only the oldest of each kind stay",
            run,
            0,
            vec![
                p("old-2", "old").created(2).ready(),
                p("new-2", HASH).created(4),
                p("old-1", "older").created(1).ready(),
                p("new-1", HASH).created(3),
            ],
            delete(&["old-2", "new-2"]),
        ),
        (
            "two new pods: the younger goes",
            run,
            0,
            vec![p("new-2", HASH).created(4), p("new-1", HASH).created(3)],
            delete(&["new-2"]),
        ),
    ];
    for (name, should, min_ready, on_node, want) in cases {
        let (plan, _) = node_plan(should, Some(&on_node), true, min_ready);
        assert_eq!(plan, want, "{name}");
    }
}

#[test]
fn unscheduled_pods_meant_for_missing_nodes_are_found() {
    let node_pods = node_pods(&[
        ("here", &[p("a", HASH).unscheduled()]),
        ("gone", &[p("b", HASH).unscheduled(), p("c", HASH)]),
        ("gone-too", &[p("d", HASH).unscheduled()]),
    ]);
    let nodes = BTreeSet::from(["here", "other"]);
    assert_eq!(
        unscheduled_pods_without_node(&nodes, &node_pods),
        names(&["b", "d"])
    );
}

fn update(
    nodes: &[(&str, &[P])],
    limits: (usize, usize),
    min_ready_seconds: i32,
    not_running: &[&str],
) -> UpdatePlan {
    let node_pods = node_pods(nodes);
    let desired = node_pods
        .keys()
        .filter(|node| !not_running.contains(&node.as_str()))
        .count();
    let limits = Limits {
        max_surge: limits.0,
        max_unavailable: limits.1,
        desired,
    };
    let mut plan = rolling_update(&node_pods, limits, &revision(min_ready_seconds), &|node| {
        node_pods
            .contains_key(node)
            .then(|| !not_running.contains(&node))
    })
    .unwrap();
    plan.create.sort();
    plan.delete.sort();
    plan
}

fn deletes(pods: &[&str]) -> UpdatePlan {
    UpdatePlan {
        create: Vec::new(),
        delete: names(pods),
    }
}

#[test]
fn a_rolling_update_deletes_old_pods_within_max_unavailable() {
    let old = |name: &str| p(name, "old").ready();
    let new = |name: &str| p(name, HASH).ready();

    let all_old: [(&str, &[P]); 5] = [
        ("n0", &[old("p0")]),
        ("n1", &[old("p1")]),
        ("n2", &[old("p2")]),
        ("n3", &[old("p3")]),
        ("n4", &[old("p4")]),
    ];
    assert_eq!(
        update(&all_old, (0, 3), 0, &[]),
        deletes(&["p0", "p1", "p2"])
    );
    assert_eq!(update(&all_old, (0, 1), 0, &[]), deletes(&["p0"]));
    assert_eq!(
        update(&all_old, (0, 5), 0, &[]),
        deletes(&["p0", "p1", "p2", "p3", "p4"])
    );

    // Nodes whose pod was deleted, or whose new pod is not ready, use up the budget.
    let in_progress: [(&str, &[P]); 5] = [
        ("n0", &[]),
        ("n1", &[p("p1", HASH)]),
        ("n2", &[new("p2")]),
        ("n3", &[old("p3")]),
        ("n4", &[old("p4")]),
    ];
    assert_eq!(update(&in_progress, (0, 3), 0, &[]), deletes(&["p3"]));
    assert_eq!(update(&in_progress, (0, 2), 0, &[]), deletes(&[]));
    assert_eq!(update(&in_progress, (0, 1), 0, &[]), deletes(&[]));

    // Old pods that are not available are replaced whatever the budget, and count against it.
    let some_unready: [(&str, &[P]); 4] = [
        ("n0", &[p("p0", "old")]),
        ("n1", &[p("p1", "old")]),
        ("n2", &[old("p2")]),
        ("n3", &[old("p3")]),
    ];
    assert_eq!(
        update(&some_unready, (0, 1), 0, &[]),
        deletes(&["p0", "p1"])
    );
    assert_eq!(
        update(&some_unready, (0, 3), 0, &[]),
        deletes(&["p0", "p1", "p2"])
    );

    // An old pod that is ready but not for long enough is not available either.
    let barely_ready: [(&str, &[P]); 2] = [
        ("n0", &[p("p0", "old").ready_since(NOW - 5)]),
        ("n1", &[old("p1")]),
    ];
    assert_eq!(update(&barely_ready, (0, 1), 10, &[]), deletes(&["p0"]));

    // A node with both kinds, or several of one, is left to the node plan and counts as
    // unavailable.
    let untidy: [(&str, &[P]); 4] = [
        ("n0", &[old("p0"), new("q0")]),
        ("n1", &[old("p1"), old("q1")]),
        ("n2", &[old("p2")]),
        ("n3", &[old("p3")]),
    ];
    assert_eq!(update(&untidy, (0, 3), 0, &[]), deletes(&["p2"]));
    assert_eq!(update(&untidy, (0, 2), 0, &[]), deletes(&[]));

    // A pod that is being deleted is as good as gone.
    let deleting: [(&str, &[P]); 2] = [("n0", &[old("p0").deleting()]), ("n1", &[old("p1")])];
    assert_eq!(update(&deleting, (0, 1), 0, &[]), deletes(&[]));
    assert_eq!(update(&deleting, (0, 2), 0, &[]), deletes(&["p1"]));

    let done: [(&str, &[P]); 2] = [("n0", &[new("p0")]), ("n1", &[new("p1")])];
    assert_eq!(update(&done, (0, 1), 0, &[]), deletes(&[]));
}

#[test]
fn pods_of_the_template_generation_count_as_updated() {
    let node_pods = node_pods(&[
        ("n0", &[p("p0", "old").generation("4").ready()]),
        ("n1", &[p("p1", "old").generation("3").ready()]),
    ]);
    let revision = Revision {
        template_generation: Some(4),
        ..revision(0)
    };
    let limits = Limits {
        max_surge: 0,
        max_unavailable: 2,
        desired: 2,
    };
    let plan = rolling_update(&node_pods, limits, &revision, &|_| Some(true)).unwrap();
    assert_eq!(plan, deletes(&["p1"]));
}

#[test]
fn a_surging_update_creates_new_pods_next_to_old_ones() {
    let old = |name: &str| p(name, "old").ready();
    let new = |name: &str| p(name, HASH).ready();
    let creates = |nodes: &[&str], pods: &[&str]| UpdatePlan {
        create: names(nodes),
        delete: names(pods),
    };

    let all_old: [(&str, &[P]); 4] = [
        ("n0", &[old("p0")]),
        ("n1", &[old("p1")]),
        ("n2", &[old("p2")]),
        ("n3", &[old("p3")]),
    ];
    assert_eq!(
        update(&all_old, (2, 0), 0, &[]),
        creates(&["n0", "n1"], &[])
    );
    assert_eq!(
        update(&all_old, (4, 0), 0, &[]),
        creates(&["n0", "n1", "n2", "n3"], &[])
    );

    // New pods that are not available yet hold their share of the surge; available ones
    // release their old pod.
    let in_progress: [(&str, &[P]); 5] = [
        ("n0", &[old("p0"), p("q0", HASH)]),
        ("n1", &[old("p1"), new("q1")]),
        ("n2", &[new("q2")]),
        ("n3", &[old("p3")]),
        ("n4", &[old("p4")]),
    ];
    assert_eq!(
        update(&in_progress, (2, 0), 0, &[]),
        creates(&["n3"], &["p1"])
    );
    assert_eq!(update(&in_progress, (1, 0), 0, &[]), creates(&[], &["p1"]));

    // minReadySeconds delays the takeover.
    let not_yet: [(&str, &[P]); 1] = [("n0", &[old("p0"), p("q0", HASH).ready_since(NOW - 5)])];
    assert_eq!(update(&not_yet, (1, 0), 10, &[]), creates(&[], &[]));
    assert_eq!(update(&not_yet, (1, 0), 5, &[]), creates(&[], &["p0"]));

    // Old pods that are not available get a new pod whatever the surge.
    let all_unready: [(&str, &[P]); 3] = [
        ("n0", &[p("p0", "old")]),
        ("n1", &[p("p1", "old")]),
        ("n2", &[p("p2", "old")]),
    ];
    assert_eq!(
        update(&all_unready, (1, 0), 0, &[]),
        creates(&["n0", "n1", "n2"], &[])
    );

    // A node with several pods of a kind is left to the node plan and holds surge.
    let untidy: [(&str, &[P]); 2] = [("n0", &[old("p0"), old("q0")]), ("n1", &[old("p1")])];
    assert_eq!(update(&untidy, (1, 0), 0, &[]), creates(&[], &[]));
    assert_eq!(update(&untidy, (2, 0), 0, &[]), creates(&["n1"], &[]));

    // Nothing to do for nodes without pods or with only a new one.
    let done: [(&str, &[P]); 2] = [("n0", &[]), ("n1", &[new("q1")])];
    assert_eq!(update(&done, (1, 0), 0, &[]), creates(&[], &[]));
}

#[test]
fn a_surging_update_leaves_nodes_only_when_enough_pods_are_available() {
    let old = |name: &str| p(name, "old").ready();
    let new = |name: &str| p(name, HASH).ready();
    let plan = |create: &[&str], delete: &[&str]| UpdatePlan {
        create: names(create),
        delete: names(delete),
    };

    // n0 and n1 no longer take the pod; n2 and n3 do. Old pods on the nodes that are left go
    // one for each pod that is available beyond the two that are wanted.
    let moving: [(&str, &[P]); 4] = [
        ("n0", &[old("p0")]),
        ("n1", &[old("p1")]),
        ("n2", &[]),
        ("n3", &[]),
    ];
    assert_eq!(update(&moving, (1, 0), 0, &["n0", "n1"]), plan(&[], &[]));
    let one_arrived: [(&str, &[P]); 4] = [
        ("n0", &[old("p0")]),
        ("n1", &[old("p1")]),
        ("n2", &[new("q2")]),
        ("n3", &[p("q3", HASH)]),
    ];
    assert_eq!(
        update(&one_arrived, (1, 0), 0, &["n0", "n1"]),
        plan(&[], &["p0"])
    );
    let both_arrived: [(&str, &[P]); 4] = [
        ("n0", &[old("p0")]),
        ("n1", &[old("p1")]),
        ("n2", &[new("q2")]),
        ("n3", &[new("q3")]),
    ];
    assert_eq!(
        update(&both_arrived, (1, 0), 0, &["n0", "n1"]),
        plan(&[], &["p0", "p1"])
    );

    // An old pod that is not available on a node that is left goes at once.
    let unready: [(&str, &[P]); 2] = [("n0", &[p("p0", "old")]), ("n1", &[])];
    assert_eq!(update(&unready, (1, 0), 0, &["n0"]), plan(&[], &["p0"]));

    // A pod on a node that no longer exists cannot be judged.
    let node_pods = node_pods(&[("gone", &[old("p0")])]);
    let limits = Limits {
        max_surge: 1,
        max_unavailable: 0,
        desired: 0,
    };
    let error = rolling_update(&node_pods, limits, &revision(0), &|_| None).unwrap_err();
    assert_eq!(error.to_string(), "couldn't get node for nodeName \"gone\"");
}

#[test]
fn status_counts_nodes_by_their_oldest_pod() {
    let nodes = [
        ("ready", true),
        ("unready", true),
        ("old", true),
        ("empty", true),
        ("fresh", true),
        ("two", true),
        ("misscheduled", false),
        ("unwanted-empty", false),
    ];
    let node_pods = node_pods(&[
        ("ready", &[p("a", HASH).ready()]),
        ("unready", &[p("b", HASH)]),
        ("old", &[p("c", "old").ready()]),
        ("fresh", &[p("d", HASH).ready_since(NOW - 5)]),
        (
            "two",
            &[p("f", HASH).created(20).ready(), p("e", "old").created(10)],
        ),
        ("misscheduled", &[p("g", HASH).ready()]),
        ("no-such-node", &[p("h", HASH).ready()]),
    ]);
    let counts = count(nodes, &node_pods, &revision(10));
    assert_eq!(
        counts,
        Counts {
            desired_number_scheduled: 6,
            current_number_scheduled: 5,
            number_misscheduled: 1,
            number_ready: 3,
            updated_number_scheduled: 3,
            number_available: 2,
        }
    );
    assert_eq!(counts.number_unavailable(), 4);
    assert_eq!(count([], &NodePods::new(), &revision(0)), Counts::default());

    let later = Revision {
        now: now() + SignedDuration::from_secs(5),
        ..revision(10)
    };
    assert_eq!(count(nodes, &node_pods, &later).number_available, 3);
}
