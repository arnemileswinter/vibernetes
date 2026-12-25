use serde_json::{Value, json};
use v8s_scheduler::framework::{Decision, Rng, place};
use v8s_scheduler::model::{NodeInfo, Pod, Snapshot};
use v8s_scheduler::plugins::deferred_pod_scheduling::REASON_FORBIDDEN;
use v8s_scheduler::preemption::{Outcome, preempt};

use crate::support::{full_pod, node, object, pod, requests, snapshot, with_pods};

/// A pod on node `n` that has one CPU and wants `cpu`, which the node has put off.
fn growing(name: &str, priority: i32, cpu: &str) -> Pod {
    growing_on(name, priority, cpu, json!({}))
}

/// As [`growing`], on nodes with the labels of `selector` only.
fn growing_on(name: &str, priority: i32, cpu: &str, selector: Value) -> Pod {
    let mut spec = requests(json!({"cpu": cpu}));
    spec["nodeSelector"] = selector;
    spec["nodeName"] = "n".into();
    spec["priority"] = priority.into();
    let status = json!({
        "phase": "Running",
        "conditions": [{"type": "PodResizePending", "status": "True", "reason": "Deferred"}],
        "containerStatuses": [{
            "name": "c",
            "allocatedResources": {"cpu": "1"},
            "resources": {"requests": {"cpu": "1"}},
            "state": {"running": {}},
        }],
    });
    full_pod("default", name, json!({}), spec, status)
}

fn settled(name: &str, priority: i32, cpu: &str, status: Value) -> Pod {
    let mut spec = requests(json!({"cpu": cpu}));
    spec["nodeName"] = "n".into();
    spec["priority"] = priority.into();
    full_pod("default", name, json!({}), spec, status)
}

fn machine(spec: Value, pods: &[&Pod]) -> NodeInfo {
    // Full: a pod that is there needs no further place.
    let allocatable = json!({"cpu": "4", "pods": pods.len().to_string()});
    with_pods(node("n", json!({}), spec, allocatable), pods)
}

/// Why the pod does not fit and what preemption can do about it; nothing if it fits.
fn attempt(pod: &Pod, cluster: &Snapshot) -> Option<(String, Outcome)> {
    match place(pod, cluster, &mut Rng::new(0)) {
        Decision::Node(node) => {
            assert_eq!(node.name(), "n");
            None
        }
        Decision::Unschedulable(no_fit) => {
            let outcome = preempt(pod, cluster, no_fit.cycle.as_ref(), &no_fit.error, &[]);
            Some((no_fit.error.to_string(), outcome))
        }
    }
}

#[test]
fn a_resize_fits_where_the_node_is_not_overcommitted_with_it() {
    let pod = growing("p", 10, "3");
    let one = settled("one", 0, "1", json!({}));
    assert!(attempt(&pod, &snapshot(vec![machine(json!({}), &[&pod, &one])])).is_none());

    let two = settled("two", 0, "2", json!({}));
    let cluster = snapshot(vec![machine(json!({}), &[&pod, &two])]);
    let (message, outcome) = attempt(&pod, &cluster).unwrap();
    assert_eq!(message, "0/1 nodes are available: 1 Insufficient cpu.");
    let Outcome::Preempt(candidate) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(&*candidate.node, "n");
    assert_eq!(candidate.victims.len(), 1);
    assert_eq!(&*candidate.victims[0].meta.name, "two");
}

#[test]
fn another_deferred_resize_does_not_stand_in_the_way_of_one_but_of_new_pods() {
    let (a, b) = (growing("a", 10, "3"), growing("b", 10, "3"));
    let cluster = snapshot(vec![machine(json!({}), &[&a, &b])]);
    assert!(attempt(&a, &cluster).is_none());

    let new = pod("new", json!({}), requests(json!({"cpu": "1"})));
    let (message, _) = attempt(&new, &cluster).unwrap();
    assert_eq!(
        message,
        "0/1 nodes are available: 1 Insufficient cpu, 1 Too many pods."
    );
}

#[test]
fn a_node_can_forbid_evicting_pods_for_a_resize() {
    let pod = growing("p", 10, "3");
    let two = settled("two", 0, "2", json!({}));
    let spec = json!({"podPreemptionPolicy": {"disableResizePreemption": ["example.com/x"]}});
    let cluster = snapshot(vec![machine(spec, &[&pod, &two])]);
    let (message, outcome) = attempt(&pod, &cluster).unwrap();
    assert_eq!(
        message,
        format!("0/1 nodes are available: 1 {REASON_FORBIDDEN}.")
    );
    assert_eq!(
        outcome.message(),
        "preemption: 0/1 nodes are available: 1 Preemption is not helpful for pod resize."
    );
}

#[test]
fn nobody_is_evicted_in_vain() {
    let two = settled("two", 0, "2", json!({}));
    let oversized = growing("p", 10, "5");
    let cluster = snapshot(vec![machine(json!({}), &[&oversized, &two])]);
    let (_, outcome) = attempt(&oversized, &cluster).unwrap();
    assert_eq!(
        outcome.message(),
        "preemption: 0/1 nodes are available: 1 Preemption is not helpful for pod resize."
    );

    let modest = growing("p", 0, "3");
    let cluster = snapshot(vec![machine(json!({}), &[&modest, &two])]);
    let (_, outcome) = attempt(&modest, &cluster).unwrap();
    assert_eq!(
        outcome.message(),
        "preemption: 0/1 nodes are available: 1 No preemption victims found for pod resize."
    );
}

#[test]
fn nobody_is_evicted_where_the_node_would_still_refuse() {
    let two = settled("two", 0, "2", json!({}));
    let taint = |effect: &str| json!({"taints": [{"key": "k", "effect": effect}]});
    let refused = |pod: &Pod, spec: Value| {
        let cluster = snapshot(vec![machine(spec, &[pod, &two])]);
        let (_, outcome) = attempt(pod, &cluster).unwrap();
        match outcome {
            Outcome::Preempt(_) => None,
            other => Some(other.message()),
        }
    };
    let pod = growing("p", 10, "3");
    assert_eq!(
        refused(&pod, taint("NoExecute")).as_deref(),
        Some("preemption: 0/1 nodes are available: 1 node(s) had untolerated taint(s).")
    );
    // The pod may stay on a node that takes no new ones.
    assert_eq!(refused(&pod, taint("NoSchedule")), None);

    let moved = growing_on("p", 10, "3", json!({"zone": "gone"}));
    assert_eq!(
        refused(&moved, json!({})).as_deref(),
        Some(
            "preemption: 0/1 nodes are available: 1 node(s) didn't match Pod's node \
             affinity/selector."
        )
    );
}

#[test]
fn a_resize_waits_for_the_victims_of_an_earlier_attempt() {
    let pod = growing("p", 10, "3");
    let leaving = Pod::decode(&object(&json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "name": "leaving", "namespace": "default", "uid": "leaving",
            "deletionTimestamp": "2024-01-01T00:00:00Z",
        },
        "spec": {
            "nodeName": "n",
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}],
        },
        "status": {"conditions": [{
            "type": "DisruptionTarget", "status": "True", "reason": "PreemptionByScheduler",
        }]},
    })))
    .unwrap();
    let cluster = snapshot(vec![machine(json!({}), &[&pod, &leaving])]);
    let (_, outcome) = attempt(&pod, &cluster).unwrap();
    assert_eq!(
        outcome.message(),
        "preemption: not eligible due to a terminating pod on the assigned node."
    );
}

#[test]
fn a_resize_is_judged_once_per_generation() {
    let pending = |evaluated_generation: i64| {
        Pod::decode(&object(&json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "p", "namespace": "default", "uid": "p", "generation": 3},
            "spec": {"nodeName": "n", "containers": [{"name": "c"}]},
            "status": {"conditions": [
                {"type": "PodResizePending", "status": "True", "reason": "Deferred"},
                {
                    "type": "SchedulerEvaluationCompleted", "status": "True",
                    "reason": "DeferredPodResize", "observedGeneration": evaluated_generation,
                },
            ]},
        })))
        .unwrap()
        .resize
        .is_some()
    };
    assert!(pending(2));
    assert!(!pending(3));
}
