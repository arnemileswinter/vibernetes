use serde_json::{Value, json};
use v8s_scheduler::model::{NodeInfo, Pod};
use v8s_scheduler::plugins::Rejection;
use v8s_scheduler::plugins::node_resources::{self, FitArgs, Strategy};

use crate::support::{node, plain_node, pod, reasons, requests, with_pods};

fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    node_resources::filter(pod, node, &[], &FitArgs::default())
}

fn least_allocated_score(pod: &Pod, node: &NodeInfo) -> i64 {
    node_resources::score(&pod.info.requests, node, &FitArgs::default())
}

fn balanced_allocation_score(pod: &Pod, node: &NodeInfo) -> Option<i64> {
    let resources = ["cpu".into(), "memory".into()];
    let asked = &pod.info.requests;
    node_resources::changes_balance(asked, &resources)
        .then(|| node_resources::balanced_allocation_score(asked, node, &resources))
}

fn container(cpu: &str, memory: &str) -> Value {
    json!({"name": "c", "resources": {"requests": {"cpu": cpu, "memory": memory}}})
}

// Allocatable: 10m CPU, 20 bytes of memory, 32 pods, 5 of an extended resource, 20 bytes of
// ephemeral storage, 5 huge pages.
fn small_node(used_cpu: &str, used_memory: &str) -> v8s_scheduler::model::NodeInfo {
    let existing = pod(
        "existing",
        json!({}),
        json!({"containers": [container(used_cpu, used_memory)]}),
    );
    with_pods(
        node(
            "n",
            json!({}),
            json!({}),
            json!({
                "cpu": "10m", "memory": "20", "pods": "32", "example.com/aaa": "5",
                "ephemeral-storage": "20", "hugepages-2Mi": "5",
            }),
        ),
        &[&existing],
    )
}

#[test]
fn requests_must_fit_what_is_left() {
    let cases = [
        (
            "no resources requested always fits",
            json!({"containers": [{"name": "c"}]}),
            ("10m", "20"),
            vec![],
        ),
        (
            "too many resources fails",
            json!({"containers": [container("1m", "1")]}),
            ("10m", "20"),
            vec!["Insufficient cpu", "Insufficient memory"],
        ),
        (
            "an init container larger than the containers counts",
            json!({"containers": [container("1m", "1")], "initContainers": [container("3m", "1")]}),
            ("8m", "19"),
            vec!["Insufficient cpu"],
        ),
        (
            "the largest init container counts",
            json!({
                "containers": [container("1m", "1")],
                "initContainers": [container("3m", "1"), container("2m", "1")],
            }),
            ("8m", "19"),
            vec!["Insufficient cpu"],
        ),
        (
            "init containers smaller than the containers do not add up",
            json!({"containers": [container("1m", "1")], "initContainers": [container("1m", "1")]}),
            ("9m", "19"),
            vec![],
        ),
        (
            "both resources fit",
            json!({"containers": [container("1m", "1")]}),
            ("5m", "5"),
            vec![],
        ),
        (
            "memory fits, cpu does not",
            json!({"containers": [container("2m", "1")]}),
            ("9m", "5"),
            vec!["Insufficient cpu"],
        ),
        (
            "cpu fits, memory does not",
            json!({"containers": [container("1m", "2")]}),
            ("5m", "19"),
            vec!["Insufficient memory"],
        ),
        (
            "equal edge case",
            json!({"containers": [container("5m", "1")]}),
            ("5m", "19"),
            vec![],
        ),
        (
            "containers add up",
            json!({"containers": [container("3m", "1"), container("3m", "1")]}),
            ("5m", "5"),
            vec!["Insufficient cpu"],
        ),
        (
            "overhead is part of the request",
            json!({"containers": [container("1m", "1")], "overhead": {"cpu": "3m", "memory": "13"}}),
            ("5m", "5"),
            vec![],
        ),
        (
            "overhead that does not fit",
            json!({"containers": [container("1m", "1")], "overhead": {"cpu": "1m", "memory": "15"}}),
            ("5m", "5"),
            vec!["Insufficient memory"],
        ),
        (
            "restartable init containers run alongside the containers",
            json!({
                "containers": [container("1m", "1")],
                "initContainers": [{
                    "name": "sidecar", "restartPolicy": "Always",
                    "resources": {"requests": {"cpu": "4m", "memory": "1"}},
                }],
            }),
            ("6m", "5"),
            vec!["Insufficient cpu"],
        ),
        (
            "an init container after a restartable one runs on top of it",
            json!({
                "containers": [container("1m", "1")],
                "initContainers": [
                    {"name": "sidecar", "restartPolicy": "Always",
                     "resources": {"requests": {"cpu": "2m", "memory": "1"}}},
                    container("3m", "1"),
                ],
            }),
            ("6m", "5"),
            vec!["Insufficient cpu"],
        ),
        (
            "pod-level requests replace the container sum",
            json!({
                "containers": [container("4m", "1"), container("4m", "1")],
                "resources": {"requests": {"cpu": "5m", "memory": "2"}},
            }),
            ("5m", "5"),
            vec![],
        ),
        (
            "pod-level requests that do not fit",
            json!({
                "containers": [container("1m", "1")],
                "resources": {"requests": {"cpu": "6m"}},
            }),
            ("5m", "5"),
            vec!["Insufficient cpu"],
        ),
        (
            "ephemeral storage",
            requests(json!({"ephemeral-storage": "25"})),
            ("1m", "1"),
            vec!["Insufficient ephemeral-storage"],
        ),
        (
            "extended resource fits",
            requests(json!({"example.com/aaa": "5"})),
            ("1m", "1"),
            vec![],
        ),
        (
            "extended resource beyond capacity",
            requests(json!({"example.com/aaa": "10"})),
            ("1m", "1"),
            vec!["Insufficient example.com/aaa"],
        ),
        (
            "extended resource the node does not have",
            requests(json!({"example.com/bbb": "1"})),
            ("1m", "1"),
            vec!["Insufficient example.com/bbb"],
        ),
        (
            "huge pages",
            requests(json!({"hugepages-2Mi": "6"})),
            ("1m", "1"),
            vec!["Insufficient hugepages-2Mi"],
        ),
    ];
    for (name, spec, (used_cpu, used_memory), want) in cases {
        let node = small_node(used_cpu, used_memory);
        let (_, got) = reasons(filter(&pod("p", json!({}), spec), &node));
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn extended_resources_in_use_count() {
    let existing = pod(
        "existing",
        json!({}),
        requests(json!({"example.com/aaa": "2"})),
    );
    let node = with_pods(
        node(
            "n",
            json!({}),
            json!({}),
            json!({"pods": "10", "example.com/aaa": "5"}),
        ),
        &[&existing],
    );
    let wants = |amount: &str| pod("p", json!({}), requests(json!({"example.com/aaa": amount})));
    assert!(filter(&wants("3"), &node).is_ok());
    let rejection = filter(&wants("4"), &node).unwrap_err();
    assert!(
        !rejection.unresolvable,
        "evicting the other pod would make room"
    );
    assert!(filter(&wants("6"), &node).unwrap_err().unresolvable);
}

#[test]
fn a_request_beyond_the_empty_node_is_unresolvable() {
    let node = small_node("1m", "1");
    let (unresolvable, got) = reasons(filter(
        &pod("p", json!({}), requests(json!({"cpu": "11m"}))),
        &node,
    ));
    assert_eq!(got, ["Insufficient cpu"]);
    assert!(unresolvable);
    let (unresolvable, _) = reasons(filter(
        &pod("p", json!({}), requests(json!({"cpu": "10m"}))),
        &node,
    ));
    assert!(!unresolvable);
}

#[test]
fn a_full_node_takes_no_more_pods() {
    let existing = pod("existing", json!({}), json!({}));
    let node = with_pods(
        node("n", json!({}), json!({}), json!({"cpu": "1", "pods": "1"})),
        &[&existing],
    );
    let (unresolvable, got) = reasons(filter(
        &pod("p", json!({}), requests(json!({"cpu": "2"}))),
        &node,
    ));
    assert_eq!(got, ["Too many pods", "Insufficient cpu"]);
    assert!(unresolvable);
    let (unresolvable, got) = reasons(filter(&pod("p", json!({}), json!({})), &node));
    assert_eq!(got, ["Too many pods"]);
    assert!(!unresolvable);
}

#[test]
fn status_resources_count_while_a_resize_is_in_progress() {
    let resizing = crate::support::full_pod(
        "default",
        "resizing",
        json!({}),
        json!({"containers": [container("2m", "1")]}),
        json!({"containerStatuses": [{"name": "c", "allocatedResources": {"cpu": "6m", "memory": "1"}}]}),
    );
    let node = with_pods(
        node(
            "n",
            json!({}),
            json!({}),
            json!({"cpu": "10m", "memory": "20", "pods": "10"}),
        ),
        &[&resizing],
    );
    assert_eq!(node.requested.milli_cpu, 6);
}

#[test]
fn what_the_node_has_given_the_pod_as_a_whole_counts() {
    let requested = |level: Value, status: Value| {
        let mut spec = json!({
            "containers": [container("2m", "1")],
            "overhead": {"cpu": "3m"},
        });
        if !level.is_null() {
            spec["resources"] = json!({"requests": {"cpu": level}});
        }
        let pod = crate::support::full_pod("default", "p", json!({}), spec, status);
        pod.info.requests.requests.milli_cpu
    };
    // The status counts the overhead in.
    let status = json!({
        "allocatedResources": {"cpu": "9m"},
        "resources": {"requests": {"cpu": "7m"}},
    });
    assert_eq!(requested(Value::Null, status.clone()), 6 + 3);
    assert_eq!(requested(json!("4m"), status.clone()), 6 + 3);
    assert_eq!(requested(json!("8m"), status.clone()), 8 + 3);

    let mut infeasible = status;
    infeasible["conditions"] =
        json!([{"type": "PodResizePending", "status": "True", "reason": "Infeasible"}]);
    assert_eq!(requested(json!("8m"), infeasible), 6 + 3);
}

#[test]
fn a_container_taken_out_of_the_spec_counts_until_it_stops() {
    let requested = |state: Value| {
        let status = json!({"containerStatuses": [
            {"name": "gone", "allocatedResources": {"cpu": "5m"}, "state": state},
        ]});
        let spec = json!({"containers": [container("2m", "1")]});
        let pod = crate::support::full_pod("default", "p", json!({}), spec, status);
        pod.info.requests.requests.milli_cpu
    };
    assert_eq!(requested(json!({"running": {}})), 7);
    assert_eq!(requested(json!({"terminated": {}})), 2);
}

#[test]
fn least_allocated_prefers_the_emptier_node() {
    let gib = 1024 * 1024 * 1024_i64;
    let machine = |name: &str, cpu: &str, memory: i64| {
        node(
            name,
            json!({}),
            json!({}),
            json!({"cpu": cpu, "memory": memory.to_string(), "pods": "10"}),
        )
    };
    // Nothing requested: the defaults of 100m and 200Mi count.
    let idle = pod("p", json!({}), json!({"containers": [{"name": "c"}]}));
    assert_eq!(
        least_allocated_score(&idle, &machine("a", "4", 10 * gib)),
        (97 + 98) / 2
    );

    let wanted = pod(
        "p",
        json!({}),
        json!({"containers": [container("3", "5Gi")]}),
    );
    // CPU: (4-3)/4 = 25; memory: (10-5)/10 = 50.
    assert_eq!(
        least_allocated_score(&wanted, &machine("a", "4", 10 * gib)),
        37
    );
    // CPU: (6-3)/6 = 50; memory 50.
    assert_eq!(
        least_allocated_score(&wanted, &machine("b", "6", 10 * gib)),
        50
    );

    let used = pod(
        "u",
        json!({}),
        json!({"containers": [container("3", "5Gi")]}),
    );
    let busy = with_pods(machine("c", "10", 20 * gib), &[&used]);
    // CPU: (10-6)/10 = 40; memory: (20-10)/20 = 50.
    assert_eq!(least_allocated_score(&wanted, &busy), 45);
    // A request larger than the node scores nothing for that resource.
    assert_eq!(
        least_allocated_score(&wanted, &machine("d", "2", 10 * gib)),
        25
    );
}

#[test]
fn balanced_allocation_prefers_even_use() {
    let machine = |name: &str| {
        node(
            name,
            json!({}),
            json!({}),
            json!({"cpu": "10", "memory": "20000", "pods": "10"}),
        )
    };
    let wanted = pod(
        "p",
        json!({}),
        json!({"containers": [container("3", "5000")]}),
    );
    // Fractions 0.3 and 0.25 on an empty node: deviation 0.025 with the pod, none without.
    assert_eq!(
        balanced_allocation_score(&wanted, &machine("a")),
        Some(50 + (50 + 97 - 100) / 2)
    );

    let lopsided = pod(
        "u",
        json!({}),
        json!({"containers": [container("6", "2000")]}),
    );
    let node = with_pods(machine("b"), &[&lopsided]);
    // Without: |0.6-0.1|/2 = 0.25 → 75. With memory-heavy pod: |0.6-0.6|/2 = 0 → 100.
    let evening = pod(
        "p",
        json!({}),
        json!({"containers": [container("0", "10000")]}),
    );
    assert_eq!(
        balanced_allocation_score(&evening, &node),
        Some(50 + (50 + 100 - 75) / 2)
    );

    let best_effort = pod("p", json!({}), json!({"containers": [{"name": "c"}]}));
    assert_eq!(
        balanced_allocation_score(&best_effort, &plain_node("c", json!({}))),
        None
    );
}

#[test]
fn scoring_goes_by_the_configured_resources_and_shape() {
    let gpus = |used: &str| {
        let machine = node(
            "n",
            json!({}),
            json!({}),
            json!({"cpu": "10", "memory": "1000", "pods": "10", "example.com/gpu": "8"}),
        );
        let user = pod("u", json!({}), requests(json!({"example.com/gpu": used})));
        with_pods(machine, &[&user])
    };
    let args = FitArgs {
        strategy: Strategy::RequestedToCapacityRatio(vec![(0, 0), (100, 10)]),
        resources: vec![
            ("example.com/gpu".into(), 5),
            ("example.com/none".into(), 1),
        ],
        ..FitArgs::default()
    };
    let wanted = pod("p", json!({}), requests(json!({"example.com/gpu": "2"})));
    assert_eq!(
        node_resources::score(&wanted.info.requests, &gpus("0"), &args),
        25
    );
    assert_eq!(
        node_resources::score(&wanted.info.requests, &gpus("4"), &args),
        75
    );
    // A pod that does not ask for the resource is not scored by it.
    let other = pod("p", json!({}), requests(json!({"cpu": "2"})));
    assert_eq!(
        node_resources::score(&other.info.requests, &gpus("4"), &args),
        0
    );

    // Fractions 0.5, 0.5 and 0.75 with the pod, none, none and 0.5 without it.
    let resources: [Box<str>; 3] = ["cpu", "memory", "example.com/gpu"].map(Into::into);
    let even = pod(
        "p",
        json!({}),
        requests(json!({"cpu": "5", "memory": "500", "example.com/gpu": "2"})),
    );
    let balance =
        node_resources::balanced_allocation_score(&even.info.requests, &gpus("4"), &resources);
    // Deviations of 0.1179 and 0.2357.
    assert_eq!(balance, 50 + (50 + 88 - 76) / 2);
}

#[test]
fn ignored_resources_need_not_be_there() {
    let machine = plain_node("n", json!({}));
    let wanted = pod("p", json!({}), requests(json!({"example.com/gpu": "1"})));
    assert_eq!(
        reasons(filter(&wanted, &machine)).1,
        ["Insufficient example.com/gpu"]
    );
    let by_name = FitArgs {
        ignored: ["example.com/gpu".into()].into(),
        ..FitArgs::default()
    };
    let by_group = FitArgs {
        ignored_groups: ["example.com".into()].into(),
        ..FitArgs::default()
    };
    for args in [by_name, by_group] {
        assert!(node_resources::filter(&wanted, &machine, &[], &args).is_ok());
    }
}
