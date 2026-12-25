use serde_json::{Value, json};

use super::*;

const NOW: Time = Time::from_unix(10_000);

type Expected = Vec<(&'static str, &'static str)>;
type StatsCase = (&'static str, Vec<Vec<u8>>, Vec<ScopeRequirement>, Expected);

fn evaluator(group: &str, resource: &str) -> Evaluator {
    Evaluator::for_resource(&GroupResource::new(group, resource))
}

fn pods() -> Evaluator {
    evaluator("", "pods")
}

fn list(entries: &[(&str, &str)]) -> ResourceList {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.parse().unwrap()))
        .collect()
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn usage(evaluator: &Evaluator, object: &Value) -> ResourceList {
    evaluator.usage(&bytes(object), NOW).unwrap()
}

fn assert_usage(name: &str, actual: &ResourceList, expected: &[(&str, &str)]) {
    let expected = list(expected);
    assert!(
        equals(actual, &expected),
        "{name}: expected {expected:?}, got {actual:?}"
    );
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass json! literals")]
fn container(requests: Value, limits: Value) -> Value {
    json!({"resources": {"requests": requests, "limits": limits}})
}

fn rfc3339(time: i64) -> String {
    Time::from_unix(time).to_string()
}

#[test]
fn pod_usage_table() {
    let dongles = |r, l| {
        container(
            json!({"cpu": r, "memory": "50M", "example.com/dongle": r}),
            json!({"cpu": l, "memory": "100M", "example.com/dongle": r}),
        )
    };
    let cases: Vec<(&str, Value, Expected)> = vec![
        (
            "init container CPU",
            json!({"spec": {"initContainers": [container(json!({"cpu": "1m"}), json!({"cpu": "2m"}))]}}),
            vec![
                ("requests.cpu", "1m"),
                ("limits.cpu", "2m"),
                ("pods", "1"),
                ("cpu", "1m"),
                ("count/pods", "1"),
            ],
        ),
        (
            "init container local ephemeral storage",
            json!({"spec": {"initContainers": [container(
                json!({"ephemeral-storage": "32Mi"}), json!({"ephemeral-storage": "64Mi"}))]}}),
            vec![
                ("ephemeral-storage", "32Mi"),
                ("requests.ephemeral-storage", "32Mi"),
                ("limits.ephemeral-storage", "64Mi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "container hugepages",
            json!({"spec": {"containers": [container(
                json!({"hugepages-2Mi": "100Mi"}), json!({"hugepages-2Mi": "100Mi"}))]}}),
            vec![
                ("hugepages-2Mi", "100Mi"),
                ("requests.hugepages-2Mi", "100Mi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "container extended resources",
            json!({"spec": {"containers": [container(
                json!({"example.com/dongle": "3"}), json!({"example.com/dongle": "3"}))]}}),
            vec![
                ("requests.example.com/dongle", "3"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "container implicit extended resources",
            json!({"spec": {"containers": [container(
                json!({"deviceclass.resource.kubernetes.io/gpu": "3"}), json!({}))]}}),
            vec![
                ("requests.deviceclass.resource.kubernetes.io/gpu", "3"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "terminated generic count still appears",
            json!({
                "spec": {"containers": [container(json!({"cpu": "1"}), json!({"cpu": "2"}))]},
                "status": {"phase": "Succeeded"},
            }),
            vec![("count/pods", "1")],
        ),
        (
            "init container maximums override sum of containers",
            json!({"spec": {
                "initContainers": [
                    container(
                        json!({"cpu": "4", "memory": "100M", "example.com/dongle": "4"}),
                        json!({"cpu": "8", "memory": "200M", "example.com/dongle": "4"})),
                    dongles("1", "2"),
                ],
                "containers": [
                    dongles("1", "2"),
                    container(
                        json!({"cpu": "2", "memory": "25M", "example.com/dongle": "2"}),
                        json!({"cpu": "5", "memory": "50M", "example.com/dongle": "2"})),
                ],
            }}),
            vec![
                ("requests.cpu", "4"),
                ("requests.memory", "100M"),
                ("limits.cpu", "8"),
                ("limits.memory", "200M"),
                ("pods", "1"),
                ("cpu", "4"),
                ("memory", "100M"),
                ("requests.example.com/dongle", "4"),
                ("count/pods", "1"),
            ],
        ),
        (
            "pod deletion timestamp exceeded",
            json!({
                "metadata": {
                    "deletionTimestamp": rfc3339(NOW.unix() - 60),
                    "deletionGracePeriodSeconds": 30,
                },
                "spec": {"containers": [container(json!({"cpu": "1"}), json!({"cpu": "2"}))]},
            }),
            vec![("count/pods", "1")],
        ),
        (
            "pod deletion timestamp not exceeded",
            json!({
                "metadata": {
                    "deletionTimestamp": rfc3339(NOW.unix()),
                    "deletionGracePeriodSeconds": 30,
                },
                "spec": {"containers": [container(json!({"cpu": "1"}), json!({"cpu": "2"}))]},
            }),
            vec![
                ("requests.cpu", "1"),
                ("limits.cpu", "2"),
                ("pods", "1"),
                ("cpu", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "count pod overhead as usage",
            json!({"spec": {
                "overhead": {"cpu": "1"},
                "containers": [container(json!({"cpu": "1"}), json!({"cpu": "2"}))],
            }}),
            vec![
                ("requests.cpu", "2"),
                ("limits.cpu", "3"),
                ("pods", "1"),
                ("cpu", "2"),
                ("count/pods", "1"),
            ],
        ),
        (
            "pod-level CPU",
            json!({"spec": {"resources": {"requests": {"cpu": "1m"}, "limits": {"cpu": "2m"}}}}),
            vec![
                ("requests.cpu", "1m"),
                ("limits.cpu", "2m"),
                ("pods", "1"),
                ("cpu", "1m"),
                ("count/pods", "1"),
            ],
        ),
        (
            "pod-level memory with container-level ephemeral storage",
            json!({"spec": {
                "resources": {"requests": {"memory": "1Mi"}, "limits": {"memory": "2Mi"}},
                "containers": [container(
                    json!({"ephemeral-storage": "32Mi"}), json!({"ephemeral-storage": "64Mi"}))],
            }}),
            vec![
                ("ephemeral-storage", "32Mi"),
                ("requests.ephemeral-storage", "32Mi"),
                ("limits.ephemeral-storage", "64Mi"),
                ("pods", "1"),
                ("requests.memory", "1Mi"),
                ("limits.memory", "2Mi"),
                ("memory", "1Mi"),
                ("count/pods", "1"),
            ],
        ),
        (
            "extra node allocatable resources mapping and overhead",
            json!({
                "spec": {"containers": [{
                    "name": "c1",
                    "resources": {"requests": {"cpu": "100m", "memory": "100Mi"}},
                }]},
                "status": {"extraNodeAllocatableResources": [
                    {
                        "requests": {"cpu": "750m", "memory": "200Mi", "hugepages-2Mi": "64Mi"},
                        "limits": {"cpu": "750m", "memory": "200Mi", "hugepages-2Mi": "64Mi"},
                    },
                    {
                        "containerName": "c1",
                        "requests": {"cpu": "50m"},
                        "limits": {"cpu": "750m", "memory": "200Mi", "hugepages-2Mi": "64Mi"},
                    },
                ]},
            }),
            vec![
                ("cpu", "850m"),
                ("requests.cpu", "850m"),
                ("memory", "300Mi"),
                ("requests.memory", "300Mi"),
                ("hugepages-2Mi", "64Mi"),
                ("requests.hugepages-2Mi", "64Mi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "pod-level resources override extra node allocatable resources for covered resource",
            json!({
                "spec": {
                    "resources": {"requests": {"cpu": "2"}},
                    "containers": [{"name": "c1"}],
                },
                "status": {"extraNodeAllocatableResources": [
                    {
                        "containerName": "",
                        "requests": {"cpu": "500m", "memory": "200Mi"},
                        "limits": {"cpu": "500m", "memory": "200Mi"},
                    },
                    {"containerName": "c1", "limits": {"cpu": "500m", "memory": "200Mi"}},
                ]},
            }),
            vec![
                ("cpu", "2"),
                ("requests.cpu", "2"),
                ("memory", "200Mi"),
                ("requests.memory", "200Mi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "containers sharing a device are charged its limits once",
            json!({
                "spec": {"containers": [
                    {"name": "c1", "resources": {"limits": {"cpu": "1"}}},
                    {"name": "c2", "resources": {"limits": {"cpu": "1"}}},
                ]},
                "status": {
                    "containerStatuses": [
                        {"name": "c1", "resources": {"limits": {"cpu": "9"}}},
                        {"name": "c2", "resources": {"limits": {"cpu": "9"}}},
                    ],
                    "resources": {"limits": {"cpu": "10"}},
                    "extraNodeAllocatableResources": [
                        {"requests": {"cpu": "8"}, "limits": {"cpu": "8"}},
                        {"containerName": "c1", "limits": {"cpu": "8"}},
                        {"containerName": "c2", "limits": {"cpu": "8"}},
                    ],
                },
            }),
            vec![
                ("cpu", "8"),
                ("requests.cpu", "8"),
                ("limits.cpu", "10"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "resize: the larger of spec and status requests is charged",
            json!({
                "spec": {"containers": [container(
                    json!({"cpu": "100m", "memory": "200Mi"}),
                    json!({"cpu": "200m", "memory": "400Mi"}))]},
                "status": {"containerStatuses": [
                    {"resources": {"requests": {"cpu": "150m", "memory": "250Mi"}}},
                ]},
            }),
            vec![
                ("requests.cpu", "150m"),
                ("limits.cpu", "200m"),
                ("requests.memory", "250Mi"),
                ("limits.memory", "400Mi"),
                ("pods", "1"),
                ("cpu", "150m"),
                ("memory", "250Mi"),
                ("count/pods", "1"),
            ],
        ),
        (
            "resize: a status without resources leaves the spec",
            json!({
                "spec": {"containers": [container(
                    json!({"cpu": "100m", "memory": "200Mi"}),
                    json!({"cpu": "200m", "memory": "400Mi"}))]},
                "status": {"containerStatuses": [{}]},
            }),
            vec![
                ("requests.cpu", "100m"),
                ("limits.cpu", "200m"),
                ("requests.memory", "200Mi"),
                ("limits.memory", "400Mi"),
                ("pods", "1"),
                ("cpu", "100m"),
                ("memory", "200Mi"),
                ("count/pods", "1"),
            ],
        ),
        (
            "removed containers that still run are charged, stopped ones are not",
            json!({
                "spec": {"containers": [{
                    "name": "c",
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "200Mi"},
                        "limits": {"cpu": "200m", "memory": "400Mi"},
                    },
                }]},
                "status": {"containerStatuses": [
                    {"name": "c", "state": {"running": {}}},
                    {"name": "removed", "state": {"running": {}}, "resources": {
                        "requests": {"cpu": "300m", "memory": "100Mi"},
                        "limits": {"cpu": "300m", "memory": "100Mi"},
                    }},
                    {"name": "stopped", "state": {"terminated": {}}, "resources": {
                        "requests": {"cpu": "1", "memory": "1Gi"},
                        "limits": {"cpu": "1", "memory": "1Gi"},
                    }},
                ]},
            }),
            vec![
                ("requests.cpu", "400m"),
                ("requests.memory", "300Mi"),
                ("limits.cpu", "500m"),
                ("limits.memory", "500Mi"),
                ("cpu", "400m"),
                ("memory", "300Mi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "sidecars add to the containers and to later init containers",
            json!({"spec": {
                "initContainers": [
                    {"restartPolicy": "Always", "resources": {"requests": {"cpu": "1"}}},
                    {"resources": {"requests": {"cpu": "5"}}},
                ],
                "containers": [{"resources": {"requests": {"cpu": "2"}}}],
            }}),
            vec![
                ("requests.cpu", "6"),
                ("cpu", "6"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
        (
            "a limit one container lacks is not a pod limit",
            json!({"spec": {"containers": [
                container(json!({"cpu": "1"}), json!({"cpu": "2", "memory": "1Gi"})),
                container(json!({"cpu": "1"}), json!({"memory": "1Gi"})),
            ]}}),
            vec![
                ("requests.cpu", "2"),
                ("cpu", "2"),
                ("limits.memory", "2Gi"),
                ("pods", "1"),
                ("count/pods", "1"),
            ],
        ),
    ];
    for (name, pod, expected) in cases {
        assert_usage(name, &usage(&pods(), &pod), &expected);
    }
}

#[test]
fn pod_matching_resources() {
    let input = names(&[
        "configmaps",
        "cpu",
        "limits.memory",
        "pods",
        "count/pods",
        "services",
        "hugepages-2Mi",
        "requests.hugepages-1Gi",
        "requests.example.com/dongle",
        "requests.deviceclass.resource.kubernetes.io/gpu",
        "requests.storage",
        "example.com/dongle",
    ]);
    assert_eq!(
        pods().matching_resources(&input),
        names(&[
            "count/pods",
            "cpu",
            "limits.memory",
            "pods",
            "hugepages-2Mi",
            "requests.hugepages-1Gi",
            "requests.example.com/dongle",
            "requests.deviceclass.resource.kubernetes.io/gpu",
        ])
    );
}

fn scoped_pod(priority: &str, deadline: Option<i64>, cpu: Option<&str>) -> Value {
    let resources = cpu.map_or(json!({}), |cpu| json!({"requests": {"cpu": cpu}}));
    json!({"spec": {
        "priorityClassName": priority,
        "activeDeadlineSeconds": deadline,
        "containers": [{"resources": resources}],
    }})
}

fn requirement(scope: &str, operator: &str, values: &[&str]) -> ScopeRequirement {
    ScopeRequirement {
        scope_name: scope.to_owned(),
        operator: operator.to_owned(),
        values: names(values),
    }
}

#[test]
fn pod_matching_scopes_table() {
    let all = [
        ScopeRequirement::exists(SCOPE_TERMINATING),
        ScopeRequirement::exists(SCOPE_NOT_TERMINATING),
        ScopeRequirement::exists(SCOPE_BEST_EFFORT),
        ScopeRequirement::exists(SCOPE_NOT_BEST_EFFORT),
        requirement(SCOPE_PRIORITY_CLASS, "In", &["class1"]),
        ScopeRequirement::exists(SCOPE_CROSS_NAMESPACE_POD_AFFINITY),
    ];
    let term = json!({"namespaces": ["ns1"], "topologyKey": "zone"});
    let selector_term = json!({"namespaceSelector": {}, "topologyKey": "zone"});
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "empty pod",
            json!({}),
            vec![SCOPE_NOT_TERMINATING, SCOPE_BEST_EFFORT],
        ),
        (
            "priority class",
            scoped_pod("class1", None, None),
            vec![
                SCOPE_NOT_TERMINATING,
                SCOPE_BEST_EFFORT,
                SCOPE_PRIORITY_CLASS,
            ],
        ),
        (
            "other priority class",
            scoped_pod("class2", None, None),
            vec![SCOPE_NOT_TERMINATING, SCOPE_BEST_EFFORT],
        ),
        (
            "not best effort",
            scoped_pod("", None, Some("1")),
            vec![SCOPE_NOT_TERMINATING, SCOPE_NOT_BEST_EFFORT],
        ),
        (
            "terminating",
            scoped_pod("", Some(5), None),
            vec![SCOPE_TERMINATING, SCOPE_BEST_EFFORT],
        ),
        (
            "reported QoS class wins",
            json!({"status": {"qosClass": "Guaranteed"}}),
            vec![SCOPE_NOT_TERMINATING, SCOPE_NOT_BEST_EFFORT],
        ),
        (
            "cross namespace required affinity",
            json!({"spec": {"affinity": {"podAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [term]}}}}),
            vec![
                SCOPE_NOT_TERMINATING,
                SCOPE_BEST_EFFORT,
                SCOPE_CROSS_NAMESPACE_POD_AFFINITY,
            ],
        ),
        (
            "cross namespace preferred anti-affinity with selector",
            json!({"spec": {"affinity": {"podAntiAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": [
                    {"weight": 1, "podAffinityTerm": selector_term}]}}}}),
            vec![
                SCOPE_NOT_TERMINATING,
                SCOPE_BEST_EFFORT,
                SCOPE_CROSS_NAMESPACE_POD_AFFINITY,
            ],
        ),
        (
            "same namespace affinity",
            json!({"spec": {"affinity": {"podAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [{"topologyKey": "zone"}]}}}}),
            vec![SCOPE_NOT_TERMINATING, SCOPE_BEST_EFFORT],
        ),
    ];
    for (name, pod, expected) in cases {
        let matched = pods().matching_scopes(&bytes(&pod), &all).unwrap();
        let matched: Vec<&str> = matched.iter().map(|s| s.scope_name.as_str()).collect();
        assert_eq!(matched, expected, "{name}");
    }
}

#[test]
fn priority_class_selector_operators() {
    let with = bytes(&scoped_pod("high", None, None));
    let without = bytes(&scoped_pod("", None, None));
    let cases = [
        ("Exists", vec![], true, false),
        ("DoesNotExist", vec![], false, true),
        ("In", vec!["high", "low"], true, false),
        ("NotIn", vec!["high"], false, true),
        ("NotIn", vec!["low"], true, true),
    ];
    for (operator, values, expect_with, expect_without) in cases {
        let scope = requirement(SCOPE_PRIORITY_CLASS, operator, &values);
        assert_eq!(pods().matches_scope(&scope, &with).unwrap(), expect_with);
        assert_eq!(
            pods().matches_scope(&scope, &without).unwrap(),
            expect_without,
            "{operator} {values:?}"
        );
    }
    let invalid = requirement(SCOPE_PRIORITY_CLASS, "Sometimes", &[]);
    assert!(matches!(
        pods().matches_scope(&invalid, &with),
        Err(EvaluatorError::Selector(_))
    ));
    let no_values = requirement(SCOPE_PRIORITY_CLASS, "In", &[]);
    assert!(pods().matches_scope(&no_values, &with).is_err());
}

#[test]
fn uncovered_scopes_are_those_no_matched_scope_names() {
    let limited = [
        ScopeRequirement::exists(SCOPE_TERMINATING),
        requirement(SCOPE_PRIORITY_CLASS, "In", &["a"]),
    ];
    let matched = [requirement(SCOPE_PRIORITY_CLASS, "Exists", &[])];
    assert_eq!(
        pods().uncovered_quota_scopes(&limited, &matched),
        [ScopeRequirement::exists(SCOPE_TERMINATING)]
    );
    assert!(
        evaluator("", "services")
            .uncovered_quota_scopes(&limited, &matched)
            .is_empty()
    );
}

fn running(priority: &str, cpu: &str) -> Vec<u8> {
    bytes(&json!({
        "spec": {
            "priorityClassName": priority,
            "containers": [{"resources": {"requests": {"cpu": cpu}}}],
        },
        "status": {"phase": "Running"},
    }))
}

#[test]
fn pod_usage_stats_table() {
    let failed = bytes(&json!({
        "spec": {"containers": [{"resources": {"requests": {"cpu": "1"}}}]},
        "status": {"phase": "Failed"},
    }));
    let terminating = bytes(&scoped_pod("high", Some(10), Some("1")));
    let resources = names(&["pods", "requests.cpu"]);
    let high = requirement(SCOPE_PRIORITY_CLASS, "In", &["high"]);
    let cases: Vec<StatsCase> = vec![
        (
            "nil case",
            vec![],
            vec![],
            vec![("pods", "0"), ("requests.cpu", "0")],
        ),
        (
            "all pods in running state",
            vec![running("", "1"), running("", "1")],
            vec![],
            vec![
                ("pods", "2"),
                ("requests.cpu", "2"),
                ("cpu", "2"),
                ("count/pods", "2"),
            ],
        ),
        (
            "one pod in terminal state",
            vec![running("", "1"), failed],
            vec![],
            vec![
                ("pods", "1"),
                ("requests.cpu", "1"),
                ("cpu", "1"),
                ("count/pods", "2"),
            ],
        ),
        (
            "partial pods matching the scope selector",
            vec![
                running("high", "1"),
                running("high", "1"),
                running("low", "1"),
            ],
            vec![high.clone()],
            vec![
                ("pods", "2"),
                ("requests.cpu", "2"),
                ("cpu", "2"),
                ("count/pods", "2"),
            ],
        ),
        (
            "scope names and selector together",
            vec![running("high", "1"), terminating, running("low", "1")],
            vec![ScopeRequirement::exists(SCOPE_TERMINATING), high],
            vec![
                ("pods", "1"),
                ("requests.cpu", "1"),
                ("cpu", "1"),
                ("count/pods", "1"),
            ],
        ),
    ];
    for (name, objects, scopes, expected) in cases {
        let used = pods()
            .usage_stats(&resources, &scopes, objects.iter().map(Vec::as_slice), NOW)
            .unwrap();
        assert_usage(name, &used, &expected);
    }
}

#[test]
fn an_unusable_scope_ends_the_count_without_an_error() {
    let invalid = requirement(SCOPE_PRIORITY_CLASS, "In", &[]);
    let objects = [running("high", "1")];
    let used = pods()
        .usage_stats(
            &names(&["pods"]),
            &[invalid],
            objects.iter().map(Vec::as_slice),
            NOW,
        )
        .unwrap();
    assert_usage("zero", &used, &[("pods", "0")]);
    assert!(
        pods()
            .usage_stats(&[], &[], [&b"not json"[..]], NOW)
            .is_err()
    );
}

#[test]
fn pod_constraints_table() {
    let cpu = |name: &str, requests: Value, limits: Value| json!({"name": name, "resources": {"requests": requests, "limits": limits}});
    let cases: Vec<(&str, Value, Vec<&str>, Option<&str>)> = vec![
        (
            "init container resource missing",
            json!({"spec": {"initContainers": [
                cpu("dummy", json!({"cpu": "1m"}), json!({"cpu": "2m"}))]}}),
            vec!["memory"],
            Some("must specify memory for: dummy"),
        ),
        (
            "multiple init container resource missing",
            json!({"spec": {"initContainers": [
                cpu("foo", json!({"cpu": "1m"}), json!({"cpu": "2m"})),
                cpu("bar", json!({"cpu": "1m"}), json!({"cpu": "2m"})),
            ]}}),
            vec!["memory"],
            Some("must specify memory for: bar,foo"),
        ),
        (
            "container resource missing multiple",
            json!({"spec": {"containers": [
                cpu("foo", json!({}), json!({})),
                cpu("bar", json!({}), json!({})),
            ]}}),
            vec!["cpu", "memory"],
            Some("must specify cpu for: bar,foo; memory for: bar,foo"),
        ),
        (
            "everything stated",
            json!({"spec": {"containers": [cpu(
                "c",
                json!({"cpu": "1", "memory": "1Gi"}),
                json!({"cpu": "1", "memory": "1Gi"}))]}}),
            vec!["cpu", "memory", "limits.cpu", "limits.memory", "pods"],
            None,
        ),
        (
            "pod-level covers all required resources, container-level missing",
            json!({"spec": {
                "resources": {
                    "requests": {"cpu": "1", "memory": "1Gi"},
                    "limits": {"cpu": "1", "memory": "1Gi"},
                },
                "containers": [cpu("c", json!({}), json!({}))],
            }}),
            vec!["cpu", "memory", "limits.cpu", "limits.memory"],
            None,
        ),
        (
            "pod-level covers cpu only, container-level memory missing",
            json!({"spec": {
                "resources": {"requests": {"cpu": "1"}},
                "containers": [cpu("c", json!({}), json!({}))],
            }}),
            vec!["cpu", "memory"],
            Some("must specify memory for: c"),
        ),
        (
            "pod-level covers requests only, one container missing required limit",
            json!({"spec": {
                "resources": {"requests": {"cpu": "1"}},
                "containers": [
                    cpu("with", json!({}), json!({"cpu": "1"})),
                    cpu("without", json!({}), json!({})),
                ],
            }}),
            vec!["cpu", "limits.cpu"],
            Some("must specify limits.cpu for: without"),
        ),
        (
            "explicit zero quantities satisfy constraints",
            json!({"spec": {"containers": [cpu("c", json!({"cpu": "0"}), json!({}))]}}),
            vec!["cpu"],
            None,
        ),
        (
            "unvalidated names are never required",
            json!({"spec": {"containers": [cpu("c", json!({}), json!({}))]}}),
            vec!["ephemeral-storage", "pods", "requests.example.com/dongle"],
            None,
        ),
    ];
    for (name, pod, required, expected) in cases {
        let result = pods().constraints(&names(&required), &bytes(&pod));
        assert_eq!(
            result.err().map(|e| e.to_string()).as_deref(),
            expected,
            "{name}"
        );
    }
}

#[test]
fn service_usage_table() {
    let services = evaluator("", "services");
    let cases: Vec<(&str, Value, [&str; 2])> = vec![
        ("loadbalancer", json!({"type": "LoadBalancer"}), ["0", "1"]),
        (
            "loadbalancer_ports",
            json!({"type": "LoadBalancer", "ports": [{"port": 27443}]}),
            ["1", "1"],
        ),
        (
            "loadbalancer_2_ports",
            json!({"type": "LoadBalancer", "ports": [{"port": 27443}, {"port": 27444}]}),
            ["2", "1"],
        ),
        ("clusterip", json!({"type": "ClusterIP"}), ["0", "0"]),
        ("no type", json!({}), ["0", "0"]),
        ("externalname", json!({"type": "ExternalName"}), ["0", "0"]),
        (
            "nodeports",
            json!({"type": "NodePort", "ports": [{"port": 27443}]}),
            ["1", "0"],
        ),
        (
            "nodeports-multi",
            json!({"type": "NodePort", "ports": [{"port": 27443}, {"port": 27444}]}),
            ["2", "0"],
        ),
        (
            "nodeports-disabled",
            json!({
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": false,
                "ports": [{"port": 27443}, {"port": 27444}],
            }),
            ["0", "1"],
        ),
        (
            "nodeports-disabled-but-specified",
            json!({
                "type": "LoadBalancer",
                "allocateLoadBalancerNodePorts": false,
                "ports": [{"port": 27443, "nodePort": 32001}, {"port": 27444}],
            }),
            ["1", "1"],
        ),
    ];
    for (name, spec, [node_ports, load_balancers]) in cases {
        let expected = [
            ("services", "1"),
            ("count/services", "1"),
            ("services.nodeports", node_ports),
            ("services.loadbalancers", load_balancers),
        ];
        assert_usage(name, &usage(&services, &json!({"spec": spec})), &expected);
    }
    assert_eq!(
        services.matching_resources(&names(&[
            "configmaps",
            "cpu",
            "services",
            "services.nodeports",
            "services.loadbalancers",
        ])),
        names(&["services", "services.loadbalancers", "services.nodeports"])
    );
}

fn claim(class: Option<&str>, storage: &str) -> Value {
    json!({"spec": {
        "storageClassName": class,
        "resources": {"requests": {"storage": storage}},
    }})
}

#[test]
fn claim_usage_table() {
    let claims = evaluator("", "persistentvolumeclaims");
    let gold_count = "gold.storageclass.storage.k8s.io/persistentvolumeclaims";
    let gold_storage = "gold.storageclass.storage.k8s.io/requests.storage";
    let mut annotated = claim(None, "10Gi");
    annotated["metadata"] = json!({"annotations": {STORAGE_CLASS_ANNOTATION: "gold"}});
    let mut expanding = claim(Some("gold"), "10Gi");
    expanding["status"] = json!({"allocatedResources": {"storage": "15Gi"}});
    let mut shrinking = claim(None, "10Gi");
    shrinking["status"] = json!({"allocatedResources": {"storage": "5Gi"}});
    let cases: Vec<(&str, Value, Expected)> = vec![
        (
            "pvc-usage",
            claim(None, "10Gi"),
            vec![
                ("requests.storage", "10Gi"),
                ("persistentvolumeclaims", "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "pvc-usage-by-class",
            claim(Some("gold"), "10Gi"),
            vec![
                ("requests.storage", "10Gi"),
                ("persistentvolumeclaims", "1"),
                (gold_storage, "10Gi"),
                (gold_count, "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "class from the beta annotation",
            annotated,
            vec![
                ("requests.storage", "10Gi"),
                ("persistentvolumeclaims", "1"),
                (gold_storage, "10Gi"),
                (gold_count, "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "pvc-usage-rounded",
            claim(None, "100m"),
            vec![
                ("requests.storage", "1"),
                ("persistentvolumeclaims", "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "pvc-usage-higher-allocated-resource",
            expanding,
            vec![
                ("requests.storage", "15Gi"),
                ("persistentvolumeclaims", "1"),
                (gold_storage, "15Gi"),
                (gold_count, "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "pvc-usage-lower-allocated-resource",
            shrinking,
            vec![
                ("requests.storage", "10Gi"),
                ("persistentvolumeclaims", "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
        (
            "no request",
            json!({"spec": {}}),
            vec![
                ("persistentvolumeclaims", "1"),
                ("count/persistentvolumeclaims", "1"),
            ],
        ),
    ];
    for (name, object, expected) in cases {
        assert_usage(name, &usage(&claims, &object), &expected);
    }
    assert_eq!(
        claims.matching_resources(&names(&[
            "cpu",
            gold_storage,
            "requests.storage",
            "count/persistentvolumeclaims",
            gold_count,
            "persistentvolumeclaims",
            "storageclass.storage.k8s.io/requests.storage",
        ])),
        names(&[
            gold_storage,
            "requests.storage",
            "count/persistentvolumeclaims",
            gold_count,
            "persistentvolumeclaims",
        ])
    );
}

#[test]
fn claim_volume_attributes_class_scope() {
    let claims = evaluator("", "persistentvolumeclaims");
    let plain = bytes(&claim(None, "1Gi"));
    let classed = bytes(&json!({
        "spec": {"volumeAttributesClassName": "fast"},
        "status": {
            "currentVolumeAttributesClassName": "slow",
            "modifyVolumeStatus": {"targetVolumeAttributesClassName": "fast"},
        },
    }));
    let cases = [
        ("Exists", vec![], false, true),
        ("In", vec!["slow"], false, true),
        ("In", vec!["other"], false, false),
        ("NotIn", vec!["other"], true, true),
        ("DoesNotExist", vec![], true, false),
    ];
    for (operator, values, expect_plain, expect_classed) in cases {
        let scope = requirement(SCOPE_VOLUME_ATTRIBUTES_CLASS, operator, &values);
        assert_eq!(
            claims.matches_scope(&scope, &plain).unwrap(),
            expect_plain,
            "{operator}"
        );
        assert_eq!(
            claims.matches_scope(&scope, &classed).unwrap(),
            expect_classed,
            "{operator} {values:?}"
        );
    }
    let terminating = ScopeRequirement::exists(SCOPE_TERMINATING);
    assert!(!claims.matches_scope(&terminating, &classed).unwrap());
}

#[test]
fn object_counts() {
    let cases = [
        ("", "configmaps", vec!["count/configmaps", "configmaps"]),
        ("", "secrets", vec!["count/secrets", "secrets"]),
        (
            "",
            "resourcequotas",
            vec!["count/resourcequotas", "resourcequotas"],
        ),
        (
            "",
            "replicationcontrollers",
            vec!["count/replicationcontrollers", "replicationcontrollers"],
        ),
        ("apps", "replicasets", vec!["count/replicasets.apps"]),
        ("example.com", "widgets", vec!["count/widgets.example.com"]),
        // The alias is for the core resource only.
        ("example.com", "secrets", vec!["count/secrets.example.com"]),
    ];
    for (group, resource, expected) in cases {
        let evaluator = evaluator(group, resource);
        let expected: Vec<(&str, &str)> = expected.into_iter().map(|name| (name, "1")).collect();
        assert_usage(resource, &usage(&evaluator, &json!({})), &expected);
        // Counted objects have no scopes, so a scoped quota never charges them.
        let scope = ScopeRequirement::exists(SCOPE_BEST_EFFORT);
        assert!(!evaluator.matches_scope(&scope, b"{}").unwrap());
    }
}

#[test]
fn limited_resources_follow_the_hard_names() {
    let limited = |hard: &[&str]| -> Vec<String> {
        limited_resources(&names(hard))
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert!(limited(&[]).is_empty());
    assert_eq!(limited(&["cpu", "requests.memory"]), ["pods"]);
    assert_eq!(
        limited(&["secrets", "services.nodeports", "requests.storage"]),
        ["persistentvolumeclaims", "secrets", "services"]
    );
    assert_eq!(
        limited(&[
            "count/replicasets.apps",
            "count/widgets.example.com",
            "count/pods",
            "count/"
        ]),
        ["pods", "replicasets.apps", "widgets.example.com"]
    );
    assert_eq!(limited(&["example.com/unknown"]), Vec::<String>::new());
}

fn quota(value: &Value) -> Quota {
    Quota::from_json(&bytes(value)).unwrap()
}

#[test]
fn quota_matches_needs_a_limited_name_and_every_scope() {
    let scoped = quota(&json!({
        "spec": {
            "scopes": ["NotTerminating"],
            "scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "In", "values": ["high"]},
            ]},
        },
        "status": {"hard": {"pods": "5"}},
    }));
    assert_eq!(
        scoped.scope_requirements(),
        [
            ScopeRequirement::exists(SCOPE_NOT_TERMINATING),
            requirement(SCOPE_PRIORITY_CLASS, "In", &["high"]),
        ]
    );
    assert!(pods().matches(&scoped, &running("high", "1")).unwrap());
    assert!(!pods().matches(&scoped, &running("low", "1")).unwrap());
    let terminating = bytes(&scoped_pod("high", Some(1), None));
    assert!(!pods().matches(&scoped, &terminating).unwrap());
    assert!(!evaluator("", "secrets").matches(&scoped, b"{}").unwrap());

    let unscoped = quota(&json!({"status": {"hard": {"secrets": "5"}}}));
    assert!(evaluator("", "secrets").matches(&unscoped, b"{}").unwrap());
    assert!(!pods().matches(&unscoped, &running("", "1")).unwrap());
    // Only the status says what a quota enforces.
    let unsynced = quota(&json!({"spec": {"hard": {"secrets": "5"}}}));
    assert!(!evaluator("", "secrets").matches(&unsynced, b"{}").unwrap());
}

#[test]
fn replenish_when_a_change_can_lower_usage() {
    let pod = |phase: &str, cpu: &str, deadline: Option<i64>| {
        bytes(&json!({
            "spec": {
                "activeDeadlineSeconds": deadline,
                "containers": [{"resources": {"requests": {"cpu": cpu}}}],
            },
            "status": {"phase": phase},
        }))
    };
    let running = pod("Running", "1", None);
    assert!(!pods().requires_replenish(&running, &running, NOW));
    assert!(pods().requires_replenish(&running, &pod("Succeeded", "1", None), NOW));
    assert!(pods().requires_replenish(&running, &pod("Running", "500m", None), NOW));
    assert!(pods().requires_replenish(&running, &pod("Running", "1", Some(5)), NOW));
    assert!(!pods().requires_replenish(&pod("Failed", "1", None), &pod("Failed", "2", None), NOW));

    let service = |kind: &str| bytes(&json!({"spec": {"type": kind}}));
    let services = evaluator("", "services");
    assert!(services.requires_replenish(&service("NodePort"), &service("ClusterIP"), NOW));
    assert!(!services.requires_replenish(&service("ClusterIP"), &service("ExternalName"), NOW));

    let claims = evaluator("", "persistentvolumeclaims");
    let mut resized = claim(None, "1Gi");
    resized["status"] = json!({"allocatedResources": {"storage": "2Gi"}});
    let plain = bytes(&claim(None, "1Gi"));
    assert!(claims.requires_replenish(&plain, &bytes(&resized), NOW));
    assert!(!claims.requires_replenish(&plain, &plain, NOW));

    assert!(!evaluator("", "secrets").requires_replenish(b"{}", b"{}", NOW));
}

#[test]
fn resource_list_arithmetic() {
    let a = list(&[("cpu", "100m"), ("memory", "1Gi")]);
    let b = list(&[("cpu", "200m"), ("pods", "1")]);
    assert!(equals(
        &add(&a, &b),
        &list(&[("cpu", "300m"), ("memory", "1Gi"), ("pods", "1")])
    ));
    assert!(equals(
        &subtract(&a, &b),
        &list(&[("cpu", "-100m"), ("memory", "1Gi"), ("pods", "-1")])
    ));
    assert!(equals(
        &subtract_with_non_negative_result(&a, &b),
        &list(&[("cpu", "0"), ("memory", "1Gi"), ("pods", "0")])
    ));
    assert!(equals(
        &max(&a, &b),
        &list(&[("cpu", "200m"), ("memory", "1Gi"), ("pods", "1")])
    ));
    assert_eq!(less_than_or_equal(&a, &b), (true, vec![]));
    assert_eq!(less_than_or_equal(&b, &a), (false, names(&["cpu"])));
    assert!(equals(
        &mask(&a, &names(&["cpu", "pods"])),
        &list(&[("cpu", "100m")])
    ));
    assert!(equals(&list(&[("cpu", "1")]), &list(&[("cpu", "1000m")])));
    assert!(!equals(&a, &b));
    assert!(!equals(&a, &list(&[("cpu", "100m")])));
    assert!(is_zero(&list(&[("cpu", "0"), ("memory", "0Gi")])));
    assert!(!is_zero(&a));
    assert!(equals(
        &remove_zeros(&list(&[("cpu", "0"), ("pods", "1")])),
        &list(&[("pods", "1")])
    ));
    assert_eq!(is_negative(&subtract(&a, &b)), names(&["cpu", "pods"]));
    assert_eq!(
        intersection(&names(&["b", "a", "b", "c"]), &names(&["c", "b"])),
        names(&["b", "c"])
    );
    assert_eq!(
        difference(&names(&["b", "a", "b", "c"]), &names(&["c"])),
        names(&["a", "b"])
    );
    assert_eq!(resource_names(&a), names(&["cpu", "memory"]));
    assert_eq!(
        object_count_name(&GroupResource::new("apps", "deployments")),
        "count/deployments.apps"
    );
}

fn device_claim(requests: Value) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": {"name": "claim", "namespace": "default"},
        "spec": {"devices": {"requests": requests}},
    })
}

#[test]
fn a_resource_claim_is_charged_its_devices_per_class() {
    let claims = evaluator("resource.k8s.io", "resourceclaims");
    let exact = |class: &str, count: i64| json!({"deviceClassName": class, "allocationMode": "ExactCount", "count": count});
    let all = |class: &str| json!({"deviceClassName": class, "allocationMode": "All"});

    let two_requests = device_claim(json!([
        {"name": "a", "exactly": exact("gpu", 2)},
        {"name": "b", "exactly": exact("gpu", 1)},
        {"name": "c", "exactly": exact("nic", 1)},
    ]));
    assert_usage(
        "exact counts add up per class",
        &usage(&claims, &two_requests),
        &[
            ("count/resourceclaims.resource.k8s.io", "1"),
            ("gpu.deviceclass.resource.k8s.io/devices", "3"),
            ("nic.deviceclass.resource.k8s.io/devices", "1"),
        ],
    );

    let everything = device_claim(json!([{"name": "a", "exactly": all("gpu")}]));
    assert_usage(
        "all devices are charged the most a request can get",
        &usage(&claims, &everything),
        &[
            ("count/resourceclaims.resource.k8s.io", "1"),
            ("gpu.deviceclass.resource.k8s.io/devices", "32"),
        ],
    );

    let alternatives = device_claim(json!([{"name": "a", "firstAvailable": [
        {"name": "big", "deviceClassName": "gpu", "allocationMode": "ExactCount", "count": 4},
        {"name": "small", "deviceClassName": "gpu", "allocationMode": "ExactCount", "count": 1},
        {"name": "other", "deviceClassName": "fpga", "allocationMode": "ExactCount", "count": 2},
    ]}]));
    assert_usage(
        "alternatives are charged the most asked of each class",
        &usage(&claims, &alternatives),
        &[
            ("count/resourceclaims.resource.k8s.io", "1"),
            ("gpu.deviceclass.resource.k8s.io/devices", "4"),
            ("fpga.deviceclass.resource.k8s.io/devices", "2"),
        ],
    );
}

#[test]
fn a_quota_on_a_device_class_limits_resource_claims() {
    let claims = evaluator("resource.k8s.io", "resourceclaims");
    let hard = names(&[
        "pods",
        "gpu.deviceclass.resource.k8s.io/devices",
        "count/resourceclaims.resource.k8s.io",
    ]);
    assert_eq!(
        claims.matching_resources(&hard),
        names(&[
            "gpu.deviceclass.resource.k8s.io/devices",
            "count/resourceclaims.resource.k8s.io",
        ])
    );
    let limited = limited_resources(&names(&["gpu.deviceclass.resource.k8s.io/devices"]));
    assert!(limited.contains(&GroupResource::new("resource.k8s.io", "resourceclaims")));
    assert!(
        pods()
            .matching_resources(&names(&["gpu.deviceclass.resource.k8s.io/devices"]))
            .is_empty()
    );

    let quota = Quota::from_json(&bytes(&json!({
        "status": {"hard": {"gpu.deviceclass.resource.k8s.io/devices": "2"}},
    })))
    .unwrap();
    let claim = device_claim(json!([{"name": "a", "exactly": {
        "deviceClassName": "gpu", "allocationMode": "ExactCount", "count": 3,
    }}]));
    assert!(claims.matches(&quota, &bytes(&claim)).unwrap());
    let used = usage(&claims, &claim);
    let (within, over) = less_than_or_equal(&used, quota.status.hard.as_ref().unwrap());
    assert!(!within);
    assert_eq!(over, names(&["gpu.deviceclass.resource.k8s.io/devices"]));
}
