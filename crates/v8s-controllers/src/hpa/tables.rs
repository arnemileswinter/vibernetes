//! The replica calculation and the normalization against tables of cases.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::autoscaling::v2::HPAScalingRules;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use v8s_api::client::BoxFuture;
use v8s_api::quantity::{Format, Quantity};
use v8s_api::selector::labels::Selector;
use v8s_api::status::Status;

use super::calculator::{
    ExternalSelector, ReplicaCalculator, Target, Tolerances, calculate_requests, ceil_to_i32,
    group_pods,
};
use super::metrics::{
    AggregatedApi, ContainerMetrics, Described, MetricsClient, PodMetric, PodMetrics,
    PodMetricsInfo, ResourceMetrics,
};
use super::normalize::{
    History, Proposal, Recommendation, Rules, ScaleEvent, convert_desired_replicas,
    replicas_change_per_period, scale_up_limit,
};
use crate::framework::testing::START;

type StabilizationCase = (&'static [(i32, i64)], i32, i32, usize);

fn now() -> Timestamp {
    Timestamp::from_second(START).unwrap()
}

fn offset(seconds: &Value) -> Timestamp {
    now() + SignedDuration::from_millis((seconds.as_f64().unwrap() * 1000.0) as i64)
}

fn int(value: &Value) -> i32 {
    i32::try_from(value.as_i64().unwrap_or(0)).unwrap()
}

struct Fixture(Value);

impl ResourceMetrics for Fixture {
    fn pod_metrics<'a>(
        &'a self,
        _namespace: &'a str,
        _selector: &'a Selector,
    ) -> BoxFuture<'a, Result<Vec<PodMetrics>, Status>> {
        let result = match self.0.get("resource") {
            None => Err(Status::internal_error(
                "no pod resource metrics specified in test client",
            )),
            Some(resource) => Ok(resource["levels"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, levels)| PodMetrics {
                    name: resource["podNames"][i]
                        .as_str()
                        .map_or_else(|| format!("test-pod-{i}"), str::to_owned),
                    timestamp: Timestamp::UNIX_EPOCH,
                    window: Duration::from_secs(60),
                    containers: (0..2)
                        .map(|j| ContainerMetrics {
                            name: format!("container{}", j + 1),
                            cpu_milli: levels[j].as_i64(),
                            memory_bytes: None,
                        })
                        .collect(),
                })
                .collect()),
        };
        Box::pin(std::future::ready(result))
    }
}

impl AggregatedApi for Fixture {
    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>> {
        let result = match self.0.get("metric") {
            None => Err(Status::internal_error(
                "no custom metrics specified in test client",
            )),
            Some(metric) => {
                assert!(path.contains("/qps"), "{path}");
                let value = |level: &Value| {
                    Quantity::new_milli(level.as_i64().unwrap(), Format::DecimalSI).to_string()
                };
                let levels = metric["levels"].as_array().unwrap();
                let items: Vec<Value> = if path.starts_with("/apis/external.metrics.k8s.io/") {
                    assert!(
                        path.ends_with(
                            "/namespaces/test-namespace/qps?labelSelector=label%3Dvalue"
                        ),
                        "{path}"
                    );
                    levels
                        .iter()
                        .map(|level| json!({"metricName": "qps", "value": value(level)}))
                        .collect()
                } else if path.contains("/pods/*/") {
                    assert!(
                        path.ends_with(
                            "/namespaces/test-namespace/pods/*/qps?labelSelector=name%3Dtest-pod"
                        ),
                        "{path}"
                    );
                    levels
                        .iter()
                        .enumerate()
                        .map(|(i, level)| {
                            json!({
                                "describedObject": {"kind": "Pod", "name": format!("test-pod-{i}")},
                                "value": value(level),
                            })
                        })
                        .collect()
                } else {
                    assert!(
                        path.ends_with(
                            "/namespaces/test-namespace/deployments.apps/some-deployment/qps"
                        ),
                        "{path}"
                    );
                    vec![json!({
                        "describedObject": {"kind": "Deployment", "name": "some-deployment"},
                        "value": value(&levels[0]),
                    })]
                };
                Ok(Bytes::from(json!({"items": items}).to_string()))
            }
        };
        Box::pin(std::future::ready(result))
    }
}

fn pods(fixture: &Value) -> Vec<Pod> {
    let phases = fixture["podPhase"].as_array().map_or(0, Vec::len);
    let count = usize::try_from(int(&fixture["currentReplicas"]))
        .unwrap()
        .max(phases);
    (0..count)
        .map(|i| {
            let start = fixture["podStartTime"].get(i).map_or(Timestamp::UNIX_EPOCH, offset);
            let request = fixture["resource"]["requests"].get(i);
            let resources = request.map_or_else(|| json!({}), |cpu| json!({"requests": {"cpu": cpu}}));
            let mut pod = json!({
                "metadata": {
                    "name": format!("test-pod-{i}"),
                    "namespace": "test-namespace",
                    "labels": {"name": "test-pod"},
                },
                "spec": {"containers": [
                    {"name": "container1", "resources": resources},
                    {"name": "container2", "resources": resources},
                ]},
                "status": {
                    "phase": fixture["podPhase"].get(i).and_then(Value::as_str).unwrap_or("Running"),
                    "startTime": Time(start),
                    "conditions": [{
                        "type": "Ready",
                        "status": fixture["podReadiness"].get(i).and_then(Value::as_str).unwrap_or("True"),
                        "lastTransitionTime": Time(Timestamp::UNIX_EPOCH),
                    }],
                },
            });
            if fixture["podDeletionTimestamp"].get(i).and_then(Value::as_bool) == Some(true) {
                pod["metadata"]["deletionTimestamp"] = json!(Time(now()));
            }
            serde_json::from_value(pod).unwrap()
        })
        .collect()
}

fn calculator(fixture: &Value) -> ReplicaCalculator {
    let fixture = Arc::new(Fixture(fixture.clone()));
    ReplicaCalculator {
        metrics: MetricsClient {
            resource: fixture.clone(),
            aggregated: fixture,
        },
        cpu_initialization_period: Duration::from_secs(120),
        initial_readiness_delay: Duration::from_secs(10),
    }
}

/// What a case expects: replicas and the reported values, or part of the error.
fn check(table: &str, case: &Value, got: Result<Vec<i64>, String>, expected: &[&str]) {
    let name = case["name"].as_str().unwrap();
    match (case.get("expectedError").and_then(Value::as_str), got) {
        (Some(expected), Err(error)) => {
            assert!(
                error.contains(expected),
                "{table}/{name}: {error:?} lacks {expected:?}"
            );
        }
        (Some(expected), Ok(got)) => {
            panic!("{table}/{name}: got {got:?}, expected error {expected:?}")
        }
        (None, Err(error)) => panic!("{table}/{name}: {error}"),
        (None, Ok(got)) => {
            let expected: Vec<i64> = expected
                .iter()
                .map(|key| case[*key].as_i64().unwrap_or(0))
                .collect();
            assert_eq!(got, expected, "{table}/{name}");
        }
    }
}

const UTILIZATION: &[&str] = &[
    "expectedReplicas",
    "expectedUtilization",
    "expectedRawValue",
];
const USAGE: &[&str] = &["expectedReplicas", "expectedUsage"];

#[tokio::test]
async fn replica_calculator_tables() {
    let tables: Value =
        serde_json::from_str(include_str!("fixtures/replica_calculator.json")).unwrap();
    let pod_selector = Selector::parse("name=test-pod").unwrap();
    let mut cases = 0;
    for (table, content) in tables.as_object().unwrap() {
        for case in content["cases"].as_array().unwrap() {
            cases += 1;
            let fixture = &case["fixture"];
            let pods = pods(fixture);
            let calculator = calculator(fixture);
            let tolerance = |index: usize| case["tolerances"][index].as_f64().unwrap_or(0.1);
            let target = Target {
                now: now(),
                namespace: "test-namespace",
                selector: &pod_selector,
                pods: &pods,
                tolerances: Tolerances {
                    scale_down: tolerance(0),
                    scale_up: tolerance(1),
                },
            };
            let current = int(&fixture["currentReplicas"]);
            let nothing = Selector::nothing();
            let object = Described {
                resource: "deployments.apps",
                is_namespace: false,
                kind: "Deployment",
                name: "some-deployment",
            };
            let external = ExternalSelector {
                selector: Selector::parse("label=value").unwrap(),
                text: "label=value",
            };
            let usage = |target: &str| case[target].as_i64().unwrap();
            let pair = |(replicas, usage): (i32, i64)| vec![i64::from(replicas), usage];
            let (got, expected) = match content["call"].as_str().unwrap() {
                "resource" => {
                    let container = fixture["container"].as_str().unwrap_or_default();
                    let got = calculator
                        .resource_replicas(
                            &target,
                            current,
                            int(&case["targetUtilization"]),
                            "cpu",
                            container,
                        )
                        .await
                        .map(|u| vec![i64::from(u.replicas), i64::from(u.utilization), u.raw]);
                    (got, UTILIZATION)
                }
                "pods" => (
                    calculator
                        .metric_replicas(&target, current, usage("targetUsage"), "qps", &nothing)
                        .await
                        .map(pair),
                    USAGE,
                ),
                "object" => (
                    calculator
                        .object_metric_replicas(
                            &target,
                            current,
                            usage("targetUsage"),
                            "qps",
                            &object,
                            &nothing,
                        )
                        .await
                        .map(pair),
                    USAGE,
                ),
                "objectPerPod" => (
                    calculator
                        .object_per_pod_metric_replicas(
                            &target,
                            current,
                            usage("perPodTargetUsage"),
                            "qps",
                            &object,
                            &nothing,
                        )
                        .await
                        .map(pair),
                    USAGE,
                ),
                "external" => (
                    calculator
                        .external_metric_replicas(
                            &target,
                            current,
                            usage("targetUsage"),
                            "qps",
                            &external,
                        )
                        .await
                        .map(pair),
                    USAGE,
                ),
                "externalPerPod" => (
                    calculator
                        .external_per_pod_metric_replicas(
                            &target,
                            current,
                            usage("perPodTargetUsage"),
                            "qps",
                            &external,
                        )
                        .await
                        .map(pair),
                    USAGE,
                ),
                other => panic!("unknown call {other}"),
            };
            check(table, case, got, expected);
        }
    }
    assert_eq!(cases, 91);
}

// A target just outside the tolerance scales down by the least possible step; one just
// inside does not scale.
#[tokio::test]
async fn computed_tolerance() {
    let requests: Vec<String> = [100, -100, 10, -10, 2, -2, 1, -1, 0, 0]
        .iter()
        .map(|delta| format!("{}m", 300 + delta))
        .collect();
    let fixture = json!({
        "currentReplicas": 10,
        "resource": {"requests": requests, "levels": vec![[150, 150]; 10]},
    });
    let pods = pods(&fixture);
    let calculator = calculator(&fixture);
    let selector = Selector::parse("name=test-pod").unwrap();
    let target = Target {
        now: now(),
        namespace: "test-namespace",
        selector: &selector,
        pods: &pods,
        tolerances: Tolerances {
            scale_down: 0.1,
            scale_up: 0.1,
        },
    };
    // Usage is half of what is requested; the targets are 1/(2*(1-0.1)) plus a margin.
    let outside = calculator
        .resource_replicas(&target, 10, 56, "cpu", "")
        .await
        .unwrap();
    assert_eq!(
        (outside.replicas, outside.utilization, outside.raw),
        (9, 50, 300)
    );
    let inside = calculator
        .resource_replicas(&target, 10, 55, "cpu", "")
        .await
        .unwrap();
    assert_eq!(
        (inside.replicas, inside.utilization, inside.raw),
        (10, 50, 300)
    );
}

fn pod(value: Value) -> Pod {
    serde_json::from_value(value).unwrap()
}

fn metric(seconds_ago: i64, window: u64) -> PodMetric {
    PodMetric {
        timestamp: now() - SignedDuration::from_secs(seconds_ago),
        window: Duration::from_secs(window),
        value: 1,
    }
}

#[test]
fn pods_are_grouped_by_what_their_metric_is_worth() {
    let ago = |seconds: i64| Time(now() - SignedDuration::from_secs(seconds));
    let running = |name: &str, started: i64, ready: &str, transition: i64| {
        pod(json!({
            "metadata": {"name": name},
            "status": {
                "phase": "Running",
                "startTime": ago(started),
                "conditions": [{"type": "Ready", "status": ready, "lastTransitionTime": ago(transition)}],
            },
        }))
    };
    let pods = vec![
        running("ready-long", 600, "True", 500),
        // Within the initialization period, the sample ends before a full window after
        // the pod became ready.
        running("fresh-sample-too-early", 60, "True", 50),
        running("fresh-sample-late-enough", 100, "True", 90),
        running("fresh-unready", 60, "False", 50),
        // Past the initialization period: unready since before the readiness delay ran out.
        running("never-ready", 600, "False", 590),
        // Was ready once, lost readiness later: its metric counts.
        running("lost-readiness", 600, "False", 100),
        running("no-metric", 600, "True", 500),
        pod(json!({"metadata": {"name": "pending"}, "status": {"phase": "Pending"}})),
        pod(json!({"metadata": {"name": "failed"}, "status": {"phase": "Failed"}})),
        pod(
            json!({"metadata": {"name": "deleted", "deletionTimestamp": ago(1)}, "status": {"phase": "Running"}}),
        ),
        pod(json!({"metadata": {"name": "no-start"}, "status": {"phase": "Running"}})),
    ];
    let mut metrics = PodMetricsInfo::new();
    for pod in &pods {
        let name = pod.metadata.name.clone().unwrap();
        if name != "no-metric" {
            metrics.insert(name, metric(10, 60));
        }
    }
    metrics.insert("fresh-sample-late-enough".to_owned(), metric(10, 60));
    metrics.insert("fresh-sample-too-early".to_owned(), metric(10, 60));
    let init = Duration::from_secs(300);
    let delay = Duration::from_secs(30);

    let cpu = group_pods(&pods, &metrics, "cpu", now(), init, delay);
    let mut unready: Vec<&str> = cpu.unready.iter().map(String::as_str).collect();
    unready.sort_unstable();
    assert_eq!(
        unready,
        [
            "fresh-sample-too-early",
            "fresh-unready",
            "never-ready",
            "no-start",
            "pending"
        ]
    );
    assert_eq!(cpu.ready, 3);
    assert_eq!(cpu.missing.iter().collect::<Vec<_>>(), ["no-metric"]);
    let mut ignored: Vec<&str> = cpu.ignored.iter().map(String::as_str).collect();
    ignored.sort_unstable();
    assert_eq!(ignored, ["deleted", "failed"]);

    // Readiness only matters for CPU.
    let memory = group_pods(&pods, &metrics, "memory", now(), init, delay);
    assert_eq!(memory.ready, 7);
    assert_eq!(memory.unready.iter().collect::<Vec<_>>(), ["pending"]);
}

#[test]
fn requests_of_pods() {
    let pods = vec![pod(json!({
        "metadata": {"name": "p"},
        "spec": {
            "initContainers": [
                {"name": "init", "resources": {"requests": {"cpu": "5"}}},
                {"name": "sidecar", "restartPolicy": "Always", "resources": {"requests": {"cpu": "50m"}}},
            ],
            "containers": [
                {"name": "a", "resources": {"requests": {"cpu": "100m", "memory": "1Ki"}}},
                {"name": "b", "resources": {"requests": {"cpu": "200m"}}},
            ],
        },
    }))];
    let request = |container: &str, resource: &str| {
        calculate_requests(&pods, container, resource).map(|requests| requests["p"])
    };
    assert_eq!(request("", "cpu"), Ok(350));
    assert_eq!(request("b", "cpu"), Ok(200));
    assert_eq!(request("sidecar", "cpu"), Ok(50));
    assert_eq!(request("a", "memory"), Ok(1_024_000));
    assert_eq!(
        request("", "memory"),
        Err("missing request for memory in container sidecar of Pod p".to_owned())
    );
    assert_eq!(
        request("init", "cpu"),
        Err("container init not found in Pod p".to_owned())
    );
    assert_eq!(
        request("zzz", "cpu"),
        Err("container zzz not found in Pod p".to_owned())
    );

    // A pod-level request stands for the pod, but not for a named container.
    let pod_level = vec![pod(json!({
        "metadata": {"name": "p"},
        "spec": {
            "resources": {"requests": {"cpu": "1"}},
            "containers": [{"name": "a", "resources": {"requests": {"cpu": "100m"}}}, {"name": "b"}],
        },
    }))];
    assert_eq!(
        calculate_requests(&pod_level, "", "cpu").unwrap()["p"],
        1000
    );
    assert_eq!(
        calculate_requests(&pod_level, "a", "cpu").unwrap()["p"],
        100
    );
    assert!(calculate_requests(&pod_level, "", "memory").is_err());
}

#[test]
fn ceiling_saturates() {
    assert_eq!(ceil_to_i32(1.2), 2);
    assert_eq!(ceil_to_i32(-1.2), -1);
    assert_eq!(ceil_to_i32(3e9), i32::MAX);
    assert_eq!(ceil_to_i32(-3e9), i32::MIN);
    assert_eq!(ceil_to_i32(f64::INFINITY), i32::MAX);
    assert_eq!(ceil_to_i32(f64::NEG_INFINITY), i32::MIN);
}

#[test]
fn bounds_without_a_behavior() {
    // current, desired, min, max, expected, reason
    for (current, desired, min, max, expected, reason) in [
        (5, 7, 3, 8, 7, "DesiredWithinRange"),
        (3, 1, 2, 8, 2, "TooFewReplicas"),
        (1, 0, 0, 10, 0, "DesiredWithinRange"),
        (20, 1000, 1, 10, 10, "TooManyReplicas"),
        (3, 1000, 1, 2000, scale_up_limit(3), "ScaleUpLimit"),
    ] {
        let normalized = convert_desired_replicas(current, desired, min, max);
        assert_eq!((normalized.replicas, normalized.reason), (expected, reason));
    }
    assert_eq!(scale_up_limit(3), 6);
    assert_eq!(scale_up_limit(1), 4);
}

fn rules(value: &Value) -> Option<HPAScalingRules> {
    if value.is_null() {
        return None;
    }
    let mut value = value.clone();
    // The tables' helper leaves the policies unset when it has none to add.
    if value["policies"].as_array().is_some_and(Vec::is_empty) {
        value.as_object_mut().unwrap().remove("policies");
    }
    Some(serde_json::from_value(value).unwrap())
}

fn events(value: &Value) -> Vec<ScaleEvent> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|event| ScaleEvent {
            change: int(&event[0]),
            at: offset(&event[1]),
            outdated: event[2].as_bool().unwrap(),
        })
        .collect()
}

fn recommendations(value: &Value) -> Vec<Recommendation> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| Recommendation {
            replicas: int(&entry[0]),
            at: offset(&entry[1]),
        })
        .collect()
}

#[test]
fn normalization_tables() {
    let tables: Value = serde_json::from_str(include_str!("fixtures/normalize.json")).unwrap();

    let cases = tables["scalingWithRules"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    for case in cases {
        let history = History {
            recommendations: Vec::new(),
            scale_up_events: events(&case["scaleUpEvents"]),
            scale_down_events: events(&case["scaleDownEvents"]),
        };
        let scale_up = Rules::scale_up(rules(&case["scaleUpRules"]).as_ref());
        let scale_down = Rules::scale_down(rules(&case["scaleDownRules"]).as_ref());
        let proposal = Proposal {
            scale_up: &scale_up,
            scale_down: &scale_down,
            min_replicas: int(&case["specMinReplicas"]),
            max_replicas: int(&case["specMaxReplicas"]),
            current_replicas: int(&case["currentReplicas"]),
            desired_replicas: int(&case["prenormalizedDesiredReplicas"]),
        };
        let normalized = history.convert_with_behavior_rate(&proposal, now());
        assert_eq!(
            (normalized.replicas, normalized.reason),
            (
                int(&case["expectedReplicas"]),
                case["expectedCondition"].as_str().unwrap()
            ),
            "{}",
            case["name"]
        );
    }

    let cases = tables["storeScaleEvents"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let change = int(&case["replicaChange"]);
        let expected = events(&case["newScaleEvents"]);
        for up in [true, false] {
            let previous = events(&case["prevScaleEvents"]);
            assert_eq!(
                replicas_change_per_period(60, &previous, now()),
                int(&case["expectedReplicasChange"]),
                "{}",
                case["name"]
            );
            let mut history = History::default();
            let new_replicas = if up {
                history.scale_up_events = previous;
                10 + change
            } else {
                history.scale_down_events = previous;
                10 - change
            };
            if let Some(rules) = rules(&case["scalingRules"]) {
                let scale_up = Rules::scale_up(Some(&rules));
                let scale_down = Rules::scale_down(Some(&rules));
                history.store_scale_event(&scale_up, &scale_down, 10, new_replicas, now());
            }
            let stored = if up {
                &history.scale_up_events
            } else {
                &history.scale_down_events
            };
            let summary = |events: &[ScaleEvent]| -> Vec<(i32, bool)> {
                events
                    .iter()
                    .map(|event| (event.change, event.outdated))
                    .collect()
            };
            assert_eq!(
                summary(stored),
                summary(&expected),
                "{} up={up}",
                case["name"]
            );
        }
    }

    let cases = tables["stabilizeWithBehaviors"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for case in cases {
        let mut history = History {
            recommendations: recommendations(&case["recommendations"]),
            ..History::default()
        };
        let window = |key: &str| Rules {
            stabilization_window_seconds: Some(int(&case[key])),
            ..Rules::scale_up(None)
        };
        let scale_up = window("scaleUpStabilizationWindowSeconds");
        let scale_down = window("scaleDownStabilizationWindowSeconds");
        let proposal = Proposal {
            scale_up: &scale_up,
            scale_down: &scale_down,
            min_replicas: 0,
            max_replicas: 0,
            current_replicas: int(&case["currentReplicas"]),
            desired_replicas: int(&case["prenormalizedDesiredReplicas"]),
        };
        let stabilized = history.stabilize_with_behaviors(&proposal, now());
        assert_eq!(
            stabilized.replicas,
            int(&case["expectedStabilizedReplicas"]),
            "{}",
            case["name"]
        );
        if !case["expectedRecommendations"].is_null() {
            let replicas = |entries: &[Recommendation]| -> Vec<i32> {
                entries.iter().map(|entry| entry.replicas).collect()
            };
            assert_eq!(
                replicas(&history.recommendations),
                replicas(&recommendations(&case["expectedRecommendations"])),
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn stabilization_without_a_behavior() {
    // recommendations as (replicas, minutes ago), desired, stabilized, entries afterwards
    let cases: [StabilizationCase; 5] = [
        (&[], 5, 5, 1),
        (&[(4, 2), (5, 1)], 3, 5, 3),
        (&[(1, 2), (2, 1)], 3, 3, 3),
        (&[(10, 10), (9, 9)], 3, 3, 2),
        (&[(10, 10), (4, 1), (5, 2), (9, 9)], 3, 5, 4),
    ];
    for (recorded, desired, stabilized, entries) in cases {
        let mut history = History {
            recommendations: recorded
                .iter()
                .map(|(replicas, minutes)| Recommendation {
                    replicas: *replicas,
                    at: now() - SignedDuration::from_mins(*minutes),
                })
                .collect(),
            ..History::default()
        };
        assert_eq!(history.stabilize(desired, now(), 300), stabilized);
        assert_eq!(history.recommendations.len(), entries);
    }
}

#[test]
fn rate_limits_of_a_behavior() {
    let limit = |up: bool, current: i32, select: &str, policies: Value| {
        let rules: HPAScalingRules =
            serde_json::from_value(json!({"selectPolicy": select, "policies": policies})).unwrap();
        let history = History::default();
        if up {
            history.limit_up(current, &Rules::scale_up(Some(&rules)), now())
        } else {
            history.limit_down(current, &Rules::scale_down(Some(&rules)), now())
        }
    };
    let pods = |value: i32| json!({"type": "Pods", "value": value, "periodSeconds": 60});
    let percent = |value: i32| json!({"type": "Percent", "value": value, "periodSeconds": 60});
    assert_eq!(limit(true, 1, "Min", json!([pods(2), percent(50)])), 2);
    assert_eq!(
        limit(true, 100, "Max", json!([percent(i32::MAX)])),
        i32::MAX
    );
    assert_eq!(
        limit(true, 100, "Min", json!([percent(i32::MAX), pods(10)])),
        110
    );
    assert_eq!(
        limit(true, 100, "Max", json!([percent(i32::MAX), pods(10)])),
        i32::MAX
    );
    assert_eq!(limit(true, 100, "Disabled", json!([pods(10)])), 100);
    assert_eq!(limit(false, 5, "Min", json!([pods(2), percent(50)])), 3);
    assert_eq!(limit(false, 5, "Max", json!([pods(2), percent(50)])), 2);
    assert_eq!(limit(false, 5, "Disabled", json!([pods(2)])), 5);
}
