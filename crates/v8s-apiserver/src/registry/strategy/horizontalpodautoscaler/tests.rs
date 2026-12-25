use serde_json::{Value, json};

use super::v1::{to_v1, to_v2};
use super::*;

fn hpa(spec: Value) -> Value {
    let mut object = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "myautoscaler", "namespace": "default"},
    });
    object["spec"] = spec;
    object
}

fn target_ref() -> Value {
    json!({"apiVersion": "apps/v1", "kind": "Deployment", "name": "myrc"})
}

fn with_metrics(metrics: Value) -> Value {
    let mut object = hpa(json!({
        "scaleTargetRef": target_ref(),
        "minReplicas": 1,
        "maxReplicas": 5,
    }));
    object["spec"]["metrics"] = metrics;
    object
}

fn cpu(target: Value) -> Value {
    let mut metrics = json!([{"type": "Resource", "resource": {"name": "cpu"}}]);
    metrics[0]["resource"]["target"] = target;
    metrics
}

fn utilization(percent: i64) -> Value {
    json!({"type": "Utilization", "averageUtilization": percent})
}

fn messages(object: &Value) -> Vec<String> {
    validate_spec(object, None)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn valid_autoscalers_as_upstream() {
    let selector = json!({"matchLabels": {"label": "value"}});
    let cases = [
        cpu(utilization(70)),
        cpu(json!({"type": "AverageValue", "averageValue": "300m"})),
        json!([{"type": "ContainerResource", "containerResource": {
            "name": "cpu", "container": "test-container", "target": utilization(70),
        }}]),
        json!([{"type": "ContainerResource", "containerResource": {
            "name": "cpu", "container": "test-container",
            "target": {"type": "AverageValue", "averageValue": "300m"},
        }}]),
        json!([{"type": "Pods", "pods": {
            "metric": {"name": "somemetric"},
            "target": {"type": "AverageValue", "averageValue": "300m"},
        }}]),
        json!([{"type": "Object", "object": {
            "describedObject": {"kind": "ReplicationController", "name": "myrc"},
            "metric": {"name": "somemetric"},
            "target": {"type": "Value", "value": "300m"},
        }}]),
        json!([{"type": "External", "external": {
            "metric": {"name": "somemetric", "selector": selector},
            "target": {"type": "Value", "value": "300m"},
        }}]),
        json!([{"type": "External", "external": {
            "metric": {"name": "somemetric", "selector": selector},
            "target": {"type": "AverageValue", "averageValue": "300m"},
        }}]),
    ];
    for metrics in cases {
        let object = with_metrics(metrics);
        assert_eq!(messages(&object), Vec::<String>::new(), "{object}");
    }
    let replication_controller = hpa(json!({
        "scaleTargetRef": {"kind": "ReplicationController", "name": "myrc"},
        "minReplicas": 1,
        "maxReplicas": 5,
    }));
    assert_eq!(messages(&replication_controller), Vec::<String>::new());
    let to_zero = hpa(json!({
        "scaleTargetRef": target_ref(),
        "minReplicas": 0,
        "maxReplicas": 5,
        "metrics": [{"type": "External", "external": {
            "metric": {"name": "somemetric"},
            "target": {"type": "Value", "value": "300m"},
        }}],
    }));
    assert_eq!(messages(&to_zero), Vec::<String>::new());
}

#[test]
fn invalid_autoscalers_as_upstream() {
    let spec = |change: fn(&mut Value)| {
        let mut object = with_metrics(cpu(utilization(70)));
        change(&mut object["spec"]);
        object
    };
    let external = |target: Value| {
        with_metrics(json!([{"type": "External", "external": {
            "metric": {"name": "somemetric"}, "target": target,
        }}]))
    };
    let container = |name: &str, container: &str, target: Value| {
        with_metrics(json!([{"type": "ContainerResource", "containerResource": {
            "name": name, "container": container, "target": target,
        }}]))
    };
    let cases: Vec<(Value, &[&str])> = vec![
        (
            spec(|s| s["scaleTargetRef"]["kind"] = "".into()),
            &["spec.scaleTargetRef.kind: Required value"],
        ),
        (
            spec(|s| s["scaleTargetRef"]["kind"] = "..".into()),
            &["spec.scaleTargetRef.kind: Invalid value: \"..\": may not be '..'"],
        ),
        (
            spec(|s| s["scaleTargetRef"]["name"] = "".into()),
            &["spec.scaleTargetRef.name: Required value"],
        ),
        (
            spec(|s| s["scaleTargetRef"]["name"] = "a/b".into()),
            &["spec.scaleTargetRef.name: Invalid value: \"a/b\": may not contain '/'"],
        ),
        (
            spec(|s| {
                s["scaleTargetRef"]
                    .as_object_mut()
                    .unwrap()
                    .remove("apiVersion");
            }),
            &[
                "spec.scaleTargetRef.apiVersion: Invalid value: \"\": apiVersion must specify API \
               group",
            ],
        ),
        (
            spec(|s| s["scaleTargetRef"]["apiVersion"] = "apps/v1/v3".into()),
            &[
                "spec.scaleTargetRef.apiVersion: Invalid value: \"apps/v1/v3\": unexpected \
               GroupVersion string: apps/v1/v3",
            ],
        ),
        (
            spec(|s| s["minReplicas"] = (-1).into()),
            &["spec.minReplicas: Invalid value: -1: must be greater than or equal to 0"],
        ),
        (
            spec(|s| s["minReplicas"] = 0.into()),
            &[
                "spec.metrics: Forbidden: must specify at least one Object or External metric to \
               support scaling to zero replicas",
            ],
        ),
        (
            spec(|s| s["maxReplicas"] = 0.into()),
            &[
                "spec.maxReplicas: Required value: must be set and greater than 0",
                "spec.maxReplicas: Invalid value: 0: must be greater than or equal to \
                 `minReplicas`",
            ],
        ),
        (
            spec(|s| {
                s["minReplicas"] = 7.into();
                s["maxReplicas"] = 5.into();
            }),
            &[
                "spec.maxReplicas: Invalid value: 5: must be greater than or equal to \
               `minReplicas`",
            ],
        ),
        (
            with_metrics(cpu(json!({
                "type": "Utilization", "averageUtilization": 70, "averageValue": "300m",
            }))),
            &[
                "spec.metrics[0].resource.target.averageValue: Forbidden: may not set both a \
               target raw value and a target utilization",
            ],
        ),
        (
            container(
                "cpu",
                "test-application",
                json!({
                    "type": "Utilization", "averageUtilization": 70, "averageValue": "300m",
                }),
            ),
            &[
                "spec.metrics[0].containerResource.target.averageValue: Forbidden: may not set \
               both a target raw value and a target utilization",
            ],
        ),
        (
            with_metrics(json!([{"type": "Resource", "resource": {"target": utilization(70)}}])),
            &["spec.metrics[0].resource.name: Required value: must specify a resource name"],
        ),
        (
            container("", "test-application", utilization(70)),
            &[
                "spec.metrics[0].containerResource.name: Required value: must specify a resource \
               name",
            ],
        ),
        (
            with_metrics(cpu(utilization(-10))),
            &[
                "spec.metrics[0].resource.target.averageUtilization: Invalid value: -10: must be \
               greater than 0",
            ],
        ),
        (
            container("cpu", "", utilization(70)),
            &[
                "spec.metrics[0].containerResource.container: Required value: must specify a \
               container",
            ],
        ),
        (
            with_metrics(cpu(json!({"type": "Utilization"}))),
            &[
                "spec.metrics[0].resource.target.averageUtilization: Required value: must set \
               either a target raw value or a target utilization",
            ],
        ),
        (
            with_metrics(json!([{"type": "Pods", "pods": {
                "metric": {}, "target": {"type": "AverageValue", "averageValue": "100"},
            }}])),
            &["spec.metrics[0].pods.metric.name: Required value: must specify a metric name"],
        ),
        (
            with_metrics(json!([{"type": "Pods", "pods": {
                "metric": {"name": "somemetric"}, "target": {"type": "AverageValue"},
            }}])),
            &[
                "spec.metrics[0].pods.target.averageValue: Required value: must specify a \
               positive target averageValue",
            ],
        ),
        (
            with_metrics(json!([{"type": "Object", "object": {
                "describedObject": {"kind": "ReplicationController", "name": "myrc"},
                "metric": {"name": "somemetric"},
                "target": {"type": "Value"},
            }}])),
            &[
                "spec.metrics[0].object.target.averageValue: Required value: must set either a \
               target value or averageValue",
            ],
        ),
        (
            with_metrics(json!([{"type": "Object", "object": {
                "describedObject": {"name": "myrc"},
                "metric": {"name": "somemetric"},
                "target": {"type": "Value", "value": "100"},
            }}])),
            &["spec.metrics[0].object.describedObject.kind: Required value"],
        ),
        (
            with_metrics(json!([{"type": "External", "external": {
                "metric": {"name": "foo/bar"},
                "target": {"type": "Value", "value": "300m"},
            }}])),
            &[
                "spec.metrics[0].external.metric.name: Invalid value: \"foo/bar\": may not \
               contain '/'",
            ],
        ),
        (
            external(json!({"type": "Value"})),
            &[
                "spec.metrics[0].external.target.averageValue: Required value: must set either a \
               target value for metric or a per-pod target",
            ],
        ),
        (
            external(json!({"type": "Value", "value": "-300m"})),
            &[
                "spec.metrics[0].external.target.value: Invalid value: \"-300m\": must be \
               positive",
            ],
        ),
        (
            external(json!({"type": "AverageValue", "averageValue": "-300m"})),
            &[
                "spec.metrics[0].external.target.averageValue: Invalid value: \"-300m\": must be \
               positive",
            ],
        ),
        (
            external(json!({"type": "Value", "value": "300m", "averageValue": "300m"})),
            &[
                "spec.metrics[0].external.target.value: Forbidden: may not set both a target \
               value for metric and a per-pod target",
            ],
        ),
        (
            external(json!({"type": "boogity", "value": "300m"})),
            &[
                "spec.metrics[0].external.target.type: Invalid value: \"boogity\": must be \
               either Utilization, Value, or AverageValue",
            ],
        ),
        (
            external(json!({"value": "300m"})),
            &[
                "spec.metrics[0].external.target.type: Required value: must specify a metric \
                 target type",
                "spec.metrics[0].external.target.type: Invalid value: \"\": must be either \
                 Utilization, Value, or AverageValue",
            ],
        ),
        (
            with_metrics(json!([{}])),
            &[
                "spec.metrics[0].type: Required value: must specify a metric source type",
                "spec.metrics[0].type: Unsupported value: \"\": supported values: \
                 \"ContainerResource\", \"External\", \"Object\", \"Pods\", \"Resource\"",
                "spec.metrics[0].type: Unsupported value: \"\": supported values: \
                 \"ContainerResource\", \"External\", \"Object\", \"Pods\", \"Resource\"",
            ],
        ),
        (
            with_metrics(json!([{"type": "Resource"}])),
            &[
                "spec.metrics[0].resource: Required value: must populate information for the \
               given metric source",
            ],
        ),
        (
            with_metrics(json!([{
                "type": "Resource",
                "resource": {"name": "cpu", "target": utilization(70)},
                "pods": {
                    "metric": {"name": "somemetric"},
                    "target": {"type": "AverageValue", "averageValue": "100"},
                },
            }])),
            &["spec.metrics[0].pods: Forbidden: must populate the given metric source only"],
        ),
    ];
    for (object, expected) in cases {
        assert_eq!(messages(&object), expected, "{object}");
    }
    let unknown_resource = container("InvalidResource", "test-application", utilization(70));
    assert!(messages(&unknown_resource)[0].contains(
        "Invalid value: \"InvalidResource\": must be a standard resource type or fully qualified"
    ));
    let bad_container = container("cpu", "---***", utilization(70));
    assert!(
        messages(&bad_container)[0]
            .starts_with("spec.metrics[0].containerResource.container: Invalid value: \"---***\"")
    );
}

#[test]
fn behavior_as_upstream() {
    let behavior = |direction: &str, rules: Value| {
        let mut object = with_metrics(cpu(utilization(70)));
        object["spec"]["behavior"] = json!({direction: rules});
        object
    };
    let policy = |kind: &str, value: i64, period: i64| json!([{"type": kind, "value": value, "periodSeconds": period}]);
    for direction in ["scaleUp", "scaleDown"] {
        let path = format!("spec.behavior.{direction}");
        let cases = [
            (
                json!({"stabilizationWindowSeconds": 3600, "selectPolicy": "Min",
                       "policies": policy("Pods", 1, 1800)}),
                None,
            ),
            (
                json!({"policies": policy("Percent", 10, 1800), "tolerance": "0.1"}),
                None,
            ),
            (
                json!({}),
                Some("policies: Required value: must specify at least one Policy".to_owned()),
            ),
            (
                json!({"stabilizationWindowSeconds": 3601, "policies": policy("Pods", 1, 60)}),
                Some(
                    "stabilizationWindowSeconds: Invalid value: 3601: must be less than or \
                     equal to 3600"
                        .to_owned(),
                ),
            ),
            (
                json!({"stabilizationWindowSeconds": -1, "policies": policy("Pods", 1, 60)}),
                Some(
                    "stabilizationWindowSeconds: Invalid value: -1: must be greater than or \
                     equal to zero"
                        .to_owned(),
                ),
            ),
            (
                json!({"policies": policy("Pods", 1, 1801)}),
                Some(
                    "policies[0].periodSeconds: Invalid value: 1801: must be less than or \
                     equal to 1800"
                        .to_owned(),
                ),
            ),
            (
                json!({"selectPolicy": "incorrect", "policies": policy("Pods", 1, 60)}),
                Some(
                    "selectPolicy: Unsupported value: \"incorrect\": supported values: \
                     \"Disabled\", \"Max\", \"Min\""
                        .to_owned(),
                ),
            ),
            (
                json!({"policies": policy("hm", 1, 60)}),
                Some(
                    "policies[0].type: Unsupported value: \"hm\": supported values: \
                     \"Percent\", \"Pods\""
                        .to_owned(),
                ),
            ),
            (
                json!({"policies": policy("Pods", 1, 0)}),
                Some(
                    "policies[0].periodSeconds: Invalid value: 0: must be greater than zero"
                        .to_owned(),
                ),
            ),
            (
                json!({"policies": policy("Pods", 0, 60)}),
                Some("policies[0].value: Invalid value: 0: must be greater than zero".to_owned()),
            ),
            (
                json!({"policies": policy("Pods", 1, -1)}),
                Some(
                    "policies[0].periodSeconds: Invalid value: -1: must be greater than zero"
                        .to_owned(),
                ),
            ),
            (
                json!({"policies": policy("Pods", -1, 60)}),
                Some("policies[0].value: Invalid value: -1: must be greater than zero".to_owned()),
            ),
            (
                json!({"policies": policy("Pods", 1, 60), "tolerance": "-1"}),
                Some(
                    "tolerance: Invalid value: \"-1\": must be greater than or equal to 0"
                        .to_owned(),
                ),
            ),
        ];
        for (rules, expected) in cases {
            let object = behavior(direction, rules);
            let expected: Vec<String> = expected
                .into_iter()
                .map(|message| format!("{path}.{message}"))
                .collect();
            assert_eq!(messages(&object), expected, "{object}");
        }
    }
}

#[test]
fn updates_tolerate_what_the_stored_object_already_has() {
    let mut old = with_metrics(cpu(utilization(70)));
    old["spec"]["scaleTargetRef"]["apiVersion"] = "apps/v1/v3".into();
    let mut new = old.clone();
    new["spec"]["maxReplicas"] = 9.into();
    assert!(validate_spec(&new, Some(&old)).is_empty());
    new["spec"]["scaleTargetRef"]["kind"] = "StatefulSet".into();
    assert_eq!(validate_spec(&new, Some(&old)).len(), 1);

    let object_metric = |api_version: &str| {
        with_metrics(json!([{"type": "Object", "object": {
            "describedObject": {"apiVersion": api_version, "kind": "Service", "name": "s"},
            "metric": {"name": "somemetric"},
            "target": {"type": "Value", "value": "100"},
        }}]))
    };
    let invalid = object_metric("a/b/c");
    assert_eq!(
        messages(&invalid),
        [
            "spec.metrics[0].object.describedObject.apiVersion: Invalid value: \"a/b/c\": \
          unexpected GroupVersion string: a/b/c"
        ]
    );
    assert!(validate_spec(&invalid, Some(&invalid)).is_empty());
    assert!(validate_spec(&object_metric("v1"), None).is_empty());
}

#[test]
fn status_counts_may_not_be_negative() {
    let mut object = with_metrics(cpu(utilization(70)));
    object["status"] = json!({"currentReplicas": 1, "desiredReplicas": 2});
    assert!(validate_status(&object).is_empty());
    object["status"] = json!({
        "currentReplicas": -1,
        "desiredReplicas": -2,
        "conditions": [{"type": "AbleToScale", "status": "True", "observedGeneration": -1}],
    });
    let found: Vec<String> = validate_status(&object)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        found,
        [
            "status.conditions[0].observedGeneration: Invalid value: -1: must be greater than \
             or equal to 0",
            "status.currentReplicas: Invalid value: -1: must be greater than or equal to 0",
            "status.desiredReplicas: Invalid value: -2: must be greater than or equal to 0",
        ]
    );
}

#[test]
fn defaults_as_upstream() {
    let mut object = hpa(json!({"scaleTargetRef": target_ref(), "maxReplicas": 3}));
    set_defaults(&mut object);
    assert_eq!(object["spec"]["minReplicas"], 1);
    assert_eq!(object["spec"]["metrics"], cpu(utilization(80)));
    assert!(object["spec"].get("behavior").is_none());

    object["spec"]["behavior"] = json!({});
    set_defaults(&mut object);
    assert_eq!(
        object["spec"]["behavior"],
        json!({
            "scaleUp": {
                "stabilizationWindowSeconds": 0,
                "selectPolicy": "Max",
                "policies": [
                    {"type": "Pods", "value": 4, "periodSeconds": 15},
                    {"type": "Percent", "value": 100, "periodSeconds": 15},
                ],
            },
            "scaleDown": {
                "selectPolicy": "Max",
                "policies": [{"type": "Percent", "value": 100, "periodSeconds": 15}],
            },
        })
    );

    object["spec"]["behavior"] = json!({
        "scaleUp": {"selectPolicy": "Disabled", "tolerance": "0.1"},
        "scaleDown": {
            "stabilizationWindowSeconds": 25,
            "policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}],
        },
    });
    set_defaults(&mut object);
    assert_eq!(
        object["spec"]["behavior"],
        json!({
            "scaleUp": {
                "stabilizationWindowSeconds": 0,
                "selectPolicy": "Disabled",
                "tolerance": "0.1",
                "policies": [
                    {"type": "Pods", "value": 4, "periodSeconds": 15},
                    {"type": "Percent", "value": 100, "periodSeconds": 15},
                ],
            },
            "scaleDown": {
                "stabilizationWindowSeconds": 25,
                "selectPolicy": "Max",
                "policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}],
            },
        })
    );
}

fn full_v2() -> Value {
    json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "h", "namespace": "default", "annotations": {"keep": "me"}},
        "spec": {
            "scaleTargetRef": target_ref(),
            "minReplicas": 2,
            "maxReplicas": 9,
            "metrics": [
                {"type": "Pods", "pods": {
                    "metric": {"name": "qps", "selector": {"matchLabels": {"a": "b"}}},
                    "target": {"type": "AverageValue", "averageValue": "1k"},
                }},
                {"type": "Resource", "resource": {"name": "cpu", "target": utilization(55)}},
                {"type": "Resource", "resource": {
                    "name": "memory",
                    "target": {"type": "AverageValue", "averageValue": "1Gi"},
                }},
                {"type": "Object", "object": {
                    "describedObject": {
                        "apiVersion": "apps/v1", "kind": "Deployment", "name": "d",
                    },
                    "metric": {"name": "requests"},
                    "target": {"type": "AverageValue", "averageValue": "100"},
                }},
                {"type": "External", "external": {
                    "metric": {"name": "queue", "selector": {"matchExpressions": [
                        {"key": "q", "operator": "In", "values": ["a<b"]},
                    ]}},
                    "target": {"type": "Value", "value": "30"},
                }},
                {"type": "ContainerResource", "containerResource": {
                    "name": "cpu", "container": "app", "target": utilization(60),
                }},
            ],
            "behavior": {
                "scaleUp": {
                    "stabilizationWindowSeconds": 0,
                    "selectPolicy": "Max",
                    "policies": [{"type": "Pods", "value": 4, "periodSeconds": 15}],
                },
                "scaleDown": {
                    "selectPolicy": "Max",
                    "policies": [{"type": "Percent", "value": 100, "periodSeconds": 15}],
                    "tolerance": "100m",
                },
            },
        },
        "status": {
            "observedGeneration": 3,
            "lastScaleTime": "2026-01-01T00:00:00Z",
            "currentReplicas": 4,
            "desiredReplicas": 5,
            "currentMetrics": [
                {"type": "Pods", "pods": {
                    "metric": {"name": "qps"}, "current": {"averageValue": "900"},
                }},
                {"type": "Resource", "resource": {
                    "name": "cpu",
                    "current": {"averageUtilization": 40, "averageValue": "200m"},
                }},
            ],
            "conditions": [{
                "type": "AbleToScale",
                "status": "True",
                "lastTransitionTime": "2026-01-01T00:00:00Z",
                "reason": "ReadyForNewScale",
                "message": "recommended size matches current size",
            }],
        },
    })
}

#[test]
fn v1_carries_what_it_cannot_say_in_annotations() {
    let mut object = full_v2();
    to_v1(&mut object);
    assert_eq!(object["apiVersion"], "autoscaling/v1");
    assert_eq!(
        object["spec"],
        json!({
            "scaleTargetRef": target_ref(),
            "minReplicas": 2,
            "maxReplicas": 9,
            "targetCPUUtilizationPercentage": 55,
        })
    );
    assert_eq!(
        object["status"],
        json!({
            "observedGeneration": 3,
            "lastScaleTime": "2026-01-01T00:00:00Z",
            "currentReplicas": 4,
            "desiredReplicas": 5,
            "currentCPUUtilizationPercentage": 40,
        })
    );
    let annotations = &object["metadata"]["annotations"];
    assert_eq!(annotations["keep"], "me");
    assert_eq!(
        annotations["autoscaling.alpha.kubernetes.io/metrics"],
        concat!(
            r#"[{"type":"Pods","pods":{"metricName":"qps","targetAverageValue":"1k","#,
            r#""selector":{"matchLabels":{"a":"b"}}}},"#,
            r#"{"type":"Resource","resource":{"name":"memory","targetAverageValue":"1Gi"}},"#,
            r#"{"type":"Object","object":{"target":{"kind":"Deployment","name":"d","#,
            r#""apiVersion":"apps/v1"},"metricName":"requests","targetValue":"0","#,
            r#""averageValue":"100"}},"#,
            r#"{"type":"External","external":{"metricName":"queue","metricSelector":"#,
            r#"{"matchExpressions":[{"key":"q","operator":"In","values":["a\u003cb"]}]},"#,
            r#""targetValue":"30"}},"#,
            r#"{"type":"ContainerResource","containerResource":{"name":"cpu","#,
            r#""targetAverageUtilization":60,"container":"app"}}]"#,
        )
    );
    assert_eq!(
        annotations["autoscaling.alpha.kubernetes.io/current-metrics"],
        concat!(
            r#"[{"type":"Pods","pods":{"metricName":"qps","currentAverageValue":"900"}},"#,
            r#"{"type":"Resource","resource":{"name":"cpu","currentAverageUtilization":40,"#,
            r#""currentAverageValue":"200m"}}]"#,
        )
    );
    assert_eq!(
        annotations["autoscaling.alpha.kubernetes.io/behavior"],
        concat!(
            r#"{"ScaleUp":{"StabilizationWindowSeconds":0,"SelectPolicy":"Max","#,
            r#""Policies":[{"Type":"Pods","Value":4,"PeriodSeconds":15}],"Tolerance":null},"#,
            r#""ScaleDown":{"StabilizationWindowSeconds":null,"SelectPolicy":"Max","#,
            r#""Policies":[{"Type":"Percent","Value":100,"PeriodSeconds":15}],"#,
            r#""Tolerance":"100m"}}"#,
        )
    );
    assert_eq!(
        annotations["autoscaling.alpha.kubernetes.io/conditions"],
        concat!(
            r#"[{"type":"AbleToScale","status":"True","#,
            r#""lastTransitionTime":"2026-01-01T00:00:00Z","reason":"ReadyForNewScale","#,
            r#""message":"recommended size matches current size"}]"#,
        )
    );
}

#[test]
fn v2_survives_the_trip_through_v1() {
    let original = full_v2();
    let mut object = original.clone();
    to_v1(&mut object);
    to_v2(&mut object);
    let mut expected = original;
    // The CPU utilization target is a field of v1; it follows what the annotation holds.
    let metrics = expected["spec"]["metrics"].as_array_mut().unwrap();
    let cpu = metrics.remove(1);
    metrics.push(cpu);
    assert_eq!(object, expected);
    assert!(validate_spec(&object, None).is_empty());
}

#[test]
fn a_plain_v1_object_becomes_v2() {
    let v1 = |spec: Value, annotations: Value| {
        json!({
            "apiVersion": "autoscaling/v1",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": "h", "annotations": annotations},
            "spec": spec,
        })
    };
    let mut object = v1(
        json!({"scaleTargetRef": target_ref(), "maxReplicas": 3,
               "targetCPUUtilizationPercentage": 50}),
        json!({}),
    );
    to_v2(&mut object);
    assert_eq!(object["apiVersion"], "autoscaling/v2");
    assert_eq!(object["spec"]["metrics"], cpu(utilization(50)));
    assert_eq!(
        object["status"],
        json!({"currentMetrics": null, "desiredReplicas": 0})
    );

    // Without a target the metric defaults to 80% CPU utilization.
    let mut object = v1(
        json!({"scaleTargetRef": target_ref(), "maxReplicas": 3}),
        json!({}),
    );
    to_v2(&mut object);
    assert_eq!(object["spec"]["metrics"], cpu(utilization(80)));

    // Annotations that do not parse are dropped without effect.
    for text in ["", "abc", "[]"] {
        let annotations = json!({
            "autoscaling.alpha.kubernetes.io/conditions": text,
            "autoscaling.alpha.kubernetes.io/metrics": text,
            "autoscaling.alpha.kubernetes.io/behavior": text,
            "autoscaling.alpha.kubernetes.io/current-metrics": text,
        });
        let mut object = v1(
            json!({"scaleTargetRef": target_ref(), "maxReplicas": 3}),
            annotations,
        );
        to_v2(&mut object);
        assert!(object["metadata"].get("annotations").is_none(), "{text}");
        assert_eq!(object["spec"]["metrics"], cpu(utilization(80)), "{text}");
        assert!(object["spec"].get("behavior").is_none(), "{text}");
        to_v1(&mut object);
        assert!(object["metadata"].get("annotations").is_none(), "{text}");
    }

    // An object metric with only an average value keeps no zero value.
    let metrics = concat!(
        r#"[{"type":"Object","object":{"target":{"kind":"Deployment","name":"d","#,
        r#""apiVersion":"apps/v1"},"metricName":"requests","targetValue":"0","#,
        r#""averageValue":"100"}}]"#,
    );
    let mut object = v1(
        json!({"scaleTargetRef": target_ref(), "maxReplicas": 3}),
        json!({"autoscaling.alpha.kubernetes.io/metrics": metrics}),
    );
    to_v2(&mut object);
    assert_eq!(
        object["spec"]["metrics"][0]["object"]["target"],
        json!({"type": "AverageValue", "averageValue": "100"})
    );
    assert!(validate_spec(&object, None).is_empty());
}

#[test]
fn targets_cell_as_upstream() {
    let cells = |metrics: Value, current: Value| {
        let mut object = with_metrics(metrics);
        object["status"] = json!({"currentMetrics": current, "currentReplicas": 4});
        HorizontalPodAutoscaler.cells(&object)
    };
    let cpu80 = cpu(utilization(80));
    assert_eq!(
        cells(cpu80.clone(), json!([])),
        [
            json!("Deployment/myrc"),
            json!("cpu: <unknown>/80%"),
            json!("1"),
            json!(5),
            json!(4)
        ]
    );
    let current = json!([{"type": "Resource", "resource": {
        "name": "cpu", "current": {"averageUtilization": 50, "averageValue": "100m"},
    }}]);
    assert_eq!(cells(cpu80, current)[1], "cpu: 50%/80%");
    let three = json!([
        {"type": "Pods", "pods": {
            "metric": {"name": "qps"},
            "target": {"type": "AverageValue", "averageValue": "100m"},
        }},
        {"type": "External", "external": {
            "metric": {"name": "queue"},
            "target": {"type": "AverageValue", "averageValue": "100m"},
        }},
        {"type": "Resource", "resource": {"name": "cpu", "target": utilization(80)}},
    ]);
    let current = json!([{"type": "Pods", "pods": {
        "metric": {"name": "qps"}, "current": {"averageValue": "50m"},
    }}]);
    assert_eq!(
        cells(three, current)[1],
        "50m/100m, <unknown>/100m (avg) + 1 more..."
    );
    assert_eq!(
        cells(json!([{"type": "Bogus"}]), json!([]))[1],
        "<unknown type>"
    );
}

mod registry {
    use serde_json::{Value, json};
    use v8s_api::client::DeleteOptions;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::{cpu, target_ref, utilization};
    use crate::registry::{ListOptions, Registry, UserInfo, WatchEvent, WriteOptions, system_user};

    fn gvr(version: &'static str) -> GroupVersionResource {
        GroupVersionResource::from_static("autoscaling", version, "horizontalpodautoscalers")
    }

    fn scope(version: &'static str) -> ResourceScope {
        ResourceScope::namespaced(gvr(version), "default")
    }

    fn parse(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).unwrap()
    }

    async fn fixture() -> (Registry, UserInfo) {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        (registry, system_user("test"))
    }

    #[tokio::test]
    async fn both_versions_serve_the_one_stored_object() {
        let (registry, user) = fixture().await;
        let options = WriteOptions::default();
        let body = json!({
            "metadata": {"name": "h"},
            "spec": {
                "scaleTargetRef": target_ref(),
                "maxReplicas": 5,
                "metrics": [
                    {"type": "Resource", "resource": {"name": "cpu", "target": utilization(60)}},
                    {"type": "Resource", "resource": {
                        "name": "memory",
                        "target": {"type": "AverageValue", "averageValue": "1Gi"},
                    }},
                ],
            },
        });
        let mut watch = registry
            .watch(&scope("v1"), &ListOptions::default())
            .await
            .unwrap();
        let created = registry
            .create(&user, &scope("v2"), body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let created = parse(&created.object);
        assert_eq!(created["apiVersion"], "autoscaling/v2");
        assert_eq!(created["spec"]["minReplicas"], 1);
        assert_eq!(created["metadata"]["generation"], 1);
        assert_eq!(
            created["status"],
            json!({"currentMetrics": null, "desiredReplicas": 0})
        );

        let v1 = parse(&registry.get(&scope("v1").object("h")).unwrap());
        assert_eq!(v1["apiVersion"], "autoscaling/v1");
        assert_eq!(v1["spec"]["targetCPUUtilizationPercentage"], 60);
        assert_eq!(
            v1["metadata"]["resourceVersion"],
            created["metadata"]["resourceVersion"]
        );
        assert_eq!(
            v1["metadata"]["annotations"]["autoscaling.alpha.kubernetes.io/metrics"],
            r#"[{"type":"Resource","resource":{"name":"memory","targetAverageValue":"1Gi"}}]"#
        );
        let Some(WatchEvent::Added(seen)) = watch.next().await else {
            panic!("no event");
        };
        assert_eq!(parse(&seen), v1);
        let listed = registry
            .list(&scope("v1"), &ListOptions::default())
            .unwrap();
        assert_eq!(parse(&listed.items[0]), v1);

        // A v1 client changes the CPU target; the memory metric survives in its annotation.
        let mut wanted = v1.clone();
        wanted["spec"]["targetCPUUtilizationPercentage"] = 75.into();
        let updated = registry
            .update(
                &user,
                &scope("v1").object("h"),
                wanted.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        let updated = parse(&updated.object);
        assert_eq!(updated["apiVersion"], "autoscaling/v1");
        assert_eq!(updated["metadata"]["generation"], 2);
        let v2 = parse(&registry.get(&scope("v2").object("h")).unwrap());
        assert_eq!(v2["metadata"]["generation"], 2);
        assert!(v2["metadata"].get("annotations").is_none());
        assert_eq!(v2["spec"]["metrics"][0]["resource"]["name"], "memory");
        assert_eq!(v2["spec"]["metrics"][1], cpu(utilization(75))[0]);

        // The same object again changes nothing.
        let again = registry
            .update(
                &user,
                &scope("v1").object("h"),
                updated.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        assert_eq!(parse(&again.object), updated);

        // Validation speaks of the stored form, whatever version the client wrote.
        let mut invalid = updated.clone();
        invalid["spec"]["targetCPUUtilizationPercentage"] = 0.into();
        let refused = registry
            .update(
                &user,
                &scope("v1").object("h"),
                invalid.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused.message,
            "HorizontalPodAutoscaler.autoscaling \"h\" is invalid: \
             spec.metrics[1].resource.target.averageUtilization: Invalid value: 0: must be \
             greater than 0"
        );

        // Status written through v2 shows in v1.
        let mut status = v2.clone();
        status["status"] = json!({
            "currentReplicas": 2,
            "desiredReplicas": 3,
            "currentMetrics": [{"type": "Resource", "resource": {
                "name": "cpu", "current": {"averageUtilization": 40, "averageValue": "100m"},
            }}],
            "conditions": [{"type": "AbleToScale", "status": "True",
                            "lastTransitionTime": "2026-01-01T00:00:00Z"}],
        });
        registry
            .update(
                &user,
                &scope("v2").object("h").subresource("status"),
                status.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        let v1 = parse(&registry.get(&scope("v1").object("h")).unwrap());
        assert_eq!(v1["status"]["currentCPUUtilizationPercentage"], 40);
        assert_eq!(v1["status"]["desiredReplicas"], 3);
        assert_eq!(v1["metadata"]["generation"], 2);
        assert_eq!(
            v1["metadata"]["annotations"]["autoscaling.alpha.kubernetes.io/conditions"],
            r#"[{"type":"AbleToScale","status":"True","lastTransitionTime":"2026-01-01T00:00:00Z"}]"#
        );

        let deleted = registry
            .delete(&user, &scope("v1").object("h"), &DeleteOptions::default())
            .await
            .unwrap();
        assert_eq!(parse(&deleted.object)["apiVersion"], "autoscaling/v1");
    }

    #[tokio::test]
    async fn a_v1_object_is_stored_as_v2() {
        let (registry, user) = fixture().await;
        let body = json!({
            "metadata": {"name": "h"},
            "spec": {"scaleTargetRef": target_ref(), "maxReplicas": 5},
        });
        let created = registry
            .create(
                &user,
                &scope("v1"),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let created = parse(&created.object);
        assert_eq!(created["apiVersion"], "autoscaling/v1");
        assert_eq!(created["spec"]["minReplicas"], 1);
        assert_eq!(created["spec"]["targetCPUUtilizationPercentage"], 80);
        assert_eq!(
            created["status"],
            json!({"currentReplicas": 0, "desiredReplicas": 0})
        );
        let v2 = parse(&registry.get(&scope("v2").object("h")).unwrap());
        assert_eq!(v2["spec"]["metrics"], cpu(utilization(80)));
        assert_eq!(v2["metadata"]["uid"], created["metadata"]["uid"]);
    }

    #[test]
    fn autoscaling_is_the_only_group_served_at_two_versions() {
        let catalog = crate::registry::Catalog::builtin();
        let mut twice: Vec<String> = catalog
            .iter()
            .filter(|info| {
                catalog
                    .served(&info.gvr.group, &info.gvr.resource)
                    .map(|s| s.gvr.clone())
                    != Some(info.gvr.clone())
            })
            .map(|info| info.gvr.to_string())
            .collect();
        twice.sort();
        assert_eq!(twice, ["autoscaling/v1, Resource=horizontalpodautoscalers"]);
    }
}
