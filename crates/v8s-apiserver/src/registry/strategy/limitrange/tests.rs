use serde_json::{Value, json};

use super::super::fixture::{Fixture, causes};
use super::validate_limit_range;

/// A resource list with the given cpu, memory and storage; empty strings are left out.
fn resources(cpu: &str, memory: &str, storage: &str) -> Value {
    let mut list = serde_json::Map::new();
    for (name, value) in [("cpu", cpu), ("memory", memory), ("storage", storage)] {
        if !value.is_empty() {
            list.insert(name.to_owned(), value.into());
        }
    }
    Value::Object(list)
}

fn limit_range(limits: Value) -> Value {
    let mut object = json!({"metadata": {"name": "abc"}, "spec": {}});
    object["spec"]["limits"] = limits;
    object
}

fn details(limits: Value) -> Vec<String> {
    validate_limit_range(&limit_range(limits))
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn accepts_valid_limits() {
    let cases = [
        json!([
            {"type": "Pod", "max": resources("100m", "10000Mi", ""),
             "min": resources("5m", "100Mi", ""),
             "maxLimitRequestRatio": resources("10", "", "")},
            {"type": "Container", "max": resources("100m", "10000Mi", ""),
             "min": resources("5m", "100Mi", ""), "default": resources("50m", "500Mi", ""),
             "defaultRequest": resources("10m", "200Mi", ""),
             "maxLimitRequestRatio": resources("10", "", "")},
            {"type": "PersistentVolumeClaim", "max": resources("", "", "10Gi"),
             "min": resources("", "", "5Gi")},
        ]),
        json!([{"type": "PersistentVolumeClaim", "min": resources("", "", "5Gi")}]),
        json!([{"type": "PersistentVolumeClaim", "max": resources("", "", "10Gi")}]),
        json!([{"type": "Container", "max": resources("100m", "10000T", ""),
                "min": resources("5m", "100Mi", ""), "default": resources("50m", "500Mi", ""),
                "defaultRequest": resources("10m", "200Mi", ""),
                "maxLimitRequestRatio": resources("10", "", "")}]),
        json!([{"type": "thirdparty.com/foo", "max": resources("100m", "10000T", ""),
                "min": resources("5m", "100Mi", ""), "default": resources("50m", "500Mi", ""),
                "defaultRequest": resources("10m", "200Mi", ""),
                "maxLimitRequestRatio": resources("10", "", "")}]),
        json!([{"type": "thirdparty.com/foo", "max": resources("", "", "10000T"),
                "min": resources("", "", "100Mi"), "default": resources("", "", "500Mi"),
                "defaultRequest": resources("", "", "200Mi")}]),
    ];
    for limits in cases {
        assert_eq!(details(limits.clone()), Vec::<String>::new(), "{limits}");
    }
}

#[test]
fn rejects_invalid_limits() {
    let cases = [
        (
            json!([
                {"type": "Pod", "max": resources("100m", "10000m", ""),
                 "min": resources("0m", "100m", "")},
                {"type": "Pod", "min": resources("0m", "100m", "")},
            ]),
            vec!["spec.limits[1].type: Duplicate value: \"Pod\""],
        ),
        (
            json!([{"type": "Pod", "max": resources("100m", "10000m", ""),
                    "min": resources("0m", "100m", ""),
                    "default": resources("10m", "100m", "")}]),
            vec!["spec.limits[0].default: Forbidden: may not be specified when `type` is 'Pod'"],
        ),
        (
            json!([{"type": "Pod", "max": resources("100m", "10000m", ""),
                    "min": resources("0m", "100m", ""),
                    "defaultRequest": resources("10m", "100m", "")}]),
            vec![
                "spec.limits[0].defaultRequest: Forbidden: may not be specified when `type` is \
                 'Pod'",
            ],
        ),
        (
            json!([{"type": "Pod", "max": resources("10m", "", ""),
                    "min": resources("100m", "", "")}]),
            vec![
                "spec.limits[0].min[cpu]: Invalid value: \"100m\": min value 100m is greater \
                 than max value 10m",
            ],
        ),
        (
            json!([{"type": "Container", "max": resources("1", "", ""),
                    "min": resources("100m", "", ""), "default": resources("2000m", "", "")}]),
            vec![
                "spec.limits[0].default[cpu]: Invalid value: \"1\": default value 2 is greater \
                 than max value 1",
            ],
        ),
        (
            json!([{"type": "Container", "max": resources("1", "", ""),
                    "min": resources("100m", "", ""),
                    "defaultRequest": resources("2000m", "", "")}]),
            vec![
                "spec.limits[0].defaultRequest[cpu]: Invalid value: \"2\": default request \
                 value 2 is greater than max value 1",
            ],
        ),
        (
            json!([{"type": "Container", "max": resources("2", "", ""),
                    "min": resources("100m", "", ""), "default": resources("500m", "", ""),
                    "defaultRequest": resources("800m", "", "")}]),
            vec![
                "spec.limits[0].defaultRequest[cpu]: Invalid value: \"800m\": default request \
                 value 800m is greater than default limit value 500m",
            ],
        ),
        (
            json!([{"type": "Pod", "maxLimitRequestRatio": resources("800m", "", "")}]),
            vec![
                "spec.limits[0].maxLimitRequestRatio[cpu]: Invalid value: \"800m\": ratio 800m \
                 is less than 1",
            ],
        ),
        (
            json!([{"type": "Container", "max": resources("", "2Gi", ""),
                    "min": resources("", "512Mi", ""),
                    "maxLimitRequestRatio": resources("", "10", "")}]),
            vec![
                "spec.limits[0].maxLimitRequestRatio[memory]: Invalid value: \"10\": ratio 10 \
                 is greater than max/min = 4.000000",
            ],
        ),
        (
            json!([{"type": "Container", "max": resources("", "18446744073709551616", ""),
                    "min": resources("", "9223372036854775808", ""),
                    "maxLimitRequestRatio": resources("", "2", "")}]),
            vec![
                "spec.limits[0].maxLimitRequestRatio[memory]: Invalid value: \"2\": ratio 2 is \
                 greater than max/min = 1.000000",
            ],
        ),
        (
            json!([{"type": "foo", "max": resources("", "", "10000T"),
                    "min": resources("", "", "100Mi")}]),
            vec![
                "spec.limits[0].type: Invalid value: \"foo\": must be a standard limit type or \
                 fully qualified",
            ],
        ),
        (
            json!([{"type": "PersistentVolumeClaim"}]),
            vec![
                "spec.limits[0].limits: Required value: either minimum or maximum storage \
                 value is required, but neither was provided",
            ],
        ),
        (
            json!([{"type": "PersistentVolumeClaim", "min": resources("", "", "10Gi"),
                    "max": resources("", "", "1Gi")}]),
            vec![
                "spec.limits[0].min[storage]: Invalid value: \"10Gi\": min value 10Gi is \
                 greater than max value 1Gi",
            ],
        ),
        (
            json!([{"type": "Container", "max": {"pid": "100"}}]),
            vec![
                "spec.limits[0].max[pid]: Forbidden: pid may only be specified in pod and \
                 container limits, not in a LimitRange",
            ],
        ),
        (
            json!([{"type": "Container", "max": {"storage": "1Gi"}}]),
            vec![
                "spec.limits[0].max[storage]: Invalid value: \"storage\": must be a standard \
                 resource for containers",
            ],
        ),
        (
            json!([{"type": "Container", "default": {"example.com/gpu": "2"},
                    "defaultRequest": {"example.com/gpu": "1"}}]),
            vec![
                "spec.limits[0].defaultRequest[example.com/gpu]: Invalid value: \"1\": default \
                 value 2 must equal to defaultRequest value 1 in example.com/gpu",
            ],
        ),
    ];
    for (limits, expected) in cases {
        assert_eq!(details(limits.clone()), expected, "{limits}");
    }
}

#[tokio::test]
async fn container_limits_are_defaulted() {
    let f = Fixture::new("", "limitranges").await;
    let created = f
        .create(limit_range(json!([
            {"type": "Container", "max": {"cpu": "2"}, "min": {"cpu": "100m", "memory": "1Mi"}},
            {"type": "Pod", "max": {"cpu": "4"}},
        ])))
        .await
        .unwrap();
    assert_eq!(
        created["spec"]["limits"],
        json!([
            {"type": "Container", "max": {"cpu": "2"}, "min": {"cpu": "100m", "memory": "1Mi"},
             "default": {"cpu": "2"}, "defaultRequest": {"cpu": "2", "memory": "1Mi"}},
            {"type": "Pod", "max": {"cpu": "4"}},
        ])
    );
    let refused = f
        .create(json!({"metadata": {"name": "bad"}, "spec": {"limits": [
            {"type": "Pod", "max": {"cpu": "10m"}, "min": {"cpu": "100m"}}]}}))
        .await
        .unwrap_err();
    assert_eq!(
        causes(&refused),
        [
            "spec.limits[0].min[cpu]: Invalid value: \"100m\": min value 100m is greater than max \
          value 10m"
        ]
    );
}
