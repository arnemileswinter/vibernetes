use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::{Registry, WriteOptions};

static BUDGETS: GroupVersionResource =
    GroupVersionResource::from_static("policy", "v1", "poddisruptionbudgets");

#[expect(clippy::needless_pass_by_value, reason = "keeps the tables readable")]
fn spec_errors(spec: Value) -> Vec<String> {
    validate_spec(&json!({"spec": spec}), true)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn min_available_and_max_unavailable() {
    for good in [
        json!("0%"),
        json!("1%"),
        json!("100%"),
        json!(0),
        json!(1),
        json!(100),
    ] {
        for key in ["minAvailable", "maxUnavailable"] {
            assert!(spec_errors(json!({key: good})).is_empty(), "{key} {good}");
        }
    }
    for bad in [
        json!("1.1%"),
        json!("nope"),
        json!("-1%"),
        json!("101%"),
        json!(-1),
    ] {
        for key in ["minAvailable", "maxUnavailable"] {
            assert!(!spec_errors(json!({key: bad})).is_empty(), "{key} {bad}");
        }
    }
    assert_eq!(
        spec_errors(json!({"minAvailable": "101%"})),
        ["spec.minAvailable: Invalid value: \"101%\": must not be greater than 100%"]
    );
    assert_eq!(
        spec_errors(json!({"maxUnavailable": -1})),
        ["spec.maxUnavailable: Invalid value: -1: must be greater than or equal to 0"]
    );
    for (min, max) in [(json!(1), json!(2)), (json!("10%"), json!(1))] {
        let errors = spec_errors(json!({"minAvailable": min, "maxUnavailable": max}));
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0].ends_with("minAvailable and maxUnavailable cannot be both set"),
            "{errors:?}"
        );
    }
}

#[test]
fn unhealthy_pod_eviction_policy() {
    assert!(spec_errors(json!({"minAvailable": "10%"})).is_empty());
    for good in ["AlwaysAllow", "IfHealthyBudget"] {
        let spec = json!({"minAvailable": "10%", "unhealthyPodEvictionPolicy": good});
        assert!(spec_errors(spec).is_empty());
    }
    assert_eq!(
        spec_errors(json!({"minAvailable": "10%", "unhealthyPodEvictionPolicy": "Invalid"})),
        [
            "spec.unhealthyPodEvictionPolicy: Unsupported value: \"Invalid\": supported values: \
          \"AlwaysAllow\", \"IfHealthyBudget\""
        ]
    );
    let empty = json!({"minAvailable": "10%", "unhealthyPodEvictionPolicy": ""});
    assert_eq!(spec_errors(empty).len(), 1);
}

#[test]
fn selector_label_values_are_tolerated_only_when_they_were_invalid_before() {
    let object = json!({"spec": {"selector": {"matchExpressions": [
        {"key": "k", "operator": "In", "values": ["-bad"]},
    ]}}});
    assert!(validate_spec(&object, true).is_empty());
    assert_eq!(validate_spec(&object, false).len(), 1);
}

#[test]
fn status() {
    let errors = |status: Value| validate_status(&json!({"status": status}));
    for good in [
        json!({"disruptionsAllowed": 10}),
        json!({"currentHealthy": 5}),
        json!({"desiredHealthy": 3}),
        json!({"expectedPods": 2}),
        json!({"conditions": [{
            "type": "DisruptionAllowed",
            "status": "True",
            "lastTransitionTime": "2026-01-01T00:00:00Z",
            "reason": "SufficientPods",
            "message": "message",
            "observedGeneration": 3,
        }]}),
    ] {
        assert!(errors(good.clone()).is_empty(), "{good}");
    }
    for bad in [
        json!({"disruptionsAllowed": -10}),
        json!({"currentHealthy": -5}),
        json!({"desiredHealthy": -3}),
        json!({"expectedPods": -2}),
    ] {
        assert_eq!(errors(bad.clone()).len(), 1, "{bad}");
    }
    let texts: Vec<String> = errors(json!({"conditions": [
        {"type": "DisruptionAllowed", "status": "True"},
        {"type": "DisruptionAllowed", "status": "False"},
    ]}))
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        texts,
        [
            "status.conditions[0].lastTransitionTime: Required value",
            "status.conditions[0].reason: Required value",
            "status.conditions[1]: Duplicate value: \"DisruptionAllowed\"",
            "status.conditions[1].lastTransitionTime: Required value",
            "status.conditions[1].reason: Required value",
        ]
    );
}

#[test]
fn row() {
    let budget = json!({"spec": {"minAvailable": "50%"}, "status": {"disruptionsAllowed": 2}});
    assert_eq!(
        PodDisruptionBudget.cells(&budget),
        [json!("50%"), json!("N/A"), json!(2)]
    );
    let budget = json!({"spec": {"maxUnavailable": 1}});
    assert_eq!(
        PodDisruptionBudget.cells(&budget),
        [json!("N/A"), json!("1"), json!(0)]
    );
}

#[tokio::test]
async fn create_update_and_status_through_the_registry() {
    let store = Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    let user = crate::registry::system_user("test");
    let scope = ResourceScope::namespaced(BUDGETS.clone(), "default");
    let target = ResourceRef::namespaced(BUDGETS.clone(), "default", "web");
    let write = WriteOptions::default();
    let parse = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };

    let body = json!({
        "metadata": {"name": "web"},
        "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
        "status": {"disruptionsAllowed": 7},
    });
    let created = registry
        .create(&user, &scope, body.to_string().as_bytes(), &write)
        .await
        .unwrap();
    let created = parse(&created.object);
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(
        created["status"],
        json!({
            "disruptionsAllowed": 0,
            "currentHealthy": 0,
            "desiredHealthy": 0,
            "expectedPods": 0,
        })
    );

    let both =
        json!({"metadata": {"name": "both"}, "spec": {"minAvailable": 1, "maxUnavailable": 1}});
    let error = registry
        .create(&user, &scope, both.to_string().as_bytes(), &write)
        .await
        .unwrap_err();
    assert_eq!(error.code, 422);
    assert!(
        error
            .message
            .contains("minAvailable and maxUnavailable cannot be both set"),
        "{}",
        error.message
    );

    let mut status = created.clone();
    status["spec"]["minAvailable"] = 5.into();
    status["status"] = json!({
        "observedGeneration": 1,
        "disruptionsAllowed": 1,
        "currentHealthy": 2,
        "desiredHealthy": 1,
        "expectedPods": 2,
        "disruptedPods": {"web-1": "2026-01-01T00:00:00Z"},
        "conditions": [{
            "type": "DisruptionAllowed",
            "status": "False",
            "reason": "InsufficientPods",
            "message": "",
            "observedGeneration": 1,
            "lastTransitionTime": "2026-01-01T00:00:00Z",
        }],
    });
    let updated = registry
        .update(
            &user,
            &target.clone().subresource("status"),
            status.to_string().as_bytes(),
            &write,
        )
        .await
        .unwrap();
    let updated = parse(&updated.object);
    assert_eq!(updated["spec"]["minAvailable"], 1);
    assert_eq!(updated["metadata"]["generation"], 1);
    assert_eq!(updated["status"]["disruptionsAllowed"], 1);

    let mut negative = updated.clone();
    negative["status"]["disruptionsAllowed"] = (-1).into();
    let error = registry
        .update(
            &user,
            &target.clone().subresource("status"),
            negative.to_string().as_bytes(),
            &write,
        )
        .await
        .unwrap_err();
    assert!(
        error.message.contains(
            "status.disruptionsAllowed: Invalid value: -1: must be greater than or equal to 0"
        ),
        "{}",
        error.message
    );

    let mut changed = updated.clone();
    changed["spec"]["minAvailable"] = "50%".into();
    changed["status"]["disruptionsAllowed"] = 9.into();
    let changed = registry
        .update(&user, &target, changed.to_string().as_bytes(), &write)
        .await
        .unwrap();
    let changed = parse(&changed.object);
    assert_eq!(changed["metadata"]["generation"], 2);
    assert_eq!(changed["status"]["disruptionsAllowed"], 1);
}
