use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use super::*;
use crate::registry::strategy::replicaset::tests::{Change, fixture, template};

static DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");

fn deployment() -> Value {
    json!({
        "metadata": {"name": "abc", "namespace": "default"},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"name": "abc"}},
            "strategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 1},
            },
            "template": template(&json!({"name": "abc"})),
        },
    })
}

fn messages(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

#[test]
fn valid_deployments() {
    let mut host_network = deployment();
    host_network["spec"]["template"]["spec"]["hostNetwork"] = true.into();
    host_network["spec"]["template"]["spec"]["containers"][0]["ports"] =
        json!([{"containerPort": 12345, "hostPort": 12345, "protocol": "TCP"}]);
    for case in [deployment(), host_network] {
        let errors = validate_spec(&case, None);
        assert!(errors.is_empty(), "{:?}", messages(&errors));
    }
}

#[test]
fn invalid_deployments() {
    let cases: [(Change<'_>, &str); 12] = [
        (
            &|d| d["spec"]["selector"] = json!({"matchLabels": {"name": "def"}}),
            "`selector` does not match template `labels`",
        ),
        (
            &|d| d["spec"]["template"]["spec"]["restartPolicy"] = "Never".into(),
            "Unsupported value: \"Never\"",
        ),
        (
            &|d| d["spec"]["strategy"]["type"] = "randomType".into(),
            "supported values: \"Recreate\", \"RollingUpdate\"",
        ),
        (
            &|d| d["spec"]["strategy"] = json!({"type": "Recreate", "rollingUpdate": {}}),
            "spec.strategy.rollingUpdate: Forbidden: may not be specified when strategy `type` \
             is 'Recreate'",
        ),
        (
            &|d| d["spec"]["strategy"]["rollingUpdate"]["maxSurge"] = "20Percent".into(),
            "spec.strategy.rollingUpdate.maxSurge: Invalid value: \"20Percent\": a valid \
             percent string must be",
        ),
        (
            &|d| {
                d["spec"]["strategy"]["rollingUpdate"] =
                    json!({"maxSurge": "0%", "maxUnavailable": 0});
            },
            "spec.strategy.rollingUpdate.maxUnavailable: Invalid value: 0: may not be 0 when \
             `maxSurge` is 0",
        ),
        (
            &|d| d["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"] = "110%".into(),
            "spec.strategy.rollingUpdate.maxUnavailable: Invalid value: \"110%\": must not be \
             greater than 100%",
        ),
        (
            &|d| {
                d["spec"]["progressDeadlineSeconds"] = 600.into();
                d["spec"]["minReadySeconds"] = 600.into();
            },
            "spec.progressDeadlineSeconds: Invalid value: 600: must be greater than \
             minReadySeconds",
        ),
        (
            &|d| {
                d["spec"]["template"]["spec"]["ephemeralContainers"] = json!([{
                    "name": "ec",
                    "image": "image",
                    "imagePullPolicy": "IfNotPresent",
                    "terminationMessagePolicy": "File",
                }]);
            },
            "ephemeral containers not allowed",
        ),
        (
            &|d| d["spec"]["revisionHistoryLimit"] = (-2).into(),
            "spec.revisionHistoryLimit: Invalid value: -2: must be greater than or equal to 0",
        ),
        (
            &|d| {
                d["spec"]["strategy"]
                    .as_object_mut()
                    .unwrap()
                    .remove("rollingUpdate");
            },
            "spec.strategy.rollingUpdate: Required value: this should be defaulted and never \
             be nil",
        ),
        (
            &|d| {
                d["spec"].as_object_mut().unwrap().remove("selector");
            },
            "spec.selector: Required value",
        ),
    ];
    for (change, expected) in cases {
        let mut object = deployment();
        change(&mut object);
        let found = messages(&validate_spec(&object, None));
        assert!(
            found.iter().any(|message| message.contains(expected)),
            "{expected}: {found:?}"
        );
    }
}

#[test]
fn status_counters() {
    // replicas, updated, ready, available, terminating, observedGeneration, collisions, valid
    type Case = (i64, i64, i64, i64, Option<i64>, i64, Option<i64>, bool);
    let cases: [Case; 13] = [
        (3, 3, 2, 1, None, 2, None, true),
        (3, 3, 2, 1, Some(5), 2, None, true),
        (-1, 2, 2, 1, None, 2, None, false),
        (2, -1, 2, 1, None, 2, None, false),
        (3, 0, -1, 1, None, 2, None, false),
        (3, 0, 3, -1, None, 2, None, false),
        (3, 3, 2, 1, Some(-1), 2, None, false),
        (3, 0, 3, 3, None, -1, None, false),
        (3, 4, 3, 3, None, 1, None, false),
        (3, 0, 4, 3, None, 1, None, false),
        (3, 0, 3, 4, None, 1, None, false),
        (3, 0, 2, 3, None, 1, None, false),
        (3, 0, 0, 0, None, 1, Some(-3), false),
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let (replicas, updated, ready, available, terminating, observed, collisions, valid) = case;
        let mut object = json!({"status": {
            "replicas": replicas,
            "updatedReplicas": updated,
            "readyReplicas": ready,
            "availableReplicas": available,
            "observedGeneration": observed,
        }});
        if let Some(terminating) = terminating {
            object["status"]["terminatingReplicas"] = terminating.into();
        }
        if let Some(collisions) = collisions {
            object["status"]["collisionCount"] = collisions.into();
        }
        let errors = validate_status(&object, &json!({}));
        assert_eq!(
            errors.is_empty(),
            valid,
            "case {i}: {:?}",
            messages(&errors)
        );
    }
}

#[test]
fn collision_count_never_decreases() {
    let with = |count: Option<i64>| match count {
        Some(count) => json!({"status": {"collisionCount": count}}),
        None => json!({"status": {}}),
    };
    let cases = [
        (None, Some(1), true),
        (Some(1), Some(1), true),
        (Some(1), None, false),
        (Some(2), Some(1), false),
    ];
    for (old, new, valid) in cases {
        let errors = validate_status(&with(new), &with(old));
        assert_eq!(errors.is_empty(), valid, "{old:?} -> {new:?}");
    }
    assert_eq!(
        messages(&validate_status(&with(None), &with(Some(1)))),
        ["status.collisionCount: Invalid value: 0: cannot be decremented"]
    );
}

#[test]
fn int_or_percent() {
    let path = Path::new("x");
    assert!(positive_int_or_percent(&json!("25%"), &path).is_empty());
    assert!(positive_int_or_percent(&json!(3), &path).is_empty());
    assert_eq!(
        messages(&positive_int_or_percent(&json!(-1), &path)),
        ["x: Invalid value: -1: must be greater than or equal to 0"]
    );
    assert_eq!(int_or_percent_value(&json!("30%")), 30);
    assert_eq!(int_or_percent_value(&json!(7)), 7);
    assert_eq!(int_or_percent_value(&json!("x")), 0);
    assert!(not_more_than_100_percent(&json!(500), &path).is_empty());
    assert!(!not_more_than_100_percent(&json!("101%"), &path).is_empty());
}

#[tokio::test]
async fn deployments_through_the_registry() {
    let f = fixture().await;
    let body = json!({
        "metadata": {"name": "abc", "labels": {"team": "a"}},
        "spec": {
            "selector": {"matchLabels": {"name": "abc"}, "matchExpressions": [
                {"key": "tier", "operator": "In", "values": ["web"]},
            ]},
            "template": {
                "metadata": {"labels": {"name": "abc", "tier": "web"}},
                "spec": {"containers": [{"name": "c", "image": "i"}]},
            },
            "scheduling": {"schedulingPolicy": {"basic": {}}},
        },
        "status": {"replicas": 4},
    });
    let created = f.create(&DEPLOYMENTS, &body).await.unwrap();
    let spec = &created["spec"];
    assert_eq!(spec["replicas"], 1);
    assert_eq!(
        spec["strategy"],
        json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": "25%", "maxSurge": "25%"}})
    );
    assert_eq!(spec["revisionHistoryLimit"], 10);
    assert_eq!(spec["progressDeadlineSeconds"], 600);
    assert!(spec.get("scheduling").is_none());
    assert_eq!(created["status"], json!({}));
    assert_eq!(created["metadata"]["generation"], 1);
    let target = ResourceRef::namespaced(DEPLOYMENTS.clone(), "default", "abc");

    let mut status = created.clone();
    status["metadata"]["labels"] = json!({"team": "b"});
    status["spec"]["replicas"] = 9.into();
    status["status"] = json!({"replicas": 1, "readyReplicas": 1, "updatedReplicas": 1});
    let reported = f
        .update(&target.clone().subresource("status"), &status)
        .await
        .unwrap();
    assert_eq!(reported["spec"]["replicas"], 1);
    assert_eq!(reported["metadata"]["labels"], json!({"team": "a"}));
    assert_eq!(reported["metadata"]["generation"], 1);
    assert_eq!(
        Deployment.cells(&reported),
        [
            json!("1/1"),
            json!(1),
            json!(0),
            json!("c"),
            json!("i"),
            json!("name=abc,tier in (web)"),
        ]
    );

    let scale_ref = target.clone().subresource("scale");
    let mut scale = f.get(&scale_ref);
    assert_eq!(
        scale["status"],
        json!({"replicas": 1, "selector": "name=abc,tier in (web)"})
    );
    scale["spec"]["replicas"] = 3.into();
    f.update(&scale_ref, &scale).await.unwrap();
    let stored = f.get(&target);
    assert_eq!(stored["spec"]["replicas"], 3);
    assert_eq!(stored["metadata"]["generation"], 2);

    let mut annotated = stored.clone();
    annotated["metadata"]["annotations"] = json!({"note": "x"});
    let annotated = f.update(&target, &annotated).await.unwrap();
    assert_eq!(annotated["metadata"]["generation"], 3);
    let mut labelled = annotated.clone();
    labelled["metadata"]["labels"] = json!({"team": "c"});
    let labelled = f.update(&target, &labelled).await.unwrap();
    assert_eq!(labelled["metadata"]["generation"], 3);
    assert_eq!(labelled["status"]["replicas"], 1);

    let mut reselected = labelled.clone();
    reselected["spec"]["selector"] = json!({"matchLabels": {"name": "abc"}});
    let error = f.update(&target, &reselected).await.unwrap_err();
    assert!(
        error.message.contains("spec.selector: Invalid value")
            && error.message.contains("field is immutable"),
        "{}",
        error.message
    );

    let mut recreate = labelled.clone();
    recreate["spec"]["strategy"] = json!({"type": "Recreate"});
    let recreate = f.update(&target, &recreate).await.unwrap();
    assert_eq!(recreate["spec"]["strategy"], json!({"type": "Recreate"}));
}
