use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use super::*;
use crate::registry::strategy::replicaset::tests::{Change, fixture, template};

static STATEFUL_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "statefulsets");

fn stateful_set() -> Value {
    json!({
        "metadata": {"name": "abc", "namespace": "default"},
        "spec": {
            "podManagementPolicy": "OrderedReady",
            "selector": {"matchLabels": {"a": "b"}},
            "template": template(&json!({"a": "b"})),
            "updateStrategy": {"type": "RollingUpdate"},
        },
    })
}

fn fields(errors: &ErrorList) -> Vec<String> {
    let mut fields: Vec<String> = errors
        .iter()
        .map(|e| format!("{} {}", e.error_type.as_str(), e.field))
        .collect();
    fields.sort();
    fields
}

fn create(change: Change<'_>) -> ErrorList {
    let mut object = stateful_set();
    change(&mut object);
    validate_spec(spec(&object), None, SetOptions::default())
}

fn rolling_update(o: &mut Value, rolling_update: Value) {
    o["spec"]["replicas"] = 3.into();
    o["spec"]["updateStrategy"]["rollingUpdate"] = rolling_update;
}

#[test]
fn valid_stateful_sets() {
    let cases: [(&str, Change<'_>); 11] = [
        ("alpha name", &|_| {}),
        ("hostNetwork true", &|o| {
            o["spec"]["template"]["spec"]["hostNetwork"] = true.into();
            o["spec"]["template"]["spec"]["containers"][0]["ports"] =
                json!([{"containerPort": 12345, "hostPort": 12345, "protocol": "TCP"}]);
        }),
        ("parallel pod management", &|o| {
            o["spec"]["podManagementPolicy"] = "Parallel".into();
        }),
        ("rolling update strategy", &|o| {
            rolling_update(o, json!({"partition": 2}));
        }),
        ("recreate update strategy", &|o| {
            o["spec"]["replicas"] = 3.into();
            o["spec"]["updateStrategy"]["type"] = "Recreate".into();
        }),
        ("PVC policy", &|o| {
            o["spec"]["persistentVolumeClaimRetentionPolicy"] =
                json!({"whenDeleted": "Delete", "whenScaled": "Retain"});
        }),
        ("maxUnavailable with parallel pod management", &|o| {
            o["spec"]["podManagementPolicy"] = "Parallel".into();
            rolling_update(o, json!({"partition": 2, "maxUnavailable": 2}));
        }),
        ("ordinals.start positive value", &|o| {
            o["spec"]["ordinals"] = json!({"start": 2});
        }),
        ("invalid subdomain", &|o| {
            o["spec"]["template"]["spec"]["subdomain"] =
                "NoUppercaseOrSpecialCharsLike=Equals".into();
        }),
        ("both invalid subdomain and hostname", &|o| {
            o["spec"]["template"]["spec"]["subdomain"] =
                "NoUppercaseOrSpecialCharsLike=Equals".into();
            o["spec"]["template"]["spec"]["hostname"] =
                "NoUppercaseOrSpecialCharsLike=Equals".into();
        }),
        ("percent maxUnavailable", &|o| {
            rolling_update(o, json!({"maxUnavailable": "100%"}));
        }),
    ];
    for (name, change) in cases {
        let errors = create(change);
        assert!(errors.is_empty(), "{name}: {:?}", fields(&errors));
    }
}

#[test]
fn invalid_stateful_sets() {
    let max_unavailable = "FieldValueInvalid spec.updateStrategy.rollingUpdate.maxUnavailable";
    let restart_policy = "FieldValueNotSupported spec.template.spec.restartPolicy";
    let cases: [(&str, Change<'_>, &[&str]); 21] = [
        (
            "empty selector",
            &|o| {
                o["spec"].as_object_mut().unwrap().remove("selector");
            },
            &[
                "FieldValueInvalid spec.template.metadata.labels",
                "FieldValueRequired spec.selector",
            ],
        ),
        (
            "selector_doesnt_match",
            &|o| o["spec"]["selector"] = json!({"matchLabels": {"foo": "bar"}}),
            &["FieldValueInvalid spec.template.metadata.labels"],
        ),
        (
            "negative_replicas",
            &|o| o["spec"]["replicas"] = (-1).into(),
            &["FieldValueInvalid spec.replicas"],
        ),
        (
            "invalid restart policy 1",
            &|o| o["spec"]["template"]["spec"]["restartPolicy"] = "OnFailure".into(),
            &[restart_policy],
        ),
        (
            "invalid restart policy 2",
            &|o| o["spec"]["template"]["spec"]["restartPolicy"] = "Never".into(),
            &[restart_policy],
        ),
        (
            "empty restart policy",
            &|o| {
                o["spec"]["template"]["spec"]
                    .as_object_mut()
                    .unwrap()
                    .remove("restartPolicy");
            },
            &[
                restart_policy,
                "FieldValueRequired spec.template.spec.restartPolicy",
            ],
        ),
        (
            "invalid update strategy",
            &|o| o["spec"]["updateStrategy"]["type"] = "foo".into(),
            &["FieldValueInvalid spec.updateStrategy"],
        ),
        (
            "empty update strategy",
            &|o| o["spec"]["updateStrategy"] = json!({}),
            &["FieldValueRequired spec.updateStrategy"],
        ),
        (
            "invalid rolling update",
            &|o| {
                o["spec"]["updateStrategy"] =
                    json!({"type": "OnDelete", "rollingUpdate": {"partition": 1}});
            },
            &["FieldValueInvalid spec.updateStrategy.rollingUpdate"],
        ),
        (
            "negative parition",
            &|o| rolling_update(o, json!({"partition": -1})),
            &["FieldValueInvalid spec.updateStrategy.rollingUpdate.partition"],
        ),
        (
            "empty pod management policy",
            &|o| {
                o["spec"]
                    .as_object_mut()
                    .unwrap()
                    .remove("podManagementPolicy");
            },
            &["FieldValueRequired spec.podManagementPolicy"],
        ),
        (
            "invalid pod management policy",
            &|o| o["spec"]["podManagementPolicy"] = "foo".into(),
            &["FieldValueInvalid spec.podManagementPolicy"],
        ),
        (
            "set active deadline seconds",
            &|o| {
                o["spec"]["template"]["spec"]["activeDeadlineSeconds"] = 2.into();
                o["spec"]["template"]["spec"]["containers"] = json!([]);
            },
            &[
                "FieldValueForbidden spec.template.spec.activeDeadlineSeconds",
                "FieldValueRequired spec.template.spec.containers",
            ],
        ),
        (
            "empty PersistentVolumeClaimRetentionPolicy",
            &|o| o["spec"]["persistentVolumeClaimRetentionPolicy"] = json!({}),
            &[
                "FieldValueNotSupported spec.persistentVolumeClaimRetentionPolicy.whenDeleted",
                "FieldValueNotSupported spec.persistentVolumeClaimRetentionPolicy.whenScaled",
            ],
        ),
        (
            "invalid PersistentVolumeClaimRetentionPolicy",
            &|o| {
                o["spec"]["persistentVolumeClaimRetentionPolicy"] = json!({
                    "whenDeleted": "invalid-retention-policy",
                    "whenScaled": "invalid-retention-policy",
                });
            },
            &[
                "FieldValueNotSupported spec.persistentVolumeClaimRetentionPolicy.whenDeleted",
                "FieldValueNotSupported spec.persistentVolumeClaimRetentionPolicy.whenScaled",
            ],
        ),
        (
            "zero maxUnavailable",
            &|o| rolling_update(o, json!({"maxUnavailable": 0})),
            &[max_unavailable],
        ),
        (
            "zero percent maxUnavailable",
            &|o| rolling_update(o, json!({"maxUnavailable": "0%"})),
            &[max_unavailable],
        ),
        (
            "greater than 100 percent maxUnavailable",
            &|o| rolling_update(o, json!({"maxUnavailable": "101%"})),
            &[max_unavailable],
        ),
        (
            "invalid ordinals.start",
            &|o| o["spec"]["ordinals"] = json!({"start": -2}),
            &["FieldValueInvalid spec.ordinals.start"],
        ),
        (
            "invalid service name",
            &|o| o["spec"]["serviceName"] = "Invalid.Name".into(),
            &["FieldValueInvalid spec.serviceName"],
        ),
        (
            "invalid rolling update config with recreate strategy",
            &|o| {
                o["spec"]["updateStrategy"] =
                    json!({"type": "Recreate", "rollingUpdate": {"partition": 2}});
            },
            &["FieldValueInvalid spec.updateStrategy.rollingUpdate"],
        ),
    ];
    for (name, change, expected) in cases {
        assert_eq!(fields(&create(change)), expected, "{name}");
    }
}

#[test]
fn claim_templates_are_volumes_of_the_validated_template() {
    let mut object = stateful_set();
    object["spec"]["template"]["spec"]["hostname"] = "Not A Hostname".into();
    object["spec"]["template"]["spec"]["volumes"] =
        json!([{"name": "test", "emptyDir": {}}, {"name": "scratch", "emptyDir": {}}]);
    object["spec"]["volumeClaimTemplates"] =
        json!([{"metadata": {"name": "test"}}, {"metadata": {"name": "data"}}]);
    let template = template_to_validate(spec(&object));
    assert!(template["spec"].get("hostname").is_none());
    assert_eq!(
        template["spec"]["volumes"],
        json!([
            {"name": "data", "persistentVolumeClaim": {"claimName": "data"}},
            {"name": "test", "persistentVolumeClaim": {"claimName": "test"}},
            {"name": "scratch", "emptyDir": {}},
        ])
    );
}

#[test]
fn messages() {
    let message = |change: Change<'_>| create(change).iter().next().unwrap().to_string();
    assert_eq!(
        message(&|o| o["spec"]["podManagementPolicy"] = "foo".into()),
        "spec.podManagementPolicy: Invalid value: \"foo\": must be 'OrderedReady' or 'Parallel'"
    );
    assert_eq!(
        message(&|o| o["spec"]["updateStrategy"]["type"] = "foo".into()),
        "spec.updateStrategy: Invalid value: {\"type\":\"foo\"}: must be 'RollingUpdate', \
         'OnDelete', or 'Recreate'"
    );
    assert_eq!(
        message(&|o| o["spec"]["selector"] = json!({})),
        "spec.selector: Invalid value: {}: empty selector is invalid for statefulset"
    );
    assert_eq!(
        message(&|o| rolling_update(o, json!({"maxUnavailable": 0}))),
        "spec.updateStrategy.rollingUpdate.maxUnavailable: Invalid value: 0: cannot be 0"
    );
}

#[test]
fn min_ready_seconds() {
    for (seconds, valid) in [(0, true), (10, true), (-1, false)] {
        let errors = create(&|o| o["spec"]["minReadySeconds"] = seconds.into());
        assert_eq!(errors.is_empty(), valid, "{seconds}");
    }
}

#[test]
fn status_counters() {
    // replicas, ready, current, updated, available, observedGeneration, collisions, valid
    type Case = (i64, i64, i64, i64, i64, Option<i64>, Option<i64>, bool);
    let cases: [Case; 14] = [
        (3, 3, 2, 1, 0, None, None, true),
        (-1, 3, 2, 1, 0, None, None, false),
        (3, -1, 2, 1, 0, None, None, false),
        (3, 3, -1, 1, 0, None, None, false),
        (3, 3, 2, -1, 0, None, None, false),
        (3, 3, 2, 1, 0, Some(-1), None, false),
        (3, 3, 2, 1, 0, None, Some(-1), false),
        (3, 4, 2, 1, 0, None, None, false),
        (3, 3, 4, 1, 0, None, None, false),
        (3, 3, 2, 4, 0, None, None, false),
        (3, 3, 2, 1, -1, None, None, false),
        (3, 3, 2, 1, 4, None, None, false),
        (3, 2, 2, 1, 3, None, None, false),
        (3, 3, 2, 1, 3, Some(1), Some(1), true),
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let (replicas, ready, current, updated, available, observed, collisions, valid) = case;
        let mut object = json!({"status": {
            "replicas": replicas,
            "readyReplicas": ready,
            "currentReplicas": current,
            "updatedReplicas": updated,
            "availableReplicas": available,
        }});
        if let Some(observed) = observed {
            object["status"]["observedGeneration"] = observed.into();
        }
        if let Some(collisions) = collisions {
            object["status"]["collisionCount"] = collisions.into();
        }
        let errors = validate_status(&object, &json!({}));
        assert_eq!(errors.is_empty(), valid, "case {i}: {:?}", fields(&errors));
    }
    let errors = validate_status(
        &json!({"status": {"replicas": 3, "readyReplicas": 2, "availableReplicas": 3}}),
        &json!({}),
    );
    assert_eq!(
        errors.iter().next().unwrap().to_string(),
        "status.availableReplicas: Invalid value: 3: cannot be greater than status.readyReplicas"
    );
}

#[test]
fn updates() {
    let update = |old_change: Change<'_>, change: Change<'_>| {
        let mut old = stateful_set();
        old_change(&mut old);
        let mut new = old.clone();
        change(&mut new);
        fields(&validate_update(&new, &old))
    };
    let none: [&str; 0] = [];
    let valid: [(&str, Change<'_>, Change<'_>); 6] = [
        ("update replicas", &|_| {}, &|o| {
            o["spec"]["replicas"] = 3.into();
        }),
        ("update template", &|_| {}, &|o| {
            o["spec"]["template"]["spec"]["containers"][0]["image"] = "other".into();
        }),
        ("update strategy", &|_| {}, &|o| {
            o["spec"]["updateStrategy"] = json!({"type": "OnDelete"});
        }),
        ("update min ready seconds", &|_| {}, &|o| {
            o["spec"]["minReadySeconds"] = 10.into();
        }),
        ("update retention policy", &|_| {}, &|o| {
            o["spec"]["persistentVolumeClaimRetentionPolicy"] =
                json!({"whenDeleted": "Delete", "whenScaled": "Delete"});
        }),
        (
            "update existing instance with now-invalid serviceName",
            &|o| o["spec"]["serviceName"] = "Invalid.Name".into(),
            &|o| o["spec"]["replicas"] = 2.into(),
        ),
    ];
    for (name, old_change, change) in valid {
        assert_eq!(update(old_change, change), none, "{name}");
    }
    let invalid: [(&str, Change<'_>, &[&str]); 6] = [
        (
            "update selector",
            &|o| {
                o["spec"]["selector"] = json!({"matchLabels": {"a": "b", "c": "d"}});
                o["spec"]["template"]["metadata"]["labels"] = json!({"a": "b", "c": "d"});
            },
            &["FieldValueInvalid spec.selector"],
        ),
        (
            "update pod management policy",
            &|o| o["spec"]["podManagementPolicy"] = "Parallel".into(),
            &["FieldValueInvalid spec.podManagementPolicy"],
        ),
        (
            "update service name",
            &|o| o["spec"]["serviceName"] = "other".into(),
            &["FieldValueInvalid spec.serviceName"],
        ),
        (
            "update volume claim templates",
            &|o| o["spec"]["volumeClaimTemplates"] = json!([{"metadata": {"name": "data"}}]),
            &["FieldValueInvalid spec.volumeClaimTemplates"],
        ),
        (
            "update to negative replicas",
            &|o| o["spec"]["replicas"] = (-1).into(),
            &["FieldValueInvalid spec.replicas"],
        ),
        (
            "update template to an invalid one",
            &|o| o["spec"]["template"]["spec"]["containers"] = json!([]),
            &["FieldValueRequired spec.template.spec.containers"],
        ),
    ];
    for (name, change, expected) in invalid {
        assert_eq!(update(&|_| {}, change), expected, "{name}");
    }
    let tolerated = update(
        &|o| o["spec"]["template"]["spec"]["containers"] = json!([]),
        &|o| o["spec"]["replicas"] = 2.into(),
    );
    assert_eq!(
        tolerated, none,
        "an invalid stored template is not validated again"
    );
}

#[tokio::test]
async fn stateful_sets_through_the_registry() {
    let f = fixture().await;
    let body = json!({
        "metadata": {"name": "web"},
        "spec": {
            "serviceName": "web",
            "selector": {"matchLabels": {"app": "web"}},
            "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": {"containers": [{"name": "c", "image": "i"}]},
            },
            "volumeClaimTemplates": [{
                "metadata": {"name": "data"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }],
        },
        "status": {"replicas": 7},
    });
    let created = f.create(&STATEFUL_SETS, &body).await.unwrap();
    let spec = &created["spec"];
    assert_eq!(spec["replicas"], 1);
    assert_eq!(spec["podManagementPolicy"], "OrderedReady");
    assert_eq!(
        spec["updateStrategy"],
        json!({"type": "RollingUpdate", "rollingUpdate": {"partition": 0, "maxUnavailable": 1}})
    );
    assert_eq!(
        spec["persistentVolumeClaimRetentionPolicy"],
        json!({"whenDeleted": "Retain", "whenScaled": "Retain"})
    );
    assert_eq!(spec["revisionHistoryLimit"], 10);
    let claim = &spec["volumeClaimTemplates"][0];
    assert_eq!(claim["spec"]["volumeMode"], "Filesystem");
    assert_eq!(claim["status"]["phase"], "Pending");
    assert_eq!(
        created["status"],
        json!({"replicas": 0, "availableReplicas": 0})
    );
    let target = ResourceRef::namespaced(STATEFUL_SETS.clone(), "default", "web");

    let mut dotted = body.clone();
    dotted["metadata"]["name"] = "web.1".into();
    let error = f.create(&STATEFUL_SETS, &dotted).await.unwrap_err();
    assert!(
        error
            .message
            .contains("metadata.name: Invalid value: \"web.1\"")
    );

    let mut status = created.clone();
    status["spec"]["replicas"] = 9.into();
    status["status"] = json!({"replicas": 1, "readyReplicas": 1});
    let reported = f
        .update(&target.clone().subresource("status"), &status)
        .await
        .unwrap();
    assert_eq!(reported["spec"]["replicas"], 1);
    assert_eq!(reported["metadata"]["generation"], 1);
    assert_eq!(
        StatefulSet.cells(&reported),
        [json!("1/1"), json!("c"), json!("i")]
    );

    let scale_ref = target.clone().subresource("scale");
    let mut scale = f.get(&scale_ref);
    assert_eq!(
        scale["status"],
        json!({"replicas": 1, "selector": "app=web"})
    );
    scale["spec"]["replicas"] = 3.into();
    f.update(&scale_ref, &scale).await.unwrap();
    let stored = f.get(&target);
    assert_eq!(stored["spec"]["replicas"], 3);
    assert_eq!(stored["metadata"]["generation"], 2);

    let mut renamed = stored.clone();
    renamed["spec"]["serviceName"] = "other".into();
    let error = f.update(&target, &renamed).await.unwrap_err();
    assert!(
        error
            .message
            .contains("spec.serviceName: Invalid value: \"other\": field is immutable"),
        "{}",
        error.message
    );
}
