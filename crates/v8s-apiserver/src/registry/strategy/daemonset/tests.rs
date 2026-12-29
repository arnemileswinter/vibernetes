use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use super::*;
use crate::registry::strategy::replicaset::tests::{Change, fixture, template};

static DAEMON_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "daemonsets");

fn daemon_set() -> Value {
    json!({
        "metadata": {"name": "abc", "namespace": "default"},
        "spec": {
            "selector": {"matchLabels": {"a": "b"}},
            "template": template(&json!({"a": "b"})),
            "updateStrategy": {"type": "OnDelete"},
        },
    })
}

fn messages(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

#[test]
fn valid_daemon_sets() {
    let cases: [Change<'_>; 3] = [
        &|_| {},
        &|o| {
            o["spec"]["updateStrategy"] =
                json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}});
        },
        &|o| o["spec"]["minReadySeconds"] = 5.into(),
    ];
    for change in cases {
        let mut object = daemon_set();
        change(&mut object);
        let errors = validate_spec(&object, None);
        assert!(errors.is_empty(), "{:?}", messages(&errors));
    }
}

#[test]
fn invalid_daemon_sets() {
    let cases: [(&str, Change<'_>, &str); 10] = [
        (
            "nil selector",
            &|o| {
                o["spec"].as_object_mut().unwrap().remove("selector");
            },
            "spec.template.metadata.labels: Invalid value: {\"a\":\"b\"}: `selector` does not \
             match template `labels`",
        ),
        (
            "empty selector",
            &|o| o["spec"]["selector"] = json!({}),
            "spec.selector: Invalid value: {}: empty selector is invalid for daemonset",
        ),
        (
            "selector_doesnt_match",
            &|o| o["spec"]["selector"] = json!({"matchLabels": {"foo": "bar"}}),
            "spec.template.metadata.labels: Invalid value",
        ),
        (
            "invalid template",
            &|o| o["spec"]["template"] = json!({}),
            "spec.template.spec.containers: Required value",
        ),
        (
            "invalid_label 2",
            &|o| {
                o["spec"]["template"]["metadata"]["labels"] =
                    json!({"NoUppercaseOrSpecialCharsLike=Equals": "b"});
            },
            "spec.template.labels: Invalid value: \"NoUppercaseOrSpecialCharsLike=Equals\"",
        ),
        (
            "invalid restart policy 1",
            &|o| o["spec"]["template"]["spec"]["restartPolicy"] = "OnFailure".into(),
            "spec.template.spec.restartPolicy: Unsupported value: \"OnFailure\": supported \
             values: \"Always\"",
        ),
        (
            "invalid restart policy 2",
            &|o| o["spec"]["template"]["spec"]["restartPolicy"] = "Never".into(),
            "spec.template.spec.restartPolicy: Unsupported value: \"Never\"",
        ),
        (
            "template may not contain ephemeral containers",
            &|o| {
                o["spec"]["template"]["spec"]["ephemeralContainers"] = json!([{
                    "name": "debug",
                    "image": "image",
                    "imagePullPolicy": "IfNotPresent",
                    "terminationMessagePolicy": "File",
                }]);
            },
            "spec.template.spec.ephemeralContainers: Forbidden: ephemeral containers not \
             allowed in pod template",
        ),
        (
            "active deadline",
            &|o| o["spec"]["template"]["spec"]["activeDeadlineSeconds"] = 5.into(),
            "spec.template.spec.activeDeadlineSeconds: Forbidden: activeDeadlineSeconds in \
             DaemonSet is not Supported",
        ),
        (
            "unknown update strategy",
            &|o| o["spec"]["updateStrategy"]["type"] = "Random".into(),
            "spec.updateStrategy: Unsupported value: {\"type\":\"Random\"}: supported values: \
             \"RollingUpdate\", \"OnDelete\"",
        ),
    ];
    for (name, change, expected) in cases {
        let mut object = daemon_set();
        change(&mut object);
        let found = messages(&validate_spec(&object, None));
        assert!(
            found.iter().any(|message| message.starts_with(expected)),
            "{name}: {found:?}"
        );
    }
}

#[test]
fn rolling_update_surge_and_unavailable() {
    let cases = [
        (json!({}), false),
        (json!({"maxUnavailable": "0%"}), false),
        (json!({"maxUnavailable": 0}), false),
        (json!({"maxUnavailable": 1}), true),
        (json!({"maxUnavailable": "1%"}), true),
        (json!({"maxUnavailable": "100%"}), true),
        (json!({"maxUnavailable": "101%"}), false),
        (json!({"maxUnavailable": "1%", "maxSurge": "1%"}), false),
        (json!({"maxSurge": "0%"}), false),
        (json!({"maxSurge": 0}), false),
        (json!({"maxSurge": 1}), true),
        (json!({"maxSurge": "1%"}), true),
        (json!({"maxSurge": "100%"}), true),
        (json!({"maxSurge": "101%"}), false),
        (json!({"maxUnavailable": "0%", "maxSurge": "0%"}), false),
        (json!({"maxUnavailable": 0, "maxSurge": 0}), false),
        (json!({"maxUnavailable": "0%", "maxSurge": "1%"}), true),
        (json!({"maxUnavailable": 0, "maxSurge": 1}), true),
    ];
    let path = Path::new("spec").child("updateStrategy");
    for (rolling_update, valid) in cases {
        let strategy = json!({"type": "RollingUpdate", "rollingUpdate": rolling_update});
        let errors = validate_update_strategy(&strategy, &path);
        assert_eq!(
            errors.is_empty(),
            valid,
            "{rolling_update}: {:?}",
            messages(&errors)
        );
    }
    assert_eq!(
        messages(&validate_update_strategy(
            &json!({"type": "RollingUpdate", "rollingUpdate": {}}),
            &path
        )),
        [
            "spec.updateStrategy.rollingUpdate.maxUnavailable: Required value: cannot be 0 when \
          maxSurge is 0"
        ]
    );
    assert_eq!(
        messages(&validate_update_strategy(
            &json!({"type": "RollingUpdate"}),
            &path
        )),
        ["spec.updateStrategy.rollingUpdate: Required value"]
    );
}

#[test]
fn status_counters() {
    let status = |change: Change<'_>| {
        let mut object = json!({"status": {
            "currentNumberScheduled": 1,
            "numberMisscheduled": 2,
            "desiredNumberScheduled": 3,
            "numberReady": 1,
            "observedGeneration": 3,
            "updatedNumberScheduled": 1,
            "numberAvailable": 1,
            "numberUnavailable": 2,
        }});
        change(&mut object);
        object
    };
    assert!(validate_status(&status(&|_| {}), &status(&|_| {})).is_empty());
    for key in [
        "currentNumberScheduled",
        "numberMisscheduled",
        "desiredNumberScheduled",
        "numberReady",
        "observedGeneration",
        "updatedNumberScheduled",
        "numberAvailable",
        "numberUnavailable",
        "collisionCount",
    ] {
        let negative = status(&|o| o["status"][key] = (-1).into());
        assert_eq!(
            messages(&validate_status(&negative, &status(&|_| {}))),
            [format!(
                "status.{key}: Invalid value: -1: must be greater than or equal to 0"
            )]
        );
    }
    let counted = status(&|o| o["status"]["collisionCount"] = 2.into());
    assert!(validate_status(&counted, &status(&|_| {})).is_empty());
    assert_eq!(
        messages(&validate_status(&status(&|_| {}), &counted)),
        ["status.collisionCount: Invalid value: 0: cannot be decremented"]
    );
}

#[tokio::test]
async fn daemon_sets_through_the_registry() {
    let f = fixture().await;
    let body = json!({
        "metadata": {"name": "agent"},
        "spec": {
            "selector": {"matchLabels": {"app": "agent"}},
            "template": {
                "metadata": {"labels": {"app": "agent"}},
                "spec": {
                    "nodeSelector": {"role": "edge"},
                    "containers": [{"name": "c", "image": "i"}],
                },
            },
        },
        "status": {"numberReady": 4},
    });
    let created = f.create(&DAEMON_SETS, &body).await.unwrap();
    assert_eq!(
        created["spec"]["updateStrategy"],
        json!({"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1, "maxSurge": 0}})
    );
    assert_eq!(created["spec"]["revisionHistoryLimit"], 10);
    assert_eq!(
        created["status"],
        json!({
            "currentNumberScheduled": 0,
            "numberMisscheduled": 0,
            "desiredNumberScheduled": 0,
            "numberReady": 0,
        })
    );
    let target = ResourceRef::namespaced(DAEMON_SETS.clone(), "default", "agent");

    let mut status = created.clone();
    status["spec"]["minReadySeconds"] = 9.into();
    status["status"] = json!({
        "desiredNumberScheduled": 3,
        "currentNumberScheduled": 2,
        "numberReady": 1,
        "updatedNumberScheduled": 2,
        "numberAvailable": 1,
    });
    let reported = f
        .update(&target.clone().subresource("status"), &status)
        .await
        .unwrap();
    assert!(reported["spec"].get("minReadySeconds").is_none());
    assert_eq!(reported["metadata"]["generation"], 1);
    assert_eq!(
        DaemonSet.cells(&reported),
        [
            json!(3),
            json!(2),
            json!(1),
            json!(2),
            json!(1),
            json!("role=edge"),
            json!("c"),
            json!("i"),
            json!("app=agent"),
        ]
    );

    let mut updated = reported.clone();
    updated["spec"]["template"]["spec"]["containers"][0]["image"] = "i:2".into();
    let updated = f.update(&target, &updated).await.unwrap();
    assert_eq!(updated["metadata"]["generation"], 2);
    assert_eq!(updated["status"]["numberReady"], 1);

    let mut reselected = updated.clone();
    reselected["spec"]["selector"] = json!({"matchLabels": {"app": "agent", "x": "y"}});
    reselected["spec"]["template"]["metadata"]["labels"] = json!({"app": "agent", "x": "y"});
    let error = f.update(&target, &reselected).await.unwrap_err();
    assert!(
        error.message.contains("spec.selector: Invalid value")
            && error.message.contains("field is immutable"),
        "{}",
        error.message
    );
}
