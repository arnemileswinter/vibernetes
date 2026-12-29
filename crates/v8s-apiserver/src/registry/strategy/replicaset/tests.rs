use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::strategy::replicationcontroller::ReplicationController;
use crate::registry::{Registry, UserInfo, WriteOptions};

static REPLICA_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "replicasets");
static CONTROLLERS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "replicationcontrollers");

/// A registry over an empty memory store, for the workload strategies' tests.
pub(in crate::registry::strategy) struct Fixture {
    pub registry: Registry,
    user: UserInfo,
}

pub(in crate::registry::strategy) async fn fixture() -> Fixture {
    let config = Registry::store_config(Config::default());
    let store = Store::open(Box::new(Memory::new()), config).unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    Fixture {
        registry,
        user: crate::registry::system_user("test"),
    }
}

impl Fixture {
    pub async fn create(&self, gvr: &GroupVersionResource, body: &Value) -> Result<Value, Status> {
        let scope = ResourceScope::namespaced(gvr.clone(), "default");
        self.registry
            .create(
                &self.user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| serde_json::from_slice(&w.object).unwrap())
    }

    pub async fn update(&self, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
        self.registry
            .update(
                &self.user,
                target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| serde_json::from_slice(&w.object).unwrap())
    }

    pub fn get(&self, target: &ResourceRef) -> Value {
        serde_json::from_slice(&self.registry.get(target).unwrap()).unwrap()
    }
}

/// A pod template the upstream tests call valid, with the given labels.
pub(in crate::registry::strategy) fn template(labels: &Value) -> Value {
    json!({
        "metadata": {"labels": labels},
        "spec": {
            "containers": [{
                "name": "ctr",
                "image": "image",
                "imagePullPolicy": "IfNotPresent",
                "terminationMessagePolicy": "File",
            }],
            "restartPolicy": "Always",
            "dnsPolicy": "ClusterFirst",
            "terminationGracePeriodSeconds": 30,
        },
    })
}

fn replica_set() -> Value {
    json!({
        "metadata": {"name": "abc", "namespace": "default"},
        "spec": {
            "selector": {"matchLabels": {"a": "b"}},
            "template": template(&json!({"a": "b"})),
        },
    })
}

/// A change to a valid object that a test case makes.
pub(in crate::registry::strategy) type Change<'a> = &'a dyn Fn(&mut Value);

fn messages(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

#[test]
fn valid_replica_sets() {
    let mut host_network = replica_set();
    host_network["spec"]["template"]["spec"]["hostNetwork"] = true.into();
    host_network["spec"]["template"]["spec"]["containers"][0]["ports"] =
        json!([{"containerPort": 12345, "hostPort": 12345, "protocol": "TCP"}]);
    let mut scaled = replica_set();
    scaled["spec"]["replicas"] = 1.into();
    for case in [replica_set(), host_network, scaled] {
        let errors = validate_spec(&case, None);
        assert!(errors.is_empty(), "{:?}", messages(&errors));
    }
}

#[test]
fn invalid_replica_sets() {
    let with = |change: &dyn Fn(&mut Value)| {
        let mut object = replica_set();
        change(&mut object);
        messages(&validate_spec(&object, None))
    };
    let cases: [(&str, Change<'_>, &str); 9] = [
        (
            "empty selector",
            &|o| {
                o["spec"].as_object_mut().unwrap().remove("selector");
            },
            "spec.selector: Required value",
        ),
        (
            "selector without requirements",
            &|o| o["spec"]["selector"] = json!({}),
            "spec.selector: Invalid value: {}: empty selector is invalid for deployment",
        ),
        (
            "selector_doesnt_match",
            &|o| o["spec"]["selector"] = json!({"matchLabels": {"foo": "bar"}}),
            "spec.template.metadata.labels: Invalid value: {\"a\":\"b\"}: `selector` does not \
             match template `labels`",
        ),
        (
            "invalid manifest",
            &|o| {
                o["spec"].as_object_mut().unwrap().remove("template");
            },
            "spec.template.spec.containers: Required value",
        ),
        (
            "negative_replicas",
            &|o| o["spec"]["replicas"] = (-1).into(),
            "spec.replicas: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            "negative minReadySeconds",
            &|o| o["spec"]["minReadySeconds"] = (-1).into(),
            "spec.minReadySeconds: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            "invalid_label 2",
            &|o| {
                o["spec"]["template"]["metadata"]["labels"] =
                    json!({"NoUppercaseOrSpecialCharsLike=Equals": "b"});
                o["spec"]["selector"] =
                    json!({"matchLabels": {"NoUppercaseOrSpecialCharsLike=Equals": "b"}});
            },
            "spec.selector.matchLabels: Invalid value: \"NoUppercaseOrSpecialCharsLike=Equals\"",
        ),
        (
            "invalid restart policy 1",
            &|o| o["spec"]["template"]["spec"]["restartPolicy"] = "OnFailure".into(),
            "spec.template.spec.restartPolicy: Unsupported value: \"OnFailure\": supported \
             values: \"Always\"",
        ),
        (
            "active deadline",
            &|o| o["spec"]["template"]["spec"]["activeDeadlineSeconds"] = 10.into(),
            "spec.template.spec.activeDeadlineSeconds: Forbidden: activeDeadlineSeconds in \
             ReplicaSet is not Supported",
        ),
    ];
    for (name, change, expected) in cases {
        let found = with(change);
        assert!(
            found.iter().any(|message| message.starts_with(expected)),
            "{name}: {found:?}"
        );
    }
    let never = with(&|o| o["spec"]["template"]["spec"]["restartPolicy"] = "Never".into());
    assert!(
        never
            .iter()
            .any(|m| m.contains("Unsupported value: \"Never\""))
    );
}

#[test]
fn status_counters() {
    // replicas, fullyLabeled, ready, available, terminating, observedGeneration, valid
    type Case = (i64, i64, i64, i64, Option<i64>, i64, bool);
    let cases: [Case; 12] = [
        (3, 3, 2, 1, None, 2, true),
        (3, 3, 2, 1, Some(5), 2, true),
        (-1, 3, 2, 1, None, 2, false),
        (3, -1, 2, 1, None, 2, false),
        (3, 3, -1, 1, None, 2, false),
        (3, 3, 3, -1, None, 2, false),
        (3, 3, 2, 1, Some(-1), 2, false),
        (3, 3, 3, 3, None, -1, false),
        (3, 4, 3, 3, None, 1, false),
        (3, 3, 4, 3, None, 1, false),
        (3, 3, 3, 4, None, 1, false),
        (3, 3, 2, 3, None, 1, false),
    ];
    for (i, (replicas, labeled, ready, available, terminating, observed, valid)) in
        cases.into_iter().enumerate()
    {
        let mut object = json!({"status": {
            "replicas": replicas,
            "fullyLabeledReplicas": labeled,
            "readyReplicas": ready,
            "availableReplicas": available,
            "observedGeneration": observed,
        }});
        if let Some(terminating) = terminating {
            object["status"]["terminatingReplicas"] = terminating.into();
        }
        let errors = validate_status(&object);
        assert_eq!(
            errors.is_empty(),
            valid,
            "case {i}: {:?}",
            messages(&errors)
        );
    }
    let errors = validate_status(&json!({"status": {
        "replicas": 3, "readyReplicas": 2, "availableReplicas": 3,
    }}));
    assert_eq!(
        messages(&errors),
        ["status.availableReplicas: Invalid value: 3: cannot be greater than readyReplicas"]
    );
}

#[test]
fn delegation_annotations_come_as_an_immutable_pair() {
    let annotated = |annotations: Value| json!({"metadata": {"annotations": annotations}});
    let workload = "metadata.annotations[scheduling.k8s.io/workload-name]";
    let group = "metadata.annotations[scheduling.k8s.io/group-template-name]";
    let both = json!({
        "scheduling.k8s.io/workload-name": "parent-workload",
        "scheduling.k8s.io/group-template-name": "workers",
    });
    let cases = [
        (both.clone(), None),
        (json!({}), None),
        (
            json!({"scheduling.k8s.io/workload-name": "parent-workload"}),
            Some(group),
        ),
        (
            json!({"scheduling.k8s.io/group-template-name": "workers"}),
            Some(workload),
        ),
        (
            json!({
                "scheduling.k8s.io/workload-name": "",
                "scheduling.k8s.io/group-template-name": "workers",
            }),
            Some(workload),
        ),
        (
            json!({
                "scheduling.k8s.io/workload-name": "parent-workload",
                "scheduling.k8s.io/group-template-name": "",
            }),
            Some(group),
        ),
    ];
    for (annotations, expected) in cases {
        let errors = validate_delegation_annotations(&annotated(annotations.clone()));
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(
            fields,
            expected.into_iter().collect::<Vec<_>>(),
            "{annotations}"
        );
    }

    let old = annotated(both.clone());
    assert!(validate_delegation_annotations_update(&annotated(both), &old).is_empty());
    let changed = annotated(json!({
        "scheduling.k8s.io/workload-name": "other",
        "scheduling.k8s.io/group-template-name": "workers",
    }));
    assert_eq!(
        messages(&validate_delegation_annotations_update(&changed, &old)),
        [format!(
            "{workload}: Invalid value: \"other\": field is immutable"
        )]
    );
    let removed = validate_delegation_annotations_update(&annotated(json!({})), &old);
    assert_eq!(removed.len(), 2);
}

#[tokio::test]
async fn replica_sets_through_the_registry() {
    let f = fixture().await;
    let mut body = replica_set();
    body["spec"]["template"] = json!({
        "metadata": {"labels": {"a": "b"}},
        "spec": {"containers": [{"name": "c", "image": "i"}]},
    });
    body["status"] = json!({"replicas": 4});
    let created = f.create(&REPLICA_SETS, &body).await.unwrap();
    assert_eq!(created["spec"]["replicas"], 1);
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(created["status"], json!({"replicas": 0}));
    assert_eq!(
        created["spec"]["template"]["spec"]["restartPolicy"],
        "Always"
    );
    let target = ResourceRef::namespaced(REPLICA_SETS.clone(), "default", "abc");

    let mut status = created.clone();
    status["spec"]["replicas"] = 9.into();
    status["status"] = json!({"replicas": 1, "readyReplicas": 1});
    let reported = f
        .update(&target.clone().subresource("status"), &status)
        .await
        .unwrap();
    assert_eq!(reported["spec"]["replicas"], 1);
    assert_eq!(reported["metadata"]["generation"], 1);
    assert_eq!(ReplicaSet.field(&reported, "status.replicas"), "1");
    assert_eq!(
        ReplicaSet.cells(&reported),
        [
            json!(1),
            json!(1),
            json!(1),
            json!("c"),
            json!("i"),
            json!("a=b")
        ]
    );

    let scale_ref = target.clone().subresource("scale");
    let scale = f.get(&scale_ref);
    assert_eq!(scale["kind"], "Scale");
    assert_eq!(scale["apiVersion"], "autoscaling/v1");
    assert_eq!(scale["spec"], json!({"replicas": 1}));
    assert_eq!(scale["status"], json!({"replicas": 1, "selector": "a=b"}));
    let mut wanted = scale.clone();
    wanted["spec"]["replicas"] = 3.into();
    let scaled = f.update(&scale_ref, &wanted).await.unwrap();
    assert_eq!(scaled["kind"], "Scale");
    assert_eq!(scaled["spec"]["replicas"], 3);
    let stored = f.get(&target);
    assert_eq!(stored["spec"]["replicas"], 3);
    assert_eq!(stored["metadata"]["generation"], 2);
    assert_eq!(stored["status"]["replicas"], 1);
    wanted["spec"]["replicas"] = (-1).into();
    wanted["metadata"]["resourceVersion"] = scaled["metadata"]["resourceVersion"].clone();
    let error = f.update(&scale_ref, &wanted).await.unwrap_err();
    assert_eq!(error.code, 422);
    assert!(error.message.contains("spec.replicas: Invalid value: -1"));

    let mut reselected = stored.clone();
    reselected["spec"]["selector"] = json!({"matchLabels": {"a": "b", "c": "d"}});
    reselected["spec"]["template"]["metadata"]["labels"] = json!({"a": "b", "c": "d"});
    let error = f.update(&target, &reselected).await.unwrap_err();
    assert!(
        error.message.contains("spec.selector: Invalid value")
            && error.message.contains("field is immutable"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn replication_controllers_scale_through_the_registry() {
    let f = fixture().await;
    let body = json!({
        "metadata": {"name": "rc"},
        "spec": {"template": {
            "metadata": {"labels": {"app": "web", "tier": "front"}},
            "spec": {"containers": [{"name": "c", "image": "i"}]},
        }},
    });
    let created = f.create(&CONTROLLERS, &body).await.unwrap();
    assert_eq!(created["spec"]["replicas"], 1);
    assert_eq!(
        created["spec"]["selector"],
        json!({"app": "web", "tier": "front"})
    );
    assert_eq!(
        created["metadata"]["labels"],
        json!({"app": "web", "tier": "front"})
    );
    assert_eq!(
        ReplicationController.cells(&created)[3..],
        [json!("c"), json!("i"), json!("app=web,tier=front")]
    );

    let target = ResourceRef::namespaced(CONTROLLERS.clone(), "default", "rc");
    let scale_ref = target.clone().subresource("scale");
    let mut scale = f.get(&scale_ref);
    assert_eq!(
        scale["status"],
        json!({"replicas": 0, "selector": "app=web,tier=front"})
    );
    scale["spec"]["replicas"] = 5.into();
    f.update(&scale_ref, &scale).await.unwrap();
    let stored = f.get(&target);
    assert_eq!(stored["spec"]["replicas"], 5);
    assert_eq!(stored["metadata"]["generation"], 2);

    let mut unselected = stored.clone();
    unselected["spec"]["selector"] = json!({"app": "other"});
    let error = f.update(&target, &unselected).await.unwrap_err();
    assert!(
        error
            .message
            .contains("`selector` does not match template `labels`"),
        "{}",
        error.message
    );
}
