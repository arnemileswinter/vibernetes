use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn pod(volumes: &Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "testpod", "namespace": "default"},
        "spec": {"volumes": volumes},
    })
}

fn ephemeral(name: &str) -> Value {
    json!({"name": name, "ephemeral": {"volumeClaimTemplate": {
        "metadata": {"labels": {"app": "test"}, "annotations": {"note": "kept"}},
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": "fast",
            "resources": {"requests": {"storage": "1Gi"}},
        },
    }}})
}

async fn claims(harness: &Harness) -> Vec<Value> {
    harness.list_as(&PERSISTENT_VOLUME_CLAIMS, "default").await
}

#[tokio::test(start_paused = true)]
async fn claims_are_created_for_ephemeral_volumes_only() {
    // (name, volumes, claims afterwards)
    let cases = [
        ("no ephemeral volumes", json!([]), vec![]),
        (
            "other volume kinds",
            json!([{"name": "scratch", "emptyDir": {}}]),
            vec![],
        ),
        (
            "create mismatched PVC",
            json!([ephemeral("ephemeral")]),
            vec!["testpod-ephemeral"],
        ),
        (
            "two volumes",
            json!([ephemeral("a"), {"name": "scratch", "emptyDir": {}}, ephemeral("b")]),
            vec!["testpod-a", "testpod-b"],
        ),
    ];
    for (name, volumes, expected) in cases {
        let mut harness = Harness::new();
        harness.start(EphemeralVolumeController::new(&harness.ctx));
        let created = harness.create(&PODS, "default", &pod(&volumes)).await;
        harness.settle().await;
        let claims = claims(&harness).await;
        let names: Vec<&str> = claims
            .iter()
            .map(|c| c["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, expected, "{name}");
        for claim in &claims {
            assert_eq!(
                claim["metadata"]["ownerReferences"],
                json!([{
                    "apiVersion": "v1", "kind": "Pod", "name": "testpod",
                    "uid": &*created.meta.uid, "controller": true, "blockOwnerDeletion": true,
                }]),
                "{name}"
            );
            assert_eq!(
                claim["metadata"]["labels"],
                json!({"app": "test"}),
                "{name}"
            );
            assert_eq!(
                claim["metadata"]["annotations"],
                json!({"note": "kept"}),
                "{name}"
            );
            assert_eq!(claim["spec"]["storageClassName"], "fast", "{name}");
            assert_eq!(
                claim["spec"]["resources"]["requests"]["storage"], "1Gi",
                "{name}"
            );
        }
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_of_someone_else_is_reported_and_left_alone() {
    let mut harness = Harness::new();
    harness.start(EphemeralVolumeController::new(&harness.ctx));
    let foreign = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "testpod-ephemeral", "namespace": "default"},
        "spec": {},
    });
    harness
        .create(&PERSISTENT_VOLUME_CLAIMS, "default", &foreign)
        .await;
    harness.settle().await;
    harness
        .create(&PODS, "default", &pod(&json!([ephemeral("ephemeral")])))
        .await;
    harness.settle().await;
    let claims = claims(&harness).await;
    assert_eq!(claims.len(), 1);
    assert!(claims[0]["metadata"].get("ownerReferences").is_none());
    assert_eq!(
        harness.events().await[0],
        (
            "FailedBinding".to_owned(),
            "ephemeral volume ephemeral: PVC default/testpod-ephemeral was not created for pod \
             default/testpod (pod is not owner)"
                .to_owned()
        )
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_deleted_claim_is_created_again_and_a_deleted_pod_gets_none() {
    let mut harness = Harness::new();
    harness.start(EphemeralVolumeController::new(&harness.ctx));
    let mut held = pod(&json!([ephemeral("ephemeral")]));
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    harness.create(&PODS, "default", &held).await;
    harness.settle().await;
    harness
        .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "testpod-ephemeral")
        .await;
    harness.settle().await;
    assert_eq!(claims(&harness).await.len(), 1);

    harness.delete(&PODS, "default", "testpod").await;
    harness.settle().await;
    harness
        .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "testpod-ephemeral")
        .await;
    harness.settle().await;
    assert!(claims(&harness).await.is_empty());
    harness.stop().await;
}
