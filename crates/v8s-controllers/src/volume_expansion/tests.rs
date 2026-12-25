use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn claim(request: &str, capacity: &str, phase: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "pvc", "namespace": "default"},
        "spec": {"volumeName": "pv", "resources": {"requests": {"storage": request}}},
        "status": {"phase": phase, "capacity": {"storage": capacity}},
    })
}

async fn volume(harness: &Harness, claim_uid: &str, annotations: &Value) {
    let volume = json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pv", "annotations": annotations},
        "spec": {
            "capacity": {"storage": "1Gi"},
            "csi": {"driver": "example.com/csi", "volumeHandle": "h"},
            "claimRef": {"namespace": "default", "name": "pvc", "uid": claim_uid},
        },
    });
    harness.create(&PERSISTENT_VOLUMES, "", &volume).await;
}

#[tokio::test(start_paused = true)]
async fn expansion_table() {
    // (name, request, capacity, phase, volume bound to the claim, volume annotations, event)
    let cases = [
        ("no change", "1Gi", "1Gi", "Bound", true, json!({}), false),
        (
            "grown request",
            "2Gi",
            "1Gi",
            "Bound",
            true,
            json!({}),
            true,
        ),
        (
            "claim not bound",
            "2Gi",
            "1Gi",
            "Pending",
            true,
            json!({}),
            false,
        ),
        (
            "volume of another claim",
            "2Gi",
            "1Gi",
            "Bound",
            false,
            json!({}),
            false,
        ),
        (
            "resize left unfinished",
            "1Gi",
            "1Gi",
            "Bound",
            true,
            json!({PRE_RESIZE_CAPACITY: "1Gi"}),
            true,
        ),
    ];
    for (name, request, capacity, phase, bound, annotations, event) in cases {
        let mut harness = Harness::new();
        harness.start(VolumeExpansionController::new(&harness.ctx));
        let created = harness
            .create(
                &PERSISTENT_VOLUME_CLAIMS,
                "default",
                &claim(request, capacity, phase),
            )
            .await;
        let uid = if bound { &*created.meta.uid } else { "other" };
        volume(&harness, uid, &annotations).await;
        harness.advance(std::time::Duration::from_secs(2)).await;
        let expected: Vec<(String, String)> = event
            .then(|| {
                (
                    "ExternalExpanding".to_owned(),
                    "waiting for an external controller to expand this PVC".to_owned(),
                )
            })
            .into_iter()
            .collect();
        assert_eq!(harness.events().await, expected, "{name}");
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_that_grows_later_is_announced_once() {
    let mut harness = Harness::new();
    harness.start(VolumeExpansionController::new(&harness.ctx));
    let created = harness
        .create(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            &claim("1Gi", "1Gi", "Bound"),
        )
        .await;
    volume(&harness, &created.meta.uid, &json!({})).await;
    harness.settle().await;
    assert!(harness.events().await.is_empty());
    let grow = json!({"spec": {"resources": {"requests": {"storage": "3Gi"}}}});
    harness
        .patch(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc", &grow)
        .await;
    harness.settle().await;
    harness
        .patch(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            "pvc",
            &json!({"metadata": {"labels": {"a": "b"}}}),
        )
        .await;
    harness.settle().await;
    assert_eq!(harness.events().await.len(), 1);
    harness.stop().await;
}
