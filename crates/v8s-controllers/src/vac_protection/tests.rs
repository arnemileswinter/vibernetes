use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn class(finalizers: &[&str]) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttributesClass",
        "metadata": {"name": "gold", "finalizers": finalizers},
        "driverName": "example.com/csi",
    })
}

fn volume(spec_class: &str, current_class: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pv"},
        "spec": {"capacity": {"storage": "1Gi"}, "volumeAttributesClassName": spec_class},
        "status": {"currentVolumeAttributesClassName": current_class},
    })
}

fn claim(spec_class: &str, current_class: &str, target_class: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "pvc", "namespace": "default"},
        "spec": {"volumeAttributesClassName": spec_class},
        "status": {
            "currentVolumeAttributesClassName": current_class,
            "modifyVolumeStatus": {
                "status": "InProgress",
                "targetVolumeAttributesClassName": target_class,
            },
        },
    })
}

async fn finalizers(harness: &Harness) -> Option<Vec<String>> {
    let class = harness
        .try_get(&VOLUME_ATTRIBUTES_CLASSES, "", "gold")
        .await?;
    Some(
        class
            .meta
            .finalizers
            .iter()
            .map(ToString::to_string)
            .collect(),
    )
}

async fn start() -> Harness {
    let mut harness = Harness::new();
    harness.start(VacProtectionController::new(&harness.ctx));
    harness
}

#[tokio::test(start_paused = true)]
async fn a_class_gets_the_finalizer_and_goes_when_deleted_unused() {
    let harness = start().await;
    harness
        .create(&VOLUME_ATTRIBUTES_CLASSES, "", &class(&[]))
        .await;
    harness.settle().await;
    assert_eq!(finalizers(&harness).await.unwrap(), [FINALIZER]);

    harness.delete(&VOLUME_ATTRIBUTES_CLASSES, "", "gold").await;
    harness.settle().await;
    assert_eq!(finalizers(&harness).await, None);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_class_named_by_a_volume_or_a_claim_stays_until_it_is_let_go() {
    // (name, volume, claim)
    let cases = [
        ("volume spec", Some(volume("gold", "")), None),
        ("volume status", Some(volume("", "gold")), None),
        ("claim spec", None, Some(claim("gold", "", ""))),
        ("claim status", None, Some(claim("", "gold", ""))),
        ("claim target", None, Some(claim("", "", "gold"))),
    ];
    for (name, volume, claim) in cases {
        let harness = start().await;
        harness
            .create(
                &VOLUME_ATTRIBUTES_CLASSES,
                "",
                &class(&[FINALIZER, "example.com/other"]),
            )
            .await;
        if let Some(volume) = &volume {
            harness.create(&PERSISTENT_VOLUMES, "", volume).await;
        }
        if let Some(claim) = &claim {
            harness
                .create(&PERSISTENT_VOLUME_CLAIMS, "default", claim)
                .await;
        }
        harness.settle().await;
        harness.delete(&VOLUME_ATTRIBUTES_CLASSES, "", "gold").await;
        harness.settle().await;
        assert_eq!(
            finalizers(&harness).await.unwrap(),
            [FINALIZER, "example.com/other"],
            "{name}"
        );

        if volume.is_some() {
            harness.delete(&PERSISTENT_VOLUMES, "", "pv").await;
        }
        if claim.is_some() {
            harness
                .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc")
                .await;
        }
        harness.settle().await;
        assert_eq!(
            finalizers(&harness).await.unwrap(),
            ["example.com/other"],
            "{name}"
        );
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_that_moves_to_another_class_frees_the_old_one() {
    let harness = start().await;
    harness
        .create(&VOLUME_ATTRIBUTES_CLASSES, "", &class(&[FINALIZER]))
        .await;
    harness
        .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim("gold", "", ""))
        .await;
    harness.settle().await;
    harness.delete(&VOLUME_ATTRIBUTES_CLASSES, "", "gold").await;
    harness.settle().await;
    assert!(finalizers(&harness).await.is_some());

    let moved = json!({"spec": {"volumeAttributesClassName": "silver"}});
    harness
        .patch(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc", &moved)
        .await;
    harness.settle().await;
    assert_eq!(finalizers(&harness).await, None);
    harness.stop().await;
}
