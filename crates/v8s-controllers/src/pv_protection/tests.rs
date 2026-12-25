use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn volume(finalizers: &[&str], phase: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "pv", "finalizers": finalizers},
        "spec": {"capacity": {"storage": "1Gi"}},
        "status": {"phase": phase},
    })
}

async fn finalizers(harness: &Harness) -> Option<Vec<String>> {
    let volume = harness.try_get(&PERSISTENT_VOLUMES, "", "pv").await?;
    Some(
        volume
            .meta
            .finalizers
            .iter()
            .map(ToString::to_string)
            .collect(),
    )
}

#[tokio::test(start_paused = true)]
async fn protection_table() {
    // (name, finalizers, phase, deleted, finalizers afterwards or gone)
    type Finalizers = &'static [&'static str];
    let cases: [(&str, Finalizers, &str, bool, Option<Finalizers>); 5] = [
        (
            "PV without finalizer -> finalizer is added",
            &[],
            "Available",
            false,
            Some(&[FINALIZER]),
        ),
        (
            "PV with finalizer -> no action",
            &[FINALIZER],
            "Available",
            false,
            Some(&[FINALIZER]),
        ),
        (
            "deleted PV with finalizer -> finalizer is removed",
            &[FINALIZER],
            "Released",
            true,
            None,
        ),
        (
            "deleted PV with finalizer + PV is bound -> finalizer is not removed",
            &[FINALIZER],
            "Bound",
            true,
            Some(&[FINALIZER]),
        ),
        (
            "deleted PV with a foreign finalizer -> only its own is removed",
            &["example.com/hold", FINALIZER],
            "Released",
            true,
            Some(&["example.com/hold"]),
        ),
    ];
    for (name, initial, phase, deleted, expected) in cases {
        let mut harness = Harness::new();
        harness.start(PvProtectionController::new(&harness.ctx));
        harness
            .create(&PERSISTENT_VOLUMES, "", &volume(initial, phase))
            .await;
        if deleted {
            // The finalizer is on the object before the controller can act.
            harness.delete(&PERSISTENT_VOLUMES, "", "pv").await;
        }
        harness.settle().await;
        let expected = expected.map(|f| f.iter().map(ToString::to_string).collect::<Vec<_>>());
        assert_eq!(finalizers(&harness).await, expected, "{name}");
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_bound_volume_is_released_once_unbound() {
    let mut harness = Harness::new();
    harness.start(PvProtectionController::new(&harness.ctx));
    harness
        .create(&PERSISTENT_VOLUMES, "", &volume(&[FINALIZER], "Bound"))
        .await;
    harness.delete(&PERSISTENT_VOLUMES, "", "pv").await;
    harness.settle().await;
    assert!(finalizers(&harness).await.is_some());
    harness
        .patch(
            &PERSISTENT_VOLUMES,
            "",
            "pv",
            &json!({"status": {"phase": "Released"}}),
        )
        .await;
    harness.settle().await;
    assert_eq!(finalizers(&harness).await, None);
    harness.stop().await;
}
