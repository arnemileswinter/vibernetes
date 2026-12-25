use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn claim(phase: &str, finalizer: bool) -> Value {
    let finalizers: &[&str] = if finalizer { &[FINALIZER] } else { &[] };
    json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "pvc", "namespace": "default", "finalizers": finalizers},
        "spec": {},
        "status": {"phase": phase},
    })
}

fn pod(name: &str, claim: &str, node: &str, phase: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {
            "nodeName": node,
            "volumes": [
                {"name": "scratch", "emptyDir": {}},
                {"name": "data", "persistentVolumeClaim": {"claimName": claim}},
            ],
        },
        "status": {"phase": phase},
    })
}

/// The claim's finalizers and the status of its `Unused` condition; `None` once it is gone.
async fn state(harness: &Harness) -> Option<(bool, Option<String>)> {
    let object = harness
        .try_get(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc")
        .await?;
    let value: Value = object.decode().unwrap();
    let unused = unused_condition(&value).map(|c| c["status"].as_str().unwrap().to_owned());
    Some((has_finalizer(&object), unused))
}

#[tokio::test(start_paused = true)]
async fn protection_table() {
    // (name, phase, deleted, pods as (claim, node, phase), finalizer kept or claim gone,
    // Unused condition)
    type Pods = &'static [(&'static str, &'static str, &'static str)];
    type Case = (
        &'static str,
        &'static str,
        bool,
        Pods,
        Option<bool>,
        Option<&'static str>,
    );
    let cases: [Case; 13] = [
        (
            "PVC without finalizer -> finalizer is added",
            "Pending",
            false,
            &[],
            Some(true),
            None,
        ),
        (
            "deleted PVC with finalizer, no pods -> finalizer is removed",
            "Pending",
            true,
            &[],
            None,
            None,
        ),
        (
            "deleted PVC with finalizer + pod with the PVC exists -> finalizer is not removed",
            "Pending",
            true,
            &[("pvc", "node", "Running")],
            Some(true),
            None,
        ),
        (
            "deleted PVC with finalizer + pod with unrelated PVC and EmptyDir exists -> \
             finalizer is removed",
            "Pending",
            true,
            &[("other", "node", "Running")],
            None,
            None,
        ),
        (
            "deleted PVC with finalizer + pod with the PVC finished but is not deleted -> \
             finalizer is not removed",
            "Pending",
            true,
            &[("pvc", "node", "Succeeded")],
            Some(true),
            None,
        ),
        (
            "deleted PVC with finalizer + unscheduled pod -> finalizer is removed",
            "Pending",
            true,
            &[("pvc", "", "Pending")],
            None,
            None,
        ),
        (
            "unused bound PVC with no pods -> Unused=True condition set",
            "Bound",
            false,
            &[],
            Some(true),
            Some("True"),
        ),
        (
            "bound PVC in use by running pod -> Unused=False",
            "Bound",
            false,
            &[("pvc", "node", "Running")],
            Some(true),
            Some("False"),
        ),
        (
            "unscheduled pending pod references bound PVC -> Unused=False",
            "Bound",
            false,
            &[("pvc", "", "Pending")],
            Some(true),
            Some("False"),
        ),
        (
            "terminated (Succeeded) pod does not count as using bound PVC -> Unused=True",
            "Bound",
            false,
            &[("pvc", "node", "Succeeded")],
            Some(true),
            Some("True"),
        ),
        (
            "terminated (Failed) pod does not count as using bound PVC -> Unused=True",
            "Bound",
            false,
            &[("pvc", "node", "Failed")],
            Some(true),
            Some("True"),
        ),
        (
            "one of two pods finished, remaining pod keeps bound PVC in use -> Unused=False",
            "Bound",
            false,
            &[("pvc", "node", "Succeeded"), ("pvc", "node", "Running")],
            Some(true),
            Some("False"),
        ),
        (
            "deleting bound PVC used by a pod -> condition not set, finalizer kept",
            "Bound",
            true,
            &[("pvc", "node", "Running")],
            Some(true),
            None,
        ),
    ];
    for (name, phase, deleted, pods, finalizer, unused) in cases {
        let mut harness = Harness::new();
        harness.start(PvcProtectionController::new(&harness.ctx));
        for (at, (claim, node, phase)) in pods.iter().enumerate() {
            let pod = pod(&format!("pod-{at}"), claim, node, phase);
            harness.create(&PODS, "default", &pod).await;
        }
        harness.settle().await;
        harness
            .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim(phase, deleted))
            .await;
        if deleted {
            harness
                .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc")
                .await;
        }
        harness.settle().await;
        let expected = finalizer.map(|kept| (kept, unused.map(str::to_owned)));
        assert_eq!(state(&harness).await, expected, "{name}");
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn pod_events_release_and_mark_claims() {
    let mut harness = Harness::new();
    harness.start(PvcProtectionController::new(&harness.ctx));
    harness
        .create(&PODS, "default", &pod("user", "pvc", "node", "Running"))
        .await;
    harness
        .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim("Bound", false))
        .await;
    harness.settle().await;
    assert_eq!(state(&harness).await, Some((true, Some("False".into()))));

    // The pod finishes: the claim is unused but a deleted claim would still be held.
    harness
        .patch(
            &PODS,
            "default",
            "user",
            &json!({"status": {"phase": "Succeeded"}}),
        )
        .await;
    harness.settle().await;
    assert_eq!(state(&harness).await, Some((true, Some("True".into()))));

    harness
        .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "pvc")
        .await;
    harness.settle().await;
    assert_eq!(state(&harness).await, Some((true, Some("True".into()))));

    harness.delete(&PODS, "default", "user").await;
    harness.settle().await;
    assert_eq!(state(&harness).await, None);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_ephemeral_claim_is_used_only_by_its_owner() {
    let mut harness = Harness::new();
    harness.start(PvcProtectionController::new(&harness.ctx));
    let owner = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "app", "namespace": "default"},
        "spec": {"nodeName": "node", "volumes": [{"name": "data", "ephemeral": {}}]},
        "status": {"phase": "Running"},
    });
    let created = harness.create(&PODS, "default", &owner).await;
    for (name, uid) in [("owned", &*created.meta.uid), ("foreign", "someone-else")] {
        let mut claim = claim("Pending", true);
        claim["metadata"]["name"] = "app-data".into();
        claim["metadata"]["ownerReferences"] = json!([{
            "apiVersion": "v1", "kind": "Pod", "name": "app", "uid": uid, "controller": true,
        }]);
        harness
            .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim)
            .await;
        harness
            .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "app-data")
            .await;
        harness.settle().await;
        let left = harness
            .try_get(&PERSISTENT_VOLUME_CLAIMS, "default", "app-data")
            .await;
        assert_eq!(left.is_some(), name == "owned", "{name}");
        if left.is_some() {
            harness
                .patch(
                    &PERSISTENT_VOLUME_CLAIMS,
                    "default",
                    "app-data",
                    &json!({"metadata": {"finalizers": null}}),
                )
                .await;
            harness.settle().await;
        }
    }
    harness.stop().await;
}
