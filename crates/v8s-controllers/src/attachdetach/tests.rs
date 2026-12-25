use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

const DRIVER: &str = "example.com/csi";

/// Tells inputs apart; the real digest comes from the binary.
fn fake_sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in data.iter().enumerate() {
        out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*byte);
    }
    out
}

fn name_on(node: &str, volume: &str) -> String {
    attachment_name(fake_sha256, &format!("handle-{volume}"), DRIVER, node)
}

fn unique(volume: &str) -> String {
    unique_volume_name(DRIVER, &format!("handle-{volume}"))
}

async fn start() -> Harness {
    let mut harness = Harness::new();
    harness.start(AttachDetachController::new(&harness.ctx, fake_sha256));
    harness
}

async fn node(harness: &Harness, name: &str, ready: bool) {
    let node = json!({
        "apiVersion": "v1", "kind": "Node",
        "metadata": {"name": name, "annotations": {MANAGED: "true"}},
        "status": {"conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}]},
    });
    harness.create(&NODES, "", &node).await;
}

/// A CSI volume bound to a claim of the same name.
async fn volume(harness: &Harness, name: &str, access_modes: &[&str]) {
    let volume = json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name},
        "spec": {
            "accessModes": access_modes,
            "csi": {"driver": DRIVER, "volumeHandle": format!("handle-{name}")},
        },
    });
    harness.create(&PERSISTENT_VOLUMES, "", &volume).await;
    let claim = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"volumeName": name},
        "status": {"phase": "Bound"},
    });
    harness
        .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim)
        .await;
}

async fn pod(harness: &Harness, name: &str, node: &str, claim: &str) {
    let pod = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {
            "nodeName": node,
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}],
        },
        "status": {"phase": "Running"},
    });
    harness.create(&PODS, "default", &pod).await;
}

async fn attachments(harness: &Harness) -> Vec<String> {
    let mut names: Vec<String> = harness
        .list(&VOLUME_ATTACHMENTS, "")
        .await
        .iter()
        .map(|object| object.meta.name.to_string())
        .collect();
    names.sort_unstable();
    names
}

/// What the external attacher does.
async fn mark_attached(harness: &Harness, attachment: &str) {
    harness
        .patch(
            &VOLUME_ATTACHMENTS,
            "",
            attachment,
            &json!({"status": {"attached": true}}),
        )
        .await;
}

async fn node_status(harness: &Harness, node: &str, status: &Value) {
    harness
        .patch(&NODES, "", node, &json!({"status": status}))
        .await;
}

async fn reported(harness: &Harness, node: &str) -> Value {
    let node: Value = harness.get(&NODES, "", node).await;
    node["status"]["volumesAttached"].clone()
}

/// One pod using volume `pv` on node `n1`, attached and in use.
async fn attached_and_mounted(ready: bool) -> Harness {
    let harness = start().await;
    node(&harness, "n1", ready).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    mark_attached(&harness, &name_on("n1", "pv")).await;
    node_status(&harness, "n1", &json!({"volumesInUse": [unique("pv")]})).await;
    harness.settle().await;
    harness
}

#[tokio::test(start_paused = true)]
async fn nothing_happens_without_pods() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    assert!(reported(&harness, "n1").await.is_null());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_used_volume_is_attached_and_reported_once_the_attacher_is_done() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;

    let name = name_on("n1", "pv");
    let attachment: Value = harness.get(&VOLUME_ATTACHMENTS, "", &name).await;
    assert_eq!(
        attachment["spec"],
        json!({
            "attacher": DRIVER,
            "nodeName": "n1",
            "source": {"persistentVolumeName": "pv"},
        })
    );
    assert!(reported(&harness, "n1").await.is_null());

    mark_attached(&harness, &name).await;
    harness.settle().await;
    assert_eq!(
        reported(&harness, "n1").await,
        json!([{"name": unique("pv"), "devicePath": ""}])
    );
    assert_eq!(
        harness.events().await,
        [(
            "SuccessfulAttachVolume".to_owned(),
            "AttachVolume.Attach succeeded for volume \"pv\" ".to_owned()
        )]
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn volumes_that_need_no_attaching_get_no_attachment() {
    // (name, node managed, attachRequired of the driver, claim phase, pod phase)
    let cases = [
        ("node not managed", false, None, "Bound", "Running"),
        (
            "driver without attach",
            true,
            Some(false),
            "Bound",
            "Running",
        ),
        ("claim not bound", true, None, "Pending", "Running"),
        ("pod finished", true, None, "Bound", "Succeeded"),
    ];
    for (name, managed, attach_required, claim_phase, pod_phase) in cases {
        let harness = start().await;
        node(&harness, "n1", true).await;
        if !managed {
            let patch = json!({"metadata": {"annotations": {MANAGED: null}}});
            harness.patch(&NODES, "", "n1", &patch).await;
        }
        if let Some(required) = attach_required {
            let driver = json!({
                "apiVersion": "storage.k8s.io/v1", "kind": "CSIDriver",
                "metadata": {"name": DRIVER},
                "spec": {"attachRequired": required},
            });
            harness.create(&CSI_DRIVERS, "", &driver).await;
        }
        volume(&harness, "pv", &["ReadWriteOnce"]).await;
        let patch = json!({"status": {"phase": claim_phase}});
        harness
            .patch(&PERSISTENT_VOLUME_CLAIMS, "default", "pv", &patch)
            .await;
        harness.settle().await;
        pod(&harness, "p1", "n1", "pv").await;
        let patch = json!({"status": {"phase": pod_phase}});
        harness.patch(&PODS, "default", "p1", &patch).await;
        harness.settle().await;
        if pod_phase == "Running" {
            assert!(attachments(&harness).await.is_empty(), "{name}");
        } else {
            // Attached while it ran, detached now that it is over.
            harness.settle().await;
            assert!(attachments(&harness).await.is_empty(), "{name}");
        }
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_bound_later_is_attached_then() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    let pending = json!({"status": {"phase": "Pending"}});
    harness
        .patch(&PERSISTENT_VOLUME_CLAIMS, "default", "pv", &pending)
        .await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    let bound = json!({"status": {"phase": "Bound"}});
    harness
        .patch(&PERSISTENT_VOLUME_CLAIMS, "default", "pv", &bound)
        .await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_unmounted_volume_is_detached_when_its_pod_goes() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    mark_attached(&harness, &name_on("n1", "pv")).await;
    harness.settle().await;

    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    assert!(reported(&harness, "n1").await.is_null());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_mounted_volume_stays_attached_until_the_node_lets_go() {
    let harness = attached_and_mounted(true).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    assert_eq!(
        reported(&harness, "n1").await,
        json!([{"name": unique("pv"), "devicePath": ""}])
    );

    // A ready node is never forced, however long it takes.
    harness
        .advance(MAX_WAIT_FOR_UNMOUNT + Duration::from_secs(60))
        .await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);

    node_status(&harness, "n1", &json!({"volumesInUse": null})).await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    assert!(reported(&harness, "n1").await.is_null());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_mounted_volume_on_an_unready_node_is_detached_after_the_wait() {
    let harness = attached_and_mounted(false).await;
    harness.delete(&PODS, "default", "p1").await;
    harness
        .advance(MAX_WAIT_FOR_UNMOUNT - Duration::from_secs(30))
        .await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    harness.advance(Duration::from_secs(60)).await;
    assert!(attachments(&harness).await.is_empty());
    assert!(reported(&harness, "n1").await.is_null());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_out_of_service_loses_its_volumes_at_once() {
    let harness = attached_and_mounted(false).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    let taint = json!({"spec": {"taints": [{"key": OUT_OF_SERVICE, "effect": "NoExecute"}]}});
    harness.patch(&NODES, "", "n1", &taint).await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_returns_keeps_the_volume_attached() {
    let harness = attached_and_mounted(false).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.advance(Duration::from_secs(120)).await;
    pod(&harness, "p2", "n1", "pv").await;
    harness
        .advance(MAX_WAIT_FOR_UNMOUNT + Duration::from_secs(60))
        .await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn volumes_of_a_deleted_node_are_detached() {
    let harness = attached_and_mounted(true).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.delete(&NODES, "", "n1").await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_exclusive_volume_goes_to_one_node_at_a_time() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    node(&harness, "n2", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    pod(&harness, "p2", "n2", "pv").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, [name_on("n1", "pv")]);
    assert_eq!(
        harness.events().await,
        [(
            "FailedAttachVolume".to_owned(),
            "Multi-Attach error for volume \"pv\" Volume is already used by pod(s) p1".to_owned()
        )]
    );

    // Once the first node lets go, the second gets it.
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, [name_on("n2", "pv")]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_exclusive_volume_held_by_no_pod_is_reported_as_such() {
    let harness = attached_and_mounted(true).await;
    node(&harness, "n2", true).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    pod(&harness, "p2", "n2", "pv").await;
    harness.settle().await;
    let events = harness.events().await;
    assert_eq!(
        events.last().unwrap().1,
        "Multi-Attach error for volume \"pv\" Volume is already exclusively attached to one \
         node and can't be attached to another"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn shared_volumes_attach_to_several_nodes() {
    for modes in [
        &["ReadWriteMany"][..],
        &["ReadOnlyMany", "ReadWriteOnce"],
        &[],
    ] {
        let harness = start().await;
        node(&harness, "n1", true).await;
        node(&harness, "n2", true).await;
        volume(&harness, "pv", modes).await;
        pod(&harness, "p1", "n1", "pv").await;
        pod(&harness, "p2", "n2", "pv").await;
        harness.settle().await;
        let mut expected = [name_on("n1", "pv"), name_on("n2", "pv")];
        expected.sort_unstable();
        assert_eq!(attachments(&harness).await, expected, "{modes:?}");
        harness.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn two_pods_share_one_attachment_until_the_last_goes() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    pod(&harness, "p2", "n1", "pv").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await.len(), 1);
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await.len(), 1);
    harness.delete(&PODS, "default", "p2").await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_attach_error_is_passed_on_to_the_pod() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    let failed = json!({"status": {"attached": false, "attachError": {"message": "no such disk"}}});
    harness
        .patch(&VOLUME_ATTACHMENTS, "", &name_on("n1", "pv"), &failed)
        .await;
    harness.settle().await;
    assert_eq!(
        harness.events().await,
        [(
            "FailedAttachVolume".to_owned(),
            "AttachVolume.Attach failed for volume \"pv\" : no such disk".to_owned()
        )]
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_detach_error_is_reported_until_the_volume_is_detached() {
    let mut harness = Harness::new();
    let controller = AttachDetachController::new(&harness.ctx, fake_sha256);
    harness.start(controller.clone());
    node(&harness, "n1", true).await;
    volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    let name = name_on("n1", "pv");
    let held = json!({"metadata": {"finalizers": ["external-attacher/example-com-csi"]}});
    harness.patch(&VOLUME_ATTACHMENTS, "", &name, &held).await;
    mark_attached(&harness, &name).await;
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    controller.sync_node("n1").await.unwrap();

    let failed = json!({"status": {"detachError": {"message": "disk is busy"}}});
    harness.patch(&VOLUME_ATTACHMENTS, "", &name, &failed).await;
    harness.settle().await;
    let error = controller.sync_node("n1").await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "detaching volume pv from node n1 failed: disk is busy"
    );

    let released = json!({"metadata": {"finalizers": null}});
    harness
        .patch(&VOLUME_ATTACHMENTS, "", &name, &released)
        .await;
    harness.settle().await;
    assert!(attachments(&harness).await.is_empty());
    controller.sync_node("n1").await.unwrap();
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn attachments_of_others_are_left_alone() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    let foreign = json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
        "metadata": {"name": "by-hand"},
        "spec": {"attacher": DRIVER, "nodeName": "n1", "source": {"persistentVolumeName": "pv"}},
    });
    harness.create(&VOLUME_ATTACHMENTS, "", &foreign).await;
    harness.settle().await;
    assert_eq!(attachments(&harness).await, ["by-hand"]);
    harness.stop().await;
}

const DISK: &str = "kubernetes.io/iscsi/192.0.2.7:iqn.2024-01.example:disks:1";

/// A claim bound to an iSCSI volume of the same name.
async fn iscsi_volume(harness: &Harness, name: &str, access_modes: &[&str]) {
    volume(harness, name, access_modes).await;
    let source = json!({"spec": {"csi": null, "iscsi": {
        "targetPortal": "192.0.2.7", "iqn": "iqn.2024-01.example:disks", "lun": 1}}});
    harness.patch(&PERSISTENT_VOLUMES, "", name, &source).await;
}

fn granted() -> Value {
    json!([{"name": DISK, "devicePath": ""}])
}

#[tokio::test(start_paused = true)]
async fn a_disk_of_a_storage_network_goes_to_one_node_at_a_time() {
    let harness = start().await;
    node(&harness, "n1", true).await;
    node(&harness, "n2", true).await;
    iscsi_volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    assert_eq!(reported(&harness, "n1").await, granted());
    assert!(attachments(&harness).await.is_empty());

    node_status(&harness, "n1", &json!({"volumesInUse": [DISK]})).await;
    pod(&harness, "p2", "n2", "pv").await;
    harness.settle().await;
    assert!(reported(&harness, "n2").await.is_null());
    let messages: Vec<String> = harness
        .events()
        .await
        .into_iter()
        .map(|(_, message)| message)
        .collect();
    let refused = "Multi-Attach error for volume \"pv\" Volume is already used by pod(s) p1";
    assert!(messages.iter().any(|m| m == refused), "{messages:?}");

    // The pod is gone, its mount is not.
    harness.delete(&PODS, "default", "p1").await;
    harness.settle().await;
    assert_eq!(reported(&harness, "n1").await, granted());
    assert!(reported(&harness, "n2").await.is_null());

    node_status(&harness, "n1", &json!({"volumesInUse": null})).await;
    harness.settle().await;
    assert!(reported(&harness, "n1").await.is_null());
    assert_eq!(reported(&harness, "n2").await, granted());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_keeps_its_disks_when_the_controller_starts_again() {
    let mut harness = Harness::new();
    for name in ["n1", "n2"] {
        node(&harness, name, true).await;
    }
    let status = json!({"volumesInUse": [DISK], "volumesAttached": granted()});
    node_status(&harness, "n1", &status).await;
    iscsi_volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p2", "n2", "pv").await;
    harness.start(AttachDetachController::new(&harness.ctx, fake_sha256));
    harness.settle().await;
    assert_eq!(reported(&harness, "n1").await, granted());
    assert!(reported(&harness, "n2").await.is_null());

    // A node that does not exist any more uses nothing.
    harness.delete(&NODES, "", "n1").await;
    harness.settle().await;
    assert_eq!(reported(&harness, "n2").await, granted());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_unready_node_loses_a_disk_after_the_wait() {
    let harness = start().await;
    node(&harness, "n1", false).await;
    iscsi_volume(&harness, "pv", &["ReadWriteOnce"]).await;
    pod(&harness, "p1", "n1", "pv").await;
    harness.settle().await;
    node_status(&harness, "n1", &json!({"volumesInUse": [DISK]})).await;
    harness.settle().await;
    harness.delete(&PODS, "default", "p1").await;
    harness
        .advance(MAX_WAIT_FOR_UNMOUNT - Duration::from_secs(30))
        .await;
    assert_eq!(reported(&harness, "n1").await, granted());
    harness.advance(Duration::from_secs(60)).await;
    assert!(reported(&harness, "n1").await.is_null());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn disks_that_are_shared_or_named_by_the_pod_go_to_every_node() {
    let harness = start().await;
    let source = json!({"targetPortal": "192.0.2.7", "iqn": "iqn.2024-01.example:disks", "lun": 1});
    iscsi_volume(&harness, "pv", &["ReadOnlyMany"]).await;
    for name in ["n1", "n2"] {
        node(&harness, name, true).await;
        pod(&harness, name, name, "pv").await;
    }
    for name in ["n3", "n4"] {
        node(&harness, name, true).await;
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"nodeName": name, "volumes": [{"name": "data", "iscsi": source}]},
            "status": {"phase": "Running"},
        });
        harness.create(&PODS, "default", &pod).await;
    }
    harness.settle().await;
    for name in ["n1", "n2", "n3", "n4"] {
        assert_eq!(reported(&harness, name).await, granted(), "{name}");
    }
    harness.stop().await;
}

#[test]
fn disks_have_the_names_nodes_give_them() {
    let fc = |source: Value| {
        let fc: Fc = serde_json::from_value(source).unwrap();
        disk_name(None, Some(&fc))
    };
    assert_eq!(
        fc(json!({"targetWWNs": ["50060e80", "50060e81"], "lun": 2})).unwrap(),
        "kubernetes.io/fc/[50060e80 50060e81]:2"
    );
    assert_eq!(
        fc(json!({"wwids": ["3600 508b"]})).unwrap(),
        "kubernetes.io/fc/[3600 508b]"
    );
    assert_eq!(fc(json!({"targetWWNs": ["50060e80"]})), None);
}

#[test]
fn names_follow_the_csi_convention() {
    assert_eq!(unique_volume_name("d", "h"), "kubernetes.io/csi/d^h");
    let name = attachment_name(
        |data| {
            assert_eq!(data, b"handledrivernode");
            [0xab; 32]
        },
        "handle",
        "driver",
        "node",
    );
    assert_eq!(name, format!("csi-{}", "ab".repeat(32)));
}
