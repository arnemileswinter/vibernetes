//! Node volume limits, by the tables of upstream's `csi_test.go`. Volumes of in-tree
//! plugins are not counted: nothing migrates them to a CSI driver here.

use serde_json::{Value, json};
use v8s_scheduler::model::Pod;
use v8s_scheduler::plugins::node_volume_limits::{self, MAX_VOLUME_COUNT_EXCEEDED};
use v8s_scheduler::volumes::Resource;

use crate::support::{plain_node, pod, pod_in, storage, with_pods};

const EBS: &str = "ebs.csi.aws.com";
const GCE: &str = "pd.csi.storage.gke.io";
const CLASS: &str = "csi-sc";
const NODE: &str = "node-for-max-pd-test-1";

fn claim(namespace: &str, name: &str, spec: Value, owner: Option<&str>) -> (Resource, Value) {
    let mut claim = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    });
    if let Some(uid) = owner {
        claim["metadata"]["ownerReferences"] = json!([{
            "apiVersion": "v1", "kind": "Pod", "name": "abc", "uid": uid, "controller": true,
        }]);
    }
    (Resource::Claim, claim)
}

/// Four bound volumes per driver, a claim waiting to be provisioned (`csi-4`), one without
/// a class (`csi-5`) and one whose volume is missing (`csi-6`).
fn objects(drivers: &[&str]) -> Vec<(Resource, Value)> {
    let mut objects = Vec::new();
    for driver in drivers {
        for i in 0..4 {
            let name = format!("csi-{driver}-{i}");
            objects.push((
                Resource::Volume,
                json!({
                    "apiVersion": "v1", "kind": "PersistentVolume",
                    "metadata": {"name": name},
                    "spec": {"csi": {"driver": driver, "volumeHandle": name}},
                }),
            ));
            objects.push(claim("default", &name, json!({"volumeName": name}), None));
        }
    }
    objects.push(claim(
        "default",
        "csi-4",
        json!({"storageClassName": CLASS}),
        None,
    ));
    objects.push(claim("default", "csi-5", json!({}), None));
    objects.push(claim(
        "default",
        "csi-6",
        json!({"storageClassName": CLASS, "volumeName": "missing-in-action"}),
        None,
    ));
    objects.push((
        Resource::StorageClass,
        json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
            "metadata": {"name": CLASS}, "provisioner": drivers[0],
        }),
    ));
    objects
}

fn csi_node(drivers: &[&str], limit: Option<i64>) -> (Resource, Value) {
    let drivers: Vec<Value> = drivers
        .iter()
        .map(|driver| {
            let mut entry = json!({"name": driver, "nodeID": NODE});
            if let Some(limit) = limit {
                entry["allocatable"] = json!({"count": limit});
            }
            entry
        })
        .collect();
    (
        Resource::CsiNode,
        json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
            "metadata": {"name": NODE}, "spec": {"drivers": drivers},
        }),
    )
}

fn attachments(drivers: &[&str], count: usize) -> Vec<(Resource, Value)> {
    let mut attachments = Vec::new();
    for driver in drivers {
        for i in 0..count {
            attachments.push((
                Resource::Attachment,
                json!({
                    "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
                    "metadata": {"name": format!("va-{driver}-{i}")},
                    "spec": {
                        "nodeName": NODE, "attacher": driver,
                        "source": {"persistentVolumeName": format!("csi-{driver}-{i}")},
                    },
                }),
            ));
        }
    }
    attachments
}

fn mounting(name: &str, claims: &[&str]) -> Pod {
    let mut volumes = vec![
        json!({"name": "config", "configMap": {"name": "c"}}),
        json!({"name": "secret", "secret": {"secretName": "s"}}),
    ];
    for (i, claim) in claims.iter().enumerate() {
        volumes
            .push(json!({"name": format!("v{i}"), "persistentVolumeClaim": {"claimName": claim}}));
    }
    pod(name, json!({}), json!({"volumes": volumes}))
}

fn ephemeral(volumes: &[&str]) -> Pod {
    let volumes: Vec<Value> = volumes
        .iter()
        .map(|name| json!({"name": name, "ephemeral": {"volumeClaimTemplate": {}}}))
        .collect();
    pod_in("test", "abc", json!({}), json!({"volumes": volumes}))
}

fn owned(name: &str) -> (Resource, Value) {
    claim(
        "test",
        name,
        json!({"storageClassName": CLASS}),
        Some("test/abc"),
    )
}

enum Limit {
    Count(i64),
    None,
}

struct Case {
    name: &'static str,
    new: Pod,
    existing: Vec<Pod>,
    extra: Vec<(Resource, Value)>,
    drivers: &'static [&'static str],
    limit: Limit,
    attached: usize,
    /// Whether no node can take the pod, and why this one cannot.
    want: Option<(bool, &'static str)>,
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table")]
fn csi_limits() {
    const EXCEEDED: Option<(bool, &str)> = Some((false, MAX_VOLUME_COUNT_EXCEEDED));
    let running = || mounting("running", &["csi-ebs.csi.aws.com-3"]);
    let pending = || mounting("pending", &["csi-4"]);
    let pending_too = || mounting("pending-too", &["csi-4"]);
    let missing_volume = || mounting("missing-pv", &["csi-6"]);
    let no_class = || mounting("no-sc", &["csi-5"]);
    let gce_two = || {
        mounting(
            "gce-two",
            &["csi-pd.csi.storage.gke.io-1", "csi-pd.csi.storage.gke.io-2"],
        )
    };
    let ebs_one = || mounting("ebs-one", &["csi-ebs.csi.aws.com-0"]);
    let ebs_two = || {
        mounting(
            "ebs-two",
            &["csi-ebs.csi.aws.com-1", "csi-ebs.csi.aws.com-2"],
        )
    };
    let base = || Case {
        name: "",
        new: ebs_one(),
        existing: vec![],
        extra: vec![],
        drivers: &[EBS],
        limit: Limit::Count(2),
        attached: 0,
        want: None,
    };
    let cases = vec![
        Case {
            name: "should count VolumeAttachments towards volume limit when no pods exist",
            attached: 2,
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "should schedule pod when VolumeAttachments count does not exceed limit",
            attached: 1,
            ..base()
        },
        Case {
            name: "fits when node volume limit >= new pods CSI volume",
            existing: vec![running(), ebs_two()],
            limit: Limit::Count(4),
            ..base()
        },
        Case {
            name: "doesn't when node volume limit <= pods CSI volume",
            existing: vec![running(), ebs_two()],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "should when driver does not support volume limits",
            existing: vec![running(), ebs_two()],
            limit: Limit::None,
            ..base()
        },
        Case {
            name: "count pending PVCs towards volume limit <= pods CSI volume",
            existing: vec![pending(), ebs_two()],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "count multiple pending pvcs towards volume limit >= pods CSI volume",
            existing: vec![pending(), pending_too(), ebs_two()],
            limit: Limit::Count(4),
            ..base()
        },
        Case {
            name: "should count PVCs with invalid PV name but valid SC",
            existing: vec![missing_volume(), ebs_two()],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "don't count pvcs with missing SC towards volume limit",
            existing: vec![running(), no_class()],
            ..base()
        },
        Case {
            name: "count pvcs with the same type towards volume limit",
            existing: vec![gce_two(), ebs_two()],
            drivers: &[EBS, GCE],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "don't count pvcs with different type towards volume limit",
            new: gce_two(),
            existing: vec![ebs_two(), running()],
            drivers: &[EBS, GCE],
            ..base()
        },
        Case {
            name: "ephemeral volume missing",
            new: ephemeral(&["xyz"]),
            limit: Limit::None,
            want: Some((
                true,
                "looking up PVC test/abc-xyz: persistentvolumeclaim \"abc-xyz\" not found",
            )),
            ..base()
        },
        Case {
            name: "ephemeral volume not owned",
            new: ephemeral(&["xyz"]),
            extra: vec![claim(
                "test",
                "abc-xyz",
                json!({"storageClassName": CLASS}),
                None,
            )],
            limit: Limit::None,
            want: Some((
                true,
                "PVC test/abc-xyz was not created for pod test/abc (pod is not owner)",
            )),
            ..base()
        },
        Case {
            name: "ephemeral volume unbound",
            new: ephemeral(&["xyz"]),
            extra: vec![owned("abc-xyz")],
            limit: Limit::None,
            ..base()
        },
        Case {
            name: "ephemeral doesn't when node volume limit <= pods CSI volume",
            new: ephemeral(&["xyz"]),
            extra: vec![owned("abc-xyz")],
            existing: vec![running(), ebs_two()],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "ephemeral doesn't when node volume limit <= pods ephemeral CSI volume",
            extra: vec![owned("abc-x"), owned("abc-y")],
            existing: vec![running(), ephemeral(&["x", "y"])],
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "persistent doesn't when node volume limit <= pods ephemeral CSI volume + persistent volume",
            extra: vec![owned("abc-xyz")],
            existing: vec![running(), ephemeral(&["xyz"]), ebs_two()],
            limit: Limit::Count(3),
            want: EXCEEDED,
            ..base()
        },
        Case {
            name: "persistent okay when node volume limit > pods ephemeral CSI volume + persistent volume",
            extra: vec![owned("abc-xyz")],
            existing: vec![running(), ephemeral(&["xyz"]), ebs_two()],
            limit: Limit::Count(5),
            ..base()
        },
        Case {
            name: "skip Filter when the pod only uses secrets and configmaps",
            new: mounting("plain", &[]),
            ..base()
        },
        Case {
            name: "don't skip Filter when the pod has pvcs",
            ..base()
        },
    ];
    for case in cases {
        let mut all = objects(case.drivers);
        all.extend(case.extra);
        all.extend(attachments(case.drivers, case.attached));
        all.push(csi_node(
            case.drivers,
            match case.limit {
                Limit::Count(count) => Some(count),
                Limit::None => None,
            },
        ));
        let existing: Vec<&Pod> = case.existing.iter().collect();
        let node = with_pods(plain_node(NODE, json!({})), &existing);
        let got = node_volume_limits::filter(&case.new.info, &node, &storage(&all))
            .err()
            .map(|rejection| (rejection.unresolvable, rejection.message()));
        let want = case
            .want
            .map(|(unresolvable, why)| (unresolvable, why.to_owned()));
        assert_eq!(got, want, "{}", case.name);
    }
}

#[test]
fn a_node_without_csi_node_has_no_limits() {
    let mut all = objects(&[EBS]);
    all.extend(attachments(&[EBS], 4));
    let node = plain_node(NODE, json!({}));
    let pod = mounting("ebs-one", &["csi-ebs.csi.aws.com-0"]);
    assert!(node_volume_limits::filter(&pod.info, &node, &storage(&all)).is_ok());
}

#[test]
fn a_driver_that_must_be_installed() {
    let driver = |prevent: bool| {
        (
            Resource::CsiDriver,
            json!({
                "apiVersion": "storage.k8s.io/v1", "kind": "CSIDriver",
                "metadata": {"name": EBS},
                "spec": {"preventPodSchedulingIfMissing": prevent},
            }),
        )
    };
    let not_installed = "ebs.csi.aws.com CSI driver is not installed on the node";
    // Name, drivers on the node, the driver object, why the pod does not fit.
    let cases: [(&str, &[&str], Option<bool>, Option<&str>); 4] = [
        (
            "allow scheduling when CSIDriver exists but PreventPodSchedulingIfMissing is not set",
            &[],
            Some(false),
            None,
        ),
        (
            "fail when driver not installed and PreventPodSchedulingIfMissing is true",
            &[],
            Some(true),
            Some(not_installed),
        ),
        ("driver installed within limit", &[EBS], Some(true), None),
        (
            "allow scheduling when CSIDriver object missing",
            &[],
            None,
            None,
        ),
    ];
    let pod = mounting("ebs-one", &["csi-ebs.csi.aws.com-0"]);
    for (name, installed, prevent, want) in cases {
        let mut all = objects(&[EBS]);
        all.push(csi_node(installed, Some(2)));
        all.extend(prevent.map(driver));
        let node = plain_node(NODE, json!({}));
        let got = node_volume_limits::filter(&pod.info, &node, &storage(&all))
            .err()
            .map(|rejection| {
                assert!(!rejection.unresolvable);
                rejection.message()
            });
        assert_eq!(got.as_deref(), want, "{name}");
    }
}
