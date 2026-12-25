//! Volume zone, by the tables of upstream's `volume_zone_test.go`.

use serde_json::{Value, json};
use v8s_scheduler::plugins::volume_zone::{self, CONFLICT};
use v8s_scheduler::volumes::{Resource, Volumes};

use crate::support::{plain_node, pod, storage};

const BETA_ZONE: &str = "failure-domain.beta.kubernetes.io/zone";
const BETA_REGION: &str = "failure-domain.beta.kubernetes.io/region";
const ZONE: &str = "topology.kubernetes.io/zone";
const REGION: &str = "topology.kubernetes.io/region";

fn volume(name: &str, labels: Value) -> (Resource, Value) {
    (
        Resource::Volume,
        json!({
            "apiVersion": "v1", "kind": "PersistentVolume",
            "metadata": {"name": name, "labels": labels},
        }),
    )
}

fn claim(name: &str, spec: Value) -> (Resource, Value) {
    (
        Resource::Claim,
        json!({
            "apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": "default"},
            "spec": spec,
        }),
    )
}

fn bound(name: &str, volume: &str) -> (Resource, Value) {
    claim(name, json!({"volumeName": volume}))
}

/// Why the pod mounting `claim` does not fit a node with these labels; `Err` when it fits
/// no node at all.
fn verdict(
    claim: Option<&str>,
    labels: Value,
    volumes: &Volumes,
) -> Result<Option<String>, String> {
    let claims: Vec<Value> = claim
        .iter()
        .map(|claim| json!({"name": "v", "persistentVolumeClaim": {"claimName": claim}}))
        .collect();
    let pod = pod("pod_1", json!({}), json!({"volumes": claims}));
    let topologies = volume_zone::pre_filter(&pod.info, volumes).map_err(|rejection| {
        assert!(rejection.unresolvable);
        rejection.message()
    })?;
    Ok(
        volume_zone::filter(&topologies, &plain_node("host1", labels))
            .err()
            .map(|rejection| {
                assert!(rejection.unresolvable);
                rejection.message()
            }),
    )
}

#[test]
fn single_zone() {
    let volumes = storage(&[
        volume("Vol_1", json!({BETA_ZONE: "us-west1-a"})),
        volume(
            "Vol_2",
            json!({BETA_REGION: "us-west1", "uselessLabel": "none"}),
        ),
        volume("Vol_3", json!({BETA_REGION: "us-west1"})),
        volume("Vol_Stable_1", json!({ZONE: "us-west1-a"})),
        volume(
            "Vol_Stable_2",
            json!({REGION: "us-west1", "uselessLabel": "none"}),
        ),
        volume(
            "Vol_Stable_3",
            json!({ZONE: "us-west1-a", REGION: "us-west1-a"}),
        ),
        bound("PVC_1", "Vol_1"),
        bound("PVC_2", "Vol_2"),
        bound("PVC_3", "Vol_3"),
        bound("PVC_4", "Vol_not_exist"),
        bound("PVC_Stable_1", "Vol_Stable_1"),
        bound("PVC_Stable_2", "Vol_Stable_2"),
        bound("PVC_Stable_3", "Vol_Stable_3"),
    ]);
    let cases: Vec<(&str, Option<&str>, Value, bool)> = vec![
        (
            "pod without volume",
            None,
            json!({BETA_ZONE: "us-west1-a"}),
            true,
        ),
        ("node without labels", Some("PVC_1"), json!({}), true),
        (
            "beta zone label matched",
            Some("PVC_1"),
            json!({BETA_ZONE: "us-west1-a", "uselessLabel": "none"}),
            true,
        ),
        (
            "beta region label matched",
            Some("PVC_2"),
            json!({BETA_REGION: "us-west1", "uselessLabel": "none"}),
            true,
        ),
        (
            "beta region label doesn't match",
            Some("PVC_2"),
            json!({BETA_REGION: "no_us-west1", "uselessLabel": "none"}),
            false,
        ),
        (
            "beta zone label doesn't match",
            Some("PVC_1"),
            json!({BETA_ZONE: "no_us-west1-a", "uselessLabel": "none"}),
            false,
        ),
        (
            "zone label matched",
            Some("PVC_Stable_1"),
            json!({ZONE: "us-west1-a", "uselessLabel": "none"}),
            true,
        ),
        (
            "region label matched",
            Some("PVC_Stable_2"),
            json!({REGION: "us-west1", "uselessLabel": "none"}),
            true,
        ),
        (
            "region label doesn't match",
            Some("PVC_Stable_2"),
            json!({REGION: "no_us-west1", "uselessLabel": "none"}),
            false,
        ),
        (
            "zone label doesn't match",
            Some("PVC_Stable_1"),
            json!({ZONE: "no_us-west1-a", "uselessLabel": "none"}),
            false,
        ),
        (
            "pv with zone and region, node with only zone",
            Some("PVC_Stable_3"),
            json!({ZONE: "us-west1-a"}),
            false,
        ),
        (
            "pv with zone,node with beta zone",
            Some("PVC_Stable_1"),
            json!({BETA_ZONE: "us-west1-a"}),
            false,
        ),
        (
            "pv with beta label,node with ga label, matched",
            Some("PVC_1"),
            json!({ZONE: "us-west1-a"}),
            true,
        ),
        (
            "pv with beta label,node with ga label, don't match",
            Some("PVC_1"),
            json!({ZONE: "us-west1-b"}),
            false,
        ),
    ];
    for (name, claim, labels, fits) in cases {
        let want = if fits {
            None
        } else {
            Some(CONFLICT.to_owned())
        };
        assert_eq!(verdict(claim, labels, &volumes), Ok(want), "{name}");
    }
    assert_eq!(
        verdict(Some("PVC_4"), json!({}), &volumes),
        Err("persistentvolume \"Vol_not_exist\" not found".to_owned())
    );
    assert_eq!(
        verdict(Some("PVC_none"), json!({}), &volumes),
        Err("persistentvolumeclaim \"PVC_none\" not found".to_owned())
    );
}

#[test]
fn multi_zone() {
    let volumes = storage(&[
        volume("Vol_1", json!({BETA_ZONE: "us-west1-a"})),
        volume(
            "Vol_2",
            json!({BETA_ZONE: "us-west1-b", "uselessLabel": "none"}),
        ),
        volume("Vol_3", json!({BETA_ZONE: "us-west1-c__us-west1-a"})),
        volume("Vol_Stable_1", json!({ZONE: "us-west1-a"})),
        volume("Vol_Stable_2", json!({ZONE: "us-west1-c__us-west1-a"})),
        bound("PVC_1", "Vol_1"),
        bound("PVC_2", "Vol_2"),
        bound("PVC_3", "Vol_3"),
        bound("PVC_Stable_1", "Vol_Stable_1"),
        bound("PVC_Stable_2", "Vol_Stable_2"),
    ]);
    let cases: Vec<(&str, &str, Value, bool)> = vec![
        ("node without labels", "PVC_3", json!({}), true),
        (
            "beta zone label matched",
            "PVC_3",
            json!({BETA_ZONE: "us-west1-a", "uselessLabel": "none"}),
            true,
        ),
        (
            "beta zone label doesn't match",
            "PVC_1",
            json!({BETA_ZONE: "us-west1-b", "uselessLabel": "none"}),
            false,
        ),
        (
            "zone label matched",
            "PVC_Stable_2",
            json!({ZONE: "us-west1-a", "uselessLabel": "none"}),
            true,
        ),
        (
            "zone label doesn't match",
            "PVC_Stable_1",
            json!({ZONE: "us-west1-b", "uselessLabel": "none"}),
            false,
        ),
    ];
    for (name, claim, labels, fits) in cases {
        let want = if fits {
            None
        } else {
            Some(CONFLICT.to_owned())
        };
        assert_eq!(verdict(Some(claim), labels, &volumes), Ok(want), "{name}");
    }
}

#[test]
fn with_binding() {
    let class = |name: &str, mode: Option<&str>| {
        let mut class = json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
            "metadata": {"name": name}, "provisioner": "p",
        });
        if let Some(mode) = mode {
            class["volumeBindingMode"] = mode.into();
        }
        (Resource::StorageClass, class)
    };
    let volumes = storage(&[
        class("Class_Immediate", None),
        class("Class_Wait", Some("WaitForFirstConsumer")),
        volume("Vol_1", json!({BETA_ZONE: "us-west1-a"})),
        bound("PVC_1", "Vol_1"),
        claim("PVC_NoSC", json!({"storageClassName": "Class_0"})),
        claim("PVC_EmptySC", json!({})),
        claim("PVC_WaitSC", json!({"storageClassName": "Class_Wait"})),
        claim(
            "PVC_ImmediateSC",
            json!({"storageClassName": "Class_Immediate"}),
        ),
    ]);
    let cases: [(&str, &str, Result<Option<String>, &str>); 5] = [
        ("label zone failure domain matched", "PVC_1", Ok(None)),
        (
            "unbound volume empty storage class",
            "PVC_EmptySC",
            Err("PersistentVolumeClaim had no pv name and storageClass name"),
        ),
        (
            "unbound volume no storage class",
            "PVC_NoSC",
            Err("storageclass.storage.k8s.io \"Class_0\" not found"),
        ),
        (
            "unbound volume immediate binding mode",
            "PVC_ImmediateSC",
            Err("VolumeBindingMode not set for StorageClass \"Class_Immediate\""),
        ),
        ("unbound volume wait binding mode", "PVC_WaitSC", Ok(None)),
    ];
    for (name, claim, want) in cases {
        let labels = json!({BETA_ZONE: "us-west1-a", "uselessLabel": "none"});
        assert_eq!(
            verdict(Some(claim), labels, &volumes),
            want.map_err(ToOwned::to_owned),
            "{name}"
        );
    }
}
