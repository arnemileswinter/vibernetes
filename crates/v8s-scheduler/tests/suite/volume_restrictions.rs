//! Volume restrictions, by the tables of upstream's `volume_restrictions_test.go`.

use serde_json::{Value, json};
use v8s_scheduler::model::{Pod, Snapshot};
use v8s_scheduler::plugins::volume_restrictions::{
    DISK_CONFLICT, READ_WRITE_ONCE_POD_CONFLICT, State,
};
use v8s_scheduler::volumes::Resource;

use crate::support::{plain_node, pod, snapshot, storage, with_pods};

fn with_volumes(name: &str, volumes: &[Value]) -> Pod {
    pod(name, json!({}), json!({"volumes": volumes}))
}

fn cluster(existing: &[&Pod], claims: &[(Resource, Value)]) -> Snapshot {
    let mut cluster = snapshot(vec![with_pods(plain_node("node-1", json!({})), existing)]);
    cluster.volumes = storage(claims);
    cluster
}

/// The reason the pod does not fit the node, `Err` when no node can take it.
fn verdict(pod: &Pod, cluster: &Snapshot) -> Result<Option<String>, String> {
    let state = State::new(&pod.info, cluster).map_err(|rejection| {
        assert!(rejection.unresolvable);
        rejection.message()
    })?;
    Ok(state
        .filter(&pod.info, &cluster.nodes[0])
        .err()
        .map(|rejection| {
            assert!(!rejection.unresolvable);
            rejection.message()
        }))
}

#[test]
fn disk_conflicts() {
    let disks = [
        (
            "gce",
            json!({"name": "v", "gcePersistentDisk": {"pdName": "foo"}}),
            json!({"name": "v", "gcePersistentDisk": {"pdName": "bar"}}),
        ),
        (
            "aws",
            json!({"name": "v", "awsElasticBlockStore": {"volumeID": "foo"}}),
            json!({"name": "v", "awsElasticBlockStore": {"volumeID": "bar"}}),
        ),
        (
            "rbd",
            json!({"name": "v", "rbd": {"monitors": ["a", "b"], "pool": "foo", "image": "bar", "fsType": "ext4"}}),
            json!({"name": "v", "rbd": {"monitors": ["c", "d"], "pool": "foo", "image": "bar", "fsType": "ext4"}}),
        ),
        (
            "iscsi",
            json!({"name": "v", "iscsi": {"targetPortal": "127.0.0.1:3260", "iqn": "iqn.2016-12.server:storage.target01", "fsType": "ext4", "lun": 0}}),
            json!({"name": "v", "iscsi": {"targetPortal": "127.0.0.1:3260", "iqn": "iqn.2017-12.server:storage.target01", "fsType": "ext4", "lun": 0}}),
        ),
    ];
    for (kind, disk, other) in disks {
        let empty = with_volumes("new", &[]);
        let holder = with_volumes("holder", std::slice::from_ref(&disk));
        let same = with_volumes("new", &[disk]);
        let different = with_volumes("new", &[other]);
        let unrestricted = with_volumes("new", &[json!({"name": "plain", "emptyDir": {}})]);
        let conflict = Some(DISK_CONFLICT.to_owned());
        let cases: [(&str, &Pod, &[&Pod], Option<String>); 5] = [
            ("nothing", &empty, &[], None),
            ("one state", &empty, &[&holder], None),
            ("same state", &same, &[&holder], conflict),
            ("different state", &different, &[&holder], None),
            (
                "pod with a volume that doesn't have restrictions",
                &unrestricted,
                &[],
                None,
            ),
        ];
        for (name, pod, existing, want) in cases {
            assert_eq!(
                verdict(pod, &cluster(existing, &[])),
                Ok(want),
                "{kind}: {name}"
            );
        }
    }
}

#[test]
fn disks_mounted_read_only_by_everyone_are_shared() {
    for kind in ["gcePersistentDisk", "iscsi", "rbd"] {
        let disk = |read_only: bool| {
            let mut source = match kind {
                "gcePersistentDisk" => json!({"pdName": "foo"}),
                "iscsi" => json!({"targetPortal": "t", "iqn": "iqn", "lun": 0}),
                _ => json!({"monitors": ["a"], "pool": "p", "image": "i"}),
            };
            source["readOnly"] = read_only.into();
            json!({"name": "v", kind: source})
        };
        let reader = with_volumes("holder", &[disk(true)]);
        let wanted = with_volumes("new", &[disk(true)]);
        assert_eq!(
            verdict(&wanted, &cluster(&[&reader], &[])),
            Ok(None),
            "{kind}"
        );
        let writer = with_volumes("new", &[disk(false)]);
        assert_eq!(
            verdict(&writer, &cluster(&[&reader], &[])),
            Ok(Some(DISK_CONFLICT.to_owned())),
            "{kind}"
        );
    }
}

fn mounting(name: &str, claims: &[&str]) -> Pod {
    let volumes: Vec<Value> = claims
        .iter()
        .map(|claim| json!({"name": claim, "persistentVolumeClaim": {"claimName": claim}}))
        .collect();
    with_volumes(name, &volumes)
}

fn claim(name: &str, mode: &str) -> (Resource, Value) {
    (
        Resource::Claim,
        json!({
            "apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"accessModes": [mode]},
        }),
    )
}

#[test]
fn access_mode_conflicts() {
    let one = mounting("pod-with-one-pvc", &["claim-with-rwop-1"]);
    let two = mounting(
        "pod-with-two-pvcs",
        &["claim-with-rwop-1", "claim-with-rwop-2"],
    );
    let one_conflict = mounting("pod-with-one-conflict", &["claim-with-rwop-1"]);
    let two_conflicts = mounting(
        "pod-with-two-conflicts",
        &["claim-with-rwop-1", "claim-with-rwop-2"],
    );
    let many = mounting("pod-with-rwx", &["claim-with-rwx"]);
    let rwop1 = claim("claim-with-rwop-1", "ReadWriteOncePod");
    let rwop2 = claim("claim-with-rwop-2", "ReadWriteOncePod");
    let rwx = claim("claim-with-rwx", "ReadWriteMany");
    let conflict = Ok(Some(READ_WRITE_ONCE_POD_CONFLICT.to_owned()));
    let nothing = with_volumes("nothing", &[]);

    assert_eq!(verdict(&nothing, &cluster(&[], &[])), Ok(None), "nothing");
    assert_eq!(
        verdict(&one, &cluster(&[], &[])),
        Err("persistentvolumeclaim \"claim-with-rwop-1\" not found".to_owned()),
        "failed to get PVC"
    );
    assert_eq!(
        verdict(&one, &cluster(&[&many], &[rwop1.clone(), rwx.clone()])),
        Ok(None),
        "no access mode conflict"
    );
    assert_eq!(
        verdict(
            &one_conflict,
            &cluster(&[&one, &many], &[rwop1.clone(), rwx.clone()])
        ),
        conflict,
        "access mode conflict, unschedulable"
    );
    assert_eq!(
        verdict(
            &two_conflicts,
            &cluster(&[&two, &many], &[rwop1.clone(), rwop2, rwx.clone()])
        ),
        conflict,
        "two conflicts, unschedulable"
    );

    // Preemption takes the holder away and the conflict with it.
    let cluster = cluster(&[&one, &many], &[rwop1, rwx]);
    let mut state = State::new(&one_conflict.info, &cluster).unwrap();
    state.update(&one_conflict.info, &one.info, -1);
    assert!(state.filter(&one_conflict.info, &cluster.nodes[0]).is_ok());
    state.update(&one_conflict.info, &one.info, 1);
    assert!(state.filter(&one_conflict.info, &cluster.nodes[0]).is_err());
}
