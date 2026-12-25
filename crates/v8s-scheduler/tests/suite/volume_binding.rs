//! Volume binding, by the tables of upstream's `binder_test.go`, `volume_binding_test.go`
//! and `scorer_test.go`.

use std::sync::Arc;

use serde_json::{Value, json};
use v8s_scheduler::model::{NodeInfo, Pod};
use v8s_scheduler::plugins::volume_binding::{
    self, BIND_CONFLICT, Binding, NODE_CONFLICT, NOT_ENOUGH_SPACE, PodVolumes, Progress, Provision,
    Scoring, UNBOUND_IMMEDIATE, VOLUME_NOT_EXIST,
};
use v8s_scheduler::volumes::{Claim, Resource, Volume, Volumes};

use crate::support::{object, plain_node, pod_in, storage};

const NS: &str = "testns";
const WAIT: &str = "waitClass";
const IMMEDIATE: &str = "immediateClass";
const PROVISIONED: &str = "waitClassWithProvisioner";
const TOPOLOGY_MISMATCH: &str = "topoMismatchClass";
const PROVISIONER: &str = "test-provisioner";
const NODE_KEY: &str = "nodeKey";
const POD_UID: &str = "testns/test-pod";

#[derive(Clone, Copy)]
enum State<'a> {
    Unbound,
    Prebound(&'a str),
    Bound(&'a str),
    SelectedNode(&'a str),
}

fn claim_in(namespace: &str, name: &str, size: &str, state: State, class: &str) -> Value {
    let mut claim = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "namespace": namespace, "uid": "pvc-uid", "resourceVersion": "1"},
        "spec": {
            "storageClassName": class,
            "volumeMode": "Filesystem",
        },
    });
    if !size.is_empty() {
        claim["spec"]["resources"] = json!({"requests": {"storage": size}});
    }
    match state {
        State::Unbound => {}
        State::Prebound(volume) => claim["spec"]["volumeName"] = volume.into(),
        State::Bound(volume) => {
            claim["spec"]["volumeName"] = volume.into();
            claim["metadata"]["annotations"] = json!({"pv.kubernetes.io/bind-completed": "yes"});
        }
        State::SelectedNode(node) => {
            claim["metadata"]["annotations"] = json!({"volume.kubernetes.io/selected-node": node});
        }
    }
    claim
}

fn claim(name: &str, size: &str, state: State, class: &str) -> Value {
    claim_in(NS, name, size, state, class)
}

fn selected(mut claim: Value, node: &str) -> Value {
    claim["metadata"]["annotations"]["volume.kubernetes.io/selected-node"] = node.into();
    claim
}

/// A volume that nodes labelled `nodeKey=<node>` can reach, reserved for the claim
/// `bound_to`.
fn volume(name: &str, node: &str, capacity: &str, bound_to: Option<&str>, class: &str) -> Value {
    let mut volume = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolume",
        "metadata": {"name": name, "resourceVersion": "1"},
        "spec": {
            "capacity": {"storage": capacity},
            "storageClassName": class,
            "volumeMode": "Filesystem",
        },
        "status": {"phase": "Available"},
    });
    if !node.is_empty() {
        volume["spec"]["nodeAffinity"] = affinity(&json!({NODE_KEY: [node]}));
    }
    if let Some(claim) = bound_to {
        volume["spec"]["claimRef"] = json!({
            "kind": "PersistentVolumeClaim", "apiVersion": "v1",
            "name": claim, "namespace": NS, "uid": "pvc-uid",
        });
        volume["metadata"]["annotations"] = json!({"pv.kubernetes.io/bound-by-controller": "yes"});
    }
    volume
}

/// Node affinity of a volume: every key must have one of its values.
fn affinity(labels: &Value) -> Value {
    let expressions: Vec<Value> = labels
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, values)| json!({"key": key, "operator": "In", "values": values}))
        .collect();
    json!({"required": {"nodeSelectorTerms": [{"matchExpressions": expressions}]}})
}

fn class(name: &str, mode: &str, provisioner: &str, allowed: &[&str]) -> (Resource, Value) {
    let mut class = json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": {"name": name},
        "provisioner": provisioner,
        "volumeBindingMode": mode,
    });
    if !allowed.is_empty() {
        class["allowedTopologies"] =
            json!([{"matchLabelExpressions": [{"key": NODE_KEY, "values": allowed}]}]);
    }
    (Resource::StorageClass, class)
}

fn classes() -> Vec<(Resource, Value)> {
    vec![
        class(
            PROVISIONED,
            "WaitForFirstConsumer",
            PROVISIONER,
            &["node1", "reference-value"],
        ),
        class(IMMEDIATE, "Immediate", "", &[]),
        class(
            WAIT,
            "WaitForFirstConsumer",
            "kubernetes.io/no-provisioner",
            &[],
        ),
        class(
            TOPOLOGY_MISMATCH,
            "WaitForFirstConsumer",
            PROVISIONER,
            &["reference-value"],
        ),
    ]
}

fn driver(name: &str, storage_capacity: bool) -> (Resource, Value) {
    (
        Resource::CsiDriver,
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "CSIDriver",
            "metadata": {"name": name},
            "spec": {"storageCapacity": storage_capacity},
        }),
    )
}

/// Published capacity of a class, for nodes labelled `key=node` or for every node.
fn capacity(
    name: &str,
    class: &str,
    node: Option<(&str, &str)>,
    capacity: &str,
    maximum: &str,
) -> (Resource, Value) {
    let mut object = json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "CSIStorageCapacity",
        "metadata": {"name": name, "namespace": "default"},
        "storageClassName": class,
        "nodeTopology": {},
    });
    if let Some((key, node)) = node {
        object["nodeTopology"] = json!({"matchLabels": {key: node}});
    }
    if !capacity.is_empty() {
        object["capacity"] = capacity.into();
    }
    if !maximum.is_empty() {
        object["maximumVolumeSize"] = maximum.into();
    }
    (Resource::Capacity, object)
}

/// The fixtures of `binder_test.go`, by the names they have there.
fn fixture(name: &str) -> (Resource, Value) {
    let claims = Resource::Claim;
    let volumes = Resource::Volume;
    match name {
        "unboundPVC" => (claims, claim("unbound-pvc", "1G", State::Unbound, WAIT)),
        "unboundPVC2" => (claims, claim("unbound-pvc2", "5G", State::Unbound, WAIT)),
        "preboundPVC" => (
            claims,
            claim("prebound-pvc", "1G", State::Prebound("pv-node1a"), WAIT),
        ),
        "preboundPVCNode1a" => (
            claims,
            claim("unbound-pvc", "1G", State::Prebound("pv-node1a"), WAIT),
        ),
        "boundPVC" => (
            claims,
            claim("bound-pvc", "1G", State::Bound("pv-bound"), WAIT),
        ),
        "boundPVCNode1a" => (
            claims,
            claim("unbound-pvc", "1G", State::Bound("pv-node1a"), WAIT),
        ),
        "immediateUnboundPVC" => (
            claims,
            claim("immediate-unbound-pvc", "1G", State::Unbound, IMMEDIATE),
        ),
        "immediateBoundPVC" => (
            claims,
            claim(
                "immediate-bound-pvc",
                "1G",
                State::Bound("pv-bound-immediate"),
                IMMEDIATE,
            ),
        ),
        "provisionedPVC" => (
            claims,
            claim("provisioned-pvc", "1Gi", State::Unbound, PROVISIONED),
        ),
        "provisionedPVCBound" => (
            claims,
            claim(
                "provisioned-pvc",
                "1Gi",
                State::Bound("pv-bound"),
                PROVISIONED,
            ),
        ),
        "noProvisionerPVC" => (
            claims,
            claim("no-provisioner-pvc", "1Gi", State::Unbound, WAIT),
        ),
        "topoMismatchPVC" => (
            claims,
            claim(
                "topo-mismatch-pvc",
                "1Gi",
                State::Unbound,
                TOPOLOGY_MISMATCH,
            ),
        ),
        "selectedNodePVC" => (
            claims,
            claim(
                "provisioned-pvc",
                "1Gi",
                State::SelectedNode("node1"),
                PROVISIONED,
            ),
        ),
        "correctGenericPVC" | "conflictingGenericPVC" => {
            let mut claim = claim(
                "test-pod-test-volume",
                "1G",
                State::Bound("pv-bound"),
                IMMEDIATE,
            );
            if name == "correctGenericPVC" {
                claim["metadata"]["ownerReferences"] = json!([{
                    "apiVersion": "v1", "kind": "Pod", "name": "test-pod", "uid": POD_UID,
                    "controller": true,
                }]);
            }
            (claims, claim)
        }
        "pvBoundGeneric" => (
            volumes,
            volume(
                "pv-bound",
                "node1",
                "1G",
                Some("test-pod-test-volume"),
                WAIT,
            ),
        ),
        "pvNode1a" => (volumes, volume("pv-node1a", "node1", "5G", None, WAIT)),
        "pvNode1b" => (volumes, volume("pv-node1b", "node1", "10G", None, WAIT)),
        "pvNode2" => (volumes, volume("pv-node2", "node2", "1G", None, WAIT)),
        "pvBound" => (
            volumes,
            volume("pv-bound", "node1", "1G", Some("bound-pvc"), WAIT),
        ),
        "pvNode1aBound" => (
            volumes,
            volume("pv-node1a", "node1", "5G", Some("unbound-pvc"), WAIT),
        ),
        "pvNode1bBound" => (
            volumes,
            volume("pv-node1b", "node1", "10G", Some("unbound-pvc2"), WAIT),
        ),
        "pvBoundImmediate" => (
            volumes,
            volume(
                "pv-bound-immediate",
                "node1",
                "1G",
                Some("immediate-bound-pvc"),
                IMMEDIATE,
            ),
        ),
        "pvBoundImmediateNode2" => (
            volumes,
            volume(
                "pv-bound-immediate",
                "node2",
                "1G",
                Some("immediate-bound-pvc"),
                IMMEDIATE,
            ),
        ),
        other => panic!("no fixture {other}"),
    }
}

fn fixtures(names: &[&str]) -> Vec<(Resource, Value)> {
    names.iter().map(|name| fixture(name)).collect()
}

fn name_of(fixture_name: &str) -> String {
    fixture(fixture_name).1["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn pod_with(volumes: Value) -> Pod {
    pod_in(NS, "test-pod", json!({}), json!({"volumes": volumes}))
}

/// The test pod mounting these claims.
fn pod_of(claims: &[&str]) -> Pod {
    let volumes: Vec<Value> = claims
        .iter()
        .enumerate()
        .map(|(i, claim)| {
            json!({"name": format!("v{i}"), "persistentVolumeClaim": {"claimName": claim}})
        })
        .collect();
    pod_with(json!(volumes))
}

fn node1() -> NodeInfo {
    plain_node("node1", json!({NODE_KEY: "node1"}))
}

fn messages(rejection: &v8s_scheduler::plugins::Rejection) -> Vec<String> {
    rejection.reasons.iter().map(ToString::to_string).collect()
}

/// `Err` when the pod cannot be placed anywhere; otherwise what the node would bind and
/// provision, or why it cannot.
fn find(
    pod: &Pod,
    node: &NodeInfo,
    volumes: &Volumes,
) -> Result<Result<PodVolumes, Vec<String>>, String> {
    match volume_binding::pre_filter(&pod.info, volumes) {
        Err(rejection) => {
            assert!(rejection.unresolvable);
            Err(rejection.message())
        }
        Ok(None) => Ok(Ok(PodVolumes::default())),
        Ok(Some(claims)) => Ok(volume_binding::filter(&claims, node, volumes).map_err(|r| {
            assert!(r.unresolvable);
            messages(&r)
        })),
    }
}

fn bindings(found: &PodVolumes) -> Vec<(String, String)> {
    found
        .bindings
        .iter()
        .map(|b| (b.claim.meta.name.to_string(), b.volume.name().to_owned()))
        .collect()
}

fn provisions(found: &PodVolumes) -> Vec<String> {
    found
        .provisions
        .iter()
        .map(|p| p.claim.meta.name.to_string())
        .collect()
}

enum Want {
    Fail,
    Reasons(&'static [&'static str]),
    /// Bindings as fixture names of claim and volume, and provisioned claims.
    Found(
        &'static [(&'static str, &'static str)],
        &'static [&'static str],
    ),
}

struct FindCase {
    name: &'static str,
    /// The ephemeral volume of the pod, if it has one in place of claims.
    ephemeral: Option<&'static str>,
    pod_claims: &'static [&'static str],
    /// The claims that exist, if not those of the pod.
    cache: Option<&'static [&'static str]>,
    volumes: &'static [&'static str],
    want: Want,
    needs_capacity: bool,
}

const FIND: FindCase = FindCase {
    name: "",
    ephemeral: None,
    pod_claims: &[],
    cache: None,
    volumes: &[],
    want: Want::Found(&[], &[]),
    needs_capacity: false,
};

fn run_find(case: &FindCase, extra: &[(Resource, Value)], capacity_tracked: bool) {
    let mut objects = classes();
    objects.extend(fixtures(case.cache.unwrap_or(case.pod_claims)));
    objects.extend(fixtures(case.volumes));
    objects.extend_from_slice(extra);
    let volumes = storage(&objects);
    let pod = match case.ephemeral {
        Some(name) => pod_with(json!([{"name": name, "ephemeral": {"volumeClaimTemplate": {}}}])),
        None => {
            let names: Vec<String> = case.pod_claims.iter().map(|c| name_of(c)).collect();
            pod_of(&names.iter().map(String::as_str).collect::<Vec<_>>())
        }
    };
    let found = find(&pod, &node1(), &volumes);
    let name = case.name;
    match &case.want {
        Want::Fail => assert!(found.is_err(), "{name}: {found:?}"),
        Want::Reasons(reasons) => {
            let mut reasons: Vec<&str> = reasons.to_vec();
            if case.needs_capacity && capacity_tracked {
                reasons.push(NOT_ENOUGH_SPACE);
            }
            let mut got = found.unwrap().unwrap_err();
            got.sort();
            reasons.sort_unstable();
            assert_eq!(got, reasons, "{name}");
        }
        Want::Found(..) if case.needs_capacity && capacity_tracked => {
            // Without published capacity, provisioning is blocked.
            assert_eq!(found.unwrap().unwrap_err(), [NOT_ENOUGH_SPACE], "{name}");
        }
        Want::Found(want_bindings, want_provisions) => {
            let found = found.unwrap().unwrap();
            let want_bindings: Vec<(String, String)> = want_bindings
                .iter()
                .map(|(claim, volume)| (name_of(claim), name_of(volume)))
                .collect();
            assert_eq!(bindings(&found), want_bindings, "{name}");
            let want_provisions: Vec<String> = want_provisions.iter().map(|c| name_of(c)).collect();
            assert_eq!(provisions(&found), want_provisions, "{name}");
        }
    }
}

/// The three ways a provisioner can stand to capacity tracking: no driver object, and one
/// that does or does not track.
fn driver_variants() -> [(Vec<(Resource, Value)>, bool); 3] {
    [
        (vec![], false),
        (vec![driver(PROVISIONER, true)], true),
        (vec![driver(PROVISIONER, false)], false),
    ]
}

#[test]
fn find_pod_volumes_without_provisioning() {
    let cases = [
        FindCase {
            name: "no-volumes",
            ..FIND
        },
        FindCase {
            name: "pvc-not-found",
            pod_claims: &["boundPVC"],
            cache: Some(&[]),
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "bound-pvc",
            pod_claims: &["boundPVC"],
            volumes: &["pvBound"],
            ..FIND
        },
        FindCase {
            name: "bound-pvc,pv-not-exists",
            pod_claims: &["boundPVC"],
            want: Want::Reasons(&[VOLUME_NOT_EXIST]),
            ..FIND
        },
        FindCase {
            name: "prebound-pvc",
            pod_claims: &["preboundPVC"],
            volumes: &["pvNode1aBound"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "unbound-pvc,pv-same-node",
            pod_claims: &["unboundPVC"],
            volumes: &["pvNode2", "pvNode1a", "pvNode1b"],
            want: Want::Found(&[("unboundPVC", "pvNode1a")], &[]),
            ..FIND
        },
        FindCase {
            name: "unbound-pvc,pv-different-node",
            pod_claims: &["unboundPVC"],
            volumes: &["pvNode2"],
            want: Want::Reasons(&[BIND_CONFLICT]),
            ..FIND
        },
        FindCase {
            name: "two-unbound-pvcs",
            pod_claims: &["unboundPVC", "unboundPVC2"],
            volumes: &["pvNode1a", "pvNode1b"],
            want: Want::Found(
                &[("unboundPVC", "pvNode1a"), ("unboundPVC2", "pvNode1b")],
                &[],
            ),
            ..FIND
        },
        FindCase {
            name: "two-unbound-pvcs,order-by-size",
            pod_claims: &["unboundPVC2", "unboundPVC"],
            volumes: &["pvNode1a", "pvNode1b"],
            want: Want::Found(
                &[("unboundPVC", "pvNode1a"), ("unboundPVC2", "pvNode1b")],
                &[],
            ),
            ..FIND
        },
        FindCase {
            name: "two-unbound-pvcs,partial-match",
            pod_claims: &["unboundPVC", "unboundPVC2"],
            volumes: &["pvNode1a"],
            want: Want::Reasons(&[BIND_CONFLICT]),
            ..FIND
        },
        FindCase {
            name: "one-bound,one-unbound",
            pod_claims: &["unboundPVC", "boundPVC"],
            volumes: &["pvBound", "pvNode1a"],
            want: Want::Found(&[("unboundPVC", "pvNode1a")], &[]),
            ..FIND
        },
        FindCase {
            name: "one-bound,one-unbound,no-match",
            pod_claims: &["unboundPVC", "boundPVC"],
            volumes: &["pvBound", "pvNode2"],
            want: Want::Reasons(&[BIND_CONFLICT]),
            ..FIND
        },
        FindCase {
            name: "one-prebound,one-unbound",
            pod_claims: &["unboundPVC", "preboundPVC"],
            volumes: &["pvNode1a", "pvNode1b"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "immediate-bound-pvc",
            pod_claims: &["immediateBoundPVC"],
            volumes: &["pvBoundImmediate"],
            ..FIND
        },
        FindCase {
            name: "immediate-bound-pvc-wrong-node",
            pod_claims: &["immediateBoundPVC"],
            volumes: &["pvBoundImmediateNode2"],
            want: Want::Reasons(&[NODE_CONFLICT]),
            ..FIND
        },
        FindCase {
            name: "immediate-unbound-pvc",
            pod_claims: &["immediateUnboundPVC"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "immediate-unbound-pvc,delayed-mode-bound",
            pod_claims: &["immediateUnboundPVC", "boundPVC"],
            volumes: &["pvBound"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "immediate-unbound-pvc,delayed-mode-unbound",
            pod_claims: &["immediateUnboundPVC", "unboundPVC"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "generic-ephemeral,no-pvc",
            ephemeral: Some("no-such-pvc"),
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "generic-ephemeral,with-pvc",
            ephemeral: Some("test-volume"),
            cache: Some(&["correctGenericPVC"]),
            volumes: &["pvBoundGeneric"],
            ..FIND
        },
        FindCase {
            name: "generic-ephemeral,wrong-pvc",
            ephemeral: Some("test-volume"),
            cache: Some(&["conflictingGenericPVC"]),
            volumes: &["pvBoundGeneric"],
            want: Want::Fail,
            ..FIND
        },
    ];
    for (extra, tracked) in driver_variants() {
        for case in &cases {
            run_find(case, &extra, tracked);
        }
    }
    // A pod whose volumes are not claims.
    let pod = pod_with(json!([{"name": "scratch", "emptyDir": {}}]));
    assert!(
        volume_binding::pre_filter(&pod.info, &storage(&classes()))
            .unwrap()
            .is_none(),
        "no-pvcs"
    );
}

#[test]
fn find_pod_volumes_with_provisioning() {
    let cases = [
        FindCase {
            name: "one-provisioned",
            pod_claims: &["provisionedPVC"],
            want: Want::Found(&[], &["provisionedPVC"]),
            needs_capacity: true,
            ..FIND
        },
        FindCase {
            name: "two-unbound-pvcs,one-matched,one-provisioned",
            pod_claims: &["unboundPVC", "provisionedPVC"],
            volumes: &["pvNode1a"],
            want: Want::Found(&[("unboundPVC", "pvNode1a")], &["provisionedPVC"]),
            needs_capacity: true,
            ..FIND
        },
        FindCase {
            name: "one-bound,one-provisioned",
            pod_claims: &["boundPVC", "provisionedPVC"],
            volumes: &["pvBound"],
            want: Want::Found(&[], &["provisionedPVC"]),
            needs_capacity: true,
            ..FIND
        },
        FindCase {
            name: "one-binding,one-selected-node",
            pod_claims: &["boundPVC", "selectedNodePVC"],
            volumes: &["pvBound"],
            want: Want::Found(&[], &["selectedNodePVC"]),
            needs_capacity: true,
            ..FIND
        },
        FindCase {
            name: "immediate-unbound-pvc",
            pod_claims: &["immediateUnboundPVC"],
            want: Want::Fail,
            ..FIND
        },
        FindCase {
            name: "one-immediate-bound,one-provisioned",
            pod_claims: &["immediateBoundPVC", "provisionedPVC"],
            volumes: &["pvBoundImmediate"],
            want: Want::Found(&[], &["provisionedPVC"]),
            needs_capacity: true,
            ..FIND
        },
        FindCase {
            name: "invalid-provisioner",
            pod_claims: &["noProvisionerPVC"],
            want: Want::Reasons(&[BIND_CONFLICT]),
            ..FIND
        },
        FindCase {
            name: "volume-topology-unsatisfied",
            pod_claims: &["topoMismatchPVC"],
            want: Want::Reasons(&[BIND_CONFLICT]),
            ..FIND
        },
    ];
    for (extra, tracked) in driver_variants() {
        for case in &cases {
            run_find(case, &extra, tracked);
        }
    }
}

#[test]
fn a_claim_selected_for_another_node_does_not_fit() {
    let mut objects = classes();
    objects.push(fixture("selectedNodePVC"));
    let volumes = storage(&objects);
    let pod = pod_of(&["provisioned-pvc"]);
    let elsewhere = plain_node("node2", json!({NODE_KEY: "node1"}));
    assert_eq!(
        find(&pod, &elsewhere, &volumes).unwrap().unwrap_err(),
        [BIND_CONFLICT]
    );
}

#[test]
fn published_capacity() {
    let node1 = Some((NODE_KEY, "node1"));
    let node2 = Some((NODE_KEY, "node2"));
    let net = |class, node, capacity, maximum| {
        vec![self::capacity("net", class, node, capacity, maximum)]
    };
    // Name, published capacities and whether the claim of 1Gi can be provisioned.
    let cases: Vec<(&str, Vec<(Resource, Value)>, bool)> = vec![
        ("network-attached", net(PROVISIONED, None, "1Gi", ""), true),
        ("local-storage", net(PROVISIONED, node1, "1Gi", ""), true),
        (
            "multiple",
            vec![
                self::capacity("net", PROVISIONED, None, "1Gi", ""),
                self::capacity("node2", PROVISIONED, node2, "1Gi", ""),
                self::capacity("node1", PROVISIONED, node1, "1Gi", ""),
            ],
            true,
        ),
        ("no-storage", vec![], false),
        ("wrong-node", net(PROVISIONED, node2, "1Gi", ""), false),
        ("wrong-storage-class", net(WAIT, node1, "1Gi", ""), false),
        (
            "insufficient-storage",
            net(PROVISIONED, node1, "1Mi", ""),
            false,
        ),
        (
            "insufficient-volume-size",
            net(PROVISIONED, node1, "1Gi", "1Mi"),
            false,
        ),
        ("zero-storage", net(PROVISIONED, node1, "0Mi", ""), false),
        (
            "zero-volume-size",
            net(PROVISIONED, node1, "", "0Mi"),
            false,
        ),
        ("nil-storage", net(PROVISIONED, node1, "", ""), false),
        (
            "capacity-exceeds-int64",
            net(PROVISIONED, node1, "800E", ""),
            true,
        ),
    ];
    let pod = pod_of(&["provisioned-pvc"]);
    for opt_in in [true, false] {
        for (name, capacities, fits) in &cases {
            let mut objects = classes();
            objects.push(driver(PROVISIONER, opt_in));
            objects.push(fixture("provisionedPVC"));
            objects.extend_from_slice(capacities);
            let found = find(&pod, &self::node1(), &storage(&objects)).unwrap();
            if *fits || !opt_in {
                let found = found.unwrap();
                assert_eq!(provisions(&found), ["provisioned-pvc"], "{name}");
                assert_eq!(found.provisions[0].capacity.is_some(), opt_in, "{name}");
            } else {
                assert_eq!(found.unwrap_err(), [NOT_ENOUGH_SPACE], "{name}");
            }
        }
        // Both sizes are beyond what 64 bits hold and still compare as they should.
        let mut objects = classes();
        objects.push(driver(PROVISIONER, opt_in));
        objects.push((
            Resource::Claim,
            claim("provisioned-pvc", "20E", State::Unbound, PROVISIONED),
        ));
        objects.extend(net(PROVISIONED, node1, "10E", ""));
        let found = find(&pod, &self::node1(), &storage(&objects)).unwrap();
        assert_eq!(found.is_err(), opt_in, "insufficient-storage-exceeds-int64");
    }
}

fn decoded_claim(value: &Value) -> Arc<Claim> {
    Arc::new(Claim::decode(&object(value)).unwrap())
}

fn decoded_volume(value: &Value) -> Arc<Volume> {
    Arc::new(Volume::decode(&object(value)).unwrap())
}

fn binding(claim: &str, volume: &str) -> Binding {
    Binding {
        volume: decoded_volume(&fixture(volume).1),
        claim: decoded_claim(&fixture(claim).1),
    }
}

fn provision(claim: Value) -> Provision {
    Provision {
        claim: decoded_claim(&claim),
        capacity: None,
    }
}

#[test]
fn check_bindings() {
    #[derive(Debug, PartialEq, Eq)]
    enum Outcome {
        Bound,
        Waiting,
        Failed,
    }
    let provisioned = || fixture("provisionedPVC").1;
    let with_node = || (Resource::Claim, selected(provisioned(), "node1"));
    let bound_with_node = || {
        (
            Resource::Claim,
            selected(fixture("provisionedPVCBound").1, "node1"),
        )
    };
    let one = || vec![binding("unboundPVC", "pvNode1aBound")];
    let provisions = || vec![provision(selected(provisioned(), "node1"))];
    // Name, bindings, provisions, the objects as the API has them, outcome.
    let cases: Vec<(
        &str,
        Vec<Binding>,
        Vec<Provision>,
        Vec<(Resource, Value)>,
        Outcome,
    )> = vec![
        ("nothing-to-bind", vec![], vec![], vec![], Outcome::Bound),
        (
            "binding-bound",
            one(),
            vec![],
            fixtures(&["pvNode1aBound", "boundPVCNode1a"]),
            Outcome::Bound,
        ),
        (
            "binding-prebound",
            one(),
            vec![],
            fixtures(&["pvNode1aBound", "preboundPVCNode1a"]),
            Outcome::Waiting,
        ),
        (
            "binding-unbound",
            one(),
            vec![],
            fixtures(&["pvNode1aBound", "unboundPVC"]),
            Outcome::Waiting,
        ),
        (
            "binding-pvc-not-exists",
            one(),
            vec![],
            fixtures(&["pvNode1aBound"]),
            Outcome::Failed,
        ),
        (
            "binding-pv-not-exists",
            one(),
            vec![],
            fixtures(&["boundPVCNode1a"]),
            Outcome::Failed,
        ),
        (
            "binding-claimref-nil",
            one(),
            vec![],
            fixtures(&["pvNode1a", "boundPVCNode1a"]),
            Outcome::Failed,
        ),
        (
            "binding-claimref-uid-empty",
            one(),
            vec![],
            {
                let mut volume = fixture("pvNode1aBound");
                volume.1["spec"]["claimRef"]["uid"] = "".into();
                vec![volume, fixture("boundPVCNode1a")]
            },
            Outcome::Failed,
        ),
        (
            "binding-one-bound,one-unbound",
            vec![
                binding("unboundPVC", "pvNode1aBound"),
                binding("unboundPVC2", "pvNode1bBound"),
            ],
            vec![],
            fixtures(&[
                "pvNode1aBound",
                "pvNode1bBound",
                "boundPVCNode1a",
                "unboundPVC2",
            ]),
            Outcome::Waiting,
        ),
        (
            "provisioning-pvc-bound",
            vec![],
            provisions(),
            vec![fixture("pvBound"), bound_with_node()],
            Outcome::Bound,
        ),
        (
            "provisioning-pvc-unbound",
            vec![],
            provisions(),
            vec![with_node()],
            Outcome::Waiting,
        ),
        (
            "provisioning-pvc-not-exists",
            vec![],
            provisions(),
            vec![],
            Outcome::Failed,
        ),
        (
            "provisioning-pvc-annotations-nil",
            vec![],
            provisions(),
            fixtures(&["provisionedPVC"]),
            Outcome::Failed,
        ),
        (
            "provisioning-pvc-selected-node-dropped",
            vec![],
            provisions(),
            {
                let mut claim = provisioned();
                claim["metadata"]["annotations"] = json!({});
                vec![(Resource::Claim, claim)]
            },
            Outcome::Failed,
        ),
        (
            "provisioning-pvc-selected-node-wrong-node",
            vec![],
            provisions(),
            vec![(Resource::Claim, selected(provisioned(), "wrong-node"))],
            Outcome::Failed,
        ),
        (
            "binding-bound-provisioning-unbound",
            one(),
            provisions(),
            vec![
                fixture("pvNode1aBound"),
                fixture("boundPVCNode1a"),
                with_node(),
            ],
            Outcome::Waiting,
        ),
        (
            "tolerate-provisioning-pvc-bound-pv-not-found",
            vec![],
            provisions(),
            vec![bound_with_node()],
            Outcome::Waiting,
        ),
    ];
    let node = node1();
    for (name, bindings, provisions, objects, want) in cases {
        let pod_volumes = PodVolumes {
            bindings,
            provisions,
        };
        let progress =
            volume_binding::check_bindings(&pod_volumes, "node1", Some(&node), &storage(&objects));
        let got = match progress {
            Progress::Bound => Outcome::Bound,
            Progress::Waiting => Outcome::Waiting,
            Progress::Failed(_) => Outcome::Failed,
        };
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn check_bindings_names_what_went_wrong() {
    let node = node1();
    let bound = PodVolumes {
        bindings: vec![binding("unboundPVC", "pvNode1aBound")],
        provisions: vec![],
    };
    let api = storage(&fixtures(&["pvNode1aBound", "boundPVCNode1a"]));
    assert_eq!(
        volume_binding::check_bindings(&bound, "node1", None, &api),
        Progress::Failed("failed to get node \"node1\": node not found".into())
    );
    // The node lost the label the volume needs.
    let unlabelled = plain_node("node1", json!({}));
    assert_eq!(
        volume_binding::check_bindings(&bound, "node1", Some(&unlabelled), &api),
        Progress::Failed(
            "pv \"pv-node1a\" node affinity doesn't match node \"node1\": no matching \
             NodeSelectorTerms"
                .into()
        )
    );
    // A volume provisioned where the node cannot reach it.
    let provisioned = PodVolumes {
        bindings: vec![],
        provisions: vec![provision(selected(fixture("provisionedPVC").1, "node1"))],
    };
    let api = storage(&[
        fixture("pvBound"),
        (
            Resource::Claim,
            selected(fixture("provisionedPVCBound").1, "node1"),
        ),
    ]);
    assert!(matches!(
        volume_binding::check_bindings(&provisioned, "node1", Some(&unlabelled), &api),
        Progress::Failed(message) if message.contains("node affinity doesn't match")
    ));
    let reset = storage(&fixtures(&["pvNode1a", "boundPVCNode1a"]));
    assert_eq!(
        volume_binding::check_bindings(&bound, "node1", Some(&node), &reset),
        Progress::Failed("ClaimRef got reset for pv \"pv-node1a\"".into())
    );
    let failed = storage(&fixtures(&["provisionedPVC"]));
    assert_eq!(
        volume_binding::check_bindings(&provisioned, "node1", Some(&node), &failed),
        Progress::Failed("selectedNode annotation reset for PVC \"provisioned-pvc\"".into())
    );
    let elsewhere = storage(&[(
        Resource::Claim,
        selected(fixture("provisionedPVC").1, "wrong-node"),
    )]);
    assert_eq!(
        volume_binding::check_bindings(&provisioned, "node1", Some(&node), &elsewhere),
        Progress::Failed("provisioning failed for PVC \"provisioned-pvc\"".into())
    );
}

/// What `TestAssumePodVolumes`, `TestRevertAssumedPodVolumes` and `TestFindAssumeVolumes`
/// look at: assumed bindings count until the API has caught up or they are taken back.
#[test]
fn assumed_bindings_count_until_the_api_echoes_them() {
    let mut objects = classes();
    objects.extend(fixtures(&[
        "unboundPVC",
        "unboundPVC2",
        "pvNode1a",
        "pvNode1b",
    ]));
    let mut volumes = storage(&objects);
    let pod = pod_of(&["unbound-pvc", "unbound-pvc2"]);
    let node = node1();
    let found = find(&pod, &node, &volumes).unwrap().unwrap();
    assert_eq!(found.bindings.len(), 2);

    let mut written = Vec::new();
    for binding in &found.bindings {
        written.push(
            volumes
                .assume_binding(&binding.volume, &binding.claim)
                .unwrap(),
        );
    }
    for volume in &written {
        assert!(volume.bound_by_controller);
        assert_eq!(&*volume.claim_ref.as_ref().unwrap().uid, "pvc-uid");
    }
    // Finding again arrives at the same volumes, reserved by now, any number of times.
    for _ in 0..50 {
        let again = find(&pod, &node, &volumes).unwrap().unwrap();
        assert_eq!(bindings(&again), bindings(&found));
    }
    // Another pod's claim finds them taken.
    let other = storage(&[(Resource::Claim, claim("other", "1G", State::Unbound, WAIT))]);
    let other = other.claim(NS, "other").unwrap();
    let candidates = volumes.volumes_of_class(WAIT);
    let excluded = std::collections::BTreeSet::new();
    assert!(
        volume_binding::find_matching_volume(other, &candidates, Some(&node), &excluded, true)
            .is_none()
    );
    // The scheduler's writes are still on their way.
    assert_eq!(
        volume_binding::check_bindings(&found, "node1", Some(&node), &volumes),
        Progress::Waiting
    );

    // The API echoes one binding: a version at least as new replaces what was assumed.
    let mut echoed = fixture("pvNode1aBound").1;
    echoed["metadata"]["resourceVersion"] = "2".into();
    volumes.set(Resource::Volume, &object(&echoed)).unwrap();
    assert!(volumes.volume("pv-node1a").unwrap().claim_ref.is_some());

    // Taking the other one back frees the volume again.
    volumes.restore_volume("pv-node1b");
    assert!(volumes.volume("pv-node1b").unwrap().claim_ref.is_none());
    assert!(
        volume_binding::find_matching_volume(
            other,
            &volumes.volumes_of_class(WAIT),
            Some(&node),
            &excluded,
            true
        )
        .is_some_and(|volume| volume.name() == "pv-node1b")
    );

    // A volume already reserved for the claim needs no write ("pv-already-bound").
    let reserved = decoded_volume(&fixture("pvNode1aBound").1);
    let claim = decoded_claim(&fixture("unboundPVC").1);
    assert!(volumes.assume_binding(&reserved, &claim).is_none());
}

#[test]
fn an_assumed_node_selection_holds_until_the_api_echoes_it() {
    let mut objects = classes();
    objects.push(fixture("provisionedPVC"));
    let mut volumes = storage(&objects);
    let pod = pod_of(&["provisioned-pvc"]);
    let node = node1();
    let found = find(&pod, &node, &volumes).unwrap().unwrap();
    volumes.assume_selected_node(&found.provisions[0].claim, "node1");
    let assumed = volumes.claim(NS, "provisioned-pvc").unwrap();
    assert_eq!(assumed.selected_node.as_deref(), Some("node1"));
    assert_eq!(
        volume_binding::check_bindings(&found, "node1", Some(&node), &volumes),
        Progress::Waiting
    );
    // An older version of the claim does not undo the assumption.
    let mut stale = fixture("provisionedPVC").1;
    stale["metadata"]["resourceVersion"] = "0".into();
    volumes.set(Resource::Claim, &object(&stale)).unwrap();
    assert!(
        volumes
            .claim(NS, "provisioned-pvc")
            .unwrap()
            .selected_node
            .is_some()
    );
    // The provisioner gave up and removed the annotation.
    let mut failed = fixture("provisionedPVC").1;
    failed["metadata"]["resourceVersion"] = "5".into();
    volumes.set(Resource::Claim, &object(&failed)).unwrap();
    assert!(matches!(
        volume_binding::check_bindings(&found, "node1", Some(&node), &volumes),
        Progress::Failed(_)
    ));
    volumes.assume_selected_node(&found.provisions[0].claim, "node1");
    volumes.restore_claim("testns/provisioned-pvc");
    assert!(
        volumes
            .claim(NS, "provisioned-pvc")
            .unwrap()
            .selected_node
            .is_none()
    );
}

// The plugin table of volume_binding_test.go.

const WAIT_SC: &str = "wait-sc";
const WAIT_HDD_SC: &str = "wait-hdd-sc";
const IMMEDIATE_SC: &str = "immediate-sc";
const CAPACITY_SC: &str = "wait-sc-with-storage-capacity";
const CAPACITY_DRIVER: &str = "driver-with-storage-capacity";
const HOSTNAME: &str = "kubernetes.io/hostname";
const REGION: &str = "topology.kubernetes.io/region";
const ZONE: &str = "topology.kubernetes.io/zone";

fn plugin_classes() -> Vec<(Resource, Value)> {
    vec![
        class(IMMEDIATE_SC, "Immediate", "", &[]),
        class(WAIT_SC, "WaitForFirstConsumer", "", &[]),
        class(WAIT_HDD_SC, "WaitForFirstConsumer", "", &[]),
        class(CAPACITY_SC, "WaitForFirstConsumer", CAPACITY_DRIVER, &[]),
        driver(CAPACITY_DRIVER, true),
    ]
}

fn pvc(name: &str, class: &str, size: &str, bound: Option<&str>) -> (Resource, Value) {
    let mut claim = claim_in(
        "default",
        name,
        size,
        bound.map_or(State::Unbound, State::Bound),
        class,
    );
    claim["metadata"]["uid"] = name.into();
    (Resource::Claim, claim)
}

fn lost(mut claim: (Resource, Value)) -> (Resource, Value) {
    claim.1["status"] = json!({"phase": "Lost"});
    claim
}

fn pv(name: &str, class: &str, capacity: &str, labels: Value) -> (Resource, Value) {
    let mut volume = volume(name, "", capacity, None, class);
    if labels.as_object().is_some_and(|labels| !labels.is_empty()) {
        volume["spec"]["nodeAffinity"] = affinity(&labels);
    }
    (Resource::Volume, volume)
}

struct PluginCase {
    name: &'static str,
    claims: &'static [&'static str],
    nodes: Vec<NodeInfo>,
    objects: Vec<(Resource, Value)>,
    scoring: Scoring,
    pre_filter: Option<&'static str>,
    /// Per node, why it does not fit.
    filter: Vec<&'static [&'static str]>,
    scores: Vec<i64>,
}

fn hosts(names: &[&str]) -> Vec<NodeInfo> {
    names
        .iter()
        .map(|name| plain_node(name, json!({HOSTNAME: name, NODE_KEY: name})))
        .collect()
}

fn zoned_nodes() -> Vec<NodeInfo> {
    ["a", "b", "c"]
        .iter()
        .flat_map(|zone| {
            ["a", "b"].map(|node| {
                plain_node(
                    &format!("zone-{zone}-node-{node}"),
                    json!({REGION: format!("region-{zone}"), ZONE: format!("zone-{zone}")}),
                )
            })
        })
        .collect()
}

fn local_volumes(class: &str, first: usize) -> Vec<(Resource, Value)> {
    let mut volumes = Vec::new();
    for (node, capacity) in [("a", "200Gi"), ("b", "100Gi")] {
        for i in first..first + 2 {
            volumes.push(pv(
                &format!("pv-{node}-{i}"),
                class,
                capacity,
                json!({HOSTNAME: [format!("node-{node}")]}),
            ));
        }
    }
    volumes
}

fn zonal_volumes() -> Vec<(Resource, Value)> {
    let mut volumes = Vec::new();
    for (zone, capacity) in [("a", "200Gi"), ("b", "100Gi")] {
        for i in 0..2 {
            volumes.push(pv(
                &format!("pv-{zone}-{i}"),
                WAIT_SC,
                capacity,
                json!({REGION: [format!("region-{zone}")], ZONE: [format!("zone-{zone}")]}),
            ));
        }
    }
    volumes
}

fn node_capacities(sizes: &[(&str, &str)]) -> Vec<(Resource, Value)> {
    sizes
        .iter()
        .map(|(node, size)| capacity(node, CAPACITY_SC, Some((NODE_KEY, node)), size, ""))
        .collect()
}

fn shape(points: &[(i64, i64)]) -> Scoring {
    Scoring {
        shape: Some(points.to_vec()),
        weight: 1,
    }
}

fn disabled() -> Scoring {
    Scoring {
        shape: None,
        weight: 1,
    }
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table")]
fn plugin() {
    const FITS: &[&str] = &[];
    const NO_VOLUME: &[&str] = &[BIND_CONFLICT];
    let one_node = || hosts(&["node-a"]);
    let three = || hosts(&["node-a", "node-b", "node-c"]);
    let base = || PluginCase {
        name: "",
        claims: &["pvc-a"],
        nodes: one_node(),
        objects: vec![],
        scoring: Scoring::default(),
        pre_filter: None,
        filter: vec![FITS],
        scores: vec![0],
    };
    let dynamic = pvc("pvc-dynamic", CAPACITY_SC, "10Gi", None);
    let cases = vec![
        PluginCase {
            name: "pod has not pvcs",
            claims: &[],
            ..base()
        },
        PluginCase {
            name: "all bound",
            objects: vec![
                pvc("pvc-a", WAIT_SC, "", Some("pv-a")),
                pv("pv-a", WAIT_SC, "0", json!({})),
            ],
            ..base()
        },
        PluginCase {
            name: "PVC does not exist",
            pre_filter: Some("persistentvolumeclaim \"pvc-a\" not found"),
            ..base()
        },
        PluginCase {
            name: "Part of PVCs do not exist",
            claims: &["pvc-a", "pvc-b"],
            objects: vec![pvc("pvc-a", WAIT_SC, "", Some("pv-a"))],
            pre_filter: Some("persistentvolumeclaim \"pvc-b\" not found"),
            ..base()
        },
        PluginCase {
            name: "immediate claims not bound",
            objects: vec![pvc("pvc-a", IMMEDIATE_SC, "", None)],
            pre_filter: Some(UNBOUND_IMMEDIATE),
            ..base()
        },
        PluginCase {
            name: "unbound claims no matches",
            objects: vec![pvc("pvc-a", WAIT_SC, "", None)],
            filter: vec![NO_VOLUME],
            ..base()
        },
        PluginCase {
            name: "bound and unbound unsatisfied",
            claims: &["pvc-a", "pvc-b"],
            nodes: vec![plain_node("node-a", json!({"foo": "barbar"}))],
            objects: vec![
                pvc("pvc-a", WAIT_SC, "", Some("pv-a")),
                pvc("pvc-b", WAIT_SC, "", None),
                pv("pv-a", WAIT_SC, "0", json!({"foo": ["bar"]})),
            ],
            filter: vec![&[NODE_CONFLICT, BIND_CONFLICT]],
            ..base()
        },
        PluginCase {
            name: "pv not found",
            objects: vec![pvc("pvc-a", WAIT_SC, "", Some("pv-a"))],
            filter: vec![&[VOLUME_NOT_EXIST]],
            ..base()
        },
        PluginCase {
            name: "pv not found claim lost",
            objects: vec![lost(pvc("pvc-a", WAIT_SC, "", Some("pv-a")))],
            pre_filter: Some(
                "persistentvolumeclaim \"pvc-a\" bound to non-existent persistentvolume \"pv-a\"",
            ),
            ..base()
        },
        PluginCase {
            name: "local volumes with close capacity are preferred",
            nodes: three(),
            objects: [
                vec![pvc("pvc-a", WAIT_SC, "50Gi", None)],
                local_volumes(WAIT_SC, 0),
            ]
            .concat(),
            filter: vec![FITS, FITS, NO_VOLUME],
            scores: vec![75, 50, 0],
            ..base()
        },
        PluginCase {
            name: "local volumes with close capacity are preferred (StorageCapacityScoring disabled)",
            nodes: three(),
            objects: [
                vec![pvc("pvc-a", WAIT_SC, "50Gi", None)],
                local_volumes(WAIT_SC, 0),
            ]
            .concat(),
            scoring: disabled(),
            filter: vec![FITS, FITS, NO_VOLUME],
            scores: vec![0, 0, 0],
            ..base()
        },
        PluginCase {
            name: "local volumes with close capacity are preferred (multiple pvcs)",
            claims: &["pvc-0", "pvc-1"],
            nodes: three(),
            objects: [
                vec![
                    pvc("pvc-0", WAIT_SC, "50Gi", None),
                    pvc("pvc-1", WAIT_HDD_SC, "100Gi", None),
                ],
                local_volumes(WAIT_SC, 0),
                local_volumes(WAIT_HDD_SC, 2),
            ]
            .concat(),
            filter: vec![FITS, FITS, NO_VOLUME],
            scores: vec![63, 25, 0],
            ..base()
        },
        PluginCase {
            name: "zonal volumes with close capacity are preferred",
            nodes: zoned_nodes(),
            objects: [vec![pvc("pvc-a", WAIT_SC, "50Gi", None)], zonal_volumes()].concat(),
            filter: vec![FITS, FITS, FITS, FITS, NO_VOLUME, NO_VOLUME],
            scores: vec![75, 75, 50, 50, 0, 0],
            ..base()
        },
        PluginCase {
            name: "zonal volumes with close capacity are preferred (StorageCapacityScoring disabled)",
            nodes: zoned_nodes(),
            objects: [vec![pvc("pvc-a", WAIT_SC, "50Gi", None)], zonal_volumes()].concat(),
            scoring: disabled(),
            filter: vec![FITS, FITS, FITS, FITS, NO_VOLUME, NO_VOLUME],
            scores: vec![0; 6],
            ..base()
        },
        PluginCase {
            name: "zonal volumes with close capacity are preferred (custom shape)",
            nodes: zoned_nodes(),
            objects: [vec![pvc("pvc-a", WAIT_SC, "50Gi", None)], zonal_volumes()].concat(),
            scoring: shape(&[(0, 0), (50, 3), (100, 5)]),
            filter: vec![FITS, FITS, FITS, FITS, NO_VOLUME, NO_VOLUME],
            scores: vec![15, 15, 30, 30, 0, 0],
            ..base()
        },
        PluginCase {
            name: "storage capacity score",
            claims: &["pvc-dynamic"],
            nodes: three(),
            objects: [
                vec![dynamic.clone()],
                node_capacities(&[("node-a", "100Gi"), ("node-b", "50Gi"), ("node-c", "10Gi")]),
            ]
            .concat(),
            filter: vec![FITS; 3],
            scores: vec![90, 80, 0],
            ..base()
        },
        PluginCase {
            name: "storage capacity score with static binds",
            claims: &["pvc-dynamic", "pvc-static"],
            nodes: three(),
            objects: [
                vec![
                    dynamic.clone(),
                    pvc("pvc-static", WAIT_SC, "50Gi", None),
                    pv(
                        "pv-static-a",
                        WAIT_SC,
                        "100Gi",
                        json!({HOSTNAME: ["node-a"]}),
                    ),
                    pv(
                        "pv-static-b",
                        WAIT_SC,
                        "100Gi",
                        json!({HOSTNAME: ["node-b"]}),
                    ),
                    pv(
                        "pv-static-c",
                        WAIT_SC,
                        "100Gi",
                        json!({HOSTNAME: ["node-c"]}),
                    ),
                ],
                node_capacities(&[("node-a", "100Gi"), ("node-b", "50Gi"), ("node-c", "10Gi")]),
            ]
            .concat(),
            filter: vec![FITS; 3],
            scores: vec![50, 50, 50],
            ..base()
        },
        PluginCase {
            name: "dynamic provisioning with multiple PVCs of the same StorageClass",
            claims: &["pvc-dynamic-0", "pvc-dynamic-1"],
            objects: [
                vec![
                    pvc("pvc-dynamic-0", CAPACITY_SC, "50Gi", None),
                    pvc("pvc-dynamic-1", CAPACITY_SC, "50Gi", None),
                ],
                node_capacities(&[("node-a", "100Gi")]),
            ]
            .concat(),
            ..base()
        },
        PluginCase {
            name: "prefer node with least allocatable",
            claims: &["pvc-dynamic"],
            nodes: three(),
            objects: [
                vec![dynamic.clone()],
                node_capacities(&[("node-a", "100Gi"), ("node-b", "20Gi"), ("node-c", "10Gi")]),
            ]
            .concat(),
            scoring: shape(&[(0, 0), (100, 10)]),
            filter: vec![FITS; 3],
            scores: vec![10, 50, 100],
            ..base()
        },
        PluginCase {
            name: "prefer node with maximum allocatable",
            claims: &["pvc-dynamic"],
            nodes: three(),
            objects: [
                vec![dynamic],
                node_capacities(&[("node-a", "100Gi"), ("node-b", "20Gi"), ("node-c", "10Gi")]),
            ]
            .concat(),
            scoring: shape(&[(0, 10), (100, 0)]),
            filter: vec![FITS; 3],
            scores: vec![90, 50, 0],
            ..base()
        },
    ];
    for case in cases {
        let name = case.name;
        let mut objects = plugin_classes();
        objects.extend(case.objects);
        let volumes = storage(&objects);
        let volume_list: Vec<Value> = case
            .claims
            .iter()
            .map(|claim| json!({"name": claim, "persistentVolumeClaim": {"claimName": claim}}))
            .collect();
        let pod = pod_in(
            "default",
            "pod-a",
            json!({}),
            json!({"volumes": volume_list}),
        );
        let claims = match volume_binding::pre_filter(&pod.info, &volumes) {
            Err(rejection) => {
                assert!(rejection.unresolvable, "{name}");
                assert_eq!(Some(&*rejection.message()), case.pre_filter, "{name}");
                continue;
            }
            Ok(claims) => {
                assert_eq!(case.pre_filter, None, "{name}");
                claims
            }
        };
        let Some(claims) = claims else {
            assert!(case.claims.is_empty(), "{name}");
            continue;
        };
        for (i, node) in case.nodes.iter().enumerate() {
            match volume_binding::filter(&claims, node, &volumes) {
                Ok(found) => {
                    assert!(case.filter[i].is_empty(), "{name}: {}", node.name());
                    assert_eq!(
                        volume_binding::score(&found, &case.scoring),
                        case.scores[i],
                        "{name}: {}",
                        node.name()
                    );
                }
                Err(rejection) => {
                    assert!(rejection.unresolvable, "{name}");
                    assert_eq!(
                        messages(&rejection),
                        case.filter[i],
                        "{name}: {}",
                        node.name()
                    );
                }
            }
        }
    }
}

// scorer_test.go: per class, requested and capacity.
#[test]
fn score_by_utilization() {
    let default = Scoring::default();
    let custom = shape(&[(50, 0), (80, 3), (100, 5)]);
    let cases: Vec<(&Scoring, &[(i64, i64)], i64)> = vec![
        (&default, &[(0, 100)], 100),
        (&default, &[(30, 100)], 70),
        (&default, &[(50, 100)], 50),
        (&default, &[(100, 100)], 0),
        (&default, &[(0, 100), (0, 100)], 100),
        (&default, &[(0, 100), (30, 100)], 85),
        (&default, &[(30, 100), (30, 100)], 70),
        (&default, &[(30, 100), (60, 100)], 55),
        (&default, &[(50, 100), (50, 100)], 50),
        (&default, &[(50, 100), (100, 100)], 25),
        (&default, &[(100, 100), (100, 100)], 0),
        (&custom, &[(0, 100), (0, 100)], 0),
        (&custom, &[(0, 100), (30, 100)], 0),
        (&custom, &[(30, 100), (30, 100)], 0),
        (&custom, &[(30, 100), (60, 100)], 5),
        (&custom, &[(50, 100), (100, 100)], 25),
        (&custom, &[(90, 100), (90, 100)], 40),
        (&custom, &[(100, 100), (100, 100)], 50),
    ];
    for (scoring, classes, want) in cases {
        let bindings = classes
            .iter()
            .enumerate()
            .map(|(i, (requested, capacity))| {
                let class = format!("class-{i}");
                Binding {
                    claim: decoded_claim(&claim(
                        "c",
                        &requested.to_string(),
                        State::Unbound,
                        &class,
                    )),
                    volume: decoded_volume(&volume("v", "", &capacity.to_string(), None, &class)),
                }
            })
            .collect();
        let pod_volumes = PodVolumes {
            bindings,
            provisions: vec![],
        };
        assert_eq!(
            volume_binding::score(&pod_volumes, scoring),
            want,
            "{classes:?}"
        );
    }
    // More requested than there is, and no capacity at all, count as full.
    let over = PodVolumes {
        bindings: vec![Binding {
            claim: decoded_claim(&claim("c", "2", State::Unbound, "x")),
            volume: decoded_volume(&volume("v", "", "0", None, "x")),
        }],
        provisions: vec![],
    };
    assert_eq!(volume_binding::score(&over, &default), 0);
    assert_eq!(volume_binding::score(&PodVolumes::default(), &default), 0);
}
