use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_scheduler::framework::{Cycle, Decision, Rng, place};
use v8s_scheduler::model::NodeInfo;
use v8s_scheduler::plugins::Plugin;
use v8s_scheduler::plugins::node_declared_features::REASON;

use crate::support::{pod, snapshot};

fn node(name: &str, features: &[&str]) -> NodeInfo {
    let node = json!({
        "metadata": {"name": name},
        "status": {
            "allocatable": {"cpu": "8", "memory": "16Gi", "pods": "110"},
            "declaredFeatures": features,
        },
    });
    NodeInfo::decode(&Object::from_bytes(Bytes::from(node.to_string())).unwrap()).unwrap()
}

/// A pod spec whose only container has these fields.
fn container(fields: Value) -> Value {
    let mut container = json!({"name": "c", "image": "img"});
    for (name, value) in fields.as_object().unwrap() {
        container[name] = value.clone();
    }
    json!({"containers": [container]})
}

fn spec(fields: Value) -> Value {
    let mut spec = container(json!({}));
    for (name, value) in fields.as_object().unwrap() {
        spec[name] = value.clone();
    }
    spec
}

#[test]
fn features_are_inferred_from_the_spec() {
    let certificate = |key: &str| {
        spec(json!({"volumes": [{"name": "v", "projected": {"sources": [
            {"podCertificate": {"signerName": "example.com/s", "keyType": key}},
        ]}}]}))
    };
    let cases: [(Value, &[&str]); 16] = [
        (spec(json!({})), &[]),
        (
            container(json!({"hostCgroupNamespace": false})),
            &["CgroupNamespacesSupport"],
        ),
        (
            container(json!({"securityContext": {"cgroupOptions": {"mountMode": "Writable"}}})),
            &["CgroupOptions"],
        ),
        (
            spec(json!({"podNetwork": "Isolated"})),
            &["NetworkIsolatedPods"],
        ),
        (spec(json!({"podNetwork": "Default"})), &[]),
        (
            spec(json!({"resources": {"limits": {"pids": "100"}}})),
            &["PerPodPIDLimit"],
        ),
        (certificate("MLDSA65"), &["PodCertificateMLDSA"]),
        (certificate("ED25519"), &[]),
        (
            container(json!({"restartPolicyRules": [{"action": "RestartAllContainers"}]})),
            &["RestartAllContainersOnContainerExits"],
        ),
        (
            container(json!({"restartPolicyRules": [{"action": "Restart"}]})),
            &[],
        ),
        (
            spec(json!({"securityContext": {"seccompProfile": {"type": "OCI"}}})),
            &["SecurityProfileOCI"],
        ),
        (
            container(json!({"securityContext": {"seccompProfile": {"type": "OCI"}}})),
            &["SecurityProfileOCI"],
        ),
        (
            spec(json!({"hostNetwork": true, "hostUsers": false})),
            &["UserNamespacesHostNetworkSupport"],
        ),
        (spec(json!({"hostUsers": false})), &[]),
        (
            container(json!({"volumeMounts": [{"name": "v", "bindMountOptions": ["noexec"]}]})),
            &["VolumeBindMountOptions"],
        ),
        (
            spec(json!({"ephemeralContainers": [{
                "name": "e",
                "securityContext": {"seccompProfile": {"type": "OCI"}},
            }]})),
            &["SecurityProfileOCI"],
        ),
    ];
    for (spec, expected) in cases {
        let pod = pod("p", json!({}), spec.clone());
        assert_eq!(pod.required_features, expected, "{spec}");
    }
}

#[test]
fn a_pod_goes_where_its_features_are() {
    let pod = pod(
        "p",
        json!({}),
        container(json!({"restartPolicyRules": [{"action": "RestartAllContainers"}]})),
    );
    let plain = || node("a", &["PodCertificateMLDSA"]);
    let cluster = snapshot(vec![
        plain(),
        node(
            "b",
            &[
                "PodCertificateMLDSA",
                "RestartAllContainersOnContainerExits",
            ],
        ),
    ]);
    let Decision::Node(chosen) = place(&pod, &cluster, &mut Rng::new(0)) else {
        panic!("node b declares the feature");
    };
    assert_eq!(chosen.name(), "b");

    let mut cluster = cluster;
    cluster.nodes = vec![Arc::new(plain())];
    let rejection = Cycle::new(&pod, &cluster)
        .unwrap()
        .filter(&cluster.nodes[0])
        .unwrap_err();
    assert_eq!(rejection.plugin, Plugin::NodeDeclaredFeatures);
    assert!(rejection.unresolvable, "evicting pods adds no feature");
    assert_eq!(rejection.message(), REASON);
}
