//! Which stored objects belong to a node, for the node authorizer. Answered from the
//! store at the moment of the question, so it holds no state of its own.

use serde_json::Value;
use v8s_store::Range;

use super::Registry;
use crate::authz::node::{NodeGraph, NodeObject};

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn list<'a>(object: &'a Value, pointer: &str) -> impl Iterator<Item = &'a Value> {
    object
        .pointer(pointer)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Whether a pod's spec or status names the object.
fn pod_uses(pod: &Value, kind: NodeObject, name: &str) -> bool {
    let named = |value: &Value, pointer: &str| text(value, pointer) == name;
    match kind {
        NodeObject::ServiceAccount => named(pod, "/spec/serviceAccountName"),
        NodeObject::PersistentVolumeClaim => list(pod, "/spec/volumes").any(|volume| {
            let generated = format!("{}-{}", text(pod, "/metadata/name"), text(volume, "/name"));
            named(volume, "/persistentVolumeClaim/claimName")
                || (volume.get("ephemeral").is_some() && generated == name)
        }),
        NodeObject::ResourceClaim => {
            list(pod, "/spec/resourceClaims").any(|claim| named(claim, "/resourceClaimName"))
                || list(pod, "/status/resourceClaimStatuses")
                    .any(|claim| named(claim, "/resourceClaimName"))
                || named(pod, "/status/extendedResourceClaimStatus/resourceClaimName")
        }
        NodeObject::Secret | NodeObject::ConfigMap => {
            let secret = kind == NodeObject::Secret;
            let in_containers = [
                "/spec/containers",
                "/spec/initContainers",
                "/spec/ephemeralContainers",
            ]
            .into_iter()
            .flat_map(|containers| list(pod, containers))
            .any(|container| {
                let (key_ref, from_ref) = if secret {
                    ("/valueFrom/secretKeyRef/name", "/secretRef/name")
                } else {
                    ("/valueFrom/configMapKeyRef/name", "/configMapRef/name")
                };
                list(container, "/env").any(|env| named(env, key_ref))
                    || list(container, "/envFrom").any(|from| named(from, from_ref))
            });
            let in_volumes = list(pod, "/spec/volumes").any(|volume| {
                let projected = list(volume, "/projected/sources").any(|source| {
                    named(
                        source,
                        if secret {
                            "/secret/name"
                        } else {
                            "/configMap/name"
                        },
                    )
                });
                if secret {
                    projected
                        || named(volume, "/secret/secretName")
                        || named(volume, "/azureFile/secretName")
                        || references_secret(volume, name)
                } else {
                    projected || named(volume, "/configMap/name")
                }
            });
            let pulls =
                secret && list(pod, "/spec/imagePullSecrets").any(|pull| named(pull, "/name"));
            in_containers || in_volumes || pulls
        }
        _ => false,
    }
}

/// Whether any `secretRef`-like field below `value` names the Secret.
fn references_secret(value: &Value, name: &str) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, field)| {
            let is_reference = key.ends_with("secretRef") || key.ends_with("SecretRef");
            (is_reference && text(field, "/name") == name) || references_secret(field, name)
        }),
        Value::Array(items) => items.iter().any(|item| references_secret(item, name)),
        _ => false,
    }
}

fn or<'a>(text: &'a str, fallback: &'a str) -> &'a str {
    if text.is_empty() { fallback } else { text }
}

/// The Secrets a node needs to mount the volume, as `(namespace, name)`: the references
/// of its source that a kubelet uses. Those of a CSI driver's controller side are not
/// among them. A reference without a namespace of its own means the claim's.
fn volume_secrets(volume: &Value) -> Vec<(&str, &str)> {
    let claim_namespace = text(volume, "/spec/claimRef/namespace");
    let or_claims = |namespace| or(namespace, claim_namespace);
    let Some(spec) = volume.get("spec") else {
        return Vec::new();
    };
    let mut secrets = vec![(
        or_claims(text(spec, "/azureFile/secretNamespace")),
        text(spec, "/azureFile/secretName"),
    )];
    for source in ["cephfs", "flexVolume", "rbd", "scaleIO", "iscsi"] {
        let reference = format!("/{source}/secretRef");
        if let Some(reference) = spec.pointer(&reference) {
            secrets.push((
                or_claims(text(reference, "/namespace")),
                text(reference, "/name"),
            ));
        }
    }
    for reference in [
        "/cinder/secretRef",
        "/storageos/secretRef",
        "/csi/nodePublishSecretRef",
        "/csi/nodeStageSecretRef",
        "/csi/nodeExpandSecretRef",
    ] {
        if let Some(reference) = spec.pointer(reference) {
            secrets.push((text(reference, "/namespace"), text(reference, "/name")));
        }
    }
    secrets.retain(|(_, name)| !name.is_empty());
    secrets
}

impl Registry {
    fn object(&self, group: &str, resource: &str, namespace: &str, name: &str) -> Option<Value> {
        serde_json::from_slice(&self.stored(group, resource, namespace, name)?).ok()
    }

    fn objects(&self, group: &str, resource: &str, namespace: &str) -> Vec<Value> {
        let Some(info) = self.catalog().served(group, resource) else {
            return Vec::new();
        };
        let prefix = info.prefix((!namespace.is_empty()).then_some(namespace));
        let range = Range {
            prefix: &prefix,
            ..Range::default()
        };
        let Ok(page) = self.store().range(range) else {
            return Vec::new();
        };
        let parsed = page
            .items
            .iter()
            .filter_map(|kv| serde_json::from_slice(&kv.value.bytes).ok());
        parsed.collect()
    }

    fn pod_on_node_uses(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> bool {
        self.objects("", "pods", namespace)
            .iter()
            .any(|pod| text(pod, "/spec/nodeName") == node && pod_uses(pod, kind, name))
    }

    /// Whether the volume is bound to a claim that a pod of the node uses.
    fn volume_on_node(&self, node: &str, volume: &Value) -> bool {
        let claim = (
            text(volume, "/spec/claimRef/namespace"),
            text(volume, "/spec/claimRef/name"),
        );
        !claim.1.is_empty()
            && self.pod_on_node_uses(node, NodeObject::PersistentVolumeClaim, claim.0, claim.1)
    }
}

impl NodeGraph for Registry {
    fn is_related(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> bool {
        if node.is_empty() || name.is_empty() {
            return false;
        }
        let on_node = |group: &str, resource: &str| {
            self.object(group, resource, namespace, name)
                .is_some_and(|object| text(&object, "/spec/nodeName") == node)
        };
        match kind {
            NodeObject::Pod => on_node("", "pods"),
            NodeObject::VolumeAttachment => on_node("storage.k8s.io", "volumeattachments"),
            NodeObject::ResourceSlice => on_node("resource.k8s.io", "resourceslices"),
            NodeObject::PodCertificateRequest => {
                on_node("certificates.k8s.io", "podcertificaterequests")
            }
            NodeObject::PersistentVolume => self
                .object("", "persistentvolumes", "", name)
                .is_some_and(|volume| self.volume_on_node(node, &volume)),
            NodeObject::Secret => {
                self.pod_on_node_uses(node, kind, namespace, name)
                    || self
                        .objects("", "persistentvolumes", "")
                        .iter()
                        .any(|volume| {
                            volume_secrets(volume).contains(&(namespace, name))
                                && self.volume_on_node(node, volume)
                        })
            }
            NodeObject::ConfigMap
            | NodeObject::ServiceAccount
            | NodeObject::PersistentVolumeClaim
            | NodeObject::ResourceClaim => self.pod_on_node_uses(node, kind, namespace, name),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn pods_name_what_they_use() {
        let pod = json!({
            "metadata": {"name": "p"},
            "spec": {
                "serviceAccountName": "sa",
                "imagePullSecrets": [{"name": "pull"}],
                "containers": [{
                    "env": [{"valueFrom": {"secretKeyRef": {"name": "env-secret"}}}],
                    "envFrom": [{"configMapRef": {"name": "env-config"}}],
                }],
                "volumes": [
                    {"name": "a", "secret": {"secretName": "vol-secret"}},
                    {"name": "b", "projected": {"sources": [{"configMap": {"name": "projected"}}]}},
                    {"name": "c", "persistentVolumeClaim": {"claimName": "claim"}},
                    {"name": "d", "ephemeral": {}},
                    {"name": "e", "csi": {"nodePublishSecretRef": {"name": "csi-secret"}}},
                ],
                "resourceClaims": [{"resourceClaimName": "gpu"}],
            },
            "status": {
                "resourceClaimStatuses": [{"resourceClaimName": "p-generated"}],
                "extendedResourceClaimStatus": {"resourceClaimName": "p-extended"},
            },
        });
        let uses = [
            (NodeObject::ServiceAccount, "sa"),
            (NodeObject::Secret, "pull"),
            (NodeObject::Secret, "env-secret"),
            (NodeObject::Secret, "vol-secret"),
            (NodeObject::Secret, "csi-secret"),
            (NodeObject::ConfigMap, "env-config"),
            (NodeObject::ConfigMap, "projected"),
            (NodeObject::PersistentVolumeClaim, "claim"),
            (NodeObject::PersistentVolumeClaim, "p-d"),
            (NodeObject::ResourceClaim, "gpu"),
            (NodeObject::ResourceClaim, "p-generated"),
            (NodeObject::ResourceClaim, "p-extended"),
        ];
        for (kind, name) in uses {
            assert!(pod_uses(&pod, kind, name), "{kind:?} {name}");
        }
        assert!(!pod_uses(&pod, NodeObject::Secret, "env-config"));
        assert!(!pod_uses(&pod, NodeObject::ConfigMap, "vol-secret"));
        assert!(!pod_uses(&pod, NodeObject::PersistentVolumeClaim, "p-a"));
    }

    #[test]
    fn a_volume_gives_a_node_its_node_side_secrets_only() {
        let reference = |name: &str| json!({"name": name, "namespace": "storage"});
        let csi = json!({
            "spec": {
                "claimRef": {"namespace": "apps", "name": "claim"},
                "csi": {
                    "controllerPublishSecretRef": reference("controller-publish"),
                    "controllerExpandSecretRef": reference("controller-expand"),
                    "nodePublishSecretRef": reference("node-publish"),
                    "nodeStageSecretRef": reference("node-stage"),
                    "nodeExpandSecretRef": reference("node-expand"),
                },
            },
        });
        assert_eq!(
            volume_secrets(&csi),
            [
                ("storage", "node-publish"),
                ("storage", "node-stage"),
                ("storage", "node-expand"),
            ]
        );

        // Where a reference may leave its namespace out, it means the claim's.
        let source = |source: Value| {
            let mut spec = source;
            spec["claimRef"] = json!({"namespace": "apps", "name": "claim"});
            json!({"spec": spec})
        };
        let rbd = source(json!({"rbd": {"secretRef": {"name": "ceph"}}}));
        assert_eq!(volume_secrets(&rbd), [("apps", "ceph")]);
        let elsewhere =
            source(json!({"cephfs": {"secretRef": {"name": "ceph", "namespace": "storage"}}}));
        assert_eq!(volume_secrets(&elsewhere), [("storage", "ceph")]);
        let azure = source(json!({"azureFile": {"secretName": "account", "shareName": "s"}}));
        assert_eq!(volume_secrets(&azure), [("apps", "account")]);
        let local = source(json!({"hostPath": {"path": "/data"}}));
        assert!(volume_secrets(&local).is_empty());
    }
}
