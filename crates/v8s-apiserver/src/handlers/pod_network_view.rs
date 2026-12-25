//! What a node is shown of pods it does not run. Its pod network enforces NetworkPolicies
//! and needs every pod's labels, addresses and named ports for that, so the network
//! identity of a node may list and watch all pods; what it is served of them is this view
//! and nothing else of their specs. The node identity is served the same of any pod
//! outside a request confined to its own.

use bytes::Bytes;
use serde_json::{Map, Value};
use v8s_api::ident::GroupVersionResource;

use crate::authn::UserInfo;
use crate::authz::node::{confined_to_node, node_name};

const METADATA: &[&str] = &[
    "name",
    "namespace",
    "uid",
    "resourceVersion",
    "generation",
    "creationTimestamp",
    "deletionTimestamp",
    "labels",
];
const SPEC: &[&str] = &["nodeName", "hostNetwork"];
const CONTAINER: &[&str] = &["name", "restartPolicy", "ports"];
const STATUS: &[&str] = &["phase", "podIP", "podIPs"];
/// The group of the credentials that the pod network and the service proxy of a node use.
const NODE_NETWORKS_GROUP: &str = "system:node-networks";

/// What tells the view of a pod from the pod where both are kept.
pub(super) const NAME: &str = "pod-network";

/// Whether a list or watch of `resource` by `user` is answered with the view.
pub(super) fn applies(
    user: &UserInfo,
    resource: &GroupVersionResource,
    field_selector: Option<&str>,
) -> bool {
    if !resource.group.as_str().is_empty() || resource.resource.as_str() != "pods" {
        return false;
    }
    if user.groups.iter().any(|group| group == NODE_NETWORKS_GROUP) {
        return true;
    }
    node_name(user).is_some_and(|node| {
        node.is_empty() || !confined_to_node(field_selector.unwrap_or_default(), node)
    })
}

fn kept(source: Option<&Value>, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|key| Some(((*key).to_owned(), source?.get(*key)?.clone())))
        .collect()
}

fn containers(spec: Option<&Value>, key: &str, into: &mut Map<String, Value>) {
    let Some(list) = spec
        .and_then(|spec| spec.get(key))
        .and_then(Value::as_array)
    else {
        return;
    };
    let list = list
        .iter()
        .map(|container| Value::Object(kept(Some(container), CONTAINER)))
        .collect();
    into.insert(key.to_owned(), Value::Array(list));
}

/// The view of one served pod. What is not a pod is shown as nothing at all.
pub(super) fn of(pod: &Bytes) -> Bytes {
    let Ok(pod) = serde_json::from_slice::<Value>(pod) else {
        return Bytes::from_static(b"{}");
    };
    let mut view = kept(Some(&pod), &["apiVersion", "kind"]);
    view.insert(
        "metadata".to_owned(),
        Value::Object(kept(pod.get("metadata"), METADATA)),
    );
    let mut spec = kept(pod.get("spec"), SPEC);
    containers(pod.get("spec"), "containers", &mut spec);
    containers(pod.get("spec"), "initContainers", &mut spec);
    view.insert("spec".to_owned(), Value::Object(spec));
    view.insert(
        "status".to_owned(),
        Value::Object(kept(pod.get("status"), STATUS)),
    );
    serde_json::to_vec(&Value::Object(view)).map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn user(name: &str, groups: &[&str]) -> UserInfo {
        UserInfo {
            name: name.to_owned(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ..UserInfo::default()
        }
    }

    #[test]
    fn only_a_nodes_own_pods_are_served_whole() {
        let pods = GroupVersionResource::from_static("", "v1", "pods");
        let secrets = GroupVersionResource::from_static("", "v1", "secrets");
        let node = user("system:node:n1", &["system:nodes"]);
        assert!(applies(&node, &pods, None));
        assert!(applies(&node, &pods, Some("metadata.name=p")));
        assert!(applies(&node, &pods, Some("spec.nodeName=n2")));
        assert!(applies(&node, &pods, Some("spec.nodeName!=n1")));
        assert!(!applies(&node, &pods, Some("spec.nodeName=n1")));
        assert!(!applies(
            &node,
            &pods,
            Some("status.phase=Running,spec.nodeName==n1")
        ));
        assert!(!applies(&node, &secrets, None));
        assert!(applies(
            &user("system:node:", &["system:nodes"]),
            &pods,
            Some("spec.nodeName=")
        ));
        assert!(!applies(&user("system:node:n1", &[]), &pods, None));
        assert!(!applies(&user("admin", &["system:masters"]), &pods, None));

        let network = user("system:node-network:n1", &["system:node-networks"]);
        assert!(applies(&network, &pods, None));
        assert!(applies(&network, &pods, Some("spec.nodeName=n1")));
        assert!(!applies(&network, &secrets, None));
    }

    #[test]
    fn the_view_keeps_what_policies_match_on_and_drops_the_rest() {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "p", "namespace": "ns", "uid": "u", "resourceVersion": "7",
                "labels": {"app": "web"},
                "annotations": {"note": "private"},
                "ownerReferences": [{"name": "rs"}],
                "managedFields": [{"manager": "m"}],
            },
            "spec": {
                "nodeName": "n2",
                "hostNetwork": false,
                "serviceAccountName": "sa",
                "volumes": [{"name": "v", "secret": {"secretName": "s"}}],
                "containers": [{
                    "name": "c", "image": "registry/private:1",
                    "env": [{"name": "PASSWORD", "value": "hunter2"}],
                    "args": ["--token=abc"],
                    "ports": [{"name": "http", "containerPort": 80, "protocol": "TCP"}],
                }],
                "initContainers": [{"name": "i", "restartPolicy": "Always", "command": ["x"]}],
            },
            "status": {
                "phase": "Running", "podIP": "10.0.0.5", "podIPs": [{"ip": "10.0.0.5"}],
                "hostIP": "192.0.2.1",
                "containerStatuses": [{"name": "c", "imageID": "sha256:1"}],
            },
        });
        let view: Value = serde_json::from_slice(&of(&Bytes::from(pod.to_string()))).unwrap();
        assert_eq!(
            view,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "p", "namespace": "ns", "uid": "u", "resourceVersion": "7",
                    "labels": {"app": "web"},
                },
                "spec": {
                    "nodeName": "n2",
                    "hostNetwork": false,
                    "containers": [{
                        "name": "c",
                        "ports": [{"name": "http", "containerPort": 80, "protocol": "TCP"}],
                    }],
                    "initContainers": [{"name": "i", "restartPolicy": "Always"}],
                },
                "status": {
                    "phase": "Running", "podIP": "10.0.0.5", "podIPs": [{"ip": "10.0.0.5"}],
                },
            })
        );
        assert_eq!(&of(&Bytes::from_static(b"[")), &Bytes::from_static(b"{}"));
    }

    #[test]
    fn the_view_is_a_pod_in_json_and_in_protobuf() {
        use super::super::protobuf::{Encodings, to_json};

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "p", "namespace": "ns", "uid": "u", "resourceVersion": "7",
                "creationTimestamp": "2020-01-01T00:00:00Z",
                "labels": {"app": "web"},
            },
            "spec": {
                "nodeName": "n2",
                "containers": [{
                    "name": "c", "image": "registry/private:1",
                    "env": [{"name": "PASSWORD", "value": "hunter2"}],
                    "ports": [{"name": "http", "containerPort": 80, "protocol": "TCP"}],
                }],
                "initContainers": [{"name": "i", "image": "registry/private:2"}],
            },
            "status": {"phase": "Running", "podIP": "10.0.0.5", "podIPs": [{"ip": "10.0.0.5"}]},
        });
        let stored = Bytes::from(pod.to_string());
        let view = of(&stored);
        let shown: Value = serde_json::from_slice(&view).unwrap();
        // A container without an image is still one: every reader finds name and ports.
        let read = |pod: &Value| {
            let container = &pod["spec"]["containers"][0];
            assert_eq!(pod["metadata"]["name"], "p");
            assert_eq!(pod["metadata"]["labels"]["app"], "web");
            assert_eq!(pod["spec"]["nodeName"], "n2");
            assert_eq!(container["name"], "c");
            assert_eq!(container["ports"][0]["name"], "http");
            assert_eq!(container["ports"][0]["containerPort"], 80);
            assert_eq!(pod["spec"]["initContainers"][0]["name"], "i");
            assert_eq!(pod["status"]["podIPs"][0]["ip"], "10.0.0.5");
            assert!(container.get("env").is_none());
            assert!(!pod.to_string().contains("registry/private"));
        };
        read(&shown);

        let encodings = Encodings::default();
        let viewed = encodings.of_view(NAME);
        // The stored pod encoded first must not be what the view is answered with.
        encodings.body(&stored).unwrap();
        let body = viewed.body(&view).unwrap();
        let back: Value = serde_json::from_slice(&to_json(&body, ("", "")).unwrap()).unwrap();
        read(&back);
        assert_eq!(back["kind"], "Pod");
        for event in ["ADDED", "MODIFIED", "DELETED"] {
            encodings.frame(event, &stored).unwrap();
            let frame = viewed.frame(event, &view).unwrap();
            assert!(!frame.windows(7).any(|w| w == b"hunter2"), "{event}");
            assert!(
                !frame.windows(16).any(|w| w == b"registry/private"),
                "{event}"
            );
        }
    }
}
