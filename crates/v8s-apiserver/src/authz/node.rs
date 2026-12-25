//! The node authorizer: a kubelet may read and write only what belongs to
//! its node. Which objects those are is answered by a [`NodeGraph`].

use v8s_api::selector::{FieldSelector, Operator};

use super::rbac::PolicyRule;
use super::{Attributes, Authorization, Authorizer};
use crate::authn::UserInfo;

pub const NODES_GROUP: &str = "system:nodes";
pub const NODE_USER_PREFIX: &str = "system:node:";
/// The user a node's service proxy and pod network are.
pub const NODE_NETWORK_USER_PREFIX: &str = "system:node-network:";
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

/// The kinds of object whose access depends on a relationship to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeObject {
    ConfigMap,
    Secret,
    ServiceAccount,
    PersistentVolumeClaim,
    PersistentVolume,
    ResourceClaim,
    VolumeAttachment,
    ResourceSlice,
    Pod,
    PodCertificateRequest,
}

/// The relationships between nodes and the objects their pods use.
///
/// The implementation keeps these edges current from the stored objects,
/// all pointing towards the node:
///
/// - pod → node, once `spec.nodeName` is set;
/// - secret, configmap, serviceaccount, persistentvolumeclaim and
///   resourceclaim → every pod whose spec references them (volumes,
///   projected sources, env, envFrom, image pull secrets, the service
///   account, resource claims and their generated names in status);
/// - persistentvolume → the claim it is bound to (`spec.claimRef`);
/// - secret → every persistentvolume whose volume source references it;
/// - volumeattachment → node (`spec.nodeName`);
/// - resourceslice → node (`spec.nodeName`);
/// - podcertificaterequest → node (`spec.nodeName`).
pub trait NodeGraph: Send + Sync {
    /// Whether a path leads from the object to `node`. `namespace` is empty
    /// for cluster-scoped kinds. False for unknown nodes and objects.
    fn is_related(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> bool;
}

/// The node a user is the kubelet of: `Some("")` for a member of the nodes
/// group whose name carries no node name.
pub fn node_name(user: &UserInfo) -> Option<&str> {
    let name = user.name.strip_prefix(NODE_USER_PREFIX)?;
    user.groups
        .iter()
        .any(|group| group == NODES_GROUP)
        .then_some(name)
}

pub struct NodeAuthorizer<G> {
    graph: G,
    /// What every node may do regardless of relationships.
    rules: Vec<PolicyRule>,
}

impl<G: NodeGraph> NodeAuthorizer<G> {
    /// `rules` are the rules of the `system:node` ClusterRole.
    pub fn new(graph: G, rules: Vec<PolicyRule>) -> Self {
        Self { graph, rules }
    }

    fn related(&self, node: &str, kind: NodeObject, attributes: &Attributes<'_>) -> Authorization {
        if attributes.name.is_empty() {
            return Authorization::no_opinion("No Object name found");
        }
        if self
            .graph
            .is_related(node, kind, attributes.namespace, attributes.name)
        {
            Authorization::allow("")
        } else {
            Authorization::no_opinion(format!(
                "no relationship found between node '{node}' and this object"
            ))
        }
    }

    fn get(&self, node: &str, kind: NodeObject, attributes: &Attributes<'_>) -> Authorization {
        if attributes.verb != "get" {
            return Authorization::no_opinion("can only get individual resources of this type");
        }
        if !attributes.subresource.is_empty() {
            return Authorization::no_opinion("cannot get subresource");
        }
        self.related(node, kind, attributes)
    }

    fn read_namespaced(
        &self,
        node: &str,
        kind: NodeObject,
        attributes: &Attributes<'_>,
    ) -> Authorization {
        if !matches!(attributes.verb, "get" | "list" | "watch") {
            return Authorization::no_opinion("can only read resources of this type");
        }
        if !attributes.subresource.is_empty() {
            return Authorization::no_opinion("cannot read subresource");
        }
        if attributes.namespace.is_empty() {
            return Authorization::no_opinion("can only read namespaced object of this type");
        }
        self.related(node, kind, attributes)
    }

    fn claim(&self, node: &str, attributes: &Attributes<'_>) -> Authorization {
        if attributes.subresource != "status" {
            return self.get(node, NodeObject::PersistentVolumeClaim, attributes);
        }
        if !matches!(attributes.verb, "update" | "patch") {
            return Authorization::no_opinion("can only get/update/patch this type");
        }
        self.related(node, NodeObject::PersistentVolumeClaim, attributes)
    }

    fn service_account(&self, node: &str, attributes: &Attributes<'_>) -> Authorization {
        if attributes.verb == "get" && attributes.subresource.is_empty() {
            return self.read_namespaced(node, NodeObject::ServiceAccount, attributes);
        }
        if attributes.verb != "create" || attributes.name.is_empty() {
            return Authorization::no_opinion(
                "can only create tokens for individual service accounts",
            );
        }
        if attributes.subresource != "token" {
            return Authorization::no_opinion(
                "can only create token subresource of serviceaccount",
            );
        }
        self.related(node, NodeObject::ServiceAccount, attributes)
    }

    fn resource_slice(&self, node: &str, attributes: &Attributes<'_>) -> Authorization {
        if !attributes.subresource.is_empty() {
            return Authorization::no_opinion("cannot authorize ResourceSlice subresources");
        }
        match attributes.verb {
            "create" => Authorization::allow(""),
            "get" | "update" | "patch" | "delete" => {
                self.related(node, NodeObject::ResourceSlice, attributes)
            }
            "watch" | "list" | "deletecollection" if selects_node(attributes, node) => {
                Authorization::allow("")
            }
            "watch" | "list" | "deletecollection" => Authorization::no_opinion(
                "can only list/watch/deletecollection resourceslices with nodeName field selector",
            ),
            _ => Authorization::no_opinion(
                "only the following verbs are allowed for a ResourceSlice: get, watch, list, create, update, patch, delete, deletecollection",
            ),
        }
    }

    fn pod_certificate_request(&self, node: &str, attributes: &Attributes<'_>) -> Authorization {
        if !attributes.subresource.is_empty() {
            return Authorization::no_opinion(
                "nodes may not access the status subresource of PodCertificateRequests",
            );
        }
        match attributes.verb {
            "create" => Authorization::allow(""),
            "get" => self.related(node, NodeObject::PodCertificateRequest, attributes),
            "list" | "watch" if selects_node(attributes, node) => Authorization::allow(""),
            "list" | "watch" => Authorization::no_opinion(
                "can only list/watch podcertificaterequests with nodeName field selector",
            ),
            verb => {
                Authorization::no_opinion(format!("nodes may not {verb} podcertificaterequests"))
            }
        }
    }

    fn pod(&self, node: &str, attributes: &Attributes<'_>) -> Authorization {
        match (attributes.subresource, attributes.verb) {
            ("", "get") => self.get(node, NodeObject::Pod, attributes),
            ("", "list" | "watch") if selects_node(attributes, node) => Authorization::allow(""),
            ("", "list" | "watch") if !attributes.name.is_empty() => {
                self.related(node, NodeObject::Pod, attributes)
            }
            ("", "list" | "watch") => Authorization::no_opinion(
                "can only list/watch pods with spec.nodeName field selector",
            ),
            ("", "create" | "delete") | ("status", "update" | "patch") | ("eviction", "create") => {
                Authorization::allow("")
            }
            _ => Authorization::no_opinion(""),
        }
    }
}

/// Whether the request's field selector restricts it to objects of `node`.
fn selects_node(attributes: &Attributes<'_>, node: &str) -> bool {
    confined_to_node(attributes.field_selector, node)
}

/// Whether a field selector restricts what it selects to objects of `node`.
pub fn confined_to_node(field_selector: &str, node: &str) -> bool {
    FieldSelector::parse(field_selector).is_ok_and(|selector| {
        selector.requirements().iter().any(|requirement| {
            &*requirement.field == "spec.nodeName"
                && requirement.operator != Operator::NotEquals
                && &*requirement.value == node
        })
    })
}

/// An object named like the node; a node may create one before the name is known.
fn own_object(
    node: &str,
    attributes: &Attributes<'_>,
    verbs: &[&str],
    verbs_message: &str,
    name_message: &str,
) -> Authorization {
    if !verbs.contains(&attributes.verb) {
        return Authorization::no_opinion(verbs_message);
    }
    if attributes.verb != "create" && attributes.name != node {
        return Authorization::no_opinion(name_message);
    }
    Authorization::allow("")
}

fn lease(node: &str, attributes: &Attributes<'_>) -> Authorization {
    let verbs = ["get", "create", "update", "patch", "delete"];
    let verbs_message = "can only get, create, update, patch, or delete a node lease";
    if verbs.contains(&attributes.verb) && attributes.namespace != NODE_LEASE_NAMESPACE {
        return Authorization::no_opinion(format!(
            "can only access leases in the {NODE_LEASE_NAMESPACE:?} system namespace"
        ));
    }
    let name_message = "can only access node lease with the same name as the requesting node";
    own_object(node, attributes, &verbs, verbs_message, name_message)
}

fn csi_node(node: &str, attributes: &Attributes<'_>) -> Authorization {
    let name_message = "can only access CSINode with the same name as the requesting node";
    match attributes.subresource {
        "" => own_object(
            node,
            attributes,
            &["get", "create", "update", "patch", "delete"],
            "can only get, create, update, patch, or delete a CSINode",
            name_message,
        ),
        "status" => own_object(
            node,
            attributes,
            &["get", "update", "patch"],
            "can only get, update, or patch CSINode status",
            name_message,
        ),
        _ => Authorization::no_opinion("cannot authorize CSINode subresources"),
    }
}

fn node_object(node: &str, attributes: &Attributes<'_>) -> Authorization {
    match (attributes.subresource, attributes.verb) {
        ("", "create" | "update" | "patch") | ("status", "update" | "patch") => {
            Authorization::allow("")
        }
        ("", "get" | "list" | "watch") if attributes.name == node => Authorization::allow(""),
        ("", "get" | "list" | "watch") if attributes.name.is_empty() => Authorization::no_opinion(
            format!("node '{node}' cannot read all nodes, only its own Node object"),
        ),
        ("", "get" | "list" | "watch") => Authorization::no_opinion(format!(
            "node '{node}' cannot read '{}', only its own Node object",
            attributes.name
        )),
        _ => Authorization::no_opinion(""),
    }
}

impl<G: NodeGraph> Authorizer for NodeAuthorizer<G> {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let Some(node) = node_name(attributes.user) else {
            return Authorization::no_opinion("");
        };
        if node.is_empty() {
            return Authorization::no_opinion(format!(
                "unknown node for user {:?}",
                attributes.user.name
            ));
        }
        if attributes.is_resource_request {
            match (attributes.api_group, attributes.resource) {
                ("", "secrets") => {
                    return self.read_namespaced(node, NodeObject::Secret, attributes);
                }
                ("", "configmaps") => {
                    return self.read_namespaced(node, NodeObject::ConfigMap, attributes);
                }
                ("", "persistentvolumeclaims") => return self.claim(node, attributes),
                ("", "persistentvolumes") => {
                    return self.get(node, NodeObject::PersistentVolume, attributes);
                }
                ("resource.k8s.io", "resourceclaims") => {
                    return self.get(node, NodeObject::ResourceClaim, attributes);
                }
                ("storage.k8s.io", "volumeattachments") => {
                    return self.get(node, NodeObject::VolumeAttachment, attributes);
                }
                ("", "serviceaccounts") => return self.service_account(node, attributes),
                ("coordination.k8s.io", "leases") => return lease(node, attributes),
                ("storage.k8s.io", "csinodes") => return csi_node(node, attributes),
                ("resource.k8s.io", "resourceslices") => {
                    return self.resource_slice(node, attributes);
                }
                ("", "nodes") => return node_object(node, attributes),
                ("", "pods") => return self.pod(node, attributes),
                ("certificates.k8s.io", "podcertificaterequests") => {
                    return self.pod_certificate_request(node, attributes);
                }
                _ => {}
            }
        }
        if self.rules.iter().any(|rule| rule.allows(attributes)) {
            Authorization::allow("")
        } else {
            Authorization::no_opinion("")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::authz::bootstrap_policy::Policy;
    use crate::authz::testing::{resource, user};

    /// node0 runs pod0 (namespace ns0), which uses one object of every kind, all named `<kind>0`.
    struct Graph(HashSet<(&'static str, NodeObject, &'static str, &'static str)>);

    impl NodeGraph for Graph {
        fn is_related(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> bool {
            self.0
                .iter()
                .any(|(n, k, ns, o)| *n == node && *k == kind && *ns == namespace && *o == name)
        }
    }

    fn authorizer() -> NodeAuthorizer<Graph> {
        let graph = Graph(HashSet::from([
            ("node0", NodeObject::Pod, "ns0", "pod0"),
            ("node0", NodeObject::Secret, "ns0", "secret0"),
            ("node0", NodeObject::ConfigMap, "ns0", "configmap0"),
            ("node0", NodeObject::ServiceAccount, "ns0", "sa0"),
            ("node0", NodeObject::PersistentVolumeClaim, "ns0", "pvc0"),
            ("node0", NodeObject::PersistentVolume, "", "pv0"),
            ("node0", NodeObject::ResourceClaim, "ns0", "claim0"),
            ("node0", NodeObject::VolumeAttachment, "", "attachment0"),
            ("node0", NodeObject::ResourceSlice, "", "slice0"),
            ("node0", NodeObject::PodCertificateRequest, "ns0", "pcr0"),
        ]));
        NodeAuthorizer::new(graph, Policy::load().unwrap().node_rules().unwrap())
    }

    type Request = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );

    /// verb, group, resource, subresource, namespace, name, field selector
    fn decide(
        authorizer: &NodeAuthorizer<Graph>,
        who: &UserInfo,
        request: Request,
    ) -> Authorization {
        let (verb, group, res, subresource, namespace, name, field_selector) = request;
        authorizer.authorize(&Attributes {
            subresource,
            namespace,
            name,
            field_selector,
            ..resource(who, verb, group, res)
        })
    }

    #[test]
    fn node_identity() {
        assert_eq!(
            node_name(&user("system:node:n1", &["system:nodes"])),
            Some("n1")
        );
        assert_eq!(
            node_name(&user("system:node:", &["system:nodes"])),
            Some("")
        );
        assert_eq!(
            node_name(&user("system:node:n1", &["system:authenticated"])),
            None
        );
        assert_eq!(node_name(&user("n1", &["system:nodes"])), None);

        let authorizer = authorizer();
        let request = ("get", "", "secrets", "", "ns0", "secret0", "");
        assert!(
            decide(
                &authorizer,
                &user("system:node:node0", &["system:nodes"]),
                request
            )
            .is_allowed()
        );
        for other in [
            user("system:node:node0", &[]),
            user("node0", &["system:nodes"]),
        ] {
            assert_eq!(
                decide(&authorizer, &other, request),
                Authorization::no_opinion("")
            );
        }
        assert_eq!(
            decide(
                &authorizer,
                &user("system:node:", &["system:nodes"]),
                request
            ),
            Authorization::no_opinion(r#"unknown node for user "system:node:""#)
        );
    }

    #[test]
    fn decisions() {
        let authorizer = authorizer();
        let node0 = user("system:node:node0", &["system:nodes"]);
        let unrelated = "no relationship found between node 'node0' and this object";
        let node_filter = "spec.nodeName=node0";
        let cases: Vec<(Request, Result<(), &str>)> = vec![
            // Objects of the node's pods.
            (("get", "", "secrets", "", "ns0", "secret0", ""), Ok(())),
            (("list", "", "secrets", "", "ns0", "secret0", ""), Ok(())),
            (("watch", "", "secrets", "", "ns0", "secret0", ""), Ok(())),
            (
                ("get", "", "secrets", "", "ns0", "secret1", ""),
                Err(unrelated),
            ),
            (
                ("get", "", "secrets", "", "ns1", "secret0", ""),
                Err(unrelated),
            ),
            (
                ("list", "", "secrets", "", "ns0", "", ""),
                Err("No Object name found"),
            ),
            (
                ("list", "", "secrets", "", "", "secret0", ""),
                Err("can only read namespaced object of this type"),
            ),
            (
                ("update", "", "secrets", "", "ns0", "secret0", ""),
                Err("can only read resources of this type"),
            ),
            (
                ("get", "", "secrets", "status", "ns0", "secret0", ""),
                Err("cannot read subresource"),
            ),
            (
                ("get", "", "configmaps", "", "ns0", "configmap0", ""),
                Ok(()),
            ),
            (
                ("get", "", "configmaps", "", "ns0", "configmap1", ""),
                Err(unrelated),
            ),
            (
                ("delete", "", "configmaps", "", "ns0", "configmap0", ""),
                Err("can only read resources of this type"),
            ),
            (
                ("get", "", "persistentvolumeclaims", "", "ns0", "pvc0", ""),
                Ok(()),
            ),
            (
                ("list", "", "persistentvolumeclaims", "", "ns0", "pvc0", ""),
                Err("can only get individual resources of this type"),
            ),
            (
                ("get", "", "persistentvolumeclaims", "", "ns0", "pvc1", ""),
                Err(unrelated),
            ),
            (
                (
                    "update",
                    "",
                    "persistentvolumeclaims",
                    "status",
                    "ns0",
                    "pvc0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "patch",
                    "",
                    "persistentvolumeclaims",
                    "status",
                    "ns0",
                    "pvc0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "patch",
                    "",
                    "persistentvolumeclaims",
                    "status",
                    "ns0",
                    "pvc1",
                    "",
                ),
                Err(unrelated),
            ),
            (
                (
                    "get",
                    "",
                    "persistentvolumeclaims",
                    "status",
                    "ns0",
                    "pvc0",
                    "",
                ),
                Err("can only get/update/patch this type"),
            ),
            (
                (
                    "update",
                    "",
                    "persistentvolumeclaims",
                    "",
                    "ns0",
                    "pvc0",
                    "",
                ),
                Err("can only get individual resources of this type"),
            ),
            (("get", "", "persistentvolumes", "", "", "pv0", ""), Ok(())),
            (
                ("get", "", "persistentvolumes", "", "", "pv1", ""),
                Err(unrelated),
            ),
            (
                ("get", "", "persistentvolumes", "status", "", "pv0", ""),
                Err("cannot get subresource"),
            ),
            (
                (
                    "get",
                    "resource.k8s.io",
                    "resourceclaims",
                    "",
                    "ns0",
                    "claim0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "resource.k8s.io",
                    "resourceclaims",
                    "",
                    "ns0",
                    "claim1",
                    "",
                ),
                Err(unrelated),
            ),
            (
                (
                    "get",
                    "storage.k8s.io",
                    "volumeattachments",
                    "",
                    "",
                    "attachment0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "storage.k8s.io",
                    "volumeattachments",
                    "",
                    "",
                    "attachment1",
                    "",
                ),
                Err(unrelated),
            ),
            (
                (
                    "delete",
                    "storage.k8s.io",
                    "volumeattachments",
                    "",
                    "",
                    "attachment0",
                    "",
                ),
                Err("can only get individual resources of this type"),
            ),
            // Service accounts and their tokens.
            (("get", "", "serviceaccounts", "", "ns0", "sa0", ""), Ok(())),
            (
                ("get", "", "serviceaccounts", "", "ns0", "sa1", ""),
                Err(unrelated),
            ),
            (
                ("create", "", "serviceaccounts", "token", "ns0", "sa0", ""),
                Ok(()),
            ),
            (
                ("create", "", "serviceaccounts", "token", "ns0", "sa1", ""),
                Err(unrelated),
            ),
            (
                ("create", "", "serviceaccounts", "token", "ns0", "", ""),
                Err("can only create tokens for individual service accounts"),
            ),
            (
                ("update", "", "serviceaccounts", "token", "ns0", "sa0", ""),
                Err("can only create tokens for individual service accounts"),
            ),
            (
                ("create", "", "serviceaccounts", "", "ns0", "sa0", ""),
                Err("can only create token subresource of serviceaccount"),
            ),
            // Leases.
            (
                (
                    "get",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "create",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "update",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "patch",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "delete",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node1",
                    "",
                ),
                Err("can only access node lease with the same name as the requesting node"),
            ),
            (
                (
                    "get",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "foo",
                    "node0",
                    "",
                ),
                Err(r#"can only access leases in the "kube-node-lease" system namespace"#),
            ),
            (
                (
                    "list",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "",
                    "",
                ),
                Err("can only get, create, update, patch, or delete a node lease"),
            ),
            (
                (
                    "watch",
                    "coordination.k8s.io",
                    "leases",
                    "",
                    "kube-node-lease",
                    "node0",
                    "",
                ),
                Err("can only get, create, update, patch, or delete a node lease"),
            ),
            // CSINodes.
            (
                ("get", "storage.k8s.io", "csinodes", "", "", "node0", ""),
                Ok(()),
            ),
            (
                ("create", "storage.k8s.io", "csinodes", "", "", "", ""),
                Ok(()),
            ),
            (
                ("delete", "storage.k8s.io", "csinodes", "", "", "node0", ""),
                Ok(()),
            ),
            (
                (
                    "patch",
                    "storage.k8s.io",
                    "csinodes",
                    "status",
                    "",
                    "node0",
                    "",
                ),
                Ok(()),
            ),
            (
                ("get", "storage.k8s.io", "csinodes", "", "", "node1", ""),
                Err("can only access CSINode with the same name as the requesting node"),
            ),
            (
                ("list", "storage.k8s.io", "csinodes", "", "", "", ""),
                Err("can only get, create, update, patch, or delete a CSINode"),
            ),
            (
                (
                    "delete",
                    "storage.k8s.io",
                    "csinodes",
                    "status",
                    "",
                    "node0",
                    "",
                ),
                Err("can only get, update, or patch CSINode status"),
            ),
            (
                (
                    "get",
                    "storage.k8s.io",
                    "csinodes",
                    "other",
                    "",
                    "node0",
                    "",
                ),
                Err("cannot authorize CSINode subresources"),
            ),
            // ResourceSlices.
            (
                (
                    "create",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "slice0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "delete",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "slice0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "update",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "slice1",
                    "",
                ),
                Err(unrelated),
            ),
            (
                (
                    "list",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "",
                    node_filter,
                ),
                Ok(()),
            ),
            (
                (
                    "deletecollection",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "",
                    "spec.nodeName==node0",
                ),
                Ok(()),
            ),
            (
                (
                    "watch",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "",
                    "spec.nodeName=node1",
                ),
                Err(
                    "can only list/watch/deletecollection resourceslices with nodeName field selector",
                ),
            ),
            (
                ("list", "resource.k8s.io", "resourceslices", "", "", "", ""),
                Err(
                    "can only list/watch/deletecollection resourceslices with nodeName field selector",
                ),
            ),
            (
                (
                    "get",
                    "resource.k8s.io",
                    "resourceslices",
                    "status",
                    "",
                    "slice0",
                    "",
                ),
                Err("cannot authorize ResourceSlice subresources"),
            ),
            (
                (
                    "approve",
                    "resource.k8s.io",
                    "resourceslices",
                    "",
                    "",
                    "slice0",
                    "",
                ),
                Err(
                    "only the following verbs are allowed for a ResourceSlice: get, watch, list, create, update, patch, delete, deletecollection",
                ),
            ),
            // Nodes.
            (("create", "", "nodes", "", "", "", ""), Ok(())),
            (("update", "", "nodes", "", "", "node1", ""), Ok(())),
            (("patch", "", "nodes", "status", "", "node1", ""), Ok(())),
            (("get", "", "nodes", "", "", "node0", ""), Ok(())),
            (("watch", "", "nodes", "", "", "node0", ""), Ok(())),
            (
                ("get", "", "nodes", "", "", "node1", ""),
                Err("node 'node0' cannot read 'node1', only its own Node object"),
            ),
            (
                ("list", "", "nodes", "", "", "", ""),
                Err("node 'node0' cannot read all nodes, only its own Node object"),
            ),
            (("delete", "", "nodes", "", "", "node0", ""), Err("")),
            (("get", "", "nodes", "status", "", "node0", ""), Err("")),
            (("get", "", "nodes", "proxy", "", "node0", ""), Err("")),
            // Pods.
            (("get", "", "pods", "", "ns0", "pod0", ""), Ok(())),
            (("get", "", "pods", "", "ns0", "pod1", ""), Err(unrelated)),
            (("list", "", "pods", "", "", "", node_filter), Ok(())),
            (
                (
                    "watch",
                    "",
                    "pods",
                    "",
                    "",
                    "",
                    "metadata.name=x,spec.nodeName=node0",
                ),
                Ok(()),
            ),
            (
                ("list", "", "pods", "", "", "", "spec.nodeName!=node0"),
                Err("can only list/watch pods with spec.nodeName field selector"),
            ),
            (
                ("list", "", "pods", "", "", "", "spec.nodeName=node1"),
                Err("can only list/watch pods with spec.nodeName field selector"),
            ),
            (
                ("list", "", "pods", "", "", "", ""),
                Err("can only list/watch pods with spec.nodeName field selector"),
            ),
            (
                ("watch", "", "pods", "", "ns0", "pod0", "metadata.name=pod0"),
                Ok(()),
            ),
            (
                ("watch", "", "pods", "", "ns0", "pod1", "metadata.name=pod1"),
                Err(unrelated),
            ),
            (("create", "", "pods", "", "ns0", "", ""), Ok(())),
            (("delete", "", "pods", "", "ns1", "pod9", ""), Ok(())),
            (("update", "", "pods", "status", "ns1", "pod9", ""), Ok(())),
            (
                ("create", "", "pods", "eviction", "ns1", "pod9", ""),
                Ok(()),
            ),
            (("update", "", "pods", "", "ns0", "pod0", ""), Err("")),
            (("get", "", "pods", "status", "ns0", "pod0", ""), Err("")),
            (("create", "", "pods", "exec", "ns0", "pod0", ""), Err("")),
            (
                ("deletecollection", "", "pods", "", "ns0", "", node_filter),
                Err(""),
            ),
            // PodCertificateRequests.
            (
                (
                    "create",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "ns0",
                    "",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "ns0",
                    "pcr0",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "get",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "ns0",
                    "pcr1",
                    "",
                ),
                Err(unrelated),
            ),
            (
                (
                    "list",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "",
                    "",
                    node_filter,
                ),
                Ok(()),
            ),
            (
                (
                    "watch",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "",
                    "",
                    "",
                ),
                Err("can only list/watch podcertificaterequests with nodeName field selector"),
            ),
            (
                (
                    "delete",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "",
                    "ns0",
                    "pcr0",
                    "",
                ),
                Err("nodes may not delete podcertificaterequests"),
            ),
            (
                (
                    "update",
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    "status",
                    "ns0",
                    "pcr0",
                    "",
                ),
                Err("nodes may not access the status subresource of PodCertificateRequests"),
            ),
            // Everything else falls to the rules every node has.
            (("list", "", "services", "", "", "", ""), Ok(())),
            (("create", "", "events", "", "ns0", "", ""), Ok(())),
            (
                (
                    "create",
                    "certificates.k8s.io",
                    "certificatesigningrequests",
                    "",
                    "",
                    "",
                    "",
                ),
                Ok(()),
            ),
            (
                (
                    "create",
                    "authentication.k8s.io",
                    "tokenreviews",
                    "",
                    "",
                    "",
                    "",
                ),
                Ok(()),
            ),
            (("delete", "", "services", "", "ns0", "svc", ""), Err("")),
            (("get", "apps", "deployments", "", "ns0", "d", ""), Err("")),
            (
                (
                    "list",
                    "rbac.authorization.k8s.io",
                    "clusterroles",
                    "",
                    "",
                    "",
                    "",
                ),
                Err(""),
            ),
        ];
        for (request, expected) in cases {
            let expected = match expected {
                Ok(()) => Authorization::allow(""),
                Err(reason) => Authorization::no_opinion(reason),
            };
            assert_eq!(
                decide(&authorizer, &node0, request),
                expected,
                "{request:?}"
            );
        }
    }

    #[test]
    fn unknown_nodes_reach_nothing_through_the_graph() {
        let authorizer = authorizer();
        let stranger = user("system:node:node9", &["system:nodes"]);
        for request in [
            ("get", "", "secrets", "", "ns0", "secret0", ""),
            ("get", "", "pods", "", "ns0", "pod0", ""),
            ("create", "", "serviceaccounts", "token", "ns0", "sa0", ""),
            ("list", "", "pods", "", "", "", "spec.nodeName=node0"),
        ] {
            assert!(
                !decide(&authorizer, &stranger, request).is_allowed(),
                "{request:?}"
            );
        }
    }
}
