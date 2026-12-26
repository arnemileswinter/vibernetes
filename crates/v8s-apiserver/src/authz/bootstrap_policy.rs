//! The default RBAC policy: the roles and bindings of Kubernetes v1.38.0 as
//! JSON lists of API objects, ready to be reconciled into the store, and
//! the same policy as a [`RuleSource`].

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

use super::rbac::{Binding, PolicyRule, RoleRef, RuleSource, Subject};
use crate::authn::LookupError;

pub const CLUSTER_ROLES: &str = include_str!("bootstrap_policy/cluster-roles.json");
pub const CLUSTER_ROLE_BINDINGS: &str = include_str!("bootstrap_policy/cluster-role-bindings.json");
/// The roles of the controllers, each bound to the service account of its controller in
/// `kube-system`.
pub const CONTROLLER_ROLES: &str = include_str!("bootstrap_policy/controller-roles.json");
pub const CONTROLLER_ROLE_BINDINGS: &str =
    include_str!("bootstrap_policy/controller-role-bindings.json");
pub const NAMESPACE_ROLES: &str = include_str!("bootstrap_policy/namespace-roles.json");
pub const NAMESPACE_ROLE_BINDINGS: &str =
    include_str!("bootstrap_policy/namespace-role-bindings.json");

/// What the network identity of a node, `system:node-network:<node>` in the group
/// `system:node-networks`, may do, as one list of roles and bindings of both scopes. The
/// service proxy and the pod network of a node read the whole cluster where the node
/// itself may read only what belongs to it: all pods, namespaces, network policies,
/// services, endpoint slices, service ranges and nodes, and the Secret
/// `kube-system/vibernetes-mesh` that the preshared keys of the node-to-node tunnels are
/// derived from. It writes nothing but events.
pub const POD_NETWORK: &str = include_str!("bootstrap_policy/pod-network.json");

/// What the control loops of this distribution need beyond the upstream policy, as one
/// list of roles and bindings of both scopes: the rules its controllers use that
/// upstream's roles for them lack, and the roles of the server's own parts that act under
/// a name: the reconciler of the `kubernetes` Service (`system:apiserver`), the
/// provisioning of the join token (`vibernetes:join-token`), the deployment of the
/// addons (`vibernetes:addons`) and the labelling of the servers' own nodes
/// (`vibernetes:server-label`). The right of every node to read the node settings is
/// here too, so that the part deploying them grants nothing.
pub const CONTROL_LOOPS: &str = include_str!("bootstrap_policy/control-loops.json");

/// Lets the readers, editors and administrators of a namespace read `metrics.k8s.io` there:
/// the role that metrics-server's manifest brings, which this server takes the place of.
pub const RESOURCE_METRICS: &str = include_str!("bootstrap_policy/resource-metrics.json");

/// What CoreDNS reads, as a ClusterRole and its binding. Part of the policy only while
/// the server deploys the addon: see [`crate::registry::Registry::bootstrap_cluster_dns`].
pub const CLUSTER_DNS: &str = include_str!("bootstrap_policy/cluster-dns.json");

/// Who applies the manifests of the server's directory, and the name of the binding that
/// allows it.
pub const MANIFESTS_USER: &str = "vibernetes:manifests";

/// Makes [`MANIFESTS_USER`] a cluster administrator: a manifest may hold any object. Part
/// of the policy only while the server applies manifests: see
/// [`crate::registry::Registry::bootstrap_manifests`].
pub const MANIFESTS: &str = include_str!("bootstrap_policy/manifests.json");

/// Makes the holders of the administrator certificate cluster administrators
/// through RBAC, where the grant can be seen and revoked.
pub const ADMIN_CLUSTER_ROLE_BINDING: &str = r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"annotations":{"rbac.authorization.kubernetes.io/autoupdate":"true"},"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"},"name":"vibernetes:cluster-admins"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"vibernetes:cluster-admins"}]}"#;

/// Lets the API server use the kubelet API of every node: logs, exec, attach, port
/// forwarding and the node proxy all arrive there under the server's own name.
pub const KUBELET_CLIENT_CLUSTER_ROLE_BINDING: &str = r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"annotations":{"rbac.authorization.kubernetes.io/autoupdate":"true"},"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"},"name":"vibernetes:kube-apiserver-kubelet-api-admin"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:kubelet-api-admin"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"system:kube-apiserver"}]}"#;

/// What lets nodes join and keep their certificates: holders of a bootstrap token may
/// file certificate signing requests and have a node client certificate approved, and
/// nodes may have the renewal of their own approved. Nothing else is granted to a token.
pub const NODE_JOIN_CLUSTER_ROLE_BINDINGS: &str = r#"{"items":[{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"annotations":{"rbac.authorization.kubernetes.io/autoupdate":"true"},"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"},"name":"vibernetes:kubelet-bootstrap"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:node-bootstrapper"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:bootstrappers"}]},{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"annotations":{"rbac.authorization.kubernetes.io/autoupdate":"true"},"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"},"name":"vibernetes:node-autoapprove-bootstrap"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:certificates.k8s.io:certificatesigningrequests:nodeclient"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:bootstrappers"}]},{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"annotations":{"rbac.authorization.kubernetes.io/autoupdate":"true"},"labels":{"kubernetes.io/bootstrapping":"rbac-defaults"},"name":"vibernetes:node-autoapprove-certificate-rotation"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"system:certificates.k8s.io:certificatesigningrequests:selfnodeclient"},"subjects":[{"apiGroup":"rbac.authorization.k8s.io","kind":"Group","name":"system:nodes"}]}]}"#;

#[derive(Debug, Error)]
#[error("embedded RBAC policy: {0}")]
pub struct PolicyError(#[from] serde_json::Error);

#[derive(Deserialize)]
struct List {
    items: Vec<Object>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Object {
    #[serde(default)]
    kind: String,
    metadata: Metadata,
    /// Null for roles whose rules are aggregated from other roles.
    #[serde(default)]
    rules: Option<Vec<PolicyRule>>,
    #[serde(default)]
    subjects: Vec<Subject>,
    role_ref: Option<RoleRef>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default)]
    namespace: String,
}

impl Object {
    fn rules(self) -> ((String, String), Arc<[PolicyRule]>) {
        (
            (self.metadata.namespace, self.metadata.name),
            self.rules.unwrap_or_default().into(),
        )
    }

    fn binding(self) -> Binding {
        Binding {
            namespace: self.metadata.namespace,
            name: self.metadata.name,
            subjects: self.subjects,
            role_ref: self.role_ref.unwrap_or_default(),
        }
    }
}

/// The default policy, held in memory.
pub struct Policy {
    /// Keyed by namespace, empty for ClusterRoles, and name.
    roles: HashMap<(String, String), Arc<[PolicyRule]>>,
    cluster_role_bindings: Arc<[Binding]>,
    role_bindings: HashMap<String, Arc<[Binding]>>,
}

impl Policy {
    pub fn load() -> Result<Self, PolicyError> {
        let list = |json| serde_json::from_str::<List>(json).map(|list| list.items);
        let mut roles: HashMap<_, _> = list(CLUSTER_ROLES)?
            .into_iter()
            .map(Object::rules)
            .collect();
        roles.extend(list(CONTROLLER_ROLES)?.into_iter().map(Object::rules));
        roles.extend(list(NAMESPACE_ROLES)?.into_iter().map(Object::rules));
        let mut cluster_role_bindings: Vec<Binding> = list(CLUSTER_ROLE_BINDINGS)?
            .into_iter()
            .chain(list(CONTROLLER_ROLE_BINDINGS)?)
            .map(Object::binding)
            .collect();
        for extra in [
            ADMIN_CLUSTER_ROLE_BINDING,
            KUBELET_CLIENT_CLUSTER_ROLE_BINDING,
        ] {
            cluster_role_bindings.push(serde_json::from_str::<Object>(extra)?.binding());
        }
        cluster_role_bindings.extend(
            list(NODE_JOIN_CLUSTER_ROLE_BINDINGS)?
                .into_iter()
                .map(Object::binding),
        );
        let mut namespace_role_bindings: Vec<Binding> = list(NAMESPACE_ROLE_BINDINGS)?
            .into_iter()
            .map(Object::binding)
            .collect();
        let mixed = list(POD_NETWORK)?
            .into_iter()
            .chain(list(CONTROL_LOOPS)?)
            .chain(list(RESOURCE_METRICS)?);
        for object in mixed {
            match object.kind.as_str() {
                "ClusterRoleBinding" => cluster_role_bindings.push(object.binding()),
                "RoleBinding" => namespace_role_bindings.push(object.binding()),
                _ => {
                    let (key, rules) = object.rules();
                    roles.insert(key, rules);
                }
            }
        }
        let mut by_namespace: HashMap<String, Vec<Binding>> = HashMap::new();
        for binding in namespace_role_bindings {
            by_namespace
                .entry(binding.namespace.clone())
                .or_default()
                .push(binding);
        }
        Ok(Self {
            roles,
            cluster_role_bindings: cluster_role_bindings.into(),
            role_bindings: by_namespace
                .into_iter()
                .map(|(namespace, bindings)| (namespace, bindings.into()))
                .collect(),
        })
    }

    /// The rules of the `system:node` ClusterRole, which the node authorizer grants every node.
    pub fn node_rules(&self) -> Option<Vec<PolicyRule>> {
        self.roles
            .get(&(String::new(), "system:node".to_owned()))
            .map(|rules| rules.to_vec())
    }
}

impl RuleSource for Policy {
    fn cluster_role_bindings(&self) -> Result<Arc<[Binding]>, LookupError> {
        Ok(self.cluster_role_bindings.clone())
    }

    fn role_bindings(&self, namespace: &str) -> Result<Arc<[Binding]>, LookupError> {
        Ok(self
            .role_bindings
            .get(namespace)
            .cloned()
            .unwrap_or_else(|| Arc::from([])))
    }

    fn cluster_role(&self, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        self.role("", name)
    }

    fn role(&self, namespace: &str, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        Ok(self
            .roles
            .get(&(namespace.to_owned(), name.to_owned()))
            .cloned())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::authz::node::{NodeAuthorizer, NodeGraph, NodeObject};
    use crate::authz::rbac::Rbac;
    use crate::authz::testing::{path, resource, user};
    use crate::authz::{Attributes, Authorizer};

    /// Each has a binding of the same name.
    const OWN_CLUSTER_ROLES: [&str; 8] = [
        "vibernetes:addons",
        "vibernetes:controller:certificate-controller",
        "vibernetes:controller:deployment-controller",
        "vibernetes:controller:pod-adopter",
        "vibernetes:controller:pod-garbage-collector",
        "vibernetes:controller:statefulset-controller",
        "vibernetes:node-network",
        "vibernetes:server-label",
    ];

    #[test]
    fn every_object_of_the_default_policy_is_loaded() {
        let policy = Policy::load().unwrap();
        let cluster_roles = policy
            .roles
            .keys()
            .filter(|(namespace, _)| namespace.is_empty())
            .count();
        let own = policy
            .roles
            .keys()
            .filter(|(namespace, name)| namespace.is_empty() && name.starts_with("vibernetes:"));
        let own: Vec<_> = own.map(|(_, name)| &**name).collect();
        assert_eq!(
            own.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from(OWN_CLUSTER_ROLES)
        );
        assert_eq!(cluster_roles - own.len(), 30 + 40 + 1);
        assert_eq!(policy.roles.len() - cluster_roles, 6 + 2 + 5);
        let bindings = policy.cluster_role_bindings.iter();
        let own: Vec<_> = bindings
            .map(|binding| &*binding.name)
            .filter(|name| name.starts_with("vibernetes:"))
            .collect();
        let expected = OWN_CLUSTER_ROLES.into_iter().chain([
            "vibernetes:cluster-admins",
            "vibernetes:kube-apiserver-kubelet-api-admin",
            "vibernetes:kubelet-bootstrap",
            "vibernetes:node-autoapprove-bootstrap",
            "vibernetes:node-autoapprove-certificate-rotation",
        ]);
        assert_eq!(
            own.iter().copied().collect::<BTreeSet<_>>(),
            expected.collect()
        );
        assert_eq!(policy.cluster_role_bindings.len() - own.len(), 12 + 40);
        assert_eq!(
            policy
                .role_bindings
                .values()
                .map(|bindings| bindings.len())
                .sum::<usize>(),
            6 + 2 + 5
        );
        // Every binding refers to a role of the policy.
        let bindings = policy
            .cluster_role_bindings
            .iter()
            .chain(policy.role_bindings.values().flat_map(|b| b.iter()));
        for binding in bindings {
            assert!(!binding.subjects.is_empty(), "{}", binding.name);
            let namespace = if binding.role_ref.kind == "Role" {
                binding.namespace.as_str()
            } else {
                ""
            };
            assert!(
                policy
                    .role(namespace, &binding.role_ref.name)
                    .unwrap()
                    .is_some(),
                "{}",
                binding.name
            );
        }
        assert!(policy.node_rules().unwrap().len() > 10);
    }

    struct NoRelations;

    impl NodeGraph for NoRelations {
        fn is_related(&self, _: &str, _: NodeObject, _: &str, _: &str) -> bool {
            false
        }
    }

    /// verb, group, resource, subresource, namespace, name, field selector
    type Call = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    );

    #[test]
    fn a_node_may_do_what_its_agent_does_and_not_what_its_network_identity_does() {
        let policy = Policy::load().unwrap();
        let node = NodeAuthorizer::new(NoRelations, policy.node_rules().unwrap());
        let rbac = Rbac::new(policy);
        let n1 = user("system:node:n1", &["system:nodes", "system:authenticated"]);
        let allowed = |call: Call| {
            let (verb, group, res, subresource, namespace, name, field_selector) = call;
            let attributes = Attributes {
                subresource,
                namespace,
                name,
                field_selector,
                ..resource(&n1, verb, group, res)
            };
            node.authorize(&attributes).is_allowed() || rbac.authorize(&attributes).is_allowed()
        };
        let csrs = "certificatesigningrequests";
        let own_pods = "spec.nodeName=n1";
        let calls: &[Call] = &[
            ("create", "", "nodes", "", "", "", ""),
            ("get", "", "nodes", "", "", "n1", ""),
            ("patch", "", "nodes", "", "", "n1", ""),
            ("patch", "", "nodes", "status", "", "n1", ""),
            ("watch", "", "nodes", "", "", "n1", "metadata.name=n1"),
            ("list", "", "pods", "", "", "", own_pods),
            ("watch", "", "pods", "", "", "", own_pods),
            ("patch", "", "pods", "status", "ns", "p", ""),
            ("delete", "", "pods", "", "ns", "p", ""),
            ("create", "", "events", "", "ns", "", ""),
            ("patch", "", "events", "", "ns", "e", ""),
            ("list", "", "services", "", "", "", ""),
            ("watch", "", "services", "", "", "", ""),
            ("list", "node.k8s.io", "runtimeclasses", "", "", "", ""),
            ("watch", "storage.k8s.io", "csidrivers", "", "", "", ""),
            ("create", "storage.k8s.io", "csinodes", "", "", "", ""),
            ("update", "storage.k8s.io", "csinodes", "", "", "n1", ""),
            (
                "list",
                "certificates.k8s.io",
                "clustertrustbundles",
                "",
                "",
                "",
                "",
            ),
            (
                "create",
                "coordination.k8s.io",
                "leases",
                "",
                "kube-node-lease",
                "",
                "",
            ),
            (
                "update",
                "coordination.k8s.io",
                "leases",
                "",
                "kube-node-lease",
                "n1",
                "",
            ),
            ("create", "certificates.k8s.io", csrs, "", "", "", ""),
            ("get", "certificates.k8s.io", csrs, "", "", "node-csr-1", ""),
            ("watch", "certificates.k8s.io", csrs, "", "", "", ""),
            (
                "create",
                "authentication.k8s.io",
                "tokenreviews",
                "",
                "",
                "",
                "",
            ),
            (
                "create",
                "authorization.k8s.io",
                "subjectaccessreviews",
                "",
                "",
                "",
                "",
            ),
        ];
        for call in calls {
            assert!(allowed(*call), "{call:?}");
        }
        let refused: &[Call] = &[
            ("delete", "", "nodes", "", "", "n2", ""),
            ("list", "", "secrets", "", "", "", ""),
            (
                "get",
                "",
                "secrets",
                "",
                "kube-system",
                "vibernetes-mesh",
                "",
            ),
            // The whole cluster is read under the node's network identity, not as the node.
            ("list", "", "nodes", "", "", "", ""),
            ("watch", "", "pods", "", "", "", ""),
            ("list", "discovery.k8s.io", "endpointslices", "", "", "", ""),
            ("list", "networking.k8s.io", "servicecidrs", "", "", "", ""),
            (
                "list",
                "networking.k8s.io",
                "networkpolicies",
                "",
                "",
                "",
                "",
            ),
            (
                "update",
                "coordination.k8s.io",
                "leases",
                "",
                "kube-node-lease",
                "n2",
                "",
            ),
            (
                "update",
                "certificates.k8s.io",
                csrs,
                "approval",
                "",
                "node-csr-1",
                "",
            ),
            ("create", "", "pods", "exec", "ns", "p", ""),
        ];
        for call in refused {
            assert!(!allowed(*call), "{call:?}");
        }
    }

    #[test]
    fn the_network_identity_of_a_node_reads_what_proxy_and_pod_network_need_and_no_more() {
        let policy = Policy::load().unwrap();
        let node_rules = NodeAuthorizer::new(NoRelations, policy.node_rules().unwrap());
        let rbac = Rbac::new(policy);
        let network = user(
            "system:node-network:n1",
            &["system:node-networks", "system:authenticated"],
        );
        // The node authorizer has no opinion on it: it is not a node.
        let allowed = |attributes: &Attributes<'_>| {
            node_rules.authorize(attributes).is_allowed() || rbac.authorize(attributes).is_allowed()
        };
        let read = [
            ("", "pods"),
            ("", "namespaces"),
            ("", "nodes"),
            ("", "services"),
            ("discovery.k8s.io", "endpointslices"),
            ("networking.k8s.io", "networkpolicies"),
            ("networking.k8s.io", "servicecidrs"),
        ];
        for (group, kind) in read {
            for verb in ["list", "watch"] {
                assert!(
                    allowed(&resource(&network, verb, group, kind)),
                    "{verb} {kind}"
                );
            }
            for verb in ["create", "update", "patch", "delete", "deletecollection"] {
                assert!(
                    !allowed(&resource(&network, verb, group, kind)),
                    "{verb} {kind}"
                );
            }
        }
        for (subresource, verb) in [
            ("status", "patch"),
            ("exec", "create"),
            ("binding", "create"),
        ] {
            let pod = Attributes {
                subresource,
                namespace: "ns",
                name: "p",
                ..resource(&network, verb, "", "pods")
            };
            assert!(!allowed(&pod), "{verb} pods/{subresource}");
        }
        for group in ["", "events.k8s.io"] {
            let event = Attributes {
                namespace: "ns",
                ..resource(&network, "create", group, "events")
            };
            assert!(allowed(&event), "{group}");
        }

        let secret = |verb, namespace, name| Attributes {
            namespace,
            name,
            ..resource(&network, verb, "", "secrets")
        };
        assert!(allowed(&secret("get", "kube-system", "vibernetes-mesh")));
        for other in [
            secret("get", "kube-system", "other"),
            secret("get", "default", "vibernetes-mesh"),
            secret("list", "kube-system", ""),
            secret("list", "", ""),
            secret("watch", "kube-system", "vibernetes-mesh"),
            secret("update", "kube-system", "vibernetes-mesh"),
            secret("delete", "kube-system", "vibernetes-mesh"),
        ] {
            assert!(
                !allowed(&other),
                "{} {}/{}",
                other.verb,
                other.namespace,
                other.name
            );
        }
        for (verb, group, kind) in [
            ("list", "", "configmaps"),
            ("get", "", "serviceaccounts"),
            (
                "create",
                "certificates.k8s.io",
                "certificatesigningrequests",
            ),
            ("create", "authorization.k8s.io", "subjectaccessreviews"),
            ("patch", "", "nodes"),
            ("update", "coordination.k8s.io", "leases"),
        ] {
            assert!(
                !allowed(&resource(&network, verb, group, kind)),
                "{verb} {kind}"
            );
        }

        // Neither the group alone nor the name alone carries the node's own rights.
        let stranger = user("someone", &["system:authenticated"]);
        assert!(!allowed(&resource(&stranger, "list", "", "pods")));
        let renamed = user("system:node-network:n1", &["system:authenticated"]);
        assert!(!allowed(&resource(&renamed, "list", "", "pods")));
    }

    /// What a node may do it may do as `system:node:<name>`, through the node
    /// authorizer. A credential that is merely in the nodes' group is no node.
    #[test]
    fn the_nodes_group_alone_grants_no_reads() {
        let policy = Policy::load().unwrap();
        let node = NodeAuthorizer::new(NoRelations, policy.node_rules().unwrap());
        let rbac = Rbac::new(policy);
        let member = user("someone", &["system:nodes", "system:authenticated"]);
        let reads = [
            ("", "pods", ""),
            ("", "nodes", ""),
            ("", "namespaces", ""),
            ("", "services", ""),
            ("", "secrets", "kube-system"),
            ("discovery.k8s.io", "endpointslices", ""),
            ("networking.k8s.io", "networkpolicies", ""),
            ("networking.k8s.io", "servicecidrs", ""),
        ];
        for (group, kind, namespace) in reads {
            for (verb, name) in [("list", ""), ("watch", ""), ("get", "vibernetes-mesh")] {
                let attributes = Attributes {
                    namespace,
                    name,
                    ..resource(&member, verb, group, kind)
                };
                assert!(
                    !node.authorize(&attributes).is_allowed()
                        && !rbac.authorize(&attributes).is_allowed(),
                    "{verb} {kind}"
                );
            }
        }
    }

    #[test]
    fn administrator_certificate_group_is_cluster_admin() {
        assert!(ADMIN_CLUSTER_ROLE_BINDING.contains(&format!(
            r#""kind":"Group","name":"{}""#,
            crate::pki::ADMIN_GROUP
        )));
        let rbac = Rbac::new(Policy::load().unwrap());
        let admin = user(
            crate::pki::ADMIN_USER,
            &[crate::pki::ADMIN_GROUP, "system:authenticated"],
        );
        let secrets = Attributes {
            namespace: "kube-system",
            ..resource(&admin, "delete", "", "secrets")
        };
        assert!(rbac.authorize(&secrets).is_allowed());
        assert!(
            rbac.authorize(&path(&admin, "get", "/metrics"))
                .is_allowed()
        );
        assert!(
            rbac.authorize(&resource(&admin, "impersonate", "", "users"))
                .is_allowed()
        );
    }

    #[test]
    fn a_bootstrap_token_can_request_a_node_certificate_and_nothing_else() {
        let rbac = Rbac::new(Policy::load().unwrap());
        let csrs = "certificatesigningrequests";
        let group = "certificates.k8s.io";
        let token = user(
            "system:bootstrap:abcdef",
            &["system:bootstrappers", "system:authenticated"],
        );
        for verb in ["create", "get", "list", "watch"] {
            assert!(
                rbac.authorize(&resource(&token, verb, group, csrs))
                    .is_allowed(),
                "{verb}"
            );
        }
        let subresource = |user, subresource| Attributes {
            subresource,
            ..resource(user, "create", group, csrs)
        };
        assert!(
            rbac.authorize(&subresource(&token, "nodeclient"))
                .is_allowed()
        );
        assert!(
            !rbac
                .authorize(&subresource(&token, "selfnodeclient"))
                .is_allowed()
        );
        for (verb, group, resource_name) in [
            ("update", group, csrs),
            ("delete", group, csrs),
            ("get", "", "secrets"),
            ("list", "", "nodes"),
            ("create", "", "nodes"),
            ("list", "", "pods"),
            ("get", "", "configmaps"),
            ("create", "authorization.k8s.io", "subjectaccessreviews"),
        ] {
            let attributes = Attributes {
                namespace: if resource_name == "nodes" {
                    ""
                } else {
                    "kube-system"
                },
                ..resource(&token, verb, group, resource_name)
            };
            assert!(
                !rbac.authorize(&attributes).is_allowed(),
                "{verb} {resource_name}"
            );
        }
        for approval in ["approval", "status"] {
            let attributes = Attributes {
                subresource: approval,
                ..resource(&token, "update", group, csrs)
            };
            assert!(!rbac.authorize(&attributes).is_allowed(), "{approval}");
        }

        let node = user("system:node:n1", &["system:nodes", "system:authenticated"]);
        assert!(
            rbac.authorize(&subresource(&node, "selfnodeclient"))
                .is_allowed()
        );
        assert!(
            !rbac
                .authorize(&subresource(&node, "nodeclient"))
                .is_allowed()
        );
    }

    #[test]
    fn anonymous_users_reach_health_and_version_only() {
        let rbac = Rbac::new(Policy::load().unwrap());
        let anonymous = user("system:anonymous", &["system:unauthenticated"]);
        for url in ["/healthz", "/livez", "/readyz", "/version", "/version/"] {
            assert!(
                rbac.authorize(&path(&anonymous, "get", url)).is_allowed(),
                "{url}"
            );
        }
        for url in [
            "/",
            "/api",
            "/apis",
            "/metrics",
            "/healthz/etcd",
            "/openid/v1/jwks",
        ] {
            assert!(
                !rbac.authorize(&path(&anonymous, "get", url)).is_allowed(),
                "{url}"
            );
        }
        assert!(
            !rbac
                .authorize(&path(&anonymous, "post", "/healthz"))
                .is_allowed()
        );
        assert!(
            !rbac
                .authorize(&resource(&anonymous, "list", "", "pods"))
                .is_allowed()
        );
    }

    #[test]
    fn authenticated_users_get_discovery_and_self_reviews() {
        let rbac = Rbac::new(Policy::load().unwrap());
        let jane = user("jane", &["system:authenticated"]);
        for url in [
            "/api",
            "/api/v1",
            "/apis",
            "/apis/apps/v1",
            "/openapi/v2",
            "/healthz",
            "/version",
        ] {
            assert!(
                rbac.authorize(&path(&jane, "get", url)).is_allowed(),
                "{url}"
            );
        }
        assert!(
            rbac.authorize(&resource(
                &jane,
                "create",
                "authorization.k8s.io",
                "selfsubjectaccessreviews"
            ))
            .is_allowed()
        );
        assert!(
            !rbac
                .authorize(&resource(&jane, "list", "", "pods"))
                .is_allowed()
        );
        assert!(!rbac.authorize(&path(&jane, "get", "/metrics")).is_allowed());
    }

    #[test]
    fn namespaced_roles_apply_in_their_namespace() {
        let rbac = Rbac::new(Policy::load().unwrap());
        let scheduler = user("system:kube-scheduler", &["system:authenticated"]);
        let read = |namespace| Attributes {
            namespace,
            name: "extension-apiserver-authentication",
            ..resource(&scheduler, "get", "", "configmaps")
        };
        assert!(rbac.authorize(&read("kube-system")).is_allowed());
        assert!(!rbac.authorize(&read("default")).is_allowed());
    }
}
