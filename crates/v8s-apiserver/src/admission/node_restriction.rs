use std::collections::BTreeSet;
use std::sync::Arc;

use v8s_api::ident::{GroupResource, GroupVersionResource};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::certificate_subject_restriction::subject_values;
use super::{Access, Operation, Outcome, Plugin, Request};
use crate::authz::Authorizer;

static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
static SERVICE_ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");
static CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
static VOLUMES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumes");
static CSI_DRIVERS: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "csidrivers");

const NODE_USER_PREFIX: &str = "system:node:";
const NODES_GROUP: &str = "system:nodes";
const MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";
const RESTRICTED_LABEL_NAMESPACE: &str = "node-restriction.kubernetes.io";
const KUBELET_SERVING_SIGNER: &str = "kubernetes.io/kubelet-serving";
const KUBELET_CLIENT_SIGNER: &str = "kubernetes.io/kube-apiserver-client-kubelet";
/// DER of the attribute type `commonName`, 2.5.4.3.
const OID_COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];

/// Labels a kubelet may set on its own Node although they are in a Kubernetes namespace.
const KUBELET_LABELS: [&str; 11] = [
    "kubernetes.io/hostname",
    "topology.kubernetes.io/zone",
    "topology.kubernetes.io/region",
    "failure-domain.beta.kubernetes.io/zone",
    "failure-domain.beta.kubernetes.io/region",
    "beta.kubernetes.io/instance-type",
    "node.kubernetes.io/instance-type",
    "kubernetes.io/os",
    "kubernetes.io/arch",
    "beta.kubernetes.io/os",
    "beta.kubernetes.io/arch",
];
const KUBELET_LABEL_NAMESPACES: [&str; 2] = ["kubelet.kubernetes.io", "node.kubernetes.io"];

/// In-tree volume sources served by a CSI driver, as fields of a pod volume or of a
/// PersistentVolume spec.
const MIGRATED_VOLUMES: [(&str, &str); 7] = [
    ("gcePersistentDisk", "pd.csi.storage.gke.io"),
    ("awsElasticBlockStore", "ebs.csi.aws.com"),
    ("cinder", "cinder.csi.openstack.org"),
    ("azureDisk", "disk.csi.azure.com"),
    ("azureFile", "file.csi.azure.com"),
    ("vsphereVolume", "csi.vsphere.vmware.com"),
    ("portworxVolume", "pxd.portworx.com"),
];

/// Confines a kubelet to its own Node, the pods bound to it and what those pods use.
/// The node authorizer decides which objects a node may touch; this decides what it may
/// do to them.
pub struct NodeRestriction {
    authorizer: Arc<dyn Authorizer>,
}

impl NodeRestriction {
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn present(value: &Value, field: &str) -> bool {
    value.get(field).is_some_and(|v| !v.is_null())
}

fn label_namespace(key: &str) -> &str {
    key.split_once('/').map_or("", |(namespace, _)| namespace)
}

fn within(namespace: &str, domain: &str) -> bool {
    namespace == domain
        || namespace
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn is_kubelet_label(key: &str) -> bool {
    KUBELET_LABELS.contains(&key)
        || KUBELET_LABEL_NAMESPACES
            .iter()
            .any(|allowed| within(label_namespace(key), allowed))
}

fn labels(object: &Value) -> impl Iterator<Item = (&str, &Value)> {
    object
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(key, value)| (key.as_str(), value))
}

/// The labels a node may not set or change among those that differ between two objects.
fn forbidden_labels<'a>(object: &'a Value, old: Option<&'a Value>) -> BTreeSet<&'a str> {
    let value = |object: &'a Value, key: &str| {
        object
            .pointer("/metadata/labels")
            .and_then(|labels| labels.get(key))
    };
    let mut modified = BTreeSet::new();
    for (key, new) in labels(object) {
        if old.and_then(|old| value(old, key)) != Some(new) {
            modified.insert(key);
        }
    }
    for (key, before) in old.into_iter().flat_map(labels) {
        if value(object, key) != Some(before) {
            modified.insert(key);
        }
    }
    modified.retain(|key| {
        let namespace = label_namespace(key);
        within(namespace, RESTRICTED_LABEL_NAMESPACE)
            || ((within(namespace, "kubernetes.io") || within(namespace, "k8s.io"))
                && !is_kubelet_label(key))
    });
    modified
}

const CONTAINER_KINDS: [&str; 3] = ["initContainers", "containers", "ephemeralContainers"];

fn containers(pod: &Value) -> impl Iterator<Item = &Value> {
    CONTAINER_KINDS
        .iter()
        .flat_map(move |kind| list(pod, &format!("/spec/{kind}")))
}

/// The first kind of API object a mirror pod would make the node read, if any.
fn api_object_reference(pod: &Value) -> Result<Option<&'static str>, String> {
    if !text(pod, "/spec/serviceAccountName").is_empty() {
        return Ok(Some("serviceaccounts"));
    }
    let volumes = list(pod, "/spec/volumes");
    let sources = |volume: &'_ Value| list(volume, "/projected/sources").to_vec();
    let references_secret = !list(pod, "/spec/imagePullSecrets").is_empty()
        || volumes.iter().any(|volume| {
            ["secret", "azureFile"].iter().any(|f| present(volume, f))
                || [
                    "cephfs",
                    "cinder",
                    "flexVolume",
                    "rbd",
                    "scaleIO",
                    "iscsi",
                    "storageos",
                ]
                .iter()
                .any(|f| {
                    volume
                        .get(f)
                        .is_some_and(|source| present(source, "secretRef"))
                })
                || volume
                    .get("csi")
                    .is_some_and(|csi| present(csi, "nodePublishSecretRef"))
                || sources(volume).iter().any(|s| present(s, "secret"))
        })
        || containers(pod).any(|container| {
            list(container, "/envFrom")
                .iter()
                .any(|from| present(from, "secretRef"))
                || list(container, "/env")
                    .iter()
                    .any(|env| env.pointer("/valueFrom/secretKeyRef").is_some())
        });
    if references_secret {
        return Ok(Some("secrets"));
    }
    let references_config_map = volumes.iter().any(|volume| {
        present(volume, "configMap") || sources(volume).iter().any(|s| present(s, "configMap"))
    }) || containers(pod).any(|container| {
        list(container, "/envFrom")
            .iter()
            .any(|from| present(from, "configMapRef"))
            || list(container, "/env")
                .iter()
                .any(|env| env.pointer("/valueFrom/configMapKeyRef").is_some())
    });
    if references_config_map {
        return Ok(Some("configmaps"));
    }
    if !list(pod, "/spec/resourceClaims").is_empty() {
        return Ok(Some("resourceclaims"));
    }
    const LOCAL: [&str; 22] = [
        "awsElasticBlockStore",
        "azureDisk",
        "cephfs",
        "cinder",
        "downwardAPI",
        "emptyDir",
        "fc",
        "flexVolume",
        "flocker",
        "gcePersistentDisk",
        "gitRepo",
        "hostPath",
        "image",
        "iscsi",
        "nfs",
        "photonPersistentDisk",
        "portworxVolume",
        "quobyte",
        "rbd",
        "scaleIO",
        "storageos",
        "vsphereVolume",
    ];
    const REMOTE: [(&str, &str); 7] = [
        ("configMap", "configmaps (via configmap volumes)"),
        ("secret", "secrets (via secret volumes)"),
        ("csi", "csidrivers (via CSI volumes)"),
        ("glusterfs", "endpoints (via glusterFS volumes)"),
        ("persistentVolumeClaim", "persistentvolumeclaims"),
        (
            "ephemeral",
            "persistentvolumeclaims (via ephemeral volumes)",
        ),
        ("azureFile", "secrets (via azureFile volumes)"),
    ];
    const PROJECTED: [(&str, &str); 5] = [
        ("configMap", "configmaps (via projected volumes)"),
        ("secret", "secrets (via projected volumes)"),
        (
            "serviceAccountToken",
            "serviceaccounts (via projected volumes)",
        ),
        ("clusterTrustBundle", "clustertrustbundles"),
        ("podCertificate", "podcertificates"),
    ];
    for volume in volumes {
        if LOCAL.iter().any(|field| present(volume, field)) {
            continue;
        }
        if let Some((_, resource)) = REMOTE.iter().find(|(field, _)| present(volume, field)) {
            return Ok(Some(resource));
        }
        if !present(volume, "projected") {
            return Err(format!(
                "unknown volume type for volume  {:?}",
                text(volume, "/name")
            ));
        }
        for source in list(volume, "/projected/sources") {
            if let Some((_, resource)) = PROJECTED.iter().find(|(field, _)| present(source, field))
            {
                return Ok(Some(resource));
            }
            if !present(source, "downwardAPI") {
                return Err(format!(
                    "unknown source for projected volume {:?}",
                    text(volume, "/name")
                ));
            }
        }
    }
    Ok(None)
}

fn migrated_driver(source: &Value) -> Option<&'static str> {
    MIGRATED_VOLUMES
        .iter()
        .find(|(field, _)| present(source, field))
        .map(|(_, driver)| *driver)
}

struct Check<'a> {
    plugin: &'a NodeRestriction,
    request: &'a Request<'a>,
    object: &'a Value,
    node: &'a str,
}

impl Check<'_> {
    fn forbidden(&self, cause: impl std::fmt::Display) -> Status {
        self.request.forbidden(self.object, cause)
    }

    fn operation(&self) -> &'static str {
        self.request.operation.as_str()
    }

    /// The pod, or the 404 a client would get for it.
    fn pod(&self, name: &str) -> Result<Value, Status> {
        match self.request.get(&PODS, Some(self.request.namespace), name) {
            Ok(Some(pod)) => Ok(pod),
            Ok(None) => Err(Status::not_found(&GroupResource::new("", "pods"), name)),
            Err(status) => Err(self.forbidden(status.message)),
        }
    }

    fn admit_pod(&self) -> Result<(), Status> {
        let node = self.node;
        match self.request.operation {
            Operation::Create => self.admit_pod_create(),
            Operation::Delete => {
                let pod = self.pod(self.request.name)?;
                if text(&pod, "/spec/nodeName") != node {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} can only delete pods with spec.nodeName set to itself"
                    )));
                }
                Ok(())
            }
            _ => Err(self.forbidden(format_args!(
                "unexpected operation {:?}, node {node:?} can only create and delete mirror pods",
                self.operation()
            ))),
        }
    }

    fn admit_pod_create(&self) -> Result<(), Status> {
        let (node, pod) = (self.node, self.object);
        let mirror = pod
            .pointer("/metadata/annotations")
            .is_some_and(|a| present(a, MIRROR_ANNOTATION));
        if !mirror {
            return Err(self.forbidden(format_args!(
                "pod does not have {MIRROR_ANNOTATION:?} annotation, node {node:?} can only \
                 create mirror pods"
            )));
        }
        if text(pod, "/spec/nodeName") != node {
            return Err(self.forbidden(format_args!(
                "node {node:?} can only create pods with spec.nodeName set to itself"
            )));
        }
        let owner = match list(pod, "/metadata/ownerReferences") {
            [owner] => owner,
            [] => {
                return Err(self.forbidden(format_args!(
                    "node {node:?} can only create pods with an owner reference set to itself"
                )));
            }
            _ => {
                return Err(self.forbidden(format_args!(
                    "node {node:?} can only create pods with a single owner reference set to \
                     itself"
                )));
            }
        };
        if text(owner, "/apiVersion") != "v1"
            || text(owner, "/kind") != "Node"
            || text(owner, "/name") != node
        {
            return Err(self.forbidden(format_args!(
                "node {node:?} can only create pods with an owner reference set to itself"
            )));
        }
        if owner.get("controller").and_then(Value::as_bool) != Some(true) {
            return Err(self.forbidden(format_args!(
                "node {node:?} can only create pods with a controller owner reference set to \
                 itself"
            )));
        }
        if owner.get("blockOwnerDeletion").and_then(Value::as_bool) == Some(true) {
            return Err(self.forbidden(format_args!(
                "node {node:?} must not set blockOwnerDeletion on an owner reference"
            )));
        }
        let stored = match self.request.get(&NODES, None, node) {
            Ok(Some(stored)) => stored,
            Ok(None) => return Err(Status::not_found(&GroupResource::new("", "nodes"), node)),
            Err(status) => {
                return Err(self.forbidden(format_args!(
                    "error looking up node {node} to verify uid: {}",
                    status.message
                )));
            }
        };
        let (claimed, actual) = (text(owner, "/uid"), text(&stored, "/metadata/uid"));
        if claimed != actual {
            return Err(self.forbidden(format_args!(
                "node {node} UID mismatch: expected {claimed} got {actual}"
            )));
        }
        match api_object_reference(pod) {
            Ok(None) => Ok(()),
            Ok(Some(resource)) => Err(self.forbidden(format_args!(
                "node {node:?} can not create pods that reference {resource}"
            ))),
            Err(e) => Err(self.forbidden(format_args!(
                "error checking mirror pod for API references: {e}"
            ))),
        }
    }

    fn admit_pod_status(&self) -> Result<(), Status> {
        let node = self.node;
        let (Operation::Update, Some(old)) = (self.request.operation, self.request.old_object)
        else {
            return Err(self.forbidden(format_args!("unexpected operation {:?}", self.operation())));
        };
        if text(old, "/spec/nodeName") != node {
            return Err(self.forbidden(format_args!(
                "node {node:?} can only update pod status for pods with spec.nodeName set to \
                 itself"
            )));
        }
        let label_set = |pod| labels(pod).collect::<Vec<_>>();
        if label_set(old) != label_set(self.object) {
            return Err(self.forbidden(format_args!(
                "node {node:?} cannot update labels through pod status"
            )));
        }
        let claims = |pod| {
            list(pod, "/status/resourceClaimStatuses")
                .iter()
                .map(|status| (text(status, "/name"), status.get("resourceClaimName")))
                .collect::<Vec<_>>()
        };
        if claims(old) != claims(self.object) {
            return Err(self.forbidden(format_args!(
                "node {node:?} cannot update resource claim statues"
            )));
        }
        let extended = |pod: &Value| {
            pod.pointer("/status/extendedResourceClaimStatus")
                .filter(|status| !status.is_null())
                .cloned()
        };
        if extended(old) != extended(self.object) {
            return Err(self.forbidden(format_args!(
                "node {node:?} cannot update extended resource claim status"
            )));
        }
        Ok(())
    }

    fn admit_pod_eviction(&self) -> Result<(), Status> {
        if self.request.operation != Operation::Create {
            return Err(self.forbidden(format_args!("unexpected operation {}", self.operation())));
        }
        let name = match self.request.name {
            "" => text(self.object, "/metadata/name"),
            name => name,
        };
        if name.is_empty() {
            return Err(self.forbidden("could not determine pod from request data"));
        }
        if text(&self.pod(name)?, "/spec/nodeName") != self.node {
            return Err(self.forbidden(format_args!(
                "node {} can only evict pods with spec.nodeName set to itself",
                self.node
            )));
        }
        Ok(())
    }

    fn admit_claim_status(&self) -> Result<(), Status> {
        let (Operation::Update, Some(old)) = (self.request.operation, self.request.old_object)
        else {
            return Err(self.forbidden(format_args!("unexpected operation {:?}", self.operation())));
        };
        let reduced = |claim: &Value| {
            let mut claim = claim.clone();
            if let Some(metadata) = claim.get_mut("metadata").and_then(Value::as_object_mut) {
                metadata.remove("resourceVersion");
                metadata.remove("managedFields");
            }
            if let Some(status) = claim.get_mut("status").and_then(Value::as_object_mut) {
                for field in [
                    "capacity",
                    "conditions",
                    "allocatedResourceStatuses",
                    "allocatedResources",
                ] {
                    status.remove(field);
                }
                if status.is_empty() {
                    claim.as_object_mut().map(|top| top.remove("status"));
                }
            }
            claim
        };
        if reduced(old) != reduced(self.object) {
            return Err(self.forbidden(format_args!(
                "node {:?} is not allowed to update fields other than status.quantity and \
                 status.conditions",
                self.node
            )));
        }
        Ok(())
    }

    fn admit_node(&self) -> Result<(), Status> {
        let (node, object) = (self.node, self.object);
        // A create names the node in its body only.
        let requested = match (self.request.operation, self.request.name) {
            (Operation::Create, "") => text(object, "/metadata/name"),
            (_, name) => name,
        };
        if requested != node {
            return Err(self.forbidden(format_args!(
                "node {node:?} is not allowed to modify node {requested:?}"
            )));
        }
        let config_source = |node: &Value| {
            node.pointer("/spec/configSource")
                .filter(|source| !source.is_null())
                .cloned()
        };
        // Stricter than upstream: the pod ranges of a node are what the mesh routes to
        // it, so only node IPAM assigns them.
        let pod_ranges = |node: &Value| {
            let single = text(node, "/spec/podCIDR");
            let all = list(node, "/spec/podCIDRs");
            (!single.is_empty() || !all.is_empty()).then(|| (single.to_owned(), all.to_vec()))
        };
        let ranges = pod_ranges(object);
        let ranges_before = self.request.old_object.and_then(pod_ranges);
        let claims = match self.request.operation {
            Operation::Create => ranges.is_some(),
            Operation::Update => ranges != ranges_before,
            _ => false,
        };
        if claims {
            return Err(self.forbidden(format_args!(
                "node {node:?} is not allowed to set or change spec.podCIDR or spec.podCIDRs"
            )));
        }
        let join = |labels: BTreeSet<&str>| labels.into_iter().collect::<Vec<_>>().join(", ");
        match (self.request.operation, self.request.old_object) {
            (Operation::Create, _) => {
                if config_source(object).is_some() {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} is not allowed to create pods with a non-nil configSource"
                    )));
                }
                let forbidden = forbidden_labels(object, None);
                if !forbidden.is_empty() {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} is not allowed to set the following labels: {}",
                        join(forbidden)
                    )));
                }
            }
            (Operation::Update, Some(old)) => {
                let source = config_source(object);
                if source.is_some() && source != config_source(old) {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} is not allowed to update configSource to a new non-nil \
                         configSource"
                    )));
                }
                if list(object, "/spec/taints") != list(old, "/spec/taints") {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} is not allowed to modify taints"
                    )));
                }
                if list(object, "/metadata/ownerReferences")
                    != list(old, "/metadata/ownerReferences")
                {
                    return Err(self.forbidden(format_args!(
                        "node {node:?} is not allowed to modify ownerReferences"
                    )));
                }
                let forbidden = forbidden_labels(object, Some(old));
                if !forbidden.is_empty() {
                    return Err(self.forbidden(format_args!(
                        "is not allowed to modify labels: {}",
                        join(forbidden)
                    )));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn authorized(&self, verb: &str, resource: &str, name: &str) -> bool {
        Access {
            verb,
            group: &self.request.resource.group,
            version: &self.request.resource.version,
            resource,
            subresource: "",
            namespace: self.request.namespace,
            name,
        }
        .authorize(&*self.plugin.authorizer, self.request.user)
        .is_allowed()
    }

    fn csi_driver_of_claim(&self, namespace: &str, claim: &str) -> Result<String, String> {
        let get =
            |gvr, namespace, name: &str, kind: &str| match self.request.get(gvr, namespace, name) {
                Ok(Some(object)) => Ok(object),
                Ok(None) => Err(format!("{kind} {name:?} not found")),
                Err(status) => Err(status.message),
            };
        let claim = get(&CLAIMS, Some(namespace), claim, "persistentvolumeclaim")?;
        let volume = get(
            &VOLUMES,
            None,
            text(&claim, "/spec/volumeName"),
            "persistentvolume",
        )?;
        let spec = volume.get("spec").unwrap_or(&Value::Null);
        Ok(match text(spec, "/csi/driver") {
            "" => migrated_driver(spec).unwrap_or_default().to_owned(),
            driver => driver.to_owned(),
        })
    }

    /// Whether the pod itself asks for a token with this audience: through a projected
    /// token volume, or through a CSI driver that requests such tokens.
    fn pod_references_audience(&self, pod: &Value, audience: &str) -> Result<bool, String> {
        let namespace = text(pod, "/metadata/namespace");
        let mut errors = Vec::new();
        for volume in list(pod, "/spec/volumes") {
            if list(volume, "/projected/sources").iter().any(|source| {
                source
                    .get("serviceAccountToken")
                    .is_some_and(|token| text(token, "/audience") == audience)
            }) {
                return Ok(true);
            }
            let driver = if volume.pointer("/ephemeral/volumeClaimTemplate").is_some() {
                let claim = format!("{}-{}", text(pod, "/metadata/name"), text(volume, "/name"));
                self.csi_driver_of_claim(namespace, &claim)
            } else if present(volume, "persistentVolumeClaim") {
                self.csi_driver_of_claim(
                    namespace,
                    text(volume, "/persistentVolumeClaim/claimName"),
                )
            } else if present(volume, "csi") {
                Ok(text(volume, "/csi/driver").to_owned())
            } else {
                Ok(migrated_driver(volume).unwrap_or_default().to_owned())
            };
            let driver = match driver {
                Ok(driver) if driver.is_empty() => continue,
                Ok(driver) => driver,
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            };
            match self.request.get(&CSI_DRIVERS, None, &driver) {
                Ok(Some(found)) => {
                    if list(&found, "/spec/tokenRequests")
                        .iter()
                        .any(|request| text(request, "/audience") == audience)
                    {
                        return Ok(true);
                    }
                }
                Ok(None) => errors.push(format!("csidriver.storage.k8s.io {driver:?} not found")),
                Err(status) => errors.push(status.message),
            }
        }
        errors.dedup();
        match errors.as_slice() {
            [] => Ok(false),
            [one] => Err(one.clone()),
            many => Err(format!("[{}]", many.join(", "))),
        }
    }

    fn admit_service_account_token(&self) -> Result<(), Status> {
        if self.request.operation != Operation::Create || self.request.subresource != "token" {
            return Ok(());
        }
        let token_request = self.object;
        let reference = token_request.pointer("/spec/boundObjectRef");
        let bound = |field| reference.map_or("", |r| text(r, field));
        if bound("/apiVersion") != "v1" || bound("/kind") != "Pod" || bound("/name").is_empty() {
            return Err(self.forbidden("node requested token not bound to a pod"));
        }
        let uid = bound("/uid");
        if uid.is_empty() {
            return Err(self.forbidden("node requested token with a pod binding without a uid"));
        }
        let pod = self.pod(bound("/name"))?;
        if uid != text(&pod, "/metadata/uid") {
            return Err(self.forbidden(format_args!(
                "the UID in the bound object reference ({uid}) does not match the UID in \
                 record. The object might have been deleted and then recreated"
            )));
        }
        if text(&pod, "/spec/nodeName") != self.node {
            return Err(
                self.forbidden("node requested token bound to a pod scheduled on a different node")
            );
        }

        let audience = match list(token_request, "/spec/audiences") {
            [] => "",
            [one] => one.as_str().unwrap_or_default(),
            _ => return Err(self.forbidden("node may only request 0 or 1 audiences")),
        };
        let referenced = self.pod_references_audience(&pod, audience);
        if referenced == Ok(true)
            || self.authorized(
                "request-serviceaccounts-token-audience",
                audience,
                self.request.name,
            )
        {
            return Ok(());
        }
        Err(match referenced {
            Err(e) => self.forbidden(format_args!("error validating audience {audience:?}: {e}")),
            Ok(_) => self.forbidden(format_args!(
                "{} is not authorized to request tokens for audience {audience:?}",
                self.request.user.name
            )),
        })
    }

    fn admit_pod_certificate_request(&self) -> Result<(), Status> {
        let request = self.request;
        if request.operation != Operation::Create {
            return Err(self.forbidden(format_args!("unexpected operation {}", self.operation())));
        }
        if !request.subresource.is_empty() {
            return Err(self.forbidden(format_args!(
                "unexpected subresource {}",
                request.subresource
            )));
        }
        let spec = |field| text(self.object, field);
        let named_node = spec("/spec/nodeName");
        if named_node != self.node {
            return Err(self.forbidden(format_args!(
                "PodCertificateRequest.Spec.NodeName={named_node:?}, which is not the requesting \
                 node {:?}",
                self.node
            )));
        }
        let pod_ref = format!("{}/{}", request.namespace, spec("/spec/podName"));
        // Mismatches of identity are plain errors upstream, hence 500 and not 403.
        let lookup = |gvr, namespace, name: &str, what: &str, resource: &str| match request
            .get(gvr, namespace, name)
        {
            Ok(Some(found)) => Ok(found),
            Ok(None) => Err(Status::internal_error(format_args!(
                "while retrieving {what} named in the PodCertificateRequest: {resource} \
                 {name:?} not found"
            ))),
            Err(status) => Err(self.forbidden(format_args!(
                "while retrieving {what} named in the PodCertificateRequest: {}",
                status.message
            ))),
        };
        let node = lookup(
            &NODES,
            None,
            named_node,
            &format!("node {named_node:?}"),
            "nodes",
        )?;
        let node_uid = text(&node, "/metadata/uid");
        if node_uid != spec("/spec/nodeUID") {
            return Err(Status::internal_error(format_args!(
                "PodCertificateRequest for pod {pod_ref:?} names node UID {:?}, inconsistent \
                 with the running node ({node_uid:?})",
                spec("/spec/nodeUID")
            )));
        }
        let pod = lookup(
            &PODS,
            Some(request.namespace),
            spec("/spec/podName"),
            &format!("pod {pod_ref:?}"),
            "pods",
        )?;
        let pod_uid = text(&pod, "/metadata/uid");
        if spec("/spec/podUID") != pod_uid {
            return Err(Status::internal_error(format_args!(
                "PodCertificateRequest for pod {pod_ref:?} contains pod UID ({:?}) which differs \
                 from running pod {pod_uid:?}",
                spec("/spec/podUID")
            )));
        }
        if text(&pod, "/spec/nodeName") != named_node {
            return Err(self.forbidden(format_args!(
                "pod {pod_ref:?} is not running on node {named_node:?} named in the \
                 PodCertificateRequest"
            )));
        }
        if pod
            .pointer("/metadata/annotations")
            .is_some_and(|a| present(a, MIRROR_ANNOTATION))
        {
            return Err(self.forbidden(format_args!("pod {pod_ref:?} is a mirror pod")));
        }
        let account_name = spec("/spec/serviceAccountName");
        if account_name != text(&pod, "/spec/serviceAccountName") {
            return Err(self.forbidden(format_args!(
                "PodCertificateRequest for pod {pod_ref:?} contains serviceAccountName \
                 ({account_name:?}) that differs from running pod ({:?})",
                text(&pod, "/spec/serviceAccountName")
            )));
        }
        let account_ref = format!("{}/{account_name}", request.namespace);
        let account = lookup(
            &SERVICE_ACCOUNTS,
            Some(request.namespace),
            account_name,
            &format!("service account {account_ref:?}"),
            "serviceaccounts",
        )?;
        let account_uid = text(&account, "/metadata/uid");
        if spec("/spec/serviceAccountUID") != account_uid {
            return Err(Status::internal_error(format_args!(
                "PodCertificateRequest for pod {pod_ref:?} names service account UID {:?}, \
                 which differs from the running service account ({account_uid:?})",
                spec("/spec/serviceAccountUID")
            )));
        }

        let signer = spec("/spec/signerName");
        let mounted = list(&pod, "/spec/volumes").iter().any(|volume| {
            list(volume, "/projected/sources").iter().any(|source| {
                source
                    .get("podCertificate")
                    .is_some_and(|certificate| text(certificate, "/signerName") == signer)
            })
        });
        if mounted
            || self.authorized(
                "request-serviceaccounts-podcertificate-signer",
                &signer.replace('/', ":"),
                account_name,
            )
        {
            return Ok(());
        }
        Err(self.forbidden(format_args!(
            "pod {pod_ref:?} does not mount a podCertificate projected volume for signer \
             {signer:?}"
        )))
    }

    /// The name a request is about: from the body for a create, from the path otherwise.
    fn target_name(&self) -> &str {
        match self.request.operation {
            Operation::Create => text(self.object, "/metadata/name"),
            _ => self.request.name,
        }
    }

    fn admit_lease(&self) -> Result<(), Status> {
        if self.request.namespace != NODE_LEASE_NAMESPACE {
            return Err(self.forbidden(format_args!(
                "can only access leases in the {NODE_LEASE_NAMESPACE:?} system namespace"
            )));
        }
        if self.target_name() != self.node {
            return Err(self.forbidden(
                "can only access node lease with the same name as the requesting node",
            ));
        }
        Ok(())
    }

    fn admit_csi_node(&self) -> Result<(), Status> {
        if self.target_name() != self.node {
            return Err(
                self.forbidden("can only access CSINode with the same name as the requesting node")
            );
        }
        if self.request.subresource == "status" {
            return Err(self.forbidden("CSIVolumeHealth feature gate is disabled"));
        }
        Ok(())
    }

    fn admit_resource_slice(&self) -> Result<(), Status> {
        let (slice, verb) = match self.request.operation {
            Operation::Create => (Some(self.object), "create"),
            Operation::Delete => (self.request.old_object, "delete"),
            _ => return Ok(()),
        };
        if slice.map(|slice| text(slice, "/spec/nodeName")) != Some(self.node) {
            return Err(self.forbidden(format_args!(
                "can only {verb} ResourceSlice with the same NodeName as the requesting node"
            )));
        }
        Ok(())
    }

    fn admit_certificate_request(&self) -> Result<(), Status> {
        if self.request.operation != Operation::Create
            || !matches!(
                text(self.object, "/spec/signerName"),
                KUBELET_SERVING_SIGNER | KUBELET_CLIENT_SIGNER
            )
        {
            return Ok(());
        }
        let names = subject_values(text(self.object, "/spec/request"), &OID_COMMON_NAME)
            .map_err(|e| self.forbidden(format_args!("unable to parse csr: {e}")))?;
        let expected = format!("{NODE_USER_PREFIX}{}", self.node);
        if names.last().map(String::as_str) != Some(&expected) {
            return Err(self.forbidden(format_args!(
                "can only create a node CSR with CN={expected}"
            )));
        }
        Ok(())
    }
}

impl Plugin for NodeRestriction {
    fn name(&self) -> &'static str {
        "NodeRestriction"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation == Operation::Connect
            || !request.user.name.starts_with(NODE_USER_PREFIX)
            || !request.user.groups.iter().any(|g| g == NODES_GROUP)
        {
            return Ok(());
        }
        let node = &request.user.name[NODE_USER_PREFIX.len()..];
        if node.is_empty() {
            return Err(request.forbidden(
                object,
                format_args!("could not determine node from user {:?}", request.user.name),
            ));
        }
        let check = Check {
            plugin: self,
            request,
            object,
            node,
        };
        match (
            request.resource.group.as_str(),
            request.resource.resource.as_str(),
        ) {
            ("", "pods") => match request.subresource {
                "" => check.admit_pod(),
                "status" => check.admit_pod_status(),
                "eviction" => check.admit_pod_eviction(),
                other => Err(check.forbidden(format_args!(
                    "unexpected pod subresource {other:?}, only 'status' and 'eviction' are \
                     allowed"
                ))),
            },
            ("", "nodes") => check.admit_node(),
            ("", "persistentvolumeclaims") => match request.subresource {
                "status" => check.admit_claim_status(),
                _ => Err(check.forbidden("may only update PVC status")),
            },
            ("", "serviceaccounts") => check.admit_service_account_token(),
            ("certificates.k8s.io", "podcertificaterequests") => {
                check.admit_pod_certificate_request()
            }
            ("coordination.k8s.io", "leases") => check.admit_lease(),
            ("storage.k8s.io", "csinodes") => check.admit_csi_node(),
            ("resource.k8s.io", "resourceslices") => check.admit_resource_slice(),
            ("certificates.k8s.io", "certificatesigningrequests") => {
                check.admit_certificate_request()
            }
            _ => Ok(()),
        }
    }
}
