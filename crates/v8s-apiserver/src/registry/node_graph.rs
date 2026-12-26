//! Which stored objects belong to a node, for the node authorizer.
//!
//! What pods and volumes refer to is kept in an index. Before each answer it takes in
//! every change committed until then, so it never allows what the store no longer says,
//! and a question decodes only what changed since the last one.
//!
//! One pod can name a hundred thousand objects. The index therefore keeps a digest of
//! fixed size for each name instead of the name.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use bytes::Bytes;
use serde_json::Value;
use v8s_crypto::mac::Fingerprints;
use v8s_crypto::random::RandomError;
use v8s_store::{Range, Watch, WatchClosed};

use super::Registry;
use crate::authz::node::{NodeGraph, NodeObject};
use crate::limits::off_worker;

/// Taking in that many bytes of changed objects keeps a worker for long.
const LARGE: usize = 64 * 1024;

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

/// The objects a pod's spec and status name.
fn pod_uses(pod: &Value) -> Vec<(NodeObject, &str)> {
    let mut uses = vec![(
        NodeObject::ServiceAccount,
        text(pod, "/spec/serviceAccountName"),
    )];
    for pull in list(pod, "/spec/imagePullSecrets") {
        uses.push((NodeObject::Secret, text(pull, "/name")));
    }
    for claims in ["/spec/resourceClaims", "/status/resourceClaimStatuses"] {
        for claim in list(pod, claims) {
            uses.push((NodeObject::ResourceClaim, text(claim, "/resourceClaimName")));
        }
    }
    uses.push((
        NodeObject::ResourceClaim,
        text(pod, "/status/extendedResourceClaimStatus/resourceClaimName"),
    ));
    let containers = [
        "/spec/containers",
        "/spec/initContainers",
        "/spec/ephemeralContainers",
    ];
    for container in containers.into_iter().flat_map(|field| list(pod, field)) {
        for env in list(container, "/env") {
            uses.push((
                NodeObject::Secret,
                text(env, "/valueFrom/secretKeyRef/name"),
            ));
            uses.push((
                NodeObject::ConfigMap,
                text(env, "/valueFrom/configMapKeyRef/name"),
            ));
        }
        for from in list(container, "/envFrom") {
            uses.push((NodeObject::Secret, text(from, "/secretRef/name")));
            uses.push((NodeObject::ConfigMap, text(from, "/configMapRef/name")));
        }
    }
    for volume in list(pod, "/spec/volumes") {
        uses.push((
            NodeObject::PersistentVolumeClaim,
            text(volume, "/persistentVolumeClaim/claimName"),
        ));
        uses.push((NodeObject::Secret, text(volume, "/secret/secretName")));
        uses.push((NodeObject::ConfigMap, text(volume, "/configMap/name")));
        for source in list(volume, "/projected/sources") {
            uses.push((NodeObject::Secret, text(source, "/secret/name")));
            uses.push((NodeObject::ConfigMap, text(source, "/configMap/name")));
        }
        referenced_secrets(volume, &mut uses);
    }
    uses.retain(|(_, name)| !name.is_empty());
    uses
}

/// Adds the Secrets that `secretRef`-like fields below `value` name.
fn referenced_secrets<'a>(value: &'a Value, uses: &mut Vec<(NodeObject, &'a str)>) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                if key.ends_with("secretRef") || key.ends_with("SecretRef") {
                    uses.push((NodeObject::Secret, text(field, "/name")));
                }
                referenced_secrets(field, uses);
            }
        }
        Value::Array(items) => {
            for item in items {
                referenced_secrets(item, uses);
            }
        }
        _ => {}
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
    let Some(spec) = volume.get("spec") else {
        return Vec::new();
    };
    let mut secrets = Vec::new();
    if let Some(reference) = spec.pointer("/iscsi/secretRef") {
        secrets.push((
            or(text(reference, "/namespace"), claim_namespace),
            text(reference, "/name"),
        ));
    }
    for reference in [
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

/// Marks the pods that a kubelet itself creates to show its static pods.
const MIRROR_ANNOTATION: &str = "/metadata/annotations/kubernetes.io~1config.mirror";

/// Stands for a node and an object that a pod of the node names. The key of the digests
/// is random, so nobody can look for names that share one.
type Use = [u8; 16];

/// A volume bound to a claim. Objects are `(namespace, name)`.
struct VolumeRelations {
    claim: (Box<str>, Box<str>),
    secrets: Vec<(Box<str>, Box<str>)>,
}

impl VolumeRelations {
    fn of(volume: &Value) -> Option<Self> {
        let claim = text(volume, "/spec/claimRef/name");
        let namespace = text(volume, "/spec/claimRef/namespace");
        (!claim.is_empty()).then(|| Self {
            claim: (namespace.into(), claim.into()),
            secrets: volume_secrets(volume)
                .into_iter()
                .map(|(namespace, name)| (namespace.into(), name.into()))
                .collect(),
        })
    }
}

/// What the stored pods and volumes refer to, by their store keys.
struct Relations {
    digests: Fingerprints,
    /// Sorted, each use once.
    pods: HashMap<Bytes, Box<[Use]>>,
    /// How many pods have a use.
    uses: HashMap<Use, u32>,
    volumes: HashMap<Bytes, VolumeRelations>,
}

fn decode(bytes: &[u8]) -> Option<Value> {
    #[cfg(test)]
    tests::DECODED.with(|decoded| decoded.set(decoded.get() + 1));
    serde_json::from_slice(bytes).ok()
}

impl Relations {
    fn new() -> Result<Self, RandomError> {
        Ok(Self {
            digests: Fingerprints::new()?,
            pods: HashMap::new(),
            uses: HashMap::new(),
            volumes: HashMap::new(),
        })
    }

    fn digest(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> Use {
        let parts = [
            node.as_bytes(),
            &[kind as u8],
            namespace.as_bytes(),
            name.as_bytes(),
        ];
        let mut digest = Use::default();
        digest.copy_from_slice(&self.digests.of(&parts)[..size_of::<Use>()]);
        digest
    }

    /// `None` for a pod that gives no node a right: one without a node, or one that the
    /// node could have made to get at what it names.
    fn uses_of(&self, pod: &Value) -> Option<Box<[Use]>> {
        let node = text(pod, "/spec/nodeName");
        if node.is_empty() || pod.pointer(MIRROR_ANNOTATION).is_some() {
            return None;
        }
        let namespace = text(pod, "/metadata/namespace");
        let mut uses: Vec<Use> = pod_uses(pod)
            .into_iter()
            .map(|(kind, name)| self.digest(node, kind, namespace, name))
            .collect();
        // The claims of ephemeral volumes are named after the pod.
        for volume in list(pod, "/spec/volumes").filter(|v| v.get("ephemeral").is_some()) {
            let name = format!("{}-{}", text(pod, "/metadata/name"), text(volume, "/name"));
            uses.push(self.digest(node, NodeObject::PersistentVolumeClaim, namespace, &name));
        }
        uses.sort_unstable();
        uses.dedup();
        Some(uses.into())
    }

    /// Takes in what is stored of a pod now, if anything.
    fn set_pod(&mut self, key: Bytes, stored: Option<&[u8]>) {
        let new = stored.and_then(decode).and_then(|pod| self.uses_of(&pod));
        if self.pods.get(&key) == new.as_ref() {
            return;
        }
        for used in self.pods.remove(&key).iter().flatten() {
            if let Entry::Occupied(mut pods) = self.uses.entry(*used) {
                *pods.get_mut() -= 1;
                if *pods.get() == 0 {
                    pods.remove();
                }
            }
        }
        if let Some(new) = new {
            for used in &new {
                *self.uses.entry(*used).or_default() += 1;
            }
            self.pods.insert(key, new);
        }
        if self.uses.len() < self.uses.capacity() / 4 {
            self.uses.shrink_to(2 * self.uses.len());
        }
    }

    /// Takes in what is stored of a volume now, if anything.
    fn set_volume(&mut self, key: Bytes, stored: Option<&[u8]>) {
        let volume = stored
            .and_then(decode)
            .and_then(|volume| VolumeRelations::of(&volume));
        match volume {
            Some(volume) => self.volumes.insert(key, volume),
            None => self.volumes.remove(&key),
        };
    }

    fn pod_on_node_uses(&self, node: &str, kind: NodeObject, namespace: &str, name: &str) -> bool {
        self.uses
            .contains_key(&self.digest(node, kind, namespace, name))
    }

    /// Whether the volume is bound to a claim that a pod of the node uses.
    fn volume_on_node(&self, node: &str, volume: &VolumeRelations) -> bool {
        let (namespace, claim) = &volume.claim;
        self.pod_on_node_uses(node, NodeObject::PersistentVolumeClaim, namespace, claim)
    }
}

/// The relations and the changes they have not taken in yet.
struct Followed {
    relations: Relations,
    pods: Watch,
    volumes: Watch,
}

/// The state of every key that changed since the last call.
fn changes(watch: &mut Watch) -> Result<HashMap<Bytes, Option<Bytes>>, WatchClosed> {
    let mut changes = HashMap::new();
    while let Some(event) = watch.try_recv()? {
        let stored = event.current.as_ref().map(|value| value.bytes.clone());
        changes.insert(event.key.clone(), stored);
    }
    Ok(changes)
}

impl Followed {
    /// Takes in every change committed before the call. After an error some are missing.
    fn catch_up(&mut self) -> Result<(), WatchClosed> {
        let (pods, volumes) = (changes(&mut self.pods)?, changes(&mut self.volumes)?);
        let changed = pods.values().chain(volumes.values()).flatten();
        let is_large = changed.map(Bytes::len).sum::<usize>() >= LARGE;
        let take_in = || {
            for (key, stored) in pods {
                self.relations.set_pod(key, stored.as_deref());
            }
            for (key, stored) in volumes {
                self.relations.set_volume(key, stored.as_deref());
            }
        };
        if is_large {
            off_worker(take_in);
        } else {
            take_in();
        }
        Ok(())
    }
}

/// Empty until the first question, and whenever changes were missed.
#[derive(Default)]
pub(super) struct Index(Mutex<Option<Followed>>);

impl Index {
    fn lock(&self) -> MutexGuard<'_, Option<Followed>> {
        match self.0.try_lock() {
            Ok(index) => index,
            Err(TryLockError::Poisoned(index)) => index.into_inner(),
            Err(TryLockError::WouldBlock) => {
                off_worker(|| self.0.lock().unwrap_or_else(PoisonError::into_inner))
            }
        }
    }
}

impl Registry {
    fn object(&self, group: &str, resource: &str, namespace: &str, name: &str) -> Option<Value> {
        serde_json::from_slice(&self.stored(group, resource, namespace, name)?).ok()
    }

    /// Hands every stored object of a core resource to `take`. Returns the watch of what
    /// changes from then on, if there can be one.
    fn read_and_follow(
        &self,
        resource: &str,
        mut take: impl FnMut(Bytes, Option<&[u8]>),
    ) -> Option<Watch> {
        let prefix = self.catalog().served("", resource)?.prefix(None);
        let range = Range {
            prefix: &prefix,
            ..Range::default()
        };
        let page = self.store().range(range).ok()?;
        let watch = self.store().watch_reserved(prefix, page.revision).ok();
        for item in page.items {
            take(item.key, Some(&item.value.bytes));
        }
        watch
    }

    /// The relations as they are stored now, and the watches of what changes from then on,
    /// if there can be any.
    fn read_relations(&self) -> Result<(Relations, Option<(Watch, Watch)>), RandomError> {
        let mut relations = Relations::new()?;
        let pods = self.read_and_follow("pods", |key, pod| relations.set_pod(key, pod));
        let volumes = self.read_and_follow("persistentvolumes", |key, volume| {
            relations.set_volume(key, volume);
        });
        Ok((relations, pods.zip(volumes)))
    }

    /// Answers from the relations as they are stored now.
    fn relations(&self, answer: impl FnOnce(&Relations) -> bool) -> bool {
        let mut index = self.inner.node_graph.lock();
        if let Some(mut followed) = index.take()
            && followed.catch_up().is_ok()
        {
            return answer(&index.insert(followed).relations);
        }
        let (relations, watches) = match off_worker(|| self.read_relations()) {
            Ok(read) => read,
            Err(error) => {
                tracing::error!(%error, "cannot tell what belongs to a node");
                return false;
            }
        };
        let answer = answer(&relations);
        *index = watches.map(|(pods, volumes)| Followed {
            relations,
            pods,
            volumes,
        });
        answer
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
            NodeObject::PersistentVolume => {
                let Some(info) = self.catalog().served("", "persistentvolumes") else {
                    return false;
                };
                let key = info.key(None, name);
                self.relations(|relations| {
                    let volume = relations.volumes.get(&key);
                    volume.is_some_and(|volume| relations.volume_on_node(node, volume))
                })
            }
            NodeObject::Secret => self.relations(|relations| {
                relations.pod_on_node_uses(node, kind, namespace, name)
                    || relations.volumes.values().any(|volume| {
                        let mut secrets = volume.secrets.iter();
                        secrets.any(|(n, secret)| **n == *namespace && **secret == *name)
                            && relations.volume_on_node(node, volume)
                    })
            }),
            NodeObject::ConfigMap
            | NodeObject::ServiceAccount
            | NodeObject::PersistentVolumeClaim
            | NodeObject::ResourceClaim => {
                self.relations(|relations| relations.pod_on_node_uses(node, kind, namespace, name))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;
    use v8s_store::{Config, Expect, Memory, Op, Store};

    use super::*;

    thread_local! {
        /// Pods and volumes this test has decoded for the index.
        pub(super) static DECODED: Cell<usize> = const { Cell::new(0) };
    }

    fn uses(pod: &Value, kind: NodeObject, name: &str) -> bool {
        let relations = Relations::new().unwrap();
        let used = relations.digest("n1", kind, "", name);
        relations.uses_of(pod).unwrap().contains(&used)
    }

    #[test]
    fn pods_name_what_they_use() {
        let pod = json!({
            "metadata": {"name": "p"},
            "spec": {
                "nodeName": "n1",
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
        let expected = [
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
        for (kind, name) in expected {
            assert!(uses(&pod, kind, name), "{kind:?} {name}");
        }
        assert!(!uses(&pod, NodeObject::Secret, "env-config"));
        assert!(!uses(&pod, NodeObject::ConfigMap, "vol-secret"));
        assert!(!uses(&pod, NodeObject::PersistentVolumeClaim, "p-a"));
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
        let iscsi = source(json!({"iscsi": {"secretRef": {"name": "chap"}}}));
        assert_eq!(volume_secrets(&iscsi), [("apps", "chap")]);
        let elsewhere =
            source(json!({"iscsi": {"secretRef": {"name": "chap", "namespace": "storage"}}}));
        assert_eq!(volume_secrets(&elsewhere), [("storage", "chap")]);
        let local = source(json!({"hostPath": {"path": "/data"}}));
        assert!(volume_secrets(&local).is_empty());
    }
    fn registry(config: Config) -> Registry {
        let store = Store::open(Box::new(Memory::new()), Registry::store_config(config));
        Registry::new(store.unwrap())
    }

    async fn store(registry: &Registry, resource: &str, object: &Value) {
        let info = registry.catalog().served("", resource).unwrap();
        let namespace = Some(text(object, "/metadata/namespace")).filter(|n| !n.is_empty());
        let put = Op::Put {
            key: info.key(namespace, text(object, "/metadata/name")),
            value: object.to_string().into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        registry.store().commit(vec![put]).await.unwrap();
    }

    async fn remove(registry: &Registry, resource: &str, namespace: Option<&str>, name: &str) {
        let info = registry.catalog().served("", resource).unwrap();
        let delete = Op::Delete {
            key: info.key(namespace, name),
            last: None,
            revision_at: None,
            expect: Expect::Any,
        };
        registry.store().commit(vec![delete]).await.unwrap();
    }

    /// A pod with a Secret and a ConfigMap of its own and the namespace's service account.
    fn pod(name: &str, node: &str) -> Value {
        json!({
            "metadata": {"name": name, "namespace": "apps"},
            "spec": {
                "nodeName": node,
                "serviceAccountName": "default",
                "volumes": [
                    {"name": "s", "secret": {"secretName": name}},
                    {"name": "c", "configMap": {"name": name}},
                ],
            },
        })
    }

    #[tokio::test]
    async fn a_question_decodes_no_pod_that_did_not_change() {
        for pods in [10, 100] {
            let registry = registry(Config::default());
            for i in 0..pods {
                store(&registry, "pods", &pod(&format!("p{i}"), "n1")).await;
            }
            let ask_all = || {
                for i in 0..pods {
                    let name = format!("p{i}");
                    assert!(registry.is_related("n1", NodeObject::Secret, "apps", &name));
                    assert!(registry.is_related("n1", NodeObject::ConfigMap, "apps", &name));
                    assert!(!registry.is_related("n2", NodeObject::Secret, "apps", &name));
                }
                DECODED.replace(0)
            };
            assert_eq!(ask_all(), pods);
            assert_eq!(ask_all(), 0);

            // However often a pod changed, only what it is now counts.
            for _ in 0..3 {
                store(&registry, "pods", &pod("p7", "n1")).await;
            }
            assert_eq!(ask_all(), 1);
        }
    }

    #[tokio::test]
    async fn rights_come_and_end_with_the_pod() {
        let registry = registry(Config::default());
        let related = |node: &str, kind, name: &str| registry.is_related(node, kind, "apps", name);
        assert!(!related("n1", NodeObject::Secret, "a"));

        store(&registry, "pods", &pod("a", "")).await;
        assert!(!related("n1", NodeObject::Secret, "a"));
        store(&registry, "pods", &pod("a", "n1")).await;
        store(&registry, "pods", &pod("b", "n1")).await;
        assert!(related("n1", NodeObject::Secret, "a"));
        assert!(!related("n2", NodeObject::Secret, "a"));
        assert!(!registry.is_related("n1", NodeObject::Secret, "other", "a"));

        // The status takes a claim back.
        let mut with_claim = pod("a", "n1");
        with_claim["status"] = json!({"resourceClaimStatuses": [{"resourceClaimName": "gpu"}]});
        store(&registry, "pods", &with_claim).await;
        assert!(related("n1", NodeObject::ResourceClaim, "gpu"));
        store(&registry, "pods", &pod("a", "n1")).await;
        assert!(!related("n1", NodeObject::ResourceClaim, "gpu"));

        // Another pod of the node still uses the service account.
        remove(&registry, "pods", Some("apps"), "a").await;
        assert!(!related("n1", NodeObject::Secret, "a"));
        assert!(!related("n1", NodeObject::ConfigMap, "a"));
        assert!(related("n1", NodeObject::ServiceAccount, "default"));
        remove(&registry, "pods", Some("apps"), "b").await;
        assert!(!related("n1", NodeObject::ServiceAccount, "default"));

        // The same name again, on another node.
        store(&registry, "pods", &pod("a", "n1")).await;
        assert!(related("n1", NodeObject::Secret, "a"));
        remove(&registry, "pods", Some("apps"), "a").await;
        store(&registry, "pods", &pod("a", "n2")).await;
        assert!(!related("n1", NodeObject::Secret, "a"));
        assert!(related("n2", NodeObject::Secret, "a"));
    }

    #[tokio::test]
    async fn a_mirror_pod_gives_its_node_no_rights() {
        let registry = registry(Config::default());
        let mut mirror = pod("a", "n1");
        mirror["metadata"]["annotations"] = json!({"kubernetes.io/config.mirror": "hash"});
        store(&registry, "pods", &mirror).await;
        assert!(registry.is_related("n1", NodeObject::Pod, "apps", "a"));
        for kind in [NodeObject::Secret, NodeObject::ConfigMap] {
            assert!(!registry.is_related("n1", kind, "apps", "a"));
        }
        assert!(!registry.is_related("n1", NodeObject::ServiceAccount, "apps", "default"));
    }

    #[test]
    fn a_digest_tells_all_its_parts_apart() {
        let relations = Relations::new().unwrap();
        let digest = |node, kind, namespace, name| relations.digest(node, kind, namespace, name);
        let secret = NodeObject::Secret;
        let one = digest("n1", secret, "apps", "a");
        assert_eq!(one, digest("n1", secret, "apps", "a"));
        for other in [
            digest("n2", secret, "apps", "a"),
            digest("n1", NodeObject::ConfigMap, "apps", "a"),
            digest("n1", secret, "other", "a"),
            digest("n1", secret, "apps", "b"),
            digest("n1", secret, "app", "sa"),
            Relations::new().unwrap().digest("n1", secret, "apps", "a"),
        ] {
            assert_ne!(one, other);
        }
    }

    /// Upstream too leaves a finished pod its rights until it is deleted: a node may still
    /// have to unmount and to report for it.
    #[tokio::test]
    async fn a_reference_counts_as_long_as_a_pod_of_the_node_has_it() {
        let registry = registry(Config::default());
        let related = |name: &str| registry.is_related("n1", NodeObject::Secret, "apps", name);
        store(&registry, "pods", &pod("a", "n1")).await;
        let mut other = pod("b", "n1");
        other["spec"]["volumes"][0]["secret"]["secretName"] = json!("a");
        store(&registry, "pods", &other).await;
        assert!(related("a"));

        // The one gives up the reference, the other finishes.
        let mut without = pod("a", "n1");
        without["spec"]["volumes"] = json!([]);
        store(&registry, "pods", &without).await;
        assert!(related("a"));
        for phase in ["Succeeded", "Failed"] {
            other["status"] = json!({"phase": phase});
            store(&registry, "pods", &other).await;
            assert!(related("a"));
        }
        other["spec"]["volumes"] = json!([]);
        store(&registry, "pods", &other).await;
        assert!(!related("a"));

        store(&registry, "pods", &pod("a", "n1")).await;
        assert!(related("a"));
        remove(&registry, "pods", Some("apps"), "a").await;
        assert!(!related("a"));
    }

    /// The node learns of its pods and of their end from a watch and may ask at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_answer_is_never_behind_what_a_watch_has_told() {
        const PODS: usize = 300;
        let registry = registry(Config::default());
        let prefix = registry.catalog().served("", "pods").unwrap().prefix(None);
        let store_now = registry.store();
        let mut told = store_now.watch(prefix, store_now.revision()).unwrap();
        // The index follows after the watch of the node, which is therefore told first.
        assert!(!registry.is_related("n1", NodeObject::Secret, "apps", "p0"));

        let asking = registry.clone();
        let asked = tokio::spawn(async move {
            loop {
                asking.is_related("n2", NodeObject::Secret, "apps", "p0");
                tokio::task::yield_now().await;
            }
        });
        let writing = registry.clone();
        let written = tokio::spawn(async move {
            for i in 0..PODS {
                let name = format!("p{i}");
                let related = || writing.is_related("n1", NodeObject::Secret, "apps", &name);
                store(&writing, "pods", &pod(&name, "")).await;
                assert!(!related());
                store(&writing, "pods", &pod(&name, "n1")).await;
                assert!(related());
            }
        });
        let mut bound = 0;
        while bound < PODS {
            let event = told.recv().await.unwrap();
            let pod: Value =
                serde_json::from_slice(&event.current.as_ref().unwrap().bytes).unwrap();
            if text(&pod, "/spec/nodeName") == "n1" {
                let name = text(&pod, "/metadata/name");
                assert!(registry.is_related("n1", NodeObject::Secret, "apps", name));
                bound += 1;
            }
        }
        written.await.unwrap();

        let deleting = registry.clone();
        let deleted = tokio::spawn(async move {
            for i in 0..PODS {
                remove(&deleting, "pods", Some("apps"), &format!("p{i}")).await;
            }
        });
        for i in 0..PODS {
            assert!(told.recv().await.unwrap().current.is_none());
            let name = format!("p{i}");
            assert!(!registry.is_related("n1", NodeObject::Secret, "apps", &name));
        }
        deleted.await.unwrap();
        asked.abort();
    }

    #[tokio::test]
    async fn a_restart_reads_the_index_anew() {
        let disk = Memory::new();
        let open = || {
            let config = Registry::store_config(Config::default());
            Registry::new(Store::open(Box::new(disk.clone()), config).unwrap())
        };
        let before = open();
        store(&before, "pods", &pod("a", "n1")).await;
        store(&before, "pods", &pod("b", "n1")).await;
        assert!(before.is_related("n1", NodeObject::Secret, "apps", "a"));
        remove(&before, "pods", Some("apps"), "a").await;
        before.store().shutdown().await;
        // Its watches are closed; what it answers is still what it has stored.
        assert!(!before.is_related("n1", NodeObject::Secret, "apps", "a"));

        let after = open();
        assert!(!after.is_related("n1", NodeObject::Secret, "apps", "a"));
        assert!(after.is_related("n1", NodeObject::Secret, "apps", "b"));
    }

    #[tokio::test]
    async fn state_taken_over_from_another_server_replaces_the_index() {
        let (leader, joiner) = (registry(Config::default()), registry(Config::default()));
        store(&joiner, "pods", &pod("a", "n1")).await;
        assert!(joiner.is_related("n1", NodeObject::Secret, "apps", "a"));
        for name in ["b", "c"] {
            store(&leader, "pods", &pod(name, "n1")).await;
        }
        let dump = leader.store().dump().await.unwrap();
        let position = leader.store().durable_position();
        joiner.store().install(dump, position).await.unwrap();
        assert!(!joiner.is_related("n1", NodeObject::Secret, "apps", "a"));
        assert!(joiner.is_related("n1", NodeObject::Secret, "apps", "b"));
    }

    /// The index fell behind and the history no longer reaches back to where it was.
    #[tokio::test]
    async fn rights_end_also_when_the_index_missed_the_change() {
        let config = Config {
            watch_queue: 2,
            ring_max_events: 1,
            ..Config::default()
        };
        let registry = registry(config);
        store(&registry, "pods", &pod("a", "n1")).await;
        assert!(registry.is_related("n1", NodeObject::Secret, "apps", "a"));
        remove(&registry, "pods", Some("apps"), "a").await;
        for i in 0..5 {
            store(&registry, "pods", &pod(&format!("p{i}"), "n1")).await;
        }
        assert!(!registry.is_related("n1", NodeObject::Secret, "apps", "a"));
        assert!(registry.is_related("n1", NodeObject::Secret, "apps", "p4"));
    }

    #[tokio::test]
    async fn the_index_follows_also_when_clients_have_taken_every_watch() {
        let config = Config {
            max_watchers: 0,
            ..Config::default()
        };
        let registry = registry(config);
        store(&registry, "pods", &pod("a", "n1")).await;
        assert!(registry.is_related("n1", NodeObject::Secret, "apps", "a"));
        store(&registry, "pods", &pod("b", "n1")).await;
        DECODED.set(0);
        assert!(registry.is_related("n1", NodeObject::Secret, "apps", "b"));
        assert_eq!(DECODED.get(), 1);
        remove(&registry, "pods", Some("apps"), "a").await;
        assert!(!registry.is_related("n1", NodeObject::Secret, "apps", "a"));
    }

    #[tokio::test]
    async fn a_volume_and_its_secrets_are_the_nodes_while_a_pod_there_uses_the_claim() {
        let registry = registry(Config::default());
        let volume = json!({
            "metadata": {"name": "pv"},
            "spec": {
                "claimRef": {"namespace": "apps", "name": "claim"},
                "csi": {"nodeStageSecretRef": {"namespace": "storage", "name": "stage"}},
            },
        });
        let related = |node: &str| {
            let secret = registry.is_related(node, NodeObject::Secret, "storage", "stage");
            let volume = registry.is_related(node, NodeObject::PersistentVolume, "", "pv");
            assert_eq!(secret, volume);
            volume
        };
        let mut user = pod("a", "n1");
        user["spec"]["volumes"] = json!([
            {"name": "v", "persistentVolumeClaim": {"claimName": "claim"}},
        ]);
        store(&registry, "persistentvolumes", &volume).await;
        assert!(!related("n1"));
        store(&registry, "pods", &user).await;
        assert!(related("n1"));
        assert!(!related("n2"));

        remove(&registry, "persistentvolumes", None, "pv").await;
        assert!(!related("n1"));
        store(&registry, "persistentvolumes", &volume).await;
        assert!(related("n1"));
        remove(&registry, "pods", Some("apps"), "a").await;
        assert!(!related("n1"));
    }
}
