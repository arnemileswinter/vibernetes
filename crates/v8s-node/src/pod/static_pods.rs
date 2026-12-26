//! Static pods: pods the node runs from manifest files in a directory of its own, with
//! or without an API server. Each is shown in the API by a mirror pod the node creates.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use inotify::{EventStream, Inotify, WatchMask};
use k8s_openapi::api::core::v1::{Pod, Toleration};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use v8s_api::contain::Panicked;
use v8s_api::schema::{Tables, prune, prune_nulls};
use v8s_crypto::secret;

use super::runtime_pod::{is_pod_uid, name, namespace, uid};
use super::security::refuse_profile_annotations;
use crate::Clock;
use crate::events::{EventRecorder, WARNING, pod_reference};
use crate::volume::unsupported_source;

/// Where a pod comes from; pods of the API carry none or `api`.
pub(crate) const CONFIG_SOURCE_ANNOTATION: &str = "kubernetes.io/config.source";
/// On a static pod: the hash of its manifest, which is also its uid.
pub(crate) const CONFIG_HASH_ANNOTATION: &str = "kubernetes.io/config.hash";
/// On a mirror pod: the hash of the static pod it shows.
pub(crate) const CONFIG_MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";
const CONFIG_SEEN_ANNOTATION: &str = "kubernetes.io/config.seen";
const FILE_SOURCE: &str = "file";

/// Gives a pod the defaults of the API and says what is invalid about it. The node has
/// no copy of either: whoever starts it hands them in.
pub type StaticPodCheck = fn(&mut Value) -> Result<(), String>;

/// A pod of a manifest.
#[derive(Debug, Clone)]
pub(crate) struct StaticPod {
    pub pod: Arc<Pod>,
    /// The same as JSON, with the fields the type of `pod` does not know.
    pub object: Bytes,
}

impl StaticPod {
    fn of(object: &Value) -> serde_json::Result<Self> {
        Ok(Self {
            pod: Arc::new(Pod::deserialize(object)?),
            object: serde_json::to_vec(object)?.into(),
        })
    }
}

/// How often the directory is looked at when changes in it cannot be waited for.
const CHECK: Duration = Duration::from_secs(5);
/// How often it is looked at anyway.
const RECHECK: Duration = Duration::from_secs(20);
/// How long a change is given to be complete.
const SETTLE: Duration = Duration::from_millis(200);
/// A manifest larger than this is not read.
const MAX_MANIFEST: u64 = 10 * 1024 * 1024;

fn annotation<'a>(pod: &'a Pod, key: &str) -> Option<&'a str> {
    pod.metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key))
        .map(String::as_str)
}

pub(crate) fn is_static(pod: &Pod) -> bool {
    annotation(pod, CONFIG_SOURCE_ANNOTATION).is_some_and(|source| source != "api")
}

pub(crate) fn is_mirror(pod: &Pod) -> bool {
    annotation(pod, CONFIG_MIRROR_ANNOTATION).is_some()
}

/// The hash of a static pod's manifest; none for any other pod.
pub(crate) fn config_hash(pod: &Pod) -> Option<&str> {
    annotation(pod, CONFIG_HASH_ANNOTATION).filter(|_| is_static(pod))
}

/// Whether `mirror` shows `pod` as its manifest is now.
pub(crate) fn is_mirror_of(mirror: &Pod, pod: &Pod) -> bool {
    let hash = annotation(pod, CONFIG_HASH_ANNOTATION);
    hash.is_some() && annotation(mirror, CONFIG_MIRROR_ANNOTATION) == hash
}

/// Namespace and name, what a static pod and its mirror pod have in common.
pub(crate) fn key(pod: &Pod) -> (String, String) {
    (namespace(pod).to_owned(), name(pod).to_owned())
}

/// The mirror pod to create for `pod`, owned by the node as the API server demands.
pub(crate) fn mirror(shown: &StaticPod, node_name: &str, node_uid: &str) -> Option<Value> {
    let hash = annotation(&shown.pod, CONFIG_HASH_ANNOTATION)?;
    let mut body: Value = serde_json::from_slice(&shown.object).ok()?;
    body["apiVersion"] = json!("v1");
    body["kind"] = json!("Pod");
    body.as_object_mut()?.remove("status");
    let metadata = body.get_mut("metadata")?.as_object_mut()?;
    metadata.remove("uid");
    metadata.remove("resourceVersion");
    metadata.insert(
        "ownerReferences".to_owned(),
        json!([{
            "apiVersion": "v1",
            "kind": "Node",
            "name": node_name,
            "uid": node_uid,
            "controller": true,
        }]),
    );
    body["metadata"]["annotations"][CONFIG_MIRROR_ANNOTATION] = json!(hash);
    Some(body)
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn has(value: &Value, pointer: &str) -> bool {
    value.pointer(pointer).is_some_and(|found| !found.is_null())
}

/// The first kind of API object the pod would make the node read, if any: a static pod
/// has to run without an API server.
fn api_reference(pod: &Value) -> Option<&'static str> {
    let text = |pointer: &str| pod.pointer(pointer).and_then(Value::as_str).unwrap_or("");
    if !text("/spec/serviceAccountName").is_empty() || !text("/spec/serviceAccount").is_empty() {
        return Some("serviceaccounts");
    }
    let containers: Vec<&Value> = ["containers", "initContainers", "ephemeralContainers"]
        .iter()
        .flat_map(|kind| list(pod, &format!("/spec/{kind}")))
        .collect();
    let volumes = list(pod, "/spec/volumes");
    let sources = |volume: &'_ Value| list(volume, "/projected/sources").to_vec();
    let env_reads = |from_key: &str, from_all: &str| {
        containers.iter().any(|container| {
            list(container, "/env")
                .iter()
                .any(|variable| has(variable, &format!("/valueFrom/{from_key}")))
                || list(container, "/envFrom")
                    .iter()
                    .any(|source| has(source, &format!("/{from_all}")))
        })
    };
    let secret_volume = |volume: &Value| {
        ["/secret", "/csi/nodePublishSecretRef", "/iscsi/secretRef"]
            .iter()
            .any(|pointer| has(volume, pointer))
            || sources(volume).iter().any(|source| has(source, "/secret"))
    };
    if !list(pod, "/spec/imagePullSecrets").is_empty()
        || env_reads("secretKeyRef", "secretRef")
        || volumes.iter().any(secret_volume)
    {
        return Some("secrets");
    }
    if env_reads("configMapKeyRef", "configMapRef")
        || volumes.iter().any(|volume| {
            has(volume, "/configMap")
                || sources(volume)
                    .iter()
                    .any(|source| has(source, "/configMap"))
        })
    {
        return Some("configmaps");
    }
    if !list(pod, "/spec/resourceClaims").is_empty() {
        return Some("resourceclaims");
    }
    for volume in volumes {
        if has(volume, "/csi") {
            return Some("csidrivers (via CSI volumes)");
        }
        if has(volume, "/persistentVolumeClaim") {
            return Some("persistentvolumeclaims");
        }
        if has(volume, "/ephemeral") {
            return Some("persistentvolumeclaims (via ephemeral volumes)");
        }
        for source in sources(volume) {
            if has(&source, "/serviceAccountToken") {
                return Some("serviceaccounts (via projected volumes)");
            }
            if has(&source, "/clusterTrustBundle") {
                return Some("clustertrustbundles");
            }
            if has(&source, "/podCertificate") {
                return Some("podcertificates");
            }
        }
    }
    None
}

/// One pod of a manifest as the node runs it: named after the node, bound to it, with
/// the hash of its manifest as its uid unless the manifest gives one. It stays JSON, so
/// that the checks and the mirror pod get every field the manifest sets.
fn static_pod(
    mut object: Value,
    path: &Path,
    node_name: &str,
    check: StaticPodCheck,
) -> Result<Value, String> {
    if object["kind"] != "Pod" || object["apiVersion"] != "v1" {
        return Err("not a v1 Pod".to_owned());
    }
    if let Some(resource) = api_reference(&object) {
        return Err(format!("static pods may not reference {resource}"));
    }
    if let Some(object) = object.as_object_mut() {
        object.remove("status");
    }
    let canonical = serde_json::to_vec(&object).map_err(|error| error.to_string())?;
    let schema = Tables::builtin()
        .kind("", "v1", "Pod")
        .ok_or("the type of pods is unknown")?;
    prune_nulls(&mut object, Some(schema));
    prune(&mut object, schema, false);
    // Whatever is not shaped like a pod fails here, before its fields are written to.
    let pod = Pod::deserialize(&object).map_err(|error| error.to_string())?;
    let given = name(&pod);
    if given.is_empty() {
        return Err("invalid pod: name is needed for the pod".to_owned());
    }
    refuse_profile_annotations(&pod).map_err(|error| format!("invalid pod: {error}"))?;
    let volumes = pod.spec.iter().filter_map(|spec| spec.volumes.as_ref());
    if let Some(source) = volumes.flatten().find_map(unsupported_source) {
        return Err(format!(
            "invalid pod: this node does not support {source} volumes"
        ));
    }
    let mut pod_uid = uid(&pod).to_owned();
    if pod_uid.is_empty() {
        let mut hashed = canonical;
        hashed.extend_from_slice(format!("host:{node_name}file:{}", path.display()).as_bytes());
        let digest = v8s_crypto::digest::sha256(&hashed);
        pod_uid = digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
    } else if !is_pod_uid(&pod_uid) {
        return Err(format!(
            "invalid pod: metadata.uid: {pod_uid:?} is not 1 to 63 letters, digits and hyphens"
        ));
    }
    let metadata = &mut object["metadata"];
    metadata["name"] = json!(format!("{given}-{node_name}"));
    if namespace(&pod).is_empty() {
        metadata["namespace"] = json!("default");
    }
    let annotations = &mut metadata["annotations"];
    annotations[CONFIG_HASH_ANNOTATION] = json!(pod_uid);
    annotations[CONFIG_SOURCE_ANNOTATION] = json!(FILE_SOURCE);
    if let Some(annotations) = annotations.as_object_mut() {
        annotations.remove(CONFIG_MIRROR_ANNOTATION);
    }
    metadata["uid"] = json!(pod_uid);
    let spec = &mut object["spec"];
    spec["nodeName"] = json!(node_name);
    // Node problems do not evict what the node runs for itself.
    let tolerates_all = |toleration: &Toleration| {
        toleration.operator.as_deref() == Some("Exists")
            && toleration.effect.as_deref() == Some("NoExecute")
            && toleration.key.as_deref().unwrap_or_default().is_empty()
            && toleration.toleration_seconds.is_none()
    };
    let given = pod.spec.as_ref().and_then(|spec| spec.tolerations.as_ref());
    if !given.into_iter().flatten().any(tolerates_all) {
        let toleration = json!({"operator": "Exists", "effect": "NoExecute"});
        match &mut spec["tolerations"] {
            Value::Array(tolerations) => tolerations.push(toleration),
            none => *none = json!([toleration]),
        }
    }
    check(&mut object).map_err(|problem| format!("invalid pod: {problem}"))?;
    Ok(object)
}

/// The pods of one manifest: a Pod, or a PodList of them. YAML or JSON.
fn decode(
    text: &[u8],
    path: &Path,
    node_name: &str,
    check: StaticPodCheck,
) -> Result<Vec<Value>, String> {
    let mut object =
        v8s_api::patch::yaml::to_value(text).map_err(|error| format!("not YAML: {error}"))?;
    if object["kind"] != "PodList" {
        return static_pod(object, path, node_name, check).map(|pod| vec![pod]);
    }
    let Some(Value::Array(items)) = object.get_mut("items").map(Value::take) else {
        return Ok(Vec::new());
    };
    items
        .into_iter()
        .map(|mut item| {
            item["kind"] = json!("Pod");
            item["apiVersion"] = json!("v1");
            static_pod(item, path, node_name, check)
        })
        .collect()
}

/// What tells a changed file from an unchanged one without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature {
    inode: u64,
    size: u64,
    modified_nanos: i128,
    /// Both decide on whether the file is taken.
    owner: u32,
    mode: u32,
}

struct Manifest {
    signature: Signature,
    pods: Vec<StaticPod>,
}

/// The manifest directory as it was read last.
pub(crate) struct Manifests {
    dir: PathBuf,
    node_name: String,
    check: StaticPodCheck,
    files: BTreeMap<PathBuf, Manifest>,
    /// When each pod was first seen, by uid.
    seen: HashMap<String, String>,
}

impl Manifests {
    pub(crate) fn new(dir: PathBuf, node_name: &str, check: StaticPodCheck) -> Self {
        Self {
            dir,
            node_name: node_name.to_owned(),
            check,
            files: BTreeMap::new(),
            seen: HashMap::new(),
        }
    }

    fn read(&mut self, path: &Path, now: &str) -> Vec<StaticPod> {
        let decoded = secret::read_trusted(path)
            .map_err(|error| error.to_string())
            .and_then(|text| {
                let decoding = || decode(&text, path, &self.node_name, self.check);
                catch_unwind(AssertUnwindSafe(decoding))
                    .unwrap_or_else(|panic| Err(Panicked::from(panic).to_string()))
            })
            .and_then(|objects| {
                let pods = objects
                    .into_iter()
                    .map(|object| self.first_seen(object, now));
                pods.collect::<serde_json::Result<Vec<_>>>()
                    .map_err(|error| error.to_string())
            });
        decoded.unwrap_or_else(|error| {
            tracing::error!(manifest = %path.display(), %error, "static pod manifest not usable");
            Vec::new()
        })
    }

    /// The pod, with the time it was first seen, which is `now` if it is new.
    fn first_seen(&mut self, mut object: Value, now: &str) -> serde_json::Result<StaticPod> {
        let metadata = &mut object["metadata"];
        let pod_uid = metadata["uid"].as_str().unwrap_or_default().to_owned();
        let seen = self.seen.entry(pod_uid).or_insert_with(|| now.to_owned());
        metadata["annotations"][CONFIG_SEEN_ANNOTATION] = json!(seen);
        StaticPod::of(&object)
    }

    /// Reads what changed in the directory since the last scan; whether anything did.
    /// A directory that does not exist holds no pods; one that cannot be read is taken
    /// to hold what it held before.
    pub(crate) fn scan(&mut self, now: &str) -> bool {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let changed = !self.pods().is_empty();
                self.files.clear();
                self.seen.clear();
                return changed;
            }
            Err(error) => {
                tracing::warn!(dir = %self.dir.display(), %error, "static pod directory unreadable");
                return false;
            }
        };
        let mut found: BTreeMap<PathBuf, Signature> = BTreeMap::new();
        for entry in entries.flatten() {
            let hidden = entry.file_name().as_encoded_bytes().starts_with(b".");
            let path = entry.path();
            // A link counts as what it points to.
            let Ok(metadata) = std::fs::metadata(&path) else {
                continue;
            };
            if hidden || !metadata.is_file() {
                continue;
            }
            if metadata.len() > MAX_MANIFEST {
                tracing::error!(manifest = %path.display(), "static pod manifest too large");
                continue;
            }
            let modified_nanos =
                i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec());
            found.insert(
                path,
                Signature {
                    inode: metadata.ino(),
                    size: metadata.len(),
                    modified_nanos,
                    owner: metadata.uid(),
                    mode: metadata.mode(),
                },
            );
        }
        let mut changed = self.files.keys().any(|path| !found.contains_key(path));
        self.files.retain(|path, _| found.contains_key(path));
        for (path, signature) in found {
            if self.files.get(&path).map(|known| known.signature) == Some(signature) {
                continue;
            }
            let pods = self.read(&path, now);
            self.files.insert(path, Manifest { signature, pods });
            changed = true;
        }
        if changed {
            let living: HashSet<String> = self
                .pods()
                .iter()
                .map(|it| uid(&it.pod).to_owned())
                .collect();
            self.seen.retain(|pod_uid, _| living.contains(pod_uid));
        }
        changed
    }

    /// Every pod of the directory, in the order of the file names. Of pods that share a
    /// uid or a name the first one counts.
    pub(crate) fn pods(&self) -> Vec<StaticPod> {
        self.with_ignored().0
    }

    /// The pods, and those that do not count because another one has their name.
    fn with_ignored(&self) -> (Vec<StaticPod>, Vec<StaticPod>) {
        let mut uids = HashSet::new();
        let mut names = HashSet::new();
        let (mut pods, mut ignored) = (Vec::new(), Vec::new());
        for it in self.files.values().flat_map(|manifest| &manifest.pods) {
            if names.contains(&key(&it.pod)) {
                ignored.push(it.clone());
            } else if uids.insert(uid(&it.pod).to_owned()) {
                names.insert(key(&it.pod));
                pods.push(it.clone());
            }
        }
        (pods, ignored)
    }
}

fn tell_ignored(events: &EventRecorder, pod: &Pod) {
    let (namespace, name) = key(pod);
    events.record(
        &pod_reference(pod, None),
        WARNING,
        "FailedValidation",
        format!(
            "Error validating pod {name}_{namespace}({}) from {FILE_SOURCE} due to duplicate \
             pod name {name:?}, ignoring",
            uid(pod)
        ),
    );
}

/// The kernel's word that something in the directory changed.
struct Notices(EventStream<[u8; 4096]>);

impl Notices {
    /// `None` when the directory cannot be watched: it is not there, or the kernel
    /// has no watches left.
    fn open(dir: &Path) -> Option<Self> {
        let watch = Inotify::init().ok()?;
        let changes = WatchMask::CREATE
            | WatchMask::DELETE
            | WatchMask::MODIFY
            | WatchMask::CLOSE_WRITE
            | WatchMask::MOVED_FROM
            | WatchMask::MOVED_TO
            | WatchMask::ATTRIB
            | WatchMask::DELETE_SELF
            | WatchMask::MOVE_SELF
            | WatchMask::ONLYDIR;
        watch.watches().add(dir, changes).ok()?;
        watch.into_event_stream([0; 4096]).ok().map(Self)
    }

    /// Whether the next notice is one; `false` when the watch does not work any more.
    async fn next(&mut self) -> bool {
        let notice = std::future::poll_fn(|context| Pin::new(&mut self.0).poll_next(context));
        matches!(notice.await, Some(Ok(_)))
    }

    /// Resolves at the next change, taking every notice there is; `false` when the
    /// watch does not work any more.
    async fn changed(&mut self) -> bool {
        if !self.next().await {
            return false;
        }
        loop {
            match tokio::time::timeout(Duration::ZERO, self.next()).await {
                Ok(true) => {}
                Ok(false) => return false,
                Err(_) => return true,
            }
        }
    }
}

/// Sends the pods of the directory whenever they change, and once at the start. A
/// change is seen when the kernel tells of it, and by looking again every few seconds
/// where it cannot.
pub(crate) async fn watch(
    mut manifests: Manifests,
    clock: Clock,
    events: EventRecorder,
    updates: mpsc::Sender<Vec<StaticPod>>,
) {
    let mut first = true;
    let mut notices = None;
    loop {
        // Before the scan, so that no change falls between the two.
        if notices.is_none() {
            notices = Notices::open(&manifests.dir);
        }
        let now = crate::api::time(clock.unix_seconds()).0.to_string();
        let scanned = tokio::task::spawn_blocking(move || {
            let changed = manifests.scan(&now);
            (manifests, changed)
        });
        let Ok((scanned, changed)) = scanned.await else {
            return;
        };
        manifests = scanned;
        if changed || first {
            let (pods, ignored) = manifests.with_ignored();
            for it in &ignored {
                tell_ignored(&events, &it.pod);
            }
            if updates.send(pods).await.is_err() {
                return;
            }
        }
        first = false;
        let Some(watched) = &mut notices else {
            tokio::time::sleep(CHECK).await;
            continue;
        };
        // A watch that saw nothing is set up afresh: its directory may be another
        // one by now.
        let seen = tokio::time::timeout(RECHECK, watched.changed()).await;
        match seen {
            Ok(true) => tokio::time::sleep(SETTLE).await,
            Ok(false) | Err(_) => notices = None,
        }
    }
}

/// A stand-in for the API server's defaults and checks in the tests of this crate, which
/// cannot have the real ones.
#[cfg(test)]
pub(crate) mod fixture {
    use std::collections::HashSet;

    use k8s_openapi::api::core::v1::{Container, Pod, Probe};
    use serde_json::Value;

    pub(crate) fn check(pod: &mut Value) -> Result<(), String> {
        let mut typed: Pod = serde_json::from_value(pod.take()).map_err(|e| e.to_string())?;
        default_spec(&mut typed);
        if let Some(problem) = invalid(&typed) {
            return Err(problem);
        }
        *pod = serde_json::to_value(&typed).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn default_probe(probe: Option<&mut Probe>) {
        let Some(probe) = probe else { return };
        probe.timeout_seconds.get_or_insert(1);
        probe.period_seconds.get_or_insert(10);
        probe.success_threshold.get_or_insert(1);
        probe.failure_threshold.get_or_insert(3);
        if let Some(http) = &mut probe.http_get {
            http.scheme.get_or_insert_with(|| "HTTP".to_owned());
            http.path.get_or_insert_with(|| "/".to_owned());
        }
    }

    fn default_container(container: &mut Container, host_network: bool) {
        container
            .termination_message_path
            .get_or_insert_with(|| "/dev/termination-log".to_owned());
        container
            .termination_message_policy
            .get_or_insert_with(|| "File".to_owned());
        if container.image_pull_policy.is_none() {
            let image = container.image.as_deref().unwrap_or_default();
            let last = image.rsplit('/').next().unwrap_or(image);
            let latest =
                !image.contains('@') && (!last.contains(':') || image.ends_with(":latest"));
            let policy = if latest { "Always" } else { "IfNotPresent" };
            container.image_pull_policy = Some(policy.to_owned());
        }
        for port in container.ports.iter_mut().flatten() {
            port.protocol.get_or_insert_with(|| "TCP".to_owned());
            if host_network {
                port.host_port.get_or_insert(port.container_port);
            }
        }
        if let Some(resources) = &mut container.resources
            && let Some(limits) = &resources.limits
        {
            let requests = resources.requests.get_or_insert_default();
            for (resource, quantity) in limits {
                requests
                    .entry(resource.clone())
                    .or_insert_with(|| quantity.clone());
            }
        }
        default_probe(container.liveness_probe.as_mut());
        default_probe(container.readiness_probe.as_mut());
        default_probe(container.startup_probe.as_mut());
    }

    fn default_spec(pod: &mut Pod) {
        let spec = pod.spec.get_or_insert_default();
        spec.restart_policy
            .get_or_insert_with(|| "Always".to_owned());
        spec.termination_grace_period_seconds.get_or_insert(30);
        spec.dns_policy
            .get_or_insert_with(|| "ClusterFirst".to_owned());
        spec.scheduler_name
            .get_or_insert_with(|| "default-scheduler".to_owned());
        spec.security_context.get_or_insert_default();
        spec.enable_service_links.get_or_insert(true);
        let host_network = spec.host_network == Some(true);
        for container in &mut spec.containers {
            default_container(container, host_network);
        }
        for container in spec.init_containers.iter_mut().flatten() {
            default_container(container, host_network);
        }
    }

    /// What is wrong with the pod beyond what decoding it found, if anything.
    fn invalid(pod: &Pod) -> Option<String> {
        let spec = pod.spec.as_ref()?;
        if spec.containers.is_empty() {
            return Some("spec.containers: Required value".to_owned());
        }
        if spec
            .ephemeral_containers
            .as_ref()
            .is_some_and(|c| !c.is_empty())
        {
            return Some("spec.ephemeralContainers: Forbidden: cannot be set on create".to_owned());
        }
        let containers = spec
            .containers
            .iter()
            .chain(spec.init_containers.iter().flatten());
        let mut names = HashSet::new();
        for container in containers {
            if container.name.is_empty() {
                return Some("spec.containers.name: Required value".to_owned());
            }
            if container.image.as_deref().unwrap_or_default().is_empty() {
                return Some(format!(
                    "spec.containers[{}].image: Required value",
                    container.name
                ));
            }
            if !names.insert(container.name.as_str()) {
                return Some(format!(
                    "spec.containers[{}].name: Duplicate value",
                    container.name
                ));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::every_field;

    const MANIFEST: &str = "
apiVersion: v1
kind: Pod
metadata:
  name: web
  labels: {app: web}
spec:
  hostNetwork: true
  containers:
  - name: main
    image: registry.example.com/web:1.2
    ports: [{containerPort: 8080}]
    resources: {limits: {cpu: 100m}}
    livenessProbe: {httpGet: {port: 8080}}
  volumes:
  - name: data
    hostPath: {path: /var/lib/web}
";

    fn pods(text: &str, path: &str, node_name: &str) -> Result<Vec<StaticPod>, String> {
        let objects = decode(text.as_bytes(), Path::new(path), node_name, fixture::check)?;
        Ok(objects
            .iter()
            .map(|object| StaticPod::of(object).unwrap())
            .collect())
    }

    fn first(text: &str) -> Result<StaticPod, String> {
        pods(text, "/etc/manifests/web.yaml", "node-1").map(|mut pods| pods.remove(0))
    }

    fn one(text: &str) -> Result<Arc<Pod>, String> {
        first(text).map(|it| it.pod)
    }

    #[test]
    fn a_manifest_becomes_a_pod_of_this_node() {
        let pod = one(MANIFEST).unwrap();
        assert_eq!(name(&pod), "web-node-1");
        assert_eq!(namespace(&pod), "default");
        assert_eq!(uid(&pod).len(), 32);
        assert_eq!(annotation(&pod, CONFIG_HASH_ANNOTATION), Some(uid(&pod)));
        assert_eq!(annotation(&pod, CONFIG_SOURCE_ANNOTATION), Some("file"));
        assert!(is_static(&pod));
        assert!(!is_mirror(&pod));
        let spec = pod.spec.as_ref().unwrap();
        assert_eq!(spec.node_name.as_deref(), Some("node-1"));
        assert_eq!(spec.restart_policy.as_deref(), Some("Always"));
        assert_eq!(spec.termination_grace_period_seconds, Some(30));
        assert_eq!(spec.dns_policy.as_deref(), Some("ClusterFirst"));
        let tolerations = spec.tolerations.as_ref().unwrap();
        assert_eq!(tolerations.len(), 1);
        assert_eq!(tolerations[0].effect.as_deref(), Some("NoExecute"));
        let container = &spec.containers[0];
        assert_eq!(container.image_pull_policy.as_deref(), Some("IfNotPresent"));
        let port = &container.ports.as_ref().unwrap()[0];
        assert_eq!(port.protocol.as_deref(), Some("TCP"));
        assert_eq!(port.host_port, Some(8080));
        let resources = container.resources.as_ref().unwrap();
        assert_eq!(resources.requests, resources.limits);
        let probe = container.liveness_probe.as_ref().unwrap();
        assert_eq!(probe.period_seconds, Some(10));
        assert_eq!(
            probe.http_get.as_ref().unwrap().scheme.as_deref(),
            Some("HTTP")
        );
    }

    #[test]
    fn the_uid_follows_the_manifest_the_node_and_the_file() {
        let pod = one(MANIFEST).unwrap();
        assert_eq!(uid(&one(MANIFEST).unwrap()), uid(&pod));
        let changed = MANIFEST.replace("web:1.2", "web:1.3");
        assert_ne!(uid(&one(&changed).unwrap()), uid(&pod));
        let elsewhere = pods(MANIFEST, "/etc/manifests/web.yaml", "node-2").unwrap();
        assert_ne!(uid(&elsewhere[0].pod), uid(&pod));
        let other_file = pods(MANIFEST, "/other.yaml", "node-1").unwrap();
        assert_ne!(uid(&other_file[0].pod), uid(&pod));
        let given = MANIFEST.replace("name: web\n", "name: web\n  uid: fixed\n");
        assert_eq!(uid(&one(&given).unwrap()), "fixed");
    }

    #[test]
    fn a_uid_that_could_lead_elsewhere_is_refused() {
        for uid in [
            "x/system",
            "..",
            "../../etc",
            "a_b",
            "a b",
            "a".repeat(64).as_str(),
        ] {
            let line = format!("name: web\n  uid: {uid:?}\n");
            let error = one(&MANIFEST.replace("name: web\n", &line)).unwrap_err();
            assert!(error.starts_with("invalid pod: metadata.uid: "), "{error}");
        }
    }

    #[test]
    fn a_number_is_an_integer_in_range_or_the_manifest_is_refused() {
        let with = |port: &str| {
            let port = format!("containerPort: {port}");
            one(&MANIFEST.replacen("containerPort: 8080", &port, 1))
        };
        for (text, expected) in [("80", 80), ("80.0", 80), ("8e1", 80)] {
            let pod = with(text).unwrap();
            let ports = pod.spec.as_ref().unwrap().containers[0].ports.as_ref();
            assert_eq!(ports.unwrap()[0].container_port, expected, "{text}");
        }
        for text in ["80.5", "80.00000001", "4294967376", "\"80\""] {
            assert!(with(text).is_err(), "{text}");
        }
    }

    #[test]
    fn what_needs_the_api_is_refused() {
        let with = |addition: &str| one(&format!("{MANIFEST}{addition}")).unwrap_err();
        let cases = [
            ("  serviceAccountName: builder\n", "serviceaccounts"),
            ("  imagePullSecrets: [{name: pull}]\n", "secrets"),
            ("  resourceClaims: [{name: gpu}]\n", "resourceclaims"),
        ];
        for (addition, resource) in cases {
            assert_eq!(
                with(addition),
                format!("static pods may not reference {resource}")
            );
        }
        let volumes = [
            ("secret: {secretName: s}", "secrets"),
            ("configMap: {name: c}", "configmaps"),
            (
                "persistentVolumeClaim: {claimName: c}",
                "persistentvolumeclaims",
            ),
            ("csi: {driver: d}", "csidrivers (via CSI volumes)"),
            (
                "projected: {sources: [{serviceAccountToken: {path: token}}]}",
                "serviceaccounts (via projected volumes)",
            ),
        ];
        for (volume, resource) in volumes {
            let text = MANIFEST.replace("hostPath: {path: /var/lib/web}", volume);
            assert_eq!(
                one(&text).unwrap_err(),
                format!("static pods may not reference {resource}")
            );
        }
        let env = MANIFEST.replace(
            "    ports:",
            "    env: [{name: A, valueFrom: {configMapKeyRef: {name: c, key: k}}}]\n    ports:",
        );
        assert_eq!(
            one(&env).unwrap_err(),
            "static pods may not reference configmaps"
        );
        let downward = MANIFEST.replace(
            "hostPath: {path: /var/lib/web}",
            "projected: {sources: [{downwardAPI: {items: []}}]}",
        );
        assert!(one(&downward).is_ok());
    }

    #[test]
    fn volumes_the_node_cannot_mount_are_refused() {
        for (kind, source) in [
            ("awsElasticBlockStore", "{volumeID: v}"),
            ("azureDisk", "{diskName: d, diskURI: u}"),
            ("azureFile", "{secretName: s, shareName: share}"),
            ("cephfs", "{monitors: [m], secretRef: {name: s}}"),
            ("cinder", "{volumeID: v, secretRef: {name: s}}"),
            ("flexVolume", "{driver: d, secretRef: {name: s}}"),
            ("flocker", "{datasetName: d}"),
            ("gcePersistentDisk", "{pdName: d}"),
            ("gitRepo", "{repository: r}"),
            ("glusterfs", "{endpoints: e, path: p}"),
            ("photonPersistentDisk", "{pdID: d}"),
            ("portworxVolume", "{volumeID: v}"),
            ("quobyte", "{registry: r, volume: v}"),
            ("rbd", "{monitors: [m], image: i, secretRef: {name: s}}"),
            (
                "scaleIO",
                "{gateway: g, system: s, secretRef: {name: s}, volumeName: v}",
            ),
            ("storageos", "{volumeName: v, secretRef: {name: s}}"),
            ("vsphereVolume", "{volumePath: p}"),
        ] {
            let volume = format!("{kind}: {source}");
            let text = MANIFEST.replace("hostPath: {path: /var/lib/web}", &volume);
            assert_eq!(
                one(&text).unwrap_err(),
                format!("invalid pod: this node does not support {kind} volumes")
            );
        }
    }

    #[test]
    fn profiles_in_annotations_are_refused() {
        for key in [
            "container.apparmor.security.beta.kubernetes.io/main",
            "container.seccomp.security.alpha.kubernetes.io/main",
            "seccomp.security.alpha.kubernetes.io/pod",
        ] {
            let annotations = format!("name: web\n  annotations: {{{key}: runtime/default}}\n");
            let text = MANIFEST.replace("name: web\n", &annotations);
            let error = one(&text).unwrap_err();
            assert!(error.contains(key), "{error}");
        }
    }

    #[test]
    fn manifests_that_are_no_pods_are_refused() {
        assert_eq!(
            one("kind: Service\napiVersion: v1").unwrap_err(),
            "not a v1 Pod"
        );
        let nameless = MANIFEST.replace("  name: web\n", "");
        assert_eq!(
            one(&nameless).unwrap_err(),
            "invalid pod: name is needed for the pod"
        );
        let ephemeral =
            format!("{MANIFEST}  ephemeralContainers: [{{name: debug, image: busybox}}]\n");
        assert!(one(&ephemeral).unwrap_err().contains("ephemeralContainers"));
        assert!(
            one("{kind: Pod, apiVersion: v1, metadata: {name: a}, spec: {containers: []}}")
                .unwrap_err()
                .contains("spec.containers")
        );
        assert!(one("a: [").is_err());
    }

    #[test]
    fn a_list_holds_several_pods() {
        let list = r#"{"kind": "PodList", "apiVersion": "v1", "items": [
            {"metadata": {"name": "a"}, "spec": {"containers": [{"name": "c", "image": "busybox"}]}},
            {"metadata": {"name": "b", "namespace": "kube-system"},
             "spec": {"containers": [{"name": "c", "image": "busybox"}]}}]}"#;
        let pods = pods(list, "/list.json", "n").unwrap();
        let [a, b] = [&pods[0].pod, &pods[1].pod];
        assert_eq!(key(a), ("default".to_owned(), "a-n".to_owned()));
        assert_eq!(key(b), ("kube-system".to_owned(), "b-n".to_owned()));
        assert_ne!(uid(a), uid(b));
        let image = a.spec.as_ref().unwrap().containers[0]
            .image_pull_policy
            .as_deref();
        assert_eq!(image, Some("Always"));
    }

    #[test]
    fn the_mirror_pod_carries_the_hash_and_belongs_to_the_node() {
        let given = first(MANIFEST).unwrap();
        let pod = &given.pod;
        let body = mirror(&given, "node-1", "node-uid").unwrap();
        assert_eq!(body["kind"], "Pod");
        assert_eq!(body["metadata"]["name"], "web-node-1");
        assert!(body["metadata"].get("uid").is_none());
        assert!(body.get("status").is_none());
        assert_eq!(
            body["metadata"]["annotations"][CONFIG_MIRROR_ANNOTATION],
            uid(pod)
        );
        assert_eq!(
            body["metadata"]["ownerReferences"],
            json!([{"apiVersion": "v1", "kind": "Node", "name": "node-1", "uid": "node-uid",
                "controller": true}])
        );
        assert_eq!(body["spec"]["nodeName"], "node-1");

        let mut shown: Pod = serde_json::from_value(body).unwrap();
        assert!(is_mirror(&shown));
        assert!(is_mirror_of(&shown, pod));
        let changed = one(&MANIFEST.replace("web:1.2", "web:1.3")).unwrap();
        assert!(!is_mirror_of(&shown, &changed));
        shown.metadata.annotations = None;
        assert!(!is_mirror_of(&shown, pod));
    }

    #[test]
    fn no_field_of_a_manifest_is_lost_in_the_mirror_pod() {
        let mut given = every_field::pod();
        given.as_object_mut().unwrap().remove("status");
        let spec = given["spec"].as_object_mut().unwrap();
        // What a static pod may not use.
        for field in [
            "imagePullSecrets",
            "resourceClaims",
            "serviceAccount",
            "serviceAccountName",
            "volumes",
        ] {
            spec.remove(field).unwrap();
        }
        for list in ["containers", "initContainers", "ephemeralContainers"] {
            let container = spec[list][0].as_object_mut().unwrap();
            container.remove("env").unwrap();
            container.remove("envFrom").unwrap();
        }
        let path = Path::new("/every.json");
        let objects = decode(given.to_string().as_bytes(), path, "n", |_| Ok(())).unwrap();
        let pod = StaticPod::of(&objects[0]).unwrap();
        let body = mirror(&pod, "n", "node-uid").unwrap();

        given["spec"]["nodeName"] = json!("n");
        given["spec"]["tolerations"]
            .as_array_mut()
            .unwrap()
            .push(json!({"operator": "Exists", "effect": "NoExecute"}));
        assert_eq!(body["spec"], given["spec"]);
        for (field, value) in given["metadata"].as_object().unwrap() {
            let shown = &body["metadata"][field];
            match field.as_str() {
                "name" => assert_eq!(shown, "a-n"),
                "uid" | "resourceVersion" => assert!(shown.is_null()),
                "ownerReferences" => assert_eq!(shown[0]["kind"], "Node"),
                "annotations" => assert_eq!(shown["a"], "a"),
                _ => assert_eq!(shown, value, "{field}"),
            }
        }
    }

    #[test]
    fn the_checks_see_what_the_type_of_pods_does_not_know() {
        let check: StaticPodCheck = |pod| {
            if pod["spec"]["podNetwork"] == "Isolated" {
                return Err("spec.podNetwork: Forbidden".to_owned());
            }
            Ok(())
        };
        let isolated = format!("{MANIFEST}  podNetwork: Isolated\n");
        let path = Path::new("/web.yaml");
        assert_eq!(
            decode(isolated.as_bytes(), path, "n", check).unwrap_err(),
            "invalid pod: spec.podNetwork: Forbidden"
        );
        let unknown = format!("{MANIFEST}  noSuchField: 1\n");
        let pods = decode(unknown.as_bytes(), path, "n", check).unwrap();
        assert!(pods[0]["spec"].get("noSuchField").is_none());
    }

    fn scratch(test: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("v8s-static-pods-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_manifest_that_panics_its_check_is_not_usable_and_the_others_are() {
        let dir = scratch("panic");
        std::fs::create_dir_all(&dir).unwrap();
        let check: StaticPodCheck = |pod| {
            assert_ne!(pod["metadata"]["labels"]["breaks"], "yes", "its checker");
            fixture::check(pod)
        };
        let mut manifests = Manifests::new(dir.clone(), "node-1", check);
        let broken = MANIFEST.replace("{app: web}", "{breaks: 'yes'}");
        std::fs::write(dir.join("a.yaml"), broken).unwrap();
        std::fs::write(dir.join("web.yaml"), MANIFEST).unwrap();
        assert!(manifests.scan("t1"));
        let pods = manifests.pods();
        assert_eq!(pods.len(), 1);
        let labels = pods[0].pod.metadata.labels.as_ref().unwrap();
        assert_eq!(labels["app"], "web");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_directory_is_followed() {
        let dir = scratch("followed");
        let mut manifests = Manifests::new(dir.clone(), "node-1", fixture::check);
        assert!(!manifests.scan("t0"), "a missing directory holds nothing");
        assert!(manifests.pods().is_empty());

        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("web.yaml"), MANIFEST).unwrap();
        std::fs::write(dir.join(".web.yaml.swp"), MANIFEST).unwrap();
        std::fs::write(dir.join("broken.yaml"), "kind: Pod").unwrap();
        assert!(manifests.scan("t1"));
        let pods = manifests.pods();
        assert_eq!(pods.len(), 1);
        assert_eq!(name(&pods[0].pod), "web-node-1");
        assert_eq!(annotation(&pods[0].pod, CONFIG_SEEN_ANNOTATION), Some("t1"));
        assert!(!manifests.scan("t2"), "nothing changed");

        // The same pod under another file name does not run twice.
        std::fs::write(dir.join("web-copy.yaml"), MANIFEST).unwrap();
        assert!(manifests.scan("t3"));
        let (kept, ignored) = manifests.with_ignored();
        assert_eq!((kept.len(), ignored.len()), (1, 1));
        assert_eq!(name(&ignored[0].pod), "web-node-1");
        assert_ne!(uid(&ignored[0].pod), uid(&kept[0].pod));
        std::fs::remove_file(dir.join("web-copy.yaml")).unwrap();

        let changed = MANIFEST.replace("web:1.2", "web:1.30");
        std::fs::write(dir.join("web.yaml"), changed).unwrap();
        assert!(manifests.scan("t4"));
        let replaced = manifests.pods();
        assert_eq!(replaced.len(), 1);
        assert_ne!(uid(&replaced[0].pod), uid(&pods[0].pod));
        assert_eq!(
            annotation(&replaced[0].pod, CONFIG_SEEN_ANNOTATION),
            Some("t4")
        );

        std::fs::remove_file(dir.join("web.yaml")).unwrap();
        assert!(manifests.scan("t5"));
        assert!(manifests.pods().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!manifests.scan("t6"));
    }
}
