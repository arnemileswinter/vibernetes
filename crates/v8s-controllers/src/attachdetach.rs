//! Attach/detach controller: keeps one VolumeAttachment per CSI volume and node for as long
//! as a pod on the node uses the volume, and none after.
//!
//! The external attacher of the driver acts on the VolumeAttachment. A volume is detached
//! only when the node no longer reports it in `volumesInUse`; if the node stays unready
//! beyond [`MAX_WAIT_FOR_UNMOUNT`], or is tainted out of service, it is detached regardless.
//! `node.status.volumesAttached` lists what is attached and loses a volume before its
//! VolumeAttachment is deleted, so the node does not start to mount what is about to go.
//!
//! The controller keeps no record of its own: the VolumeAttachments are the actual state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};

use crate::framework::resource::{
    CSI_DRIVERS, NODES, PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES, PODS, VOLUME_ATTACHMENTS,
};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler,
};
use crate::pod_claims::PodVolumes;

/// How long a volume that is no longer wanted may stay mounted on an unready node before it
/// is detached regardless.
pub const MAX_WAIT_FOR_UNMOUNT: Duration = Duration::from_secs(6 * 60);

const MANAGED: &str = "volumes.kubernetes.io/controller-managed-attach-detach";
const OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service";
const ATTACHMENT_PREFIX: &str = "csi-";

/// SHA-256, from whoever may name a cryptographic library.
pub type Sha256 = fn(&[u8]) -> [u8; 32];

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize, Default)]
struct Annotated {
    #[serde(default, deserialize_with = "nullable")]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize, Default, PartialEq)]
struct Taint {
    #[serde(default, deserialize_with = "nullable")]
    key: String,
}

#[derive(Deserialize, Default, PartialEq)]
struct Condition {
    #[serde(default, rename = "type", deserialize_with = "nullable")]
    type_: String,
    #[serde(default, deserialize_with = "nullable")]
    status: String,
}

#[derive(Deserialize, Default)]
struct AttachedVolume {
    #[serde(default, deserialize_with = "nullable")]
    name: String,
}

#[derive(Deserialize, Default)]
struct NodeSpec {
    #[serde(default, deserialize_with = "nullable")]
    taints: Vec<Taint>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NodeStatus {
    #[serde(default, deserialize_with = "nullable")]
    conditions: Vec<Condition>,
    #[serde(default, deserialize_with = "nullable")]
    volumes_in_use: BTreeSet<String>,
    #[serde(default, deserialize_with = "nullable")]
    volumes_attached: Vec<AttachedVolume>,
}

#[derive(Deserialize, Default)]
struct Node {
    #[serde(default, deserialize_with = "nullable")]
    metadata: Annotated,
    #[serde(default, deserialize_with = "nullable")]
    spec: NodeSpec,
    #[serde(default, deserialize_with = "nullable")]
    status: NodeStatus,
}

impl Node {
    fn managed(&self) -> bool {
        self.metadata.annotations.contains_key(MANAGED)
    }

    fn ready(&self) -> bool {
        self.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    }

    fn out_of_service(&self) -> bool {
        self.spec.taints.iter().any(|t| t.key == OUT_OF_SERVICE)
    }

    /// What decides attaching and detaching; the rest of a node changes far more often.
    fn differs(&self, other: &Self) -> bool {
        self.managed() != other.managed()
            || self.ready() != other.ready()
            || self.out_of_service() != other.out_of_service()
            || self.status.volumes_in_use != other.status.volumes_in_use
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AttachmentSource {
    #[serde(default, deserialize_with = "nullable")]
    persistent_volume_name: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AttachmentSpec {
    #[serde(default, deserialize_with = "nullable")]
    node_name: String,
    #[serde(default, deserialize_with = "nullable")]
    source: AttachmentSource,
}

#[derive(Deserialize, Default)]
struct AttachError {
    #[serde(default, deserialize_with = "nullable")]
    message: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AttachmentStatus {
    #[serde(default, deserialize_with = "nullable")]
    attached: bool,
    #[serde(default)]
    attach_error: Option<AttachError>,
}

#[derive(Deserialize, Default)]
struct Attachment {
    #[serde(default, deserialize_with = "nullable")]
    spec: AttachmentSpec,
    #[serde(default, deserialize_with = "nullable")]
    status: AttachmentStatus,
}

/// The VolumeAttachments this controller made, with what they say.
fn own_attachments(attachments: &Informer) -> Vec<(Object, Attachment)> {
    attachments
        .list()
        .into_iter()
        .filter(|object| object.meta.name.starts_with(ATTACHMENT_PREFIX))
        .filter_map(|object| {
            let attachment = object.decode().ok()?;
            Some((object, attachment))
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CsiSource {
    #[serde(default, deserialize_with = "nullable")]
    driver: String,
    #[serde(default, deserialize_with = "nullable")]
    volume_handle: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct VolumeSpec {
    #[serde(default, deserialize_with = "nullable")]
    access_modes: Vec<String>,
    #[serde(default)]
    csi: Option<CsiSource>,
}

#[derive(Deserialize, Default)]
struct Volume {
    #[serde(default, deserialize_with = "nullable")]
    spec: VolumeSpec,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ClaimSpec {
    #[serde(default, deserialize_with = "nullable")]
    volume_name: String,
}

#[derive(Deserialize, Default)]
struct ClaimStatus {
    #[serde(default, deserialize_with = "nullable")]
    phase: String,
}

#[derive(Deserialize, Default)]
struct Claim {
    #[serde(default, deserialize_with = "nullable")]
    spec: ClaimSpec,
    #[serde(default, deserialize_with = "nullable")]
    status: ClaimStatus,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DriverSpec {
    #[serde(default)]
    attach_required: Option<bool>,
}

#[derive(Deserialize, Default)]
struct Driver {
    #[serde(default, deserialize_with = "nullable")]
    spec: DriverSpec,
}

/// The name of the VolumeAttachment of a volume on a node.
#[must_use]
pub fn attachment_name(sha256: Sha256, volume_handle: &str, driver: &str, node: &str) -> String {
    let digest = sha256(format!("{volume_handle}{driver}{node}").as_bytes());
    let mut name = String::with_capacity(ATTACHMENT_PREFIX.len() + 2 * digest.len());
    name.push_str(ATTACHMENT_PREFIX);
    for byte in digest {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

/// The name a node reports a CSI volume under in `volumesInUse` and `volumesAttached`.
#[must_use]
pub fn unique_volume_name(driver: &str, volume_handle: &str) -> String {
    format!("kubernetes.io/csi/{driver}^{volume_handle}")
}

/// A volume some pod on the node needs attached.
struct Wanted {
    volume: String,
    driver: String,
    unique_name: String,
    /// Its access modes let one node at a time use it.
    exclusive: bool,
    pods: Vec<Object>,
}

pub struct AttachDetachController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    sha256: Sha256,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
    volumes: Arc<Informer>,
    nodes: Arc<Informer>,
    attachments: Arc<Informer>,
    drivers: Arc<Informer>,
    recorder: EventRecorder,
    /// Node names.
    queue: WorkQueue<ObjectKey>,
    /// When each unwanted VolumeAttachment, by node and name, was first seen so. Holds
    /// entries for existing VolumeAttachments only.
    detach_requested: Mutex<BTreeMap<(String, String), Timestamp>>,
    /// VolumeAttachments created here whose success has not been announced yet; each leaves
    /// when it is, or with its VolumeAttachment.
    unannounced: Mutex<BTreeSet<(String, String)>>,
}

fn node_key(name: &str) -> ObjectKey {
    ObjectKey::new("", name)
}

fn pod_node(object: &Object) -> Option<String> {
    let pod: PodVolumes = object.decode().ok()?;
    let uses_claims = pod.claims(&object.meta.name).next().is_some();
    (uses_claims && !pod.spec.node_name.is_empty()).then_some(pod.spec.node_name)
}

impl AttachDetachController {
    #[must_use]
    pub fn new(ctx: &Context, sha256: Sha256) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("attachdetach-controller"),
            clock: ctx.clock.clone(),
            sha256,
            pods: ctx.informers.informer(&PODS),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            volumes: ctx.informers.informer(&PERSISTENT_VOLUMES),
            nodes: ctx.informers.informer(&NODES),
            attachments: ctx.informers.informer(&VOLUME_ATTACHMENTS),
            drivers: ctx.informers.informer(&CSI_DRIVERS),
            recorder: ctx.recorder("attachdetach-controller"),
            queue: WorkQueue::default(),
            detach_requested: Mutex::default(),
            unannounced: Mutex::default(),
        });
        let on = |informer: &Informer, handler: fn(&Self, &Change<ObjectKey>)| {
            let weak: Weak<Self> = Arc::downgrade(&controller);
            informer.on_change(move |change| {
                if let Some(controller) = weak.upgrade() {
                    handler(&controller, change);
                }
            });
        };
        on(&controller.pods, |controller, change| {
            let (old, new) = match change {
                Change::Added { new, .. } => (None, Some(new)),
                Change::Updated { old, new, .. } => (Some(old), Some(new)),
                Change::Deleted { old, .. } => (Some(old), None),
            };
            for node in old.into_iter().chain(new).filter_map(pod_node) {
                controller.queue.add(node_key(&node));
            }
        });
        on(&controller.claims, |controller, change| {
            // A claim that gets its volume lets the pods waiting for it attach.
            let bound = |claim: &Object| {
                claim
                    .decode::<Claim>()
                    .is_ok_and(|claim| claim.status.phase == "Bound")
            };
            let newly_bound = match change {
                Change::Added { new, .. } => bound(new),
                Change::Updated { old, new, .. } => bound(new) && !bound(old),
                Change::Deleted { .. } => false,
            };
            if newly_bound {
                let namespace = &change.key().namespace;
                for pod in controller.pods.in_namespace(namespace) {
                    if let Some(node) = pod_node(&pod) {
                        controller.queue.add(node_key(&node));
                    }
                }
            }
        });
        on(&controller.attachments, |controller, change| match change {
            Change::Added { new, .. } | Change::Updated { new, .. } => {
                if let Ok(attachment) = new.decode::<Attachment>() {
                    controller.queue.add(node_key(&attachment.spec.node_name));
                }
            }
            // The volume may now go to a node that waited for it.
            Change::Deleted { .. } => controller.enqueue_all_nodes(),
        });
        on(&controller.nodes, |controller, change| {
            let relevant = match change {
                Change::Updated { old, new, .. } => {
                    match (old.decode::<Node>(), new.decode::<Node>()) {
                        (Ok(old), Ok(new)) => old.differs(&new),
                        _ => true,
                    }
                }
                Change::Added { .. } | Change::Deleted { .. } => true,
            };
            if relevant {
                controller.queue.add(change.key().clone());
            }
        });
        on(&controller.drivers, |controller, _| {
            controller.enqueue_all_nodes();
        });
        controller
    }

    fn enqueue_all_nodes(&self) {
        for node in self.nodes.list() {
            self.queue.add(ObjectKey::of(&node));
        }
        // Nodes that are gone may still have volumes attached.
        for (_, attachment) in own_attachments(&self.attachments) {
            self.queue.add(node_key(&attachment.spec.node_name));
        }
    }

    fn attach_required(&self, driver: &str) -> bool {
        self.drivers
            .get("", driver)
            .and_then(|object| object.decode::<Driver>().ok())
            .and_then(|driver| driver.spec.attach_required)
            .unwrap_or(true)
    }

    fn csi_volume(&self, name: &str) -> Option<(CsiSource, Vec<String>)> {
        let volume: Volume = self.volumes.get("", name)?.decode().ok()?;
        Some((volume.spec.csi?, volume.spec.access_modes))
    }

    /// The bound volume of a claim, by name.
    fn claimed_volume(&self, namespace: &str, claim: &str) -> Option<String> {
        let claim: Claim = self.claims.get(namespace, claim)?.decode().ok()?;
        (claim.status.phase == "Bound" && !claim.spec.volume_name.is_empty())
            .then_some(claim.spec.volume_name)
    }

    /// The volumes the pods of a node need attached, by VolumeAttachment name.
    fn wanted(&self, node: &str) -> BTreeMap<String, Wanted> {
        let mut wanted: BTreeMap<String, Wanted> = BTreeMap::new();
        for object in self.pods.list() {
            let Ok(pod) = object.decode::<PodVolumes>() else {
                continue;
            };
            if pod.spec.node_name != node || pod.is_terminated(object.meta.is_deleting()) {
                continue;
            }
            for (_, claim, _) in pod.claims(&object.meta.name) {
                let Some(volume) = self.claimed_volume(&object.meta.namespace, &claim) else {
                    continue;
                };
                let Some((csi, access_modes)) = self.csi_volume(&volume) else {
                    continue;
                };
                if !self.attach_required(&csi.driver) {
                    continue;
                }
                let name = attachment_name(self.sha256, &csi.volume_handle, &csi.driver, node);
                let shared = access_modes.is_empty()
                    || access_modes
                        .iter()
                        .any(|mode| mode == "ReadWriteMany" || mode == "ReadOnlyMany");
                wanted
                    .entry(name)
                    .or_insert_with(|| Wanted {
                        unique_name: unique_volume_name(&csi.driver, &csi.volume_handle),
                        volume,
                        driver: csi.driver,
                        exclusive: !shared,
                        pods: Vec::new(),
                    })
                    .pods
                    .push(object.clone());
            }
        }
        wanted
    }

    fn pod_events(&self, pods: &[Object], event_type: EventType, reason: &str, message: &str) {
        for pod in pods {
            let regarding = Owner {
                resource: &PODS,
                api_version: "v1",
                kind: "Pod",
                meta: &pod.meta,
            };
            self.recorder.event(&regarding, event_type, reason, message);
        }
    }

    async fn report_attached(
        &self,
        node: &str,
        current: &Node,
        mut attached: Vec<String>,
    ) -> Result<(), Error> {
        attached.sort_unstable();
        attached.dedup();
        let mut reported: Vec<&str> = current
            .status
            .volumes_attached
            .iter()
            .map(|volume| &*volume.name)
            .collect();
        reported.sort_unstable();
        if reported == attached {
            return Ok(());
        }
        let volumes = if attached.is_empty() {
            json!(null)
        } else {
            attached
                .iter()
                .map(|name| json!({"name": name, "devicePath": ""}))
                .collect()
        };
        let patch = json!({"status": {"volumesAttached": volumes}});
        let target = ResourceRef::cluster(NODES.clone(), node).subresource("status");
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }

    /// Whether the node says, when asked now, that it still uses the volume.
    async fn still_in_use(&self, node: &str, unique_name: &str) -> Result<bool, Error> {
        let target = ResourceRef::cluster(NODES.clone(), node);
        match self.client.get(&target).await {
            Ok(object) => Ok(object
                .decode::<Node>()?
                .status
                .volumes_in_use
                .contains(unique_name)),
            Err(status) if status.is_not_found() => Ok(false),
            Err(status) => Err(status.into()),
        }
    }

    fn multi_attach_error(&self, node: &str, wanted: &Wanted, elsewhere: &BTreeSet<String>) {
        let mut users: Vec<Object> = Vec::new();
        for object in self.pods.list() {
            let Ok(pod) = object.decode::<PodVolumes>() else {
                continue;
            };
            if pod.spec.node_name == node
                || !elsewhere.contains(&pod.spec.node_name)
                || pod.is_terminated(object.meta.is_deleting())
            {
                continue;
            }
            let uses = pod.claims(&object.meta.name).any(|(_, claim, _)| {
                self.claimed_volume(&object.meta.namespace, &claim).as_ref() == Some(&wanted.volume)
            });
            if uses {
                users.push(object);
            }
        }
        let prefix = format!("Multi-Attach error for volume \"{}\"", wanted.volume);
        if users.is_empty() {
            let message = format!(
                "{prefix} Volume is already exclusively attached to one node and can't be \
                 attached to another"
            );
            self.pod_events(
                &wanted.pods,
                EventType::Warning,
                "FailedAttachVolume",
                &message,
            );
            return;
        }
        for pod in &wanted.pods {
            let (local, other): (Vec<&Object>, Vec<&Object>) = users
                .iter()
                .partition(|user| user.meta.namespace == pod.meta.namespace);
            let names: Vec<&str> = local.iter().map(|user| &*user.meta.name).collect();
            let message = match (names.is_empty(), other.len()) {
                (false, 0) => format!(
                    "{prefix} Volume is already used by pod(s) {}",
                    names.join(", ")
                ),
                (false, others) => format!(
                    "{prefix} Volume is already used by pod(s) {} and {others} pod(s) in \
                     different namespaces",
                    names.join(", ")
                ),
                (true, others) => format!(
                    "{prefix} Volume is already used by {others} pod(s) in different namespaces"
                ),
            };
            self.pod_events(
                std::slice::from_ref(pod),
                EventType::Warning,
                "FailedAttachVolume",
                &message,
            );
        }
    }

    async fn sync_node(&self, name: &str) -> Result<(), Error> {
        let node = match self.nodes.get("", name) {
            Some(object) => Some(object.decode::<Node>()?),
            None => None,
        };
        let mut wanted = match &node {
            Some(node) if node.managed() => self.wanted(name),
            _ => BTreeMap::new(),
        };
        let all = own_attachments(&self.attachments);
        let now = self.clock.now();
        let id = |attachment: &Object| (name.to_owned(), attachment.meta.name.to_string());

        let mut attached = Vec::new();
        let mut detach = Vec::new();
        let mut present = BTreeSet::new();
        for (object, attachment) in all.iter().filter(|(_, a)| a.spec.node_name == name) {
            present.insert(object.meta.name.to_string());
            if let Some(wanted) = wanted.get(&*object.meta.name) {
                self.lock_requests().remove(&id(object));
                if attachment.status.attached {
                    attached.push(wanted.unique_name.clone());
                    if self.lock_unannounced().remove(&id(object)) {
                        let message = format!(
                            "AttachVolume.Attach succeeded for volume \"{}\" ",
                            wanted.volume
                        );
                        self.pod_events(
                            &wanted.pods,
                            EventType::Normal,
                            "SuccessfulAttachVolume",
                            &message,
                        );
                    }
                } else if let Some(error) = &attachment.status.attach_error {
                    let message = format!(
                        "AttachVolume.Attach failed for volume \"{}\" : {}",
                        wanted.volume, error.message
                    );
                    self.pod_events(
                        &wanted.pods,
                        EventType::Warning,
                        "FailedAttachVolume",
                        &message,
                    );
                }
                continue;
            }
            if object.meta.is_deleting() {
                continue;
            }
            let unique_name = self
                .csi_volume(&attachment.spec.source.persistent_volume_name)
                .map(|(csi, _)| unique_volume_name(&csi.driver, &csi.volume_handle));
            let in_use = match (&node, &unique_name) {
                (Some(node), Some(unique_name)) => node.status.volumes_in_use.contains(unique_name),
                _ => false,
            };
            let requested = *self.lock_requests().entry(id(object)).or_insert(now);
            let waited = Duration::try_from(now.duration_since(requested)).unwrap_or_default();
            let expired = waited > MAX_WAIT_FOR_UNMOUNT;
            let unready = node.as_ref().is_none_or(|node| !node.ready());
            let out_of_service = node.as_ref().is_some_and(Node::out_of_service);
            if in_use && !(unready && expired) && !out_of_service {
                if attachment.status.attached
                    && let Some(unique_name) = unique_name
                {
                    attached.push(unique_name);
                }
                if !expired {
                    let left = MAX_WAIT_FOR_UNMOUNT.saturating_sub(waited);
                    self.queue
                        .add_after(node_key(name), left + Duration::from_secs(1));
                }
                continue;
            }
            let verify = !expired && !out_of_service;
            detach.push((object, unique_name.filter(|_| verify)));
        }
        self.lock_requests()
            .retain(|(node, attachment), _| node != name || present.contains(attachment));
        self.lock_unannounced()
            .retain(|(node, attachment)| node != name || present.contains(attachment));

        if let Some(node) = node.as_ref().filter(|node| node.managed()) {
            self.report_attached(name, node, attached).await?;
        }

        let mut busy = None;
        for (object, verify) in detach {
            if let Some(unique_name) = verify
                && self.still_in_use(name, &unique_name).await?
            {
                busy = Some(unique_name);
                continue;
            }
            let target = ResourceRef::cluster(VOLUME_ATTACHMENTS.clone(), &*object.meta.name);
            match self.client.delete(&target, &DeleteOptions::default()).await {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status.into()),
            }
        }

        for (attachment, wanted) in &mut wanted {
            if present.contains(attachment) {
                continue;
            }
            if wanted.exclusive {
                let elsewhere: BTreeSet<String> = all
                    .iter()
                    .filter(|(_, other)| {
                        other.spec.source.persistent_volume_name == wanted.volume
                            && other.spec.node_name != name
                    })
                    .map(|(_, other)| other.spec.node_name.clone())
                    .collect();
                if !elsewhere.is_empty() {
                    self.multi_attach_error(name, wanted, &elsewhere);
                    continue;
                }
            }
            let body = json!({
                "apiVersion": "storage.k8s.io/v1",
                "kind": "VolumeAttachment",
                "metadata": {"name": attachment},
                "spec": {
                    "attacher": wanted.driver,
                    "nodeName": name,
                    "source": {"persistentVolumeName": wanted.volume},
                },
            });
            let scope = ResourceScope::all(VOLUME_ATTACHMENTS.clone());
            let body = Bytes::from(body.to_string());
            match self
                .client
                .create(&scope, body, &WriteOptions::default())
                .await
            {
                Ok(_) => {
                    self.lock_unannounced()
                        .insert((name.to_owned(), attachment.clone()));
                }
                Err(status) if status.is_already_exists() => {}
                Err(status) => return Err(status.into()),
            }
        }

        match busy {
            Some(volume) => Err(Error::Invalid(format!(
                "volume {volume} is still in use by node {name}"
            ))),
            None => Ok(()),
        }
    }

    fn lock_requests(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), Timestamp>> {
        self.detach_requested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_unannounced(&self) -> std::sync::MutexGuard<'_, BTreeSet<(String, String)>> {
        self.unannounced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Reconciler for AttachDetachController {
    fn name(&self) -> &'static str {
        "attachdetach"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_node(&key.name))
    }
}

#[cfg(test)]
mod tests;
