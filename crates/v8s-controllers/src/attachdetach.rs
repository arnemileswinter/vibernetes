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
//! For disks of a storage network, which have none, `volumesAttached` itself is.

pub(crate) mod san;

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

use self::san::{Fc, Granted, Iscsi, unique_name as disk_name};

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

#[derive(Deserialize, Default, PartialEq)]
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
            // What was written here is compared again once it has arrived here.
            || self.status.volumes_attached != other.status.volumes_attached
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
    #[serde(default)]
    detach_error: Option<AttachError>,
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
    #[serde(default)]
    iscsi: Option<Iscsi>,
    #[serde(default)]
    fc: Option<Fc>,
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
    /// Empty for a disk of a storage network.
    driver: String,
    unique_name: String,
    /// Its access modes let one node at a time use it.
    exclusive: bool,
    pods: Vec<Object>,
}

fn want_disk(
    disks: &mut BTreeMap<String, Wanted>,
    unique_name: String,
    volume: String,
    exclusive: bool,
    pod: &Object,
) {
    disks
        .entry(unique_name.clone())
        .or_insert_with(|| Wanted {
            volume,
            driver: String::new(),
            unique_name,
            exclusive,
            pods: Vec::new(),
        })
        .pods
        .push(pod.clone());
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
    /// Held while a node is given a disk, so that no two get the same.
    granted: tokio::sync::Mutex<Granted>,
}

/// What a node may keep of its disks, and what it is to lose, each with whether the node
/// has to confirm that it does not use it.
#[derive(Default)]
struct Disks {
    keep: BTreeSet<String>,
    lose: Vec<(String, bool)>,
}

fn node_key(name: &str) -> ObjectKey {
    ObjectKey::new("", name)
}

fn pod_node(object: &Object) -> Option<String> {
    let pod: PodVolumes = object.decode().ok()?;
    let uses_disks =
        |volume: &crate::pod_claims::Volume| volume.iscsi.is_some() || volume.fc.is_some();
    let attachable =
        pod.claims(&object.meta.name).next().is_some() || pod.spec.volumes.iter().any(uses_disks);
    (attachable && !pod.spec.node_name.is_empty()).then_some(pod.spec.node_name)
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
            granted: tokio::sync::Mutex::default(),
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

    fn volume(&self, name: &str) -> Option<VolumeSpec> {
        let volume: Volume = self.volumes.get("", name)?.decode().ok()?;
        Some(volume.spec)
    }

    /// The bound volume of a claim, by name.
    fn claimed_volume(&self, namespace: &str, claim: &str) -> Option<String> {
        let claim: Claim = self.claims.get(namespace, claim)?.decode().ok()?;
        (claim.status.phase == "Bound" && !claim.spec.volume_name.is_empty())
            .then_some(claim.spec.volume_name)
    }

    /// The volumes the pods of a node need attached, by VolumeAttachment name, and the
    /// disks of a storage network they need, by unique name.
    fn wanted(&self, node: &str) -> (BTreeMap<String, Wanted>, BTreeMap<String, Wanted>) {
        let mut wanted: BTreeMap<String, Wanted> = BTreeMap::new();
        let mut disks: BTreeMap<String, Wanted> = BTreeMap::new();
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
                let Some(spec) = self.volume(&volume) else {
                    continue;
                };
                let shared = spec.access_modes.is_empty()
                    || spec
                        .access_modes
                        .iter()
                        .any(|mode| mode == "ReadWriteMany" || mode == "ReadOnlyMany");
                if let Some(unique_name) = disk_name(spec.iscsi.as_ref(), spec.fc.as_ref()) {
                    want_disk(&mut disks, unique_name, volume, !shared, &object);
                    continue;
                }
                let Some(csi) = spec.csi.filter(|csi| self.attach_required(&csi.driver)) else {
                    continue;
                };
                let name = attachment_name(self.sha256, &csi.volume_handle, &csi.driver, node);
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
            for volume in &pod.spec.volumes {
                if let Some(unique_name) = disk_name(volume.iscsi.as_ref(), volume.fc.as_ref()) {
                    // Nothing says that several nodes may not use it.
                    want_disk(&mut disks, unique_name, volume.name.clone(), false, &object);
                }
            }
        }
        (wanted, disks)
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
        attached: &[String],
    ) -> Result<(), Error> {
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
        self.write_attached(node, attached).await
    }

    async fn write_attached(&self, node: &str, attached: &[String]) -> Result<(), Error> {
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

    /// Whether a volume no pod of the node wants any more can go now, and if so, whether
    /// the node has to confirm that it does not use it. `attachment` names it among the
    /// requests of the node.
    fn may_detach(
        &self,
        name: &str,
        node: Option<&Node>,
        attachment: &str,
        unique_name: Option<&str>,
    ) -> Option<bool> {
        let now = self.clock.now();
        let id = (name.to_owned(), attachment.to_owned());
        let in_use = node
            .zip(unique_name)
            .is_some_and(|(node, unique_name)| node.status.volumes_in_use.contains(unique_name));
        let requested = *self.lock_requests().entry(id).or_insert(now);
        let waited = Duration::try_from(now.duration_since(requested)).unwrap_or_default();
        let expired = waited > MAX_WAIT_FOR_UNMOUNT;
        let unready = node.is_none_or(|node| !node.ready());
        let out_of_service = node.is_some_and(Node::out_of_service);
        if in_use && !(unready && expired) && !out_of_service {
            if !expired {
                let left = MAX_WAIT_FOR_UNMOUNT.saturating_sub(waited);
                self.queue
                    .add_after(node_key(name), left + Duration::from_secs(1));
            }
            return None;
        }
        Some(!expired && !out_of_service)
    }

    /// Brings `granted` up to the nodes that exist.
    fn learn_granted(&self, granted: &mut Granted) {
        if granted.forget(|node| self.nodes.get("", node).is_some()) {
            self.enqueue_all_nodes();
        }
        for object in self.nodes.list() {
            if granted.knows(&object.meta.name) {
                continue;
            }
            let node: Node = object.decode().unwrap_or_default();
            let attached = node.status.volumes_attached.iter().map(|v| &*v.name);
            granted.learn(&object.meta.name, attached);
        }
    }

    /// Decides on the disks of a node: it gets those its pods want, except one for a
    /// single node that another has.
    fn decide_disks(
        &self,
        name: &str,
        node: &Node,
        wanted: &BTreeMap<String, Wanted>,
        granted: &Granted,
    ) -> Disks {
        let mut disks = Disks::default();
        let current = granted.on(name);
        for (disk, wanted) in wanted {
            self.lock_requests()
                .remove(&(name.to_owned(), disk.clone()));
            if wanted.exclusive && !current.contains(disk) {
                let elsewhere = granted.elsewhere(name, disk);
                if !elsewhere.is_empty() {
                    self.multi_attach_error(name, wanted, &elsewhere);
                    continue;
                }
            }
            disks.keep.insert(disk.clone());
        }
        for disk in current {
            if wanted.contains_key(&disk) {
                continue;
            }
            match self.may_detach(name, Some(node), &disk, Some(&disk)) {
                Some(verify) => disks.lose.push((disk, verify)),
                None => {
                    disks.keep.insert(disk);
                }
            }
        }
        disks
    }

    /// Writes down what the node may use now that its status says so. A disk the node
    /// turned out to use while it was taken away is given back.
    async fn settle_disks(
        &self,
        name: &str,
        disks: Disks,
        wanted: &BTreeMap<String, Wanted>,
        mut attached: Vec<String>,
        granted: &mut Granted,
    ) -> Result<(), Error> {
        let before = granted.on(name);
        for disk in disks.keep.difference(&before) {
            if let Some(wanted) = wanted.get(disk) {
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
        }
        let mut keep = disks.keep;
        let mut lost = false;
        for (disk, verify) in disks.lose {
            if verify && self.still_in_use(name, &disk).await? {
                attached.push(disk.clone());
                attached.sort_unstable();
                self.write_attached(name, &attached).await?;
                keep.insert(disk);
            } else {
                self.lock_requests().remove(&(name.to_owned(), disk));
                lost = true;
            }
        }
        granted.set(name, keep);
        if lost {
            // Another node may have waited for it.
            self.enqueue_all_nodes();
        }
        Ok(())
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
        let (mut wanted, wanted_disks) = match &node {
            Some(node) if node.managed() => self.wanted(name),
            _ => Default::default(),
        };
        let all = own_attachments(&self.attachments);
        let id = |attachment: &Object| (name.to_owned(), attachment.meta.name.to_string());

        let mut attached = Vec::new();
        let mut detach = Vec::new();
        let mut present = BTreeSet::new();
        let mut detach_errors = Vec::new();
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
                if let Some(error) = &attachment.status.detach_error {
                    detach_errors.push(format!(
                        "detaching volume {} from node {name} failed: {}",
                        attachment.spec.source.persistent_volume_name, error.message
                    ));
                }
                continue;
            }
            let unique_name = self
                .volume(&attachment.spec.source.persistent_volume_name)
                .and_then(|spec| spec.csi)
                .map(|csi| unique_volume_name(&csi.driver, &csi.volume_handle));
            let may_detach = self.may_detach(
                name,
                node.as_ref(),
                &object.meta.name,
                unique_name.as_deref(),
            );
            match may_detach {
                Some(verify) => detach.push((object, unique_name.filter(|_| verify))),
                None if attachment.status.attached => attached.extend(unique_name),
                None => {}
            }
        }

        let mut granted = self.granted.lock().await;
        self.learn_granted(&mut granted);
        let disks = match node.as_ref().filter(|node| node.managed()) {
            Some(node) => self.decide_disks(name, node, &wanted_disks, &granted),
            None => Disks::default(),
        };
        attached.extend(disks.keep.iter().cloned());
        present.extend(disks.keep.iter().cloned());
        present.extend(disks.lose.iter().map(|(disk, _)| disk.clone()));
        self.lock_requests()
            .retain(|(node, attachment), _| node != name || present.contains(attachment));
        self.lock_unannounced()
            .retain(|(node, attachment)| node != name || present.contains(attachment));

        if let Some(node) = node.as_ref().filter(|node| node.managed()) {
            attached.sort_unstable();
            attached.dedup();
            if disks.lose.is_empty() {
                self.report_attached(name, node, &attached).await?;
            } else {
                // The status seen here may be older than the one that lists the disk.
                self.write_attached(name, &attached).await?;
            }
            self.settle_disks(name, disks, &wanted_disks, attached, &mut granted)
                .await?;
        }
        drop(granted);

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
            None if !detach_errors.is_empty() => Err(Error::Invalid(detach_errors.join(", "))),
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

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.nodes]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_node(&key.name))
    }
}

#[cfg(test)]
mod tests;
