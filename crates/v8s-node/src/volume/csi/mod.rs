//! Volumes of CSI drivers: persistent volumes and the inline volumes of a pod.
//!
//! A persistent volume is staged once per node (`NodeStageVolume`, where the driver has
//! that step) and published once per pod (`NodePublishVolume`); a pod's end unpublishes,
//! and the end of the last pod that uses the volume on this node unstages. What is set up
//! is recorded on disk next to the mounts, so the directories are the state: a restarted
//! agent finds every published volume again and takes it down the same way.
//!
//! The directory layout below the agent's root, the unique volume names and the names of
//! VolumeAttachment objects are the kubelet's, because drivers, their manifests and the
//! attach/detach controller depend on them.

mod client;
mod expand;
mod node_info;
mod registration;
mod vol_data;

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{
    Node, PersistentVolume, PersistentVolumeClaim, Pod, Secret, Volume,
};
use k8s_openapi::api::storage::v1::{CSIDriver, CSIDriverSpec, VolumeAttachment};
use serde_json::{Value, json};
use tokio::time::Instant;
use tonic::Code;
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

pub(crate) use self::client::channel;
use self::client::{Access, DriverClient, volume_capability};
pub(crate) use self::expand::Growth;
use self::expand::Size;
pub(crate) use self::registration::PluginHandler;
use self::registration::{Drivers, Registrar};
use self::vol_data::{EPHEMERAL, PERSISTENT, VolData};
use super::in_use::VolumesInUse;
use super::selinux::{self, SeLinux};
use super::usage::Figures;
use crate::api::{CSI_DRIVERS, NODES, SECRETS, SERVICE_ACCOUNTS, VOLUME_ATTACHMENTS};
use crate::pod::generate::pod_dir;
use crate::sys::Place;
use crate::{Clock, sys};

/// The generated bindings, nested as their packages are.
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    dead_code,
    missing_docs,
    reason = "generated code"
)]
mod proto {
    pub(crate) mod csi {
        pub(crate) mod v1 {
            tonic::include_proto!("csi.v1");
        }
    }

    pub(crate) mod pluginregistration {
        tonic::include_proto!("pluginregistration");
    }

    /// The well-known types the CSI messages use.
    pub(crate) mod google {
        pub(crate) mod protobuf {
            #[derive(Clone, Copy, PartialEq, Eq, Hash, ::prost::Message)]
            pub struct Timestamp {
                #[prost(int64, tag = "1")]
                pub seconds: i64,
                #[prost(int32, tag = "2")]
                pub nanos: i32,
            }

            #[derive(Clone, Copy, PartialEq, Eq, Hash, ::prost::Message)]
            pub struct BoolValue {
                #[prost(bool, tag = "1")]
                pub value: bool,
            }

            #[derive(Clone, Copy, PartialEq, Eq, Hash, ::prost::Message)]
            pub struct Int64Value {
                #[prost(int64, tag = "1")]
                pub value: i64,
            }
        }
    }
}

use self::proto::csi::v1;
pub(crate) use self::proto::pluginregistration;

const PLUGIN: &str = "kubernetes.io/csi";
const PLUGIN_DIR: &str = "kubernetes.io~csi";
/// A driver that asks for it is given each of its volumes again this often.
const REPUBLISH_PERIOD: Duration = Duration::from_secs(60);
/// How long one setup waits for the volume to be attached before it gives up for now.
const ATTACH_WAIT: Duration = Duration::from_secs(5);
const ATTACH_POLL: Duration = Duration::from_millis(500);
const DEFAULT_TOKEN_SECONDS: i64 = 3600;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CsiError {
    #[error("driver name {0} not found in the list of registered CSI drivers")]
    NotRegistered(String),
    #[error("{0:?} is not the path of a driver's socket")]
    Endpoint(String),
    #[error("rpc error: code = {code:?} desc = {message}")]
    Rpc { code: Code, message: String },
    #[error("{0}")]
    Api(#[from] Status),
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
    #[error("{0}")]
    NodeInfo(String),
    #[error("volume {0} is not attached to this node yet")]
    NotAttached(String),
    #[error("volume attachment limit exceeded for volume {0}")]
    AttachLimit(String),
    #[error("volume uses the ReadWriteOncePod access mode and is already in use by another pod")]
    InUseByOtherPod,
    #[error("conflicting SELinux labels of volume {volume}: {mounted:?} and {wanted:?}")]
    SeLinuxConflict {
        volume: String,
        mounted: String,
        wanted: String,
    },
    #[error("expanding the volume: {0}")]
    Expand(#[source] Box<CsiError>),
    #[error("{0}")]
    Invalid(String),
    #[error("this agent was started without SHA-256 and cannot use CSI volumes")]
    NoDigest,
}

impl CsiError {
    /// Whether the driver has given up on the call, as opposed to possibly still working
    /// on it.
    fn is_final(&self) -> bool {
        !matches!(
            self,
            Self::Rpc {
                code: Code::Cancelled
                    | Code::DeadlineExceeded
                    | Code::Unavailable
                    | Code::ResourceExhausted
                    | Code::Aborted,
                ..
            }
        )
    }
}

fn io_error(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> CsiError {
    let context = context.into();
    move |source| CsiError::Io { context, source }
}

/// SHA-256, which names VolumeAttachment objects and staging directories. The agent is
/// given the function, as it has no cryptography of its own.
pub type Sha256 = fn(&[u8]) -> [u8; 32];

/// The name under which a persistent CSI volume appears in a node's `volumesInUse` and
/// `volumesAttached`.
pub(crate) fn unique_volume_name(driver: &str, volume_handle: &str) -> String {
    format!("{PLUGIN}/{driver}^{volume_handle}")
}

fn create_dirs(dir: &Path) -> Result<(), CsiError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)
        .map_err(io_error(format!("creating {}", dir.display())))
}

/// Removes a mount directory the driver has left, and its record. A directory that is
/// still a mount point stays, with its record, for the next attempt.
fn remove_mount_dir(root: &Path, mount: &Path, data_dir: &Path) -> Result<(), CsiError> {
    let context = || format!("removing {}", mount.display());
    let place = Place::of(root, mount).map_err(io_error(context()))?;
    if place.is_mount_point().map_err(io_error(context()))? {
        return Err(CsiError::Invalid(format!(
            "{} is still mounted",
            mount.display()
        )));
    }
    // A driver leaves a directory, or the file or link that stood for a device.
    match place.clear().and_then(|()| place.remove_dir()) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(io_error(context())(error));
        }
        _ => {}
    }
    vol_data::remove(data_dir).map_err(io_error(context()))?;
    // The record's directory may hold more than this mount.
    let _ = std::fs::remove_dir(data_dir);
    Ok(())
}

fn sub_dirs(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .collect()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn pod_fs_group(pod: &Pod) -> Option<i64> {
    pod.spec.as_ref()?.security_context.as_ref()?.fs_group
}

/// Whether the agent gives the volume's files to the pod's `fsGroup` itself.
fn supports_fs_group(
    fs_type: &str,
    fs_group: Option<i64>,
    policy: &str,
    read_only: bool,
    pv_access_modes: Option<&[String]>,
) -> bool {
    if fs_group.is_none() || policy == "None" || read_only {
        return false;
    }
    if policy == "File" {
        return true;
    }
    if fs_type.is_empty() {
        return false;
    }
    pv_access_modes.is_none_or(|modes| {
        modes
            .iter()
            .any(|mode| mode == "ReadWriteOnce" || mode == "ReadWriteOncePod")
    })
}

fn pod_info(pod: &Pod, lifecycle: &str) -> [(String, String); 5] {
    let spec = pod.spec.as_ref();
    let own = |value: Option<&String>| value.cloned().unwrap_or_default();
    [
        (
            "csi.storage.k8s.io/pod.name".to_owned(),
            own(pod.metadata.name.as_ref()),
        ),
        (
            "csi.storage.k8s.io/pod.namespace".to_owned(),
            own(pod.metadata.namespace.as_ref()),
        ),
        (
            "csi.storage.k8s.io/pod.uid".to_owned(),
            own(pod.metadata.uid.as_ref()),
        ),
        (
            "csi.storage.k8s.io/serviceAccount.name".to_owned(),
            own(spec.and_then(|s| s.service_account_name.as_ref())),
        ),
        (
            "csi.storage.k8s.io/ephemeral".to_owned(),
            (lifecycle == EPHEMERAL).to_string(),
        ),
    ]
}

fn check_lifecycle(
    driver: &str,
    spec: Option<&CSIDriverSpec>,
    lifecycle: &str,
) -> Result<(), CsiError> {
    let Some(spec) = spec else {
        if lifecycle == PERSISTENT {
            return Ok(());
        }
        return Err(CsiError::Invalid(format!(
            "volume mode {lifecycle:?} not supported by driver {driver} (no CSIDriver object)"
        )));
    };
    let default = [PERSISTENT.to_owned()];
    let modes = spec.volume_lifecycle_modes.as_deref().unwrap_or(&default);
    if modes.iter().any(|mode| mode == lifecycle) {
        return Ok(());
    }
    Err(CsiError::Invalid(format!(
        "volume mode {lifecycle:?} not supported by driver {driver} (only supports {modes:?})"
    )))
}

/// A CSI volume of a pod, ready on the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mounted {
    /// The directory of a filesystem volume, or the device of a block volume.
    pub path: PathBuf,
    pub block: bool,
    /// The driver's own name of the volume.
    pub volume_handle: String,
    /// When the driver wants the volume published again.
    pub refresh_in: Option<Duration>,
    /// What became of a wish for more size, if there was one.
    pub growth: Option<Growth>,
    /// Whether the runtime is to give the files the label of the container.
    pub relabel: bool,
}

#[derive(Clone)]
struct Published {
    volume_handle: String,
    target: PathBuf,
    staging: Option<PathBuf>,
    block: bool,
    republish: bool,
    at: Instant,
    size: Size,
    relabel: bool,
    identity: u64,
}

impl Published {
    fn mounted(&self) -> Mounted {
        Mounted {
            path: self.target.clone(),
            block: self.block,
            volume_handle: self.volume_handle.clone(),
            refresh_in: self.republish.then_some(REPUBLISH_PERIOD),
            growth: None,
            relabel: self.relabel,
        }
    }
}

/// One volume of one pod, as the driver is to be told.
struct Setup<'a> {
    pod: &'a Pod,
    spec_name: &'a str,
    driver: &'a str,
    volume_handle: String,
    lifecycle: &'static str,
    block: bool,
    read_only: bool,
    fs_type: String,
    access_mode: String,
    mount_options: Vec<String>,
    attributes: BTreeMap<String, String>,
    /// Namespace and name of the secrets for staging and publishing.
    stage_secret: Option<(String, String)>,
    publish_secret: Option<(String, String)>,
    /// The access modes of the persistent volume; `None` for an inline volume.
    pv_access_modes: Option<Vec<String>>,
    /// The SELinux label of all containers that use the volume, where they share one.
    selinux_label: Option<String>,
}

struct Paths {
    staging: PathBuf,
    staging_data: PathBuf,
    target: PathBuf,
    /// Where the pod's own record goes; block volumes have only the shared one.
    target_data: Option<PathBuf>,
}

/// One lock per volume, so that staging and unstaging never overlap.
#[derive(Default)]
pub(super) struct Locks {
    by_volume: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Locks {
    pub(super) async fn lock(&self, volume: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .by_volume
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Holds only the volumes with an operation under way.
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            locks.entry(volume.to_owned()).or_default().clone()
        };
        lock.lock_owned().await
    }
}

pub(crate) struct Csi {
    client: Arc<dyn Client>,
    clock: Clock,
    node_name: String,
    root: PathBuf,
    sha256: Option<Sha256>,
    drivers: Drivers,
    sockets: registration::Sockets,
    in_use: Arc<VolumesInUse>,
    locks: Locks,
    /// By pod uid and volume name; an entry lives as long as the pod's volumes.
    published: Mutex<HashMap<(String, String), Published>>,
    /// Counts the identities the node has had, whose tokens the drivers hold.
    identity: AtomicU64,
}

impl Csi {
    /// The CSI volumes of a node whose kubelet directory is `root`. Volumes an earlier
    /// agent published are in use from the start.
    pub(crate) fn new(
        client: Arc<dyn Client>,
        clock: Clock,
        root: PathBuf,
        node_name: &str,
        sha256: Option<Sha256>,
        in_use: Arc<VolumesInUse>,
    ) -> Self {
        let csi = Self {
            client,
            clock,
            node_name: node_name.to_owned(),
            root,
            sha256,
            drivers: Drivers::default(),
            sockets: registration::Sockets::default(),
            in_use,
            locks: Locks::default(),
            published: Mutex::new(HashMap::new()),
            identity: AtomicU64::new(0),
        };
        csi.reconstruct();
        csi
    }

    /// The node has a new identity: drivers that want their volumes published again get
    /// them so at the next setup, with new tokens.
    pub(super) fn identity_changed(&self) {
        self.identity.fetch_add(1, Ordering::Relaxed);
    }

    /// Registers the drivers that announce themselves in `plugins_registry`, until dropped.
    /// Plugins of other types than CSI go to the handler of their type.
    pub(crate) async fn run(&self, handlers: &[&dyn PluginHandler]) {
        let registry = self.root.join("plugins_registry");
        SeLinux::host().open_plugin_dirs(&[registry.clone(), self.root.join("plugins")]);
        Registrar {
            client: &*self.client,
            node_name: &self.node_name,
            registry: &registry,
            drivers: &self.drivers,
            handlers,
            sockets: &self.sockets,
        }
        .run()
        .await;
    }

    fn hex_sha256(&self, text: &str) -> Result<String, CsiError> {
        use std::fmt::Write as _;
        let digest = self.sha256.ok_or(CsiError::NoDigest)?(text.as_bytes());
        Ok(digest
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            }))
    }

    /// The name of the VolumeAttachment that attaches a volume to this node.
    fn attachment_name(&self, volume_handle: &str, driver: &str) -> Result<String, CsiError> {
        let node_name = &self.node_name;
        Ok(format!(
            "csi-{}",
            self.hex_sha256(&format!("{volume_handle}{driver}{node_name}"))?
        ))
    }

    /// The handle a driver is given for an inline volume of a pod.
    fn inline_volume_handle(&self, pod_uid: &str, volume_name: &str) -> Result<String, CsiError> {
        Ok(format!(
            "csi-{}",
            self.hex_sha256(&format!("{pod_uid}{volume_name}"))?
        ))
    }

    fn pod_dir(&self, pod_uid: &str) -> Result<PathBuf, CsiError> {
        pod_dir(&self.root, pod_uid).map_err(io_error("finding the pod's directory"))
    }

    fn pod_volumes_dir(&self, pod_uid: &str) -> Result<PathBuf, CsiError> {
        Ok(self.pod_dir(pod_uid)?.join("volumes").join(PLUGIN_DIR))
    }

    fn pod_devices_dir(&self, pod_uid: &str) -> Result<PathBuf, CsiError> {
        Ok(self
            .pod_dir(pod_uid)?
            .join("volumeDevices")
            .join(PLUGIN_DIR))
    }

    fn plugin_dir(&self) -> PathBuf {
        self.root.join("plugins").join(PLUGIN)
    }

    fn global_dir(&self, driver: &str, volume_handle: &str) -> Result<PathBuf, CsiError> {
        Ok(self
            .plugin_dir()
            .join(driver)
            .join(self.hex_sha256(volume_handle)?))
    }

    fn block_dir(&self) -> PathBuf {
        self.plugin_dir().join("volumeDevices")
    }

    fn paths(&self, setup: &Setup<'_>, pod_uid: &str) -> Result<Paths, CsiError> {
        if setup.block {
            self.pod_dir(pod_uid)?;
            let block = self.block_dir();
            return Ok(Paths {
                staging: block.join("staging").join(setup.spec_name),
                staging_data: block.join(setup.spec_name).join("data"),
                target: block.join("publish").join(setup.spec_name).join(pod_uid),
                target_data: None,
            });
        }
        let global = self.global_dir(setup.driver, &setup.volume_handle)?;
        let pod_volume = self.pod_volumes_dir(pod_uid)?.join(setup.spec_name);
        Ok(Paths {
            staging: global.join("globalmount"),
            staging_data: global,
            target: pod_volume.join("mount"),
            target_data: Some(pod_volume),
        })
    }

    /// Lists the volumes found published below the root as in use by their pods.
    fn reconstruct(&self) {
        for pod_dir in sub_dirs(&self.root.join("pods")) {
            let pod_uid = file_name(&pod_dir);
            let (Ok(volumes), Ok(devices)) = (
                self.pod_volumes_dir(&pod_uid),
                self.pod_devices_dir(&pod_uid),
            ) else {
                continue;
            };
            for volume in sub_dirs(&volumes) {
                if let Ok(Some(data)) = vol_data::load(&volume) {
                    self.claim_recorded(&data, &pod_uid);
                }
            }
            for device in sub_dirs(&devices) {
                let data_dir = self.block_dir().join(file_name(&device)).join("data");
                if let Ok(Some(data)) = vol_data::load(&data_dir) {
                    self.claim_recorded(&data, &pod_uid);
                }
            }
        }
    }

    fn claim_recorded(&self, data: &VolData, pod_uid: &str) {
        if data.get(vol_data::LIFECYCLE).map(String::as_str) != Some(EPHEMERAL)
            && let (Some(driver), Some(handle)) = (
                data.get(vol_data::DRIVER),
                data.get(vol_data::VOLUME_HANDLE),
            )
        {
            self.in_use
                .claim(&unique_volume_name(driver, handle), pod_uid);
        }
    }

    async fn csi_driver(&self, driver: &str) -> Result<Option<CSIDriverSpec>, CsiError> {
        match self
            .client
            .get(&ResourceRef::cluster(CSI_DRIVERS, driver))
            .await
        {
            Ok(object) => {
                let object: CSIDriver = object
                    .decode()
                    .map_err(|e| CsiError::Invalid(format!("decoding CSIDriver {driver}: {e}")))?;
                Ok(Some(object.spec))
            }
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    async fn credentials(
        &self,
        reference: Option<&(String, String)>,
    ) -> Result<HashMap<String, String>, CsiError> {
        let Some((namespace, name)) = reference else {
            return Ok(HashMap::new());
        };
        let target = ResourceScope::namespaced(SECRETS, namespace.as_str()).object(name.as_str());
        let secret: Secret =
            self.client.get(&target).await?.decode().map_err(|e| {
                CsiError::Invalid(format!("decoding secret {namespace}/{name}: {e}"))
            })?;
        Ok(secret
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|(key, value)| (key, String::from_utf8_lossy(&value.0).into_owned()))
            .collect())
    }

    /// The tokens a driver asks for, as the JSON object from audience to token status.
    async fn service_account_tokens(
        &self,
        pod: &Pod,
        spec: &CSIDriverSpec,
    ) -> Result<Option<String>, CsiError> {
        let requests = spec.token_requests.as_deref().unwrap_or_default();
        if requests.is_empty() {
            return Ok(None);
        }
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let account = pod
            .spec
            .as_ref()
            .and_then(|s| s.service_account_name.as_deref())
            .filter(|a| !a.is_empty())
            .unwrap_or("default");
        let target = ResourceScope::namespaced(SERVICE_ACCOUNTS, namespace)
            .object(account)
            .subresource("token");
        let mut tokens = serde_json::Map::new();
        for request in requests {
            let audiences = if request.audience.is_empty() {
                json!([])
            } else {
                json!([request.audience])
            };
            let body = json!({
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenRequest",
                "spec": {
                    "audiences": audiences,
                    "expirationSeconds": request.expiration_seconds.unwrap_or(DEFAULT_TOKEN_SECONDS),
                    "boundObjectRef": {
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": pod.metadata.name,
                        "uid": pod.metadata.uid,
                    },
                },
            });
            let answer = self
                .client
                .create_subresource(
                    &target,
                    Bytes::from(body.to_string()),
                    &WriteOptions::default(),
                )
                .await?;
            let mut answer: Value = serde_json::from_slice(&answer).map_err(|e| {
                CsiError::Invalid(format!("decoding the token request's answer: {e}"))
            })?;
            tokens.insert(request.audience.clone(), answer["status"].take());
        }
        Ok(Some(Value::Object(tokens).to_string()))
    }

    /// What the attacher told about the attached volume, or `None` while this node has
    /// not reported the volume in use or the volume is not attached yet.
    async fn attachment(
        &self,
        unique_name: &str,
        attachment: &str,
    ) -> Result<Option<HashMap<String, String>>, CsiError> {
        let node: Node = self
            .client
            .get(&ResourceRef::cluster(NODES, self.node_name.as_str()))
            .await?
            .decode()
            .map_err(|e| CsiError::Invalid(format!("decoding the node: {e}")))?;
        let status = node.status.unwrap_or_default();
        let reported = status
            .volumes_in_use
            .is_some_and(|volumes| volumes.iter().any(|name| name == unique_name));
        let attached = status
            .volumes_attached
            .is_some_and(|volumes| volumes.iter().any(|volume| volume.name == unique_name));
        if !reported || !attached {
            return Ok(None);
        }
        let object = match self
            .client
            .get(&ResourceRef::cluster(VOLUME_ATTACHMENTS, attachment))
            .await
        {
            Ok(object) => object,
            Err(status) if status.is_not_found() => return Ok(None),
            Err(status) => return Err(status.into()),
        };
        if object.meta.is_deleting() {
            return Err(CsiError::Invalid(
                "volume attachment is being deleted".to_owned(),
            ));
        }
        let object: VolumeAttachment = object.decode().map_err(|e| {
            CsiError::Invalid(format!("decoding VolumeAttachment {attachment}: {e}"))
        })?;
        let status = object.status.unwrap_or_default();
        if status.attached {
            return Ok(Some(
                status
                    .attachment_metadata
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
            ));
        }
        let Some(error) = status.attach_error else {
            return Ok(None);
        };
        if error.error_code == Some(i32::from(Code::ResourceExhausted)) {
            return Err(CsiError::AttachLimit(unique_name.to_owned()));
        }
        match error.message {
            Some(message) => Err(CsiError::Invalid(message)),
            None => Ok(None),
        }
    }

    async fn wait_attached(
        &self,
        unique_name: &str,
        setup: &Setup<'_>,
        limit_is_followed: bool,
    ) -> Result<HashMap<String, String>, CsiError> {
        let attachment = self.attachment_name(&setup.volume_handle, setup.driver)?;
        let deadline = Instant::now() + ATTACH_WAIT;
        loop {
            match self.attachment(unique_name, &attachment).await {
                Ok(Some(context)) => return Ok(context),
                Ok(None) => {}
                Err(error @ CsiError::AttachLimit(_)) => {
                    if !limit_is_followed {
                        return Err(CsiError::Invalid(error.to_string()));
                    }
                    // The scheduler is to know the limit before it places the next pod.
                    if let Err(error) = self.refresh_node_info(setup.driver).await {
                        tracing::warn!(%error, driver = setup.driver, "updating the driver's volume limit failed");
                    }
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(CsiError::NotAttached(setup.volume_handle.clone()));
            }
            tokio::time::sleep(ATTACH_POLL).await;
        }
    }

    /// Asks the driver again how many volumes this node takes.
    async fn refresh_node_info(&self, driver: &str) -> Result<(), CsiError> {
        let info = self.drivers.client(driver)?.node_info().await?;
        node_info::update(&*self.client, &self.node_name, driver, &info).await
    }

    /// Whether the persistent volume is published for the pod.
    pub(crate) fn is_published(&self, pod_uid: &str, volume: &str) -> bool {
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&(pod_uid.to_owned(), volume.to_owned()))
    }

    /// Makes a persistent volume ready for the pod: attached, staged, published, grown to
    /// its size and owned by the pod's group as far as the driver's policy says.
    pub(crate) async fn set_up_persistent(
        &self,
        pod: &Pod,
        volume: &PersistentVolume,
        claim: &PersistentVolumeClaim,
        read_only: bool,
        selinux_label: Option<String>,
    ) -> Result<Mounted, CsiError> {
        let spec = volume.spec.as_ref();
        let (Some(spec), Some(source), Some(name)) = (
            spec,
            spec.and_then(|s| s.csi.as_ref()),
            volume.metadata.name.as_deref(),
        ) else {
            return Err(CsiError::Invalid(
                "the persistent volume has no CSI source".to_owned(),
            ));
        };
        let access_modes = spec.access_modes.clone();
        let secret = |reference: Option<&k8s_openapi::api::core::v1::SecretReference>| {
            reference.map(|r| {
                (
                    r.namespace.clone().unwrap_or_default(),
                    r.name.clone().unwrap_or_default(),
                )
            })
        };
        let setup = Setup {
            pod,
            spec_name: name,
            driver: &source.driver,
            volume_handle: source.volume_handle.clone(),
            lifecycle: PERSISTENT,
            block: spec.volume_mode.as_deref() == Some("Block"),
            read_only,
            fs_type: source.fs_type.clone().unwrap_or_default(),
            access_mode: access_modes
                .as_ref()
                .and_then(|modes| modes.first().cloned())
                .unwrap_or_else(|| "ReadWriteOnce".to_owned()),
            mount_options: spec.mount_options.clone().unwrap_or_default(),
            attributes: source.volume_attributes.clone().unwrap_or_default(),
            stage_secret: secret(source.node_stage_secret_ref.as_ref()),
            publish_secret: secret(source.node_publish_secret_ref.as_ref()),
            pv_access_modes: Some(access_modes.unwrap_or_default()),
            selinux_label,
        };
        let published = self.set_up(&setup).await?;
        // A pod does not start on a volume that is still to grow.
        let growth = self
            .expand_if_needed(&setup, volume, claim, &published)
            .await
            .map_err(|error| CsiError::Expand(Box::new(error)))?;
        Ok(Mounted {
            growth,
            ..published.mounted()
        })
    }

    /// Makes an inline CSI volume of the pod ready.
    pub(crate) async fn set_up_inline(
        &self,
        pod: &Pod,
        volume: &Volume,
    ) -> Result<Mounted, CsiError> {
        let Some(source) = &volume.csi else {
            return Err(CsiError::Invalid("the volume has no CSI source".to_owned()));
        };
        let pod_uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let namespace = pod.metadata.namespace.clone().unwrap_or_default();
        let setup = Setup {
            pod,
            spec_name: &volume.name,
            driver: &source.driver,
            volume_handle: self.inline_volume_handle(pod_uid, &volume.name)?,
            lifecycle: EPHEMERAL,
            block: false,
            read_only: source.read_only == Some(true),
            fs_type: source.fs_type.clone().unwrap_or_default(),
            access_mode: "ReadWriteOnce".to_owned(),
            mount_options: Vec::new(),
            attributes: source.volume_attributes.clone().unwrap_or_default(),
            stage_secret: None,
            publish_secret: source
                .node_publish_secret_ref
                .as_ref()
                .map(|r| (namespace, r.name.clone())),
            pv_access_modes: None,
            selinux_label: None,
        };
        Ok(self.set_up(&setup).await?.mounted())
    }

    fn record(&self, setup: &Setup<'_>, attachment: &str) -> VolData {
        VolData::from([
            (vol_data::SPEC_NAME.to_owned(), setup.spec_name.to_owned()),
            (
                vol_data::VOLUME_HANDLE.to_owned(),
                setup.volume_handle.clone(),
            ),
            (vol_data::DRIVER.to_owned(), setup.driver.to_owned()),
            (vol_data::NODE_NAME.to_owned(), self.node_name.clone()),
            (vol_data::LIFECYCLE.to_owned(), setup.lifecycle.to_owned()),
            (vol_data::ATTACHMENT_ID.to_owned(), attachment.to_owned()),
        ])
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one pass from attachment to ownership"
    )]
    async fn set_up(&self, setup: &Setup<'_>) -> Result<Published, CsiError> {
        let pod = setup.pod;
        let pod_uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let key = (pod_uid.to_owned(), setup.spec_name.to_owned());
        let identity = self.identity.load(Ordering::Relaxed);
        let earlier = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(earlier) = &earlier
            && (!earlier.republish
                || (earlier.identity == identity && earlier.at.elapsed() < REPUBLISH_PERIOD))
        {
            return Ok(earlier.clone());
        }
        let first = earlier.is_none();

        let driver_spec = self.csi_driver(setup.driver).await?;
        check_lifecycle(setup.driver, driver_spec.as_ref(), setup.lifecycle)?;
        let persistent = setup.lifecycle == PERSISTENT;
        let unique_name = if persistent {
            unique_volume_name(setup.driver, &setup.volume_handle)
        } else {
            format!("{PLUGIN}/{pod_uid}/{}", setup.spec_name)
        };
        let attach = persistent
            && driver_spec
                .as_ref()
                .is_none_or(|spec| spec.attach_required != Some(false));
        if attach {
            self.in_use.claim(&unique_name, pod_uid);
        }
        let _guard = self.locks.lock(&unique_name).await;
        let exclusive = matches!(
            setup.pv_access_modes.as_deref(),
            Some([mode]) if mode == "ReadWriteOncePod"
        );
        if first && exclusive && self.staged_for_other_pod(setup, pod_uid) {
            return Err(CsiError::InUseByOtherPod);
        }
        let mounts_with_label = driver_spec
            .as_ref()
            .is_some_and(|spec| spec.se_linux_mount == Some(true));
        let selinux_label = setup.selinux_label.as_deref().filter(|_| mounts_with_label);
        if first && persistent && mounts_with_label {
            self.check_selinux_label(setup, pod_uid, selinux_label.unwrap_or_default())?;
        }
        let publish_context = if attach {
            let limit_is_followed = driver_spec
                .as_ref()
                .is_some_and(|spec| spec.node_allocatable_update_period_seconds.is_some());
            self.wait_attached(&unique_name, setup, limit_is_followed)
                .await?
        } else {
            HashMap::new()
        };
        let client = self.drivers.client(setup.driver)?;
        let capabilities = client.capabilities().await?;
        let fs_group = pod_fs_group(pod);
        let mut mount_options = setup.mount_options.clone();
        mount_options.extend(selinux_label.map(selinux::mount_option));
        let access = if setup.block {
            Access::Block
        } else {
            Access::Mount {
                fs_type: setup.fs_type.clone(),
                mount_options,
                mount_group: fs_group.filter(|_| capabilities.volume_mount_group),
            }
        };
        let capability = volume_capability(&setup.access_mode, &access, capabilities);
        let paths = self.paths(setup, pod_uid)?;
        let staged = persistent && capabilities.stage_unstage;
        let attachment = if attach {
            self.attachment_name(&setup.volume_handle, setup.driver)?
        } else {
            String::new()
        };
        let mut record = self.record(setup, &attachment);
        if let Some(label) = selinux_label {
            record.insert(vol_data::SELINUX_LABEL.to_owned(), label.to_owned());
        }
        let attributes: HashMap<String, String> = setup
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        if first && persistent {
            create_dirs(&paths.staging)?;
            if staged || setup.block {
                create_dirs(&paths.staging_data)?;
                vol_data::save(&self.root, &paths.staging_data, &record)
                    .map_err(io_error("saving the volume's record"))?;
            }
            if staged {
                let request = v1::NodeStageVolumeRequest {
                    volume_id: setup.volume_handle.clone(),
                    publish_context: publish_context.clone(),
                    staging_target_path: paths.staging.to_string_lossy().into_owned(),
                    volume_capability: Some(capability.clone()),
                    secrets: self.credentials(setup.stage_secret.as_ref()).await?,
                    volume_context: attributes.clone(),
                };
                if let Err(error) = client.stage(request).await {
                    if error.is_final() && !self.staged_for_other_pod(setup, pod_uid) {
                        let _ = remove_mount_dir(&self.root, &paths.staging, &paths.staging_data);
                    }
                    return Err(error);
                }
            }
        }

        let mut volume_context = attributes;
        let mut secrets = self.credentials(setup.publish_secret.as_ref()).await?;
        if let Some(spec) = &driver_spec {
            if spec.pod_info_on_mount == Some(true) {
                volume_context.extend(pod_info(pod, setup.lifecycle));
            }
            if !setup.block
                && let Some(tokens) = self.service_account_tokens(pod, spec).await?
            {
                let key = "csi.storage.k8s.io/serviceAccount.tokens".to_owned();
                if spec.service_account_token_in_secrets == Some(true) {
                    secrets.insert(key, tokens);
                } else {
                    volume_context.insert(key, tokens);
                }
            }
        }
        if let Some(parent) = paths.target.parent() {
            create_dirs(parent)?;
        }
        if let Some(data_dir) = &paths.target_data {
            vol_data::save(&self.root, data_dir, &record)
                .map_err(io_error("saving the volume's record"))?;
        }
        let request = v1::NodePublishVolumeRequest {
            volume_id: setup.volume_handle.clone(),
            publish_context,
            staging_target_path: if staged {
                paths.staging.to_string_lossy().into_owned()
            } else {
                String::new()
            },
            target_path: paths.target.to_string_lossy().into_owned(),
            volume_capability: Some(capability),
            readonly: setup.read_only,
            secrets,
            volume_context,
        };
        if let Err(error) = client.publish(request).await {
            if error.is_final()
                && first
                && let Some(data_dir) = &paths.target_data
            {
                let _ = remove_mount_dir(&self.root, &paths.target, data_dir);
            }
            return Err(error);
        }

        if setup.block {
            self.link_device(pod_uid, setup.spec_name, &paths.target)?;
        } else if !capabilities.volume_mount_group
            && let Some(gid) = fs_group.and_then(|gid| u32::try_from(gid).ok())
        {
            let policy = driver_spec
                .as_ref()
                .and_then(|spec| spec.fs_group_policy.as_deref())
                .filter(|policy| !policy.is_empty())
                .unwrap_or("ReadWriteOnceWithFSType");
            let on_mismatch = pod
                .spec
                .as_ref()
                .and_then(|s| s.security_context.as_ref())
                .and_then(|c| c.fs_group_change_policy.as_deref())
                == Some("OnRootMismatch");
            if supports_fs_group(
                &setup.fs_type,
                fs_group,
                policy,
                setup.read_only,
                setup.pv_access_modes.as_deref(),
            ) {
                let target = Place::of(&self.root, &paths.target)
                    .and_then(|target| target.open_dir())
                    .map_err(io_error("opening the volume"))?;
                if !(on_mismatch && sys::group_owns(&target, gid)) {
                    // It goes through every file of the volume.
                    let given = tokio::task::spawn_blocking(move || {
                        sys::set_group_ownership(&target, gid, false)
                    });
                    given
                        .await
                        .unwrap_or_else(|error| Err(std::io::Error::other(error)))
                        .map_err(io_error("applying fsGroup"))?;
                }
            }
        }

        let relabel = !setup.block
            && !setup.read_only
            && selinux_label.is_none()
            && SeLinux::host()
                .can_relabel(&paths.target)
                .map_err(io_error("checking for SELinux support"))?;
        let published = Published {
            volume_handle: setup.volume_handle.clone(),
            target: paths.target,
            staging: staged.then_some(paths.staging),
            block: setup.block,
            republish: !setup.block
                && driver_spec.is_some_and(|spec| spec.requires_republish == Some(true)),
            at: Instant::now(),
            size: earlier.map(|earlier| earlier.size).unwrap_or_default(),
            relabel,
            identity,
        };
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, published.clone());
        Ok(published)
    }

    /// What the driver tells about the use of the volume published at `path`; `None` when
    /// it tells nothing about any volume.
    pub(super) async fn usage(
        &self,
        driver: &str,
        volume_handle: &str,
        path: &Path,
    ) -> Result<Option<Figures>, CsiError> {
        let client = self.drivers.client(driver)?;
        if !client.capabilities().await?.volume_stats {
            return Ok(None);
        }
        client.volume_stats(volume_handle, path).await.map(Some)
    }

    /// Names the pod's device where the kubelet's layout has it.
    fn link_device(&self, pod_uid: &str, spec_name: &str, device: &Path) -> Result<(), CsiError> {
        let links = [
            self.pod_devices_dir(pod_uid)?.join(spec_name),
            self.block_dir().join(spec_name).join("dev").join(pod_uid),
        ];
        for link in links {
            if let Some(parent) = link.parent() {
                create_dirs(parent)?;
            }
            Place::of(&self.root, &link)
                .and_then(|place| place.link_to(device))
                .map_err(io_error(format!("linking {}", link.display())))?;
        }
        Ok(())
    }

    /// The records of the volume for the other pods of this node that have it published.
    fn records_of_other_pods(
        &self,
        driver: &str,
        volume_handle: &str,
        pod_uid: &str,
    ) -> impl Iterator<Item = VolData> {
        sub_dirs(&self.root.join("pods"))
            .into_iter()
            .map(|pod_dir| file_name(&pod_dir))
            .filter(move |other| other != pod_uid)
            .filter_map(|other| self.pod_volumes_dir(&other).ok())
            .flat_map(|volumes| sub_dirs(&volumes))
            .filter_map(|volume| vol_data::load(&volume).ok().flatten())
            .filter(move |data| {
                data.get(vol_data::DRIVER).map(String::as_str) == Some(driver)
                    && data.get(vol_data::VOLUME_HANDLE).map(String::as_str) == Some(volume_handle)
            })
    }

    /// Whether another pod of this node has the volume published.
    fn used_by_other_pod(&self, driver: &str, volume_handle: &str, pod_uid: &str) -> bool {
        self.records_of_other_pods(driver, volume_handle, pod_uid)
            .next()
            .is_some()
    }

    /// The node has a volume mounted once, with one label: a pod that wants another waits
    /// until those with the first are gone.
    fn check_selinux_label(
        &self,
        setup: &Setup<'_>,
        pod_uid: &str,
        wanted: &str,
    ) -> Result<(), CsiError> {
        let other = self
            .records_of_other_pods(setup.driver, &setup.volume_handle, pod_uid)
            .map(|mut data| data.remove(vol_data::SELINUX_LABEL).unwrap_or_default())
            .find(|mounted| mounted != wanted);
        other.map_or(Ok(()), |mounted| {
            Err(CsiError::SeLinuxConflict {
                volume: setup.spec_name.to_owned(),
                mounted,
                wanted: wanted.to_owned(),
            })
        })
    }

    fn staged_for_other_pod(&self, setup: &Setup<'_>, pod_uid: &str) -> bool {
        if setup.block {
            let publish = self.block_dir().join("publish").join(setup.spec_name);
            return sub_dirs(&publish)
                .iter()
                .any(|entry| file_name(entry) != pod_uid);
        }
        self.used_by_other_pod(setup.driver, &setup.volume_handle, pod_uid)
    }

    /// Unpublishes every CSI volume of the pod and unstages those no other pod uses.
    /// Nothing is forgotten on an error: the next call continues where this one stopped.
    pub(crate) async fn tear_down_pod(&self, pod_uid: &str) -> Result<(), CsiError> {
        for volume in sub_dirs(&self.pod_volumes_dir(pod_uid)?) {
            match vol_data::load(&volume).map_err(io_error("reading the volume's record"))? {
                Some(data) => self.unpublish_mount(pod_uid, &volume, &data).await?,
                // Nothing was published from here; a mount of unknown origin is left to
                // the removal of the pod's directory.
                None => {
                    let _ = std::fs::remove_dir(volume.join("mount"));
                    let _ = std::fs::remove_dir(&volume);
                }
            }
        }
        for link in sub_dirs(&self.pod_devices_dir(pod_uid)?) {
            self.unpublish_device(pod_uid, &link).await?;
        }
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(pod, _), _| pod != pod_uid);
        self.in_use.release_pod(pod_uid);
        Ok(())
    }

    async fn unpublish_mount(
        &self,
        pod_uid: &str,
        volume_dir: &Path,
        data: &VolData,
    ) -> Result<(), CsiError> {
        let field = |key: &str| data.get(key).map(String::as_str).unwrap_or_default();
        let (driver, volume_handle) = (field(vol_data::DRIVER), field(vol_data::VOLUME_HANDLE));
        let persistent = field(vol_data::LIFECYCLE) != EPHEMERAL;
        let unique_name = if persistent {
            unique_volume_name(driver, volume_handle)
        } else {
            format!("{PLUGIN}/{pod_uid}/{}", file_name(volume_dir))
        };
        let _guard = self.locks.lock(&unique_name).await;
        let client = self.drivers.client(driver)?;
        let target = volume_dir.join("mount");
        client.unpublish(volume_handle, &target).await?;
        if persistent && !self.used_by_other_pod(driver, volume_handle, pod_uid) {
            let global = self.global_dir(driver, volume_handle)?;
            let staging = global.join("globalmount");
            self.unstage(&client, volume_handle, &staging, &global)
                .await?;
        }
        // The pod's record goes last: until then a retry finds the volume here.
        remove_mount_dir(&self.root, &target, volume_dir)
    }

    async fn unstage(
        &self,
        client: &DriverClient,
        volume_handle: &str,
        staging: &Path,
        data_dir: &Path,
    ) -> Result<(), CsiError> {
        let staged = vol_data::load(data_dir)
            .map_err(io_error("reading the volume's record"))?
            .is_some();
        if staged && client.capabilities().await?.stage_unstage {
            client.unstage(volume_handle, staging).await?;
        }
        remove_mount_dir(&self.root, staging, data_dir)
    }

    async fn unpublish_device(&self, pod_uid: &str, link: &Path) -> Result<(), CsiError> {
        let spec_name = file_name(link);
        let block = self.block_dir();
        let volume_dir = block.join(&spec_name);
        let data_dir = volume_dir.join("data");
        let Some(data) =
            vol_data::load(&data_dir).map_err(io_error("reading the volume's record"))?
        else {
            let _ = std::fs::remove_file(link);
            return Ok(());
        };
        let field = |key: &str| data.get(key).map(String::as_str).unwrap_or_default();
        let (driver, volume_handle) = (field(vol_data::DRIVER), field(vol_data::VOLUME_HANDLE));
        let _guard = self
            .locks
            .lock(&unique_volume_name(driver, volume_handle))
            .await;
        let client = self.drivers.client(driver)?;
        let publish_dir = block.join("publish").join(&spec_name);
        let device = publish_dir.join(pod_uid);
        client.unpublish(volume_handle, &device).await?;
        let remove = |path: &Path| match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                Err(io_error(format!("removing {}", path.display()))(error))
            }
            _ => Ok(()),
        };
        remove(&device)?;
        remove(&volume_dir.join("dev").join(pod_uid))?;
        if sub_dirs(&publish_dir).is_empty() {
            let staging = block.join("staging").join(&spec_name);
            self.unstage(&client, volume_handle, &staging, &data_dir)
                .await?;
            for dir in [publish_dir, volume_dir.join("dev"), volume_dir] {
                let _ = std::fs::remove_dir(dir);
            }
        }
        // The pod's link goes last: until then a retry finds the volume here.
        remove(link)
    }
}

#[cfg(test)]
mod tests;
