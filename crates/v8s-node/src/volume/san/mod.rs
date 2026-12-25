//! Volumes on disks of a storage network, iSCSI and Fibre Channel. The node itself brings
//! the disk in, formats it when it is blank, mounts it once and binds that mount into each
//! pod.
//!
//! Every disk in use has a directory of its own with its mount, a record of the disk and
//! one empty file per pod that uses it. That is all a restarted agent needs to give the
//! disk back after its last pod.

mod fc;
mod filesystem;
mod host;
mod iscsi;
mod records;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{
    ISCSIPersistentVolumeSource, ISCSIVolumeSource, Node, PersistentVolume, Pod, Volume,
};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use v8s_api::client::Client;
use v8s_api::ident::ResourceRef;
use v8s_api::status::Status;

use self::filesystem::Filesystem;
use self::host::Host;
use super::csi::{Locks, Sha256};
use super::in_use::VolumesInUse;
use super::usage::Meter;
use super::{MountedVolume, PodVolumes, VolumeError, VolumeManager};
use crate::api::NODES;
use crate::pod::generate::pod_dir;
use crate::sys::Place;

const ATTACH_WAIT: Duration = Duration::from_secs(5);
const ATTACH_POLL: Duration = Duration::from_millis(500);
const RECORD: &str = "disk.json";
const PODS: &str = "pods";
const MOUNT: &str = "mount";

#[derive(Debug, thiserror::Error)]
pub(crate) enum SanError {
    #[error("{0}")]
    Api(#[from] Status),
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
    #[error("{0}")]
    Invalid(String),
    #[error("{what} failed: {output}")]
    Refused { what: String, output: String },
    #[error("volume {0} is not attached to this node yet")]
    NotAttached(String),
    #[error("volume uses the ReadWriteOncePod access mode and is already in use by another pod")]
    InUseByOtherPod,
    #[error("conflicting SELinux labels of volume {volume}: {mounted:?} and {wanted:?}")]
    SeLinuxConflict {
        volume: String,
        mounted: String,
        wanted: String,
    },
    #[error("this agent was started without SHA-256 and cannot use disks of a storage network")]
    NoDigest,
    #[error(
        "the device policy of the agent's systemd unit keeps it from disk {}: disks of a \
         storage network need DeviceAllow=block-sd rw and DeviceAllow=block-device-mapper rw \
         in the unit",
        .0.display()
    )]
    DevicePolicy(PathBuf),
    /// Why a disk with another filesystem than its volume names was not mounted.
    #[error("{0}")]
    OtherFilesystem(#[source] Box<SanError>),
}

fn io_error(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> SanError {
    let context = context.into();
    move |source| SanError::Io { context, source }
}

/// The user names and passwords of a volume with CHAP, by the keys `iscsiadm` has for them.
type Chap = BTreeMap<String, Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Disk {
    Iscsi(iscsi::Target),
    Fc(fc::Target),
}

impl Disk {
    fn plugin(&self) -> &'static str {
        match self {
            Self::Iscsi(_) => "iscsi",
            Self::Fc(_) => "fc",
        }
    }

    /// The name the volume has in `volumesInUse` and `volumesAttached`.
    fn unique_name(&self) -> String {
        let name = match self {
            Self::Iscsi(target) => target.unique_name(),
            Self::Fc(target) => target.unique_name(),
        };
        format!("kubernetes.io/{}/{name}", self.plugin())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    name: String,
    disk: Disk,
    /// The SELinux label the disk is mounted with, if with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

impl Record {
    fn load(dir: &Path) -> Result<Self, SanError> {
        std::fs::read(dir.join(RECORD))
            .and_then(|bytes| Ok(serde_json::from_slice(&bytes)?))
            .map_err(io_error(format!(
                "reading the record of the disk in {}",
                dir.display()
            )))
    }

    /// Replaces the record as a whole: half of one would keep the disk from ever being
    /// given back.
    fn save(&self, dir: &Path) -> Result<(), SanError> {
        let new = dir.join("disk.json.new");
        serde_json::to_vec(self)
            .map_err(Into::into)
            .and_then(|encoded| std::fs::write(&new, encoded))
            .and_then(|()| std::fs::rename(&new, dir.join(RECORD)))
            .map_err(io_error("writing the record of the disk"))
    }
}

fn create_dirs(dir: &Path) -> Result<(), SanError> {
    std::fs::create_dir_all(dir).map_err(io_error(format!("creating {}", dir.display())))
}

fn pods_using(dir: &Path) -> Vec<String> {
    host::names(&dir.join(PODS))
}

/// What a pod wants of a disk.
struct Wanted<'a> {
    pod: &'a Pod,
    volume: &'a str,
    disk: Disk,
    chap: Chap,
    /// `None` for the raw device.
    filesystem: Option<Filesystem>,
    /// One pod at a time may use it.
    exclusive: bool,
}

pub(crate) struct San {
    client: Arc<dyn Client>,
    node_name: String,
    root: PathBuf,
    sha256: Option<Sha256>,
    host: Arc<Host>,
    in_use: Arc<VolumesInUse>,
    disks: Locks,
    targets: Arc<Locks>,
    /// What each volume is ready at, by pod uid and volume; an entry lives as long as the
    /// pod's volumes.
    ready: Mutex<HashMap<(String, String), PathBuf>>,
}

/// The directory of one disk with what it takes to work on it. The work runs in a task of
/// its own: a pod that goes away must not leave a disk half formatted or half logged in.
struct Slot {
    host: Arc<Host>,
    targets: Arc<Locks>,
    /// The agent's directory, which `dir` is below.
    root: PathBuf,
    dir: PathBuf,
}

impl San {
    /// The disks of a node whose kubelet directory is `root`. Those an earlier agent
    /// brought in are in use from the start.
    pub(crate) fn new(
        client: Arc<dyn Client>,
        node_name: &str,
        root: PathBuf,
        sha256: Option<Sha256>,
        in_use: Arc<VolumesInUse>,
    ) -> Self {
        let san = Self {
            client,
            node_name: node_name.to_owned(),
            root,
            sha256,
            host: Arc::new(Host::default()),
            in_use,
            disks: Locks::default(),
            targets: Arc::default(),
            ready: Mutex::default(),
        };
        for dir in san.disk_dirs() {
            if let Ok(record) = Record::load(&dir) {
                for pod_uid in pods_using(&dir) {
                    san.in_use.claim(&record.name, &pod_uid);
                }
            }
        }
        san
    }

    fn plugin_dir(&self, plugin: &str) -> PathBuf {
        self.root.join("plugins/kubernetes.io").join(plugin)
    }

    fn disk_dirs(&self) -> Vec<PathBuf> {
        ["iscsi", "fc"]
            .into_iter()
            .map(|plugin| self.plugin_dir(plugin))
            .flat_map(|dir| {
                host::names(&dir)
                    .into_iter()
                    .map(move |name| dir.join(name))
            })
            .collect()
    }

    /// The names of targets are free text and can be long; their digest is a file name.
    fn disk_dir(&self, disk: &Disk) -> Result<PathBuf, SanError> {
        use std::fmt::Write as _;
        let digest = self.sha256.ok_or(SanError::NoDigest)?(disk.unique_name().as_bytes());
        let mut name = String::with_capacity(2 * digest.len());
        for byte in digest {
            let _ = write!(name, "{byte:02x}");
        }
        Ok(self.plugin_dir(disk.plugin()).join(name))
    }

    fn slot(&self, dir: PathBuf) -> Slot {
        Slot {
            host: self.host.clone(),
            targets: self.targets.clone(),
            root: self.root.clone(),
            dir,
        }
    }

    fn ready_at(&self, pod_uid: &str, volume: &str) -> Option<PathBuf> {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(pod_uid.to_owned(), volume.to_owned()))
            .cloned()
    }

    /// Waits until the attach/detach controller grants the volume to this node: it keeps
    /// a volume for one node from being mounted on two.
    async fn wait_attached(&self, name: &str) -> Result<(), SanError> {
        let deadline = Instant::now() + ATTACH_WAIT;
        loop {
            let node: Node = self
                .client
                .get(&ResourceRef::cluster(NODES, self.node_name.as_str()))
                .await?
                .decode()
                .map_err(|error| SanError::Invalid(format!("decoding the node: {error}")))?;
            let status = node.status.unwrap_or_default();
            // Once the node says that it uses the volume, the controller leaves it here.
            let reported = status.volumes_in_use.iter().flatten().any(|v| v == name);
            let mut attached = status.volumes_attached.iter().flatten();
            if reported && attached.any(|volume| volume.name == name) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SanError::NotAttached(name.to_owned()));
            }
            tokio::time::sleep(ATTACH_POLL).await;
        }
    }

    /// Makes the disk ready for the pod and returns the directory or device it is at.
    async fn set_up(&self, wanted: Wanted<'_>) -> Result<PathBuf, SanError> {
        let pod_uid = wanted.pod.metadata.uid.as_deref().unwrap_or_default();
        let name = wanted.disk.unique_name();
        let dir = self.disk_dir(&wanted.disk)?;
        self.in_use.claim(&name, pod_uid);
        let guard = self.disks.lock(&name).await;
        let shared = pods_using(&dir).iter().any(|user| user != pod_uid);
        if shared && wanted.exclusive {
            return Err(SanError::InUseByOtherPod);
        }
        let label = wanted.filesystem.as_ref().and_then(|fs| fs.label.clone());
        let record = if shared {
            let known = Record::load(&dir)?;
            if known.label != label {
                return Err(SanError::SeLinuxConflict {
                    volume: wanted.volume.to_owned(),
                    mounted: known.label.unwrap_or_default(),
                    wanted: label.unwrap_or_default(),
                });
            }
            known
        } else {
            Record {
                name: name.clone(),
                disk: wanted.disk,
                label,
            }
        };
        self.wait_attached(&name).await?;

        let volumes = pod_dir(&self.root, pod_uid)
            .map_err(io_error("placing the volume"))?
            .join("volumes");
        let target = volumes
            .join(format!("kubernetes.io~{}", record.disk.plugin()))
            .join(wanted.volume);
        // Without a directory the pod would not be torn down, and the disk with it.
        create_dirs(&volumes)?;
        create_dirs(&dir.join(PODS))?;
        record.save(&dir)?;
        std::fs::write(dir.join(PODS).join(pod_uid), b"")
            .map_err(io_error("noting the pod that uses the disk"))?;

        let slot = self.slot(dir);
        let (chap, filesystem) = (wanted.chap, wanted.filesystem);
        let work = tokio::spawn(async move {
            let _guard = guard;
            slot.set_up(&record.disk, &chap, filesystem, target).await
        });
        let path = work
            .await
            .map_err(|error| io_error("setting up the disk")(std::io::Error::other(error)))??;
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((pod_uid.to_owned(), wanted.volume.to_owned()), path.clone());
        Ok(path)
    }

    /// Unmounts the disks of the pod and gives back those no other pod uses. The pod's
    /// containers are gone.
    pub(crate) async fn tear_down_pod(&self, pod_uid: &str) -> Result<(), SanError> {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(pod, _), _| pod != pod_uid);
        for dir in self.disk_dirs() {
            if !dir.join(PODS).join(pod_uid).exists() {
                continue;
            }
            let record = Record::load(&dir)?;
            let guard = self.disks.lock(&record.name).await;
            let mounts = pod_dir(&self.root, pod_uid)
                .map_err(io_error("finding the volumes"))?
                .join("volumes")
                .join(format!("kubernetes.io~{}", record.disk.plugin()));
            let slot = self.slot(dir);
            let pod_uid = pod_uid.to_owned();
            let work = tokio::spawn(async move {
                let _guard = guard;
                slot.tear_down(&record.disk, &pod_uid, mounts).await
            });
            work.await.map_err(|error| {
                io_error("giving back the disk")(std::io::Error::other(error))
            })??;
        }
        Ok(())
    }
}

impl Slot {
    fn place(&self, path: &Path) -> Result<Place, SanError> {
        Place::of(&self.root, path).map_err(io_error("placing the disk"))
    }

    async fn attach(&self, disk: &Disk, chap: &Chap) -> Result<PathBuf, SanError> {
        match disk {
            Disk::Iscsi(target) => {
                // Volumes on one target share its sessions.
                let _sessions = self.targets.lock(&target.iqn).await;
                iscsi::attach(&self.host, target, chap).await
            }
            Disk::Fc(target) => fc::attach(&self.host, target).await,
        }
    }

    async fn set_up(
        &self,
        disk: &Disk,
        chap: &Chap,
        filesystem: Option<Filesystem>,
        target: PathBuf,
    ) -> Result<PathBuf, SanError> {
        let Some(filesystem) = filesystem else {
            return self.attach(disk, chap).await;
        };
        let mount = self.place(&self.dir.join(MOUNT))?;
        if !mount
            .is_mount_point()
            .map_err(io_error("reading the mount table"))?
        {
            mount
                .create_dirs()
                .map_err(io_error("creating the mount point of the disk"))?;
            let device = self.attach(disk, chap).await?;
            filesystem.mount(&self.host, &device, &mount.path()).await?;
        }
        filesystem.bind(mount, self.place(&target)?).await
    }

    async fn tear_down(
        &self,
        disk: &Disk,
        pod_uid: &str,
        pod_mounts: PathBuf,
    ) -> Result<(), SanError> {
        filesystem::unmount_all(self.place(&pod_mounts)?).await?;
        if pods_using(&self.dir).iter().any(|user| user != pod_uid) {
            return std::fs::remove_file(self.dir.join(PODS).join(pod_uid))
                .map_err(io_error("noting that the pod uses the disk no more"));
        }
        let mount = self.place(&self.dir.join(MOUNT))?;
        filesystem::unmount(mount.clone()).await?;
        let _sessions = match disk {
            Disk::Iscsi(target) => {
                let sessions = self.targets.lock(&target.iqn).await;
                let session_busy = self.other_targets().any(|other| target.shares(&other));
                iscsi::detach(&self.host, target, session_busy).await?;
                Some(sessions)
            }
            Disk::Fc(target) => {
                fc::detach(&self.host, target).await?;
                None
            }
        };
        match mount.remove_dir() {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => self.place(&self.dir)?.remove_tree(),
        }
        .map_err(io_error("removing the directory of the disk"))
    }

    /// The iSCSI targets of the other disks in use.
    fn other_targets(&self) -> impl Iterator<Item = iscsi::Target> {
        let plugin_dir = self.dir.parent().unwrap_or(&self.dir);
        host::names(plugin_dir)
            .into_iter()
            .map(move |name| plugin_dir.join(name))
            .filter(move |dir| *dir != self.dir)
            .filter_map(|dir| match Record::load(&dir).ok()?.disk {
                Disk::Iscsi(target) => Some(target),
                Disk::Fc(_) => None,
            })
    }
}

/// The iSCSI source of a persistent volume as that of a pod, which differs in how it names
/// the Secret.
fn iscsi_source(source: &ISCSIPersistentVolumeSource) -> ISCSIVolumeSource {
    let source = source.clone();
    ISCSIVolumeSource {
        chap_auth_discovery: source.chap_auth_discovery,
        chap_auth_session: source.chap_auth_session,
        fs_type: source.fs_type,
        initiator_name: source.initiator_name,
        iqn: source.iqn,
        iscsi_interface: source.iscsi_interface,
        lun: source.lun,
        portals: source.portals,
        read_only: source.read_only,
        secret_ref: None,
        target_portal: source.target_portal,
    }
}

impl VolumeManager {
    async fn chap(
        &self,
        source: &ISCSIVolumeSource,
        namespace: &str,
        secret: Option<&str>,
    ) -> Result<Chap, VolumeError> {
        let wanted =
            source.chap_auth_discovery == Some(true) || source.chap_auth_session == Some(true);
        match secret.filter(|name| wanted && !name.is_empty()) {
            Some(name) => Ok(self
                .secret(namespace, name, false)
                .await?
                .unwrap_or_default()),
            None => Ok(Chap::default()),
        }
    }

    /// Makes the volume ready if it is a disk of a storage network.
    pub(super) async fn set_up_disk(
        &self,
        pod: &Pod,
        volume: &Volume,
        volumes: &mut PodVolumes,
    ) -> Result<Option<MountedVolume>, VolumeError> {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let (disk, chap, fs_type, read_only) = if let Some(source) = &volume.iscsi {
            let secret = source.secret_ref.as_ref().map(|secret| &*secret.name);
            (
                Disk::Iscsi(iscsi::Target::new(source, &volume.name)?),
                self.chap(source, namespace, secret).await?,
                &source.fs_type,
                source.read_only,
            )
        } else if let Some(source) = &volume.fc {
            (
                Disk::Fc(fc::Target::new(source)?),
                Chap::default(),
                &source.fs_type,
                source.read_only,
            )
        } else {
            return Ok(None);
        };
        let read_only = read_only == Some(true);
        let filesystem = Filesystem::new(pod, fs_type.as_deref(), read_only, &[], None)?;
        let wanted = Wanted {
            pod,
            volume: &volume.name,
            disk,
            chap,
            filesystem: Some(filesystem),
            exclusive: false,
        };
        let path = self.disk_path(wanted).await?;
        volumes.meter(&volume.name, None, Meter::Filesystem(path.clone()));
        Ok(Some(MountedVolume {
            path,
            read_only,
            block: false,
            relabel: !read_only,
        }))
    }

    /// Makes the persistent volume ready if it is a disk of a storage network.
    /// `selinux_label` is the one its containers share.
    pub(super) async fn set_up_persistent_disk(
        &self,
        pod: &Pod,
        volume: &PersistentVolume,
        read_only: bool,
        selinux_label: Option<String>,
    ) -> Result<Option<MountedVolume>, VolumeError> {
        let Some(spec) = &volume.spec else {
            return Ok(None);
        };
        let name = volume.metadata.name.as_deref().unwrap_or_default();
        let (disk, chap, fs_type) = if let Some(source) = &spec.iscsi {
            let secret = source.secret_ref.clone().unwrap_or_default();
            let namespace = secret
                .namespace
                .filter(|namespace| !namespace.is_empty())
                .or_else(|| pod.metadata.namespace.clone())
                .unwrap_or_default();
            let source = iscsi_source(source);
            (
                Disk::Iscsi(iscsi::Target::new(&source, name)?),
                self.chap(&source, &namespace, secret.name.as_deref())
                    .await?,
                source.fs_type,
            )
        } else if let Some(source) = &spec.fc {
            (
                Disk::Fc(fc::Target::new(source)?),
                Chap::default(),
                source.fs_type.clone(),
            )
        } else {
            return Ok(None);
        };
        let block = spec.volume_mode.as_deref() == Some("Block");
        let relabel = !block && !read_only && selinux_label.is_none();
        let filesystem = if block {
            None
        } else {
            let options = spec.mount_options.as_deref().unwrap_or_default();
            Some(Filesystem::new(
                pod,
                fs_type.as_deref(),
                read_only,
                options,
                selinux_label,
            )?)
        };
        let modes = spec.access_modes.as_deref().unwrap_or_default();
        let wanted = Wanted {
            pod,
            volume: name,
            disk,
            chap,
            filesystem,
            exclusive: matches!(modes, [mode] if mode == "ReadWriteOncePod"),
        };
        Ok(Some(MountedVolume {
            path: self.disk_path(wanted).await?,
            read_only,
            block,
            relabel,
        }))
    }

    async fn disk_path(&self, wanted: Wanted<'_>) -> Result<PathBuf, VolumeError> {
        let pod_uid = wanted.pod.metadata.uid.as_deref().unwrap_or_default();
        match self.san.ready_at(pod_uid, wanted.volume) {
            Some(path) => Ok(path),
            None => Ok(self.san.set_up(wanted).await?),
        }
    }
}

#[cfg(test)]
mod tests;
