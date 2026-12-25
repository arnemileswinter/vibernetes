//! The volumes of a pod: their content on the node and the mounts that bring them into
//! containers.
//!
//! Each volume lives in `<pod directory>/volumes/<kind>/<name>`. Content that comes from
//! the API (config maps, secrets, downward API, projections, service account tokens) is
//! written through the atomic writer and written again whenever it changed. Persistent
//! volume claims lead to CSI drivers, NFS exports, local volumes or host paths.

pub(crate) mod atomic_writer;
pub(crate) mod csi;
mod huge_pages;
pub(crate) mod in_use;
mod local;
mod nfs;
mod pem;
mod persistent;
mod pod_certificate;
pub(crate) mod recursive_read_only;
mod san;
pub(crate) mod selinux;
mod trust_bundle;
mod usage;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{
    ConfigMap, Container, DownwardAPIVolumeFile, KeyToPath, ObjectReference, PersistentVolumeSpec,
    Pod, ProjectedVolumeSource, Secret, ServiceAccountTokenProjection, Volume,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as ApiQuantity;
use serde_json::{Value, json};
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::quantity::Quantity;

use self::atomic_writer::{AtomicWriter, FileProjection};
use self::csi::Csi;
use self::in_use::VolumesInUse;
use self::pod_certificate::PodCertificates;
use self::san::San;
use self::selinux::SeLinux;
use self::trust_bundle::TrustBundles;
#[cfg(test)]
pub(crate) use self::usage::{Figures, Measured};
use self::usage::{Meter, Metered};
pub(crate) use self::usage::{VolumeUsage, collect_metrics};
use crate::api::{CONFIGMAPS, SECRETS, SERVICE_ACCOUNTS};
use crate::cri::v1;
use crate::events::{NORMAL, WARNING};
use crate::node::Allocatable;
use crate::pod::downward::{FieldContext, container_named, field_value, resource_value};
use crate::pod::expansion::{Room, TooLong, expand, variable};
use crate::pod::generate::pod_dir;
use crate::pod::resources::pod_cgroup;
use crate::sys::Place;
use crate::{Clock, sys};

const DEFAULT_MODE: u32 = 0o644;
const DEFAULT_TOKEN_SECONDS: i64 = 3600;
/// A token is replaced once this share of its lifetime has passed, and in any case
/// once it is this old.
const TOKEN_REFRESH_PERCENT: i64 = 80;
const TOKEN_MAX_AGE_SECONDS: i64 = 24 * 3600;
/// How soon a failed request for a new token is made again: for one that is only old, and
/// for one the cluster may refuse already.
const TOKEN_RETRY_SECONDS: i64 = 60;
const REFUSED_TOKEN_RETRY_SECONDS: i64 = 5;
/// The wait before a volume that could not be brought up to date is tried again; it
/// doubles with every failure.
const FIRST_RETRY: Duration = Duration::from_millis(500);
const LAST_RETRY: Duration = Duration::from_secs(122);

#[derive(Debug, thiserror::Error)]
pub(crate) enum VolumeError {
    #[error("{kind} {name:?} not found")]
    SourceNotFound { kind: &'static str, name: String },
    #[error("{0}")]
    MissingKey(String),
    #[error("{0}")]
    Api(#[from] v8s_api::status::Status),
    #[error("{0}")]
    Downward(#[from] crate::pod::downward::DownwardError),
    #[error("{0}")]
    Write(#[from] atomic_writer::AtomicWriteError),
    #[error("the sub paths are too long: {0}")]
    TooLong(#[from] TooLong),
    #[error("{0}")]
    TrustBundle(#[from] trust_bundle::TrustBundleError),
    #[error("{0}")]
    PodCertificate(#[from] pod_certificate::PodCertificateError),
    #[error("{context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
    #[error("hostPath type check failed: {path} is not {expected}")]
    HostPathType {
        path: String,
        expected: &'static str,
    },
    #[error("this node does not support the volume's type")]
    Unsupported,
    #[error("this node does not support {0} volumes")]
    UnsupportedSource(&'static str),
    #[error("{0}")]
    Csi(#[from] csi::CsiError),
    #[error("{0}")]
    Claim(String),
    #[error("{0}")]
    Medium(String),
    #[error("{0}")]
    San(#[from] san::SanError),
    #[error("{0}")]
    SeLinux(#[from] selinux::MultipleLabels),
    #[error("mounting needs privileges this agent does not have")]
    MountUnprivileged,
    #[error("error SubPath `{0}` must not be an absolute path")]
    SubPathAbsolute(String),
    #[error("unable to provision SubPath `{0}`: must not contain '..'")]
    SubPathBacksteps(String),
    #[error(
        "volume {volume:?} is a block device and cannot be mounted into container {container:?}"
    )]
    MountOfDevice { volume: String, container: String },
    #[error("volume {volume:?} is a filesystem and cannot be a device of container {container:?}")]
    DeviceOfMount { volume: String, container: String },
    #[error("the token request for service account {0:?} returned no token")]
    NoToken(String),
    #[error("cannot find volume {volume:?} to mount into container {container:?}")]
    NotMounted { volume: String, container: String },
    #[error("failed to resolve recursive read-only mode: {0}")]
    RecursiveReadOnly(#[from] recursive_read_only::RecursiveReadOnlyError),
    #[error("mounting sub paths needs privileges this agent does not have")]
    SubPathUnprivileged,
    /// Why a persistent volume that holds another filesystem than it names was not mounted.
    #[error("{source}")]
    OtherFilesystem {
        volume: Box<ObjectReference>,
        source: Box<san::SanError>,
    },
    /// What kept a volume from being handed on as a block device.
    #[error("{0}")]
    Device(#[source] Box<VolumeError>),
}

impl VolumeError {
    /// Whether the volume is not attached because the node has as many as it can take.
    pub(crate) fn is_attach_limit(&self) -> bool {
        match self {
            Self::Csi(csi::CsiError::AttachLimit(_)) => true,
            Self::Device(error) => error.is_attach_limit(),
            _ => false,
        }
    }

    fn is_expansion(&self) -> bool {
        match self {
            Self::Csi(csi::CsiError::Expand(_)) => true,
            Self::Device(error) => error.is_expansion(),
            _ => false,
        }
    }

    /// The persistent volume that is itself to blame, with the message of the event about
    /// it.
    pub(crate) fn filesystem_mismatch(&self) -> Option<(&ObjectReference, String)> {
        let Self::OtherFilesystem { volume, source } = self else {
            return None;
        };
        let name = volume.name.as_deref().unwrap_or_default();
        let message = format!("MountVolume failed for volume {name:?} {source}");
        Some((volume.as_ref(), message))
    }

    /// Reason and message of the event about a volume that is not ready. `in_use` says
    /// that it was before.
    pub(crate) fn event(&self, volume: &str, in_use: bool) -> (&'static str, String) {
        let (reason, step) = if in_use && self.is_expansion() {
            ("VolumeResizeFailed", "NodeExpandVolume.NodeExpandVolume")
        } else if matches!(self, Self::Device(_)) {
            ("FailedMapVolume", "MapVolume.SetUpDevice")
        } else {
            ("FailedMount", "MountVolume.SetUp")
        };
        let message = format!("{step} failed for volume {volume:?} : {self}");
        (reason, message)
    }
}

fn io_error(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> VolumeError {
    let context = context.into();
    move |source| VolumeError::Io { context, source }
}

/// A volume of a pod, ready on the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountedVolume {
    pub path: PathBuf,
    /// The volume's content cannot be changed from inside a container.
    pub read_only: bool,
    /// The path is a block device for containers to use raw.
    pub block: bool,
    /// The runtime is to give the files the SELinux label of each container.
    pub relabel: bool,
}

/// Something about a volume that the pod's events are to tell, and those of the claim
/// behind the volume if it is named.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Notice {
    pub claim: Option<ObjectReference>,
    pub type_: &'static str,
    pub reason: &'static str,
    pub message: String,
}

/// The volumes of one pod after a setup.
#[derive(Debug, Default)]
pub(crate) struct PodVolumes {
    pub by_name: BTreeMap<String, MountedVolume>,
    pub notices: Vec<Notice>,
    /// When content with a lifetime, a token, wants to be written again, or a volume that
    /// could not be brought up to date is to be tried again.
    pub refresh_in: Option<Duration>,
    /// What tells how full the volumes are, by volume name.
    metered: BTreeMap<String, Metered>,
    /// The group a container has to be in to use a volume, by volume name.
    groups: BTreeMap<String, u32>,
    /// The volumes that are to be block devices, ready or not.
    devices: BTreeSet<String>,
}

impl PodVolumes {
    fn refresh_within(&mut self, wait: Duration) {
        self.refresh_in = Some(self.refresh_in.map_or(wait, |r| r.min(wait)));
    }

    fn meter(&mut self, volume: &str, claim: Option<&str>, meter: Meter) {
        let claim = claim.map(str::to_owned);
        self.metered
            .insert(volume.to_owned(), Metered { claim, meter });
    }
}

/// A volume that is set up, with what measures it.
#[derive(Clone)]
struct Ready {
    mounted: MountedVolume,
    metered: Option<Metered>,
    group: Option<u32>,
    /// How often in a row the volume could not be brought up to date.
    failures: u32,
    /// Which directory or mount is at the volume's path, if this node fills it.
    entry: Option<(u64, u64)>,
}

/// Tells one directory or mount at `path` from another, for the volumes this node makes
/// itself. Others may be on a server that does not answer.
fn entry_at(path: &Path) -> Option<(u64, u64)> {
    let kind = path.parent()?.file_name()?.to_str()?;
    let kind = kind.strip_prefix("kubernetes.io~")?;
    if ![
        "configmap",
        "secret",
        "downward-api",
        "projected",
        "empty-dir",
    ]
    .contains(&kind)
    {
        return None;
    }
    let entry = std::fs::metadata(path).ok()?;
    Some((entry.dev(), entry.ino()))
}

/// How long to wait before a volume is tried again that failed so often in a row.
fn retry_after(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1 << failures.saturating_sub(1).min(8))
        .min(LAST_RETRY)
}

struct Token {
    value: String,
    issued_at: i64,
    expires_at: i64,
    identity: u64,
}

pub(crate) struct VolumeManager {
    client: Arc<dyn Client>,
    clock: Clock,
    root_dir: PathBuf,
    node_name: String,
    host_ips: Vec<IpAddr>,
    allocatable: Allocatable,
    csi: Arc<Csi>,
    san: San,
    selinux: &'static SeLinux,
    in_use: Arc<VolumesInUse>,
    /// By pod uid, service account, audience and requested lifetime.
    tokens: Mutex<HashMap<(String, String, String, i64), Token>>,
    /// Counts the identities the node has had: the cluster may refuse the tokens it
    /// issued to an earlier one.
    identity: AtomicU64,
    trust_bundles: TrustBundles,
    pod_certificates: PodCertificates,
    /// By pod uid, the volumes of the pods that have had all of theirs set up.
    ready: Mutex<HashMap<String, BTreeMap<String, Ready>>>,
}

/// A mounted memory-backed emptyDir and the size it is to get.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemoryVolumeResize {
    pub name: String,
    path: PathBuf,
    current: u64,
    desired: u64,
}

impl MemoryVolumeResize {
    pub(crate) fn shrinks(&self) -> bool {
        self.desired < self.current
    }

    /// The kernel refuses a size below what the volume holds.
    pub(crate) fn apply(&self) -> std::io::Result<()> {
        sys::resize_tmpfs(&self.path, self.desired)
    }
}

/// A tmpfs rounds its size to whole pages; sizes this close are the same size.
const TMPFS_SIZE_SLACK: u64 = 64 * 1024;

/// How much a memory-backed emptyDir may hold: no more than the pods of the node may use
/// together, than its pod may use, and than its own limit.
fn memory_volume_size(
    node_allocatable: u64,
    pod_limit: Option<u64>,
    size_limit: Option<u64>,
) -> u64 {
    [pod_limit, size_limit]
        .into_iter()
        .flatten()
        .filter(|limit| *limit > 0)
        .fold(node_allocatable, u64::min)
}

fn mode_of(mode: Option<i32>, default: Option<i32>) -> u32 {
    mode.or(default)
        .and_then(|m| u32::try_from(m).ok())
        .unwrap_or(DEFAULT_MODE)
}

/// The user every container of the pod runs as, if they agree on one.
fn common_run_as_user(pod: &Pod) -> Option<i64> {
    let spec = pod.spec.as_ref()?;
    let pod_user = spec.security_context.as_ref().and_then(|c| c.run_as_user);
    let of = |context: Option<&k8s_openapi::api::core::v1::SecurityContext>| {
        context.and_then(|c| c.run_as_user).or(pod_user)
    };
    let mut users = spec
        .init_containers
        .iter()
        .flatten()
        .chain(&spec.containers)
        .map(|c| of(c.security_context.as_ref()))
        .chain(
            spec.ephemeral_containers
                .iter()
                .flatten()
                .map(|c| of(c.security_context.as_ref())),
        );
    let first = users.next()??;
    users.all(|user| user == Some(first)).then_some(first)
}

/// The owner and mode of a credential file in a projected volume. A file with an owner
/// is readable by that owner alone; with an `fsGroup`, by the group as well once the
/// volume's ownership has been set.
fn credential_owner_and_mode(
    pod: &Pod,
    projected: &ProjectedVolumeSource,
    user: Option<i64>,
) -> (Option<u32>, u32) {
    let fs_group = pod
        .spec
        .as_ref()
        .and_then(|s| s.security_context.as_ref())
        .and_then(|c| c.fs_group);
    let owner = user
        .or(projected.default_user)
        .or_else(|| common_run_as_user(pod));
    let mode = if owner.is_some() || fs_group.is_some() {
        0o600
    } else {
        mode_of(None, projected.default_mode)
    };
    (owner.and_then(|o| u32::try_from(o).ok()), mode)
}

/// The names of the volumes that containers of the pod mount or use as devices.
fn used_volumes(pod: &Pod) -> BTreeSet<&str> {
    let Some(spec) = &pod.spec else {
        return BTreeSet::new();
    };
    let containers = spec
        .init_containers
        .iter()
        .flatten()
        .chain(&spec.containers)
        .map(|c| (&c.volume_mounts, &c.volume_devices));
    let ephemeral = spec
        .ephemeral_containers
        .iter()
        .flatten()
        .map(|c| (&c.volume_mounts, &c.volume_devices));
    containers
        .chain(ephemeral)
        .flat_map(|(mounts, devices)| {
            let mounts = mounts.iter().flatten().map(|mount| mount.name.as_str());
            let devices = devices.iter().flatten().map(|device| device.name.as_str());
            mounts.chain(devices)
        })
        .collect()
}

/// What a volume says about the files that do not say it themselves.
#[derive(Clone, Copy)]
struct FileDefaults {
    mode: Option<i32>,
    user: Option<i64>,
}

impl FileDefaults {
    fn new(mode: Option<i32>, user: Option<i64>) -> Self {
        Self { mode, user }
    }

    fn file(self, data: Vec<u8>, mode: Option<i32>, user: Option<i64>) -> FileProjection {
        FileProjection {
            data,
            mode: mode_of(mode, self.mode),
            fs_user: user.or(self.user).and_then(|user| u32::try_from(user).ok()),
        }
    }
}

/// The files a config map or secret contributes: all of its keys, or the chosen `items`.
fn select(
    kind: &'static str,
    data: BTreeMap<String, Vec<u8>>,
    items: Option<&Vec<KeyToPath>>,
    defaults: FileDefaults,
    optional: bool,
    payload: &mut BTreeMap<String, FileProjection>,
) -> Result<(), VolumeError> {
    let Some(items) = items else {
        for (key, value) in data {
            payload.insert(key, defaults.file(value, None, None));
        }
        return Ok(());
    };
    for item in items {
        match data.get(&item.key) {
            Some(value) => {
                let file = defaults.file(value.clone(), item.mode, item.user);
                payload.insert(item.path.clone(), file);
            }
            None if optional => {}
            None => {
                return Err(VolumeError::MissingKey(if kind == "configmap" {
                    format!("configmap references non-existent config key: {}", item.key)
                } else {
                    format!("references non-existent secret key: {}", item.key)
                }));
            }
        }
    }
    Ok(())
}

impl VolumeManager {
    pub(crate) fn new(
        client: Arc<dyn Client>,
        clock: Clock,
        root_dir: PathBuf,
        node_name: &str,
        host_ips: Vec<IpAddr>,
        allocatable: Allocatable,
        sha256: Option<csi::Sha256>,
    ) -> Self {
        let in_use = Arc::new(VolumesInUse::default());
        Self {
            csi: Arc::new(Csi::new(
                client.clone(),
                clock,
                root_dir.clone(),
                node_name,
                sha256,
                in_use.clone(),
            )),
            san: San::new(
                client.clone(),
                node_name,
                root_dir.clone(),
                sha256,
                in_use.clone(),
            ),
            selinux: SeLinux::host(),
            in_use,
            trust_bundles: TrustBundles::new(client.clone()),
            pod_certificates: PodCertificates::new(client.clone(), clock),
            client,
            clock,
            root_dir,
            node_name: node_name.to_owned(),
            host_ips,
            allocatable,
            tokens: Mutex::new(HashMap::new()),
            ready: Mutex::new(HashMap::new()),
            identity: AtomicU64::new(0),
        }
    }

    /// The node has a new identity: the next setup of a pod asks for new tokens.
    pub(crate) fn identity_changed(&self) {
        self.identity.fetch_add(1, Ordering::Relaxed);
        self.csi.identity_changed();
    }

    /// The CSI side of the node, whose driver registration the agent runs.
    pub(crate) fn csi(&self) -> Arc<Csi> {
        self.csi.clone()
    }

    /// The volumes the node status reports as in use.
    pub(crate) fn in_use(&self) -> Arc<VolumesInUse> {
        self.in_use.clone()
    }

    async fn config_map(
        &self,
        namespace: &str,
        name: &str,
        optional: bool,
    ) -> Result<Option<BTreeMap<String, Vec<u8>>>, VolumeError> {
        let target = ResourceScope::namespaced(CONFIGMAPS, namespace).object(name);
        let object = match self.client.get(&target).await {
            Ok(object) => object,
            Err(status) if status.is_not_found() && optional => return Ok(None),
            Err(status) if status.is_not_found() => {
                return Err(VolumeError::SourceNotFound {
                    kind: "configmap",
                    name: name.to_owned(),
                });
            }
            Err(status) => return Err(status.into()),
        };
        let config_map: ConfigMap = object
            .decode()
            .map_err(|e| io_error(format!("decoding configmap {name}"))(e.into()))?;
        let mut data: BTreeMap<String, Vec<u8>> = config_map
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.into_bytes()))
            .collect();
        data.extend(
            config_map
                .binary_data
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| (k, v.0)),
        );
        Ok(Some(data))
    }

    async fn secret(
        &self,
        namespace: &str,
        name: &str,
        optional: bool,
    ) -> Result<Option<BTreeMap<String, Vec<u8>>>, VolumeError> {
        let target = ResourceScope::namespaced(SECRETS, namespace).object(name);
        let object = match self.client.get(&target).await {
            Ok(object) => object,
            Err(status) if status.is_not_found() && optional => return Ok(None),
            Err(status) if status.is_not_found() => {
                return Err(VolumeError::SourceNotFound {
                    kind: "secret",
                    name: name.to_owned(),
                });
            }
            Err(status) => return Err(status.into()),
        };
        let secret: Secret = object
            .decode()
            .map_err(|e| io_error(format!("decoding secret {name}"))(e.into()))?;
        Ok(Some(
            secret
                .data
                .unwrap_or_default()
                .into_iter()
                .map(|(k, v)| (k, v.0))
                .collect(),
        ))
    }

    fn downward(
        &self,
        pod: &Pod,
        items: &[DownwardAPIVolumeFile],
        defaults: FileDefaults,
        payload: &mut BTreeMap<String, FileProjection>,
    ) -> Result<(), VolumeError> {
        let fields = FieldContext {
            pod,
            pod_ips: &[],
            host_ips: &self.host_ips,
        };
        for item in items {
            let value = if let Some(field) = &item.field_ref {
                field_value(&field.field_path, &fields)?
            } else if let Some(resource) = &item.resource_field_ref {
                let name = resource.container_name.as_deref().unwrap_or_default();
                resource_value(resource, container_named(pod, name)?, &self.allocatable)?
            } else {
                String::new()
            };
            payload.insert(
                item.path.clone(),
                defaults.file(value.into_bytes(), item.mode, item.user),
            );
        }
        Ok(())
    }

    /// A token for the pod's service account, from the cache while it is fresh. Returns
    /// the token and the seconds until it wants to be replaced.
    async fn token(
        &self,
        pod: &Pod,
        projection: &ServiceAccountTokenProjection,
    ) -> Result<(String, i64), VolumeError> {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let uid = pod.metadata.uid.clone().unwrap_or_default();
        let account = pod
            .spec
            .as_ref()
            .and_then(|s| s.service_account_name.clone())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let audience = projection.audience.clone().unwrap_or_default();
        let lifetime = projection
            .expiration_seconds
            .unwrap_or(DEFAULT_TOKEN_SECONDS);
        let key = (uid.clone(), account.clone(), audience.clone(), lifetime);
        let now = self.clock.unix_seconds();
        let identity = self.identity.load(Ordering::Relaxed);
        let refresh_at = |token: &Token| {
            let by_lifetime = token.issued_at
                + (token.expires_at - token.issued_at) * TOKEN_REFRESH_PERCENT / 100;
            by_lifetime.min(token.issued_at + TOKEN_MAX_AGE_SECONDS)
        };
        let cached = {
            let tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
            tokens.get(&key).map(|t| {
                let is_current = t.identity == identity;
                (t.value.clone(), refresh_at(t), t.expires_at, is_current)
            })
        };
        if let Some((value, refresh, _, true)) = &cached
            && now < *refresh
        {
            return Ok((value.clone(), refresh - now));
        }

        let request = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "audiences": if audience.is_empty() { json!([]) } else { json!([audience]) },
                "expirationSeconds": lifetime,
                "boundObjectRef": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod.metadata.name,
                    "uid": uid,
                },
            },
        });
        let target = ResourceScope::namespaced(SERVICE_ACCOUNTS, namespace)
            .object(account.as_str())
            .subresource("token");
        let answer = self
            .client
            .create_subresource(
                &target,
                Bytes::from(request.to_string()),
                &WriteOptions::default(),
            )
            .await;
        let answer = match (answer, cached) {
            (Ok(answer), _) => answer,
            // The old token may still work for a while; try again soon.
            (Err(status), Some((value, _, expires_at, is_current))) if now < expires_at => {
                tracing::warn!(namespace, %account, error = %status, "token not replaced yet");
                let retry = if is_current {
                    TOKEN_RETRY_SECONDS
                } else {
                    REFUSED_TOKEN_RETRY_SECONDS
                };
                return Ok((value, (expires_at - now).min(retry)));
            }
            (Err(status), _) => return Err(status.into()),
        };
        let answer: Value = serde_json::from_slice(&answer)
            .map_err(|e| io_error("decoding the token request's answer")(e.into()))?;
        let value = answer["status"]["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| VolumeError::NoToken(account.clone()))?
            .to_owned();
        let expires_at = answer["status"]["expirationTimestamp"]
            .as_str()
            .and_then(|t| t.parse::<k8s_openapi::jiff::Timestamp>().ok())
            .map_or(now + lifetime, k8s_openapi::jiff::Timestamp::as_second);
        let token = Token {
            value: value.clone(),
            issued_at: now,
            expires_at,
            identity,
        };
        let refresh = refresh_at(&token);
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, token);
        Ok((value, (refresh - now).max(1)))
    }

    /// The files of an API-backed volume, or `None` when the volume is of another kind.
    /// Also returns the seconds after which the content wants to be built again.
    async fn payload(
        &self,
        pod: &Pod,
        volume: &Volume,
    ) -> Result<Option<(&'static str, BTreeMap<String, FileProjection>, Option<i64>)>, VolumeError>
    {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let mut payload = BTreeMap::new();
        let mut refresh: Option<i64> = None;
        if let Some(source) = &volume.config_map {
            let optional = source.optional == Some(true);
            if let Some(data) = self.config_map(namespace, &source.name, optional).await? {
                select(
                    "configmap",
                    data,
                    source.items.as_ref(),
                    FileDefaults::new(source.default_mode, source.default_user),
                    optional,
                    &mut payload,
                )?;
            }
            return Ok(Some(("kubernetes.io~configmap", payload, None)));
        }
        if let Some(source) = &volume.secret {
            let optional = source.optional == Some(true);
            let name = source.secret_name.as_deref().unwrap_or_default();
            if let Some(data) = self.secret(namespace, name, optional).await? {
                select(
                    "secret",
                    data,
                    source.items.as_ref(),
                    FileDefaults::new(source.default_mode, source.default_user),
                    optional,
                    &mut payload,
                )?;
            }
            return Ok(Some(("kubernetes.io~secret", payload, None)));
        }
        if let Some(source) = &volume.downward_api {
            let items = source.items.as_deref().unwrap_or_default();
            let defaults = FileDefaults::new(source.default_mode, source.default_user);
            self.downward(pod, items, defaults, &mut payload)?;
            return Ok(Some(("kubernetes.io~downward-api", payload, None)));
        }
        let Some(projected) = &volume.projected else {
            return Ok(None);
        };
        let defaults = FileDefaults::new(projected.default_mode, projected.default_user);
        for (index, source) in projected.sources.iter().flatten().enumerate() {
            if let Some(source) = &source.config_map {
                let optional = source.optional == Some(true);
                if let Some(data) = self.config_map(namespace, &source.name, optional).await? {
                    select(
                        "configmap",
                        data,
                        source.items.as_ref(),
                        defaults,
                        optional,
                        &mut payload,
                    )?;
                }
            } else if let Some(source) = &source.secret {
                let optional = source.optional == Some(true);
                if let Some(data) = self.secret(namespace, &source.name, optional).await? {
                    select(
                        "secret",
                        data,
                        source.items.as_ref(),
                        defaults,
                        optional,
                        &mut payload,
                    )?;
                }
            } else if let Some(source) = &source.downward_api {
                let items = source.items.as_deref().unwrap_or_default();
                self.downward(pod, items, defaults, &mut payload)?;
            } else if let Some(source) = &source.service_account_token {
                let (token, refresh_in) = self.token(pod, source).await?;
                refresh = Some(refresh.map_or(refresh_in, |r| r.min(refresh_in)));
                let (fs_user, mode) = credential_owner_and_mode(pod, projected, source.user);
                payload.insert(
                    source.path.clone(),
                    FileProjection {
                        data: token.into_bytes(),
                        mode,
                        fs_user,
                    },
                );
            } else if let Some(source) = &source.cluster_trust_bundle {
                let data = self.trust_bundles.anchors(source).await?;
                let (fs_user, mode) = credential_owner_and_mode(pod, projected, source.user);
                payload.insert(
                    source.path.clone(),
                    FileProjection {
                        data,
                        mode,
                        fs_user,
                    },
                );
            } else if let Some(source) = &source.pod_certificate {
                let credentials = self
                    .pod_certificates
                    .credentials(pod, &volume.name, index, source)
                    .await?;
                let refresh_in = credentials.refresh_in;
                refresh = Some(refresh.map_or(refresh_in, |r| r.min(refresh_in)));
                let (fs_user, mode) = credential_owner_and_mode(pod, projected, source.user);
                let file = |data: Vec<u8>| FileProjection {
                    data,
                    mode,
                    fs_user,
                };
                let path = |path: &Option<String>| path.clone().filter(|p| !p.is_empty());
                if let Some(path) = path(&source.credential_bundle_path) {
                    let bundle = [&credentials.key[..], &credentials.chain[..]].concat();
                    payload.insert(path, file(bundle));
                }
                if let Some(path) = path(&source.key_path) {
                    payload.insert(path, file(credentials.key));
                }
                if let Some(path) = path(&source.certificate_chain_path) {
                    payload.insert(path, file(credentials.chain));
                }
            } else {
                return Err(VolumeError::Unsupported);
            }
        }
        Ok(Some(("kubernetes.io~projected", payload, refresh)))
    }

    fn memory_volume_size(&self, pod: &Pod, size_limit: Option<&ApiQuantity>) -> u64 {
        let size_limit = size_limit
            .and_then(|q| q.0.parse::<Quantity>().ok())
            .and_then(|q| u64::try_from(q.value()).ok());
        let pod_limit = pod_cgroup(pod, None)
            .memory_max
            .and_then(|limit| u64::try_from(limit).ok());
        memory_volume_size(self.allocatable.memory_bytes, pod_limit, size_limit)
    }

    /// The mounted memory-backed emptyDirs of the pod that do not have the size the pod
    /// is granted: a volume follows its limit and the memory limit of its pod.
    pub(crate) fn memory_volume_resizes(&self, pod: &Pod) -> Vec<MemoryVolumeResize> {
        if !sys::is_root() {
            return Vec::new();
        }
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let Ok(dir) = pod_dir(&self.root_dir, uid) else {
            return Vec::new();
        };
        let dir = dir.join("volumes").join("kubernetes.io~empty-dir");
        let mut resizes = Vec::new();
        for volume in pod.spec.iter().flat_map(|s| s.volumes.iter().flatten()) {
            let Some(source) = volume
                .empty_dir
                .as_ref()
                .filter(|source| source.medium.as_deref() == Some("Memory"))
            else {
                continue;
            };
            let path = dir.join(&volume.name);
            let place = Place::of(&self.root_dir, &path);
            if !place.is_ok_and(|place| place.is_mount_point().unwrap_or(false)) {
                continue;
            }
            let Ok(current) = sys::filesystem_capacity(&path) else {
                continue;
            };
            let desired = self.memory_volume_size(pod, source.size_limit.as_ref());
            if current.abs_diff(desired) >= TMPFS_SIZE_SLACK {
                resizes.push(MemoryVolumeResize {
                    name: volume.name.clone(),
                    path,
                    current,
                    desired,
                });
            }
        }
        resizes
    }

    /// Makes every volume that a container of the pod uses ready, and current where its
    /// content comes from the API. A volume that was ready before and cannot be brought
    /// up to date stays as it is, so that a pod keeps its containers while the API server
    /// or a driver is away.
    pub(crate) async fn set_up(&self, pod: &Pod) -> Result<PodVolumes, (String, VolumeError)> {
        let uid = pod.metadata.uid.clone().unwrap_or_default();
        let earlier = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .cloned()
            .unwrap_or_default();
        let used = used_volumes(pod);
        let mut volumes = PodVolumes::default();
        let mut failures: HashMap<&str, u32> = HashMap::new();
        for volume in pod.spec.iter().flat_map(|s| s.volumes.iter().flatten()) {
            let name = &volume.name;
            if !used.contains(name.as_str()) {
                continue;
            }
            let mount = crate::metrics::Mount::start(pod, volume);
            let set_up = self.set_up_volume(pod, volume, &mut volumes).await;
            mount.end(set_up.is_ok());
            let mounted = match set_up {
                Ok(mounted) => {
                    if mounted.block && !earlier.contains_key(name) {
                        volumes.notices.push(Notice {
                            claim: None,
                            type_: NORMAL,
                            reason: "SuccessfulMountVolume",
                            message: format!(
                                "MapVolume.MapPodDevice succeeded for volume {name:?} \
                                 volumeMapPath {:?}",
                                mounted.path
                            ),
                        });
                    }
                    let entry = earlier.get(name).and_then(|ready| ready.entry);
                    if entry.is_some() && entry != entry_at(&mounted.path) {
                        volumes.notices.push(Notice {
                            claim: None,
                            type_: WARNING,
                            reason: "VolumeReplaced",
                            message: format!(
                                "Volume {name:?} was removed or unmounted on the node and is \
                                 set up anew; containers that were running keep the old one"
                            ),
                        });
                    }
                    mounted
                }
                Err(error) => {
                    let error = if volumes.devices.contains(name) {
                        VolumeError::Device(Box::new(error))
                    } else {
                        error
                    };
                    let Some(ready) = earlier.get(name) else {
                        return Err((name.clone(), error));
                    };
                    let (reason, message) = error.event(name, true);
                    volumes.notices.push(Notice {
                        claim: None,
                        type_: WARNING,
                        reason,
                        message,
                    });
                    let failed = ready.failures.saturating_add(1);
                    failures.insert(name, failed);
                    volumes.refresh_within(retry_after(failed));
                    if let Some(metered) = &ready.metered {
                        volumes.metered.insert(name.clone(), metered.clone());
                    }
                    if let Some(group) = ready.group {
                        volumes.groups.insert(name.clone(), group);
                    }
                    ready.mounted.clone()
                }
            };
            volumes.by_name.insert(name.clone(), mounted);
        }
        let ready = volumes
            .by_name
            .iter()
            .map(|(name, mounted)| {
                let ready = Ready {
                    mounted: mounted.clone(),
                    metered: volumes.metered.get(name).cloned(),
                    group: volumes.groups.get(name).copied(),
                    failures: failures.get(name.as_str()).copied().unwrap_or_default(),
                    entry: match earlier.get(name) {
                        Some(ready) if failures.contains_key(name.as_str()) => ready.entry,
                        _ => entry_at(&mounted.path),
                    },
                };
                (name.clone(), ready)
            })
            .collect();
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid, ready);
        Ok(volumes)
    }

    /// The groups the pod's volumes ask for that the pod does not name itself. Its
    /// containers get them as supplemental groups.
    pub(crate) fn extra_groups(&self, pod: &Pod) -> Vec<i64> {
        let ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
        let groups: BTreeSet<i64> = ready
            .get(pod.metadata.uid.as_deref().unwrap_or_default())
            .into_iter()
            .flat_map(BTreeMap::values)
            .filter_map(|ready| ready.group.map(i64::from))
            .collect();
        let context = pod.spec.as_ref().and_then(|s| s.security_context.as_ref());
        let named = context.and_then(|context| context.supplemental_groups.as_deref());
        let named = named.unwrap_or_default();
        groups
            .into_iter()
            .filter(|group| !named.contains(group))
            .collect()
    }

    async fn set_up_volume(
        &self,
        pod: &Pod,
        volume: &Volume,
        volumes: &mut PodVolumes,
    ) -> Result<MountedVolume, VolumeError> {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let fs_group = pod
            .spec
            .as_ref()
            .and_then(|s| s.security_context.as_ref())
            .and_then(|c| c.fs_group)
            .and_then(|g| u32::try_from(g).ok());
        let volumes_dir = pod_dir(&self.root_dir, uid)
            .map_err(io_error("placing the volume"))?
            .join("volumes");

        if volume.image.is_some() {
            // The runtime mounts the image; nothing of it is on the node's side.
            return Ok(MountedVolume {
                path: PathBuf::new(),
                read_only: true,
                block: false,
                relabel: false,
            });
        }
        if let Some(source) = &volume.host_path {
            check_host_path(&source.path, source.type_.as_deref().unwrap_or_default())?;
            return Ok(MountedVolume {
                path: PathBuf::from(&source.path),
                read_only: false,
                block: false,
                relabel: false,
            });
        }
        if let Some(source) = &volume.persistent_volume_claim {
            let read_only = source.read_only == Some(true);
            return self
                .set_up_claim(
                    pod,
                    &volume.name,
                    &source.claim_name,
                    read_only,
                    false,
                    volumes,
                )
                .await;
        }
        if volume.ephemeral.is_some() {
            let claim = format!(
                "{}-{}",
                pod.metadata.name.as_deref().unwrap_or_default(),
                volume.name
            );
            return self
                .set_up_claim(pod, &volume.name, &claim, false, true, volumes)
                .await;
        }
        if let Some(source) = &volume.csi {
            let published = self.csi.set_up_inline(pod, volume).await?;
            if let Some(wait) = published.refresh_in {
                volumes.refresh_within(wait);
            }
            let meter = Meter::Csi {
                driver: source.driver.clone(),
                volume_handle: published.volume_handle,
                path: published.path.clone(),
            };
            volumes.meter(&volume.name, None, meter);
            return Ok(MountedVolume {
                path: published.path,
                read_only: source.read_only == Some(true),
                block: false,
                relabel: published.relabel,
            });
        }
        if let Some(source) = &volume.nfs {
            let path = volumes_dir.join(nfs::PLUGIN_DIR).join(&volume.name);
            let read_only = source.read_only == Some(true);
            let options = if read_only {
                vec!["ro".to_owned()]
            } else {
                Vec::new()
            };
            let place = self.place(&path)?;
            nfs::mount(&source.server, &source.path, options, &place).await?;
            volumes.meter(&volume.name, None, Meter::Filesystem(path.clone()));
            return Ok(MountedVolume {
                path,
                read_only,
                block: false,
                relabel: false,
            });
        }
        if let Some(source) = &volume.empty_dir {
            let path = volumes_dir
                .join("kubernetes.io~empty-dir")
                .join(&volume.name);
            let medium = source.medium.as_deref().unwrap_or_default();
            let in_memory = medium == "Memory" && sys::is_root();
            let huge_pages = huge_pages::page_size(medium, pod)?;
            if huge_pages.is_some() && !sys::is_root() {
                return Err(VolumeError::MountUnprivileged);
            }
            let place = self.place(&path)?;
            // A reboot keeps the directory and loses what was mounted on it.
            let is_mounted = !(in_memory || huge_pages.is_some())
                || place
                    .is_mount_point()
                    .map_err(io_error("inspecting emptyDir"))?;
            if !is_mounted || !is_directory(&place)? {
                let dir = place.create_dirs().map_err(io_error("creating emptyDir"))?;
                let target = sys::descriptor_path(&dir);
                if in_memory {
                    let size = self.memory_volume_size(pod, source.size_limit.as_ref());
                    sys::mount_tmpfs(&target, Some(size)).map_err(io_error("mounting tmpfs"))?;
                }
                if let Some(page) = huge_pages {
                    sys::mount_hugetlbfs(&target, page).map_err(io_error("mounting hugetlbfs"))?;
                }
                // What is mounted there now.
                let dir = place.open_dir().map_err(io_error("opening emptyDir"))?;
                let mode = source.mode.and_then(|mode| u32::try_from(mode).ok());
                let mode = mode.map_or(0o777, |mode| mode & 0o1777);
                std::fs::set_permissions(
                    sys::descriptor_path(&dir),
                    PermissionsExt::from_mode(mode),
                )
                .map_err(io_error("setting emptyDir mode"))?;
                if let Some(gid) = fs_group {
                    sys::set_group_ownership(&dir, gid, false)
                        .map_err(io_error("applying fsGroup"))?;
                }
            }
            // One on disk is measured with the rest of what the pod holds there.
            if source.medium.as_deref().is_some_and(|m| !m.is_empty()) {
                volumes.meter(&volume.name, None, Meter::Directory(path.clone()));
            }
            return Ok(MountedVolume {
                path,
                read_only: false,
                block: false,
                relabel: true,
            });
        }
        if let Some(mounted) = self.set_up_disk(pod, volume, volumes).await? {
            return Ok(mounted);
        }
        if let Some(source) = unsupported_source(volume) {
            return Err(VolumeError::UnsupportedSource(source));
        }
        let Some((kind, payload, refresh)) = self.payload(pod, volume).await? else {
            return Err(VolumeError::Unsupported);
        };
        if let Some(seconds) = refresh {
            volumes.refresh_within(Duration::from_secs(seconds.unsigned_abs()));
        }
        let path = volumes_dir.join(kind).join(&volume.name);
        let place = self.place(&path)?;
        // Secrets and tokens stay off the disk wherever the agent can mount. A reboot keeps
        // the directory and loses the tmpfs that was mounted on it.
        let is_mounted = !sys::is_root()
            || place
                .is_mount_point()
                .map_err(io_error("inspecting volume directory"))?;
        if !is_mounted || !is_directory(&place)? {
            let dir = place
                .create_dirs()
                .map_err(io_error("creating volume directory"))?;
            if sys::is_root() {
                sys::mount_tmpfs(&sys::descriptor_path(&dir), None)
                    .map_err(io_error("mounting tmpfs"))?;
            }
            // What is mounted there now.
            let dir = place
                .open_dir()
                .map_err(io_error("opening volume directory"))?;
            std::fs::set_permissions(sys::descriptor_path(&dir), PermissionsExt::from_mode(0o755))
                .map_err(io_error("setting volume directory mode"))?;
        }
        let dir = place
            .open_dir()
            .map_err(io_error("opening volume directory"))?;
        let set_group = |written: &Path| match fs_group {
            Some(gid) => sys::pin(written)
                .and_then(|written| sys::set_group_ownership(&written, gid, true))
                .and_then(|()| sys::set_group_ownership(&dir, gid, true)),
            None => Ok(()),
        };
        AtomicWriter::new(sys::descriptor_path(&dir))?.write(&payload, Some(&set_group))?;
        volumes.meter(&volume.name, None, Meter::Directory(path.clone()));
        Ok(MountedVolume {
            path,
            read_only: true,
            block: false,
            relabel: true,
        })
    }

    /// The mounts that bring the pod's volumes into `container`. A mount with a sub path
    /// goes through a bind mount of exactly the directory or file the sub path resolved
    /// to inside the volume. `env` is sorted by name. `images` holds the pulled image of each image volume; the
    /// runtime mounts those, sub path included. `recursive_read_only` tells whether the
    /// runtime can make a mount read-only together with what is mounted below it.
    pub(crate) fn container_mounts(
        &self,
        pod: &Pod,
        container: &Container,
        env: &[(String, String)],
        volumes: &PodVolumes,
        images: &BTreeMap<String, v1::ImageSpec>,
        recursive_read_only: bool,
    ) -> Result<Vec<v1::Mount>, VolumeError> {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let mut mounts = Vec::new();
        let mut room = Room::new();
        for (index, mount) in container.volume_mounts.iter().flatten().enumerate() {
            let volume =
                volumes
                    .by_name
                    .get(&mount.name)
                    .ok_or_else(|| VolumeError::NotMounted {
                        volume: mount.name.clone(),
                        container: container.name.clone(),
                    })?;
            if volume.block {
                return Err(VolumeError::MountOfDevice {
                    volume: mount.name.clone(),
                    container: container.name.clone(),
                });
            }
            let sub_path = match (&mount.sub_path, &mount.sub_path_expr) {
                (Some(path), _) if !path.is_empty() => path.clone(),
                (_, Some(expression)) if !expression.is_empty() => {
                    expand(expression, &mut room, &|name| variable(env, name))?
                }
                _ => String::new(),
            };
            if sub_path.starts_with('/') {
                return Err(VolumeError::SubPathAbsolute(sub_path));
            }
            if sub_path.split('/').any(|part| part == "..") {
                return Err(VolumeError::SubPathBacksteps(sub_path));
            }
            let recursive_read_only = recursive_read_only::resolve(mount, recursive_read_only)?;
            if let Some(image) = images.get(&mount.name) {
                mounts.push(v1::Mount {
                    container_path: mount.mount_path.clone(),
                    image: Some(image.clone()),
                    image_sub_path: sub_path,
                    readonly: true,
                    recursive_read_only,
                    ..v1::Mount::default()
                });
                continue;
            }
            let host_path = if sub_path.is_empty() {
                volume.path.clone()
            } else {
                let target = pod_dir(&self.root_dir, uid)
                    .map_err(io_error("placing the sub path"))?
                    .join("volume-subpaths")
                    .join(&mount.name)
                    .join(&container.name)
                    .join(index.to_string());
                bind_sub_path(&volume.path, Path::new(&sub_path), &self.place(&target)?)?;
                target
            };
            let read_only = mount.read_only == Some(true) || volume.read_only;
            let propagation = match mount.mount_propagation.as_deref() {
                Some("HostToContainer") => v1::MountPropagation::PropagationHostToContainer,
                Some("Bidirectional") => v1::MountPropagation::PropagationBidirectional,
                _ => v1::MountPropagation::PropagationPrivate,
            };
            mounts.push(v1::Mount {
                container_path: mount.mount_path.clone(),
                host_path: host_path.to_string_lossy().into_owned(),
                readonly: read_only,
                propagation: propagation.into(),
                recursive_read_only,
                selinux_relabel: volume.relabel && self.selinux.is_enabled(),
                ..v1::Mount::default()
            });
        }
        Ok(mounts)
    }

    /// The block devices `container` asks for, as the runtime is to create them.
    pub(crate) fn container_devices(
        &self,
        container: &Container,
        volumes: &PodVolumes,
    ) -> Result<Vec<v1::Device>, VolumeError> {
        let mut devices = Vec::new();
        for device in container.volume_devices.iter().flatten() {
            let volume =
                volumes
                    .by_name
                    .get(&device.name)
                    .ok_or_else(|| VolumeError::NotMounted {
                        volume: device.name.clone(),
                        container: container.name.clone(),
                    })?;
            if !volume.block {
                return Err(VolumeError::DeviceOfMount {
                    volume: device.name.clone(),
                    container: container.name.clone(),
                });
            }
            // The runtime wants the device itself, not a link to it.
            let host_path = std::fs::canonicalize(&volume.path).unwrap_or(volume.path.clone());
            devices.push(v1::Device {
                container_path: device.device_path.clone(),
                host_path: host_path.to_string_lossy().into_owned(),
                permissions: if volume.read_only { "mr" } else { "mrw" }.to_owned(),
            });
        }
        Ok(devices)
    }

    /// The place of a path below the agent's directory.
    fn place(&self, path: &Path) -> Result<Place, VolumeError> {
        Place::of(&self.root_dir, path).map_err(io_error("placing the volume"))
    }

    /// Takes the volumes from a pod whose containers have stopped for good: the mounts of
    /// sub paths, then the volumes of CSI drivers, which are told to unpublish, then all
    /// others with what they hold. If anything fails nothing is deleted, because a delete
    /// would reach through the mount. Safe to call again.
    pub(crate) async fn release(&self, pod_uid: &str) -> Result<(), VolumeError> {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(pod_uid);
        let dir =
            pod_dir(&self.root_dir, pod_uid).map_err(io_error("finding the pod's directory"))?;
        let sub_paths = dir.join("volume-subpaths");
        // The node makes none of these a link, and does not follow one to a stranger's mounts.
        for own in [&dir, &dir.join("volumes"), &sub_paths] {
            self.place(own)?
                .clear()
                .map_err(io_error("removing what is no directory of the pod"))?;
        }
        self.place(&sub_paths)?
            .unmount_below()
            .map_err(io_error("unmounting sub paths"))?;
        // Before the CSI side, which ends by reporting that the pod uses nothing attached.
        self.san.tear_down_pod(pod_uid).await?;
        self.csi.tear_down_pod(pod_uid).await?;
        remove_with_mounts(self.place(&dir.join("volumes"))?).await
    }

    /// Removes the pod's directory with all its volumes.
    pub(crate) async fn tear_down(&self, pod_uid: &str) -> Result<(), VolumeError> {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| key.0 != pod_uid);
        self.pod_certificates.forget(pod_uid);
        let dir =
            pod_dir(&self.root_dir, pod_uid).map_err(io_error("finding the pod's directory"))?;
        let place = self.place(&dir)?;
        if !place
            .is_taken()
            .map_err(io_error("finding the pod's directory"))?
        {
            return Ok(());
        }
        self.release(pod_uid).await?;
        remove_with_mounts(place).await
    }
}

/// Unmounts what is mounted below the directory, then removes it with its content.
async fn remove_with_mounts(dir: Place) -> Result<(), VolumeError> {
    dir.unmount_below()
        .map_err(io_error("unmounting the pod's volumes"))?;
    // A pod can leave any number of files behind.
    let removed = tokio::task::spawn_blocking(move || dir.remove_tree())
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error)));
    match removed {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed.map_err(io_error("removing the pod's directory")),
    }
}

/// Whether the place is taken by a directory. Anything else there is an error, a link too.
fn is_directory(place: &Place) -> Result<bool, VolumeError> {
    match place.open_dir() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error("inspecting the volume's directory")(error)),
    }
}

/// Whether the set-up of the pod's volumes can be given up halfway. A mount goes on without
/// the one who asked for it, and once the pod's directory is being deleted, the delete would
/// reach through it.
pub(crate) fn may_be_abandoned(pod: &Pod) -> bool {
    let mut volumes = pod.spec.iter().flat_map(|s| s.volumes.iter().flatten());
    volumes.all(|volume| {
        volume.config_map.is_some()
            || volume.secret.is_some()
            || volume.projected.is_some()
            || volume.downward_api.is_some()
            || volume.empty_dir.is_some()
            || volume.host_path.is_some()
            || volume.image.is_some()
    })
}

/// The volume source this node has no support for, by its field name.
pub(crate) fn unsupported_source(volume: &Volume) -> Option<&'static str> {
    [
        (
            "awsElasticBlockStore",
            volume.aws_elastic_block_store.is_some(),
        ),
        ("azureDisk", volume.azure_disk.is_some()),
        ("azureFile", volume.azure_file.is_some()),
        ("cephfs", volume.cephfs.is_some()),
        ("cinder", volume.cinder.is_some()),
        ("flexVolume", volume.flex_volume.is_some()),
        ("flocker", volume.flocker.is_some()),
        ("gcePersistentDisk", volume.gce_persistent_disk.is_some()),
        ("gitRepo", volume.git_repo.is_some()),
        ("glusterfs", volume.glusterfs.is_some()),
        (
            "photonPersistentDisk",
            volume.photon_persistent_disk.is_some(),
        ),
        ("portworxVolume", volume.portworx_volume.is_some()),
        ("quobyte", volume.quobyte.is_some()),
        ("rbd", volume.rbd.is_some()),
        ("scaleIO", volume.scale_io.is_some()),
        ("storageos", volume.storageos.is_some()),
        ("vsphereVolume", volume.vsphere_volume.is_some()),
    ]
    .into_iter()
    .find_map(|(name, set)| set.then_some(name))
}

fn unsupported_persistent_source(spec: &PersistentVolumeSpec) -> &'static str {
    [
        (
            "awsElasticBlockStore",
            spec.aws_elastic_block_store.is_some(),
        ),
        ("azureDisk", spec.azure_disk.is_some()),
        ("azureFile", spec.azure_file.is_some()),
        ("cephfs", spec.cephfs.is_some()),
        ("cinder", spec.cinder.is_some()),
        ("flexVolume", spec.flex_volume.is_some()),
        ("flocker", spec.flocker.is_some()),
        ("gcePersistentDisk", spec.gce_persistent_disk.is_some()),
        ("glusterfs", spec.glusterfs.is_some()),
        (
            "photonPersistentDisk",
            spec.photon_persistent_disk.is_some(),
        ),
        ("portworxVolume", spec.portworx_volume.is_some()),
        ("quobyte", spec.quobyte.is_some()),
        ("rbd", spec.rbd.is_some()),
        ("scaleIO", spec.scale_io.is_some()),
        ("storageos", spec.storageos.is_some()),
        ("vsphereVolume", spec.vsphere_volume.is_some()),
    ]
    .into_iter()
    .find_map(|(name, set)| set.then_some(name))
    .unwrap_or("this kind of persistent")
}

fn check_host_path(path: &str, type_: &str) -> Result<(), VolumeError> {
    let mismatch = |expected| VolumeError::HostPathType {
        path: path.to_owned(),
        expected,
    };
    let metadata = std::fs::metadata(path);
    match type_ {
        "DirectoryOrCreate" => {
            if metadata.is_err() {
                std::fs::create_dir_all(path).map_err(io_error("creating hostPath directory"))?;
            }
            Ok(())
        }
        "FileOrCreate" => {
            if metadata.is_err() {
                std::fs::write(path, b"").map_err(io_error("creating hostPath file"))?;
            }
            Ok(())
        }
        "Directory" if !Path::new(path).is_dir() => Err(mismatch("a directory")),
        "File" if !Path::new(path).is_file() => Err(mismatch("a file")),
        "Socket" if !metadata.as_ref().is_ok_and(|m| m.file_type().is_socket()) => {
            Err(mismatch("a socket"))
        }
        "CharDevice"
            if !metadata
                .as_ref()
                .is_ok_and(|m| m.file_type().is_char_device()) =>
        {
            Err(mismatch("a character device"))
        }
        "BlockDevice"
            if !metadata
                .as_ref()
                .is_ok_and(|m| m.file_type().is_block_device()) =>
        {
            Err(mismatch("a block device"))
        }
        _ => Ok(()),
    }
}

/// Bind-mounts what `sub_path` resolves to inside `volume` at `target`.
fn bind_sub_path(volume: &Path, sub_path: &Path, target: &Place) -> Result<(), VolumeError> {
    if !sys::is_root() {
        return Err(VolumeError::SubPathUnprivileged);
    }
    // New directories on the way are as open as the volume itself.
    let mode = std::fs::metadata(volume)
        .map_err(io_error("reading the volume's mode"))?
        .permissions()
        .mode()
        & 0o7777;
    let opened = sys::open_beneath(volume, sub_path, mode).map_err(io_error(format!(
        "resolving sub path {} in its volume",
        sub_path.display()
    )))?;
    let prepare = || -> std::io::Result<()> {
        target.unmount_below()?;
        let target = target.mount_point(sys::is_directory(&opened)?)?;
        sys::bind_mount(&opened, &sys::descriptor_path(&target))
    };
    prepare().map_err(io_error(format!(
        "mounting sub path {}",
        sub_path.display()
    )))
}

#[cfg(test)]
mod tests;
