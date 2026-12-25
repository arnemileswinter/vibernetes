//! The volumes of a pod: their content on the node and the mounts that bring them into
//! containers.
//!
//! Each volume lives in `<pod directory>/volumes/<kind>/<name>`. Content that comes from
//! the API (config maps, secrets, downward API, projections, service account tokens) is
//! written through the atomic writer and written again whenever it changed.

pub(crate) mod atomic_writer;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{
    ConfigMap, Container, DownwardAPIVolumeFile, KeyToPath, Pod, Secret,
    ServiceAccountTokenProjection, Volume,
};
use serde_json::{Value, json};
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::quantity::Quantity;

use self::atomic_writer::{AtomicWriter, FileProjection};
use crate::api::{CONFIGMAPS, SECRETS, SERVICE_ACCOUNTS};
use crate::cri::v1;
use crate::node::Allocatable;
use crate::pod::downward::{FieldContext, container_named, field_value, resource_value};
use crate::pod::expansion::expand;
use crate::pod::generate::pod_dir;
use crate::{Clock, sys};

const DEFAULT_MODE: u32 = 0o644;
const DEFAULT_TOKEN_SECONDS: i64 = 3600;
/// A token is replaced once this share of its lifetime has passed, and in any case
/// once it is this old.
const TOKEN_REFRESH_PERCENT: i64 = 80;
const TOKEN_MAX_AGE_SECONDS: i64 = 24 * 3600;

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
    #[error("the token request for service account {0:?} returned no token")]
    NoToken(String),
    #[error("cannot find volume {volume:?} to mount into container {container:?}")]
    NotMounted { volume: String, container: String },
    #[error("mounting sub paths needs privileges this agent does not have")]
    SubPathUnprivileged,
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
}

/// The volumes of one pod after a setup.
#[derive(Debug, Default)]
pub(crate) struct PodVolumes {
    pub by_name: BTreeMap<String, MountedVolume>,
    /// When content with a lifetime, a token, wants to be written again.
    pub refresh_in: Option<Duration>,
}

struct Token {
    value: String,
    issued_at: i64,
    expires_at: i64,
}

pub(crate) struct VolumeManager {
    client: Arc<dyn Client>,
    clock: Clock,
    root_dir: PathBuf,
    host_ips: Vec<IpAddr>,
    allocatable: Allocatable,
    /// By pod uid, service account, audience and requested lifetime.
    tokens: Mutex<HashMap<(String, String, String, i64), Token>>,
}

fn mode_of(mode: Option<i32>, default: Option<i32>) -> u32 {
    mode.or(default)
        .and_then(|m| u32::try_from(m).ok())
        .unwrap_or(DEFAULT_MODE)
}

/// The files a config map or secret contributes: all of its keys, or the chosen `items`.
fn select(
    kind: &'static str,
    data: BTreeMap<String, Vec<u8>>,
    items: Option<&Vec<KeyToPath>>,
    default_mode: Option<i32>,
    optional: bool,
    payload: &mut BTreeMap<String, FileProjection>,
) -> Result<(), VolumeError> {
    let file = |data: Vec<u8>, mode: Option<i32>| FileProjection {
        data,
        mode: mode_of(mode, default_mode),
        fs_user: None,
    };
    let Some(items) = items else {
        for (key, value) in data {
            payload.insert(key, file(value, None));
        }
        return Ok(());
    };
    for item in items {
        match data.get(&item.key) {
            Some(value) => {
                payload.insert(item.path.clone(), file(value.clone(), item.mode));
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
        host_ips: Vec<IpAddr>,
        allocatable: Allocatable,
    ) -> Self {
        Self {
            client,
            clock,
            root_dir,
            host_ips,
            allocatable,
            tokens: Mutex::new(HashMap::new()),
        }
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
        default_mode: Option<i32>,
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
                FileProjection {
                    data: value.into_bytes(),
                    mode: mode_of(item.mode, default_mode),
                    fs_user: None,
                },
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
        let refresh_at = |token: &Token| {
            let by_lifetime = token.issued_at
                + (token.expires_at - token.issued_at) * TOKEN_REFRESH_PERCENT / 100;
            by_lifetime.min(token.issued_at + TOKEN_MAX_AGE_SECONDS)
        };
        let cached = {
            let tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
            tokens
                .get(&key)
                .map(|t| (t.value.clone(), refresh_at(t), t.expires_at))
        };
        if let Some((value, refresh, _)) = &cached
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
            // The old token still works for a while; try again soon.
            (Err(_), Some((value, _, expires_at))) if now < expires_at => {
                return Ok((value, 60));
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
                    source.default_mode,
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
                    source.default_mode,
                    optional,
                    &mut payload,
                )?;
            }
            return Ok(Some(("kubernetes.io~secret", payload, None)));
        }
        if let Some(source) = &volume.downward_api {
            let items = source.items.as_deref().unwrap_or_default();
            self.downward(pod, items, source.default_mode, &mut payload)?;
            return Ok(Some(("kubernetes.io~downward-api", payload, None)));
        }
        let Some(projected) = &volume.projected else {
            return Ok(None);
        };
        let default_mode = projected.default_mode;
        for source in projected.sources.iter().flatten() {
            if let Some(source) = &source.config_map {
                let optional = source.optional == Some(true);
                if let Some(data) = self.config_map(namespace, &source.name, optional).await? {
                    select(
                        "configmap",
                        data,
                        source.items.as_ref(),
                        default_mode,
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
                        default_mode,
                        optional,
                        &mut payload,
                    )?;
                }
            } else if let Some(source) = &source.downward_api {
                let items = source.items.as_deref().unwrap_or_default();
                self.downward(pod, items, default_mode, &mut payload)?;
            } else if let Some(source) = &source.service_account_token {
                let (token, refresh_in) = self.token(pod, source).await?;
                refresh = Some(refresh.map_or(refresh_in, |r| r.min(refresh_in)));
                payload.insert(
                    source.path.clone(),
                    FileProjection {
                        data: token.into_bytes(),
                        mode: mode_of(None, default_mode),
                        fs_user: None,
                    },
                );
            } else {
                return Err(VolumeError::Unsupported);
            }
        }
        Ok(Some(("kubernetes.io~projected", payload, refresh)))
    }

    /// Makes every volume of the pod ready, and current where its content comes from
    /// the API.
    pub(crate) async fn set_up(&self, pod: &Pod) -> Result<PodVolumes, (String, VolumeError)> {
        let mut volumes = PodVolumes::default();
        for volume in pod.spec.iter().flat_map(|s| s.volumes.iter().flatten()) {
            let mounted = self
                .set_up_volume(pod, volume, &mut volumes.refresh_in)
                .await
                .map_err(|e| (volume.name.clone(), e))?;
            volumes.by_name.insert(volume.name.clone(), mounted);
        }
        Ok(volumes)
    }

    async fn set_up_volume(
        &self,
        pod: &Pod,
        volume: &Volume,
        refresh_in: &mut Option<Duration>,
    ) -> Result<MountedVolume, VolumeError> {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let fs_group = pod
            .spec
            .as_ref()
            .and_then(|s| s.security_context.as_ref())
            .and_then(|c| c.fs_group)
            .and_then(|g| u32::try_from(g).ok());
        let volumes_dir = pod_dir(&self.root_dir, uid).join("volumes");

        if let Some(source) = &volume.host_path {
            check_host_path(&source.path, source.type_.as_deref().unwrap_or_default())?;
            return Ok(MountedVolume {
                path: PathBuf::from(&source.path),
                read_only: false,
            });
        }
        if let Some(source) = &volume.empty_dir {
            let path = volumes_dir
                .join("kubernetes.io~empty-dir")
                .join(&volume.name);
            if !path.is_dir() {
                std::fs::create_dir_all(&path).map_err(io_error("creating emptyDir"))?;
                let in_memory = source.medium.as_deref() == Some("Memory");
                if in_memory && sys::is_root() {
                    let size = source
                        .size_limit
                        .as_ref()
                        .and_then(|q| q.0.parse::<Quantity>().ok())
                        .and_then(|q| u64::try_from(q.value()).ok())
                        .filter(|size| *size > 0);
                    sys::mount_tmpfs(&path, size).map_err(io_error("mounting tmpfs"))?;
                }
                std::fs::set_permissions(&path, PermissionsExt::from_mode(0o777))
                    .map_err(io_error("opening emptyDir to all users"))?;
                if let Some(gid) = fs_group {
                    sys::set_group_ownership(&path, gid, false)
                        .map_err(io_error("applying fsGroup"))?;
                }
            }
            return Ok(MountedVolume {
                path,
                read_only: false,
            });
        }
        let Some((kind, payload, refresh)) = self.payload(pod, volume).await? else {
            return Err(VolumeError::Unsupported);
        };
        if let Some(seconds) = refresh {
            let wait = Duration::from_secs(seconds.unsigned_abs());
            *refresh_in = Some(refresh_in.map_or(wait, |r| r.min(wait)));
        }
        let path = volumes_dir.join(kind).join(&volume.name);
        if !path.is_dir() {
            std::fs::create_dir_all(&path).map_err(io_error("creating volume directory"))?;
            // Secrets and tokens stay off the disk wherever the agent can mount.
            if sys::is_root() {
                sys::mount_tmpfs(&path, None).map_err(io_error("mounting tmpfs"))?;
            }
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755))
                .map_err(io_error("setting volume directory mode"))?;
        }
        let set_group = |written: &Path| match fs_group {
            Some(gid) => sys::set_group_ownership(written, gid, true)
                .and_then(|()| sys::set_group_ownership(&path, gid, true)),
            None => Ok(()),
        };
        AtomicWriter::new(&path)?.write(&payload, Some(&set_group))?;
        Ok(MountedVolume {
            path,
            read_only: true,
        })
    }

    /// The mounts that bring the pod's volumes into `container`. A mount with a sub path
    /// goes through a bind mount of exactly the directory or file the sub path resolved
    /// to inside the volume.
    pub(crate) fn container_mounts(
        &self,
        pod: &Pod,
        container: &Container,
        env: &[(String, String)],
        volumes: &PodVolumes,
    ) -> Result<Vec<v1::Mount>, VolumeError> {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let mut mounts = Vec::new();
        for (index, mount) in container.volume_mounts.iter().flatten().enumerate() {
            let volume =
                volumes
                    .by_name
                    .get(&mount.name)
                    .ok_or_else(|| VolumeError::NotMounted {
                        volume: mount.name.clone(),
                        container: container.name.clone(),
                    })?;
            let sub_path = match (&mount.sub_path, &mount.sub_path_expr) {
                (Some(path), _) if !path.is_empty() => path.clone(),
                (_, Some(expression)) if !expression.is_empty() => expand(expression, &|name| {
                    env.iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone())
                }),
                _ => String::new(),
            };
            let host_path = if sub_path.is_empty() {
                volume.path.clone()
            } else {
                let target = pod_dir(&self.root_dir, uid)
                    .join("volume-subpaths")
                    .join(&mount.name)
                    .join(&container.name)
                    .join(index.to_string());
                bind_sub_path(&volume.path, Path::new(&sub_path), &target)?;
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
                recursive_read_only: read_only
                    && mount.recursive_read_only.as_deref() == Some("Enabled"),
                ..v1::Mount::default()
            });
        }
        Ok(mounts)
    }

    /// Removes the pod's directory with all its volumes. Everything mounted below it is
    /// unmounted first; if that fails nothing is deleted, because a delete would reach
    /// through the mount.
    pub(crate) fn tear_down(&self, pod_uid: &str) -> std::io::Result<()> {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| key.0 != pod_uid);
        let dir = pod_dir(&self.root_dir, pod_uid);
        if !dir.exists() {
            return Ok(());
        }
        sys::unmount_below(&dir)?;
        std::fs::remove_dir_all(dir)
    }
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
        "Socket" | "CharDevice" | "BlockDevice" if metadata.is_err() => Err(mismatch("present")),
        _ => Ok(()),
    }
}

/// Bind-mounts what `sub_path` resolves to inside `volume` at `target`.
fn bind_sub_path(volume: &Path, sub_path: &Path, target: &Path) -> Result<(), VolumeError> {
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
        if target.exists() {
            sys::unmount_below(target)?;
        } else if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let want_dir = sys::is_directory(&opened)?;
        if target.is_dir() != want_dir || !target.exists() {
            if target.is_dir() {
                std::fs::remove_dir(target)?;
            } else if target.exists() {
                std::fs::remove_file(target)?;
            }
            if want_dir {
                std::fs::create_dir(target)?;
            } else {
                std::fs::write(target, b"")?;
            }
        }
        sys::bind_mount(&opened, target)
    };
    prepare().map_err(io_error(format!(
        "mounting sub path {}",
        sub_path.display()
    )))
}

#[cfg(test)]
mod tests;
