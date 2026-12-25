//! The environment of a container: service variables, `envFrom` sources and `env` entries
//! with their references resolved and `$(VAR)` expanded.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use k8s_openapi::api::core::v1::{ConfigMap, Container, Pod, Secret, Service};
use v8s_api::client::{Client, ListOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::status::Status;

use self::file::EnvFileError;
use super::downward::{
    DownwardError, FieldContext, container_named, default_limits, field_value, resource_value,
};
use super::expansion::{Room, TooLong, expand};
use super::runtime_pod::namespace;
use crate::api::{CONFIGMAPS, SECRETS, SERVICES};
use crate::node::Allocatable;
use crate::sys;
use crate::volume::PodVolumes;

mod file;

#[derive(Debug, thiserror::Error)]
pub(crate) enum EnvError {
    #[error("{0}")]
    Api(#[from] Status),
    #[error("{0}")]
    Downward(#[from] DownwardError),
    #[error("the environment is too large: {0}")]
    TooLong(#[from] TooLong),
    #[error("couldn't find key {key} in {kind} {namespace}/{name}")]
    MissingKey {
        kind: &'static str,
        namespace: String,
        name: String,
        key: String,
    },
    #[error("cannot find the volume {0:?} referenced by FileKeyRef")]
    FileVolume(String),
    #[error("couldn't parse env file")]
    FileUnreadable,
    #[error("couldn't parse env file: {0}")]
    FileSyntax(#[from] EnvFileError),
    #[error("environment variable key {key:?} not found in file {path:?}")]
    FileKey { key: String, path: String },
    #[error("decoding {kind} {name}: {source}")]
    Decode {
        kind: &'static str,
        name: String,
        source: serde_json::Error,
    },
}

pub(crate) struct EnvContext<'a> {
    pub client: &'a dyn Client,
    pub pod: &'a Pod,
    pub pod_ips: &'a [String],
    pub host_ips: &'a [IpAddr],
    pub allocatable: &'a Allocatable,
    pub volumes: &'a PodVolumes,
}

fn is_init_container(pod: &Pod, name: &str) -> bool {
    let init = pod.spec.as_ref().and_then(|s| s.init_containers.as_ref());
    init.into_iter().flatten().any(|c| c.name == name)
}

fn env_name(name: &str) -> String {
    name.replace('-', "_").to_uppercase()
}

fn has_cluster_ip(service: &Service) -> Option<&str> {
    service
        .spec
        .as_ref()
        .and_then(|s| s.cluster_ip.as_deref())
        .filter(|ip| !ip.is_empty() && *ip != "None")
}

/// The variables that announce `service`.
fn service_variables(service: &Service, out: &mut BTreeMap<String, String>) {
    let Some(ip) = has_cluster_ip(service) else {
        return;
    };
    let prefix = env_name(service.metadata.name.as_deref().unwrap_or_default());
    let ports = service
        .spec
        .as_ref()
        .and_then(|s| s.ports.as_deref())
        .unwrap_or_default();
    let Some(first) = ports.first() else { return };
    out.insert(format!("{prefix}_SERVICE_HOST"), ip.to_owned());
    out.insert(format!("{prefix}_SERVICE_PORT"), first.port.to_string());
    let host = if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip.to_owned()
    };
    for (index, port) in ports.iter().enumerate() {
        if let Some(name) = port.name.as_deref().filter(|n| !n.is_empty()) {
            out.insert(
                format!("{prefix}_SERVICE_PORT_{}", env_name(name)),
                port.port.to_string(),
            );
        }
        let protocol = port
            .protocol
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or("TCP");
        let lower = protocol.to_lowercase();
        let url = format!("{lower}://{host}:{}", port.port);
        if index == 0 {
            out.insert(format!("{prefix}_PORT"), url.clone());
        }
        let port_prefix = format!("{prefix}_PORT_{}_{}", port.port, protocol.to_uppercase());
        out.insert(port_prefix.clone(), url);
        out.insert(format!("{port_prefix}_PROTO"), lower);
        out.insert(format!("{port_prefix}_PORT"), port.port.to_string());
        out.insert(format!("{port_prefix}_ADDR"), ip.to_owned());
    }
}

/// Service variables for a pod in `namespace`: the API server's service always, the
/// namespace's services when the pod has service links enabled.
async fn service_env(
    client: &dyn Client,
    pod_namespace: &str,
    links: bool,
) -> Result<BTreeMap<String, String>, EnvError> {
    let mut env = BTreeMap::new();
    let decode = |object: &v8s_api::client::Object| {
        object
            .decode::<Service>()
            .map_err(|source| EnvError::Decode {
                kind: "Service",
                name: object.meta.name.to_string(),
                source,
            })
    };
    if !(links && pod_namespace == "default") {
        let target = ResourceScope::namespaced(SERVICES, "default").object("kubernetes");
        match client.get(&target).await {
            Ok(object) => service_variables(&decode(&object)?, &mut env),
            Err(status) if status.is_not_found() => {}
            Err(status) => return Err(status.into()),
        }
    }
    if links {
        let scope = ResourceScope::namespaced(SERVICES, pod_namespace);
        let mut options = ListOptions::default();
        loop {
            let page = client.list(&scope, &options).await?;
            for object in &page.items {
                service_variables(&decode(object)?, &mut env);
            }
            match page.continue_token {
                Some(token) if !token.is_empty() => options.continue_token = Some(token),
                _ => break,
            }
        }
    }
    Ok(env)
}

/// Reads config maps and secrets of the pod's namespace, each at most once.
struct Sources<'a> {
    client: &'a dyn Client,
    namespace: &'a str,
    config_maps: BTreeMap<String, Option<BTreeMap<String, String>>>,
    secrets: BTreeMap<String, Option<BTreeMap<String, String>>>,
}

impl Sources<'_> {
    /// `None` when the object does not exist and is optional.
    async fn config_map(
        &mut self,
        name: &str,
        optional: bool,
    ) -> Result<Option<&BTreeMap<String, String>>, EnvError> {
        if !self.config_maps.contains_key(name) {
            let target = ResourceScope::namespaced(CONFIGMAPS, self.namespace).object(name);
            let data = match self.client.get(&target).await {
                Ok(object) => {
                    let config_map: ConfigMap =
                        object.decode().map_err(|source| EnvError::Decode {
                            kind: "ConfigMap",
                            name: name.to_owned(),
                            source,
                        })?;
                    Some(config_map.data.unwrap_or_default())
                }
                Err(status) if status.is_not_found() && optional => return Ok(None),
                Err(status) => return Err(status.into()),
            };
            self.config_maps.insert(name.to_owned(), data);
        }
        Ok(self.config_maps.get(name).and_then(Option::as_ref))
    }

    async fn secret(
        &mut self,
        name: &str,
        optional: bool,
    ) -> Result<Option<&BTreeMap<String, String>>, EnvError> {
        if !self.secrets.contains_key(name) {
            let target = ResourceScope::namespaced(SECRETS, self.namespace).object(name);
            let data = match self.client.get(&target).await {
                Ok(object) => {
                    let secret: Secret = object.decode().map_err(|source| EnvError::Decode {
                        kind: "Secret",
                        name: name.to_owned(),
                        source,
                    })?;
                    Some(
                        secret
                            .data
                            .unwrap_or_default()
                            .into_iter()
                            .map(|(k, v)| (k, String::from_utf8_lossy(&v.0).into_owned()))
                            .collect(),
                    )
                }
                Err(status) if status.is_not_found() && optional => return Ok(None),
                Err(status) => return Err(status.into()),
            };
            self.secrets.insert(name.to_owned(), data);
        }
        Ok(self.secrets.get(name).and_then(Option::as_ref))
    }
}

/// The environment of `container`, sorted by name.
pub(crate) async fn resolve(
    context: &EnvContext<'_>,
    container: &Container,
) -> Result<Vec<(String, String)>, EnvError> {
    let pod = context.pod;
    let pod_namespace = namespace(pod);
    let links = pod.spec.as_ref().and_then(|s| s.enable_service_links) != Some(false);
    let services = match service_env(context.client, pod_namespace, links).await {
        Ok(services) => services,
        // A static pod runs without an API server, and then without service variables.
        Err(_) if super::static_pods::is_static(pod) => BTreeMap::new(),
        Err(error) => return Err(error),
    };
    let mut sources = Sources {
        client: context.client,
        namespace: pod_namespace,
        config_maps: BTreeMap::new(),
        secrets: BTreeMap::new(),
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let mut room = Room::new();

    for from in container.env_from.iter().flatten() {
        let prefix = from.prefix.as_deref().unwrap_or_default();
        let data = if let Some(reference) = &from.config_map_ref {
            sources
                .config_map(&reference.name, reference.optional == Some(true))
                .await?
        } else if let Some(reference) = &from.secret_ref {
            sources
                .secret(&reference.name, reference.optional == Some(true))
                .await?
        } else {
            None
        };
        for (key, value) in data.into_iter().flatten() {
            room.take(prefix.len() + key.len() + value.len())?;
            env.insert(format!("{prefix}{key}"), value.clone());
        }
    }

    let fields = FieldContext {
        pod,
        pod_ips: context.pod_ips,
        host_ips: context.host_ips,
    };
    let defaults = default_limits(pod, context.allocatable)?;
    for var in container.env.iter().flatten() {
        let mut value = var.value.clone().unwrap_or_default();
        let is_reference = value.is_empty();
        if !value.is_empty() {
            value = expand(&value, &mut room, &|name| {
                env.get(name).or_else(|| services.get(name)).cloned()
            })?;
        } else if let Some(from) = &var.value_from {
            let missing = |kind, name: &str, key: &str| EnvError::MissingKey {
                kind,
                namespace: pod_namespace.to_owned(),
                name: name.to_owned(),
                key: key.to_owned(),
            };
            if let Some(field) = &from.field_ref {
                value = field_value(&field.field_path, &fields)?;
            } else if let Some(resource) = &from.resource_field_ref {
                let (of, defaults) = match resource.container_name.as_deref() {
                    None | Some("") => (container, defaults),
                    // As in Kubernetes, a limit an init container named here does not
                    // set is zero.
                    Some(name) if is_init_container(pod, name) => {
                        (container_named(pod, name)?, Allocatable::default())
                    }
                    Some(name) => (container_named(pod, name)?, defaults),
                };
                value = resource_value(resource, of, &defaults)?;
            } else if let Some(reference) = &from.config_map_key_ref {
                let optional = reference.optional == Some(true);
                let Some(data) = sources.config_map(&reference.name, optional).await? else {
                    continue;
                };
                match data.get(&reference.key) {
                    Some(found) => value.clone_from(found),
                    None if optional => continue,
                    None => return Err(missing("ConfigMap", &reference.name, &reference.key)),
                }
            } else if let Some(reference) = &from.secret_key_ref {
                let optional = reference.optional == Some(true);
                let Some(data) = sources.secret(&reference.name, optional).await? else {
                    continue;
                };
                match data.get(&reference.key) {
                    Some(found) => value.clone_from(found),
                    None if optional => continue,
                    None => return Err(missing("Secret", &reference.name, &reference.key)),
                }
            } else if let Some(reference) = &from.file_key_ref {
                let optional = reference.optional == Some(true);
                let volume = context
                    .volumes
                    .by_name
                    .get(&reference.volume_name)
                    .ok_or_else(|| EnvError::FileVolume(reference.volume_name.clone()))?;
                let (root, file) = (volume.path.clone(), PathBuf::from(&reference.path));
                let read = tokio::task::spawn_blocking(move || sys::read_beneath(&root, &file))
                    .await
                    .unwrap_or_else(|error| Err(std::io::Error::other(error)));
                let content = match read {
                    Ok(content) => String::from_utf8_lossy(&content).into_owned(),
                    Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => {
                        continue;
                    }
                    Err(_) => return Err(EnvError::FileUnreadable),
                };
                match file::lookup(&content, &reference.key)? {
                    Some(found) => value = found,
                    None if optional => continue,
                    None => {
                        return Err(EnvError::FileKey {
                            key: reference.key.clone(),
                            path: volume.path.join(&reference.path).display().to_string(),
                        });
                    }
                }
            }
        }
        if is_reference {
            room.take(value.len())?;
        }
        env.insert(var.name.clone(), value);
    }

    for (name, value) in services {
        env.entry(name).or_insert(value);
    }
    Ok(env.into_iter().collect())
}

#[cfg(test)]
mod tests;
