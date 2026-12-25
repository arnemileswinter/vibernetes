//! The CRI configuration of a pod's sandbox and containers.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};

use super::expansion::{Room, TooLong, expand};
use super::image::PresentImage;
use super::resources::{container_resources, pod_cgroup_parent, sandbox_resources};
use super::runtime_pod::{
    CONTAINER_NAME_LABEL, HASH_ANNOTATION, POD_NAME_LABEL, POD_NAMESPACE_LABEL, POD_UID_LABEL,
    RESTART_COUNT_ANNOTATION, TERMINATION_GRACE_ANNOTATION, TERMINATION_MESSAGE_PATH_ANNOTATION,
    TERMINATION_MESSAGE_POLICY_ANNOTATION, container_hash, is_pod_uid, name, namespace, uid,
};
use super::security::{
    SecurityError, container_security_context, sandbox_security_context, sandbox_sysctls,
};
use super::stop_signal;
use crate::cri::v1;
use crate::volume::selinux::SeLinux;

pub(crate) const DEFAULT_TERMINATION_MESSAGE_PATH: &str = "/dev/termination-log";
const HOSTS_PATH: &str = "/etc/hosts";

#[derive(Debug, thiserror::Error)]
pub(crate) enum GenerateError {
    #[error("{0}")]
    Security(#[from] SecurityError),
    #[error("invalid stop signal {0:?}")]
    StopSignal(String),
    #[error("the command is too long: {0}")]
    TooLong(#[from] TooLong),
}

/// Where the logs of the pod's containers go: `<logs>/<namespace>_<name>_<uid>`.
pub(crate) fn pod_log_dir(logs: &Path, pod: &Pod) -> PathBuf {
    logs.join(format!("{}_{}_{}", namespace(pod), name(pod), uid(pod)))
}

/// The agent's directory for the pod `uid`; none for what is no uid.
pub(crate) fn pod_dir(root: &Path, uid: &str) -> io::Result<PathBuf> {
    if !is_pod_uid(uid) {
        let error = format!("{uid:?} is not the uid of a pod");
        return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
    }
    Ok(root.join("pods").join(uid))
}

/// What the node makes in the directory of a pod.
const POD_ENTRIES: [&str; 7] = [
    "containers",
    "etc-hosts",
    "userns",
    "userns.tmp",
    "volume-subpaths",
    "volumeDevices",
    "volumes",
];

/// Whether `dir` holds something and nothing but what the node makes for a pod.
pub(crate) fn is_pod_dir(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut entries = entries.peekable();
    entries.peek().is_some()
        && entries.all(|entry| {
            let name = entry.map(|entry| entry.file_name());
            name.is_ok_and(|name| POD_ENTRIES.iter().any(|known| name == *known))
        })
}

fn protocol(name: Option<&str>) -> v1::Protocol {
    match name {
        Some("UDP") => v1::Protocol::Udp,
        Some("SCTP") => v1::Protocol::Sctp,
        _ => v1::Protocol::Tcp,
    }
}

fn pod_labels(pod: &Pod) -> HashMap<String, String> {
    HashMap::from([
        (POD_NAME_LABEL.to_owned(), name(pod).to_owned()),
        (POD_NAMESPACE_LABEL.to_owned(), namespace(pod).to_owned()),
        (POD_UID_LABEL.to_owned(), uid(pod).to_owned()),
    ])
}

pub(crate) struct SandboxInputs<'a> {
    pub pod: &'a Pod,
    pub attempt: u32,
    pub dns: v1::DnsConfig,
    pub hostname: String,
    pub logs_dir: &'a Path,
    /// The groups the pod's volumes ask for.
    pub volume_groups: Vec<i64>,
}

pub(crate) fn sandbox_config(
    inputs: SandboxInputs<'_>,
) -> Result<v1::PodSandboxConfig, GenerateError> {
    let pod = inputs.pod;
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let mut labels: HashMap<String, String> = pod
        .metadata
        .labels
        .iter()
        .flatten()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    labels.extend(pod_labels(pod));
    let port_mappings = spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .flat_map(|c| c.ports.iter().flatten())
        .map(|port| v1::PortMapping {
            protocol: protocol(port.protocol.as_deref()).into(),
            container_port: port.container_port,
            host_port: port.host_port.unwrap_or(0),
            host_ip: port.host_ip.clone().unwrap_or_default(),
        })
        .collect();
    let mut security_context = sandbox_security_context(pod)?;
    security_context
        .supplemental_groups
        .extend(inputs.volume_groups);
    let (overhead, resources) = sandbox_resources(pod);
    // The runtime's systemd driver takes the slice by name and derives its place in the
    // hierarchy from the name itself.
    let parent = pod_cgroup_parent(pod);
    let cgroup_parent = parent.rsplit('/').next().unwrap_or_default().to_owned();
    Ok(v1::PodSandboxConfig {
        metadata: Some(v1::PodSandboxMetadata {
            name: name(pod).to_owned(),
            uid: uid(pod).to_owned(),
            namespace: namespace(pod).to_owned(),
            attempt: inputs.attempt,
        }),
        hostname: inputs.hostname,
        log_directory: pod_log_dir(inputs.logs_dir, pod)
            .to_string_lossy()
            .into_owned(),
        dns_config: Some(inputs.dns),
        port_mappings,
        labels,
        annotations: pod
            .metadata
            .annotations
            .iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        linux: Some(v1::LinuxPodSandboxConfig {
            cgroup_parent,
            security_context: Some(security_context),
            sysctls: sandbox_sysctls(pod),
            overhead,
            resources,
        }),
        ..v1::PodSandboxConfig::default()
    })
}

/// The grace period a pod's containers get to stop: the one of its deletion when it is
/// being deleted, else the one of its spec.
pub(crate) fn termination_grace_seconds(pod: &Pod) -> i64 {
    pod.metadata
        .deletion_grace_period_seconds
        .or_else(|| {
            pod.spec
                .as_ref()
                .and_then(|s| s.termination_grace_period_seconds)
        })
        .unwrap_or(30)
}

pub(crate) struct ContainerInputs<'a> {
    pub pod: &'a Pod,
    pub container: &'a Container,
    pub image: &'a PresentImage,
    pub env: Vec<(String, String)>,
    pub restart_count: u32,
    /// The mounts of the pod's volumes into this container.
    pub volume_mounts: Vec<v1::Mount>,
    /// The groups the pod's volumes ask for.
    pub volume_groups: Vec<i64>,
    /// The block volumes of the pod this container uses as devices.
    pub devices: Vec<v1::Device>,
    /// The CDI devices its resource claims and device plugins give this container.
    pub cdi_devices: Vec<String>,
    /// What device plugins want the runtime to see on this container.
    pub annotations: Vec<(String, String)>,
    /// The pod's hosts file, when the agent manages one.
    pub hosts_file: Option<&'a Path>,
    /// The host file the container's termination message is written to.
    pub termination_log: Option<&'a Path>,
    pub node_memory_bytes: i64,
    /// The swap the node shares among its pods.
    pub shared_swap_bytes: u64,
    /// The huge page sizes of the node in bytes.
    pub huge_page_sizes: &'a [u64],
    /// Containers that name no seccomp profile get the runtime's default one.
    pub seccomp_default: bool,
    /// The container whose process namespace an ephemeral container joins.
    pub target_id: Option<&'a str>,
}

fn mounts(inputs: &ContainerInputs<'_>) -> Vec<v1::Mount> {
    let container = inputs.container;
    let mut mounts = inputs.volume_mounts.clone();
    let selinux_relabel = SeLinux::host().is_enabled();
    let mounts_hosts = mounts.iter().any(|m| m.container_path == HOSTS_PATH);
    if let Some(hosts) = inputs.hosts_file
        && !mounts_hosts
    {
        mounts.push(v1::Mount {
            container_path: HOSTS_PATH.to_owned(),
            host_path: hosts.to_string_lossy().into_owned(),
            selinux_relabel,
            ..v1::Mount::default()
        });
    }
    if let Some(log) = inputs.termination_log {
        mounts.push(v1::Mount {
            container_path: termination_message_path(container).to_owned(),
            host_path: log.to_string_lossy().into_owned(),
            selinux_relabel,
            ..v1::Mount::default()
        });
    }
    mounts
}

pub(crate) fn termination_message_path(container: &Container) -> &str {
    container
        .termination_message_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_TERMINATION_MESSAGE_PATH)
}

fn container_stop_signal(container: &Container) -> Result<i32, GenerateError> {
    let Some(name) = container
        .lifecycle
        .as_ref()
        .and_then(|l| l.stop_signal.as_deref())
    else {
        return Ok(v1::Signal::RuntimeDefault.into());
    };
    stop_signal::to_runtime(name)
        .map(Into::into)
        .ok_or_else(|| GenerateError::StopSignal(name.to_owned()))
}

pub(crate) fn container_config(
    inputs: ContainerInputs<'_>,
) -> Result<v1::ContainerConfig, GenerateError> {
    let (pod, container) = (inputs.pod, inputs.container);
    // The first of a name counts: a plugin's variables come last.
    let env = inputs.env.iter().rev();
    let env: HashMap<&str, &String> = env.map(|(name, value)| (name.as_str(), value)).collect();
    let lookup = |name: &str| env.get(name).copied().cloned();
    let mut room = Room::new();
    let mut expand_all = |values: Option<&Vec<String>>| -> Result<Vec<String>, TooLong> {
        let values = values.into_iter().flatten();
        values
            .map(|value| expand(value, &mut room, &lookup))
            .collect()
    };
    let mut labels = pod_labels(pod);
    labels.insert(CONTAINER_NAME_LABEL.to_owned(), container.name.clone());
    let mut annotations = HashMap::from([
        (
            HASH_ANNOTATION.to_owned(),
            format!("{:x}", container_hash(container)),
        ),
        (
            RESTART_COUNT_ANNOTATION.to_owned(),
            inputs.restart_count.to_string(),
        ),
        (
            TERMINATION_MESSAGE_PATH_ANNOTATION.to_owned(),
            termination_message_path(container).to_owned(),
        ),
        (
            TERMINATION_MESSAGE_POLICY_ANNOTATION.to_owned(),
            container
                .termination_message_policy
                .clone()
                .unwrap_or_else(|| "File".to_owned()),
        ),
        (
            TERMINATION_GRACE_ANNOTATION.to_owned(),
            termination_grace_seconds(pod).to_string(),
        ),
    ]);
    // The agent's own annotations win over a plugin's of the same name.
    for (key, value) in &inputs.annotations {
        annotations
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
    let mut security_context = container_security_context(
        pod,
        container,
        inputs.image.uid,
        &inputs.image.username,
        inputs.target_id,
        inputs.seccomp_default,
    )?;
    security_context
        .supplemental_groups
        .extend(&inputs.volume_groups);
    Ok(v1::ContainerConfig {
        metadata: Some(v1::ContainerMetadata {
            name: container.name.clone(),
            attempt: inputs.restart_count,
        }),
        image: Some(v1::ImageSpec {
            image: inputs.image.reference.clone(),
            user_specified_image: container.image.clone().unwrap_or_default(),
            ..v1::ImageSpec::default()
        }),
        command: expand_all(container.command.as_ref())?,
        args: expand_all(container.args.as_ref())?,
        working_dir: container.working_dir.clone().unwrap_or_default(),
        mounts: mounts(&inputs),
        devices: inputs.devices.clone(),
        cdi_devices: inputs
            .cdi_devices
            .iter()
            .map(|name| v1::CdiDevice { name: name.clone() })
            .collect(),
        labels,
        annotations,
        log_path: format!("{}/{}.log", container.name, inputs.restart_count),
        stdin: container.stdin == Some(true),
        stdin_once: container.stdin_once == Some(true),
        tty: container.tty == Some(true),
        linux: Some(v1::LinuxContainerConfig {
            resources: Some(container_resources(
                pod,
                container,
                inputs.node_memory_bytes,
                inputs.shared_swap_bytes,
                inputs.huge_page_sizes,
            )),
            security_context: Some(security_context),
        }),
        stop_signal: container_stop_signal(container)?,
        envs: inputs
            .env
            .into_iter()
            .map(|(key, value)| v1::KeyValue {
                key,
                value: value.into_bytes(),
            })
            .collect(),
        ..v1::ContainerConfig::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_of_a_pod_is_told_from_others() {
        let base = std::env::temp_dir().join(format!("v8s-pod-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(!is_pod_dir(&base));
        std::fs::create_dir_all(&base).unwrap();
        assert!(!is_pod_dir(&base));
        std::fs::create_dir(base.join("volumes")).unwrap();
        std::fs::write(base.join("etc-hosts"), "").unwrap();
        assert!(is_pod_dir(&base));
        std::fs::write(base.join(".profile"), "").unwrap();
        assert!(!is_pod_dir(&base));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_pod_has_its_directory_among_those_of_pods_or_none() {
        let root = Path::new("/state");
        let longest = "a".repeat(63);
        for uid in [
            "6c1a4e95-6bb6-11e6-bc26-28d2444e470d",
            "A1",
            longest.as_str(),
        ] {
            assert_eq!(pod_dir(root, uid).unwrap(), root.join("pods").join(uid));
        }
        let too_long = "a".repeat(64);
        for uid in [
            "",
            ".",
            "..",
            "x/system",
            "/etc",
            "a_b",
            "a.b",
            "é",
            too_long.as_str(),
        ] {
            pod_dir(root, uid).unwrap_err();
        }
    }
}
