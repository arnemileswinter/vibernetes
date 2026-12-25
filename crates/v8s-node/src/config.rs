use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::eviction::EvictionConfig;
use crate::resource_managers::Policies;
use crate::swap::SwapBehavior;

/// The Kubernetes version whose node behaviour the agent implements, reported as the node's
/// kubelet version.
pub const KUBERNETES_VERSION: &str = "v1.38.0";

/// Resources withheld from pods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reserved {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub ephemeral_storage_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    pub key: String,
    pub value: String,
    pub effect: String,
}

/// Everything the agent is told about its node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub node_name: String,
    pub hostname: String,
    /// Reported as the node's internal addresses, the first one being the primary.
    pub node_ips: Vec<IpAddr>,
    /// The kubelet directory: `pods/<uid>` with volumes and managed files, `plugins` and
    /// `plugins_registry`. Its layout and its default path are what CSI drivers and their
    /// manifests expect of a node. Shares its filesystem with emptyDir volumes.
    pub root_dir: PathBuf,
    /// Where the runtime writes container logs, one directory per pod.
    pub pod_logs_dir: PathBuf,
    pub cluster_dns: Vec<IpAddr>,
    pub cluster_domain: String,
    /// The node's resolver configuration, inherited by pods with the `Default` DNS policy.
    pub resolv_conf: PathBuf,
    /// What is wrong with the node's resolver configuration, if anything; said in the
    /// node's Ready condition.
    pub resolver_warning: Option<String>,
    pub max_pods: u32,
    pub system_reserved: Reserved,
    pub kube_reserved: Reserved,
    /// What hard thresholds keep free is subtracted from allocatable like a reservation.
    pub eviction: EvictionConfig,
    /// Labels set on the node in addition to the well-known ones.
    pub node_labels: BTreeMap<String, String>,
    pub register_with_taints: Vec<Taint>,
    /// Port of the kubelet API, announced in the node status.
    pub kubelet_port: i32,
    /// Mount point of the cgroup v2 hierarchy.
    pub cgroup_root: PathBuf,
    /// Process limit of each pod; unlimited when unset.
    pub pod_pids_limit: Option<i64>,
    /// Sysctl name patterns pods may set although they are not in the safe set.
    pub allowed_unsafe_sysctls: Vec<String>,
    /// Containers that name no seccomp profile run under the runtime's default profile;
    /// `false` leaves them unconfined.
    pub seccomp_default: bool,
    /// How many stopped instances of each container of a living pod stay in the runtime;
    /// unbounded when unset.
    pub max_dead_containers_per_container: Option<u32>,
    /// How many stopped containers stay in the runtime in total; unbounded when unset.
    pub max_dead_containers: Option<u32>,
    /// Unused images are removed once the image filesystem is fuller than the high
    /// percentage, until it is down to the low one.
    pub image_gc_high_percent: u8,
    pub image_gc_low_percent: u8,
    /// An image is not removed before it has been on the node for this long.
    pub image_minimum_gc_age: Duration,
    /// An image unused for this long is removed whatever the disk usage; never when unset.
    pub image_maximum_gc_age: Option<Duration>,
    /// A container log is rotated once it is this large.
    pub container_log_max_size_bytes: u64,
    /// How many files a container's log may take, the current one included; at least 2.
    pub container_log_max_files: u32,
    /// How long a shutdown of the machine waits for the pods to stop; the last part of
    /// it belongs to the critical pods.
    pub shutdown_grace_period: Duration,
    pub shutdown_grace_period_critical_pods: Duration,
    /// Whether the node refuses to start on a machine with swap on. Without it, swap
    /// that is on is kept from the pods unless `swap_behavior` shares it.
    pub fail_swap_on: bool,
    /// What pods get of the swap of a machine the node does start on.
    pub swap_behavior: SwapBehavior,
    /// The directory of static pod manifests; no static pods when unset.
    pub pod_manifest_path: Option<PathBuf>,
    /// One image is pulled at a time; otherwise as many as `max_parallel_image_pulls`
    /// allows, any number when that is unset.
    pub serialize_image_pulls: bool,
    pub max_parallel_image_pulls: Option<u32>,
    /// The configuration of the image credential providers, a file or a directory of
    /// files, and the directory their programs are in; none when unset.
    pub image_credential_provider_config: Option<PathBuf>,
    pub image_credential_provider_bin_dir: Option<PathBuf>,
    /// Whether the kubelet API serves the files of `/var/log` under `/logs/`.
    pub enable_system_log_handler: bool,
    /// Where on the machine containers get their CPUs, memory and devices from.
    pub resource_managers: Policies,
}

impl Config {
    /// The configuration of a node with upstream's defaults.
    #[must_use]
    pub fn new(node_name: &str, node_ips: Vec<IpAddr>) -> Self {
        Self {
            node_name: node_name.to_owned(),
            hostname: node_name.to_owned(),
            node_ips,
            root_dir: PathBuf::from("/var/lib/kubelet"),
            pod_logs_dir: PathBuf::from("/var/log/pods"),
            cluster_dns: Vec::new(),
            cluster_domain: "cluster.local".to_owned(),
            resolv_conf: PathBuf::from("/etc/resolv.conf"),
            resolver_warning: None,
            max_pods: 110,
            system_reserved: Reserved::default(),
            kube_reserved: Reserved::default(),
            eviction: EvictionConfig::default(),
            node_labels: BTreeMap::new(),
            register_with_taints: Vec::new(),
            kubelet_port: 10250,
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            pod_pids_limit: None,
            allowed_unsafe_sysctls: Vec::new(),
            seccomp_default: true,
            max_dead_containers_per_container: Some(1),
            max_dead_containers: None,
            image_gc_high_percent: 85,
            image_gc_low_percent: 80,
            image_minimum_gc_age: Duration::from_secs(120),
            image_maximum_gc_age: None,
            container_log_max_size_bytes: 10 * 1024 * 1024,
            container_log_max_files: 5,
            shutdown_grace_period: Duration::from_secs(30),
            shutdown_grace_period_critical_pods: Duration::from_secs(10),
            fail_swap_on: false,
            swap_behavior: SwapBehavior::NoSwap,
            pod_manifest_path: None,
            serialize_image_pulls: true,
            max_parallel_image_pulls: None,
            image_credential_provider_config: None,
            image_credential_provider_bin_dir: None,
            enable_system_log_handler: false,
            resource_managers: Policies::default(),
        }
    }
}
