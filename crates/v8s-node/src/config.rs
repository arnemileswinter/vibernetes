use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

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
    pub max_pods: u32,
    pub system_reserved: Reserved,
    pub kube_reserved: Reserved,
    /// Memory kept free by eviction; subtracted from allocatable like a reservation.
    pub eviction_memory_bytes: u64,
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
            max_pods: 110,
            system_reserved: Reserved::default(),
            kube_reserved: Reserved::default(),
            eviction_memory_bytes: 100 * 1024 * 1024,
            node_labels: BTreeMap::new(),
            register_with_taints: Vec::new(),
            kubelet_port: 10250,
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            pod_pids_limit: None,
            allowed_unsafe_sysctls: Vec::new(),
            seccomp_default: true,
        }
    }
}
