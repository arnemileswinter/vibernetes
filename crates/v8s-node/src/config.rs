use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use v8s_api::quantity::Quantity;

use crate::cluster_dns::SharedClusterDns;
use crate::eviction::{EvictionConfig, Signal};
use crate::node::Machine;
use crate::pods_cgroup::pid_capacity;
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
    /// Process IDs.
    pub pids: u64,
}

impl Reserved {
    /// Sets what `<resource>=<quantity>[,...]` names, as the kubelet's
    /// `--system-reserved` and `--kube-reserved` take it, and keeps the rest.
    ///
    /// # Errors
    /// With upstream's words, for a resource other than `cpu`, `memory`,
    /// `ephemeral-storage` and `pid`, or a quantity that is none or negative.
    pub fn set(&mut self, text: &str) -> Result<(), String> {
        for pair in text.split(',').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| format!("malformed pair, expect string=string, got {pair:?}"))?;
            let (name, value) = (name.trim(), value.trim());
            if !matches!(name, "cpu" | "memory" | "ephemeral-storage" | "pid") {
                return Err(format!("cannot reserve {name:?} resource"));
            }
            let quantity: Quantity = value
                .parse()
                .map_err(|_| format!("failed to parse quantity {value:?} for {name:?} resource"))?;
            let negative = || format!("resource quantity for {name:?} cannot be negative: {value}");
            let whole = u64::try_from(quantity.value()).map_err(|_| negative())?;
            match name {
                "cpu" => {
                    self.cpu_millis =
                        u64::try_from(quantity.milli_value()).map_err(|_| negative())?;
                }
                "memory" => self.memory_bytes = whole,
                "ephemeral-storage" => self.ephemeral_storage_bytes = whole,
                _ => self.pids = whole,
            }
        }
        Ok(())
    }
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
    /// Reported as the node's external addresses.
    pub node_external_ips: Vec<IpAddr>,
    /// The kubelet directory: `pods/<uid>` with volumes and managed files, `plugins` and
    /// `plugins_registry`. Its layout and its default path are what CSI drivers and their
    /// manifests expect of a node. Shares its filesystem with emptyDir volumes.
    pub root_dir: PathBuf,
    /// Where the runtime writes container logs, one directory per pod.
    pub pod_logs_dir: PathBuf,
    /// May be set anew while the node runs, through a clone kept outside.
    pub cluster_dns: SharedClusterDns,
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
    /// Labels the node registers with in addition to the well-known ones.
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
    /// Whether the machine has what the node is to keep from pods: the reservations
    /// and, for memory and storage, what eviction keeps free.
    ///
    /// # Errors
    /// With upstream's words, naming every resource of which more is reserved than
    /// there is.
    pub fn check_reserved(&self, machine: &Machine) -> Result<(), String> {
        let kept = |of: fn(&Reserved) -> u64| {
            of(&self.system_reserved).saturating_add(of(&self.kube_reserved))
        };
        let evicted = |signal, capacity| self.eviction.hard_reservation(signal, capacity);
        let memory = machine.memory_bytes;
        let storage = machine.ephemeral_storage_bytes;
        let mut checked = vec![
            (
                "cpu",
                kept(|r| r.cpu_millis),
                u64::from(machine.cpus) * 1000,
            ),
            (
                "memory",
                kept(|r| r.memory_bytes).saturating_add(evicted(Signal::MemoryAvailable, memory)),
                memory,
            ),
            (
                "ephemeral-storage",
                kept(|r| r.ephemeral_storage_bytes)
                    .saturating_add(evicted(Signal::NodeFsAvailable, storage)),
                storage,
            ),
        ];
        if let Some(pids) = pid_capacity() {
            checked.push(("pid", kept(|r| r.pids), pids));
        }
        let short: Vec<String> = checked
            .into_iter()
            .filter(|(_, reserved, capacity)| reserved > capacity)
            .map(|(resource, reserved, capacity)| {
                let unit = if resource == "cpu" { "m" } else { "" };
                format!(
                    "Resource {resource:?} has a reservation of {reserved}{unit} but capacity \
                     of {capacity}{unit}. Expected capacity >= reservation."
                )
            })
            .collect();
        if short.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "invalid Node Allocatable configuration. {}",
                short.join(" ")
            ))
        }
    }

    /// The configuration of a node with upstream's defaults.
    #[must_use]
    pub fn new(node_name: &str, node_ips: Vec<IpAddr>) -> Self {
        Self {
            node_name: node_name.to_owned(),
            hostname: node_name.to_owned(),
            node_ips,
            node_external_ips: Vec::new(),
            root_dir: PathBuf::from("/var/lib/kubelet"),
            pod_logs_dir: PathBuf::from("/var/log/pods"),
            cluster_dns: SharedClusterDns::default(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_are_read_as_the_kubelet_reads_them() {
        let mut reserved = Reserved::default();
        reserved.set("cpu=200m,memory=500Mi").unwrap();
        reserved
            .set("ephemeral-storage=1Gi,pid=1000,cpu=1")
            .unwrap();
        let expected = Reserved {
            cpu_millis: 1000,
            memory_bytes: 500 << 20,
            ephemeral_storage_bytes: 1 << 30,
            pids: 1000,
        };
        assert_eq!(reserved, expected);
        assert_eq!(
            reserved.set("hugepages-2Mi=1Gi").unwrap_err(),
            "cannot reserve \"hugepages-2Mi\" resource"
        );
        assert!(reserved.set("memory").is_err());
        assert!(reserved.set("memory=much").is_err());
        assert!(reserved.set("memory=-1Gi").is_err());
        assert_eq!(reserved, expected);
    }

    #[test]
    fn more_reserved_than_the_machine_has_is_an_error() {
        let mut config = Config::new("n1", vec!["192.168.1.7".parse().unwrap()]);
        let machine = Machine {
            cpus: 2,
            memory_bytes: 1 << 30,
            ephemeral_storage_bytes: 10 << 30,
            hugepages: Vec::new(),
            swap_bytes: 0,
            machine_id: String::new(),
            system_uuid: String::new(),
            boot_id: String::new(),
            kernel_version: String::new(),
            os_image: String::new(),
        };
        config.check_reserved(&machine).unwrap();
        config.system_reserved.cpu_millis = 1500;
        config.kube_reserved.cpu_millis = 1000;
        // The hundred MiB eviction keeps free count as well.
        config.system_reserved.memory_bytes = 1000 << 20;
        let error = config.check_reserved(&machine).unwrap_err();
        assert_eq!(
            error,
            format!(
                "invalid Node Allocatable configuration. Resource \"cpu\" has a reservation \
                 of 2500m but capacity of 2000m. Expected capacity >= reservation. Resource \
                 \"memory\" has a reservation of {} but capacity of {}. Expected capacity >= \
                 reservation.",
                1100_u64 << 20,
                1_u64 << 30
            )
        );
    }
}
