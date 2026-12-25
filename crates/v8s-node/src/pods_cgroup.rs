//! The cgroup all pods live under and its children for burstable and best-effort pods:
//! what is reserved for the system stays out of the pods' reach, and CPU is shared among
//! the classes by what their pods request.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::Config;
use crate::node::Machine;
use crate::pod::directory::PodDirectory;
use crate::pod::resources::{QosClass, cpu_request_millis, cpu_weight_of, qos_class};
use crate::stats::PODS_CGROUP;

pub(crate) const PERIOD: Duration = Duration::from_secs(60);
const BURSTABLE: &str = "kubepods-burstable.slice";
const BEST_EFFORT: &str = "kubepods-besteffort.slice";

pub(crate) struct PodsCgroup {
    root: PathBuf,
    pods: Arc<PodDirectory>,
    memory_max: u64,
    cpu_millis: i64,
}

/// Writes a value into a cgroup that exists; the runtime creates them with the first pod
/// of each class.
fn write(cgroup: &Path, file: &str, value: u64) -> io::Result<()> {
    if !cgroup.is_dir() {
        return Ok(());
    }
    std::fs::write(cgroup.join(file), value.to_string())
}

impl PodsCgroup {
    pub(crate) fn new(pods: Arc<PodDirectory>, config: &Config, machine: &Machine) -> Self {
        let reserved_memory = config
            .system_reserved
            .memory_bytes
            .saturating_add(config.kube_reserved.memory_bytes);
        let reserved_cpu = config
            .system_reserved
            .cpu_millis
            .saturating_add(config.kube_reserved.cpu_millis);
        let cpu_millis = (u64::from(machine.cpus) * 1000).saturating_sub(reserved_cpu);
        Self {
            root: config.cgroup_root.join(PODS_CGROUP),
            pods,
            memory_max: machine.memory_bytes.saturating_sub(reserved_memory),
            cpu_millis: i64::try_from(cpu_millis).unwrap_or(i64::MAX),
        }
    }

    /// Bounds all pods together by the machine less the reservations. What eviction
    /// keeps free is not part of the bound: there the agent acts before the kernel does.
    pub(crate) fn enforce(&self) -> io::Result<()> {
        write(&self.root, "memory.max", self.memory_max)?;
        write(&self.root, "cpu.weight", cpu_weight_of(self.cpu_millis))?;
        let burstable: i64 = self
            .pods
            .active()
            .iter()
            .filter(|pod| qos_class(pod) == QosClass::Burstable)
            .map(|pod| cpu_request_millis(pod))
            .sum();
        write(
            &self.root.join(BURSTABLE),
            "cpu.weight",
            cpu_weight_of(burstable),
        )?;
        write(&self.root.join(BEST_EFFORT), "cpu.weight", cpu_weight_of(0))
    }

    pub(crate) async fn run(self) {
        loop {
            if let Err(error) = self.enforce() {
                tracing::warn!(%error, "limits of the pods cgroup not applied");
            }
            tokio::time::sleep(PERIOD).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use k8s_openapi::api::core::v1::Pod;
    use serde_json::json;
    use tokio::sync::Notify;

    use super::*;

    #[test]
    fn pods_are_bounded_by_the_machine_less_the_reservations() {
        let root = std::env::temp_dir().join(format!("v8s-pods-cgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ip: IpAddr = "192.168.1.7".parse().unwrap();
        let mut config = Config::new("n1", vec![ip]);
        config.cgroup_root.clone_from(&root);
        config.system_reserved.memory_bytes = 100 << 20;
        config.kube_reserved.memory_bytes = 50 << 20;
        config.system_reserved.cpu_millis = 500;
        let machine = Machine {
            cpus: 2,
            memory_bytes: 1 << 30,
            ephemeral_storage_bytes: 0,
            machine_id: String::new(),
            system_uuid: String::new(),
            boot_id: String::new(),
            kernel_version: String::new(),
            os_image: String::new(),
        };
        let pods = Arc::new(PodDirectory::default());
        for (name, cpu) in [("a", "250m"), ("b", "750m")] {
            let pod: Pod = serde_json::from_value(json!({
                "metadata": {"name": name, "namespace": "default", "uid": name},
                "spec": {"containers": [{"name": "c", "image": "i",
                    "resources": {"requests": {"cpu": cpu}}}]},
            }))
            .unwrap();
            pods.put(name, Arc::new(pod), &Arc::new(Notify::new()));
        }
        let cgroup = PodsCgroup::new(pods, &config, &machine);

        cgroup.enforce().unwrap();
        assert!(!root.exists(), "the runtime creates the cgroups");

        let pods_dir = root.join("kubepods.slice");
        std::fs::create_dir_all(pods_dir.join(BURSTABLE)).unwrap();
        cgroup.enforce().unwrap();
        let read = |path: PathBuf| std::fs::read_to_string(path).unwrap();
        assert_eq!(
            read(pods_dir.join("memory.max")),
            ((1u64 << 30) - (150 << 20)).to_string()
        );
        // 1500 millicores are 1536 shares, a full core of requests 1024.
        assert_eq!(read(pods_dir.join("cpu.weight")), "59");
        assert_eq!(read(pods_dir.join(BURSTABLE).join("cpu.weight")), "39");
        assert!(!pods_dir.join(BEST_EFFORT).exists());

        std::fs::create_dir_all(pods_dir.join(BEST_EFFORT)).unwrap();
        cgroup.enforce().unwrap();
        assert_eq!(read(pods_dir.join(BEST_EFFORT).join("cpu.weight")), "1");
        let _ = std::fs::remove_dir_all(&root);
    }
}
