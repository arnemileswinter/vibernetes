//! The cgroup all pods live under and its children for burstable and best-effort pods:
//! what is reserved for the system stays out of the pods' reach, and CPU is shared among
//! the classes by what their pods request.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::Config;
use crate::cri::{ErrorKind, Runtime, v1};
use crate::node::Machine;
use crate::pod::directory::PodDirectory;
use crate::pod::resources::{QosClass, cpu_request_millis, cpu_weight_of, qos_class};
use crate::stats::PODS_CGROUP;

pub(crate) const PERIOD: Duration = Duration::from_secs(60);
const BURSTABLE: &str = "kubepods-burstable.slice";
const BEST_EFFORT: &str = "kubepods-besteffort.slice";

/// How long apart the runtime is asked for its cgroup driver while it cannot be reached.
const DRIVER_RETRY: Duration = Duration::from_secs(2);

/// Why pods on this machine would not get the limits their specs ask for.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CgroupSetupError {
    #[error(
        "{0} is not the root of a cgroup v2 hierarchy (it has no cgroup.controllers file); \
         this agent needs the unified hierarchy"
    )]
    NotUnified(PathBuf),
    #[error(
        "the kernel does not offer the cgroup controllers this node needs to limit its pods: \
         {0} (is one turned off on the kernel command line?)"
    )]
    MissingControllers(String),
    #[error(
        "the container runtime uses the cgroupfs cgroup driver; this agent places pods in \
         systemd slices, so the runtime must use the systemd cgroup driver"
    )]
    CgroupfsDriver,
    #[error("the container runtime reports no cgroup driver")]
    NoDriver,
    #[error("asking the container runtime for its cgroup driver failed: {0}")]
    Runtime(String),
}

/// Whether the machine has the unified cgroup hierarchy at `cgroup_root`, with the
/// controllers pods are limited by.
fn check_hierarchy(cgroup_root: &Path) -> Result<(), CgroupSetupError> {
    let Ok(offered) = std::fs::read_to_string(cgroup_root.join("cgroup.controllers")) else {
        return Err(CgroupSetupError::NotUnified(cgroup_root.to_path_buf()));
    };
    let missing: Vec<&str> = ["cpu", "memory", "pids"]
        .into_iter()
        .filter(|needed| !offered.split_whitespace().any(|one| one == *needed))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(CgroupSetupError::MissingControllers(missing.join(", ")))
    }
}

/// Whether the runtime places containers through systemd, as the names of the pod
/// cgroups assume; `None` while the runtime cannot be reached. A runtime too old to
/// tell is taken to use systemd.
async fn check_driver<R: Runtime>(runtime: &R) -> Option<Result<(), CgroupSetupError>> {
    match runtime.runtime_config().await {
        Ok(config) => {
            let Some(linux) = config.linux else {
                return Some(Err(CgroupSetupError::NoDriver));
            };
            Some(match v1::CgroupDriver::try_from(linux.cgroup_driver) {
                Ok(v1::CgroupDriver::Systemd) => Ok(()),
                Ok(v1::CgroupDriver::Cgroupfs) => Err(CgroupSetupError::CgroupfsDriver),
                Err(_) => Err(CgroupSetupError::NoDriver),
            })
        }
        Err(error) if error.kind == ErrorKind::Unimplemented => {
            tracing::warn!(
                "the container runtime cannot tell its cgroup driver; systemd is assumed"
            );
            Some(Ok(()))
        }
        Err(error)
            if matches!(
                error.kind,
                ErrorKind::Unavailable | ErrorKind::DeadlineExceeded
            ) =>
        {
            tracing::warn!(%error, "the container runtime does not tell its cgroup driver yet");
            None
        }
        Err(error) => Some(Err(CgroupSetupError::Runtime(error.message))),
    }
}

/// Checks what can be checked right now of [`check_setup`]: a runtime that cannot be
/// reached is not held against the setup here, and is not cleared either.
pub(crate) async fn check_setup_now<R: Runtime>(
    runtime: &R,
    cgroup_root: &Path,
) -> Result<(), CgroupSetupError> {
    check_hierarchy(cgroup_root)?;
    check_driver(runtime).await.unwrap_or(Ok(()))
}

/// Checks that pod limits can take effect: the machine has the unified cgroup hierarchy
/// at `cgroup_root` and the runtime places containers through systemd. Returns only
/// once the runtime has answered, however long that takes.
pub(crate) async fn check_setup<R: Runtime>(
    runtime: &R,
    cgroup_root: &Path,
) -> Result<(), CgroupSetupError> {
    check_hierarchy(cgroup_root)?;
    loop {
        if let Some(checked) = check_driver(runtime).await {
            return checked;
        }
        tokio::time::sleep(DRIVER_RETRY).await;
    }
}

pub(crate) struct PodsCgroup {
    root: PathBuf,
    pods: Arc<PodDirectory>,
    memory_max: u64,
    cpu_millis: i64,
    /// The process IDs the machine has less those reserved; `None` when the kernel
    /// does not tell how many it has.
    pids_max: Option<u64>,
}

/// The process IDs the kernel gives out.
pub(crate) fn pid_capacity() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/sys/kernel/pid_max").ok()?;
    text.trim().parse().ok()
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
        let reserved_pids = config
            .system_reserved
            .pids
            .saturating_add(config.kube_reserved.pids);
        Self {
            root: config.cgroup_root.join(PODS_CGROUP),
            pods,
            memory_max: machine.memory_bytes.saturating_sub(reserved_memory),
            cpu_millis: i64::try_from(cpu_millis).unwrap_or(i64::MAX),
            pids_max: pid_capacity().map(|pids| pids.saturating_sub(reserved_pids)),
        }
    }

    /// Bounds all pods together by the machine less the reservations. What eviction
    /// keeps free is not part of the bound: there the agent acts before the kernel does.
    pub(crate) fn enforce(&self) -> io::Result<()> {
        write(&self.root, "memory.max", self.memory_max)?;
        if let Some(pids) = self.pids_max {
            write(&self.root, "pids.max", pids)?;
        }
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
            let enforced = crate::metrics::cgroup_operation("update", || self.enforce());
            if let Err(error) = enforced {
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

    #[tokio::test(start_paused = true)]
    async fn an_unsupported_cgroup_setup_is_refused() {
        use crate::cri::RuntimeError;
        use crate::cri::fake::FakeRuntime;

        let root = std::env::temp_dir().join(format!("v8s-cgroup-setup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let runtime = FakeRuntime::new(crate::Clock::starting_at(1_000));
        assert_eq!(
            check_setup(&*runtime, &root).await,
            Err(CgroupSetupError::NotUnified(root.clone()))
        );
        std::fs::write(root.join("cgroup.controllers"), "cpuset cpu pids\n").unwrap();
        assert_eq!(
            check_setup(&*runtime, &root).await,
            Err(CgroupSetupError::MissingControllers("memory".to_owned()))
        );
        std::fs::write(root.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        assert_eq!(check_setup(&*runtime, &root).await, Ok(()));

        // A runtime that is still starting is waited for, and passes nothing meanwhile.
        runtime.fail_next(
            "RuntimeConfig",
            RuntimeError::new(ErrorKind::Unavailable, "not up"),
        );
        assert_eq!(check_driver(&*runtime).await, None);
        runtime.fail_next(
            "RuntimeConfig",
            RuntimeError::new(ErrorKind::Unavailable, "not up"),
        );
        assert_eq!(check_setup(&*runtime, &root).await, Ok(()));
        runtime.fail_next(
            "RuntimeConfig",
            RuntimeError::new(ErrorKind::Unimplemented, "unknown method"),
        );
        assert_eq!(check_setup(&*runtime, &root).await, Ok(()));
        runtime.fail_next(
            "RuntimeConfig",
            RuntimeError::new(ErrorKind::Other, "broken"),
        );
        assert_eq!(
            check_setup(&*runtime, &root).await,
            Err(CgroupSetupError::Runtime("broken".to_owned()))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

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
        config.kube_reserved.pids = 1000;
        let machine = Machine {
            cpus: 2,
            memory_bytes: 1 << 30,
            ephemeral_storage_bytes: 0,
            machine_id: String::new(),
            system_uuid: String::new(),
            boot_id: String::new(),
            kernel_version: String::new(),
            os_image: String::new(),
            hugepages: Vec::new(),
            swap_bytes: 0,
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
        assert_eq!(
            read(pods_dir.join("pids.max")),
            (pid_capacity().unwrap() - 1000).to_string()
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
