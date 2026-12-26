//! The slice all pods live under and its children for burstable and best-effort pods:
//! what is reserved for the system stays out of the pods' reach, and CPU is shared among
//! the classes by what their pods request.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::ObjectReference;
use tokio::sync::watch;

use crate::Config;
use crate::cri::{ErrorKind, Runtime, v1};
use crate::events::{EventRecorder, NORMAL, WARNING, node_reference};
use crate::node::Machine;
use crate::pod::directory::PodDirectory;
use crate::pod::resources::{QosClass, cpu_request_millis, cpu_weight_of, qos_class};
use crate::slices::{BEST_EFFORT, BURSTABLE, Limits, SliceError, Slices};
use crate::stats::PODS_CGROUP;
use crate::supervision;

/// How often the limits are checked when no pod comes, goes or changes.
pub(crate) const PERIOD: Duration = Duration::from_secs(60);
/// Pods that change within this time of each other are taken into account together.
const SETTLE: Duration = Duration::from_secs(1);
/// How long after a failure the limits are set again.
const RETRY: Duration = Duration::from_secs(5);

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
    slices: Arc<Slices>,
    pods: Arc<PodDirectory>,
    events: EventRecorder,
    node: ObjectReference,
    memory_max: u64,
    cpu_millis: i64,
    /// The process IDs the machine has less those reserved; `None` when the kernel
    /// does not tell how many it has.
    pids_max: Option<u64>,
    /// What systemd was last told, in the order of [`Self::wanted`].
    told: [Option<Limits>; 3],
    /// The pods have been bounded once.
    announced: bool,
    /// Bounding them has been tried once.
    attempted: watch::Sender<bool>,
}

/// The process IDs the kernel gives out.
pub(crate) fn pid_capacity() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/sys/kernel/pid_max").ok()?;
    text.trim().parse().ok()
}

/// The slice as events name it, by its place below the root: `["kubepods" "burstable"]`.
fn cgroup_name(slice: &Path) -> String {
    let name = slice.file_stem().unwrap_or_default().to_string_lossy();
    let parts: Vec<String> = name.split('-').map(|part| format!("{part:?}")).collect();
    format!("[{}]", parts.join(" "))
}

impl PodsCgroup {
    pub(crate) fn new(
        slices: Arc<Slices>,
        pods: Arc<PodDirectory>,
        events: EventRecorder,
        config: &Config,
        machine: &Machine,
    ) -> Self {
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
            slices,
            pods,
            events,
            node: node_reference(&config.node_name),
            memory_max: machine.memory_bytes.saturating_sub(reserved_memory),
            cpu_millis: i64::try_from(cpu_millis).unwrap_or(i64::MAX),
            pids_max: pid_capacity().map(|pids| pids.saturating_sub(reserved_pids)),
            told: [const { None }; 3],
            announced: false,
            attempted: watch::Sender::new(false),
        }
    }

    /// Returns once bounding the pods has been tried, whether or not it worked: no pod is
    /// to start before.
    pub(crate) fn attempted(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut attempted = self.attempted.subscribe();
        async move {
            let _ = attempted.wait_for(|attempted| *attempted).await;
        }
    }

    /// Bounds all pods together by the machine less the reservations. What eviction
    /// keeps free is not part of the bound: there the agent acts before the kernel does.
    fn wanted(&self) -> [(&'static str, Limits); 3] {
        let burstable: i64 = self
            .pods
            .active()
            .iter()
            .filter(|pod| qos_class(pod) == QosClass::Burstable)
            .map(|pod| cpu_request_millis(pod))
            .sum();
        let shared = |milli_cpu: i64| Limits {
            cpu_weight: Some(cpu_weight_of(milli_cpu)),
            ..Limits::default()
        };
        let all = Limits {
            memory_max: Some(self.memory_max),
            pids_max: self.pids_max,
            ..shared(self.cpu_millis)
        };
        [
            (PODS_CGROUP, all),
            (BURSTABLE, shared(burstable)),
            (BEST_EFFORT, shared(0)),
        ]
    }

    /// Brings each slice that is not as wanted to its limits, or all when systemd did not
    /// answer lately. One that systemd refuses does not keep the others from theirs.
    /// Returns whether all have their limits.
    async fn enforce(&mut self) -> bool {
        let wanted = self.wanted();
        let again = self.slices.unanswered().is_some();
        let mut enforced = true;
        for (told, (path, limits)) in self.told.iter_mut().zip(wanted) {
            let slice = Path::new(path);
            if !again && told.as_ref() == Some(&limits) && self.slices.has(slice, &limits) {
                continue;
            }
            let applied = self.slices.apply(slice, &limits);
            let applied = crate::metrics::cgroup_operation("update", applied).await;
            match applied {
                Ok(()) => {
                    *told = Some(limits);
                    if path == PODS_CGROUP && !self.announced {
                        self.announced = true;
                        self.events.record(
                            &self.node,
                            NORMAL,
                            "NodeAllocatableEnforced",
                            "Updated Node Allocatable limit across pods",
                        );
                    }
                }
                Err(error) => {
                    *told = None;
                    enforced = false;
                    tracing::warn!(slice = path, %error, "limits not applied");
                    let name = cgroup_name(slice);
                    self.events.record(
                        &self.node,
                        WARNING,
                        "FailedNodeAllocatableEnforcement",
                        format!("Failed to update Node Allocatable Limits {name}: {error}"),
                    );
                    if matches!(&error, SliceError::Systemd(error) if !error.is_answer()) {
                        break;
                    }
                }
            }
        }
        self.attempted.send_replace(true);
        enforced
    }

    pub(crate) async fn run(mut self) {
        loop {
            let enforcing = self.enforce();
            let enforced = supervision::contained("pods cgroup", "", enforcing).await;
            if enforced != Some(true) {
                tokio::time::sleep(RETRY).await;
                continue;
            }
            tokio::time::sleep(SETTLE).await;
            tokio::select! {
                () = self.pods.changed() => {}
                () = self.slices.fell_silent() => {}
                () = tokio::time::sleep(PERIOD) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use k8s_openapi::api::core::v1::{Event, Pod};
    use serde_json::json;
    use tokio::sync::Notify;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::client::{Client, ListOptions};
    use v8s_api::ident::ResourceScope;

    use super::*;
    use crate::api::EVENTS;
    use crate::systemd::fake::FakeSystemd;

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

    fn machine() -> Machine {
        Machine {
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
        }
    }

    fn burstable(name: &str, cpu_millis: u32) -> Arc<Pod> {
        let pod = json!({
            "metadata": {"name": name, "namespace": "default", "uid": name},
            "spec": {"containers": [{"name": "c", "image": "i",
                "resources": {"requests": {"cpu": format!("{cpu_millis}m")}}}]},
        });
        Arc::new(serde_json::from_value(pod).unwrap())
    }

    /// The slices of a node below an empty directory, and what keeps them.
    fn unreserved(name: &str) -> (PathBuf, Arc<FakeSystemd>, Arc<PodDirectory>, PodsCgroup) {
        let root = std::env::temp_dir().join(format!("v8s-pods-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ip: IpAddr = "192.168.1.7".parse().unwrap();
        let config = Config::new("n1", vec![ip]);
        let pods = Arc::new(PodDirectory::default());
        let systemd = FakeSystemd::new(root.clone());
        let slices = Arc::new(Slices::managed_by(
            root.clone(),
            root.join("units"),
            systemd.clone(),
        ));
        let clock = crate::Clock::starting_at(1_000);
        let (events, _) = EventRecorder::new(Arc::new(FakeClient::new()), clock, "n1");
        let cgroup = PodsCgroup::new(slices, pods.clone(), events, &config, &machine());
        (root, systemd, pods, cgroup)
    }

    #[tokio::test(start_paused = true)]
    async fn pods_wait_for_the_first_attempt_to_bound_them_and_no_longer() {
        let refuse: fn(&FakeSystemd) = |systemd| systemd.refuse(true);
        let silence: fn(&FakeSystemd) = |systemd| systemd.silence(true);
        for (name, hinder) in [
            ("free", None),
            ("no", Some(refuse)),
            ("mute", Some(silence)),
        ] {
            let (root, systemd, _, mut cgroup) = unreserved(name);
            if let Some(hinder) = hinder {
                hinder(&systemd);
            }
            let attempted = cgroup.attempted();
            tokio::pin!(attempted);
            let waited = tokio::time::timeout(PERIOD, &mut attempted).await;
            assert!(waited.is_err(), "{name}: nothing was tried");
            assert_eq!(cgroup.enforce().await, hinder.is_none(), "{name}");
            tokio::time::timeout(SETTLE, attempted).await.unwrap();
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn systemd_is_tried_at_ease_until_it_answers() {
        let (root, systemd, _, cgroup) = unreserved("silence");
        let slices = cgroup.slices.clone();
        systemd.silence(true);
        let changes = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let (silent_for, _) = slices.unanswered().unwrap();
            assert!(silent_for >= Duration::from_secs(50), "{silent_for:?}");
            let tried = systemd.calls().len();
            assert!((12..=13).contains(&tried), "{tried}");
            systemd.silence(false);
            tokio::time::sleep(RETRY + SETTLE).await;
            assert_eq!(slices.unanswered(), None);
            assert!(root.join(BEST_EFFORT).exists());

            // What systemd refuses is told again as soon.
            systemd.refuse(true);
            let memory_max = root.join(PODS_CGROUP).join("memory.max");
            std::fs::write(&memory_max, "max").unwrap();
            tokio::time::sleep(PERIOD + 3 * SETTLE).await;
            assert_eq!(slices.unanswered(), None);
            assert_eq!(std::fs::read_to_string(&memory_max).unwrap(), "max");
            systemd.refuse(false);
            tokio::time::sleep(RETRY + SETTLE).await;
            assert_ne!(std::fs::read_to_string(&memory_max).unwrap(), "max");

            // No answer at a pod's slice is looked into at once.
            systemd.silence(true);
            let pod = Path::new(BURSTABLE).join("kubepods-burstable-poda.slice");
            let limits = Limits {
                cpu_weight: Some(4),
                ..Limits::default()
            };
            slices.apply(&pod, &limits).await.unwrap_err();
            assert!(slices.unanswered().is_some());
            systemd.silence(false);
            tokio::time::sleep(2 * SETTLE).await;
            assert_eq!(slices.unanswered(), None);
        };
        tokio::select! {
            () = cgroup.run() => {}
            () = changes => {}
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_weight_of_burstable_pods_follows_them() {
        let (root, systemd, pods, cgroup) = unreserved("weight");
        let poke = Arc::new(Notify::new());
        let has_weight_of = |cpu_millis: i64| {
            let weight = std::fs::read_to_string(root.join(BURSTABLE).join("cpu.weight")).unwrap();
            assert_eq!(weight, cpu_weight_of(cpu_millis).to_string());
        };
        let settled = || tokio::time::sleep(2 * SETTLE);
        let changes = async {
            settled().await;
            let start = tokio::time::Instant::now();
            pods.put("a", burstable("a", 1000), &poke);
            tokio::time::sleep(Duration::from_millis(10)).await;
            has_weight_of(1000);
            settled().await;

            let said = systemd.calls().len();
            for index in 0..110 {
                let name = format!("p{index}");
                pods.put(&name, burstable(&name, 100), &poke);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            settled().await;
            has_weight_of(12_000);
            let mut said = systemd.calls().split_off(said);
            said.retain(|call| call.starts_with("SetUnitProperties"));
            assert!(said.len() <= 2, "{said:?}");

            pods.put("a", burstable("a", 2000), &poke);
            settled().await;
            has_weight_of(13_000);
            pods.remove("a");
            settled().await;
            has_weight_of(11_000);
            assert!(start.elapsed() < PERIOD);
        };
        tokio::select! {
            () = cgroup.run() => {}
            () = changes => {}
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn pods_are_bounded_by_the_machine_less_the_reservations() {
        let root = std::env::temp_dir().join(format!("v8s-pods-cgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ip: IpAddr = "192.168.1.7".parse().unwrap();
        let mut config = Config::new("n1", vec![ip]);
        config.system_reserved.memory_bytes = 100 << 20;
        config.kube_reserved.memory_bytes = 50 << 20;
        config.system_reserved.cpu_millis = 500;
        config.kube_reserved.pids = 1000;
        let machine = machine();
        let pods = Arc::new(PodDirectory::default());
        for (name, cpu) in [("a", 250), ("b", 750)] {
            pods.put(name, burstable(name, cpu), &Arc::new(Notify::new()));
        }
        let systemd = FakeSystemd::new(root.clone());
        let slices = Arc::new(Slices::managed_by(
            root.clone(),
            root.join("units"),
            systemd.clone(),
        ));
        let client = Arc::new(FakeClient::new());
        let clock = crate::Clock::starting_at(1_000);
        let (events, write_events) = EventRecorder::new(client.clone(), clock, "n1");
        let mut cgroup = PodsCgroup::new(slices, pods.clone(), events, &config, &machine);

        systemd.refuse(true);
        cgroup.enforce().await;
        assert!(!root.join(PODS_CGROUP).exists());
        systemd.refuse(false);
        cgroup.enforce().await;
        let read =
            |slice: &str, file: &str| std::fs::read_to_string(root.join(slice).join(file)).unwrap();
        let as_wanted = || {
            assert_eq!(
                read(PODS_CGROUP, "memory.max"),
                ((1u64 << 30) - (150 << 20)).to_string()
            );
            assert_eq!(
                read(PODS_CGROUP, "pids.max"),
                (pid_capacity().unwrap() - 1000).to_string()
            );
            // 1500 millicores are 1536 shares, a full core of requests 1024.
            assert_eq!(read(PODS_CGROUP, "cpu.weight"), "59");
            assert_eq!(read(BURSTABLE, "cpu.weight"), "39");
            assert_eq!(read(BEST_EFFORT, "cpu.weight"), "1");
        };
        as_wanted();
        systemd.reload();
        as_wanted();

        // Nothing is said twice, and what somebody else changed is set again.
        systemd.refuse(true);
        let said = systemd.calls().len();
        cgroup.enforce().await;
        assert_eq!(systemd.calls().len(), said);
        systemd.refuse(false);
        std::fs::write(root.join(PODS_CGROUP).join("memory.max"), "max").unwrap();
        cgroup.enforce().await;
        as_wanted();
        pods.remove("b");
        cgroup.enforce().await;
        assert_eq!(read(BURSTABLE, "cpu.weight"), "10");

        // The first success is told once, and every failure.
        drop(cgroup);
        write_events.await;
        let scope = ResourceScope::namespaced(EVENTS, "default");
        let written = client.list(&scope, &ListOptions::default()).await.unwrap();
        let mut reasons: Vec<(String, String)> = written
            .items
            .iter()
            .map(|object| object.decode::<Event>().unwrap())
            .map(|event| (event.reason.unwrap(), event.message.unwrap()))
            .collect();
        reasons.sort();
        let [failures @ .., (enforced, message)] = reasons.as_slice() else {
            panic!("{reasons:?}");
        };
        let refused = [
            r#"["kubepods" "besteffort"]"#,
            r#"["kubepods" "burstable"]"#,
            r#"["kubepods"]"#,
        ];
        assert_eq!(failures.len(), refused.len(), "{failures:?}");
        for ((failed, why), slice) in failures.iter().zip(refused) {
            assert_eq!(failed, "FailedNodeAllocatableEnforcement");
            let what =
                format!("Failed to update Node Allocatable Limits {slice}: systemd refused: ");
            assert!(why.starts_with(&what), "{why}");
        }
        assert_eq!(enforced, "NodeAllocatableEnforced");
        assert_eq!(message, "Updated Node Allocatable limit across pods");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
