//! The Node object of this machine: registration, status, and the lease heartbeat.

mod machine;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::api::core::v1::{
    ContainerImage, DaemonEndpoint, Node, NodeAddress, NodeCondition, NodeDaemonEndpoints,
    NodeFeatures, NodeRuntimeHandler, NodeRuntimeHandlerFeatures, NodeSpec, NodeStatus,
    NodeSwapStatus, NodeSystemInfo, Taint,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use serde_json::{Map, Value, json};
use tokio::sync::Notify;
use tokio::time::Instant;
use v8s_api::client::{Client, Result, answered_within};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

pub use self::machine::{Machine, architecture};
use crate::Clock;
use crate::api::{self, LEASES, NODES};
use crate::cluster_dns::SharedClusterDns;
use crate::config::{Config, KUBERNETES_VERSION};
use crate::cri::{self, Runtime, v1};
use crate::devices::DeviceManager;
use crate::events::{self, EventRecorder, node_reference};
use crate::eviction::{Pressure, Signal};
use crate::flags::KUBELET_LABELS;
use crate::network::PodNetwork;
use crate::pod::declared_features;
use crate::slices::Slices;
use crate::supervision;
use crate::volume::in_use::VolumesInUse;

/// How often the node status is computed and the lease renewed.
const UPDATE_PERIOD: Duration = Duration::from_secs(10);
/// How long a server has to begin its answer to a status update or a lease renewal: a
/// server that is gone must cost one period, not the lease.
const HEARTBEAT_ANSWER: Duration = UPDATE_PERIOD;
/// An unchanged status is still posted this often.
const REPORT_PERIOD: Duration = Duration::from_secs(300);
/// How often the runtime is asked for its status.
const RUNTIME_CHECK_PERIOD: Duration = Duration::from_secs(5);
/// A runtime that has not answered for this long is down.
const RUNTIME_DOWN_AFTER: Duration = Duration::from_secs(30);
/// So is a systemd that has answered no call for this long. It starts itself anew in
/// less.
const SYSTEMD_DOWN_AFTER: Duration = RUNTIME_DOWN_AFTER;
const LEASE_DURATION_SECONDS: i32 = 40;
const LEASE_NAMESPACE: &str = "kube-node-lease";
const STATUS_UPDATE_RETRIES: usize = 5;

/// What the last runtime status checks found, shared with everything that must not start
/// work on a runtime that is not ready.
#[derive(Default)]
pub(crate) struct RuntimeHealth {
    health: Mutex<Health>,
    pod_network: Option<Arc<PodNetwork>>,
    cluster_dns: SharedClusterDns,
    cgroups_unchecked: AtomicBool,
    slices: OnceLock<Arc<Slices>>,
}

#[derive(Debug, Default)]
struct Health {
    last_answer: Option<Instant>,
    /// Why the last check got no answer, if it got none.
    unanswered: Option<String>,
    runtime_error: Option<String>,
    network_error: Option<String>,
}

fn condition_error(status: &v1::RuntimeStatus, name: &str, what: &str) -> Option<String> {
    match status.conditions.iter().find(|c| c.r#type == name) {
        Some(condition) if condition.status => None,
        Some(c) => Some(format!(
            "{what} not ready: {name}=false reason:{} message:{}",
            c.reason, c.message
        )),
        None => Some(format!("{what} not ready: {name} is not set")),
    }
}

impl RuntimeHealth {
    /// Health that also asks the node's own pod network whether pods can be networked, and
    /// `cluster_dns` whether they can be told how to resolve names.
    pub(crate) fn with_pod_network(
        pod_network: Option<Arc<PodNetwork>>,
        cluster_dns: SharedClusterDns,
    ) -> Self {
        Self {
            health: Mutex::default(),
            pod_network,
            cluster_dns,
            cgroups_unchecked: AtomicBool::new(false),
            slices: OnceLock::new(),
        }
    }

    /// From now on the runtime counts as not ready while systemd, which limits the pods in
    /// `slices`, is down.
    pub(crate) fn depend_on(&self, slices: Arc<Slices>) {
        let _ = self.slices.set(slices);
    }

    /// From now on the runtime counts as not ready until [`Self::cgroups_checked`].
    pub(crate) fn await_cgroup_check(&self) {
        self.cgroups_unchecked.store(true, Ordering::Relaxed);
    }

    pub(crate) fn cgroups_checked(&self) {
        self.cgroups_unchecked.store(false, Ordering::Relaxed);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn observe(&self, status: &cri::Result<v1::RuntimeStatus>) {
        let mut health = self.lock();
        let status = match status {
            Ok(status) => status,
            Err(error) => {
                health.unanswered = Some(error.to_string());
                return;
            }
        };
        health.unanswered = None;
        health.last_answer = Some(Instant::now());
        health.runtime_error = condition_error(status, "RuntimeReady", "container runtime");
        health.network_error = condition_error(status, "NetworkReady", "container runtime network");
    }

    pub(crate) fn runtime_error(&self) -> Option<String> {
        let health = self.lock();
        match health.last_answer {
            None => Some("container runtime status check may not have completed yet".to_owned()),
            Some(at) if at.elapsed() >= RUNTIME_DOWN_AFTER => {
                Some("container runtime is down".to_owned())
            }
            Some(_) => health
                .runtime_error
                .clone()
                .or_else(|| {
                    self.cgroups_unchecked.load(Ordering::Relaxed).then(|| {
                        "the cgroup driver of the container runtime is not checked yet; no pod \
                         is started before"
                            .to_owned()
                    })
                })
                .or_else(|| {
                    let (silent_for, why) = self.slices.get()?.unanswered()?;
                    (silent_for >= SYSTEMD_DOWN_AFTER)
                        .then(|| format!("pods cannot be limited: {why}"))
                }),
        }
    }

    pub(crate) fn network_error(&self) -> Option<String> {
        let runtime = self.lock().network_error.clone();
        runtime
            .or_else(|| self.pod_network.as_ref()?.not_ready())
            .or_else(|| {
                let unknown = self.cluster_dns.known().is_none();
                unknown.then(|| "the cluster's DNS settings are not known yet".to_owned())
            })
    }

    /// Everything that keeps the node from running pods, for the one who operates it;
    /// `None` when nothing does.
    pub(crate) fn not_ready(&self) -> Option<String> {
        let runtime = self.runtime_error().map(|error| {
            let unanswered = self.lock().unanswered.clone();
            unanswered.map_or(error.clone(), |why| format!("{error}: {why}"))
        });
        let reasons: Vec<String> = runtime.into_iter().chain(self.network_error()).collect();
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }
}

/// How many images a node status lists, and how many names of each.
const MAX_REPORTED_IMAGES: usize = 50;
const MAX_IMAGE_NAMES: usize = 5;

/// The images of the node as its status lists them: the largest ones, each under its
/// digests and tags.
fn reported_images(mut images: Vec<v1::Image>) -> Vec<ContainerImage> {
    images.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.id.cmp(&b.id)));
    images
        .into_iter()
        .take(MAX_REPORTED_IMAGES)
        .map(|image| ContainerImage {
            names: Some(
                image
                    .repo_digests
                    .into_iter()
                    .chain(image.repo_tags)
                    .take(MAX_IMAGE_NAMES)
                    .collect(),
            ),
            size_bytes: i64::try_from(image.size).ok(),
        })
        .collect()
}

fn binary_quantity(bytes: u64) -> Quantity {
    const SUFFIXES: [&str; 6] = ["Ki", "Mi", "Gi", "Ti", "Pi", "Ei"];
    let mut value = bytes;
    let mut suffix = "";
    for next in SUFFIXES {
        if value == 0 || !value.is_multiple_of(1024) {
            break;
        }
        value /= 1024;
        suffix = next;
    }
    Quantity(format!("{value}{suffix}"))
}

fn cpu_quantity(millis: u64) -> Quantity {
    if millis.is_multiple_of(1000) {
        Quantity((millis / 1000).to_string())
    } else {
        Quantity(format!("{millis}m"))
    }
}

/// What the node offers to pods, in the units the agent computes with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Allocatable {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub ephemeral_storage_bytes: u64,
    pub pods: u32,
}

impl Allocatable {
    pub(crate) fn of(config: &Config, machine: &Machine) -> Self {
        let cpu = config
            .system_reserved
            .cpu_millis
            .saturating_add(config.kube_reserved.cpu_millis);
        let eviction = |signal, capacity| config.eviction.hard_reservation(signal, capacity);
        // Memory set aside as huge pages is offered as those pages and not as memory.
        let memory = config
            .system_reserved
            .memory_bytes
            .saturating_add(config.kube_reserved.memory_bytes)
            .saturating_add(eviction(Signal::MemoryAvailable, machine.memory_bytes))
            .saturating_add(machine.huge_page_bytes());
        let storage = config
            .system_reserved
            .ephemeral_storage_bytes
            .saturating_add(config.kube_reserved.ephemeral_storage_bytes)
            .saturating_add(eviction(
                Signal::NodeFsAvailable,
                machine.ephemeral_storage_bytes,
            ));
        Self {
            cpu_millis: (u64::from(machine.cpus) * 1000).saturating_sub(cpu),
            memory_bytes: machine.memory_bytes.saturating_sub(memory),
            ephemeral_storage_bytes: machine.ephemeral_storage_bytes.saturating_sub(storage),
            pods: config.max_pods,
        }
    }
}

/// What the parts of the agent that watch over the node have found and its status
/// reports: resources running short, and the machine going down.
#[derive(Debug, Default)]
pub(crate) struct Alerts {
    memory: AtomicBool,
    disk: AtomicBool,
    pid: AtomicBool,
    shutting_down: AtomicBool,
    shutdown_begun: Notify,
    been_ready: AtomicBool,
    became_ready: Notify,
}

impl Alerts {
    /// Notes that the node could run pods: its runtime is checked and its pod network
    /// configured.
    pub(crate) fn set_ready(&self) {
        if !self.been_ready.swap(true, Ordering::Relaxed) {
            self.became_ready.notify_waiters();
        }
    }

    /// Resolves once the node has been ready for the first time.
    pub(crate) async fn first_ready(&self) {
        let became_ready = self.became_ready.notified();
        tokio::pin!(became_ready);
        became_ready.as_mut().enable();
        if !self.been_ready.load(Ordering::Relaxed) {
            became_ready.await;
        }
    }

    pub(crate) fn set_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::Relaxed);
        self.shutdown_begun.notify_one();
    }

    /// Returns once, when the shutdown begins.
    async fn shutdown_begun(&self) {
        self.shutdown_begun.notified().await;
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Relaxed)
    }

    fn flag(&self, pressure: Pressure) -> &AtomicBool {
        match pressure {
            Pressure::Memory => &self.memory,
            Pressure::Disk => &self.disk,
            Pressure::Pid => &self.pid,
        }
    }

    pub(crate) fn set_pressures(&self, present: &[Pressure]) {
        for pressure in [Pressure::Memory, Pressure::Disk, Pressure::Pid] {
            self.flag(pressure)
                .store(present.contains(&pressure), Ordering::Relaxed);
        }
    }

    pub(crate) fn pressures(&self) -> Vec<Pressure> {
        [Pressure::Memory, Pressure::Disk, Pressure::Pid]
            .into_iter()
            .filter(|pressure| self.flag(*pressure).load(Ordering::Relaxed))
            .collect()
    }
}

/// Reason and message of a pressure condition, and the reason of the event about its
/// change, for both of its states.
fn pressure_texts(pressure: Pressure, present: bool) -> (&'static str, &'static str, &'static str) {
    match (pressure, present) {
        (Pressure::Memory, false) => (
            "KubeletHasSufficientMemory",
            "kubelet has sufficient memory available",
            "NodeHasSufficientMemory",
        ),
        (Pressure::Memory, true) => (
            "KubeletHasInsufficientMemory",
            "kubelet has insufficient memory available",
            "NodeHasInsufficientMemory",
        ),
        (Pressure::Disk, false) => (
            "KubeletHasNoDiskPressure",
            "kubelet has no disk pressure",
            "NodeHasNoDiskPressure",
        ),
        (Pressure::Disk, true) => (
            "KubeletHasDiskPressure",
            "kubelet has disk pressure",
            "NodeHasDiskPressure",
        ),
        (Pressure::Pid, false) => (
            "KubeletHasSufficientPID",
            "kubelet has sufficient PID available",
            "NodeHasSufficientPID",
        ),
        (Pressure::Pid, true) => (
            "KubeletHasInsufficientPID",
            "kubelet has insufficient PID available",
            "NodeHasInsufficientPID",
        ),
    }
}

fn pressure_condition(pressure: Pressure, present: bool) -> NodeCondition {
    let (reason, message, _) = pressure_texts(pressure, present);
    NodeCondition {
        type_: pressure.as_str().to_owned(),
        status: if present { "True" } else { "False" }.to_owned(),
        reason: Some(reason.to_owned()),
        message: Some(message.to_owned()),
        ..NodeCondition::default()
    }
}

/// Registers the node and keeps its status and lease current.
pub struct NodeLifecycle<R> {
    client: Arc<dyn Client>,
    runtime: Arc<R>,
    clock: Clock,
    config: Arc<Config>,
    machine: Machine,
    health: Arc<RuntimeHealth>,
    alerts: Arc<Alerts>,
    events: EventRecorder,
    runtime_version: String,
    /// What the runtime last reported: its images, largest first, and its handlers.
    images: Vec<ContainerImage>,
    runtime_handlers: Vec<NodeRuntimeHandler>,
    features: Option<NodeFeatures>,
    node_uid: String,
    /// Whether the node was last seen closed to new pods.
    unschedulable: bool,
    /// Whether the event about the reboot before this start was sent.
    reboot_told: bool,
    last_report: Option<Instant>,
    volumes_in_use: Option<Arc<VolumesInUse>>,
    devices: Option<Arc<DeviceManager>>,
}

impl<R: Runtime> NodeLifecycle<R> {
    #[expect(
        clippy::too_many_arguments,
        reason = "the agent's shared parts, wired once"
    )]
    pub(crate) fn new(
        client: Arc<dyn Client>,
        runtime: Arc<R>,
        clock: Clock,
        config: Arc<Config>,
        machine: Machine,
        health: Arc<RuntimeHealth>,
        alerts: Arc<Alerts>,
        events: EventRecorder,
    ) -> Self {
        Self {
            client,
            runtime,
            clock,
            config,
            machine,
            health,
            alerts,
            events,
            runtime_version: String::new(),
            images: Vec::new(),
            runtime_handlers: Vec::new(),
            features: None,
            node_uid: String::new(),
            unschedulable: false,
            reboot_told: false,
            last_report: None,
            volumes_in_use: None,
            devices: None,
        }
    }

    /// Reports the devices of these plugins as the node's capacity of their resources.
    #[must_use]
    pub(crate) fn with_devices(mut self, devices: Arc<DeviceManager>) -> Self {
        self.devices = Some(devices);
        self
    }

    /// Reports these volumes as in use in the node status.
    #[must_use]
    pub(crate) fn with_volumes_in_use(mut self, volumes: Arc<VolumesInUse>) -> Self {
        self.volumes_in_use = Some(volumes);
        self
    }

    fn node_ref(&self) -> ResourceRef {
        ResourceRef::cluster(NODES, self.config.node_name.as_str())
    }

    fn announce(&self, reason: &str) {
        self.events.record(
            &node_reference(&self.config.node_name),
            events::NORMAL,
            reason,
            format!("Node {} status is now: {reason}", self.config.node_name),
        );
    }

    /// Sends the events about what the node object says that this start or whoever
    /// administers the node changed.
    fn tell_changes(&mut self, node: &Value) {
        let boot_id = node.pointer("/status/nodeInfo/bootID");
        let boot_id = boot_id.and_then(Value::as_str).unwrap_or_default();
        if !boot_id.is_empty() && boot_id != self.machine.boot_id && !self.reboot_told {
            self.reboot_told = true;
            self.events.record(
                &node_reference(&self.config.node_name),
                events::WARNING,
                "Rebooted",
                format!(
                    "Node {} has been rebooted, boot id: {}",
                    self.config.node_name, self.machine.boot_id
                ),
            );
        }
        let unschedulable = node.pointer("/spec/unschedulable") == Some(&Value::Bool(true));
        if unschedulable != self.unschedulable {
            self.unschedulable = unschedulable;
            self.announce(if unschedulable {
                "NodeNotSchedulable"
            } else {
                "NodeSchedulable"
            });
        }
    }

    fn default_labels(&self) -> BTreeMap<String, String> {
        let arch = architecture();
        let mut labels = BTreeMap::from([
            (
                "kubernetes.io/hostname".to_owned(),
                self.config.hostname.clone(),
            ),
            ("kubernetes.io/os".to_owned(), "linux".to_owned()),
            ("kubernetes.io/arch".to_owned(), arch.to_owned()),
        ]);
        labels.extend(self.config.node_labels.clone());
        labels
    }

    /// The conditions as of now. `previous` supplies the transition times of conditions
    /// whose status did not change.
    fn conditions(&self, previous: &[NodeCondition]) -> Vec<NodeCondition> {
        let now = api::time(self.clock.unix_seconds());
        let shutdown = self
            .alerts
            .is_shutting_down()
            .then(|| "node is shutting down".to_owned());
        let errors: Vec<String> = [
            self.health.runtime_error(),
            self.health.network_error(),
            shutdown,
        ]
        .into_iter()
        .flatten()
        .collect();
        let ready = if errors.is_empty() {
            NodeCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                reason: Some("KubeletReady".to_owned()),
                message: Some(match &self.config.resolver_warning {
                    None => "kubelet is posting ready status".to_owned(),
                    Some(warning) => format!("kubelet is posting ready status. {warning}"),
                }),
                ..NodeCondition::default()
            }
        } else {
            NodeCondition {
                type_: "Ready".to_owned(),
                status: "False".to_owned(),
                reason: Some("KubeletNotReady".to_owned()),
                message: Some(if errors.len() == 1 {
                    errors[0].clone()
                } else {
                    format!("[{}]", errors.join(", "))
                }),
                ..NodeCondition::default()
            }
        };
        let pressures = self.alerts.pressures();
        let mut conditions: Vec<NodeCondition> = [Pressure::Memory, Pressure::Disk, Pressure::Pid]
            .into_iter()
            .map(|pressure| pressure_condition(pressure, pressures.contains(&pressure)))
            .collect();
        conditions.push(ready);
        for condition in &mut conditions {
            let unchanged = previous
                .iter()
                .find(|p| p.type_ == condition.type_ && p.status == condition.status);
            condition.last_transition_time = unchanged
                .and_then(|p| p.last_transition_time.clone())
                .or_else(|| Some(now.clone()));
            condition.last_heartbeat_time = Some(now.clone());
        }
        conditions
    }

    fn status(&self, previous: &[NodeCondition]) -> NodeStatus {
        let allocatable = Allocatable::of(&self.config, &self.machine);
        let resources = |cpu: u64, memory: u64, storage: u64| {
            BTreeMap::from([
                ("cpu".to_owned(), cpu_quantity(cpu)),
                ("memory".to_owned(), binary_quantity(memory)),
                ("ephemeral-storage".to_owned(), binary_quantity(storage)),
                (
                    "pods".to_owned(),
                    Quantity(self.config.max_pods.to_string()),
                ),
            ])
            .into_iter()
            .chain(self.machine.hugepages.iter().map(|(size, pages)| {
                (
                    format!("hugepages-{}", binary_quantity(*size).0),
                    binary_quantity(size.saturating_mul(*pages)),
                )
            }))
            .collect::<BTreeMap<String, Quantity>>()
        };
        let mut addresses: Vec<NodeAddress> = self
            .config
            .node_ips
            .iter()
            .map(|ip| NodeAddress {
                type_: "InternalIP".to_owned(),
                address: ip.to_string(),
            })
            .collect();
        let external = self.config.node_external_ips.iter();
        addresses.extend(external.map(|ip| NodeAddress {
            type_: "ExternalIP".to_owned(),
            address: ip.to_string(),
        }));
        addresses.push(NodeAddress {
            type_: "Hostname".to_owned(),
            address: self.config.hostname.clone(),
        });
        NodeStatus {
            addresses: Some(addresses),
            capacity: Some(resources(
                u64::from(self.machine.cpus) * 1000,
                self.machine.memory_bytes,
                self.machine.ephemeral_storage_bytes,
            )),
            allocatable: Some(resources(
                allocatable.cpu_millis,
                allocatable.memory_bytes,
                allocatable.ephemeral_storage_bytes,
            )),
            images: (!self.images.is_empty()).then(|| self.images.clone()),
            runtime_handlers: (!self.runtime_handlers.is_empty())
                .then(|| self.runtime_handlers.clone()),
            features: self.features.clone(),
            declared_features: Some(declared_features::DECLARED.map(str::to_owned).to_vec()),
            conditions: Some(self.conditions(previous)),
            daemon_endpoints: Some(NodeDaemonEndpoints {
                kubelet_endpoint: Some(DaemonEndpoint {
                    port: self.config.kubelet_port,
                }),
            }),
            node_info: Some(NodeSystemInfo {
                machine_id: self.machine.machine_id.clone(),
                system_uuid: self.machine.system_uuid.clone(),
                boot_id: self.machine.boot_id.clone(),
                kernel_version: self.machine.kernel_version.clone(),
                os_image: self.machine.os_image.clone(),
                container_runtime_version: self.runtime_version.clone(),
                kubelet_version: KUBERNETES_VERSION.to_owned(),
                kube_proxy_version: String::new(),
                operating_system: "linux".to_owned(),
                architecture: architecture().to_owned(),
                swap: (self.machine.swap_bytes > 0).then(|| NodeSwapStatus {
                    capacity: Some(i64::try_from(self.machine.swap_bytes).unwrap_or(i64::MAX)),
                }),
                running_in_user_namespace: Some(machine::in_user_namespace(Path::new("/proc"))),
            }),
            ..NodeStatus::default()
        }
    }

    async fn check_runtime(&mut self) {
        supervision::contained("runtime check", "", self.ask_runtime()).await;
    }

    async fn ask_runtime(&mut self) {
        self.health.observe(&self.runtime.status().await);
        if self.runtime_version.is_empty() {
            match self.runtime.version().await {
                Ok(version) => {
                    self.runtime_version =
                        format!("{}://{}", version.runtime_name, version.runtime_version);
                }
                Err(error) => tracing::warn!(%error, "container runtime version unavailable"),
            }
        }
        match self.runtime.list_images().await {
            Ok(images) => self.images = reported_images(images),
            Err(error) => tracing::debug!(%error, "images of the node not listed"),
        }
        match self.runtime.runtime_handlers().await {
            Ok(handlers) => {
                self.runtime_handlers = handlers
                    .into_iter()
                    .map(|handler| {
                        let features = handler.features.unwrap_or_default();
                        NodeRuntimeHandler {
                            name: Some(handler.name),
                            features: Some(NodeRuntimeHandlerFeatures {
                                recursive_read_only_mounts: Some(
                                    features.recursive_read_only_mounts,
                                ),
                                user_namespaces: Some(features.user_namespaces),
                            }),
                        }
                    })
                    .collect();
            }
            Err(error) => tracing::debug!(%error, "runtime handlers not listed"),
        }
        match self.runtime.runtime_features().await {
            Ok(features) => {
                self.features = features.map(|features| NodeFeatures {
                    supplemental_groups_policy: Some(features.supplemental_groups_policy),
                });
            }
            Err(error) => tracing::debug!(%error, "runtime features not told"),
        }
    }

    /// Creates the Node object, or adopts the existing one of this name after restoring the
    /// well-known labels. Other configured labels and the taints are set only on a new
    /// node: on one that exists they belong to whoever administers it.
    ///
    /// # Errors
    /// The `Status` of the request that failed; the caller retries.
    pub async fn register(&mut self) -> Result<()> {
        self.check_runtime().await;
        let taints: Vec<Taint> = self
            .config
            .register_with_taints
            .iter()
            .map(|taint| Taint {
                key: taint.key.clone(),
                value: Some(taint.value.clone()).filter(|v| !v.is_empty()),
                effect: taint.effect.clone(),
                time_added: None,
            })
            .collect();
        let node = Node {
            metadata: ObjectMeta {
                name: Some(self.config.node_name.clone()),
                labels: Some(self.default_labels()),
                annotations: Some(BTreeMap::from([(
                    "volumes.kubernetes.io/controller-managed-attach-detach".to_owned(),
                    "true".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            spec: Some(NodeSpec {
                taints: Some(taints).filter(|t| !t.is_empty()),
                ..NodeSpec::default()
            }),
            status: Some(self.status(&[])),
        };
        let scope = ResourceScope::all(NODES);
        let registered = match api::create(&*self.client, &scope, &node).await {
            Ok(created) => created,
            Err(status) if status.is_already_exists() => {
                let existing = self.client.get(&self.node_ref()).await?;
                let mut value: Value = existing.decode().map_err(Status::internal_error)?;
                let labels = &mut value["metadata"]["labels"];
                let mut changed = false;
                let well_known = self
                    .default_labels()
                    .into_iter()
                    .filter(|(key, _)| KUBELET_LABELS.contains(&key.as_str()));
                for (key, want) in well_known {
                    if labels.get(&key).and_then(Value::as_str) != Some(want.as_str()) {
                        labels[key] = Value::String(want);
                        changed = true;
                    }
                }
                if changed {
                    api::update(&*self.client, &self.node_ref(), &value).await?
                } else {
                    existing
                }
            }
            Err(status) => return Err(status),
        };
        self.node_uid = registered.meta.uid.to_string();
        self.last_report = Some(Instant::now());
        tracing::info!(node = %self.config.node_name, "node registered");
        Ok(())
    }

    /// Posts the node status when it changed or the report period has passed.
    ///
    /// # Errors
    /// The `Status` of the last failed attempt.
    pub async fn sync_status(&mut self) -> Result<()> {
        let mut last_error = None;
        for _ in 0..STATUS_UPDATE_RETRIES {
            match self.try_sync_status().await {
                Ok(()) => return Ok(()),
                Err(status) => last_error = Some(status),
            }
        }
        Err(last_error.unwrap_or_else(|| Status::internal_error("node status was not updated")))
    }

    async fn try_sync_status(&mut self) -> Result<()> {
        let existing = self.client.get(&self.node_ref()).await?;
        let mut value: Value = existing.decode().map_err(Status::internal_error)?;
        let previous: Vec<NodeCondition> = value
            .get("status")
            .and_then(|s| s.get("conditions"))
            .and_then(|c| serde_json::from_value(c.clone()).ok())
            .unwrap_or_default();
        self.tell_changes(&value);
        let wanted = self.status(&previous);
        let conditions = wanted.conditions.clone().unwrap_or_default();
        for condition in &conditions {
            let before = previous.iter().find(|p| p.type_ == condition.type_);
            let changed = before.is_some_and(|before| before.status != condition.status);
            let pressure = [Pressure::Memory, Pressure::Disk, Pressure::Pid]
                .into_iter()
                .find(|pressure| pressure.as_str() == condition.type_);
            if let (Some(pressure), true) = (pressure, changed) {
                let (_, _, reason) = pressure_texts(pressure, condition.status == "True");
                self.announce(reason);
            }
            if condition.type_ == "Ready" && changed {
                let reason = if condition.status == "True" {
                    "NodeReady"
                } else {
                    "NodeNotReady"
                };
                self.announce(reason);
            }
        }

        let before = value.get("status").cloned().unwrap_or(Value::Null);
        let mut owned = serde_json::to_value(&wanted).map_err(Status::internal_error)?;
        let Some(owned) = owned.as_object_mut() else {
            return Err(Status::internal_error("node status is not an object"));
        };
        keep_extended_resources(owned, &before);
        // The resources of device plugins are the agent's own: what it counts replaces
        // whatever the node said before.
        for device in self.devices.iter().flat_map(|devices| devices.capacity()) {
            for (list, amount) in [
                ("capacity", device.capacity),
                ("allocatable", device.allocatable),
            ] {
                if let Some(list) = owned.get_mut(list).and_then(Value::as_object_mut) {
                    list.insert(device.resource.clone(), amount.to_string().into());
                }
            }
        }
        // Conditions of other writers stay; ours replace their previous versions in place.
        let mut merged: Vec<Value> = before
            .get("conditions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        merged.retain(|c| {
            let type_ = c.get("type").and_then(Value::as_str).unwrap_or_default();
            !conditions.iter().any(|ours| ours.type_ == type_)
        });
        if let Some(Value::Array(ours)) = owned.remove("conditions") {
            merged.extend(ours);
        }
        let mut after = match before.clone() {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };
        after.append(owned);
        after.insert("conditions".to_owned(), Value::Array(merged));
        // An empty list is absent from the status, so it is taken out by hand.
        match self.volumes_in_use.as_ref().map(|volumes| volumes.names()) {
            Some(names) if !names.is_empty() => {
                after.insert("volumesInUse".to_owned(), names.into());
            }
            Some(_) => {
                after.remove("volumesInUse");
            }
            None => {}
        }
        let after = Value::Object(after);

        let report_due = self
            .last_report
            .is_none_or(|at| at.elapsed() >= REPORT_PERIOD);
        if !report_due && without_heartbeats(&before) == without_heartbeats(&after) {
            return Ok(());
        }
        value["status"] = after;
        api::update(
            &*self.client,
            &self.node_ref().subresource("status"),
            &value,
        )
        .await?;
        self.node_uid = existing.meta.uid.to_string();
        self.last_report = Some(Instant::now());
        Ok(())
    }

    /// Creates or renews the node's lease. What others put on it stays.
    ///
    /// # Errors
    /// The `Status` of the request that failed; the next renewal tries again.
    pub async fn renew_lease(&self) -> Result<()> {
        let scope = ResourceScope::namespaced(LEASES, LEASE_NAMESPACE);
        let target = scope.object(self.config.node_name.as_str());
        let spec = LeaseSpec {
            holder_identity: Some(self.config.node_name.clone()),
            lease_duration_seconds: Some(LEASE_DURATION_SECONDS),
            renew_time: Some(api::micro_time(self.clock.unix_nanos())),
            ..LeaseSpec::default()
        };
        let owner = OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: self.config.node_name.clone(),
            uid: self.node_uid.clone(),
            ..OwnerReference::default()
        };
        match self.client.get(&target).await {
            Ok(existing) => {
                let mut lease: Value = existing.decode().map_err(Status::internal_error)?;
                let ours: Map<String, Value> = serde_json::to_value(spec)
                    .and_then(serde_json::from_value)
                    .map_err(Status::internal_error)?;
                for (field, value) in ours {
                    lease["spec"][field] = value;
                }
                let owners = &mut lease["metadata"]["ownerReferences"];
                if owners.is_null() {
                    *owners = json!([owner]);
                }
                api::update(&*self.client, &target, &lease).await?;
            }
            Err(status) if status.is_not_found() => {
                let lease = Lease {
                    metadata: ObjectMeta {
                        name: Some(self.config.node_name.clone()),
                        namespace: Some(LEASE_NAMESPACE.to_owned()),
                        owner_references: Some(vec![owner]),
                        ..ObjectMeta::default()
                    },
                    spec: Some(spec),
                };
                api::create(&*self.client, &scope, &lease).await?;
            }
            Err(status) => return Err(status),
        }
        Ok(())
    }

    /// Registers the node, then keeps status and lease current until the task is dropped.
    pub async fn run(mut self) {
        let mut retry = Duration::from_millis(100);
        loop {
            match supervision::contained("node registration", "", self.register()).await {
                Some(Ok(())) => break,
                Some(Err(error)) => tracing::warn!(%error, "node registration failed"),
                None => {}
            }
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(Duration::from_secs(7));
        }
        let mut runtime_check = tokio::time::interval(RUNTIME_CHECK_PERIOD);
        let mut update = tokio::time::interval(UPDATE_PERIOD);
        let mut was_ready = false;
        let volumes_in_use = self.volumes_in_use.clone();
        let volumes_changed = async || match &volumes_in_use {
            Some(volumes) => volumes.changed().await,
            None => std::future::pending().await,
        };
        let alerts = self.alerts.clone();
        loop {
            tokio::select! {
                // The attach/detach controller acts on the list, so it is not left to
                // the next period.
                () = volumes_changed() => update.reset_immediately(),
                // The machine may be gone before the next period.
                () = alerts.shutdown_begun() => {
                    self.events.record(
                        &node_reference(&self.config.node_name),
                        events::NORMAL,
                        "NodeShutdown",
                        "Shutdown manager detected shutdown event",
                    );
                    update.reset_immediately();
                }
                _ = runtime_check.tick() => {
                    self.check_runtime().await;
                    // Readiness is announced at once, not at the next period.
                    let ready = self.health.runtime_error().is_none()
                        && self.health.network_error().is_none();
                    if ready {
                        self.alerts.set_ready();
                    }
                    if ready != was_ready {
                        was_ready = ready;
                        update.reset_immediately();
                    }
                }
                _ = update.tick() => {
                    let syncing = answered_within(HEARTBEAT_ANSWER, self.sync_status());
                    let synced = supervision::contained("node status", "", syncing).await;
                    if let Some(Err(error)) = synced {
                        tracing::warn!(%error, "node status update failed");
                    }
                    // Whatever the status met: without the lease the node is given up.
                    let renewing = answered_within(HEARTBEAT_ANSWER, self.renew_lease());
                    let renewed = supervision::contained("node lease", "", renewing).await;
                    if let Some(Err(error)) = renewed {
                        tracing::warn!(%error, "node lease renewal failed");
                    }
                }
            }
        }
    }
}

pub(crate) fn is_extended_resource(name: &str) -> bool {
    name.contains('/') && !name.contains("kubernetes.io/") && !name.starts_with("requests.")
}

// The node's capacity of resources that others advertise for it stays, all of it allocatable.
fn keep_extended_resources(owned: &mut serde_json::Map<String, Value>, before: &Value) {
    let Some(capacity) = before.get("capacity").and_then(Value::as_object) else {
        return;
    };
    for (name, quantity) in capacity {
        if !is_extended_resource(name) {
            continue;
        }
        for list in ["capacity", "allocatable"] {
            if let Some(list) = owned.get_mut(list).and_then(Value::as_object_mut) {
                list.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn without_heartbeats(status: &Value) -> Value {
    let mut status = status.clone();
    if let Some(conditions) = status.get_mut("conditions").and_then(Value::as_array_mut) {
        for condition in conditions {
            if let Some(condition) = condition.as_object_mut() {
                condition.remove("lastHeartbeatTime");
            }
        }
    }
    status
}

#[cfg(test)]
mod tests;
