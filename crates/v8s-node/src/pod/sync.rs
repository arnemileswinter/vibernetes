//! Carries out a pod sync against the runtime: creates the sandbox, starts and kills
//! containers, runs their lifecycle hooks, and removes what a pod leaves behind.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, LifecycleHandler, ObjectReference, Pod, PodSpec};
use k8s_openapi::api::node::v1::RuntimeClass;
use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::Client;
use v8s_api::ident::ResourceRef;

use super::action::{self, TlsConnector};
use super::actions::{self, Kill, KillReason, PodActions, ProbeView, is_restartable_init};
use super::admission::STRICT_GROUPS_UNSUPPORTED;
use super::allocation::Allocations;
use super::backoff::Backoff;
use super::dns::DnsConfigurer;
use super::env::{self, EnvContext};
use super::generate::{self, ContainerInputs, SandboxInputs, pod_dir, pod_log_dir};
use super::hosts::{host_network_hosts, managed_hosts, pod_hostname_and_domain, sandbox_hostname};
use super::image::{ImageManager, PresentImage};
use super::resize;
use super::resources::{PodCgroup, pod_cgroup, pod_cgroup_path, pod_swap_max};
use super::runtime_pod::{ContainerRecord, RuntimePod, State, describe, ephemeral_containers, uid};
use super::security::wants_strict_groups;
use super::status::StartFailure;
use super::userns::{self, UserNamespaces};
use crate::api::RUNTIME_CLASSES;
use crate::cri::{Runtime, RuntimeError, v1};
use crate::devices::DeviceManager;
use crate::dra::Dra;
use crate::events::{EventRecorder, NORMAL, WARNING, pod_reference};
use crate::eviction::Signal;
use crate::network::{NetworkError, PodNetwork};
use crate::node::{Allocatable, RuntimeHealth};
use crate::resource_managers::{NodeReserved, ResourceManagers};
use crate::slices::{SliceError, Slices};
use crate::sys::Place;
use crate::volume::csi::Sha256;
use crate::volume::{PodVolumes, VolumeManager, recursive_read_only};
use crate::{Clock, Config};

const BACKOFF_INITIAL: Duration = Duration::from_secs(10);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// A sync that failed is tried again after this long.
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10);
/// A sync that changed resources is followed by one that finds them in force.
const RECHECK_AFTER_RESIZE: Duration = Duration::from_secs(1);
/// How soon a pod is synced again after its sandbox was stopped to be made anew.
const SANDBOX_RECREATE_DELAY: Duration = Duration::from_secs(1);
/// No container is given less time than this to stop.
const MINIMUM_GRACE_SECONDS: i64 = 2;
/// Grace given to the containers of a pod that no longer exists.
pub(crate) const ORPHAN_GRACE_SECONDS: i64 = 1;
const NODE_HOSTS: &str = "/etc/hosts";
/// How long an HTTP hook without a deadline of its own may take.
const HOOK_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct SyncError(String);

impl SyncError {
    pub(crate) fn new(message: String) -> Self {
        Self(message)
    }
}

impl From<RuntimeError> for SyncError {
    fn from(error: RuntimeError) -> Self {
        Self(error.message)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Init,
    Regular,
    Ephemeral,
}

impl Kind {
    fn field_path(self, name: &str) -> String {
        let list = match self {
            Self::Init => "initContainers",
            Self::Regular => "containers",
            Self::Ephemeral => "ephemeralContainers",
        };
        format!("spec.{list}{{{name}}}")
    }

    /// The `container_type` of metrics.
    fn label(self) -> &'static str {
        match self {
            Self::Init => "init_container",
            Self::Regular => "container",
            Self::Ephemeral => "ephemeral_container",
        }
    }
}

struct StartError {
    failure: StartFailure,
    retry_after: Duration,
}

impl StartError {
    fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            failure: StartFailure {
                reason: reason.to_owned(),
                message: message.into(),
            },
            retry_after: RETRY_AFTER_ERROR,
        }
    }
}

/// The sandbox a sync starts containers in.
struct Sandbox {
    id: String,
    config: v1::PodSandboxConfig,
    pod_ips: Vec<String>,
}

/// The sandbox of a pod that has containers to start in it.
pub(crate) struct Prepared {
    plan: PodActions,
    sandbox: Sandbox,
    retry: Option<Duration>,
}

impl Prepared {
    pub(crate) fn pod_ips(&self) -> &[String] {
        &self.sandbox.pod_ips
    }
}

pub(crate) enum Synced {
    /// There is nothing to start now; when to sync again, if that is known.
    Done(Option<Duration>),
    Sandbox(Box<Prepared>),
}

/// What every container start of one sync shares.
struct StartContext<'a> {
    pod: &'a Pod,
    sandbox: &'a Sandbox,
    status: &'a RuntimePod,
    volumes: &'a PodVolumes,
}

pub(crate) struct Syncer<R> {
    pub runtime: Arc<R>,
    pub client: Arc<dyn Client>,
    pub events: EventRecorder,
    pub config: Arc<Config>,
    pub clock: Clock,
    pub allocatable: Allocatable,
    pub volumes: VolumeManager,
    pub allocations: Allocations,
    pub(crate) slices: Arc<Slices>,
    /// Told about every sandbox that comes and goes, for the pod's host ports.
    pub pod_network: Option<Arc<PodNetwork>>,
    /// The defaults and checks of the API for static pods; none, no static pods.
    pub(crate) static_pod_check: Option<super::static_pods::StaticPodCheck>,
    pub dra: Arc<Dra>,
    pub devices: Arc<DeviceManager>,
    pub resources: Arc<ResourceManagers>,
    pub(super) health: Arc<RuntimeHealth>,
    images: ImageManager<R>,
    backoff: Backoff,
    dns: DnsConfigurer,
    node_memory_bytes: i64,
    /// The swap the node shares among its pods; none unless the agent sets it.
    pub(crate) shared_swap_bytes: u64,
    /// The huge page sizes of the node in bytes; none unless the agent sets them.
    pub(crate) huge_page_sizes: Vec<u64>,
    tls: Option<Arc<dyn TlsConnector>>,
    user_namespaces: UserNamespaces,
}

fn find_spec<'a>(pod: &'a Pod, name: &str) -> Option<(&'a Container, Kind)> {
    let spec = pod.spec.as_ref()?;
    spec.containers
        .iter()
        .map(|c| (c, Kind::Regular))
        .chain(
            spec.init_containers
                .iter()
                .flatten()
                .map(|c| (c, Kind::Init)),
        )
        .find(|(c, _)| c.name == name)
}

async fn remove_logs(logs_dir: &Path, dir: &Path) {
    let place = Place::of(logs_dir, dir);
    let removed = tokio::task::spawn_blocking(move || place?.remove_tree()).await;
    if let Err(error) = removed.unwrap_or_else(|error| Err(std::io::Error::other(error)))
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, dir = %dir.display(), "removing the logs of a pod failed");
    }
}

/// The key of the pod's sandboxes among those of its containers, whose names have no space.
fn sandbox_backoff_key(pod: &Pod) -> String {
    format!("{} sandbox", describe(pod))
}

pub(super) fn is_host_network(pod: &Pod) -> bool {
    pod.spec.as_ref().and_then(|s| s.host_network) == Some(true)
}

impl<R: Runtime> Syncer<R> {
    #[expect(
        clippy::too_many_arguments,
        reason = "the agent's shared parts, wired once"
    )]
    pub(crate) fn new(
        runtime: Arc<R>,
        client: Arc<dyn Client>,
        events: EventRecorder,
        config: Arc<Config>,
        clock: Clock,
        allocatable: Allocatable,
        node_memory_bytes: u64,
        health: Arc<RuntimeHealth>,
        tls: Option<Arc<dyn TlsConnector>>,
        sha256: Option<Sha256>,
    ) -> Self {
        let dns = DnsConfigurer::new(config.cluster_dns.clone(), config.resolv_conf.clone())
            .with_node_ips(config.node_ips.clone())
            .without_host_resolver(config.resolver_warning.clone());
        let devices = DeviceManager::new(&config.root_dir);
        let kept = |system: u64, kube: u64| system.saturating_add(kube);
        let evicted_below = config
            .eviction
            .hard_reservation(Signal::MemoryAvailable, node_memory_bytes);
        let reserved = NodeReserved {
            cpu_millis: kept(
                config.system_reserved.cpu_millis,
                config.kube_reserved.cpu_millis,
            ),
            memory_bytes: kept(
                config.system_reserved.memory_bytes,
                config.kube_reserved.memory_bytes,
            )
            .saturating_add(evicted_below),
        };
        let resources = Arc::new(ResourceManagers::new(
            &config.resource_managers,
            Path::new("/sys"),
            node_memory_bytes,
            reserved,
            &config.root_dir,
            devices.clone(),
        ));
        Self {
            allocations: Allocations::load(&config.root_dir),
            slices: Arc::new(Slices::new(config.cgroup_root.clone())),
            user_namespaces: UserNamespaces::new(&config.root_dir, config.max_pods),
            images: ImageManager::new(runtime.clone(), client.clone(), events.clone(), &config),
            dra: Dra::new(client.clone(), clock, &config.root_dir, &config.node_name),
            devices,
            resources,
            volumes: VolumeManager::new(
                client.clone(),
                clock,
                config.root_dir.clone(),
                &config.node_name,
                config.node_ips.clone(),
                allocatable,
                sha256,
            ),
            runtime,
            client,
            events,
            config,
            clock,
            allocatable,
            pod_network: None,
            static_pod_check: None,
            health,
            backoff: Backoff::new(BACKOFF_INITIAL, BACKOFF_MAX),
            dns,
            node_memory_bytes: i64::try_from(node_memory_bytes).unwrap_or(i64::MAX),
            shared_swap_bytes: 0,
            huge_page_sizes: Vec::new(),
            tls,
        }
    }

    pub(crate) fn pull_records(&self) -> Arc<crate::pod::pulled_images::PulledImages> {
        self.images.pull_records()
    }

    pub(crate) fn host_ips(&self) -> &[IpAddr] {
        &self.config.node_ips
    }

    pub(crate) fn node_memory_bytes(&self) -> i64 {
        self.node_memory_bytes
    }

    /// Runs a lifecycle handler of `container`. A zero `timeout` is no limit for commands.
    /// Events about the run go to `object`.
    async fn run_handler(
        &self,
        handler: &LifecycleHandler,
        container: &Container,
        container_id: &str,
        pod_ips: &[String],
        timeout: Duration,
        object: Option<&ObjectReference>,
    ) -> Result<(), String> {
        if let Some(exec) = &handler.exec {
            let command = exec.command.clone().unwrap_or_default();
            let result = action::exec(&*self.runtime, container_id, command.clone(), timeout).await;
            return if result.success {
                Ok(())
            } else {
                Err(format!(
                    "Exec lifecycle hook ({command:?}) for Container {:?} failed - message: {:?}",
                    container.name, result.output
                ))
            };
        }
        if let Some(http) = &handler.http_get {
            let host = match http.host.as_deref() {
                Some(host) if !host.is_empty() => host.to_owned(),
                _ => pod_ips
                    .first()
                    .cloned()
                    .ok_or_else(|| "failed to find networking container: no pod IP".to_owned())?,
            };
            let port = action::resolve_port(&http.port, container)?;
            let timeout = if timeout.is_zero() {
                HOOK_HTTP_TIMEOUT
            } else {
                timeout
            };
            let (result, fell_back) =
                action::hook_http_get(http, &host, port, self.tls.as_ref(), timeout).await;
            if let Some(object) = object.filter(|_| fell_back) {
                self.events.record(
                    object,
                    WARNING,
                    "LifecycleHTTPFallback",
                    format!(
                        "request to HTTPS lifecycle hook {} got HTTP response, retry with HTTP succeeded",
                        action::join_host_port(&host, port)
                    ),
                );
            }
            return if result.success {
                Ok(())
            } else {
                Err(format!(
                    "HTTP lifecycle hook ({}) for Container {:?} failed - error: {}",
                    http.path.as_deref().unwrap_or_default(),
                    container.name,
                    result.output
                ))
            };
        }
        if let Some(sleep) = &handler.sleep {
            let seconds = u64::try_from(sleep.seconds).unwrap_or(0);
            tokio::time::sleep(Duration::from_secs(seconds)).await;
        }
        Ok(())
    }

    /// Stops one container: pre-stop hook, then the stop signal, then a kill once the grace
    /// period is over.
    async fn kill_container(
        &self,
        pod: Option<&Pod>,
        record: &ContainerRecord,
        message: &str,
        reason: KillReason,
        grace_override: Option<i64>,
        pod_ips: &[String],
    ) -> Result<(), RuntimeError> {
        if record.sandbox_id.is_empty() {
            tracing::info!(container = %record.id, "removing a container without a sandbox");
            return match self.runtime.remove_container(&record.id).await {
                Err(error) if !error.is_not_found() => Err(error),
                _ => Ok(()),
            };
        }
        let spec = pod.and_then(|p| find_spec(p, &record.name));
        let mut grace = MINIMUM_GRACE_SECONDS;
        if let Some(pod) = pod {
            let pod_grace = pod
                .spec
                .as_ref()
                .and_then(|s| s.termination_grace_period_seconds);
            if let Some(deletion) = pod.metadata.deletion_grace_period_seconds {
                grace = deletion;
            } else if let Some(pod_grace) = pod_grace {
                let probe = spec.and_then(|(c, _)| match reason {
                    KillReason::StartupProbe => c.startup_probe.as_ref(),
                    KillReason::LivenessProbe => c.liveness_probe.as_ref(),
                    _ => None,
                });
                grace = probe
                    .and_then(|p| p.termination_grace_period_seconds)
                    .unwrap_or(pod_grace);
            }
        }
        if let Some(seconds) = grace_override {
            grace = seconds;
        }
        if let Some(pod) = pod {
            let kind = spec.map_or(Kind::Ephemeral, |(_, kind)| kind);
            let message = if message.is_empty() {
                format!("Stopping container {}", record.name)
            } else {
                message.to_owned()
            };
            self.events.record(
                &pod_reference(pod, Some(kind.field_path(&record.name))),
                NORMAL,
                "Killing",
                message,
            );
        }
        let pre_stop = spec.and_then(|(c, kind)| {
            let handler = c.lifecycle.as_ref()?.pre_stop.as_ref()?;
            Some((c, kind, handler))
        });
        if let Some((container, kind, handler)) = pre_stop
            && record.state == State::Running
            && grace > 0
        {
            let started = Instant::now();
            let limit = Duration::from_secs(grace.unsigned_abs());
            let object = pod.map(|pod| pod_reference(pod, Some(kind.field_path(&record.name))));
            let outcome = tokio::time::timeout(
                limit,
                self.run_handler(
                    handler,
                    container,
                    &record.id,
                    pod_ips,
                    limit,
                    object.as_ref(),
                ),
            )
            .await;
            if let (Ok(Err(error)), Some(pod)) = (&outcome, pod) {
                tracing::debug!(%error, container = %record.name, "pre-stop hook failed");
                self.events.record(
                    &pod_reference(pod, Some(kind.field_path(&record.name))),
                    WARNING,
                    "FailedPreStopHook",
                    "PreStopHook failed",
                );
            }
            grace -= i64::try_from(started.elapsed().as_secs()).unwrap_or(grace);
        }
        let grace = grace.max(MINIMUM_GRACE_SECONDS).unsigned_abs();
        match self
            .runtime
            .stop_container(&record.id, Duration::from_secs(grace))
            .await
        {
            Err(error) if !error.is_not_found() => Err(error),
            _ => Ok(()),
        }
    }

    /// Stops every container of the pod, regular ones first and then the sidecars in
    /// reverse order of their start, and its sandboxes.
    pub(crate) async fn kill_pod(
        self: &Arc<Self>,
        pod: Option<&Arc<Pod>>,
        status: &RuntimePod,
        grace_override: Option<i64>,
    ) -> Result<(), RuntimeError> {
        let stopped = self.stop_containers(pod, status, grace_override).await;
        stopped.and(self.stop_sandboxes(status).await)
    }

    pub(crate) async fn stop_sandboxes(&self, status: &RuntimePod) -> Result<(), RuntimeError> {
        let mut stopped = Ok(());
        for sandbox in &status.sandboxes {
            let sandbox_stopped = self.stop_sandbox(&sandbox.id).await;
            stopped = stopped.and(sandbox_stopped);
        }
        stopped
    }

    /// Stops the pod's containers and leaves its sandboxes, and with them its network.
    pub(crate) async fn stop_containers(
        self: &Arc<Self>,
        pod: Option<&Arc<Pod>>,
        status: &RuntimePod,
        grace_override: Option<i64>,
    ) -> Result<(), RuntimeError> {
        let default_spec = PodSpec::default();
        let spec = pod.and_then(|p| p.spec.as_ref()).unwrap_or(&default_spec);
        let sidecar_position = |name: &str| {
            spec.init_containers
                .iter()
                .flatten()
                .position(|c| c.name == name && is_restartable_init(c))
        };
        let alive = |record: &&ContainerRecord| record.state != State::Exited;
        let mut first_error = None;

        let mut stopping = JoinSet::new();
        for record in status.containers.iter().filter(alive) {
            if sidecar_position(&record.name).is_some() {
                continue;
            }
            let (this, pod, record, ips) = (
                self.clone(),
                pod.cloned(),
                record.clone(),
                status.ips.clone(),
            );
            stopping.spawn(async move {
                this.kill_container(
                    pod.as_deref(),
                    &record,
                    "",
                    KillReason::Unspecified,
                    grace_override,
                    &ips,
                )
                .await
            });
        }
        while let Some(joined) = stopping.join_next().await {
            if let Ok(Err(error)) = joined {
                first_error.get_or_insert(error);
            }
        }

        let mut sidecars: Vec<(usize, &ContainerRecord)> = status
            .containers
            .iter()
            .filter(alive)
            .filter_map(|r| Some((sidecar_position(&r.name)?, r)))
            .collect();
        sidecars.sort_by_key(|sidecar| std::cmp::Reverse(sidecar.0));
        for (_, record) in sidecars {
            let killed = self
                .kill_container(
                    pod.map(AsRef::as_ref),
                    record,
                    "",
                    KillReason::Unspecified,
                    grace_override,
                    &status.ips,
                )
                .await;
            if let Err(error) = killed {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Stops a sandbox, which stays under its network policies until nothing runs in it.
    async fn stop_sandbox(&self, sandbox_id: &str) -> Result<(), RuntimeError> {
        if let Some(network) = &self.pod_network
            && let Err(error) = network.release_sandbox(sandbox_id).await
        {
            tracing::warn!(%error, sandbox = sandbox_id, "host ports still forwarded");
        }
        match self.runtime.stop_pod_sandbox(sandbox_id).await {
            Err(error) if !error.is_not_found() => Err(error),
            _ => {
                self.sandbox_stopped(sandbox_id).await;
                Ok(())
            }
        }
    }

    async fn sandbox_stopped(&self, sandbox_id: &str) {
        if let Some(network) = &self.pod_network {
            network.sandbox_stopped(sandbox_id).await;
        }
    }

    async fn remove_container(&self, record: &ContainerRecord, log_dir: Option<&Path>) {
        match self.runtime.remove_container(&record.id).await {
            Err(error) if !error.is_not_found() => {
                tracing::debug!(%error, container = %record.name, "removing container failed");
            }
            _ => {
                if let Some(dir) = log_dir {
                    let log = dir
                        .join(&record.name)
                        .join(format!("{}.log", record.restart_count));
                    let _ = Place::of(&self.config.pod_logs_dir, &log)
                        .and_then(|log| log.remove_file());
                }
            }
        }
    }

    /// Removes the dead instances of each container beyond the newest, and dead sandboxes
    /// that hold nothing any more.
    async fn collect_garbage(&self, pod: &Pod, status: &RuntimePod) {
        let log_dir = pod_log_dir(&self.config.pod_logs_dir, pod);
        let mut dead_seen: HashMap<&str, u32> = HashMap::new();
        let mut kept_in: HashMap<&str, u32> = HashMap::new();
        for record in &status.containers {
            if record.state == State::Exited {
                let seen = dead_seen.entry(&record.name).or_default();
                *seen += 1;
                if *seen > 1 {
                    self.remove_container(record, Some(&log_dir)).await;
                    continue;
                }
            }
            *kept_in.entry(&record.sandbox_id).or_default() += 1;
        }
        let ready = i32::from(v1::PodSandboxState::SandboxReady);
        for sandbox in status.sandboxes.iter().skip(1) {
            if sandbox.state != ready
                && !kept_in.contains_key(sandbox.id.as_str())
                && !self.runtime.is_creating_in(&sandbox.id)
            {
                let _ = self.runtime.remove_pod_sandbox(&sandbox.id).await;
            }
        }
    }

    /// Removes everything the runtime and the node hold for a pod whose containers have
    /// stopped.
    pub(crate) async fn remove_pod(
        &self,
        pod_uid: &str,
        status: &RuntimePod,
        log_dir: Option<&Path>,
    ) {
        for record in &status.containers {
            self.remove_container(record, None).await;
        }
        for sandbox in &status.sandboxes {
            let _ = self.stop_sandbox(&sandbox.id).await;
            match self.runtime.remove_pod_sandbox(&sandbox.id).await {
                Err(error) if !error.is_not_found() => {
                    tracing::debug!(%error, pod = pod_uid, "removing sandbox failed");
                }
                _ => self.sandbox_stopped(&sandbox.id).await,
            }
        }
        let logs_dir = &self.config.pod_logs_dir;
        match log_dir {
            Some(dir) => remove_logs(logs_dir, dir).await,
            // Without the pod, its log directory is the one that ends in its uid.
            None => {
                let suffix = format!("_{pod_uid}");
                let logs = std::fs::read_dir(logs_dir);
                for entry in logs.into_iter().flatten().flatten() {
                    if entry.file_name().to_string_lossy().ends_with(&suffix) {
                        remove_logs(logs_dir, &entry.path()).await;
                    }
                }
            }
        }
        let unmounted = crate::metrics::unmount(pod_uid, self.volumes.tear_down(pod_uid)).await;
        match unmounted {
            // What does not go now is found again as a slice without a pod.
            Ok(()) => {
                if let Err(error) = self.slices.remove_pod(pod_uid).await {
                    tracing::warn!(%error, pod = pod_uid, "removing the pod's slice failed");
                }
            }
            Err(error) => {
                tracing::warn!(%error, pod = pod_uid, "removing the pod's directory failed");
            }
        }
        self.allocations.remove(pod_uid);
        self.user_namespaces.release(pod_uid);
    }

    /// The user namespace a pod with `hostUsers: false` runs in, `None` for a pod that
    /// shares the node's users. Such a pod is never run without one: a runtime handler
    /// that did not report support for user namespaces is an error.
    async fn user_namespace(
        &self,
        pod: &Pod,
        handler: &str,
    ) -> Result<Option<v1::UserNamespace>, SyncError> {
        if !userns::wanted(pod) {
            return Ok(None);
        }
        let handlers = self.runtime.runtime_handlers().await?;
        if !userns::supported(&handlers, handler) {
            return Err(SyncError(if handler.is_empty() {
                "can't set `spec.hostUsers: false`, runtime does not support user namespaces"
                    .to_owned()
            } else {
                format!(
                    "can't set `spec.hostUsers: false`, RuntimeClass handler {handler:?} does not \
                     support user namespaces"
                )
            }));
        }
        self.user_namespaces
            .mapping(uid(pod))
            .map(Some)
            .map_err(|error| SyncError(error.to_string()))
    }

    /// Whether the runtime can make the pod's mounts read-only together with everything
    /// mounted below them. It is asked only about a pod that has such mounts.
    pub(crate) async fn recursive_read_only(&self, pod: &Pod) -> Result<bool, SyncError> {
        if !recursive_read_only::wanted(pod) {
            return Ok(false);
        }
        let handler = self.runtime_handler(pod).await?;
        let handlers = self.runtime.runtime_handlers().await?;
        Ok(recursive_read_only::supported(&handlers, &handler))
    }

    /// Whether the runtime can keep the groups of the image from a pod.
    pub(crate) async fn strict_groups(&self) -> Result<bool, SyncError> {
        let features = self.runtime.runtime_features().await?;
        Ok(features.is_some_and(|features| features.supplemental_groups_policy))
    }

    async fn runtime_handler(&self, pod: &Pod) -> Result<String, SyncError> {
        let Some(class) = pod
            .spec
            .as_ref()
            .and_then(|s| s.runtime_class_name.as_deref())
            .filter(|c| !c.is_empty())
        else {
            return Ok(String::new());
        };
        let target = ResourceRef::cluster(RUNTIME_CLASSES, class);
        let object = self.client.get(&target).await.map_err(|status| {
            SyncError(format!("failed to get RuntimeClass {class:?}: {status}"))
        })?;
        let class: RuntimeClass = object
            .decode()
            .map_err(|e| SyncError(format!("decoding RuntimeClass: {e}")))?;
        Ok(class.handler)
    }

    fn sandbox_config(&self, pod: &Pod, attempt: u32) -> Result<v1::PodSandboxConfig, SyncError> {
        let dns = self
            .dns
            .pod_dns(pod)
            .map_err(|e| SyncError(e.to_string()))?;
        for (reason, message) in dns.warnings {
            self.events
                .record(&pod_reference(pod, None), WARNING, reason, message);
        }
        let (hostname, domain) =
            pod_hostname_and_domain(pod, &self.config.cluster_dns.get().domain)
                .map_err(|e| SyncError(e.to_string()))?;
        // A sandbox in the host's network keeps the host's name: it has no UTS namespace
        // of its own to set one in.
        let hostname = if is_host_network(pod) {
            String::new()
        } else {
            sandbox_hostname(pod, &hostname, &domain).map_err(|e| SyncError(e.to_string()))?
        };
        generate::sandbox_config(SandboxInputs {
            pod,
            attempt,
            dns: dns.config,
            hostname,
            logs_dir: &self.config.pod_logs_dir,
            volume_groups: self.volumes.extra_groups(pod),
        })
        .map_err(|e| SyncError(e.to_string()))
    }

    /// Makes sure the pod has its slice, with its limits. Nothing may be started in a pod
    /// for which this fails.
    async fn limit_pod(&self, pod: &Pod, cgroup: PodCgroup) -> Result<(), SyncError> {
        let slice = pod_cgroup_path(pod);
        let limits = cgroup.slice_limits(&self.huge_page_sizes);
        let operation = if self.allocations.cgroup(uid(pod)).is_none() {
            "create"
        } else {
            "update"
        };
        let applied = self.slices.apply(&slice, &limits);
        let applied = crate::metrics::cgroup_operation(operation, applied).await;
        applied.map_err(|error| {
            let reason = format!("setting the limits of {}: {error}", slice.display());
            self.events.record(
                &pod_reference(pod, None),
                WARNING,
                "FailedCreatePodContainer",
                format!("unable to ensure pod container exists: {reason}"),
            );
            SyncError(format!(
                "failed to ensure that the pod: {} cgroups exist and are correctly applied: {reason}",
                uid(pod)
            ))
        })?;
        if let Err(error) = self.allocations.set_cgroup(uid(pod), cgroup) {
            tracing::warn!(pod = %describe(pod), %error, "pod cgroup limits not recorded");
        }
        Ok(())
    }

    /// The limits the pod's slice is made with.
    fn first_limits(&self, pod: &Pod) -> PodCgroup {
        PodCgroup {
            swap_max: pod_swap_max(pod, self.node_memory_bytes, self.shared_swap_bytes),
            ..pod_cgroup(pod, self.config.pod_pids_limit)
        }
    }

    /// Gives a pod with a sandbox its limits back if they are not in force any more. The
    /// CPU and memory are those set last: changing them is up to the resize. The swap
    /// stays what it was when the slice was made.
    async fn keep_limits(&self, pod: &Pod) -> Result<(), SyncError> {
        let mut cgroup = self.first_limits(pod);
        if let Some(set) = self.allocations.cgroup(uid(pod)) {
            cgroup = PodCgroup {
                pids_max: cgroup.pids_max,
                huge_pages: cgroup.huge_pages,
                ..set
            };
            let limits = cgroup.slice_limits(&self.huge_page_sizes);
            if self.slices.has(&pod_cgroup_path(pod), &limits) {
                return Ok(());
            }
        }
        self.limit_pod(pod, cgroup).await
    }

    /// Removes the slice of a pod whose containers and volumes are gone for good.
    pub(crate) async fn release_slice(&self, pod_uid: &str) -> Result<(), SliceError> {
        self.slices.remove_pod(pod_uid).await
    }

    async fn create_sandbox(&self, pod: &Pod, attempt: u32) -> Result<Sandbox, SyncError> {
        if !is_host_network(pod)
            && let Some(error) = self.health.network_error()
        {
            let message = format!("network is not ready: {error}");
            self.events.record(
                &pod_reference(pod, None),
                WARNING,
                "NetworkNotReady",
                &*message,
            );
            return Err(SyncError(message));
        }
        let failed = |error: String| {
            let message = format!("Failed to create pod sandbox: {error}");
            self.events.record(
                &pod_reference(pod, None),
                WARNING,
                "FailedCreatePodSandBox",
                &*message,
            );
            SyncError(message)
        };
        let mut config = self.sandbox_config(pod, attempt).map_err(|e| failed(e.0))?;
        let handler = self.runtime_handler(pod).await.map_err(|e| failed(e.0))?;
        if wants_strict_groups(pod) && !self.strict_groups().await.map_err(|e| failed(e.0))? {
            return Err(failed(STRICT_GROUPS_UNSUPPORTED.to_owned()));
        }
        let user_namespace = self
            .user_namespace(pod, &handler)
            .await
            .map_err(|e| failed(e.0))?;
        if let Some(user_namespace) = &user_namespace {
            userns::apply_to_sandbox(&mut config, user_namespace);
        }
        if let Some(network) = &self.pod_network
            && let Err(error) = network.withhold_host_ports(pod, &mut config.port_mappings)
        {
            self.host_ports_failed(pod, &error);
        }
        Place::of(&self.config.pod_logs_dir, Path::new(&config.log_directory))
            .and_then(|dir| dir.create_dirs())
            .map_err(|e| failed(e.to_string()))?;
        self.allocations
            .forget_cgroup(uid(pod))
            .map_err(|e| failed(format!("recording the pod's cgroup: {e}")))?;
        // Before the runtime makes the slice on its own, without limits.
        self.limit_pod(pod, self.first_limits(pod)).await?;
        let id = self
            .runtime
            .run_pod_sandbox(config.clone(), handler)
            .await
            .map_err(|e| failed(e.message))?;
        let status = self
            .runtime
            .pod_sandbox_status(&id)
            .await
            .map_err(|error| {
                let message = format!("Unable to get pod sandbox status: {}", error.message);
                self.events.record(
                    &pod_reference(pod, None),
                    WARNING,
                    "FailedStatusPodSandBox",
                    &*message,
                );
                SyncError(message)
            })?;
        let mut pod_ips = Vec::new();
        if let Some(network) = status.network
            && !network.ip.is_empty()
        {
            pod_ips.push(network.ip);
            pod_ips.extend(network.additional_ips.into_iter().map(|ip| ip.ip));
        }
        self.admit_sandbox(pod, &id, &pod_ips).await?;
        Ok(Sandbox {
            id,
            config,
            pod_ips,
        })
    }

    /// Takes a sandbox in which nothing was started yet into the pod network.
    async fn admit_sandbox(
        &self,
        pod: &Pod,
        id: &str,
        pod_ips: &[String],
    ) -> Result<(), SyncError> {
        let Some(network) = &self.pod_network else {
            return Ok(());
        };
        let ips: Vec<IpAddr> = pod_ips.iter().filter_map(|ip| ip.parse().ok()).collect();
        match network.admit_sandbox(id, pod, &ips).await {
            Ok(()) => {}
            Err(error @ NetworkError::Policy(_)) => {
                // Nothing may run in a sandbox that is not under its network policies.
                let message = format!("Failed to apply network policies: {error}");
                self.events.record(
                    &pod_reference(pod, None),
                    WARNING,
                    "FailedNetworkPolicy",
                    &*message,
                );
                if let Err(error) = self.runtime.stop_pod_sandbox(id).await {
                    tracing::warn!(sandbox = %id, error = %error.message, "sandbox not stopped");
                }
                return Err(SyncError(message));
            }
            Err(error) => self.host_ports_failed(pod, &error),
        }
        Ok(())
    }

    fn host_ports_failed(&self, pod: &Pod, error: &NetworkError) {
        self.events.record(
            &pod_reference(pod, None),
            WARNING,
            "FailedHostPorts",
            format!("Failed to forward host ports: {error}"),
        );
    }

    /// Writes the pod's hosts file and returns its path.
    fn write_hosts_file(&self, pod: &Pod, pod_ips: &[String]) -> Result<PathBuf, String> {
        let aliases = pod
            .spec
            .as_ref()
            .and_then(|s| s.host_aliases.as_deref())
            .unwrap_or_default();
        let content = if is_host_network(pod) {
            let node_hosts = std::fs::read(NODE_HOSTS).unwrap_or_default();
            host_network_hosts(&node_hosts, aliases)
        } else {
            let (hostname, domain) =
                pod_hostname_and_domain(pod, &self.config.cluster_dns.get().domain)
                    .map_err(|e| e.to_string())?;
            managed_hosts(pod_ips, &hostname, &domain, aliases)
        };
        let dir = pod_dir(&self.config.root_dir, uid(pod)).map_err(|e| e.to_string())?;
        let path = dir.join("etc-hosts");
        Place::of(&self.config.root_dir, &path)
            .and_then(|file| file.write(&content, 0o644))
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
        Ok(path)
    }

    /// Creates the file the container writes its termination message to.
    fn create_termination_log(&self, pod: &Pod, container: &Container) -> Result<PathBuf, String> {
        let dir = pod_dir(&self.config.root_dir, uid(pod))
            .map_err(|e| e.to_string())?
            .join("containers")
            .join(&container.name);
        #[expect(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "low bits make the name"
        )]
        let path = dir.join(format!("{:08x}", self.clock.unix_nanos() as u32));
        Place::of(&self.config.root_dir, &path)
            .and_then(|file| file.write(b"", 0o666))
            .map_err(|e| format!("creating termination log {}: {e}", path.display()))?;
        Ok(path)
    }

    fn restart_count(&self, pod: &Pod, container: &Container, status: &RuntimePod) -> u32 {
        if let Some(record) = status.find(&container.name) {
            return u32::try_from(record.restart_count)
                .unwrap_or(0)
                .saturating_add(1);
        }
        // The runtime forgot the container; its logs still tell how often it ran.
        let dir = pod_log_dir(&self.config.pod_logs_dir, pod).join(&container.name);
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_suffix(".log")?
                    .parse::<u32>()
                    .ok()
            })
            .max()
            .map_or(0, |last| last.saturating_add(1))
    }

    /// Whether the container exited too recently to be started again, per its back-off.
    fn check_backoff(
        &self,
        pod: &Pod,
        container: &Container,
        kind: Kind,
        status: &RuntimePod,
    ) -> Result<(), StartError> {
        let Some(record) = status
            .find(&container.name)
            .filter(|r| r.state == State::Exited)
        else {
            return Ok(());
        };
        let finished = self.clock.instant_at(record.finished_at);
        let key = format!("{}_{}", describe(pod), container.name);
        if !self.backoff.is_in_backoff_since(&key, finished) {
            self.backoff.next(&key, finished);
            return Ok(());
        }
        self.events.record(
            &pod_reference(pod, Some(kind.field_path(&container.name))),
            WARNING,
            "BackOff",
            format!(
                "Back-off restarting failed container {} in pod {}",
                container.name,
                describe(pod)
            ),
        );
        let delay = self.backoff.get(&key);
        let remaining = delay.saturating_sub(Instant::now().saturating_duration_since(finished));
        Err(StartError {
            failure: StartFailure {
                reason: "CrashLoopBackOff".to_owned(),
                message: format!(
                    "back-off {}s restarting failed container={} pod={}",
                    delay.as_secs(),
                    container.name,
                    describe(pod)
                ),
            },
            retry_after: remaining.max(Duration::from_secs(1)),
        })
    }

    /// When the last sandbox of the pod ended, or now if it is only about to; `None` before
    /// the first one.
    fn sandbox_ended(&self, status: &RuntimePod) -> Option<Instant> {
        if status.sandboxes.is_empty() {
            return None;
        }
        let is_running = |record: &ContainerRecord| record.state == State::Running;
        if status.has_ready_sandbox() || status.containers.iter().any(is_running) {
            return Some(Instant::now());
        }
        let finished = status.containers.iter().map(|record| record.finished_at);
        let created = status.sandboxes.iter().map(|sandbox| sandbox.created_at);
        let last = finished.chain(created).max()?;
        Some(self.clock.instant_at(last))
    }

    /// Holds back what `plan` starts in a new sandbox when the last one ended too recently,
    /// per the pod's back-off. Returns how much longer that is.
    fn hold_sandbox(
        &self,
        pod: &Pod,
        ended: Instant,
        plan: &PodActions,
        failures: &mut HashMap<String, StartFailure>,
    ) -> Option<Duration> {
        let key = sandbox_backoff_key(pod);
        if !self.backoff.is_in_backoff_since(&key, ended) {
            return None;
        }
        self.events.record(
            &pod_reference(pod, None),
            WARNING,
            "BackOff",
            format!("Back-off re-creating the sandbox of pod {}", describe(pod)),
        );
        let delay = self.backoff.get(&key);
        let spec = pod.spec.as_ref()?;
        let init = spec.init_containers.as_deref().unwrap_or_default();
        let init = plan.init_containers_to_start.iter().map(|i| init.get(*i));
        let regular = plan.containers_to_start.iter();
        let regular = regular.map(|i| spec.containers.get(*i));
        for container in init.chain(regular).flatten() {
            let failure = StartFailure {
                reason: "CrashLoopBackOff".to_owned(),
                message: format!(
                    "back-off {}s re-creating the sandbox of pod={}",
                    delay.as_secs(),
                    describe(pod)
                ),
            };
            failures.insert(container.name.clone(), failure);
        }
        let remaining = delay.saturating_sub(Instant::now().saturating_duration_since(ended));
        Some(remaining.max(Duration::from_secs(1)))
    }

    /// Makes sure the images of the image volumes `container` mounts are on the node.
    async fn image_volumes(
        &self,
        pod: &Pod,
        container: &Container,
        sandbox: &Sandbox,
    ) -> Result<BTreeMap<String, v1::ImageSpec>, StartError> {
        let mut images = BTreeMap::new();
        let volumes = pod.spec.iter().flat_map(|s| s.volumes.iter().flatten());
        for volume in volumes {
            let Some(source) = &volume.image else {
                continue;
            };
            let mounted = container
                .volume_mounts
                .iter()
                .flatten()
                .any(|mount| mount.name == volume.name);
            if !mounted {
                continue;
            }
            let reference = source.reference.as_deref().unwrap_or_default();
            let present = self
                .images
                .ensure_reference(
                    pod,
                    reference,
                    source.pull_policy.as_deref(),
                    &pod_reference(pod, None),
                    &sandbox.config,
                )
                .await
                .map_err(|e| StartError::new(e.reason(), e.to_string()))?;
            let handler = self
                .runtime_handler(pod)
                .await
                .map_err(|e| StartError::new("CreateContainerConfigError", e.0))?;
            images.insert(
                volume.name.clone(),
                v1::ImageSpec {
                    image: present.reference,
                    user_specified_image: reference.to_owned(),
                    runtime_handler: handler,
                    annotations: pod
                        .metadata
                        .annotations
                        .clone()
                        .unwrap_or_default()
                        .into_iter()
                        .collect(),
                    ..v1::ImageSpec::default()
                },
            );
        }
        Ok(images)
    }

    /// Starts the container unless its back-off forbids it.
    async fn start_container(
        &self,
        context: &StartContext<'_>,
        container: &Container,
        kind: Kind,
        target: Option<&str>,
    ) -> Result<(), StartError> {
        self.check_backoff(context.pod, container, kind, context.status)?;
        crate::metrics::container_starting(kind.label());
        let started = Box::pin(self.start_new(context, container, kind, target)).await;
        if let Err(error) = &started {
            crate::metrics::container_not_started(kind.label(), &error.failure.reason);
        }
        started
    }

    #[expect(clippy::too_many_lines, reason = "one start, step by step")]
    async fn start_new(
        &self,
        context: &StartContext<'_>,
        container: &Container,
        kind: Kind,
        target: Option<&str>,
    ) -> Result<(), StartError> {
        let StartContext {
            pod,
            sandbox,
            status,
            volumes,
        } = *context;
        let object = pod_reference(pod, Some(kind.field_path(&container.name)));
        let image = Box::pin(self.images.ensure(pod, container, &object, &sandbox.config))
            .await
            .map_err(|e| StartError::new(e.reason(), e.to_string()))?;
        // An image that names no user runs as root.
        let image = PresentImage {
            uid: image.uid.or(image.username.is_empty().then_some(0)),
            ..image
        };

        let config_error = |message: String| {
            self.events
                .record(&object, WARNING, "Failed", format!("Error: {message}"));
            StartError::new("CreateContainerConfigError", message)
        };
        let host_ips = self.host_ips();
        let env = env::resolve(
            &EnvContext {
                client: &*self.client,
                pod,
                pod_ips: &sandbox.pod_ips,
                host_ips,
                allocatable: &self.allocatable,
                volumes,
            },
            container,
        )
        .await
        .map_err(|e| config_error(e.to_string()))?;
        let restart_count = self.restart_count(pod, container, status);
        let hosts_file = if sandbox.pod_ips.is_empty() {
            None
        } else {
            Some(
                self.write_hosts_file(pod, &sandbox.pod_ips)
                    .map_err(config_error)?,
            )
        };
        let termination_log = self
            .create_termination_log(pod, container)
            .map_err(config_error)?;
        let log_dir = pod_log_dir(&self.config.pod_logs_dir, pod).join(&container.name);
        Place::of(&self.config.pod_logs_dir, &log_dir)
            .and_then(|dir| dir.create_dirs())
            .map_err(|e| config_error(format!("creating {}: {e}", log_dir.display())))?;
        let target_id = target
            .and_then(|name| status.find(name))
            .filter(|r| r.state == State::Running)
            .map(|r| r.id.as_str());
        let image_volumes = self.image_volumes(pod, container, sandbox).await?;
        let recursive_read_only = self
            .recursive_read_only(pod)
            .await
            .map_err(|e| config_error(e.0))?;
        let volume_mounts = self
            .volumes
            .container_mounts(
                pod,
                container,
                &env,
                volumes,
                &image_volumes,
                recursive_read_only,
            )
            .map_err(|e| config_error(e.to_string()))?;
        let devices = self
            .volumes
            .container_devices(container, volumes)
            .map_err(|e| config_error(e.to_string()))?;
        let mut cdi_devices = self
            .dra
            .container_devices(pod, container)
            .map_err(|e| config_error(e.to_string()))?;
        let plugged = self
            .devices
            .container_devices(pod, container)
            .map_err(config_error)?;
        self.devices
            .pre_start(pod, container)
            .await
            .map_err(config_error)?;
        let (mut env, mut volume_mounts, mut devices) = (env, volume_mounts, devices);
        env.extend(plugged.envs);
        volume_mounts.extend(plugged.mounts);
        devices.extend(plugged.devices);
        cdi_devices.extend(plugged.cdi_devices);
        let mut config = generate::container_config(ContainerInputs {
            pod,
            container,
            image: &image,
            env,
            restart_count,
            volume_mounts,
            volume_groups: self.volumes.extra_groups(pod),
            devices,
            cdi_devices,
            annotations: plugged.annotations,
            hosts_file: hosts_file.as_deref(),
            termination_log: Some(&termination_log),
            node_memory_bytes: self.node_memory_bytes,
            shared_swap_bytes: self.shared_swap_bytes,
            huge_page_sizes: &self.huge_page_sizes,
            seccomp_default: self.config.seccomp_default,
            target_id,
        })
        .map_err(|e| config_error(e.to_string()))?;
        if userns::wanted(pod) {
            let user_namespace = self
                .user_namespaces
                .mapping(uid(pod))
                .map_err(|e| config_error(e.to_string()))?;
            userns::apply_to_container(&mut config, &user_namespace);
        }
        let (cpuset_cpus, cpuset_mems) = self.resources.cpuset(pod, container);
        let limits = config.linux.as_mut().and_then(|l| l.resources.as_mut());
        if let Some(limits) = limits {
            if let Some(cpus) = cpuset_cpus {
                limits.cpuset_cpus = cpus;
            }
            if let Some(mems) = cpuset_mems {
                limits.cpuset_mems = mems;
            }
        }

        let failed = |reason: &str, error: RuntimeError| {
            self.events.record(
                &object,
                WARNING,
                "Failed",
                format!("Error: {}", error.message),
            );
            StartError::new(reason, error.message)
        };
        let id = self
            .runtime
            .create_container(&sandbox.id, config, sandbox.config.clone())
            .await
            .map_err(|e| failed("CreateContainerError", e))?;
        self.events
            .record(&object, NORMAL, "Created", "Container created");
        if kind != Kind::Ephemeral
            && let Err(error) = self.allocations.set_actuated(
                uid(pod),
                &container.name,
                resize::desired_amounts(pod, container),
            )
        {
            tracing::warn!(pod = %describe(pod), %error, "container resources not recorded");
        }
        self.runtime
            .start_container(&id)
            .await
            .map_err(|e| failed("RunContainerError", e))?;
        self.events
            .record(&object, NORMAL, "Started", "Container started");

        let post_start = container
            .lifecycle
            .as_ref()
            .and_then(|l| l.post_start.as_ref());
        if let Some(handler) = post_start {
            // The hook has as long as it takes: the container counts as started only
            // once it returned.
            let hook = self.run_handler(
                handler,
                container,
                &id,
                &sandbox.pod_ips,
                Duration::ZERO,
                Some(&object),
            );
            let outcome = Box::pin(hook).await;
            if let Err(message) = outcome {
                self.events.record(
                    &object,
                    WARNING,
                    "FailedPostStartHook",
                    "PostStartHook failed",
                );
                let record = ContainerRecord {
                    id,
                    name: container.name.clone(),
                    sandbox_id: sandbox.id.clone(),
                    state: State::Running,
                    created_at: 0,
                    started_at: 0,
                    finished_at: 0,
                    exit_code: 0,
                    image: String::new(),
                    image_ref: String::new(),
                    reason: String::new(),
                    message: String::new(),
                    hash: 0,
                    restart_count: 0,
                    resources: None,
                    user: None,
                    stop_signal: None,
                };
                let killed = self
                    .kill_container(
                        Some(pod),
                        &record,
                        "FailedPostStartHook",
                        KillReason::FailedPostStartHook,
                        None,
                        &sandbox.pod_ips,
                    )
                    .await;
                if let Err(error) = killed {
                    tracing::debug!(%error, "killing container after its post-start hook failed");
                }
                return Err(StartError::new("PostStartHookError", message));
            }
        }
        Ok(())
    }

    /// Finds what the pod's granted resources ask of this sync, reports a resize that
    /// begins or has ended, and adds the restarts it needs to `actions`.
    fn plan_resize(
        &self,
        pod: &Pod,
        status: &RuntimePod,
        actions: &mut PodActions,
    ) -> resize::Plan {
        let mut resize = resize::plan(pod, status, &self.allocations, self.config.pod_pids_limit);
        resize.volumes = self.volumes.memory_volume_resizes(pod);
        let generation = self.allocations.generation(pod).unwrap_or(0);
        let object = pod_reference(pod, None);
        if resize.is_empty() {
            if self.allocations.complete(uid(pod)) {
                self.events.record(
                    &object,
                    NORMAL,
                    "ResizeCompleted",
                    resize::event_message("Pod resize completed", pod, generation, ""),
                );
            }
        } else if self.allocations.start(uid(pod)) {
            self.events.record(
                &object,
                NORMAL,
                "ResizeStarted",
                resize::event_message("Pod resize started", pod, generation, ""),
            );
        }
        let default_spec = PodSpec::default();
        let spec = pod.spec.as_ref().unwrap_or(&default_spec);
        for id in &resize.restarts {
            let Some(record) = status.containers.iter().find(|r| r.id == *id) else {
                continue;
            };
            if actions.containers_to_kill.iter().any(|kill| kill.id == *id) {
                continue;
            }
            actions.containers_to_kill.push(Kill {
                id: id.clone(),
                name: record.name.clone(),
                message: format!("Container {} resize requires restart", record.name),
                reason: KillReason::Unspecified,
            });
            let init = spec.init_containers.as_deref().unwrap_or_default();
            if let Some(index) = init.iter().position(|c| c.name == record.name) {
                if !actions.init_containers_to_start.contains(&index) {
                    actions.init_containers_to_start.push(index);
                }
            } else if let Some(index) = spec.containers.iter().position(|c| c.name == record.name)
                && !actions.containers_to_start.contains(&index)
            {
                actions.containers_to_start.push(index);
            }
        }
        resize
    }

    fn has_lost_link(&self, pod: &Pod, status: &RuntimePod) -> bool {
        // There are none unless the newest sandbox is ready.
        let ips: Vec<IpAddr> = status.ips.iter().filter_map(|ip| ip.parse().ok()).collect();
        let newest = status.sandboxes.first();
        self.pod_network
            .as_ref()
            .zip(newest)
            .is_some_and(|(network, sandbox)| network.has_lost_link(&sandbox.id, pod, &ips))
    }

    /// Brings the runtime to what the pod asks for, or with `restart_all` to nothing but
    /// its sandbox, short of starting containers: that is left to [`Syncer::start`].
    pub(crate) async fn sync(
        self: &Arc<Self>,
        pod: &Arc<Pod>,
        status: &RuntimePod,
        probes: &dyn ProbeView,
        failures: &mut HashMap<String, StartFailure>,
        restart_all: bool,
    ) -> Result<Synced, SyncError> {
        // A running sandbox that was made without the user namespace the pod asks for
        // (by an agent that knew none) is not added to and not kept: the next sync
        // finds it stopped and makes one in a namespace.
        if userns::wanted(pod)
            && status.has_ready_sandbox()
            && !self
                .user_namespaces
                .recorded(uid(pod))
                .map_err(|error| SyncError(error.to_string()))?
        {
            self.events.record(
                &pod_reference(pod, None),
                NORMAL,
                "SandboxChanged",
                "Pod sandbox runs without the user namespace of `hostUsers: false`, it will \
                 be killed and re-created.",
            );
            Box::pin(self.kill_pod(Some(pod), status, None)).await?;
            return Ok(Synced::Done(Some(SANDBOX_RECREATE_DELAY)));
        }
        // The runtime goes on reporting the address of a pod that has lost its link.
        if self.has_lost_link(pod, status) {
            self.events.record(
                &pod_reference(pod, None),
                WARNING,
                "SandboxChanged",
                "The network link of the pod was deleted, its sandbox will be killed and \
                 re-created.",
            );
            Box::pin(self.kill_pod(Some(pod), status, None)).await?;
            return Ok(Synced::Done(Some(SANDBOX_RECREATE_DELAY)));
        }
        let mut plan = if restart_all {
            actions::reset(pod, status)
        } else {
            actions::compute(pod, status, probes)
        };
        let default_spec = PodSpec::default();
        let spec = pod.spec.as_ref().unwrap_or(&default_spec);
        let resize = if restart_all || plan.kill_pod || plan.create_sandbox {
            None
        } else {
            Some(self.plan_resize(pod, status, &mut plan))
        };
        let ended = self.sandbox_ended(status).filter(|_| plan.create_sandbox);
        let held = ended.and_then(|ended| self.hold_sandbox(pod, ended, &plan, failures));
        if plan.create_sandbox && !plan.sandbox_id.is_empty() && held.is_none() {
            self.events.record(
                &pod_reference(pod, None),
                NORMAL,
                "SandboxChanged",
                "Pod sandbox changed, it will be killed and re-created.",
            );
        }
        if plan.kill_pod {
            Box::pin(self.kill_pod(Some(pod), status, None)).await?;
            if plan.create_sandbox {
                // A new sandbox runs the init containers again.
                let log_dir = pod_log_dir(&self.config.pod_logs_dir, pod);
                for record in &status.containers {
                    let is_init = spec
                        .init_containers
                        .iter()
                        .flatten()
                        .any(|c| c.name == record.name);
                    if is_init {
                        self.remove_container(record, Some(&log_dir)).await;
                    }
                }
            }
        } else {
            for kill in &plan.containers_to_kill {
                let Some(record) = status.containers.iter().find(|r| r.id == kill.id) else {
                    continue;
                };
                self.kill_container(
                    Some(pod),
                    record,
                    &kill.message,
                    kill.reason,
                    None,
                    &status.ips,
                )
                .await?;
            }
        }
        for reset in &plan.containers_to_reset {
            let Some(record) = status.containers.iter().find(|r| r.id == reset.id) else {
                continue;
            };
            if reset.kill {
                self.kill_container(
                    Some(pod),
                    record,
                    "",
                    KillReason::Unspecified,
                    Some(0),
                    &status.ips,
                )
                .await?;
            }
            // The logs stay until the pod goes.
            self.runtime.remove_container(&record.id).await?;
        }
        if !plan.containers_to_reset.is_empty() {
            return Ok(Synced::Done(Some(Duration::ZERO)));
        }
        self.collect_garbage(pod, status).await;
        if !plan.kill_pod && !plan.create_sandbox {
            self.keep_limits(pod).await?;
        }

        let mut retry: Option<Duration> = None;
        if let Some(resize) = resize.filter(resize::Plan::has_updates) {
            retry = Some(RECHECK_AFTER_RESIZE);
            if let Err(message) = resize::actuate(self, pod, &plan.sandbox_id, &resize).await
                && self.allocations.fail(uid(pod), &message)
            {
                let generation = self.allocations.generation(pod).unwrap_or(0);
                self.events.record(
                    &pod_reference(pod, None),
                    WARNING,
                    "ResizeError",
                    resize::event_message("Pod resize error", pod, generation, &message),
                );
            }
        }

        let nothing_to_start = plan.init_containers_to_start.is_empty()
            && plan.containers_to_start.is_empty()
            && plan.ephemeral_containers_to_start.is_empty();
        if nothing_to_start && !plan.create_sandbox {
            return Ok(Synced::Done(retry));
        }
        if held.is_some() {
            return Ok(Synced::Done(held));
        }
        let mut sandbox = if plan.create_sandbox {
            let creating = Box::pin(self.create_sandbox(pod, plan.attempt));
            let sandbox = crate::metrics::pod_started(creating).await?;
            if let Some(ended) = ended {
                self.backoff.next(&sandbox_backoff_key(pod), ended);
            }
            // The slice may have been removed meanwhile, as one without a pod: the runtime
            // then made it anew, without limits.
            self.keep_limits(pod).await?;
            sandbox
        } else {
            let id = &plan.sandbox_id;
            if !status.containers.iter().any(|c| c.sandbox_id == *id) {
                // Whoever made it may have been stopped before it was admitted.
                Box::pin(self.admit_sandbox(pod, id, &status.ips)).await?;
            }
            Sandbox {
                id: plan.sandbox_id.clone(),
                config: self.sandbox_config(pod, plan.attempt)?,
                pod_ips: status.ips.clone(),
            }
        };
        // The containers are told about the sandbox they join as it was created.
        if !plan.create_sandbox && userns::wanted(pod) {
            let user_namespace = self
                .user_namespaces
                .mapping(uid(pod))
                .map_err(|error| SyncError(error.to_string()))?;
            userns::apply_to_sandbox(&mut sandbox.config, &user_namespace);
        }
        if is_host_network(pod) {
            sandbox.pod_ips = self.host_ips().iter().map(ToString::to_string).collect();
        }
        Ok(Synced::Sandbox(Box::new(Prepared {
            plan,
            sandbox,
            retry,
        })))
    }

    /// Starts what the pod lacks in the sandbox that [`Syncer::sync`] prepared. Returns when
    /// to sync again if something was left undone.
    pub(crate) async fn start(
        self: &Arc<Self>,
        pod: &Arc<Pod>,
        status: &RuntimePod,
        volumes: &PodVolumes,
        prepared: Prepared,
        failures: &mut HashMap<String, StartFailure>,
    ) -> Result<Option<Duration>, SyncError> {
        let Prepared {
            plan,
            sandbox,
            mut retry,
        } = prepared;
        let default_spec = PodSpec::default();
        let spec = pod.spec.as_ref().unwrap_or(&default_spec);
        let mut note = |failures: &mut HashMap<String, StartFailure>,
                        name: &str,
                        outcome: Result<(), StartError>| {
            match outcome {
                Ok(()) => {
                    failures.remove(name);
                    true
                }
                Err(error) => {
                    tracing::debug!(
                        pod = %describe(pod),
                        container = name,
                        reason = %error.failure.reason,
                        message = %error.failure.message,
                        "container not started"
                    );
                    failures.insert(name.to_owned(), error.failure);
                    retry = Some(retry.map_or(error.retry_after, |r| r.min(error.retry_after)));
                    false
                }
            }
        };

        let context = StartContext {
            pod,
            sandbox: &sandbox,
            status,
            volumes,
        };
        let ephemeral = ephemeral_containers(pod);
        for index in &plan.ephemeral_containers_to_start {
            let Some((container, target)) = ephemeral.get(*index) else {
                continue;
            };
            let outcome = self
                .start_container(&context, container, Kind::Ephemeral, target.as_deref())
                .await;
            note(failures, &container.name, outcome);
        }
        for index in &plan.init_containers_to_start {
            let Some(container) = spec.init_containers.iter().flatten().nth(*index) else {
                continue;
            };
            let outcome = self
                .start_container(&context, container, Kind::Init, None)
                .await;
            if !note(failures, &container.name, outcome) && !is_restartable_init(container) {
                return Ok(retry);
            }
        }
        for index in &plan.containers_to_start {
            let Some(container) = spec.containers.get(*index) else {
                continue;
            };
            let outcome = self
                .start_container(&context, container, Kind::Regular, None)
                .await;
            note(failures, &container.name, outcome);
        }
        Ok(retry)
    }
}
