//! An in-memory runtime that keeps sandboxes, containers and images the way a CRI runtime
//! does, for tests of everything above the [`Runtime`] seam.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::sync::mpsc;

use super::creations::Creations;
use super::v1::{ContainerEventType, ContainerState, NamespaceMode, PodSandboxState};
use super::{CniPlugins, ContainerEvents, ErrorKind, Result, Runtime, RuntimeError, v1};
use crate::Clock;
use crate::pod::runtime_pod::POD_UID_LABEL;

/// Exit code of a container that ended on SIGTERM.
pub const EXIT_SIGTERM: i32 = 143;
/// Exit code of a container that was killed.
pub const EXIT_SIGKILL: i32 = 137;

/// Events a slow subscriber may leave unread before it is dropped.
const EVENT_BUFFER: usize = 1024;

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The command runs this long; longer than the caller's timeout fails the call.
    pub duration: Duration,
}

impl ExecResult {
    #[must_use]
    pub fn exit(exit_code: i32) -> Self {
        Self {
            exit_code,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration: Duration::ZERO,
        }
    }
}

type ExecHandler = Box<dyn Fn(&str, &[String]) -> ExecResult + Send + Sync>;
type SandboxObserver = Box<dyn Fn(&v1::PodSandboxConfig) + Send + Sync>;

#[derive(Debug, Clone)]
struct Sandbox {
    config: v1::PodSandboxConfig,
    runtime_handler: String,
    state: PodSandboxState,
    created_at: i64,
    ip: String,
}

#[derive(Debug, Clone)]
struct Container {
    sandbox_id: String,
    config: v1::ContainerConfig,
    state: ContainerState,
    created_at: i64,
    started_at: i64,
    finished_at: i64,
    exit_code: i32,
    reason: String,
    message: String,
    image_id: String,
}

#[derive(Default)]
struct State {
    next_id: u64,
    sandboxes: BTreeMap<String, Sandbox>,
    containers: BTreeMap<String, Container>,
    images: BTreeMap<String, v1::Image>,
    /// Images a pull can fetch, by the name asked for.
    registry: BTreeMap<String, v1::Image>,
    /// Exit codes for containers of a name, consumed one per start: the container exits by
    /// itself as soon as it has started.
    exit_plans: HashMap<String, VecDeque<i32>>,
    ignore_sigterm: Vec<String>,
    sandbox_stop_takes: Duration,
    sandbox_creation_takes: Duration,
    container_creation_takes: Duration,
    container_start_takes: Duration,
    failures: HashMap<&'static str, VecDeque<RuntimeError>>,
    /// How many more calls of a method panic.
    panics: HashMap<&'static str, u32>,
    calls: Vec<String>,
    subscribers: Vec<mpsc::Sender<Result<v1::ContainerEventResponse>>>,
    runtime_ready: bool,
    network_ready: bool,
    pull_auth: Vec<Option<v1::AuthConfig>>,
    image_fs: v1::ImageFsInfoResponse,
    container_stats: Vec<v1::ContainerStats>,
    runtime_handlers: Vec<v1::RuntimeHandler>,
    runtime_features: Option<v1::RuntimeFeatures>,
    cni_plugins: Option<CniPlugins>,
}

pub struct FakeRuntime {
    clock: Clock,
    state: Mutex<State>,
    exec: Mutex<Option<ExecHandler>>,
    sandbox_made: Mutex<Option<SandboxObserver>>,
    creations: Arc<Creations>,
}

fn not_found(what: &str, id: &str) -> RuntimeError {
    RuntimeError::new(ErrorKind::NotFound, format!("{what} {id:?} not found"))
}

fn matches_labels(have: &HashMap<String, String>, want: &HashMap<String, String>) -> bool {
    want.iter().all(|(k, v)| have.get(k) == Some(v))
}

impl State {
    fn enter(&mut self, method: &'static str, detail: &str) -> Result<()> {
        self.calls.push(if detail.is_empty() {
            method.to_owned()
        } else {
            format!("{method} {detail}")
        });
        self.may_panic(method);
        match self.failures.get_mut(method).and_then(VecDeque::pop_front) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn may_panic(&mut self, method: &'static str) {
        if let Some(left) = self.panics.get_mut(method).filter(|left| **left > 0) {
            *left -= 1;
            panic!("{method} brings its caller down");
        }
    }

    fn id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }

    fn sandbox_status(&self, id: &str) -> Option<v1::PodSandboxStatus> {
        let sandbox = self.sandboxes.get(id)?;
        let options = sandbox
            .config
            .linux
            .as_ref()
            .and_then(|linux| linux.security_context.as_ref())
            .and_then(|context| context.namespace_options.clone())
            .unwrap_or_default();
        Some(v1::PodSandboxStatus {
            id: id.to_owned(),
            metadata: sandbox.config.metadata.clone(),
            state: sandbox.state.into(),
            created_at: sandbox.created_at,
            network: Some(v1::PodSandboxNetworkStatus {
                ip: sandbox.ip.clone(),
                additional_ips: Vec::new(),
            }),
            linux: Some(v1::LinuxPodSandboxStatus {
                namespaces: Some(v1::Namespace {
                    options: Some(options),
                }),
            }),
            labels: sandbox.config.labels.clone(),
            annotations: sandbox.config.annotations.clone(),
            runtime_handler: sandbox.runtime_handler.clone(),
        })
    }

    fn container_status(&self, id: &str) -> Option<v1::ContainerStatus> {
        let container = self.containers.get(id)?;
        Some(v1::ContainerStatus {
            id: id.to_owned(),
            metadata: container.config.metadata.clone(),
            state: container.state.into(),
            created_at: container.created_at,
            started_at: container.started_at,
            finished_at: container.finished_at,
            exit_code: container.exit_code,
            image: container.config.image.clone(),
            image_ref: container.image_id.clone(),
            image_id: container.image_id.clone(),
            reason: container.reason.clone(),
            message: container.message.clone(),
            labels: container.config.labels.clone(),
            annotations: container.config.annotations.clone(),
            mounts: container.config.mounts.clone(),
            resources: Some(v1::ContainerResources {
                linux: container
                    .config
                    .linux
                    .as_ref()
                    .and_then(|linux| linux.resources.clone()),
                windows: None,
            }),
            user: container
                .config
                .linux
                .as_ref()
                .and_then(|linux| linux.security_context.as_ref())
                .map(|context| v1::ContainerUser {
                    linux: Some(v1::LinuxContainerUser {
                        uid: context.run_as_user.map_or(0, |user| user.value),
                        gid: context.run_as_group.map_or(0, |group| group.value),
                        supplemental_groups: context.supplemental_groups.clone(),
                    }),
                }),
            stop_signal: container.config.stop_signal,
            log_path: self
                .sandboxes
                .get(&container.sandbox_id)
                .map(|sandbox| {
                    format!(
                        "{}/{}",
                        sandbox.config.log_directory.trim_end_matches('/'),
                        container.config.log_path
                    )
                })
                .unwrap_or_default(),
        })
    }

    fn emit(&mut self, container_id: &str, sandbox_id: &str, kind: ContainerEventType, now: i64) {
        let event = v1::ContainerEventResponse {
            container_id: container_id.to_owned(),
            container_event_type: kind.into(),
            created_at: now,
            pod_sandbox_status: self.sandbox_status(sandbox_id),
            containers_statuses: self
                .containers
                .iter()
                .filter(|(_, c)| c.sandbox_id == sandbox_id)
                .filter_map(|(id, _)| self.container_status(id))
                .collect(),
        };
        self.subscribers
            .retain(|subscriber| subscriber.try_send(Ok(event.clone())).is_ok());
    }

    fn finish(&mut self, id: &str, exit_code: i32, reason: &str, now: i64) {
        let Some(container) = self.containers.get_mut(id) else {
            return;
        };
        if container.state != ContainerState::ContainerRunning {
            return;
        }
        container.state = ContainerState::ContainerExited;
        container.finished_at = now;
        container.exit_code = exit_code;
        container.reason = if reason.is_empty() {
            if exit_code == 0 { "Completed" } else { "Error" }.to_owned()
        } else {
            reason.to_owned()
        };
        let sandbox_id = container.sandbox_id.clone();
        self.emit(
            id,
            &sandbox_id,
            ContainerEventType::ContainerStoppedEvent,
            now,
        );
    }
}

impl FakeRuntime {
    #[must_use]
    pub fn new(clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            clock,
            state: Mutex::new(State {
                runtime_ready: true,
                network_ready: true,
                ..State::default()
            }),
            exec: Mutex::new(None),
            sandbox_made: Mutex::new(None),
            creations: Arc::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes `name` pullable, with the given image user.
    pub fn add_registry_image(&self, name: &str, uid: Option<i64>, username: &str) {
        let image = v1::Image {
            id: format!("sha256:{name}"),
            repo_tags: vec![name.to_owned()],
            repo_digests: vec![format!("{name}@sha256:{name}")],
            size: 1,
            uid: uid.map(|value| v1::Int64Value { value }),
            username: username.to_owned(),
            ..v1::Image::default()
        };
        self.state().registry.insert(name.to_owned(), image);
    }

    /// Makes `name` present on the node without a pull.
    pub fn add_local_image(&self, name: &str) {
        self.add_registry_image(name, None, "");
        let mut state = self.state();
        if let Some(image) = state.registry.get(name).cloned() {
            state.images.insert(name.to_owned(), image);
        }
    }

    /// Replaces a present image, as a runtime with more to tell would report it.
    pub fn set_image(&self, name: &str, image: v1::Image) {
        self.state().images.insert(name.to_owned(), image);
    }

    pub fn set_image_fs(&self, info: v1::ImageFsInfoResponse) {
        self.state().image_fs = info;
    }

    /// What the runtime reports about its handlers; nothing until this is called.
    pub fn set_runtime_handlers(&self, handlers: Vec<v1::RuntimeHandler>) {
        self.state().runtime_handlers = handlers;
    }

    /// What the runtime reports to support as a whole; nothing until this is called.
    pub fn set_runtime_features(&self, features: v1::RuntimeFeatures) {
        self.state().runtime_features = Some(features);
    }

    /// Where the runtime looks for CNI plugins; it does not tell until this is called.
    pub fn set_cni_plugins(&self, plugins: CniPlugins) {
        self.state().cni_plugins = Some(plugins);
    }

    /// What the runtime says its containers use, by the id in the attributes.
    pub fn set_container_stats(&self, stats: Vec<v1::ContainerStats>) {
        self.state().container_stats = stats;
    }

    /// A container `name` that runs in a sandbox of its own for the pod with `pod_uid`;
    /// returns the ids of both.
    pub fn add_running(&self, pod_uid: &str, name: &str) -> (String, String) {
        let now = self.clock.unix_nanos();
        let labels = HashMap::from([(POD_UID_LABEL.to_owned(), pod_uid.to_owned())]);
        let mut state = self.state();
        let sandbox_id = state.id("sandbox");
        let config = v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                uid: pod_uid.to_owned(),
                ..v1::PodSandboxMetadata::default()
            }),
            labels: labels.clone(),
            ..v1::PodSandboxConfig::default()
        };
        state.sandboxes.insert(
            sandbox_id.clone(),
            Sandbox {
                config,
                runtime_handler: String::new(),
                state: PodSandboxState::SandboxReady,
                created_at: now,
                ip: String::new(),
            },
        );
        let id = state.id("container");
        let config = v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: name.to_owned(),
                attempt: 0,
            }),
            labels,
            ..v1::ContainerConfig::default()
        };
        state.containers.insert(
            id.clone(),
            Container {
                sandbox_id: sandbox_id.clone(),
                config,
                state: ContainerState::ContainerRunning,
                created_at: now,
                started_at: now,
                finished_at: 0,
                exit_code: 0,
                reason: String::new(),
                message: String::new(),
                image_id: String::new(),
            },
        );
        (sandbox_id, id)
    }

    pub fn remove_local_image(&self, name: &str) {
        self.state().images.remove(name);
    }

    /// The next call of `method` (the CRI name, `"CreateContainer"`) fails with `error`.
    pub fn fail_next(&self, method: &'static str, error: RuntimeError) {
        self.state()
            .failures
            .entry(method)
            .or_default()
            .push_back(error);
    }

    /// Runs `observer` for every sandbox before its creation returns.
    pub fn on_sandbox(&self, observer: impl Fn(&v1::PodSandboxConfig) + Send + Sync + 'static) {
        *self
            .sandbox_made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(observer));
    }

    /// The next `times` calls of `method` panic, and with them the task that makes them.
    pub fn panic_next(&self, method: &'static str, times: u32) {
        self.state().panics.insert(method, times);
    }

    /// Containers named `name` exit by themselves right after each start, with these codes
    /// in order; once the plan is used up they keep running.
    pub fn plan_exits(&self, name: &str, codes: &[i32]) {
        self.state()
            .exit_plans
            .insert(name.to_owned(), codes.iter().copied().collect());
    }

    /// Stopping a sandbox takes so long from now on.
    pub fn stop_sandboxes_in(&self, takes: Duration) {
        self.state().sandbox_stop_takes = takes;
    }

    /// Making a container takes so long from now on. It is finished whatever becomes of its
    /// sandbox meanwhile, as containerd does.
    pub fn create_containers_in(&self, takes: Duration) {
        self.state().container_creation_takes = takes;
    }

    /// Making a sandbox takes so long from now on.
    pub fn create_sandboxes_in(&self, takes: Duration) {
        self.state().sandbox_creation_takes = takes;
    }

    /// Starting a container takes so long from now on.
    pub fn start_containers_in(&self, takes: Duration) {
        self.state().container_start_takes = takes;
    }

    /// The runtime knows the sandbox no more, and still its containers.
    pub fn forget_sandbox(&self, sandbox_id: &str) {
        self.state().sandboxes.remove(sandbox_id);
    }

    /// Containers named `name` do not react to the stop signal and are killed after the
    /// grace period.
    pub fn ignore_sigterm(&self, name: &str) {
        self.state().ignore_sigterm.push(name.to_owned());
    }

    pub fn set_exec(
        &self,
        handler: impl Fn(&str, &[String]) -> ExecResult + Send + Sync + 'static,
    ) {
        *self
            .exec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(handler));
    }

    pub fn set_ready(&self, runtime_ready: bool, network_ready: bool) {
        let mut state = self.state();
        state.runtime_ready = runtime_ready;
        state.network_ready = network_ready;
    }

    /// Ends the running container named `name` as if its process had exited.
    pub fn exit_container(&self, name: &str, exit_code: i32) {
        self.exit_container_with(name, exit_code, "");
    }

    pub fn exit_container_with(&self, name: &str, exit_code: i32, reason: &str) {
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        let running: Vec<String> = state
            .containers
            .iter()
            .filter(|(_, c)| {
                c.state == ContainerState::ContainerRunning
                    && c.config.metadata.as_ref().is_some_and(|m| m.name == name)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in running {
            state.finish(&id, exit_code, reason, now);
        }
    }

    /// Has the sandbox lose the process that holds it, and nothing else.
    pub fn lose_sandbox(&self, sandbox_id: &str) {
        if let Some(sandbox) = self.state().sandboxes.get_mut(sandbox_id) {
            sandbox.state = PodSandboxState::SandboxNotready;
        }
    }

    /// Drops every event subscription, as a restarting runtime does.
    pub fn close_event_streams(&self) {
        self.state().subscribers.clear();
    }

    /// The calls made so far, as `Method detail`.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.state().calls.clone()
    }

    pub fn clear_calls(&self) {
        self.state().calls.clear();
    }

    /// The credentials each pull was made with.
    #[must_use]
    pub fn pull_auth(&self) -> Vec<Option<v1::AuthConfig>> {
        self.state().pull_auth.clone()
    }

    /// Statuses of all containers named `name`, oldest first.
    #[must_use]
    pub fn containers_named(&self, name: &str) -> Vec<v1::ContainerStatus> {
        let state = self.state();
        let mut found: Vec<_> = state
            .containers
            .iter()
            .filter(|(_, c)| c.config.metadata.as_ref().is_some_and(|m| m.name == name))
            .filter_map(|(id, _)| state.container_status(id))
            .collect();
        found.sort_by_key(|status| status.created_at);
        found
    }

    /// The configuration the newest container named `name` was created with.
    #[must_use]
    pub fn container_config(&self, name: &str) -> Option<v1::ContainerConfig> {
        let state = self.state();
        state
            .containers
            .values()
            .filter(|c| c.config.metadata.as_ref().is_some_and(|m| m.name == name))
            .max_by_key(|c| c.created_at)
            .map(|c| c.config.clone())
    }

    #[must_use]
    pub fn sandbox_configs(&self) -> Vec<v1::PodSandboxConfig> {
        self.state()
            .sandboxes
            .values()
            .map(|sandbox| sandbox.config.clone())
            .collect()
    }

    #[must_use]
    pub fn sandbox_statuses(&self) -> Vec<v1::PodSandboxStatus> {
        let state = self.state();
        state
            .sandboxes
            .keys()
            .filter_map(|id| state.sandbox_status(id))
            .collect()
    }
}

struct EventStream(mpsc::Receiver<Result<v1::ContainerEventResponse>>);

impl futures_core::Stream for EventStream {
    type Item = Result<v1::ContainerEventResponse>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

impl Runtime for FakeRuntime {
    async fn version(&self) -> Result<v1::VersionResponse> {
        self.state().enter("Version", "")?;
        Ok(v1::VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: "fake".to_owned(),
            runtime_version: "1.2.3".to_owned(),
            runtime_api_version: "v1".to_owned(),
        })
    }

    async fn status(&self) -> Result<v1::RuntimeStatus> {
        let mut state = self.state();
        state.enter("Status", "")?;
        let condition = |name: &str, status: bool| v1::RuntimeCondition {
            r#type: name.to_owned(),
            status,
            reason: if status { "" } else { "NotReady" }.to_owned(),
            message: if status { "" } else { "not ready" }.to_owned(),
        };
        Ok(v1::RuntimeStatus {
            conditions: vec![
                condition("RuntimeReady", state.runtime_ready),
                condition("NetworkReady", state.network_ready),
            ],
        })
    }

    async fn runtime_handlers(&self) -> Result<Vec<v1::RuntimeHandler>> {
        Ok(self.state().runtime_handlers.clone())
    }

    async fn runtime_features(&self) -> Result<Option<v1::RuntimeFeatures>> {
        let mut state = self.state();
        state.may_panic("RuntimeFeatures");
        Ok(state.runtime_features)
    }

    async fn cni_plugins(&self) -> Result<Option<CniPlugins>> {
        Ok(self.state().cni_plugins.clone())
    }

    async fn runtime_config(&self) -> Result<v1::RuntimeConfigResponse> {
        self.state().enter("RuntimeConfig", "")?;
        Ok(v1::RuntimeConfigResponse {
            linux: Some(v1::LinuxRuntimeConfiguration {
                cgroup_driver: v1::CgroupDriver::Systemd.into(),
            }),
        })
    }

    async fn run_pod_sandbox(
        &self,
        config: v1::PodSandboxConfig,
        runtime_handler: String,
    ) -> Result<String> {
        let takes = {
            let mut state = self.state();
            let name = config.metadata.as_ref().map(|m| m.name.clone());
            state.enter("RunPodSandbox", name.as_deref().unwrap_or_default())?;
            state.sandbox_creation_takes
        };
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        // containerd takes such a parent and fails later, when it is asked for the figures
        // of any sandbox.
        let parent = config.linux.as_ref().map(|linux| &*linux.cgroup_parent);
        if let Some(parent) = parent.filter(|it| !it.is_empty() && !it.starts_with('/')) {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                format!("invalid group path {parent:?}"),
            ));
        }
        let host_network = config
            .linux
            .as_ref()
            .and_then(|linux| linux.security_context.as_ref())
            .and_then(|context| context.namespace_options.as_ref())
            .is_some_and(|options| options.network == i32::from(NamespaceMode::Node));
        let id = state.id("sandbox");
        let ip = if host_network {
            String::new()
        } else {
            format!("10.88.0.{}", state.next_id)
        };
        if let Some(observer) = &*self
            .sandbox_made
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            observer(&config);
        }
        state.sandboxes.insert(
            id.clone(),
            Sandbox {
                config,
                runtime_handler,
                state: PodSandboxState::SandboxReady,
                created_at: now,
                ip,
            },
        );
        Ok(id)
    }

    async fn stop_pod_sandbox(&self, sandbox_id: &str) -> Result<()> {
        let takes = {
            let mut state = self.state();
            state.enter("StopPodSandbox", sandbox_id)?;
            state.sandbox_stop_takes
        };
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        let running: Vec<String> = state
            .containers
            .iter()
            .filter(|(_, c)| c.sandbox_id == sandbox_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in running {
            state.finish(&id, EXIT_SIGKILL, "", now);
        }
        if let Some(sandbox) = state.sandboxes.get_mut(sandbox_id) {
            sandbox.state = PodSandboxState::SandboxNotready;
            sandbox.ip.clear();
        }
        Ok(())
    }

    async fn remove_pod_sandbox(&self, sandbox_id: &str) -> Result<()> {
        let mut state = self.state();
        state.enter("RemovePodSandbox", sandbox_id)?;
        if state
            .sandboxes
            .get(sandbox_id)
            .is_some_and(|sandbox| sandbox.state == PodSandboxState::SandboxReady)
        {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                format!("sandbox {sandbox_id:?} is still running"),
            ));
        }
        state.containers.retain(|_, c| c.sandbox_id != sandbox_id);
        state.sandboxes.remove(sandbox_id);
        Ok(())
    }

    async fn pod_sandbox_status(&self, sandbox_id: &str) -> Result<v1::PodSandboxStatus> {
        let mut state = self.state();
        state.enter("PodSandboxStatus", sandbox_id)?;
        state
            .sandbox_status(sandbox_id)
            .ok_or_else(|| not_found("sandbox", sandbox_id))
    }

    async fn list_pod_sandbox(
        &self,
        filter: Option<v1::PodSandboxFilter>,
    ) -> Result<Vec<v1::PodSandbox>> {
        let mut state = self.state();
        state.enter("ListPodSandbox", "")?;
        let filter = filter.unwrap_or_default();
        Ok(state
            .sandboxes
            .iter()
            .filter(|(id, sandbox)| {
                (filter.id.is_empty() || **id == filter.id)
                    && filter
                        .state
                        .is_none_or(|want| want.state == i32::from(sandbox.state))
                    && matches_labels(&sandbox.config.labels, &filter.label_selector)
            })
            .map(|(id, sandbox)| v1::PodSandbox {
                id: id.clone(),
                metadata: sandbox.config.metadata.clone(),
                state: sandbox.state.into(),
                created_at: sandbox.created_at,
                labels: sandbox.config.labels.clone(),
                annotations: sandbox.config.annotations.clone(),
                runtime_handler: sandbox.runtime_handler.clone(),
            })
            .collect())
    }

    async fn create_container(
        &self,
        sandbox_id: &str,
        config: v1::ContainerConfig,
        _sandbox_config: v1::PodSandboxConfig,
    ) -> Result<String> {
        let _creation = self.creations.begin(sandbox_id);
        let (image_id, takes) = {
            let mut state = self.state();
            let name = config.metadata.as_ref().map(|m| m.name.clone());
            state.enter("CreateContainer", name.as_deref().unwrap_or_default())?;
            match state.sandboxes.get(sandbox_id) {
                None => return Err(not_found("sandbox", sandbox_id)),
                Some(sandbox) if sandbox.state != PodSandboxState::SandboxReady => {
                    return Err(RuntimeError::new(
                        ErrorKind::Other,
                        format!("sandbox {sandbox_id:?} is not ready"),
                    ));
                }
                Some(_) => {}
            }
            let image = config.image.as_ref().map(|spec| spec.image.clone());
            let image = image.unwrap_or_default();
            let Some(image_id) = state
                .images
                .iter()
                .find(|(name, found)| **name == image || found.id == image)
                .map(|(_, found)| found.id.clone())
            else {
                return Err(not_found("image", &image));
            };
            (image_id, state.container_creation_takes)
        };
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        let id = state.id("container");
        state.containers.insert(
            id.clone(),
            Container {
                sandbox_id: sandbox_id.to_owned(),
                config,
                state: ContainerState::ContainerCreated,
                created_at: now,
                started_at: 0,
                finished_at: 0,
                exit_code: 0,
                reason: String::new(),
                message: String::new(),
                image_id,
            },
        );
        state.emit(
            &id,
            sandbox_id,
            ContainerEventType::ContainerCreatedEvent,
            now,
        );
        Ok(id)
    }

    fn is_creating_in(&self, sandbox_id: &str) -> bool {
        self.creations.are_under_way(sandbox_id)
    }

    async fn start_container(&self, container_id: &str) -> Result<()> {
        let takes = {
            let mut state = self.state();
            state.enter("StartContainer", container_id)?;
            state.container_start_takes
        };
        if !takes.is_zero() {
            tokio::time::sleep(takes).await;
        }
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        let container = state
            .containers
            .get_mut(container_id)
            .ok_or_else(|| not_found("container", container_id))?;
        if container.state != ContainerState::ContainerCreated {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                format!("container {container_id:?} is not in the created state"),
            ));
        }
        container.state = ContainerState::ContainerRunning;
        container.started_at = now;
        let sandbox_id = container.sandbox_id.clone();
        let name = container.config.metadata.as_ref().map(|m| m.name.clone());
        state.emit(
            container_id,
            &sandbox_id,
            ContainerEventType::ContainerStartedEvent,
            now,
        );
        let planned = name
            .and_then(|name| state.exit_plans.get_mut(&name))
            .and_then(VecDeque::pop_front);
        if let Some(exit_code) = planned {
            state.finish(container_id, exit_code, "", now);
        }
        Ok(())
    }

    async fn stop_container(&self, container_id: &str, grace: Duration) -> Result<()> {
        let stubborn = {
            let mut state = self.state();
            state.enter(
                "StopContainer",
                &format!("{container_id} {}", grace.as_secs()),
            )?;
            let Some(container) = state.containers.get(container_id) else {
                return Ok(());
            };
            let name = container.config.metadata.as_ref().map(|m| m.name.clone());
            container.state == ContainerState::ContainerRunning
                && name.is_some_and(|name| state.ignore_sigterm.contains(&name))
        };
        if stubborn {
            tokio::time::sleep(grace).await;
        }
        let now = self.clock.unix_nanos();
        let exit_code = if stubborn { EXIT_SIGKILL } else { EXIT_SIGTERM };
        self.state().finish(container_id, exit_code, "", now);
        Ok(())
    }

    async fn remove_container(&self, container_id: &str) -> Result<()> {
        let now = self.clock.unix_nanos();
        let mut state = self.state();
        state.enter("RemoveContainer", container_id)?;
        state.finish(container_id, EXIT_SIGKILL, "", now);
        if let Some(container) = state.containers.remove(container_id) {
            state.emit(
                container_id,
                &container.sandbox_id,
                ContainerEventType::ContainerDeletedEvent,
                now,
            );
        }
        Ok(())
    }

    async fn list_containers(
        &self,
        filter: Option<v1::ContainerFilter>,
    ) -> Result<Vec<v1::Container>> {
        let mut state = self.state();
        state.enter("ListContainers", "")?;
        let filter = filter.unwrap_or_default();
        Ok(state
            .containers
            .iter()
            .filter(|(id, container)| {
                (filter.id.is_empty() || **id == filter.id)
                    && (filter.pod_sandbox_id.is_empty()
                        || container.sandbox_id == filter.pod_sandbox_id)
                    && filter
                        .state
                        .is_none_or(|want| want.state == i32::from(container.state))
                    && matches_labels(&container.config.labels, &filter.label_selector)
            })
            .map(|(id, container)| v1::Container {
                id: id.clone(),
                pod_sandbox_id: container.sandbox_id.clone(),
                metadata: container.config.metadata.clone(),
                image: container.config.image.clone(),
                image_ref: container.image_id.clone(),
                image_id: container.image_id.clone(),
                state: container.state.into(),
                created_at: container.created_at,
                labels: container.config.labels.clone(),
                annotations: container.config.annotations.clone(),
            })
            .collect())
    }

    async fn container_status(&self, container_id: &str) -> Result<v1::ContainerStatus> {
        let mut state = self.state();
        state.enter("ContainerStatus", container_id)?;
        state
            .container_status(container_id)
            .ok_or_else(|| not_found("container", container_id))
    }

    async fn update_container_resources(
        &self,
        container_id: &str,
        resources: v1::LinuxContainerResources,
    ) -> Result<()> {
        let mut state = self.state();
        state.enter(
            "UpdateContainerResources",
            &format!(
                "{container_id} shares={} quota={} memory={}",
                resources.cpu_shares, resources.cpu_quota, resources.memory_limit_in_bytes
            ),
        )?;
        let container = state
            .containers
            .get_mut(container_id)
            .ok_or_else(|| not_found("container", container_id))?;
        container
            .config
            .linux
            .get_or_insert_with(Default::default)
            .resources = Some(resources);
        Ok(())
    }

    async fn update_pod_sandbox_resources(
        &self,
        sandbox_id: &str,
        _overhead: Option<v1::LinuxContainerResources>,
        _resources: Option<v1::LinuxContainerResources>,
    ) -> Result<()> {
        self.state().enter("UpdatePodSandboxResources", sandbox_id)
    }

    async fn exec_sync(
        &self,
        container_id: &str,
        command: Vec<String>,
        timeout: Duration,
    ) -> Result<v1::ExecSyncResponse> {
        let name = {
            let mut state = self.state();
            state.enter("ExecSync", &format!("{container_id} {}", command.join(" ")))?;
            let container = state
                .containers
                .get(container_id)
                .ok_or_else(|| not_found("container", container_id))?;
            if container.state != ContainerState::ContainerRunning {
                return Err(RuntimeError::new(
                    ErrorKind::Other,
                    format!("container {container_id:?} is not running"),
                ));
            }
            container
                .config
                .metadata
                .as_ref()
                .map(|m| m.name.clone())
                .unwrap_or_default()
        };
        let result = self
            .exec
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or_else(|| ExecResult::exit(0), |handler| handler(&name, &command));
        if !timeout.is_zero() && result.duration > timeout {
            tokio::time::sleep(timeout).await;
            return Err(RuntimeError::new(
                ErrorKind::DeadlineExceeded,
                "command timed out",
            ));
        }
        tokio::time::sleep(result.duration).await;
        Ok(v1::ExecSyncResponse {
            stdout: result.stdout,
            stderr: result.stderr,
            exit_code: result.exit_code,
        })
    }

    async fn container_events(&self) -> Result<ContainerEvents> {
        let mut state = self.state();
        state.enter("GetContainerEvents", "")?;
        let (sender, receiver) = mpsc::channel(EVENT_BUFFER);
        state.subscribers.push(sender);
        Ok(Box::pin(EventStream(receiver)))
    }

    async fn image_status(&self, image: v1::ImageSpec) -> Result<Option<v1::Image>> {
        let mut state = self.state();
        state.enter("ImageStatus", &image.image)?;
        Ok(state
            .images
            .iter()
            .find(|(name, found)| **name == image.image || found.id == image.image)
            .map(|(_, found)| found.clone()))
    }

    async fn pull_image(
        &self,
        image: v1::ImageSpec,
        auth: Option<v1::AuthConfig>,
        _sandbox_config: Option<v1::PodSandboxConfig>,
    ) -> Result<String> {
        let mut state = self.state();
        state.pull_auth.push(auth);
        state.enter("PullImage", &image.image)?;
        let Some(found) = state.registry.get(&image.image).cloned() else {
            return Err(not_found("image", &image.image));
        };
        let id = found.id.clone();
        state.images.insert(image.image, found);
        Ok(id)
    }

    async fn list_images(&self) -> Result<Vec<v1::Image>> {
        let mut state = self.state();
        state.enter("ListImages", "")?;
        Ok(state.images.values().cloned().collect())
    }

    async fn remove_image(&self, image: v1::ImageSpec) -> Result<()> {
        let mut state = self.state();
        state.enter("RemoveImage", &image.image)?;
        state
            .images
            .retain(|name, found| *name != image.image && found.id != image.image);
        Ok(())
    }

    async fn image_fs_info(&self) -> Result<v1::ImageFsInfoResponse> {
        let mut state = self.state();
        state.enter("ImageFsInfo", "")?;
        Ok(state.image_fs.clone())
    }

    async fn list_container_stats(&self) -> Result<Vec<v1::ContainerStats>> {
        let mut state = self.state();
        state.enter("ListContainerStats", "")?;
        Ok(state.container_stats.clone())
    }

    async fn reopen_container_log(&self, container_id: &str) -> Result<()> {
        let mut state = self.state();
        state.enter("ReopenContainerLog", container_id)?;
        if state.containers.contains_key(container_id) {
            Ok(())
        } else {
            Err(not_found("container", container_id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox_config(name: &str) -> v1::PodSandboxConfig {
        v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                name: name.to_owned(),
                uid: format!("uid-{name}"),
                namespace: "default".to_owned(),
                attempt: 0,
            }),
            log_directory: format!("/var/log/pods/default_{name}_uid-{name}"),
            ..v1::PodSandboxConfig::default()
        }
    }

    fn container_config(name: &str, image: &str) -> v1::ContainerConfig {
        v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: name.to_owned(),
                attempt: 0,
            }),
            image: Some(v1::ImageSpec {
                image: image.to_owned(),
                ..v1::ImageSpec::default()
            }),
            log_path: format!("{name}/0.log"),
            ..v1::ContainerConfig::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn container_lifecycle_and_events() {
        let runtime = FakeRuntime::new(Clock::starting_at(1_000));
        runtime.add_local_image("busybox");
        let mut events = runtime.container_events().await.unwrap();
        let config = sandbox_config("web");
        let sandbox = runtime
            .run_pod_sandbox(config.clone(), String::new())
            .await
            .unwrap();
        let status = runtime.pod_sandbox_status(&sandbox).await.unwrap();
        assert_eq!(status.state, i32::from(PodSandboxState::SandboxReady));
        assert!(!status.network.unwrap().ip.is_empty());

        let missing = runtime
            .create_container(&sandbox, container_config("c", "absent"), config.clone())
            .await
            .unwrap_err();
        assert!(missing.is_not_found());

        let id = runtime
            .create_container(&sandbox, container_config("c", "busybox"), config.clone())
            .await
            .unwrap();
        runtime.start_container(&id).await.unwrap();
        assert!(runtime.start_container(&id).await.is_err());
        tokio::time::advance(Duration::from_secs(3)).await;
        runtime.exit_container("c", 7);
        let status = runtime.container_status(&id).await.unwrap();
        assert_eq!(status.state, i32::from(ContainerState::ContainerExited));
        assert_eq!(status.exit_code, 7);
        assert_eq!(status.reason, "Error");
        assert_eq!(status.finished_at - status.started_at, 3_000_000_000);
        assert_eq!(status.log_path, "/var/log/pods/default_web_uid-web/c/0.log");

        let mut kinds = Vec::new();
        for _ in 0..3 {
            let event = std::future::poll_fn(|cx| events.as_mut().poll_next(cx))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(event.container_id, id);
            kinds.push(event.container_event_type);
        }
        assert_eq!(
            kinds,
            [
                i32::from(ContainerEventType::ContainerCreatedEvent),
                i32::from(ContainerEventType::ContainerStartedEvent),
                i32::from(ContainerEventType::ContainerStoppedEvent),
            ]
        );

        assert!(runtime.remove_pod_sandbox(&sandbox).await.is_err());
        runtime.stop_pod_sandbox(&sandbox).await.unwrap();
        runtime.remove_pod_sandbox(&sandbox).await.unwrap();
        assert!(
            runtime
                .container_status(&id)
                .await
                .unwrap_err()
                .is_not_found()
        );
        runtime.stop_pod_sandbox(&sandbox).await.unwrap();
        runtime.remove_container(&id).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stop_honours_grace_and_plans() {
        let runtime = FakeRuntime::new(Clock::starting_at(0));
        runtime.add_local_image("busybox");
        runtime.ignore_sigterm("stubborn");
        runtime.plan_exits("once", &[3]);
        let config = sandbox_config("p");
        let sandbox = runtime
            .run_pod_sandbox(config.clone(), String::new())
            .await
            .unwrap();
        let mut ids = Vec::new();
        for name in ["polite", "stubborn", "once"] {
            let id = runtime
                .create_container(&sandbox, container_config(name, "busybox"), config.clone())
                .await
                .unwrap();
            runtime.start_container(&id).await.unwrap();
            ids.push(id);
        }
        assert_eq!(
            runtime.container_status(&ids[2]).await.unwrap().exit_code,
            3
        );

        runtime
            .stop_container(&ids[0], Duration::from_secs(30))
            .await
            .unwrap();
        let polite = runtime.container_status(&ids[0]).await.unwrap();
        assert_eq!(polite.exit_code, EXIT_SIGTERM);
        assert_eq!(polite.finished_at, polite.started_at);

        runtime
            .stop_container(&ids[1], Duration::from_secs(30))
            .await
            .unwrap();
        let stubborn = runtime.container_status(&ids[1]).await.unwrap();
        assert_eq!(stubborn.exit_code, EXIT_SIGKILL);
        assert_eq!(stubborn.finished_at - stubborn.started_at, 30_000_000_000);
    }

    #[tokio::test(start_paused = true)]
    async fn pulls_failures_and_exec() {
        let runtime = FakeRuntime::new(Clock::starting_at(0));
        runtime.add_registry_image("nginx", Some(101), "");
        let spec = v1::ImageSpec {
            image: "nginx".to_owned(),
            ..v1::ImageSpec::default()
        };
        assert_eq!(runtime.image_status(spec.clone()).await.unwrap(), None);
        runtime.fail_next(
            "PullImage",
            RuntimeError::new(ErrorKind::Other, "registry down"),
        );
        assert!(runtime.pull_image(spec.clone(), None, None).await.is_err());
        let image_ref = runtime.pull_image(spec.clone(), None, None).await.unwrap();
        let image = runtime.image_status(spec).await.unwrap().unwrap();
        assert_eq!(image.id, image_ref);
        assert_eq!(image.uid, Some(v1::Int64Value { value: 101 }));

        let config = sandbox_config("p");
        let sandbox = runtime
            .run_pod_sandbox(config.clone(), String::new())
            .await
            .unwrap();
        let id = runtime
            .create_container(&sandbox, container_config("c", "nginx"), config)
            .await
            .unwrap();
        runtime.start_container(&id).await.unwrap();
        runtime.set_exec(|_, command| ExecResult {
            duration: Duration::from_secs(if command[0] == "slow" { 5 } else { 0 }),
            ..ExecResult::exit(2)
        });
        let fast = runtime
            .exec_sync(&id, vec!["fast".to_owned()], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(fast.exit_code, 2);
        let slow = runtime
            .exec_sync(&id, vec!["slow".to_owned()], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(slow.kind, ErrorKind::DeadlineExceeded);
        assert_eq!(
            runtime
                .list_containers(Some(v1::ContainerFilter {
                    state: Some(v1::ContainerStateValue {
                        state: ContainerState::ContainerRunning.into()
                    }),
                    ..v1::ContainerFilter::default()
                }))
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
