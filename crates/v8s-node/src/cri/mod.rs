//! The container runtime as the agent drives it: the CRI calls it makes, over gRPC to a
//! real runtime or against an in-memory model in tests.

mod creations;
#[cfg(test)]
pub mod fake;
mod grpc;
#[cfg(test)]
pub(crate) mod socket;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;

pub use self::grpc::GrpcRuntime;

/// Messages of CRI `runtime.v1`.
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    missing_docs,
    reason = "generated code"
)]
pub mod v1 {
    tonic::include_proto!("runtime.v1");
}

/// Why a runtime call failed, as far as the agent's decisions depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// The sandbox, container or image does not exist.
    NotFound,
    /// The call did not finish within its deadline.
    DeadlineExceeded,
    /// The runtime cannot be reached.
    Unavailable,
    /// The runtime does not implement the call.
    Unimplemented,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct RuntimeError {
    pub kind: ErrorKind,
    pub message: String,
}

impl RuntimeError {
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn is_not_found(&self) -> bool {
        self.kind == ErrorKind::NotFound
    }
}

pub type Result<T, E = RuntimeError> = std::result::Result<T, E>;

/// Container lifecycle events as the runtime emits them. The stream ends when the runtime
/// goes away; the caller reconnects and relists.
pub type ContainerEvents = Pin<Box<dyn Stream<Item = Result<v1::ContainerEventResponse>> + Send>>;

/// Where the runtime looks for CNI plugins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CniPlugins {
    pub dirs: Vec<PathBuf>,
    /// Whether it needs the plugin `loopback` for the loopback interface of a sandbox.
    pub loopback: bool,
}

/// The runtime and image services of CRI, restricted to the calls the agent makes.
pub trait Runtime: Send + Sync + 'static {
    fn version(&self) -> impl Future<Output = Result<v1::VersionResponse>> + Send;

    fn status(&self) -> impl Future<Output = Result<v1::RuntimeStatus>> + Send;

    fn runtime_config(&self) -> impl Future<Output = Result<v1::RuntimeConfigResponse>> + Send;

    /// The runtime's handlers, each with what it supports. The handler with the empty
    /// name is the default one.
    fn runtime_handlers(&self) -> impl Future<Output = Result<Vec<v1::RuntimeHandler>>> + Send {
        async { Ok(Vec::new()) }
    }

    /// What the runtime supports as a whole, `None` when it does not tell.
    fn runtime_features(&self) -> impl Future<Output = Result<Option<v1::RuntimeFeatures>>> + Send {
        async { Ok(None) }
    }

    /// Where the runtime looks for CNI plugins, `None` when it does not tell.
    fn cni_plugins(&self) -> impl Future<Output = Result<Option<CniPlugins>>> + Send {
        async { Ok(None) }
    }

    /// Creates and starts a sandbox; returns its id.
    fn run_pod_sandbox(
        &self,
        config: v1::PodSandboxConfig,
        runtime_handler: String,
    ) -> impl Future<Output = Result<String>> + Send;

    /// Idempotent: stopping a stopped or absent sandbox succeeds.
    fn stop_pod_sandbox(&self, sandbox_id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Idempotent. Removes the sandbox's containers with it, those that are just being
    /// made as well: it waits for them.
    fn remove_pod_sandbox(&self, sandbox_id: &str) -> impl Future<Output = Result<()>> + Send;

    fn pod_sandbox_status(
        &self,
        sandbox_id: &str,
    ) -> impl Future<Output = Result<v1::PodSandboxStatus>> + Send;

    fn list_pod_sandbox(
        &self,
        filter: Option<v1::PodSandboxFilter>,
    ) -> impl Future<Output = Result<Vec<v1::PodSandbox>>> + Send;

    /// Returns the container id. The runtime finishes what it has begun even if the caller
    /// does not wait for it.
    fn create_container(
        &self,
        sandbox_id: &str,
        config: v1::ContainerConfig,
        sandbox_config: v1::PodSandboxConfig,
    ) -> impl Future<Output = Result<String>> + Send;

    /// Whether a container is being made in the sandbox, so that its removal has to wait.
    fn is_creating_in(&self, _sandbox_id: &str) -> bool {
        false
    }

    /// Returns when no sandbox is being made for the pod any more, one that nobody waits for
    /// included.
    fn sandboxes_are_made(&self, _pod_uid: &str) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    fn start_container(&self, container_id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Asks the container to stop and kills it after `grace`. Idempotent. Not for a
    /// container whose sandbox is gone: containerd 2.4.1 dies of that.
    fn stop_container(
        &self,
        container_id: &str,
        grace: Duration,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Idempotent. Kills the container if it runs.
    fn remove_container(&self, container_id: &str) -> impl Future<Output = Result<()>> + Send;

    fn list_containers(
        &self,
        filter: Option<v1::ContainerFilter>,
    ) -> impl Future<Output = Result<Vec<v1::Container>>> + Send;

    fn container_status(
        &self,
        container_id: &str,
    ) -> impl Future<Output = Result<v1::ContainerStatus>> + Send;

    /// Changes the resources of a running container.
    fn update_container_resources(
        &self,
        container_id: &str,
        resources: v1::LinuxContainerResources,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Tells the runtime what the sandbox's pod is now limited to. Runtimes need not
    /// implement it.
    fn update_pod_sandbox_resources(
        &self,
        sandbox_id: &str,
        overhead: Option<v1::LinuxContainerResources>,
        resources: Option<v1::LinuxContainerResources>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Runs a command in the container and waits for it. A zero `timeout` means none; an
    /// expired one fails with [`ErrorKind::DeadlineExceeded`].
    fn exec_sync(
        &self,
        container_id: &str,
        command: Vec<String>,
        timeout: Duration,
    ) -> impl Future<Output = Result<v1::ExecSyncResponse>> + Send;

    fn container_events(&self) -> impl Future<Output = Result<ContainerEvents>> + Send;

    /// `None` when the image is not present.
    fn image_status(
        &self,
        image: v1::ImageSpec,
    ) -> impl Future<Output = Result<Option<v1::Image>>> + Send;

    /// Returns the reference of the pulled image. Not bounded by a deadline: the runtime
    /// cancels a pull that makes no progress.
    fn pull_image(
        &self,
        image: v1::ImageSpec,
        auth: Option<v1::AuthConfig>,
        sandbox_config: Option<v1::PodSandboxConfig>,
    ) -> impl Future<Output = Result<String>> + Send;

    fn list_images(&self) -> impl Future<Output = Result<Vec<v1::Image>>> + Send;

    /// Idempotent.
    fn remove_image(&self, image: v1::ImageSpec) -> impl Future<Output = Result<()>> + Send;

    /// Where the runtime keeps images and container layers, and how much they hold.
    fn image_fs_info(&self) -> impl Future<Output = Result<v1::ImageFsInfoResponse>> + Send;

    /// Usage of every container, also of those that ended.
    fn list_container_stats(&self) -> impl Future<Output = Result<Vec<v1::ContainerStats>>> + Send;

    /// Makes the runtime open the container's log file anew after it was moved away.
    fn reopen_container_log(&self, container_id: &str) -> impl Future<Output = Result<()>> + Send;
}
