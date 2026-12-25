//! The kubelet API: the node's HTTPS endpoint the API server calls for container logs,
//! exec, attach, port forwarding and the node's pod list.
//!
//! Public surface: [`KubeletApi`] with [`KubeletApi::serve`], its [`Tls`] setup, the three
//! seams it reaches the node through, [`PodHost`], [`StreamingRuntime`] and
//! [`RuntimeRoute`], and [`serve_healthz`], a listener of its own.
//!
//! Every caller presents a client certificate of the cluster CA or, where the node is told
//! to take them, a bearer token the API server vouches for, and is authorized by the API
//! server for a subresource of this node's Node object. Streaming requests are
//! carried to the runtime's streaming server: translated for WebSocket
//! `v5.channel.k8s.io` and the WebSocket tunnel for port forwarding, byte for byte for
//! everything the runtime speaks itself (SPDY and the older WebSocket protocols).

mod auth;
mod exec;
mod healthz;
mod logs;
mod server;
mod splice;
mod system_logs;
#[cfg(test)]
mod tests;
mod tls;
mod token;
mod tunnel;
mod upstream;
mod websocket;
mod zpages;

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use v8s_api::client::BoxFuture;

pub use healthz::serve_healthz;
pub use server::{KubeletApi, Settings};
pub use tls::{Tls, TlsError};

use crate::cri::{self, v1};

/// One container of a pod on this node, as far as it exists in the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContainerInstances {
    /// Runtime id of the current instance.
    pub id: Option<String>,
    pub log_path: Option<PathBuf>,
    /// Runtime id and log of the instance before the current one.
    pub previous: Option<(String, PathBuf)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    NoSuchPod,
    NoSuchContainer,
}

/// What the kubelet API asks the pod lifecycle.
pub trait PodHost: Send + Sync + 'static {
    /// The pods bound to this node, each as the JSON of its API object.
    fn pods(&self) -> Vec<Bytes>;

    /// The pods the runtime runs, each as the JSON of a pod of nothing but its names
    /// and its running containers.
    fn running_pods(&self) -> Vec<Bytes>;

    /// The UID of the pod with this name.
    fn pod_uid(&self, namespace: &str, pod: &str) -> Option<String>;

    fn container(
        &self,
        namespace: &str,
        pod: &str,
        container: &str,
    ) -> Result<ContainerInstances, LookupError>;

    /// Runtime id of the pod's running sandbox.
    fn sandbox(&self, namespace: &str, pod: &str) -> Option<String>;

    /// Why the pod lifecycle is unhealthy, if it is.
    fn health(&self) -> Result<(), String>;
}

/// The CRI calls behind the endpoints that reach into containers. Each of the first
/// three returns the one-shot URL on the runtime's streaming server that serves the
/// session.
pub trait StreamingRuntime: Send + Sync + 'static {
    fn exec(&self, request: v1::ExecRequest) -> impl Future<Output = cri::Result<String>> + Send;

    fn attach(
        &self,
        request: v1::AttachRequest,
    ) -> impl Future<Output = cri::Result<String>> + Send;

    fn port_forward(
        &self,
        request: v1::PortForwardRequest,
    ) -> impl Future<Output = cri::Result<String>> + Send;

    /// Runs `command` in the container and waits for its end, at most `limit`.
    fn run(
        &self,
        container_id: &str,
        command: Vec<String>,
        limit: Duration,
    ) -> impl Future<Output = cri::Result<v1::ExecSyncResponse>> + Send;

    /// Writes a checkpoint of the container to the request's location.
    fn checkpoint(
        &self,
        request: v1::CheckpointContainerRequest,
    ) -> impl Future<Output = cri::Result<()>> + Send;

    /// Whether the container still runs; a runtime that cannot be asked counts as yes.
    fn container_running(&self, container_id: &str) -> impl Future<Output = bool> + Send;
}

/// Keeps the node's own packet rules from leading a stream into a pod.
pub trait RuntimeRoute: Send + Sync + 'static {
    /// Has the node's connections to `address`, where the runtime serves streams, arrive
    /// there from now on. After an error they may not, and none must be made: commands and
    /// their output would go to whoever answers instead.
    fn keep(&self, address: SocketAddr) -> BoxFuture<'_, Result<(), String>>;
}
