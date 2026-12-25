//! One device plugin's socket and the calls the agent makes on it, and the socket the
//! agent serves for plugins to register on.

use std::convert::Infallible;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http::uri::PathAndQuery;
use hyper::body::{Body, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::UnixListener;
use tonic::client::Grpc;
use tonic::codegen::Service;
use tonic::transport::Channel;
use tonic::{Request, Status, Streaming};
use tonic_prost::ProstCodec;

use super::proto::v1beta1;
use crate::volume::csi::channel;

const SERVICE: &str = "v1beta1.DevicePlugin";
/// Deadline of the calls that pick and hand out devices.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Upstream's `KubeletPreStartContainerRPCTimeoutInSecs`.
const PRE_START_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub(super) struct Plugin {
    pub endpoint: PathBuf,
    channel: Channel,
}

fn method(name: &str) -> Result<PathAndQuery, Status> {
    PathAndQuery::try_from(format!("/{SERVICE}/{name}"))
        .map_err(|error| Status::internal(error.to_string()))
}

impl Plugin {
    pub(super) fn connect(endpoint: &Path) -> Result<Self, String> {
        let channel = channel(endpoint).map_err(|error| error.to_string())?;
        Ok(Self {
            endpoint: endpoint.to_owned(),
            channel,
        })
    }

    async fn unary<M, R>(&self, name: &str, message: M, timeout: Duration) -> Result<R, String>
    where
        M: prost::Message + 'static,
        R: prost::Message + Default + 'static,
    {
        let call = async {
            let mut grpc = Grpc::new(self.channel.clone());
            grpc.ready()
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
            let mut request = Request::new(message);
            request.set_timeout(timeout);
            let codec = ProstCodec::<M, R>::default();
            grpc.unary(request, method(name)?, codec).await
        };
        match tokio::time::timeout(timeout, call).await {
            Ok(Ok(response)) => Ok(response.into_inner()),
            Ok(Err(status)) => Err(format!("{name}: {}", status.message())),
            Err(_) => Err(format!(
                "{name}: the device plugin at {} did not answer within {timeout:?}",
                self.endpoint.display()
            )),
        }
    }

    pub(super) async fn options(&self) -> Result<v1beta1::DevicePluginOptions, String> {
        self.unary("GetDevicePluginOptions", v1beta1::Empty {}, CALL_TIMEOUT)
            .await
    }

    /// The plugin's devices, sent again whenever one changes, until it ends the stream.
    pub(super) async fn list_and_watch(
        &self,
    ) -> Result<Streaming<v1beta1::ListAndWatchResponse>, Status> {
        let mut grpc = Grpc::new(self.channel.clone());
        grpc.ready()
            .await
            .map_err(|error| Status::unavailable(error.to_string()))?;
        let codec = ProstCodec::<v1beta1::Empty, v1beta1::ListAndWatchResponse>::default();
        let request = Request::new(v1beta1::Empty {});
        Ok(grpc
            .server_streaming(request, method("ListAndWatch")?, codec)
            .await?
            .into_inner())
    }

    /// The devices the plugin would rather give out of `available`, `size` of them with
    /// `must_include` among them.
    pub(super) async fn preferred(
        &self,
        available: Vec<String>,
        must_include: Vec<String>,
        size: i32,
    ) -> Result<Vec<String>, String> {
        let request = v1beta1::PreferredAllocationRequest {
            container_requests: vec![v1beta1::ContainerPreferredAllocationRequest {
                available_device_i_ds: available,
                must_include_device_i_ds: must_include,
                allocation_size: size,
            }],
        };
        let response: v1beta1::PreferredAllocationResponse = self
            .unary("GetPreferredAllocation", request, CALL_TIMEOUT)
            .await?;
        Ok(response
            .container_responses
            .into_iter()
            .next()
            .map(|container| container.device_i_ds)
            .unwrap_or_default())
    }

    pub(super) async fn allocate(
        &self,
        devices: Vec<String>,
    ) -> Result<v1beta1::ContainerAllocateResponse, String> {
        let request = v1beta1::AllocateRequest {
            container_requests: vec![v1beta1::ContainerAllocateRequest {
                devices_ids: devices,
            }],
        };
        let response: v1beta1::AllocateResponse =
            self.unary("Allocate", request, CALL_TIMEOUT).await?;
        response
            .container_responses
            .into_iter()
            .next()
            .ok_or_else(|| "Allocate: the device plugin answered for no container".to_owned())
    }

    pub(super) async fn pre_start(&self, devices: Vec<String>) -> Result<(), String> {
        let request = v1beta1::PreStartContainerRequest {
            devices_ids: devices,
        };
        self.unary::<_, v1beta1::PreStartContainerResponse>(
            "PreStartContainer",
            request,
            PRE_START_TIMEOUT,
        )
        .await
        .map(drop)
    }
}

/// Serves one gRPC service to everyone who connects to the socket, for good.
pub(crate) async fn serve<S, B>(listener: UnixListener, service: S)
where
    S: Service<hyper::Request<Incoming>, Response = hyper::Response<B>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn Error + Send + Sync>>,
{
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "accepting a connection");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let service = service.clone();
        let handler = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
            let mut service = service.clone();
            async move { service.call(request).await }
        });
        tokio::spawn(async move {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), handler)
                .await;
        });
    }
}

/// Binds a socket only this user may connect to, in place of whatever was there.
pub(crate) fn bind(socket: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
