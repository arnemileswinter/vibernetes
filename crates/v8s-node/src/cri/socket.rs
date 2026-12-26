//! The fake runtime behind a socket: what the agent does through its real client.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use tonic::codegen::{BoxFuture, Service};
use tonic::{Code, Request, Response, Status};

use super::fake::FakeRuntime;
use super::v1::image_service_server::{ImageService, ImageServiceServer};
use super::v1::runtime_service_server::{RuntimeService, RuntimeServiceServer};
use super::{ErrorKind, Runtime, RuntimeError, v1};

type Answer<T> = Result<Response<T>, Status>;

struct Served(Arc<FakeRuntime>);

#[derive(Clone)]
struct Services {
    runtime: RuntimeServiceServer<Served>,
    images: ImageServiceServer<Served>,
}

impl Service<hyper::Request<Incoming>> for Services {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Infallible>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: hyper::Request<Incoming>) -> Self::Future {
        if request
            .uri()
            .path()
            .starts_with("/runtime.v1.ImageService/")
        {
            self.images.call(request)
        } else {
            self.runtime.call(request)
        }
    }
}

/// Serves `runtime` on `socket` for as long as the async runtime of the caller lives.
pub(crate) fn serve(socket: &Path, runtime: Arc<FakeRuntime>) {
    let listener = crate::devices::bind(socket).unwrap();
    let services = Services {
        runtime: RuntimeServiceServer::new(Served(runtime.clone())),
        images: ImageServiceServer::new(Served(runtime)),
    };
    tokio::spawn(crate::devices::serve(listener, services));
}

impl From<RuntimeError> for Status {
    fn from(error: RuntimeError) -> Self {
        let code = match error.kind {
            ErrorKind::NotFound => Code::NotFound,
            ErrorKind::DeadlineExceeded => Code::DeadlineExceeded,
            ErrorKind::Unavailable => Code::Unavailable,
            ErrorKind::Unimplemented => Code::Unimplemented,
            ErrorKind::Other => Code::Unknown,
        };
        Self::new(code, error.message)
    }
}

fn answer<T>(result: super::Result<T>) -> Answer<T> {
    Ok(Response::new(result?))
}

fn seconds(count: i64) -> Duration {
    Duration::from_secs(count.unsigned_abs())
}

// The calls that are not here are answered as by a runtime that does not know them.
#[tonic::async_trait]
impl RuntimeService for Served {
    async fn version(&self, _: Request<v1::VersionRequest>) -> Answer<v1::VersionResponse> {
        answer(self.0.version().await)
    }

    async fn status(&self, _: Request<v1::StatusRequest>) -> Answer<v1::StatusResponse> {
        let status = v1::StatusResponse {
            status: Some(self.0.status().await?),
            runtime_handlers: self.0.runtime_handlers().await?,
            features: self.0.runtime_features().await?,
            ..v1::StatusResponse::default()
        };
        Ok(Response::new(status))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<v1::RunPodSandboxRequest>,
    ) -> Answer<v1::RunPodSandboxResponse> {
        let request = request.into_inner();
        let config = request.config.unwrap_or_default();
        let id = self.0.run_pod_sandbox(config, request.runtime_handler);
        answer(
            id.await
                .map(|pod_sandbox_id| v1::RunPodSandboxResponse { pod_sandbox_id }),
        )
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<v1::StopPodSandboxRequest>,
    ) -> Answer<v1::StopPodSandboxResponse> {
        let stopped = self.0.stop_pod_sandbox(&request.get_ref().pod_sandbox_id);
        answer(stopped.await.map(|()| v1::StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<v1::RemovePodSandboxRequest>,
    ) -> Answer<v1::RemovePodSandboxResponse> {
        let removed = self.0.remove_pod_sandbox(&request.get_ref().pod_sandbox_id);
        answer(removed.await.map(|()| v1::RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<v1::PodSandboxStatusRequest>,
    ) -> Answer<v1::PodSandboxStatusResponse> {
        let status = self.0.pod_sandbox_status(&request.get_ref().pod_sandbox_id);
        answer(status.await.map(|status| v1::PodSandboxStatusResponse {
            status: Some(status),
            ..v1::PodSandboxStatusResponse::default()
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<v1::ListPodSandboxRequest>,
    ) -> Answer<v1::ListPodSandboxResponse> {
        let items = self.0.list_pod_sandbox(request.into_inner().filter).await;
        answer(items.map(|items| v1::ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<v1::CreateContainerRequest>,
    ) -> Answer<v1::CreateContainerResponse> {
        let request = request.into_inner();
        let id = self.0.create_container(
            &request.pod_sandbox_id,
            request.config.unwrap_or_default(),
            request.sandbox_config.unwrap_or_default(),
        );
        answer(
            id.await
                .map(|container_id| v1::CreateContainerResponse { container_id }),
        )
    }

    async fn start_container(
        &self,
        request: Request<v1::StartContainerRequest>,
    ) -> Answer<v1::StartContainerResponse> {
        let started = self.0.start_container(&request.get_ref().container_id);
        answer(started.await.map(|()| v1::StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<v1::StopContainerRequest>,
    ) -> Answer<v1::StopContainerResponse> {
        let request = request.get_ref();
        let grace = seconds(request.timeout);
        let stopped = self.0.stop_container(&request.container_id, grace).await;
        answer(stopped.map(|()| v1::StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<v1::RemoveContainerRequest>,
    ) -> Answer<v1::RemoveContainerResponse> {
        let removed = self.0.remove_container(&request.get_ref().container_id);
        answer(removed.await.map(|()| v1::RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<v1::ListContainersRequest>,
    ) -> Answer<v1::ListContainersResponse> {
        let containers = self.0.list_containers(request.into_inner().filter).await;
        answer(containers.map(|containers| v1::ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<v1::ContainerStatusRequest>,
    ) -> Answer<v1::ContainerStatusResponse> {
        let status = self.0.container_status(&request.get_ref().container_id);
        answer(status.await.map(|status| v1::ContainerStatusResponse {
            status: Some(status),
            ..v1::ContainerStatusResponse::default()
        }))
    }

    async fn exec_sync(
        &self,
        request: Request<v1::ExecSyncRequest>,
    ) -> Answer<v1::ExecSyncResponse> {
        let request = request.into_inner();
        let timeout = seconds(request.timeout);
        let ended = self
            .0
            .exec_sync(&request.container_id, request.cmd, timeout);
        answer(ended.await)
    }
}

#[tonic::async_trait]
impl ImageService for Served {
    async fn image_status(
        &self,
        request: Request<v1::ImageStatusRequest>,
    ) -> Answer<v1::ImageStatusResponse> {
        let image = request.into_inner().image.unwrap_or_default();
        answer(
            self.0
                .image_status(image)
                .await
                .map(|image| v1::ImageStatusResponse {
                    image,
                    ..v1::ImageStatusResponse::default()
                }),
        )
    }

    async fn pull_image(
        &self,
        request: Request<v1::PullImageRequest>,
    ) -> Answer<v1::PullImageResponse> {
        let request = request.into_inner();
        let image = request.image.unwrap_or_default();
        let pulled = self
            .0
            .pull_image(image, request.auth, request.sandbox_config);
        answer(
            pulled
                .await
                .map(|image_ref| v1::PullImageResponse { image_ref }),
        )
    }
}
