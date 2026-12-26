use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};

use super::creations::{Creation, Creations};
use super::v1::image_service_client::ImageServiceClient;
use super::v1::runtime_service_client::RuntimeServiceClient;
use super::{CniPlugins, ContainerEvents, ErrorKind, Result, Runtime, RuntimeError, v1};

/// Deadline of an ordinary call.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Sandbox creation includes network setup and gets twice the ordinary deadline.
const SANDBOX_TIMEOUT: Duration = Duration::from_secs(240);
/// So many sandboxes are begun at once. containerd makes them largely one after another, so
/// more of them only wait inside it, where a pod that is deleted cannot leave the queue.
const SANDBOX_PLACES: usize = 10;
/// A sandbox that takes longer leaves its place to the next, so that some that hang do not
/// keep every other pod from starting.
const PLACE_IS_HELD: Duration = Duration::from_secs(10);
/// Responses up to this size are accepted; container lists of busy nodes exceed the
/// gRPC default.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

impl From<Status> for RuntimeError {
    fn from(status: Status) -> Self {
        let kind = match status.code() {
            Code::NotFound => ErrorKind::NotFound,
            Code::DeadlineExceeded => ErrorKind::DeadlineExceeded,
            Code::Unavailable => ErrorKind::Unavailable,
            Code::Unimplemented => ErrorKind::Unimplemented,
            _ => ErrorKind::Other,
        };
        Self::new(kind, status.message())
    }
}

/// CRI over gRPC on a unix socket.
#[derive(Debug, Clone)]
pub struct GrpcRuntime {
    runtime: RuntimeServiceClient<Channel>,
    images: ImageServiceClient<Channel>,
    creations: Arc<Creations>,
    sandbox_places: Arc<Semaphore>,
}

impl GrpcRuntime {
    /// Prepares the connection to `endpoint` (`unix:///run/containerd/containerd.sock`). The
    /// socket is dialled on first use and again whenever the connection is lost.
    ///
    /// # Errors
    /// When `endpoint` is not a unix socket address.
    pub fn connect(endpoint: &str) -> Result<Self> {
        if !endpoint.starts_with("unix://") {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                format!("runtime endpoint {endpoint:?} is not a unix:// address"),
            ));
        }
        let channel = Endpoint::from_shared(endpoint.to_owned())
            .map_err(|e| RuntimeError::new(ErrorKind::Other, e.to_string()))?
            .connect_timeout(Duration::from_secs(5))
            .connect_lazy();
        Ok(Self {
            runtime: RuntimeServiceClient::new(channel.clone())
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            images: ImageServiceClient::new(channel).max_decoding_message_size(MAX_MESSAGE_BYTES),
            creations: Arc::default(),
            sandbox_places: Arc::new(Semaphore::new(SANDBOX_PLACES)),
        })
    }
}

/// Runs one unary call under `deadline`, enforced locally as well as announced to the
/// runtime.
async fn call<M, R, F>(message: M, deadline: Duration, rpc: F) -> Result<R>
where
    F: AsyncFnOnce(Request<M>) -> Result<tonic::Response<R>, Status>,
{
    let mut request = Request::new(message);
    request.set_timeout(deadline);
    // Boxed: a call takes several kilobytes, and the work on a pod makes many, layer in layer.
    let call = Box::pin(tokio::time::timeout(deadline, rpc(request)));
    match crate::metrics::runtime_operation::<M, _, _, _>(call).await {
        Ok(response) => Ok(response?.into_inner()),
        Err(_) => Err(RuntimeError::new(
            ErrorKind::DeadlineExceeded,
            format!("runtime call exceeded its deadline of {deadline:?}"),
        )),
    }
}

/// Makes a call that changes something. It goes on to its answer when nobody waits for it any
/// more: containerd leaves processes behind when it is given up in the middle.
fn to_its_end<R: Send + 'static>(
    creation: Option<Creation>,
    call: impl Future<Output = Result<R>> + Send + 'static,
) -> impl Future<Output = Result<R>> + Send {
    let call = tokio::spawn(async move {
        let _creation = creation;
        call.await
    });
    async move {
        let answer = call.await;
        answer.unwrap_or_else(|error| Err(RuntimeError::new(ErrorKind::Other, error.to_string())))
    }
}

/// Runs `call` in `place`, which is free again once the call has ended or has taken long.
async fn in_place<T>(place: Option<OwnedSemaphorePermit>, call: impl Future<Output = T>) -> T {
    tokio::pin!(call);
    let in_time = tokio::time::timeout(PLACE_IS_HELD, &mut call).await;
    drop(place);
    match in_time {
        Ok(answer) => answer,
        Err(_) => call.await,
    }
}

/// The part of its configuration containerd tells in a verbose status.
#[derive(Deserialize)]
struct Configuration {
    cni: CniConfiguration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CniConfiguration {
    #[serde(default)]
    bin_dirs: Option<Vec<PathBuf>>,
    /// The older name, for a single directory.
    #[serde(default)]
    bin_dir: Option<PathBuf>,
    #[serde(default)]
    use_internal_loopback: bool,
}

fn cni_plugins(configuration: &str) -> Option<CniPlugins> {
    let cni = serde_json::from_str::<Configuration>(configuration)
        .ok()?
        .cni;
    let mut dirs = cni.bin_dirs.unwrap_or_default();
    dirs.extend(cni.bin_dir.filter(|dir| !dir.as_os_str().is_empty()));
    (!dirs.is_empty()).then_some(CniPlugins {
        dirs,
        loopback: !cni.use_internal_loopback,
    })
}

fn whole_seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

impl Runtime for GrpcRuntime {
    async fn version(&self) -> Result<v1::VersionResponse> {
        let mut client = self.runtime.clone();
        let request = v1::VersionRequest {
            version: "0.1.0".to_owned(),
        };
        call(request, REQUEST_TIMEOUT, async |r| client.version(r).await).await
    }

    async fn status(&self) -> Result<v1::RuntimeStatus> {
        let mut client = self.runtime.clone();
        let request = v1::StatusRequest { verbose: false };
        let response = call(request, REQUEST_TIMEOUT, async |r| client.status(r).await).await?;
        response
            .status
            .ok_or_else(|| RuntimeError::new(ErrorKind::Other, "runtime status is not set"))
    }

    async fn runtime_handlers(&self) -> Result<Vec<v1::RuntimeHandler>> {
        let mut client = self.runtime.clone();
        let request = v1::StatusRequest { verbose: false };
        let response = call(request, REQUEST_TIMEOUT, async |r| client.status(r).await).await?;
        Ok(response.runtime_handlers)
    }

    async fn runtime_features(&self) -> Result<Option<v1::RuntimeFeatures>> {
        let mut client = self.runtime.clone();
        let request = v1::StatusRequest { verbose: false };
        let response = call(request, REQUEST_TIMEOUT, async |r| client.status(r).await).await?;
        Ok(response.features)
    }

    async fn cni_plugins(&self) -> Result<Option<CniPlugins>> {
        let mut client = self.runtime.clone();
        let request = v1::StatusRequest { verbose: true };
        let response = call(request, REQUEST_TIMEOUT, async |r| client.status(r).await).await?;
        Ok(response
            .info
            .get("config")
            .and_then(|text| cni_plugins(text)))
    }

    async fn runtime_config(&self) -> Result<v1::RuntimeConfigResponse> {
        let mut client = self.runtime.clone();
        call(v1::RuntimeConfigRequest {}, REQUEST_TIMEOUT, async |r| {
            client.runtime_config(r).await
        })
        .await
    }

    async fn run_pod_sandbox(
        &self,
        config: v1::PodSandboxConfig,
        runtime_handler: String,
    ) -> Result<String> {
        // A pod that is deleted while it waits here has begun nothing.
        let place = self.sandbox_places.clone().acquire_owned().await.ok();
        let mut client = self.runtime.clone();
        let pod_uid = config.metadata.as_ref().map_or("", |pod| &pod.uid);
        let creation = self.creations.begin(pod_uid);
        let request = v1::RunPodSandboxRequest {
            config: Some(config),
            runtime_handler,
        };
        let response = to_its_end(Some(creation), async move {
            let making = call(request, SANDBOX_TIMEOUT, async |r| {
                client.run_pod_sandbox(r).await
            });
            in_place(place, making).await
        })
        .await?;
        if response.pod_sandbox_id.is_empty() {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                "runtime returned an empty sandbox id",
            ));
        }
        Ok(response.pod_sandbox_id)
    }

    async fn stop_pod_sandbox(&self, sandbox_id: &str) -> Result<()> {
        let mut client = self.runtime.clone();
        let request = v1::StopPodSandboxRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
        };
        to_its_end(None, async move {
            call(request, REQUEST_TIMEOUT, async |r| {
                client.stop_pod_sandbox(r).await
            })
            .await
        })
        .await
        .map(drop)
    }

    async fn remove_pod_sandbox(&self, sandbox_id: &str) -> Result<()> {
        self.creations.are_over(sandbox_id).await;
        let mut client = self.runtime.clone();
        let request = v1::RemovePodSandboxRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
        };
        to_its_end(None, async move {
            call(request, REQUEST_TIMEOUT, async |r| {
                client.remove_pod_sandbox(r).await
            })
            .await
        })
        .await
        .map(drop)
    }

    async fn pod_sandbox_status(&self, sandbox_id: &str) -> Result<v1::PodSandboxStatus> {
        let mut client = self.runtime.clone();
        let request = v1::PodSandboxStatusRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
            verbose: false,
        };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.pod_sandbox_status(r).await
        })
        .await?;
        response
            .status
            .ok_or_else(|| RuntimeError::new(ErrorKind::Other, "sandbox status is not set"))
    }

    async fn list_pod_sandbox(
        &self,
        filter: Option<v1::PodSandboxFilter>,
    ) -> Result<Vec<v1::PodSandbox>> {
        let mut client = self.runtime.clone();
        let request = v1::ListPodSandboxRequest { filter };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.list_pod_sandbox(r).await
        })
        .await?;
        Ok(response.items)
    }

    async fn create_container(
        &self,
        sandbox_id: &str,
        config: v1::ContainerConfig,
        sandbox_config: v1::PodSandboxConfig,
    ) -> Result<String> {
        let mut client = self.runtime.clone();
        let request = v1::CreateContainerRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
            config: Some(config),
            sandbox_config: Some(sandbox_config),
        };
        let creation = self.creations.begin(sandbox_id);
        let response = to_its_end(Some(creation), async move {
            call(request, REQUEST_TIMEOUT, async |r| {
                client.create_container(r).await
            })
            .await
        })
        .await?;
        if response.container_id.is_empty() {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                "runtime returned an empty container id",
            ));
        }
        Ok(response.container_id)
    }

    fn is_creating_in(&self, sandbox_id: &str) -> bool {
        self.creations.are_under_way(sandbox_id)
    }

    async fn sandboxes_are_made(&self, pod_uid: &str) {
        self.creations.are_over(pod_uid).await;
    }

    async fn start_container(&self, container_id: &str) -> Result<()> {
        let mut client = self.runtime.clone();
        let creation = self.creations.begin(container_id);
        let request = v1::StartContainerRequest {
            container_id: container_id.to_owned(),
        };
        to_its_end(Some(creation), async move {
            call(request, REQUEST_TIMEOUT, async |r| {
                client.start_container(r).await
            })
            .await
        })
        .await
        .map(drop)
    }

    async fn stop_container(&self, container_id: &str, grace: Duration) -> Result<()> {
        // containerd stops nothing, and says it did, while the container is being started.
        self.creations.are_over(container_id).await;
        let mut client = self.runtime.clone();
        let request = v1::StopContainerRequest {
            container_id: container_id.to_owned(),
            timeout: whole_seconds(grace),
        };
        to_its_end(None, async move {
            call(request, REQUEST_TIMEOUT + grace, async |r| {
                client.stop_container(r).await
            })
            .await
        })
        .await
        .map(drop)
    }

    async fn remove_container(&self, container_id: &str) -> Result<()> {
        self.creations.are_over(container_id).await;
        let mut client = self.runtime.clone();
        let request = v1::RemoveContainerRequest {
            container_id: container_id.to_owned(),
        };
        to_its_end(None, async move {
            call(request, REQUEST_TIMEOUT, async |r| {
                client.remove_container(r).await
            })
            .await
        })
        .await
        .map(drop)
    }

    async fn list_containers(
        &self,
        filter: Option<v1::ContainerFilter>,
    ) -> Result<Vec<v1::Container>> {
        let mut client = self.runtime.clone();
        let request = v1::ListContainersRequest { filter };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.list_containers(r).await
        })
        .await?;
        Ok(response.containers)
    }

    async fn container_status(&self, container_id: &str) -> Result<v1::ContainerStatus> {
        let mut client = self.runtime.clone();
        let request = v1::ContainerStatusRequest {
            container_id: container_id.to_owned(),
            verbose: false,
        };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.container_status(r).await
        })
        .await?;
        response
            .status
            .ok_or_else(|| RuntimeError::new(ErrorKind::Other, "container status is not set"))
    }

    async fn update_container_resources(
        &self,
        container_id: &str,
        resources: v1::LinuxContainerResources,
    ) -> Result<()> {
        let mut client = self.runtime.clone();
        let request = v1::UpdateContainerResourcesRequest {
            container_id: container_id.to_owned(),
            linux: Some(resources),
            ..v1::UpdateContainerResourcesRequest::default()
        };
        call(request, REQUEST_TIMEOUT, async |r| {
            client.update_container_resources(r).await
        })
        .await
        .map(drop)
    }

    async fn update_pod_sandbox_resources(
        &self,
        sandbox_id: &str,
        overhead: Option<v1::LinuxContainerResources>,
        resources: Option<v1::LinuxContainerResources>,
    ) -> Result<()> {
        let mut client = self.runtime.clone();
        let request = v1::UpdatePodSandboxResourcesRequest {
            pod_sandbox_id: sandbox_id.to_owned(),
            overhead,
            resources,
        };
        call(request, REQUEST_TIMEOUT, async |r| {
            client.update_pod_sandbox_resources(r).await
        })
        .await
        .map(drop)
    }

    async fn exec_sync(
        &self,
        container_id: &str,
        command: Vec<String>,
        timeout: Duration,
    ) -> Result<v1::ExecSyncResponse> {
        let mut client = self.runtime.clone();
        let message = v1::ExecSyncRequest {
            container_id: container_id.to_owned(),
            cmd: command,
            timeout: whole_seconds(timeout),
        };
        if timeout.is_zero() {
            let ended = Box::pin(client.exec_sync(Request::new(message))).await?;
            return Ok(ended.into_inner());
        }
        call(message, REQUEST_TIMEOUT + timeout, async |r| {
            client.exec_sync(r).await
        })
        .await
    }

    async fn container_events(&self) -> Result<ContainerEvents> {
        let mut client = self.runtime.clone();
        let request = Request::new(v1::GetEventsRequest {});
        let stream = Box::pin(client.get_container_events(request)).await?;
        Ok(Box::pin(Events(stream.into_inner())))
    }

    async fn image_status(&self, image: v1::ImageSpec) -> Result<Option<v1::Image>> {
        let mut client = self.images.clone();
        let request = v1::ImageStatusRequest {
            image: Some(image),
            verbose: false,
        };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.image_status(r).await
        })
        .await?;
        Ok(response.image.filter(|image| !image.id.is_empty()))
    }

    async fn pull_image(
        &self,
        image: v1::ImageSpec,
        auth: Option<v1::AuthConfig>,
        sandbox_config: Option<v1::PodSandboxConfig>,
    ) -> Result<String> {
        let mut client = self.images.clone();
        let request = v1::PullImageRequest {
            image: Some(image),
            auth,
            sandbox_config,
        };
        let pulled = Box::pin(client.pull_image(Request::new(request))).await?;
        let response = pulled.into_inner();
        if response.image_ref.is_empty() {
            return Err(RuntimeError::new(
                ErrorKind::Other,
                "runtime returned an empty image reference",
            ));
        }
        Ok(response.image_ref)
    }

    async fn list_images(&self) -> Result<Vec<v1::Image>> {
        let mut client = self.images.clone();
        let request = v1::ListImagesRequest { filter: None };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.list_images(r).await
        })
        .await?;
        Ok(response.images)
    }

    async fn remove_image(&self, image: v1::ImageSpec) -> Result<()> {
        let mut client = self.images.clone();
        let request = v1::RemoveImageRequest { image: Some(image) };
        call(request, REQUEST_TIMEOUT, async |r| {
            client.remove_image(r).await
        })
        .await?;
        Ok(())
    }

    async fn image_fs_info(&self) -> Result<v1::ImageFsInfoResponse> {
        let mut client = self.images.clone();
        call(v1::ImageFsInfoRequest {}, REQUEST_TIMEOUT, async |r| {
            client.image_fs_info(r).await
        })
        .await
    }

    async fn list_container_stats(&self) -> Result<Vec<v1::ContainerStats>> {
        let mut client = self.runtime.clone();
        let request = v1::ListContainerStatsRequest { filter: None };
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.list_container_stats(r).await
        })
        .await?;
        Ok(response.stats)
    }

    async fn reopen_container_log(&self, container_id: &str) -> Result<()> {
        let mut client = self.runtime.clone();
        let request = v1::ReopenContainerLogRequest {
            container_id: container_id.to_owned(),
        };
        call(request, REQUEST_TIMEOUT, async |r| {
            client.reopen_container_log(r).await
        })
        .await?;
        Ok(())
    }
}

struct Events(tonic::Streaming<v1::ContainerEventResponse>);

impl futures_core::Stream for Events {
    type Item = Result<v1::ContainerEventResponse>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut self.0)
            .poll_next(cx)
            .map(|item| item.map(|event| event.map_err(RuntimeError::from)))
    }
}

impl crate::kubelet_api::StreamingRuntime for GrpcRuntime {
    async fn exec(&self, request: v1::ExecRequest) -> Result<String> {
        let mut client = self.runtime.clone();
        let response = call(request, REQUEST_TIMEOUT, async |r| client.exec(r).await).await?;
        Ok(response.url)
    }

    async fn attach(&self, request: v1::AttachRequest) -> Result<String> {
        let mut client = self.runtime.clone();
        let response = call(request, REQUEST_TIMEOUT, async |r| client.attach(r).await).await?;
        Ok(response.url)
    }

    async fn port_forward(&self, request: v1::PortForwardRequest) -> Result<String> {
        let mut client = self.runtime.clone();
        let response = call(request, REQUEST_TIMEOUT, async |r| {
            client.port_forward(r).await
        })
        .await?;
        Ok(response.url)
    }

    async fn run(
        &self,
        container_id: &str,
        command: Vec<String>,
        limit: Duration,
    ) -> Result<v1::ExecSyncResponse> {
        super::Runtime::exec_sync(self, container_id, command, limit).await
    }

    async fn checkpoint(&self, mut request: v1::CheckpointContainerRequest) -> Result<()> {
        // The runtime gets the ordinary deadline at least.
        let ordinary = i64::try_from(REQUEST_TIMEOUT.as_secs()).unwrap_or(i64::MAX);
        request.timeout = request.timeout.max(ordinary);
        let deadline = Duration::from_secs(request.timeout.unsigned_abs());
        let mut client = self.runtime.clone();
        let _: v1::CheckpointContainerResponse = call(request, deadline, async |r| {
            client.checkpoint_container(r).await
        })
        .await?;
        Ok(())
    }

    async fn container_running(&self, container_id: &str) -> bool {
        match self.container_status(container_id).await {
            Ok(status) => status.state == v1::ContainerState::ContainerRunning as i32,
            Err(error) => error.kind == ErrorKind::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Clock;
    use crate::cri::fake::FakeRuntime;

    #[tokio::test]
    async fn a_sandbox_is_removed_after_the_containers_that_are_made_in_it() {
        let fake = FakeRuntime::new(Clock::starting_at(1_000));
        fake.add_local_image("busybox:1");
        fake.create_containers_in(Duration::from_millis(500));
        let dir = std::env::temp_dir().join(format!("v8s-node-creations-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("runtime.sock");
        crate::cri::socket::serve(&socket, fake.clone());
        let runtime = GrpcRuntime::connect(&format!("unix://{}", socket.display())).unwrap();
        let sandbox_config = v1::PodSandboxConfig::default();
        let sandbox = runtime
            .run_pod_sandbox(sandbox_config.clone(), String::new())
            .await
            .unwrap();
        let config = v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: "a".to_owned(),
                attempt: 0,
            }),
            image: Some(v1::ImageSpec {
                image: "busybox:1".to_owned(),
                ..v1::ImageSpec::default()
            }),
            ..v1::ContainerConfig::default()
        };
        let creating = tokio::spawn({
            let (runtime, sandbox) = (runtime.clone(), sandbox.clone());
            async move {
                runtime
                    .create_container(&sandbox, config, sandbox_config)
                    .await
            }
        });
        while !fake.calls().iter().any(|call| call == "CreateContainer a") {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        creating.abort();
        assert!(creating.await.unwrap_err().is_cancelled());
        assert!(runtime.is_creating_in(&sandbox));

        runtime.stop_pod_sandbox(&sandbox).await.unwrap();
        assert!(
            runtime.is_creating_in(&sandbox),
            "stopping it does not wait"
        );
        runtime.remove_pod_sandbox(&sandbox).await.unwrap();
        assert!(!runtime.is_creating_in(&sandbox));
        assert!(runtime.list_containers(None).await.unwrap().is_empty());
        assert!(runtime.list_pod_sandbox(None).await.unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_pod_deleted_before_its_turn_makes_no_sandbox() {
        let fake = FakeRuntime::new(Clock::starting_at(1_000));
        let dir = std::env::temp_dir().join(format!("v8s-node-turns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("runtime.sock");
        crate::cri::socket::serve(&socket, fake.clone());
        let runtime = GrpcRuntime::connect(&format!("unix://{}", socket.display())).unwrap();
        let of = |pod: &str| v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                name: pod.to_owned(),
                uid: pod.to_owned(),
                ..v1::PodSandboxMetadata::default()
            }),
            ..v1::PodSandboxConfig::default()
        };
        let all = u32::try_from(SANDBOX_PLACES).unwrap();
        let places = runtime.sandbox_places.clone();
        let taken = places.acquire_many_owned(all).await.unwrap();

        let deleted = runtime.run_pod_sandbox(of("deleted"), String::new());
        let given_up = tokio::time::timeout(Duration::from_millis(50), deleted).await;
        assert!(given_up.is_err());
        runtime.sandboxes_are_made("deleted").await;
        drop(taken);
        let next = runtime.run_pod_sandbox(of("next"), String::new());
        next.await.unwrap();
        assert_eq!(fake.calls(), ["RunPodSandbox next"]);
        assert_eq!(runtime.sandbox_places.available_permits(), SANDBOX_PLACES);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_sandbox_that_hangs_leaves_its_place_and_still_gets_its_answer() {
        let places = Arc::new(Semaphore::new(1));
        let place = places.clone().acquire_owned().await.ok();
        let begun = tokio::time::Instant::now();
        let hanging = tokio::spawn(in_place(place, async {
            tokio::time::sleep(SANDBOX_TIMEOUT).await;
            "made"
        }));
        let next = places.clone().acquire_owned().await.ok();
        assert_eq!(begun.elapsed(), PLACE_IS_HELD);

        assert_eq!(
            in_place(next, async { "made at once" }).await,
            "made at once"
        );
        assert_eq!(places.available_permits(), 1);
        assert_eq!(begun.elapsed(), PLACE_IS_HELD);
        assert_eq!(hanging.await.unwrap(), "made");
        assert_eq!(begun.elapsed(), SANDBOX_TIMEOUT);
    }

    #[tokio::test]
    async fn a_container_that_is_being_started_is_stopped_once_it_runs() {
        let fake = FakeRuntime::new(Clock::starting_at(1_000));
        fake.add_local_image("busybox:1");
        fake.start_containers_in(Duration::from_millis(500));
        let dir = std::env::temp_dir().join(format!("v8s-node-starts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("runtime.sock");
        crate::cri::socket::serve(&socket, fake.clone());
        let runtime = GrpcRuntime::connect(&format!("unix://{}", socket.display())).unwrap();
        let sandbox_config = v1::PodSandboxConfig::default();
        let sandbox = runtime
            .run_pod_sandbox(sandbox_config.clone(), String::new())
            .await
            .unwrap();
        let config = v1::ContainerConfig {
            image: Some(v1::ImageSpec {
                image: "busybox:1".to_owned(),
                ..v1::ImageSpec::default()
            }),
            ..v1::ContainerConfig::default()
        };
        let id = runtime
            .create_container(&sandbox, config, sandbox_config)
            .await
            .unwrap();
        let starting = tokio::spawn({
            let (runtime, id) = (runtime.clone(), id.clone());
            async move { runtime.start_container(&id).await }
        });
        let start = format!("StartContainer {id}");
        while !fake.calls().contains(&start) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        starting.abort();
        assert!(starting.await.unwrap_err().is_cancelled());

        runtime.stop_container(&id, Duration::ZERO).await.unwrap();
        let status = runtime.container_status(&id).await.unwrap();
        assert_ne!(status.started_at, 0);
        assert_eq!(status.state, i32::from(v1::ContainerState::ContainerExited));
        runtime.remove_container(&id).await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn containerd_tells_where_it_looks_for_cni_plugins() {
        let plugins = |dirs: &[&str], loopback| {
            Some(CniPlugins {
                dirs: dirs.iter().map(PathBuf::from).collect(),
                loopback,
            })
        };
        let cases = [
            (
                r#"{"cni": {"binDir": "", "binDirs": ["/a", "/b"], "useInternalLoopback": true}, "x": 1}"#,
                plugins(&["/a", "/b"], false),
            ),
            (
                r#"{"cni": {"binDir": "/opt/cni/bin", "binDirs": null, "confDir": "/etc"}}"#,
                plugins(&["/opt/cni/bin"], true),
            ),
            (r#"{"cni": {"binDir": ""}}"#, None),
            (r#"{"runtime": "another"}"#, None),
            ("", None),
        ];
        for (configuration, expected) in cases {
            assert_eq!(cni_plugins(configuration), expected, "{configuration}");
        }
    }
}
