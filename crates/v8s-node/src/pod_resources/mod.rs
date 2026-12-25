//! The pod resources API: what of the machine each container of the node's pods has
//! for itself (devices of device plugins, CPUs, memory, devices of resource claims) and
//! what there is to give, for monitoring agents and device plugins on the node. It is
//! the kubelet's `podresources` `v1` gRPC service on the kubelet's socket path, open to
//! the agent's user only, and answers as many requests as upstream's does: a hundred a
//! second after a burst of ten.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::{Container, Pod};
use tokio::net::UnixListener;
use tonic::{Request, Response, Status};
use v8s_metrics::{CounterVec, Encoder};

use self::proto::v1;
use self::proto::v1::pod_resources_lister_server::{PodResourcesLister, PodResourcesListerServer};
use crate::devices::{DeviceManager, bind, serve};
use crate::dra::Dra;
use crate::pod::directory::PodDirectory;
use crate::pod::runtime_pod::uid;
use crate::resource_managers::ResourceManagers;

/// The generated bindings.
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    dead_code,
    missing_docs,
    reason = "generated code"
)]
pub(crate) mod proto {
    pub(crate) mod v1 {
        tonic::include_proto!("podresources/v1");
    }
}

/// The socket, below the agent's root.
const SOCKET: &str = "pod-resources/kubelet.sock";
const BIND_RETRY: Duration = Duration::from_secs(10);

const REQUESTS_PER_SECOND: f64 = 100.0;
const BURST: f64 = 10.0;
const API_VERSION: [&str; 1] = ["v1"];

const fn family(name: &'static str, help: &'static str) -> CounterVec<1> {
    CounterVec::new(name, help, ["server_api_version"], 1, ())
}

static REQUESTS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_requests_total",
    "Cumulative number of requests to the PodResource endpoint. Broken down by server api version.",
);
static LIST_REQUESTS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_requests_list",
    "Number of requests to the PodResource List endpoint. Broken down by server api version.",
);
static ALLOCATABLE_REQUESTS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_requests_get_allocatable",
    "Number of requests to the PodResource GetAllocatableResources endpoint. Broken down by server api version.",
);
static GET_REQUESTS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_requests_get",
    "Number of requests to the PodResource Get endpoint. Broken down by server api version.",
);
static LIST_ERRORS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_errors_list",
    "Number of requests to the PodResource List endpoint which returned error. Broken down by server api version.",
);
static ALLOCATABLE_ERRORS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_errors_get_allocatable",
    "Number of requests to the PodResource GetAllocatableResources endpoint which returned error. Broken down by server api version.",
);
static GET_ERRORS: CounterVec<1> = family(
    "kubelet_pod_resources_endpoint_errors_get",
    "Number of requests to the PodResource Get endpoint which returned error. Broken down by server api version.",
);

/// Writes the API's families. List and GetAllocatableResources cannot fail here, so
/// their error counts stay at zero.
pub(crate) fn collect_metrics(out: &mut Encoder) {
    for family in [
        &REQUESTS,
        &LIST_REQUESTS,
        &ALLOCATABLE_REQUESTS,
        &GET_REQUESTS,
        &LIST_ERRORS,
        &ALLOCATABLE_ERRORS,
        &GET_ERRORS,
    ] {
        // The series is there from the first scrape, as upstream's is.
        let _zero = family.with(&API_VERSION);
        out.collect(family);
    }
}

/// How many requests may still be answered at once, and as of when.
pub(crate) struct Limit(Mutex<(f64, Instant)>);

impl Limit {
    pub(crate) fn new() -> Self {
        Self(Mutex::new((BURST, Instant::now())))
    }

    pub(crate) fn take(&self, now: Instant) -> Result<(), Status> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (tokens, since) = *state;
        let gained = now.saturating_duration_since(since).as_secs_f64() * REQUESTS_PER_SECOND;
        let tokens = (tokens + gained).min(BURST);
        if tokens < 1.0 {
            *state = (tokens, now);
            return Err(Status::resource_exhausted("rejected by rate limit"));
        }
        *state = (tokens - 1.0, now);
        Ok(())
    }
}

/// Binds the socket of an API of the agent, trying until it works.
pub(crate) async fn listen(socket: &Path) -> UnixListener {
    loop {
        match bind(socket) {
            Ok(listener) => return listener,
            Err(error) => {
                tracing::error!(%error, socket = %socket.display(), "an API of the agent is not served");
                tokio::time::sleep(BIND_RETRY).await;
            }
        }
    }
}

pub(crate) struct PodResources {
    pods: Arc<PodDirectory>,
    devices: Arc<DeviceManager>,
    resources: Arc<ResourceManagers>,
    dra: Arc<Dra>,
    limit: Limit,
}

fn topology(nodes: impl IntoIterator<Item = i64>) -> Option<v1::TopologyInfo> {
    let nodes: Vec<v1::NumaNode> = nodes.into_iter().map(|id| v1::NumaNode { id }).collect();
    (!nodes.is_empty()).then_some(v1::TopologyInfo { nodes })
}

// One entry per device and NUMA node it is on, as upstream lists them.
fn device_entries(resource: &str, id: &str, nodes: &[i64]) -> Vec<v1::ContainerDevices> {
    let entry = |node: Option<i64>| v1::ContainerDevices {
        resource_name: resource.to_owned(),
        device_ids: vec![id.to_owned()],
        topology: topology(node),
    };
    if nodes.is_empty() {
        return vec![entry(None)];
    }
    nodes.iter().map(|node| entry(Some(*node))).collect()
}

// The containers that hold resources while the pod runs: init containers that end
// have given theirs back.
fn lasting_containers(pod: &Pod) -> impl Iterator<Item = &Container> {
    let spec = pod.spec.as_ref();
    let sidecars = spec
        .and_then(|spec| spec.init_containers.as_ref())
        .into_iter()
        .flatten()
        .filter(|container| container.restart_policy.as_deref() == Some("Always"));
    sidecars.chain(spec.into_iter().flat_map(|spec| &spec.containers))
}

impl PodResources {
    pub(crate) fn new(
        pods: Arc<PodDirectory>,
        devices: Arc<DeviceManager>,
        resources: Arc<ResourceManagers>,
        dra: Arc<Dra>,
    ) -> Self {
        Self {
            pods,
            devices,
            resources,
            dra,
            limit: Limit::new(),
        }
    }

    // Lets a request in if the limit does, and counts it.
    fn begin(&self, of_its_kind: &CounterVec<1>) -> Result<(), Status> {
        self.limit.take(Instant::now())?;
        REQUESTS.with(&API_VERSION).inc();
        of_its_kind.with(&API_VERSION).inc();
        Ok(())
    }

    /// Serves the API on its socket below `root`, for good.
    pub(crate) async fn run(self, root: &Path) {
        let listener = listen(&root.join(SOCKET)).await;
        serve(listener, PodResourcesListerServer::new(self)).await;
    }

    fn container(&self, pod: &Pod, container: &Container) -> v1::ContainerResources {
        let pod_uid = uid(pod);
        let devices = self
            .devices
            .held()
            .into_iter()
            .filter(|held| held.pod_uid == pod_uid && held.container == container.name)
            .flat_map(|held| {
                let entries: Vec<v1::ContainerDevices> = held
                    .device_ids
                    .iter()
                    .flat_map(|id| {
                        let nodes = self.devices.numa_nodes(&held.resource, id);
                        device_entries(&held.resource, id, &nodes)
                    })
                    .collect();
                entries
            })
            .collect();
        let cpus = self.resources.container_cpus(pod_uid, &container.name);
        let memory = self.resources.container_memory(pod_uid, &container.name);
        let claims = self.dra.container_claims(pod, container);
        v1::ContainerResources {
            name: container.name.clone(),
            devices,
            cpu_ids: cpus.into_iter().map(i64::from).collect(),
            memory: memory
                .into_iter()
                .map(|block| v1::ContainerMemory {
                    size: block.size,
                    topology: topology(block.nodes.iter().map(|node| i64::from(*node))),
                    memory_type: block.resource,
                })
                .collect(),
            dynamic_resources: claims
                .into_iter()
                .map(|claim| v1::DynamicResource {
                    claim_name: claim.claim_name,
                    claim_namespace: claim.namespace,
                    claim_resources: claim
                        .devices
                        .into_iter()
                        .map(|device| v1::ClaimResource {
                            cdi_devices: device
                                .cdi_devices
                                .into_iter()
                                .map(|name| v1::CdiDevice { name })
                                .collect(),
                            driver_name: device.driver,
                            pool_name: device.pool,
                            device_name: device.device,
                            share_id: device.share_id,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    fn pod(&self, pod: &Pod) -> v1::PodResources {
        v1::PodResources {
            name: pod.metadata.name.clone().unwrap_or_default(),
            namespace: pod.metadata.namespace.clone().unwrap_or_default(),
            containers: lasting_containers(pod)
                .map(|container| self.container(pod, container))
                .collect(),
            cpu_ids: Vec::new(),
            memory: Vec::new(),
        }
    }
}

#[tonic::async_trait]
impl PodResourcesLister for PodResources {
    async fn list(
        &self,
        _: Request<v1::ListPodResourcesRequest>,
    ) -> Result<Response<v1::ListPodResourcesResponse>, Status> {
        self.begin(&LIST_REQUESTS)?;
        let pods = self.pods.active();
        Ok(Response::new(v1::ListPodResourcesResponse {
            pod_resources: pods.iter().map(|pod| self.pod(pod)).collect(),
        }))
    }

    async fn get_allocatable_resources(
        &self,
        _: Request<v1::AllocatableResourcesRequest>,
    ) -> Result<Response<v1::AllocatableResourcesResponse>, Status> {
        self.begin(&ALLOCATABLE_REQUESTS)?;
        let devices = self.devices.allocatable_devices();
        let cpus = self.resources.allocatable_cpus();
        let memory = self.resources.allocatable_memory();
        Ok(Response::new(v1::AllocatableResourcesResponse {
            devices: devices
                .iter()
                .flat_map(|(resource, id, nodes)| device_entries(resource, id, nodes))
                .collect(),
            cpu_ids: cpus.into_iter().map(i64::from).collect(),
            memory: memory
                .into_iter()
                .map(|(node, memory_type, size)| v1::ContainerMemory {
                    memory_type,
                    size,
                    topology: topology([i64::from(node)]),
                })
                .collect(),
        }))
    }

    async fn get(
        &self,
        request: Request<v1::GetPodResourcesRequest>,
    ) -> Result<Response<v1::GetPodResourcesResponse>, Status> {
        self.begin(&GET_REQUESTS)?;
        let request = request.into_inner();
        let pods = self.pods.active();
        let found = pods.iter().find(|pod| {
            pod.metadata.name.as_deref() == Some(request.pod_name.as_str())
                && pod.metadata.namespace.as_deref() == Some(request.pod_namespace.as_str())
        });
        let Some(pod) = found else {
            GET_ERRORS.with(&API_VERSION).inc();
            return Err(Status::unknown(format!(
                "pod {} in namespace {} not found",
                request.pod_name, request.pod_namespace
            )));
        };
        Ok(Response::new(v1::GetPodResourcesResponse {
            pod_resources: Some(self.pod(pod)),
        }))
    }
}

#[cfg(test)]
mod tests;
