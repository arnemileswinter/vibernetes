//! Device plugins: the kubelet's device plugin API, version v1beta1. Plugins register
//! on the agent's socket in the device plugin directory (or through the plugin
//! registration directory), stream their devices, and are asked for what a container
//! needs to use the devices it is given. The node's capacity of a plugin's resource is
//! the number of its devices; a pod is admitted only if every container gets its own.
//!
//! [`DeviceManager::admit`] allocates, [`DeviceManager::container_devices`] hands the
//! result to the container's configuration, [`DeviceManager::capacity`] feeds the node
//! status.

mod checkpoint;
mod plugin;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod, PodStatus, ResourceHealth, ResourceStatus};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tonic::{Request, Response, Status};
use v8s_api::client::BoxFuture;
use v8s_api::quantity::Quantity;
use v8s_metrics::{CounterVec, Encoder, HistogramVec, Kind};

use self::checkpoint::{Allocation, Checkpointer, Content, DeviceNode, Grant, Mount};
use self::plugin::Plugin;
pub(crate) use self::plugin::{bind, serve};
use self::proto::v1beta1;
use self::proto::v1beta1::registration_server::{Registration, RegistrationServer};
use crate::cri::v1 as cri;
use crate::node::is_extended_resource;
use crate::pod::runtime_pod::uid;
use crate::resource_managers::{Hint, Hints, Mask, topology_bit};
use crate::supervision;
use crate::volume::csi::PluginHandler;
use crate::volume::selinux::SeLinux;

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
    pub(crate) mod v1beta1 {
        tonic::include_proto!("deviceplugin/v1beta1");
    }
}

/// Series kept for each family; plugins of further resources are served and not
/// counted.
const COUNTED_RESOURCES: usize = 64;

static REGISTRATIONS: CounterVec<1> = CounterVec::new(
    "kubelet_device_plugin_registration_total",
    "Cumulative number of device plugin registrations. Broken down by resource name.",
    ["resource_name"],
    COUNTED_RESOURCES,
    (),
);
static ALLOCATION_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_device_plugin_alloc_duration_seconds",
    "Duration in seconds to serve a device plugin Allocation request. Broken down by resource name.",
    ["resource_name"],
    COUNTED_RESOURCES,
    &[
        0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    ],
);
/// Healthy and unhealthy devices of each resource the node has, as of the last time
/// its capacity was read. A resource whose plugin is gone for good is no longer here.
static DEVICES: Mutex<BTreeMap<String, (usize, usize)>> = Mutex::new(BTreeMap::new());

/// Writes the device manager's families.
pub(crate) fn collect_metrics(out: &mut Encoder) {
    out.collect(&REGISTRATIONS);
    out.collect(&ALLOCATION_DURATION);
    let devices = DEVICES.lock().unwrap_or_else(PoisonError::into_inner);
    if devices.is_empty() {
        return;
    }
    out.family(
        "kubelet_device_plugin_devices",
        "Number of devices currently known to the device manager. Broken down by resource name and health state.",
        Kind::Gauge,
    );
    for (resource, (healthy, unhealthy)) in devices.iter() {
        for (state, count) in [("healthy", healthy), ("unhealthy", unhealthy)] {
            let labels = [
                ("resource_name", resource.as_str()),
                ("health_state", state),
            ];
            out.sample(&labels, *count as f64);
        }
    }
}

/// The directory of the agent's socket and the plugins' sockets, below the agent's root.
pub(crate) const DIRECTORY: &str = "device-plugins";
/// The socket plugins register on.
const SOCKET: &str = "kubelet.sock";
const VERSION: &str = "v1beta1";
/// The type device plugins announce in the plugin registration directory.
const PLUGIN_TYPE: &str = "DevicePlugin";
const HEALTHY: &str = "Healthy";
/// How long the devices of a plugin that went away still count as the node's capacity.
const STOP_GRACE: Duration = Duration::from_secs(300);
const BIND_RETRY: Duration = Duration::from_secs(5);
const STREAM_TASK: &str = "device plugin stream";
/// A stream that lasted this long ended for a new reason: the pauses start over.
const STEADY_STREAM: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Device {
    healthy: bool,
    numa_nodes: Vec<i64>,
}

impl Device {
    // Whether the device is on these NUMA nodes; one that tells of none is anywhere.
    fn within(&self, nodes: Option<Mask>) -> bool {
        nodes.is_none_or(|nodes| self.numa_nodes.iter().all(|node| nodes & bit(*node) != 0))
    }
}

/// A device's health as a pod's status tells it. Nothing is known of a device that its
/// plugin does not list, or has not listed yet.
fn health(device: Option<&Device>) -> &'static str {
    match device {
        Some(device) if device.healthy => "Healthy",
        Some(_) => "Unhealthy",
        None => "Unknown",
    }
}

fn bit(node: i64) -> Mask {
    u32::try_from(node).map_or(0, topology_bit)
}

#[derive(Default)]
struct Resource {
    plugin: Option<Plugin>,
    pre_start: bool,
    preferred: bool,
    devices: BTreeMap<String, Device>,
    /// Tells the stream of this registration from those of earlier ones.
    generation: u64,
    stream: Option<AbortHandle>,
    /// Since when the plugin is away.
    stopped: Option<Instant>,
}

#[derive(Default)]
struct State {
    resources: BTreeMap<String, Resource>,
    allocations: Vec<Allocation>,
}

impl State {
    fn content(&self) -> Content {
        Content {
            allocations: self.allocations.clone(),
            resources: self.resources.keys().cloned().collect(),
        }
    }

    fn allocation(&self, pod_uid: &str, container: &str, resource: &str) -> Option<&Allocation> {
        self.allocations
            .iter()
            .find(|a| a.pod_uid == pod_uid && a.container == container && a.resource == resource)
    }

    fn health(&self, resource: &str, id: &str) -> &'static str {
        health(
            self.resources
                .get(resource)
                .and_then(|known| known.devices.get(id)),
        )
    }

    // Healthy devices of the resource that no container holds, those on `nodes` first.
    fn free(&self, resource: &str, nodes: Option<Mask>) -> Vec<String> {
        let held: HashSet<&str> = self
            .allocations
            .iter()
            .filter(|a| a.resource == resource)
            .flat_map(|a| a.device_ids.iter().map(String::as_str))
            .collect();
        let mut free: Vec<(bool, String)> = self
            .resources
            .get(resource)
            .filter(|known| known.plugin.is_some())
            .into_iter()
            .flat_map(|known| &known.devices)
            .filter(|(id, device)| device.healthy && !held.contains(id.as_str()))
            .map(|(id, device)| (!device.within(nodes), id.clone()))
            .collect();
        free.sort_unstable();
        free.into_iter().map(|(_, id)| id).collect()
    }
}

/// What the node has of one plugin's resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capacity {
    pub resource: String,
    pub capacity: i64,
    pub allocatable: i64,
}

/// What a container gets for the devices it holds.
#[derive(Debug, Default)]
pub(crate) struct ContainerDevices {
    pub envs: Vec<(String, String)>,
    pub mounts: Vec<cri::Mount>,
    pub devices: Vec<cri::Device>,
    pub annotations: Vec<(String, String)>,
    pub cdi_devices: Vec<String>,
}

/// The devices of one resource that a container holds, for the pod resources API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub pod_uid: String,
    pub container: String,
    pub resource: String,
    pub device_ids: Vec<String>,
    pub numa_nodes: Vec<i64>,
}

pub(crate) struct DeviceManager {
    dir: PathBuf,
    checkpointer: Checkpointer,
    state: Mutex<State>,
    /// One pod is admitted at a time: its devices are picked, then asked for.
    admitting: tokio::sync::Mutex<()>,
    /// Whether the sockets an earlier agent left were removed: those there later are
    /// of plugins that serve.
    swept: AtomicBool,
    pokes: OnceLock<mpsc::Sender<String>>,
}

/// The plugin resources a container asks for, in whole devices.
fn requested(container: &Container) -> Vec<(&str, i64)> {
    let Some(resources) = &container.resources else {
        return Vec::new();
    };
    let lists = resources.limits.as_ref().or(resources.requests.as_ref());
    lists
        .into_iter()
        .flatten()
        .filter(|(name, _)| is_extended_resource(name))
        .filter_map(|(name, quantity)| {
            let amount = quantity.0.parse::<Quantity>().ok()?.value();
            (amount > 0).then_some((name.as_str(), amount))
        })
        .collect()
}

// Init containers in their order, each with whether it ends before the next starts,
// then the pod's containers.
fn containers(pod: &Pod) -> Vec<(&Container, bool)> {
    let Some(spec) = &pod.spec else {
        return Vec::new();
    };
    let init = spec.init_containers.iter().flatten().map(|container| {
        (
            container,
            container.restart_policy.as_deref() != Some("Always"),
        )
    });
    init.chain(spec.containers.iter().map(|container| (container, false)))
        .collect()
}

fn valid_endpoint(endpoint: &str) -> bool {
    !endpoint.is_empty() && endpoint != SOCKET && !endpoint.contains('/') && endpoint != ".."
}

impl DeviceManager {
    /// The manager of a node whose agent keeps its state below `root`. The allocations
    /// an earlier agent made are known from the start; their plugins are not, until
    /// they register again.
    pub(crate) fn new(root: &Path) -> Arc<Self> {
        let dir = root.join(DIRECTORY);
        let checkpointer = Checkpointer::new(root);
        let content = checkpointer.load().unwrap_or_else(|error| {
            tracing::error!(%error, "unusable device checkpoint set aside, starting without allocations");
            checkpointer.set_aside();
            Content::default()
        });
        let now = Instant::now();
        let resources = content
            .resources
            .into_iter()
            .map(|name| {
                let away = Resource {
                    stopped: Some(now),
                    ..Resource::default()
                };
                (name, away)
            })
            .collect();
        Arc::new(Self {
            dir,
            checkpointer,
            state: Mutex::new(State {
                resources,
                allocations: content.allocations,
            }),
            admitting: tokio::sync::Mutex::new(()),
            swept: AtomicBool::new(false),
            pokes: OnceLock::new(),
        })
    }

    /// Names where to announce pods whose devices changed health.
    pub(crate) fn poke_pods_through(&self, pokes: mpsc::Sender<String>) {
        let _ = self.pokes.set(pokes);
    }

    /// Announces the pods that hold a device of the resource whose health is another
    /// than it was `before`.
    fn announce(&self, state: &State, resource: &str, before: &BTreeMap<String, Device>) {
        let Some(pokes) = self.pokes.get() else {
            return;
        };
        let holders: BTreeSet<&str> = state
            .allocations
            .iter()
            .filter(|held| held.resource == resource)
            .filter(|held| {
                held.device_ids
                    .iter()
                    .any(|id| health(before.get(id)) != state.health(resource, id))
            })
            .map(|held| held.pod_uid.as_str())
            .collect();
        for pod_uid in holders {
            // With the queue full, the pod's next sync tells of it.
            let _ = pokes.try_send(pod_uid.to_owned());
        }
    }

    /// Fills in, per container, the plugins' devices it holds with their health.
    pub(crate) fn update_status(&self, pod: &Pod, status: &mut PodStatus) {
        let state = self.state();
        let of_pod: Vec<&Allocation> = state
            .allocations
            .iter()
            .filter(|held| held.pod_uid == uid(pod))
            .collect();
        for container in status.container_statuses.iter_mut().flatten() {
            for held in of_pod.iter().filter(|h| h.container == container.name) {
                let mut devices: Vec<ResourceHealth> = held
                    .device_ids
                    .iter()
                    .map(|id| ResourceHealth {
                        resource_id: id.clone(),
                        health: Some(state.health(&held.resource, id).to_owned()),
                        message: None,
                    })
                    .collect();
                devices.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
                let told = container
                    .allocated_resources_status
                    .get_or_insert_with(Vec::new);
                match told.iter_mut().find(|t| t.name == held.resource) {
                    Some(earlier) => earlier.resources = Some(devices),
                    None => told.push(ResourceStatus {
                        name: held.resource.clone(),
                        resources: Some(devices),
                    }),
                }
            }
            if let Some(told) = &mut container.allocated_resources_status {
                told.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn checkpoint(&self, state: &State) -> Result<(), String> {
        self.checkpointer
            .store(&state.content())
            .map_err(|error| error.to_string())
    }

    /// Serves the registration socket, for good. The sockets plugins left in the
    /// directory are removed first: a plugin that watches for its socket registers
    /// again with the agent that is running now.
    pub(crate) async fn run(self: &Arc<Self>) {
        SeLinux::host().open_plugin_dirs(std::slice::from_ref(&self.dir));
        let socket = self.dir.join(SOCKET);
        let listener = loop {
            if !self.swept.swap(true, Ordering::Relaxed) {
                self.remove_stale_sockets();
            }
            match bind(&socket) {
                Ok(listener) => break listener,
                Err(error) => {
                    tracing::error!(%error, socket = %socket.display(), "device plugins cannot register");
                    tokio::time::sleep(BIND_RETRY).await;
                }
            }
        };
        let registrar = RegistrationServer::new(Registrar(self.clone()));
        serve(listener, registrar).await;
    }

    fn remove_stale_sockets(&self) {
        use std::os::unix::fs::FileTypeExt;

        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_socket()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    /// Takes up a plugin: its devices are watched from now on, in place of those of the
    /// plugin that served the resource before.
    fn add(
        self: &Arc<Self>,
        resource: &str,
        endpoint: &Path,
        options: Option<v1beta1::DevicePluginOptions>,
    ) -> Result<(), String> {
        if !is_extended_resource(resource) {
            return Err(format!("the ResourceName {resource:?} is invalid"));
        }
        let plugin = Plugin::connect(endpoint)?;
        let options = options.unwrap_or_default();
        let mut state = self.state();
        let known = state.resources.entry(resource.to_owned()).or_default();
        if let Some(stream) = known.stream.take() {
            stream.abort();
        }
        known.generation += 1;
        known.pre_start = options.pre_start_required;
        known.preferred = options.get_preferred_allocation_available;
        known.plugin = Some(plugin.clone());
        known.stopped = None;
        let watching = tokio::spawn(self.clone().supervise(
            resource.to_owned(),
            plugin,
            known.generation,
        ));
        known.stream = Some(watching.abort_handle());
        if let Err(error) = self.checkpoint(&state) {
            tracing::warn!(%error, "device checkpoint not written");
        }
        REGISTRATIONS.with(&[resource]).inc();
        tracing::info!(resource, endpoint = %endpoint.display(), "registered device plugin");
        Ok(())
    }

    // Owns the plugin's stream: its end, however it ends, is counted and leaves the
    // devices unhealthy; while the plugin's socket is there the stream is opened again,
    // after a pause that grows while it keeps ending early.
    async fn supervise(self: Arc<Self>, resource: String, plugin: Plugin, generation: u64) {
        let mut times = 0;
        loop {
            let began = Instant::now();
            let stream = self
                .clone()
                .watch(resource.clone(), plugin.clone(), generation);
            match supervision::isolated(stream).await {
                Ok(()) => supervision::ended(STREAM_TASK, &resource),
                Err(error) => supervision::crashed(STREAM_TASK, &resource, &error),
            }
            self.stopped(&resource, generation);
            times = if began.elapsed() >= STEADY_STREAM {
                1
            } else {
                times + 1
            };
            tokio::time::sleep(supervision::restart_delay(times)).await;
            if !self.resume(&resource, generation, &plugin) {
                tracing::info!(resource, "device plugin went away");
                return;
            }
        }
    }

    async fn watch(self: Arc<Self>, resource: String, plugin: Plugin, generation: u64) {
        match plugin.list_and_watch().await {
            Ok(mut stream) => loop {
                match stream.message().await {
                    Ok(Some(response)) => self.set_devices(&resource, generation, response.devices),
                    Ok(None) => break,
                    Err(status) => {
                        tracing::warn!(resource, %status, "device plugin's stream failed");
                        break;
                    }
                }
            },
            Err(status) => {
                tracing::warn!(resource, %status, "device plugin does not list its devices");
            }
        }
    }

    // Takes the plugin up again if it is still the one registered for the resource and
    // its socket is still there.
    fn resume(&self, resource: &str, generation: u64, plugin: &Plugin) -> bool {
        let mut state = self.state();
        let Some(known) = state.resources.get_mut(resource) else {
            return false;
        };
        if known.generation != generation || !plugin.endpoint.exists() {
            return false;
        }
        known.plugin = Some(plugin.clone());
        known.stopped = None;
        true
    }

    fn set_devices(&self, resource: &str, generation: u64, devices: Vec<v1beta1::Device>) {
        let mut state = self.state();
        let Some(known) = state.resources.get_mut(resource) else {
            return;
        };
        if known.generation != generation {
            return;
        }
        let listed = devices
            .into_iter()
            .map(|device| {
                let mut numa_nodes: Vec<i64> = device
                    .topology
                    .into_iter()
                    .flat_map(|topology| topology.nodes)
                    .map(|node| node.id)
                    .collect();
                numa_nodes.sort_unstable();
                numa_nodes.dedup();
                let healthy = device.health == HEALTHY;
                (
                    device.id,
                    Device {
                        healthy,
                        numa_nodes,
                    },
                )
            })
            .collect();
        let before = std::mem::replace(&mut known.devices, listed);
        self.announce(&state, resource, &before);
    }

    // The plugin's stream ended: its devices are unhealthy and none can be given out
    // until the plugin lists them again.
    fn stopped(&self, resource: &str, generation: u64) {
        let mut state = self.state();
        if let Some(known) = state.resources.get_mut(resource)
            && known.generation == generation
        {
            known.plugin = None;
            known.stopped = Some(Instant::now());
            let before = known.devices.clone();
            for device in known.devices.values_mut() {
                device.healthy = false;
            }
            self.announce(&state, resource, &before);
        }
    }

    /// What the node reports of every resource a plugin ever registered: all devices
    /// as capacity, the healthy ones as allocatable; nothing allocatable while the
    /// plugin is away, and no capacity either once it has been away for long.
    pub(crate) fn capacity(&self) -> Vec<Capacity> {
        let mut state = self.state();
        let now = Instant::now();
        let mut counted = DEVICES.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .resources
            .iter_mut()
            .map(|(name, known)| {
                let gone = known
                    .stopped
                    .is_some_and(|since| now.duration_since(since) >= STOP_GRACE);
                if gone {
                    known.devices.clear();
                }
                let healthy = known.devices.values().filter(|d| d.healthy).count();
                let unhealthy = known.devices.len() - healthy;
                if gone {
                    counted.remove(name);
                } else {
                    counted.insert(name.clone(), (healthy, unhealthy));
                }
                let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
                Capacity {
                    resource: name.clone(),
                    capacity: count(known.devices.len()),
                    allocatable: if known.plugin.is_some() {
                        count(healthy)
                    } else {
                        0
                    },
                }
            })
            .collect()
    }

    /// Whether a plugin has ever registered the resource on this node.
    pub(crate) fn manages(&self, resource: &str) -> bool {
        self.state().resources.contains_key(resource)
    }

    /// Gives every container of the pod the devices it asks for, or says which
    /// resource has too few. `active` are the UIDs of the pods that run on the node or
    /// are about to; what other pods held is free again. `affinity` names, by
    /// container, the NUMA nodes its devices come from as far as they are there. A
    /// container that has its devices keeps them.
    ///
    /// # Errors
    /// With upstream's words for a pod that asks for more devices than there are, or
    /// with the plugin's refusal.
    pub(crate) async fn admit(
        &self,
        pod: &Pod,
        active: &[&str],
        affinity: &BTreeMap<String, Mask>,
    ) -> Result<(), String> {
        let _one_at_a_time = self.admitting.lock().await;
        let pod_uid = uid(pod);
        {
            let mut state = self.state();
            let before = state.allocations.len();
            state
                .allocations
                .retain(|a| a.pod_uid == pod_uid || active.contains(&a.pod_uid.as_str()));
            if state.allocations.len() != before {
                self.checkpoint(&state)?;
            }
        }
        // Devices of init containers that have ended by the time the next starts.
        let mut reusable: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (container, ends_first) in containers(pod) {
            for (resource, amount) in requested(container) {
                if !self.manages(resource) {
                    continue;
                }
                let nodes = affinity.get(&container.name).copied();
                let held = self
                    .allocate(pod_uid, &container.name, resource, amount, nodes, &reusable)
                    .await?;
                let pool = reusable.entry(resource.to_owned()).or_default();
                if ends_first {
                    for id in held {
                        if !pool.contains(&id) {
                            pool.push(id);
                        }
                    }
                } else {
                    pool.retain(|id| !held.contains(id));
                }
            }
        }
        Ok(())
    }

    // The devices the container holds of the resource, allocated now if it held none.
    async fn allocate(
        &self,
        pod_uid: &str,
        container: &str,
        resource: &str,
        amount: i64,
        nodes: Option<Mask>,
        reusable: &BTreeMap<String, Vec<String>>,
    ) -> Result<Vec<String>, String> {
        let wanted = usize::try_from(amount).unwrap_or(usize::MAX);
        let (plugin, preferred, reused, free) = {
            let state = self.state();
            if let Some(held) = state.allocation(pod_uid, container, resource) {
                return Ok(held.device_ids.clone());
            }
            let reused: Vec<String> = reusable
                .get(resource)
                .into_iter()
                .flatten()
                .take(wanted)
                .cloned()
                .collect();
            let free = state.free(resource, nodes);
            let known = state.resources.get(resource);
            let plugin = known.and_then(|known| known.plugin.clone());
            let available = reused.len() + free.len();
            let Some(plugin) = plugin.filter(|_| available >= wanted) else {
                return Err(format!(
                    "requested number of devices unavailable for {resource}. Requested: \
                     {amount}, Available: {available}"
                ));
            };
            let preferred = known.is_some_and(|known| known.preferred);
            (plugin, preferred, reused, free)
        };
        let missing = wanted - reused.len();
        let mut picked = reused.clone();
        if missing > 0 && preferred {
            let mut offered = reused.clone();
            offered.extend(free.iter().cloned());
            let size = i32::try_from(wanted).unwrap_or(i32::MAX);
            match plugin.preferred(offered, reused.clone(), size).await {
                Ok(ids) => {
                    let valid = ids.len() == wanted
                        && reused.iter().all(|id| ids.contains(id))
                        && ids
                            .iter()
                            .all(|id| reused.contains(id) || free.contains(id))
                        && ids.iter().collect::<BTreeSet<_>>().len() == wanted;
                    if valid {
                        picked = ids;
                    } else {
                        tracing::warn!(
                            resource,
                            "ignoring the plugin's preferred devices: not a valid choice"
                        );
                    }
                }
                Err(error) => tracing::warn!(resource, %error, "no preferred devices"),
            }
        }
        if picked.len() < wanted {
            picked.extend(free.into_iter().take(wanted - picked.len()));
        }
        let asked = std::time::Instant::now();
        let response = plugin.allocate(picked.clone()).await;
        ALLOCATION_DURATION
            .with(&[resource])
            .observe(asked.elapsed().as_secs_f64());
        let response = response.map_err(|error| {
            format!("device plugin for {resource} refused to allocate: {error}")
        })?;
        let grant = Grant {
            envs: response.envs.into_iter().collect(),
            mounts: response
                .mounts
                .into_iter()
                .map(|mount| Mount {
                    container_path: mount.container_path,
                    host_path: mount.host_path,
                    read_only: mount.read_only,
                })
                .collect(),
            devices: response
                .devices
                .into_iter()
                .map(|device| DeviceNode {
                    container_path: device.container_path,
                    host_path: device.host_path,
                    permissions: device.permissions,
                })
                .collect(),
            annotations: response.annotations.into_iter().collect(),
            cdi_devices: response.cdi_devices.into_iter().map(|d| d.name).collect(),
        };
        let mut state = self.state();
        let mut numa_nodes: Vec<i64> = state
            .resources
            .get(resource)
            .into_iter()
            .flat_map(|known| &known.devices)
            .filter(|(id, _)| picked.contains(id))
            .flat_map(|(_, device)| device.numa_nodes.iter().copied())
            .collect();
        numa_nodes.sort_unstable();
        numa_nodes.dedup();
        state.allocations.push(Allocation {
            pod_uid: pod_uid.to_owned(),
            container: container.to_owned(),
            resource: resource.to_owned(),
            device_ids: picked.clone(),
            numa_nodes,
            grant,
        });
        self.checkpoint(&state)?;
        Ok(picked)
    }

    /// Where the devices of each plugin resource the container asks for can come from,
    /// one entry per resource; `masks` are the sets of NUMA nodes to choose from. A
    /// resource whose devices tell of no NUMA nodes has no say.
    pub(crate) fn hints(&self, pod_uid: &str, container: &Container, masks: &[Mask]) -> Vec<Hints> {
        let state = self.state();
        let mut all = Vec::new();
        for (resource, amount) in requested(container) {
            let Some(known) = state.resources.get(resource) else {
                continue;
            };
            let wanted = usize::try_from(amount).unwrap_or(usize::MAX);
            if let Some(held) = state.allocation(pod_uid, &container.name, resource) {
                let nodes = held
                    .numa_nodes
                    .iter()
                    .fold(0, |mask, node| mask | bit(*node));
                all.push((nodes != 0).then(|| {
                    vec![Hint {
                        nodes: Some(nodes),
                        preferred: true,
                    }]
                }));
                continue;
            }
            if known
                .devices
                .values()
                .all(|device| device.numa_nodes.is_empty())
            {
                all.push(None);
                continue;
            }
            let free = state.free(resource, None);
            let on = |mask: Mask, only_free: bool| {
                known
                    .devices
                    .iter()
                    .filter(|(id, device)| {
                        device.healthy
                            && device.within(Some(mask))
                            && (!only_free || free.contains(*id))
                    })
                    .count()
            };
            let narrowest = masks
                .iter()
                .filter(|mask| on(**mask, false) >= wanted)
                .map(|mask| mask.count_ones())
                .min();
            let hints = masks
                .iter()
                .filter(|mask| on(**mask, true) >= wanted)
                .map(|mask| Hint {
                    nodes: Some(*mask),
                    preferred: Some(mask.count_ones()) == narrowest,
                })
                .collect();
            all.push(Some(hints));
        }
        all
    }

    /// What the container's configuration gets for the devices the container holds.
    ///
    /// # Errors
    /// When the container asks for a plugin's resource and holds no device of it: it
    /// must not start without.
    pub(crate) fn container_devices(
        &self,
        pod: &Pod,
        container: &Container,
    ) -> Result<ContainerDevices, String> {
        let state = self.state();
        let mut all = ContainerDevices::default();
        for (resource, _) in requested(container) {
            if !state.resources.contains_key(resource) {
                continue;
            }
            let Some(held) = state.allocation(uid(pod), &container.name, resource) else {
                return Err(format!(
                    "container {} holds no devices of {resource}",
                    container.name
                ));
            };
            let grant = &held.grant;
            let pairs = |map: &BTreeMap<String, String>| -> Vec<(String, String)> {
                map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            };
            all.envs.extend(pairs(&grant.envs));
            all.annotations.extend(pairs(&grant.annotations));
            all.mounts
                .extend(grant.mounts.iter().map(|mount| cri::Mount {
                    container_path: mount.container_path.clone(),
                    host_path: mount.host_path.clone(),
                    readonly: mount.read_only,
                    ..cri::Mount::default()
                }));
            all.devices
                .extend(grant.devices.iter().map(|device| cri::Device {
                    container_path: device.container_path.clone(),
                    host_path: device.host_path.clone(),
                    permissions: device.permissions.clone(),
                }));
            all.cdi_devices.extend(grant.cdi_devices.iter().cloned());
        }
        Ok(all)
    }

    /// Tells the plugins that asked for it that the container is about to start with
    /// their devices.
    ///
    /// # Errors
    /// When a plugin is away or refuses.
    pub(crate) async fn pre_start(&self, pod: &Pod, container: &Container) -> Result<(), String> {
        let calls: Vec<(String, Option<Plugin>, Vec<String>)> = {
            let state = self.state();
            requested(container)
                .into_iter()
                .filter_map(|(resource, _)| {
                    let known = state.resources.get(resource).filter(|k| k.pre_start)?;
                    let held = state.allocation(uid(pod), &container.name, resource)?;
                    Some((
                        resource.to_owned(),
                        known.plugin.clone(),
                        held.device_ids.clone(),
                    ))
                })
                .collect()
        };
        for (resource, plugin, devices) in calls {
            let Some(plugin) = plugin else {
                return Err(format!("the device plugin for {resource} is away"));
            };
            plugin.pre_start(devices).await?;
        }
        Ok(())
    }

    /// Every allocation, for the pod resources API.
    /// The NUMA nodes a device says it is on.
    pub(crate) fn numa_nodes(&self, resource: &str, id: &str) -> Vec<i64> {
        let state = self.state();
        let device = state
            .resources
            .get(resource)
            .and_then(|known| known.devices.get(id));
        device
            .map(|device| device.numa_nodes.clone())
            .unwrap_or_default()
    }

    pub(crate) fn held(&self) -> Vec<Held> {
        self.state()
            .allocations
            .iter()
            .map(|a| Held {
                pod_uid: a.pod_uid.clone(),
                container: a.container.clone(),
                resource: a.resource.clone(),
                device_ids: a.device_ids.clone(),
                numa_nodes: a.numa_nodes.clone(),
            })
            .collect()
    }

    /// Every healthy device with its NUMA nodes, by resource, held or not.
    pub(crate) fn allocatable_devices(&self) -> Vec<(String, String, Vec<i64>)> {
        let state = self.state();
        let mut devices = Vec::new();
        for (resource, known) in &state.resources {
            if known.plugin.is_none() {
                continue;
            }
            for (id, device) in known.devices.iter().filter(|(_, d)| d.healthy) {
                devices.push((resource.clone(), id.clone(), device.numa_nodes.clone()));
            }
        }
        devices
    }
}

struct Registrar(Arc<DeviceManager>);

#[tonic::async_trait]
impl Registration for Registrar {
    async fn register(
        &self,
        request: Request<v1beta1::RegisterRequest>,
    ) -> Result<Response<v1beta1::Empty>, Status> {
        let request = request.into_inner();
        if request.version != VERSION {
            return Err(Status::invalid_argument(format!(
                "the device plugin API version {:?} is not supported, only {VERSION:?} is",
                request.version
            )));
        }
        if !valid_endpoint(&request.endpoint) {
            return Err(Status::invalid_argument(format!(
                "the endpoint {:?} is not the name of a socket in the device plugin directory",
                request.endpoint
            )));
        }
        let endpoint = self.0.dir.join(&request.endpoint);
        self.0
            .add(&request.resource_name, &endpoint, request.options)
            .map(|()| Response::new(v1beta1::Empty {}))
            .map_err(Status::invalid_argument)
    }
}

impl PluginHandler for Arc<DeviceManager> {
    fn plugin_type(&self) -> &'static str {
        PLUGIN_TYPE
    }

    fn register<'a>(
        &'a self,
        name: &'a str,
        endpoint: &'a Path,
        versions: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !versions.iter().any(|version| version == VERSION) {
                return Err(format!(
                    "the device plugin {name} speaks {versions:?}, the agent only {VERSION:?}"
                ));
            }
            let options = Plugin::connect(endpoint)?.options().await?;
            self.add(name, endpoint, Some(options))
        })
    }

    fn deregister(&self, name: &str, endpoint: &Path) {
        let mut state = self.state();
        let Some(known) = state.resources.get_mut(name) else {
            return;
        };
        if known
            .plugin
            .as_ref()
            .is_some_and(|p| p.endpoint == endpoint)
        {
            if let Some(stream) = known.stream.take() {
                stream.abort();
            }
            known.plugin = None;
            known.stopped = Some(Instant::now());
            tracing::info!(resource = name, "deregistered device plugin");
        }
    }
}
