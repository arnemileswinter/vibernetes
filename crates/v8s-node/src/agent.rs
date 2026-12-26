use std::os::fd::OwnedFd;
use std::sync::Arc;

use tokio::sync::watch;

use v8s_api::client::{BoxFuture, Client};

use crate::container_gc::ContainerGc;
use crate::cri::Runtime;
use crate::events::EventRecorder;
use crate::eviction::EvictionManager;
use crate::image_gc::ImageGc;
use crate::log_rotation::LogRotator;
use crate::metrics::{Cgroups, RuntimeCounts, Scanner, Source, SummaryDocument};
use crate::network::PodNetwork;
use crate::node::{Alerts, Allocatable, Machine, NodeLifecycle, RuntimeHealth};
use crate::oom;
use crate::pod::action::TlsConnector;
use crate::pod::apparmor;
use crate::pod::directory::PodDirectory;
use crate::pod::host::PodView;
use crate::pod::manager::PodManager;
use crate::pod::probe::ProbeManager;
use crate::pod::probe_tls::ProbeTls;
use crate::pod::security::validate_sysctl_patterns;
use crate::pod::static_pods::StaticPodCheck;
use crate::pod::sync::Syncer;
use crate::pod::worker::{CLEARED_AT_ONCE, Shared};
use crate::pod_resources::PodResources;
use crate::pods_api::PodsApi;
use crate::pods_cgroup::{self, CgroupSetupError, PodsCgroup};
use crate::shutdown::NodeShutdown;
use crate::stats::StatsProvider;
use crate::supervision;
use crate::swap::{self, SwapError};
use crate::volume::VolumeUsage;
use crate::volume::csi::{PluginHandler, Sha256};
use crate::{Clock, Config, sys};

/// The node agent: everything that makes this machine a node of the cluster.
struct NodeSource<R> {
    stats: StatsProvider<R>,
    cgroups: Scanner,
    pods: Arc<PodDirectory>,
    runtime: Arc<R>,
}

impl<R: Runtime> Source for NodeSource<R> {
    fn summary(&self) -> BoxFuture<'_, Result<SummaryDocument, String>> {
        Box::pin(async move {
            let summary = self.stats.summary(&self.pods.active()).await;
            let body = serde_json::to_vec(&summary).map_err(|error| error.to_string())?;
            Ok(SummaryDocument {
                body: body.into(),
                incomplete: summary.incomplete,
            })
        })
    }

    fn runtime_counts(&self) -> BoxFuture<'_, Option<RuntimeCounts>> {
        Box::pin(RuntimeCounts::of(&*self.runtime))
    }

    fn cgroups(&self) -> BoxFuture<'_, Arc<Cgroups>> {
        Box::pin(self.cgroups.scan(&self.runtime))
    }
}

pub struct Agent<R> {
    client: Arc<dyn Client>,
    runtime: Arc<R>,
    config: Arc<Config>,
    machine: Machine,
    clock: Clock,
    sha256: Option<Sha256>,
    static_pod_check: Option<StaticPodCheck>,
    pod_network: Option<Arc<PodNetwork>>,
    pod_view: Arc<PodView>,
    pods: Arc<PodDirectory>,
    alerts: Arc<Alerts>,
    health: Arc<RuntimeHealth>,
    volume_usage: Arc<VolumeUsage>,
    identity: Option<watch::Receiver<()>>,
    kernel_log: Option<OwnedFd>,
    lease_client: Option<Arc<dyn Client>>,
}

/// Why [`Agent::run`] returned: the named part of the agent ended, and the node would
/// be silently broken without it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("the node agent stopped: its {0} ended")]
pub struct AgentStopped(pub &'static str);

impl<R: Runtime> Agent<R> {
    #[must_use]
    pub fn new(
        client: Arc<dyn Client>,
        runtime: Arc<R>,
        config: Config,
        machine: Machine,
        clock: Clock,
    ) -> Self {
        sys::note_roots(&config.root_dir, &config.pod_logs_dir);
        Self {
            client,
            runtime,
            pod_view: Arc::new(PodView::new(config.pod_logs_dir.clone())),
            health: Arc::new(RuntimeHealth::with_pod_network(
                None,
                config.cluster_dns.clone(),
            )),
            config: Arc::new(config),
            machine,
            clock,
            sha256: None,
            static_pod_check: None,
            pod_network: None,
            pods: Arc::new(PodDirectory::default()),
            alerts: Arc::new(Alerts::default()),
            volume_usage: Arc::new(VolumeUsage::default()),
            identity: None,
            kernel_log: None,
            lease_client: None,
        }
    }

    /// What the metrics and stats endpoints of the kubelet API read the node through.
    #[must_use]
    pub fn metrics_source(&self) -> Arc<dyn Source> {
        Arc::new(NodeSource {
            stats: StatsProvider::new(
                self.runtime.clone(),
                self.clock,
                &self.config,
                &self.machine,
            )
            .with_volume_usage(self.volume_usage.clone()),
            cgroups: Scanner::new(&self.config, &self.machine, self.clock),
            pods: self.pods.clone(),
            runtime: self.runtime.clone(),
        })
    }

    /// Resolves once the running agent has found the node fit for pods for the first
    /// time: the container runtime answers and is checked, the pod network is
    /// configured and the cluster's DNS settings are known. For telling a service manager that the start is over.
    pub fn ready(&self) -> impl Future<Output = ()> + Send + 'static {
        let alerts = self.alerts.clone();
        async move { alerts.first_ready().await }
    }

    /// Tells what keeps the node from being fit for pods at the time of the call, also
    /// while the agent runs; `None` when nothing does.
    pub fn not_ready(&self) -> impl Fn() -> Option<String> + Send + 'static {
        let health = self.health.clone();
        move || health.not_ready()
    }

    /// The pods of this node, for the kubelet API.
    #[must_use]
    pub fn pod_view(&self) -> Arc<PodView> {
        self.pod_view.clone()
    }

    /// Runs the pod network with the agent: the node is ready only while pods can be
    /// networked, and host ports follow the sandboxes.
    #[must_use]
    pub fn with_pod_network(mut self, pod_network: Arc<PodNetwork>) -> Self {
        self.health = Arc::new(RuntimeHealth::with_pod_network(
            Some(pod_network.clone()),
            self.config.cluster_dns.clone(),
        ));
        self.pod_network = Some(pod_network);
        self
    }

    /// Enables static pods, which get the API's defaults and checks from `check`.
    #[must_use]
    pub fn with_static_pod_check(mut self, check: StaticPodCheck) -> Self {
        self.static_pod_check = Some(check);
        self
    }

    /// Follows the node's identity in the cluster: tokens the cluster issued to an earlier
    /// one may count no more, so with every change the pods get new ones at once.
    #[must_use]
    pub fn with_identity(mut self, identity: watch::Receiver<()>) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Enables CSI volumes, whose attachment names and staging directories are SHA-256
    /// digests.
    #[must_use]
    pub fn with_sha256(mut self, sha256: Sha256) -> Self {
        self.sha256 = Some(sha256);
        self
    }

    /// Reads the kernel log from `log`, its device opened for reading, in place of opening
    /// it, which the kernel may refuse to the agent.
    #[must_use]
    pub fn with_kernel_log(mut self, log: Option<OwnedFd>) -> Self {
        self.kernel_log = log;
        self
    }

    /// Renews the node's lease through `client` on a thread of its own, so that nothing the
    /// agent does for pods can hold that up. The client must not need the runtime the agent
    /// runs in to be answered.
    #[must_use]
    pub fn with_lease_client(mut self, client: Arc<dyn Client>) -> Self {
        self.lease_client = Some(client);
        self
    }

    /// The way to stop the node's pods ahead of the machine going down.
    #[must_use]
    pub fn shutdown(&self) -> NodeShutdown {
        NodeShutdown::new(self.pods.clone(), self.alerts.clone(), &self.config)
    }

    /// Checks that the machine and the container runtime place pods in cgroups the way
    /// this agent limits them. To be called before [`Agent::run`], which checks again
    /// and starts no pod before a runtime that could not be reached here has answered.
    ///
    /// # Errors
    /// When pods would run without the limits of their specs.
    pub async fn check_cgroups(&self) -> Result<(), CgroupSetupError> {
        pods_cgroup::check_setup_now(&*self.runtime, &self.config.cgroup_root).await
    }

    /// Checks that the machine has no swap on, unless the node is configured to start
    /// with it. To be called before [`Agent::run`].
    ///
    /// # Errors
    /// When swap is on, or cannot be told to be off.
    pub fn check_swap(&self) -> Result<(), SwapError> {
        swap::check(&self.config, std::path::Path::new("/"))
    }

    /// Runs the agent until the returned future is dropped. Containers keep running when it
    /// stops and are adopted again by the next start.
    ///
    /// The agent does not stop by itself. When this returns, a part the node cannot do
    /// without has ended and the process should exit for the service manager to start
    /// it again; a panic in one of the agent's own loops unwinds out of this future for
    /// the same reason. Parts that can be started again are, and pod workers and probe
    /// workers that crash are replaced without touching the rest.
    pub async fn run(self) -> AgentStopped {
        if let Err(error) = validate_sysctl_patterns(&self.config.allowed_unsafe_sysctls) {
            tracing::error!(%error, "invalid entry in the allowed unsafe sysctls");
        }
        let health = self.health;
        let (events, write_events) =
            EventRecorder::new(self.client.clone(), self.clock, &self.config.node_name);
        swap::warn_of_volumes(&self.config, &self.machine, &events);
        let tls: Option<Arc<dyn TlsConnector>> = match ProbeTls::new() {
            Ok(tls) => Some(Arc::new(tls)),
            Err(error) => {
                tracing::error!(%error, "HTTPS probes and lifecycle hooks are unavailable");
                None
            }
        };
        let runtime_name = match self.runtime.version().await {
            Ok(version) => version.runtime_name,
            Err(error) => {
                tracing::warn!(%error, "runtime version unknown");
                String::new()
            }
        };
        let mut syncer = Syncer::new(
            self.runtime.clone(),
            self.client.clone(),
            events.clone(),
            self.config.clone(),
            self.clock,
            Allocatable::of(&self.config, &self.machine),
            self.machine.memory_bytes,
            health.clone(),
            tls.clone(),
            self.sha256,
        );
        syncer.pod_network.clone_from(&self.pod_network);
        syncer.static_pod_check = self.static_pod_check;
        syncer.shared_swap_bytes = swap::shared_bytes(&self.config, self.machine.swap_bytes);
        let huge_pages = self.machine.hugepages.iter();
        syncer.huge_page_sizes = huge_pages.map(|(size, _)| *size).collect();
        let syncer = Arc::new(syncer);
        health.depend_on(syncer.slices.clone());
        health.await_cgroup_check();
        let cgroups_checked = {
            let (runtime, health) = (self.runtime.clone(), health.clone());
            let cgroup_root = self.config.cgroup_root.clone();
            async move {
                match pods_cgroup::check_setup(&*runtime, &cgroup_root).await {
                    Ok(()) => {
                        health.cgroups_checked();
                        true
                    }
                    Err(error) => {
                        tracing::error!(%error, "no pod is started on this node");
                        false
                    }
                }
            }
        };
        let network = {
            let (client, runtime) = (self.client.clone(), self.runtime.clone());
            let pod_network = self.pod_network;
            async move {
                match &pod_network {
                    Some(network) => {
                        supervision::restarting("pod network", || {
                            network.run(client.clone(), runtime.clone())
                        })
                        .await;
                    }
                    None => std::future::pending().await,
                }
            }
        };
        let (measured, volume_usage) = (syncer.clone(), self.volume_usage);
        let csi = syncer.volumes.csi();
        let dra = syncer.dra.clone();
        let devices = syncer.devices.clone();
        let plugin_handlers: [&dyn PluginHandler; 2] = [&dra, &devices];
        let volumes_in_use = syncer.volumes.in_use();
        let probes = Arc::new(ProbeManager::new(
            self.runtime.clone(),
            events.clone(),
            self.clock,
            tls,
        ));
        let directory = self.pods;
        let resources = syncer.resources.clone();
        let (placed_runtime, placed_pods) = (self.runtime.clone(), directory.clone());
        let (served_pods, served_managers) = (directory.clone(), resources.clone());
        let (served_devices, served_dra) = (syncer.devices.clone(), syncer.dra.clone());
        let pod_resources = || {
            PodResources::new(
                served_pods.clone(),
                served_devices.clone(),
                served_managers.clone(),
                served_dra.clone(),
            )
        };
        let (feed, fed_pods) = (self.pod_view.feed().clone(), directory.clone());
        let pods_api = || PodsApi::new(feed.clone(), fed_pods.clone());
        let root_dir = self.config.root_dir.clone();
        let (oom_events, oom_node) = (events.clone(), self.config.node_name.clone());
        let kernel_log = self.kernel_log;
        let alerts = self.alerts;
        let stats = Arc::new(StatsProvider::new(
            self.runtime.clone(),
            self.clock,
            &self.config,
            &self.machine,
        ));
        let image_gc = Arc::new(
            ImageGc::new(
                self.runtime.clone(),
                stats.clone(),
                events.clone(),
                &self.config,
            )
            .with_pull_records(syncer.pull_records()),
        );
        let container_gc = Arc::new(ContainerGc::new(
            self.runtime.clone(),
            directory.clone(),
            events.clone(),
            &self.config,
        ));
        let log_rotator = LogRotator::new(self.runtime.clone(), self.clock, &self.config);
        let pods_cgroup = PodsCgroup::new(
            syncer.slices.clone(),
            directory.clone(),
            events.clone(),
            &self.config,
            &self.machine,
        );
        let bounded = pods_cgroup.attempted();
        let eviction = EvictionManager::new(
            self.config.eviction.clone(),
            &self.config.node_name,
            stats,
            directory.clone(),
            alerts.clone(),
            events.clone(),
            image_gc.clone(),
            container_gc.clone(),
        );
        let pods = PodManager::new(
            Arc::new(Shared {
                syncer,
                probes,
                pods: directory,
                alerts: alerts.clone(),
                runtime_name,
                view: self.pod_view,
                clearing: tokio::sync::Semaphore::new(CLEARED_AT_ONCE),
            }),
            self.machine.kernel_version.clone(),
            apparmor::is_enabled(std::path::Path::new("/")),
        )
        .with_identity(self.identity);
        let node = NodeLifecycle::new(
            self.client,
            self.runtime,
            self.clock,
            self.config,
            self.machine,
            health,
            alerts,
            events,
        )
        .with_volumes_in_use(volumes_in_use)
        .with_devices(devices.clone())
        .with_lease_client(self.lease_client);
        let restartable = async {
            tokio::join!(
                supervision::restarting("CSI plugin registration", || csi.run(&plugin_handlers)),
                supervision::restarting("volume stats", || {
                    measured.volumes.measure(&volume_usage)
                }),
                supervision::restarting("dynamic resources", || dra.run()),
                supervision::restarting("device plugins", || devices.run()),
                supervision::restarting("resource managers", || {
                    resources.run(&*placed_runtime, &placed_pods)
                }),
                supervision::restarting("pod resources API", || pod_resources().run(&root_dir)),
                supervision::restarting("pods API", || pods_api().run(&root_dir)),
                supervision::restarting("image garbage collection", || image_gc.clone().run()),
                supervision::restarting("container garbage collection", || {
                    container_gc.clone().run()
                }),
                supervision::restarting("system OOM watch", || {
                    oom::run(kernel_log.as_ref(), &oom_events, &oom_node)
                }),
                network,
            );
        };
        let ended = tokio::select! {
            () = node.run() => "node status and lease",
            () = async {
                if cgroups_checked.await {
                    bounded.await;
                    pods.run().await;
                }
            } => "pod sync loop",
            () = write_events => "event writer",
            () = eviction.run() => "eviction manager",
            () = log_rotator.run() => "log rotation",
            () = pods_cgroup.run() => "pods cgroup",
            () = restartable => "restartable tasks",
        };
        supervision::restarted(ended);
        tracing::error!(task = ended, "a task the node cannot do without ended");
        AgentStopped(ended)
    }
}
