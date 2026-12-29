//! What makes a machine a node, on whatever client it is given: the node agent with the
//! pod network, and the service proxy. `vibernetes agent` runs it on the client it joined
//! with; a server that is also a node runs it on its own.

use std::future::Future;
use std::net::{AddrParseError, IpAddr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use rustix::process::{Resource, getrlimit};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing::{info, warn};
use v8s_api::client::Client;
use v8s_crypto::cert::TrustBundle;
use v8s_node::cri::GrpcRuntime;
use v8s_node::kubelet_api::{KubeletApi, Settings, Tls, serve_healthz};
use v8s_node::metrics::Endpoints;
use v8s_node::network::{ApiSecret, Cidr, NetworkConfig, PodNetwork};
use v8s_node::node::Machine;
use v8s_node::{
    Agent, Clock, Config, NodeFlags, Policies, Reserved, SwapBehavior, machine_goes_down,
};
use v8s_proxy::ProxyConfig;
use vibernetes::panics::critical;

use crate::flags::{Flag, FlagError};
use crate::pod_network::Disabled;
use crate::{Error, cluster_dns, exit};

/// The name the unit passes the opened device of the kernel log under.
const KERNEL_LOG: &str = "kmsg";
pub const DEFAULT_CRI_SOCKET: &str = "/run/containerd/containerd.sock";
pub const DEFAULT_CLUSTER_CIDR: &str = "10.42.0.0/16";
/// The mode of the kubelet's root directory, as upstream.
const KUBELET_ROOT_MODE: u32 = 0o750;

const KUBELET_PORT: u16 = 10250;

/// Open files a server or an agent should be allowed: 1024 are places for health checks,
/// 3500 for connections of the API server and the kubelet, two for each, and the others
/// for the store and for what is read of pods.
pub const OPEN_FILES: u64 = 8192;

/// The open files this process is allowed beside [`OPEN_FILES`].
pub fn spare_files() -> usize {
    let allowed = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    usize::try_from(allowed.saturating_sub(OPEN_FILES)).unwrap_or(usize::MAX)
}

/// The ports of a node's own services that no flag moved.
pub const DEFAULT_PORTS: [u16; 3] = [
    KUBELET_PORT,
    v8s_proxy::HEALTHZ_PORT,
    v8s_node::network::WIREGUARD_PORT,
];

/// Ports as a flag takes them: numbers with commas between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ports(pub Vec<u16>);

impl FromStr for Ports {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let port = |part: &str| match part.trim().parse::<u16>() {
            Ok(0) | Err(_) => Err(format!("{part:?} is not a port")),
            Ok(port) => Ok(port),
        };
        text.split(',')
            .map(port)
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

/// Where the service proxy tells load balancers whether to send this node connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHealthz(SocketAddr);

impl ProxyHealthz {
    pub const fn port(self) -> u16 {
        self.0.port()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProxyHealthzError {
    #[error("not an address or an address with a port: {0}")]
    Address(#[from] AddrParseError),
    #[error("the port must not be 0")]
    Port,
}

impl FromStr for ProxyHealthz {
    type Err = ProxyHealthzError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let address = match text.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, v8s_proxy::HEALTHZ_PORT),
            Err(_) => text.parse()?,
        };
        if address.port() == 0 {
            return Err(ProxyHealthzError::Port);
        }
        Ok(Self(address))
    }
}

pub struct Options {
    pub node_name: String,
    /// The node's addresses in the cluster, the primary one first; at least one.
    pub node_ips: Vec<IpAddr>,
    /// Where the node keeps what is its own: the mesh key and the CNI configuration.
    pub state_dir: PathBuf,
    pub cri_socket: PathBuf,
    /// The ranges of all pods of the cluster.
    pub cluster_cidrs: Vec<Cidr>,
    pub disabled: Disabled,
    /// Why the cluster expects something else of this node than `disabled`, if it does.
    pub mismatch: watch::Receiver<Option<String>>,
    pub wireguard_port: Option<u16>,
    /// The consensus port, when this machine has one other than the default.
    pub cluster_port: Option<u16>,
    /// The port the API is served at: this server's, or that of the server an agent joined.
    pub api_port: u16,
    /// Addresses of API servers this machine knows before the cluster names any.
    pub api_servers: Vec<IpAddr>,
    /// Leaves the kubelet port of every node open to pods.
    pub pods_reach_kubelet: bool,
    pub mtu: Option<u32>,
    /// Resolves when the process is asked to stop.
    pub stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Resolves, once it was asked to, when the process has nothing left to do but end.
    pub may_leave: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Resolves once the clients reach a cluster: for a node that joins, after the join.
    pub joined: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Changes with the certificate the node is known by, if it has one that does.
    pub identity: Option<watch::Receiver<()>>,
    /// How pods resolve names; without it the node asks the cluster.
    pub cluster_dns: Option<cluster_dns::Settings>,
    /// Without it the node has no API of its own: no logs, exec or port forwarding.
    /// Resolves once the identity is there: for a node that joins, after the join.
    pub kubelet_serving: Option<Pin<Box<dyn Future<Output = KubeletServing> + Send>>>,
    /// Whether the node refuses a machine with swap on, and what pods get of the swap
    /// of one it starts on.
    pub fail_swap_on: bool,
    pub swap_behavior: SwapBehavior,
    /// Whether the node refuses a machine whose kernel settings differ from those it needs,
    /// instead of setting them.
    pub protect_kernel_defaults: bool,
    /// The directory of static pod manifests when it is not the default one; an empty
    /// path turns static pods off.
    pub pod_manifest_path: Option<PathBuf>,
    /// The configuration of the image credential providers and the directory of their
    /// programs; both or neither.
    pub image_credential_provider_config: Option<PathBuf>,
    pub image_credential_provider_bin_dir: Option<PathBuf>,
    /// Whether images are pulled one at a time, and how many at a time otherwise;
    /// upstream's defaults when unset.
    pub serialize_image_pulls: Option<bool>,
    pub max_parallel_image_pulls: Option<u32>,
    /// Whether the kubelet API serves the files of `/var/log`.
    pub enable_system_log_handler: bool,
    /// Whether the kubelet API takes bearer tokens besides client certificates.
    pub kubelet_token_auth: bool,
    /// The loopback port that answers `/healthz` to anyone on the machine.
    pub kubelet_healthz_port: Option<u16>,
    /// Where the service proxy answers health checks; this machine alone when unset.
    pub proxy_healthz: Option<ProxyHealthz>,
    /// Ports of other services of the machine, which no pod gets either.
    pub reserved_host_ports: Vec<u16>,
    /// The resolver configuration pods inherit; without it the node looks for one
    /// that names resolvers pods can reach.
    pub resolv_conf: Option<PathBuf>,
    pub resource_managers: Policies,
    pub system_reserved: Reserved,
    pub kube_reserved: Reserved,
    pub flags: NodeFlags,
    /// Called once, when the node is fit for pods for the first time: the container
    /// runtime answers and is checked and the pod network is configured.
    pub on_ready: Option<Box<dyn FnOnce() + Send>>,
}

/// How often a node that is not fit for pods yet says so.
const NOT_READY_REMINDER: Duration = Duration::from_secs(30);

const NOT_JOINED: &str = "it has not joined the cluster yet; until it knows the cluster's DNS \
                          settings it runs only pods in the host's network";

/// What the node waits for of the cluster, `joining`, which is empty when that is nothing,
/// and what keeps it from running pods itself.
fn not_ready_because(joining: &watch::Receiver<String>, node: Option<String>) -> Option<String> {
    let joining = Some(joining.borrow().clone()).filter(|reason| !reason.is_empty());
    let reasons: Vec<String> = joining.into_iter().chain(node).collect();
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

/// Calls `announce` once `ready` resolves. A unit that waits for that call has no limit
/// on its start, so the journal says what it is waiting for, as `not_ready` tells it.
async fn announce_when(
    ready: impl Future<Output = ()>,
    not_ready: impl Fn() -> Option<String>,
    announce: impl FnOnce(),
) {
    let mut ready = std::pin::pin!(ready);
    let start = tokio::time::Instant::now() + NOT_READY_REMINDER;
    let mut reminder = tokio::time::interval_at(start, NOT_READY_REMINDER);
    loop {
        tokio::select! {
            () = &mut ready => break,
            _ = reminder.tick() => {
                if let Some(reason) = not_ready() {
                    warn!("the node is not fit for pods yet: {reason}");
                }
            }
        }
    }
    announce();
}

/// Help for the flags [`node_flag`], [`resource_manager_flag`] and [`reserved_flag`] take.
pub const RESOURCE_MANAGER_USAGE: &str = "\
How this node registers and what it lets pods use, under the kubelet's names:
  --node-label=<key>=<value>[,...]
                             label the node registers with; repeatable, also
                             --node-labels. A node that exists keeps its labels, except
                             for zone, region and instance type
  --node-taint=<key>=<value>:<effect>[,...]
                             taint the node registers with; repeatable, also
                             --register-with-taints
  --node-external-ip=<ip>[,...]
                             address of this machine from outside, reported as the
                             node's ExternalIP and, on a server, held by the API's
                             serving certificate; repeatable, none twice
  --max-pods=<n>             pods this node takes (default 110); its share of the
                             cluster's IPv4 addresses has room for 254
  --pod-max-pids=<n>         processes per pod (default -1, not limited)
  --allowed-unsafe-sysctls=<name>[,...]
                             sysctls pods may set although others notice, or patterns
                             ending in *
  --eviction-hard=<signal><<value>[,...]
                             evict at once below these, such as memory.available<100Mi
                             or nodefs.available<5%; replaces the defaults
  --eviction-soft=<signal><<value>[,...]
                             evict below these once --eviction-soft-grace-period is over
  --eviction-soft-grace-period=<signal>=<duration>[,...]
  --eviction-minimum-reclaim=<signal>=<value>[,...]
                             how much more than its threshold is freed; replaces the
                             defaults
  --eviction-max-pod-grace-period=<seconds>
                             the longest a pod evicted by a soft threshold has to stop;
                             negative for as long as it asks for (default 0)
  --eviction-pressure-transition-period=<duration>
                             how long a pressure condition outlasts its cause
                             (default 5m)
  --image-gc-high-threshold=<percent>
  --image-gc-low-threshold=<percent>
                             unused images go once the disk is fuller than the high
                             one (default 85), until it is down to the low one (80)
  --minimum-image-ttl-duration=<duration>
                             an image stays at least this long (default 2m)
  --maximum-image-ttl-duration=<duration>
                             an image unused for this long goes (default 0, never)
  --container-log-max-size=<quantity>
                             size a container log is rotated at (default 10Mi)
  --container-log-max-files=<n>
                             files a container log takes (default 5)
  --shutdown-grace-period=<duration>
                             how long the machine's shutdown waits for pods (default
                             30s); the unit's TimeoutStopSec has to be 30s more, on
                             a server 60s
  --shutdown-grace-period-critical-pods=<duration>
                             the last part of it, for critical pods (default 10s)

What of this node is kept from pods:
  --system-reserved=<resource>=<quantity>[,...]
  --kube-reserved=<resource>=<quantity>[,...]
                             cpu, memory, ephemeral-storage and pid kept for the system
                             and for the node's own services, such as
                             cpu=200m,memory=500Mi,pid=1000; repeatable

Where containers of this node get CPUs, memory and devices from:
  --cpu-manager-policy=<policy>
                             none or static: with static, containers of Guaranteed pods
                             that ask for whole CPUs get them for themselves (default none)
  --cpu-manager-policy-options=<name>=<value>[,...]
                             full-pcpus-only, distribute-cpus-across-numa,
                             strict-cpu-reservation, prefer-align-cpus-by-uncorecache
  --memory-manager-policy=<policy>
                             None or Static: with Static, memory of Guaranteed pods is set
                             aside on NUMA nodes (default None)
  --topology-manager-policy=<policy>
                             none, best-effort, restricted or single-numa-node: how far
                             CPUs, memory and devices must share NUMA nodes (default none)
  --topology-manager-policy-options=<name>=<value>[,...]
                             prefer-closest-numa-nodes, max-allowable-numa-nodes
  --topology-manager-scope=<scope>
                             container or pod (default container)
  --reserved-cpus=<list>     CPUs of the system that no container gets for itself, such
                             as 0-1; the static CPU policy needs them
  --reserved-memory=<node>:<type>=<quantity>[,...][;...]
                             memory or huge pages of a NUMA node that are the system's,
                             such as 0:memory=1Gi,hugepages-2Mi=64Mi; repeatable. With the
                             Static memory policy it must add up to what the node keeps
                             from pods";

/// Takes one of the flags [`NodeFlags::FLAGS`] names.
pub fn node_flag<I: Iterator<Item = String>>(
    flags: &mut NodeFlags,
    flag: Flag<'_, I>,
) -> Result<(), FlagError> {
    let name = flag.name().to_owned();
    let value = flag.value()?;
    flags
        .set(&name, &value)
        .map_err(|reason| FlagError::Invalid {
            name,
            value,
            reason,
        })
}

/// Whether `flags` go together, before anything is started with them.
///
/// # Errors
/// As a mistake on the command line.
pub fn check_node_flags(flags: &NodeFlags) -> Result<(), Error> {
    let mut any = Config::new("", Vec::new());
    flags.apply(&mut any).map_err(exit::unusable)
}

/// Takes one of the flags [`Policies::FLAGS`] names.
pub fn resource_manager_flag<I: Iterator<Item = String>>(
    policies: &mut Policies,
    flag: Flag<'_, I>,
) -> Result<(), FlagError> {
    let name = flag.name().to_owned();
    let value = flag.value()?;
    policies
        .set(&name, &value)
        .map_err(|reason| FlagError::Invalid {
            name,
            value,
            reason,
        })
}

/// Takes `--system-reserved` or `--kube-reserved` into the reservation it names.
pub fn reserved_flag<I: Iterator<Item = String>>(
    reserved: &mut Reserved,
    flag: Flag<'_, I>,
) -> Result<(), FlagError> {
    let name = flag.name().to_owned();
    let value = flag.value()?;
    reserved.set(&value).map_err(|reason| FlagError::Invalid {
        name,
        value,
        reason,
    })
}

/// The identity of the node's own API.
pub struct KubeletServing {
    /// PEM files of the serving certificate and its key; read again when they change.
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Whose clients may call: the cluster's client authorities, as they change.
    pub client_trust: watch::Receiver<TrustBundle>,
    /// Resolves once the files hold a certificate.
    pub issued: Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// The name a node has when none is given.
///
/// # Errors
/// When the kernel does not tell the host name.
pub fn host_name() -> Result<String, Error> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_err(|e| format!("host name: {e}; give --node-name"))?;
    Ok(name.trim().to_lowercase())
}

/// Serves the node's API once its certificate is there.
async fn serve_kubelet_api<H, R>(
    api: Arc<KubeletApi<H, R>>,
    serving: Option<Pin<Box<dyn Future<Output = KubeletServing> + Send>>>,
    address: SocketAddr,
    token_auth: bool,
) -> Result<(), Error>
where
    H: v8s_node::kubelet_api::PodHost,
    R: v8s_node::kubelet_api::StreamingRuntime,
{
    let Some(serving) = serving else {
        return std::future::pending().await;
    };
    let serving = serving.await;
    let KubeletServing {
        certificate,
        key,
        client_trust: mut authorities,
        issued,
    } = serving;
    issued.await;
    let tls = loop {
        let client_trust = authorities.borrow_and_update().clone();
        match Tls::new(certificate.clone(), key.clone(), &client_trust, !token_auth) {
            Ok(tls) => break tls,
            Err(error) => {
                warn!(%error, "the node's API cannot start yet");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    };
    let listener = v8s_proxy::listen(address).map_err(|e| format!("node API on {address}: {e}"))?;
    info!(%address, "serving the node's API");
    let follow_trust = {
        let tls = tls.clone();
        async move {
            while authorities.changed().await.is_ok() {
                let client_trust = authorities.borrow_and_update().clone();
                match tls.trust_clients(&client_trust) {
                    Ok(()) => info!("the node's API accepts the cluster's new client authorities"),
                    Err(error) => warn!(%error, "the node's API keeps its client authorities"),
                }
            }
            std::future::pending::<()>().await;
        }
    };
    tokio::join!(
        api.serve(listener, tls, std::future::pending()),
        follow_trust
    );
    Ok(())
}

/// Runs the node until the process is asked to stop or the returned future is dropped.
/// Pods and the rules in the kernel stay and are taken up again by the next start, unless
/// the machine itself is going down: then the pods are stopped first.
///
/// `lease_client` has the identity of `client` and must be answered also while the runtime
/// this runs in does not get to its tasks.
///
/// # Errors
/// When the node cannot be set up: no address, no runtime socket, unreadable machine.
pub async fn run(
    client: Arc<dyn Client>,
    lease_client: Arc<dyn Client>,
    network_client: Arc<dyn Client>,
    options: Options,
) -> Result<(), Error> {
    // First of all, so that no program the node starts inherits it.
    let kernel_log = v8s_node::passed_file(KERNEL_LOG);
    let node_ip = *options
        .node_ips
        .first()
        .ok_or("the node needs an address: give --node-ip")?;
    let runtime = Arc::new(GrpcRuntime::connect(&format!(
        "unix://{}",
        options.cri_socket.display()
    ))?);

    let mut network = NetworkConfig::new(&options.node_name, node_ip, options.cluster_cidrs);
    network.provider = options.disabled.provider()?;
    network.services = !options.disabled.service_proxy;
    network.mismatch = Some(options.mismatch);
    network.cni_conf_dir = options.state_dir.join("cni/net.d");
    network.key_file = options.state_dir.join("network/wireguard.key");
    network.ipam_position_dir = options.state_dir.join("network/addresses");
    if let Some(port) = options.wireguard_port {
        network.wireguard_port = port;
    }
    if let Some(port) = options.cluster_port {
        network.closed_to_pods = vec![port, KUBELET_PORT];
    }
    network.api_servers = options.api_servers;
    // No pod takes a port of the node's own services as a host port, wherever they were put.
    network.reserved_host_ports = vec![options.api_port, KUBELET_PORT];
    network.reserved_host_ports.extend(options.cluster_port);
    network
        .reserved_host_ports
        .extend(options.kubelet_healthz_port);
    let proxy_healthz = options
        .proxy_healthz
        .map_or_else(|| v8s_proxy::local_healthz(node_ip), |given| given.0);
    if network.services {
        network.reserved_host_ports.push(proxy_healthz.port());
    }
    network
        .reserved_host_ports
        .extend(options.reserved_host_ports);
    if options.pods_reach_kubelet {
        network.closed_to_pods.retain(|port| *port != KUBELET_PORT);
    }
    network.mtu = options.mtu;
    network.preshared_secret = Some(Arc::new(ApiSecret::new(
        network_client.clone(),
        "kube-system",
        "vibernetes-mesh",
        "psk",
    )));
    let network =
        Arc::new(PodNetwork::new(network)?.reading_the_cluster_with(network_client.clone()));
    let (tables, listeners) = (network.tables(), network.listeners());

    let mut config = Config::new(&options.node_name, options.node_ips.clone());
    config.resource_managers = options.resource_managers;
    config.system_reserved = options.system_reserved;
    config.kube_reserved = options.kube_reserved;
    options.flags.apply(&mut config)?;
    match options
        .resolv_conf
        .or_else(|| v8s_node::resolv_conf::locate(std::path::Path::new("/")))
    {
        Some(path) => config.resolv_conf = path,
        None => {
            let warning = "No resolver configuration with resolvers that pods can reach was \
                           found on this machine (/etc/resolv.conf, \
                           /run/systemd/resolve/resolv.conf): pods with the Default DNS \
                           policy, cluster DNS among them, cannot resolve outside names. \
                           Name one with --resolv-conf.";
            tracing::error!("{warning}");
            config.resolv_conf = PathBuf::new();
            config.resolver_warning = Some(warning.to_owned());
        }
    }
    config.fail_swap_on = options.fail_swap_on;
    config.swap_behavior = options.swap_behavior;
    config.pod_manifest_path = match options.pod_manifest_path {
        Some(path) => (!path.as_os_str().is_empty()).then_some(path),
        None => Some(options.state_dir.join("agent/pod-manifests")),
    };
    config.image_credential_provider_config = options.image_credential_provider_config;
    config.image_credential_provider_bin_dir = options.image_credential_provider_bin_dir;
    config.check_image_credential_providers()?;
    config.max_parallel_image_pulls = options.max_parallel_image_pulls;
    // More than one pull at a time is asked for by its number alone.
    config.serialize_image_pulls = options
        .serialize_image_pulls
        .unwrap_or(options.max_parallel_image_pulls.is_none_or(|most| most < 2));
    match (
        config.serialize_image_pulls,
        config.max_parallel_image_pulls,
    ) {
        (_, Some(0)) => return Err("--max-parallel-image-pulls must be at least 1".into()),
        (true, Some(most)) if most > 1 => {
            return Err(
                "--max-parallel-image-pulls above 1 needs --serialize-image-pulls=false".into(),
            );
        }
        _ => {}
    }
    config.enable_system_log_handler = options.enable_system_log_handler;
    let pod_dns = config.cluster_dns.clone();
    // Secrets are mounted from below here: the mode is set, not left to the umask.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(KUBELET_ROOT_MODE)
        .create(&config.root_dir)?;
    let mode = std::fs::Permissions::from_mode(KUBELET_ROOT_MODE);
    std::fs::set_permissions(&config.root_dir, mode)?;
    let machine = Machine::read(std::path::Path::new("/"), &config.root_dir)?;
    config.check_reserved(&machine)?;
    let mut settings = Settings::new(&config);
    settings.flags = crate::flags::given();
    settings.token_auth = options.kubelet_token_auth;
    // The IPv6 wildcard: the listener takes connections of both families.
    let kubelet_address = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), settings.port);
    let mut agent = Agent::new(
        client.clone(),
        runtime.clone(),
        config,
        machine,
        Clock::system(),
    )
    .with_pod_network(network.clone())
    .with_sha256(v8s_crypto::digest::sha256)
    .with_static_pod_check(v8s_apiserver::registry::strategy::default_and_validate_pod)
    .with_kernel_log(kernel_log)
    .with_lease_client(lease_client);
    if let Some(identity) = options.identity {
        agent = agent.with_identity(identity);
    }
    let mut metrics = Endpoints::new(&options.node_name, agent.metrics_source());
    let kubelet_api = KubeletApi::new(agent.pod_view(), runtime, network, client.clone(), settings);

    let mut proxy = ProxyConfig::new(options.node_name, options.node_ips);
    proxy.tables = tables;
    proxy.listeners = listeners;
    proxy.healthz_address = Some(proxy_healthz);
    let runs_proxy = !options.disabled.service_proxy;
    if runs_proxy {
        metrics.add_shared(proxy.status.clone());
    }
    metrics.add(v8s_client::collect_metrics);
    kubelet_api.serve_metrics(Arc::new(metrics));
    let (_running, shutdown) = watch::channel(false);
    let node_shutdown = agent.shutdown();
    let (waiting, waits) = watch::channel(String::new());
    // Before the checks: the one of the runtime waits for a runtime that is down.
    if let Some(announce) = options.on_ready {
        let node = agent.not_ready();
        let not_ready = move || not_ready_because(&waits, node());
        let announced = announce_when(agent.ready(), not_ready, announce);
        tokio::spawn(critical("node-announcement", announced));
    }
    agent.check_swap()?;
    if options.protect_kernel_defaults {
        v8s_node::kernel_settings::check()?;
    } else {
        v8s_node::kernel_settings::apply();
    }
    agent.check_cgroups().await?;
    let healthz_port = options.kubelet_healthz_port;
    let healthz = async move {
        match healthz_port {
            Some(port) => serve_healthz(port).await,
            None => std::future::pending().await,
        }
    };
    // A node that is not told how its pods resolve names uses what the cluster told it
    // last, so that it starts without the cluster and takes up its pods. One that was never
    // told has no pods of the cluster yet. Until it is, it runs only pods that need no such
    // settings, as a pod keeps those it was made with: a static pod in the host's network may
    // be what gives the cluster's API its address, and the node joins through that.
    let told = options.state_dir.join("agent/cluster-dns.json");
    let asks = options.cluster_dns.is_none();
    let known = options
        .cluster_dns
        .or_else(|| cluster_dns::remembered(&told));
    let use_dns = |dns: &cluster_dns::Settings| {
        if dns.address.is_none() {
            info!("the cluster has no DNS: pods resolve as the node does");
        }
        pod_dns.set(cluster_dns::for_pods(dns));
    };
    match &known {
        Some(dns) => use_dns(dns),
        None => {
            waiting.send_replace(NOT_JOINED.to_owned());
            pod_dns.await_settings();
        }
    }
    let following_dns = async {
        if known.is_none() {
            options.joined.await;
            use_dns(&cluster_dns::first_told(&*client, &told, &waiting).await?);
            waiting.send_replace(String::new());
        }
        if asks {
            match cluster_dns::follow(&*client, &told, &pod_dns).await {}
        }
        std::future::pending::<Result<(), Error>>().await
    };
    let services = async {
        if runs_proxy {
            v8s_proxy::run(network_client, proxy, shutdown).await
        } else {
            std::future::pending().await
        }
    };
    let running = async {
        tokio::select! {
            stopped = agent.run() => Err(Error::from(stopped)),
            // Neither ends while the node runs: an end without an error is one too.
            proxy = services => {
                proxy?;
                Err(Error::from("the service proxy ended"))
            }
            served = serve_kubelet_api(
                kubelet_api,
                options.kubelet_serving,
                kubelet_address,
                options.kubelet_token_auth,
            ) => {
                served?;
                Err(Error::from("the kubelet API listener ended"))
            }
            never = healthz => match never {},
            ended = following_dns => ended,
        }
    };
    let mut running = std::pin::pin!(running);
    tokio::select! {
        ended = &mut running => return ended,
        () = options.stop => {}
    }
    let goes_down = tokio::select! {
        ended = &mut running => return ended,
        goes_down = machine_goes_down(options.may_leave) => goes_down,
    };
    if goes_down {
        info!("the machine is going down: stopping the pods");
        tokio::select! {
            ended = &mut running => return ended,
            () = node_shutdown.terminate_pods() => {}
        }
    }
    Ok(())
}

/// Resolves when the process is asked to stop, from the call on. To be called in a runtime.
pub fn terminated() -> impl Future<Output = ()> + Send + use<> {
    let signals = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    );
    async move {
        let (Ok(mut interrupt), Ok(mut terminate)) = signals else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn the_proxy_answers_health_checks_on_this_machine_unless_told_otherwise() {
        for (node_ip, address) in [
            ("192.0.2.1", "127.0.0.1:10256"),
            ("2001:db8::1", "[::1]:10256"),
        ] {
            let local = v8s_proxy::local_healthz(node_ip.parse().unwrap());
            assert_eq!(local.to_string(), address);
        }
        for (text, address) in [
            ("0.0.0.0", "0.0.0.0:10256"),
            ("::", "[::]:10256"),
            ("192.0.2.1:9000", "192.0.2.1:9000"),
            ("[2001:db8::1]:9000", "[2001:db8::1]:9000"),
        ] {
            let healthz: ProxyHealthz = text.parse().unwrap();
            assert_eq!(healthz.0.to_string(), address);
        }
        for wrong in ["", "10256", ":10256", "localhost", "0.0.0.0:0"] {
            assert!(wrong.parse::<ProxyHealthz>().is_err(), "{wrong}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_node_is_announced_when_it_is_ready_and_not_before() {
        let (became_ready, ready) = tokio::sync::oneshot::channel::<()>();
        let announced = Arc::new(AtomicBool::new(false));
        let announce = {
            let announced = announced.clone();
            move || announced.store(true, Ordering::Relaxed)
        };
        let ready = async move {
            let _ = ready.await;
        };
        let asked = Arc::new(AtomicBool::new(false));
        let not_ready = {
            let asked = asked.clone();
            move || {
                asked.store(true, Ordering::Relaxed);
                Some("the container runtime is down".to_owned())
            }
        };
        let waiting = tokio::spawn(announce_when(ready, not_ready, announce));
        tokio::task::yield_now().await;
        assert!(!asked.load(Ordering::Relaxed));
        tokio::time::sleep(NOT_READY_REMINDER * 2).await;
        assert!(asked.load(Ordering::Relaxed));
        assert!(!announced.load(Ordering::Relaxed));
        became_ready.send(()).unwrap();
        waiting.await.unwrap();
        assert!(announced.load(Ordering::Relaxed));
    }
}
