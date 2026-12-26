//! The pod network of this node: the CNI configuration the runtime gives pods their
//! interfaces from, the WireGuard mesh that carries pod traffic between nodes, the agent's
//! nftables table with masquerading and host ports, and NetworkPolicy enforcement.
//!
//! [`PodNetwork`] is the whole surface. [`PodNetwork::run`] keeps the node's kernel in line
//! with the Node objects of the cluster; the rest of the agent asks it whether pods can be
//! networked ([`PodNetwork::not_ready`]), which ranges its pods live in
//! ([`PodNetwork::pod_cidrs`]) and tells it of every sandbox before anything runs in it
//! ([`PodNetwork::admit_sandbox`], [`PodNetwork::release_sandbox`]).

mod cidr;
mod conflist;
mod hostport;
mod key;
mod mesh;
mod mtu;
mod netlink;
mod nft;
mod parts;
mod peers;
mod plugins;
mod policy;
mod secret;
mod teardown;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vm;
mod wireguard;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k8s_openapi::api::core::v1::Pod;
use tokio::sync::watch;
use tokio::time::Instant;
use v8s_api::client::{
    BoxFuture, Client, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, Object, Patch,
    WriteOptions,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Reason;
use v8s_crypto::wireguard::{PresharedKey, PrivateKey, PublicKey};
use v8s_proxy::{Listeners, Owner, Stage, TableId, Tables};

pub use self::cidr::{Cidr, Family, ParseCidrError};
use self::conflist::Conflist;
use self::hostport::SandboxPorts;
pub use self::hostport::{HostPort, Protocol, UdpFlows};
use self::mesh::{Desired, Kernel, LinuxKernel};
use self::nft::{Nft, NftCommand, Ruleset};
pub use self::parts::Provider;
use self::peers::{ENDPOINT_ANNOTATION, NodeInfo, Own, PUBLIC_KEY_ANNOTATION};
use self::policy::{Policies, Sandbox};
pub use self::secret::{ApiSecret, MeshSecret, PresharedSecret};
pub use self::teardown::teardown;
use self::wireguard::PeerConfig;
use crate::api::{CONFIGMAPS, ENDPOINT_SLICES, NODES, PODS};
use crate::cri::{self, ErrorKind, Runtime, v1};
use crate::kubelet_api::RuntimeRoute;

/// The kernel is compared with the wanted state this often even when no Node changed.
const REPAIR_PERIOD: Duration = Duration::from_secs(30);
const RETRY_AFTER: Duration = Duration::from_secs(5);
/// How long the link of a pod has to be missing before the pod counts as cut off.
const LINK_LOST_AFTER: Duration = Duration::from_secs(30);
/// How long a missing link is remembered of a sandbox nobody asks about any more.
const LOST_LINK_KEPT: Duration = Duration::from_secs(3600);
/// The UDP port of a node's tunnel unless the node is told another.
pub const WIREGUARD_PORT: u16 = 51820;
const SANDBOX_READY: i32 = 0;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// What the pod network is told about its node and cluster.
#[derive(Clone)]
pub struct NetworkConfig {
    pub node_name: String,
    /// The address other nodes reach this node's tunnel at.
    pub node_ip: IpAddr,
    /// The pod ranges of the whole cluster, at most one per address family.
    pub cluster_cidrs: Vec<Cidr>,
    pub provider: Provider,
    /// Whether this node runs the service proxy. If not, its rules are taken away.
    pub services: bool,
    /// Why the cluster expects another pod network of this node than it is told to have,
    /// if it does.
    pub mismatch: Option<watch::Receiver<Option<String>>>,
    /// The directory the runtime reads CNI configuration from.
    pub cni_conf_dir: PathBuf,
    /// Where pod address leases are recorded; must not survive a boot.
    pub ipam_dir: PathBuf,
    /// Where it is kept across boots which address was given out last.
    pub ipam_position_dir: PathBuf,
    /// The WireGuard private key is created here on the first start.
    pub key_file: PathBuf,
    pub wireguard_port: u16,
    /// Keeps the path through a NAT in front of this node open; zero to send none.
    pub persistent_keepalive_seconds: u16,
    /// MTU of pod interfaces and the tunnel, instead of the detected one.
    pub mtu: Option<u32>,
    /// Hardens the tunnels with a preshared key per pair of nodes when set.
    pub preshared_secret: Option<Arc<dyn PresharedSecret>>,
    /// Ends the tracked UDP flows of host ports that are no longer forwarded: the
    /// kernel's unless replaced. Without it such a flow lasts for as long as its client
    /// keeps sending.
    pub udp_flows: Option<Arc<dyn UdpFlows>>,
    /// Addresses of API servers known before the cluster names any, such as the one
    /// the node joined through: closed to pods like a node's from the first table on.
    pub api_servers: Vec<IpAddr>,
    /// TCP ports that only nodes speak to, such as the consensus port and the kubelet's:
    /// pods get no answer on them from any node, and no host port may take them.
    pub closed_to_pods: Vec<u16>,
    /// Ports the node's own services listen on, on whatever address, which no host port
    /// and no node port may take. A loopback listener needs it as well: what the node sends
    /// to its own loopback addresses is forwarded to a pod like the rest.
    pub reserved_host_ports: Vec<u16>,
}

impl NetworkConfig {
    #[must_use]
    pub fn new(node_name: &str, node_ip: IpAddr, cluster_cidrs: Vec<Cidr>) -> Self {
        Self {
            node_name: node_name.to_owned(),
            node_ip,
            cluster_cidrs,
            provider: Provider::Node,
            services: true,
            mismatch: None,
            cni_conf_dir: PathBuf::from("/var/lib/vibernetes/cni/net.d"),
            ipam_dir: PathBuf::from("/run/vibernetes/cni/networks"),
            ipam_position_dir: PathBuf::from("/var/lib/vibernetes/network/addresses"),
            key_file: PathBuf::from("/var/lib/vibernetes/network/wireguard.key"),
            wireguard_port: WIREGUARD_PORT,
            persistent_keepalive_seconds: 0,
            mtu: None,
            preshared_secret: None,
            udp_flows: Some(Arc::new(v8s_proxy::UdpFlows)),
            api_servers: Vec::new(),
            closed_to_pods: vec![6444, 10250],
            reserved_host_ports: vec![6443, 10250, v8s_proxy::HEALTHZ_PORT],
        }
    }
}

/// A tunnel to another node, for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub node: String,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<Cidr>,
    /// Unix time of the last completed handshake; `None` when there was none yet.
    pub last_handshake: Option<i64>,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error("the node's WireGuard key: {0}")]
    Key(std::io::Error),
    #[error("the node is not registered yet")]
    NotRegistered,
    #[error("publishing the node's WireGuard key: {0}")]
    Publish(String),
    #[error("no pod CIDR is assigned to the node yet")]
    NoPodCidr,
    #[error("the node's pod CIDR {0:?} is not a range inside the cluster's pod network")]
    PodCidr(String),
    #[error("kernel settings: {0}")]
    Kernel(std::io::Error),
    #[error("{0}")]
    Mtu(String),
    #[error("{0}")]
    MissingPlugins(String),
    #[error("writing the CNI configuration: {0}")]
    Conflist(std::io::Error),
    #[error("keeping the last pod address: {0}")]
    AddressPosition(std::io::Error),
    #[error("listing pod sandboxes: {0}")]
    Runtime(#[from] cri::RuntimeError),
    #[error("listing the node's pods: {0}")]
    Pods(String),
    #[error("loading the nftables table: {0}")]
    Nft(std::io::Error),
    #[error("host port {0} belongs to the node itself")]
    ReservedHostPort(u16),
    #[error("{0}")]
    Policy(String),
    #[error("the node's nftables table is gone and the network policies are not back yet")]
    TableLost,
    #[error("{0}: drain the node and reboot it")]
    OtherLinks(String),
    #[error("removing {0}, which is of a part of the pod network that is turned off: {1}")]
    Leftover(String, std::io::Error),
    #[error("{0}")]
    PresharedSecret(String),
    #[error("{0}")]
    Mesh(String),
}

struct Status {
    not_ready: Option<String>,
    pod_cidrs: Vec<Cidr>,
    peers: Vec<PeerStatus>,
    /// The Unix time at which the mesh secret's successor takes over.
    rekey_at: Option<i64>,
}

/// The node's end of a sandbox's link, as this agent has seen it.
struct PodLink {
    index: u32,
    missing_since: Option<Instant>,
}

/// The agent's nftables table as last loaded, and what goes into it.
struct Dataplane {
    pod_cidrs: Vec<Cidr>,
    /// The addresses of every node of the cluster.
    node_addresses: BTreeSet<IpAddr>,
    /// Address and consensus port of the servers that name one.
    control_tcp: BTreeSet<(IpAddr, u16)>,
    /// Address and port of every node's tunnel.
    control_udp: BTreeSet<(IpAddr, u16)>,
    host_ports: BTreeMap<String, SandboxPorts>,
    /// Whether `host_ports` holds every sandbox's ports. Until the sandboxes that outlived
    /// the last agent are accounted for, the host port rules in the kernel stay as found.
    host_ports_complete: bool,
    /// Where the container runtime serves streams, once a stream was asked for.
    runtime_streams: Option<SocketAddr>,
    loaded: Option<String>,
    /// The tables `loaded` went into, by the name nft has for them.
    written: BTreeMap<String, TableId>,
    /// Whether the last transaction was given up or timed out, which leaves open whether
    /// the kernel took it: `loaded` may not be what is there.
    in_doubt: bool,
    /// The UDP host ports in the kernel, each with the pod address it leads to.
    loaded_udp: BTreeSet<(u16, SocketAddr)>,
}

impl Dataplane {
    /// Whether the first pass, which knows what goes into the table, is still to come.
    fn is_unloaded(&self) -> bool {
        self.loaded.is_none() && self.pod_cidrs.is_empty()
    }
}

const CONTROL_PORTS_NAMESPACE: &str = "kube-system";
/// The ConfigMap in which every server names its consensus port under its addresses.
const CONTROL_PORTS: &str = "vibernetes-control-ports";

/// The addresses an EndpointSlice names, ready or not: a server that is leaving still
/// listens.
fn slice_addresses(object: &Object) -> Vec<IpAddr> {
    #[derive(serde::Deserialize, Default)]
    struct Endpoint {
        #[serde(default)]
        addresses: Vec<String>,
    }
    #[derive(serde::Deserialize, Default)]
    struct Slice {
        #[serde(default)]
        endpoints: Option<Vec<Endpoint>>,
    }
    let slice = object.decode::<Slice>().unwrap_or_default();
    let mut addresses: Vec<IpAddr> = slice
        .endpoints
        .unwrap_or_default()
        .iter()
        .flat_map(|endpoint| &endpoint.addresses)
        .filter_map(|address| address.parse().ok())
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// See the [module documentation](self).
pub struct PodNetwork {
    config: NetworkConfig,
    nft: Box<dyn Nft>,
    kernel: Mutex<Box<dyn Kernel>>,
    status: Mutex<Status>,
    dataplane: tokio::sync::Mutex<Dataplane>,
    /// The addresses of the control plane's servers, by the EndpointSlice of the
    /// `kubernetes` Service that names them: a server need not be a node.
    servers: Mutex<BTreeMap<String, Vec<IpAddr>>>,
    /// Address and consensus port of every server that names one; `None` until the
    /// cluster was asked.
    control_ports: Mutex<Option<BTreeSet<(IpAddr, u16)>>>,
    /// By sandbox.
    pod_links: Mutex<HashMap<String, PodLink>>,
    /// `None` when they are not the node's to enforce.
    policies: Option<Policies>,
    tables: Arc<Tables>,
    listeners: Arc<Listeners>,
    owner: Owner,
    /// Reads what is not the node's own, when the node's client may not.
    cluster: Option<Arc<dyn Client>>,
}

impl RuntimeRoute for PodNetwork {
    fn keep(&self, address: SocketAddr) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.keep_runtime_streams(address)
                .await
                .map_err(|error| error.to_string())
        })
    }
}

impl PodNetwork {
    /// # Errors
    /// When the kernel's configuration interface cannot be opened.
    pub fn new(config: NetworkConfig) -> std::io::Result<Self> {
        Ok(Self::with(
            config,
            Box::new(LinuxKernel::open()?),
            Box::new(NftCommand),
        ))
    }

    fn with(config: NetworkConfig, kernel: Box<dyn Kernel>, nft: Box<dyn Nft>) -> Self {
        let families = config.cluster_cidrs.iter().map(Cidr::family).collect();
        let tables = Arc::new(Tables::default());
        let own_ports = [&config.reserved_host_ports, &config.closed_to_pods]
            .into_iter()
            .flatten()
            .copied()
            .chain(config.provider.has_links().then_some(config.wireguard_port))
            .collect();
        let policies = config
            .provider
            .has_policies()
            .then(|| Policies::new(&config.node_name, families, tables.owner(Stage::Policy)));
        Self {
            cluster: None,
            policies,
            owner: tables.owner(Stage::Node),
            tables,
            listeners: Arc::new(Listeners::new(own_ports)),
            config,
            nft,
            kernel: Mutex::new(kernel),
            status: Mutex::new(Status {
                not_ready: Some("the pod network is not configured yet".to_owned()),
                pod_cidrs: Vec::new(),
                peers: Vec::new(),
                rekey_at: None,
            }),
            servers: Mutex::new(BTreeMap::new()),
            control_ports: Mutex::new(None),
            pod_links: Mutex::default(),
            dataplane: tokio::sync::Mutex::new(Dataplane {
                pod_cidrs: Vec::new(),
                node_addresses: BTreeSet::new(),
                control_tcp: BTreeSet::new(),
                control_udp: BTreeSet::new(),
                host_ports: BTreeMap::new(),
                host_ports_complete: false,
                runtime_streams: None,
                loaded: None,
                written: BTreeMap::new(),
                in_doubt: false,
                loaded_udp: BTreeSet::new(),
            }),
        }
    }

    /// One that touches nothing of the machine but `dir`.
    #[cfg(test)]
    pub(crate) fn in_memory(node_name: &str, dir: &std::path::Path) -> Self {
        let mut config = NetworkConfig::new(
            node_name,
            "192.168.1.7".parse().unwrap(),
            vec!["10.88.0.0/16".parse().unwrap()],
        );
        config.cni_conf_dir = dir.join("cni/net.d");
        config.ipam_dir = dir.join("ipam");
        config.ipam_position_dir = dir.join("network/addresses");
        config.key_file = dir.join("network/wireguard.key");
        config.udp_flows = None;
        let nft = Arc::new(nft::fake::Recorded::default());
        let kernel = mesh::fake::FakeKernel::default();
        Self::with(config, Box::new(kernel), Box::new(nft))
    }

    #[cfg(test)]
    pub(crate) async fn is_under_policies(&self, ip: &str) -> bool {
        let policies = self.policies.as_ref().unwrap();
        policies.is_isolated(ip.parse().unwrap()).await
    }

    fn kernel(&self) -> std::sync::MutexGuard<'_, Box<dyn Kernel>> {
        self.kernel.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells when to look whether the node's nftables tables are still there, for the
    /// service proxy, whose tables come back after those of the pod network.
    /// [`PodNetwork::run`] keeps it going.
    #[must_use]
    pub fn tables(&self) -> Arc<Tables> {
        self.tables.clone()
    }

    /// What the node itself answers on, for the service proxy.
    #[must_use]
    pub fn listeners(&self) -> Arc<Listeners> {
        self.listeners.clone()
    }

    /// Why pods cannot be networked on this node right now; `None` when they can. Goes
    /// into the node's `Ready` condition next to the runtime's `NetworkReady`.
    #[must_use]
    pub fn not_ready(&self) -> Option<String> {
        let mismatch = self.config.mismatch.as_ref();
        let mismatch = mismatch.and_then(|mismatch| mismatch.borrow().clone());
        let own = self.status().not_ready.clone();
        let reasons: Vec<String> = mismatch.into_iter().chain(own).collect();
        (!reasons.is_empty()).then(|| reasons.join("; "))
    }

    /// The node's pod ranges, empty until they are assigned and in use.
    #[must_use]
    pub fn pod_cidrs(&self) -> Vec<Cidr> {
        self.status().pod_cidrs.clone()
    }

    /// The tunnels to other nodes as of the last look at the kernel.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerStatus> {
        self.status().peers.clone()
    }

    /// Takes a new sandbox into the pod network: puts the pod under the cluster's network
    /// policies and forwards its host ports. Call it for every sandbox once it has its
    /// addresses and before anything is started in it; a pod whose containers ran before
    /// this returned was not under its policies for that time.
    ///
    /// # Errors
    /// When the policies are not known or the kernel refuses; the sandbox must not be used.
    pub async fn admit_sandbox(
        &self,
        sandbox_id: &str,
        pod: &Pod,
        pod_ips: &[IpAddr],
    ) -> Result<(), NetworkError> {
        let spec = pod.spec.as_ref();
        let is_host_network = spec.is_some_and(|spec| spec.host_network == Some(true));
        if !is_host_network
            && self.policies.is_none()
            && let Some(reason) = self.not_ready()
        {
            // The sandbox may be from before, when it would have been under policies.
            return Err(NetworkError::Policy(reason));
        }
        if !self.config.provider.has_links() {
            return Ok(());
        }
        if !is_host_network {
            if pod_ips.is_empty() {
                let message = "the runtime gave the pod no address".to_owned();
                return Err(NetworkError::Policy(message));
            }
            self.mark_links_to(pod_ips)?;
        }
        if let Some(policies) = &self.policies {
            policies
                .announce(&*self.nft, sandbox_id, pod, pod_ips)
                .await
                .map_err(|error| NetworkError::Policy(error.to_string()))?;
        }
        let ports = spec.map(HostPort::of_pod).unwrap_or_default();
        self.set_host_ports(sandbox_id, pod_ips, ports).await
    }

    /// Has the rules for what pods send apply to the links that lead to `pod_ips`.
    fn mark_links_to(&self, pod_ips: &[IpAddr]) -> Result<(), NetworkError> {
        let hosts: Vec<Cidr> = pod_ips.iter().copied().map(Cidr::host).collect();
        let marked = self.kernel().mark_pod_links(&hosts).map_err(|error| {
            NetworkError::Policy(format!("the pod's link cannot be marked: {error}"))
        })?;
        let is_marked = |ip: &IpAddr| marked.iter().any(|(marked, _)| marked == ip);
        match pod_ips.iter().find(|ip| !is_marked(ip)) {
            None => Ok(()),
            Some(ip) => Err(NetworkError::Policy(format!(
                "no link of the node leads to the pod address {ip}"
            ))),
        }
    }

    /// Whether something deleted the link this node made for a running sandbox, which leaves
    /// the pod without a network for good. Two looks [`LINK_LOST_AFTER`] apart have to find
    /// the link missing that an earlier one saw, and nothing in doubt between them.
    pub(crate) fn has_lost_link(&self, sandbox_id: &str, pod: &Pod, pod_ips: &[IpAddr]) -> bool {
        let spec = pod.spec.as_ref();
        let is_host_network = spec.is_some_and(|spec| spec.host_network == Some(true));
        if is_host_network || !self.config.provider.has_links() {
            return false;
        }
        let is_leased = |ip| conflist::is_leased_to(&self.config.ipam_dir, ip, sandbox_id);
        let is_judged =
            self.not_ready().is_none() && !pod_ips.is_empty() && pod_ips.iter().all(is_leased);
        let mut links = self
            .pod_links
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut kernel = self.kernel();
        if let Some(link) = links.get_mut(sandbox_id) {
            if !is_judged || !matches!(kernel.has_link(link.index), Ok(false)) {
                link.missing_since = None;
                return false;
            }
            let since = *link.missing_since.get_or_insert_with(Instant::now);
            return since.elapsed() >= LINK_LOST_AFTER;
        }
        if is_judged {
            let hosts: Vec<Cidr> = pod_ips.iter().copied().map(Cidr::host).collect();
            let seen = kernel.mark_pod_links(&hosts).unwrap_or_default();
            if let Some((_, index)) = seen.first() {
                links.retain(|_, link| {
                    link.missing_since
                        .is_none_or(|since| since.elapsed() < LOST_LINK_KEPT)
                });
                let link = PodLink {
                    index: *index,
                    missing_since: None,
                };
                links.insert(sandbox_id.to_owned(), link);
            }
        }
        false
    }

    /// The first of `ports` that would take a port of the node's own services, on
    /// whatever address and protocol.
    fn reserved_host_port(&self, ports: &[HostPort]) -> Option<u16> {
        ports
            .iter()
            .map(|port| port.host_port)
            .find(|port| self.listeners.own().contains(port))
    }

    /// Ends what leads to a sandbox that is going away. Call it before the sandbox is
    /// stopped, and [`PodNetwork::sandbox_stopped`] afterwards.
    ///
    /// # Errors
    /// When the kernel refuses the change; the sandbox is forgotten regardless and leaves
    /// the kernel with the next change.
    pub async fn release_sandbox(&self, sandbox_id: &str) -> Result<(), NetworkError> {
        // One without its link is still to be stopped when stopping it fails now.
        self.pod_links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, link| id != sandbox_id || link.missing_since.is_some());
        self.remove_host_ports(sandbox_id).await
    }

    /// Takes a sandbox in which nothing runs any more out of the network policies.
    pub async fn sandbox_stopped(&self, sandbox_id: &str) {
        if let Some(policies) = &self.policies {
            policies.withdraw(sandbox_id).await;
        }
    }

    /// Forwards the host ports of a sandbox to it, replacing what was forwarded to that
    /// sandbox before. Refuses all of them when one belongs to the node itself.
    async fn set_host_ports(
        &self,
        sandbox_id: &str,
        pod_ips: &[IpAddr],
        ports: Vec<HostPort>,
    ) -> Result<(), NetworkError> {
        if let Some(port) = self.reserved_host_port(&ports) {
            return Err(NetworkError::ReservedHostPort(port));
        }
        let mut dataplane = self.dataplane.lock().await;
        let entry = SandboxPorts {
            pod_ips: pod_ips.to_vec(),
            ports,
        };
        let previous = if entry.ports.is_empty() {
            dataplane.host_ports.remove(sandbox_id)
        } else {
            dataplane.host_ports.insert(sandbox_id.to_owned(), entry)
        };
        let result = self.load(&mut dataplane, false).await;
        if result.is_err() {
            match previous {
                Some(previous) => dataplane.host_ports.insert(sandbox_id.to_owned(), previous),
                None => dataplane.host_ports.remove(sandbox_id),
            };
        }
        result
    }

    /// Has the node's connections to the runtime's streaming server arrive there, whatever
    /// port the runtime picked and whichever pod or Service asks for the same one.
    async fn keep_runtime_streams(&self, address: SocketAddr) -> Result<(), NetworkError> {
        let mut dataplane = self.dataplane.lock().await;
        if dataplane.is_unloaded() {
            // Host ports an earlier agent forwarded are in force until the first pass.
            if dataplane.runtime_streams != Some(address) {
                let script = nft::keep_runtime_streams(address);
                self.nft.apply(&script).await.map_err(NetworkError::Nft)?;
            }
            dataplane.runtime_streams = Some(address);
        } else {
            let previous = dataplane.runtime_streams.replace(address);
            if let Err(error) = self.load(&mut dataplane, false).await {
                dataplane.runtime_streams = previous;
                return Err(error);
            }
        }
        self.listeners.set_runtime_streams(address);
        Ok(())
    }

    async fn remove_host_ports(&self, sandbox_id: &str) -> Result<(), NetworkError> {
        let mut dataplane = self.dataplane.lock().await;
        dataplane.host_ports.remove(sandbox_id);
        // Also when there were none: an earlier removal may have been given up before it
        // reached the kernel.
        self.load(&mut dataplane, false).await
    }

    /// The address families that pods have.
    fn families(&self) -> Vec<Family> {
        let mut families: Vec<Family> =
            self.config.cluster_cidrs.iter().map(Cidr::family).collect();
        families.sort_unstable();
        families.dedup();
        families
    }

    /// Ends what an earlier agent, told other ports or address families, left in the way
    /// of this one. Asks nothing of the API server, whose own port may be among them.
    async fn take_over(&self) {
        while let Err(error) = self.clear_leftovers().await {
            tracing::error!(%error, "host ports of an earlier agent may still catch the node's own");
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }

    async fn clear_leftovers(&self) -> Result<(), NetworkError> {
        let dataplane = self.dataplane.lock().await;
        let families = self.families();
        let mut script = String::new();
        for family in [Family::V4, Family::V6] {
            let table = nft::table(family);
            if dataplane.written.contains_key(&table) || self.nft.table(&table) == TableId::Absent {
                continue;
            }
            if families.contains(&family) {
                script.push_str(&nft::keep_own_ports(family, self.listeners.own()));
                continue;
            }
            script.push_str(&match dataplane.runtime_streams {
                Some(listener) if Family::of(&listener.ip()) == family => {
                    nft::runtime_streams_alone(listener)
                }
                _ => nft::delete_table(&table),
            });
        }
        if script.is_empty() {
            return Ok(());
        }
        self.nft.apply(&script).await.map_err(NetworkError::Nft)
    }

    /// The tables this agent loaded that something else took away.
    fn lost_tables(&self, dataplane: &Dataplane) -> Vec<String> {
        dataplane
            .written
            .iter()
            .filter(|(table, written)| self.nft.table(table).lost_since(**written))
            .map(|(table, _)| table.clone())
            .collect()
    }

    /// Writes the table again when something else took it away, once the policies are back.
    async fn restore(&self) {
        let mut dataplane = self.dataplane.lock().await;
        let look = self.owner.look();
        if self.lost_tables(&dataplane).is_empty() {
            self.owner.finish(look);
        } else if let Err(error) = self.load(&mut dataplane, false).await {
            tracing::warn!(%error, "the node's nftables table is not back");
            self.owner.postpone();
        }
    }

    async fn keep_table(&self) {
        loop {
            self.owner.due().await;
            self.restore().await;
        }
    }

    /// Loads the table when it differs from what was loaded last or is gone, or always with
    /// `repair`.
    async fn load(&self, dataplane: &mut Dataplane, repair: bool) -> Result<(), NetworkError> {
        let look = self.owner.look();
        let lost = self.lost_tables(dataplane);
        let families = self.families();
        let mut tables: Vec<String> = families.iter().copied().map(nft::table).collect();
        let mut script: String = families
            .iter()
            .map(|family| {
                Ruleset {
                    family: *family,
                    own_links: self.config.provider.has_links(),
                    pod_cidrs: &dataplane.pod_cidrs,
                    cluster_cidrs: &self.config.cluster_cidrs,
                    node_addresses: &dataplane.node_addresses,
                    closed_to_pods: &self.config.closed_to_pods,
                    control_tcp: &dataplane.control_tcp,
                    control_udp: &dataplane.control_udp,
                    wireguard_port: self.config.wireguard_port,
                    runtime_streams: dataplane.runtime_streams,
                    host_ports: dataplane
                        .host_ports_complete
                        .then_some(&dataplane.host_ports),
                }
                .render()
            })
            .collect();
        if let Some(listener) = dataplane.runtime_streams {
            let family = Family::of(&listener.ip());
            if !families.contains(&family) {
                script.push_str(&nft::runtime_streams_alone(listener));
                tables.push(nft::table(family));
            }
        }
        let is_known = !repair && !dataplane.in_doubt;
        if is_known && lost.is_empty() && dataplane.loaded.as_deref() == Some(script.as_str()) {
            return Ok(());
        }
        // Before the first pass there is no table to change; the pass loads what was set.
        if dataplane.is_unloaded() {
            return Ok(());
        }
        let was_in_doubt = dataplane.in_doubt;
        let applied = if lost.is_empty() {
            dataplane.in_doubt = true;
            self.nft.apply(&script).await
        } else {
            if !self.owner.turn().await {
                return Err(NetworkError::TableLost);
            }
            // Whatever has the table's name now is not the node's.
            let mut anew: String = lost.iter().map(|table| nft::delete_table(table)).collect();
            anew.push_str(&script);
            dataplane.in_doubt = true;
            self.nft.apply(&anew).await
        };
        dataplane.in_doubt = nft::is_in_doubt(was_in_doubt, &applied);
        applied.map_err(NetworkError::Nft)?;
        dataplane.loaded = Some(script);
        dataplane.written = tables
            .into_iter()
            .map(|table| {
                let id = self.nft.table(&table);
                (table, id)
            })
            .collect();
        for table in &lost {
            self.owner.recovered(table);
        }
        self.owner.finish(look);
        if dataplane.host_ports_complete {
            let forwarded = hostport::udp_targets(&dataplane.host_ports);
            if let Some(flows) = &self.config.udp_flows {
                for (host_port, target) in dataplane.loaded_udp.difference(&forwarded) {
                    if let Err(error) = flows.forget(*host_port, *target) {
                        tracing::warn!(host_port, %target, %error, "stale UDP flows not removed");
                    }
                }
            }
            dataplane.loaded_udp = forwarded;
            self.listeners
                .set_host_ports(hostport::tcp_places(&dataplane.host_ports));
        }
        Ok(())
    }

    async fn running_sandboxes<R: Runtime>(
        runtime: &R,
    ) -> Result<Vec<v1::PodSandbox>, NetworkError> {
        let ready = v1::PodSandboxFilter {
            state: Some(v1::PodSandboxStateValue {
                state: SANDBOX_READY,
            }),
            ..v1::PodSandboxFilter::default()
        };
        Ok(runtime.list_pod_sandbox(Some(ready)).await?)
    }

    /// The addresses of a sandbox; none when it is gone or in the host's network.
    async fn sandbox_ips<R: Runtime>(runtime: &R, id: &str) -> Result<Vec<IpAddr>, NetworkError> {
        let status = match runtime.pod_sandbox_status(id).await {
            Ok(status) => status,
            Err(error) if error.is_not_found() => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let options = status.linux.and_then(|linux| linux.namespaces?.options);
        if options.is_some_and(|options| options.network == i32::from(v1::NamespaceMode::Node)) {
            return Ok(Vec::new());
        }
        Ok(status
            .network
            .into_iter()
            .flat_map(|network| {
                std::iter::once(network.ip)
                    .chain(network.additional_ips.into_iter().map(|ip| ip.ip))
            })
            .filter_map(|ip| ip.parse().ok())
            .collect())
    }

    /// Tells the policies which sandboxes are there already, and which addresses they have.
    async fn adopt_sandboxes<R: Runtime>(policies: &Policies, runtime: &R) {
        loop {
            match Self::sandboxes_to_adopt(runtime).await {
                Ok(running) => return policies.adopt(running).await,
                Err(error) => {
                    tracing::warn!(%error, "the running sandboxes are not known to the network policies");
                    tokio::time::sleep(RETRY_AFTER).await;
                }
            }
        }
    }

    /// The sandboxes with addresses, those last that have the better claim to them.
    /// Containers may still run in one that is not ready.
    async fn sandboxes_to_adopt<R: Runtime>(
        runtime: &R,
    ) -> Result<Vec<(String, Sandbox)>, NetworkError> {
        let mut sandboxes = runtime.list_pod_sandbox(None).await?;
        sandboxes.sort_by_key(|sandbox| (sandbox.state == SANDBOX_READY, sandbox.created_at));
        let mut running = Vec::new();
        for sandbox in sandboxes {
            let ips = match Self::sandbox_ips(runtime, &sandbox.id).await {
                Ok(ips) => ips,
                // The runtime may never answer for what is left of a dead one.
                Err(NetworkError::Runtime(error))
                    if sandbox.state != SANDBOX_READY && error.kind == ErrorKind::Other =>
                {
                    tracing::warn!(sandbox = %sandbox.id, %error, "the addresses of a dead sandbox are not known");
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !ips.is_empty() {
                running.push((sandbox.id.clone(), Sandbox::found(sandbox, ips)));
            }
        }
        Ok(running)
    }

    /// The host ports of the sandboxes that are running now, from the runtime's sandboxes
    /// and the node's pods.
    async fn running_host_ports<R: Runtime>(
        &self,
        client: &dyn Client,
        runtime: &R,
    ) -> Result<BTreeMap<String, SandboxPorts>, NetworkError> {
        let sandboxes = Self::running_sandboxes(runtime).await?;
        let mut ports_by_uid: BTreeMap<String, Vec<HostPort>> = BTreeMap::new();
        let mut options = ListOptions {
            field_selector: Some(format!("spec.nodeName={}", self.config.node_name)),
            limit: Some(100),
            ..ListOptions::default()
        };
        loop {
            let page = client
                .list(&ResourceScope::all(PODS), &options)
                .await
                .map_err(|status| NetworkError::Pods(status.to_string()))?;
            for object in &page.items {
                let Ok(pod) = object.decode::<Pod>() else {
                    continue;
                };
                let ports = pod.spec.as_ref().map(HostPort::of_pod).unwrap_or_default();
                if !ports.is_empty() && self.reserved_host_port(&ports).is_none() {
                    ports_by_uid.insert(object.meta.uid.to_string(), ports);
                }
            }
            match page.continue_token {
                Some(token) if !token.is_empty() => options.continue_token = Some(token),
                _ => break,
            }
        }
        let mut found = BTreeMap::new();
        for sandbox in sandboxes {
            let uid = sandbox.metadata.map(|m| m.uid).unwrap_or_default();
            let Some(ports) = ports_by_uid.get(&uid) else {
                continue;
            };
            let pod_ips = Self::sandbox_ips(runtime, &sandbox.id).await?;
            if !pod_ips.is_empty() {
                found.insert(
                    sandbox.id,
                    SandboxPorts {
                        pod_ips,
                        ports: ports.clone(),
                    },
                );
            }
        }
        Ok(found)
    }

    fn endpoint(&self) -> SocketAddr {
        SocketAddr::new(self.config.node_ip, self.config.wireguard_port)
    }

    /// Puts the node's public key and endpoint on its own Node object.
    async fn publish(
        &self,
        client: &dyn Client,
        own: &NodeInfo,
        public_key: &PublicKey,
    ) -> Result<(), NetworkError> {
        let key = public_key.to_base64();
        let endpoint = self.endpoint().to_string();
        if own.public_key.as_deref() == Some(&key) && own.endpoint.as_deref() == Some(&endpoint) {
            return Ok(());
        }
        let patch = serde_json::json!({
            "metadata": { "annotations": {
                PUBLIC_KEY_ANNOTATION: key,
                ENDPOINT_ANNOTATION: endpoint,
            }}
        });
        client
            .patch(
                &ResourceRef::cluster(NODES, self.config.node_name.clone()),
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map(drop)
            .map_err(|status| NetworkError::Publish(status.to_string()))
    }

    fn own_pod_cidrs(&self, own: &NodeInfo) -> Result<Vec<Cidr>, NetworkError> {
        if own.pod_cidrs.is_empty() {
            return Err(NetworkError::NoPodCidr);
        }
        own.pod_cidrs
            .iter()
            .map(|text| {
                text.parse::<Cidr>()
                    .ok()
                    .filter(|cidr| {
                        self.config
                            .cluster_cidrs
                            .iter()
                            .any(|cluster| cluster.contains_range(cidr))
                    })
                    .ok_or_else(|| NetworkError::PodCidr(text.clone()))
            })
            .collect()
    }

    async fn reconcile<R: Runtime>(
        &self,
        client: &dyn Client,
        runtime: &R,
        keys: Option<&(PrivateKey, PublicKey)>,
        nodes: &BTreeMap<String, NodeInfo>,
    ) -> Result<(), NetworkError> {
        let own = nodes
            .get(&self.config.node_name)
            .ok_or(NetworkError::NotRegistered)?;
        let Some((private_key, public_key)) = keys else {
            return self.reconcile_foreign(client, runtime, own, nodes).await;
        };
        self.publish(client, own, public_key).await?;
        let pod_cidrs = self.own_pod_cidrs(own)?;

        let mtu = {
            let mut kernel = self.kernel();
            for cidr in &pod_cidrs {
                kernel
                    .enable_forwarding(cidr.family())
                    .map_err(NetworkError::Kernel)?;
            }
            // The tables tell pods by the group of their link.
            kernel
                .mark_pod_links(&pod_cidrs)
                .map_err(NetworkError::Kernel)?;
            let underlay = match self.config.mtu {
                Some(_) => 0,
                None => kernel
                    .underlay_mtu(&self.config.node_ip)
                    .map_err(NetworkError::Kernel)?,
            };
            mtu::pod_mtu(underlay, Family::of(&self.config.node_ip), self.config.mtu)
                .map_err(|error| NetworkError::Mtu(error.to_string()))?
        };

        self.load_pass(client, runtime, nodes, &pod_cidrs).await?;

        let position_dir = &self.config.ipam_position_dir;
        conflist::keep_position(&self.config.ipam_dir, position_dir, pod_cidrs.len())
            .map_err(NetworkError::AddressPosition)?;
        let conflist = Conflist {
            pod_cidrs: &pod_cidrs,
            cluster_cidrs: &self.config.cluster_cidrs,
            mtu,
            ipam_dir: &self.config.ipam_dir,
        };
        conflist::write(&self.config.cni_conf_dir, &conflist.render())
            .map_err(NetworkError::Conflist)?;

        let secret = match &self.config.preshared_secret {
            Some(source) => Some(source.read().await.map_err(NetworkError::PresharedSecret)?),
            None => None,
        };
        let (secret, rekey_at) = match &secret {
            Some(secret) => {
                let (bytes, rekey_at) = secret.at(unix_now());
                (Some(bytes), rekey_at)
            }
            None => (None, None),
        };
        let set = peers::compute(
            &Own {
                name: &self.config.node_name,
                public_key,
                pod_cidrs: &pod_cidrs,
            },
            &self.config.cluster_cidrs,
            nodes,
        );
        for (node, rejection) in &set.rejected {
            tracing::warn!(%node, %rejection, "no tunnel to node");
        }
        let mut wanted = Vec::with_capacity(set.peers.len());
        for peer in &set.peers {
            let preshared_key = match secret {
                Some(secret) => Some(
                    PresharedKey::derive(secret, public_key, &peer.public_key)
                        .map_err(|error| NetworkError::PresharedSecret(error.to_string()))?,
                ),
                None => None,
            };
            wanted.push(PeerConfig {
                public_key: peer.public_key,
                preshared_key,
                endpoint: peer.endpoint,
                keepalive_seconds: self.config.persistent_keepalive_seconds,
                allowed_ips: peer.allowed_ips.clone(),
            });
        }
        let addresses: Vec<IpAddr> = pod_cidrs.iter().map(Cidr::gateway).collect();
        let states = {
            let mut kernel = self.kernel();
            mesh::reconcile(
                &mut **kernel,
                &Desired {
                    mtu,
                    private_key,
                    listen_port: self.config.wireguard_port,
                    addresses: &addresses,
                    peers: &wanted,
                },
            )
            .map_err(|error| NetworkError::Mesh(error.to_string()))?
        };
        let peers = set
            .peers
            .into_iter()
            .map(|peer| {
                let state = states.iter().find(|s| s.public_key == peer.public_key);
                PeerStatus {
                    node: peer.node,
                    endpoint: peer.endpoint,
                    allowed_ips: peer.allowed_ips,
                    last_handshake: state.map(|s| s.last_handshake).filter(|at| *at != 0),
                    received_bytes: state.map_or(0, |s| s.received_bytes),
                    sent_bytes: state.map_or(0, |s| s.sent_bytes),
                }
            })
            .collect();
        {
            let mut status = self.status();
            status.pod_cidrs = pod_cidrs;
            status.peers = peers;
            status.rekey_at = rekey_at;
        }
        Self::check_plugins(runtime).await
    }

    /// Loads the node's table with what a pass found out.
    async fn load_pass<R: Runtime>(
        &self,
        client: &dyn Client,
        runtime: &R,
        nodes: &BTreeMap<String, NodeInfo>,
        pod_cidrs: &[Cidr],
    ) -> Result<(), NetworkError> {
        let mut dataplane = self.dataplane.lock().await;
        if !dataplane.host_ports_complete {
            if self.config.provider.has_links() {
                let mut running = self.running_host_ports(client, runtime).await?;
                // What was set since this agent started is newer than what was found.
                running.append(&mut dataplane.host_ports);
                dataplane.host_ports = running;
            }
            dataplane.host_ports_complete = true;
        }
        dataplane.pod_cidrs = pod_cidrs.to_vec();
        dataplane.node_addresses = nodes
            .values()
            .flat_map(NodeInfo::node_addresses)
            .chain(self.servers().values().flatten().copied())
            .chain(self.config.api_servers.iter().copied())
            .collect();
        dataplane.control_udp = nodes.values().filter_map(NodeInfo::tunnel).collect();
        dataplane.control_tcp = self.control_ports().clone().unwrap_or_default();
        self.load(&mut dataplane, true).await
    }

    /// Fails when no pod could get its interfaces for want of a CNI plugin. A runtime that
    /// does not answer is not ready for that reason already.
    async fn check_plugins<R: Runtime>(runtime: &R) -> Result<(), NetworkError> {
        match runtime.cni_plugins().await {
            Ok(Some(plugins)) => plugins::missing(&plugins)
                .map_or(Ok(()), |missing| Err(NetworkError::MissingPlugins(missing))),
            Ok(None) => Ok(()),
            Err(error) => {
                tracing::debug!(%error, "the runtime does not tell where its CNI plugins are");
                Ok(())
            }
        }
    }

    /// One pass; records the outcome as the network's readiness.
    async fn sync<R: Runtime>(
        &self,
        client: &dyn Client,
        runtime: &R,
        keys: Option<&(PrivateKey, PublicKey)>,
        nodes: &BTreeMap<String, NodeInfo>,
    ) -> bool {
        let result = self.reconcile(client, runtime, keys, nodes).await;
        let not_ready = result.err().map(|error| error.to_string());
        let mut status = self.status();
        if status.not_ready != not_ready {
            match &not_ready {
                Some(reason) => tracing::warn!(%reason, "pod network not ready"),
                None => tracing::info!("pod network ready"),
            }
        }
        status.not_ready = not_ready;
        status.not_ready.is_none()
    }

    fn control_ports(&self) -> std::sync::MutexGuard<'_, Option<BTreeSet<(IpAddr, u16)>>> {
        self.control_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the ports the servers name; true when they are known and differ from before.
    /// A cluster that names none has none beyond the defaults.
    async fn read_control_ports(&self, client: &dyn Client) -> bool {
        #[derive(serde::Deserialize)]
        struct Entry {
            port: u16,
            addresses: Vec<IpAddr>,
        }
        #[derive(serde::Deserialize, Default)]
        struct ConfigMap {
            #[serde(default)]
            data: Option<BTreeMap<String, String>>,
        }
        let target = ResourceRef::namespaced(
            CONFIGMAPS,
            CONTROL_PORTS_NAMESPACE.to_owned(),
            CONTROL_PORTS.to_owned(),
        );
        let named = match client.get(&target).await {
            Ok(object) => object.decode::<ConfigMap>().unwrap_or_default(),
            Err(status) if status.reason == Reason::NotFound => ConfigMap::default(),
            Err(status) => {
                tracing::warn!(%status, "the servers' control ports are not readable");
                let mut known = self.status();
                if self.control_ports().is_none() {
                    known.not_ready = Some(format!(
                        "the servers' control ports are not known: {status}"
                    ));
                }
                return false;
            }
        };
        let ports: BTreeSet<(IpAddr, u16)> = named
            .data
            .unwrap_or_default()
            .values()
            .filter_map(|entry| serde_json::from_str::<Entry>(entry).ok())
            .flat_map(|entry| {
                entry
                    .addresses
                    .into_iter()
                    .map(move |address| (address, entry.port))
            })
            .collect();
        let mut known = self.control_ports();
        let changed = known.as_ref() != Some(&ports);
        *known = Some(ports);
        changed
    }

    fn servers(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<IpAddr>>> {
        self.servers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes note of a slice of the `kubernetes` Service, or with `None` of its removal;
    /// true when the servers' addresses changed.
    fn note_servers(&self, slice: &str, addresses: Option<Vec<IpAddr>>) -> bool {
        let mut servers = self.servers();
        match addresses {
            Some(addresses) if servers.get(slice) == Some(&addresses) => false,
            Some(addresses) => {
                servers.insert(slice.to_owned(), addresses);
                true
            }
            None => servers.remove(slice).is_some(),
        }
    }

    fn keys(&self) -> Result<(PrivateKey, PublicKey), NetworkError> {
        let private = key::load_or_generate(&self.config.key_file).map_err(NetworkError::Key)?;
        let public = private
            .public_key()
            .map_err(|error| NetworkError::Key(std::io::Error::other(error)))?;
        Ok((private, public))
    }

    /// Reads the other nodes and all pods, namespaces and network policies with `client`,
    /// the node's network identity, instead of the client given to [`PodNetwork::run`],
    /// which then only reads the node's own pods and writes the node's own object.
    #[must_use]
    pub fn reading_the_cluster_with(mut self, client: Arc<dyn Client>) -> Self {
        self.cluster = Some(client);
        self
    }

    /// Builds the pod network, as far as it is the node's, and keeps it in line with the
    /// cluster until the returned future is dropped. What it built stays in the kernel and
    /// serves the pods that keep running.
    pub async fn run<R: Runtime>(&self, client: Arc<dyn Client>, runtime: Arc<R>) {
        let cluster = self.cluster.clone().unwrap_or_else(|| client.clone());
        let policies = async {
            if let Some(policies) = &self.policies {
                tokio::join!(
                    Self::adopt_sandboxes(policies, &*runtime),
                    policies.run(cluster.clone(), &*self.nft),
                );
            }
        };
        let network = async {
            self.leave_parts(&*runtime).await;
            tokio::join!(
                self.tables.follow(),
                self.keep_table(),
                policies,
                self.follow_nodes(client, cluster.clone(), runtime.clone()),
            );
        };
        tokio::join!(self.take_over(), network);
    }

    async fn follow_nodes<R: Runtime>(
        &self,
        client: Arc<dyn Client>,
        cluster: Arc<dyn Client>,
        runtime: Arc<R>,
    ) {
        let keys = loop {
            if !self.config.provider.has_links() {
                break None;
            }
            match self.keys() {
                Ok(keys) => break Some(keys),
                Err(error) => {
                    tracing::error!(%error, "pod network cannot start");
                    self.status().not_ready = Some(error.to_string());
                    tokio::time::sleep(RETRY_AFTER).await;
                }
            }
        };
        let mut nodes: BTreeMap<String, NodeInfo> = BTreeMap::new();
        let mut watch = ListWatch::new(
            cluster.clone(),
            ResourceScope::all(NODES),
            ListWatchOptions::default(),
        );
        let mut api_servers = ListWatch::new(
            cluster.clone(),
            ResourceScope::namespaced(ENDPOINT_SLICES, "default"),
            ListWatchOptions {
                label_selector: Some("kubernetes.io/service-name=kubernetes".to_owned()),
                ..ListWatchOptions::default()
            },
        );
        let mut repair = tokio::time::interval(REPAIR_PERIOD);
        repair.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut listed = false;
        // Pods get no network before the servers' addresses are known as well: the CNI
        // configuration is written by the first pass, and that waits for both lists.
        let mut servers_listed = false;
        let mut ready = false;
        loop {
            let retry = async {
                if listed && !ready {
                    tokio::time::sleep(RETRY_AFTER).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            let rekey_at = self.status().rekey_at;
            let rekey = async {
                match rekey_at {
                    Some(at) => {
                        let wait = u64::try_from(at - unix_now()).unwrap_or(0);
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let changed = tokio::select! {
                event = watch.next() => match event {
                    Ok(ListWatchEvent::Replace(objects)) => {
                        listed = true;
                        nodes = objects
                            .iter()
                            .map(|object| (object.meta.name.to_string(), NodeInfo::of(object)))
                            .collect();
                        true
                    }
                    Ok(ListWatchEvent::Apply(object)) => {
                        let info = NodeInfo::of(&object);
                        let name = object.meta.name.to_string();
                        if nodes.get(&name) == Some(&info) {
                            false
                        } else {
                            nodes.insert(name, info);
                            true
                        }
                    }
                    Ok(ListWatchEvent::Delete(object)) => {
                        nodes.remove(&*object.meta.name).is_some()
                    }
                    Err(error) => {
                        tracing::warn!(%error, "watching nodes failed");
                        tokio::time::sleep(RETRY_AFTER).await;
                        false
                    }
                },
                event = api_servers.next() => match event {
                    Ok(ListWatchEvent::Replace(objects)) => {
                        let slices = objects
                            .iter()
                            .map(|object| (object.meta.name.to_string(), slice_addresses(object)))
                            .collect();
                        let mut servers = self.servers();
                        let changed = *servers != slices;
                        *servers = slices;
                        let first = !servers_listed;
                        servers_listed = true;
                        changed || first
                    }
                    Ok(ListWatchEvent::Apply(object)) => {
                        self.note_servers(&object.meta.name, Some(slice_addresses(&object)))
                    }
                    Ok(ListWatchEvent::Delete(object)) => {
                        self.note_servers(&object.meta.name, None)
                    }
                    Err(error) => {
                        tracing::warn!(%error, "watching the API servers' addresses failed");
                        if !servers_listed {
                            self.status().not_ready =
                                Some(format!("the API servers' addresses are not known: {error}"));
                        }
                        tokio::time::sleep(RETRY_AFTER).await;
                        false
                    }
                },
                _ = repair.tick() => {
                    self.read_control_ports(&*cluster).await;
                    listed
                }
                () = retry => true,
                () = rekey => true,
            };
            if self.control_ports().is_none() {
                self.read_control_ports(&*cluster).await;
            }
            let ports_known = self.control_ports().is_some();
            if changed && listed && servers_listed && ports_known {
                ready = self.sync(&*client, &*runtime, keys.as_ref(), &nodes).await;
            }
        }
    }
}
