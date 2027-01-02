//! `vibernetes server`: one control plane. Store, registry, API endpoint and, while this
//! server leads, the control loops.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use tokio::sync::{oneshot, watch};
use tracing::{info, warn};
use v8s_api::time::Time;
use v8s_apiserver::admission::{DefaultTolerationSeconds, PluginSelection};
use v8s_apiserver::aggregator::Aggregator;
use v8s_apiserver::aggregator::authentication::{self, AuthenticationInfo};
use v8s_apiserver::authn::{
    BearerToken, BootstrapTokenAuthenticator, Chain, JWKS_PATH, JoinAttempts, OpenIdMetadata,
    RequestHeader, RequestHeaderConfig, TokenAuthenticator, TokenIssuer, TokenVerifier, X509,
};
use v8s_apiserver::crd::CustomResources;
use v8s_apiserver::crd::webhook::WebhookConverters;
use v8s_apiserver::discovery::Discovery;
use v8s_apiserver::egress::{Direct, EndpointResolver};
use v8s_apiserver::encryption::{Encryption, EncryptionError, Rules};
use v8s_apiserver::handlers::{Api, Encodings};
use v8s_apiserver::health::{self, HealthChecks, StartHook};
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::limits::{RequestLimits, Watches};
use v8s_apiserver::metrics::{Authorized, Endpoint, Observed};
use v8s_apiserver::openapi::OpenApi;
use v8s_apiserver::pki::retired::{Retired, of_authority};
use v8s_apiserver::pki::{
    FRONT_PROXY_CLIENT, Pki, PkiConfig, pem_encode, private_key_pem, published, read_private,
    replace, supplied, write_private,
};
use v8s_apiserver::registry::node_identity::ServerNode;
use v8s_apiserver::registry::strategy::admissionregistration::set_expression_check;
use v8s_apiserver::registry::{Registry, ServiceNetwork, Tokens};
use v8s_apiserver::resource_metrics::{Kubelets, ResourceMetrics};
use v8s_apiserver::serve::{Limits, serve};
use v8s_apiserver::streaming::{Streaming, renewable_kubelet_client};
use v8s_apiserver::tls::Tls;
use v8s_apiserver::zpages::Process;
use v8s_client::{JoinToken, Server};
use v8s_consensus::core::Leadership;
use v8s_controllers::cidr::Cidr;
use v8s_controllers::kubernetes_service::{
    ControlPorts, KubernetesService, KubernetesServiceConfig,
};
use v8s_crypto::alg::{Aead, KeyType};
use v8s_crypto::cert::Validity;
use v8s_crypto::key::PrivateKey;
use v8s_crypto::seal::{Keyring, SealingKey};
use v8s_node::{NodeFlags, Policies, Reserved, machine_is_stopping};
use v8s_store::{Backend, Config, Memory, Redb, Sealer, Store};

use vibernetes::backup;
use vibernetes::declared;
use vibernetes::identity;
use vibernetes::member::{self, Member};
use vibernetes::panics::critical;
use vibernetes::renewal;
use vibernetes::replica;
use vibernetes::supervise;

use crate::access::{self, Access};
use crate::address::PerFamily;
use crate::agent_token::{self, AgentTokenFile, GUESSABLE};
use crate::flags::{self, FlagError};
use crate::pod_network::{self, Disabled};
use crate::snapshot_schedule::{self, Schedule};
use crate::store_probe::Probe;
use crate::{
    address, admission, audit_log, children, cluster_dns, cluster_settings, config_file,
    controllers, exit, logging, manifests, memory, node, private, scheduling, server_label, token,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

/// The ports Services of type NodePort and LoadBalancer are given.
/// The ports Services of type NodePort are given, as `<first>-<last>`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NodePorts(std::ops::RangeInclusive<u16>);

impl Default for NodePorts {
    fn default() -> Self {
        Self(30000..=32767)
    }
}

impl std::str::FromStr for NodePorts {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let range = text.split_once('-').and_then(|(first, last)| {
            let (first, last) = (first.parse::<u16>().ok()?, last.parse::<u16>().ok()?);
            (first > 0 && first <= last).then_some(first..=last)
        });
        range
            .map(Self)
            .ok_or_else(|| "expected <first>-<last>, two ports in rising order".to_owned())
    }
}

const PLACEMENT: &str = node::RESOURCE_MANAGER_USAGE;
const ACCESS: &str = access::USAGE;
const AUDITING: &str = audit_log::USAGE;

const USAGE: &str = "\
usage: vibernetes server [flags]

  --config=<file>                   YAML file with names of these flags as keys, lists for
                                    those given more than once; a flag given here as well
                                    counts instead
  --data-dir=<dir>                  state directory (default /var/lib/vibernetes)
  --bind-address=<ip>               address to listen on (default ::, all addresses
                                    of both IP families; 0.0.0.0 is IPv4 only)
  --secure-port=<port>              port to listen on (default 6443)
  --node-ip=<ip>[,<ip>]             address of this machine in the cluster, one or one of
                                    each IP family
  --node-name=<name>                name of the node this machine is (default: the host
                                    name)
  --cri-socket=<path>               socket of the container runtime
  --resolv-conf=<file>              resolver configuration pods inherit (default: the
                                    first of /etc/resolv.conf and
                                    /run/systemd/resolve/resolv.conf that names no
                                    resolver on the machine itself)
  --fail-swap-on=<bool>             as a node, do not start on a machine with swap on
                                    (default false: start, and warn)
  --swap-behavior=<name>            what pods get of the machine's swap: NoSwap
                                    (default) or LimitedSwap
  --protect-kernel-defaults         as a node, do not start where kernel settings differ
                                    from those the node needs, instead of setting them
  --pod-manifest-path=<dir>         directory of static pod manifests (default
                                    <data-dir>/agent/pod-manifests); empty for none
  --image-credential-provider-config=<path>
                                    configuration of the image credential providers, a
                                    file or a directory of files
  --image-credential-provider-bin-dir=<dir>
                                    directory of the image credential providers' programs
  --serialize-image-pulls[=false]
                                    pull images one at a time (the default unless
                                    --max-parallel-image-pulls is above 1)
  --max-parallel-image-pulls=<n>
                                    how many images are pulled at a time
  --enable-system-log-handler
                                    serve the files of /var/log on the kubelet API under
                                    /logs/, to callers allowed nodes/log or nodes/proxy
  --kubelet-token-auth
                                    take bearer tokens on the kubelet API besides client
                                    certificates; the API server says whose they are
  --kubelet-healthz-port=<port>
                                    answer /healthz without TLS or credentials on this
                                    port of 127.0.0.1, 10248 elsewhere (default: 0, off)
  --proxy-healthz-bind-address=<ip>[:<port>]
                                    where the service proxy answers /healthz and /livez
                                    without TLS or credentials, for external load
                                    balancers (port 10256; default: 127.0.0.1, or ::1 on
                                    a node with an IPv6 --node-ip first)
  --reserved-host-ports=<port>[,<port>...]
                                    ports of other services of this machine, such as 22,
                                    that no Pod gets as host port and no Service as node
                                    port; repeatable
  --scheduler-config=<file>         a KubeSchedulerConfiguration: the scheduler's profiles
                                    and their plugins (default: one profile,
                                    default-scheduler, with upstream's plugins)
  --disable-agent                   run the control plane only; this machine is no node
  --advertise-address=<ip>          address clients are told to use (default: --node-ip)
  --tls-san=<name|ip>               further name in the serving certificate; repeatable
  --anonymous-health-checks         answer /healthz, /livez, /readyz and /version without
                                    credentials, for a load balancer
  --token-file=<file>               file holding a token nodes can join with for a day
                                    after the first start that sees it: <id>.<secret>,
                                    as `vibernetes token generate` prints it; only such a
                                    random token is safe
  --agent-token-file=<file>         file holding standing tokens nodes can join with for
                                    as long as they are in it, each <id>.<secret> and the
                                    nodes it is for, node=<name>[,<name>...] or node=*, as
                                    `vibernetes token generate` prints it; only such a
                                    random token is safe. Read again when it changes. The
                                    same on every server. A token of this file lets nobody
                                    join as a server
  --agent-token-expires=<time>      when these tokens end, as 2030-01-31T00:00:00Z
                                    (default: never)
  --server-ca-file=<file>           certificate and key of the certificate authority a
                                    new cluster is to have, as `vibernetes certificate
                                    create-ca` makes it, so that nodes can be told its
                                    hash beforehand (default: the first start makes one)
  --service-cluster-ip-range=<cidr>[,<cidr>]
                                    addresses of Services, one range or one of each IP
                                    family; the first is the primary family (default
                                    10.43.0.0/16)
  --cluster-cidr=<cidr>[,<cidr>]    addresses of Pods, likewise (default 10.42.0.0/16)
  --service-node-port-range=<a-b>   ports of NodePort Services (default 30000-32767)
  --cluster-domain=<domain>         DNS domain of the cluster (default cluster.local)
  --cluster-dns=<ip>                address of cluster DNS (default: the tenth address of
                                    the Service range), or none: pods resolve as their
                                    node does. Needs --disable-coredns then
  --coredns-image=<image>           image of the CoreDNS addon
  --coredns-replicas=<n>            replicas of the CoreDNS addon, set back at every start
                                    (default: one, and whoever scales it decides)
  --disable-coredns                 deploy no cluster DNS; bring your own at --cluster-dns
  --manifests-dir=<dir>             directory of manifests the server applies while it leads,
                                    again when they change, and whose objects it deletes
                                    when they are gone; root's alone to write; repeatable
                                    (default <data-dir>/server/manifests)
  --disable-manifests               apply no manifests
  --admission-control-config-file=<file>
                                    AdmissionConfiguration file: what admission plugins
                                    are told, such as PodSecurity its cluster defaults
  --enable-admission-plugins=<name>[,<name>...]
                                    admission plugins to run besides the default ones
  --disable-admission-plugins=<name>[,<name>...]
                                    default admission plugins not to run
  --default-not-ready-toleration-seconds=<n>
                                    how long a pod that does not say so itself stays
                                    bound to a node that is not ready (default 300)
  --default-unreachable-toleration-seconds=<n>
                                    the same for a node that is unreachable (default 300)
  --allow-pods-to-kubelet           let pods of this node reach port 10250 of every node;
                                    the kubelet's own checks are then the only protection
  --wireguard-port=<port>           UDP port of the node-to-node mesh (default 51820)
  --mtu=<bytes>                     MTU of the pod network (default: derived from the
                                    uplink)
  --ephemeral-store                 keep all state in memory; it is lost on exit
  --max-requests-inflight=<n>       with the next, the requests served at once; the
                                    priority levels share the sum, more wait or are
                                    answered 429; both 0 lifts the bound (default 400)
  --max-mutating-requests-inflight=<n>
                                    see above (default 200)
  --encryption-provider-config=<file>
                                    what stored objects are encrypted with, as an
                                    EncryptionConfiguration of apiserver.config.k8s.io/v1
                                    (default: Secrets, with <data-dir>/sealing.key)
  --encryption-provider-config-automatic-reload
                                    take up changes of that file within a minute
  --cluster-init                    start a control plane that further servers can join
  --join=<ip:port>                  join the control plane a server at this address is in
  --join-token-file=<file>          the join token, as `vibernetes member token` printed it.
                                    With one of `vibernetes member standing-token` every
                                    server is started with the same file, the first one
                                    beside --cluster-init, and they let each other in
  --cluster-port=<port>             port for the other servers (default 6444)
  --snapshot-schedule=<cron>        when the server saves a snapshot of its state: minute
                                    hour day-of-month month day-of-week, in UTC
                                    (default \"0 */12 * * *\")
  --snapshot-retention=<n>          how many of these snapshots stay (default 5)
  --snapshot-dir=<dir>              where they go (default <data-dir>/snapshots)
  --disable-snapshots               save no snapshots on a schedule
  --log-level=<level>               error, warn, info, debug or trace (default: $V8S_LOG,
                                    else info)
  --logging-format=<format>         text (default) or json, one object per line";

/// From when on an authority's end is announced at every start and renewal.
const AUTHORITY_WARNING: Duration = Duration::from_secs(180 * 86400);
const AUTHORITY_OBSERVATION: Duration = Duration::from_secs(3600);
const DEFAULT_SERVICE_CIDR: &str = "10.43.0.0/16";
const DEFAULT_CLUSTER_CIDR: &str = "10.42.0.0/16";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    data_dir: PathBuf,
    bind_address: IpAddr,
    secure_port: u16,
    node_ips: Vec<IpAddr>,
    advertise_address: Option<IpAddr>,
    tls_sans: Vec<String>,
    token_file: Option<PathBuf>,
    agent_token_file: Option<PathBuf>,
    agent_token_expires: Option<Time>,
    server_ca_file: Option<PathBuf>,
    node_name: Option<String>,
    cri_socket: PathBuf,
    fail_swap_on: bool,
    swap_behavior: v8s_node::SwapBehavior,
    protect_kernel_defaults: bool,
    pod_manifest_path: Option<PathBuf>,
    image_credential_provider_config: Option<PathBuf>,
    scheduler_config: Option<PathBuf>,
    image_credential_provider_bin_dir: Option<PathBuf>,
    enable_system_log_handler: bool,
    kubelet_token_auth: bool,
    kubelet_healthz_port: Option<u16>,
    proxy_healthz: Option<node::ProxyHealthz>,
    reserved_host_ports: Vec<u16>,
    serialize_image_pulls: Option<bool>,
    max_parallel_image_pulls: Option<u32>,
    resolv_conf: Option<PathBuf>,
    disable_agent: bool,
    service_cidrs: Vec<Cidr>,
    cluster_cidrs: Vec<Cidr>,
    disabled: Disabled,
    cluster_domain: String,
    node_ports: NodePorts,
    log_level: Option<String>,
    logging_format: logging::Format,
    cluster_dns: Option<cluster_dns::Address>,
    coredns_image: String,
    coredns_replicas: Option<NonZeroU32>,
    disable_coredns: bool,
    manifests_dirs: Vec<PathBuf>,
    disable_manifests: bool,
    anonymous_health_checks: bool,
    access: Access,
    admission_control_config_file: Option<PathBuf>,
    admission_plugins: PluginSelection,
    default_tolerations: DefaultTolerationSeconds,
    allow_pods_to_kubelet: bool,
    wireguard_port: Option<u16>,
    mtu: Option<u32>,
    ephemeral_store: bool,
    max_requests_inflight: usize,
    max_mutating_requests_inflight: usize,
    encryption_provider_config: Option<PathBuf>,
    encryption_provider_config_automatic_reload: bool,
    cluster_init: bool,
    join: Option<String>,
    join_token_file: Option<PathBuf>,
    cluster_port: u16,
    snapshot_schedule: Schedule,
    snapshot_retention: NonZeroUsize,
    snapshot_dir: Option<PathBuf>,
    disable_snapshots: bool,
    resource_managers: Policies,
    system_reserved: Reserved,
    kube_reserved: Reserved,
    node_flags: NodeFlags,
    audit: audit_log::Flags,
}

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, FlagError> {
        let defaults = || Self {
            data_dir: PathBuf::from(flags::DATA_DIR),
            bind_address: Ipv6Addr::UNSPECIFIED.into(),
            secure_port: 6443,
            node_ips: Vec::new(),
            advertise_address: None,
            tls_sans: Vec::new(),
            token_file: None,
            agent_token_file: None,
            agent_token_expires: None,
            server_ca_file: None,
            node_name: None,
            cri_socket: node::DEFAULT_CRI_SOCKET.into(),
            fail_swap_on: false,
            swap_behavior: v8s_node::SwapBehavior::NoSwap,
            protect_kernel_defaults: false,
            pod_manifest_path: None,
            image_credential_provider_config: None,
            scheduler_config: None,
            image_credential_provider_bin_dir: None,
            enable_system_log_handler: false,
            kubelet_token_auth: false,
            kubelet_healthz_port: None,
            proxy_healthz: None,
            reserved_host_ports: Vec::new(),
            serialize_image_pulls: None,
            max_parallel_image_pulls: None,
            resolv_conf: None,
            disable_agent: false,
            service_cidrs: Vec::new(),
            cluster_cidrs: Vec::new(),
            disabled: Disabled::default(),
            cluster_domain: "cluster.local".to_owned(),
            node_ports: NodePorts::default(),
            log_level: None,
            logging_format: logging::Format::default(),
            cluster_dns: None,
            coredns_image: cluster_dns::DEFAULT_IMAGE.to_owned(),
            coredns_replicas: None,
            disable_coredns: false,
            manifests_dirs: Vec::new(),
            disable_manifests: false,
            anonymous_health_checks: false,
            access: Access::default(),
            admission_control_config_file: None,
            admission_plugins: PluginSelection::default(),
            default_tolerations: DefaultTolerationSeconds::default(),
            allow_pods_to_kubelet: false,
            wireguard_port: None,
            mtu: None,
            ephemeral_store: false,
            max_requests_inflight: 400,
            max_mutating_requests_inflight: 200,
            encryption_provider_config: None,
            encryption_provider_config_automatic_reload: false,
            cluster_init: false,
            join: None,
            join_token_file: None,
            cluster_port: v8s_consensus::net::DEFAULT_PORT,
            snapshot_schedule: Schedule::default(),
            snapshot_retention: snapshot_schedule::DEFAULT_RETENTION,
            snapshot_dir: None,
            disable_snapshots: false,
            resource_managers: Policies::default(),
            system_reserved: Reserved::default(),
            kube_reserved: Reserved::default(),
            node_flags: NodeFlags::default(),
            audit: audit_log::Flags::default(),
        };
        config_file::parse(args, defaults, |options, flag| {
            match flag.name() {
                "data-dir" => options.data_dir = flag.value()?.into(),
                "bind-address" => options.bind_address = flag.parse()?,
                "secure-port" => options.secure_port = flag.parse()?,
                "node-ip" => options
                    .node_ips
                    .extend(flag.parse::<PerFamily<IpAddr>>()?.0),
                "advertise-address" => options.advertise_address = Some(flag.parse()?),
                "tls-san" => options.tls_sans.push(flag.value()?),
                "token-file" => options.token_file = Some(flag.value()?.into()),
                "agent-token-file" => options.agent_token_file = Some(flag.value()?.into()),
                "agent-token-expires" => options.agent_token_expires = Some(flag.parse()?),
                "server-ca-file" => options.server_ca_file = Some(flag.value()?.into()),
                "node-name" => options.node_name = Some(flag.value()?),
                "cri-socket" => options.cri_socket = flag.value()?.into(),
                "resolv-conf" => options.resolv_conf = Some(flag.value()?.into()),
                "fail-swap-on" => options.fail_swap_on = flag.parse()?,
                "swap-behavior" => options.swap_behavior = flag.parse()?,
                "protect-kernel-defaults" => options.protect_kernel_defaults = flag.switch()?,
                "pod-manifest-path" => options.pod_manifest_path = Some(flag.value()?.into()),
                "scheduler-config" => options.scheduler_config = Some(flag.value()?.into()),
                "image-credential-provider-config" => {
                    options.image_credential_provider_config = Some(flag.value()?.into());
                }
                "serialize-image-pulls" => {
                    options.serialize_image_pulls = Some(flag.switch()?);
                }
                "max-parallel-image-pulls" => {
                    options.max_parallel_image_pulls = Some(flag.parse()?);
                }
                "enable-system-log-handler" => {
                    options.enable_system_log_handler = flag.switch()?;
                }
                "kubelet-token-auth" => options.kubelet_token_auth = flag.switch()?,
                "kubelet-healthz-port" => {
                    options.kubelet_healthz_port = Some(flag.parse()?).filter(|port| *port != 0);
                }
                "proxy-healthz-bind-address" => options.proxy_healthz = Some(flag.parse()?),
                "reserved-host-ports" => options
                    .reserved_host_ports
                    .extend(flag.parse::<node::Ports>()?.0),
                "image-credential-provider-bin-dir" => {
                    options.image_credential_provider_bin_dir = Some(flag.value()?.into());
                }
                "disable-agent" => options.disable_agent = flag.switch()?,
                "service-cluster-ip-range" => options
                    .service_cidrs
                    .extend(flag.parse::<PerFamily<Cidr>>()?.0),
                "cluster-cidr" => options
                    .cluster_cidrs
                    .extend(flag.parse::<PerFamily<Cidr>>()?.0),
                "cluster-domain" => options.cluster_domain = flag.value()?,
                "service-node-port-range" => options.node_ports = flag.parse()?,
                "log-level" => options.log_level = Some(flag.value()?),
                "logging-format" => options.logging_format = flag.parse()?,
                "cluster-dns" => options.cluster_dns = Some(flag.parse()?),
                "coredns-image" => options.coredns_image = flag.value()?,
                "coredns-replicas" => options.coredns_replicas = Some(flag.parse()?),
                "disable-coredns" => options.disable_coredns = flag.switch()?,
                "manifests-dir" => options.manifests_dirs.push(flag.value()?.into()),
                "disable-manifests" => options.disable_manifests = flag.switch()?,
                "anonymous-health-checks" => options.anonymous_health_checks = flag.switch()?,
                "allow-pods-to-kubelet" => options.allow_pods_to_kubelet = flag.switch()?,
                "wireguard-port" => options.wireguard_port = Some(flag.parse()?),
                "mtu" => options.mtu = Some(flag.parse()?),
                "admission-control-config-file" => {
                    options.admission_control_config_file = Some(flag.value()?.into());
                }
                "enable-admission-plugins" => {
                    names(&flag.value()?, &mut options.admission_plugins.enable);
                }
                "disable-admission-plugins" => {
                    names(&flag.value()?, &mut options.admission_plugins.disable);
                }
                "default-not-ready-toleration-seconds" => {
                    options.default_tolerations.not_ready = flag.parse()?;
                }
                "default-unreachable-toleration-seconds" => {
                    options.default_tolerations.unreachable = flag.parse()?;
                }
                "ephemeral-store" => options.ephemeral_store = flag.switch()?,
                "max-requests-inflight" => options.max_requests_inflight = flag.parse()?,
                "max-mutating-requests-inflight" => {
                    options.max_mutating_requests_inflight = flag.parse()?;
                }
                "encryption-provider-config" => {
                    options.encryption_provider_config = Some(flag.value()?.into());
                }
                "encryption-provider-config-automatic-reload" => {
                    options.encryption_provider_config_automatic_reload = flag.switch()?;
                }
                "cluster-init" => options.cluster_init = flag.switch()?,
                "join" => options.join = Some(flag.value()?),
                "join-token-file" => options.join_token_file = Some(flag.value()?.into()),
                "cluster-port" => options.cluster_port = flag.parse()?,
                "snapshot-schedule" => options.snapshot_schedule = flag.parse()?,
                "snapshot-retention" => options.snapshot_retention = flag.parse()?,
                "snapshot-dir" => options.snapshot_dir = Some(flag.value()?.into()),
                "disable-snapshots" => options.disable_snapshots = flag.switch()?,
                "system-reserved" => node::reserved_flag(&mut options.system_reserved, flag)?,
                "kube-reserved" => node::reserved_flag(&mut options.kube_reserved, flag)?,
                name if Disabled::FLAGS.contains(&name) => options.disabled.take(flag)?,
                name if Access::FLAGS.contains(&name) => options.access.take(flag)?,
                name if NodeFlags::FLAGS.contains(&name) => {
                    node::node_flag(&mut options.node_flags, flag)?;
                }
                name if audit_log::Flags::NAMES.contains(&name) => options.audit.take(flag)?,
                name if Policies::FLAGS.contains(&name) => {
                    node::resource_manager_flag(&mut options.resource_managers, flag)?;
                }
                _ => return Err(flag.unknown()),
            }
            Ok(())
        })
    }

    /// The address clients are told to reach the server at.
    fn advertised(&self) -> IpAddr {
        self.advertise_address
            .or(self.node_ip())
            .or((!self.bind_address.is_unspecified()).then_some(self.bind_address))
            .unwrap_or(Ipv4Addr::LOCALHOST.into())
    }

    /// The addresses of this machine the serving certificate holds.
    fn own_addresses(&self) -> Vec<IpAddr> {
        let mut addresses = vec![self.advertised()];
        addresses.extend(&self.node_ips);
        addresses.extend(self.node_flags.external_ips());
        addresses
    }

    /// The name of this machine, as the node it is or would be.
    fn own_name(&self) -> Result<String, Error> {
        match &self.node_name {
            Some(name) => Ok(name.clone()),
            None => node::host_name(),
        }
    }

    /// How this server takes part in a replicated control plane, if it does.
    fn membership(&self) -> Result<Option<member::Settings>, Error> {
        let mode = match (&self.join, &self.join_token_file, self.cluster_init) {
            (Some(_), _, true) => return Err("--cluster-init and --join exclude each other".into()),
            (Some(seed), Some(token), false) => member::Mode::Join {
                seed: seed.clone(),
                token: token.clone(),
                authority: self.server_ca_file.clone(),
            },
            (Some(_), None, false) => return Err("--join needs --join-token-file".into()),
            (None, _, true) => member::Mode::Init,
            (None, _, false) if member::is_member(&self.data_dir) => member::Mode::Resume,
            (None, Some(_), false) => {
                return Err("--join-token-file needs --join or --cluster-init".into());
            }
            (None, None, false) => return Ok(None),
        };
        if self.ephemeral_store {
            return Err("a replicated control plane cannot keep its state in memory".into());
        }
        Ok(Some(member::Settings {
            dir: self.data_dir.clone(),
            listen: SocketAddr::new(self.bind_address, self.cluster_port),
            advertise: SocketAddr::new(self.advertised(), self.cluster_port),
            mode,
            standing_token: self.join_token_file.clone(),
        }))
    }

    /// The standing tokens nodes join with, if there are any.
    fn agent_tokens(&self) -> Result<Option<AgentTokenFile>, Error> {
        match (&self.agent_token_file, self.agent_token_expires) {
            (Some(file), until) => Ok(Some(AgentTokenFile::open(file.clone(), until)?)),
            (None, Some(_)) => Err("--agent-token-expires needs --agent-token-file".into()),
            (None, None) => Ok(None),
        }
    }

    /// The ports servers and nodes answer on themselves, as far as this server knows: a
    /// node that was told others keeps those from being node ports itself.
    fn own_ports(&self) -> BTreeSet<u16> {
        [
            self.secure_port,
            self.cluster_port,
            v8s_consensus::net::DEFAULT_PORT,
        ]
        .into_iter()
        .chain(node::DEFAULT_PORTS)
        .chain(self.wireguard_port)
        .chain(self.kubelet_healthz_port)
        .chain(self.proxy_healthz.map(node::ProxyHealthz::port))
        .chain(self.reserved_host_ports.iter().copied())
        .collect()
    }

    /// The machine's first address: the one of the cluster's primary IP family.
    fn node_ip(&self) -> Option<IpAddr> {
        self.node_ips.first().copied()
    }

    /// What every node is told of cluster DNS, with `service_cidr` as the primary range.
    fn dns(&self, service_cidr: &Cidr) -> Result<cluster_dns::Settings, Error> {
        if self.disable_coredns && self.coredns_replicas.is_some() {
            return Err(
                "--coredns-replicas is of the addon that --disable-coredns leaves out".into(),
            );
        }
        let address = match self.cluster_dns {
            Some(cluster_dns::Address(None)) if !self.disable_coredns => {
                return Err("--cluster-dns=none needs --disable-coredns".into());
            }
            Some(cluster_dns::Address(address)) => address,
            None => Some(
                cluster_dns::address(service_cidr)
                    .ok_or("--service-cluster-ip-range holds no address for cluster DNS")?,
            ),
        };
        Ok(cluster_dns::Settings {
            address,
            domain: self.cluster_domain.clone(),
        })
    }

    /// The name of the node this machine is; `None` when it is none.
    fn own_node_name(&self) -> Result<Option<String>, Error> {
        if self.disable_agent {
            return Ok(None);
        }
        self.own_name().map(Some)
    }

    /// The Service ranges, the primary IP family first.
    fn service_cidrs(&self) -> Result<Vec<Cidr>, Error> {
        ranges(
            &self.service_cidrs,
            DEFAULT_SERVICE_CIDR,
            "--service-cluster-ip-range",
        )
    }

    /// The pod ranges, the primary IP family first.
    fn cluster_cidrs(&self) -> Result<Vec<Cidr>, Error> {
        ranges(&self.cluster_cidrs, DEFAULT_CLUSTER_CIDR, "--cluster-cidr")
    }
}

/// Adds the names of a comma-separated list.
fn names(list: &str, names: &mut Vec<String>) {
    let given = list.split(',').map(str::trim).filter(|n| !n.is_empty());
    names.extend(given.map(str::to_owned));
}

fn ranges(given: &[Cidr], default: &str, flag: &str) -> Result<Vec<Cidr>, Error> {
    if given.is_empty() {
        return Ok(vec![default.parse::<Cidr>()?]);
    }
    let is_ipv6: Vec<bool> = given.iter().map(Cidr::is_ipv6).collect();
    address::one_per_family(&is_ipv6, flag)?;
    Ok(given.to_vec())
}

fn listed(ranges: &[Cidr]) -> String {
    let ranges: Vec<String> = ranges.iter().map(ToString::to_string).collect();
    ranges.join(",")
}

/// The key Secrets are sealed with at rest. It is made where there is no store yet: a new
/// one opens nothing that is stored, and would hide that the right one is gone.
fn sealing_key(dir: &Path) -> Result<SealingKey, Error> {
    let path = &dir.join("sealing.key");
    let secret = match read_private(path)? {
        Some(secret) => secret,
        None => {
            let store = dir.join("store.redb");
            if store.try_exists()? {
                return Err(exit::unusable(format!(
                    "{} is missing, and the Secrets in {} are sealed with it: put the key back \
                     from the backup or from another server of the control plane",
                    path.display(),
                    store.display()
                )));
            }
            let secret = v8s_crypto::random::bytes::<32>()?;
            write_private(path, &secret)?;
            secret.to_vec()
        }
    };
    Ok(SealingKey::new("1", Aead::XChaCha20Poly1305, &secret)?)
}

const READYZ: health::Endpoint = health::Endpoint::Readyz;
const HEALTHZ: health::Endpoint = health::Endpoint::Healthz;
/// How long a stop waits for the end of the registration: with no majority to
/// agree on it, a write that is under way never ends.
const REGISTRATION_ENDS: Duration = Duration::from_secs(5);
/// How often a starting server looks whether it is ready.
const READINESS_POLL: Duration = Duration::from_millis(200);

/// The objects of writes may take one part in so many of the memory.
const MEMORY_PART_OF_WRITES: usize = 4;

/// Runs once, when `/readyz` passes for the first time since the start.
fn on_first_ready() {
    info!("ready: every readiness check passes");
    crate::notify::ready();
}

/// Upstream's names for what is done, or runs, before this server listens. The store holds
/// all state in memory from its opening on, which is what upstream's informers and watch
/// caches wait for; a Service and its reservations are one transaction, so no write waits
/// for their repair.
const BEFORE_LISTENING: [&str; 13] = [
    "generic-apiserver-start-informers",
    "storage-readiness",
    "start-apiserver-admission-initializer",
    "start-system-namespaces-controller",
    "start-service-ip-repair-controllers",
    "start-kubernetes-service-cidr-controller",
    "start-cluster-authentication-info-controller",
    "rbac/bootstrap-roles",
    "scheduling/bootstrap-system-priority-classes",
    "priority-and-fairness-config-producer",
    "priority-and-fairness-config-consumer",
    "priority-and-fairness-filter",
    "bootstrap-controller",
];
/// Every stored CustomResourceDefinition is served.
const DEFINITIONS: [&str; 3] = [
    "start-apiextensions-informers",
    "start-apiextensions-controllers",
    "crd-informer-synced",
];
/// Every group-version has its APIService, and the stored ones are routed and watched.
const API_SERVICES: [&str; 8] = [
    "start-kube-aggregator-informers",
    "kube-apiserver-autoregistration",
    "apiservice-registration-controller",
    "apiservice-status-local-available-controller",
    "apiservice-status-remote-available-controller",
    "apiservice-discovery-controller",
    "apiservice-openapi-controller",
    "apiservice-openapiv3-controller",
];

/// Adds the steps of the start, under upstream's names for its hooks.
fn with_start_hooks(
    mut health: HealthChecks,
    definitions: &StartHook,
    api_services: &StartHook,
) -> HealthChecks {
    health.add_start_hooks(&BEFORE_LISTENING, &StartHook::finished());
    health.add_start_hooks(&DEFINITIONS, definitions);
    health.add_start_hooks(&API_SERVICES, api_services);
    let registered = api_services.clone();
    health.add(
        "autoregister-completion",
        &health::Endpoint::ALL,
        move || registered.check(),
    );
    health
}

/// Adds to readiness that the control loops of a leading server have read the cluster,
/// under upstream's name for filled caches, and that each controller has begun, under its
/// name in kube-controller-manager.
fn with_informer_sync(
    mut health: HealthChecks,
    informer_sync: &controllers::InformerSync,
) -> HealthChecks {
    let sync = informer_sync.clone();
    health.add("informer-sync", &[health::Endpoint::Readyz], move || {
        sync.check()
    });
    for (name, loops) in controllers::CONTROLLERS {
        let sync = informer_sync.clone();
        health.add(name, &[health::Endpoint::Readyz], move || {
            sync.check_controller(loops)
        });
    }
    health
}

fn follows(leadership: Leadership) -> Result<(), String> {
    match leadership {
        Leadership {
            leader: Some(_), ..
        } => Ok(()),
        Leadership {
            foreign: Some((leader, index)),
            ..
        } => Err(format!(
            "this server does not follow the leader, member {leader:016x}: the two hold different states at log entry {index}"
        )),
        _ => Err("the control plane has no leader".to_owned()),
    }
}

/// What the control loops, the scheduler and the server's own parts count.
fn expose_components(metrics: &mut Endpoint) {
    metrics.add(v8s_controllers::cronjob::metrics::METRICS);
    metrics.add(v8s_controllers::endpointslice::metrics::METRICS);
    metrics.add(v8s_controllers::endpointslice_mirroring::metrics::METRICS);
    metrics.add(v8s_controllers::framework::metrics::METRICS);
    metrics.add(v8s_controllers::hpa::monitor::METRICS);
    metrics.add(v8s_controllers::job::metrics::METRICS);
    metrics.add(v8s_controllers::nodeipam::metrics::METRICS);
    metrics.add(v8s_controllers::nodelifecycle::metrics::METRICS);
    metrics.add(v8s_controllers::pv_binder::metrics::METRICS);
    metrics.add(v8s_scheduler::metrics::METRICS);
    metrics.add(v8s_apiserver::pki::METRICS);
    metrics.add(v8s_apiserver::encryption::METRICS);
}

/// What `/livez`, `/readyz` and `/healthz` look at, under the names upstream tools know.
/// Alive is a process whose store can take writes and whose consensus has not failed;
/// ready is one that also can tell that it is up to date, knows a leader when the control
/// plane is replicated, and was not asked to stop.
fn health_checks(
    store: &Arc<Probe>,
    member: Option<&Member>,
    leaving: &Arc<AtomicBool>,
) -> HealthChecks {
    use v8s_apiserver::health::Endpoint::{Healthz, Livez, Readyz};

    let mut health = HealthChecks::default();
    health.add("log", &[Healthz, Livez, Readyz], || Ok(()));
    let writes = store.clone();
    health.add("etcd", &[Healthz, Livez, Readyz], move || writes.writes());
    let current = store.clone();
    health.add("etcd-readiness", &[Readyz], move || current.current());
    if let Some(member) = member {
        let consensus = member.node.failure();
        health.add(
            "consensus",
            &[Healthz, Livez, Readyz],
            move || match &*consensus.borrow() {
                Some(failure) => Err(failure.to_string()),
                None => Ok(()),
            },
        );
        let hold = member.hold.clone();
        health.add("replica", &[Readyz], move || match hold.reason() {
            Some(why) => Err(format!(
                "this server is behind the control plane and waits for a key: {why}"
            )),
            None => Ok(()),
        });
        let leadership = member.node.leadership();
        health.add("leader", &[Readyz], move || follows(*leadership.borrow()));
    }
    let leaving = leaving.clone();
    health.add("shutdown", &[Readyz], move || {
        if leaving.load(std::sync::atomic::Ordering::Relaxed) {
            Err("the server is stopping".to_owned())
        } else {
            Ok(())
        }
    });
    health
}

/// The node this machine is, on the server's own registry: no join, no connection. Without
/// one it never ends. It starts when the name is the server's own, as `named` tells.
#[expect(
    clippy::too_many_arguments,
    reason = "the server's shared parts, wired once"
)]
async fn own_node(
    options: &Options,
    mut named: watch::Receiver<bool>,
    serving_key: &PrivateKey,
    pki: &Pki,
    registry: Registry,
    cluster_cidrs: &[Cidr],
    dns: cluster_dns::Settings,
    now: SystemTime,
    drained: oneshot::Receiver<()>,
) -> Result<(), Error> {
    let stop = node::terminated();
    let Some(node_name) = options.own_node_name()? else {
        return std::future::pending().await;
    };
    if named.wait_for(|named| *named).await.is_err() {
        return std::future::pending().await;
    }
    let node_ips = if options.node_ips.is_empty() {
        vec![options.advertised()]
    } else {
        options.node_ips.clone()
    };
    // What containerd and the host read lies where an agent's does: under the data directory.
    let state_dir = options.data_dir.clone();
    let identity_dir = state_dir.join("agent");
    std::fs::create_dir_all(&identity_dir)?;
    let file = identity_dir.join("kubelet-serving.pem");
    let (name, ips) = (node_name.clone(), node_ips.clone());
    let issue = |now: SystemTime| -> Result<Validity, Error> {
        // Always over the key that is recorded with the server's claim.
        let serving = pki.issue_node_serving(&name, &ips, serving_key.public_key(), now)?;
        let certificate = pem_encode("CERTIFICATE", &serving);
        let pem = certificate + &private_key_pem(serving_key);
        write_private(&file, pem.as_bytes())?;
        renewal::validity([&serving])
    };
    let first = issue(now)?;
    // The node's API reads the file again when it changes.
    let renew = renewal::run(
        "serving certificate of this server's node",
        first,
        renewal::RETRY,
        |now| issue(now).inspect_err(|_| v8s_client::serving_certificate_not_renewed()),
    );
    let network_client = Arc::new(InProcess::node_network(registry.clone(), &node_name));
    let client = Arc::new(InProcess::node(registry, &node_name));
    let reader = client.clone();
    let mismatch = cluster_settings::mismatch(options.disabled);
    info!(node = node_name, "this server is a node");
    let run = node::run(
        client.clone(),
        client,
        network_client,
        node::Options {
            node_name,
            node_ips,
            state_dir,
            cri_socket: options.cri_socket.clone(),
            cluster_cidrs: cluster_cidrs
                .iter()
                .map(|range| range.to_string().parse())
                .collect::<Result<_, _>>()?,
            disabled: options.disabled,
            mismatch: mismatch.subscribe(),
            wireguard_port: options.wireguard_port,
            cluster_port: Some(options.cluster_port),
            api_port: options.secure_port,
            api_servers: vec![options.advertised()],
            pods_reach_kubelet: options.allow_pods_to_kubelet,
            mtu: options.mtu,
            fail_swap_on: options.fail_swap_on,
            swap_behavior: options.swap_behavior,
            protect_kernel_defaults: options.protect_kernel_defaults,
            resolv_conf: options.resolv_conf.clone(),
            stop: Box::pin(stop),
            may_leave: Box::pin(async move {
                let _ = drained.await;
            }),
            joined: Box::pin(std::future::ready(())),
            identity: None,
            cluster_dns: Some(dns),
            kubelet_serving: Some(Box::pin(std::future::ready(node::KubeletServing {
                certificate: file.clone(),
                key: file.clone(),
                client_trust: watch::Sender::new(pki.client_ca().trust().clone()).subscribe(),
                issued: Box::pin(std::future::ready(())),
            }))),
            pod_manifest_path: options.pod_manifest_path.clone(),
            // The unit of a server is up when its API is ready, not its node.
            on_ready: None,
            image_credential_provider_config: options.image_credential_provider_config.clone(),
            image_credential_provider_bin_dir: options.image_credential_provider_bin_dir.clone(),
            enable_system_log_handler: options.enable_system_log_handler,
            kubelet_token_auth: options.kubelet_token_auth,
            kubelet_healthz_port: options.kubelet_healthz_port,
            proxy_healthz: options.proxy_healthz,
            reserved_host_ports: options.reserved_host_ports.clone(),
            serialize_image_pulls: options.serialize_image_pulls,
            max_parallel_image_pulls: options.max_parallel_image_pulls,
            resource_managers: options.resource_managers.clone(),
            system_reserved: options.system_reserved,
            kube_reserved: options.kube_reserved,
            flags: options.node_flags.clone(),
        },
    );
    // Another server may have been told otherwise since.
    let compare =
        cluster_settings::compare(&*reader, &name, cluster_cidrs, options.disabled, &mismatch);
    let ended = tokio::select! {
        ended = run => ended,
        () = renew => Ok(()),
        () = compare => Ok(()),
    };
    ended.map_err(|error| {
        format!("this machine cannot be a node: {error}; --disable-agent runs without one").into()
    })
}

/// How the store under `dir` is opened: what the registry keeps where, and what its values
/// are sealed with. With a `file` that is what the file names, besides the key in `dir`;
/// fails if a service the file relies on does not answer.
pub(crate) async fn store_config(
    dir: &Path,
    file: Option<&Path>,
) -> Result<(Config, Option<Encryption>), Error> {
    let keyring = Keyring::new(sealing_key(dir)?);
    let (config, encryption) = store_config_with(keyring, file)?;
    if let Some(encryption) = &encryption {
        encryption.ready().await?;
    }
    Ok((config, encryption))
}

pub(crate) fn store_config_with(
    keyring: Keyring,
    file: Option<&Path>,
) -> Result<(Config, Option<Encryption>), Error> {
    let keyring = Arc::new(keyring);
    let encryption = file
        .map(|file| Encryption::load(file, keyring.clone()))
        .transpose()
        .map_err(|error| match error {
            EncryptionError::Plugin { .. } => error.into(),
            _ => exit::unusable(error),
        })?;
    let sealer: Arc<dyn Sealer> = match &encryption {
        Some(encryption) => encryption.sealer(),
        None => Arc::new(Rules::builtin(keyring)),
    };
    let config = Registry::store_config(Config {
        sealer: Some(sealer),
        ..Config::default()
    });
    Ok((config, encryption))
}

async fn run(mut options: Options) -> Result<(), Error> {
    node::check_node_flags(&options.node_flags)?;
    let anonymous_health_checks = options.anonymous_health_checks;
    let now = SystemTime::now();
    let named = options.advertise_address.or(options.node_ip());
    if named.is_none() && options.bind_address.is_unspecified() {
        let found = address::chosen(address::of_default_route(), "--node-ip")?;
        info!(address = %found, "this machine's address, from its default route");
        options.node_ips.push(found);
    }
    if options.cluster_init || options.join.is_some() {
        address::peer(options.advertised(), "--advertise-address")?;
    }
    let reload_encryption = options.encryption_provider_config_automatic_reload;
    if reload_encryption && options.encryption_provider_config.is_none() {
        return Err(exit::unusable(
            "--encryption-provider-config-automatic-reload must be set with \
             --encryption-provider-config",
        ));
    }
    let scheduling =
        scheduling::read(options.scheduler_config.as_deref()).map_err(exit::unusable)?;
    let dir = &options.data_dir;
    private::directory(dir)?;
    private::keys_are_private(dir)?;
    let snapshots = options
        .snapshot_dir
        .clone()
        .unwrap_or_else(|| dir.join(snapshot_schedule::DIRECTORY));
    // Before anything is written: on a full disk they are what keeps the server from starting.
    replica::discard_staged(dir);
    if let Err(error) = backup::remove_abandoned(&snapshots) {
        warn!(dir = %snapshots.display(), %error, "cannot remove abandoned snapshot files");
    }
    let join_token = options
        .token_file
        .as_deref()
        .map(JoinToken::read)
        .transpose()
        .map_err(|error| exit::unusable(format!("--token-file: {error}")))?;
    if join_token.as_ref().is_some_and(JoinToken::is_guessable) {
        return Err(exit::unusable(format!("--token-file: {GUESSABLE}")));
    }
    let agent_tokens = options.agent_tokens().map_err(exit::unusable)?;

    // A joining server receives the authorities and the sealing key here,
    // before anything below reads them.
    let membership = options.membership().map_err(exit::unusable)?;
    let prepared = match &membership {
        Some(settings) => Some(member::prepare(settings, now).await?),
        None => None,
    };
    // A server that has just joined learns here what the control plane no longer takes.
    let retired = Retired::read(&dir.join("pki"))?;
    if let (Some(token), Some(file)) = (&join_token, &options.token_file) {
        retired
            .check(&agent_token::digest(token), file)
            .map_err(|error| exit::unusable(format!("--token-file: {error}")))?;
    }
    let agent_tokens = agent_tokens
        .map(|file| file.without(retired))
        .transpose()
        .map_err(|error| exit::unusable(format!("--agent-token-file: {error}")))?;

    if !options.node_ips.is_empty() {
        let is_ipv6: Vec<bool> = options.node_ips.iter().map(IpAddr::is_ipv6).collect();
        address::one_per_family(&is_ipv6, "--node-ip").map_err(exit::unusable)?;
    }
    let service_cidrs = options.service_cidrs().map_err(exit::unusable)?;
    let cluster_cidrs = options.cluster_cidrs().map_err(exit::unusable)?;
    options.disabled.provider()?;
    // The `kubernetes` Service and cluster DNS have their address in the primary range.
    let service_cidr = service_cidrs[0];
    // The first address of the range is the `kubernetes` Service.
    let service_ip = service_cidr
        .nth(1)
        .ok_or("--service-cluster-ip-range holds no address for a Service")?;
    let dns = options.dns(&service_cidr).map_err(exit::unusable)?;

    let mut dns_names = Vec::new();
    let mut ip_addresses = options.own_addresses();
    for san in &options.tls_sans {
        match san.parse() {
            Ok(ip) => ip_addresses.push(ip),
            Err(_) => dns_names.push(san.clone()),
        }
    }
    // Kept out of what any node asks for. The node this machine is does not ask: its
    // serving certificate is issued here.
    let mut api_server_names: Vec<String> = dns_names.clone();
    api_server_names.extend(
        [
            "localhost",
            "kubernetes",
            "kubernetes.default",
            "kubernetes.default.svc",
        ]
        .map(str::to_owned),
    );
    api_server_names.push(format!("kubernetes.default.svc.{}", options.cluster_domain));
    // Agents reach the server under the machine's name, which is also its node's name.
    for name in options.node_name.iter().cloned().chain(node::host_name()) {
        api_server_names.push(name.clone());
        if !dns_names.contains(&name) {
            dns_names.push(name);
        }
    }
    api_server_names.extend(
        [
            service_ip,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]
        .map(|ip| ip.to_string()),
    );
    api_server_names.extend(ip_addresses.iter().map(ToString::to_string));
    if let Some(file) = &options.server_ca_file
        && !supplied::install(&dir.join("pki"), file, now)
            .map_err(|error| exit::unusable(format!("--server-ca-file: {error}")))?
    {
        warn!(
            "the cluster has another certificate authority than --server-ca-file: nodes that \
             were given the hash of that one do not join"
        );
    }
    if membership.is_some()
        && let Some(missing) = replace::missing_kubelet_authority(&dir.join("pki"))
    {
        return Err(exit::unusable(format!(
            "{} is missing, and the servers of a replicated control plane share it: copy pki/ \
             from another server",
            missing.display()
        )));
    }
    let pki = Arc::new(Pki::load_or_create(
        PkiConfig {
            dir: dir.join("pki"),
            key_type: KeyType::DEFAULT,
            cluster_domain: options.cluster_domain.clone(),
            service_ip,
            dns_names,
            ip_addresses,
        },
        now,
    )?);
    let kubeconfig =
        pki.admin_kubeconfig(&format!("https://127.0.0.1:{}", options.secure_port), now)?;
    write_private(&dir.join("admin.kubeconfig"), kubeconfig.as_bytes())?;
    let serving = pki.issue_serving(now)?;
    let certificates_valid = renewal::validity([&serving.certificate])?;
    let tls = Arc::new(Tls::new(
        &serving,
        pki.server_ca().trust(),
        pki.client_ca().trust(),
        pki.front_proxy_ca().trust(),
    )?);

    // Before there is a store, whose presence says that the key was made.
    let (config, encryption) =
        store_config(dir, options.encryption_provider_config.as_deref()).await?;
    let memory = memory::usable();
    let watches = Watches::sized(memory.unwrap_or_default());
    let encryption = encryption.map(Arc::new);
    let backend: Box<dyn Backend> = if options.ephemeral_store {
        warn!("all state is kept in memory and lost on exit");
        Box::new(Memory::new())
    } else {
        Box::new(Redb::open(&dir.join("store.redb"))?)
    };
    let (member, store) = match (prepared, &membership) {
        (Some(prepared), Some(settings)) => {
            let member = Member::start(prepared, settings, backend, config, now).await?;
            let store = member.store.clone();
            (Some(member), store)
        }
        _ => (None, Store::open(backend, config)?),
    };
    private::databases(dir)?;
    let backups = backup::serve(dir, store.clone(), member.as_ref().map(|m| m.node.clone()))?;
    // Every server saves its own snapshots; they are asked of the socket above.
    let scheduled_snapshots = (!options.disable_snapshots).then(|| {
        let settings = Arc::new(snapshot_schedule::Settings {
            data_dir: dir.clone(),
            dir: snapshots,
            schedule: options.snapshot_schedule.clone(),
            retention: options.snapshot_retention,
        });
        supervise::restartable("snapshot-schedule", move || {
            snapshot_schedule::run(settings.clone())
        })
    });
    let registry = Registry::new(store.clone());
    options
        .access
        .authorize(&registry)
        .map_err(|error| exit::unusable(format!("--authorization-config: {error}")))?;
    let service_ranges: Vec<String> = service_cidrs.iter().map(ToString::to_string).collect();
    let service_ranges: Vec<&str> = service_ranges.iter().map(String::as_str).collect();
    let service_network = ServiceNetwork::new(&service_ranges, options.node_ports.0.clone())?;
    registry.set_service_network(
        service_network
            .with_cluster_dns(dns.address)
            .with_own_ports(options.own_ports()),
    );
    let (leadership, leading) = match &member {
        Some(member) => (None, member.leading.clone()),
        None => {
            let (leadership, leading) = watch::channel(true);
            (Some(leadership), leading)
        }
    };
    if let Some(member) = &member {
        member.settled().await;
    }
    registry.bootstrap().await?;
    // Before the API is served and the control loops start, so that no other machine gets
    // the name of this one.
    let node_key = PrivateKey::generate(KeyType::DEFAULT)?;
    let own = ServerNode {
        names: api_server_names.clone(),
        serving: node_key.public_key().pin(),
        member: match &member {
            Some(member) => {
                let status = member.node.status().await;
                status.ok_or("consensus is shut down")?.id
            }
            None => 0,
        },
    };
    let consensus = member.as_ref().map(|member| member.node.clone());
    let own_name = options.own_name()?;
    let (named, claiming) =
        identity::claim(registry.clone(), own_name, own, consensus.clone()).await;
    let node_socket = identity::serve(dir, registry.clone(), consensus)?;
    if let Some(token) = &join_token {
        let system = InProcess::user(registry.clone(), "vibernetes:join-token");
        let description = "The token of the server's --token-file.";
        if !token::provision_once(&system, token, token::DEFAULT_TTL, description).await? {
            info!(
                "the token of --token-file was made valid by an earlier start; its day is not extended"
            );
        }
    }
    let addon = (!options.disable_coredns).then_some(cluster_dns::Addon {
        image: &options.coredns_image,
        replicas: options.coredns_replicas,
    });
    registry.bootstrap_cluster_dns(addon.is_some()).await?;
    registry
        .bootstrap_manifests(!options.disable_manifests)
        .await?;
    let addons = InProcess::user(registry.clone(), "vibernetes:addons");
    cluster_dns::deploy(&addons, &dns, addon).await?;
    cluster_settings::publish(&addons, &cluster_cidrs, options.disabled).await?;
    set_expression_check(v8s_apiserver::admission::check_expression);
    let chain = admission::chain(
        &registry,
        options.admission_control_config_file.as_deref(),
        options.admission_plugins.clone(),
        options.default_tolerations,
    )
    .map_err(exit::unusable)?;
    registry.set_admission(Arc::new(chain));

    let listen = SocketAddr::new(options.bind_address, options.secure_port);
    let listener = v8s_proxy::listen(listen)
        .map_err(|e| format!("cannot listen on {listen} (--bind-address, --secure-port): {e}"))?;
    let address = SocketAddr::new(options.advertised(), options.secure_port);
    let issuer = format!("https://kubernetes.default.svc.{}", options.cluster_domain);
    let keys = pki.service_account_keys();
    let openid = OpenIdMetadata::new(&issuer, &format!("https://{address}{JWKS_PATH}"), &keys)?;
    let standing_tokens = agent_tokens
        .as_ref()
        .map(AgentTokenFile::accepted)
        .unwrap_or_default();
    let internal = service_cidrs
        .iter()
        .chain(&cluster_cidrs)
        .copied()
        .chain([Cidr::host(address.ip())])
        .collect();
    let others = options
        .access
        .token_authenticators(&issuer, internal)
        .map_err(exit::unusable)?;
    let token_authenticators = || -> Vec<Box<dyn TokenAuthenticator>> {
        let audiences = vec![issuer.clone()];
        let mut authenticators: Vec<Box<dyn TokenAuthenticator>> = vec![
            Box::new(TokenVerifier::new(
                issuer.clone(),
                keys.clone(),
                audiences,
                registry.clone(),
            )),
            Box::new(BootstrapTokenAuthenticator::new(registry.clone())),
            Box::new(standing_tokens.clone()),
        ];
        for other in &others {
            authenticators.push(Box::new(Arc::clone(other)));
        }
        authenticators
    };
    registry.set_tokens(Tokens {
        authenticators: token_authenticators(),
        audiences: vec![issuer.clone()],
        issuer: TokenIssuer::new(issuer.clone(), pki.service_account_signing_key()),
    });
    let front_proxy = RequestHeaderConfig::new(vec![FRONT_PROXY_CLIENT.to_owned()]);
    let shared = Arc::new(registry.clone());
    let resolver = Arc::new(EndpointResolver::new(shared.clone()));
    let custom = CustomResources::new(registry.clone())
        .with_converters(Arc::new(WebhookConverters::new(resolver.clone())));
    let definitions = custom.loaded();
    let aggregator = Arc::new(Aggregator::new(
        shared,
        resolver,
        pki.issue_front_proxy_client(now)?,
        definitions.clone(),
    ));
    let api_services = aggregator.registered();
    authentication::reconcile(
        &registry,
        &AuthenticationInfo::new(&pki, front_proxy.clone()),
    )
    .await?;
    published::reconcile(&registry, &pki).await?;
    let custom = Arc::new(custom.on_served_change({
        let aggregator = aggregator.clone();
        move || aggregator.served_changed()
    }));
    supervise::restartable("custom-resources", {
        let custom = Arc::clone(&custom);
        move || {
            let custom = Arc::clone(&custom);
            async move { custom.run().await }
        }
    });
    let (kubelet, kubelet_identity) =
        renewable_kubelet_client(pki.kubelet_ca().trust(), &pki.issue_kubelet_client(now)?)?;
    let resource_metrics = ResourceMetrics::new(registry.clone());
    let kubelets: Arc<dyn Kubelets> = Arc::new(Streaming::new(
        registry.clone(),
        kubelet.clone(),
        Arc::new(Direct),
    )?);
    let scraping = supervise::restartable("resource-metrics", {
        let resource_metrics = resource_metrics.clone();
        move || {
            let (resource_metrics, kubelets) = (resource_metrics.clone(), kubelets.clone());
            async move { resource_metrics.run(kubelets).await }
        }
    });
    // Every server routes to extension API servers, so every server follows them.
    let aggregating = supervise::restartable("aggregation", {
        let aggregator = aggregator.clone();
        move || {
            let aggregator = aggregator.clone();
            async move { aggregator.run().await }
        }
    });
    // Every server keeps the flow-control objects its dispatcher reads.
    let keeping_flows = supervise::restartable("flow-control", {
        let registry = registry.clone();
        move || {
            let registry = registry.clone();
            async move { registry.maintain_flow_control().await }
        }
    });
    let database = (!options.ephemeral_store).then(|| dir.join("store.redb"));
    let mut metrics = Endpoint::new(registry.clone(), database);
    expose_components(&mut metrics);
    // Set when the server is asked to stop: it is not ready from then on.
    let leaving = Arc::new(AtomicBool::new(false));
    let store_probe = Probe::new(store.clone());
    let health = health_checks(&store_probe, member.as_ref(), &leaving);
    let (ready_once, first_ready) = watch::channel(false);
    let informer_sync = controllers::InformerSync::new(leading.clone(), first_ready);
    let (audit, _written_at_exit) = options.audit.open(dir)?;
    let health = with_informer_sync(health, &informer_sync);
    let mut health = with_start_hooks(health, &definitions, &api_services);
    // Told to who asks, but no reason to leave the `kubernetes` Service: a service that is
    // down is down for every server, and what is stored is still read.
    if let Some(encryption) = &encryption
        && (reload_encryption || encryption.uses_plugins())
    {
        let encryption = encryption.clone();
        health.add("kms-providers", &[HEALTHZ, READYZ], move || {
            encryption.check()
        });
    }
    if reload_encryption {
        health.add_start_hooks(
            &["start-encryption-provider-config-automatic-reload"],
            &StartHook::finished(),
        );
    }
    let mut limits = v8s_apiserver::limits::Config {
        max_requests_inflight: options.max_requests_inflight,
        max_mutating_requests_inflight: options.max_mutating_requests_inflight,
        watches,
        ..v8s_apiserver::limits::Config::default()
    };
    if let Some(bytes) = memory {
        limits.max_decoded_bytes = bytes / MEMORY_PART_OF_WRITES;
    }
    let api = Api {
        authenticator: Chain::new(vec![
            Box::new(RequestHeader::new(front_proxy.clone())),
            Box::new(X509::new(registry.clone())),
            Box::new(BearerToken::new(token_authenticators())),
        ])
        .with_anonymous_health_checks(anonymous_health_checks),
        authorizer: Box::new(Authorized(registry.authorizer())),
        join_attempts: JoinAttempts::default(),
        audit: Some(audit),
        discovery: Discovery::builtin(&address.to_string()).with_custom(Arc::clone(&custom)),
        openapi: OpenApi::new().with_custom(custom),
        health,
        aggregator: Some(aggregator.clone()),
        encodings: Encodings::default(),
        process: Process {
            started: SystemTime::now(),
            flags: crate::flags::given(),
        },
        limits: RequestLimits::new(&limits),
        openid,
        streaming: Some(Streaming::new(registry.clone(), kubelet, Arc::new(Direct))?),
        metrics: Some(metrics),
        resource_metrics: Some(resource_metrics.clone()),
        registry: registry.clone(),
    };
    let api = Arc::new(Observed::new(api, registry.clone()));
    info!(
        address = %listener.local_addr()?,
        service_cidrs = %listed(&service_cidrs),
        cluster_cidrs = %listed(&cluster_cidrs),
        "serving the Kubernetes API"
    );

    // Every server keeps itself in the `kubernetes` Service while it is ready, whoever
    // leads. Asked to stop, it first takes itself out, so that clients are sent elsewhere,
    // and only then stops accepting.
    let readiness = health_checks(&store_probe, member.as_ref(), &leaving);
    let readiness = with_informer_sync(readiness, &informer_sync);
    let readiness = Arc::new(with_start_hooks(readiness, &definitions, &api_services));
    let kubernetes = KubernetesService::new(
        Arc::new(InProcess::user(registry.clone(), "system:apiserver")),
        KubernetesServiceConfig {
            advertise_address: options.advertised(),
            secure_port: options.secure_port,
            service_cidr,
            service_port: controllers::SERVICE_PORT,
            control: Some(ControlPorts {
                port: options.cluster_port,
                addresses: {
                    let mut addresses = vec![options.advertised()];
                    addresses.extend(options.node_ips.iter().copied());
                    addresses.sort_unstable();
                    addresses.dedup();
                    addresses
                },
            }),
        },
    )
    .leaving_with(leaving.clone())
    .ready_when({
        let readiness = readiness.clone();
        move || readiness.passes(READYZ)
    });
    let becoming_ready = tokio::spawn(critical("first-readiness", async move {
        while !readiness.passes(READYZ) {
            tokio::time::sleep(READINESS_POLL).await;
        }
        ready_once.send_replace(true);
        on_first_ready();
    }));
    let (pods_stopped, no_pods) = oneshot::channel::<()>();
    let (drained, when_drained) = oneshot::channel::<()>();
    let kubernetes = Arc::new(kubernetes);
    let (stop_registration, registration_stopped) = watch::channel(false);
    let mut registration =
        supervise::restartable_until("kubernetes-service", registration_stopped.clone(), {
            let kubernetes = kubernetes.clone();
            move || {
                let (kubernetes, stopped) = (kubernetes.clone(), registration_stopped.clone());
                async move { kubernetes.run(stopped).await }
            }
        });
    let asked_again = std::cell::Cell::new(None);
    let stopping = async {
        node::terminated().await;
        let runs_pods = !options.disable_agent && *named.borrow();
        // Until they have stopped, the pods of this machine may need its API.
        if runs_pods && machine_is_stopping().await {
            let _ = no_pods.await;
        }
        info!("asked to stop: leaving the kubernetes Service, then draining connections");
        asked_again.set(Some(tokio::spawn(node::terminated())));
        kubernetes.leave().await;
    };

    let this_node = own_node(
        &options,
        named.clone(),
        &node_key,
        &pki,
        registry.clone(),
        &cluster_cidrs,
        dns,
        now,
        when_drained,
    );
    let labelling = supervise::restartable("server-label", {
        let client = Arc::new(InProcess::user(registry.clone(), server_label::IDENTITY));
        let own_node = options.own_node_name()?;
        let control_plane = match &member {
            Some(member) => server_label::ControlPlane::Replicated(member.node.clone()),
            None => server_label::ControlPlane::Alone,
        };
        move || server_label::run(client.clone(), own_node.clone(), control_plane.clone())
    });

    // Alone, this server always leads; in a replicated control plane the signal follows
    // the store, and the loops below run on one server at a time.
    let own_url = format!("https://127.0.0.1:{}", options.secure_port);
    let endpoint = controllers::Endpoint {
        server: Server::parse(&own_url, None)?,
        trust: pki.server_ca().trust().clone(),
    };
    let manifests = if options.disable_manifests {
        None
    } else {
        let settings = manifests::Settings::new(dir, options.manifests_dirs.clone());
        Some(settings.map_err(|e| format!("the directory of manifests: {e}"))?)
    };
    let settings = controllers::Settings {
        registry,
        resource_metrics,
        aggregator: aggregator.clone(),
        loading: vec![
            ("apiextensions.k8s.io/v1", definitions.clone()),
            ("apiregistration.k8s.io/v1", api_services.clone()),
        ],
        endpoint,
        service_cidrs,
        cluster_cidrs: cluster_cidrs.clone(),
        root_ca: pki.server_ca().trust_pem().into(),
        pki: pki.clone(),
        api_server_names,
        informer_sync,
        manifests,
        scheduling,
    };
    let mut loops = tokio::spawn(critical(
        "control-loops",
        controllers::run(settings, leading),
    ));
    // Certificates the server issued for itself live ninety days; the authorities are the
    // operator's to replace and are announced long before they end.
    let renewal = {
        let (tls, aggregator, pki) = (tls.clone(), aggregator.clone(), pki.clone());
        let admin = dir.join("admin.kubeconfig");
        let server = format!("https://127.0.0.1:{}", options.secure_port);
        renewal::run(
            "certificates of this server",
            certificates_valid,
            renewal::RETRY,
            move |now| {
                let serving = pki.issue_serving(now)?;
                let to_nodes = pki.issue_kubelet_client(now)?;
                let front_proxy = pki.issue_front_proxy_client(now)?;
                let valid = renewal::validity([
                    &serving.certificate,
                    &to_nodes.certificate,
                    &front_proxy.certificate,
                ])?;
                tls.rotate(&serving)?;
                kubelet_identity.rotate(&to_nodes)?;
                aggregator.rotate(front_proxy);
                // The file is the server's own; a copy an operator took ends with the
                // certificate in it and is taken again from here.
                write_private(&admin, pki.admin_kubeconfig(&server, now)?.as_bytes())?;
                let (authority, remaining) = pki.observe_authorities(now);
                if remaining < AUTHORITY_WARNING {
                    warn!(
                        authority,
                        days = remaining.as_secs() / 86400,
                        "a certificate authority of the cluster expires soon; replace it"
                    );
                }
                Ok(valid)
            },
        )
    };
    let (authority, remaining) = pki.observe_authorities(now);
    if remaining < AUTHORITY_WARNING {
        warn!(
            authority,
            days = remaining.as_secs() / 86400,
            "a certificate authority of the cluster expires soon; replace it"
        );
    }
    // What an authority has left shrinks by the hour, not by the renewal.
    let authorities = {
        let pki = pki.clone();
        async move {
            let mut due = tokio::time::interval(AUTHORITY_OBSERVATION);
            loop {
                due.tick().await;
                pki.observe_authorities(SystemTime::now());
            }
        }
    };
    let following_agent_tokens = async {
        match agent_tokens {
            Some(file) => file.follow(pki.server_ca().trust()).await,
            None => std::future::pending().await,
        }
    };
    let remembering = {
        let files = (
            options.agent_token_file.clone(),
            options.join_token_file.clone(),
        );
        let mut known: Vec<String> = join_token.iter().map(agent_token::digest).collect();
        for authorities in [pki.server_ca().trust(), pki.kubelet_ca().trust()] {
            for authority in authorities.certificates() {
                known.push(of_authority(authority)?);
            }
        }
        declared::remember(&store, move || {
            let (agent_tokens, join_token) = &files;
            let mut in_use = known.clone();
            in_use.extend(
                agent_tokens
                    .iter()
                    .flat_map(|file| agent_token::digests(file)),
            );
            in_use.extend(join_token.as_deref().and_then(member::standing::digest));
            in_use
        })
    };
    let encryption = async {
        match &encryption {
            Some(encryption) => encryption.run(&store, reload_encryption).await,
            None => std::future::pending().await,
        }
    };
    let listening = Limits::sized(memory.unwrap_or_default(), node::spare_files());
    let mut this_node = std::pin::pin!(this_node);
    let mut node_ended = false;
    let serving = async {
        let mut serving = pin!(serve(listener, tls, listening, api, stopping));
        tokio::select! {
            served = &mut serving => return served.map_err(Error::from),
            ended = &mut this_node => {
                node_ended = true;
                ended?;
            }
        }
        drop(pods_stopped);
        serving.await.map_err(Error::from)
    };
    tokio::select! {
        served = serving => served?,
        () = renewal => {}
        () = authorities => {}
        () = following_agent_tokens => {}
        never = remembering => match never {},
        () = store_probe.run() => {}
        // Every server has its own disk, and finds out for itself what is stale there.
        () = encryption => {}
        ended = &mut loops => {
            ended??;
            return Err("the control loops ended while the server runs".into());
        }
    }
    info!("shutting down");
    let _ = drained.send(());
    stop_registration.send_replace(true);
    match tokio::time::timeout(REGISTRATION_ENDS, &mut registration).await {
        Ok(ended) => ended?,
        Err(_) => {
            warn!("this server stays in the kubernetes Service until its lease runs out");
            registration.abort();
        }
    }
    // The node stops its pods first when the machine is going down; they need the API.
    if !node_ended && !options.disable_agent && *named.borrow() {
        this_node.await?;
    }
    aggregating.abort();
    keeping_flows.abort();
    scraping.abort();
    labelling.abort();
    backups.abort();
    claiming.abort();
    node_socket.abort();
    becoming_ready.abort();
    if let Some(scheduled) = &scheduled_snapshots {
        scheduled.abort();
    }
    drop(leadership);
    if let Some(member) = &member {
        let again = asked_again
            .take()
            .unwrap_or_else(|| tokio::spawn(node::terminated()));
        tokio::select! {
            () = member.hand_over() => {}
            _ = again => {}
        }
        // Ends the leadership signal the loops wait on.
        member.stop_consensus().await;
    }
    loops.await??;
    match member {
        Some(member) => member.shutdown().await,
        None => store.shutdown().await,
    }
    Ok(())
}

const MIN_WORKERS: usize = 2;
const MAX_WORKERS: usize = 4;
const MAX_BLOCKING_THREADS: usize = 64;

pub fn usage() -> String {
    format!(
        "{USAGE}\n{ACCESS}\n{}\n{PLACEMENT}{AUDITING}",
        pod_network::USAGE
    )
}

pub fn main(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let options = Options::parse(args)?;
    logging::init(options.log_level.as_deref(), options.logging_format)?;
    vibernetes::panics::install();
    v8s_proxy::open_files::raise(node::OPEN_FILES);
    v8s_heap::keep_small()?;
    // More than one worker, so that a task stuck in a slow system call (the node role
    // works on mounts and on files of pods) does not stop the API from being served;
    // few of them, because the smallest machines have little memory to give to stacks.
    let workers = std::thread::available_parallelism()
        .map_or(MIN_WORKERS, std::num::NonZero::get)
        .clamp(MIN_WORKERS, MAX_WORKERS);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all()
        .build()?;
    children::run(runtime, run(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every part of the process writes into the one document of the API server.
    #[tokio::test]
    async fn the_metrics_of_all_components_hold_every_series_once() {
        let config = Registry::store_config(Config::default());
        let store = Store::open(Box::new(Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let mut metrics = Endpoint::new(registry, None);
        expose_components(&mut metrics);
        let text = metrics.text("/metrics", &HealthChecks::default()).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for line in text.lines().filter(|line| !line.starts_with("# HELP")) {
            let series = line.rsplit_once(' ').map_or(line, |(series, _)| series);
            assert!(seen.insert(series), "twice: {series}");
        }
        assert!(seen.len() > 200, "{}", seen.len());
    }

    #[test]
    fn a_server_that_turned_the_leader_away_says_which_and_where() {
        let nobody = Leadership::default();
        assert_eq!(
            follows(nobody),
            Err("the control plane has no leader".to_owned())
        );
        let foreign = Some((0xAB, 7));
        let why = follows(Leadership { foreign, ..nobody }).unwrap_err();
        assert!(why.contains("00000000000000ab"), "{why}");
        assert!(why.ends_with("log entry 7"), "{why}");
        let leader = Some(2);
        assert_eq!(follows(Leadership { leader, ..nobody }), Ok(()));
    }

    #[test]
    fn the_node_port_range_is_two_ports_in_rising_order() {
        assert_eq!("30000-32767".parse(), Ok(NodePorts::default()));
        assert_eq!("8000-8000".parse(), Ok(NodePorts(8000..=8000)));
        for bad in ["", "30000", "0-10", "9-8", "1-70000", "a-b"] {
            assert!(bad.parse::<NodePorts>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_sealing_key_is_made_only_where_nothing_is_stored() {
        let dir = std::env::temp_dir().join(format!("v8s-sealing-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (key, store) = (dir.join("sealing.key"), dir.join("store.redb"));
        // What a new member of a control plane has before its store.
        std::fs::write(dir.join("consensus.redb"), b"x").unwrap();
        sealing_key(&dir).unwrap();
        let made = std::fs::read(&key).unwrap();
        std::fs::write(&store, b"x").unwrap();
        sealing_key(&dir).unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), made);

        std::fs::remove_file(&key).unwrap();
        let refused = sealing_key(&dir).err().unwrap().to_string();
        assert!(refused.contains("sealing.key is missing"), "{refused}");
        assert!(!key.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn parse(args: &[&str]) -> Result<Options, FlagError> {
        Options::parse(args.iter().map(ToString::to_string))
    }

    #[test]
    fn own_ports_are_those_of_the_flags_and_the_defaults_of_other_nodes() {
        let ports = |args: &[&str]| Vec::from_iter(parse(args).unwrap().own_ports());
        assert_eq!(ports(&[]), [6443, 6444, 10250, 10256, 51820]);
        assert_eq!(
            ports(&[
                "--secure-port=7443",
                "--cluster-port=7444",
                "--kubelet-healthz-port=10248",
                "--proxy-healthz-bind-address=[::]:9000",
                "--wireguard-port=51821",
                "--reserved-host-ports=22",
            ]),
            [
                22, 6444, 7443, 7444, 9000, 10248, 10250, 10256, 51820, 51821
            ]
        );
    }

    #[test]
    fn defaults_and_the_test_harness_invocation() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.secure_port, 6443);
        assert_eq!(defaults.bind_address, IpAddr::from(Ipv6Addr::UNSPECIFIED));
        assert_eq!(defaults.data_dir, PathBuf::from("/var/lib/vibernetes"));
        assert_eq!(defaults.max_requests_inflight, 400);
        assert_eq!(defaults.max_mutating_requests_inflight, 200);
        let bounded = parse(&[
            "--max-requests-inflight=7",
            "--max-mutating-requests-inflight=0",
        ]);
        let bounded = bounded.unwrap();
        assert_eq!(
            (
                bounded.max_requests_inflight,
                bounded.max_mutating_requests_inflight
            ),
            (7, 0)
        );
        assert_eq!(defaults.advertised(), IpAddr::from(Ipv4Addr::LOCALHOST));
        assert_eq!(defaults.encryption_provider_config, None);
        assert!(!defaults.encryption_provider_config_automatic_reload);
        let encrypted = parse(&[
            "--encryption-provider-config=/etc/encryption.yaml",
            "--encryption-provider-config-automatic-reload",
        ]);
        let encrypted = encrypted.unwrap();
        let file = Path::new("/etc/encryption.yaml");
        assert_eq!(encrypted.encryption_provider_config.as_deref(), Some(file));
        assert!(encrypted.encryption_provider_config_automatic_reload);
        assert_eq!(defaults.admission_control_config_file, None);
        let configured = parse(&["--admission-control-config-file=/etc/v8s/admission.yaml"]);
        assert_eq!(
            configured.unwrap().admission_control_config_file,
            Some("/etc/v8s/admission.yaml".into())
        );
        assert_eq!(defaults.admission_plugins, PluginSelection::default());
        let chosen = parse(&[
            "--enable-admission-plugins=AlwaysPullImages,EventRateLimit",
            "--enable-admission-plugins=PodNodeSelector",
            "--disable-admission-plugins=Priority",
        ])
        .unwrap()
        .admission_plugins;
        assert_eq!(
            chosen.enable,
            ["AlwaysPullImages", "EventRateLimit", "PodNodeSelector"]
        );
        assert_eq!(chosen.disable, ["Priority"]);
        assert!(!defaults.anonymous_health_checks);
        let open = parse(&["--anonymous-health-checks"]).unwrap();
        assert!(open.anonymous_health_checks);
        let service_ip = defaults.service_cidrs().unwrap()[0].nth(1);
        assert_eq!(service_ip, Some(IpAddr::from([10, 43, 0, 1])));
        assert_eq!(listed(&defaults.cluster_cidrs().unwrap()), "10.42.0.0/16");

        let harness = parse(&[
            "--node-ip=192.168.1.1",
            "--tls-san=127.0.0.1",
            "--token-file=/t",
        ])
        .unwrap();
        assert_eq!(harness.advertised(), IpAddr::from([192, 168, 1, 1]));
        assert_eq!(harness.tls_sans, ["127.0.0.1"]);
        assert_eq!(harness.own_addresses(), [IpAddr::from([192, 168, 1, 1]); 2]);
        let public = parse(&[
            "--node-ip=192.168.1.1",
            "--node-external-ip=203.0.113.7,2001:db8::7",
        ])
        .unwrap();
        assert_eq!(public.advertised(), IpAddr::from([192, 168, 1, 1]));
        assert_eq!(
            public.own_addresses()[2..],
            ["203.0.113.7", "2001:db8::7"].map(|ip| ip.parse::<IpAddr>().unwrap())
        );
        assert_eq!(harness.token_file, Some(PathBuf::from("/t")));
    }

    #[test]
    fn manifests_are_applied_unless_disabled() {
        let defaults = parse(&[]).unwrap();
        assert!(!defaults.disable_manifests && defaults.manifests_dirs.is_empty());
        let named = parse(&["--manifests-dir=/a", "--manifests-dir", "/b"]).unwrap();
        assert_eq!(named.manifests_dirs, [Path::new("/a"), Path::new("/b")]);
        let disabled = parse(&["--disable-manifests"]).unwrap();
        assert!(disabled.disable_manifests);
    }

    #[test]
    fn default_tolerations_are_set_one_by_one() {
        let defaults = parse(&[]).unwrap().default_tolerations;
        assert_eq!((defaults.not_ready, defaults.unreachable), (300, 300));
        let own = parse(&["--default-not-ready-toleration-seconds=30"]).unwrap();
        assert_eq!(own.default_tolerations.not_ready, 30);
        assert_eq!(own.default_tolerations.unreachable, 300);
        let own = parse(&["--default-unreachable-toleration-seconds=0"]).unwrap();
        assert_eq!(own.default_tolerations.unreachable, 0);
        assert!(parse(&["--default-not-ready-toleration-seconds=5m"]).is_err());
    }

    #[test]
    fn the_mesh_of_a_server_is_set_as_on_an_agent() {
        let defaults = parse(&[]).unwrap();
        assert_eq!((defaults.wireguard_port, defaults.mtu), (None, None));
        let set = parse(&["--wireguard-port=51821", "--mtu", "1370"]).unwrap();
        assert_eq!((set.wireguard_port, set.mtu), (Some(51821), Some(1370)));
        assert!(parse(&["--wireguard-port=65536"]).is_err());
        assert_eq!(defaults.proxy_healthz, None);
        let set = parse(&["--proxy-healthz-bind-address=::"]).unwrap();
        assert_eq!(set.proxy_healthz, Some("[::]:10256".parse().unwrap()));
        assert!(parse(&["--proxy-healthz-bind-address=lb"]).is_err());
        assert!(defaults.reserved_host_ports.is_empty());
        let set = parse(&[
            "--reserved-host-ports=22,53",
            "--reserved-host-ports",
            "9100",
        ])
        .unwrap();
        assert_eq!(set.reserved_host_ports, [22, 53, 9100]);
        for wrong in ["", "22,", "ssh", "0", "65536", "22-53"] {
            assert!(parse(&["--reserved-host-ports", wrong]).is_err(), "{wrong}");
        }
    }

    #[test]
    fn nodes_are_always_told_whether_there_is_a_cluster_dns() {
        let range = "10.43.0.0/16".parse().unwrap();
        let told = |args: &[&str]| parse(args).unwrap().dns(&range);
        let address = |args: &[&str]| told(args).unwrap().address.map(|ip| ip.to_string());
        assert_eq!(address(&[]).as_deref(), Some("10.43.0.10"));
        // Whoever brings their own cluster DNS puts it at the same address.
        let own = address(&["--disable-coredns"]);
        assert_eq!(own.as_deref(), Some("10.43.0.10"));
        let own = address(&["--disable-coredns", "--cluster-dns=192.0.2.53"]);
        assert_eq!(own.as_deref(), Some("192.0.2.53"));
        let none = told(&["--disable-coredns", "--cluster-dns=none"]).unwrap();
        assert_eq!((none.address, &*none.domain), (None, "cluster.local"));
        assert!(told(&["--cluster-dns=none"]).is_err());
        let replicas = |args: &[&str]| parse(args).map(|options| options.coredns_replicas);
        assert_eq!(replicas(&[]).unwrap(), None);
        assert_eq!(
            replicas(&["--coredns-replicas=2"]).unwrap(),
            NonZeroU32::new(2)
        );
        assert!(replicas(&["--coredns-replicas=0"]).is_err());
        assert!(told(&["--coredns-replicas=2", "--disable-coredns"]).is_err());
    }

    #[test]
    fn standing_tokens_are_declared_completely_or_not_at_all() {
        assert!(parse(&[]).unwrap().agent_tokens().unwrap().is_none());
        let missing = parse(&["--agent-token-file=/nonexistent/token"]).unwrap();
        let error = missing.agent_tokens().err().unwrap().to_string();
        assert!(error.starts_with("--agent-token-file: /nonexistent/token: "));
        let alone = parse(&["--agent-token-expires=2030-01-31T00:00:00Z"]).unwrap();
        assert!(alone.agent_tokens().is_err());
        assert!(parse(&["--agent-token-expires=1y"]).is_err());
    }

    #[test]
    fn address_ranges_are_checked() {
        let options = parse(&["--service-cluster-ip-range=10.96.7.9/12"]).unwrap();
        let service_cidr = options.service_cidrs().unwrap()[0];
        assert_eq!(service_cidr.to_string(), "10.96.0.0/12");
        assert_eq!(service_cidr.nth(1), Some(IpAddr::from([10, 96, 0, 1])));
        let v6 = parse(&["--cluster-cidr", "fd00::/64"]).unwrap();
        assert_eq!(
            v6.cluster_cidrs().unwrap()[0].nth(1).unwrap().to_string(),
            "fd00::1"
        );
        for bad in ["10.0.0.0", "10.0.0.0/33", "x/8"] {
            assert!(parse(&[&format!("--cluster-cidr={bad}")]).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_cluster_of_both_families_takes_one_range_each() {
        let dual = parse(&[
            "--service-cluster-ip-range=10.43.0.0/16,fd00:43::/112",
            "--cluster-cidr=fd00:42::/48",
            "--cluster-cidr=10.42.0.0/16",
            "--node-ip=192.168.1.1,fd00::1",
        ])
        .unwrap();
        assert_eq!(
            listed(&dual.service_cidrs().unwrap()),
            "10.43.0.0/16,fd00:43::/112"
        );
        assert_eq!(
            listed(&dual.cluster_cidrs().unwrap()),
            "fd00:42::/48,10.42.0.0/16"
        );
        assert_eq!(dual.node_ips.len(), 2);
        assert_eq!(dual.advertised(), IpAddr::from([192, 168, 1, 1]));

        for bad in [
            "10.43.0.0/16,10.44.0.0/16",
            "10.43.0.0/16,fd00::/112,fd01::/112",
        ] {
            let options = parse(&[&format!("--service-cluster-ip-range={bad}")]).unwrap();
            assert!(options.service_cidrs().is_err(), "{bad}");
        }
        assert!(parse(&["--cluster-cidr=10.42.0.0/16,x"]).is_err());
    }

    #[test]
    fn a_server_is_a_node_unless_told_otherwise() {
        let name = |args: &[&str]| parse(args).unwrap().own_node_name().unwrap();
        assert_eq!(name(&["--node-name=a"]).as_deref(), Some("a"));
        assert_eq!(name(&["--node-name=a", "--disable-agent"]), None);
    }

    #[test]
    fn membership_follows_the_flags() {
        let alone = parse(&["--data-dir=/nonexistent"]).unwrap();
        assert!(alone.membership().unwrap().is_none());
        let first = parse(&[
            "--data-dir=/nonexistent",
            "--cluster-init",
            "--node-ip=10.0.0.1",
        ])
        .unwrap();
        let settings = first.membership().unwrap().unwrap();
        assert!(matches!(settings.mode, member::Mode::Init));
        assert!(settings.standing_token.is_none());
        assert_eq!(settings.advertise.to_string(), "10.0.0.1:6444");
        assert_eq!(settings.listen.to_string(), "[::]:6444");
        let joining = parse(&[
            "--join=10.0.0.1:6444",
            "--join-token-file=/t",
            "--cluster-port=7000",
        ])
        .unwrap();
        let settings = joining.membership().unwrap().unwrap();
        assert!(matches!(settings.mode, member::Mode::Join { .. }));
        assert_eq!(settings.listen.port(), 7000);
        for bad in [
            &["--join=10.0.0.1:6444"][..],
            &["--data-dir=/nonexistent", "--join-token-file=/t"],
            &[
                "--join=10.0.0.1:6444",
                "--join-token-file=/t",
                "--cluster-init",
            ],
            &["--cluster-init", "--ephemeral-store"],
        ] {
            assert!(parse(bad).unwrap().membership().is_err(), "{bad:?}");
        }
    }
}
