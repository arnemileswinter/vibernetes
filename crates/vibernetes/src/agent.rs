//! `vibernetes agent`: one worker node. Joins the cluster, keeps the node's certificates
//! current and runs the node agent on the client they identify.

use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tracing::{info, warn};
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_client::{
    HttpClient, Join, JoinError, JoinToken, Joined, Server, TokenNodes, is_joined, load_kubeconfig,
};
use v8s_crypto::cert::CaPin;
use v8s_node::network::Cidr;
use v8s_node::{NodeFlags, Policies, Reserved};

use crate::address::PerFamily;
use crate::flags::{self, FlagError};
use crate::late_client::Late;
use crate::pod_network::{self, Disabled};
use crate::{
    Error, address, children, cluster_dns, cluster_settings, config_file, exit, logging, node,
};

const PLACEMENT: &str = node::RESOURCE_MANAGER_USAGE;

const USAGE: &str = "\
usage: vibernetes agent [flags]

  --config=<file>            YAML file with names of these flags as keys, lists for those
                             given more than once; a flag given here as well counts instead
  --server=<url>             an API server, https://<host>:<port>; repeatable, tried in
                             the order given
  --token-file=<file>        file holding the token to join with: <id>.<secret>, optionally
                             followed by the hash of the cluster's certificate authority
                             and by node=<name>, the node it is for
  --ca-cert-hash=<hash>      hash of the cluster's certificate authority, sha384:<hex>,
                             as `vibernetes token create` prints it
  --ca-file=<file>           certificate of the cluster's certificate authority, instead
                             of its hash
  --node-name=<name>         name of the node (default: the host name)
  --node-ip=<ip>             address of this machine in the cluster; repeatable
  --data-dir=<dir>           state directory (default /var/lib/vibernetes)
  --cri-socket=<path>        socket of the container runtime
                             (default /run/containerd/containerd.sock)
  --pod-manifest-path=<dir>  directory of static pod manifests (default
                             <data-dir>/agent/pod-manifests); empty for none
  --image-credential-provider-config=<path>
                             configuration of the image credential providers, a file
                             or a directory of files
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
  --kubelet-token-auth       take bearer tokens on the kubelet API besides client
                             certificates; the API server says whose they are
  --kubelet-healthz-port=<port>
                             answer /healthz without TLS or credentials on this
                             port of 127.0.0.1, 10248 elsewhere (default: 0, off)
  --proxy-healthz-bind-address=<ip>[:<port>]
                             where the service proxy answers /healthz and /livez
                             without TLS or credentials, for external load balancers
                             (port 10256; default: 127.0.0.1, or ::1 on a node with an
                             IPv6 --node-ip first)
  --reserved-host-ports=<port>[,<port>...]
                             ports of other services of this machine, such as 22,
                             that no Pod gets as host port and no Service as node
                             port; repeatable
  --cluster-cidr=<cidr>      addresses of Pods in the cluster (default 10.42.0.0/16);
                             repeatable, one per address family
  --wireguard-port=<port>    UDP port of the node-to-node mesh (default 51820)
  --allow-pods-to-kubelet    let pods of this node reach port 10250 of every node; the
                             kubelet's own checks are then the only protection
  --mtu=<bytes>              MTU of the pod network (default: derived from the uplink)
  --resolv-conf=<file>       resolver configuration pods inherit (default: the first
                             of /etc/resolv.conf and /run/systemd/resolve/resolv.conf
                             that names no resolver on the machine itself)
  --fail-swap-on=<bool>      do not start on a machine with swap on (default false:
                             start, and warn)
  --swap-behavior=<name>     what pods get of the machine's swap: NoSwap (default) or
                             LimitedSwap
  --protect-kernel-defaults  do not start where kernel settings differ from those the
                             node needs, instead of setting them
  --cluster-dns=<ip>         address pods resolve names at, or none: they resolve as
                             the node does (default: what the cluster publishes)
  --cluster-domain=<domain>  DNS domain of the cluster, with --cluster-dns (default
                             cluster.local)
  --kubeconfig=<file>        use this identity for the node and do not join; needs
                             --network-kubeconfig
  --network-kubeconfig=<file>
                             with --kubeconfig: the identity proxy and pod network read
                             the cluster with, a user in the group system:node-networks
  --log-level=<level>        error, warn, info, debug or trace (default: $V8S_LOG, else
                             info)
  --logging-format=<format>  text (default) or json, one object per line

The server is always authenticated: joining needs --ca-cert-hash, --ca-file or a token
file that carries the hash. A node that has joined needs none of them again.

A node that has joined learns the API servers of its cluster from the cluster, keeps them
in its state directory and turns to another when the one it talks to is not reachable.
--server names where to begin; name several, or a name that stands for all of them, so
that the first join does not depend on one machine. With --kubeconfig the agent has the
one server of that file.

A node that joins gets two identities from the cluster: its own, and one for its proxy
and pod network, which may read Services, EndpointSlices, NetworkPolicies and the Pods of
all nodes, which a node itself may not. With --kubeconfig the agent asks the cluster for
neither, so both are named: without --network-kubeconfig it does not start, and it does
not start either when both are the same file or the cluster takes both for the same
user.";

#[derive(Debug, Default)]
struct Options {
    servers: Vec<String>,
    token_file: Option<PathBuf>,
    pin: Option<CaPin>,
    ca_file: Option<PathBuf>,
    node_name: Option<String>,
    node_ips: Vec<IpAddr>,
    data_dir: Option<PathBuf>,
    cri_socket: Option<PathBuf>,
    pod_manifest_path: Option<PathBuf>,
    image_credential_provider_config: Option<PathBuf>,
    image_credential_provider_bin_dir: Option<PathBuf>,
    enable_system_log_handler: bool,
    kubelet_token_auth: bool,
    kubelet_healthz_port: Option<u16>,
    proxy_healthz: Option<node::ProxyHealthz>,
    reserved_host_ports: Vec<u16>,
    serialize_image_pulls: Option<bool>,
    max_parallel_image_pulls: Option<u32>,
    cluster_cidrs: Vec<Cidr>,
    disabled: Disabled,
    wireguard_port: Option<u16>,
    allow_pods_to_kubelet: bool,
    mtu: Option<u32>,
    resolv_conf: Option<PathBuf>,
    fail_swap_on: Option<bool>,
    swap_behavior: Option<v8s_node::SwapBehavior>,
    protect_kernel_defaults: bool,
    log_level: Option<String>,
    logging_format: logging::Format,
    cluster_dns: Option<cluster_dns::Address>,
    cluster_domain: Option<String>,
    kubeconfig: Option<PathBuf>,
    network_kubeconfig: Option<PathBuf>,
    resource_managers: Policies,
    system_reserved: Reserved,
    kube_reserved: Reserved,
    node_flags: NodeFlags,
}

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, FlagError> {
        config_file::parse(args, Self::default, |options, flag| {
            match flag.name() {
                "server" => options.servers.push(flag.value()?),
                "token-file" => options.token_file = Some(flag.value()?.into()),
                "ca-cert-hash" => options.pin = Some(flag.parse()?),
                "ca-file" => options.ca_file = Some(flag.value()?.into()),
                "node-name" => options.node_name = Some(flag.value()?),
                "node-ip" => options
                    .node_ips
                    .extend(flag.parse::<PerFamily<IpAddr>>()?.0),
                "data-dir" => options.data_dir = Some(flag.value()?.into()),
                "cri-socket" => options.cri_socket = Some(flag.value()?.into()),
                "pod-manifest-path" => options.pod_manifest_path = Some(flag.value()?.into()),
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
                "cluster-cidr" => options
                    .cluster_cidrs
                    .extend(flag.parse::<PerFamily<Cidr>>()?.0),
                "wireguard-port" => options.wireguard_port = Some(flag.parse()?),
                "allow-pods-to-kubelet" => options.allow_pods_to_kubelet = flag.switch()?,
                "mtu" => options.mtu = Some(flag.parse()?),
                "resolv-conf" => options.resolv_conf = Some(flag.value()?.into()),
                "fail-swap-on" => options.fail_swap_on = Some(flag.parse()?),
                "swap-behavior" => options.swap_behavior = Some(flag.parse()?),
                "protect-kernel-defaults" => options.protect_kernel_defaults = flag.switch()?,
                "log-level" => options.log_level = Some(flag.value()?),
                "logging-format" => options.logging_format = flag.parse()?,
                "cluster-dns" => options.cluster_dns = Some(flag.parse()?),
                "cluster-domain" => options.cluster_domain = Some(flag.value()?),
                "kubeconfig" => options.kubeconfig = Some(flag.value()?.into()),
                "network-kubeconfig" => {
                    options.network_kubeconfig = Some(flag.value()?.into());
                }
                "system-reserved" => node::reserved_flag(&mut options.system_reserved, flag)?,
                "kube-reserved" => node::reserved_flag(&mut options.kube_reserved, flag)?,
                name if NodeFlags::FLAGS.contains(&name) => {
                    node::node_flag(&mut options.node_flags, flag)?;
                }
                name if Policies::FLAGS.contains(&name) => {
                    node::resource_manager_flag(&mut options.resource_managers, flag)?;
                }
                name if Disabled::FLAGS.contains(&name) => options.disabled.take(flag)?,
                _ => return Err(flag.unknown()),
            }
            Ok(())
        })
    }
}

const NO_NETWORK_IDENTITY: &str = "--kubeconfig needs --network-kubeconfig: proxy and pod \
    network do not run under the node's identity, which may not read what they need; name \
    the kubeconfig of a user in the group system:node-networks, or join with --token-file \
    and the cluster issues one";

const ONE_IDENTITY: &str = "--kubeconfig and --network-kubeconfig name the same identity: a \
    node and its proxy and pod network are two users, so that what one of them may read the \
    other may not";

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// The user the cluster takes this client for, asked until the cluster answers.
async fn user_of(client: &dyn Client) -> String {
    let reviews = ResourceScope::all(GroupVersionResource::from_static(
        "authentication.k8s.io",
        "v1",
        "selfsubjectreviews",
    ));
    let body = Bytes::from_static(
        br#"{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}"#,
    );
    loop {
        match client
            .create(&reviews, body.clone(), &WriteOptions::default())
            .await
        {
            Ok(review) => {
                let review = review.decode::<serde_json::Value>().unwrap_or_default();
                let name = review.pointer("/status/userInfo/username");
                if let Some(name) = name.and_then(serde_json::Value::as_str) {
                    return name.to_owned();
                }
                warn!("the cluster did not say who this node is; asking again");
            }
            Err(error) => warn!(%error, "the cluster has not said who this node is yet"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Whether trying again can help: the cluster may not be up yet, or may not have decided.
fn is_transient(error: &JoinError) -> bool {
    match error {
        // The server answered and said no: the token has expired or was withdrawn, or
        // may not ask for this node's certificate. Asking again changes nothing.
        JoinError::Api(status) => !matches!(status.code, 401 | 403),
        JoinError::Unreachable { .. } | JoinError::Issued(_) => true,
        _ => false,
    }
}

/// What an operator does about a join that will not succeed by waiting.
fn advice(error: &JoinError) -> &'static str {
    match error {
        JoinError::Api(_) => {
            "the server refused the join token: it has expired or was withdrawn; make a new \
             one with `vibernetes token create` on a server and put it in --token-file. A node \
             that has joined before needs one too when its certificate is no longer accepted"
        }
        JoinError::Refused { .. } => {
            "the cluster refused this node's certificate request; see the \
             CertificateSigningRequest on the server"
        }
        JoinError::Pin { .. } => {
            "this is another cluster, or the hash is wrong; compare --ca-cert-hash, or the hash \
             in --token-file, with `vibernetes token ca-hash \
             --ca-file=<data-dir>/pki/server-ca.crt` on a server"
        }
        _ => "",
    }
}

/// What ends the start when a join does not succeed by waiting.
fn final_error(error: JoinError) -> Error {
    match &error {
        JoinError::TokenFile { .. }
        | JoinError::NoTrust
        | JoinError::NoServer
        | JoinError::NoCredentials(_) => exit::unusable(error),
        // The hash is this machine's, not the cluster's.
        JoinError::Pin { .. } => exit::unusable(format!("{error}: {}", advice(&error))),
        JoinError::Api(_) | JoinError::Refused { .. } => {
            exit::refused(format!("{error}: {}", advice(&error)))
        }
        _ => error.into(),
    }
}

/// What a join needs of the flags.
struct JoinSettings {
    servers: Vec<String>,
    node_ips: Vec<IpAddr>,
    token_file: Option<PathBuf>,
    pin: Option<CaPin>,
    ca_file: Option<PathBuf>,
}

impl JoinSettings {
    /// The token of `--token-file`, which has to be one for the node.
    fn token(&self, node_name: &str) -> Result<Option<JoinToken>, Error> {
        let Some(file) = &self.token_file else {
            return Ok(None);
        };
        let token = JoinToken::read(file).map_err(|error| format!("--token-file: {error}"))?;
        let nodes = token.nodes.as_ref();
        if let Some(names) = nodes.and_then(TokenNodes::names)
            && !names.iter().any(|name| name == node_name)
        {
            return Err(format!(
                "--token-file: the token is for node {}, and this machine is node {node_name}",
                names.join(", ")
            )
            .into());
        }
        Ok(Some(token))
    }
}

async fn join(settings: &JoinSettings, node_name: &str, dir: PathBuf) -> Result<Joined, Error> {
    if settings.servers.is_empty() {
        return Err(exit::unusable("--server is required"));
    }
    let servers = settings
        .servers
        .iter()
        .map(|url| Server::parse(url, None))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| exit::unusable(format!("--server: {error}")))?;
    let mut attempt = 0u32;
    loop {
        let token = match settings.token(node_name) {
            Ok(token) => token,
            Err(error) if is_joined(&dir, node_name) => {
                warn!(
                    %error,
                    "this node has joined and starts without a token; it needs one again should \
                     the cluster no longer take its certificate"
                );
                None
            }
            Err(error) => return Err(exit::unusable(error)),
        };
        let join = Join {
            servers: servers.clone(),
            node_name: node_name.to_owned(),
            node_ips: settings.node_ips.clone(),
            dir: dir.clone(),
            token,
            token_file: settings.token_file.clone(),
            pin: settings.pin.clone(),
            ca_file: settings.ca_file.clone(),
        };
        match join.run().await {
            Ok(joined) => return Ok(joined),
            Err(error) if is_transient(&error) => {
                attempt += 1;
                warn!(%error, "not joined yet");
                tokio::time::sleep(Duration::from_secs(u64::from(attempt.min(6)) * 5)).await;
            }
            Err(error) => return Err(final_error(error)),
        }
    }
}

/// How the node comes by its place in the cluster, beside running what it has.
type Joining = Pin<Box<dyn Future<Output = Result<(), Error>>>>;

async fn run(mut options: Options) -> Result<(), Error> {
    node::check_node_flags(&options.node_flags)?;
    if options.node_ips.is_empty() {
        let found = address::chosen(address::of_default_route(), "--node-ip")?;
        info!(address = %found, "this machine's address, from its default route");
        options.node_ips.push(found);
    }
    let is_ipv6: Vec<bool> = options.node_ips.iter().map(IpAddr::is_ipv6).collect();
    address::one_per_family(&is_ipv6, "--node-ip")?;
    let node_name = match &options.node_name {
        Some(name) => name.clone(),
        None => node::host_name()?,
    };
    let root_dir = match &options.data_dir {
        Some(dir) => dir.clone(),
        None => PathBuf::from(flags::DATA_DIR),
    };
    let root_dir = std::path::absolute(&root_dir)?;

    // The node runs on these from the start: its pods do not wait for the cluster.
    // Until the join has made the clients of the cluster, every call through them
    // fails as one to a cluster that cannot be reached.
    let client = Arc::new(Late::<HttpClient>::default());
    let lease_client = Arc::new(Late::<HttpClient>::default());
    let network_client = Arc::new(Late::<HttpClient>::default());
    let (serving, kubelet_serving) = tokio::sync::oneshot::channel::<node::KubeletServing>();
    let (has_joined, joined) = tokio::sync::oneshot::channel::<()>();
    let (identity_changed, identity) = tokio::sync::watch::channel(());
    let mut told_apart = None;
    let (joining, kubelet_serving): (Joining, _) = match &options.kubeconfig {
        Some(path) => {
            let network = options
                .network_kubeconfig
                .as_deref()
                .ok_or_else(|| exit::unusable(NO_NETWORK_IDENTITY))?;
            if same_file(path, network) {
                return Err(exit::unusable(ONE_IDENTITY));
            }
            let given = HttpClient::new(load_kubeconfig(path, None)?)?;
            let given_network = HttpClient::new(load_kubeconfig(network, None)?)?;
            info!(node = node_name, server = %given.server(), "node agent starting");
            told_apart = Some((given.clone(), given_network.clone()));
            lease_client.fill(given.on_another_connection());
            client.fill(given);
            network_client.fill(given_network);
            let _ = has_joined.send(());
            (Box::pin(std::future::pending()), None)
        }
        None if options.network_kubeconfig.is_some() => {
            return Err(exit::unusable(
                "--network-kubeconfig is for --kubeconfig: a node that joins gets its network \
                 identity from the cluster",
            ));
        }
        None => {
            info!(node = node_name, "node agent starting");
            let settings = JoinSettings {
                servers: options.servers.clone(),
                node_ips: options.node_ips.clone(),
                token_file: options.token_file.clone(),
                pin: options.pin.clone(),
                ca_file: options.ca_file.clone(),
            };
            let (client, network_client) = (client.clone(), network_client.clone());
            let lease_client = lease_client.clone();
            let (node_name, dir) = (node_name.clone(), root_dir.join("agent"));
            let joining = async move {
                let joined = join(&settings, &node_name, dir).await?;
                info!(server = %joined.client.server(), "joined the cluster");
                // The node's own API is served only now: to clients the cluster's
                // authority vouches for, and to nobody before it is known.
                let mut issued = joined.rotation.serving();
                let file = joined.rotation.serving_file();
                let _ = serving.send(node::KubeletServing {
                    certificate: file.clone(),
                    key: file,
                    client_trust: joined.rotation.client_trust(),
                    issued: Box::pin(async move {
                        let _ = issued.wait_for(Option::is_some).await;
                    }),
                });
                // The very clients of the join: the rotation renews their certificates.
                lease_client.fill(joined.client.on_another_connection());
                client.fill(joined.client);
                network_client.fill(joined.network_client);
                let _ = has_joined.send(());
                let mut certificates = joined.rotation.client_certificates();
                let following = async move {
                    while certificates.changed().await.is_ok() {
                        identity_changed.send_replace(());
                    }
                };
                tokio::join!(joined.rotation.run(), following);
                Ok(())
            };
            let served = async move {
                match kubelet_serving.await {
                    Ok(serving) => serving,
                    Err(_) => std::future::pending().await,
                }
            };
            let served: Pin<Box<dyn Future<Output = node::KubeletServing> + Send>> =
                Box::pin(served);
            (Box::pin(joining), Some(served))
        }
    };
    // Servers named by address are closed to this node's pods before the cluster lists them.
    let named_servers: Vec<Server> = options
        .servers
        .iter()
        .filter_map(|url| Server::parse(url, None).ok())
        .collect();
    let api_servers: Vec<IpAddr> = named_servers
        .iter()
        .filter_map(|server| server.host().parse().ok())
        .collect();
    // Every server of a cluster serves the API at the same port.
    let api_port = named_servers.first().map_or(6443, Server::port);

    let mut cluster_cidrs = options.cluster_cidrs;
    if cluster_cidrs.is_empty() {
        cluster_cidrs.push(node::DEFAULT_CLUSTER_CIDR.parse()?);
    }
    // Who the cluster takes the two for is known once it answers; the node does not wait
    // for that to run its pods.
    let one_identity = async move {
        let same = match &told_apart {
            Some((client, network_client)) => {
                user_of(client).await == user_of(network_client).await
            }
            None => false,
        };
        if !same {
            std::future::pending::<()>().await;
        }
    };
    let disabled = options.disabled;
    let compared = (client.clone(), node_name.clone(), cluster_cidrs.clone());
    let mismatch = cluster_settings::mismatch(disabled);
    let expected = mismatch.subscribe();
    let comparing = async move {
        let (client, node_name, cluster_cidrs) = compared;
        let own = &cluster_cidrs;
        cluster_settings::compare(&*client, &node_name, own, disabled, &mismatch).await;
    };
    let node = node::run(
        client,
        lease_client,
        network_client,
        node::Options {
            node_name,
            node_ips: options.node_ips,
            state_dir: root_dir,
            cri_socket: options
                .cri_socket
                .unwrap_or_else(|| PathBuf::from(node::DEFAULT_CRI_SOCKET)),
            cluster_cidrs,
            disabled,
            mismatch: expected,
            wireguard_port: options.wireguard_port,
            cluster_port: None,
            api_port,
            api_servers,
            pods_reach_kubelet: options.allow_pods_to_kubelet,
            mtu: options.mtu,
            fail_swap_on: options.fail_swap_on.unwrap_or(false),
            swap_behavior: options.swap_behavior.unwrap_or_default(),
            protect_kernel_defaults: options.protect_kernel_defaults,
            resolv_conf: options.resolv_conf,
            stop: Box::pin(node::terminated()),
            may_leave: Box::pin(std::future::ready(())),
            joined: Box::pin(async move {
                let _ = joined.await;
            }),
            identity: Some(identity),
            cluster_dns: options.cluster_dns.map(|dns| cluster_dns::Settings {
                address: dns.0,
                domain: options
                    .cluster_domain
                    .unwrap_or_else(|| "cluster.local".to_owned()),
            }),
            kubelet_serving,
            pod_manifest_path: options.pod_manifest_path,
            on_ready: Some(Box::new(crate::notify::ready)),
            image_credential_provider_config: options.image_credential_provider_config,
            image_credential_provider_bin_dir: options.image_credential_provider_bin_dir,
            enable_system_log_handler: options.enable_system_log_handler,
            kubelet_token_auth: options.kubelet_token_auth,
            kubelet_healthz_port: options.kubelet_healthz_port,
            proxy_healthz: options.proxy_healthz,
            reserved_host_ports: options.reserved_host_ports,
            serialize_image_pulls: options.serialize_image_pulls,
            max_parallel_image_pulls: options.max_parallel_image_pulls,
            resource_managers: options.resource_managers,
            system_reserved: options.system_reserved,
            kube_reserved: options.kube_reserved,
            flags: options.node_flags,
        },
    );
    tokio::select! {
        ended = node => {
            info!("shutting down");
            ended
        }
        joined = joining => joined,
        () = one_identity => Err(exit::unusable(ONE_IDENTITY)),
        () = comparing => Ok(()),
    }
}

pub fn usage() -> String {
    format!("{USAGE}\n{}\n{PLACEMENT}", pod_network::USAGE)
}

pub fn main(args: impl Iterator<Item = String>) -> Result<(), Error> {
    let options = Options::parse(args)?;
    logging::init(options.log_level.as_deref(), options.logging_format)?;
    vibernetes::panics::install();
    v8s_proxy::open_files::raise(node::OPEN_FILES);
    v8s_heap::keep_small()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    children::run(runtime, run(options))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use v8s_api::client::ListOptions;
    use v8s_apiserver::authn::{
        AgentToken, AgentTokens, BearerToken, Chain, JoinAttempts, OpenIdMetadata, X509,
    };
    use v8s_apiserver::discovery::Discovery;
    use v8s_apiserver::handlers::{Api, Encodings};
    use v8s_apiserver::health::HealthChecks;
    use v8s_apiserver::inprocess::InProcess;
    use v8s_apiserver::limits::RequestLimits;
    use v8s_apiserver::openapi::OpenApi;
    use v8s_apiserver::pki::{Pki, PkiConfig, write_private};
    use v8s_apiserver::registry::Registry;
    use v8s_apiserver::serve::{Limits, serve};
    use v8s_apiserver::tls::Tls;
    use v8s_apiserver::zpages::Process;

    use super::*;

    fn parse(args: &[&str]) -> Result<Options, FlagError> {
        Options::parse(args.iter().map(ToString::to_string))
    }

    #[test]
    fn the_flags_of_the_cluster_harness_are_understood() {
        let options = parse(&[
            "--server=https://server:6443",
            "--node-ip=192.168.1.2",
            "--node-ip=fd00::2",
            "--token-file=/t",
        ])
        .unwrap();
        assert_eq!(options.servers, ["https://server:6443"]);
        assert_eq!(options.node_ips.len(), 2);
        let listed = parse(&[
            "--node-ip=192.168.1.2,fd00::2",
            "--cluster-cidr=10.42.0.0/16,fd00:42::/48",
        ])
        .unwrap();
        assert_eq!(listed.node_ips, options.node_ips);
        assert_eq!(listed.cluster_cidrs.len(), 2);
        assert_eq!(options.token_file, Some(PathBuf::from("/t")));
        assert!(options.pin.is_none() && options.ca_file.is_none());
        let shaped = parse(&["--node-label", "disk=ssd", "--max-pods=200"]).unwrap();
        assert_ne!(shaped.node_flags, NodeFlags::default());
        let open = parse(&["--proxy-healthz-bind-address", "0.0.0.0"]).unwrap();
        assert_eq!(open.proxy_healthz, Some("0.0.0.0:10256".parse().unwrap()));
        assert!(parse(&["--node-label=node-role.kubernetes.io/x="]).is_err());
        assert!(open.reserved_host_ports.is_empty());
        let reserved = parse(&["--reserved-host-ports=22,53"]).unwrap();
        assert_eq!(reserved.reserved_host_ports, [22, 53]);
    }

    #[test]
    fn a_join_that_waiting_does_not_help_ends_and_says_what_to_do() {
        let server = "192.0.2.1:6443".to_owned();
        let silent = JoinError::Unreachable {
            server: server.clone(),
            reason: "timed out".to_owned(),
        };
        assert!(is_transient(&silent));
        let another = JoinError::Pin { server };
        assert!(!is_transient(&another));
        let ended = final_error(another);
        assert_eq!(exit::code(&ended), 2);
        let said = ended.to_string();
        assert!(said.contains("192.0.2.1:6443"), "{said}");
        assert!(said.contains("vibernetes token ca-hash"), "{said}");
        assert!(!is_transient(&JoinError::NoTrust));
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const TOKEN: &str = "abcdef.q7x2m9k4w8r5t1zp";

    fn pki(dir: &Path) -> Pki {
        Pki::load_or_create(
            PkiConfig {
                dir: dir.join("pki"),
                key_type: v8s_crypto::alg::KeyType::DEFAULT,
                cluster_domain: "cluster.local".into(),
                service_ip: "10.43.0.1".parse().unwrap(),
                dns_names: vec!["localhost".into()],
                ip_addresses: Vec::new(),
            },
            std::time::SystemTime::now(),
        )
        .unwrap()
    }

    /// Serves the API with its default policy, and no control loops, to machines that come
    /// with one of `tokens`; what a machine is to join it with.
    async fn serving(dir: &Path, registry: &Registry, tokens: AgentTokens) -> JoinSettings {
        let now = std::time::SystemTime::now();
        let pki = pki(dir);
        let tls = Tls::new(
            &pki.issue_serving(now).unwrap(),
            pki.server_ca().trust(),
            pki.client_ca().trust(),
            pki.front_proxy_ca().trust(),
            &v8s_crypto::cert::TrustBundle::new([]).unwrap(),
        )
        .unwrap();
        registry.bootstrap().await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let issuer = "https://kubernetes.default.svc.cluster.local";
        let keys = format!("https://{address}/openid/v1/jwks");
        let api = Arc::new(Api {
            registry: registry.clone(),
            authenticator: Chain::new(vec![
                Box::new(X509::new(registry.clone())),
                Box::new(BearerToken::new(vec![Box::new(tokens)])),
            ]),
            join_attempts: JoinAttempts::default(),
            authorizer: Box::new(registry.authorizer()),
            audit: None,
            discovery: Discovery::builtin(&address.to_string()),
            openapi: OpenApi::new(),
            health: HealthChecks::default(),
            openid: OpenIdMetadata::new(issuer, &keys, &pki.service_account_keys()).unwrap(),
            aggregator: None,
            encodings: Encodings::default(),
            streaming: None,
            metrics: None,
            resource_metrics: None,
            process: Process {
                started: now,
                flags: BTreeMap::new(),
            },
            limits: RequestLimits::default(),
        });
        tokio::spawn(async move {
            let never = std::future::pending();
            serve(listener, Arc::new(tls), Limits::default(), api, never).await
        });
        let token_file = dir.join("token");
        write_private(&token_file, TOKEN.as_bytes()).unwrap();
        JoinSettings {
            servers: vec![format!("https://localhost:{}", address.port())],
            node_ips: vec!["192.0.2.7".parse().unwrap()],
            token_file: Some(token_file),
            pin: None,
            ca_file: Some(dir.join("pki/server-ca.crt")),
        }
    }

    /// Denies every request for a certificate, as the approver does one for a name another
    /// machine has.
    async fn deny(registry: Registry) {
        let admin = InProcess::new(registry, "system:test");
        let requests = ResourceScope::all(GroupVersionResource::new(
            "certificates.k8s.io",
            "v1",
            "certificatesigningrequests",
        ));
        loop {
            let all = admin.list(&requests, &ListOptions::default()).await;
            for asked in all.unwrap().items {
                let mut request: serde_json::Value = serde_json::from_slice(&asked.bytes).unwrap();
                if request["status"]["conditions"].is_array() {
                    continue;
                }
                request["status"] = serde_json::json!({"conditions": [{
                    "type": "Denied", "status": "True", "reason": "NodeKeyMismatch",
                    "message": "another machine has joined as node \"n1\"",
                }]});
                let target = requests.object(&*asked.meta.name).subresource("approval");
                let body = Bytes::from(request.to_string());
                let denied = admin.update(&target, body, &WriteOptions::default()).await;
                denied.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn an_agent_the_cluster_turns_away_ends_with_a_code_of_its_own() {
        let dir = std::env::temp_dir().join(format!("v8s-turned-away-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scratch = Scratch(dir);
        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        let tokens = AgentTokens::default();
        let settings = serving(&scratch.0, &registry, tokens.clone()).await;
        let turned_away = async || {
            let joining = join(&settings, "n1", scratch.0.join("agent"));
            let joined = tokio::time::timeout(Duration::from_secs(60), joining).await;
            joined.unwrap().err().unwrap()
        };

        let unknown_token = turned_away().await;
        assert_eq!(exit::code(&unknown_token), 3, "{unknown_token}");
        let said = unknown_token.to_string();
        assert!(said.contains("the server refused the join token"), "{said}");

        let (id, secret) = TOKEN.split_once('.').unwrap();
        let accepted = AgentToken {
            id,
            secret,
            nodes: None,
        };
        tokens.accept(&[accepted], None);
        let denying = tokio::spawn(deny(registry));
        let denied = turned_away().await;
        assert_eq!(exit::code(&denied), 3, "{denied}");
        let said = denied.to_string();
        assert!(
            said.contains("another machine has joined as node \"n1\""),
            "{said}"
        );
        assert!(!scratch.0.join("agent/client.pem").exists());
        denying.abort();
    }

    #[tokio::test]
    async fn a_node_that_has_joined_starts_without_its_token() {
        let dir = std::env::temp_dir().join(format!("v8s-no-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let scratch = Scratch(dir);
        let agent = scratch.0.join("agent");
        let pki = pki(&scratch.0);
        let token = scratch.0.join("token");
        // Nobody answers there: the node starts from what it has.
        let settings = JoinSettings {
            servers: vec!["https://127.0.0.1:1".into()],
            node_ips: vec!["192.0.2.7".parse().unwrap()],
            token_file: Some(token.clone()),
            pin: None,
            ca_file: Some(scratch.0.join("pki/server-ca.crt")),
        };
        let start = async || {
            let joining = join(&settings, "n1", agent.clone());
            tokio::time::timeout(Duration::from_secs(60), joining).await
        };
        let without = start().await.unwrap().err().unwrap();
        assert_eq!(exit::code(&without), 2, "{without}");

        std::fs::create_dir(&agent).unwrap();
        let owner_only = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(&agent, owner_only).unwrap();
        let lifetime = Duration::from_secs(3600);
        for (user, group, file) in [
            ("system:node:n1", "system:nodes", "client.pem"),
            (
                "system:node-network:n1",
                "system:node-networks",
                "network.pem",
            ),
        ] {
            let spec = v8s_crypto::cert::LeafSpec {
                common_name: user,
                organization: Some(group),
                usage: v8s_crypto::cert::Usage::Client,
                dns_names: &[],
                ip_addresses: &[],
            };
            let key_type = v8s_crypto::alg::KeyType::DEFAULT;
            let now = std::time::SystemTime::now();
            let issued = pki
                .client_ca()
                .issue_with_key(&spec, key_type, lifetime, now);
            let issued = issued.unwrap();
            let pem = issued.private_key_pem() + &issued.certificate_pem();
            write_private(&agent.join(file), pem.as_bytes()).unwrap();
        }
        let authorities = pki.client_ca().trust_pem();
        write_private(&agent.join("client-ca.crt"), authorities.as_bytes()).unwrap();
        assert!(start().await.unwrap().is_ok(), "without a file");
        for useless in ["", "no token", "abcdef.q7x2m9k4w8r5t1zp node=n2"] {
            write_private(&token, useless.as_bytes()).unwrap();
            assert!(start().await.unwrap().is_ok(), "{useless:?}");
        }
        // One that has not joined says what is wrong with it.
        std::fs::remove_dir_all(&agent).unwrap();
        let another = start().await.unwrap().err().unwrap();
        assert_eq!(exit::code(&another), 2);
        assert!(another.to_string().contains("is for node n2"), "{another}");
    }

    #[tokio::test]
    async fn a_kubeconfig_alone_does_not_start_the_node() {
        let flags = [
            "--node-ip=192.0.2.1",
            "--node-name=n1",
            "--data-dir=/nonexistent",
        ];
        let with = |extra: &[&str]| parse(&[&flags[..], extra].concat()).unwrap();
        let error = run(with(&["--kubeconfig=/nonexistent/node"]))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("--kubeconfig needs --network-kubeconfig")
        );
        let error = run(with(&["--network-kubeconfig=/nonexistent/network"]))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("--network-kubeconfig is for --kubeconfig")
        );
        let error = run(with(&[
            "--kubeconfig=/nonexistent/one",
            "--network-kubeconfig=/nonexistent/one",
        ]))
        .await
        .unwrap_err();
        assert!(error.to_string().contains("name the same identity"));
    }

    #[test]
    fn a_hash_must_be_a_hash_and_nothing_skips_verification() {
        let hash = format!("--ca-cert-hash=sha384:{}", "0a".repeat(48));
        assert!(parse(&[&hash]).unwrap().pin.is_some());
        assert!(parse(&["--ca-cert-hash=sha384:00"]).is_err());
        for flag in [
            "--insecure-skip-tls-verify",
            "--insecure",
            "--discovery-token-unsafe-skip-ca-verification",
        ] {
            assert_eq!(
                parse(&[flag]).unwrap_err(),
                FlagError::Unknown(flag[2..].to_owned())
            );
        }
    }
}
