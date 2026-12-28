//! Connections of the API server into the cluster: dialing an address, resolving a
//! Service to one of its endpoints, and speaking HTTP over TLS to it. Aggregation,
//! webhooks and the proxy subresources all leave the server through here.

pub mod callout;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::header::{CONNECTION, HOST, HeaderName, TE, TRANSFER_ENCODING, UPGRADE};
use http::uri::{Authority, Scheme};
use http::{HeaderMap, Request, Response, Uri, Version};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use v8s_api::cidr::Cidr;
use v8s_api::client::BoxFuture;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::key::PrivateKey;
use v8s_crypto::tls::{
    TlsError, callee_client_config, insecure_client_config_without_server_verification,
};

use crate::pki::Identity;
use crate::registry::{ListOptions, Registry};
use crate::serve::Body;

/// A byte stream to an address in the cluster, before TLS.
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

/// Connects the server to addresses in the cluster: node addresses and pod addresses.
/// Where the server is not on the pod network, an implementation routes through
/// something that is. Whatever is confidential is protected above this, so a dialer
/// is trusted with reachability only.
pub trait Dialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Box<dyn Connection>>>;
}

/// Connects from this machine's own network.
#[derive(Debug, Clone, Copy, Default)]
pub struct Direct;

impl Dialer for Direct {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Box<dyn Connection>>> {
        Box::pin(async move {
            let stream = TcpStream::connect((host, port)).await?;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Connection>)
        })
    }
}

/// How long connecting to an endpoint, TLS handshake included, may take.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2 connections one [`Client`] keeps open, one per endpoint address.
pub const MAX_POOLED_CONNECTIONS: usize = 8;

static SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
static ENDPOINT_SLICES: GroupVersionResource =
    GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices");

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResolveError {
    #[error("service {name:?} not found")]
    ServiceNotFound { namespace: String, name: String },
    #[error("unsupported service type {0:?}")]
    UnsupportedType(String),
    #[error("no service port {port} found for service {name:?}")]
    NoServicePort { name: String, port: u16 },
    #[error("no endpoints available for service {name:?}")]
    NoEndpointSlices { name: String },
    #[error("no endpoints available for service {name:?}")]
    NoReadyEndpoint { name: String, port_name: String },
    /// The name an ExternalName Service stands for leads nowhere, or where the server
    /// does not go.
    #[error("{0}")]
    ExternalName(String),
    #[error("{0}")]
    Lookup(String),
}

/// Where a request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub addr: SocketAddr,
    /// The host and port the request is addressed to.
    pub authority: String,
}

impl From<SocketAddr> for Destination {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr,
            authority: addr.to_string(),
        }
    }
}

/// Picks where a call to a Service port goes.
pub trait ServiceResolver: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Destination, ResolveError>>;
}

/// Resolves through the Service and its EndpointSlices to a ready endpoint chosen at
/// random, so that calls work without a service proxy on the server's host. An
/// ExternalName Service resolves to an address of the name it stands for.
pub struct EndpointResolver {
    registry: Arc<Registry>,
}

impl EndpointResolver {
    #[must_use]
    pub fn new(registry: Arc<Registry>) -> Self {
        Self { registry }
    }

    fn service(&self, namespace: &str, name: &str) -> Result<Value, ResolveError> {
        let target = ResourceScope::namespaced(SERVICES.clone(), namespace).object(name);
        let service = self.registry.get(&target).map_err(|status| {
            if status.code == 404 {
                ResolveError::ServiceNotFound {
                    namespace: namespace.to_owned(),
                    name: name.to_owned(),
                }
            } else {
                ResolveError::Lookup(status.message)
            }
        })?;
        serde_json::from_slice(&service).map_err(|e| ResolveError::Lookup(e.to_string()))
    }

    fn endpoint(
        &self,
        service: &Value,
        namespace: &str,
        name: &str,
        port: u16,
    ) -> Result<SocketAddr, ResolveError> {
        let options = ListOptions {
            label_selector: Some(format!("kubernetes.io/service-name={name}")),
            ..ListOptions::default()
        };
        let scope = ResourceScope::namespaced(ENDPOINT_SLICES.clone(), namespace);
        let slices = self
            .registry
            .list(&scope, &options)
            .map_err(|status| ResolveError::Lookup(status.message))?;
        let slices: Vec<Value> = slices
            .items
            .iter()
            .filter_map(|bytes| serde_json::from_slice(bytes).ok())
            .collect();
        pick_endpoint(
            name,
            service,
            &slices,
            ServicePort::Number(port),
            random_index,
            |_| true,
        )
    }
}

impl ServiceResolver for EndpointResolver {
    fn resolve<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Destination, ResolveError>> {
        Box::pin(async move {
            let service = self.service(namespace, name)?;
            if service["spec"]["type"] == "ExternalName" {
                let host = service["spec"]["externalName"].as_str().unwrap_or_default();
                return Ok(Destination {
                    addr: external_address(host, port).await?,
                    authority: format!("{host}:{port}"),
                });
            }
            self.endpoint(&service, namespace, name, port)
                .map(Destination::from)
        })
    }
}

/// An address of the name an ExternalName Service stands for. Whoever may write Services
/// chooses the name, so it must not lead to this machine or a link-local address; the
/// address that was checked is the one dialled.
async fn external_address(host: &str, port: u16) -> Result<SocketAddr, ResolveError> {
    let failed = |problem: &str| ResolveError::ExternalName(format!("lookup {host}: {problem}"));
    let lookup = timeout(DIAL_TIMEOUT, tokio::net::lookup_host((host, port)));
    let addresses: Vec<SocketAddr> = match lookup.await {
        Ok(Ok(addresses)) => addresses.collect(),
        Ok(Err(error)) => return Err(failed(&error.to_string())),
        Err(_) => return Err(failed("i/o timeout")),
    };
    let Some(first) = addresses.first() else {
        return Err(failed("no such host"));
    };
    if !addresses.iter().all(|to| is_global_unicast(to.ip())) {
        return Err(failed("address not allowed"));
    }
    Ok(*first)
}

/// Whether traffic may be sent to `ip` on a client's word: not to this machine, not to
/// a link-local or a group address.
pub(crate) fn is_global_unicast(ip: IpAddr) -> bool {
    // An IPv4 address written as IPv6 is the IPv4 address.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
                || ip.is_broadcast())
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local())
        }
    }
}

fn random_index(len: usize) -> usize {
    let mut bytes = [0u8; 8];
    if len == 0 || v8s_crypto::random::fill(&mut bytes).is_err() {
        return 0;
    }
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    usize::try_from(u64::from_le_bytes(bytes) % len).unwrap_or(0)
}

/// How a caller names the port of a Service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePort<'a> {
    /// A port number of the Service, looked up in its `spec.ports`.
    Number(u16),
    /// The name the port has in the Service and in its EndpointSlices.
    Name(&'a str),
}

/// The endpoint a call to `port` of `service` goes to: slices of the Service's first IP
/// family first, in each the first ready endpoint that `accept` takes, counted from
/// `offset(len)`. `service` may be null when the port is given by name.
pub fn pick_endpoint(
    name: &str,
    service: &Value,
    slices: &[Value],
    port: ServicePort<'_>,
    offset: impl Fn(usize) -> usize,
    accept: impl Fn(&Value) -> bool,
) -> Result<SocketAddr, ResolveError> {
    let spec = &service["spec"];
    let kind = spec["type"].as_str().unwrap_or("ClusterIP");
    if !["ClusterIP", "LoadBalancer", "NodePort"].contains(&kind) {
        return Err(ResolveError::UnsupportedType(kind.to_owned()));
    }
    let port_name = match port {
        ServicePort::Name(port_name) => port_name,
        ServicePort::Number(port) => spec["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["port"].as_u64() == Some(u64::from(port)))
            .map(|p| p["name"].as_str().unwrap_or_default())
            .ok_or_else(|| ResolveError::NoServicePort {
                name: name.to_owned(),
                port,
            })?,
    };
    if slices.is_empty() {
        return Err(ResolveError::NoEndpointSlices {
            name: name.to_owned(),
        });
    }
    let v6 = spec["clusterIP"]
        .as_str()
        .is_some_and(|ip| ip.contains(':'));
    let preferred = spec["ipFamilies"][0]
        .as_str()
        .unwrap_or(if v6 { "IPv6" } else { "IPv4" });
    let ordered = slices
        .iter()
        .filter(|s| s["addressType"] == preferred)
        .chain(slices.iter().filter(|s| s["addressType"] != preferred));
    for slice in ordered {
        let targets = slice["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["name"].as_str().unwrap_or_default() == port_name)
            .filter_map(|p| u16::try_from(p["port"].as_u64()?).ok());
        let Some(endpoints) = slice["endpoints"].as_array().filter(|e| !e.is_empty()) else {
            continue;
        };
        for target in targets {
            let start = offset(endpoints.len());
            let address = (0..endpoints.len())
                .map(|i| &endpoints[(i + start) % endpoints.len()])
                .filter(|e| e["conditions"]["ready"].as_bool() != Some(false) && accept(e))
                .find_map(|e| e["addresses"][0].as_str()?.parse::<IpAddr>().ok());
            if let Some(address) = address {
                return Ok(SocketAddr::new(address, target));
            }
        }
    }
    Err(ResolveError::NoReadyEndpoint {
        name: name.to_owned(),
        port_name: port_name.to_owned(),
    })
}

/// Resolves the host of a URL target, for callees outside the cluster's Services.
pub async fn lookup_host(host: &str, port: u16) -> Result<SocketAddr, ResolveError> {
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| ResolveError::Lookup(format!("lookup {host}: {e}")))?
        .next()
        .ok_or_else(|| ResolveError::Lookup(format!("lookup {host}: no such host")))
}

/// Where requests may go whose target the configuration does not name itself: not to this
/// machine, not to link-local addresses and not into the cluster.
#[derive(Debug, Clone, Default)]
pub struct Outside {
    internal: Vec<Cidr>,
    /// Hosts the configuration names after all.
    allowed: Vec<String>,
}

impl Outside {
    /// `internal` are the networks of the cluster.
    #[must_use]
    pub fn new(internal: Vec<Cidr>) -> Self {
        Self {
            internal,
            allowed: Vec::new(),
        }
    }

    /// Lets requests also go to `hosts`, wherever they are.
    #[must_use]
    pub(crate) fn allowing(mut self, hosts: impl IntoIterator<Item = String>) -> Self {
        self.allowed.extend(hosts);
        self
    }

    fn permits(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        is_global_unicast(address) && !self.internal.iter().any(|net| net.contains(address))
    }

    /// As [`lookup_host`]; a host with any address that is not permitted is refused. The
    /// address returned is the one checked.
    pub(crate) async fn lookup(&self, host: &str, port: u16) -> Result<SocketAddr, ResolveError> {
        if self
            .allowed
            .iter()
            .any(|one| one.eq_ignore_ascii_case(host))
        {
            return lookup_host(host, port).await;
        }
        let failed = |problem: &str| ResolveError::Lookup(format!("lookup {host}: {problem}"));
        let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| failed(&e.to_string()))?
            .collect();
        if !addresses.iter().all(|to| self.permits(to.ip())) {
            return Err(failed("address not allowed"));
        }
        addresses
            .first()
            .copied()
            .ok_or_else(|| failed("no such host"))
    }
}

#[derive(Debug, Error)]
pub enum EgressError {
    #[error("unable to load root certificates: CA bundle is not valid PEM")]
    CaBundle,
    #[error("invalid server name {0:?}")]
    ServerName(String),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("dial tcp {addr}: {source}")]
    Dial { addr: SocketAddr, source: io::Error },
    #[error("dial tcp {0}: i/o timeout")]
    DialTimeout(SocketAddr),
    #[error("tls: {0}")]
    Handshake(io::Error),
    #[error(transparent)]
    Http(#[from] hyper::Error),
}

/// How the certificate of the callee is checked.
#[derive(Debug, Clone)]
pub enum ServerTrust {
    /// By an authority of the bundle, or as a certificate that is itself in the bundle.
    Bundle(TrustBundle),
    /// Not at all. Only for API fields that ask for it.
    Unverified,
}

impl ServerTrust {
    /// The authorities of a PEM bundle. An empty bundle trusts nothing.
    pub fn from_pem(pem: &[u8]) -> Result<Self, EgressError> {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| EgressError::CaBundle)?;
        TrustBundle::new(certificates)
            .map(Self::Bundle)
            .map_err(|_| EgressError::CaBundle)
    }
}

/// An HTTPS client for the endpoints of one callee: one trust decision, one server name,
/// optionally one client certificate. TLS 1.3 only.
pub struct Client {
    negotiating: Arc<ClientConfig>,
    http1_only: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    authority: Option<String>,
    dialer: Arc<dyn Dialer>,
    pooled: Mutex<HashMap<SocketAddr, http2::SendRequest<Body>>>,
}

impl Client {
    pub fn new(
        trust: &ServerTrust,
        identity: Option<&Identity>,
        server_name: &str,
    ) -> Result<Self, EgressError> {
        let identity = identity.map(|i| (vec![i.certificate.clone()], &i.private_key));
        Self::presenting(trust, identity, server_name)
    }

    /// As [`Client::new`], with the intermediate certificates of the identity's chain.
    pub fn presenting(
        trust: &ServerTrust,
        identity: Option<(Vec<CertificateDer<'static>>, &PrivateKey)>,
        server_name: &str,
    ) -> Result<Self, EgressError> {
        let config = match trust {
            ServerTrust::Bundle(bundle) => callee_client_config(bundle, identity)?,
            ServerTrust::Unverified => {
                insecure_client_config_without_server_verification(identity)?
            }
        };
        Self::with_config(config, server_name)
    }

    /// A client with a TLS configuration of its own; it decides what is trusted.
    pub fn with_config(mut config: ClientConfig, server_name: &str) -> Result<Self, EgressError> {
        let mut http1_only = config.clone();
        http1_only.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| EgressError::ServerName(server_name.to_owned()))?;
        Ok(Self {
            negotiating: Arc::new(config),
            http1_only: Arc::new(http1_only),
            server_name,
            authority: None,
            dialer: Arc::new(Direct),
            pooled: Mutex::new(HashMap::new()),
        })
    }

    /// Connects through `dialer` instead of this machine's own network.
    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    /// Addresses every request to `authority`, wherever it is sent.
    #[must_use]
    pub fn with_authority(mut self, authority: String) -> Self {
        self.authority = Some(authority);
        self
    }

    fn address(&self, request: &mut Request<Body>, authority: &str, version: Version) {
        address(
            request,
            self.authority.as_deref().unwrap_or(authority),
            version,
        );
    }

    async fn dial(
        &self,
        addr: SocketAddr,
        config: &Arc<ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<Box<dyn Connection>>, EgressError> {
        let connect = async {
            let tcp = self
                .dialer
                .dial(&addr.ip().to_string(), addr.port())
                .await
                .map_err(|source| EgressError::Dial { addr, source })?;
            TlsConnector::from(config.clone())
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(EgressError::Handshake)
        };
        timeout(DIAL_TIMEOUT, connect)
            .await
            .map_err(|_| EgressError::DialTimeout(addr))?
    }

    fn pooled(&self, addr: SocketAddr) -> Option<http2::SendRequest<Body>> {
        let mut pooled = self.pooled.lock().unwrap_or_else(PoisonError::into_inner);
        pooled.retain(|_, sender| !sender.is_closed());
        pooled.get(&addr).cloned()
    }

    fn pool(&self, addr: SocketAddr, sender: http2::SendRequest<Body>) {
        let mut pooled = self.pooled.lock().unwrap_or_else(PoisonError::into_inner);
        if pooled.len() >= MAX_POOLED_CONNECTIONS
            && let Some(evicted) = pooled.keys().next().copied()
        {
            pooled.remove(&evicted);
        }
        pooled.insert(addr, sender);
    }

    /// Uses none of the connections kept so far for further requests.
    pub fn disconnect(&self) {
        self.pooled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Sends a request and returns once the response head arrived; both bodies
    /// stream. HTTP/2 connections are reused, an HTTP/1.1 connection serves one request.
    pub async fn send(
        &self,
        to: impl Into<Destination>,
        mut request: Request<Body>,
    ) -> Result<Response<Incoming>, EgressError> {
        let Destination { addr, authority } = to.into();
        strip_hop_by_hop(request.headers_mut());
        if let Some(mut sender) = self.pooled(addr) {
            self.address(&mut request, &authority, Version::HTTP_2);
            return Ok(sender.send_request(request).await?);
        }
        let stream = self.dial(addr, &self.negotiating).await?;
        if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (mut sender, connection) =
                http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            self.pool(addr, sender.clone());
            self.address(&mut request, &authority, Version::HTTP_2);
            Ok(sender.send_request(request).await?)
        } else {
            let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            self.address(&mut request, &authority, Version::HTTP_11);
            Ok(sender.send_request(request).await?)
        }
    }

    /// Sends an HTTP/1.1 `Upgrade` request on a connection of its own, which the caller
    /// takes over with `hyper::upgrade::on` if the answer is `101`.
    pub async fn send_upgrade(
        &self,
        to: impl Into<Destination>,
        mut request: Request<Body>,
    ) -> Result<Response<Incoming>, EgressError> {
        let Destination { addr, authority } = to.into();
        let stream = self.dial(addr, &self.http1_only).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection.with_upgrades());
        self.address(&mut request, &authority, Version::HTTP_11);
        Ok(sender.send_request(request).await?)
    }
}

fn address(request: &mut Request<Body>, authority: &str, version: Version) {
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    *request.version_mut() = version;
    request.headers_mut().remove(HOST);
    if version == Version::HTTP_2 {
        let uri = Authority::try_from(authority).ok().and_then(|a| {
            Uri::builder()
                .scheme(Scheme::HTTPS)
                .authority(a)
                .path_and_query(path.as_str())
                .build()
                .ok()
        });
        if let Some(uri) = uri {
            *request.uri_mut() = uri;
        }
    } else {
        if let Ok(uri) = Uri::try_from(path) {
            *request.uri_mut() = uri;
        }
        if let Ok(host) = authority.try_into() {
            request.headers_mut().insert(HOST, host);
        }
    }
}

/// Removes the headers that describe one connection rather than the message.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [CONNECTION, TE, TRANSFER_ENCODING, UPGRADE] {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn service() -> Value {
        json!({"spec": {"ipFamilies": ["IPv4"], "ports": [
            {"name": "https", "port": 443, "targetPort": 8443},
            {"port": 80},
        ]}})
    }

    fn pick(
        service: &Value,
        slices: &[Value],
        port: u16,
        offset: usize,
    ) -> Result<SocketAddr, ResolveError> {
        let port = ServicePort::Number(port);
        pick_endpoint("api", service, slices, port, |_| offset, |_| true)
    }

    #[tokio::test]
    async fn outside_is_neither_here_nor_in_the_cluster() {
        let internal: [Cidr; 2] = ["10.43.0.0/16", "fd00:43::/112"].map(|net| net.parse().unwrap());
        let outside = Outside::new(internal.to_vec());
        for inside in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "fe80::1",
            "10.43.0.1",
            "::ffff:10.43.0.1",
            "fd00:43::1",
        ] {
            assert!(outside.lookup(inside, 443).await.is_err(), "{inside}");
            let allowing = outside.clone().allowing([inside.to_owned()]);
            assert!(allowing.lookup(inside, 443).await.is_ok(), "{inside}");
        }
        for address in ["192.0.2.1", "10.44.0.1", "2001:db8::1"] {
            assert!(outside.lookup(address, 443).await.is_ok(), "{address}");
        }
    }

    #[test]
    fn a_named_port_needs_no_service_and_endpoints_can_be_refused() {
        let slices = [slice(
            "IPv4",
            "https",
            &json!([{"addresses": ["10.0.0.1"]}, {"addresses": ["10.0.0.2"]}]),
        )];
        let pick = |accept: &dyn Fn(&Value) -> bool| {
            let port = ServicePort::Name("https");
            pick_endpoint("api", &Value::Null, &slices, port, |_| 0, accept)
        };
        assert_eq!(pick(&|_| true).unwrap(), "10.0.0.1:8443".parse().unwrap());
        let second = pick(&|e| e["addresses"][0] == "10.0.0.2").unwrap();
        assert_eq!(second, "10.0.0.2:8443".parse().unwrap());
        assert!(pick(&|_| false).is_err());
    }

    fn slice(family: &str, port_name: &str, endpoints: &Value) -> Value {
        json!({"addressType": family, "ports": [{"name": port_name, "port": 8443}],
            "endpoints": endpoints})
    }

    #[test]
    fn a_service_port_maps_to_a_ready_endpoint_of_the_preferred_family() {
        let slices = [
            slice("IPv6", "https", &json!([{"addresses": ["fd00::1"]}])),
            slice(
                "IPv4",
                "https",
                &json!([
                    {"addresses": ["10.0.0.1"], "conditions": {"ready": false}},
                    {"addresses": ["10.0.0.2"], "conditions": {"ready": true}},
                ]),
            ),
        ];
        for offset in 0..2 {
            let addr = pick(&service(), &slices, 443, offset).unwrap();
            assert_eq!(addr, "10.0.0.2:8443".parse().unwrap());
        }
        let v6 = pick(&service(), &slices[..1], 443, 0).unwrap();
        assert_eq!(v6, "[fd00::1]:8443".parse().unwrap());
    }

    #[test]
    fn resolution_failures_say_what_is_missing() {
        let ready = [slice(
            "IPv4",
            "https",
            &json!([{"addresses": ["10.0.0.1"]}]),
        )];
        let fail = |service: &Value, slices: &[Value], port| {
            pick(service, slices, port, 0).unwrap_err().to_string()
        };
        assert_eq!(
            fail(&service(), &ready, 8443),
            "no service port 8443 found for service \"api\""
        );
        assert_eq!(
            fail(&service(), &[], 443),
            "no endpoints available for service \"api\""
        );
        assert_eq!(
            fail(&service(), &ready, 80),
            "no endpoints available for service \"api\""
        );
        let unready = [slice(
            "IPv4",
            "https",
            &json!([{"addresses": ["10.0.0.1"], "conditions": {"ready": false}}]),
        )];
        assert!(matches!(
            pick(&service(), &unready, 443, 0),
            Err(ResolveError::NoReadyEndpoint { .. })
        ));
        let external = json!({"spec": {"type": "ExternalName"}});
        assert_eq!(
            fail(&external, &ready, 443),
            "unsupported service type \"ExternalName\""
        );
    }

    #[test]
    fn ipv4_addresses_written_as_ipv6_are_judged_as_ipv4() {
        for refused in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::1",
        ] {
            assert!(!is_global_unicast(refused.parse().unwrap()), "{refused}");
        }
        for allowed in ["::ffff:10.0.0.1", "10.0.0.1", "fd00::1"] {
            assert!(is_global_unicast(allowed.parse().unwrap()), "{allowed}");
        }
    }

    #[tokio::test]
    async fn an_external_name_never_leads_to_the_server_itself() {
        assert_eq!(
            external_address("192.0.2.7", 8443).await,
            Ok("192.0.2.7:8443".parse().unwrap())
        );
        for refused in ["127.0.0.1", "169.254.169.254", "0.0.0.0"] {
            assert_eq!(
                external_address(refused, 443)
                    .await
                    .unwrap_err()
                    .to_string(),
                format!("lookup {refused}: address not allowed")
            );
        }
    }

    #[test]
    fn connection_headers_do_not_travel() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "keep-alive, x-private"),
            ("x-private", "1"),
            ("keep-alive", "timeout=5"),
            ("transfer-encoding", "chunked"),
            ("accept", "application/json"),
        ] {
            headers.insert(name, value.parse().unwrap());
        }
        strip_hop_by_hop(&mut headers);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("accept"));
    }
}
