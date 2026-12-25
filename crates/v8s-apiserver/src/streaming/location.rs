//! Where a connect request leads: the kubelet of a pod's node, a pod, an endpoint of a
//! Service, or a node.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;
use v8s_api::client::BoxFuture;
use v8s_api::status::Status;

use crate::authn::UserInfo;
use crate::egress::{ResolveError, ServicePort, pick_endpoint};
use crate::request_info::RequestInfo;

/// The kubelet's port when the Node object names none.
const KUBELET_PORT: u16 = 10250;
/// Node address types in the order they are tried. Addresses come before names, and
/// DNS names are left out: reaching a kubelet must not hang on a resolver.
const ADDRESS_TYPES: [&str; 3] = ["InternalIP", "ExternalIP", "Hostname"];
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The stored objects locations are derived from.
pub(super) trait Objects: Send + Sync {
    /// An object of the core group.
    fn get(
        &self,
        resource: &'static str,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Value, Status>;

    /// The EndpointSlices of a Service.
    fn endpoint_slices(&self, namespace: &str, service: &str) -> Result<Vec<Value>, Status>;

    /// Admission of a request that connects to a subresource; `options` is its options
    /// object of the core kind `kind`. The answer is the options to connect with.
    fn admit_connect<'a>(
        &'a self,
        user: &'a UserInfo,
        info: &'a RequestInfo,
        kind: &'a str,
        options: Value,
    ) -> BoxFuture<'a, Result<Value, Status>>;
}

/// How the connection to a backend is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Security {
    Plain,
    /// TLS to a server nobody vouches for: a pod or a Service chose `https`.
    Unauthenticated,
    /// TLS to a kubelet, verified against the cluster authority, with the API server's
    /// client certificate.
    Kubelet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Backend {
    pub security: Security,
    /// An IP address, or for a node possibly a DNS name.
    pub host: String,
    pub port: u16,
}

impl Backend {
    pub(super) fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Splits `name`, `name:port` and `scheme:name:port`; the scheme is `http`, `https` or
/// empty.
pub(super) fn split_scheme_name_port(id: &str) -> Option<(&str, &str, &str)> {
    let mut parts = id.split(':');
    let (scheme, name, port) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(name), None, ..) => ("", name, ""),
        (Some(name), Some(port), None, _) => ("", name, port),
        (Some(scheme), Some(name), Some(port), None) => (scheme, name, port),
        _ => return None,
    };
    (!name.is_empty() && matches!(scheme, "" | "http" | "https")).then_some((scheme, name, port))
}

fn security(scheme: &str) -> Security {
    if scheme == "https" {
        Security::Unauthenticated
    } else {
        Security::Plain
    }
}

fn default_port(security: Security) -> u16 {
    if security == Security::Plain { 80 } else { 443 }
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, pointer: &str) -> impl Iterator<Item = &'a Value> {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Whether traffic may be sent to `ip` on a client's word: not to this machine, not to
/// a link-local or a group address.
pub(super) fn is_global_unicast(ip: IpAddr) -> bool {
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

fn container_names(pod: &Value) -> impl Iterator<Item = &str> {
    ["initContainers", "containers", "ephemeralContainers"]
        .into_iter()
        .flat_map(move |kind| list(pod, &format!("/spec/{kind}")).collect::<Vec<_>>())
        .map(|container| text(container, "/name"))
}

/// The container a request means: the one it names, or the only one of the pod.
pub(super) fn container(pod: &Value, requested: &str) -> Result<String, Status> {
    let name = text(pod, "/metadata/name");
    if !requested.is_empty() {
        return if container_names(pod).any(|container| container == requested) {
            Ok(requested.to_owned())
        } else {
            Err(Status::bad_request(format!(
                "container {requested} is not valid for pod {name}"
            )))
        };
    }
    let mut containers = list(pod, "/spec/containers");
    match (containers.next(), containers.next()) {
        (Some(only), None) => Ok(text(only, "/name").to_owned()),
        (None, _) => Err(Status::bad_request(format!(
            "a container name must be specified for pod {name}"
        ))),
        _ => Err(Status::bad_request(format!(
            "a container name must be specified for pod {name}, choose one of: [{}]",
            container_names(pod).collect::<Vec<_>>().join(" ")
        ))),
    }
}

/// The kubelet of `node`.
pub(super) fn kubelet(objects: &dyn Objects, node: &str) -> Result<Backend, Status> {
    let node = objects.get("nodes", None, node)?;
    let host = ADDRESS_TYPES
        .iter()
        .find_map(|kind| {
            list(&node, "/status/addresses")
                .find(|address| text(address, "/type") == *kind)
                .map(|address| text(address, "/address"))
        })
        .filter(|address| !address.is_empty())
        .ok_or_else(|| {
            let known: Vec<_> = list(&node, "/status/addresses")
                .map(|address| format!("{}={}", text(address, "/type"), text(address, "/address")))
                .collect();
            Status::internal_error(format!(
                "no preferred addresses found; known addresses: [{}]",
                known.join(" ")
            ))
        })?;
    let port = node
        .pointer("/status/daemonEndpoints/kubeletEndpoint/Port")
        .and_then(Value::as_u64)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port > 0)
        .unwrap_or(KUBELET_PORT);
    Ok(Backend {
        security: Security::Kubelet,
        host: host.to_owned(),
        port,
    })
}

/// The kubelet of the node `pod` runs on; `None` while it is not scheduled.
pub(super) fn kubelet_of(objects: &dyn Objects, pod: &Value) -> Result<Option<Backend>, Status> {
    match text(pod, "/spec/nodeName") {
        "" => Ok(None),
        node => kubelet(objects, node).map(Some),
    }
}

fn pod_ips(pod: &Value) -> impl Iterator<Item = &str> {
    list(pod, "/status/podIPs")
        .map(|entry| text(entry, "/ip"))
        .chain(std::iter::once(text(pod, "/status/podIP")))
        .filter(|ip| !ip.is_empty())
}

/// The pod a `pods/proxy` request names as `[scheme:]name[:port]`.
pub(super) fn pod_proxy(
    objects: &dyn Objects,
    namespace: &str,
    id: &str,
) -> Result<Backend, Status> {
    let invalid = || Status::bad_request(format!("invalid pod request {id:?}"));
    let (scheme, name, port) = split_scheme_name_port(id).ok_or_else(invalid)?;
    let pod = objects.get("pods", Some(namespace), name)?;
    let security = security(scheme);
    let port = if port.is_empty() {
        list(&pod, "/spec/containers")
            .find_map(|container| list(container, "/ports").next())
            .and_then(|port| port.get("containerPort")?.as_u64())
            .map_or(Ok(default_port(security)), u16::try_from)
            .map_err(|_| invalid())?
    } else {
        port.parse().map_err(|_| invalid())?
    };
    let ip = pod_ips(&pod)
        .next()
        .and_then(|ip| ip.parse::<IpAddr>().ok());
    match ip {
        Some(ip) if is_global_unicast(ip) => Ok(Backend {
            security,
            host: ip.to_string(),
            port,
        }),
        _ => Err(Status::bad_request("address not allowed")),
    }
}

/// Whether an endpoint is a pod of the namespace that has the address it claims; an
/// EndpointSlice must not be a way to reach arbitrary addresses through the server.
fn endpoint_is_pod(objects: &dyn Objects, namespace: &str, endpoint: &Value) -> bool {
    let address = text(endpoint, "/addresses/0");
    let target = text(endpoint, "/targetRef/name");
    if target.is_empty() || text(endpoint, "/targetRef/namespace") != namespace {
        return false;
    }
    objects
        .get("pods", Some(namespace), target)
        .is_ok_and(|pod| pod_ips(&pod).any(|ip| ip == address))
}

/// An endpoint of the Service a `services/proxy` request names as
/// `[scheme:]name[:port]`; `rotation` spreads requests over the endpoints.
pub(super) fn service_proxy(
    objects: &dyn Objects,
    namespace: &str,
    id: &str,
    rotation: usize,
) -> Result<Backend, Status> {
    let (scheme, name, port) = split_scheme_name_port(id)
        .ok_or_else(|| Status::bad_request(format!("invalid service request {id:?}")))?;
    let unavailable = |error: ResolveError| Status::service_unavailable(error.to_string());
    // A port given by number is looked up in the Service; endpoints go by its name.
    let (service, port) = match port.parse::<i64>() {
        Ok(number) => {
            let service = objects.get("services", Some(namespace), name)?;
            let number = u16::try_from(number).map_err(|_| {
                Status::service_unavailable(format!(
                    "no service port {number} found for service {name:?}"
                ))
            })?;
            (service, ServicePort::Number(number))
        }
        Err(_) => (Value::Null, ServicePort::Name(port)),
    };
    let slices = objects.endpoint_slices(namespace, name)?;
    let address = pick_endpoint(
        name,
        &service,
        &slices,
        port,
        |len| rotation % len,
        |endpoint| endpoint_is_pod(objects, namespace, endpoint),
    )
    .map_err(unavailable)?;
    Ok(Backend {
        security: security(scheme),
        host: address.ip().to_string(),
        port: address.port(),
    })
}

/// The node a `nodes/proxy` request names as `[scheme:]name[:port]`: its kubelet
/// unless another port is asked for.
pub(super) async fn node_proxy(objects: &dyn Objects, id: &str) -> Result<Backend, Status> {
    let invalid = || Status::bad_request(format!("invalid node request {id:?}"));
    let (scheme, name, port) = split_scheme_name_port(id).ok_or_else(invalid)?;
    let kubelet = kubelet(objects, name)?;
    let addresses: Vec<IpAddr> = match kubelet.host.parse() {
        Ok(ip) => vec![ip],
        Err(_) => {
            let lookup = tokio::net::lookup_host((kubelet.host.as_str(), kubelet.port));
            match tokio::time::timeout(RESOLVE_TIMEOUT, lookup).await {
                Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
                Ok(Err(error)) => return Err(Status::bad_request(error.to_string())),
                Err(_) => return Err(Status::bad_request("address lookup timed out")),
            }
        }
    };
    if addresses.is_empty() {
        return Err(Status::bad_request("no addresses for hostname"));
    }
    if !addresses.iter().all(|ip| is_global_unicast(*ip)) {
        return Err(Status::bad_request("address not allowed"));
    }
    if port.is_empty() || port.parse() == Ok(kubelet.port) {
        return Ok(kubelet);
    }
    // Nothing vouches for what answers on another port, so the address that was checked
    // is the one dialled: a second lookup of the name could give a different one.
    Ok(Backend {
        security: security(scheme),
        host: addresses[0].to_string(),
        port: port.parse().map_err(|_| invalid())?,
    })
}

#[cfg(test)]
mod address_tests {
    use super::is_global_unicast;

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
}
