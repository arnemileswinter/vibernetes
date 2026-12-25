//! The part of a pod that decides whether and how it backs a Service.

use std::net::IpAddr;

use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::meta::StringMap;
use v8s_api::time::Time;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerPort {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    container_port: i32,
    #[serde(default)]
    protocol: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Container {
    #[serde(default)]
    ports: Option<Vec<ContainerPort>>,
    #[serde(default)]
    restart_policy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    #[serde(default)]
    node_name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    subdomain: Option<String>,
    #[serde(default)]
    containers: Option<Vec<Container>>,
    #[serde(default)]
    init_containers: Option<Vec<Container>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct PodIp {
    #[serde(default)]
    ip: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
struct Condition {
    #[serde(rename = "type")]
    type_: String,
    status: String,
    #[serde(default, rename = "lastTransitionTime")]
    last_transition_time: Option<Time>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    phase: Option<String>,
    #[serde(default, rename = "podIP")]
    pod_ip: Option<String>,
    #[serde(default, rename = "podIPs")]
    pod_ips: Option<Vec<PodIp>>,
    #[serde(default)]
    conditions: Option<Vec<Condition>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Wire {
    #[serde(default)]
    spec: Option<Spec>,
    #[serde(default)]
    status: Option<Status>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndpointPod {
    pub(crate) namespace: Box<str>,
    pub(crate) name: Box<str>,
    pub(crate) uid: Box<str>,
    pub(crate) labels: StringMap,
    pub(crate) terminating: bool,
    spec: Spec,
    status: Status,
}

impl EndpointPod {
    pub(crate) fn decode(object: &Object) -> Result<Self, serde_json::Error> {
        let wire: Wire = object.decode()?;
        Ok(Self {
            namespace: object.meta.namespace.clone(),
            name: object.meta.name.clone(),
            uid: object.meta.uid.clone(),
            labels: object.meta.labels.clone(),
            terminating: object.meta.is_deleting(),
            spec: wire.spec.unwrap_or_default(),
            status: wire.status.unwrap_or_default(),
        })
    }

    pub(crate) fn node_name(&self) -> &str {
        self.spec.node_name.as_deref().unwrap_or_default()
    }

    pub(crate) fn hostname(&self) -> &str {
        self.spec.hostname.as_deref().unwrap_or_default()
    }

    fn subdomain(&self) -> &str {
        self.spec.subdomain.as_deref().unwrap_or_default()
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.status
            .conditions
            .iter()
            .flatten()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    }

    pub(crate) fn readiness_changed(&self) -> Option<Time> {
        self.status
            .conditions
            .iter()
            .flatten()
            .find(|c| c.type_ == "Ready")?
            .last_transition_time
    }

    fn pod_ips(&self) -> impl Iterator<Item = &str> {
        self.status
            .pod_ips
            .iter()
            .flatten()
            .filter_map(|ip| ip.ip.as_deref())
    }

    /// Whether the pod can back a Service at all: it has an address and has not finished.
    /// Pods being deleted count only where terminating endpoints are published.
    pub(crate) fn belongs_in_endpoints(&self, include_terminating: bool) -> bool {
        if matches!(self.status.phase.as_deref(), Some("Failed" | "Succeeded")) {
            return false;
        }
        let has_ip = self
            .status
            .pod_ip
            .as_deref()
            .is_some_and(|ip| !ip.is_empty())
            || self
                .status
                .pod_ips
                .as_ref()
                .is_some_and(|ips| !ips.is_empty());
        has_ip && (include_terminating || !self.terminating)
    }

    /// The pod's addresses of one family, in canonical form.
    pub(crate) fn addresses(&self, ipv6: bool) -> Vec<String> {
        self.pod_ips()
            .filter_map(|ip| ip.parse::<IpAddr>().ok())
            .filter(|ip| ip.is_ipv6() == ipv6)
            .map(|ip| ip.to_string())
            .collect()
    }

    /// Whether the pod gets a DNS name of its own under the Service: it names the Service as
    /// its subdomain.
    pub(crate) fn has_hostname_under(&self, service_namespace: &str, service_name: &str) -> bool {
        !self.hostname().is_empty()
            && self.subdomain() == service_name
            && *self.namespace == *service_namespace
    }

    /// The container port a Service port targets, by number or by the name of a port of a
    /// container or restartable init container with the same protocol.
    pub(crate) fn find_port(&self, target: &IntOrString, protocol: &str) -> Option<i32> {
        let name = match target {
            IntOrString::Int(port) => return Some(*port),
            IntOrString::String(name) => name,
        };
        let named = |container: &Container| {
            container
                .ports
                .iter()
                .flatten()
                .find(|port| {
                    port.name.as_deref() == Some(name.as_str())
                        && port.protocol.as_deref().unwrap_or("TCP") == protocol
                })
                .map(|port| port.container_port)
        };
        self.spec
            .containers
            .iter()
            .flatten()
            .find_map(named)
            .or_else(|| {
                self.spec
                    .init_containers
                    .iter()
                    .flatten()
                    .filter(|c| c.restart_policy.as_deref() == Some("Always"))
                    .find_map(named)
            })
    }
}

/// The Services a pod change can affect, as label sets to look Services up by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PodProjection {
    pub(crate) namespace: Box<str>,
    pub(crate) labels: StringMap,
    /// The labels before the change, when they or the pod's DNS identity changed.
    pub(crate) old_labels: Option<StringMap>,
    /// Whether the pod itself changed in a way that alters its endpoint.
    pub(crate) pod_changed: bool,
}

fn endpoint_changed(old: &EndpointPod, new: &EndpointPod) -> bool {
    old.belongs_in_endpoints(true) != new.belongs_in_endpoints(true)
        || old.terminating != new.terminating
        || old.is_ready() != new.is_ready()
        || !old.pod_ips().eq(new.pod_ips())
}

/// What a pod event means for endpoints, or `None` when it cannot matter.
pub(crate) fn project(
    old: Option<&EndpointPod>,
    new: Option<&EndpointPod>,
) -> Option<PodProjection> {
    let eligible = |pod: Option<&EndpointPod>| pod.is_some_and(|p| p.belongs_in_endpoints(true));
    if !eligible(old) && !eligible(new) {
        return None;
    }
    let (old, new) = match (old, new) {
        (None, None) => return None,
        (Some(only), None) | (None, Some(only)) => {
            return Some(PodProjection {
                namespace: only.namespace.clone(),
                labels: only.labels.clone(),
                old_labels: None,
                pod_changed: false,
            });
        }
        (Some(old), Some(new)) => (old, new),
    };
    let pod_changed = endpoint_changed(old, new);
    let labels_changed = old.labels != new.labels
        || old.hostname() != new.hostname()
        || old.subdomain() != new.subdomain();
    if !pod_changed && !labels_changed {
        return None;
    }
    Some(PodProjection {
        namespace: new.namespace.clone(),
        labels: new.labels.clone(),
        old_labels: labels_changed.then(|| old.labels.clone()),
        pod_changed,
    })
}
