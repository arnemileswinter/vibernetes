//! Fixtures shared by the behaviour tests: API objects as the server would serve them and
//! a node to plan for.

mod flows;
mod golden;
mod hijack;
mod names;
mod run;
mod sync;

use std::collections::BTreeSet;
use std::net::IpAddr;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::Object;

use crate::cache::State;
use crate::plan::{Dataplane, Plan, Wanted, plan};
use crate::ruleset::{Cidr, Family, Protocol};
use crate::trace::trace;

pub const NODE: &str = "test-node";
pub const NODE_IP: &str = "192.168.0.2";
pub const NODE_IP_ALT: &str = "192.168.1.2";
pub const EXTERNAL_IP: &str = "192.168.99.11";
pub const EXTERNAL_CLIENT: &str = "203.0.113.2";
pub const EXTERNAL_CLIENT_BLOCKED: &str = "203.0.113.130";
pub const POD: &str = "10.0.0.2";
const MARK: u32 = 0x4000;

pub fn object(value: &Value) -> Object {
    Object::from_bytes(Bytes::from(serde_json::to_vec(value).unwrap())).unwrap()
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass literals")]
pub fn service(namespace: &str, name: &str, spec: Value, ingress: &[&str]) -> Object {
    let ingress: Vec<Value> = ingress.iter().map(|ip| json!({ "ip": ip })).collect();
    object(&json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "namespace": namespace, "name": name },
        "spec": spec,
        "status": { "loadBalancer": { "ingress": ingress } },
    }))
}

pub fn tcp(name: &str, port: u16, node_port: u16) -> Value {
    json!({ "name": name, "protocol": "TCP", "port": port, "nodePort": node_port })
}

/// A ready endpoint on `node`.
pub fn endpoint(ip: &str, node: &str) -> Value {
    json!({ "addresses": [ip], "nodeName": node })
}

pub fn endpoint_in(ip: &str, node: &str, ready: bool, serving: bool, terminating: bool) -> Value {
    json!({
        "addresses": [ip],
        "nodeName": node,
        "conditions": { "ready": ready, "serving": serving, "terminating": terminating },
    })
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass literals")]
pub fn slice_named(
    namespace: &str,
    service: &str,
    name: &str,
    address_type: &str,
    ports: Value,
    endpoints: Value,
) -> Object {
    object(&json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSlice",
        "metadata": {
            "namespace": namespace,
            "name": name,
            "labels": { "kubernetes.io/service-name": service },
        },
        "addressType": address_type,
        "ports": ports,
        "endpoints": endpoints,
    }))
}

/// The IPv4 slice of `service` with one TCP port.
pub fn slice(namespace: &str, service: &str, port: &str, number: u16, endpoints: Value) -> Object {
    slice_named(
        namespace,
        service,
        &format!("{service}-1"),
        "IPv4",
        json!([{ "name": port, "protocol": "TCP", "port": number }]),
        endpoints,
    )
}

pub fn node(pod_cidrs: &[&str], zone: Option<&str>) -> Object {
    let labels = zone.map_or_else(
        || json!({}),
        |zone| json!({ "topology.kubernetes.io/zone": zone }),
    );
    object(&json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": NODE, "labels": labels },
        "spec": { "podCIDRs": pod_cidrs },
    }))
}

pub fn service_cidr(name: &str, cidrs: &[&str]) -> Object {
    object(&json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "ServiceCIDR",
        "metadata": { "name": name },
        "spec": { "cidrs": cidrs },
    }))
}

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A node with pod network 10.0.0.0/8, service network 172.30.0.0/16 and node ports on its
/// primary address only.
pub struct Fixture {
    pub state: State,
    pub dataplane: Dataplane,
}

impl Fixture {
    pub fn new() -> Self {
        Self::family(Family::V4)
    }

    pub fn family(family: Family) -> Self {
        let mut state = State::new(NODE, &[Family::V4, Family::V6]);
        state.replace_nodes(&[node(&["10.0.0.0/8", "fd00:10::/64"], None)]);
        state.replace_service_cidrs(&[service_cidr(
            "kubernetes",
            &["172.30.0.0/16", "fd00:172:30::/112"],
        )]);
        let node_ip = match family {
            Family::V4 => ip(NODE_IP),
            Family::V6 => ip("2001:db8::1"),
        };
        Self {
            state,
            dataplane: Dataplane {
                family,
                mark: MARK,
                node_ip: Some(node_ip),
                node_port_addresses: Some(vec![Cidr::host(node_ip)]),
                runtime_port: None,
                own_ports: BTreeSet::new(),
            },
        }
    }

    pub fn with(mut self, services: &[Object], slices: &[Object]) -> Self {
        self.state.replace_services(services);
        self.state.replace_slices(slices);
        self
    }

    pub fn plan(&self) -> Plan {
        plan(&self.dataplane, &self.state)
    }

    /// Checks what happens to new connections: (name, source, destination address,
    /// destination port, expected destinations, expected masquerading).
    #[track_caller]
    pub fn flows(&self, cases: &[(&str, &str, &str, u16, &str, bool)]) {
        self.flows_of(Protocol::Tcp, cases);
    }

    #[track_caller]
    pub fn flows_of(&self, protocol: Protocol, cases: &[(&str, &str, &str, u16, &str, bool)]) {
        let table = self.plan().ruleset;
        let node_ips = [
            ip(NODE_IP),
            ip(NODE_IP_ALT),
            ip(EXTERNAL_IP),
            ip("2001:db8::1"),
            ip("2001:db8:1::2"),
        ];
        let mut failures = Vec::new();
        for (name, src, dst, port, output, masquerade) in cases {
            let got = trace(
                &table,
                &node_ips,
                ip(src),
                protocol,
                std::net::SocketAddr::new(ip(dst), *port),
            );
            if got != ((*output).to_owned(), *masquerade) {
                failures.push(format!(
                    "{name}: {src} -> {dst}:{port}: expected {output:?} masquerade={masquerade}, \
                     got {:?} masquerade={}",
                    got.0, got.1
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
