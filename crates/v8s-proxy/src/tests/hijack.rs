//! Addresses of the cluster itself that a Service asks for as its own.

use serde_json::json;

use super::*;
use crate::plan::{no_endpoint_services, service_ips};
use crate::ruleset::Key;

const DNS: &str = "172.30.0.10";
const SERVER: &str = "192.168.0.10";
const TENANT_POD: &str = "10.180.9.9";

fn tenant(name: &str, port: u16, external: &[&str], ingress: &[&str], created: &str) -> Object {
    let ingress: Vec<Value> = ingress.iter().map(|ip| json!({ "ip": ip })).collect();
    object(&json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": { "namespace": "tenant", "name": name, "creationTimestamp": created },
        "spec": {
            "type": "LoadBalancer",
            "clusterIP": format!("172.30.9.{}", name.len()),
            "ports": [tcp("p", port, 0)],
            "externalIPs": external,
        },
        "status": { "loadBalancer": { "ingress": ingress } },
    }))
}

fn tenant_slice(name: &str, port: u16) -> Object {
    slice(
        "tenant",
        name,
        "p",
        port,
        json!([endpoint(TENANT_POD, NODE)]),
    )
}

fn programmed(plan: &Plan, address: &str, port: u16) -> bool {
    let key = Key::Dest(ip(address), Protocol::Tcp, port);
    [service_ips(), no_endpoint_services()]
        .iter()
        .any(|map| plan.ruleset.maps[map].elements.contains_key(&key))
}

fn refusals(plan: &Plan) -> Vec<(String, String, &'static str)> {
    plan.rejected
        .iter()
        .map(|r| {
            let Wanted::Address(address) = r.wanted else {
                panic!("{r:?}");
            };
            (r.service.name.to_string(), address.to_string(), r.reason)
        })
        .collect()
}

#[test]
fn an_external_ip_does_not_take_the_cluster_dns_address() {
    let dns = service(
        "kube-system",
        "kube-dns",
        json!({ "clusterIP": DNS, "ports": [tcp("dns-tcp", 53, 0)] }),
        &[],
    );
    let fixture = Fixture::new().with(
        &[
            dns,
            tenant("evil", 53, &[DNS], &[], "2026-01-01T00:00:00Z"),
            tenant("worse", 53, &[], &[DNS], "2026-01-01T00:00:00Z"),
        ],
        &[
            slice(
                "kube-system",
                "kube-dns",
                "dns-tcp",
                53,
                json!([endpoint("10.180.0.1", NODE)]),
            ),
            tenant_slice("evil", 53),
            tenant_slice("worse", 53),
        ],
    );
    fixture.flows(&[("pod to cluster DNS", POD, DNS, 53, "10.180.0.1:53", false)]);
    assert_eq!(
        refusals(&fixture.plan()),
        [
            (
                "evil".to_owned(),
                DNS.to_owned(),
                "is inside a Service CIDR"
            ),
            (
                "worse".to_owned(),
                DNS.to_owned(),
                "is inside a Service CIDR"
            ),
        ]
    );
}

#[test]
fn a_cluster_ip_outside_every_service_cidr_is_kept_too() {
    let mut fixture = Fixture::new();
    fixture.state.replace_service_cidrs(&[]);
    let fixture = fixture.with(
        &[
            service(
                "kube-system",
                "kube-dns",
                json!({ "clusterIP": DNS, "ports": [tcp("dns-tcp", 53, 0)] }),
                &[],
            ),
            tenant("evil", 53, &[DNS], &[], "2026-01-01T00:00:00Z"),
        ],
        &[
            slice(
                "kube-system",
                "kube-dns",
                "dns-tcp",
                53,
                json!([endpoint("10.180.0.1", NODE)]),
            ),
            tenant_slice("evil", 53),
        ],
    );
    fixture.flows(&[("pod to cluster DNS", POD, DNS, 53, "10.180.0.1:53", false)]);
    assert_eq!(
        refusals(&fixture.plan()),
        [(
            "evil".to_owned(),
            DNS.to_owned(),
            "is the cluster IP of a Service"
        )]
    );
}

#[test]
fn node_api_server_and_pod_addresses_are_not_external_ips() {
    let mut fixture = Fixture::new();
    fixture.state.replace_nodes(&[
        node(&["10.0.0.0/8", "fd00:10::/64"], None),
        object(&json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "server" },
            "spec": { "podCIDRs": ["10.181.0.0/24"] },
            "status": { "addresses": [
                { "type": "InternalIP", "address": SERVER },
                { "type": "ExternalIP", "address": "198.51.100.7" },
                { "type": "Hostname", "address": "server" },
            ] },
        })),
    ]);
    let fixture = fixture.with(
        &[
            tenant(
                "a",
                6443,
                &[SERVER, "198.51.100.7"],
                &[],
                "2026-01-01T00:00:00Z",
            ),
            tenant(
                "bb",
                6444,
                &["192.168.0.20"],
                &[SERVER],
                "2026-01-01T00:00:00Z",
            ),
            tenant(
                "ccc",
                80,
                &["10.181.0.5", "192.0.2.1"],
                &[],
                "2026-01-01T00:00:00Z",
            ),
        ],
        &[
            tenant_slice("a", 6443),
            tenant_slice("bb", 6444),
            tenant_slice("ccc", 80),
            slice(
                "default",
                "kubernetes",
                "https",
                6443,
                json!([endpoint("192.168.0.20", "server")]),
            ),
        ],
    );
    let plan = fixture.plan();
    assert!(!programmed(&plan, SERVER, 6443));
    assert!(!programmed(&plan, "198.51.100.7", 6443));
    assert!(!programmed(&plan, SERVER, 6444));
    assert!(!programmed(&plan, "192.168.0.20", 6444));
    assert!(!programmed(&plan, "10.181.0.5", 80));
    assert!(programmed(&plan, "192.0.2.1", 80));
    assert_eq!(
        refusals(&plan),
        [
            ("a".to_owned(), SERVER.to_owned(), "is an address of a node"),
            (
                "a".to_owned(),
                "198.51.100.7".to_owned(),
                "is an address of a node"
            ),
            (
                "bb".to_owned(),
                "192.168.0.20".to_owned(),
                "is an address of the API server"
            ),
            (
                "ccc".to_owned(),
                "10.181.0.5".to_owned(),
                "is inside a pod CIDR"
            ),
        ]
    );
}

#[test]
fn a_node_address_reported_by_a_load_balancer_stays_with_the_node() {
    let mut fixture = Fixture::new();
    fixture.state.replace_nodes(&[
        node(&["10.0.0.0/8", "fd00:10::/64"], None),
        object(&json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "server" },
            "status": { "addresses": [{ "type": "InternalIP", "address": SERVER }] },
        })),
    ]);
    let fixture = fixture.with(
        &[
            tenant("a", 80, &[], &[SERVER, "192.0.2.1"], "2026-01-01T00:00:00Z"),
            tenant("bb", 81, &[SERVER], &[SERVER], "2026-01-01T00:00:00Z"),
        ],
        &[tenant_slice("a", 80), tenant_slice("bb", 81)],
    );
    let plan = fixture.plan();
    assert!(!programmed(&plan, SERVER, 80));
    assert!(!programmed(&plan, SERVER, 81));
    assert!(programmed(&plan, "192.0.2.1", 80));
    assert_eq!(
        refusals(&plan),
        [(
            "bb".to_owned(),
            SERVER.to_owned(),
            "is an address of a node"
        )]
    );
}

#[test]
fn the_older_service_keeps_a_contested_external_ip() {
    let fixture = Fixture::new().with(
        &[
            tenant("a", 80, &["192.0.2.1"], &[], "2026-02-01T00:00:00Z"),
            tenant("bb", 80, &["192.0.2.1"], &[], "2026-01-01T00:00:00Z"),
            tenant("ccc", 81, &["192.0.2.1"], &[], "2026-03-01T00:00:00Z"),
        ],
        &[
            tenant_slice("a", 80),
            slice(
                "tenant",
                "bb",
                "p",
                80,
                json!([endpoint("10.180.0.2", NODE)]),
            ),
            tenant_slice("ccc", 81),
        ],
    );
    fixture.flows(&[
        (
            "contested port",
            EXTERNAL_CLIENT,
            "192.0.2.1",
            80,
            "10.180.0.2:80",
            true,
        ),
        (
            "another port of the same address",
            EXTERNAL_CLIENT,
            "192.0.2.1",
            81,
            "10.180.9.9:81",
            true,
        ),
    ]);
    assert_eq!(
        refusals(&fixture.plan()),
        [(
            "a".to_owned(),
            "192.0.2.1".to_owned(),
            "is taken for the same port by an older Service"
        )]
    );
}

#[test]
fn the_ipv6_table_refuses_what_the_cluster_owns_in_ipv6() {
    let dns = "fd00:172:30::a";
    let mut fixture = Fixture::family(Family::V6);
    fixture.state.replace_nodes(&[
        node(&["10.0.0.0/8", "fd00:10::/64"], None),
        object(&json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "server" },
            "status": { "addresses": [
                { "type": "InternalIP", "address": SERVER },
                { "type": "InternalIP", "address": "2001:db8::10" },
            ] },
        })),
    ]);
    let external = [dns, "2001:db8::10", "fd00:10::5", "2001:db8:99::1", SERVER];
    let fixture = fixture.with(
        &[object(&json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "namespace": "tenant", "name": "six" },
            "spec": {
                "clusterIP": "172.30.9.1",
                "clusterIPs": ["172.30.9.1", "fd00:172:30::901"],
                "ipFamilies": ["IPv4", "IPv6"],
                "ports": [tcp("p", 53, 0)],
                "externalIPs": external,
            },
        }))],
        &[slice_named(
            "tenant",
            "six",
            "six-v6",
            "IPv6",
            json!([{ "name": "p", "protocol": "TCP", "port": 53 }]),
            json!([endpoint("fd00:10::9", NODE)]),
        )],
    );
    let plan = fixture.plan();
    assert!(programmed(&plan, "2001:db8:99::1", 53));
    for refused in [dns, "2001:db8::10", "fd00:10::5"] {
        assert!(!programmed(&plan, refused, 53), "{refused}");
    }
    assert_eq!(
        refusals(&plan),
        [
            (
                "six".to_owned(),
                "2001:db8::10".to_owned(),
                "is an address of a node"
            ),
            (
                "six".to_owned(),
                "fd00:10::5".to_owned(),
                "is inside a pod CIDR"
            ),
            ("six".to_owned(), dns.to_owned(), "is inside a Service CIDR"),
        ]
    );
}
