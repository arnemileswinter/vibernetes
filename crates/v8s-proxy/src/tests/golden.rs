//! The exact text handed to nft for a table holding one service of every shape.

use serde_json::json;

use super::*;
use crate::ruleset::render;
use crate::transaction::transaction;

fn every_shape(family: Family) -> Fixture {
    let v6 = family == Family::V6;
    let addr = |v4: &str, v6_addr: &str| {
        if v6 {
            v6_addr.to_owned()
        } else {
            v4.to_owned()
        }
    };
    let cluster = |n: u8| addr(&format!("172.30.0.4{n}"), &format!("fd00:172:30::4{n}"));
    let pod = |n: u8| addr(&format!("10.180.0.{n}"), &format!("fd00:10:180::{n}"));
    let slice_of = |namespace: &str, name: &str, endpoints: serde_json::Value| {
        slice_named(
            namespace,
            name,
            &format!("{name}-1"),
            if v6 { "IPv6" } else { "IPv4" },
            json!([{ "name": "p80", "protocol": "TCP", "port": 80 }]),
            endpoints,
        )
    };
    Fixture::family(family).with(
        &[
            service(
                "ns1",
                "svc1",
                json!({ "clusterIP": cluster(1), "ports": [tcp("p80", 80, 0)] }),
                &[],
            ),
            // Local policy, and the only endpoint is on another node.
            service(
                "ns2",
                "svc2",
                json!({
                    "type": "LoadBalancer",
                    "externalTrafficPolicy": "Local",
                    "clusterIP": cluster(2),
                    "externalIPs": [addr("192.168.99.22", "2001:db8:99::22")],
                    "healthCheckNodePort": 30000,
                    "ports": [tcp("p80", 80, 3001)],
                }),
                &[&addr("1.2.3.4", "2001:db8:1234::4")],
            ),
            service(
                "ns3",
                "svc3",
                json!({ "type": "NodePort", "clusterIP": cluster(3), "ports": [tcp("p80", 80, 3003)] }),
                &[],
            ),
            service(
                "ns4",
                "svc4",
                json!({
                    "type": "NodePort",
                    "clusterIP": cluster(4),
                    "externalIPs": [addr("192.168.99.33", "2001:db8:99::33")],
                    "ports": [tcp("p80", 80, 0)],
                }),
                &[],
            ),
            // Cluster policy, source ranges and session affinity.
            service(
                "ns5",
                "svc5",
                json!({
                    "type": "LoadBalancer",
                    "externalTrafficPolicy": "Cluster",
                    "clusterIP": cluster(5),
                    "loadBalancerSourceRanges": [addr(" 203.0.113.0/25", "2001:db8:113::/64")],
                    "sessionAffinity": "ClientIP",
                    "sessionAffinityConfig": { "clientIP": { "timeoutSeconds": 10800 } },
                    "ports": [tcp("p80", 80, 3002)],
                }),
                &[&addr("5.6.7.8", "2001:db8:5678::8")],
            ),
            service(
                "ns6",
                "svc6",
                json!({ "clusterIP": cluster(6), "ports": [tcp("p80", 80, 0)] }),
                &[],
            ),
        ],
        &[
            slice_of("ns1", "svc1", json!([endpoint(&pod(1), NODE)])),
            slice_of("ns2", "svc2", json!([endpoint(&pod(2), "other-node")])),
            slice_of("ns3", "svc3", json!([endpoint(&pod(3), NODE)])),
            slice_of(
                "ns4",
                "svc4",
                json!([endpoint(&pod(4), "other-node"), endpoint(&pod(5), NODE)]),
            ),
            slice_of("ns5", "svc5", json!([endpoint(&pod(3), NODE)])),
        ],
    )
}

/// Compares with `src/tests/golden/<name>.nft`; `V8S_PROXY_BLESS=1` rewrites the file.
#[track_caller]
fn assert_golden(fixture: &Fixture, name: &str) {
    let table = fixture.plan().ruleset;
    let script = render(
        table.family,
        table.mark,
        &transaction(None, &table, false).ops,
    );
    let path = format!("{}/src/tests/golden/{name}.nft", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("V8S_PROXY_BLESS").is_some() {
        std::fs::write(&path, &script).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap();
    assert!(script == expected, "{path} differs from:\n{script}");
}

#[test]
fn every_shape_ipv4() {
    assert_golden(&every_shape(Family::V4), "every-shape-v4");
}

#[test]
fn every_shape_ipv6() {
    assert_golden(&every_shape(Family::V6), "every-shape-v6");
}

#[test]
fn no_services_all_node_addresses() {
    let mut fixture = Fixture::new();
    fixture.dataplane.node_port_addresses = None;
    assert_golden(&fixture, "no-services-v4");
}
