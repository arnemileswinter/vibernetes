//! What happens to connections, service shape by service shape.

use serde_json::json;

use super::*;

const OTHER: &str = "other-node";

#[test]
fn no_endpoints_reject_on_every_address() {
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "LoadBalancer",
                "clusterIP": "172.30.0.41",
                "externalIPs": [EXTERNAL_IP],
                "ports": [tcp("p80", 80, 3001)],
            }),
            &["1.2.3.4"],
        )],
        &[],
    );
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, "REJECT", false),
        (
            "external to external IP",
            EXTERNAL_CLIENT,
            EXTERNAL_IP,
            80,
            "REJECT",
            false,
        ),
        ("pod to node port", POD, NODE_IP, 3001, "REJECT", false),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            "REJECT",
            false,
        ),
        ("pod to load balancer", POD, "1.2.3.4", 80, "REJECT", false),
        (
            "external to load balancer",
            EXTERNAL_CLIENT,
            "1.2.3.4",
            80,
            "REJECT",
            false,
        ),
    ]);
}

#[test]
fn cluster_ip_general() {
    let both = json!([
        endpoint("10.180.0.1", NODE),
        endpoint("10.180.2.1", "node2")
    ]);
    let fixture = Fixture::new().with(
        &[
            service(
                "ns1",
                "svc1",
                json!({ "clusterIP": "172.30.0.41", "ports": [tcp("http", 80, 0)] }),
                &[],
            ),
            service(
                "ns2",
                "svc2",
                json!({
                    "clusterIP": "172.30.0.42",
                    "ports": [
                        tcp("http", 80, 0),
                        tcp("https", 443, 0),
                        { "name": "dns-udp", "protocol": "UDP", "port": 53 },
                        { "name": "dns-tcp", "protocol": "TCP", "port": 53 },
                        { "name": "dns-sctp", "protocol": "SCTP", "port": 53 },
                    ],
                }),
                &[],
            ),
        ],
        &[
            slice(
                "ns1",
                "svc1",
                "http",
                80,
                json!([endpoint("10.180.0.1", NODE)]),
            ),
            slice_named(
                "ns2",
                "svc2",
                "svc2-1",
                "IPv4",
                json!([
                    { "name": "http", "protocol": "TCP", "port": 80 },
                    { "name": "https", "protocol": "TCP", "port": 8443 },
                    { "name": "dns-udp", "protocol": "UDP", "port": 53 },
                    { "name": "dns-tcp", "protocol": "TCP", "port": 5353 },
                    { "name": "dns-sctp", "protocol": "SCTP", "port": 53 },
                ]),
                both,
            ),
        ],
    );
    let client = "10.180.0.2";
    fixture.flows(&[
        (
            "simple cluster IP",
            client,
            "172.30.0.41",
            80,
            "10.180.0.1:80",
            false,
        ),
        (
            "hairpin to cluster IP",
            "10.180.0.1",
            "172.30.0.41",
            80,
            "10.180.0.1:80",
            true,
        ),
        (
            "several endpoints",
            client,
            "172.30.0.42",
            80,
            "10.180.0.1:80, 10.180.2.1:80",
            false,
        ),
        (
            "target port",
            client,
            "172.30.0.42",
            443,
            "10.180.0.1:8443, 10.180.2.1:8443",
            false,
        ),
        (
            "same port, TCP",
            client,
            "172.30.0.42",
            53,
            "10.180.0.1:5353, 10.180.2.1:5353",
            false,
        ),
        (
            "svc1 does not accept svc2's ports",
            client,
            "172.30.0.41",
            443,
            "REJECT",
            false,
        ),
        (
            "unallocated cluster IP",
            client,
            "172.30.0.50",
            80,
            "DROP",
            false,
        ),
        ("not a service", client, "8.8.8.8", 80, "", false),
    ]);
    fixture.flows_of(
        Protocol::Udp,
        &[
            (
                "same port, UDP",
                client,
                "172.30.0.42",
                53,
                "10.180.0.1:53, 10.180.2.1:53",
                false,
            ),
            (
                "TCP port does not take UDP",
                client,
                "172.30.0.42",
                80,
                "REJECT",
                false,
            ),
        ],
    );
    fixture.flows_of(
        Protocol::Sctp,
        &[(
            "same port, SCTP",
            client,
            "172.30.0.42",
            53,
            "10.180.0.1:53, 10.180.2.1:53",
            false,
        )],
    );
}

#[test]
fn load_balancer_source_ranges() {
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "LoadBalancer",
                "clusterIP": "172.30.0.41",
                "ports": [tcp("p80", 80, 3001)],
                "loadBalancerSourceRanges": ["192.168.0.0/24", " 203.0.113.0/25"],
            }),
            &["1.2.3.4", "5.6.7.8"],
        )],
        &[slice(
            "ns1",
            "svc1",
            "p80",
            80,
            json!([endpoint("10.180.0.1", NODE)]),
        )],
    );
    let ep = "10.180.0.1:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, ep, false),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            ep,
            true,
        ),
        (
            "node port bypasses source ranges",
            EXTERNAL_CLIENT_BLOCKED,
            NODE_IP,
            3001,
            ep,
            true,
        ),
        (
            "accepted external to LB1",
            EXTERNAL_CLIENT,
            "1.2.3.4",
            80,
            ep,
            true,
        ),
        (
            "accepted external to LB2",
            EXTERNAL_CLIENT,
            "5.6.7.8",
            80,
            ep,
            true,
        ),
        (
            "blocked external to LB1",
            EXTERNAL_CLIENT_BLOCKED,
            "1.2.3.4",
            80,
            "DROP",
            false,
        ),
        (
            "blocked external to LB2",
            EXTERNAL_CLIENT_BLOCKED,
            "5.6.7.8",
            80,
            "DROP",
            false,
        ),
        (
            "pod to LB1 is outside the ranges",
            POD,
            "1.2.3.4",
            80,
            "DROP",
            false,
        ),
        ("node to LB1", NODE_IP, "1.2.3.4", 80, ep, true),
        ("node to LB2", NODE_IP, "5.6.7.8", 80, ep, true),
        (
            "node to LB1 from LB1's own address",
            "1.2.3.4",
            "1.2.3.4",
            80,
            ep,
            true,
        ),
        (
            "node to LB2 from LB2's own address",
            "5.6.7.8",
            "5.6.7.8",
            80,
            ep,
            true,
        ),
    ]);
}

#[test]
fn a_zero_source_range_filters_nothing() {
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "LoadBalancer",
                "clusterIP": "172.30.0.41",
                "ports": [tcp("p80", 80, 0)],
                "loadBalancerSourceRanges": ["192.168.0.0/24", "0.0.0.0/0"],
            }),
            &["1.2.3.4"],
        )],
        &[slice(
            "ns1",
            "svc1",
            "p80",
            80,
            json!([endpoint("10.180.0.1", NODE)]),
        )],
    );
    fixture.flows(&[(
        "any source",
        EXTERNAL_CLIENT_BLOCKED,
        "1.2.3.4",
        80,
        "10.180.0.1:80",
        true,
    )]);
    assert!(
        fixture.plan().ruleset.maps[&crate::plan::firewall_ips()]
            .elements
            .is_empty()
    );
}

fn node_port_service() -> (Vec<Object>, Vec<Object>) {
    (
        vec![service(
            "ns1",
            "svc1",
            json!({
                "type": "NodePort",
                "clusterIP": "172.30.0.41",
                "ports": [tcp("p80", 80, 3001)],
            }),
            &[],
        )],
        vec![slice(
            "ns1",
            "svc1",
            "p80",
            80,
            json!([endpoint("10.180.0.1", OTHER), endpoint("10.180.2.1", NODE)]),
        )],
    )
}

#[test]
fn node_ports_on_the_primary_address() {
    let (services, slices) = node_port_service();
    let fixture = Fixture::new().with(&services, &slices);
    let both = "10.180.0.1:80, 10.180.2.1:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, both, false),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            both,
            true,
        ),
        ("node to node port", NODE_IP, NODE_IP, 3001, both, true),
        (
            "secondary address has no node ports",
            EXTERNAL_CLIENT,
            NODE_IP_ALT,
            3001,
            "",
            false,
        ),
        (
            "loopback has no node ports",
            "127.0.0.1",
            "127.0.0.1",
            3001,
            "",
            false,
        ),
    ]);
}

#[test]
fn node_ports_on_listed_networks_and_on_all_addresses() {
    let (services, slices) = node_port_service();
    let both = "10.180.0.1:80, 10.180.2.1:80";
    let mut fixture = Fixture::new().with(&services, &slices);
    fixture.dataplane.node_port_addresses = Some(vec![
        Cidr::parse("192.168.0.0/24").unwrap(),
        Cidr::parse("192.168.1.0/24").unwrap(),
        Cidr::parse("2001:db8::/64").unwrap(),
    ]);
    fixture.flows(&[
        ("primary", EXTERNAL_CLIENT, NODE_IP, 3001, both, true),
        ("secondary", EXTERNAL_CLIENT, NODE_IP_ALT, 3001, both, true),
        (
            "outside the networks",
            EXTERNAL_CLIENT,
            EXTERNAL_IP,
            3001,
            "",
            false,
        ),
        // In a listed network, but not an address of this node.
        (
            "not local",
            EXTERNAL_CLIENT,
            "192.168.0.77",
            3001,
            "",
            false,
        ),
    ]);

    for all in [None, Some(vec![Cidr::parse("2001:db8::/64").unwrap()])] {
        // A list without networks of this family does not restrict it.
        fixture.dataplane.node_port_addresses = all;
        fixture.flows(&[
            ("primary", EXTERNAL_CLIENT, NODE_IP, 3001, both, true),
            ("secondary", EXTERNAL_CLIENT, NODE_IP_ALT, 3001, both, true),
            (
                "any local address",
                EXTERNAL_CLIENT,
                EXTERNAL_IP,
                3001,
                both,
                true,
            ),
            ("loopback", "127.0.0.1", "127.0.0.1", 3001, both, true),
            (
                "loopback from outside",
                EXTERNAL_CLIENT,
                "127.0.0.1",
                3001,
                "",
                false,
            ),
            (
                "not local",
                EXTERNAL_CLIENT,
                "192.168.0.77",
                3001,
                "",
                false,
            ),
        ]);
    }
}

#[test]
fn node_port_without_endpoints_rejects_only_on_node_port_addresses() {
    let (services, _) = node_port_service();
    let fixture = Fixture::new().with(&services, &[]);
    fixture.flows(&[
        ("primary", EXTERNAL_CLIENT, NODE_IP, 3001, "REJECT", false),
        ("secondary", EXTERNAL_CLIENT, NODE_IP_ALT, 3001, "", false),
    ]);
}

#[test]
fn node_ports_on_loopback_go_by_cluster_policy_and_refuse_without_endpoints() {
    let (_, slices) = node_port_service();
    let local = service(
        "ns1",
        "svc1",
        json!({
            "type": "NodePort",
            "clusterIP": "172.30.0.41",
            "externalTrafficPolicy": "Local",
            "ports": [tcp("p80", 80, 3001)],
        }),
        &[],
    );
    let mut fixture = Fixture::new().with(std::slice::from_ref(&local), &slices);
    fixture.dataplane.node_port_addresses = None;
    let both = "10.180.0.1:80, 10.180.2.1:80";
    fixture.flows(&[("loopback", "127.0.0.1", "127.0.0.1", 3001, both, true)]);

    let fixture = fixture.with(&[local], &[]);
    fixture.flows(&[
        ("loopback", "127.0.0.1", "127.0.0.1", 3001, "REJECT", false),
        ("another port", "127.0.0.1", "127.0.0.1", 3002, "", false),
    ]);
}

#[test]
fn a_port_of_the_node_itself_is_no_node_port() {
    let (services, slices) = node_port_service();
    for slices in [&slices[..], &[]] {
        let mut fixture = Fixture::new().with(&services, slices);
        fixture.dataplane.node_port_addresses = None;
        fixture.dataplane.own_ports = [3001].into();
        fixture.flows(&[
            ("from outside", EXTERNAL_CLIENT, NODE_IP, 3001, "", false),
            ("loopback", "127.0.0.1", "127.0.0.1", 3001, "", false),
        ]);
        let refused = fixture.plan().rejected;
        assert_eq!(refused.len(), 1);
        assert_eq!(refused.first().unwrap().wanted, Wanted::NodePort(3001));
    }
    let mut checked = external_policy("Local");
    assert_eq!(checked.plan().health_checks.len(), 1);
    checked.dataplane.own_ports = [30000].into();
    assert!(checked.plan().health_checks.is_empty());
    assert_eq!(checked.plan().rejected.len(), 1);
}

#[test]
fn a_node_port_without_endpoints_does_not_refuse_the_runtime_its_port() {
    let (services, slices) = node_port_service();
    let mut fixture = Fixture::new().with(&services, &[]);
    fixture.dataplane.node_port_addresses = None;
    fixture.dataplane.runtime_port = Some(3001);
    fixture.flows(&[
        ("loopback", "127.0.0.1", "127.0.0.1", 3001, "", false),
        ("from outside", EXTERNAL_CLIENT, NODE_IP, 3001, "", false),
    ]);
    let served = fixture.with(&services, &slices);
    let both = "10.180.0.1:80, 10.180.2.1:80";
    served.flows(&[("from outside", EXTERNAL_CLIENT, NODE_IP, 3001, both, true)]);
}

fn external_policy(policy: &str) -> Fixture {
    Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "LoadBalancer",
                "externalTrafficPolicy": policy,
                "clusterIP": "172.30.0.41",
                "externalIPs": [EXTERNAL_IP],
                "ports": [tcp("p80", 80, 3001)],
                "healthCheckNodePort": 30000,
            }),
            &["1.2.3.4"],
        )],
        &[slice(
            "ns1",
            "svc1",
            "p80",
            80,
            json!([endpoint("10.180.0.1", OTHER), endpoint("10.180.2.1", NODE)]),
        )],
    )
}

#[test]
fn external_traffic_policy_local_keeps_the_client_address() {
    let fixture = external_policy("Local");
    let both = "10.180.0.1:80, 10.180.2.1:80";
    let local = "10.180.2.1:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, both, false),
        ("pod to external IP", POD, EXTERNAL_IP, 80, both, false),
        (
            "external to external IP",
            EXTERNAL_CLIENT,
            EXTERNAL_IP,
            80,
            local,
            false,
        ),
        ("pod to LB", POD, "1.2.3.4", 80, both, false),
        (
            "external to LB",
            EXTERNAL_CLIENT,
            "1.2.3.4",
            80,
            local,
            false,
        ),
        ("pod to node port", POD, NODE_IP, 3001, both, false),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            local,
            false,
        ),
        ("node to LB", NODE_IP, "1.2.3.4", 80, both, true),
    ]);
    let plan = fixture.plan();
    assert_eq!(
        plan.health_checks,
        [(
            crate::cache::ServiceName::new("ns1", "svc1"),
            crate::plan::HealthCheck {
                port: 30000,
                local_endpoints: 1
            }
        )]
        .into()
    );
    assert_eq!(plan.no_local_endpoints_external, 0);
}

#[test]
fn external_traffic_policy_cluster_masquerades() {
    let fixture = external_policy("Cluster");
    let both = "10.180.0.1:80, 10.180.2.1:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, both, false),
        ("pod to external IP", POD, EXTERNAL_IP, 80, both, true),
        (
            "external to external IP",
            EXTERNAL_CLIENT,
            EXTERNAL_IP,
            80,
            both,
            true,
        ),
        ("pod to LB", POD, "1.2.3.4", 80, both, true),
        ("external to LB", EXTERNAL_CLIENT, "1.2.3.4", 80, both, true),
        ("pod to node port", POD, NODE_IP, 3001, both, true),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            both,
            true,
        ),
    ]);
    // Only a LoadBalancer with the Local policy is health checked.
    assert!(fixture.plan().health_checks.is_empty());
}

#[test]
fn external_policy_local_without_local_endpoints_drops_external_traffic_only() {
    let fixture = Fixture::new().with(
        &[service(
            "ns2",
            "svc2",
            json!({
                "type": "LoadBalancer",
                "externalTrafficPolicy": "Local",
                "clusterIP": "172.30.0.42",
                "externalIPs": ["192.168.99.22"],
                "ports": [tcp("p80", 80, 3001)],
                "healthCheckNodePort": 30000,
            }),
            &["1.2.3.4"],
        )],
        &[slice(
            "ns2",
            "svc2",
            "p80",
            80,
            json!([endpoint("10.180.0.2", OTHER)]),
        )],
    );
    let remote = "10.180.0.2:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.42", 80, remote, false),
        (
            "pod to LB short-circuits",
            POD,
            "1.2.3.4",
            80,
            remote,
            false,
        ),
        (
            "external to LB",
            EXTERNAL_CLIENT,
            "1.2.3.4",
            80,
            "DROP",
            false,
        ),
        (
            "external to external IP",
            EXTERNAL_CLIENT,
            "192.168.99.22",
            80,
            "DROP",
            false,
        ),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            "DROP",
            false,
        ),
    ]);
    let plan = fixture.plan();
    assert_eq!(plan.no_local_endpoints_external, 1);
    assert_eq!(plan.no_local_endpoints_internal, 0);
    assert_eq!(
        plan.health_checks.values().next().unwrap().local_endpoints,
        0
    );
}

fn internal_policy(policy: &str, endpoints: &[(&str, &str)]) -> Fixture {
    let endpoints: Vec<_> = endpoints
        .iter()
        .map(|(ip, node)| endpoint(ip, node))
        .collect();
    Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "clusterIP": "172.30.1.1",
                "internalTrafficPolicy": policy,
                "ports": [{ "protocol": "TCP", "port": 80 }],
            }),
            &[],
        )],
        &[slice("ns1", "svc1", "", 80, json!(endpoints))],
    )
}

#[test]
fn internal_traffic_policy() {
    let flow = |output: &'static str| [("pod to cluster IP", POD, "172.30.1.1", 80, output, false)];
    internal_policy(
        "Cluster",
        &[
            ("10.0.1.1", NODE),
            ("10.0.1.2", "node1"),
            ("10.0.1.3", "node2"),
        ],
    )
    .flows(&flow("10.0.1.1:80, 10.0.1.2:80, 10.0.1.3:80"));
    internal_policy(
        "Local",
        &[
            ("10.0.1.1", NODE),
            ("10.0.1.2", "node1"),
            ("10.0.1.3", "node2"),
        ],
    )
    .flows(&flow("10.0.1.1:80"));
    internal_policy(
        "Local",
        &[
            ("10.0.1.1", NODE),
            ("10.0.1.2", NODE),
            ("10.0.1.3", "node2"),
        ],
    )
    .flows(&flow("10.0.1.1:80, 10.0.1.2:80"));
    let none_local = internal_policy(
        "Local",
        &[
            ("10.0.1.1", "node0"),
            ("10.0.1.2", "node1"),
            ("10.0.1.3", "node2"),
        ],
    );
    none_local.flows(&flow("DROP"));
    assert_eq!(none_local.plan().no_local_endpoints_internal, 1);
    internal_policy("Local", &[]).flows(&flow("REJECT"));
}

fn terminating(policy: &str, endpoints: serde_json::Value) -> Fixture {
    Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "LoadBalancer",
                "clusterIP": "172.30.1.1",
                "externalTrafficPolicy": policy,
                "ports": [{ "protocol": "TCP", "port": 80, "nodePort": 30001 }],
                "healthCheckNodePort": 30002,
            }),
            &["1.2.3.4"],
        )],
        &[slice("ns1", "svc1", "", 80, endpoints)],
    )
}

#[test]
fn terminating_endpoints_with_local_policy() {
    let flows = |fixture: &Fixture, cluster: &'static str, lb: &'static str| {
        fixture.flows(&[
            ("pod to cluster IP", POD, "172.30.1.1", 80, cluster, false),
            ("external to LB", EXTERNAL_CLIENT, "1.2.3.4", 80, lb, false),
        ]);
    };
    flows(
        &terminating(
            "Local",
            json!([
                endpoint_in("10.0.1.1", NODE, true, true, false),
                endpoint_in("10.0.1.2", NODE, true, true, false),
                endpoint_in("10.0.1.3", NODE, false, true, true),
                endpoint_in("10.0.1.4", NODE, false, false, true),
                endpoint_in("10.0.1.5", "node-1", true, true, false),
            ]),
        ),
        "10.0.1.1:80, 10.0.1.2:80, 10.0.1.5:80",
        "10.0.1.1:80, 10.0.1.2:80",
    );
    // No ready endpoint here: those still serving while terminating take external traffic.
    let fallback = terminating(
        "Local",
        json!([
            endpoint_in("10.0.1.2", NODE, false, true, true),
            endpoint_in("10.0.1.3", NODE, false, true, true),
            endpoint_in("10.0.1.4", NODE, false, false, true),
            endpoint_in("10.0.1.5", "node-1", true, true, false),
        ]),
    );
    flows(&fallback, "10.0.1.5:80", "10.0.1.2:80, 10.0.1.3:80");
    // The health check counts ready endpoints only, so the load balancer drains the node.
    assert_eq!(
        fallback
            .plan()
            .health_checks
            .values()
            .next()
            .unwrap()
            .local_endpoints,
        0
    );
    flows(
        &terminating(
            "Local",
            json!([endpoint_in("10.0.1.5", "node-1", false, true, true)]),
        ),
        "10.0.1.5:80",
        "DROP",
    );
    flows(
        &terminating(
            "Local",
            json!([
                endpoint_in("10.0.1.5", NODE, false, false, true),
                endpoint_in("10.0.1.6", "node-1", false, false, true),
            ]),
        ),
        "REJECT",
        "REJECT",
    );
    flows(&terminating("Local", json!([])), "REJECT", "REJECT");
}

#[test]
fn terminating_endpoints_with_cluster_policy() {
    let flows = |fixture: &Fixture, output: &'static str, masquerade: bool| {
        fixture.flows(&[
            ("pod to cluster IP", POD, "172.30.1.1", 80, output, false),
            (
                "external to LB",
                EXTERNAL_CLIENT,
                "1.2.3.4",
                80,
                output,
                masquerade,
            ),
        ]);
    };
    flows(
        &terminating(
            "Cluster",
            json!([
                endpoint_in("10.0.1.1", NODE, true, true, false),
                endpoint_in("10.0.1.3", NODE, false, true, true),
                endpoint_in("10.0.1.4", NODE, false, false, true),
                endpoint_in("10.0.1.5", "node-1", true, true, false),
            ]),
        ),
        "10.0.1.1:80, 10.0.1.5:80",
        true,
    );
    flows(
        &terminating(
            "Cluster",
            json!([
                endpoint_in("10.0.1.2", NODE, false, true, true),
                endpoint_in("10.0.1.4", NODE, false, false, true),
                endpoint_in("10.0.1.5", "node-1", false, true, true),
            ]),
        ),
        "10.0.1.2:80, 10.0.1.5:80",
        true,
    );
    flows(
        &terminating(
            "Cluster",
            json!([endpoint_in("10.0.1.4", NODE, false, false, true)]),
        ),
        "REJECT",
        false,
    );
}

fn three_services(fixture: Fixture) -> Fixture {
    let lb = |name: &str, n: u8, extra: (&str, &str), ingress: &str| {
        let mut spec = json!({
            "type": "LoadBalancer",
            "clusterIP": format!("172.30.0.4{n}"),
            "ports": [tcp("p80", 80, 3000 + u16::from(n))],
            "healthCheckNodePort": 30000 + u16::from(n),
        });
        spec[extra.0] = extra.1.into();
        service(&format!("ns{n}"), name, spec, &[ingress])
    };
    let endpoints = |n: u8| {
        json!([
            endpoint(&format!("10.180.0.{n}"), NODE),
            endpoint(&format!("10.180.1.{n}"), "remote"),
        ])
    };
    fixture.with(
        &[
            lb("svc1", 1, ("externalTrafficPolicy", "Cluster"), "1.2.3.4"),
            lb("svc2", 2, ("externalTrafficPolicy", "Local"), "5.6.7.8"),
            lb("svc3", 3, ("internalTrafficPolicy", "Local"), "9.10.11.12"),
        ],
        &[
            slice("ns1", "svc1", "p80", 80, endpoints(1)),
            slice("ns2", "svc2", "p80", 80, endpoints(2)),
            slice("ns3", "svc3", "p80", 80, endpoints(3)),
        ],
    )
}

#[test]
fn masquerading_by_source_destination_and_policy() {
    let all1 = "10.180.0.1:80, 10.180.1.1:80";
    let all2 = "10.180.0.2:80, 10.180.1.2:80";
    let all3 = "10.180.0.3:80, 10.180.1.3:80";
    let local2 = "10.180.0.2:80";
    let local3 = "10.180.0.3:80";
    three_services(Fixture::new()).flows(&[
        ("pod to ClusterIP", POD, "172.30.0.41", 80, all1, false),
        ("pod to NodePort", POD, NODE_IP, 3001, all1, true),
        ("pod to LB", POD, "1.2.3.4", 80, all1, true),
        ("node to ClusterIP", NODE_IP, "172.30.0.41", 80, all1, true),
        ("node to NodePort", NODE_IP, NODE_IP, 3001, all1, true),
        ("node to LB", NODE_IP, "1.2.3.4", 80, all1, true),
        (
            "external to ClusterIP",
            EXTERNAL_CLIENT,
            "172.30.0.41",
            80,
            all1,
            true,
        ),
        (
            "external to NodePort",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            all1,
            true,
        ),
        ("external to LB", EXTERNAL_CLIENT, "1.2.3.4", 80, all1, true),
        (
            "pod to ClusterIP, eTP Local",
            POD,
            "172.30.0.42",
            80,
            all2,
            false,
        ),
        (
            "pod to NodePort, eTP Local",
            POD,
            NODE_IP,
            3002,
            all2,
            false,
        ),
        ("pod to LB, eTP Local", POD, "5.6.7.8", 80, all2, false),
        (
            "node to ClusterIP, eTP Local",
            NODE_IP,
            "172.30.0.42",
            80,
            all2,
            true,
        ),
        (
            "node to NodePort, eTP Local",
            NODE_IP,
            NODE_IP,
            3002,
            all2,
            true,
        ),
        ("node to LB, eTP Local", NODE_IP, "5.6.7.8", 80, all2, true),
        (
            "external to ClusterIP, eTP Local",
            EXTERNAL_CLIENT,
            "172.30.0.42",
            80,
            all2,
            true,
        ),
        (
            "external to NodePort, eTP Local",
            EXTERNAL_CLIENT,
            NODE_IP,
            3002,
            local2,
            false,
        ),
        (
            "external to LB, eTP Local",
            EXTERNAL_CLIENT,
            "5.6.7.8",
            80,
            local2,
            false,
        ),
        (
            "pod to ClusterIP, iTP Local",
            POD,
            "172.30.0.43",
            80,
            local3,
            false,
        ),
        ("pod to NodePort, iTP Local", POD, NODE_IP, 3003, all3, true),
        ("pod to LB, iTP Local", POD, "9.10.11.12", 80, all3, true),
        (
            "node to ClusterIP, iTP Local",
            NODE_IP,
            "172.30.0.43",
            80,
            local3,
            true,
        ),
        (
            "node to NodePort, iTP Local",
            NODE_IP,
            NODE_IP,
            3003,
            all3,
            true,
        ),
        (
            "node to LB, iTP Local",
            NODE_IP,
            "9.10.11.12",
            80,
            all3,
            true,
        ),
        (
            "external to ClusterIP, iTP Local",
            EXTERNAL_CLIENT,
            "172.30.0.43",
            80,
            local3,
            true,
        ),
        (
            "external to NodePort, iTP Local",
            EXTERNAL_CLIENT,
            NODE_IP,
            3003,
            all3,
            true,
        ),
        (
            "external to LB, iTP Local",
            EXTERNAL_CLIENT,
            "9.10.11.12",
            80,
            all3,
            true,
        ),
    ]);
}

#[test]
fn without_a_pod_cidr_nothing_is_known_to_be_local() {
    let mut fixture = Fixture::new();
    fixture.state.replace_nodes(&[node(&[], None)]);
    let all1 = "10.180.0.1:80, 10.180.1.1:80";
    let all2 = "10.180.0.2:80, 10.180.1.2:80";
    let local2 = "10.180.0.2:80";
    three_services(fixture).flows(&[
        ("pod to ClusterIP", POD, "172.30.0.41", 80, all1, false),
        ("node to ClusterIP", NODE_IP, "172.30.0.41", 80, all1, false),
        (
            "external to ClusterIP",
            EXTERNAL_CLIENT,
            "172.30.0.41",
            80,
            all1,
            false,
        ),
        (
            "external to NodePort",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            all1,
            true,
        ),
        // Pods cannot be told from external clients, so they get the Local policy too.
        (
            "pod to NodePort, eTP Local",
            POD,
            NODE_IP,
            3002,
            local2,
            false,
        ),
        ("pod to LB, eTP Local", POD, "5.6.7.8", 80, local2, false),
        ("node to LB, eTP Local", NODE_IP, "5.6.7.8", 80, all2, true),
    ]);
}

#[test]
fn session_affinity_routes_through_endpoint_chains() {
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({
                "type": "NodePort",
                "clusterIP": "172.30.0.41",
                "ports": [tcp("p80", 80, 3001)],
                "sessionAffinity": "ClientIP",
                "sessionAffinityConfig": { "clientIP": { "timeoutSeconds": 600 } },
            }),
            &[],
        )],
        &[slice(
            "ns1",
            "svc1",
            "p80",
            80,
            json!([
                endpoint("10.180.0.1", NODE),
                endpoint("10.180.1.1", "remote")
            ]),
        )],
    );
    let both = "10.180.0.1:80, 10.180.1.1:80";
    fixture.flows(&[
        ("pod to cluster IP", POD, "172.30.0.41", 80, both, false),
        (
            "external to node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            both,
            true,
        ),
        ("hairpin", "10.180.0.1", "172.30.0.41", 80, both, true),
    ]);
    let table = fixture.plan().ruleset;
    let affinity: Vec<_> = table
        .sets
        .iter()
        .filter(|(_, set)| {
            set.kind
                == crate::ruleset::SetKind::Affinity {
                    timeout_seconds: 600,
                }
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        affinity,
        [
            "affinity-ns1/svc1/tcp/p80__10.180.0.1/80",
            "affinity-ns1/svc1/tcp/p80__10.180.1.1/80"
        ]
    );
}

fn hinted(ip: &str, node: &str, zones: &[&str], nodes: &[&str]) -> serde_json::Value {
    let names = |names: &[&str]| -> Vec<_> { names.iter().map(|n| json!({ "name": n })).collect() };
    json!({
        "addresses": [ip],
        "nodeName": node,
        "hints": { "forZones": names(zones), "forNodes": names(nodes) },
    })
}

fn topology(zone: Option<&str>, endpoints: serde_json::Value) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.state.replace_nodes(&[node(&["10.0.0.0/8"], zone)]);
    fixture.with(
        &[service(
            "ns1",
            "svc1",
            json!({ "clusterIP": "172.30.1.1", "ports": [tcp("p80", 80, 0)] }),
            &[],
        )],
        &[slice("ns1", "svc1", "p80", 80, endpoints)],
    )
}

#[test]
fn topology_hints_narrow_the_endpoints() {
    let flow = |fixture: Fixture, output: &'static str| {
        fixture.flows(&[("pod to cluster IP", POD, "172.30.1.1", 80, output, false)]);
    };
    let zoned = || {
        json!([
            hinted("10.1.2.3", "a", &["zone-a"], &[]),
            hinted("10.1.2.4", "b", &["zone-b"], &[]),
            hinted("10.1.2.5", "c", &["zone-a"], &[]),
        ])
    };
    flow(
        topology(Some("zone-a"), zoned()),
        "10.1.2.3:80, 10.1.2.5:80",
    );
    // No endpoint for this zone, or no zone at all: the hints are ignored.
    flow(
        topology(Some("zone-c"), zoned()),
        "10.1.2.3:80, 10.1.2.4:80, 10.1.2.5:80",
    );
    flow(
        topology(None, zoned()),
        "10.1.2.3:80, 10.1.2.4:80, 10.1.2.5:80",
    );
    // One endpoint without a hint: the hints are ignored.
    flow(
        topology(
            Some("zone-a"),
            json!([
                hinted("10.1.2.3", "a", &["zone-a"], &[]),
                hinted("10.1.2.4", "b", &[], &[]),
            ]),
        ),
        "10.1.2.3:80, 10.1.2.4:80",
    );
    // Node hints come first.
    let both = || {
        json!([
            hinted("10.1.2.3", NODE, &["zone-a"], &[NODE]),
            hinted("10.1.2.4", "b", &["zone-a"], &["b"]),
            hinted("10.1.2.5", "c", &["zone-b"], &["c"]),
        ])
    };
    flow(topology(Some("zone-a"), both()), "10.1.2.3:80");
    // No endpoint hinted for this node: fall back to the zone.
    flow(
        topology(
            Some("zone-a"),
            json!([
                hinted("10.1.2.4", "b", &["zone-a"], &["b"]),
                hinted("10.1.2.5", "c", &["zone-b"], &["c"]),
            ]),
        ),
        "10.1.2.4:80",
    );
    // Unready endpoints neither need hints nor are chosen by them.
    flow(
        topology(
            Some("zone-a"),
            json!([
                hinted("10.1.2.3", "a", &["zone-a"], &[]),
                {
                    "addresses": ["10.1.2.9"],
                    "nodeName": "b",
                    "conditions": { "ready": false, "serving": true, "terminating": true },
                },
            ]),
        ),
        "10.1.2.3:80",
    );
}

#[test]
fn services_without_a_dataplane_are_ignored() {
    let fixture = Fixture::new().with(
        &[
            service("ns1", "headless", json!({ "clusterIP": "None", "ports": [tcp("p", 80, 0)] }), &[]),
            service(
                "ns1",
                "external-name",
                json!({ "type": "ExternalName", "externalName": "example.com" }),
                &[],
            ),
            service("ns1", "unallocated", json!({ "ports": [tcp("p", 80, 0)] }), &[]),
            // A load balancer that proxies by itself gets no rules for its address.
            object(&json!({
                "metadata": { "namespace": "ns1", "name": "proxy-mode" },
                "spec": { "type": "LoadBalancer", "clusterIP": "172.30.0.9", "ports": [tcp("p", 80, 0)] },
                "status": { "loadBalancer": { "ingress": [
                    { "ip": "1.2.3.4", "ipMode": "Proxy" },
                    { "ip": "1.2.3.5", "ipMode": "VIP" },
                    { "hostname": "lb.example.com" },
                ] } },
            })),
        ],
        &[
            slice("ns1", "headless", "p", 80, json!([endpoint("10.180.0.1", NODE)])),
            slice("ns1", "proxy-mode", "p", 80, json!([endpoint("10.180.0.2", NODE)])),
            // An FQDN slice has nothing to translate to.
            slice_named(
                "ns1",
                "proxy-mode",
                "fqdn",
                "FQDN",
                json!([{ "name": "p", "protocol": "TCP", "port": 80 }]),
                json!([{ "addresses": ["example.com"] }]),
            ),
        ],
    );
    assert_eq!(fixture.state.services.len(), 1);
    assert_eq!(fixture.state.slices.len(), 2);
    assert_eq!(fixture.plan().service_ports, 1);
    fixture.flows(&[
        ("cluster IP", POD, "172.30.0.9", 80, "10.180.0.2:80", false),
        (
            "proxy-mode ingress",
            EXTERNAL_CLIENT,
            "1.2.3.4",
            80,
            "",
            false,
        ),
        (
            "VIP ingress",
            EXTERNAL_CLIENT,
            "1.2.3.5",
            80,
            "10.180.0.2:80",
            true,
        ),
    ]);
}

#[test]
fn duplicate_and_malformed_endpoints() {
    let ports = || json!([{ "name": "p", "protocol": "TCP", "port": 80 }]);
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            json!({ "clusterIP": "172.30.0.41", "ports": [tcp("p", 80, 0)] }),
            &[],
        )],
        &[
            slice_named(
                "ns1",
                "svc1",
                "a",
                "IPv4",
                ports(),
                json!([
                    endpoint("10.180.0.1", NODE),
                    endpoint_in("10.180.0.2", NODE, false, true, true),
                    { "addresses": [] },
                    { "addresses": ["010.180.0.3"] },
                    { "addresses": ["fd00::1"] },
                ]),
            ),
            // The same pod listed again while it moves between slices: the entry that is
            // not terminating wins, in either order.
            slice_named(
                "ns1",
                "svc1",
                "b",
                "IPv4",
                ports(),
                json!([
                    endpoint_in("10.180.0.1", NODE, false, true, true),
                    endpoint("10.180.0.2", NODE),
                ]),
            ),
            // Ports the service cannot use.
            slice_named(
                "ns1",
                "svc1",
                "c",
                "IPv4",
                json!([{ "protocol": "TCP", "port": 80 }, { "name": "p", "protocol": "TCP" }]),
                json!([endpoint("10.180.0.9", NODE)]),
            ),
        ],
    );
    fixture.flows(&[(
        "cluster IP",
        POD,
        "172.30.0.41",
        80,
        "10.180.0.1:80, 10.180.0.2:80",
        false,
    )]);
}

#[test]
fn ipv6_services_get_an_ipv6_table() {
    let fixture = Fixture::family(Family::V6).with(
        &[
            service(
                "ns1",
                "svc1",
                json!({
                    "type": "NodePort",
                    "clusterIP": "172.30.0.41",
                    "clusterIPs": ["172.30.0.41", "fd00:172:30::41"],
                    "ipFamilies": ["IPv4", "IPv6"],
                    "externalIPs": ["192.168.99.22", "2001:db8:99::22"],
                    "ports": [tcp("p80", 80, 3001)],
                }),
                &[],
            ),
            service(
                "ns1",
                "v4only",
                json!({ "clusterIP": "172.30.0.42", "ports": [tcp("p80", 80, 0)] }),
                &[],
            ),
        ],
        &[
            slice(
                "ns1",
                "svc1",
                "p80",
                80,
                json!([endpoint("10.180.0.1", NODE)]),
            ),
            slice_named(
                "ns1",
                "svc1",
                "svc1-v6",
                "IPv6",
                json!([{ "name": "p80", "protocol": "TCP", "port": 80 }]),
                json!([
                    endpoint("fd00:10::1", NODE),
                    endpoint("fd00:10:1::1", "remote")
                ]),
            ),
        ],
    );
    let both = "[fd00:10::1]:80, [fd00:10:1::1]:80";
    assert_eq!(fixture.plan().service_ports, 1);
    fixture.flows(&[
        (
            "pod to cluster IP",
            "fd00:10::2",
            "fd00:172:30::41",
            80,
            both,
            false,
        ),
        ("hairpin", "fd00:10::1", "fd00:172:30::41", 80, both, true),
        (
            "external to node port",
            "2600:5200::1",
            "2001:db8::1",
            3001,
            both,
            true,
        ),
        (
            "external to external IP",
            "2600:5200::1",
            "2001:db8:99::22",
            80,
            both,
            true,
        ),
        (
            "node to cluster IP",
            "2001:db8::1",
            "fd00:172:30::41",
            80,
            both,
            true,
        ),
        (
            "wrong port",
            "fd00:10::2",
            "fd00:172:30::41",
            81,
            "REJECT",
            false,
        ),
        (
            "unallocated",
            "fd00:10::2",
            "fd00:172:30::99",
            80,
            "DROP",
            false,
        ),
        ("loopback node port", "::1", "::1", 3001, "", false),
    ]);
}
