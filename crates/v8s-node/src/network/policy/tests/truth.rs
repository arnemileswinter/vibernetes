//! The reachability tables of the upstream NetworkPolicy tests, held against the compiled
//! rulesets of a two-node cluster and against the reading of the API.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::*;

const TCP: Protocol = Protocol::Tcp;
const UDP: Protocol = Protocol::Udp;
const SCTP: Protocol = Protocol::Sctp;

/// Who is expected to reach whom. Patterns are `*`, `x/*` and `x/a`.
struct Reach(BTreeMap<(String, String), bool>);

fn matches(pattern: &str, pod: &str) -> bool {
    pattern == "*"
        || pattern == pod
        || pattern
            .strip_suffix('*')
            .is_some_and(|ns| pod.starts_with(ns))
}

impl Reach {
    fn all(world: &World) -> Self {
        let pods: Vec<String> = world
            .cluster
            .pods
            .keys()
            .map(|(namespace, name)| format!("{namespace}/{name}"))
            .collect();
        Self(
            pods.iter()
                .flat_map(|from| {
                    pods.iter()
                        .map(move |to| ((from.clone(), to.clone()), true))
                })
                .collect(),
        )
    }

    fn expect(mut self, from: &str, to: &str, connected: bool) -> Self {
        for ((have_from, have_to), value) in &mut self.0 {
            if matches(from, have_from) && matches(to, have_to) {
                *value = connected;
            }
        }
        self
    }
}

fn validate(world: &World, port: u16, protocol: Protocol, reach: &Reach) {
    let rulesets = world.rulesets();
    for ((from, to), expected) in &reach.0 {
        for (src, dst) in world.ips(from).into_iter().zip(world.ips(to)) {
            let packet = Packet {
                src,
                dst,
                protocol: Some(protocol),
                port,
            };
            assert_eq!(
                world.delivers(&rulesets, &packet),
                *expected,
                "ruleset: {from} to {to} ({dst}) {protocol:?} {port}"
            );
            assert_eq!(
                world.allows(&packet),
                *expected,
                "API: {from} to {to} ({dst}) {protocol:?} {port}"
            );
        }
    }
}

fn pod(name: &str) -> Value {
    json!({"matchLabels": {"pod": name}})
}

fn namespace(name: &str) -> Value {
    json!({"matchLabels": {"ns": name}})
}

fn namespace_not(name: &str) -> Value {
    json!({"matchExpressions": [{"key": "ns", "operator": "NotIn", "values": [name]}]})
}

fn ingress(selector: &Value, rules: &Value) -> Value {
    json!({"podSelector": selector, "policyTypes": ["Ingress"], "ingress": rules})
}

fn egress(selector: &Value, rules: &Value) -> Value {
    json!({"podSelector": selector, "policyTypes": ["Egress"], "egress": rules})
}

/// One address block per address of the pod, each holding only that address.
fn only(world: &World, pod: &str) -> Vec<Value> {
    world
        .ips(pod)
        .iter()
        .map(|ip| json!({"ipBlock": {"cidr": format!("{ip}/{}", Family::of(ip).bits())}}))
        .collect()
}

/// Per address of the pod, a block of a sixteenth of all addresses without that address.
fn large_except(world: &World, pod: &str) -> Vec<Value> {
    world
        .ips(pod)
        .iter()
        .map(|ip| {
            let (large, bits) = match ip {
                IpAddr::V4(_) => ("0.0.0.0/4", 32),
                IpAddr::V6(_) => ("f000::/4", 128),
            };
            json!({"ipBlock": {"cidr": large, "except": [format!("{ip}/{bits}")]}})
        })
        .collect()
}

#[test]
fn default_deny_ingress() {
    for protocol in [TCP, UDP, SCTP] {
        let mut world = World::model(&["x/a", "x/b", "y/a", "y/b"]);
        world.policy("x", "deny-ingress", &ingress(&json!({}), &json!([])));
        validate(
            &world,
            80,
            protocol,
            &Reach::all(&world).expect("*", "x/*", false),
        );
    }
}

#[test]
fn default_deny_all() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy(
        "x",
        "deny-all",
        &json!({"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []}),
    );
    let reach = Reach::all(&world)
        .expect("*", "x/*", false)
        .expect("x/*", "*", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn ingress_from_pods_of_the_namespace_by_pod_selector() {
    for from in [
        json!({"podSelector": pod("b")}),
        json!({"podSelector": {"matchExpressions": [{"key": "pod", "operator": "In", "values": ["b"]}]}}),
    ] {
        let mut world = World::model(&["x/a", "x/b", "x/c", "y/a"]);
        world.policy(
            "x",
            "x-a-allows-x-b",
            &ingress(&pod("a"), &json!([{"from": [from]}])),
        );
        let reach = Reach::all(&world)
            .expect("*", "x/a", false)
            .expect("x/b", "x/a", true);
        validate(&world, 80, TCP, &reach);
    }
}

#[test]
fn allow_for_one_target_beside_a_default_deny() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy("x", "deny-all", &ingress(&json!({}), &json!([])));
    world.policy(
        "x",
        "allow-all-to-a",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"podSelector": {}, "namespaceSelector": {}}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("*", "x/a", true)
        .expect("*", "x/b", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn ingress_from_all_namespaces() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "z/a"]);
    world.policy(
        "x",
        "allow-from-another-ns",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": {"matchLabels": {}}}]}]),
        ),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
}

#[test]
fn ingress_from_one_other_namespace() {
    for selector in [
        namespace("y"),
        json!({"matchExpressions": [{"key": "ns", "operator": "In", "values": ["y"]}]}),
        json!({"matchLabels": {"kubernetes.io/metadata.name": "y"}}),
    ] {
        let mut world = World::model(&["x/a", "x/b", "y/a", "z/a"]);
        world.policy(
            "x",
            "allow-client-a-via-ns-selector",
            &ingress(
                &pod("a"),
                &json!([{"from": [{"namespaceSelector": selector}]}]),
            ),
        );
        let reach = Reach::all(&world)
            .expect("x/*", "x/a", false)
            .expect("z/*", "x/a", false);
        validate(&world, 80, TCP, &reach);
    }
}

#[test]
fn pod_selector_or_namespace_selector() {
    let mut world = World::model(&["x/a", "x/b", "x/c", "y/a"]);
    world.policy(
        "x",
        "allow-ns-y-match-selector",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": namespace_not("x")}, {"podSelector": pod("b")}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("x/a", "x/a", false)
        .expect("x/c", "x/a", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn pod_selector_and_namespace_selector() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "y/b", "z/b"]);
    world.policy(
        "x",
        "allow-ns-y-podselector-and-nsselector",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": namespace_not("x"), "podSelector": pod("b")}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("y/b", "x/a", true)
        .expect("z/b", "x/a", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn several_pods_in_several_namespaces() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "y/b", "y/c"]);
    let pods =
        json!({"matchExpressions": [{"key": "pod", "operator": "In", "values": ["b", "c"]}]});
    world.policy(
        "x",
        "allow-ns-y-z-pod-b-c",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": namespace_not("x"), "podSelector": pods}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("x/*", "x/a", false)
        .expect("y/a", "x/a", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn any_of_several_pod_selectors() {
    let mut world = World::model(&["x/a", "x/b", "x/c"]);
    world.policy(
        "x",
        "allow-ns-x-pod-b-c",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"podSelector": pod("b")}, {"podSelector": pod("c")}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("x/b", "x/a", true)
        .expect("x/c", "x/a", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn one_pod_of_another_namespace() {
    for (protocol, pods) in [
        (TCP, &["x/a", "x/b", "y/a", "y/b", "z/a"][..]),
        (UDP, &["x/a", "x/b", "y/a"]),
        (SCTP, &["x/a", "x/b", "y/a"]),
    ] {
        let mut world = World::model(pods);
        world.policy(
            "x",
            "allow-ns-y-pod-a-via-namespace-pod-selector",
            &ingress(
                &pod("a"),
                &json!([{"from": [{"namespaceSelector": namespace("y"), "podSelector": pod("a")}]}]),
            ),
        );
        let reach = Reach::all(&world)
            .expect("*", "x/a", false)
            .expect("y/a", "x/a", true);
        validate(&world, 80, protocol, &reach);
    }
}

fn port_81_from_y(protocol: &str) -> Value {
    ingress(
        &pod("a"),
        &json!([{"from": [{"namespaceSelector": namespace("y")}], "ports": [{"port": 81, "protocol": protocol}]}]),
    )
}

#[test]
fn ports() {
    for (protocol, name, pods) in [
        (TCP, "TCP", &["x/a", "x/b", "y/a", "y/b", "z/a"][..]),
        (UDP, "UDP", &["x/a", "x/b", "y/a", "z/a"]),
        (SCTP, "SCTP", &["x/a", "x/b", "y/a", "z/a"]),
    ] {
        let mut world = World::model(pods);
        world.policy("x", "allow-client-a-via-ns-selector", &port_81_from_y(name));
        let reach = Reach::all(&world)
            .expect("x/*", "x/a", false)
            .expect("y/*", "x/a", true)
            .expect("z/*", "x/a", false);
        validate(&world, 81, protocol, &reach);
    }
}

#[test]
fn stacked_policies_with_overlapping_pod_selectors() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "y/b", "z/a"]);
    world.policy(
        "x",
        "allow-client-a-via-ns-selector",
        &port_81_from_y("TCP"),
    );
    let allow = |world: &World| {
        Reach::all(world)
            .expect("x/*", "x/a", false)
            .expect("y/*", "x/a", true)
            .expect("z/*", "x/a", false)
    };
    validate(&world, 81, TCP, &allow(&world));
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
    world.policy(
        "x",
        "allow-client-a-via-ns-selector-80",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": namespace("y")}], "ports": [{"port": 80, "protocol": "TCP"}]}]),
        ),
    );
    validate(&world, 80, TCP, &allow(&world));
}

#[test]
fn allow_all() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy(
        "x",
        "allow-all",
        &ingress(&json!({"matchLabels": {}}), &json!([{}])),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
    validate(&world, 81, TCP, &Reach::all(&world));
}

#[test]
fn ingress_on_one_named_port() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy(
        "x",
        "allow-all",
        &ingress(&json!({}), &json!([{"ports": [{"port": "serve-81-tcp"}]}])),
    );
    validate(&world, 81, TCP, &Reach::all(&world));
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/*", false),
    );
}

#[test]
fn ingress_from_a_namespace_on_one_named_port() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "z/a"]);
    world.policy(
        "x",
        "allow-client-a-via-ns-selector-80",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": namespace("y")}],
                "ports": [{"port": "serve-80-tcp", "protocol": "TCP"}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("x/*", "x/a", false)
        .expect("z/*", "x/a", false);
    validate(&world, 80, TCP, &reach);
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
}

#[test]
fn egress_on_one_named_port() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-egress",
        &egress(&json!({}), &json!([{"ports": [{"port": "serve-80-tcp"}]}])),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("x/*", "*", false),
    );
}

#[test]
fn a_named_port_nobody_has_allows_no_port() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-ingress-on-nonexistent-port",
        &ingress(
            &pod("a"),
            &json!([{"ports": [{"port": "no-such-port", "protocol": "TCP"}]}]),
        ),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
}

#[test]
fn an_updated_policy_is_enforced() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-all-mutate-to-deny-all",
        &ingress(&json!({}), &json!([{}])),
    );
    validate(&world, 81, TCP, &Reach::all(&world));
    world.policy(
        "x",
        "allow-all-mutate-to-deny-all",
        &ingress(&json!({}), &json!([])),
    );
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("*", "x/*", false),
    );
}

#[test]
fn ingress_from_an_updated_namespace() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-client-a-via-ns-selector",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"namespaceSelector": {"matchLabels": {"ns2": "updated"}}}]}]),
        ),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
    world.namespace("y", &[("ns", "y"), ("ns2", "updated")]);
    let reach = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("y/*", "*", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn ingress_from_an_updated_pod() {
    let mut world = World::model(&["x/a", "x/b"]);
    world.policy(
        "x",
        "allow-client-a-via-pod-selector",
        &ingress(
            &pod("a"),
            &json!([{"from": [{"podSelector": {"matchLabels": {"pod": "b", "pod2": "updated"}}}]}]),
        ),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
    let b = world.cluster.pods.get_mut(&key("x", "b")).unwrap();
    b.labels = labels(&[("pod", "b"), ("pod2", "updated")]);
    let reach = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("x/b", "x/a", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn an_empty_pod_selector_is_the_policys_namespace() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "z/a"]);
    world.policy(
        "x",
        "deny-empty-policy",
        &ingress(
            &json!({}),
            &json!([{"from": [{"podSelector": {"matchLabels": {}}}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("y/*", "x/*", false)
        .expect("z/*", "x/*", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn ingress_denied_to_an_updated_pod() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "deny-ingress-via-label-selector",
        &ingress(&json!({"matchLabels": {"target": "isolated"}}), &json!([])),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
    let a = world.cluster.pods.get_mut(&key("x", "a")).unwrap();
    a.labels = labels(&[("pod", "a"), ("target", "isolated")]);
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
}

#[test]
fn egress_denied_by_pod_selector_and_for_a_namespace() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy("x", "deny-egress-pod-a", &egress(&pod("a"), &json!([])));
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("x/a", "*", false),
    );
    world.policy("x", "deny-egress-ns-x", &egress(&json!({}), &json!([])));
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("x/*", "*", false),
    );
}

#[test]
fn ingress_and_egress_in_one_policy() {
    let mut world = World::model(&["x/a", "x/b", "x/c", "y/a"]);
    world.policy(
        "x",
        "allow-client-a-via-pod-selector",
        &json!({
            "podSelector": pod("a"),
            "policyTypes": ["Egress", "Ingress"],
            "ingress": [{"from": [{"podSelector": pod("b")}]}],
            "egress": [{"ports": [{"port": 80}]}],
        }),
    );
    let port_80 = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("x/b", "x/a", true);
    validate(&world, 80, TCP, &port_80);
    let port_81 = Reach::all(&world)
        .expect("*", "x/a", false)
        .expect("x/a", "*", false)
        .expect("x/b", "x/a", true);
    validate(&world, 81, TCP, &port_81);
}

#[test]
fn egress_denied_at_the_client_though_the_server_allows() {
    let mut world = World::model(&["x/a", "y/a", "y/b"]);
    world.policy(
        "x",
        "allow-to-ns-y-pod-a",
        &egress(
            &pod("a"),
            &json!([{"to": [{"namespaceSelector": namespace("y"), "podSelector": pod("a")}]}]),
        ),
    );
    let from_x_a =
        json!([{"from": [{"namespaceSelector": namespace("x"), "podSelector": pod("a")}]}]);
    world.policy(
        "y",
        "allow-from-xa-on-ya-match-selector",
        &ingress(&pod("a"), &from_x_a),
    );
    world.policy(
        "y",
        "allow-from-xa-on-yb-match-selector",
        &ingress(&pod("b"), &from_x_a),
    );
    let reach = Reach::all(&world)
        .expect("x/a", "*", false)
        .expect("*", "y/a", false)
        .expect("x/a", "y/a", true)
        .expect("*", "y/b", false);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn egress_to_one_pod_of_another_namespace() {
    let mut world = World::model(&["x/a", "y/a", "y/b"]);
    world.policy(
        "x",
        "allow-to-ns-y-pod-a",
        &egress(
            &pod("a"),
            &json!([{"to": [{"namespaceSelector": namespace("y"), "podSelector": pod("a")}]}]),
        ),
    );
    let reach = Reach::all(&world)
        .expect("x/a", "*", false)
        .expect("x/a", "y/a", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn any_port_of_one_protocol() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-ingress-by-proto",
        &ingress(&pod("a"), &json!([{"ports": [{"protocol": "TCP"}]}])),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
    validate(
        &world,
        80,
        UDP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
}

#[test]
fn an_allow_all_policy_wins_over_narrower_ones() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-ingress-port-80",
        &ingress(&json!({}), &json!([{"ports": [{"port": 80}]}])),
    );
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("*", "x/*", false),
    );
    world.policy("x", "allow-ingress", &ingress(&json!({}), &json!([{}])));
    validate(&world, 81, TCP, &Reach::all(&world));

    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "allow-egress-port-80",
        &egress(&json!({}), &json!([{"ports": [{"port": 80}]}])),
    );
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("x/*", "*", false),
    );
    world.policy("x", "allow-egress", &egress(&json!({}), &json!([{}])));
    validate(&world, 81, TCP, &Reach::all(&world));
}

#[test]
fn deleted_policies_are_no_longer_enforced() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy(
        "x",
        "deny-all",
        &json!({"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}),
    );
    let reach = Reach::all(&world)
        .expect("x/*", "*", false)
        .expect("*", "x/*", false);
    validate(&world, 80, TCP, &reach);
    world.cluster.policies.clear();
    validate(&world, 80, TCP, &Reach::all(&world));
}

#[test]
fn egress_to_an_address_block() {
    let mut world = World::model(&["x/a", "y/a", "y/b"]);
    world.policy(
        "x",
        "allow-client-a-via-cidr-egress-rule",
        &egress(&pod("a"), &json!([{"to": only(&world, "y/b")}])),
    );
    let reach = Reach::all(&world)
        .expect("x/a", "*", false)
        .expect("x/a", "y/b", true);
    validate(&world, 80, TCP, &reach);
}

#[test]
fn the_exception_of_an_address_block() {
    let mut world = World::model(&["x/a", "x/b", "x/c"]);
    world.policy(
        "x",
        "allow-client-a-via-cidr-egress-rule",
        &egress(&pod("a"), &json!([{"to": large_except(&world, "x/b")}])),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("x/a", "x/b", false),
    );
    // An address that one rule excepts and another allows is allowed.
    world.policy(
        "x",
        "allow-client-a-via-cidr-egress-rule",
        &egress(&pod("a"), &json!([{"to": only(&world, "x/b")}])),
    );
    let reach = Reach::all(&world)
        .expect("x/a", "*", false)
        .expect("x/a", "x/b", true);
    validate(&world, 80, TCP, &reach);
    world.policy(
        "x",
        "allow-client-a-via-cidr-egress-rule",
        &egress(
            &pod("a"),
            &json!([{"to": large_except(&world, "x/b")}, {"to": only(&world, "x/b")}]),
        ),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
}

#[test]
fn ingress_and_egress_are_decided_apart() {
    let mut world = World::model(&["x/a", "x/b", "y/a"]);
    world.policy(
        "x",
        "allow-egress-for-target",
        &egress(&pod("a"), &json!([{}])),
    );
    validate(&world, 80, TCP, &Reach::all(&world));
    world.policy(
        "x",
        "deny-ingress-via-label-selector",
        &ingress(&pod("a"), &json!([])),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("*", "x/a", false),
    );
}

#[test]
fn one_protocol_is_not_another() {
    let mut world = World::model(&["x/a", "y/a"]);
    world.policy("x", "deny-ingress", &ingress(&json!({}), &json!([])));
    world.policy(
        "x",
        "allow-only-sctp-ingress-on-port-81",
        &ingress(
            &pod("a"),
            &json!([{"ports": [{"port": 81, "protocol": "SCTP"}]}]),
        ),
    );
    validate(
        &world,
        81,
        TCP,
        &Reach::all(&world).expect("*", "x/*", false),
    );

    for (name, port) in [("SCTP", 80), ("UDP", 81)] {
        let mut world = World::model(&["x/a", "y/a"]);
        world.policy(
            "x",
            "allow-only-one-protocol",
            &ingress(
                &pod("a"),
                &json!([{"ports": [{"port": port, "protocol": name}]}]),
            ),
        );
        validate(
            &world,
            81,
            TCP,
            &Reach::all(&world).expect("*", "x/a", false),
        );
    }
}

#[test]
fn egress_by_the_name_label_of_namespaces() {
    let mut world = World::model(&["x/a", "x/b", "y/a", "z/a"]);
    let not_y = json!({"matchExpressions": [
        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["y"]}]});
    world.policy(
        "x",
        "allow-ns-y-match-selector-for-immutable-ns-label",
        &egress(&pod("a"), &json!([{"to": [{"namespaceSelector": not_y}]}])),
    );
    validate(
        &world,
        80,
        TCP,
        &Reach::all(&world).expect("x/a", "y/*", false),
    );
}
