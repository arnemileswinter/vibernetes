//! API objects are untrusted input: nothing in them may become nft syntax.

use serde_json::json;

use super::*;
use crate::ruleset::render;
use crate::transaction::transaction;

const HOSTILE: &[&str] = &[
    "x; flush ruleset",
    "x\nflush ruleset",
    "x\" ; flush ruleset ; add rule ip v8s-proxy services comment \"",
    "x } ; flush ruleset ; add element ip v8s-proxy cluster-ips { 1.1.1.1",
    "$(reboot)",
    "`reboot`",
    "x\\",
    "x#",
    "@cluster-ips",
    "x/../y",
    "10.0.0.1; drop",
    "1.2.3.4/0",
    "tcp . 80 : drop",
    "",
    " ",
    "\u{0}",
    "ж",
];

fn script(fixture: &Fixture) -> String {
    let table = fixture.plan().ruleset;
    render(
        table.family,
        table.mark,
        &transaction(None, &table, false).ops,
    )
}

/// Every line is one of the proxy's own commands on its own table, and holds no
/// character outside what those commands are made of.
#[track_caller]
fn assert_well_formed(script: &str) {
    for line in script.lines() {
        let command = line.split(" v8s-proxy").next().unwrap();
        let command = command
            .strip_suffix(" ip6")
            .or_else(|| command.strip_suffix(" ip"));
        let command = command.unwrap();
        assert!(
            [
                "add table",
                "delete table",
                "add chain",
                "add set",
                "add map",
                "add element",
                "add rule"
            ]
            .contains(&command),
            "{line:?}"
        );
        assert!(
            line.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _./:@{}!=,;\"-[]".contains(&b)),
            "{line:?}"
        );
        assert_eq!(line.matches('"').count() % 2, 0, "{line:?}");
        for word in ["flush", "ruleset", "reboot"] {
            assert!(!line.contains(word), "{line:?}");
        }
    }
}

#[test]
fn hostile_strings_in_any_field_cannot_reach_the_script() {
    let baseline = script(&Fixture::new());
    for hostile in HOSTILE {
        let named = |namespace: &str, name: &str, port: &str| {
            (
                service(
                    namespace,
                    name,
                    json!({
                        "type": "LoadBalancer",
                        "clusterIP": "172.30.0.41",
                        "ports": [tcp(port, 80, 3001)],
                    }),
                    &["1.2.3.4"],
                ),
                slice(
                    namespace,
                    name,
                    port,
                    80,
                    json!([endpoint("10.180.0.1", NODE)]),
                ),
            )
        };
        // In a name: the service port is not programmed at all.
        for (namespace, name, port) in [
            (*hostile, "svc", "p80"),
            ("ns", *hostile, "p80"),
            ("ns", "svc", *hostile),
        ] {
            if port.is_empty() {
                continue;
            }
            let (service, slice) = named(namespace, name, port);
            let fixture = Fixture::new().with(&[service], &[slice]);
            assert_eq!(
                script(&fixture),
                baseline,
                "{namespace:?} {name:?} {port:?}"
            );
        }

        // In a value: the value is dropped and the rest of the service still works.
        let fixture = Fixture::new().with(
            &[service(
                "ns",
                "svc",
                json!({
                    "type": "LoadBalancer",
                    "clusterIP": "172.30.0.41",
                    "externalIPs": [hostile, "192.168.99.22"],
                    "loadBalancerSourceRanges": [hostile, "203.0.113.0/25"],
                    "sessionAffinity": "ClientIP",
                    "ports": [
                        tcp("p80", 80, 3001),
                        { "name": "bad", "protocol": hostile, "port": 81 },
                    ],
                }),
                &[hostile, "1.2.3.4"],
            )],
            &[slice(
                "ns",
                "svc",
                "p80",
                80,
                json!([
                    endpoint("10.180.0.1", NODE),
                    endpoint(hostile, NODE),
                    {
                        "addresses": ["10.180.0.2"],
                        "nodeName": hostile,
                        "hints": { "forZones": [{ "name": hostile }], "forNodes": [{ "name": hostile }] },
                    },
                ]),
            )],
        );
        let script = script(&fixture);
        assert_well_formed(&script);
        if *hostile != "1.2.3.4/0" {
            fixture.flows(&[
                (
                    "cluster IP",
                    POD,
                    "172.30.0.41",
                    80,
                    "10.180.0.1:80, 10.180.0.2:80",
                    false,
                ),
                (
                    "external IP",
                    EXTERNAL_CLIENT,
                    "192.168.99.22",
                    80,
                    "10.180.0.1:80, 10.180.0.2:80",
                    true,
                ),
                (
                    "blocked",
                    EXTERNAL_CLIENT_BLOCKED,
                    "1.2.3.4",
                    80,
                    "DROP",
                    false,
                ),
            ]);
        }

        // In the node and the service networks.
        let mut fixture = Fixture::new();
        fixture
            .state
            .replace_nodes(&[node(&[hostile], Some(hostile))]);
        fixture
            .state
            .replace_service_cidrs(&[service_cidr("kubernetes", &[hostile])]);
        assert_well_formed(&self::script(&fixture));
    }
}

#[test]
fn a_cluster_ip_that_is_not_an_address_makes_no_service() {
    for hostile in HOSTILE {
        let fixture = Fixture::new().with(
            &[service(
                "ns",
                "svc",
                json!({ "clusterIP": hostile, "ports": [tcp("p", 80, 0)] }),
                &[],
            )],
            &[],
        );
        assert!(fixture.state.services.is_empty(), "{hostile:?}");
    }
}

#[test]
fn names_at_the_api_limits_fit() {
    let namespace = "n".repeat(63);
    let name = "s".repeat(63);
    let fixture = Fixture::family(Family::V6).with(
        &[service(
            &namespace,
            &name,
            json!({
                "clusterIP": "fd00:172:30::41",
                "sessionAffinity": "ClientIP",
                "ports": [{ "name": "p".repeat(15), "protocol": "SCTP", "port": 80 }],
            }),
            &[],
        )],
        &[slice_named(
            &namespace,
            &name,
            "x",
            "IPv6",
            json!([{ "name": "p".repeat(15), "protocol": "SCTP", "port": 65535 }]),
            json!([endpoint("fd00:1111:2222:3333:4444:5555:6666:7777", NODE)]),
        )],
    );
    let plan = fixture.plan();
    assert_eq!(plan.service_ports, 1);
    assert_well_formed(&script(&fixture));
    assert!(
        plan.ruleset
            .chains
            .keys()
            .all(|name| name.as_str().len() <= 255)
    );
    // Element comments are cut to what the kernel stores.
    let empty = Fixture::family(Family::V6).with(
        &[service(
            &namespace,
            &name,
            json!({ "clusterIP": "fd00:172:30::41", "ports": [tcp(&"p".repeat(15), 80, 0)] }),
            &[],
        )],
        &[],
    );
    let script = script(&empty);
    let longest = script.split('"').skip(1).step_by(2).map(str::len).max();
    assert_eq!(longest, Some(128));
}

#[test]
fn services_that_differ_only_in_a_separator_do_not_share_chains() {
    let make = |namespace: &str, name: &str, ip: &str| {
        (
            service(
                namespace,
                name,
                json!({ "clusterIP": ip, "ports": [tcp("p", 80, 0)] }),
                &[],
            ),
            slice(
                namespace,
                name,
                "p",
                80,
                json!([endpoint("10.180.0.1", NODE)]),
            ),
        )
    };
    let (a, a_slice) = make("a.b", "c", "172.30.0.1");
    let (b, b_slice) = make("a", "b.c", "172.30.0.2");
    let fixture = Fixture::new().with(&[a, b], &[a_slice, b_slice]);
    let chains: Vec<_> = fixture
        .plan()
        .ruleset
        .chains
        .keys()
        .filter(|name| name.as_str().starts_with("service-a"))
        .map(|name| name.as_str().to_owned())
        .collect();
    assert_eq!(chains, ["service-a.b/c/tcp/p", "service-a/b.c/tcp/p"]);
}
