use k8s_openapi::api::discovery::v1::ForNode;
use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_api::client::cache::ObjectKey;

use super::topology::{
    Allocation, CpuRatios, ZoneCounts, cpu_ratios, exchange, is_overloaded, redistribute,
    valid_hints,
};
use super::*;
use crate::endpointslice::pod::EndpointPod;
use crate::endpointslice::reconcile;
use crate::endpointslice::tests::{endpoint_pod, nothing_to_do, pod, service, view};

const DISABLED: &str = "TopologyAwareHintsDisabled";
const ENABLED: &str = "TopologyAwareHintsEnabled";

/// An endpoint without a hint; empty strings stand for no zone and no node.
fn endpoint(zone: &str, node: &str, ready: Option<bool>) -> Endpoint {
    let given = |name: &str| Some(name.to_owned()).filter(|name| !name.is_empty());
    Endpoint {
        addresses: vec!["10.0.0.1".to_owned()],
        conditions: Some(k8s_openapi::api::discovery::v1::EndpointConditions {
            ready,
            ..Default::default()
        }),
        zone: given(zone),
        node_name: given(node),
        ..Endpoint::default()
    }
}

fn hinted(zone: &str, node: &str, ready: Option<bool>, zones: &[&str], nodes: &[&str]) -> Endpoint {
    let zones = zones.iter().map(|name| ForZone {
        name: (*name).to_owned(),
    });
    let nodes = nodes.iter().map(|name| ForNode {
        name: (*name).to_owned(),
    });
    Endpoint {
        hints: Some(EndpointHints {
            for_zones: Some(zones.collect()),
            for_nodes: Some(nodes.collect()),
        }),
        ..endpoint(zone, node, ready)
    }
}

fn ready(zone: &str, node: &str) -> Endpoint {
    endpoint(zone, node, Some(true))
}

fn slice(name: &str, endpoints: Vec<Endpoint>) -> EndpointSlice {
    let mut slice = EndpointSlice {
        endpoints: Some(endpoints),
        ..EndpointSlice::default()
    };
    slice.metadata.name = Some(name.to_owned());
    slice
}

/// The hints of each endpoint as `zones/nodes`, `-` for none.
fn shown(slices: &[EndpointSlice]) -> Vec<Vec<String>> {
    let show = |endpoint: &Endpoint| {
        let Some(hints) = &endpoint.hints else {
            return "-".to_owned();
        };
        let zones: Vec<_> = hints.for_zones.iter().flatten().map(|z| &*z.name).collect();
        let nodes: Vec<_> = hints.for_nodes.iter().flatten().map(|n| &*n.name).collect();
        format!("{}/{}", zones.join("+"), nodes.join("+"))
    };
    slices
        .iter()
        .map(|slice| endpoints_of(slice).iter().map(show).collect())
        .collect()
}

fn web(annotations: Value, traffic_distribution: Option<&str>) -> ServiceView {
    let mut body = service(
        "web",
        json!({
            "selector": {"app": "web"},
            "ports": [{"name": "http", "port": 80, "targetPort": "http"}],
            "trafficDistribution": traffic_distribution,
        }),
    );
    body["metadata"]["annotations"] = annotations;
    view(&body)
}

/// The slices to create and to update with the hints on them, and the events.
fn assigned(
    topology: &TopologyCache,
    service: &ServiceView,
    create: Vec<Vec<Endpoint>>,
    update: Vec<Vec<Endpoint>>,
    unchanged: Vec<Vec<Endpoint>>,
) -> Plan {
    let named = |prefix: &str, slices: Vec<Vec<Endpoint>>| -> Vec<EndpointSlice> {
        let slices = slices.into_iter().enumerate();
        slices
            .map(|(index, endpoints)| slice(&format!("{prefix}{index}"), endpoints))
            .collect()
    };
    let mut plan = Plan {
        create: named("create", create),
        update: named("update", update),
        ..Plan::default()
    };
    let mut existing = plan.update.clone();
    existing.extend(named("unchanged", unchanged));
    let existing: Vec<&EndpointSlice> = existing.iter().collect();
    assign(topology, service, AddressType::IPv4, &existing, &mut plan);
    plan
}

#[test]
fn the_annotation_table() {
    let cases = [
        (json!(null), false),
        (json!({"topology-hints": "enabled"}), false),
        (json!({TOPOLOGY_AWARE_HINTS: "enabled"}), false),
        (json!({TOPOLOGY_AWARE_HINTS: "aUto"}), false),
        (json!({TOPOLOGY_AWARE_HINTS: "auto"}), true),
        (json!({TOPOLOGY_AWARE_HINTS: "Auto"}), true),
        (json!({TOPOLOGY_AWARE_HINTS: "disabled"}), false),
        (json!({TOPOLOGY_MODE: "enabled"}), false),
        (json!({TOPOLOGY_MODE: "aUto"}), false),
        (json!({TOPOLOGY_MODE: "auto"}), true),
        (json!({TOPOLOGY_MODE: "Auto"}), true),
        (json!({TOPOLOGY_MODE: "disabled"}), false),
        (
            json!({TOPOLOGY_MODE: "disabled", TOPOLOGY_AWARE_HINTS: "auto"}),
            true,
        ),
        (
            json!({TOPOLOGY_MODE: "auto", TOPOLOGY_AWARE_HINTS: "disabled"}),
            false,
        ),
    ];
    for (annotations, enabled) in cases {
        let service = web(annotations.clone(), None).service;
        assert_eq!(
            is_topology_aware(service.metadata.annotations.as_ref()),
            enabled,
            "{annotations}"
        );
    }
}

#[test]
fn traffic_distribution_hints_new_and_changed_slices() {
    let create = |zone: fn(&'static str) -> &'static str| {
        vec![
            vec![
                ready(zone("zone-a"), "node-1"),
                ready(zone("zone-b"), "node-2"),
            ],
            vec![
                ready(zone("zone-a"), "node-3"),
                ready(zone("zone-b"), "node-4"),
            ],
        ]
    };
    let update = |zone: fn(&'static str) -> &'static str| {
        vec![
            vec![
                ready(zone("zone-a"), "node-5"),
                ready(zone("zone-a"), "node-6"),
            ],
            vec![
                ready(zone("zone-b"), "node-7"),
                ready(zone("zone-c"), "node-8"),
            ],
        ]
    };
    let zoned: fn(&'static str) -> &'static str = |zone| zone;
    let unzoned: fn(&'static str) -> &'static str = |_| "";
    let same_zone = [
        [["zone-a/", "zone-b/"], ["zone-a/", "zone-b/"]],
        [["zone-a/", "zone-a/"], ["zone-b/", "zone-c/"]],
    ];
    let cases = [
        ("PreferClose", zoned, same_zone),
        ("PreferSameZone", zoned, same_zone),
        (
            "PreferSameNode",
            zoned,
            [
                [
                    ["zone-a/node-1", "zone-b/node-2"],
                    ["zone-a/node-3", "zone-b/node-4"],
                ],
                [
                    ["zone-a/node-5", "zone-a/node-6"],
                    ["zone-b/node-7", "zone-c/node-8"],
                ],
            ],
        ),
        ("PreferClose", unzoned, [[["-", "-"]; 2]; 2]),
        (
            "PreferSameNode",
            unzoned,
            [
                [["/node-1", "/node-2"], ["/node-3", "/node-4"]],
                [["/node-5", "/node-6"], ["/node-7", "/node-8"]],
            ],
        ),
    ];
    for (distribution, zone, [created, updated]) in cases {
        let plan = assigned(
            &TopologyCache::default(),
            &web(json!({}), Some(distribution)),
            create(zone),
            update(zone),
            vec![],
        );
        assert_eq!(shown(&plan.create), created, "{distribution}");
        assert_eq!(shown(&plan.update), updated, "{distribution}");
        assert!(plan.events.is_empty());
    }
}

#[test]
fn traffic_distribution_corrects_and_removes_hints() {
    let with = |zone: &str, node: &str, hint: &str| hinted(zone, node, Some(true), &[hint], &[]);
    let run = |distribution, create, update, unchanged| {
        let service = web(json!({}), distribution);
        let plan = assigned(
            &TopologyCache::default(),
            &service,
            create,
            update,
            unchanged,
        );
        (shown(&plan.create), shown(&plan.update))
    };

    let (_, updated) = run(
        Some("PreferClose"),
        vec![],
        vec![vec![with("zone-a", "node-1", "zone-b")]],
        vec![
            vec![with("zone-b", "node-2", "zone-c")],
            vec![ready("zone-c", "node-3")],
            vec![with("zone-d", "node-4", "zone-d")],
        ],
    );
    assert_eq!(updated, [["zone-a/"], ["zone-b/"], ["zone-c/"]]);

    // Endpoints that are not ready cause no update.
    for ready in [Some(false), None] {
        let unready = vec![vec![endpoint("zone-b", "node-2", ready)]];
        let (_, updated) = run(Some("PreferClose"), vec![], vec![], unready);
        assert!(updated.is_empty());
    }

    // Node hints go when only the zone is preferred, and zone hints when the zone is gone.
    let both = || hinted("zone-a", "node-1", Some(true), &["zone-a"], &["node-1"]);
    let (_, updated) = run(
        Some("PreferSameZone"),
        vec![],
        vec![],
        vec![vec![both()], vec![with("", "node-2", "zone-a")]],
    );
    assert_eq!(updated, [["zone-a/"], ["-"]]);
    let (_, updated) = run(Some("PreferSameNode"), vec![], vec![], vec![vec![both()]]);
    assert!(updated.is_empty());

    for distribution in [Some("Unknown"), None] {
        let (created, updated) = run(
            distribution,
            vec![vec![
                with("zone-a", "node-1", "zone-a"),
                ready("zone-b", "node-2"),
            ]],
            vec![vec![with("zone-a", "node-5", "zone-a")]],
            vec![
                vec![with("zone-b", "node-6", "zone-b")],
                vec![ready("zone-b", "node-7")],
            ],
        );
        assert_eq!(created, [["-", "-"]]);
        assert_eq!(updated, [["-"], ["-"]]);
    }
}

fn ratios(zones: &[(&str, f64)]) -> CpuRatios {
    zones.iter().map(|(z, r)| ((*z).to_owned(), *r)).collect()
}

fn counts(zones: &[(&str, i64)]) -> ZoneCounts {
    zones.iter().map(|(z, n)| ((*z).to_owned(), *n)).collect()
}

fn in_zones(zones: &[&str]) -> Vec<Endpoint> {
    zones.iter().map(|zone| ready(zone, "node")).collect()
}

struct Topology<'a> {
    name: &'a str,
    ratios: Option<CpuRatios>,
    create: Vec<Vec<Endpoint>>,
    update: Vec<Vec<Endpoint>>,
    hinted: Option<ZoneCounts>,
    created: Vec<Vec<&'a str>>,
    updated: Vec<Vec<&'a str>>,
    event: (EventType, &'a str, &'a str),
}

#[test]
fn topology_hints_table() {
    let halves = || Some(ratios(&[("zone-a", 0.45), ("zone-b", 0.55)]));
    let insufficient = "Insufficient Node information: allocatable CPU or zone not specified on \
                        one or more nodes, addressType: IPv4";
    let enabled = "Topology Aware Hints has been enabled, addressType: IPv4";
    let cases = [
        Topology {
            name: "empty",
            ratios: None,
            create: vec![],
            update: vec![],
            hinted: None,
            created: vec![],
            updated: vec![],
            event: (EventType::Warning, DISABLED, insufficient),
        },
        Topology {
            name: "slice to create, no zone ratios",
            ratios: None,
            create: vec![in_zones(&["zone-a"])],
            update: vec![],
            hinted: None,
            created: vec![vec!["-"]],
            updated: vec![],
            event: (EventType::Warning, DISABLED, insufficient),
        },
        Topology {
            name: "2 endpoints, zone ratios require 3",
            ratios: Some(ratios(&[("zone-a", 0.3), ("zone-b", 0.4), ("zone-c", 0.3)])),
            create: vec![in_zones(&["zone-a", "zone-b"])],
            update: vec![],
            hinted: None,
            created: vec![vec!["-", "-"]],
            updated: vec![],
            event: (
                EventType::Warning,
                DISABLED,
                "Insufficient number of endpoints (2 endpoints, 3 zones), addressType: IPv4",
            ),
        },
        Topology {
            name: "2 endpoints, zone ratios only require 2",
            ratios: halves(),
            create: vec![in_zones(&["zone-a", "zone-b"])],
            update: vec![],
            hinted: Some(counts(&[("zone-a", 1), ("zone-b", 1)])),
            created: vec![vec!["zone-a/", "zone-b/"]],
            updated: vec![],
            event: (EventType::Normal, ENABLED, enabled),
        },
        Topology {
            name: "2 ready, 1 unready, 1 unknown",
            ratios: halves(),
            create: vec![vec![
                ready("zone-a", "node"),
                ready("zone-b", "node"),
                endpoint("zone-b", "node", Some(false)),
                endpoint("zone-b", "node", None),
            ]],
            update: vec![],
            hinted: Some(counts(&[("zone-a", 1), ("zone-b", 1)])),
            created: vec![vec!["zone-a/", "zone-b/", "-", "-"]],
            updated: vec![],
            event: (EventType::Normal, ENABLED, enabled),
        },
        Topology {
            name: "slices to create and update within the threshold of 3 zones",
            ratios: Some(ratios(&[
                ("zone-a", 0.35),
                ("zone-b", 0.35),
                ("zone-c", 0.30),
            ])),
            create: vec![
                in_zones(&["zone-a", "zone-b"]),
                in_zones(&["zone-c", "zone-c", "zone-a"]),
            ],
            update: vec![
                in_zones(&["zone-a", "zone-a"]),
                in_zones(&["zone-b", "zone-c", "zone-a"]),
            ],
            hinted: Some(counts(&[("zone-a", 4), ("zone-b", 3), ("zone-c", 3)])),
            created: vec![
                vec!["zone-b/", "zone-b/"],
                vec!["zone-c/", "zone-c/", "zone-a/"],
            ],
            updated: vec![
                vec!["zone-a/", "zone-a/"],
                vec!["zone-b/", "zone-c/", "zone-a/"],
            ],
            event: (EventType::Normal, ENABLED, enabled),
        },
        Topology {
            name: "an endpoint without a zone",
            ratios: halves(),
            create: vec![in_zones(&["zone-a", "zone-b", "zone-b", ""])],
            update: vec![],
            hinted: None,
            created: vec![vec!["-", "-", "-", "-"]],
            updated: vec![],
            event: (
                EventType::Warning,
                DISABLED,
                "One or more endpoints do not have a zone specified, addressType: IPv4",
            ),
        },
    ];
    let service = web(json!({TOPOLOGY_MODE: "Auto"}), None);
    for case in cases {
        let name = case.name;
        let topology = TopologyCache::with(case.ratios, &[]);
        let plan = assigned(&topology, &service, case.create, case.update, vec![]);
        assert_eq!(shown(&plan.create), case.created, "{name}");
        assert_eq!(shown(&plan.update), case.updated, "{name}");
        let (event_type, reason, message) = case.event;
        let event = HintEvent {
            event_type,
            reason,
            message: message.to_owned(),
        };
        assert_eq!(plan.events, [event], "{name}");
        let expected: BTreeMap<AddressType, ZoneCounts> = case
            .hinted
            .map(|counts| (AddressType::IPv4, counts))
            .into_iter()
            .collect();
        assert_eq!(topology.hinted(&service.key()), expected, "{name}");
    }
}

fn node(zone: &str, cpu: &str, ready: bool, labels: &[&str]) -> Object {
    let mut body = json!({
        "metadata": {"name": "n", "labels": {}},
        "status": {
            "allocatable": {},
            "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}],
        },
    });
    if !zone.is_empty() {
        body["metadata"]["labels"]["topology.kubernetes.io/zone"] = json!(zone);
    }
    if !cpu.is_empty() {
        body["status"]["allocatable"]["cpu"] = json!(cpu);
    }
    for label in labels {
        body["metadata"]["labels"][*label] = json!("");
    }
    Object::from_bytes(body.to_string().into()).unwrap()
}

#[test]
fn cpu_ratios_table() {
    let control_plane = &["node-role.kubernetes.io/control-plane"][..];
    let master = &["node-role.kubernetes.io/master"][..];
    let halves = Some(ratios(&[("zone-a", 0.5), ("zone-b", 0.5)]));
    let a = || node("zone-a", "1000m", true, &[]);
    let b = || node("zone-b", "1000m", true, &[]);
    let cases = [
        ("empty", vec![], None),
        ("single node", vec![a()], None),
        ("single zone", vec![a(), a()], None),
        ("2 zones", vec![a(), b()], halves.clone()),
        (
            "2 zones, one of them without a ready node",
            vec![node("zone-a", "1000m", false, &[]), b()],
            None,
        ),
        (
            "2 zones, one of them with a control plane node only",
            vec![a(), node("zone-b", "1000m", true, control_plane)],
            None,
        ),
        (
            "control plane nodes only",
            vec![
                node("zone-a", "1000m", true, control_plane),
                node("zone-b", "1000m", true, master),
            ],
            None,
        ),
        (
            "2 zones and an unready node",
            vec![a(), b(), node("zone-b", "1000m", false, &[])],
            halves.clone(),
        ),
        (
            "2 zones and a control plane node",
            vec![a(), b(), node("zone-b", "1000m", true, control_plane)],
            halves.clone(),
        ),
        (
            "a control plane node may lack zone and CPU",
            vec![a(), b(), node("", "", true, control_plane)],
            halves,
        ),
        (
            "a node without a zone",
            vec![a(), b(), node("", "1000m", true, &[])],
            None,
        ),
        (
            "a node without CPU",
            vec![a(), b(), node("zone-b", "", true, &[])],
            None,
        ),
        (
            "3 zones with 4, 2 and 1 nodes",
            vec![
                a(),
                a(),
                a(),
                node("zone-a", "2000m", true, &[]),
                node("zone-b", "3000m", true, &[]),
                node("zone-b", "1500m", true, &[]),
                node("zone-c", "500m", true, &[]),
            ],
            Some(ratios(&[
                ("zone-a", 0.5),
                ("zone-b", 0.45),
                ("zone-c", 0.05),
            ])),
        ),
    ];
    for (name, nodes, expected) in cases {
        assert_eq!(cpu_ratios(&nodes), expected, "{name}");
    }
}

#[test]
fn overload_table() {
    let lopsided = [("zone-a", 1), ("zone-b", 2), ("zone-c", 3)];
    let n = |zone: &str, cpu: &str| node(zone, cpu, true, &[]);
    let even = || {
        vec![
            n("zone-b", "2000m"),
            n("zone-b", "2000m"),
            n("zone-c", "2000m"),
            n("zone-c", "2000m"),
        ]
    };
    let uneven = || {
        vec![
            n("zone-a", "2000m"),
            n("zone-b", "1000m"),
            n("zone-c", "100m"),
        ]
    };
    type Case<'a> = (&'a str, Vec<Object>, &'a [(&'a str, i64)], bool);
    let cases: [Case<'_>; 9] = [
        ("empty", vec![], &[], false),
        (
            "lopsided",
            vec![
                n("zone-a", "100m"),
                n("zone-b", "1000m"),
                n("zone-c", "2000m"),
            ],
            &lopsided,
            true,
        ),
        (
            "lopsided with an unready node",
            vec![
                node("zone-a", "100m", false, &[]),
                n("zone-b", "1000m"),
                n("zone-c", "2000m"),
            ],
            &lopsided,
            true,
        ),
        (
            "even zones, within the threshold",
            even(),
            &[("zone-b", 5), ("zone-c", 4)],
            false,
        ),
        (
            "even zones, a node without a zone",
            [even(), vec![n("", "2000m")]].concat(),
            &[("zone-b", 5), ("zone-c", 4)],
            true,
        ),
        (
            "even zones, a node without CPU",
            [even(), vec![n("zone-b", "")]].concat(),
            &[("zone-b", 5), ("zone-c", 4)],
            true,
        ),
        (
            "even zones, beyond the threshold",
            even(),
            &[("zone-b", 6), ("zone-c", 4)],
            true,
        ),
        (
            "uneven zones with matching endpoints",
            uneven(),
            &[("zone-a", 20), ("zone-b", 10), ("zone-c", 1)],
            false,
        ),
        (
            "uneven zones, one without an endpoint",
            uneven(),
            &[("zone-a", 20), ("zone-b", 10), ("zone-c", 0)],
            true,
        ),
    ];
    for (name, nodes, hinted, overloaded) in cases {
        assert_eq!(
            is_overloaded(&counts(hinted), cpu_ratios(&nodes).as_ref()),
            overloaded,
            "{name}"
        );
    }
}

#[test]
fn redistribution_table() {
    type Counts = &'static [(&'static str, i64)];
    let cases: [(&[&str], Counts, Counts, Counts); 3] = [
        (&[], &[], &[], &[]),
        (
            &["zone-a"],
            &[("zone-a", 1)],
            &[("zone-b", 1)],
            &[("zone-a", -1), ("zone-b", 1)],
        ),
        (
            &["zone-a", "zone-a", "zone-a"],
            &[("zone-a", 2)],
            &[("zone-b", 1), ("zone-c", 1)],
            &[("zone-a", -2), ("zone-b", 1), ("zone-c", 1)],
        ),
    ];
    for (zones, giving, receiving, expected) in cases {
        let mut endpoints = in_zones(zones);
        let changes = redistribute(
            endpoints.iter_mut(),
            giving.iter().copied().collect(),
            receiving.iter().copied().collect(),
        );
        assert_eq!(changes, counts(expected));
    }
}

#[test]
fn exchange_table() {
    type Counts = &'static [(&'static str, i64)];
    let cases: [(&str, [f64; 3], Counts, Counts, Counts); 9] = [
        (
            "nothing to rebalance",
            [1.2, 1.1, 1.0],
            &[("zone-a", 1), ("zone-b", 1), ("zone-c", 1)],
            &[],
            &[],
        ),
        (
            "the same zone is preferred to a slightly better distribution",
            [5.1, 5.1, 5.8],
            &[("zone-a", 16)],
            &[("zone-a", 10)],
            &[("zone-b", 5), ("zone-c", 5)],
        ),
        (
            "2 zones need less than 1 endpoint: the one that needs it most gets it",
            [5.0, 5.6, 5.4],
            &[("zone-a", 16)],
            &[("zone-a", 11)],
            &[("zone-b", 6), ("zone-c", 5)],
        ),
        (
            "2 zones have too many: the one with the most gives",
            [5.0, 5.6, 5.4],
            &[("zone-b", 8), ("zone-c", 8)],
            &[("zone-b", 2), ("zone-c", 3)],
            &[("zone-a", 5)],
        ),
        (
            "more allocated than there is to allocate",
            [5.0, 5.0, 5.0],
            &[("zone-a", 6), ("zone-b", 6), ("zone-c", 6)],
            &[],
            &[],
        ),
        (
            "negative allocations",
            [-5.0, -5.0, -5.0],
            &[("zone-a", 6), ("zone-b", 6), ("zone-c", 6)],
            &[],
            &[],
        ),
        (
            "negative allocated",
            [5.0, 5.0, 5.0],
            &[("zone-a", -4), ("zone-b", -3), ("zone-c", -2)],
            &[],
            &[],
        ),
        (
            "negative for 1 zone",
            [5.0, 5.0, 5.0],
            &[("zone-a", -40), ("zone-b", 20), ("zone-c", 20)],
            &[("zone-b", 15), ("zone-c", 15)],
            &[("zone-a", 30)],
        ),
        ("nothing allocated", [5.0, 5.0, 5.0], &[], &[], &[]),
    ];
    for (name, desired, allocated, giving, receiving) in cases {
        let allocations = ["zone-a", "zone-b", "zone-c"]
            .into_iter()
            .zip(desired)
            .map(|(zone, desired)| {
                let allocation = Allocation {
                    desired,
                    ..Allocation::default()
                };
                (zone, allocation)
            })
            .collect();
        let expected: (BTreeMap<&str, i64>, BTreeMap<&str, i64>) = (
            giving.iter().copied().collect(),
            receiving.iter().copied().collect(),
        );
        assert_eq!(
            exchange(&allocations, &counts(allocated)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn valid_hints_table() {
    let with = |zone: &str, ready, hints: &[&str]| hinted(zone, "node", ready, hints, &[]);
    let yes = Some(true);
    type Counts = &'static [(&'static str, i64)];
    type Case = (&'static str, Vec<Endpoint>, Counts, Counts, Option<Counts>);
    let cases: [Case; 8] = [
        ("empty", vec![], &[], &[], Some(&[])),
        (
            "single zone",
            vec![with("zone-a", yes, &["zone-a"])],
            &[("zone-a", 3)],
            &[("zone-a", 1)],
            Some(&[("zone-a", 1)]),
        ),
        (
            "1 unready and 1 unknown endpoint",
            vec![
                with("zone-a", yes, &["zone-a"]),
                with("zone-a", Some(false), &["zone-a"]),
                with("zone-a", None, &["zone-a"]),
            ],
            &[("zone-a", 3)],
            &[("zone-a", 1)],
            Some(&[("zone-a", 1)]),
        ),
        (
            "multiple zones",
            vec![
                with("zone-a", yes, &["zone-a"]),
                with("zone-a", yes, &["zone-b"]),
                with("zone-b", yes, &["zone-b"]),
            ],
            &[("zone-a", 3), ("zone-b", 3), ("zone-c", 3)],
            &[("zone-a", 1), ("zone-b", 1), ("zone-c", 1)],
            Some(&[("zone-a", 1), ("zone-b", 2)]),
        ),
        (
            "a zone that gets no endpoints any more",
            vec![with("zone-a", yes, &["zone-non-existent"])],
            &[("zone-a", 3)],
            &[("zone-a", 1), ("zone-b", 1), ("zone-c", 1)],
            None,
        ),
        (
            "no hints",
            vec![ready("zone-a", "node")],
            &[("zone-a", 3)],
            &[],
            None,
        ),
        (
            "empty hints",
            vec![with("zone-a", yes, &[])],
            &[("zone-a", 3)],
            &[],
            None,
        ),
        (
            "more than the maximum",
            vec![
                with("zone-a", yes, &["zone-a"]),
                with("zone-a", yes, &["zone-a"]),
            ],
            &[("zone-a", 2)],
            &[("zone-a", 1)],
            None,
        ),
    ];
    for (name, endpoints, maximums, allocated, expected) in cases {
        let allocations = maximums
            .iter()
            .map(|(zone, maximum)| {
                let allocation = Allocation {
                    maximum: *maximum,
                    ..Allocation::default()
                };
                (*zone, allocation)
            })
            .collect();
        assert_eq!(
            valid_hints(&slice("s", endpoints), &counts(allocated), &allocations),
            expected.map(counts),
            "{name}"
        );
    }
}

/// A pod on a node of its own, called after the zone it is in.
fn pod_in(zone: char, index: u32) -> EndpointPod {
    let mut body = pod(
        &format!("pod-{zone}-{index}"),
        &format!("10.{}.0.{index}", u32::from(zone)),
        true,
    );
    body["spec"]["nodeName"] = json!(format!("zone-{zone}.{index}"));
    endpoint_pod(&body)
}

fn zone_of(node: &str) -> Option<String> {
    node.split('.').next().map(str::to_owned)
}

fn planned(
    service: &ServiceView,
    pods: &[EndpointPod],
    topology: &TopologyCache,
    existing: &[EndpointSlice],
) -> Plan {
    let types = [AddressType::IPv4];
    reconcile(service, pods, &zone_of, topology, existing, &types, 100)
}

/// `existing` after the updates of `plan`.
fn updated(existing: &[EndpointSlice], plan: &Plan) -> Vec<EndpointSlice> {
    assert!(plan.create.is_empty() && plan.delete.is_empty());
    let new = |slice: &EndpointSlice| plan.update.iter().find(|u| name_of(u) == name_of(slice));
    existing
        .iter()
        .map(|slice| new(slice).unwrap_or(slice).clone())
        .collect()
}

/// Endpoints by the zone they are hinted for, and how many are hinted for another than
/// their own.
fn spread(slices: &[EndpointSlice]) -> (ZoneCounts, usize) {
    let mut spread = (ZoneCounts::new(), 0);
    for endpoint in slices.iter().flat_map(endpoints_of) {
        for hint in zone_hints(endpoint) {
            *spread.0.entry(hint.name.clone()).or_default() += 1;
            spread.1 += usize::from(endpoint.zone.as_ref() != Some(&hint.name));
        }
    }
    spread
}

fn thirds() -> TopologyCache {
    let nodes = ["zone-a", "zone-b", "zone-c"].map(|zone| node(zone, "100m", true, &[]));
    TopologyCache::with(cpu_ratios(&nodes), &[])
}

#[test]
fn the_annotation_shares_out_the_endpoints_of_existing_slices() {
    let ab = || {
        vec![
            pod_in('a', 7),
            pod_in('a', 8),
            pod_in('b', 6),
            pod_in('b', 7),
            pod_in('b', 8),
        ]
    };
    let ac = || {
        vec![
            pod_in('a', 5),
            pod_in('a', 6),
            pod_in('c', 5),
            pod_in('c', 6),
        ]
    };
    let c = || vec![pod_in('c', 7), pod_in('c', 8), pod_in('c', 9)];
    let three = |n| counts(&[("zone-a", n), ("zone-b", n), ("zone-c", n)]);
    let cases = [
        ("one zone", "auto", vec![c()], three(1), 2, 1),
        (
            "beyond the threshold",
            "auto",
            vec![ac()],
            counts(&[]),
            0,
            0,
        ),
        ("more slices", "Auto", vec![ac(), ab()], three(3), 1, 2),
        ("disabled", "disabled", vec![ac(), ab()], counts(&[]), 0, 0),
    ];
    let plain = web(json!({}), None);
    for (name, annotation, pods, hints, cross_zone, updates) in cases {
        let existing: Vec<EndpointSlice> = pods
            .iter()
            .enumerate()
            .map(|(index, pods)| {
                let mut slice = planned(&plain, pods, &thirds(), &[]).create.remove(0);
                slice.metadata.name = Some(format!("s{index}"));
                slice
            })
            .collect();
        let pods = pods.concat();
        let service = web(json!({TOPOLOGY_AWARE_HINTS: annotation}), None);
        let topology = thirds();
        let plan = planned(&service, &pods, &topology, &existing);
        assert_eq!(plan.update.len(), updates, "{name}");
        let slices = updated(&existing, &plan);
        assert_eq!(spread(&slices), (hints, cross_zone), "{name}");
        if updates == 0 {
            continue;
        }

        // Once there, the hints stay as they are and go with the annotation.
        assert_eq!(
            planned(&service, &pods, &topology, &slices),
            nothing_to_do(pods.len(), slices.len()),
            "{name}"
        );
        let plan = planned(&plain, &pods, &topology, &slices);
        assert_eq!(updated(&slices, &plan), existing, "{name}");
        assert_eq!(plan.events.len(), 1, "{name}");
        assert_eq!(
            (plan.events[0].reason, &*plan.events[0].message),
            (
                DISABLED,
                "Topology Aware Hints has been disabled, addressType: IPv4"
            )
        );
        assert_eq!(
            planned(&plain, &pods, &topology, &existing),
            nothing_to_do(pods.len(), slices.len()),
            "{name}"
        );
    }
}

#[test]
fn metrics_name_what_decides_the_hints() {
    let cases = [
        ("", None, ["Disabled", ""]),
        ("", Some("PreferClose"), ["Disabled", "PreferClose"]),
        ("", Some("PreferSameZone"), ["Disabled", "PreferSameZone"]),
        ("", Some("PreferSameNode"), ["Disabled", "PreferSameNode"]),
        ("", Some("example.com/other"), ["Disabled", ""]),
        ("Auto", Some("PreferClose"), ["Auto", ""]),
    ];
    for (annotation, distribution, labels) in cases {
        let service = web(json!({TOPOLOGY_AWARE_HINTS: annotation}), distribution);
        assert_eq!(metric_labels(&service), labels);
    }
}

#[test]
fn the_annotation_goes_before_the_field() {
    let pods = [('a', 1), ('b', 1), ('b', 2), ('b', 3), ('c', 1), ('c', 2)];
    let pods = pods.map(|(zone, index)| pod_in(zone, index));
    let own = || counts(&[("zone-a", 1), ("zone-b", 3), ("zone-c", 2)]);
    let even = counts(&[("zone-a", 2), ("zone-b", 2), ("zone-c", 2)]);
    let cases = [
        (Some("PreferClose"), "Disabled", own(), 0, false),
        (Some("PreferClose"), "Auto", even, 1, false),
        (None, "", counts(&[]), 0, false),
        (Some("PreferSameNode"), "Disabled", own(), 0, true),
    ];
    for (distribution, annotation, hints, cross_zone, for_nodes) in cases {
        let service = web(json!({TOPOLOGY_AWARE_HINTS: annotation}), distribution);
        let plan = planned(&service, &pods, &thirds(), &[]);
        assert_eq!(plan.create.len(), 1);
        assert_eq!(
            spread(&plan.create),
            (hints, cross_zone),
            "{distribution:?} {annotation}"
        );
        for endpoint in endpoints_of(&plan.create[0]) {
            let nodes = endpoint.hints.as_ref().and_then(|h| h.for_nodes.as_ref());
            let own = endpoint
                .node_name
                .clone()
                .map(|name| vec![ForNode { name }]);
            assert_eq!(nodes.cloned(), own.filter(|_| for_nodes));
        }
    }
}

#[test]
fn a_node_change_names_the_services_it_overloads() {
    let service = |name: &str| ObjectKey::new("ns", name);
    let even = counts(&[("zone-a", 2), ("zone-b", 2)]);
    let uneven = counts(&[("zone-a", 6), ("zone-b", 2)]);
    let hinted = [(service("even"), even), (service("uneven"), uneven)];
    let topology = TopologyCache::with(None, &hinted);
    let client = std::sync::Arc::new(v8s_api::client::fake::FakeClient::new());
    let informers = crate::framework::Informers::new(client);
    let nodes = informers.informer(&crate::framework::resource::NODES);
    assert!(topology.follow(&nodes).is_empty(), "nothing changed");

    let mut list = Vec::new();
    for zone in ["zone-a", "zone-b"] {
        let mut body: Value = node(zone, "1", true, &[]).decode().unwrap();
        body["metadata"]["name"] = json!(zone);
        list.push(Object::from_bytes(body.to_string().into()).unwrap());
    }
    nodes.apply(v8s_api::client::ListWatchEvent::Replace(list));
    assert_eq!(topology.nodes_changed(), Some(service("even")));
    assert!(topology.is_behind(&service("even")));
    assert!(!topology.is_behind(&service("unknown")));
    assert_eq!(topology.follow(&nodes), [service("uneven")]);
    assert!(!topology.is_behind(&service("even")));

    topology.forget(&service("even"));
    topology.forget(&service("uneven"));
    assert_eq!(topology.nodes_changed(), None);
}

#[test]
fn a_node_counts_as_changed_when_its_share_does() {
    let before = node("zone-a", "1", true, &[]);
    let differs = |after: &Object| node_differs(Some(&before), Some(after));
    assert!(!differs(&node("zone-a", "1000m", true, &["other"])));
    assert!(differs(&node("zone-b", "1", true, &[])));
    assert!(differs(&node("zone-a", "2", true, &[])));
    assert!(differs(&node("zone-a", "1", false, &[])));
    assert!(differs(&node(
        "zone-a",
        "1",
        true,
        &["node-role.kubernetes.io/control-plane"]
    )));
    assert!(node_differs(None, Some(&before)) && node_differs(Some(&before), None));
}
