//! A policy or a pod that panics while the ruleset is worked out, and the rest of the
//! cluster next to it.

use v8s_api::selector::Selector;

use super::super::super::cidr::Cidr;
use super::*;

fn ranges(cidr: &Cidr, except: &[Cidr]) -> Vec<(IpAddr, IpAddr)> {
    assert!(!cidr.contains("192.0.2.1".parse().unwrap()), "boom");
    ruleset::block_ranges(cidr, except)
}

fn selects(selector: &Selector, labels: &StringMap) -> bool {
    assert!(selector.to_string() != "broken=yes", "boom");
    selector.matches(labels)
}

fn world() -> World {
    let mut world = World::model(&["x/a", "x/b", "y/a", "y/b"]);
    let web = json!({
        "podSelector": {"matchLabels": {"pod": "a"}},
        "ingress": [{"from": [
            {"podSelector": {"matchLabels": {"broken": "yes"}}},
            {"podSelector": {"matchLabels": {"pod": "b"}}},
        ]}],
    });
    world.policy("y", "web", &web);
    world
}

/// The rulesets of both nodes, and the policies that panicked on either.
fn compiled(world: &World, steps: Steps) -> (Vec<Ruleset>, Vec<Key>) {
    let mut rulesets = Vec::new();
    let mut all = Vec::new();
    for node in 0..world.nodes {
        let compiled = ruleset::compile(&world.seen_from(node), &FAMILIES, steps);
        rulesets.push(compiled.ruleset);
        all.extend(compiled.panicked);
    }
    all.dedup();
    (rulesets, all)
}

fn reaches(world: &World, rulesets: &[Ruleset], from: &str, to: &str) -> bool {
    let ends = world.ips(from).into_iter().zip(world.ips(to));
    let delivered: Vec<bool> = ends
        .map(|(src, dst)| {
            let packet = Packet {
                src,
                dst,
                protocol: Some(Protocol::Tcp),
                port: 80,
            };
            world.delivers(rulesets, &packet)
        })
        .collect();
    assert!(delivered.iter().all(|to| *to == delivered[0]));
    delivered[0]
}

#[test]
fn a_policy_that_panics_closes_its_namespace_and_no_other() {
    let breaking_ranges = Steps {
        ranges,
        ..Steps::default()
    };
    let breaking_selector = Steps {
        selects,
        ..Steps::default()
    };
    for steps in [breaking_ranges, breaking_selector] {
        let mut world = world();
        let broken = json!({
            "podSelector": {"matchLabels": {"broken": "yes"}},
            "ingress": [{}, {"from": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}],
        });
        world.policy("x", "broken", &broken);
        let (rulesets, panicked) = compiled(&world, steps);
        assert_eq!(panicked, [key("x", "broken")]);
        for (from, to, expected) in [
            ("x/a", "x/b", false),
            ("x/b", "x/a", false),
            ("y/b", "x/a", false),
            ("x/a", "y/b", false),
            ("y/b", "y/a", true),
            ("y/a", "y/b", true),
        ] {
            let reached = reaches(&world, &rulesets, from, to);
            assert_eq!(reached, expected, "{from} to {to}");
        }
    }
}

#[test]
fn a_peer_that_panics_is_not_let_in_and_closes_nothing() {
    let steps = Steps {
        selects,
        ..Steps::default()
    };
    let world = world();
    let (rulesets, panicked) = compiled(&world, steps);
    assert!(panicked.is_empty(), "{panicked:?}");
    for (from, to, expected) in [
        ("x/a", "x/b", true),
        ("x/b", "y/b", true),
        ("x/b", "y/a", false),
        ("y/b", "y/a", true),
    ] {
        let reached = reaches(&world, &rulesets, from, to);
        assert_eq!(reached, expected, "{from} to {to}");
    }
}
