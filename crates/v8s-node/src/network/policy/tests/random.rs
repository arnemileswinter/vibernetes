//! Random clusters and policies: the compiled rulesets decide every packet as the API
//! reads, and a kernel that only ever received the changes holds what a fresh load would.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::super::ruleset::Change;
use super::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }
}

const NAMESPACES: [&str; 3] = ["red", "green", "blue"];
const NODES: usize = 3;
const PORTS: [u16; 4] = [53, 80, 81, 8080];
const OUTSIDE: [&str; 6] = [
    "10.42.9.9",
    "10.42.0.1",
    "192.168.7.7",
    "8.8.8.8",
    "fd00:42:9::9",
    "2001:db8::1",
];

fn some_labels(
    rng: &mut Rng,
    vocabulary: &[(&'static str, &[&'static str])],
) -> Vec<(&'static str, &'static str)> {
    let mut some = Vec::new();
    for (key, values) in vocabulary {
        if rng.chance(60) {
            some.push((*key, rng.pick(values)));
        }
    }
    some
}

const POD_LABELS: [(&str, &[&str]); 2] = [("app", &["a", "b", "c"]), ("tier", &["x", "y"])];
const NAMESPACE_LABELS: [(&str, &[&str]); 2] = [("team", &["p", "q"]), ("env", &["dev", "prod"])];

fn add_pod(rng: &mut Rng, world: &mut World, n: usize) {
    let node = rng.below(NODES);
    let mut ips = vec![format!("10.42.{node}.{}", n + 2)];
    if rng.chance(60) {
        ips.push(format!("fd00:42:{node}::{}", n + 2));
    }
    let ips: Vec<&str> = ips.iter().map(String::as_str).collect();
    let mut ports = Vec::new();
    for (name, protocol, numbers) in [
        ("http", Protocol::Tcp, [80, 8080]),
        ("dns", Protocol::Udp, [53, 53]),
        ("alt", Protocol::Tcp, [81, 80]),
        ("http", Protocol::Sctp, [80, 81]),
    ] {
        if rng.chance(50) {
            ports.push(NamedPort {
                name: name.into(),
                protocol,
                port: numbers[rng.below(2)],
            });
        }
    }
    let with = some_labels(rng, &POD_LABELS);
    world.pod(
        rng.pick(&NAMESPACES),
        &format!("p{n}"),
        &with,
        &ips,
        ports,
        node,
    );
}

fn selector(rng: &mut Rng, vocabulary: &[(&'static str, &[&'static str])]) -> Value {
    let (key, values) = vocabulary[rng.below(vocabulary.len())];
    match rng.below(7) {
        0 => json!({}),
        1 => json!({"matchLabels": {key: rng.pick(values)}}),
        2 => {
            json!({"matchExpressions": [{"key": key, "operator": "In", "values": [rng.pick(values), rng.pick(values)]}]})
        }
        3 => {
            json!({"matchExpressions": [{"key": key, "operator": "NotIn", "values": [rng.pick(values)]}]})
        }
        4 => json!({"matchExpressions": [{"key": key, "operator": "Exists"}]}),
        5 => json!({"matchExpressions": [{"key": key, "operator": "DoesNotExist"}]}),
        _ => {
            let (other, other_values) = vocabulary[rng.below(vocabulary.len())];
            json!({"matchLabels": {key: rng.pick(values)},
                "matchExpressions": [{"key": other, "operator": "NotIn", "values": [rng.pick(other_values)]}]})
        }
    }
}

fn peer(rng: &mut Rng) -> Value {
    match rng.below(6) {
        0 => json!({"podSelector": selector(rng, &POD_LABELS)}),
        1 => json!({"namespaceSelector": selector(rng, &NAMESPACE_LABELS)}),
        2 => json!({"namespaceSelector": selector(rng, &NAMESPACE_LABELS),
            "podSelector": selector(rng, &POD_LABELS)}),
        3 => json!({"namespaceSelector": {"matchLabels":
            {"kubernetes.io/metadata.name": rng.pick(&NAMESPACES)}}}),
        _ => {
            let cidr = rng.pick(&[
                "10.42.0.0/16",
                "10.42.1.0/24",
                "10.42.0.0/23",
                "0.0.0.0/0",
                "10.42.2.4/32",
                "192.168.0.0/16",
                "fd00:42::/32",
                "fd00:42:1::/48",
                "::/0",
            ]);
            let mut except = Vec::new();
            for hole in [
                "10.42.0.0/24",
                "10.42.1.4/30",
                "10.42.9.0/24",
                "10.42.0.0/16",
                "192.168.7.7/32",
                "0.0.0.0/1",
                "fd00:42:0::/48",
                "fd00:42:9::9/128",
            ] {
                if rng.chance(25) {
                    except.push(hole);
                }
            }
            json!({"ipBlock": {"cidr": cidr, "except": except}})
        }
    }
}

fn port(rng: &mut Rng) -> Value {
    let mut port = json!({});
    if rng.chance(60) {
        port["protocol"] = json!(rng.pick(&["TCP", "UDP", "SCTP"]));
    }
    match rng.below(5) {
        0 => {}
        1 | 2 => port["port"] = json!(PORTS[rng.below(PORTS.len())]),
        3 => {
            let first = PORTS[rng.below(PORTS.len())];
            port["port"] = json!(first);
            port["endPort"] = json!(first + [0, 1, 1000, 20000][rng.below(4)]);
        }
        _ => port["port"] = json!(rng.pick(&["http", "dns", "alt", "none"])),
    }
    port
}

fn rule(rng: &mut Rng, peers: &str) -> Value {
    let mut rule = json!({});
    match rng.below(5) {
        0 => {}
        1 => rule[peers] = json!([]),
        _ => rule[peers] = (0..=rng.below(3)).map(|_| peer(rng)).collect(),
    }
    match rng.below(4) {
        0 | 1 => {}
        2 => rule["ports"] = json!([]),
        _ => rule["ports"] = (0..=rng.below(3)).map(|_| port(rng)).collect(),
    }
    rule
}

fn add_policy(rng: &mut Rng, world: &mut World, n: usize) {
    let mut spec = json!({"podSelector": selector(rng, &POD_LABELS)});
    if rng.chance(70) {
        spec["ingress"] = (0..rng.below(3)).map(|_| rule(rng, "from")).collect();
    }
    if rng.chance(60) {
        spec["egress"] = (0..rng.below(3)).map(|_| rule(rng, "to")).collect();
    }
    match rng.below(5) {
        0 => spec["policyTypes"] = json!(["Ingress"]),
        1 => spec["policyTypes"] = json!(["Egress"]),
        2 => spec["policyTypes"] = json!(["Ingress", "Egress"]),
        _ => {}
    }
    world.policy(rng.pick(&NAMESPACES), &format!("policy{n}"), &spec);
}

fn random_world(rng: &mut Rng) -> World {
    let mut world = World {
        nodes: NODES,
        ..World::default()
    };
    for namespace in NAMESPACES {
        let mut with = some_labels(rng, &NAMESPACE_LABELS);
        with.push(("kubernetes.io/metadata.name", namespace));
        world.namespace(namespace, &with);
    }
    for n in 0..4 + rng.below(6) {
        add_pod(rng, &mut world, n);
    }
    for n in 0..rng.below(6) {
        add_policy(rng, &mut world, n);
    }
    world
}

fn check_every_packet(world: &World, seed: u64) {
    let rulesets = world.rulesets();
    let mut addresses: Vec<IpAddr> = world
        .cluster
        .pods
        .values()
        .flat_map(|pod| pod.ips.iter().copied())
        .collect();
    addresses.extend(OUTSIDE.iter().map(|ip| ip.parse::<IpAddr>().unwrap()));
    for src in &addresses {
        for dst in &addresses {
            if Family::of(src) != Family::of(dst) {
                continue;
            }
            for protocol in [
                Some(Protocol::Tcp),
                Some(Protocol::Udp),
                Some(Protocol::Sctp),
                None,
            ] {
                for port in PORTS {
                    let packet = Packet {
                        src: *src,
                        dst: *dst,
                        protocol,
                        port,
                    };
                    assert_eq!(
                        world.delivers(&rulesets, &packet),
                        world.allows(&packet),
                        "seed {seed}: {packet:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn rulesets_decide_as_the_api_reads() {
    for seed in 1..=300 {
        let mut rng = Rng(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15));
        check_every_packet(&random_world(&mut rng), seed);
    }
}

#[test]
fn what_a_pod_sends_to_its_node_is_judged_as_egress() {
    for seed in 1..=100 {
        let mut rng = Rng(u64::wrapping_mul(seed, 0x2545_f491_4f6c_dd1d));
        let world = random_world(&mut rng);
        let rulesets = world.rulesets();
        let node_address: IpAddr = "192.168.7.7".parse().unwrap();
        for (key, pod) in &world.cluster.pods {
            let Some(src) = pod.ips.iter().find(|ip| ip.is_ipv4()) else {
                continue;
            };
            let packet = Packet {
                src: *src,
                dst: node_address,
                protocol: Some(Protocol::Tcp),
                port: 80,
            };
            assert_eq!(
                rulesets[world.node_of[key]].takes(&packet),
                world.allows(&packet),
                "seed {seed}: {packet:?}"
            );
        }
    }
}

/// A kernel that is only ever told the changes.
#[derive(Default)]
struct Kernel(Option<Ruleset>);

impl Kernel {
    fn follow(&mut self, wanted: &Ruleset) -> Change {
        let change = wanted.change_from(self.0.as_ref());
        match &change {
            Change::Nothing => {}
            Change::Structure => self.0 = Some(wanted.clone()),
            Change::Elements(changes) => {
                let loaded = self.0.as_mut().unwrap();
                for (set, removed, added) in changes {
                    for element in removed {
                        assert!(
                            loaded.elements[*set].remove(element),
                            "deleting what is not there"
                        );
                    }
                    for element in added {
                        assert!(
                            loaded.elements[*set].insert(element.clone()),
                            "adding what is there"
                        );
                    }
                }
            }
        }
        change
    }
}

#[test]
fn a_kernel_that_follows_the_changes_holds_what_a_fresh_load_would() {
    for seed in 1..=40 {
        let mut rng = Rng(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15));
        let mut world = random_world(&mut rng);
        let mut kernels: Vec<Kernel> = (0..NODES).map(|_| Kernel::default()).collect();
        for step in 0..40 {
            let policies_before = world.cluster.policies.clone();
            match rng.below(7) {
                0 => add_pod(&mut rng, &mut world, 20 + step),
                1 => {
                    if let Some(key) = world.cluster.pods.keys().nth(rng.below(8)).cloned() {
                        world.cluster.pods.remove(&key);
                        world.node_of.remove(&key);
                    }
                }
                2 | 3 => {
                    let with = some_labels(&mut rng, &POD_LABELS);
                    if let Some(pod) = world.cluster.pods.values_mut().nth(rng.below(8)) {
                        pod.labels = labels(&with);
                    }
                }
                4 => {
                    let namespace = rng.pick(&NAMESPACES);
                    let mut with = some_labels(&mut rng, &NAMESPACE_LABELS);
                    with.push(("kubernetes.io/metadata.name", namespace));
                    world.namespace(namespace, &with);
                }
                5 => {
                    let n = rng.below(4);
                    add_policy(&mut rng, &mut world, n);
                }
                _ => {
                    if let Some(key) = world.cluster.policies.keys().next().cloned() {
                        world.cluster.policies.remove(&key);
                    }
                }
            }
            let policies_changed = world.cluster.policies != policies_before;
            for (kernel, wanted) in kernels.iter_mut().zip(world.rulesets()) {
                let change = kernel.follow(&wanted);
                assert_eq!(kernel.0.as_ref(), Some(&wanted), "seed {seed} step {step}");
                assert!(
                    policies_changed || step == 0 || change != Change::Structure,
                    "seed {seed} step {step}: pods and namespaces only change elements"
                );
                if let Change::Elements(changes) = &change {
                    assert!(
                        changes.iter().all(|(_, removed, added)| {
                            !removed.is_empty() || !added.is_empty()
                        })
                    );
                }
            }
            if step % 10 == 9 {
                check_every_packet(&world, seed);
            }
        }
    }
}

fn resident_bytes() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: usize = statm.split(' ').nth(1).unwrap().parse().unwrap();
    pages * 4096
}

/// What the agent holds for a large cluster. Run alone:
/// `cargo test -p v8s-node -- --ignored --exact network::policy::tests::random::memory --nocapture`;
/// `V8S_POLICY_SCRIPT` names a file to write the nft script to.
#[test]
#[ignore = "a measurement"]
fn memory() {
    let before = resident_bytes();
    let mut rng = Rng(7);
    let mut world = World {
        nodes: NODES,
        ..World::default()
    };
    for namespace in NAMESPACES {
        let mut with = some_labels(&mut rng, &NAMESPACE_LABELS);
        with.push(("kubernetes.io/metadata.name", namespace));
        world.namespace(namespace, &with);
    }
    for n in 0..1000 {
        let node = rng.below(NODES);
        let v4 = format!("10.42.{}.{}", n / 250, n % 250 + 2);
        let v6 = format!("fd00:42::{:x}", n + 2);
        let ports = vec![
            NamedPort {
                name: "http".into(),
                protocol: Protocol::Tcp,
                port: 8080,
            },
            NamedPort {
                name: "metrics".into(),
                protocol: Protocol::Tcp,
                port: 9090,
            },
        ];
        let mut with = some_labels(&mut rng, &POD_LABELS);
        with.push(("pod-template-hash", "5d4f8c7b9"));
        world.pod(
            rng.pick(&NAMESPACES),
            &format!("workload-5d4f8c7b9-{n:05}"),
            &with,
            &[v4.as_str(), v6.as_str()],
            ports,
            node,
        );
    }
    for n in 0..50 {
        add_policy(&mut rng, &mut world, n);
    }
    let cluster = world.seen_from(0);
    let held = resident_bytes();
    let ruleset = compile(&cluster, &FAMILIES);
    let script = ruleset.script();
    let after = resident_bytes();
    let elements: usize = ruleset.elements.iter().map(BTreeSet::len).sum();
    println!(
        "pods={} policies={} cluster-bytes={} ruleset-and-script-bytes={} sets={} elements={} chains={} script-bytes={}",
        cluster.pods.len(),
        cluster.policies.len(),
        held.saturating_sub(before),
        after.saturating_sub(held),
        ruleset.structure.sets.len(),
        elements,
        ruleset.structure.ingress.len() + ruleset.structure.egress.len(),
        script.len(),
    );
    if let Some(path) = std::env::var_os("V8S_POLICY_SCRIPT") {
        std::fs::write(path, script).unwrap();
    }
}
