//! Transactions: whatever path leads to a state, the kernel ends up with the table a
//! fresh load of that state gives, and small changes make small transactions.

use serde_json::{Value, json};

use super::*;
use crate::kernel::Kernel;
use crate::ruleset::{Op, Ruleset, SetKind};
use crate::transaction::transaction;

#[derive(Default)]
struct Synced {
    kernel: Kernel,
    applied: Option<Ruleset>,
}

impl Synced {
    /// Syncs to the fixture's state and returns the transaction as text.
    #[track_caller]
    fn sync_with(&mut self, fixture: &Fixture, full: bool) -> String {
        let desired = fixture.plan().ruleset;
        let family = desired.family;
        let tx = transaction(self.applied.as_ref(), &desired, full);
        if let Err(error) = self.kernel.run(family, MARK, &tx.ops) {
            panic!(
                "kernel refused: {error}\n{}",
                self.kernel.scripts.last().unwrap()
            );
        }
        assert_eq!(self.kernel.table(family), desired);
        for name in &tx.stale_chains {
            let chain = &self.kernel.tables[&family].chains[name];
            assert!(chain.rules.is_empty(), "stale chain {name} still has rules");
        }
        self.applied = Some(desired);
        self.kernel.scripts.last().unwrap().clone()
    }

    #[track_caller]
    fn sync(&mut self, fixture: &Fixture) -> String {
        self.sync_with(fixture, false)
    }
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass literals")]
fn spec(extra: Value) -> Value {
    let mut spec = json!({
        "type": "NodePort",
        "clusterIP": "172.30.0.41",
        "ports": [tcp("p80", 80, 3001), { "name": "dns", "protocol": "UDP", "port": 53 }],
    });
    for (key, value) in extra.as_object().unwrap() {
        spec[key] = value.clone();
    }
    spec
}

fn endpoints(ips: &[&str]) -> Object {
    let endpoints: Vec<Value> = ips.iter().map(|ip| endpoint(ip, NODE)).collect();
    slice_named(
        "ns1",
        "svc1",
        "svc1-1",
        "IPv4",
        json!([
            { "name": "p80", "protocol": "TCP", "port": 80 },
            { "name": "dns", "protocol": "UDP", "port": 53 },
        ]),
        json!(endpoints),
    )
}

#[test]
fn every_path_ends_at_the_table_of_a_fresh_load() {
    let affinity = |timeout: u32| {
        json!({
            "sessionAffinity": "ClientIP",
            "sessionAffinityConfig": { "clientIP": { "timeoutSeconds": timeout } },
        })
    };
    let other = service(
        "ns2",
        "svc2",
        json!({
            "type": "LoadBalancer",
            "clusterIP": "172.30.0.42",
            "externalTrafficPolicy": "Local",
            "loadBalancerSourceRanges": ["203.0.113.0/25"],
            "ports": [tcp("", 443, 3002)],
        }),
        &["5.6.7.8"],
    );
    let other_slice = slice(
        "ns2",
        "svc2",
        "",
        8443,
        json!([endpoint("10.180.0.9", NODE)]),
    );
    let svc = |extra: Value| service("ns1", "svc1", spec(extra), &[]);

    let steps: Vec<(&str, Vec<Object>, Vec<Object>)> = vec![
        ("empty", vec![], vec![]),
        ("service without endpoints", vec![svc(json!({}))], vec![]),
        (
            "one endpoint",
            vec![svc(json!({}))],
            vec![endpoints(&["10.180.0.1"])],
        ),
        (
            "three endpoints",
            vec![svc(json!({}))],
            vec![endpoints(&["10.180.0.1", "10.180.0.2", "10.180.0.3"])],
        ),
        (
            "second service",
            vec![svc(json!({})), other.clone()],
            vec![
                endpoints(&["10.180.0.1", "10.180.0.2"]),
                other_slice.clone(),
            ],
        ),
        (
            "affinity on",
            vec![svc(affinity(10800)), other.clone()],
            vec![
                endpoints(&["10.180.0.1", "10.180.0.2"]),
                other_slice.clone(),
            ],
        ),
        (
            "affinity timeout changed, endpoint replaced",
            vec![svc(affinity(60)), other.clone()],
            vec![
                endpoints(&["10.180.0.2", "10.180.0.4"]),
                other_slice.clone(),
            ],
        ),
        (
            "affinity off",
            vec![svc(json!({})), other.clone()],
            vec![
                endpoints(&["10.180.0.2", "10.180.0.4"]),
                other_slice.clone(),
            ],
        ),
        (
            "node port moved, policy local",
            vec![
                svc(json!({
                    "externalTrafficPolicy": "Local",
                    "ports": [tcp("p80", 80, 3009)],
                })),
                other.clone(),
            ],
            vec![endpoints(&["10.180.0.2"]), other_slice.clone()],
        ),
        (
            "to cluster IP only",
            vec![
                svc(json!({ "type": "ClusterIP", "ports": [tcp("p80", 80, 0)] })),
                other.clone(),
            ],
            vec![endpoints(&["10.180.0.2"]), other_slice],
        ),
        ("endpoints gone", vec![svc(json!({})), other], vec![]),
        ("services gone", vec![], vec![]),
        (
            "back again, chains reused",
            vec![svc(affinity(10800))],
            vec![endpoints(&["10.180.0.1", "10.180.0.2"])],
        ),
    ];

    let mut incremental = Synced::default();
    let mut fixture = Fixture::new();
    for (i, (name, services, slices)) in steps.iter().enumerate() {
        fixture = fixture.with(services, slices);
        if i == 6 {
            fixture
                .state
                .replace_node(&[node(&["10.244.0.0/16"], None)]);
            fixture.state.replace_service_cidrs(&[]);
        }
        let script = incremental.sync(&fixture);
        assert_eq!(script.contains("delete table"), i == 0, "{name}: {script}");

        // The same state reached by a rewrite of everything and by a fresh load.
        let mut rewritten = Synced {
            kernel: Kernel {
                tables: incremental.kernel.tables.clone(),
                ..Kernel::default()
            },
            applied: incremental.applied.clone(),
        };
        rewritten.sync_with(&fixture, true);
        Synced::default().sync(&fixture);
    }
}

fn many(services: usize, endpoints_each: usize, changed: Option<usize>) -> Fixture {
    let mut objects = Vec::new();
    let mut slices = Vec::new();
    for i in 0..services {
        let name = format!("svc{i}");
        objects.push(service(
            "ns",
            &name,
            json!({
                "clusterIP": format!("172.30.{}.{}", i / 250, i % 250 + 1),
                "ports": [tcp("http", 80, 0)],
            }),
            &[],
        ));
        let count = if changed == Some(i) {
            endpoints_each + 1
        } else {
            endpoints_each
        };
        let endpoints: Vec<Value> = (0..count)
            .map(|e| {
                endpoint(
                    &format!("10.{}.{}.{}", e + 1, i / 250, i % 250 + 1),
                    "remote",
                )
            })
            .collect();
        slices.push(slice("ns", &name, "http", 8080, json!(endpoints)));
    }
    Fixture::new().with(&objects, &slices)
}

#[test]
fn a_small_change_is_a_small_transaction() {
    let mut synced = Synced::default();
    let full = synced.sync(&many(200, 3, None));
    assert!(full.lines().count() > 200);

    assert_eq!(synced.sync(&many(200, 3, None)), "", "nothing changed");

    let script = synced.sync(&many(200, 3, Some(17)));
    assert_eq!(
        script,
        "flush chain ip v8s-proxy service-ns/svc17/tcp/http\n\
         add rule ip v8s-proxy service-ns/svc17/tcp/http meta l4proto tcp dnat ip addr . port \
         to numgen random mod 4 map { 0 : 10.1.0.18 . 8080, 1 : 10.2.0.18 . 8080, \
         2 : 10.3.0.18 . 8080, 3 : 10.4.0.18 . 8080 }\n"
    );

    // Losing all endpoints swaps the map entries and empties the chain, in that order
    // of dependency: nothing may point at a chain or set that is not there.
    let mut fixture = many(200, 3, None);
    fixture
        .state
        .delete_slice(&slice("ns", "svc17", "http", 8080, json!([])));
    assert_eq!(
        synced.sync(&fixture),
        "flush chain ip v8s-proxy service-ns/svc17/tcp/http\n\
         add element ip v8s-proxy no-endpoint-services { 172.30.0.18 . tcp . 80 comment \
         \"ns/svc17:http\" : goto reject-chain }\n\
         delete element ip v8s-proxy service-ips { 172.30.0.18 . tcp . 80 }\n"
    );
}

#[test]
fn a_changed_map_entry_is_deleted_and_added() {
    let policy = |policy: &str| {
        Fixture::new().with(
            &[service(
                "ns1",
                "svc1",
                json!({
                    "clusterIP": "172.30.0.41",
                    "internalTrafficPolicy": policy,
                    "ports": [tcp("p80", 80, 0)],
                }),
                &[],
            )],
            &[slice(
                "ns1",
                "svc1",
                "p80",
                80,
                json!([endpoint("10.180.0.1", NODE)]),
            )],
        )
    };
    let mut synced = Synced::default();
    synced.sync(&policy("Cluster"));
    let script = synced.sync(&policy("Local"));
    assert_eq!(
        script,
        "add chain ip v8s-proxy local-ns1/svc1/tcp/p80\n\
         flush chain ip v8s-proxy service-ns1/svc1/tcp/p80\n\
         delete element ip v8s-proxy service-ips { 172.30.0.41 . tcp . 80 }\n\
         add element ip v8s-proxy service-ips { 172.30.0.41 . tcp . 80 : goto \
         local-ns1/svc1/tcp/p80 }\n\
         add rule ip v8s-proxy local-ns1/svc1/tcp/p80 meta l4proto tcp dnat to 10.180.0.1:80\n"
    );
}

#[test]
fn a_full_rewrite_repairs_the_table_and_keeps_affinity_sets() {
    let fixture = Fixture::new().with(
        &[service(
            "ns1",
            "svc1",
            spec(json!({ "sessionAffinity": "ClientIP" })),
            &[],
        )],
        &[endpoints(&["10.180.0.1", "10.180.0.2"])],
    );
    let mut synced = Synced::default();
    synced.sync(&fixture);

    // Something else emptied a chain and a map behind the proxy's back.
    let desired = fixture.plan().ruleset;
    let services = crate::plan::services();
    let map = crate::plan::service_ips();
    synced
        .kernel
        .run(
            Family::V4,
            MARK,
            &[Op::FlushChain(&services), Op::FlushMap(&map)],
        )
        .unwrap();
    assert_ne!(synced.kernel.table(Family::V4), desired);
    assert!(
        transaction(synced.applied.as_ref(), &desired, false)
            .ops
            .is_empty(),
        "the proxy cannot see the damage"
    );

    let script = synced.sync_with(&fixture, true);
    assert!(script.starts_with("add table ip v8s-proxy\nflush table ip v8s-proxy\n"));
    assert!(!script.contains("delete"), "{script}");
    assert!(
        !script.contains("flush set ip v8s-proxy affinity-"),
        "{script}"
    );
    assert!(script.contains("flush set ip v8s-proxy cluster-ips\n"));
    let sets = &synced.kernel.table(Family::V4).sets;
    assert_eq!(
        sets.values()
            .filter(|set| set.kind
                == SetKind::Affinity {
                    timeout_seconds: 10800
                })
            .count(),
        4
    );
}

#[test]
fn a_refused_transaction_changes_nothing() {
    let mut kernel = Kernel::default();
    let before = Fixture::new().plan().ruleset;
    kernel
        .run(Family::V4, MARK, &transaction(None, &before, false).ops)
        .unwrap();
    let chain = crate::plan::services();
    let missing = crate::ruleset::Name::new("nowhere").unwrap();
    let rule = crate::ruleset::Rule::new(vec![crate::ruleset::Stmt::Goto(missing)]);
    let refused = kernel.run(
        Family::V4,
        MARK,
        &[Op::FlushChain(&chain), Op::AddRule(&chain, &rule)],
    );
    assert!(refused.is_err());
    assert_eq!(kernel.table(Family::V4), before);
}

fn resident_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// Writes the scripts for 1,000 services with 3 endpoints each into `$V8S_PROXY_SCRIPTS`
/// (all of it, one changed service, and all of it again as a rewrite), for timing
/// `nft -f` by hand, and prints what the proxy itself spends and holds.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_a_thousand_services() {
    let dir = std::env::var("V8S_PROXY_SCRIPTS").unwrap();
    let before = resident_kib();
    let fixture = many(1000, 3, None);
    let cache = resident_kib() - before;

    let started = std::time::Instant::now();
    let desired = fixture.plan().ruleset;
    let planned = started.elapsed();
    let table = resident_kib() - before - cache;
    let script = |applied: Option<&Ruleset>, desired: &Ruleset, full: bool| {
        let started = std::time::Instant::now();
        let ops = transaction(applied, desired, full);
        let script = crate::ruleset::render(desired.family, desired.mark, &ops.ops);
        (script, started.elapsed())
    };
    let (load, load_time) = script(None, &desired, false);
    let changed = many(1000, 3, Some(500)).plan().ruleset;
    let (partial, partial_time) = script(Some(&desired), &changed, false);
    let (rewrite, rewrite_time) = script(Some(&desired), &changed, true);
    for (name, text) in [
        ("load", &load),
        ("partial", &partial),
        ("rewrite", &rewrite),
    ] {
        std::fs::write(format!("{dir}/{name}.nft"), text).unwrap();
    }
    println!("cache {cache} KiB, applied table {table} KiB");
    println!(
        "plan {planned:?}; diff and render: load {load_time:?} ({} bytes), partial {partial_time:?} ({} bytes), rewrite {rewrite_time:?}",
        load.len(),
        partial.len()
    );
}
