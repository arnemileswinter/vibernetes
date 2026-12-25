#![allow(clippy::unwrap_used, reason = "test code")]

//! What comparing the claims of a few thousand Services costs, in counted work: it may
//! neither hold their objects nor keep other tasks from running. The only test of its
//! process, so that every allocation counted is one of the pass.

use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use peak_alloc::PeakAlloc;
use serde_json::json;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_apiserver::registry::{ClaimFindings, Registry, ServiceNetwork, WriteOptions, system_user};
use v8s_store::{Config, Memory, Store};

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

const SERVICES: usize = 4000;
const NODE_PORTS: usize = 1000;
const LOST: usize = 500;
/// Objects read or compared before others get a turn.
const CHUNK: usize = 256;
const ANNOTATION_BYTES: usize = 8 * 1024;

#[derive(Default)]
struct Work {
    /// Objects compared: the pass asks before each whether to go on.
    compared: usize,
    /// The most of them without a turn for others.
    at_once: usize,
    /// Turns until everything was read: a page is read in each.
    reading: usize,
}

async fn observed(registry: &Registry) -> (ClaimFindings, Work) {
    let asked = AtomicUsize::new(0);
    let go_on = || {
        asked.fetch_add(1, Ordering::Relaxed);
        true
    };
    let mut pass = pin!(registry.repair_service_claims(&go_on));
    let mut work = Work::default();
    let findings = poll_fn(|cx| {
        let before = asked.load(Ordering::Relaxed);
        work.reading += usize::from(before == 0);
        let polled = pass.as_mut().poll(cx);
        work.compared = asked.load(Ordering::Relaxed);
        work.at_once = work.at_once.max(work.compared - before);
        polled
    })
    .await;
    (findings, work)
}

#[tokio::test]
async fn a_pass_over_thousands_of_services_is_bounded_in_work_and_memory() {
    let config = Config {
        ring_max_bytes: 256 * 1024,
        ..Config::default()
    };
    let store = Store::open(Box::new(Memory::new()), Registry::store_config(config)).unwrap();
    let registry = Registry::new(store.clone());
    registry.set_service_network(ServiceNetwork::new(&["10.0.0.0/16"], 30000..=32767).unwrap());
    registry.bootstrap().await.unwrap();
    let user = system_user("test");
    let services = ResourceScope::namespaced(
        GroupVersionResource::from_static("", "v1", "services"),
        "default",
    );
    let addresses = ResourceScope::all(GroupVersionResource::from_static(
        "networking.k8s.io",
        "v1",
        "ipaddresses",
    ));
    let padding = "x".repeat(ANNOTATION_BYTES);
    let ip = |i: usize| format!("10.0.{}.{}", 1 + i / 200, 1 + i % 200);
    for i in 0..SERVICES {
        let body = json!({
            "metadata": {"name": format!("web-{i}"), "annotations": {"padding": padding}},
            "spec": {
                "type": if i < NODE_PORTS { "NodePort" } else { "ClusterIP" },
                "clusterIP": ip(i),
                "ports": [{"port": 80}],
            },
        });
        registry
            .create(
                &user,
                &services,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    for lost in [0, LOST] {
        for i in 0..lost {
            registry
                .delete(&user, &addresses.object(ip(i)), &DeleteOptions::default())
                .await
                .unwrap();
        }
        let revision = store.revision();
        ALLOCATOR.reset_peak_usage();
        let live = ALLOCATOR.current_usage();
        let (repaired, work) = observed(&registry).await;
        let peak = ALLOCATOR.peak_usage().saturating_sub(live);

        assert!(repaired.failure.is_none());
        assert_eq!(repaired.cluster_ips.len(), lost);
        assert!(repaired.node_ports.is_empty());
        // One write per repair, and none without one.
        assert_eq!(store.revision() - revision, lost as u64);
        // Services twice, for their addresses and their ports, and every claim once.
        assert_eq!(work.compared, 3 * SERVICES + NODE_PORTS);
        // The rest of one kind and the start of the next may share a turn.
        assert!(work.at_once < 2 * CHUNK, "{}", work.at_once);
        // The last page of a kind shares its turn with the first of the next.
        let turns = |objects: usize| objects.div_ceil(CHUNK) - 1;
        let reading = turns(SERVICES) + turns(SERVICES - lost) + turns(NODE_PORTS) + 1;
        assert_eq!(work.reading, reading);
        // What a pass without a write allocates is its own; a write also goes to the
        // store's history.
        if lost == 0 {
            assert!(peak < SERVICES * ANNOTATION_BYTES / 4, "{peak} bytes");
        }
    }
}
