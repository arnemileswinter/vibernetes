#![allow(clippy::unwrap_used, reason = "test code")]

//! What comparing the claims of a few thousand Services costs: it may neither hold their
//! objects nor keep other tasks from running.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use peak_alloc::PeakAlloc;
use serde_json::json;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_apiserver::registry::{Registry, ServiceNetwork, WriteOptions, system_user};
use v8s_store::{Config, Memory, Store};

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

const SERVICES: usize = 4000;
const LOST: usize = 500;
const ANNOTATION_BYTES: usize = 8 * 1024;

#[tokio::test]
async fn a_pass_over_thousands_of_services_is_bounded_in_time_and_memory() {
    let config = Config {
        ring_max_bytes: 256 * 1024,
        ..Config::default()
    };
    let store = Store::open(Box::new(Memory::new()), Registry::store_config(config)).unwrap();
    let registry = Registry::new(store);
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
                "type": if i < 1000 { "NodePort" } else { "ClusterIP" },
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

    let others = Arc::new(AtomicUsize::new(0));
    let turns = Arc::clone(&others);
    let other = tokio::spawn(async move {
        loop {
            turns.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    for lost in [0, LOST] {
        for i in 0..lost {
            registry
                .delete(&user, &addresses.object(ip(i)), &DeleteOptions::default())
                .await
                .unwrap();
        }
        let turns = others.load(Ordering::Relaxed);
        ALLOCATOR.reset_peak_usage();
        let (before, started) = (ALLOCATOR.current_usage(), Instant::now());
        let repaired = registry.repair_service_claims(&|| true).await;
        let (took, peak) = (started.elapsed(), ALLOCATOR.peak_usage() - before);
        let turns = others.load(Ordering::Relaxed) - turns;
        eprintln!("{lost} lost: {took:?}, {peak} bytes, {turns} turns for others");
        assert!(repaired.failure.is_none());
        assert_eq!(repaired.cluster_ips.len(), lost);
        assert!(repaired.node_ports.is_empty());
        assert!(took < Duration::from_secs(30), "{took:?}");
        assert!(peak < SERVICES * ANNOTATION_BYTES / 4, "{peak} bytes");
        // Every other task runs at least once per 256 objects read or compared.
        assert!(turns >= 2 * SERVICES / 256, "{turns} turns");
    }
    other.abort();
}
