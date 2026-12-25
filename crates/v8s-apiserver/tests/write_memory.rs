#![allow(clippy::unwrap_used, reason = "test code")]

//! What a write holds in memory, counted in decoded copies of its object.

use peak_alloc::PeakAlloc;
use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_apiserver::registry::{Registry, WriteOptions, system_user};
use v8s_store::{Config, Memory, Store};

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

/// The most that is live during `work`, above what is live before it.
async fn peak<T>(work: impl Future<Output = T>) -> (usize, T) {
    let before = ALLOCATOR.current_usage();
    ALLOCATOR.reset_peak_usage();
    let done = work.await;
    (ALLOCATOR.peak_usage().saturating_sub(before), done)
}

#[tokio::test]
async fn a_write_holds_few_copies_of_its_object() {
    let store = Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    let user = system_user("test");
    let options = WriteOptions::default();
    let revisions = GroupVersionResource::new("apps", "v1", "controllerrevisions");
    let scope = ResourceScope::namespaced(revisions, "default");
    let target = scope.object("small-maps");

    let revision = |label: &str| {
        json!({
            "apiVersion": "apps/v1",
            "kind": "ControllerRevision",
            "metadata": {"name": "small-maps", "labels": {"state": label}},
            "revision": 1,
            "data": {"maps": vec![json!({"a": 1}); 50_000]},
        })
        .to_string()
    };
    let (first, second) = (revision("first"), revision("second"));
    let (copy, value) = peak(async { serde_json::from_str::<Value>(&first).unwrap() }).await;
    drop(value);

    let (created, written) = peak(registry.create(&user, &scope, first.as_bytes(), &options)).await;
    written.unwrap();
    let (updated, written) =
        peak(registry.update(&user, &target, second.as_bytes(), &options)).await;
    written.unwrap();
    eprintln!(
        "memory: {} bytes of text, {copy} decoded, {created} to create, {updated} to update",
        first.len()
    );
    // The object itself, and for an update the one it replaces.
    assert!(created < 2 * copy, "{created} bytes for copies of {copy}");
    assert!(updated < 3 * copy, "{updated} bytes for copies of {copy}");
}
