#![allow(clippy::unwrap_used, reason = "test code")]

//! What defining and deleting custom resources costs in memory: nothing may stay
//! behind, and no single step may need the OpenAPI document of every built-in resource
//! as a tree.

use std::sync::Arc;

use http::header::ACCEPT;
use http::{HeaderMap, HeaderValue};
use http_body_util::BodyExt;
use peak_alloc::PeakAlloc;
use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_apiserver::crd::CustomResources;
use v8s_apiserver::openapi::OpenApi;
use v8s_apiserver::registry::{ListOptions, Registry, UserInfo, WriteOptions, system_user};
use v8s_store::{Config, Memory, Store};

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

fn live() -> usize {
    ALLOCATOR.current_usage()
}

/// The most that was live since the last call, above what is live now.
fn peak_since_reset() -> usize {
    let peak = ALLOCATOR.peak_usage();
    ALLOCATOR.reset_peak_usage();
    peak.saturating_sub(live())
}

const MIB: usize = 1024 * 1024;
const GNOSTIC: &str = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
const DEFINITIONS: usize = 24;
/// Small, so that the history kept for watches is full before measuring starts.
const RING_BYTES: usize = 256 * 1024;
const OBJECTS: usize = 5;

fn definitions() -> GroupVersionResource {
    GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions")
}

/// A definition of the size the conformance suite creates: two versions, a schema of
/// some dozen described properties, a rule, a status subresource.
fn definition(i: usize) -> Value {
    let properties: serde_json::Map<String, Value> = (0..40)
        .map(|p| {
            let property = json!({
                "type": "object",
                "description": format!("Property {p} of the specification, described at length."),
                "properties": {
                    "name": {"type": "string", "maxLength": 63, "pattern": "^[a-z]+$"},
                    "count": {"type": "integer", "minimum": 0, "default": 1},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
            });
            (format!("field{p}"), property)
        })
        .collect();
    let schema = json!({"openAPIV3Schema": {
        "type": "object",
        "properties": {
            "spec": {
                "type": "object",
                "properties": properties,
                "x-kubernetes-validations": [{"rule": "has(self.field0) || true"}],
            },
            "status": {"type": "object", "x-kubernetes-preserve-unknown-fields": true},
        },
    }});
    let version = |name: &str, storage: bool| {
        json!({
            "name": name,
            "served": true,
            "storage": storage,
            "subresources": {"status": {}},
            "schema": schema,
        })
    };
    json!({
        "metadata": {"name": format!("thing{i}s.memory.example.com")},
        "spec": {
            "group": "memory.example.com",
            "scope": "Namespaced",
            "names": {"plural": format!("thing{i}s"), "kind": format!("Thing{i}")},
            "versions": [version("v1", true), version("v2", false)],
        },
    })
}

struct Cluster {
    registry: Registry,
    custom: Arc<CustomResources>,
    openapi: OpenApi,
    user: UserInfo,
}

impl Cluster {
    async fn create(&self, scope: &ResourceScope, body: &Value) {
        self.registry
            .create(
                &self.user,
                scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// Reads a document to its end, as a client that takes it uncompressed and keeps
    /// nothing of it.
    async fn fetch(&self, path: &str) -> usize {
        self.fetch_as(path, "application/json").await
    }

    async fn fetch_as(&self, path: &str, form: &'static str) -> usize {
        let mut request = HeaderMap::new();
        request.insert(ACCEPT, HeaderValue::from_static(form));
        let response = self
            .openapi
            .respond(path, None, &request, None)
            .await
            .unwrap()
            .unwrap();
        assert!(response.status().is_success(), "{path}");
        let mut body = response.into_body();
        let mut length = 0;
        while let Some(frame) = body.frame().await {
            length += frame.unwrap().into_data().map_or(0, |data| data.len());
        }
        length
    }

    /// One definition from creation to deletion, with what clients do in between.
    /// Returns the most memory any step needed above what was live before it.
    async fn cycle(&self, i: usize) -> usize {
        let definition = definition(i);
        let name = definition["metadata"]["name"].as_str().unwrap().to_owned();
        let things = ResourceScope::namespaced(
            GroupVersionResource::new("memory.example.com", "v1", format!("thing{i}s")),
            "default",
        );
        let mut peak = 0;
        peak_since_reset();

        self.create(&ResourceScope::all(definitions()), &definition)
            .await;
        self.custom.sync().await.unwrap();
        peak = peak.max(peak_since_reset());

        assert!(self.fetch("/openapi/v2").await > MIB);
        peak = peak.max(peak_since_reset());
        assert!(self.fetch_as("/openapi/v2", GNOSTIC).await > MIB);
        peak = peak.max(peak_since_reset());
        self.fetch("/openapi/v3").await;
        self.fetch("/openapi/v3/apis/memory.example.com/v1").await;
        peak = peak.max(peak_since_reset());

        for object in 0..OBJECTS {
            let body = json!({
                "apiVersion": "memory.example.com/v1",
                "kind": format!("Thing{i}"),
                "metadata": {"name": format!("object{object}")},
                "spec": {"field0": {"name": "a", "tags": ["x", "y"]}},
            });
            self.create(&things, &body).await;
        }
        let listed = self
            .registry
            .list(&things, &ListOptions::default())
            .unwrap();
        assert_eq!(listed.items.len(), OBJECTS);
        drop(listed);
        peak = peak.max(peak_since_reset());

        let target = ResourceScope::all(definitions()).object(name.as_str());
        self.registry
            .delete(&self.user, &target, &DeleteOptions::default())
            .await
            .unwrap();
        self.custom.sync().await.unwrap();
        self.custom.sync().await.unwrap();
        assert!(self.registry.resource(&things.gvr).is_err());
        self.fetch("/openapi/v2").await;
        peak.max(peak_since_reset())
    }
}

#[tokio::test]
async fn custom_resource_definitions_come_and_go_without_a_trace_in_memory() {
    let config = Config {
        ring_max_bytes: RING_BYTES,
        ..Config::default()
    };
    let store = Store::open(Box::new(Memory::new()), Registry::store_config(config)).unwrap();
    let registry = Registry::new(store.clone());
    registry.bootstrap().await.unwrap();
    let custom = Arc::new(CustomResources::new(registry.clone()));
    let cluster = Cluster {
        openapi: OpenApi::new().with_custom(Arc::clone(&custom)),
        custom,
        registry,
        user: system_user("test"),
    };

    // What is built once and kept by design is built before measuring, and the
    // history kept for watches is filled.
    for i in 0..4 {
        cluster.cycle(i).await;
    }
    assert!(store.stats().ring_bytes > RING_BYTES / 2);
    let before = live();
    let mut peak = 0;
    for i in 0..DEFINITIONS {
        peak = peak.max(cluster.cycle(i).await);
        if (i + 1) % 8 == 0 {
            let kept = live().saturating_sub(before) / 1024;
            let ring = store.stats().ring_bytes / 1024;
            eprintln!(
                "memory: {kept} KiB kept after {} definitions, history {ring} KiB",
                i + 1
            );
        }
    }
    let kept = live().saturating_sub(before);
    eprintln!(
        "memory: live before {} KiB, kept after {DEFINITIONS} definitions {} KiB, \
         largest step {} KiB",
        before / 1024,
        kept / 1024,
        peak / 1024
    );

    assert!(kept < MIB, "{kept} bytes stay live");
    // Measured 6.4 MiB: the version 2 document of the built-in resources as text,
    // 5.2 MiB, while the paths and definitions of custom resources are written into
    // its compressed form. Built as a tree it was 26.7 MiB.
    assert!(peak < 10 * MIB, "a step needed {peak} bytes");
}
