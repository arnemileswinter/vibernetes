//! The resource metrics API, `metrics.k8s.io/v1beta1`, served by the server itself: what
//! `kubectl top` and the horizontal pod autoscaler read.
//!
//! [`ResourceMetrics::run`] reads every node's kubelet (`/metrics/resource`) once per
//! [`RESOLUTION`] and keeps the last two readings of each container;
//! [`ResourceMetrics::respond`] answers the API from them and [`ResourceMetrics::pods`]
//! answers callers in the process. Every server of a replicated control plane scrapes for
//! itself: the readings are small, any server can answer, and a new leader's autoscaler
//! has rates from its first sync.

mod decode;
mod extension;
mod store;
#[cfg(test)]
mod tests;

use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::request::Parts;
use http::{HeaderValue, Response, StatusCode};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};
use v8s_api::client::BoxFuture;
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::quantity::{Format, NANO, Quantity};
use v8s_api::status::Status;
use v8s_api::time::{Duration as GoDuration, Time};
use v8s_metrics::CounterVec;

use self::decode::decode;
pub use self::extension::ExtensionApis;
use self::store::{Batch, Samples};
pub use self::store::{PodUsage, Usage};
use crate::query;
use crate::registry::{ListOptions, Registry, not_served};
use crate::request_info::RequestInfo;
use crate::serve::{Body, full};

pub const GROUP: &str = "metrics.k8s.io";
pub const VERSION: &str = "v1beta1";
/// Time between two readings of a kubelet.
pub const RESOLUTION: Duration = Duration::from_secs(15);
/// Kubelets read at the same time.
pub const MAX_CONCURRENT_SCRAPES: usize = 8;
/// The largest document taken from a kubelet.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
const SCRAPE_TIMEOUT: Duration = Duration::from_millis(13_500);
const JSON: &str = "application/json";

pub(crate) static SCRAPES: CounterVec<1> = CounterVec::new(
    "vibernetes_resource_metrics_scrapes_total",
    "Readings of a kubelet's resource metrics by the server, by result.",
    ["result"],
    2,
    (),
);

/// Reads kubelets.
pub trait Kubelets: Send + Sync + 'static {
    /// The `/metrics/resource` document of the kubelet of `node`, or why there is none.
    fn resource_metrics<'a>(&'a self, node: &'a str) -> BoxFuture<'a, Result<Bytes, String>>;
}

/// A pod's use of CPU and memory, by container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMetrics {
    pub namespace: Box<str>,
    pub name: Box<str>,
    pub usage: PodUsage,
}

#[derive(Clone)]
pub struct ResourceMetrics {
    registry: Registry,
    samples: Arc<RwLock<Samples>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Node,
    Pod,
}

impl Kind {
    fn resource(self) -> &'static str {
        match self {
            Self::Node => "nodes",
            Self::Pod => "pods",
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Node => "NodeMetrics",
            Self::Pod => "PodMetrics",
        }
    }

    fn core(self) -> GroupVersionResource {
        GroupVersionResource::from_static("", "v1", self.resource())
    }
}

fn now_ms() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| now.as_millis());
    i64::try_from(now).unwrap_or(i64::MAX)
}

fn quantities(usage: &Usage) -> Value {
    let whole = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    json!({
        "cpu": Quantity::new_scaled(whole(usage.cpu_nanocores), NANO).to_string(),
        "memory": Quantity::new(whole(usage.memory_bytes), Format::BinarySI).to_string(),
    })
}

fn window(window_ms: i64) -> String {
    GoDuration::from_nanos(window_ms.saturating_mul(1_000_000)).to_string()
}

fn metadata(meta: &ObjectMeta, now: Time) -> Value {
    let mut metadata = Map::new();
    metadata.insert("name".to_owned(), (&*meta.name).into());
    if !meta.namespace.is_empty() {
        metadata.insert("namespace".to_owned(), (&*meta.namespace).into());
    }
    metadata.insert("creationTimestamp".to_owned(), now.to_string().into());
    if !meta.labels.is_empty() {
        let labels: Map<String, Value> = meta
            .labels
            .iter()
            .map(|(key, value)| (key.to_owned(), value.into()))
            .collect();
        metadata.insert("labels".to_owned(), labels.into());
    }
    metadata.into()
}

/// One item of a response, with what its table row shows.
struct Item {
    object: Value,
    /// CPU, memory and window as the table prints them.
    cells: [String; 3],
}

impl ResourceMetrics {
    #[must_use]
    pub fn new(registry: Registry) -> Self {
        Self {
            registry,
            samples: Arc::default(),
        }
    }

    /// Whether `info` is a request [`ResourceMetrics::respond`] answers.
    #[must_use]
    pub fn serves(info: &RequestInfo) -> bool {
        info.is_resource_request && info.api_group == GROUP
    }

    /// Whether the objects of `resource` are in a namespace, if the group has it.
    #[must_use]
    pub fn namespaced(resource: &str) -> Option<bool> {
        match resource {
            "nodes" => Some(false),
            "pods" => Some(true),
            _ => None,
        }
    }

    /// The group as discovery lists it: the `APIGroup`, the `APIResourceList` of its
    /// version, and the `APIGroupDiscovery`.
    #[must_use]
    pub fn discovery() -> (Value, Value, Value) {
        let group_version =
            json!({"groupVersion": format!("{GROUP}/{VERSION}"), "version": VERSION});
        let group = json!({
            "name": GROUP,
            "versions": [group_version],
            "preferredVersion": group_version,
        });
        let kinds = [Kind::Node, Kind::Pod];
        let resources = json!({
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": format!("{GROUP}/{VERSION}"),
            "resources": kinds.map(|kind| json!({
                "name": kind.resource(),
                "singularName": "",
                "namespaced": kind == Kind::Pod,
                "kind": kind.kind(),
                "verbs": ["get", "list"],
            })),
        });
        let aggregated = json!({
            "metadata": {"name": GROUP},
            "versions": [{
                "version": VERSION,
                "freshness": "Current",
                "resources": kinds.map(|kind| json!({
                    "resource": kind.resource(),
                    "responseKind": {"group": "", "version": "", "kind": kind.kind()},
                    "scope": if kind == Kind::Pod { "Namespaced" } else { "Cluster" },
                    "singularResource": "",
                    "verbs": ["get", "list"],
                })),
            }],
        });
        (group, resources, aggregated)
    }

    /// Reads all kubelets every [`RESOLUTION`], forever.
    pub async fn run(&self, kubelets: Arc<dyn Kubelets>) {
        let mut ticks = interval(RESOLUTION);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            self.scrape(&kubelets).await;
        }
    }

    async fn scrape(&self, kubelets: &Arc<dyn Kubelets>) {
        let nodes = match self.registry.list(
            &ResourceScope::all(Kind::Node.core()),
            &ListOptions::default(),
        ) {
            Ok(nodes) => nodes.items,
            Err(status) => {
                tracing::warn!(%status, "resource metrics: listing nodes failed");
                return;
            }
        };
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
        let mut scrapes = JoinSet::new();
        for node in nodes {
            let Ok(meta) = ObjectMeta::from_json(&node) else {
                continue;
            };
            let (kubelets, permits) = (kubelets.clone(), permits.clone());
            scrapes.spawn(async move {
                let _permit = permits.acquire().await;
                let read = timeout(SCRAPE_TIMEOUT, kubelets.resource_metrics(&meta.name)).await;
                let read = read.unwrap_or_else(|_| Err("no answer in time".to_owned()));
                let batch = read.and_then(|document| {
                    let text = std::str::from_utf8(&document).map_err(|error| error.to_string())?;
                    decode(text, &meta.name, now_ms()).map_err(|error| error.to_string())
                });
                (meta.name, batch)
            });
        }
        let mut batch = Batch::default();
        while let Some(scraped) = scrapes.join_next().await {
            match scraped {
                Ok((_, Ok(read))) => {
                    SCRAPES.with(&["success"]).inc();
                    batch.merge(read);
                }
                Ok((node, Err(error))) => {
                    SCRAPES.with(&["error"]).inc();
                    tracing::warn!(%node, %error, "resource metrics: reading the kubelet failed");
                }
                Err(error) => tracing::warn!(%error, "resource metrics: a scrape ended abnormally"),
            }
        }
        self.store(batch);
    }

    fn store(&self, batch: Batch) {
        let resolution = i64::try_from(RESOLUTION.as_millis()).unwrap_or(i64::MAX);
        self.samples
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .store(batch, resolution);
    }

    /// Nodes and pods readings are held for.
    #[must_use]
    pub fn held(&self) -> (usize, usize) {
        self.samples
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The use of the pods in `namespace` (all namespaces when empty) that `label_selector`
    /// selects, as far as there are two readings of them.
    ///
    /// # Errors
    /// What listing the pods fails with, such as an invalid selector.
    pub fn pods(
        &self,
        namespace: &str,
        label_selector: Option<&str>,
    ) -> Result<Vec<PodMetrics>, Status> {
        let scope = if namespace.is_empty() {
            ResourceScope::all(Kind::Pod.core())
        } else {
            ResourceScope::namespaced(Kind::Pod.core(), namespace)
        };
        let options = ListOptions {
            label_selector: label_selector.map(str::to_owned),
            ..ListOptions::default()
        };
        let pods = self.registry.list(&scope, &options)?.items;
        let samples = self.samples.read().unwrap_or_else(PoisonError::into_inner);
        Ok(pods
            .iter()
            .filter_map(|pod| {
                let meta = ObjectMeta::from_json(pod).ok()?;
                let usage = samples.pod(&meta.namespace, &meta.name)?;
                Some(PodMetrics {
                    namespace: meta.namespace,
                    name: meta.name,
                    usage,
                })
            })
            .collect())
    }

    fn item(&self, kind: Kind, object: &[u8], now: Time) -> Option<Item> {
        let meta = ObjectMeta::from_json(object).ok()?;
        let samples = self.samples.read().unwrap_or_else(PoisonError::into_inner);
        let time = |timestamp_ms: i64| Time::from_unix(timestamp_ms.div_euclid(1000)).to_string();
        match kind {
            Kind::Node => {
                let usage = samples.node(&meta.name)?;
                let quantities = quantities(&usage);
                Some(Item {
                    cells: cells(&quantities, usage.window_ms),
                    object: json!({
                        "metadata": metadata(&meta, now),
                        "timestamp": time(usage.timestamp_ms),
                        "window": window(usage.window_ms),
                        "usage": quantities,
                    }),
                })
            }
            Kind::Pod => {
                let usage = samples.pod(&meta.namespace, &meta.name)?;
                let total = usage.containers.iter().fold(
                    Usage {
                        cpu_nanocores: 0,
                        memory_bytes: 0,
                        timestamp_ms: 0,
                        window_ms: 0,
                    },
                    |mut total, (_, used)| {
                        total.cpu_nanocores += used.cpu_nanocores;
                        total.memory_bytes += used.memory_bytes;
                        total
                    },
                );
                let containers: Vec<Value> = usage
                    .containers
                    .iter()
                    .map(|(name, used)| json!({"name": &**name, "usage": quantities(used)}))
                    .collect();
                Some(Item {
                    cells: cells(&quantities(&total), usage.window_ms),
                    object: json!({
                        "metadata": metadata(&meta, now),
                        "timestamp": time(usage.timestamp_ms),
                        "window": window(usage.window_ms),
                        "containers": containers,
                    }),
                })
            }
        }
    }

    /// Answers a request for the group. The caller has authorized it.
    ///
    /// # Errors
    /// The `Status` the client receives.
    pub fn respond(&self, parts: &Parts, info: &RequestInfo) -> Result<Response<Body>, Status> {
        let kind = match info.resource.as_str() {
            "nodes" if info.namespace.is_empty() => Kind::Node,
            "pods" => Kind::Pod,
            _ => return Err(not_served()),
        };
        if info.api_version != VERSION || !info.subresource.is_empty() {
            return Err(not_served());
        }
        let accept = parts
            .headers
            .get(ACCEPT)
            .and_then(|accept| accept.to_str().ok())
            .unwrap_or("*/*");
        let table = accept
            .split(',')
            .next()
            .is_some_and(|first| first.contains("as=Table"));
        let json = accept.split(',').any(|range| {
            matches!(
                range.split(';').next().map(str::trim),
                Some(JSON | "application/*" | "*/*")
            )
        });
        if !json {
            return Err(Status::not_acceptable(&[JSON]));
        }
        let query = parts.uri.query().unwrap_or_default();
        let now = Time::from_unix(now_ms() / 1000);
        let group_resource = GroupResource::new(GROUP, kind.resource());
        let (items, list) = match info.verb.as_str() {
            "get" if !info.name.is_empty() => {
                let target = match kind {
                    Kind::Node => ResourceRef::cluster(kind.core(), info.name.as_str()),
                    Kind::Pod => ResourceRef::namespaced(
                        kind.core(),
                        info.namespace.as_str(),
                        info.name.as_str(),
                    ),
                };
                let object = self.registry.get(&target)?;
                let item = self
                    .item(kind, &object, now)
                    .ok_or_else(|| Status::not_found(&group_resource, &info.name))?;
                (vec![item], false)
            }
            "list" => {
                let scope = if info.namespace.is_empty() {
                    ResourceScope::all(kind.core())
                } else {
                    ResourceScope::namespaced(kind.core(), info.namespace.as_str())
                };
                let text = |key: &str| {
                    query::values(query, key)
                        .next()
                        .map(std::borrow::Cow::into_owned)
                        .filter(|v| !v.is_empty())
                };
                let options = ListOptions {
                    label_selector: text("labelSelector"),
                    field_selector: text("fieldSelector"),
                    ..ListOptions::default()
                };
                let objects = self.registry.list(&scope, &options)?.items;
                (
                    objects
                        .iter()
                        .filter_map(|object| self.item(kind, object, now))
                        .collect(),
                    true,
                )
            }
            verb => return Err(Status::method_not_supported(&group_resource, verb)),
        };
        let api_version = format!("{GROUP}/{VERSION}");
        let body = if table {
            let include = query::values(query, "includeObject").next();
            let rows: Vec<Value> = items
                .into_iter()
                .map(|item| {
                    let name = item.object["metadata"]["name"].clone();
                    let [cpu, memory, window] = item.cells;
                    let mut row = json!({"cells": [name, cpu, memory, window]});
                    match include.as_deref() {
                        Some("None") => {}
                        Some("Object") => {
                            let mut object = item.object;
                            object["kind"] = kind.kind().into();
                            object["apiVersion"] = api_version.as_str().into();
                            row["object"] = object;
                        }
                        _ => {
                            row["object"] = json!({
                                "kind": "PartialObjectMetadata",
                                "apiVersion": "meta.k8s.io/v1",
                                "metadata": item.object["metadata"],
                            });
                        }
                    }
                    row
                })
                .collect();
            let column = |name: &str, format: &str, description: &str| json!({"name": name, "type": "string", "format": format, "description": description, "priority": 0});
            json!({
                "kind": "Table",
                "apiVersion": "meta.k8s.io/v1",
                "metadata": {},
                "columnDefinitions": [
                    column("Name", "name", "Name of the resource"),
                    column("cpu", "quantity", ""),
                    column("memory", "quantity", ""),
                    column("Window", "duration", ""),
                ],
                "rows": rows,
            })
        } else if list {
            let items: Vec<Value> = items.into_iter().map(|item| item.object).collect();
            json!({
                "kind": format!("{}List", kind.kind()),
                "apiVersion": api_version,
                "metadata": {},
                "items": items,
            })
        } else {
            let mut object = items
                .into_iter()
                .next()
                .map(|item| item.object)
                .unwrap_or_default();
            object["kind"] = kind.kind().into();
            object["apiVersion"] = api_version.into();
            object
        };
        let mut response = Response::new(full(
            serde_json::to_vec(&body).map_err(Status::internal_error)?,
        ));
        *response.status_mut() = StatusCode::OK;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
        Ok(response)
    }
}

fn cells(quantities: &Value, window_ms: i64) -> [String; 3] {
    let text = |key: &str| quantities[key].as_str().unwrap_or_default().to_owned();
    [text("cpu"), text("memory"), window(window_ms)]
}
