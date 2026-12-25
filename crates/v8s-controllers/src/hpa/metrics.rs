//! Where the controller's numbers come from: the resource metrics of pods, and the custom
//! and external metrics APIs behind the aggregation layer.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use serde::Deserialize;
use v8s_api::client::BoxFuture;
use v8s_api::ident::GroupResource;
use v8s_api::quantity::Quantity;
use v8s_api::selector::labels::Selector;
use v8s_api::status::Status;

/// What one container used, as `metrics.k8s.io` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMetrics {
    pub name: String,
    pub cpu_milli: Option<i64>,
    pub memory_bytes: Option<i64>,
}

/// The `PodMetrics` of one pod: usage averaged over `window`, ending at `timestamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodMetrics {
    pub name: String,
    pub timestamp: Timestamp,
    pub window: Duration,
    pub containers: Vec<ContainerMetrics>,
}

impl PodMetrics {
    /// Metrics ending `timestamp_ms` after the Unix epoch; `None` beyond what a
    /// timestamp holds.
    #[must_use]
    pub fn ending_at(
        name: String,
        timestamp_ms: i64,
        window: Duration,
        containers: Vec<ContainerMetrics>,
    ) -> Option<Self> {
        Some(Self {
            name,
            timestamp: Timestamp::from_millisecond(timestamp_ms).ok()?,
            window,
            containers,
        })
    }
}

/// The resource metrics API as the controller reads it.
pub trait ResourceMetrics: Send + Sync {
    /// The metrics of the pods in `namespace` whose labels `selector` matches. Pods
    /// without a sample are left out.
    fn pod_metrics<'a>(
        &'a self,
        namespace: &'a str,
        selector: &'a Selector,
    ) -> BoxFuture<'a, Result<Vec<PodMetrics>, Status>>;
}

/// GET on a path below `/apis/custom.metrics.k8s.io` or `/apis/external.metrics.k8s.io`,
/// query included, answered by whatever API server is registered for the group.
pub trait AggregatedApi: Send + Sync {
    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>>;
}

/// No custom or external metrics API is reachable.
pub struct NoAggregatedApi;

impl AggregatedApi for NoAggregatedApi {
    fn get<'a>(&'a self, _path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>> {
        let status = Status::not_found(&GroupResource::new("", ""), "");
        Box::pin(std::future::ready(Err(Status {
            message: "the server could not find the requested resource".to_owned(),
            ..status
        })))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PodMetric {
    pub timestamp: Timestamp,
    pub window: Duration,
    /// Thousandths of the resource's unit.
    pub value: i64,
}

pub(super) type PodMetricsInfo = HashMap<String, PodMetric>;

/// The object an object metric describes.
pub(super) struct Described<'a> {
    /// `resource` or `resource.group`, as the custom metrics API names it.
    pub resource: &'a str,
    pub is_namespace: bool,
    pub kind: &'a str,
    pub name: &'a str,
}

const CUSTOM_VERSIONS: [&str; 2] = ["v1beta2", "v1beta1"];
/// The window a custom metric covers when its server does not say.
const DEFAULT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct ValueList {
    #[serde(default)]
    items: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Value {
    #[serde(default)]
    described_object: DescribedObject,
    #[serde(default)]
    timestamp: Option<Time>,
    #[serde(default)]
    window_seconds: Option<u64>,
    value: Quantity,
}

#[derive(Deserialize, Default)]
struct DescribedObject {
    #[serde(default)]
    name: String,
}

fn escape(out: &mut String, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            byte => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
}

fn query(path: &mut String, parameters: &[(&str, &Selector)]) {
    let mut separator = '?';
    for (name, selector) in parameters {
        let selector = selector.to_string();
        if selector.is_empty() {
            continue;
        }
        path.push(separator);
        separator = '&';
        path.push_str(name);
        path.push('=');
        escape(path, &selector);
    }
}

fn instant(time: Option<&Time>) -> Timestamp {
    time.map_or(Timestamp::UNIX_EPOCH, |time| time.0)
}

pub(super) struct MetricsClient {
    pub resource: Arc<dyn ResourceMetrics>,
    pub aggregated: Arc<dyn AggregatedApi>,
}

impl MetricsClient {
    /// Usage of `resource` by pod: of one container when `container` is not empty,
    /// otherwise the sum over the pod's containers, and no entry for a pod with a
    /// container that does not report the resource.
    pub(super) async fn resource_metric(
        &self,
        resource: &str,
        namespace: &str,
        selector: &Selector,
        container: &str,
    ) -> Result<PodMetricsInfo, String> {
        let metrics = self
            .resource
            .pod_metrics(namespace, selector)
            .await
            .map_err(|status| {
                format!(
                    "unable to fetch metrics from resource metrics API: {}",
                    status.message
                )
            })?;
        if metrics.is_empty() {
            return Err("no metrics returned from resource metrics API".to_owned());
        }
        let usage = |container: &ContainerMetrics| match resource {
            "cpu" => container.cpu_milli,
            "memory" => container
                .memory_bytes
                .map(|bytes| bytes.saturating_mul(1000)),
            _ => None,
        };
        let mut info = PodMetricsInfo::with_capacity(metrics.len());
        for pod in metrics {
            let value = if container.is_empty() {
                if pod.containers.is_empty() {
                    None
                } else {
                    pod.containers
                        .iter()
                        .map(usage)
                        .try_fold(0_i64, |sum, value| Some(sum.wrapping_add(value?)))
                }
            } else {
                pod.containers
                    .iter()
                    .find(|c| c.name == container)
                    .and_then(usage)
            };
            if let Some(value) = value {
                let metric = PodMetric {
                    timestamp: pod.timestamp,
                    window: pod.window,
                    value,
                };
                info.insert(pod.name, metric);
            }
        }
        Ok(info)
    }

    async fn custom(&self, rest: &str) -> Result<ValueList, String> {
        let mut last = None;
        for version in CUSTOM_VERSIONS {
            let path = format!("/apis/custom.metrics.k8s.io/{version}/{rest}");
            match self.aggregated.get(&path).await {
                Ok(bytes) => {
                    return serde_json::from_slice(&bytes).map_err(|error| {
                        format!("unable to fetch metrics from custom metrics API: {error}")
                    });
                }
                Err(status) => {
                    let retry = status.is_not_found();
                    last.get_or_insert(status);
                    if !retry {
                        break;
                    }
                }
            }
        }
        let message = last.map(|status| status.message).unwrap_or_default();
        Err(format!(
            "unable to fetch metrics from custom metrics API: {message}"
        ))
    }

    /// A custom metric of the pods `selector` matches.
    pub(super) async fn raw_metric(
        &self,
        metric: &str,
        namespace: &str,
        selector: &Selector,
        metric_selector: &Selector,
    ) -> Result<PodMetricsInfo, String> {
        let mut rest = format!("namespaces/{namespace}/pods/*/{metric}");
        query(
            &mut rest,
            &[
                ("labelSelector", selector),
                ("metricLabelSelector", metric_selector),
            ],
        );
        let list = self.custom(&rest).await?;
        if list.items.is_empty() {
            return Err("no metrics returned from custom metrics API".to_owned());
        }
        Ok(list
            .items
            .into_iter()
            .map(|item| {
                let metric = PodMetric {
                    timestamp: instant(item.timestamp.as_ref()),
                    window: item
                        .window_seconds
                        .map_or(DEFAULT_WINDOW, Duration::from_secs),
                    value: item.value.milli_value(),
                };
                (item.described_object.name, metric)
            })
            .collect())
    }

    /// A custom metric of one object in `namespace`, or of the namespace itself.
    pub(super) async fn object_metric(
        &self,
        metric: &str,
        namespace: &str,
        object: &Described<'_>,
        metric_selector: &Selector,
    ) -> Result<i64, String> {
        let mut rest = if object.is_namespace {
            format!("namespaces/{namespace}/metrics/{metric}")
        } else {
            format!(
                "namespaces/{namespace}/{}/{}/{metric}",
                object.resource, object.name
            )
        };
        query(&mut rest, &[("metricLabelSelector", metric_selector)]);
        let list = self.custom(&rest).await?;
        match &*list.items {
            [one] => Ok(one.value.milli_value()),
            items => Err(format!(
                "unable to fetch metrics from custom metrics API: the custom metrics API server returned {} results when we asked for exactly one",
                items.len()
            )),
        }
    }

    /// Every value of an external metric that `selector` matches.
    pub(super) async fn external_metric(
        &self,
        metric: &str,
        namespace: &str,
        selector: &Selector,
    ) -> Result<Vec<i64>, String> {
        let mut path =
            format!("/apis/external.metrics.k8s.io/v1beta1/namespaces/{namespace}/{metric}");
        query(&mut path, &[("labelSelector", selector)]);
        let fetch = |message: String| {
            format!("unable to fetch metrics from external metrics API: {message}")
        };
        let bytes = self
            .aggregated
            .get(&path)
            .await
            .map_err(|status| fetch(status.message))?;
        let list: ValueList =
            serde_json::from_slice(&bytes).map_err(|error| fetch(error.to_string()))?;
        if list.items.is_empty() {
            return Err("no metrics returned from external metrics API".to_owned());
        }
        Ok(list
            .items
            .iter()
            .map(|item| item.value.milli_value())
            .collect())
    }
}
