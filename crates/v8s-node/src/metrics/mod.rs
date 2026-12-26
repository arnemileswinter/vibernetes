//! What the node tells scrapers, under the metric names of the upstream kubelet:
//! `/metrics`, `/metrics/resource`, `/metrics/cadvisor`, `/metrics/probes` and the
//! `/stats/summary` document they are derived from.
//!
//! Public surface: [`Endpoints`], which the kubelet API serves, and [`Source`], through
//! which it reads the node. The rest of the agent reports through the functions of this
//! module, named after what happened.
//!
//! The usage figures of `/metrics/resource` and the volumes are those of the stats
//! summary; `/metrics/cadvisor` reads the cgroups themselves. Nothing is kept from one
//! scrape to the next.

mod cadvisor;
mod certificates;
mod kubelet;
mod pods;
mod probes;
mod resource;
mod summary;
#[cfg(test)]
pub(crate) mod tests;
mod volumes;

use std::sync::Arc;

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use v8s_api::client::BoxFuture;
use v8s_metrics::{Collect, Encoder, Format};

pub use self::cadvisor::Cgroups;
pub(crate) use self::cadvisor::Scanner;
pub(crate) use self::certificates::serving_certificate;
pub(crate) use self::kubelet::{
    cgroup_operation, infeasible_resizes, pod_worker, relist, runtime_operation,
    volume_resize_requested,
};
pub(crate) use self::pods::{
    Startup, container_not_started, container_starting, evicted, image_pulled, pod_started,
    preempted,
};
pub(crate) use self::probes::{forget as probes_forget, probe_took, probed};
use self::summary::Summary;
pub(crate) use self::volumes::{Mount, claim_bound, unmount};
use crate::cri::{Runtime, v1};

/// Pods with a ready sandbox and containers by runtime state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuntimeCounts {
    pub running_pods: u64,
    pub created: u64,
    pub running: u64,
    pub exited: u64,
    pub unknown: u64,
}

impl RuntimeCounts {
    /// Asks the runtime; `None` when it does not answer.
    pub async fn of<R: Runtime>(runtime: &R) -> Option<Self> {
        let sandboxes = runtime.list_pod_sandbox(None).await.ok()?;
        let containers = runtime.list_containers(None).await.ok()?;
        let ready = i32::from(v1::PodSandboxState::SandboxReady);
        let mut counts = Self {
            running_pods: sandboxes
                .iter()
                .filter(|sandbox| sandbox.state == ready)
                .count() as u64,
            ..Self::default()
        };
        for container in containers {
            match v1::ContainerState::try_from(container.state) {
                Ok(v1::ContainerState::ContainerCreated) => counts.created += 1,
                Ok(v1::ContainerState::ContainerRunning) => counts.running += 1,
                Ok(v1::ContainerState::ContainerExited) => counts.exited += 1,
                _ => counts.unknown += 1,
            }
        }
        Some(counts)
    }
}

/// The stats summary of a node and its pods.
#[derive(Debug, Clone)]
pub struct SummaryDocument {
    /// The JSON of the kubelet's Summary API (`stats.v1alpha1`).
    pub body: Bytes,
    /// Something in it could not be found out.
    pub incomplete: bool,
}

/// What the endpoints read the node through.
pub trait Source: Send + Sync + 'static {
    /// The stats summary, or why there is none.
    fn summary(&self) -> BoxFuture<'_, Result<SummaryDocument, String>>;

    fn runtime_counts(&self) -> BoxFuture<'_, Option<RuntimeCounts>>;

    /// The cgroups of the machine and its pods as they are now.
    fn cgroups(&self) -> BoxFuture<'_, Arc<Cgroups>>;
}

/// What a metrics path answers with.
pub(crate) struct Answer {
    pub ok: bool,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// The metrics and stats endpoints of one node.
pub struct Endpoints {
    node_name: String,
    source: Arc<dyn Source>,
    collectors: Vec<Box<dyn Collect + Send>>,
}

impl Endpoints {
    #[must_use]
    pub fn new(node_name: &str, source: Arc<dyn Source>) -> Self {
        Self {
            node_name: node_name.to_owned(),
            source,
            collectors: Vec::new(),
        }
    }

    /// Exposes on `/metrics` what another component of the agent collects, such as the
    /// service proxy.
    pub fn add(&mut self, collector: impl Collect + Send + 'static) {
        self.collectors.push(Box::new(collector));
    }

    /// As [`Self::add`], for a collector its component keeps using.
    pub fn add_shared(&mut self, collector: Arc<dyn Collect + Send + Sync>) {
        self.add(move |out: &mut Encoder| collector.collect(out));
    }

    /// Whether `path` is one of the endpoints.
    pub(crate) fn serves(path: &str) -> bool {
        matches!(
            path.strip_suffix('/').unwrap_or(path),
            "/metrics"
                | "/metrics/resource"
                | "/metrics/cadvisor"
                | "/metrics/probes"
                | "/stats/summary"
        )
    }

    /// Answers a GET the caller has authorized. `pods` are the pods bound to the node as
    /// the JSON of their API objects; `accept` is the request's `Accept` header.
    pub(crate) async fn respond(&self, path: &str, accept: Option<&str>, pods: &[Bytes]) -> Answer {
        let path = path.strip_suffix('/').unwrap_or(path);
        if path == "/stats/summary" {
            return match self.source.summary().await {
                Ok(summary) => Answer {
                    ok: true,
                    content_type: "application/json",
                    body: summary.body.into(),
                },
                Err(reason) => Answer {
                    ok: false,
                    content_type: "text/plain; charset=utf-8",
                    body: format!("Internal Error: {reason}").into_bytes(),
                },
            };
        }
        let format = Format::negotiate(accept);
        let content_type = format.content_type();
        if path == "/metrics/cadvisor" {
            let cgroups = Arc::unwrap_or_clone(self.source.cgroups().await);
            return Answer {
                ok: true,
                content_type,
                body: cgroups.write(&decode(pods), format).into_bytes(),
            };
        }
        let mut out = Encoder::new(format);
        match path {
            "/metrics/probes" => probes::write(&mut out),
            "/metrics/resource" => {
                let summary = self.summary().await;
                let failed = summary.as_ref().is_none_or(|(_, incomplete)| *incomplete);
                resource::write(summary.as_ref().map(|(it, _)| it), failed, &mut out);
            }
            _ => {
                kubelet::write(
                    &self.node_name,
                    self.source.runtime_counts().await,
                    &mut out,
                );
                if let Some((summary, _)) = self.summary().await {
                    kubelet::write_volumes(&summary, &decode(pods), &mut out);
                }
                for collector in &self.collectors {
                    out.collect(&**collector);
                }
            }
        }
        Answer {
            ok: true,
            content_type,
            body: out.finish().into_bytes(),
        }
    }

    /// The summary and whether it is incomplete.
    async fn summary(&self) -> Option<(Summary, bool)> {
        let document = match self.source.summary().await {
            Ok(document) => document,
            Err(reason) => {
                tracing::warn!(%reason, "metrics: no stats summary");
                return None;
            }
        };
        match serde_json::from_slice(&document.body) {
            Ok(summary) => Some((summary, document.incomplete)),
            Err(error) => {
                tracing::warn!(%error, "metrics: unreadable stats summary");
                None
            }
        }
    }
}

fn decode(pods: &[Bytes]) -> Vec<Pod> {
    pods.iter()
        .filter_map(|pod| serde_json::from_slice(pod).ok())
        .collect()
}
