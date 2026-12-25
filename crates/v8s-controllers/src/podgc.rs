//! Pod garbage collection: removes pods nothing else will ever remove. Terminated pods beyond a
//! threshold, pods bound to nodes that no longer exist, terminating pods on nodes taken out of
//! service and terminating pods that were never scheduled.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{NodeCondition, Taint};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;
use v8s_api::client::cache::{ObjectKey, Store, reflect};
use v8s_api::client::{
    Client, DeleteOptions, ListWatch, ListWatchOptions, Object, Preconditions, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::Now;

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");

const OUT_OF_SERVICE_TAINT: &str = "node.kubernetes.io/out-of-service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodGcConfig {
    /// Terminated pods kept before the oldest are deleted; zero keeps them all.
    pub terminated_pod_threshold: usize,
    pub check_period: Duration,
    /// How long a node must be missing before its pods are treated as orphans, so that a
    /// lagging node cache cannot cost running pods.
    pub quarantine: Duration,
}

impl Default for PodGcConfig {
    fn default() -> Self {
        Self {
            terminated_pod_threshold: 12500,
            check_period: Duration::from_secs(20),
            quarantine: Duration::from_secs(40),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    #[serde(default)]
    node_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct PodStatus {
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
struct PodView {
    #[serde(default)]
    spec: PodSpec,
    #[serde(default)]
    status: PodStatus,
}

/// What pod GC needs to know of a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pod {
    key: ObjectKey,
    uid: Box<str>,
    node: String,
    phase: String,
    evicted: bool,
    terminating: bool,
    created: Option<Time>,
}

impl Pod {
    fn of(object: &Object) -> Self {
        let view: PodView = object.decode().unwrap_or_default();
        let phase = view.status.phase.unwrap_or_default();
        Self {
            key: ObjectKey::of(object),
            uid: object.meta.uid.clone(),
            node: view.spec.node_name.unwrap_or_default(),
            evicted: phase == "Failed" && view.status.reason.as_deref() == Some("Evicted"),
            phase,
            terminating: object.meta.is_deleting(),
            created: object.meta.creation_timestamp,
        }
    }

    fn terminated(&self) -> bool {
        !matches!(self.phase.as_str(), "Pending" | "Running" | "Unknown")
    }
}

/// Evicted pods first, then the oldest.
fn sort_for_deletion(pods: &mut [&Pod]) {
    pods.sort_by(|a, b| {
        b.evicted
            .cmp(&a.evicted)
            .then_with(|| a.created.cmp(&b.created))
            .then_with(|| a.key.name.cmp(&b.key.name))
    });
}

fn terminated_beyond(pods: &[Pod], threshold: usize) -> Vec<&Pod> {
    if threshold == 0 {
        return Vec::new();
    }
    let mut terminated: Vec<&Pod> = pods.iter().filter(|pod| pod.terminated()).collect();
    let excess = terminated.len().saturating_sub(threshold);
    sort_for_deletion(&mut terminated);
    terminated.truncate(excess);
    terminated
}

fn terminating_on<'a>(pods: &'a [Pod], out_of_service: &BTreeSet<Box<str>>) -> Vec<&'a Pod> {
    let mut terminating: Vec<&Pod> = pods
        .iter()
        .filter(|pod| pod.terminating && out_of_service.contains(pod.node.as_str()))
        .collect();
    sort_for_deletion(&mut terminating);
    terminating
}

fn unscheduled_terminating(pods: &[Pod]) -> Vec<&Pod> {
    pods.iter()
        .filter(|pod| pod.terminating && pod.node.is_empty())
        .collect()
}

#[derive(Deserialize, Default)]
struct NodeSpec {
    #[serde(default)]
    taints: Option<Vec<Taint>>,
}

#[derive(Deserialize, Default)]
struct NodeStatus {
    #[serde(default)]
    conditions: Option<Vec<NodeCondition>>,
}

#[derive(Deserialize, Default)]
struct NodeView {
    #[serde(default)]
    spec: NodeSpec,
    #[serde(default)]
    status: NodeStatus,
}

/// Not ready and tainted as out of service: its kubelet will not finish terminating pods.
fn out_of_service(node: &Object) -> bool {
    let view: NodeView = node.decode().unwrap_or_default();
    let ready = view
        .status
        .conditions
        .unwrap_or_default()
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True");
    !ready
        && view
            .spec
            .taints
            .unwrap_or_default()
            .iter()
            .any(|taint| taint.key == OUT_OF_SERVICE_TAINT)
}

/// Nodes that pods refer to but that are not known, and since when.
#[derive(Default)]
struct Quarantine(HashMap<Box<str>, Instant>);

impl Quarantine {
    /// Starts the clock for missing nodes seen for the first time and returns those whose
    /// time is up; they leave the quarantine either way.
    fn missing_long_enough(
        &mut self,
        pods: &[Pod],
        existing: &BTreeSet<Box<str>>,
        now: Instant,
        quarantine: Duration,
    ) -> Vec<Box<str>> {
        for pod in pods {
            if !pod.node.is_empty() && !existing.contains(pod.node.as_str()) {
                self.0
                    .entry(pod.node.as_str().into())
                    .or_insert(now + quarantine);
            }
        }
        let due: Vec<Box<str>> = self
            .0
            .iter()
            .filter(|(_, ready_at)| **ready_at <= now)
            .map(|(node, _)| node.clone())
            .collect();
        for node in &due {
            self.0.remove(node);
        }
        due.into_iter()
            .filter(|node| !existing.contains(node))
            .collect()
    }
}

/// Marks a pod that is not finished as failed, optionally with a condition.
fn mark_failed(pod: &mut Value, condition: Option<Value>) -> bool {
    if matches!(
        pod["status"]["phase"].as_str(),
        Some("Succeeded" | "Failed")
    ) {
        return false;
    }
    if !pod["status"].is_object() {
        pod["status"] = json!({});
    }
    pod["status"]["phase"] = "Failed".into();
    let generation = pod["metadata"]["generation"].as_i64().unwrap_or(0);
    if generation != 0 {
        pod["status"]["observedGeneration"] = generation.into();
    }
    if let Some(mut condition) = condition {
        if generation != 0 {
            condition["observedGeneration"] = generation.into();
        }
        let conditions = &mut pod["status"]["conditions"];
        if !conditions.is_array() {
            *conditions = json!([]);
        }
        if let Some(conditions) = conditions.as_array_mut() {
            match conditions
                .iter_mut()
                .find(|c| c["type"] == condition["type"])
            {
                Some(old) => {
                    if old["status"] == condition["status"] {
                        condition["lastTransitionTime"] = old["lastTransitionTime"].clone();
                    }
                    *old = condition;
                }
                None => conditions.push(condition),
            }
        }
    }
    true
}

pub struct PodGcController {
    client: Arc<dyn Client>,
    now: Now,
    config: PodGcConfig,
}

impl PodGcController {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, now: Now, config: PodGcConfig) -> Self {
        Self {
            client,
            now,
            config,
        }
    }

    /// Runs until dropped.
    pub async fn run(&self) {
        let pods = Store::<ObjectKey>::default();
        let nodes = Store::<ObjectKey>::default();
        // Only the stores are read; the change notifications are discarded as they come.
        let (pod_changes, mut pod_changed) = mpsc::channel(64);
        let (node_changes, mut node_changed) = mpsc::channel(64);
        let watch = |gvr| {
            ListWatch::new(
                self.client.clone(),
                ResourceScope::all(gvr),
                ListWatchOptions::default(),
            )
        };
        let reflecting = async {
            tokio::join!(
                reflect(watch(PODS), &pods, pod_changes),
                reflect(watch(NODES), &nodes, node_changes),
                async { while pod_changed.recv().await.is_some() {} },
                async { while node_changed.recv().await.is_some() {} },
            );
        };
        let collecting = async {
            tokio::join!(pods.wait_synced(), nodes.wait_synced());
            let mut quarantine = Quarantine::default();
            let mut tick = tokio::time::interval(self.config.check_period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                self.collect(&pods.list(), &nodes.list(), &mut quarantine)
                    .await;
            }
        };
        tokio::join!(reflecting, collecting);
    }

    async fn collect(&self, pods: &[Object], nodes: &[Object], quarantine: &mut Quarantine) {
        let pods: Vec<Pod> = pods.iter().map(Pod::of).collect();
        let existing: BTreeSet<Box<str>> = nodes.iter().map(|n| n.meta.name.clone()).collect();
        let out_of_service: BTreeSet<Box<str>> = nodes
            .iter()
            .filter(|node| out_of_service(node))
            .map(|n| n.meta.name.clone())
            .collect();

        for pod in terminated_beyond(&pods, self.config.terminated_pod_threshold) {
            self.delete(pod, None, "terminated").await;
        }
        for pod in terminating_on(&pods, &out_of_service) {
            self.delete(pod, None, "node out of service").await;
        }

        let missing = quarantine.missing_long_enough(
            &pods,
            &existing,
            Instant::now(),
            self.config.quarantine,
        );
        let mut gone = BTreeSet::new();
        for node in missing {
            // The cache may lag; only the API's word that the node is gone counts.
            match self.client.get(&ResourceRef::cluster(NODES, &*node)).await {
                Err(status) if status.is_not_found() => {
                    gone.insert(node);
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(node = &*node, %error, "checking whether node exists");
                }
            }
        }
        for pod in pods.iter().filter(|pod| gone.contains(pod.node.as_str())) {
            let condition = json!({
                "type": "DisruptionTarget",
                "status": "True",
                "reason": "DeletionByPodGC",
                "message": "PodGC: node no longer exists",
                "lastTransitionTime": (self.now)().to_string(),
            });
            self.delete(pod, Some(condition), "orphaned").await;
        }

        for pod in unscheduled_terminating(&pods) {
            self.delete(pod, None, "terminating and unscheduled").await;
        }
    }

    async fn delete(&self, pod: &Pod, condition: Option<Value>, why: &str) {
        match self.mark_failed_and_delete(pod, condition).await {
            Ok(()) => tracing::info!(pod = %pod.key, why, "garbage collected pod"),
            Err(status) if status.is_not_found() => {}
            Err(error) => tracing::warn!(pod = %pod.key, why, %error, "pod garbage collection"),
        }
    }

    async fn mark_failed_and_delete(
        &self,
        pod: &Pod,
        condition: Option<Value>,
    ) -> Result<(), Status> {
        let target = ResourceRef::namespaced(PODS, &*pod.key.namespace, &*pod.key.name);
        let current = self.client.get(&target).await?;
        if current.meta.uid != pod.uid {
            // Another pod has taken the name since the decision was made.
            return Ok(());
        }
        let mut value: Value = current
            .decode()
            .map_err(|e| Status::internal_error(format_args!("decoding pod: {e}")))?;
        if mark_failed(&mut value, condition) {
            let body = serde_json::to_vec(&value)
                .map_err(|e| Status::internal_error(format_args!("encoding pod: {e}")))?;
            self.client
                .update(
                    &target.clone().subresource("status"),
                    Bytes::from(body),
                    &WriteOptions::default(),
                )
                .await?;
        }
        let now = DeleteOptions {
            grace_period_seconds: Some(0),
            preconditions: Preconditions {
                uid: Some(pod.uid.to_string()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        self.client.delete(&target, &now).await.map(drop)
    }
}

#[cfg(test)]
mod tests;
