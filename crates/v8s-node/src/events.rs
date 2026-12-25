//! Events about pods and the node, as `v1` Event objects.
//!
//! Recording never blocks and never fails the caller: events go through a bounded queue to
//! one task that writes them, and are dropped when the queue is full or the API refuses them.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use k8s_openapi::api::core::v1::{Event, EventSource, ObjectReference, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use tokio::sync::mpsc;
use v8s_api::client::{Client, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};

use crate::Clock;
use crate::api::{self, EVENTS, NODES};
use crate::supervision;

/// Events waiting to be written.
const QUEUE_CAPACITY: usize = 256;
/// Recently written events remembered so that a repetition bumps a count instead of
/// creating another object.
const DEDUP_CAPACITY: usize = 256;

pub(crate) const NORMAL: &str = "Normal";
pub(crate) const WARNING: &str = "Warning";

/// The object events about the node `name` are attached to. Its uid is filled in when
/// the event is written.
pub(crate) fn node_reference(name: &str) -> ObjectReference {
    ObjectReference {
        kind: Some("Node".to_owned()),
        name: Some(name.to_owned()),
        ..ObjectReference::default()
    }
}

/// A reference to `pod`, or to one of its containers when `field_path` names it, as in
/// `spec.containers{name}`.
pub(crate) fn pod_reference(pod: &Pod, field_path: Option<String>) -> ObjectReference {
    ObjectReference {
        api_version: Some("v1".to_owned()),
        kind: Some("Pod".to_owned()),
        name: pod.metadata.name.clone(),
        namespace: pod.metadata.namespace.clone(),
        uid: pod.metadata.uid.clone(),
        resource_version: pod.metadata.resource_version.clone(),
        field_path,
    }
}

struct Record {
    object: ObjectReference,
    type_: &'static str,
    reason: String,
    message: String,
    annotations: BTreeMap<String, String>,
    unix_nanos: i64,
}

#[derive(Clone)]
pub(crate) struct EventRecorder {
    queue: mpsc::Sender<Record>,
    clock: Clock,
}

struct Written {
    key: (String, String, &'static str, String, String),
    namespace: String,
    name: String,
    count: i32,
}

impl EventRecorder {
    /// The recorder and the task that writes its events; the task ends when every clone of
    /// the recorder is gone.
    pub(crate) fn new(
        client: Arc<dyn Client>,
        clock: Clock,
        node_name: &str,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (queue, records) = mpsc::channel(QUEUE_CAPACITY);
        let recorder = Self { queue, clock };
        (
            recorder,
            write_events(client, records, node_name.to_owned()),
        )
    }

    pub(crate) fn record(
        &self,
        object: &ObjectReference,
        type_: &'static str,
        reason: &str,
        message: impl Into<String>,
    ) {
        self.record_annotated(object, type_, reason, message, BTreeMap::new());
    }

    pub(crate) fn record_annotated(
        &self,
        object: &ObjectReference,
        type_: &'static str,
        reason: &str,
        message: impl Into<String>,
        annotations: BTreeMap<String, String>,
    ) {
        let record = Record {
            object: object.clone(),
            type_,
            reason: reason.to_owned(),
            message: message.into(),
            annotations,
            unix_nanos: self.clock.unix_nanos(),
        };
        if self.queue.try_send(record).is_err() {
            tracing::debug!(reason, "event dropped: queue full");
        }
    }
}

/// The uid of the node's object; `None` while there is none.
async fn uid_of_node(client: &dyn Client, name: &str) -> Option<String> {
    match client.get(&ResourceRef::cluster(NODES, name)).await {
        Ok(node) => Some(node.meta.uid.to_string()),
        Err(error) => {
            tracing::debug!(%error, "event about a node of unknown uid");
            None
        }
    }
}

/// Writes the events of the recorders, one after the other.
struct Writer {
    client: Arc<dyn Client>,
    node: String,
    node_uid: Option<String>,
    written: VecDeque<Written>,
    // Names carry the time of the event; two events in the same nanosecond still differ.
    last_suffix: i64,
}

async fn write_events(client: Arc<dyn Client>, mut records: mpsc::Receiver<Record>, node: String) {
    let mut writer = Writer {
        client,
        node,
        node_uid: None,
        written: VecDeque::with_capacity(DEDUP_CAPACITY),
        last_suffix: 0,
    };
    while let Some(record) = records.recv().await {
        let reason = record.reason.clone();
        supervision::contained("event writer", &reason, writer.write(record)).await;
    }
}

impl Writer {
    async fn write(&mut self, mut record: Record) {
        if record.object.kind.as_deref() == Some("Node") && record.object.uid.is_none() {
            if self.node_uid.is_none() {
                self.node_uid = uid_of_node(&*self.client, &self.node).await;
            }
            record.object.uid.clone_from(&self.node_uid);
        }
        let key = (
            record.object.uid.clone().unwrap_or_default(),
            record.object.field_path.clone().unwrap_or_default(),
            record.type_,
            record.reason.clone(),
            record.message.clone(),
        );
        let last = api::time_from_nanos(record.unix_nanos);
        if let Some(seen) = self.written.iter_mut().find(|w| w.key == key) {
            seen.count += 1;
            let patch = serde_json::json!({"count": seen.count, "lastTimestamp": last});
            let target = ResourceScope::namespaced(EVENTS, seen.namespace.as_str())
                .object(seen.name.as_str());
            let patch = Patch::merge(patch.to_string());
            if let Err(error) = self
                .client
                .patch(&target, patch, &WriteOptions::default())
                .await
            {
                tracing::debug!(%error, "event update failed");
            }
            return;
        }
        let namespace = match record.object.namespace.as_deref() {
            None | Some("") => "default".to_owned(),
            Some(namespace) => namespace.to_owned(),
        };
        self.last_suffix = record.unix_nanos.max(self.last_suffix + 1);
        let suffix = self.last_suffix;
        let name = format!(
            "{}.{suffix:x}",
            record.object.name.as_deref().unwrap_or_default()
        );
        let event = Event {
            metadata: ObjectMeta {
                name: Some(name.clone()),
                namespace: Some(namespace.clone()),
                annotations: Some(record.annotations).filter(|a| !a.is_empty()),
                ..ObjectMeta::default()
            },
            involved_object: record.object,
            reason: Some(record.reason),
            message: Some(record.message),
            type_: Some(record.type_.to_owned()),
            source: Some(EventSource {
                component: Some("kubelet".to_owned()),
                host: Some(self.node.clone()),
            }),
            reporting_component: Some("kubelet".to_owned()),
            reporting_instance: Some(self.node.clone()),
            first_timestamp: Some(last.clone()),
            last_timestamp: Some(last),
            count: Some(1),
            ..Event::default()
        };
        let scope = ResourceScope::namespaced(EVENTS, namespace.as_str());
        match api::create(&*self.client, &scope, &event).await {
            Ok(_) => {
                if self.written.len() == DEDUP_CAPACITY {
                    self.written.pop_front();
                }
                self.written.push_back(Written {
                    key,
                    namespace,
                    name,
                    count: 1,
                });
            }
            Err(error) => tracing::debug!(%error, "event dropped"),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::ListOptions;
    use v8s_api::client::fake::FakeClient;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn repeated_events_are_counted() {
        let client: Arc<dyn Client> = Arc::new(FakeClient::new());
        let (recorder, task) = EventRecorder::new(client.clone(), Clock::starting_at(100), "n1");
        let task = tokio::spawn(task);
        let object = ObjectReference {
            kind: Some("Pod".to_owned()),
            namespace: Some("ns".to_owned()),
            name: Some("web".to_owned()),
            uid: Some("u1".to_owned()),
            ..ObjectReference::default()
        };
        recorder.record(&object, WARNING, "BackOff", "Back-off restarting");
        recorder.record(&object, WARNING, "BackOff", "Back-off restarting");
        recorder.record(&object, NORMAL, "Pulled", "done");
        drop(recorder);
        task.await.unwrap();

        let scope = ResourceScope::namespaced(EVENTS, "ns");
        let list = client.list(&scope, &ListOptions::default()).await.unwrap();
        let mut events: Vec<Event> = list.items.iter().map(|o| o.decode().unwrap()).collect();
        events.sort_by_key(|e| e.reason.clone());
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].reason.as_deref(), Some("BackOff"));
        assert_eq!(events[0].count, Some(2));
        assert_eq!(events[0].type_.as_deref(), Some("Warning"));
        assert_eq!(
            events[0].source.as_ref().unwrap().host.as_deref(),
            Some("n1")
        );
        assert_eq!(events[0].involved_object.uid.as_deref(), Some("u1"));
        assert!(
            events[0]
                .metadata
                .name
                .as_ref()
                .unwrap()
                .starts_with("web.")
        );
        assert_eq!(events[1].count, Some(1));
    }

    #[tokio::test(start_paused = true)]
    async fn events_about_the_node_carry_its_uid() {
        let client: Arc<dyn Client> = Arc::new(FakeClient::new());
        let (recorder, task) = EventRecorder::new(client.clone(), Clock::starting_at(100), "n1");
        let task = tokio::spawn(task);
        recorder.record(&node_reference("n1"), NORMAL, "Early", "no node yet");
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let node = serde_json::json!({"apiVersion": "v1", "kind": "Node",
            "metadata": {"name": "n1"}});
        let created = api::create(&*client, &ResourceScope::all(NODES), &node).await;
        let node_uid = created.unwrap().meta.uid.to_string();
        recorder.record(&node_reference("n1"), NORMAL, "Later", "registered");
        drop(recorder);
        task.await.unwrap();

        let scope = ResourceScope::namespaced(EVENTS, "default");
        let list = client.list(&scope, &ListOptions::default()).await.unwrap();
        let mut events: Vec<Event> = list.items.iter().map(|o| o.decode().unwrap()).collect();
        events.sort_by_key(|event| event.reason.clone());
        let uids: Vec<_> = events
            .iter()
            .map(|event| event.involved_object.uid.as_deref())
            .collect();
        assert_eq!(uids, [None, Some(node_uid.as_str())]);
    }
}
