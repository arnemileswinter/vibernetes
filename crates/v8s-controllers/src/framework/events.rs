//! Events controllers record about the objects they manage.
//!
//! Recording never blocks and never fails the caller: events go through a bounded queue to
//! one writer and are dropped when it is full. A repeated event raises the count of the one
//! already stored instead of adding another, and an object that produces events too fast has
//! the excess dropped.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use serde_json::json;
use tokio::sync::mpsc;
use v8s_api::client::{Client, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::validation::name_is_dns_subdomain;

use super::resource::EVENTS;
use super::{Clock, Owner};

/// Events waiting to be written.
const QUEUE_CAPACITY: usize = 1000;
/// Distinct events, and objects, remembered for deduplication and rate limiting.
const CACHE_CAPACITY: usize = 4096;
/// Events one object may record at once, and how long it takes to earn another.
const SPAM_BURST: f64 = 25.0;
const SPAM_REFILL_SECONDS: f64 = 300.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventType {
    Normal,
    Warning,
}

impl EventType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Regarding {
    api_version: Box<str>,
    kind: Box<str>,
    namespace: Box<str>,
    name: Box<str>,
    uid: Box<str>,
    resource_version: Box<str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Event {
    component: &'static str,
    regarding: Regarding,
    event_type: EventType,
    reason: Box<str>,
    message: Box<str>,
}

/// Records events in the name of one component.
#[derive(Clone)]
pub struct EventRecorder {
    component: &'static str,
    queue: mpsc::Sender<Event>,
}

impl EventRecorder {
    pub fn event(
        &self,
        regarding: &Owner<'_>,
        event_type: EventType,
        reason: &str,
        message: impl Into<String>,
    ) {
        let meta = regarding.meta;
        // A full queue drops the event: events are best effort.
        let _ = self.queue.try_send(Event {
            component: self.component,
            regarding: Regarding {
                api_version: regarding.api_version.into(),
                kind: regarding.kind.into(),
                namespace: meta.namespace.clone(),
                name: meta.name.clone(),
                uid: meta.uid.clone(),
                resource_version: meta.resource_version.clone(),
            },
            event_type,
            reason: reason.into(),
            message: message.into().into(),
        });
    }
}

/// A map that forgets its oldest entries beyond a capacity.
struct Bounded<K, V> {
    entries: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Hash + Eq + Clone, V> Bounded<K, V> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, key: K, value: V) {
        if self.entries.insert(key.clone(), value).is_none() {
            self.order.push_back(key);
            if self.order.len() > CACHE_CAPACITY
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
        }
    }
}

struct Stored {
    name: String,
    count: u32,
}

struct Bucket {
    tokens: f64,
    refilled: Timestamp,
}

pub(super) struct EventWriter {
    queue: mpsc::Receiver<Event>,
    stored: Bounded<Event, Stored>,
    buckets: Bounded<(&'static str, Regarding), Bucket>,
}

pub(super) fn channel() -> (mpsc::Sender<Event>, EventWriter) {
    let (sender, queue) = mpsc::channel(QUEUE_CAPACITY);
    let writer = EventWriter {
        queue,
        stored: Bounded::new(),
        buckets: Bounded::new(),
    };
    (sender, writer)
}

pub(super) fn recorder(queue: mpsc::Sender<Event>, component: &'static str) -> EventRecorder {
    EventRecorder { component, queue }
}

// Distinguishes events recorded for one object within the clock's resolution.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl EventWriter {
    /// Writes queued events until every recorder is gone.
    pub(super) async fn run(mut self, client: Arc<dyn Client>, clock: Arc<dyn Clock>) {
        while let Some(event) = self.queue.recv().await {
            let now = clock.now();
            if self.allowed(&event, now) {
                self.write(&*client, event, now).await;
            }
        }
    }

    fn allowed(&mut self, event: &Event, now: Timestamp) -> bool {
        let key = (event.component, event.regarding.clone());
        if !self.buckets.entries.contains_key(&key) {
            let full = Bucket {
                tokens: SPAM_BURST,
                refilled: now,
            };
            self.buckets.insert(key.clone(), full);
        }
        let Some(bucket) = self.buckets.entries.get_mut(&key) else {
            return true;
        };
        let elapsed = now.duration_since(bucket.refilled).as_secs_f64().max(0.0);
        bucket.tokens = (bucket.tokens + elapsed / SPAM_REFILL_SECONDS).min(SPAM_BURST);
        bucket.refilled = now;
        let allowed = bucket.tokens >= 1.0;
        if allowed {
            bucket.tokens -= 1.0;
        }
        allowed
    }

    async fn write(&mut self, client: &dyn Client, event: Event, now: Timestamp) {
        let namespace = if event.regarding.namespace.is_empty() {
            "default"
        } else {
            &*event.regarding.namespace
        };
        let timestamp = Time(now);
        if let Some(stored) = self.stored.entries.get_mut(&event) {
            let patch =
                json!({"count": stored.count.saturating_add(1), "lastTimestamp": timestamp});
            let target = ResourceRef::namespaced(EVENTS.clone(), namespace, stored.name.as_str());
            match client
                .patch(
                    &target,
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await
            {
                Ok(_) => {
                    stored.count += 1;
                    return;
                }
                Err(status) if status.is_not_found() => {}
                Err(status) => {
                    tracing::debug!(error = %status, "event not updated");
                    return;
                }
            }
        }
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed) % 1000;
        let nanos = now.as_nanosecond() / 1000 * 1000 + i128::from(sequence);
        let mut name = format!("{}.{nanos:x}", event.regarding.name);
        // Some objects, such as the IPAddress of an IPv6 address, have names no Event can.
        if !name_is_dns_subdomain(&name, false).is_empty() {
            name = format!("{}.{nanos:x}", event.component);
        }
        let regarding = &event.regarding;
        let body = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": name, "namespace": namespace},
            "involvedObject": {
                "apiVersion": &*regarding.api_version,
                "kind": &*regarding.kind,
                "namespace": &*regarding.namespace,
                "name": &*regarding.name,
                "uid": &*regarding.uid,
                "resourceVersion": &*regarding.resource_version,
            },
            "reason": &*event.reason,
            "message": &*event.message,
            "type": event.event_type.as_str(),
            "source": {"component": event.component},
            "reportingComponent": event.component,
            "reportingInstance": "",
            "firstTimestamp": timestamp,
            "lastTimestamp": timestamp,
            "eventTime": null,
            "count": 1,
        });
        let scope = ResourceScope::namespaced(EVENTS.clone(), namespace);
        match client
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(_) => {
                self.stored.insert(event, Stored { name, count: 1 });
            }
            Err(status) => tracing::debug!(error = %status, "event not recorded"),
        }
    }
}
