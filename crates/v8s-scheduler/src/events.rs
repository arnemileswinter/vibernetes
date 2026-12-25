//! Events about scheduling decisions, with repeats of the same event folded into a series.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::time::Instant;
use v8s_api::client::{Client, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::time::MicroTime;

const EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("events.k8s.io", "v1", "events");
const NOTE_LIMIT: usize = 1024;
/// Events remembered for folding repeats; beyond it the memory starts over.
const MAX_REMEMBERED: usize = 512;
/// A repeat after this long is a new event.
const SERIES_WINDOW: Duration = Duration::from_secs(6 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventType {
    Normal,
    Warning,
}

pub struct Event<'a> {
    /// The scheduler that reports.
    pub reporter: &'a str,
    pub regarding: &'a ObjectMeta,
    pub related: Option<&'a ObjectMeta>,
    pub kind: EventType,
    pub reason: &'static str,
    pub action: &'static str,
    pub note: &'a str,
}

#[derive(PartialEq, Eq, Hash)]
struct Identity {
    uid: Box<str>,
    reason: &'static str,
    note: Box<str>,
}

struct Series {
    name: String,
    namespace: Box<str>,
    count: u32,
    last: Instant,
}

pub struct Recorder {
    client: Arc<dyn Client>,
    instance: String,
    remembered: HashMap<Identity, Series>,
}

pub fn wall_clock() -> MicroTime {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    MicroTime::from_unix(
        i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
        now.subsec_nanos(),
    )
}

fn reference(object: &ObjectMeta) -> Value {
    json!({
        "kind": "Pod",
        "apiVersion": "v1",
        "namespace": &*object.namespace,
        "name": &*object.name,
        "uid": &*object.uid,
        "resourceVersion": &*object.resource_version,
    })
}

fn truncate(note: &str) -> &str {
    if note.len() <= NOTE_LIMIT {
        return note;
    }
    let mut end = NOTE_LIMIT - 4;
    while !note.is_char_boundary(end) {
        end -= 1;
    }
    &note[..end]
}

impl Recorder {
    pub fn new(client: Arc<dyn Client>, instance: String) -> Self {
        Self {
            client,
            instance,
            remembered: HashMap::new(),
        }
    }

    /// Records the event, best effort: scheduling does not depend on it.
    pub async fn record(&mut self, event: Event<'_>) {
        let Event {
            reporter,
            regarding,
            related,
            kind,
            reason,
            action,
            note,
        } = event;
        let note = if note.len() > NOTE_LIMIT {
            format!("{} ...", truncate(note))
        } else {
            note.to_owned()
        };
        let now = Instant::now();
        let time = wall_clock();
        let identity = Identity {
            uid: regarding.uid.clone(),
            reason,
            note: note.as_str().into(),
        };
        if let Some(series) = self.remembered.get_mut(&identity)
            && now.duration_since(series.last) < SERIES_WINDOW
        {
            series.count += 1;
            series.last = now;
            let target = ResourceRef::namespaced(EVENTS, &*series.namespace, series.name.as_str());
            let patch =
                json!({"series": {"count": series.count, "lastObservedTime": time.to_string()}});
            if let Err(status) = self
                .client
                .patch(
                    &target,
                    Patch::merge(patch.to_string()),
                    &WriteOptions::default(),
                )
                .await
            {
                tracing::debug!(%status, "updating event series");
                self.remembered.remove(&identity);
            }
            return;
        }
        let nanos = i128::from(time.unix()) * 1_000_000_000 + i128::from(time.subsec_nanos());
        let name = format!("{}.{nanos:x}", regarding.name);
        let mut event = json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {"name": name, "namespace": &*regarding.namespace},
            "eventTime": time.to_string(),
            "reportingController": reporter,
            "reportingInstance": self.instance,
            "action": action,
            "reason": reason,
            "regarding": reference(regarding),
            "note": note,
            "type": match kind {
                EventType::Normal => "Normal",
                EventType::Warning => "Warning",
            },
        });
        if let Some(related) = related {
            event["related"] = reference(related);
        }
        let scope = ResourceScope::namespaced(EVENTS, &*regarding.namespace);
        match self
            .client
            .create(
                &scope,
                Bytes::from(event.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(_) => {
                if self.remembered.len() >= MAX_REMEMBERED {
                    self.remembered.clear();
                }
                self.remembered.insert(
                    identity,
                    Series {
                        name,
                        namespace: regarding.namespace.clone(),
                        count: 1,
                        last: now,
                    },
                );
            }
            Err(status) => tracing::debug!(%status, "recording event"),
        }
    }
}
