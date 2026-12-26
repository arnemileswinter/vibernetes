//! Watch responses: one JSON document or one protobuf frame per event, sent as it happens.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use v8s_api::ident::GroupVersionResource;
use v8s_api::proto::watch_frame;
use v8s_api::status::Status;

use super::body;
use super::negotiate::{Output, Transform};
use super::protobuf::{self, Encodings, WATCH_CONTENT_TYPE};
use super::table::{self, IncludeObject};
use crate::limits::Watching;
use crate::registry::{Registry, Watch, WatchEvent};
use crate::serve::{Body, ConnectionInfo};

/// Frames a slow client may leave unread before the watch waits for it; the store closes
/// a watch that waits too long.
const FRAME_BUFFER: usize = 64;
const INITIAL_EVENTS_END: &str = "k8s.io/initial-events-end";

static ADDED: Bytes = Bytes::from_static(br#"{"type":"ADDED","object":"#);
static MODIFIED: Bytes = Bytes::from_static(br#"{"type":"MODIFIED","object":"#);
static DELETED: Bytes = Bytes::from_static(br#"{"type":"DELETED","object":"#);
static END: Bytes = Bytes::from_static(b"}\n");

pub(super) struct Rendering {
    pub encodings: Encodings,
    pub registry: Registry,
    pub resource: GroupVersionResource,
    pub output: Output,
    pub include: IncludeObject,
}

fn line(value: &Value) -> Bytes {
    let mut bytes = serde_json::to_vec(value).unwrap_or_default();
    bytes.push(b'\n');
    bytes.into()
}

impl Rendering {
    /// An event with an object that is made for this watcher alone.
    fn event(&self, event_type: &'static str, object: &Value) -> Vec<Bytes> {
        if !self.output.protobuf() {
            return vec![line(&json!({"type": event_type, "object": object}))];
        }
        match protobuf::encode(object) {
            Ok(body) => vec![watch_frame(event_type, &body)],
            Err(status) if event_type == "ERROR" => {
                tracing::warn!(reason = %status.message, "a watch error has no protobuf form");
                Vec::new()
            }
            Err(status) => self.error(&status),
        }
    }

    fn error(&self, status: &Status) -> Vec<Bytes> {
        self.event("ERROR", &serde_json::to_value(status).unwrap_or_default())
    }

    /// The frames of one event. An untransformed object is sent as the stored bytes
    /// between two constant pieces, or as the one protobuf frame all watchers share, so
    /// nothing is encoded or copied per watcher.
    fn frames(&self, event: WatchEvent) -> Vec<Bytes> {
        let (kind, prefix, object) = match event {
            WatchEvent::Added(object) => ("ADDED", &ADDED, object),
            WatchEvent::Modified(object) => ("MODIFIED", &MODIFIED, object),
            WatchEvent::Deleted(object) => ("DELETED", &DELETED, object),
            WatchEvent::Bookmark {
                revision,
                initial_events_end,
            } => return self.bookmark(revision, initial_events_end),
            WatchEvent::Error(status) => return self.error(&status),
        };
        if self.output.transform == Transform::None {
            if !self.output.protobuf() {
                return vec![prefix.clone(), object, END.clone()];
            }
            return match self.encodings.frame(kind, &object) {
                Ok(frame) => vec![frame],
                Err(status) => self.error(&status),
            };
        }
        match self.transformed(&object) {
            Ok(object) => self.event(kind, &object),
            Err(status) => self.error(&status),
        }
    }

    fn transformed(&self, object: &Bytes) -> Result<Value, Status> {
        if self.output.transform == Transform::PartialObjectMetadata {
            return table::metadata(object);
        }
        let info = self.registry.resource(&self.resource)?;
        let now = crate::registry::now();
        table::table(
            &info,
            std::slice::from_ref(object),
            &json!({}),
            self.include,
            now,
        )
    }

    fn bookmark(&self, revision: u64, initial_events_end: bool) -> Vec<Bytes> {
        let (kind, api_version) = match self.registry.resource(&self.resource) {
            Ok(info) => (info.gvk.kind.to_string(), info.gvk.api_version()),
            Err(_) => (String::new(), String::new()),
        };
        let mut metadata = json!({"resourceVersion": revision.to_string()});
        if initial_events_end {
            metadata["annotations"] = json!({INITIAL_EVENTS_END: "true"});
        }
        let object = json!({"kind": kind, "apiVersion": api_version, "metadata": metadata});
        self.event("BOOKMARK", &object)
    }
}

async fn pump(
    mut watch: Watch,
    rendering: Rendering,
    frames: mpsc::Sender<Bytes>,
    deadline: Instant,
    connection: Arc<ConnectionInfo>,
    mut place: Watching,
) {
    let draining = connection.draining();
    tokio::pin!(draining);
    loop {
        let event = tokio::select! {
            event = watch.next() => event,
            () = frames.closed() => return,
            () = sleep_until(deadline) => return,
            // The client watches again, from another server or after the restart.
            () = &mut draining => return,
            () = place.displaced() => return,
        };
        let Some(event) = event else { return };
        let last = matches!(event, WatchEvent::Error(_));
        for frame in rendering.frames(event) {
            tokio::select! {
                // Who reads gets an event to its end.
                biased;
                sent = frames.send(frame) => if sent.is_err() { return },
                () = place.displaced() => return,
                () = sleep_until(deadline) => return,
            }
        }
        if last {
            return;
        }
    }
}

/// Starts streaming `watch` and returns the response whose body carries the events. The
/// stream ends after `timeout`, when the watch ends or loses its `place`, or when the
/// client goes away.
pub(super) fn respond(
    watch: Watch,
    rendering: Rendering,
    timeout: Duration,
    connection: Arc<ConnectionInfo>,
    place: Watching,
) -> Response<Body> {
    let (sender, receiver) = mpsc::channel(FRAME_BUFFER);
    let media_type = if rendering.output.protobuf() {
        WATCH_CONTENT_TYPE
    } else {
        rendering.output.media_type
    };
    let now = Instant::now();
    let until = now.checked_add(timeout).unwrap_or(now);
    tokio::spawn(pump(watch, rendering, sender, until, connection, place));
    let mut response = Response::new(body::stream(receiver));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(media_type));
    response
}
