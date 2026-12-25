//! Watch responses: one JSON document per event, sent as it happens.

use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;

use super::body;
use super::negotiate::{Output, Transform};
use super::table::{self, IncludeObject};
use crate::registry::{Registry, Watch, WatchEvent};
use crate::serve::Body;

/// Frames a slow client may leave unread before the watch waits for it; the store closes
/// a watch that waits too long.
const FRAME_BUFFER: usize = 64;
const INITIAL_EVENTS_END: &str = "k8s.io/initial-events-end";

static ADDED: Bytes = Bytes::from_static(br#"{"type":"ADDED","object":"#);
static MODIFIED: Bytes = Bytes::from_static(br#"{"type":"MODIFIED","object":"#);
static DELETED: Bytes = Bytes::from_static(br#"{"type":"DELETED","object":"#);
static END: Bytes = Bytes::from_static(b"}\n");

pub(super) struct Rendering {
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

fn error(status: &Status) -> Bytes {
    line(&json!({"type": "ERROR", "object": status}))
}

impl Rendering {
    /// The frames of one event. An untransformed object is sent as the stored bytes
    /// between two constant pieces, so nothing is encoded or copied per watcher.
    fn frames(&self, event: WatchEvent) -> Vec<Bytes> {
        let (kind, prefix, object) = match event {
            WatchEvent::Added(object) => ("ADDED", &ADDED, object),
            WatchEvent::Modified(object) => ("MODIFIED", &MODIFIED, object),
            WatchEvent::Deleted(object) => ("DELETED", &DELETED, object),
            WatchEvent::Bookmark {
                revision,
                initial_events_end,
            } => return vec![self.bookmark(revision, initial_events_end)],
            WatchEvent::Error(status) => return vec![error(&status)],
        };
        if self.output.transform == Transform::None {
            return vec![prefix.clone(), object, END.clone()];
        }
        match self.transformed(&object) {
            Ok(object) => vec![line(&json!({"type": kind, "object": object}))],
            Err(status) => vec![error(&status)],
        }
    }

    fn transformed(&self, object: &Bytes) -> Result<Value, Status> {
        let version = self.output.meta_version;
        if self.output.transform == Transform::PartialObjectMetadata {
            return table::metadata(object, version);
        }
        let info = self.registry.resource(&self.resource)?;
        let now = crate::registry::now();
        table::table(
            info,
            std::slice::from_ref(object),
            &json!({}),
            self.include,
            version,
            now,
        )
    }

    fn bookmark(&self, revision: u64, initial_events_end: bool) -> Bytes {
        let (kind, api_version) = match self.registry.resource(&self.resource) {
            Ok(info) => (info.gvk.kind.to_string(), info.gvk.api_version()),
            Err(_) => (String::new(), String::new()),
        };
        let mut metadata = json!({"resourceVersion": revision.to_string()});
        if initial_events_end {
            metadata["annotations"] = json!({INITIAL_EVENTS_END: "true"});
        }
        line(&json!({
            "type": "BOOKMARK",
            "object": {"kind": kind, "apiVersion": api_version, "metadata": metadata},
        }))
    }
}

async fn pump(
    mut watch: Watch,
    rendering: Rendering,
    frames: mpsc::Sender<Bytes>,
    deadline: Instant,
) {
    loop {
        let event = tokio::select! {
            event = watch.next() => event,
            () = frames.closed() => return,
            () = sleep_until(deadline) => return,
        };
        let Some(event) = event else { return };
        let last = matches!(event, WatchEvent::Error(_));
        for frame in rendering.frames(event) {
            if frames.send(frame).await.is_err() {
                return;
            }
        }
        if last {
            return;
        }
    }
}

/// Starts streaming `watch` and returns the response whose body carries the events. The
/// stream ends after `timeout`, when the watch ends, or when the client goes away.
pub(super) fn respond(watch: Watch, rendering: Rendering, timeout: Duration) -> Response<Body> {
    let (sender, receiver) = mpsc::channel(FRAME_BUFFER);
    let media_type = rendering.output.media_type;
    tokio::spawn(pump(watch, rendering, sender, Instant::now() + timeout));
    let mut response = Response::new(body::stream(receiver));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(media_type));
    response
}
