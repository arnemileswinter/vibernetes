//! Decoding of a watch response: a stream of JSON documents, each an event.
//!
//! The decoder finds document boundaries by bracket depth, so a frame is never parsed until
//! it is complete, and an event's object is a slice of the bytes received; the object is not
//! decoded here beyond its metadata.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use futures_core::Stream;
use hyper::body::{Body, Incoming};
use serde::Deserialize;
use serde_json::value::RawValue;
use v8s_api::client::{Object, Result, WatchEvent};
use v8s_api::status::Status;

/// The largest event accepted. Objects are limited to a few MiB by the server; an event
/// beyond this is a broken stream.
const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FrameError {
    #[error("watch event exceeds {MAX_FRAME} bytes")]
    TooLarge,
    #[error("watch stream is not a sequence of JSON objects")]
    Malformed,
}

/// Cuts a byte stream into JSON documents. Each byte is looked at once.
#[derive(Default)]
pub(crate) struct Frames {
    buffer: BytesMut,
    scanned: usize,
    depth: u32,
    in_string: bool,
    escaped: bool,
}

impl Frames {
    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buffer.iter().all(u8::is_ascii_whitespace)
    }

    pub(crate) fn next(&mut self) -> Result<Option<Bytes>, FrameError> {
        if self.depth == 0 {
            let blank = self
                .buffer
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            self.buffer.advance(blank);
            self.scanned = 0;
            match self.buffer.first() {
                None => return Ok(None),
                Some(b'{') => {}
                Some(_) => return Err(FrameError::Malformed),
            }
        }
        while let Some(&byte) = self.buffer.get(self.scanned) {
            self.scanned += 1;
            if self.in_string {
                match byte {
                    _ if self.escaped => self.escaped = false,
                    b'\\' => self.escaped = true,
                    b'"' => self.in_string = false,
                    _ => {}
                }
                continue;
            }
            match byte {
                b'"' => self.in_string = true,
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => {
                    self.depth = self.depth.checked_sub(1).ok_or(FrameError::Malformed)?;
                    if self.depth == 0 {
                        let frame = self.buffer.split_to(self.scanned).freeze();
                        self.scanned = 0;
                        return Ok(Some(frame));
                    }
                }
                _ => {}
            }
        }
        if self.buffer.len() > MAX_FRAME {
            return Err(FrameError::TooLarge);
        }
        Ok(None)
    }
}

#[derive(Deserialize)]
struct Frame<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(borrow)]
    object: &'a RawValue,
}

fn broken(reason: impl std::fmt::Display) -> Status {
    Status::internal_error(format!(
        "unable to decode an event from the watch stream: {reason}"
    ))
}

/// Turns one frame into an event; an `ERROR` frame becomes the `Status` it carries.
///
/// With `metadata_only`, an object that a server sent in full all the same is reduced to
/// its metadata.
pub(crate) fn event(frame: &Bytes, metadata_only: bool) -> Result<WatchEvent> {
    let Frame { kind, object } = serde_json::from_slice(frame).map_err(broken)?;
    let bytes = frame.slice_ref(object.get().as_bytes());
    let decode = |bytes| {
        let object = Object::from_bytes(bytes).map_err(broken)?;
        if metadata_only && &*object.meta.kind != "PartialObjectMetadata" {
            return object.metadata_only().map_err(broken);
        }
        Ok(object)
    };
    match kind {
        "ADDED" => decode(bytes).map(WatchEvent::Added),
        "MODIFIED" => decode(bytes).map(WatchEvent::Modified),
        "DELETED" => decode(bytes).map(WatchEvent::Deleted),
        "BOOKMARK" => decode(bytes).map(|object| WatchEvent::Bookmark {
            resource_version: object.meta.resource_version.to_string(),
        }),
        "ERROR" => Err(crate::http::status_from_body(500, &bytes)),
        other => Err(broken(format_args!("unknown event type {other:?}"))),
    }
}

/// The events of one watch response.
pub(crate) struct Events {
    body: Option<Incoming>,
    frames: Frames,
    metadata_only: bool,
}

impl Events {
    pub(crate) fn new(body: Incoming, metadata_only: bool) -> Self {
        Self {
            body: Some(body),
            frames: Frames::default(),
            metadata_only,
        }
    }

    fn fail(&mut self, status: Status) -> Poll<Option<Result<WatchEvent>>> {
        self.body = None;
        Poll::Ready(Some(Err(status)))
    }
}

impl Stream for Events {
    type Item = Result<WatchEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.body.is_none() {
                return Poll::Ready(None);
            }
            match this.frames.next() {
                Ok(Some(frame)) => {
                    let event = event(&frame, this.metadata_only);
                    if event.is_err() {
                        this.body = None;
                    }
                    return Poll::Ready(Some(event));
                }
                Ok(None) => {}
                Err(error) => return this.fail(broken(error)),
            }
            let Some(body) = this.body.as_mut() else {
                return Poll::Ready(None);
            };
            match Pin::new(body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        this.frames.push(data);
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    return this.fail(Status::service_unavailable(format!(
                        "watch stream broke: {error}"
                    )));
                }
                Poll::Ready(None) => {
                    let clean = this.frames.is_empty();
                    this.body = None;
                    return if clean {
                        Poll::Ready(None)
                    } else {
                        Poll::Ready(Some(Err(broken("the stream ended inside an event"))))
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STREAM: &str = concat!(
        r#"{"type":"ADDED","object":{"kind":"Pod","apiVersion":"v1","metadata":{"name":"a","resourceVersion":"5","labels":{"k":"}\"{"}}}}"#,
        "\n",
        r#"{"type":"MODIFIED","object":{"kind":"Pod","metadata":{"name":"a","resourceVersion":"6"},"spec":{"x":[{"y":"]"}]}}}"#,
        "\n  ",
        r#"{"type":"DELETED","object":{"metadata":{"name":"a","resourceVersion":"7"}}}"#,
        r#"{"type":"BOOKMARK","object":{"kind":"Pod","metadata":{"resourceVersion":"9"}}}"#,
        "\n",
    );

    fn decode(chunks: &[&[u8]]) -> Vec<Result<WatchEvent>> {
        let mut frames = Frames::default();
        let mut out = Vec::new();
        for chunk in chunks {
            frames.push(chunk);
            while let Some(frame) = frames.next().unwrap() {
                out.push(event(&frame, false));
            }
        }
        assert!(frames.is_empty());
        out
    }

    fn summary(events: &[Result<WatchEvent>]) -> Vec<String> {
        events
            .iter()
            .map(|event| match event.as_ref().unwrap() {
                WatchEvent::Added(o) => format!("added {}", o.meta.resource_version),
                WatchEvent::Modified(o) => format!("modified {}", o.meta.resource_version),
                WatchEvent::Deleted(o) => format!("deleted {}", o.meta.resource_version),
                WatchEvent::Bookmark { resource_version } => format!("bookmark {resource_version}"),
            })
            .collect()
    }

    #[test]
    fn events_are_found_however_the_stream_is_cut() {
        let expected = ["added 5", "modified 6", "deleted 7", "bookmark 9"];
        assert_eq!(summary(&decode(&[STREAM.as_bytes()])), expected);
        let bytes: Vec<&[u8]> = STREAM.as_bytes().chunks(1).collect();
        assert_eq!(summary(&decode(&bytes)), expected);
        for size in [2, 3, 7, 64, 150] {
            let chunks: Vec<&[u8]> = STREAM.as_bytes().chunks(size).collect();
            assert_eq!(summary(&decode(&chunks)), expected, "chunks of {size}");
        }
    }

    #[test]
    fn an_object_is_a_slice_of_its_frame() {
        let mut frames = Frames::default();
        frames.push(STREAM.as_bytes());
        let frame = frames.next().unwrap().unwrap();
        let Ok(WatchEvent::Added(object)) = event(&frame, false) else {
            panic!("expected an added event");
        };
        assert!(frame.as_ptr_range().contains(&object.bytes.as_ptr()));
        assert!(object.bytes.starts_with(b"{\"kind\":\"Pod\""));
        assert_eq!(&*object.meta.name, "a");
    }

    #[test]
    fn an_error_event_is_its_status() {
        let events = decode(&[
            br#"{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","message":"too old resource version: 1 (5)","reason":"Expired","code":410}}"#,
        ]);
        let status = events[0].as_ref().unwrap_err();
        assert!(status.requires_relist());
        assert_eq!(status.code, 410);
    }

    #[test]
    fn broken_streams_are_errors() {
        let mut frames = Frames::default();
        frames.push(b"  [1]");
        assert_eq!(frames.next(), Err(FrameError::Malformed));

        let mut frames = Frames::default();
        frames.push(b"{}}");
        assert!(frames.next().unwrap().is_some());
        assert_eq!(frames.next(), Err(FrameError::Malformed));

        let mut frames = Frames::default();
        frames.push(b"{\"type\":\"ADDED\"");
        assert_eq!(frames.next(), Ok(None));
        assert!(!frames.is_empty());

        for frame in [
            &br#"{"type":"ADDED"}"#[..],
            br#"{"type":"SURPRISE","object":{}}"#,
            br#"{"type":"ADDED","object":[]}"#,
        ] {
            assert!(event(&Bytes::copy_from_slice(frame), false).is_err());
        }
    }

    #[test]
    fn an_endless_event_is_cut_off() {
        let mut frames = Frames::default();
        frames.push(b"{\"a\":\"");
        let filler = vec![b'x'; 1024 * 1024];
        let mut result = Ok(None);
        for _ in 0..=16 {
            frames.push(&filler);
            result = frames.next();
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(FrameError::TooLarge));
    }
}
