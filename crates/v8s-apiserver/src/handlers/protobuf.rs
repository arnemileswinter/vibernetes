//! The protobuf serialisation of requests and responses. Stored objects are JSON; what
//! is encoded for one reader is kept, within bounds, for the next.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use serde_json::Value;
use v8s_api::meta::ObjectMeta;
use v8s_api::proto::{self, EncodeError, Envelope};
use v8s_api::schema::{Schema, Tables};
use v8s_api::status::Status;

use super::negotiate::JSON;

pub(super) const WATCH_CONTENT_TYPE: &str = "application/vnd.kubernetes.protobuf;stream=watch";

/// Bytes of encodings kept.
const CACHE_BYTES: usize = 8 * 1024 * 1024;

/// What is kept of an object: its body, or the watch frame of an event with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Form {
    Body,
    Frame(&'static str),
}

/// An object in one state, as one form shows it. The object of a `DELETED` event is the
/// exception to "one revision, one content": a watcher that loses sight of an object is
/// shown its previous state under the revision that changed it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    uid: Box<str>,
    resource_version: Box<str>,
    kind: Box<str>,
    form: Form,
    /// The view the object is served through, which shows another content of the state.
    view: Option<&'static str>,
}

impl Key {
    /// `None` for objects that have no identity of their own, as the result of a dry run.
    fn of(object: &[u8], form: Form, view: Option<&'static str>) -> Option<Self> {
        let meta = ObjectMeta::from_json(object).ok()?;
        if meta.uid.is_empty() || meta.resource_version.is_empty() {
            return None;
        }
        Some(Self {
            uid: (*meta.uid).into(),
            resource_version: (*meta.resource_version).into(),
            kind: format!("{}/{}", &*meta.api_version, &*meta.kind).into(),
            form,
            view,
        })
    }
}

#[derive(Default)]
struct Kept {
    entries: HashMap<Key, Bytes>,
    oldest_first: VecDeque<Key>,
    bytes: usize,
}

/// Encodings of objects by the state they are in, oldest dropped first.
#[derive(Clone, Default)]
pub struct Encodings {
    kept: Arc<Mutex<Kept>>,
    view: Option<&'static str>,
}

fn unacceptable() -> Status {
    Status::not_acceptable(&[JSON])
}

fn schema_of(api_version: &str, kind: &str) -> Option<Schema<'static>> {
    let (group, version) = api_version.rsplit_once('/').unwrap_or(("", api_version));
    Tables::builtin().kind(group, version, kind)
}

/// The body of an object of any built-in kind.
///
/// # Errors
/// 406 for a kind without a protobuf form.
pub(super) fn encode(object: &Value) -> Result<Bytes, Status> {
    let type_of = |key| object.get(key).and_then(Value::as_str).unwrap_or_default();
    let schema = schema_of(type_of("apiVersion"), type_of("kind")).ok_or_else(unacceptable)?;
    match proto::encode(object, schema) {
        Ok(encoded) => Ok(encoded.bytes.into()),
        Err(EncodeError::Unsupported { .. }) => Err(unacceptable()),
        Err(error) => Err(Status::internal_error(error)),
    }
}

fn encode_json(object: &[u8]) -> Result<Bytes, Status> {
    encode(&serde_json::from_slice(object).map_err(Status::internal_error)?)
}

impl Encodings {
    /// The encodings of objects served through the view of that name, kept apart from
    /// those of the objects as stored.
    pub(super) fn of_view(&self, view: &'static str) -> Self {
        Self {
            kept: self.kept.clone(),
            view: Some(view),
        }
    }

    fn kept(
        &self,
        object: &[u8],
        form: Form,
        make: impl FnOnce() -> Result<Bytes, Status>,
    ) -> Result<Bytes, Status> {
        let Some(key) = Key::of(object, form, self.view) else {
            return make();
        };
        let lock = || self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = lock().entries.get(&key) {
            return Ok(found.clone());
        }
        let made = make()?;
        if made.len() > CACHE_BYTES / 8 {
            return Ok(made);
        }
        let mut kept = lock();
        if kept.entries.insert(key.clone(), made.clone()).is_none() {
            kept.bytes += made.len();
            kept.oldest_first.push_back(key);
        }
        while kept.bytes > CACHE_BYTES {
            let Some(oldest) = kept.oldest_first.pop_front() else {
                break;
            };
            if let Some(dropped) = kept.entries.remove(&oldest) {
                kept.bytes -= dropped.len();
            }
        }
        Ok(made)
    }

    /// The body of the object in `json`.
    pub(super) fn body(&self, json: &[u8]) -> Result<Bytes, Status> {
        self.kept(json, Form::Body, || encode_json(json))
    }

    /// The watch frame of an event of `event_type` with the object in `json`; every
    /// watcher is sent the same buffer.
    pub(super) fn frame(&self, event_type: &'static str, json: &[u8]) -> Result<Bytes, Status> {
        self.kept(json, Form::Frame(event_type), || {
            let body = if event_type == "DELETED" {
                encode_json(json)?
            } else {
                self.body(json)?
            };
            Ok(proto::watch_frame(event_type, &body))
        })
    }
}

/// The JSON of a protobuf request body. `default` is the type, as `apiVersion` and `kind`,
/// of a body that does not name its own.
///
/// # Errors
/// 400 for a body that is malformed or of an unknown kind.
pub(crate) fn to_json(body: &[u8], default: (&str, &str)) -> Result<Bytes, Status> {
    let refuse = |error: &dyn std::fmt::Display| Status::bad_request(error.to_string());
    let envelope = Envelope::parse(body).map_err(|e| refuse(&e))?;
    let api_version = Some(envelope.api_version).filter(|v| !v.is_empty());
    let kind = Some(envelope.kind).filter(|k| !k.is_empty());
    let (api_version, kind) = (api_version.unwrap_or(default.0), kind.unwrap_or(default.1));
    // Options are sent to every group in the one form they have.
    let schema = schema_of(api_version, kind)
        .or_else(|| schema_of("v1", kind).filter(|_| kind.ends_with("Options")))
        .ok_or_else(|| {
            refuse(&proto::DecodeError::UnknownKind {
                api_version: api_version.to_owned(),
                kind: kind.to_owned(),
            })
        })?;
    let mut object = proto::decode_message(envelope.raw, schema).map_err(|e| refuse(&e))?;
    if let Value::Object(fields) = &mut object {
        fields.insert("apiVersion".to_owned(), api_version.into());
        fields.insert("kind".to_owned(), kind.into());
    }
    serde_json::to_vec(&object)
        .map(Bytes::from)
        .map_err(Status::internal_error)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn configmap(revision: &str) -> Vec<u8> {
        let object = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "a", "namespace": "n", "uid": "u-1", "resourceVersion": revision},
            "data": {"k": "v"},
        });
        serde_json::to_vec(&object).unwrap()
    }

    #[test]
    fn bodies_round_trip_and_are_shared() {
        let encodings = Encodings::default();
        let stored = configmap("7");
        let body = encodings.body(&stored).unwrap();
        let again = encodings.body(&stored).unwrap();
        assert_eq!(body.as_ptr(), again.as_ptr());
        assert_ne!(body, encodings.body(&configmap("8")).unwrap());
        let json = to_json(&body, ("", "")).unwrap();
        let back: Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, serde_json::from_slice::<Value>(&stored).unwrap());

        let frame = encodings.frame("ADDED", &stored).unwrap();
        assert_eq!(
            frame.as_ptr(),
            encodings.frame("ADDED", &stored).unwrap().as_ptr()
        );
        assert_ne!(frame, encodings.frame("DELETED", &stored).unwrap());
        let (event, rest) = proto::read_frame(&frame).unwrap();
        assert!(rest.is_empty());
        assert!(event.windows(body.len()).any(|window| window == &body[..]));
    }

    #[test]
    fn a_deleted_event_does_not_pass_its_object_off_as_the_stored_one() {
        let encodings = Encodings::default();
        let mut before: Value = serde_json::from_slice(&configmap("7")).unwrap();
        before["data"]["k"] = "before".into();
        let last_seen = serde_json::to_vec(&before).unwrap();
        encodings.frame("DELETED", &last_seen).unwrap();
        let body = encodings.body(&configmap("7")).unwrap();
        let read: Value = serde_json::from_slice(&to_json(&body, ("", "")).unwrap()).unwrap();
        assert_eq!(read["data"]["k"], "v");
    }

    #[test]
    fn a_view_of_an_object_is_not_passed_off_as_the_object() {
        let encodings = Encodings::default();
        let viewed = encodings.of_view("less");
        let stored = configmap("7");
        let mut less: Value = serde_json::from_slice(&stored).unwrap();
        less.as_object_mut().unwrap().remove("data");
        let less = serde_json::to_vec(&less).unwrap();
        let read = |body: &Bytes| -> Value {
            serde_json::from_slice(&to_json(body, ("", "")).unwrap()).unwrap()
        };

        let whole = encodings.body(&stored).unwrap();
        let reduced = viewed.body(&less).unwrap();
        assert_eq!(read(&whole)["data"]["k"], "v");
        assert!(read(&reduced).get("data").is_none());
        assert_eq!(reduced.as_ptr(), viewed.body(&less).unwrap().as_ptr());
        assert_eq!(read(&encodings.body(&stored).unwrap())["data"]["k"], "v");

        let frame = viewed.frame("MODIFIED", &less).unwrap();
        assert_ne!(frame, encodings.frame("MODIFIED", &stored).unwrap());
        let (event, _) = proto::read_frame(&frame).unwrap();
        assert!(event.windows(reduced.len()).any(|w| w == &reduced[..]));
    }

    #[test]
    fn the_cache_is_bounded() {
        let encodings = Encodings::default();
        let big = "x".repeat(64 * 1024);
        for revision in 0..400 {
            let object = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "a", "uid": "u", "resourceVersion": revision.to_string()},
                "data": {"k": big},
            });
            encodings
                .body(&serde_json::to_vec(&object).unwrap())
                .unwrap();
        }
        let kept = encodings.kept.lock().unwrap();
        assert!(kept.bytes <= CACHE_BYTES);
        assert_eq!(kept.entries.len(), kept.oldest_first.len());
        assert!(kept.entries.len() < 400);
    }

    #[test]
    fn untyped_bodies_take_the_type_of_the_endpoint_and_unknown_kinds_are_refused() {
        let body = encode(&json!({"apiVersion": "", "kind": "", "gracePeriodSeconds": 3}));
        assert_eq!(body.unwrap_err().code, 406);
        let options = json!({"apiVersion": "v1", "kind": "DeleteOptions", "gracePeriodSeconds": 3});
        let body = encode(&options).unwrap();
        let read: Value = serde_json::from_slice(&to_json(&body, ("", "")).unwrap()).unwrap();
        assert_eq!(read, options);
        assert_eq!(to_json(b"{}", ("v1", "ConfigMap")).unwrap_err().code, 400);
        let custom = json!({"apiVersion": "example.com/v1", "kind": "Widget"});
        assert_eq!(encode(&custom).unwrap_err().code, 406);
    }
}
