//! The audit record of one request, from its arrival to the end of its response.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::SystemTime;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, USER_AGENT};
use http::request::Parts;
use http::{Extensions, HeaderName, HeaderValue, Response};
use http_body_util::combinators::BoxBody;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use serde_json::Value;
use v8s_api::meta::ObjectMeta;
use v8s_api::patch::yaml;

use super::policy::Decision;
use super::{AuditError, AuditLog, Event, Level, ObjectReference, Stage, audit_id};
use crate::authn::UserInfo;
use crate::authz::Attributes;
use crate::handlers::protobuf_to_json;
use crate::limits::is_long_running;
use crate::remarks;
use crate::request_info::RequestInfo;
use crate::serve::{Body, BoxError, ConnectionInfo};

static AUDIT_ID: HeaderName = HeaderName::from_static("audit-id");
const MAX_USER_AGENT: usize = 1024;
/// Longer names in a request body name no object.
const MAX_NAME: usize = 1024;
/// The largest object an event carries. A larger one is left out, which the event says.
const MAX_OBJECT: usize = 1 << 20;
const TRUNCATED: &str = "audit.k8s.io/truncated";

/// What is known of a request once it is known who sent it.
pub(crate) struct Origin<'a> {
    pub info: &'a RequestInfo,
    pub user: &'a UserInfo,
    pub connection: &'a ConnectionInfo,
    pub received: SystemTime,
}

/// A request that is being audited. It is complete when the last clone is gone, which is
/// how the end of a response, of an upgraded connection and of a handler that was dropped
/// or panicked are all noticed.
#[derive(Clone)]
pub(crate) struct Audited {
    id: HeaderValue,
    /// None for a request the policy does not record.
    open: Option<Arc<Open>>,
}

struct Open {
    log: AuditLog,
    decision: Decision,
    long_running: bool,
    record: Mutex<Record>,
}

struct Record {
    audit_id: String,
    request_uri: String,
    verb: String,
    user: UserInfo,
    impersonated: Option<UserInfo>,
    impersonation_constraint: Option<&'static str>,
    source_ips: [String; 1],
    user_agent: String,
    object_ref: Option<ObjectReference>,
    response_code: Option<u16>,
    captures_response: bool,
    request_object: Option<Bytes>,
    response_object: Option<Value>,
    received: SystemTime,
    annotations: BTreeMap<String, String>,
    started: bool,
    complete: bool,
}

impl ObjectReference {
    pub(super) fn of(request: &RequestInfo) -> Option<Self> {
        request.is_resource_request.then(|| Self {
            resource: request.resource.clone(),
            namespace: request.namespace.clone(),
            name: request.name.clone(),
            api_group: request.api_group.clone(),
            api_version: request.api_version.clone(),
            subresource: request.subresource.clone(),
            ..Self::default()
        })
    }

    /// Adds what the object in the request says and its address does not.
    fn complete_from(&mut self, meta: &ObjectMeta) {
        for (field, value) in [
            (&mut self.namespace, &*meta.namespace),
            (&mut self.name, &*meta.name),
            (&mut self.uid, &*meta.uid),
            (&mut self.resource_version, &*meta.resource_version),
        ] {
            if field.is_empty() && value.len() <= MAX_NAME {
                value.clone_into(field);
            }
        }
    }
}

impl Audited {
    /// Starts the record of a request and leaves a handle to it among the extensions of
    /// `parts`, for [`request_object`] and [`request_patch`].
    ///
    /// # Errors
    /// There is no random number to identify the request by.
    pub fn begin(
        log: Option<&AuditLog>,
        parts: &mut Parts,
        origin: &Origin<'_>,
    ) -> Result<Self, AuditError> {
        let given = parts.headers.get(&AUDIT_ID).filter(|id| !id.is_empty());
        let given = given.and_then(|id| Some((id.clone(), id.to_str().ok()?.to_owned())));
        let (id, audit_id) = match given {
            Some(given) => given,
            None => {
                let new = audit_id()?;
                let id = HeaderValue::from_str(&new).map_err(|_| AuditError::Random)?;
                (id, new)
            }
        };
        let open = log.and_then(|log| {
            let decision = log
                .policy()
                .decide(&Attributes::new(origin.user, origin.info));
            crate::metrics::audit_level(decision.level.name());
            (decision.level != Level::None).then(|| {
                let open = Open::new(log.clone(), decision, audit_id, parts, origin);
                let mut record = open.record();
                open.take_remarks(&mut record);
                open.emit(&record, Stage::RequestReceived);
                drop(record);
                Arc::new(open)
            })
        });
        let audited = Self { id, open };
        parts.extensions.insert(audited.clone());
        Ok(audited)
    }

    /// What identifies the request, for a server that also audits it.
    pub fn stamp(&self, headers: &mut http::HeaderMap) {
        headers.insert(&AUDIT_ID, self.id.clone());
    }

    /// Notes whom else the request is carried out as, and by which narrow permission.
    pub fn impersonates(&self, user: Option<&UserInfo>, constraint: Option<&'static str>) {
        if let Some(open) = &self.open {
            let mut record = open.record();
            record.impersonated = user.cloned();
            record.impersonation_constraint = constraint;
        }
    }

    /// Whether the response has to be readable here, uncompressed.
    #[must_use]
    pub fn captures_response(&self) -> bool {
        self.open
            .as_ref()
            .is_some_and(|open| open.record().captures_response)
    }

    /// Leaves the response to the server that writes it.
    pub fn relays_response(&self) {
        if let Some(open) = &self.open {
            open.record().captures_response = false;
        }
    }

    /// The request is over for its client, whatever still happens for it.
    pub fn complete(&self, code: u16) {
        if let Some(open) = &self.open {
            open.complete(Some(code), Stage::ResponseComplete);
        }
    }

    /// Records that `response` starts and, once its body has ended, that it did.
    pub fn respond(&self, mut response: Response<Body>) -> Response<Body> {
        response
            .headers_mut()
            .entry(&AUDIT_ID)
            .or_insert_with(|| self.id.clone());
        let Some(open) = &self.open else {
            return response;
        };
        let captured = open.start(response.status().as_u16()).then(|| Captured {
            protobuf: response
                .headers()
                .get(CONTENT_TYPE)
                .is_some_and(|kind| kind.as_bytes().ends_with(b"protobuf")),
            bytes: Vec::new(),
            too_large: false,
        });
        let open = open.clone();
        response.map(|body| {
            BoxBody::new(Recorded {
                body,
                open,
                captured,
            })
        })
    }
}

/// Notes the JSON object in the body of a request.
pub(crate) fn request_object(extensions: &Extensions, object: &Bytes) {
    let Some(open) = opened(extensions) else {
        return;
    };
    let mut record = open.record();
    if let Some(object_ref) = &mut record.object_ref
        && let Ok(meta) = ObjectMeta::from_json(object)
    {
        object_ref.complete_from(&meta);
    }
    open.keep(&mut record, object);
}

/// Notes the patch in the body of a request.
pub(crate) fn request_patch(extensions: &Extensions, patch: &Bytes) {
    if let Some(open) = opened(extensions) {
        open.keep(&mut open.record(), patch);
    }
}

fn opened(extensions: &Extensions) -> Option<&Arc<Open>> {
    extensions.get::<Audited>()?.open.as_ref()
}

impl Open {
    fn new(
        log: AuditLog,
        decision: Decision,
        audit_id: String,
        parts: &Parts,
        origin: &Origin<'_>,
    ) -> Self {
        let info = origin.info;
        let long_running = is_long_running(info);
        let agent = parts.headers.get(USER_AGENT).and_then(|a| a.to_str().ok());
        let agent = agent.unwrap_or_default();
        Self {
            log,
            decision,
            long_running,
            record: Mutex::new(Record {
                audit_id,
                request_uri: parts
                    .uri
                    .path_and_query()
                    .map_or_else(String::new, ToString::to_string),
                verb: info.verb.clone(),
                user: origin.user.clone(),
                impersonated: None,
                impersonation_constraint: None,
                source_ips: [origin.connection.remote_addr.ip().to_string()],
                user_agent: match agent.get(..MAX_USER_AGENT) {
                    Some(start) if agent.len() > MAX_USER_AGENT => format!("{start}...TRUNCATED"),
                    _ => agent.to_owned(),
                },
                object_ref: ObjectReference::of(info),
                response_code: None,
                captures_response: decision.level == Level::RequestResponse
                    && info.is_resource_request
                    && !long_running,
                request_object: None,
                response_object: None,
                received: origin.received,
                annotations: BTreeMap::new(),
                started: false,
                complete: false,
            }),
        }
    }

    fn record(&self) -> MutexGuard<'_, Record> {
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, record: &mut Record, object: &Bytes) {
        if self.decision.level < Level::Request {
            return;
        }
        if object.len() > MAX_OBJECT {
            record.truncate();
        } else {
            record.request_object = Some(object.clone());
        }
    }

    /// Adds what was remarked on the request so far. An annotation that is there stays.
    fn take_remarks(&self, record: &mut Record) {
        for (key, value) in remarks::annotations() {
            if self.decision.records_annotation(&key) {
                record.annotations.entry(key).or_insert(value);
            }
        }
    }

    /// Whether the response is to be captured.
    fn start(&self, code: u16) -> bool {
        let mut record = self.record();
        if record.complete {
            return false;
        }
        record.response_code = Some(code);
        self.take_remarks(&mut record);
        self.started(&mut record);
        record.captures_response
    }

    fn started(&self, record: &mut Record) {
        if self.long_running && !record.started {
            record.started = true;
            self.emit(record, Stage::ResponseStarted);
        }
    }

    fn complete(&self, code: Option<u16>, stage: Stage) {
        let mut record = self.record();
        if record.complete {
            return;
        }
        record.complete = true;
        record.response_code = code.or(record.response_code);
        self.take_remarks(&mut record);
        if stage != Stage::Panic {
            self.started(&mut record);
        }
        self.emit(&record, stage);
        record.request_object = None;
        record.response_object = None;
    }

    fn emit(&self, record: &Record, stage: Stage) {
        if !self.decision.records(stage) {
            return;
        }
        let request_object = record.request_object.as_ref().and_then(|bytes| {
            // Patches may be YAML.
            let object = serde_json::from_slice(bytes).ok();
            let object = object.or_else(|| yaml::to_value(bytes).ok())?;
            Some(self.recorded(object))
        });
        self.log.record(&Event {
            level: self.decision.level,
            audit_id: &record.audit_id,
            stage,
            request_uri: &record.request_uri,
            verb: &record.verb,
            user: &record.user,
            impersonated: record.impersonated.as_ref(),
            impersonation_constraint: record.impersonation_constraint,
            source_ips: &record.source_ips,
            user_agent: &record.user_agent,
            object_ref: record.object_ref.as_ref(),
            response_code: record.response_code,
            request_object: request_object.as_ref(),
            response_object: record.response_object.as_ref(),
            request_received: record.received,
            stage_time: SystemTime::now(),
            annotations: &record.annotations,
        });
    }

    fn recorded(&self, mut object: Value) -> Value {
        if self.decision.omit_managed_fields {
            drop_managed_fields(&mut object);
            for list in ["items", "rows"] {
                let items = object.get_mut(list).and_then(Value::as_array_mut);
                for item in items.into_iter().flatten() {
                    drop_managed_fields(item);
                    if let Some(object) = item.get_mut("object") {
                        drop_managed_fields(object);
                    }
                }
            }
        }
        object
    }
}

fn drop_managed_fields(object: &mut Value) {
    let metadata = object.get_mut("metadata").and_then(Value::as_object_mut);
    if let Some(metadata) = metadata {
        metadata.remove("managedFields");
    }
}

impl Record {
    fn truncate(&mut self) {
        let truncated = "true".to_owned();
        self.annotations.insert(TRUNCATED.to_owned(), truncated);
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        if std::thread::panicking() && self.record().response_code.is_none() {
            self.complete(Some(500), Stage::Panic);
        } else {
            self.complete(None, Stage::ResponseComplete);
        }
    }
}

/// A response body whose end completes the record of its request.
struct Recorded {
    body: Body,
    open: Arc<Open>,
    captured: Option<Captured>,
}

struct Captured {
    protobuf: bool,
    bytes: Vec<u8>,
    too_large: bool,
}

impl Captured {
    fn take(&mut self, data: &[u8]) {
        if self.too_large || self.bytes.len() + data.len() > MAX_OBJECT {
            self.too_large = true;
            self.bytes = Vec::new();
        } else {
            self.bytes.extend_from_slice(data);
        }
    }

    /// The object, if all of it was sent.
    fn object(&self) -> Option<Value> {
        if self.protobuf {
            serde_json::from_slice(&protobuf_to_json(&self.bytes, ("", "")).ok()?).ok()
        } else {
            serde_json::from_slice(&self.bytes).ok()
        }
    }
}

impl HttpBody for Recorded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
            && let Some(captured) = &mut self.captured
        {
            captured.take(data);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Recorded {
    fn drop(&mut self) {
        let Some(captured) = self.captured.take() else {
            return;
        };
        let object = captured.object().map(|object| self.open.recorded(object));
        let mut record = self.open.record();
        if captured.too_large {
            record.truncate();
        }
        record.response_object = object;
    }
}
