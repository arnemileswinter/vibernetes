//! The HTTP face of the API: every request is authenticated, authorized, mapped to a
//! registry call or a precomputed document, and audited.

mod body;
mod impersonate;
mod memory;
mod negotiate;
mod options;
mod pod_network_view;
mod protobuf;
mod table;
mod watch;

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use http::header::{
    ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, HeaderName, RETRY_AFTER, UPGRADE, USER_AGENT,
    X_CONTENT_TYPE_OPTIONS,
};
use http::request::Parts;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::patch::yaml;
use v8s_api::proto::{Envelope, ListEncoder};
use v8s_api::schema::Tables;
use v8s_api::status::Status;
use v8s_api::time::Time;

use self::memory::with_memory;
use self::negotiate::{JSON, Output, PROTOBUF, Transform, YAML};
use self::options::Query;
pub use self::protobuf::Encodings;
pub(crate) use self::protobuf::to_json as protobuf_to_json;
use self::table::{IncludeObject, ListMeta};
use crate::aggregator::Aggregator;
use crate::aggregator::proxy::{Backend, Requester, Route};
use crate::arrival::Arrived;
use crate::audit::{self, AuditLog, Audited, Origin};
use crate::authn::{
    Chain, Credentials, JWKS_CONTENT_TYPE, JWKS_PATH, JoinAttempts, OPENID_CONFIGURATION_PATH,
    OpenIdMetadata, UserInfo, join_token_id,
};
use crate::authz::{Attributes, Authorizer, forbidden_message};
use crate::compress::{compressed, compressed_stream};
use crate::deprecation;
use crate::discovery::Discovery;
use crate::flowcontrol;
use crate::health::HealthChecks;
use crate::limits::{self, Account, RequestLimits};
use crate::openapi::OpenApi;
use crate::query;
use crate::registry::node_identity::Withdrawal;
use crate::registry::{
    Cursor, Deleted, FieldValidation, Registry, ResourceInfo, WriteOptions, Written,
    inconsistent_continue, not_served, strict_error,
};
use crate::remarks;
use crate::request_info::{Operation, RequestInfo};
use crate::resource_metrics::ResourceMetrics;
use crate::serve::{Answered, Body, BoxError, ConnectionInfo, Handler, full};
use crate::settle::settled;
use crate::streaming::Streaming;
use crate::unread::Held;
use crate::version;
use crate::zpages::Process;

const TEXT: &str = "text/plain; charset=utf-8";
/// A watch without `timeoutSeconds` ends after this long, plus up to as much again so
/// that the watches of one client do not all end together.
const WATCH_TIMEOUT: Duration = Duration::from_secs(1800);
/// No watch lasts longer, whatever `timeoutSeconds` asks for: clients re-watch anyway,
/// and a deadline has to stay representable.
const MAX_WATCH_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
static WARNING: HeaderName = HeaderName::from_static("warning");

pub struct Api {
    pub registry: Registry,
    pub authenticator: Chain,
    /// Bounds how often one address may be wrong about a join token.
    pub join_attempts: JoinAttempts,
    pub authorizer: Box<dyn Authorizer>,
    pub audit: Option<AuditLog>,
    pub discovery: Discovery,
    pub openapi: OpenApi,
    pub health: HealthChecks,
    /// The issuer documents of service account tokens.
    pub openid: OpenIdMetadata,
    /// Routes the group versions of extension API servers to them.
    pub aggregator: Option<Arc<Aggregator>>,
    /// The protobuf encodings shared between responses.
    pub encodings: Encodings,
    /// Connections into the cluster; without it logs, exec, attach, port forwarding
    /// and the proxy subresources are not served.
    pub streaming: Option<Streaming>,
    /// Without it `/metrics` is not served.
    pub metrics: Option<crate::metrics::Endpoint>,
    /// Without it `metrics.k8s.io` is not served.
    pub resource_metrics: Option<ResourceMetrics>,
    /// What `/statusz` and `/flagz` show.
    pub process: Process,
    /// Bounds on requests in flight, their duration and their bodies.
    pub limits: RequestLimits,
}

fn response(code: StatusCode, content_type: &'static str, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = code;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// `response`, whose body keeps so much in memory and does not say so itself.
fn holding(mut response: Response<Body>, bytes: usize) -> Response<Body> {
    response.extensions_mut().insert(Held(bytes));
    response
}

fn value_response(code: StatusCode, value: &Value, pretty: bool) -> Response<Body> {
    let bytes = if pretty {
        serde_json::to_vec_pretty(value)
    } else {
        serde_json::to_vec(value)
    };
    response(code, JSON, full(bytes.unwrap_or_default()))
}

fn status_value(status: &Status) -> Value {
    serde_json::to_value(status).unwrap_or_default()
}

fn error_value(status: &Status, value: &Value) -> Response<Body> {
    let code = StatusCode::from_u16(status.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = value_response(code, value, false);
    if let Some(seconds) = status.retry_after_seconds().filter(|s| *s > 0) {
        response.headers_mut().insert(RETRY_AFTER, seconds.into());
    }
    response
}

fn error(status: &Status) -> Response<Body> {
    error_value(status, &status_value(status))
}

/// A `Warning` header value for an agent-less warning, code 299.
fn warning(text: &str) -> Option<HeaderValue> {
    let mut quoted = String::with_capacity(text.len() + 10);
    quoted.push_str("299 - \"");
    for c in text.chars() {
        if matches!(c, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    HeaderValue::from_str(&quoted).ok()
}

/// Characters the warnings of one response may have, and each of them where all together
/// have more: clients and proxies refuse a response with too large a head.
const MAX_WARNING_CHARS: usize = 4 * 1024;
const MAX_CUT_WARNING_CHARS: usize = 256;

fn warning_headers(texts: &[String]) -> Vec<HeaderValue> {
    let all: usize = texts.iter().map(|text| text.chars().count()).sum();
    if all <= MAX_WARNING_CHARS {
        return texts.iter().filter_map(|text| warning(text)).collect();
    }
    let mut written = 0;
    let mut headers = Vec::new();
    for text in texts {
        if written >= MAX_WARNING_CHARS {
            break;
        }
        let cut: String = text.chars().take(MAX_CUT_WARNING_CHARS).collect();
        if let Some(header) = warning(&cut) {
            written += cut.chars().count();
            headers.push(header);
        }
    }
    headers
}

fn resource_version(bytes: &[u8]) -> String {
    ObjectMeta::from_json(bytes)
        .map(|meta| meta.resource_version.into())
        .unwrap_or_default()
}

/// What a request wants back and how.
struct Rendering<'a> {
    resource: &'a ResourceInfo,
    encodings: &'a Encodings,
    output: Output,
    include: IncludeObject,
    pretty: bool,
}

impl Rendering<'_> {
    fn object(&self, code: StatusCode, bytes: Bytes) -> Result<Response<Body>, Status> {
        let value = match self.output.transform {
            Transform::None if self.output.protobuf() => {
                return Ok(response(code, PROTOBUF, full(self.encodings.body(&bytes)?)));
            }
            Transform::None if !self.pretty => return Ok(response(code, JSON, full(bytes))),
            Transform::None => serde_json::from_slice(&bytes).map_err(Status::internal_error)?,
            Transform::PartialObjectMetadata => table::metadata(&bytes)?,
            Transform::Table => table::table(
                self.resource,
                std::slice::from_ref(&bytes),
                &json!({"resourceVersion": resource_version(&bytes)}),
                self.include,
                crate::registry::now(),
            )?,
        };
        self.value(code, &value)
    }

    fn value(&self, code: StatusCode, value: &Value) -> Result<Response<Body>, Status> {
        if self.output.protobuf() {
            return Ok(response(code, PROTOBUF, full(protobuf::encode(value)?)));
        }
        Ok(value_response(code, value, self.pretty))
    }

    /// The list as protobuf: each item is encoded once, whoever lists it. The envelope
    /// states the length of the list ahead of its items, so every item is encoded to be
    /// measured; what the request then holds of them is bounded, and the rest is
    /// encoded again when its turn to be sent comes.
    fn protobuf_list(&self, items: Vec<Bytes>, meta: &ListMeta) -> Result<Response<Body>, Status> {
        let gvk = &self.resource.gvk;
        let kind = format!("{}List", gvk.kind);
        let unacceptable = || Status::not_acceptable(&[JSON]);
        let schema = Tables::builtin()
            .kind(&gvk.group, &gvk.version, &kind)
            .ok_or_else(unacceptable)?;
        let mut list = ListEncoder::new(schema).map_err(|_| unacceptable())?;
        let mut measured = Vec::with_capacity(items.len());
        let mut held = 0usize;
        for item in &items {
            let body = self.encodings.body(item)?;
            let envelope = Envelope::parse(&body).map_err(Status::internal_error)?;
            let len = envelope.raw.len();
            list.count_message(len);
            held = held.saturating_add(body.len());
            measured.push(if held <= HELD_LIST_BYTES {
                Measured::Body(body)
            } else {
                Measured::Len(len)
            });
        }
        let list = list
            .finish(&gvk.api_version(), &kind, &meta.to_value())
            .map_err(Status::internal_error)?;
        let kept = held.min(HELD_LIST_BYTES) + length(&items);
        let encodings = self.encodings.clone();
        let sent = items
            .into_iter()
            .zip(measured)
            .map(move |(item, measured)| framed(&encodings, &item, measured));
        let parts = std::iter::once(Ok(list.head))
            .chain(sent)
            .chain(std::iter::once(Ok(Bytes::from_static(list.tail))));
        let response = response(StatusCode::OK, PROTOBUF, body::pulled(parts));
        Ok(holding(response, kept))
    }

    /// A list that did not end with its first page. It is sent while it is read, so
    /// that the request holds a page of it and not the list. What stands ahead of the
    /// items and is known only after them, the length of a protobuf list and where a
    /// limited list goes on, takes reading the list once before it is sent.
    async fn long_list(
        &self,
        resource: Arc<ResourceInfo>,
        mut cursor: Cursor,
        first: Vec<Bytes>,
    ) -> Result<Response<Body>, Status> {
        let protobuf = self.output.protobuf();
        // The items of a protobuf list are the objects, or their metadata alone.
        let metadata = self.output.transform == Transform::PartialObjectMetadata;
        if protobuf && matches!(self.output.transform, Transform::Table) {
            let mut items = first;
            while let Some(page) = cursor.next_page().await? {
                items.extend(page);
            }
            return self.list(items, &list_meta(&cursor));
        }
        let gvk = &self.resource.gvk;
        let (group, version, kind) = if metadata {
            ("meta.k8s.io", "v1", "PartialObjectMetadataList".to_owned())
        } else {
            (&*gvk.group, &*gvk.version, format!("{}List", gvk.kind))
        };
        let list_api_version = v8s_api::ident::api_version(group, version);
        let mut measure = if protobuf {
            let unacceptable = || Status::not_acceptable(&[JSON]);
            let schema = Tables::builtin()
                .kind(group, version, &kind)
                .ok_or_else(unacceptable)?;
            Some(ListEncoder::new(schema).map_err(|_| unacceptable())?)
        } else {
            None
        };
        // Of the pages one is read at a time, and one part is encoded.
        let page = length(&first);
        let mut expected = Sent::default();
        let mut ready = Some(first);
        if protobuf || cursor.is_limited() {
            let mut page = ready.take();
            while let Some(items) = page {
                if let Some(list) = &mut measure {
                    for item in &items {
                        let body = item_body(self.encodings, item, metadata)?;
                        let envelope = Envelope::parse(&body).map_err(Status::internal_error)?;
                        list.count_message(envelope.raw.len());
                        expected.add(envelope.raw.len());
                    }
                }
                page = cursor.next_page().await?;
            }
        }
        let meta = list_meta(&cursor).to_value();
        if ready.is_none() {
            cursor.rewind();
        }
        let (shape, head, tail, content_type) = match (measure, self.output.transform) {
            (Some(list), _) => {
                let list = list
                    .finish(&list_api_version, &kind, &meta)
                    .map_err(Status::internal_error)?;
                let shape = Shape::Protobuf {
                    encodings: self.encodings.clone(),
                    metadata,
                    expected,
                    sent: Sent::default(),
                };
                (shape, list.head, Bytes::from_static(list.tail), PROTOBUF)
            }
            (None, Transform::None) => {
                let head = json!({
                    "kind": self.resource.list_kind(),
                    "apiVersion": gvk.api_version(),
                    "metadata": meta,
                });
                let head = opening(&head, "items", self.pretty)?;
                (Shape::Stored, head, closing(self.pretty), JSON)
            }
            (None, Transform::PartialObjectMetadata) => {
                let head = json!({
                    "kind": "PartialObjectMetadataList",
                    "apiVersion": table::META_API_VERSION,
                    "metadata": meta,
                });
                let head = opening(&head, "items", self.pretty)?;
                (Shape::Metadata, head, closing(self.pretty), JSON)
            }
            (None, Transform::Table) => {
                let head = table::head(self.resource, &meta);
                let head = opening(&head, "rows", self.pretty)?;
                let shape = Shape::Rows {
                    resource,
                    include: self.include,
                    now: crate::registry::now(),
                };
                (shape, head, closing(self.pretty), JSON)
            }
        };
        let (sender, receiver) = mpsc::channel(1);
        let pretty = self.pretty;
        tokio::spawn(async move {
            let fed = feed(&sender, cursor, shape, pretty, ready, head, tail).await;
            if let Err(error) = fed
                && !sender.is_closed()
            {
                tracing::warn!(%error, "a list ended before its last object");
                let _ = sender.send(Err(error)).await;
            }
        });
        let response = response(StatusCode::OK, content_type, body::fed(receiver));
        Ok(holding(response, LIST_PART_BYTES + page))
    }

    fn list(&self, items: Vec<Bytes>, meta: &ListMeta) -> Result<Response<Body>, Status> {
        let kind = self.resource.list_kind();
        let api_version = self.resource.gvk.api_version();
        let value = match self.output.transform {
            Transform::None if self.output.protobuf() => return self.protobuf_list(items, meta),
            Transform::None if !self.pretty => {
                // The stored bytes go out as they are, between the pieces of the list.
                let head = json!({
                    "kind": kind,
                    "apiVersion": api_version,
                    "metadata": meta.to_value(),
                });
                let mut head = serde_json::to_vec(&head).map_err(Status::internal_error)?;
                head.pop();
                head.extend_from_slice(b",\"items\":[");
                let mut parts = Vec::with_capacity(items.len() * 2 + 2);
                parts.push(Bytes::from(head));
                for (index, item) in items.into_iter().enumerate() {
                    if index > 0 {
                        parts.push(Bytes::from_static(b","));
                    }
                    parts.push(item);
                }
                parts.push(Bytes::from_static(b"]}\n"));
                let kept = length(&parts);
                let response = response(StatusCode::OK, JSON, body::parts(parts));
                return Ok(holding(response, kept));
            }
            Transform::None => {
                let items = items
                    .iter()
                    .map(|bytes| serde_json::from_slice(bytes))
                    .collect::<Result<Vec<Value>, _>>()
                    .map_err(Status::internal_error)?;
                json!({
                    "kind": kind,
                    "apiVersion": api_version,
                    "metadata": meta.to_value(),
                    "items": items,
                })
            }
            Transform::PartialObjectMetadata => table::metadata_list(&items, meta)?,
            Transform::Table => table::table(
                self.resource,
                &items,
                &meta.to_value(),
                self.include,
                crate::registry::now(),
            )?,
        };
        self.value(StatusCode::OK, &value)
    }

    fn written(&self, written: Written) -> Result<Response<Body>, Status> {
        let code = if written.created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        for text in &written.warnings {
            remarks::warn(text);
        }
        self.object(code, written.object)
    }

    /// An object that outlives its delete, for finalizers or a grace period, is the
    /// answer; `accepted` says the client asked in the one way that is told so by code.
    fn deleted(&self, deleted: Deleted, accepted: bool) -> Result<Response<Body>, Status> {
        if deleted.pending && accepted {
            return self.object(StatusCode::ACCEPTED, deleted.object);
        }
        if deleted.pending || deleted.returns_object {
            return self.object(StatusCode::OK, deleted.object);
        }
        let meta = ObjectMeta::from_json(&deleted.object).map_err(Status::internal_error)?;
        let mut success = json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Success",
            "details": {
                "name": &*meta.name,
                "group": self.resource.gvr.group.as_str(),
                "kind": self.resource.gvr.resource.as_str(),
            },
        });
        if !meta.uid.is_empty() {
            success["details"]["uid"] = (&*meta.uid).into();
        }
        Ok(value_response(StatusCode::OK, &success, self.pretty))
    }
}

/// The metadata of a list as far as its cursor has read it.
fn list_meta(cursor: &Cursor) -> ListMeta {
    ListMeta {
        resource_version: cursor.revision().to_string(),
        continue_token: cursor.continue_token(),
        remaining: cursor.remaining(),
        shard: cursor.shard().map(ToString::to_string),
    }
}

fn wants_pretty(parts: &Parts, query: Query<'_>) -> bool {
    if let Some(pretty) = query.flag("pretty") {
        return pretty;
    }
    parts
        .headers
        .get(USER_AGENT)
        .and_then(|agent| agent.to_str().ok())
        .is_some_and(|agent| {
            ["curl", "Wget", "Mozilla"]
                .iter()
                .any(|p| agent.starts_with(p))
        })
}

/// The request body in one of the forms objects have.
async fn read_object(
    account: &Account<'_>,
    parts: &Parts,
    body: Incoming,
) -> Result<Arrived, Status> {
    let content_type = negotiate::content_type(&parts.headers);
    if !negotiate::BODIES.contains(&content_type) {
        return Err(Status::unsupported_media_type(&negotiate::BODIES));
    }
    account.read(&parts.headers, body).await
}

/// The object of a request as JSON. `default` is the type, as `apiVersion` and `kind`, of a
/// protobuf body that does not name its own.
fn json_object(parts: &Parts, body: &Bytes, default: (&str, &str)) -> Result<Bytes, Status> {
    let object = match negotiate::content_type(&parts.headers) {
        PROTOBUF => protobuf::to_json(body, default)?,
        YAML => {
            let object = yaml::to_value(body).map_err(|e| Status::bad_request(e.to_string()))?;
            serde_json::to_vec(&object)
                .map(Bytes::from)
                .map_err(Status::internal_error)?
        }
        _ => body.clone(),
    };
    audit::request_object(&parts.extensions, &object);
    Ok(object)
}

/// The object of a write, and what to warn about that its JSON no longer shows: the keys a
/// YAML body repeats. The last value of a repeated key is the one that counts.
fn written_object(
    parts: &Parts,
    body: &Bytes,
    kind: (&str, &str),
    validation: FieldValidation,
) -> Result<(Bytes, Vec<String>), Status> {
    let object = json_object(parts, body, kind)?;
    let yaml = negotiate::content_type(&parts.headers) == YAML;
    if !yaml || validation == FieldValidation::Ignore {
        return Ok((object, Vec::new()));
    }
    let repeated = yaml::duplicate_keys(body);
    if validation == FieldValidation::Strict && !repeated.is_empty() {
        let (api_version, kind) = kind;
        let version = api_version.rsplit('/').next().unwrap_or(api_version);
        let cause = format!("yaml: unmarshal errors:\n  {}", repeated.join("\n  "));
        return Err(strict_error(kind, version, &cause));
    }
    Ok((object, repeated))
}

/// The options of a write, with the client's name for the fields it comes to manage.
fn write_options(parts: &Parts, query: Query<'_>, kind: &str) -> Result<WriteOptions, Status> {
    let mut options = query.write(kind)?;
    options.client = parts
        .headers
        .get(USER_AGENT)
        .and_then(|agent| agent.to_str().ok())
        .and_then(|agent| agent.split('/').next())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    Ok(options)
}

fn watch_timeout(requested: Option<u64>) -> Duration {
    match requested {
        Some(seconds) => Duration::from_secs(seconds.min(MAX_WATCH_TIMEOUT.as_secs())),
        None => {
            let spread = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| u64::from(now.subsec_nanos()));
            WATCH_TIMEOUT + Duration::from_secs(spread % WATCH_TIMEOUT.as_secs())
        }
    }
}

impl Api {
    fn non_resource(&self, parts: &Parts) -> Result<Response<Body>, Status> {
        let (path, query) = (parts.uri.path(), parts.uri.query());
        if parts.method != Method::GET && parts.method != Method::HEAD {
            return Err(Status {
                code: 405,
                reason: v8s_api::status::Reason::MethodNotAllowed,
                message: "the server does not allow this method on the requested resource"
                    .to_owned(),
                details: None,
            });
        }
        if path == "/version" {
            return Ok(response(StatusCode::OK, JSON, full(version::document())));
        }
        if path == OPENID_CONFIGURATION_PATH {
            return Ok(response(
                StatusCode::OK,
                JSON,
                full(self.openid.configuration()),
            ));
        }
        if path == JWKS_PATH {
            return Ok(response(
                StatusCode::OK,
                JWKS_CONTENT_TYPE,
                full(self.openid.jwks()),
            ));
        }
        if let Some(health) = self.health.respond(path, query) {
            let code = if health.healthy {
                StatusCode::OK
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            return Ok(response(code, TEXT, full(health.body)));
        }
        let accept = parts.headers.get(ACCEPT).and_then(|v| v.to_str().ok());
        if let Some(page) = self.process.respond(path, accept) {
            let code = StatusCode::from_u16(page.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            return Ok(response(code, page.content_type, full(page.body)));
        }
        let mut details = query::values(query.unwrap_or_default(), "includeRequestDetails");
        let details = details.next().is_some_and(|value| !value.is_empty());
        if let Some(page) = self.limits.dump(path, details) {
            return Ok(response(StatusCode::OK, TEXT, full(page)));
        }
        let metrics = self.metrics.as_ref();
        if let Some(found) = metrics.and_then(|m| m.respond(path, &parts.headers, &self.health)) {
            return Ok(found);
        }
        if let Some(found) =
            self.discovery
                .respond(path, &parts.headers, self.aggregator.as_deref())
        {
            return Ok(found);
        }
        if let Some(found) = self.openapi.respond(path, query, &parts.headers) {
            return found;
        }
        Err(not_served())
    }

    /// Whether `user` may delete the object of the request without it being read.
    fn allow_unread_delete(&self, info: &RequestInfo, user: &UserInfo) -> Result<(), Status> {
        const VERB: &str = "unsafe-delete-ignore-read-errors";
        remarks::annotate("apiserver.k8s.io/unsafe-delete-ignore-read-error", "");
        let refused = |why: String| {
            let resource = GroupResource::new(info.api_group.as_str(), info.resource.as_str());
            Status::forbidden(&resource, &info.name, why)
        };
        if !info.subresource.is_empty() {
            return Err(refused(
                "ignoreStoreReadErrorWithClusterBreakingPotential delete option is not allowed \
                 on a subresource or non-resource request"
                    .to_owned(),
            ));
        }
        let authorization = self.authorizer.authorize(&Attributes {
            verb: VERB,
            ..Attributes::new(user, info)
        });
        if authorization.is_allowed() {
            return Ok(());
        }
        let reason = authorization.reason;
        Err(refused(format!(
            "not permitted to do {VERB:?}, reason: {reason}"
        )))
    }

    async fn resource(
        &self,
        parts: &Parts,
        body: Incoming,
        info: &RequestInfo,
        user: &UserInfo,
        account: &Account<'_>,
        connection: &Arc<ConnectionInfo>,
    ) -> Result<Response<Body>, Status> {
        if let Some(metrics) = &self.resource_metrics
            && ResourceMetrics::serves(info)
        {
            return metrics.respond(parts, info);
        }
        let registry = &self.registry;
        let query = Query(parts.uri.query().unwrap_or_default());
        let gvr = GroupVersionResource::new(
            info.api_group.as_str(),
            info.api_version.as_str(),
            info.resource.as_str(),
        );
        let resource = registry.resource(&gvr)?;
        // The catalog may have changed since the request was authorized.
        if !info.has_form_of(Some(resource.namespaced)) {
            return Err(not_served());
        }
        let namespace = Some(info.namespace.as_str())
            .filter(|namespace| resource.namespaced && !namespace.is_empty());
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        let target = || ResourceRef {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
            name: info.name.as_str().into(),
            subresource: (!info.subresource.is_empty()).then(|| info.subresource.as_str().into()),
        };
        let stored = || registry.stored_bytes(&target());
        let verb = info.verb.as_str();
        if resource.has_verb(verb) {
            deprecation::remark(&resource, &info.subresource);
        }
        let Some(operation) = info.operation() else {
            return Err(Status::method_not_supported(&gvr.group_resource(), verb));
        };
        let subresource = info.subresource.as_str();
        if !subresource.is_empty() && !resource.has_subresource_verb(subresource, verb) {
            return Err(if resource.subresources.contains(&subresource) {
                Status::method_not_supported(&gvr.group_resource(), verb)
            } else {
                not_served()
            });
        }
        let form = resource.form(Some(info.subresource.as_str()));
        let api_version = form.kind.api_version();
        let kind = (api_version.as_str(), &*form.kind.kind);
        let delete_options = ("v1", "DeleteOptions");
        let network_view = |selector: Option<&str>| pod_network_view::applies(user, &gvr, selector);
        let rendering = Rendering {
            resource: &resource,
            encodings: &self.encodings,
            output: negotiate::output(
                &parts.headers,
                resource.has_verb("get"),
                resource.schema().is_some() && !resource.is_custom(),
            )?,
            include: IncludeObject::parse(query.first("includeObject").as_deref())?,
            pretty: wants_pretty(parts, query),
        };

        match operation {
            Operation::Get => {
                registry
                    .freshen(query.first("resourceVersion").as_deref())
                    .await?;
                let object = registry.get(&target())?;
                let foreign = resource
                    .strategy
                    .foreign_subresources()
                    .contains(&info.subresource.as_str());
                let object = if foreign {
                    object
                } else {
                    registry
                        .served_form(&resource, vec![object])
                        .await?
                        .pop()
                        .unwrap_or_default()
                };
                let response = rendering.object(StatusCode::OK, object)?;
                Ok(compressed(&parts.headers, response).await)
            }
            Operation::List => {
                let options = query.list()?;
                registry.freshen_for(&options).await?;
                // The view is set before anything is read and the view's encodings are
                // the only ones the response is built with, so no page escapes it.
                let viewed = network_view(options.field_selector.as_deref());
                let encodings = if viewed {
                    self.encodings.of_view(pod_network_view::NAME)
                } else {
                    self.encodings.clone()
                };
                let rendering = Rendering {
                    encodings: &encodings,
                    ..rendering
                };
                let listed = async {
                    let mut cursor = registry.cursor(&scope, &options)?;
                    if viewed {
                        cursor.view_through(pod_network_view::of);
                    }
                    let first = cursor.next_page().await?.unwrap_or_default();
                    if cursor.is_done() {
                        return rendering.list(first, &list_meta(&cursor));
                    }
                    rendering.long_list(resource.clone(), cursor, first).await
                };
                match listed.await {
                    Ok(response) => Ok(compressed(&parts.headers, response).await),
                    Err(status) => {
                        // An expired continue token is answered with one that still works.
                        let fresh = options
                            .continue_token
                            .as_deref()
                            .filter(|_| status.is_resource_expired())
                            .and_then(inconsistent_continue);
                        let mut value = status_value(&status);
                        if let Some(fresh) = fresh {
                            value["metadata"] = json!({"continue": fresh});
                        }
                        Ok(error_value(&status, &value))
                    }
                }
            }
            Operation::Watch => {
                let mut options = query.list()?;
                options::pin_name(&mut options, &info.name)?;
                let timeout = watch_timeout(query.timeout_seconds()?);
                registry.freshen_for(&options).await?;
                let place = account.watch(user, connection.remote_addr.ip())?;
                let mut watch = registry.watch(&scope, &options).await?;
                let mut encodings = self.encodings.clone();
                if network_view(options.field_selector.as_deref()) {
                    watch.view_through(pod_network_view::of);
                    encodings = encodings.of_view(pod_network_view::NAME);
                }
                let rendering = watch::Rendering {
                    encodings,
                    registry: registry.clone(),
                    resource: gvr.clone(),
                    output: rendering.output,
                    include: rendering.include,
                };
                let response = watch::respond(watch, rendering, timeout, connection.clone(), place);
                if options.allow_watch_bookmarks && options.send_initial_events == Some(true) {
                    return Ok(compressed_stream(&parts.headers, response));
                }
                Ok(response)
            }
            Operation::Create => {
                let options = write_options(parts, query, "CreateOptions")?;
                let body = read_object(account, parts, body).await?;
                with_memory(account, parts, &body, &[], async {
                    let (body, repeated) =
                        written_object(parts, &body, kind, options.field_validation)?;
                    let mut written = registry.create(user, &scope, &body, &options).await?;
                    written.warnings.extend(repeated);
                    rendering.written(written)
                })
                .await
            }
            Operation::CreateSubresource => {
                let options = write_options(parts, query, "CreateOptions")?;
                let body = read_object(account, parts, body).await?;
                with_memory(account, parts, &body, &stored(), async {
                    let (body, repeated) =
                        written_object(parts, &body, kind, options.field_validation)?;
                    let mut written = registry
                        .create_subresource(user, &target(), &body, &options)
                        .await?;
                    written.warnings.extend(repeated);
                    rendering.written(written)
                })
                .await
            }
            Operation::Update => {
                let options = write_options(parts, query, "UpdateOptions")?;
                let body = read_object(account, parts, body).await?;
                with_memory(account, parts, &body, &stored(), async {
                    let (body, repeated) =
                        written_object(parts, &body, kind, options.field_validation)?;
                    let mut written = registry.update(user, &target(), &body, &options).await?;
                    written.warnings.extend(repeated);
                    rendering.written(written)
                })
                .await
            }
            Operation::Patch => {
                let options = write_options(parts, query, "PatchOptions")?;
                let content_type = negotiate::content_type(&parts.headers);
                let force = query.flag("force");
                let body = account.read(&parts.headers, body).await?;
                audit::request_patch(&parts.extensions, &body);
                with_memory(account, parts, &body, &stored(), async {
                    let written = registry
                        .patch(user, &target(), content_type, &body, force, &options)
                        .await?;
                    rendering.written(written)
                })
                .await
            }
            Operation::Delete => {
                let body = read_object(account, parts, body).await?;
                with_memory(account, parts, &body, &stored(), async {
                    let body = json_object(parts, &body, delete_options)?;
                    let options = query.delete(&body)?;
                    let deleted = if query.ignores_read_errors(&body)? {
                        self.allow_unread_delete(info, user)?;
                        let target = target();
                        registry.delete_unreadable(&target, options.dry_run).await?
                    } else {
                        registry.delete(user, &target(), &options).await?
                    };
                    rendering.deleted(deleted, query.keeps_no_orphans(&body))
                })
                .await
            }
            Operation::DeleteCollection => {
                let selection = query.list()?;
                let shard = selection.shard()?;
                let body = read_object(account, parts, body).await?;
                with_memory(account, parts, &body, &[], async {
                    let body = json_object(parts, &body, delete_options)?;
                    let options = query.delete_collection(&body)?;
                    let items = registry
                        .delete_collection(user, &scope, &selection, &options)
                        .await?;
                    let meta = ListMeta {
                        resource_version: registry.revision().to_string(),
                        shard: shard.map(|shard| shard.to_string()),
                        ..ListMeta::default()
                    };
                    rendering.list(items, &meta)
                })
                .await
            }
        }
    }
}

/// Seconds a client waits before it tries again to get a place for its connection.
const RETRY_CONNECTING: i32 = 5;

impl Handler for Api {
    fn deadline(&self, request: &Request<Incoming>) -> Option<Duration> {
        let method = request.method();
        if method == Method::GET || method == Method::HEAD {
            return None;
        }
        let uri = request.uri();
        let info = RequestInfo::resolve(method, uri.path(), uri.query()).ok()?;
        let detached = !limits::is_long_running(&info) && self.remote(&info).is_none();
        detached.then(|| self.limits.request_timeout())
    }

    fn is_long_running(&self, request: &Request<Incoming>) -> bool {
        let uri = request.uri();
        let info = RequestInfo::resolve(request.method(), uri.path(), uri.query());
        request.headers().contains_key(UPGRADE)
            || info.is_ok_and(|info| limits::is_long_running(&info))
    }

    async fn handle(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        // Boxed: unboxed, each layer from the connection to here would have the whole work on
        // a request on the stack, more than once while it is moved.
        let work = Box::pin(self.answer(request, connection));
        let (mut response, warnings) = remarks::collect(work).await;
        for value in warning_headers(&warnings) {
            response.headers_mut().append(&WARNING, value);
        }
        response
    }
}

impl Api {
    fn audited(&self, parts: &mut Parts, origin: &Origin<'_>) -> Result<Audited, Status> {
        Audited::begin(self.audit.as_ref(), parts, origin).map_err(|reason| {
            tracing::error!(%reason, "a request that cannot be audited is refused");
            Status::internal_error("failed to create audit event")
        })
    }

    async fn answer(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        let received = SystemTime::now();
        let (mut parts, body) = request.into_parts();
        let is_http1 = parts.version < http::Version::HTTP_2;
        let info = match RequestInfo::resolve(&parts.method, parts.uri.path(), parts.uri.query()) {
            Ok(info) => info,
            Err(error_) => return error(&Status::bad_request(error_.to_string())),
        };
        let peer = connection.remote_addr.ip();
        let joining = join_token_id(&parts.headers)
            .filter(|id| self.authenticator.knows_join_token(id))
            .map(str::to_owned);
        if let Some(id) = &joining
            && let Err(status) = self.join_attempts.begin(peer, id, Instant::now())
        {
            let origin = Origin {
                info: &info,
                user: &UserInfo::default(),
                connection: &connection,
                received,
            };
            return match self.audited(&mut parts, &origin) {
                Ok(audited) => audited.respond(error(&status)),
                Err(status) => error(&status),
            };
        }
        let credentials = Credentials {
            peer_certificate: connection.peer_certificate.as_ref(),
            headers: &parts.headers,
            now: received,
        };
        let path = parts.uri.path();
        // Nobody unknown keeps a task here longer than the request itself.
        let waited = parts.extensions.get::<Answered>().cloned();
        let deciding = settled(|| self.authenticator.authenticate(&credentials, path));
        let authenticated = waited
            .unwrap_or_default()
            .while_waited(self.limits.request_timeout(), deciding)
            .await
            .unwrap_or_else(|| Err(limits::timed_out()));
        let nobody = UserInfo::default();
        let origin = Origin {
            info: &info,
            user: authenticated
                .as_ref()
                .ok()
                .and_then(|authenticated| authenticated.as_ref().ok())
                .unwrap_or(&nobody),
            connection: &connection,
            received,
        };
        let audited = match self.audited(&mut parts, &origin) {
            Ok(audited) => audited,
            Err(status) => return error(&status),
        };
        let authenticated = match authenticated {
            Ok(authenticated) => authenticated,
            Err(status) => return audited.respond(error(&status)),
        };
        let user = match authenticated {
            Ok(user) => user,
            Err(reason) => {
                tracing::info!(%reason, peer = %connection.remote_addr, "authentication failed");
                return audited.respond(error(&Status::unauthorized("Unauthorized")));
            }
        };
        if let Some(id) = &joining {
            self.join_attempts.succeeded(peer, id);
        }
        if let Err(crowded) = connection.prove(&user) {
            tracing::warn!(user = user.name, %peer, "refusing a connection: {crowded}");
            let status = Status::too_many_requests(
                "Too many connections are open, please try again later.",
                RETRY_CONNECTING,
            );
            return audited.respond(error(&status));
        }
        let authenticated = user.clone();
        // What stays open ends with the identity it was opened with.
        let open_ended = limits::is_long_running(&info) || parts.headers.contains_key(UPGRADE);
        let withdrawal = open_ended
            .then(|| Withdrawal::of(&self.registry, &authenticated, received))
            .flatten();
        if let Some(withdrawal) = &withdrawal {
            parts.extensions.insert(withdrawal.clone());
        }
        let impersonated = match impersonate::requested(&mut parts.headers) {
            Ok(None) => Ok(None),
            Ok(Some(wanted)) => {
                let attributes = Attributes::new(&authenticated, &info);
                settled(|| impersonate::authorize(&*self.authorizer, &wanted, &attributes))
                    .await
                    .flatten()
                    .map(Some)
            }
            Err(status) => Err(status),
        };
        let (user, constraint) = match impersonated {
            Ok(None) => (user, None),
            Ok(Some(impersonated)) => (impersonated.user, impersonated.constraint),
            Err(status) => return audited.respond(error(&status)),
        };
        // The record names who came; who they acted as goes beside it.
        audited.impersonates((user != authenticated).then_some(&user), constraint);
        if let Err(status) = self.check_form(&info) {
            return audited.respond(error(&status));
        }
        // Only who is authenticated counts as in flight: nobody else can fill the bounds.
        let flows = self.registry.flow_configuration();
        let work = || {
            let query = parts.uri.query().unwrap_or_default();
            flowcontrol::estimate(&info, query, &self.registry)
        };
        let (classification, seat) = self.limits.admit(&flows, &info, &user, work).await;
        let mut in_flight = match seat {
            Ok(seat) => Some(seat),
            Err(status) => {
                let mut refused = error(&status);
                classification.stamp(refused.headers_mut());
                return audited.respond(refused);
            }
        };

        let attributes = Attributes::new(&user, &info);
        let authorization = settled(|| self.authorizer.authorize(&attributes)).await;
        match &authorization {
            Ok(authorization) => {
                let decision = if authorization.is_allowed() {
                    "allow"
                } else {
                    "forbid"
                };
                remarks::annotate("authorization.k8s.io/decision", decision);
                remarks::annotate("authorization.k8s.io/reason", &authorization.reason);
            }
            Err(_) => remarks::annotate("authorization.k8s.io/reason", "internal error"),
        }
        let remote = self.remote(&info);
        let refusal = match &authorization {
            Ok(authorization) if authorization.is_allowed() => None,
            Ok(authorization) => {
                let resource = if info.is_resource_request {
                    GroupResource::new(info.api_group.as_str(), info.resource.as_str())
                } else {
                    GroupResource::new("", "")
                };
                let message = forbidden_message(&attributes, &authorization.explanation());
                Some(Status::forbidden(&resource, &info.name, message))
            }
            Err(status) => Some(status.clone()),
        };
        let result = if let Some(refused) = refusal {
            Err(refused)
        } else if let Some((aggregator, backend)) = remote {
            audited.relays_response();
            audited.stamp(&mut parts.headers);
            let request = Request::from_parts(parts, body);
            let requester = Requester::from(&user);
            let proxy = aggregator.proxy();
            let held = (connection.clone(), audited.clone());
            let response = proxy.proxy(request, requester, &backend, held);
            // A backend gets as long to answer, head and body, as the server gives
            // itself; what stays open by design, a watch or an upgraded connection, has
            // no deadline.
            if limits::is_long_running(&info) {
                Ok(response.await)
            } else {
                let deadline = tokio::time::Instant::now() + self.limits.request_timeout();
                tokio::time::timeout_at(deadline, response)
                    .await
                    .map(|response| response.map(|body| crate::serve::ending_by(body, deadline)))
                    .map_err(|_| limits::timed_out())
            }
        } else {
            if audited.captures_response() {
                parts.headers.remove(ACCEPT_ENCODING);
            }
            let account = self.limits.account(&user, &classification);
            // What stays open by design reads no body into memory and has no deadline.
            if limits::is_long_running(&info) {
                self.local(&parts, body, &info, &user, &account, &connection)
                    .await
            } else {
                let work = async {
                    self.local(&parts, body, &info, &user, &account, &connection)
                        .await
                };
                if is_read(&parts) {
                    limits::within(self.limits.request_timeout(), work)
                        .await
                        .unwrap_or_else(|_| Err(limits::timed_out()))
                } else {
                    // A write is several steps (admission with side effects, allocations,
                    // the commit, what follows it): dropping it between two of them would
                    // leave them half done. It runs to its end, also when its client has
                    // been answered that it took too long or has gone; from then on it
                    // no longer counts as in flight. One that has yet to commit by then
                    // ends there: see `limits::in_time`.
                    let answered = parts.extensions.get::<Answered>().cloned();
                    // Expressions it evaluates still end by the time a request has.
                    let work = limits::due_in(self.limits.request_timeout(), work);
                    let mut work = std::pin::pin!(work);
                    tokio::select! {
                        result = &mut work => result,
                        () = client_answered(answered.as_ref()) => {
                            drop(in_flight.take());
                            audited.complete(StatusCode::GATEWAY_TIMEOUT.as_u16());
                            let (method, path) = (&parts.method, parts.uri.path());
                            let pending = tokio::time::timeout(PENDING_WRITE, &mut work);
                            let outcome = match pending.await {
                                Ok(outcome) => outcome,
                                Err(_) => {
                                    // What was proposed cannot be taken back: only the store
                                    // can say whether it came to be.
                                    tracing::warn!(%method, path, "a write is still pending long after its client stopped waiting");
                                    work.await
                                }
                            };
                            let code = match &outcome {
                                Ok(response) => response.status().as_u16(),
                                Err(status) => status.code,
                            };
                            tracing::warn!(%method, path, code, "a write ended after its client stopped waiting");
                            let mut answer = error(&limits::timed_out());
                            classification.stamp(answer.headers_mut());
                            return answer;
                        }
                    }
                }
            }
        };
        let mut response = result.unwrap_or_else(|status| error(&status));
        classification.stamp(response.headers_mut());
        if !limits::is_long_running(&info) {
            let limits = &self.limits;
            response = limits.bound_unread(&user, &classification, &connection, is_http1, response);
        }
        audited.respond(match withdrawal {
            Some(withdrawal) => response.map(|body| withdrawal.ending(body)),
            None => response,
        })
    }
}

/// How long a write may go on without its client before that is said in the log.
const PENDING_WRITE: Duration = Duration::from_secs(60);

/// Resolves when the client waits no longer: it was answered in the handler's place or
/// has gone.
async fn client_answered(answered: Option<&Answered>) {
    match answered {
        Some(answered) => answered.wait().await,
        None => std::future::pending().await,
    }
}

/// About the length of the parts a long list is sent in. Each is made when the client
/// has taken the one before.
const LIST_PART_BYTES: usize = 64 * 1024;

fn length(parts: &[Bytes]) -> usize {
    parts.iter().map(Bytes::len).sum()
}

/// How many items a protobuf list holds and how long their messages are together.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Sent {
    items: usize,
    bytes: usize,
}

impl Sent {
    fn add(&mut self, len: usize) {
        self.items = self.items.saturating_add(1);
        self.bytes = self.bytes.saturating_add(len);
    }
}

/// What the items of a long list are sent as.
enum Shape {
    /// The stored objects as they are.
    Stored,
    Metadata,
    Rows {
        resource: Arc<ResourceInfo>,
        include: IncludeObject,
        now: Time,
    },
    /// The head of the list states `expected`, measured in a first reading.
    Protobuf {
        encodings: protobuf::Encodings,
        /// Whether the items are the metadata of the objects.
        metadata: bool,
        expected: Sent,
        sent: Sent,
    },
}

impl Shape {
    fn item(&mut self, item: &Bytes, pretty: bool) -> Result<Bytes, BoxError> {
        let value: Value = match self {
            Self::Stored if !pretty => return Ok(item.clone()),
            Self::Stored => serde_json::from_slice(item)?,
            Self::Metadata => table::metadata(item).map_err(|status| status.message)?,
            Self::Rows {
                resource,
                include,
                now,
            } => table::row(resource, item, *include, *now).map_err(|status| status.message)?,
            Self::Protobuf {
                encodings,
                metadata,
                sent,
                ..
            } => {
                let body =
                    item_body(encodings, item, *metadata).map_err(|status| status.message)?;
                let envelope = Envelope::parse(&body).map_err(|error| error.to_string())?;
                sent.add(envelope.raw.len());
                return Ok(ListEncoder::framed(envelope.raw));
            }
        };
        if pretty {
            return Ok(indented(&value)?);
        }
        Ok(serde_json::to_vec(&value)?.into())
    }

    fn separates(&self) -> bool {
        !matches!(self, Self::Protobuf { .. })
    }

    /// Whether what was sent is what the head of the list said would come.
    fn complete(&self) -> Result<(), BoxError> {
        match self {
            Self::Protobuf { expected, sent, .. } if expected != sent => {
                Err("a list changed between measuring and sending it".into())
            }
            _ => Ok(()),
        }
    }
}

/// The protobuf body of a list item: the object, or its `metadata` alone.
fn item_body(
    encodings: &protobuf::Encodings,
    item: &[u8],
    metadata: bool,
) -> Result<Bytes, Status> {
    if metadata {
        return protobuf::encode(&table::metadata(item)?);
    }
    encodings.body(item)
}

/// `head` up to where the items of its list begin.
fn opening(head: &Value, items: &str, pretty: bool) -> Result<Bytes, Status> {
    let mut out = if pretty {
        serde_json::to_vec_pretty(head)
    } else {
        serde_json::to_vec(head)
    }
    .map_err(Status::internal_error)?;
    if pretty {
        out.truncate(out.len().saturating_sub(2));
        out.extend_from_slice(format!(",\n  \"{items}\": [").as_bytes());
    } else {
        out.pop();
        out.extend_from_slice(format!(",\"{items}\":[").as_bytes());
    }
    Ok(out.into())
}

fn closing(pretty: bool) -> Bytes {
    let tail: &'static [u8] = if pretty { b"\n  ]\n}" } else { b"]}\n" };
    Bytes::from_static(tail)
}

/// A list item pretty-printed where it stands, two levels into its list. Line breaks
/// inside strings are escaped, so every line break is one of the layout.
fn indented(value: &Value) -> Result<Bytes, serde_json::Error> {
    let text = serde_json::to_vec_pretty(value)?;
    let mut out = Vec::with_capacity(text.len() + text.len() / 8 + 5);
    out.extend_from_slice(b"\n    ");
    for byte in text {
        out.push(byte);
        if byte == b'\n' {
            out.extend_from_slice(b"    ");
        }
    }
    Ok(out.into())
}

/// Sends a long list: its head, the items a page at a time as they are read, its tail.
async fn feed(
    sender: &mpsc::Sender<Result<Bytes, BoxError>>,
    mut cursor: Cursor,
    mut shape: Shape,
    pretty: bool,
    mut ready: Option<Vec<Bytes>>,
    head: Bytes,
    tail: Bytes,
) -> Result<(), BoxError> {
    let mut out = BytesMut::from(&head[..]);
    let mut place = place(sender).await?;
    let mut first = true;
    loop {
        let items = match ready.take() {
            Some(items) => items,
            None => match cursor.next_page().await {
                Ok(Some(items)) => items,
                Ok(None) => break,
                Err(status) => return Err(status.message.into()),
            },
        };
        for item in &items {
            if !first && shape.separates() {
                out.put_u8(b',');
            }
            first = false;
            out.extend_from_slice(&shape.item(item, pretty)?);
            if out.len() >= LIST_PART_BYTES {
                place.send(Ok(out.split().freeze()));
                place = self::place(sender).await?;
            }
        }
    }
    shape.complete()?;
    out.extend_from_slice(&tail);
    place.send(Ok(out.freeze()));
    Ok(())
}

/// The place of the next part, once the one before it has been taken.
async fn place(
    sender: &mpsc::Sender<Result<Bytes, BoxError>>,
) -> Result<mpsc::Permit<'_, Result<Bytes, BoxError>>, BoxError> {
    let gone = |_| BoxError::from("the client of a list has gone");
    sender.reserve().await.map_err(gone)
}

/// Encoded items a protobuf list keeps from measuring them until they are sent.
const HELD_LIST_BYTES: usize = 4 * 1024 * 1024;

/// An item of a protobuf list after it was measured.
enum Measured {
    Body(Bytes),
    /// The length of its message; the body was let go.
    Len(usize),
}

/// The item as it stands in a protobuf list.
fn framed(
    encodings: &protobuf::Encodings,
    item: &[u8],
    measured: Measured,
) -> Result<Bytes, BoxError> {
    let (body, expected) = match measured {
        Measured::Body(body) => (body, None),
        Measured::Len(len) => {
            let body = encodings.body(item).map_err(|status| status.message)?;
            (body, Some(len))
        }
    };
    let envelope = Envelope::parse(&body).map_err(|error| error.to_string())?;
    if expected.is_some_and(|len| len != envelope.raw.len()) {
        return Err("a list item changed its length between measuring and sending".into());
    }
    Ok(ListEncoder::framed(envelope.raw))
}

fn is_read(parts: &Parts) -> bool {
    parts.method == Method::GET || parts.method == Method::HEAD
}

/// The group version whose server answers the request, if it is about one.
fn group_version(info: &RequestInfo) -> Option<(&str, &str)> {
    if info.is_resource_request {
        let version = (info.api_group.as_str(), info.api_version.as_str());
        return (info.api_prefix == "apis").then_some(version);
    }
    // Its OpenAPI v3 document is its own to serve, as its discovery is.
    let openapi = info.path.strip_prefix("/openapi/v3");
    let path = openapi.unwrap_or(&info.path);
    let mut segments = path.strip_prefix("/apis/")?.split('/');
    let version = (segments.next()?, segments.next()?);
    let whole = openapi.is_none() || segments.next().is_none();
    whole.then_some(version)
}

impl Api {
    /// Refuses a path that does not have the form of the resource it names, before
    /// anybody is asked whether to allow it.
    fn check_form(&self, info: &RequestInfo) -> Result<(), Status> {
        if !info.is_resource_request {
            return Ok(());
        }
        let gvr = GroupVersionResource::new(
            info.api_group.as_str(),
            info.api_version.as_str(),
            info.resource.as_str(),
        );
        let remote = self.remote(info);
        let namespaced = if let Some((aggregator, _)) = &remote {
            aggregator.namespaced(&info.api_group, &info.api_version, &info.resource)
        } else if self.resource_metrics.is_some() && ResourceMetrics::serves(info) {
            ResourceMetrics::namespaced(&info.resource)
        } else {
            let resource = self.registry.resource(&gvr).ok();
            resource.map(|resource| resource.namespaced)
        };
        // Of what this server serves itself, only a proxied path goes on.
        let ends = remote.is_some() || info.parts.len() <= 3 || info.subresource == "proxy";
        if ends && info.has_form_of(namespaced) {
            return Ok(());
        }
        // The path without a namespace is that of all objects, for reading.
        let of_all = !info.in_namespace && info.namespace.is_empty() && info.parts.len() == 1;
        if of_all && namespaced == Some(true) && info.has_form_of(None) {
            let resource = gvr.group_resource();
            return Err(Status::method_not_supported(&resource, &info.verb));
        }
        Err(not_served())
    }

    /// The extension API server that serves the request, if one does.
    fn remote(&self, info: &RequestInfo) -> Option<(&Aggregator, Arc<Backend>)> {
        let aggregator = self.aggregator.as_deref()?;
        let (group, version) = group_version(info)?;
        match aggregator.proxy().route(group, version)? {
            Route::Remote(backend) => Some((aggregator, backend)),
            Route::Local => None,
        }
    }

    /// Answers a request this server serves itself.
    async fn local(
        &self,
        parts: &Parts,
        body: Incoming,
        info: &RequestInfo,
        user: &UserInfo,
        account: &Account<'_>,
        connection: &Arc<ConnectionInfo>,
    ) -> Result<Response<Body>, Status> {
        if !info.is_resource_request {
            if let Some(aggregator) = self.aggregator.as_deref().filter(|_| is_read(parts))
                && let Some(merged) = self
                    .openapi
                    .respond_merged(parts.uri.path(), &parts.headers, aggregator)
                    .await
            {
                return merged;
            }
            return self.non_resource(parts);
        }
        match &self.streaming {
            Some(streaming) if Streaming::serves(info) => {
                let audited = parts.extensions.get::<Audited>().cloned();
                let hold = (connection.clone(), audited);
                streaming
                    .connect(parts, body, info, user, &*self.authorizer, hold)
                    .await
            }
            // The object is not what its log or a session in it was asked for.
            None if Streaming::serves(info) => Err(not_served()),
            _ => {
                self.resource(parts, body, info, user, account, connection)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_about_a_group_version() {
        for (path, expected) in [
            ("/apis/g/v1", Some(("g", "v1"))),
            ("/apis/g/v1/", Some(("g", "v1"))),
            ("/apis/g/v1/things/a", Some(("g", "v1"))),
            ("/openapi/v3/apis/g/v1", Some(("g", "v1"))),
            ("/openapi/v3/apis/g/v1/", None),
            ("/openapi/v3/apis/g/v1/things", None),
            ("/openapi/v3/apis/g/v1/../../../../apis/g/v1/things", None),
            ("/openapi/v3/api/v1", None),
            ("/openapi/v3", None),
            ("/apis/g", None),
            ("/api/v1/pods", None),
        ] {
            let info = RequestInfo::resolve(&Method::GET, path, None).unwrap();
            assert_eq!(group_version(&info), expected, "{path}");
        }
    }

    #[test]
    fn many_warnings_are_cut_and_end() {
        let whole = ["a".repeat(4000), "b\"".to_owned()];
        let headers = warning_headers(&whole);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].len(), 4008);
        assert_eq!(headers[1], "299 - \"b\\\"\"");

        let headers = warning_headers(&vec!["a".repeat(5000); 100]);
        assert_eq!(headers.len(), 16);
        assert!(headers.iter().all(|header| header.len() == 256 + 8));
    }
}
