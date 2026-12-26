use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Method, Request, Response, Uri};
use http_body_util::combinators::BoxBody;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use v8s_api::ident::GroupVersionResource;
use v8s_metrics::{CounterVec, GaugeVec, HistogramVec};

use crate::query;
use crate::registry::Registry;
use crate::request_info::RequestInfo;
use crate::serve::{Body, BoxError, ConnectionInfo, Handler};

const COMPONENT: &str = "apiserver";
/// Subresources every request to which is a connection, not a call.
const CONNECT: [&str; 5] = ["log", "exec", "portforward", "attach", "proxy"];
/// Subresources that exist apart from those the schema tables name, so that a path made
/// up by a client does not become a label value.
const SUBRESOURCES: [&str; 9] = [
    "status",
    "scale",
    "binding",
    "eviction",
    "token",
    "approval",
    "finalize",
    "ephemeralcontainers",
    "resize",
];

pub(super) static REQUEST_TOTAL: CounterVec<9> = CounterVec::new(
    "apiserver_request_total",
    "Counter of apiserver requests broken out for each verb, dry run value, group, version, resource, scope, component, and HTTP response code.",
    [
        "verb",
        "dry_run",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
        "code",
    ],
    2048,
    (),
);
pub(super) static REQUEST_DURATION: HistogramVec<8> = HistogramVec::new(
    "apiserver_request_duration_seconds",
    "Response latency distribution in seconds for each verb, dry run value, group, version, resource, subresource, scope and component.",
    [
        "verb",
        "dry_run",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
    ],
    1024,
    &[
        0.005, 0.025, 0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0,
        10.0, 15.0, 20.0, 30.0, 45.0, 60.0,
    ],
);
pub(super) static REQUEST_SLI_DURATION: HistogramVec<7> = HistogramVec::new(
    "apiserver_request_sli_duration_seconds",
    "Response latency distribution (not counting webhook duration and priority & fairness queue wait times) in seconds for each verb, group, version, resource, subresource, scope and component.",
    [
        "verb",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
    ],
    1024,
    &[
        0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0, 15.0,
        20.0, 30.0, 45.0, 60.0,
    ],
);
pub(super) static RESPONSE_SIZES: HistogramVec<7> = HistogramVec::new(
    "apiserver_response_sizes",
    "Response size distribution in bytes for each group, version, verb, resource, subresource, scope and component.",
    [
        "verb",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
    ],
    512,
    &[1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9],
);
pub(super) static LONGRUNNING: GaugeVec<7> = GaugeVec::new(
    "apiserver_longrunning_requests",
    "Gauge of all active long-running apiserver requests broken out by verb, group, version, resource, scope and component. Not all requests are tracked this way.",
    [
        "verb",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
    ],
    512,
    (),
);
pub(super) static INFLIGHT: GaugeVec<1> = GaugeVec::new(
    "apiserver_current_inflight_requests",
    "Number of requests this apiserver is answering, per request kind.",
    ["request_kind"],
    2,
    (),
);
pub(super) static TERMINATIONS: CounterVec<8> = CounterVec::new(
    "apiserver_request_terminations_total",
    "Number of requests which apiserver terminated in self-defense.",
    [
        "verb",
        "group",
        "version",
        "resource",
        "subresource",
        "scope",
        "component",
        "code",
    ],
    256,
    (),
);
pub(super) static CLIENT_CERTIFICATE_EXPIRATION: HistogramVec<0> = HistogramVec::new(
    "apiserver_client_certificate_expiration_seconds",
    "Distribution of the remaining lifetime on the certificate used to authenticate a request.",
    [],
    1,
    &[
        0.0,
        1800.0,
        3600.0,
        7200.0,
        21600.0,
        43200.0,
        86400.0,
        172_800.0,
        345_600.0,
        604_800.0,
        2_592_000.0,
        7_776_000.0,
        15_552_000.0,
        31_104_000.0,
    ],
);
pub(super) static AUTHENTICATION_ATTEMPTS: CounterVec<1> = CounterVec::new(
    "authentication_attempts",
    "Counter of authenticated attempts.",
    ["result"],
    2,
    (),
);

/// A handler whose requests are counted and timed. A request counts when its response
/// ends, which for a watch is when the watch does.
pub struct Observed<H> {
    handler: H,
    registry: Registry,
}

impl<H> Observed<H> {
    /// `registry` tells served resources from paths a client made up.
    pub fn new(handler: H, registry: Registry) -> Self {
        Self { handler, registry }
    }
}

impl<H: Handler> Handler for Observed<H> {
    fn deadline(&self, request: &Request<Incoming>) -> Option<std::time::Duration> {
        self.handler.deadline(request)
    }

    fn is_long_running(&self, request: &Request<Incoming>) -> bool {
        self.handler.is_long_running(request)
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "seconds until a certificate expires"
    )]
    async fn handle(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        let started = Instant::now();
        let labels = Labels::of(
            &self.registry,
            request.method(),
            request.uri(),
            request.headers(),
        );
        if let Some(certificate) = &connection.peer_certificate {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| now.as_secs());
            let remaining = certificate.not_after - i64::try_from(now).unwrap_or(i64::MAX);
            CLIENT_CERTIFICATE_EXPIRATION
                .get()
                .observe(remaining as f64);
        }
        let mut running = Running::enter(labels, started);
        let response = self.handler.handle(request, connection).await;
        let (parts, body) = response.into_parts();
        running.code = parts.status.as_u16();
        Response::from_parts(parts, BoxBody::new(Tracked { body, running }))
    }
}

pub(super) struct Labels {
    verb: &'static str,
    pub(super) dry_run: &'static str,
    group: String,
    version: String,
    resource: String,
    subresource: String,
    scope: &'static str,
}

impl Labels {
    pub(super) fn of(registry: &Registry, method: &Method, uri: &Uri, headers: &HeaderMap) -> Self {
        let mut labels = Self {
            verb: match method.as_str() {
                "GET" => "GET",
                "HEAD" => "HEAD",
                "POST" => "POST",
                "PUT" => "PUT",
                "PATCH" => "PATCH",
                "DELETE" => "DELETE",
                "OPTIONS" => "OPTIONS",
                _ => "other",
            },
            dry_run: "",
            group: String::new(),
            version: String::new(),
            resource: String::new(),
            subresource: String::new(),
            scope: "",
        };
        let Ok(info) = RequestInfo::resolve(method, uri.path(), uri.query()) else {
            return labels;
        };
        if !info.is_resource_request {
            return labels;
        }
        labels.verb = match info.verb.as_str() {
            "get" => "GET",
            "list" => "LIST",
            "watch" => "WATCH",
            "create" => "POST",
            "update" => "PUT",
            "patch" => {
                let apply = headers
                    .get(CONTENT_TYPE)
                    .and_then(|kind| kind.to_str().ok())
                    .is_some_and(|kind| kind.starts_with("application/apply-patch"));
                if apply { "APPLY" } else { "PATCH" }
            }
            "delete" | "deletecollection" => "DELETE",
            _ => labels.verb,
        };
        labels.scope = if !info.name.is_empty() || info.verb == "create" {
            "resource"
        } else if !info.namespace.is_empty() {
            "namespace"
        } else {
            "cluster"
        };
        let mut dry_run = query::values(uri.query().unwrap_or_default(), "dryRun").peekable();
        if dry_run.peek().is_some() {
            labels.dry_run = if dry_run.all(|value| value == "All") {
                "All"
            } else {
                "invalid"
            };
        }
        let gvr = GroupVersionResource::new(
            info.api_group.as_str(),
            info.api_version.as_str(),
            info.resource.as_str(),
        );
        if let Ok(resource) = registry.resource(&gvr) {
            let subresource = info.subresource.as_str();
            if CONNECT.contains(&subresource) {
                labels.verb = "CONNECT";
            }
            if CONNECT.contains(&subresource)
                || SUBRESOURCES.contains(&subresource)
                || resource.subresources.contains(&subresource)
            {
                labels.subresource = info.subresource;
            }
            labels.group = info.api_group;
            labels.version = info.api_version;
            labels.resource = info.resource;
        }
        labels
    }

    fn long_running(&self) -> bool {
        matches!(self.verb, "WATCH" | "CONNECT")
    }

    fn request_kind(&self) -> &'static str {
        match self.verb {
            "POST" | "PUT" | "PATCH" | "APPLY" | "DELETE" => "mutating",
            _ => "readOnly",
        }
    }

    pub(super) fn resource(&self) -> [&str; 7] {
        [
            self.verb,
            &self.group,
            &self.version,
            &self.resource,
            &self.subresource,
            self.scope,
            COMPONENT,
        ]
    }
}

/// A request from its arrival to the end of its response.
pub(super) struct Running {
    labels: Labels,
    started: Instant,
    /// Zero until there is a response.
    pub(super) code: u16,
    response_bytes: u64,
}

impl Running {
    pub(super) fn enter(labels: Labels, started: Instant) -> Self {
        if labels.long_running() {
            LONGRUNNING.with(&labels.resource()).inc();
        } else {
            INFLIGHT.with(&[labels.request_kind()]).inc();
        }
        Self {
            labels,
            started,
            code: 0,
            response_bytes: 0,
        }
    }
}

impl Drop for Running {
    #[expect(clippy::cast_precision_loss, reason = "the formats carry floats")]
    fn drop(&mut self) {
        let labels = &self.labels;
        let resource = labels.resource();
        let [verb, group, version, name, subresource, scope, component] = resource;
        if labels.long_running() {
            LONGRUNNING.with(&resource).dec();
        } else {
            INFLIGHT.with(&[labels.request_kind()]).dec();
        }
        if self.code == 0 {
            return;
        }
        let code = self.code.to_string();
        REQUEST_TOTAL
            .with(&[
                verb,
                labels.dry_run,
                group,
                version,
                name,
                subresource,
                scope,
                component,
                &code,
            ])
            .inc();
        let authenticated = if self.code == 401 {
            "failure"
        } else {
            "success"
        };
        AUTHENTICATION_ATTEMPTS.with(&[authenticated]).inc();
        if matches!(self.code, 429 | 504) {
            TERMINATIONS
                .with(&[
                    verb,
                    group,
                    version,
                    name,
                    subresource,
                    scope,
                    component,
                    &code,
                ])
                .inc();
        }
        if !labels.long_running() {
            let seconds = self.started.elapsed().as_secs_f64();
            REQUEST_DURATION
                .with(&[
                    verb,
                    labels.dry_run,
                    group,
                    version,
                    name,
                    subresource,
                    scope,
                    component,
                ])
                .observe(seconds);
            REQUEST_SLI_DURATION.with(&resource).observe(seconds);
        }
        if matches!(verb, "GET" | "LIST") {
            RESPONSE_SIZES
                .with(&resource)
                .observe(self.response_bytes as f64);
        }
    }
}

pub(super) struct Tracked {
    pub(super) body: Body,
    pub(super) running: Running,
}

impl HttpBody for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame
            && let Some(data) = frame.data_ref()
        {
            self.running.response_bytes += data.len() as u64;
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
