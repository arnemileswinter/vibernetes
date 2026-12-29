//! What the server tells scrapers about itself, under the metric names of the upstream
//! API server: [`Endpoint`] answers `/metrics` and `/metrics/slis`, [`Observed`] measures
//! every request around a handler, [`Authorized`] counts decisions around an authorizer,
//! and the functions here are what the admission chain and the registry report through.
//!
//! The store is not etcd and does not pretend to be: its metrics are `vibernetes_store_*`.

mod request;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde_json::Value;
use v8s_api::ident::GroupResource;
use v8s_metrics::{
    Collect, CounterVec, Encoder, Format, GaugeVec, Group, HistogramVec, Kind, Process,
};

pub use self::request::Observed;
use crate::authz::{Attributes, Authorization, Authorizer, Decision};
use crate::gzip::gzip;
use crate::health::HealthChecks;
use crate::registry::Registry;
use crate::serve::{Body, full};
use crate::settle;
use crate::version;

static PANICS: CounterVec<1> = CounterVec::new(
    "v8s_panics_total",
    "Counter of panics caught at a task boundary, by the kind of task that panicked.",
    ["task"],
    4,
    (),
);

/// Counts a panic that was caught where the task of kind `task` ends.
pub fn panicked(task: &str) {
    PANICS.with(&[task]).inc();
}

static RESTARTS: CounterVec<1> = CounterVec::new(
    "v8s_task_restarts_total",
    "Counter of long-lived tasks of the process that ended and were started again or ended the process, by task.",
    ["task"],
    32,
    (),
);

/// Counts the end of the long-lived task `task`.
pub fn restarted(task: &str) {
    RESTARTS.with(&[task]).inc();
}

/// How often the long-lived task `task` ended.
#[must_use]
pub fn restarts(task: &str) -> u64 {
    RESTARTS.with(&[task]).get()
}

static CONNECTIONS_CLOSED: CounterVec<1> = CounterVec::new(
    "vibernetes_apiserver_connections_closed_total",
    "Counter of connections that the server ended because the client was too slow or silent, by reason. With reason unread also of single HTTP/2 answers.",
    ["reason"],
    3,
    (),
);

/// Why the server ended a connection of a slow or silent client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// The TLS handshake did not end in time.
    Handshake,
    /// No request on it was authenticated, and no further one came.
    Unproven,
    /// The client did not take its answer.
    Unread,
}

impl Closed {
    const fn label(self) -> &'static str {
        match self {
            Self::Handshake => "handshake",
            Self::Unproven => "unproven",
            Self::Unread => "unread",
        }
    }
}

/// Counts a connection that the server ends for `reason`.
pub(crate) fn connection_closed(reason: Closed) {
    CONNECTIONS_CLOSED.with(&[reason.label()]).inc();
}

/// How many connections the server ended for `reason`.
#[must_use]
pub fn connections_closed(reason: Closed) -> u64 {
    CONNECTIONS_CLOSED.with(&[reason.label()]).get()
}

static CONTROL_LOOPS_SYNCED: GaugeVec<0> = GaugeVec::new(
    "v8s_control_loops_synced",
    "1 while the controllers and the scheduler of this server run and have read the cluster, else 0.",
    [],
    1,
    (),
);

/// Notes whether the control loops of this server run on the whole cluster state.
pub fn control_loops_synced(synced: bool) {
    CONTROL_LOOPS_SYNCED.get().set(f64::from(u8::from(synced)));
}

static SNAPSHOT_LAST_SUCCESS: GaugeVec<0> = GaugeVec::new(
    "v8s_snapshot_last_success_timestamp_seconds",
    "When this server last saved a scheduled snapshot, in seconds since 1970; 0 before the first.",
    [],
    1,
    (),
);
static SNAPSHOT_FAILURES: CounterVec<0> = CounterVec::new(
    "v8s_snapshot_failures_total",
    "Counter of scheduled snapshots this server could not save.",
    [],
    1,
    (),
);

/// Notes that this server saved a scheduled snapshot at `at`.
pub fn snapshot_saved(at: SystemTime) {
    let seconds = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    SNAPSHOT_LAST_SUCCESS.get().set(seconds.as_secs_f64());
}

/// Counts a scheduled snapshot that this server could not save.
pub fn snapshot_failed() {
    SNAPSHOT_FAILURES.get().inc();
}

static AUDIT_EVENTS: CounterVec<0> = CounterVec::new(
    "apiserver_audit_event_total",
    "Counter of audit events generated and sent to the audit backend.",
    [],
    1,
    (),
);
static AUDIT_ERRORS: CounterVec<1> = CounterVec::new(
    "apiserver_audit_error_total",
    "Counter of audit events that failed to be audited properly. Plugin identifies the plugin affected by the error.",
    ["plugin"],
    2,
    (),
);
static AUDIT_LEVELS: CounterVec<1> = CounterVec::new(
    "apiserver_audit_level_total",
    "Counter of policy levels for audit events (1 per request).",
    ["level"],
    4,
    (),
);

/// Counts an event for the audit log.
pub fn audit_event() {
    AUDIT_EVENTS.get().inc();
}

/// Counts events that did not reach the audit `backend`: `log` or `webhook`.
pub fn audit_events_lost(backend: &str, events: usize) {
    AUDIT_ERRORS.with(&[backend]).add(events as u64);
}

/// Counts a request the audit policy gave `level`.
pub fn audit_level(level: &str) {
    AUDIT_LEVELS.with(&[level]).inc();
}

static AUTHORIZATION_ATTEMPTS: CounterVec<1> = CounterVec::new(
    "authorization_attempts_total",
    "Counter of authorization attempts broken down by result. It can be either 'allowed', 'denied', 'no-opinion', 'conditional' or 'error'.",
    ["result"],
    8,
    (),
);
static AUTHORIZATION_DURATION: HistogramVec<1> = HistogramVec::new(
    "authorization_duration_seconds",
    "Authorization duration in seconds broken out by result.",
    ["result"],
    8,
    &[
        0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
        8.192, 16.384,
    ],
);
const ADMISSION_BUCKETS: &[f64] = &[0.005, 0.025, 0.1, 0.5, 1.0, 2.5];
static ADMISSION_STEP_DURATION: HistogramVec<3> = HistogramVec::new(
    "apiserver_admission_step_admission_duration_seconds",
    "Admission sub-step latency histogram in seconds, broken out for each operation and API resource and step type (validate or admit).",
    ["type", "operation", "rejected"],
    32,
    ADMISSION_BUCKETS,
);
static ADMISSION_CONTROLLER_DURATION: HistogramVec<4> = HistogramVec::new(
    "apiserver_admission_controller_admission_duration_seconds",
    "Admission controller latency histogram in seconds, identified by name and broken out for each operation and API resource and type (validate or admit).",
    ["name", "type", "operation", "rejected"],
    512,
    ADMISSION_BUCKETS,
);
static WEBHOOK_DURATION: HistogramVec<4> = HistogramVec::new(
    "apiserver_admission_webhook_admission_duration_seconds",
    "Admission webhook latency histogram in seconds, identified by name and broken out for each operation and API resource and type (validate or admit).",
    ["name", "type", "operation", "rejected"],
    512,
    &[0.005, 0.025, 0.1, 0.5, 1.0, 2.5, 10.0, 25.0],
);
static WEBHOOK_REQUESTS: CounterVec<5> = CounterVec::new(
    "apiserver_admission_webhook_request_total",
    "Admission webhook request total, identified by name and broken out for each admission type (validating or admit) and operation. Additional labels specify whether the request was rejected or not and an HTTP status code. Codes greater than 600 are truncated to 600, to keep the metrics cardinality bounded.",
    ["name", "type", "operation", "code", "rejected"],
    512,
    (),
);
static WEBHOOK_REJECTIONS: CounterVec<5> = CounterVec::new(
    "apiserver_admission_webhook_rejection_total",
    "Total number of admission webhook rejections, identified by name and broken out for each admission type (validating or admit) and operation. Additional labels specify an error type (calling_webhook_error or apiserver_internal_error if an error occurred; no_error otherwise) and optionally a non-zero rejection code if the webhook rejects the request with an HTTP status code (honored by the apiserver when the code is greater or equal to 400). Codes greater than 600 are truncated to 600, to keep the metrics cardinality bounded.",
    ["name", "type", "operation", "error_type", "rejection_code"],
    512,
    (),
);
static WEBHOOK_FAIL_OPEN: CounterVec<2> = CounterVec::new(
    "apiserver_admission_webhook_fail_open_total",
    "Total number of admission webhook calls that failed open, identified by name and broken out for each admission type (validating or admit).",
    ["name", "type"],
    256,
    (),
);
static STORE_COMMIT_DURATION: HistogramVec<1> = HistogramVec::new(
    "vibernetes_store_commit_duration_seconds",
    "Time from handing a transaction to the store until it is durable and visible, by outcome.",
    ["result"],
    2,
    &[
        0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
        8.192,
    ],
);
pub(crate) static CLUSTER_IP_REPAIR_ERRORS: CounterVec<1> = CounterVec::new(
    "apiserver_clusterip_repair_ip_errors_total",
    "Number of errors detected on clusterips by the repair loop broken down by type of error: leak, repair, full, outOfRange, duplicate, unknown, invalid",
    ["type"],
    8,
    (),
);
pub(crate) static CLUSTER_IP_REPAIR_FAILURES: CounterVec<0> = CounterVec::new(
    "apiserver_clusterip_repair_reconcile_errors_total",
    "Number of reconciliation failures on the clusterip repair reconcile loop",
    [],
    1,
    (),
);
pub(crate) static NODE_PORT_REPAIR_ERRORS: CounterVec<1> = CounterVec::new(
    "apiserver_nodeport_repair_port_errors_total",
    "Number of errors detected on ports by the repair loop broken down by type of error: leak, repair, full, outOfRange, duplicate, unknown",
    ["type"],
    8,
    (),
);
pub(crate) static NODE_PORT_REPAIR_FAILURES: CounterVec<0> = CounterVec::new(
    "apiserver_nodeport_repair_reconcile_errors_total",
    "Number of reconciliation failures on the nodeport repair reconcile loop",
    [],
    1,
    (),
);
static HEALTHCHECKS: CounterVec<3> = CounterVec::new(
    "kubernetes_healthchecks_total",
    "This metric records the results of all healthcheck.",
    ["name", "type", "status"],
    384,
    (),
);

static FAMILIES: Group = Group(&[
    &AUDIT_EVENTS,
    &AUDIT_ERRORS,
    &AUDIT_LEVELS,
    &crate::flowcontrol::METRICS,
    &crate::authn::LEGACY_TOKEN_METRICS,
    &crate::authn::PROJECTED_TOKEN_METRICS,
    &request::REQUEST_TOTAL,
    &request::REQUEST_DURATION,
    &request::REQUEST_SLI_DURATION,
    &request::RESPONSE_SIZES,
    &request::LONGRUNNING,
    &request::INFLIGHT,
    &request::TERMINATIONS,
    &request::CLIENT_CERTIFICATE_EXPIRATION,
    &request::AUTHENTICATION_ATTEMPTS,
    &AUTHORIZATION_ATTEMPTS,
    &PANICS,
    &RESTARTS,
    &CONNECTIONS_CLOSED,
    &CONTROL_LOOPS_SYNCED,
    &SNAPSHOT_LAST_SUCCESS,
    &SNAPSHOT_FAILURES,
    &AUTHORIZATION_DURATION,
    &ADMISSION_STEP_DURATION,
    &ADMISSION_CONTROLLER_DURATION,
    &WEBHOOK_DURATION,
    &WEBHOOK_REQUESTS,
    &WEBHOOK_REJECTIONS,
    &WEBHOOK_FAIL_OPEN,
    &STORE_COMMIT_DURATION,
    &CLUSTER_IP_REPAIR_ERRORS,
    &CLUSTER_IP_REPAIR_FAILURES,
    &NODE_PORT_REPAIR_ERRORS,
    &NODE_PORT_REPAIR_FAILURES,
    &crate::resource_metrics::SCRAPES,
]);

/// Which half of admission ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Admit,
    Validate,
}

impl Step {
    fn label(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Validate => "validate",
        }
    }

    fn label_of_webhook(self) -> &'static str {
        match self {
            Self::Admit => "admit",
            Self::Validate => "validating",
        }
    }
}

fn flag(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// One admission plugin ran. `operation` is `CREATE`, `UPDATE`, `DELETE` or `CONNECT`.
pub(crate) fn admission_controller(
    name: &str,
    step: Step,
    operation: &str,
    rejected: bool,
    took: Duration,
) {
    ADMISSION_CONTROLLER_DURATION
        .with(&[name, step.label(), operation, flag(rejected)])
        .observe(took.as_secs_f64());
}

/// All plugins of one step ran.
pub(crate) fn admission_step(step: Step, operation: &str, rejected: bool, took: Duration) {
    ADMISSION_STEP_DURATION
        .with(&[step.label(), operation, flag(rejected)])
        .observe(took.as_secs_f64());
}

/// One admission webhook was called; `code` is the HTTP status of its verdict, or 503 when
/// it gave none.
pub(crate) fn admission_webhook(
    name: &str,
    step: Step,
    operation: &str,
    rejected: bool,
    code: u16,
    took: Duration,
) {
    let labels = [name, step.label_of_webhook(), operation, flag(rejected)];
    WEBHOOK_DURATION.with(&labels).observe(took.as_secs_f64());
    let code = code.min(600).to_string();
    WEBHOOK_REQUESTS
        .with(&[
            name,
            step.label_of_webhook(),
            operation,
            &code,
            flag(rejected),
        ])
        .inc();
}

/// Why a webhook's answer counted as a rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookRejection {
    /// The webhook said no.
    NoError,
    CallingWebhookError,
    ApiserverInternalError,
}

/// A webhook rejected a request; `code` is the status it rejected with, or 0.
pub(crate) fn admission_webhook_rejection(
    name: &str,
    step: Step,
    operation: &str,
    why: WebhookRejection,
    code: u16,
) {
    let why = match why {
        WebhookRejection::NoError => "no_error",
        WebhookRejection::CallingWebhookError => "calling_webhook_error",
        WebhookRejection::ApiserverInternalError => "apiserver_internal_error",
    };
    let code = code.min(600).to_string();
    WEBHOOK_REJECTIONS
        .with(&[name, step.label_of_webhook(), operation, why, &code])
        .inc();
}

/// A webhook failed and its failure policy let the request through.
pub(crate) fn admission_webhook_fail_open(name: &str, step: Step) {
    WEBHOOK_FAIL_OPEN
        .with(&[name, step.label_of_webhook()])
        .inc();
}

/// Measures a store commit.
pub async fn commit<T, E>(commit: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    let started = Instant::now();
    let result = commit.await;
    let outcome = if result.is_ok() { "ok" } else { "error" };
    STORE_COMMIT_DURATION
        .with(&[outcome])
        .observe(started.elapsed().as_secs_f64());
    result
}

/// Counts and times the decisions of the authorizer it wraps.
pub struct Authorized<A>(pub A);

impl<A: Authorizer> Authorizer for Authorized<A> {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let started = Instant::now();
        let authorization = self.0.authorize(attributes);
        if settle::is_open() {
            return authorization;
        }
        let result = match authorization.decision {
            Decision::Allow => "allowed",
            Decision::Deny => "denied",
            Decision::NoOpinion => "no-opinion",
        };
        AUTHORIZATION_ATTEMPTS.with(&[result]).inc();
        AUTHORIZATION_DURATION
            .with(&[result])
            .observe(started.elapsed().as_secs_f64());
        authorization
    }
}

/// The metrics endpoints of the server.
pub struct Endpoint {
    registry: Registry,
    database: Option<PathBuf>,
    collectors: Vec<Box<dyn Collect + Send>>,
}

impl Endpoint {
    /// `database` is the store's file, whose size is reported.
    #[must_use]
    pub fn new(registry: Registry, database: Option<PathBuf>) -> Self {
        Self {
            registry,
            database,
            collectors: Vec::new(),
        }
    }

    /// Exposes what another component of the process collects.
    pub fn add(&mut self, collector: impl Collect + Send + 'static) {
        self.collectors.push(Box::new(collector));
    }

    /// Answers a GET for `path`; `None` when it is not a metrics path. The caller has
    /// authorized the request.
    #[must_use]
    pub fn respond(
        &self,
        path: &str,
        headers: &HeaderMap,
        health: &HealthChecks,
    ) -> Option<Response<Body>> {
        let accept = headers.get(ACCEPT).and_then(|accept| accept.to_str().ok());
        let out = self.document(path, Format::negotiate(accept), health)?;
        let content_type = out.format().content_type();
        let text = out.finish();
        let gzipped = headers
            .get(ACCEPT_ENCODING)
            .and_then(|accepted| accepted.to_str().ok())
            .is_some_and(|accepted| {
                accepted
                    .split(',')
                    .any(|coding| coding.trim().starts_with("gzip"))
            });
        let mut response = Response::new(full(if gzipped {
            gzip(text.as_bytes())
        } else {
            text.into_bytes()
        }));
        *response.status_mut() = StatusCode::OK;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        if gzipped {
            response
                .headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        }
        Some(response)
    }

    /// The document of `path` as plain text; `None` when it is not a metrics path.
    #[must_use]
    pub fn text(&self, path: &str, health: &HealthChecks) -> Option<String> {
        Some(self.document(path, Format::Text, health)?.finish())
    }

    fn document(&self, path: &str, format: Format, health: &HealthChecks) -> Option<Encoder> {
        let mut out = Encoder::new(format);
        match path {
            "/metrics" => {
                out.collect(&FAMILIES);
                self.storage(&mut out);
                crate::deprecation::collect(self.registry.catalog(), &mut out);
                build_info(&mut out);
                out.collect(&Process);
                for collector in &self.collectors {
                    out.collect(&**collector);
                }
            }
            "/metrics/slis" => slis(health, &mut out),
            _ => return None,
        }
        Some(out)
    }

    #[expect(clippy::cast_precision_loss, reason = "the formats carry floats")]
    fn storage(&self, out: &mut Encoder) {
        // The versions of a resource share its stored objects.
        let mut counts: BTreeMap<GroupResource, u64> = BTreeMap::new();
        for info in self.registry.catalog().iter() {
            counts
                .entry(info.group_resource())
                .or_insert_with(|| self.registry.object_count(&info));
        }
        out.family(
            "apiserver_resource_objects",
            "Number of stored objects at the time of last check split by kind.",
            Kind::Gauge,
        );
        for (resource, count) in &counts {
            let labels = [
                ("group", &*resource.group),
                ("resource", &*resource.resource),
            ];
            out.sample(&labels, *count as f64);
        }
        let stats = self.registry.store_stats();
        let gauges: [(&str, &str, f64); 5] = [
            (
                "vibernetes_store_revision",
                "Revision of the last committed transaction.",
                stats.revision as f64,
            ),
            (
                "vibernetes_store_keys",
                "Keys the store holds.",
                stats.keys as f64,
            ),
            (
                "vibernetes_store_watchers",
                "Watches open on the store.",
                stats.watchers as f64,
            ),
            (
                "vibernetes_store_ring_events",
                "Events held for watches that start in the past.",
                stats.ring_events as f64,
            ),
            (
                "vibernetes_store_ring_bytes",
                "Bytes of the events held for watches that start in the past.",
                stats.ring_bytes as f64,
            ),
        ];
        for (name, help, value) in gauges {
            out.family(name, help, Kind::Gauge);
            out.sample(&[], value);
        }
        let size = self
            .database
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok());
        if let Some(size) = size {
            out.family(
                "vibernetes_store_db_size_bytes",
                "Size of the store's file on disk.",
                Kind::Gauge,
            );
            out.sample(&[], size.len() as f64);
        }
    }
}

fn build_info(out: &mut Encoder) {
    let document: Value = serde_json::from_str(&version::document()).unwrap_or_default();
    let field = |name: &str| document[name].as_str().unwrap_or_default();
    out.family(
        "kubernetes_build_info",
        "A metric with a constant '1' value labeled by major, minor, git version, git commit, git tree state, build date, Go version, and compiler from which Kubernetes was built, and platform on which it is running.",
        Kind::Gauge,
    );
    out.sample(
        &[
            ("major", field("major")),
            ("minor", field("minor")),
            ("git_version", field("gitVersion")),
            ("git_commit", field("gitCommit")),
            ("git_tree_state", field("gitTreeState")),
            ("build_date", field("buildDate")),
            ("go_version", field("goVersion")),
            ("compiler", field("compiler")),
            ("platform", field("platform")),
        ],
        1.0,
    );
}

fn slis(health: &HealthChecks, out: &mut Encoder) {
    let results = health.results();
    out.family(
        "kubernetes_healthcheck",
        "This metric records the result of a single healthcheck.",
        Kind::Gauge,
    );
    for (name, endpoint, healthy) in results {
        out.sample(
            &[("name", name), ("type", endpoint)],
            f64::from(u8::from(healthy)),
        );
        let status = if healthy { "success" } else { "error" };
        HEALTHCHECKS.with(&[name, endpoint, status]).inc();
    }
    out.collect(&HEALTHCHECKS);
}
