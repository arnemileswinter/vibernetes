use std::time::{Duration, Instant};

use http::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, Uri};
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use v8s_metrics::{Sample, duplicates, missing, parse};
use v8s_store::{Config, Memory, Store};

use super::request::{Labels, Running, Tracked};
use super::*;
use crate::authn::UserInfo;
use crate::request_info::RequestInfo;

async fn registry() -> Registry {
    let store = Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    registry
}

/// Method, URI, content type, the labels expected and the dry-run label.
type Case = (
    Method,
    &'static str,
    Option<&'static str>,
    [&'static str; 7],
    &'static str,
);

fn labels(
    registry: &Registry,
    method: &Method,
    uri: &str,
    content_type: Option<&'static str>,
) -> Labels {
    let mut headers = HeaderMap::new();
    if let Some(content_type) = content_type {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    Labels::of(registry, method, &uri.parse::<Uri>().unwrap(), &headers)
}

async fn text(endpoint: &Endpoint, path: &str, headers: &HeaderMap) -> String {
    let response = endpoint
        .respond(path, headers, &HealthChecks::default())
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn requests_are_labelled_as_upstream_labels_them() {
    let registry = registry().await;
    let table: [Case; 12] = [
        (
            Method::GET,
            "/api/v1/namespaces/default/pods",
            None,
            ["LIST", "", "v1", "pods", "", "namespace", "apiserver"],
            "",
        ),
        (
            Method::GET,
            "/api/v1/pods",
            None,
            ["LIST", "", "v1", "pods", "", "cluster", "apiserver"],
            "",
        ),
        (
            Method::GET,
            "/api/v1/pods?watch=true",
            None,
            ["WATCH", "", "v1", "pods", "", "cluster", "apiserver"],
            "",
        ),
        (
            Method::GET,
            "/api/v1/namespaces/default/pods/a",
            None,
            ["GET", "", "v1", "pods", "", "resource", "apiserver"],
            "",
        ),
        (
            Method::POST,
            "/apis/apps/v1/namespaces/default/deployments?dryRun=All",
            None,
            [
                "POST",
                "apps",
                "v1",
                "deployments",
                "",
                "resource",
                "apiserver",
            ],
            "All",
        ),
        (
            Method::PUT,
            "/apis/apps/v1/namespaces/default/deployments/a/status?dryRun=Some",
            None,
            [
                "PUT",
                "apps",
                "v1",
                "deployments",
                "status",
                "resource",
                "apiserver",
            ],
            "invalid",
        ),
        (
            Method::PATCH,
            "/api/v1/namespaces/default/configmaps/a",
            Some("application/apply-patch+yaml"),
            ["APPLY", "", "v1", "configmaps", "", "resource", "apiserver"],
            "",
        ),
        (
            Method::PATCH,
            "/api/v1/namespaces/default/configmaps/a",
            Some("application/merge-patch+json"),
            ["PATCH", "", "v1", "configmaps", "", "resource", "apiserver"],
            "",
        ),
        (
            Method::DELETE,
            "/api/v1/namespaces/default/configmaps",
            None,
            [
                "DELETE",
                "",
                "v1",
                "configmaps",
                "",
                "namespace",
                "apiserver",
            ],
            "",
        ),
        (
            Method::GET,
            "/api/v1/namespaces/default/pods/a/log",
            None,
            ["CONNECT", "", "v1", "pods", "log", "resource", "apiserver"],
            "",
        ),
        (
            Method::GET,
            "/apis/made.up/v1/namespaces/default/things/a/sub",
            None,
            ["GET", "", "", "", "", "resource", "apiserver"],
            "",
        ),
        (
            Method::GET,
            "/healthz",
            None,
            ["GET", "", "", "", "", "", "apiserver"],
            "",
        ),
    ];
    for (method, uri, content_type, expected, dry_run) in table {
        let labels = labels(&registry, &method, uri, content_type);
        assert_eq!(labels.resource(), expected, "{uri}");
        assert_eq!(labels.dry_run, dry_run, "{uri}");
    }
}

fn value(samples: &[Sample<'_>], name: &str, labels: &[(&str, &str)]) -> Option<f64> {
    samples
        .iter()
        .find(|sample| {
            sample.name == name
                && labels
                    .iter()
                    .all(|(label, value)| sample.label(label) == Some(*value))
        })
        .map(|sample| sample.value)
}

#[tokio::test]
async fn a_request_counts_when_its_response_ends() {
    let registry = registry().await;
    let endpoint = Endpoint::new(registry.clone(), None);
    let pods = [
        ("verb", "LIST"),
        ("resource", "pods"),
        ("scope", "namespace"),
    ];

    let list = labels(
        &registry,
        &Method::GET,
        "/api/v1/namespaces/default/pods",
        None,
    );
    let mut running = Running::enter(list, Instant::now());
    running.code = 200;
    let body = BoxBody::new(Tracked {
        body: full("0123456789"),
        running,
    });
    let document = text(&endpoint, "/metrics", &HeaderMap::new()).await;
    let samples: Vec<Sample<'_>> = parse(&document).map(Result::unwrap).collect();
    assert_eq!(
        value(
            &samples,
            "apiserver_current_inflight_requests",
            &[("request_kind", "readOnly")]
        ),
        Some(1.0)
    );
    assert_eq!(value(&samples, "apiserver_request_total", &pods), None);

    assert_eq!(body.collect().await.unwrap().to_bytes().len(), 10);
    let watch = labels(&registry, &Method::GET, "/api/v1/pods?watch=1", None);
    let watching = Running::enter(watch, Instant::now());
    let mut rejected = Running::enter(
        labels(
            &registry,
            &Method::POST,
            "/api/v1/namespaces/default/pods",
            None,
        ),
        Instant::now(),
    );
    rejected.code = 429;
    drop(rejected);
    let mut unauthenticated = Running::enter(
        labels(&registry, &Method::GET, "/version", None),
        Instant::now(),
    );
    unauthenticated.code = 401;
    drop(unauthenticated);
    drop(Running::enter(
        labels(&registry, &Method::GET, "/abandoned", None),
        Instant::now(),
    ));

    let document = text(&endpoint, "/metrics", &HeaderMap::new()).await;
    let samples: Vec<Sample<'_>> = parse(&document).map(Result::unwrap).collect();
    let get = |name: &str, labels: &[(&str, &str)]| value(&samples, name, labels);
    assert_eq!(
        get(
            "apiserver_current_inflight_requests",
            &[("request_kind", "readOnly")]
        ),
        Some(0.0)
    );
    assert_eq!(
        get(
            "apiserver_current_inflight_requests",
            &[("request_kind", "mutating")]
        ),
        Some(0.0)
    );
    assert_eq!(
        get(
            "apiserver_request_total",
            &[("code", "200"), pods[0], pods[1], pods[2]]
        ),
        Some(1.0)
    );
    assert_eq!(
        get(
            "apiserver_request_total",
            &[("code", "429"), ("verb", "POST")]
        ),
        Some(1.0)
    );
    assert_eq!(
        get("apiserver_request_terminations_total", &[("code", "429")]),
        Some(1.0)
    );
    assert_eq!(
        get("apiserver_request_duration_seconds_count", &pods),
        Some(1.0)
    );
    assert_eq!(
        get(
            "apiserver_request_sli_duration_seconds_bucket",
            &[pods[0], pods[1], ("le", "60")]
        ),
        Some(1.0)
    );
    assert_eq!(get("apiserver_response_sizes_sum", &pods), Some(10.0));
    assert_eq!(
        get(
            "apiserver_response_sizes_bucket",
            &[pods[0], pods[1], ("le", "1000")]
        ),
        Some(1.0)
    );
    assert_eq!(
        get(
            "apiserver_longrunning_requests",
            &[("verb", "WATCH"), ("resource", "pods")]
        ),
        Some(1.0)
    );
    assert_eq!(get("apiserver_request_total", &[("verb", "WATCH")]), None);
    assert_eq!(
        get("authentication_attempts", &[("result", "failure")]),
        Some(1.0)
    );
    assert_eq!(
        get("authentication_attempts", &[("result", "success")]),
        Some(2.0)
    );
    assert_eq!(get("apiserver_request_total", &[("code", "0")]), None);
    drop(watching);
}

struct Fixed(Decision);

impl Authorizer for Fixed {
    fn authorize(&self, _: &Attributes<'_>) -> Authorization {
        Authorization {
            decision: self.0,
            reason: String::new(),
            error: String::new(),
        }
    }
}

#[tokio::test]
async fn every_family_the_dashboards_query_is_exposed_with_upstream_labels() {
    let registry = registry().await;
    let mut endpoint = Endpoint::new(registry.clone(), None);
    endpoint.add(|out: &mut Encoder| {
        out.family("added_total", "Added.", Kind::Counter);
        out.sample(&[], 7.0);
    });

    for (method, uri, code) in [
        (Method::GET, "/api/v1/namespaces/default/pods", 200),
        (Method::GET, "/api/v1/pods?watch=1", 200),
        (Method::POST, "/api/v1/namespaces/default/pods", 504),
    ] {
        let mut running = Running::enter(labels(&registry, &method, uri, None), Instant::now());
        running.code = code;
    }
    request::CLIENT_CERTIFICATE_EXPIRATION.get().observe(3600.0);
    let user = UserInfo::default();
    let info = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
    for decision in [Decision::Allow, Decision::Deny, Decision::NoOpinion] {
        assert_eq!(
            Authorized(Fixed(decision))
                .authorize(&Attributes::new(&user, &info))
                .decision,
            decision
        );
    }
    let took = Duration::from_millis(3);
    admission_controller("LimitRanger", Step::Admit, "CREATE", false, took);
    admission_step(Step::Validate, "UPDATE", true, took);
    admission_webhook(
        "hook.example.com",
        Step::Validate,
        "CREATE",
        true,
        700,
        took,
    );
    admission_webhook_rejection(
        "hook.example.com",
        Step::Validate,
        "CREATE",
        WebhookRejection::NoError,
        403,
    );
    admission_webhook_fail_open("hook.example.com", Step::Admit);
    assert_eq!(commit(async { Ok::<_, ()>(1) }).await, Ok(1));
    assert_eq!(commit(async { Err::<(), _>(2) }).await, Err(2));

    let document = text(&endpoint, "/metrics", &HeaderMap::new()).await;
    assert_eq!(
        missing(&document, include_str!("mixin.txt")),
        Vec::<String>::new()
    );
    let samples: Vec<Sample<'_>> = parse(&document).map(Result::unwrap).collect();
    let get = |name: &str, labels: &[(&str, &str)]| value(&samples, name, labels);
    assert_eq!(get("added_total", &[]), Some(7.0));
    assert_eq!(
        get(
            "apiserver_admission_webhook_request_total",
            &[("code", "600"), ("rejected", "true")]
        ),
        Some(1.0)
    );
    assert_eq!(
        get("authorization_attempts_total", &[("result", "no-opinion")]),
        Some(1.0)
    );
    assert_eq!(
        get(
            "vibernetes_store_commit_duration_seconds_count",
            &[("result", "error")]
        ),
        Some(1.0)
    );
    assert!(
        get(
            "apiserver_resource_objects",
            &[
                ("group", "rbac.authorization.k8s.io"),
                ("resource", "clusterroles")
            ]
        )
        .is_some_and(|count| count > 10.0)
    );
    assert!(get("vibernetes_store_revision", &[]).is_some_and(|revision| revision > 1.0));
    assert!(get("vibernetes_store_keys", &[]).is_some_and(|keys| keys > 10.0));
    assert_eq!(
        get(
            "kubernetes_build_info",
            &[("major", "1"), ("git_version", version::KUBERNETES_VERSION)]
        ),
        Some(1.0)
    );
    assert!(
        samples
            .iter()
            .all(|sample| !sample.name.starts_with("etcd_"))
    );
}

#[tokio::test]
async fn formats_and_compression_are_negotiated() {
    let endpoint = Endpoint::new(registry().await, None);
    let plain = endpoint
        .respond("/metrics", &HeaderMap::new(), &HealthChecks::default())
        .unwrap();
    assert_eq!(
        plain.headers()[CONTENT_TYPE],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert!(plain.headers().get(CONTENT_ENCODING).is_none());

    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "application/openmetrics-text;version=1.0.0;q=0.5,text/plain;q=0.3",
        ),
    );
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let response = endpoint
        .respond("/metrics", &headers, &HealthChecks::default())
        .unwrap();
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "application/openmetrics-text; version=1.0.0; charset=utf-8"
    );
    assert_eq!(response.headers()[CONTENT_ENCODING], "gzip");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..2], [0x1f, 0x8b]);

    headers.remove(ACCEPT_ENCODING);
    assert!(
        text(&endpoint, "/metrics", &headers)
            .await
            .ends_with("# EOF\n")
    );
    assert!(
        endpoint
            .respond("/metrics/other", &headers, &HealthChecks::default())
            .is_none()
    );
}

#[tokio::test]
async fn health_checks_are_reported_as_indicators() {
    let endpoint = Endpoint::new(registry().await, None);
    let mut health = HealthChecks::default();
    health.add("store", &[crate::health::Endpoint::Readyz], || {
        Err("closed".to_owned())
    });
    for _ in 0..2 {
        endpoint
            .respond("/metrics/slis", &HeaderMap::new(), &health)
            .unwrap();
    }
    let response = endpoint
        .respond("/metrics/slis", &HeaderMap::new(), &health)
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let document = String::from_utf8(body.to_vec()).unwrap();
    let samples: Vec<Sample<'_>> = parse(&document).map(Result::unwrap).collect();
    let get = |name: &str, labels: &[(&str, &str)]| value(&samples, name, labels);
    assert_eq!(
        get(
            "kubernetes_healthcheck",
            &[("name", "ping"), ("type", "livez")]
        ),
        Some(1.0)
    );
    assert_eq!(
        get(
            "kubernetes_healthcheck",
            &[("name", "store"), ("type", "readyz")]
        ),
        Some(0.0)
    );
    assert_eq!(
        get(
            "kubernetes_healthchecks_total",
            &[("name", "store"), ("type", "readyz"), ("status", "error")]
        ),
        Some(3.0)
    );
    assert_eq!(
        get(
            "kubernetes_healthchecks_total",
            &[("name", "ping"), ("type", "healthz"), ("status", "success")]
        ),
        Some(3.0)
    );
    assert_eq!(
        missing(
            &document,
            "kubernetes_healthcheck name,type\nkubernetes_healthchecks_total name,type,status"
        ),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn the_repair_of_service_claims_is_reported_as_upstream_reports_it() {
    CLUSTER_IP_REPAIR_ERRORS.with(&["repair"]);
    NODE_PORT_REPAIR_ERRORS.with(&["repair"]);
    let endpoint = Endpoint::new(registry().await, None);
    let document = text(&endpoint, "/metrics", &HeaderMap::new()).await;
    assert_eq!(
        missing(
            &document,
            "apiserver_clusterip_repair_ip_errors_total type\n\
             apiserver_clusterip_repair_reconcile_errors_total\n\
             apiserver_nodeport_repair_port_errors_total type\n\
             apiserver_nodeport_repair_reconcile_errors_total"
        ),
        Vec::<String>::new()
    );
}

/// The registry serves resources in several versions, which are one series each.
#[tokio::test]
async fn no_series_and_no_family_is_exposed_twice() {
    let endpoint = Endpoint::new(registry().await, None);
    for accept in ["text/plain", "application/openmetrics-text"] {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        for path in ["/metrics", "/metrics/slis"] {
            let text = text(&endpoint, path, &headers).await;
            assert!(text.contains("horizontalpodautoscalers") || path != "/metrics");
            assert_eq!(duplicates(&text), [""; 0], "{path} as {accept}");
        }
    }
}
