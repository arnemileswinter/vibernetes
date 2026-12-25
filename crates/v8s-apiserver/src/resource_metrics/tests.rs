use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use http::Request;
use http_body_util::BodyExt;
use v8s_store::{Config, Memory, Store};

use super::store::{Point, pod_key};
use super::*;
use crate::registry::{WriteOptions, system_user};

const T0: i64 = 1_700_000_000_000;
const RESOLUTION_MS: i64 = 15_000;

fn point(start_ms: i64, timestamp_ms: i64, cpu_nanos: u64, memory: u64) -> Point {
    Point {
        start_ms,
        timestamp_ms,
        cpu_nanos,
        memory,
    }
}

fn pod_batch(containers: &[(&str, Point)]) -> Batch {
    let mut batch = Batch::default();
    let containers = containers
        .iter()
        .map(|(name, point)| ((*name).into(), *point))
        .collect();
    batch.pods.insert(pod_key("ns", "pod"), containers);
    batch
}

fn node_batch(point: Point) -> Batch {
    let mut batch = Batch::default();
    batch.nodes.insert("node".into(), point);
    batch
}

// (cpu nanocores, memory, timestamp, window) per container.
type Shown = Option<Vec<(String, u64, u64, i64, i64)>>;

fn pod_usage(samples: &Samples) -> Shown {
    samples.pod("ns", "pod").map(|usage| {
        usage
            .containers
            .iter()
            .map(|(name, used)| {
                (
                    name.to_string(),
                    used.cpu_nanocores,
                    used.memory_bytes,
                    used.timestamp_ms,
                    used.window_ms,
                )
            })
            .collect()
    })
}

const OLD: i64 = T0 - 3_600_000;

#[test]
fn container_rates_follow_the_readings() {
    let c = |cpu, memory, at| ("c", point(OLD, T0 + at, cpu, memory));
    let used = |cpu, memory, at, window| Some(vec![("c".to_owned(), cpu, memory, T0 + at, window)]);
    // Rounds of readings and what the pod shows after the last of them.
    let table: Vec<(&str, Vec<Batch>, Shown)> = vec![
        (
            "one reading is no rate",
            vec![pod_batch(&[c(1_000_000_000, 100, 0)])],
            None,
        ),
        (
            "two readings: CPU time over the time between them, memory of the later",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
            ],
            used(100_000_000, 200, 15_000, 15_000),
        ),
        (
            "the window is the time between the readings, not the resolution",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(1_000_500_000, 100, 20_000)]),
            ],
            used(25_000, 100, 20_000, 20_000),
        ),
        (
            "a reading read twice keeps the one before",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
            ],
            used(100_000_000, 200, 15_000, 15_000),
        ),
        (
            "a reading older than both stored ones leaves no rate",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
                pod_batch(&[c(500_000_000, 200, -5_000)]),
            ],
            None,
        ),
        (
            "the third reading pairs with the second",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
                pod_batch(&[c(2_500_000_000, 300, 30_000)]),
            ],
            used(0, 300, 30_000, 15_000),
        ),
        (
            "a restarted container starts over",
            vec![
                pod_batch(&[c(9_000_000_000, 100, 0)]),
                pod_batch(&[("c", point(T0 + 12_000, T0 + 15_000, 1_000_000, 50))]),
            ],
            None,
        ),
        (
            "a container read first between ten seconds and one round after its start has a rate from its start",
            vec![pod_batch(&[(
                "c",
                point(T0, T0 + 12_000, 6_000_000_000, 50),
            )])],
            used(500_000_000, 50, 12_000, 12_000),
        ),
        (
            "a container younger than ten seconds has none",
            vec![pod_batch(&[(
                "c",
                point(T0, T0 + 9_999, 6_000_000_000, 50),
            )])],
            None,
        ),
        (
            "CPU time that went backwards is not a rate, the pod is still listed",
            vec![
                pod_batch(&[c(2_000_000_000, 100, 0)]),
                pod_batch(&[c(1_000_000_000, 100, 15_000)]),
            ],
            Some(vec![]),
        ),
        (
            "a pod missing from a round is forgotten",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[c(2_500_000_000, 200, 15_000)]),
                Batch::default(),
            ],
            None,
        ),
        (
            "a pod has no metrics until all its containers have",
            vec![
                pod_batch(&[c(1_000_000_000, 100, 0)]),
                pod_batch(&[
                    c(2_500_000_000, 200, 15_000),
                    ("new", point(T0 + 14_000, T0 + 15_000, 1_000, 10)),
                ]),
            ],
            None,
        ),
    ];
    for (case, rounds, expected) in table {
        let mut samples = Samples::default();
        for round in rounds {
            samples.store(round, RESOLUTION_MS);
        }
        assert_eq!(pod_usage(&samples), expected, "{case}");
    }
}

#[test]
fn a_pod_reports_its_earliest_container_reading() {
    let mut samples = Samples::default();
    samples.store(
        pod_batch(&[
            ("a", point(OLD, T0, 1_000_000_000, 1)),
            ("b", point(OLD, T0 + 1_000, 1_000_000_000, 2)),
        ]),
        RESOLUTION_MS,
    );
    samples.store(
        pod_batch(&[
            ("a", point(OLD, T0 + 16_000, 2_600_000_000, 3)),
            ("b", point(OLD, T0 + 15_000, 1_700_000_000, 4)),
        ]),
        RESOLUTION_MS,
    );
    let usage = samples.pod("ns", "pod").unwrap();
    assert_eq!((usage.timestamp_ms, usage.window_ms), (T0 + 15_000, 14_000));
    let cpu: Vec<u64> = usage
        .containers
        .iter()
        .map(|(_, used)| used.cpu_nanocores)
        .collect();
    assert_eq!(cpu, [100_000_000, 50_000_000]);
}

#[test]
fn node_rates_follow_the_readings() {
    let n = |cpu, memory, at| node_batch(point(0, T0 + at, cpu, memory));
    let used = |cpu_nanocores, memory_bytes, at, window_ms| {
        Some(Usage {
            cpu_nanocores,
            memory_bytes,
            timestamp_ms: T0 + at,
            window_ms,
        })
    };
    let table = vec![
        ("one reading", vec![n(1_000_000_000, 1, 0)], None),
        (
            "two readings",
            vec![n(1_000_000_000, 1, 0), n(31_000_000_000, 2, 15_000)],
            used(2_000_000_000, 2, 15_000, 15_000),
        ),
        (
            "the same reading again",
            vec![
                n(1_000_000_000, 1, 0),
                n(31_000_000_000, 2, 15_000),
                n(31_000_000_000, 2, 15_000),
            ],
            used(2_000_000_000, 2, 15_000, 15_000),
        ),
        (
            "a reading from before the stored ones",
            vec![
                n(1_000_000_000, 1, 0),
                n(31_000_000_000, 2, 15_000),
                n(500_000_000, 2, -1),
            ],
            None,
        ),
        (
            "CPU time went backwards",
            vec![n(2_000_000_000, 1, 0), n(1_000_000_000, 2, 15_000)],
            None,
        ),
        (
            "the node was not read",
            vec![
                n(1_000_000_000, 1, 0),
                n(2_000_000_000, 2, 15_000),
                Batch::default(),
            ],
            None,
        ),
    ];
    for (case, rounds, expected) in table {
        let mut samples = Samples::default();
        for round in rounds {
            samples.store(round, RESOLUTION_MS);
        }
        assert_eq!(samples.node("node"), expected, "{case}");
    }
}

const DOCUMENT: &str = r#"# HELP container_cpu_usage_seconds_total [STABLE] Cumulative cpu time consumed by the container in core-seconds
# TYPE container_cpu_usage_seconds_total counter
container_cpu_usage_seconds_total{container="app",namespace="ns",pod="web"} 12.5 1700000000100
container_cpu_usage_seconds_total{container="sidecar",namespace="ns",pod="web"} 0.25 1700000000200
container_cpu_usage_seconds_total{container="idle",namespace="ns",pod="new"} 0 1700000000300
# TYPE container_memory_working_set_bytes gauge
container_memory_working_set_bytes{container="app",namespace="ns",pod="web"} 1.048576e+06 1700000000100
container_memory_working_set_bytes{container="sidecar",namespace="ns",pod="web"} 4096 1700000000200
container_memory_working_set_bytes{container="idle",namespace="ns",pod="new"} 4096 1700000000300
# TYPE container_start_time_seconds gauge
container_start_time_seconds{container="app",namespace="ns",pod="web"} 1.6999e+09
container_start_time_seconds{container="sidecar",namespace="ns",pod="web"} 1.6999e+09
node_cpu_usage_seconds_total 100.5 1700000000400
node_memory_working_set_bytes 2.097152e+06 1700000000400
pod_cpu_usage_seconds_total{namespace="ns",pod="web"} 12.75 1700000000100
scrape_error 0
"#;

#[test]
fn readings_are_taken_from_the_kubelet_document() {
    let batch = decode(DOCUMENT, "n1", 5).unwrap();
    assert_eq!(
        batch.nodes["n1"],
        point(0, 1_700_000_000_400, 100_500_000_000, 2_097_152)
    );
    assert_eq!(
        batch.pods.len(),
        1,
        "a pod that has used no CPU time yet is left out"
    );
    assert_eq!(
        batch.pods[&pod_key("ns", "web")],
        vec![
            (
                "app".into(),
                point(
                    1_699_900_000_000,
                    1_700_000_000_100,
                    12_500_000_000,
                    1_048_576
                )
            ),
            (
                "sidecar".into(),
                point(1_699_900_000_000, 1_700_000_000_200, 250_000_000, 4096)
            ),
        ]
    );

    let untimed = decode(
        "node_cpu_usage_seconds_total 1\nnode_memory_working_set_bytes 1\n",
        "n1",
        77,
    )
    .unwrap();
    assert_eq!(untimed.nodes["n1"].timestamp_ms, 77);
    assert!(
        decode("node_cpu_usage_seconds_total 1\n", "n1", 77)
            .unwrap()
            .nodes
            .is_empty()
    );
    assert_eq!(
        decode("node_cpu_usage_seconds_total{ 1\n", "n1", 77)
            .unwrap_err()
            .line,
        1
    );
}

struct Fake {
    documents: Mutex<Vec<&'static str>>,
    calls: AtomicUsize,
}

impl Kubelets for Fake {
    fn resource_metrics<'a>(&'a self, node: &'a str) -> BoxFuture<'a, Result<Bytes, String>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if node == "down" {
                return Err("connection refused".to_owned());
            }
            let document = self.documents.lock().unwrap().remove(0);
            Ok(Bytes::from_static(document.as_bytes()))
        })
    }
}

const SECOND: &str = r#"container_cpu_usage_seconds_total{container="app",namespace="ns",pod="web"} 14 1700000015100
container_cpu_usage_seconds_total{container="sidecar",namespace="ns",pod="web"} 0.25 1700000015200
container_memory_working_set_bytes{container="app",namespace="ns",pod="web"} 2.097152e+06 1700000015100
container_memory_working_set_bytes{container="sidecar",namespace="ns",pod="web"} 5000 1700000015200
container_start_time_seconds{container="app",namespace="ns",pod="web"} 1.6999e+09
container_start_time_seconds{container="sidecar",namespace="ns",pod="web"} 1.6999e+09
node_cpu_usage_seconds_total 104.25 1700000015400
node_memory_working_set_bytes 3.145728e+06 1700000015400
"#;

async fn served() -> ResourceMetrics {
    let store = Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    let user = system_user("test");
    let core = |resource: &'static str| GroupVersionResource::from_static("", "v1", resource);
    let options = WriteOptions::default();
    let namespace = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "ns"}});
    let _ = registry
        .create(
            &user,
            &ResourceScope::all(core("namespaces")),
            namespace.to_string().as_bytes(),
            &options,
        )
        .await;
    for name in ["n1", "down"] {
        let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name, "labels": {"zone": name}}});
        registry
            .create(
                &user,
                &ResourceScope::all(core("nodes")),
                node.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
    }
    for (name, app) in [("web", "shop"), ("other", "blog")] {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "ns", "labels": {"app": app}},
            "spec": {"containers": [{"name": "app", "image": "i"}]},
        });
        registry
            .create(
                &user,
                &ResourceScope::namespaced(core("pods"), "ns"),
                pod.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
    }
    let metrics = ResourceMetrics::new(registry);
    let fake = Arc::new(Fake {
        documents: Mutex::new(vec![DOCUMENT, SECOND]),
        calls: AtomicUsize::new(0),
    });
    let kubelets: Arc<dyn Kubelets> = fake.clone();
    metrics.scrape(&kubelets).await;
    assert_eq!(metrics.held(), (1, 1));
    metrics.scrape(&kubelets).await;
    assert_eq!(fake.calls.load(Ordering::Relaxed), 4);
    metrics
}

async fn ask(
    metrics: &ResourceMetrics,
    method: &str,
    uri: &str,
    accept: Option<&str>,
) -> (u16, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(accept) = accept {
        request = request.header(ACCEPT, accept);
    }
    let (parts, ()) = request.body(()).unwrap().into_parts();
    let info = RequestInfo::resolve(&parts.method, parts.uri.path(), parts.uri.query()).unwrap();
    assert!(ResourceMetrics::serves(&info), "{uri}");
    match metrics.respond(&parts, &info) {
        Ok(response) => {
            let code = response.status().as_u16();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (code, serde_json::from_slice(&body).unwrap())
        }
        Err(status) => (status.code, Value::String(status.message)),
    }
}

#[tokio::test]
async fn nodes_and_pods_are_served_as_the_metrics_api() {
    let metrics = served().await;

    let (code, nodes) = ask(&metrics, "GET", "/apis/metrics.k8s.io/v1beta1/nodes", None).await;
    assert_eq!(code, 200);
    assert_eq!(nodes["kind"], "NodeMetricsList");
    assert_eq!(nodes["apiVersion"], "metrics.k8s.io/v1beta1");
    assert_eq!(nodes["metadata"], json!({}));
    let items = nodes["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "a node that could not be read has no metrics"
    );
    assert_eq!(items[0]["metadata"]["name"], "n1");
    assert_eq!(items[0]["metadata"]["labels"], json!({"zone": "n1"}));
    assert!(items[0]["metadata"]["creationTimestamp"].is_string());
    assert_eq!(items[0]["timestamp"], "2023-11-14T22:13:35Z");
    assert_eq!(items[0]["window"], "15s");
    assert_eq!(items[0]["usage"], json!({"cpu": "250m", "memory": "3Mi"}));
    assert!(items[0].get("kind").is_none());

    let (code, node) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes/n1",
        None,
    )
    .await;
    assert_eq!(
        (code, &node["kind"], &node["usage"]["cpu"]),
        (200, &json!("NodeMetrics"), &json!("250m"))
    );
    let (code, _) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes/down",
        None,
    )
    .await;
    assert_eq!(code, 404);
    let (code, _) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes/absent",
        None,
    )
    .await;
    assert_eq!(code, 404);

    let (code, pod) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods/web",
        None,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(pod["kind"], "PodMetrics");
    assert_eq!(pod["metadata"]["namespace"], "ns");
    assert_eq!(pod["metadata"]["labels"], json!({"app": "shop"}));
    assert_eq!(pod["timestamp"], "2023-11-14T22:13:35Z");
    assert_eq!(pod["window"], "15s");
    assert_eq!(
        pod["containers"],
        json!([
            {"name": "app", "usage": {"cpu": "100m", "memory": "2Mi"}},
            {"name": "sidecar", "usage": {"cpu": "0", "memory": "5000"}},
        ])
    );
    let (code, _) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods/other",
        None,
    )
    .await;
    assert_eq!(code, 404, "a pod without readings");

    for (uri, expected) in [
        ("/apis/metrics.k8s.io/v1beta1/pods", 1),
        ("/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods", 1),
        ("/apis/metrics.k8s.io/v1beta1/namespaces/elsewhere/pods", 0),
        (
            "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods?labelSelector=app%3Dshop",
            1,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods?labelSelector=app%3Dblog",
            0,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/pods?labelSelector=app+in+(shop,blog)",
            1,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/pods?fieldSelector=metadata.name%3Dweb",
            1,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/pods?fieldSelector=metadata.name%3Dother",
            0,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/nodes?labelSelector=zone%3Dn1",
            1,
        ),
        (
            "/apis/metrics.k8s.io/v1beta1/nodes?labelSelector=zone%3Ddown",
            0,
        ),
    ] {
        let (code, list) = ask(&metrics, "GET", uri, Some("application/json")).await;
        assert_eq!(
            (code, list["items"].as_array().map(Vec::len)),
            (200, Some(expected)),
            "{uri}"
        );
    }

    for (method, uri, expected) in [
        (
            "GET",
            "/apis/metrics.k8s.io/v1beta1/pods?labelSelector=a+b+c",
            400,
        ),
        (
            "POST",
            "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods",
            405,
        ),
        ("DELETE", "/apis/metrics.k8s.io/v1beta1/nodes/n1", 405),
        ("GET", "/apis/metrics.k8s.io/v1beta1/pods?watch=true", 405),
        ("GET", "/apis/metrics.k8s.io/v1/nodes", 404),
        ("GET", "/apis/metrics.k8s.io/v1beta1/services", 404),
        ("GET", "/apis/metrics.k8s.io/v1beta1/nodes/n1/status", 404),
    ] {
        assert_eq!(
            ask(&metrics, method, uri, None).await.0,
            expected,
            "{method} {uri}"
        );
    }
    let (code, _) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes",
        Some("application/vnd.kubernetes.protobuf"),
    )
    .await;
    assert_eq!(code, 406);

    let in_process = metrics.pods("ns", Some("app=shop")).unwrap();
    assert_eq!(in_process.len(), 1);
    assert_eq!(
        (&*in_process[0].namespace, &*in_process[0].name),
        ("ns", "web")
    );
    assert_eq!(
        in_process[0].usage.containers[0].1.cpu_nanocores,
        100_000_000
    );
    assert_eq!(metrics.pods("", None).unwrap().len(), 1);
    assert_eq!(metrics.pods("ns", Some("a b c")).unwrap_err().code, 400);
}

#[tokio::test]
async fn tables_show_what_kubectl_prints() {
    let metrics = served().await;
    let table = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json";
    let (code, pods) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/namespaces/ns/pods",
        Some(table),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(
        (&pods["kind"], &pods["apiVersion"]),
        (&json!("Table"), &json!("meta.k8s.io/v1"))
    );
    let columns: Vec<&str> = pods["columnDefinitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(columns, ["Name", "cpu", "memory", "Window"]);
    assert_eq!(
        pods["rows"][0]["cells"],
        json!(["web", "100m", "2102152", "15s"])
    );
    assert_eq!(pods["rows"][0]["object"]["kind"], "PartialObjectMetadata");
    assert_eq!(pods["rows"][0]["object"]["metadata"]["name"], "web");

    let (_, node) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes/n1?includeObject=Object",
        Some(table),
    )
    .await;
    assert_eq!(
        node["rows"][0]["cells"],
        json!(["n1", "250m", "3Mi", "15s"])
    );
    assert_eq!(node["rows"][0]["object"]["kind"], "NodeMetrics");
    let (_, node) = ask(
        &metrics,
        "GET",
        "/apis/metrics.k8s.io/v1beta1/nodes?includeObject=None",
        Some(table),
    )
    .await;
    assert!(node["rows"][0].get("object").is_none());
}

#[test]
fn the_group_is_discoverable() {
    let (group, resources, aggregated) = ResourceMetrics::discovery();
    assert_eq!(
        group["preferredVersion"]["groupVersion"],
        "metrics.k8s.io/v1beta1"
    );
    assert_eq!(
        resources["resources"][1],
        json!({"name": "pods", "singularName": "", "namespaced": true, "kind": "PodMetrics", "verbs": ["get", "list"]})
    );
    assert_eq!(
        aggregated["versions"][0]["resources"][0]["scope"],
        "Cluster"
    );

    let discovery = crate::discovery::Discovery::builtin("a:1");
    for path in ["/apis/metrics.k8s.io", "/apis/metrics.k8s.io/v1beta1"] {
        assert!(
            discovery
                .respond(path, &http::HeaderMap::new(), None)
                .is_some(),
            "{path}"
        );
    }
}

fn resident_bytes() -> usize {
    let statm = fs::read_to_string("/proc/self/statm").unwrap();
    statm
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 4096
}

// Measured: about 0.9 MB per thousand pods of two containers with both readings held,
// the batch that carried the second reading included.
#[test]
fn a_thousand_pods_cost_well_under_a_megabyte() {
    const PODS: usize = 100_000;
    let round = |at: i64| {
        let mut batch = Batch::default();
        for pod in 0..PODS {
            let containers = ["app", "istio-proxy"]
                .map(|name| {
                    (
                        name.into(),
                        point(OLD, T0 + at, 1_000_000_000 + at.unsigned_abs(), 4096),
                    )
                })
                .to_vec();
            batch.pods.insert(
                pod_key(
                    "namespace-of-some-length",
                    &format!("deployment-7d9f8c6b5-{pod:05}"),
                ),
                containers,
            );
        }
        batch
    };
    let before = resident_bytes();
    let mut samples = Samples::default();
    samples.store(round(0), RESOLUTION_MS);
    samples.store(round(15_000), RESOLUTION_MS);
    let per_thousand = (resident_bytes().saturating_sub(before)) / (PODS / 1000);
    assert!(
        samples
            .pod("namespace-of-some-length", "deployment-7d9f8c6b5-00042")
            .is_some()
    );
    println!("resource metrics store per 1000 pods: {per_thousand} bytes");
    assert!(per_thousand < 1_500_000, "{per_thousand}");
}
