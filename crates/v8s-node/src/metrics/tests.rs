use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use v8s_api::client::BoxFuture;
use v8s_metrics::{Sample, duplicates, parse};

use super::kubelet::{cgroup_operation, pod_worker, relist, runtime_operation};
use super::pods::evicted;
use super::probes::{forget, probe_took, probed};
use super::{Cgroups, Endpoints, Mount, RuntimeCounts, Source, SummaryDocument};
use crate::cri::v1;

const SUMMARY: &str = r#"{
  "node": {
    "nodeName": "node-a",
    "cpu": {"time": "2026-01-02T03:04:05Z", "usageNanoCores": 5, "usageCoreNanoSeconds": 12500000000},
    "memory": {"time": "2026-01-02T03:04:05Z", "workingSetBytes": 4096, "usageBytes": 8192, "rssBytes": 1024}
  },
  "pods": [{
    "podRef": {"name": "web", "namespace": "default", "uid": "uid-1"},
    "cpu": {"time": "2026-01-02T03:04:06Z", "usageCoreNanoSeconds": 3000000000},
    "memory": {"time": "2026-01-02T03:04:06Z", "workingSetBytes": 300, "usageBytes": 400, "rssBytes": 100},
    "network": {"time": "2026-01-02T03:04:06Z", "name": "eth0", "rxBytes": 10, "txBytes": 20, "rxErrors": 1,
      "interfaces": [{"name": "eth0", "rxBytes": 10, "txBytes": 20, "rxErrors": 1}]},
    "volume": [
      {"name": "data", "time": "2026-01-02T03:04:06Z", "availableBytes": 70, "capacityBytes": 100, "usedBytes": 30,
       "inodesFree": 9, "inodes": 10, "inodesUsed": 1},
      {"name": "scratch", "time": "2026-01-02T03:04:06Z", "usedBytes": 5}
    ],
    "containers": [
      {"name": "app", "startTime": "2026-01-02T03:00:00Z",
       "cpu": {"time": "2026-01-02T03:04:07.250Z", "usageCoreNanoSeconds": 2500000000},
       "memory": {"time": "2026-01-02T03:04:07.250Z", "workingSetBytes": 200, "usageBytes": 250, "rssBytes": 50}},
      {"name": "starting"}
    ]
  }]
}"#;

const POD: &str = r#"{
  "metadata": {"name": "web", "namespace": "default", "uid": "uid-1"},
  "spec": {
    "containers": [{"name": "app", "image": "nginx"}, {"name": "starting", "image": "busybox"}],
    "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data-web"}}, {"name": "scratch", "emptyDir": {}}]
  },
  "status": {"containerStatuses": [
    {"name": "app", "image": "docker.io/library/nginx:1", "imageID": "sha", "containerID": "containerd://abc", "ready": true, "restartCount": 0}
  ]}
}"#;

/// A node whose summary never changes.
pub(crate) struct Fixed {
    summary: Result<&'static str, &'static str>,
    incomplete: bool,
}

impl Default for Fixed {
    fn default() -> Self {
        Self {
            summary: Ok(SUMMARY),
            incomplete: false,
        }
    }
}

impl Source for Fixed {
    fn summary(&self) -> BoxFuture<'_, Result<SummaryDocument, String>> {
        let summary = self
            .summary
            .map(|summary| SummaryDocument {
                body: Bytes::from_static(summary.as_bytes()),
                incomplete: self.incomplete,
            })
            .map_err(str::to_owned);
        Box::pin(async move { summary })
    }

    fn cgroups(&self) -> BoxFuture<'_, Arc<Cgroups>> {
        Box::pin(async { Arc::new(super::cadvisor::tests::cgroups()) })
    }

    fn runtime_counts(&self) -> BoxFuture<'_, Option<RuntimeCounts>> {
        Box::pin(async {
            Some(RuntimeCounts {
                running_pods: 1,
                running: 2,
                exited: 1,
                ..RuntimeCounts::default()
            })
        })
    }
}

pub(super) fn endpoints() -> Endpoints {
    Endpoints::new("node-a", Arc::new(Fixed::default()))
}

pub(super) async fn text(endpoints: &Endpoints, path: &str) -> String {
    let answer = endpoints
        .respond(path, None, &[Bytes::from_static(POD.as_bytes())])
        .await;
    assert!(answer.ok);
    assert_eq!(
        answer.content_type,
        "text/plain; version=0.0.4; charset=utf-8"
    );
    String::from_utf8(answer.body).unwrap()
}

pub(super) fn samples(text: &str) -> Vec<Sample<'_>> {
    parse(text).collect::<Result<_, _>>().unwrap()
}

pub(super) fn find<'a>(
    samples: &'a [Sample<'a>],
    name: &str,
    labels: &[(&str, &str)],
) -> &'a Sample<'a> {
    samples
        .iter()
        .find(|s| s.name == name && labels.iter().all(|(k, v)| s.label(k) == Some(*v)))
        .unwrap_or_else(|| panic!("no {name} {labels:?}"))
}

pub(super) fn pod() -> Pod {
    serde_json::from_str(POD).unwrap()
}

async fn observe_everything() {
    let done: Result<Result<(), ()>, ()> =
        runtime_operation::<v1::RunPodSandboxRequest, _, _, _>(async { Ok(Ok(())) }).await;
    done.unwrap().unwrap();
    let failed: Result<Result<(), ()>, ()> =
        runtime_operation::<v1::ListContainersRequest, _, _, _>(async { Ok(Err(())) }).await;
    assert!(failed.unwrap().is_err());
    relist(async {}).await;
    relist(async {}).await;
    pod_worker("sync", async {}).await;
    cgroup_operation("create", async {}).await;
    evicted("memory.available", Some(Duration::from_secs(2)));
    let volume = pod().spec.unwrap().volumes.unwrap().remove(0);
    Mount::start(&pod(), &volume).end(true);
    probed(&pod(), "app", "Readiness", true);
}

#[tokio::test]
async fn resource_metrics_carry_usage_at_the_time_it_was_measured() {
    let text = text(&endpoints(), "/metrics/resource").await;
    let samples = samples(&text);
    let app = [
        ("container", "app"),
        ("namespace", "default"),
        ("pod", "web"),
    ];
    let cpu = find(&samples, "container_cpu_usage_seconds_total", &app);
    assert_eq!(
        (cpu.value, cpu.timestamp_ms),
        (2.5, Some(1_767_323_047_250))
    );
    let memory = find(&samples, "container_memory_working_set_bytes", &app);
    assert_eq!(
        (memory.value, memory.timestamp_ms),
        (200.0, Some(1_767_323_047_250))
    );
    let start = find(&samples, "container_start_time_seconds", &app);
    assert_eq!((start.value, start.timestamp_ms), (1_767_322_800.0, None));
    let node = find(&samples, "node_cpu_usage_seconds_total", &[]);
    assert_eq!(
        (node.value, node.timestamp_ms),
        (12.5, Some(1_767_323_045_000))
    );
    assert_eq!(
        find(&samples, "node_memory_working_set_bytes", &[]).value,
        4096.0
    );
    let pod = [("namespace", "default"), ("pod", "web")];
    assert_eq!(
        find(&samples, "pod_cpu_usage_seconds_total", &pod).value,
        3.0
    );
    assert_eq!(
        find(&samples, "pod_memory_working_set_bytes", &pod).value,
        300.0
    );
    assert_eq!(find(&samples, "scrape_error", &[]).value, 0.0);
    assert_eq!(find(&samples, "resource_scrape_error", &[]).value, 0.0);
    // A container without figures has no samples, and nothing reports swap.
    assert!(
        !samples
            .iter()
            .any(|s| s.label("container") == Some("starting"))
    );
    assert!(!text.contains("swap"));
    assert!(text.contains("# TYPE container_cpu_usage_seconds_total counter\n"));
    assert!(text.contains("# TYPE node_memory_working_set_bytes gauge\n"));
}

#[tokio::test]
async fn swap_is_reported_once_the_summary_has_it() {
    let summary = r#"{"node": {"swap": {"swapUsageBytes": 9}}, "pods": [{
      "podRef": {"name": "web", "namespace": "default"},
      "swap": {"swapUsageBytes": 7},
      "containers": [
        {"name": "limited", "swap": {"swapUsageBytes": 3, "swapAvailableBytes": 4}},
        {"name": "free", "swap": {"swapUsageBytes": 2}}
      ]}]}"#;
    let endpoints = Endpoints::new(
        "node-a",
        Arc::new(Fixed {
            summary: Ok(summary),
            ..Fixed::default()
        }),
    );
    let text = text(&endpoints, "/metrics/resource").await;
    let samples = samples(&text);
    for (name, labels, value) in [
        ("node_swap_usage_bytes", None, 9.0),
        ("pod_swap_usage_bytes", None, 7.0),
        ("container_swap_usage_bytes", Some("free"), 2.0),
        ("container_swap_limit_bytes", Some("limited"), 7.0),
    ] {
        let labels: Vec<_> = labels.map(|name| ("container", name)).into_iter().collect();
        assert_eq!(find(&samples, name, &labels).value, value, "{name}");
    }
    let limits = samples
        .iter()
        .filter(|s| s.name == "container_swap_limit_bytes");
    assert_eq!(limits.count(), 1);
}

#[tokio::test]
async fn a_missing_summary_is_a_scrape_error() {
    for summary in [Err("the runtime does not answer"), Ok("not json")] {
        let endpoints = Endpoints::new(
            "node-a",
            Arc::new(Fixed {
                summary,
                incomplete: false,
            }),
        );
        let answer = endpoints.respond("/metrics/resource", None, &[]).await;
        let text = String::from_utf8(answer.body).unwrap();
        let samples = samples(&text);
        assert_eq!(samples.len(), 2, "{text}");
        assert_eq!(find(&samples, "scrape_error", &[]).value, 1.0);
        assert_eq!(find(&samples, "resource_scrape_error", &[]).value, 1.0);
    }
    let endpoints = Endpoints::new(
        "node-a",
        Arc::new(Fixed {
            summary: Err("no runtime"),
            ..Fixed::default()
        }),
    );
    let answer = endpoints.respond("/stats/summary", None, &[]).await;
    assert!(!answer.ok);
    assert_eq!(answer.body, b"Internal Error: no runtime");
}

#[tokio::test]
async fn an_incomplete_summary_is_a_scrape_error_with_the_figures_there_are() {
    let endpoints = Endpoints::new(
        "node-a",
        Arc::new(Fixed {
            incomplete: true,
            ..Fixed::default()
        }),
    );
    let text = text(&endpoints, "/metrics/resource").await;
    let samples = samples(&text);
    assert_eq!(find(&samples, "scrape_error", &[]).value, 1.0);
    assert_eq!(find(&samples, "resource_scrape_error", &[]).value, 1.0);
    find(
        &samples,
        "container_cpu_usage_seconds_total",
        &[("container", "app")],
    );
}

#[tokio::test]
async fn the_summary_is_served_as_the_source_gives_it() {
    let answer = endpoints().respond("/stats/summary/", None, &[]).await;
    assert!(answer.ok);
    assert_eq!(answer.content_type, "application/json");
    assert_eq!(answer.body, SUMMARY.as_bytes());
}

#[tokio::test]
async fn kubelet_metrics() {
    observe_everything().await;
    let mut endpoints = endpoints();
    endpoints.add(|out: &mut v8s_metrics::Encoder| {
        out.family(
            "kubeproxy_example",
            "From another component.",
            v8s_metrics::Kind::Gauge,
        );
        out.sample(&[], 1.0);
    });
    let text = text(&endpoints, "/metrics").await;
    let samples = samples(&text);
    assert_eq!(
        find(&samples, "kubelet_node_name", &[("node", "node-a")]).value,
        1.0
    );
    assert_eq!(find(&samples, "kubelet_running_pods", &[]).value, 1.0);
    assert_eq!(
        find(
            &samples,
            "kubelet_running_containers",
            &[("container_state", "running")]
        )
        .value,
        2.0
    );
    assert_eq!(
        find(
            &samples,
            "kubelet_running_containers",
            &[("container_state", "created")]
        )
        .value,
        0.0
    );
    let run = [("operation_type", "run_podsandbox")];
    let list = [("operation_type", "list_containers")];
    assert_eq!(
        find(&samples, "kubelet_runtime_operations_total", &run).value,
        1.0
    );
    assert_eq!(
        find(&samples, "kubelet_runtime_operations_total", &list).value,
        1.0
    );
    assert_eq!(
        find(&samples, "kubelet_runtime_operations_errors_total", &list).value,
        1.0
    );
    assert!(
        !samples
            .iter()
            .any(|s| s.name == "kubelet_runtime_operations_errors_total"
                && s.label("operation_type") == Some("run_podsandbox"))
    );
    assert_eq!(
        find(
            &samples,
            "kubelet_runtime_operations_duration_seconds_count",
            &run
        )
        .value,
        1.0
    );
    assert_eq!(
        find(&samples, "kubelet_pleg_relist_duration_seconds_count", &[]).value,
        2.0
    );
    assert_eq!(
        find(&samples, "kubelet_pleg_relist_interval_seconds_count", &[]).value,
        1.0
    );
    assert_eq!(
        find(
            &samples,
            "kubelet_pod_worker_duration_seconds_count",
            &[("operation_type", "sync")]
        )
        .value,
        1.0
    );
    let claim = [
        ("namespace", "default"),
        ("persistentvolumeclaim", "data-web"),
    ];
    assert_eq!(
        find(&samples, "kubelet_volume_stats_capacity_bytes", &claim).value,
        100.0
    );
    assert_eq!(
        find(&samples, "kubelet_volume_stats_available_bytes", &claim).value,
        70.0
    );
    assert_eq!(
        find(&samples, "kubelet_volume_stats_used_bytes", &claim).value,
        30.0
    );
    assert_eq!(
        find(&samples, "kubelet_volume_stats_inodes", &claim).value,
        10.0
    );
    assert_eq!(
        find(&samples, "kubelet_volume_stats_inodes_free", &claim).value,
        9.0
    );
    assert_eq!(
        find(&samples, "kubelet_volume_stats_inodes_used", &claim).value,
        1.0
    );
    // Only claims are reported, not every volume.
    assert_eq!(
        samples
            .iter()
            .filter(|s| s.name == "kubelet_volume_stats_used_bytes")
            .count(),
        1
    );
    assert_eq!(find(&samples, "kubeproxy_example", &[]).value, 1.0);
    assert_eq!(
        find(&samples, "kubernetes_build_info", &[("minor", "38")]).value,
        1.0
    );
}

#[tokio::test]
async fn probe_results_are_counted_until_the_pod_leaves() {
    let mut other = pod();
    other.metadata.uid = Some("uid-2".to_owned());
    other.metadata.name = Some("db".to_owned());
    probed(&pod(), "app", "Liveness", true);
    probed(&pod(), "app", "Liveness", true);
    probed(&pod(), "app", "Liveness", false);
    probed(&other, "db", "Startup", true);
    probe_took(&pod(), "app", "Liveness", Duration::from_millis(20));
    probe_took(&pod(), "app", "Liveness", Duration::from_secs(20));
    let endpoints = endpoints();
    let text = text(&endpoints, "/metrics/probes").await;
    let samples = samples(&text);
    let labels = |result: &'static str| {
        [
            ("container", "app"),
            ("namespace", "default"),
            ("pod", "web"),
            ("pod_uid", "uid-1"),
            ("probe_type", "Liveness"),
            ("result", result),
        ]
    };
    assert_eq!(
        find(&samples, "prober_probe_total", &labels("successful")).value,
        2.0
    );
    assert_eq!(
        find(&samples, "prober_probe_total", &labels("failed")).value,
        1.0
    );
    let took = |le: &'static str| {
        let labels = [
            ("container", "app"),
            ("pod", "web"),
            ("probe_type", "Liveness"),
            ("le", le),
        ];
        find(&samples, "prober_probe_duration_seconds_bucket", &labels).value
    };
    assert_eq!((took("0.01"), took("0.025"), took("+Inf")), (0.0, 1.0, 2.0));
    forget("uid-1");
    let text = self::text(&endpoints, "/metrics/probes").await;
    let samples = self::samples(&text);
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].label("pod"), Some("db"));
}

#[tokio::test]
async fn open_metrics_when_the_scraper_prefers_it() {
    let accept = "application/openmetrics-text;version=1.0.0;q=0.5,text/plain;version=0.0.4;q=0.3";
    let answer = endpoints()
        .respond("/metrics/resource", Some(accept), &[])
        .await;
    assert_eq!(
        answer.content_type,
        "application/openmetrics-text; version=1.0.0; charset=utf-8"
    );
    let text = String::from_utf8(answer.body).unwrap();
    assert!(text.ends_with("# EOF\n"));
    assert!(
        text.contains(
            "# TYPE node_cpu_usage_seconds counter\nnode_cpu_usage_seconds_total 12.5 1767323045\n"
        ),
        "{text}"
    );
}

#[test]
fn only_the_endpoints_are_served() {
    for path in [
        "/metrics",
        "/metrics/",
        "/metrics/resource",
        "/metrics/cadvisor",
        "/metrics/probes",
        "/stats/summary",
    ] {
        assert!(Endpoints::serves(path), "{path}");
    }
    for path in [
        "/metric",
        "/metrics/other",
        "/stats",
        "/stats/container",
        "/metrics/resource/x",
    ] {
        assert!(!Endpoints::serves(path), "{path}");
    }
}

/// The families of the mixin's list that the endpoints promise, each with its labels.
#[tokio::test]
async fn every_family_the_dashboards_read_is_exposed_with_the_upstream_labels() {
    observe_everything().await;
    let endpoints = endpoints();
    let mut exposed: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for path in ["/metrics", "/metrics/cadvisor"] {
        let text = text(&endpoints, path).await;
        let histograms: BTreeSet<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE ")?.strip_suffix(" histogram"))
            .collect();
        for sample in samples(&text) {
            let base = ["_bucket", "_sum", "_count"].iter().find_map(|suffix| {
                sample
                    .name
                    .strip_suffix(suffix)
                    .filter(|base| histograms.contains(base))
            });
            let labels = sample.labels.iter().map(|(name, _)| (*name).to_owned());
            let labels: BTreeSet<String> = labels
                .filter(|name| base.is_none() || name != "le")
                .collect();
            let name = base.unwrap_or(sample.name).to_owned();
            if let Some(known) = exposed.get(&name) {
                assert_eq!(known, &labels, "{name} has series with different labels");
            }
            exposed.insert(name, labels);
        }
    }
    let mut checked = 0;
    for line in include_str!("mixin.txt").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, labels) = line.split_once(' ').unwrap_or((line, ""));
        let labels: BTreeSet<String> = labels
            .split(',')
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        assert_eq!(exposed.get(name), Some(&labels), "{name}");
        checked += 1;
    }
    assert_eq!(checked, 48);
}

/// The service proxy's metrics are in the kubelet's document, as on a node.
#[tokio::test]
async fn no_series_and_no_family_is_exposed_twice() {
    observe_everything().await;
    let mut endpoints = endpoints();
    endpoints.add_shared(Arc::new(v8s_proxy::Status::new()));
    let pods = [Bytes::from_static(POD.as_bytes())];
    for accept in ["text/plain", "application/openmetrics-text"] {
        for path in [
            "/metrics",
            "/metrics/cadvisor",
            "/metrics/resource",
            "/metrics/probes",
        ] {
            let answer = endpoints.respond(path, Some(accept), &pods).await;
            let text = String::from_utf8(answer.body).unwrap();
            assert!(answer.ok && text.contains("# TYPE "), "{path}: {text}");
            assert_eq!(duplicates(&text), [""; 0], "{path} as {accept}");
        }
    }
}
