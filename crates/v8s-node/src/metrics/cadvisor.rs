//! `/metrics/cadvisor`: usage per cgroup under cAdvisor's metric names and labels, as far
//! as the stats summary knows it. The node is the series with `id="/"`, a pod the series
//! without a container.

use k8s_openapi::api::core::v1::Pod;
use v8s_metrics::{Encoder, Kind};

use super::summary::{Cpu, Interface, Memory, Summary, float, seconds};
use crate::pod::resources::pod_cgroup_path;

type ReadInterface = fn(&Interface) -> Option<u64>;

/// One cgroup: the node, a pod or a container.
#[derive(Default)]
struct Row<'a> {
    container: &'a str,
    id: String,
    image: &'a str,
    /// The runtime's id of the container.
    name: &'a str,
    namespace: &'a str,
    pod: &'a str,
    cpu: Option<&'a Cpu>,
    memory: Option<&'a Memory>,
    start_time: i64,
}

impl Row<'_> {
    fn labels(&self) -> [(&'static str, &str); 6] {
        [
            ("container", self.container),
            ("id", &self.id),
            ("image", self.image),
            ("name", self.name),
            ("namespace", self.namespace),
            ("pod", self.pod),
        ]
    }
}

/// The image and runtime id of a container, from the pod's status where it has one.
fn identity<'a>(pod: Option<&'a Pod>, container: &str) -> (&'a str, &'a str) {
    let Some(pod) = pod else { return ("", "") };
    let statuses = pod.status.iter().flat_map(|status| {
        [
            &status.init_container_statuses,
            &status.container_statuses,
            &status.ephemeral_container_statuses,
        ]
        .into_iter()
        .flatten()
        .flatten()
    });
    for status in statuses {
        if status.name == container && !status.image.is_empty() {
            let id = status.container_id.as_deref().unwrap_or_default();
            return (
                &*status.image,
                id.split_once("://").map_or(id, |(_, id)| id),
            );
        }
    }
    let spec = pod.spec.iter().flat_map(|spec| {
        let init = spec.init_containers.iter().flatten();
        init.chain(&spec.containers)
            .map(|c| (&*c.name, c.image.as_deref()))
    });
    for (name, image) in spec {
        if name == container {
            return (image.unwrap_or_default(), "");
        }
    }
    ("", "")
}

fn gauge(
    out: &mut Encoder,
    name: &str,
    help: &str,
    rows: &[Row<'_>],
    value: impl Fn(&Memory) -> Option<u64>,
) {
    out.family(name, help, Kind::Gauge);
    for row in rows {
        if let Some((memory, bytes)) = row.memory.and_then(|memory| Some((memory, value(memory)?)))
        {
            out.sample_at("", &row.labels(), float(bytes), memory.time);
        }
    }
}

pub(super) fn write(summary: &Summary, pods: &[Pod], out: &mut Encoder) {
    let mut rows = vec![Row {
        id: "/".to_owned(),
        cpu: summary.node.cpu.as_ref(),
        memory: summary.node.memory.as_ref(),
        ..Row::default()
    }];
    let mut networks = Vec::new();
    for stats in &summary.pods {
        let (namespace, name) = (&*stats.pod_ref.namespace, &*stats.pod_ref.name);
        let pod = pods.iter().find(|pod| {
            pod.metadata.namespace.as_deref() == Some(namespace)
                && pod.metadata.name.as_deref() == Some(name)
        });
        let id = pod.map_or_else(String::new, |pod| {
            format!("/{}", pod_cgroup_path(pod).display())
        });
        if let Some(network) = &stats.network {
            let mut interfaces: Vec<&Interface> = network.interfaces.iter().collect();
            if interfaces.is_empty() && !network.default.name.is_empty() {
                interfaces.push(&network.default);
            }
            networks.push((id.clone(), namespace, name, network.time, interfaces));
        }
        rows.push(Row {
            id,
            namespace,
            pod: name,
            cpu: stats.cpu.as_ref(),
            memory: stats.memory.as_ref(),
            ..Row::default()
        });
        for container in &stats.containers {
            let (image, runtime_id) = identity(pod, &container.name);
            rows.push(Row {
                container: &container.name,
                id: String::new(),
                image,
                name: runtime_id,
                namespace,
                pod: name,
                cpu: container.cpu.as_ref(),
                memory: container.memory.as_ref(),
                start_time: container.start_time,
            });
        }
    }

    out.family(
        "container_cpu_usage_seconds_total",
        "Cumulative cpu time consumed in seconds.",
        Kind::Counter,
    );
    for row in &rows {
        if let Some((cpu, nanos)) = row
            .cpu
            .and_then(|cpu| Some((cpu, cpu.usage_core_nano_seconds?)))
        {
            let [container, id, image, name, namespace, pod] = row.labels();
            let labels = [container, ("cpu", "total"), id, image, name, namespace, pod];
            out.sample_at("", &labels, seconds(nanos), cpu.time);
        }
    }
    gauge(
        out,
        "container_memory_rss",
        "Size of RSS in bytes.",
        &rows,
        |m| m.rss_bytes,
    );
    gauge(
        out,
        "container_memory_usage_bytes",
        "Current memory usage in bytes, including all memory regardless of when it was accessed",
        &rows,
        |m| m.usage_bytes,
    );
    gauge(
        out,
        "container_memory_working_set_bytes",
        "Current working set in bytes.",
        &rows,
        |m| m.working_set_bytes,
    );

    let network: [(&str, &str, ReadInterface); 4] = [
        (
            "container_network_receive_bytes_total",
            "Cumulative count of bytes received",
            |i| i.rx_bytes,
        ),
        (
            "container_network_receive_errors_total",
            "Cumulative count of errors encountered while receiving",
            |i| i.rx_errors,
        ),
        (
            "container_network_transmit_bytes_total",
            "Cumulative count of bytes transmitted",
            |i| i.tx_bytes,
        ),
        (
            "container_network_transmit_errors_total",
            "Cumulative count of errors encountered while transmitting",
            |i| i.tx_errors,
        ),
    ];
    for (name, help, value) in network {
        out.family(name, help, Kind::Counter);
        for (id, namespace, pod, time, interfaces) in &networks {
            for interface in interfaces {
                if let Some(count) = value(interface) {
                    let labels = [
                        ("container", ""),
                        ("id", &**id),
                        ("image", ""),
                        ("interface", &*interface.name),
                        ("name", ""),
                        ("namespace", *namespace),
                        ("pod", *pod),
                    ];
                    out.sample_at("", &labels, float(count), *time);
                }
            }
        }
    }

    out.family(
        "container_start_time_seconds",
        "Start time of the container since unix epoch in seconds.",
        Kind::Gauge,
    );
    for row in &rows {
        if row.start_time > 0 {
            out.sample("", &row.labels(), (row.start_time / 1000) as f64);
        }
    }
}
