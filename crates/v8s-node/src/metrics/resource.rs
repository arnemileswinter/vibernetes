//! `/metrics/resource`: the stable resource metrics, each sample at the time it was
//! measured.

use v8s_metrics::{Encoder, Kind};

use super::summary::{Container, Cpu, Memory, Pod, Summary, Swap, float, seconds};

type Labels<'a> = Vec<(&'static str, &'a str)>;

fn cpu(out: &mut Encoder, name: &str, help: &str, series: &[(Labels<'_>, Option<&Cpu>)]) {
    out.family(name, help, Kind::Counter);
    for (labels, cpu) in series {
        if let Some((cpu, nanos)) = cpu.and_then(|cpu| Some((cpu, cpu.usage_core_nano_seconds?))) {
            out.sample_at(labels, seconds(nanos), cpu.time);
        }
    }
}

fn memory(out: &mut Encoder, name: &str, help: &str, series: &[(Labels<'_>, Option<&Memory>)]) {
    out.family(name, help, Kind::Gauge);
    for (labels, memory) in series {
        if let Some((memory, bytes)) =
            memory.and_then(|memory| Some((memory, memory.working_set_bytes?)))
        {
            out.sample_at(labels, float(bytes), memory.time);
        }
    }
}

fn swap(out: &mut Encoder, name: &str, help: &str, series: &[(Labels<'_>, Option<(i64, u64)>)]) {
    if series.iter().all(|(_, swap)| swap.is_none()) {
        return;
    }
    out.family(name, help, Kind::Gauge);
    for (labels, swap) in series {
        if let Some((time, bytes)) = *swap {
            out.sample_at(labels, float(bytes), time);
        }
    }
}

fn swap_usage(swap: Option<&Swap>) -> Option<(i64, u64)> {
    let swap = swap?;
    Some((swap.time, swap.swap_usage_bytes?))
}

fn swap_limit(swap: Option<&Swap>) -> Option<(i64, u64)> {
    let swap = swap?;
    let limit = swap.swap_available_bytes? + swap.swap_usage_bytes.unwrap_or(0);
    Some((swap.time, limit))
}

/// `failed` when `summary` is not all there is.
pub(super) fn write(summary: Option<&Summary>, failed: bool, out: &mut Encoder) {
    if let Some(summary) = summary {
        let node = &summary.node;
        let mut rows: Vec<(Labels<'_>, &Container)> = Vec::new();
        let mut pod_rows: Vec<(Labels<'_>, &Pod)> = Vec::new();
        for pod in &summary.pods {
            let (namespace, name) = (&*pod.pod_ref.namespace, &*pod.pod_ref.name);
            pod_rows.push((vec![("namespace", namespace), ("pod", name)], pod));
            for container in &pod.containers {
                let labels = vec![
                    ("container", &*container.name),
                    ("namespace", namespace),
                    ("pod", name),
                ];
                rows.push((labels, container));
            }
        }

        cpu(
            out,
            "container_cpu_usage_seconds_total",
            "Cumulative cpu time consumed by the container in core-seconds",
            &rows
                .iter()
                .map(|(l, c)| (l.clone(), c.cpu.as_ref()))
                .collect::<Vec<_>>(),
        );
        memory(
            out,
            "container_memory_working_set_bytes",
            "Current memory usage of the container in bytes: committed memory on Windows, working set on other platforms",
            &rows
                .iter()
                .map(|(l, c)| (l.clone(), c.memory.as_ref()))
                .collect::<Vec<_>>(),
        );
        out.family(
            "container_start_time_seconds",
            "Start time of the container since unix epoch in seconds",
            Kind::Gauge,
        );
        for (labels, container) in &rows {
            if container.start_time > 0 {
                out.sample(labels, container.start_time as f64 / 1000.0);
            }
        }
        swap(
            out,
            "container_swap_usage_bytes",
            "Current amount of the container swap usage in bytes. Reported only on non-windows systems",
            &rows
                .iter()
                .map(|(l, c)| (l.clone(), swap_usage(c.swap.as_ref())))
                .collect::<Vec<_>>(),
        );
        swap(
            out,
            "container_swap_limit_bytes",
            "Current amount of the container swap limit in bytes. Reported only on non-windows systems",
            &rows
                .iter()
                .map(|(l, c)| (l.clone(), swap_limit(c.swap.as_ref())))
                .collect::<Vec<_>>(),
        );
        cpu(
            out,
            "node_cpu_usage_seconds_total",
            "Cumulative cpu time consumed by the node in core-seconds",
            &[(Vec::new(), node.cpu.as_ref())],
        );
        memory(
            out,
            "node_memory_working_set_bytes",
            "Current memory usage of the node in bytes: committed memory on Windows, working set on other platforms",
            &[(Vec::new(), node.memory.as_ref())],
        );
        swap(
            out,
            "node_swap_usage_bytes",
            "Current swap usage of the node in bytes. Reported only on non-windows systems",
            &[(Vec::new(), swap_usage(node.swap.as_ref()))],
        );
        cpu(
            out,
            "pod_cpu_usage_seconds_total",
            "Cumulative cpu time consumed by the pod in core-seconds",
            &pod_rows
                .iter()
                .map(|(l, p)| (l.clone(), p.cpu.as_ref()))
                .collect::<Vec<_>>(),
        );
        memory(
            out,
            "pod_memory_working_set_bytes",
            "Current memory usage of the pod in bytes: committed memory on Windows, working set on other platforms",
            &pod_rows
                .iter()
                .map(|(l, p)| (l.clone(), p.memory.as_ref()))
                .collect::<Vec<_>>(),
        );
        swap(
            out,
            "pod_swap_usage_bytes",
            "Current amount of the pod swap usage in bytes. Reported only on non-windows systems",
            &pod_rows
                .iter()
                .map(|(l, p)| (l.clone(), swap_usage(p.swap.as_ref())))
                .collect::<Vec<_>>(),
        );
    }
    let failed = f64::from(u8::from(failed));
    for name in ["resource_scrape_error", "scrape_error"] {
        out.family(
            name,
            "1 if there was an error while getting container metrics, 0 otherwise",
            Kind::Gauge,
        );
        out.sample(&[], failed);
    }
}
