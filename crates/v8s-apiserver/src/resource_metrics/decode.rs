use std::collections::HashMap;

use v8s_metrics::{ParseError, Sample, parse};

use super::store::{Batch, Containers, Point, pod_key};

/// The readings in a kubelet's `/metrics/resource` document. A sample without a timestamp
/// counts as read at `now_ms`. A node or pod with an incomplete reading is left out, as
/// one that reports no CPU time or no memory yet.
pub(super) fn decode(text: &str, node: &str, now_ms: i64) -> Result<Batch, ParseError> {
    let mut node_point = Point::default();
    let mut pods: HashMap<Box<str>, Containers> = HashMap::new();
    for sample in parse(text) {
        let sample = sample?;
        let timestamp_ms = sample.timestamp_ms.unwrap_or(now_ms);
        match sample.name {
            "node_cpu_usage_seconds_total" => {
                node_point.cpu_nanos = nanos(sample.value);
                node_point.timestamp_ms = timestamp_ms;
            }
            "node_memory_working_set_bytes" => {
                node_point.memory = whole(sample.value);
                node_point.timestamp_ms = timestamp_ms;
            }
            "container_cpu_usage_seconds_total" => {
                if let Some(point) = container(&mut pods, &sample) {
                    point.cpu_nanos = nanos(sample.value);
                    point.timestamp_ms = timestamp_ms;
                }
            }
            "container_memory_working_set_bytes" => {
                if let Some(point) = container(&mut pods, &sample) {
                    point.memory = whole(sample.value);
                    point.timestamp_ms = timestamp_ms;
                }
            }
            "container_start_time_seconds" => {
                if let Some(point) = container(&mut pods, &sample) {
                    #[expect(clippy::cast_possible_truncation, reason = "a time of day")]
                    let start_ms = (sample.value * 1000.0) as i64;
                    point.start_ms = start_ms;
                }
            }
            _ => {}
        }
    }
    let mut batch = Batch::default();
    if node_point.timestamp_ms != 0 && node_point.cpu_nanos != 0 && node_point.memory != 0 {
        batch.nodes.insert(node.into(), node_point);
    }
    pods.retain(|_, containers| {
        containers
            .iter()
            .all(|(_, point)| point.cpu_nanos != 0 && point.memory != 0)
    });
    batch.pods = pods;
    Ok(batch)
}

fn container<'a>(
    pods: &'a mut HashMap<Box<str>, Containers>,
    sample: &Sample<'_>,
) -> Option<&'a mut Point> {
    let name = sample.label("container")?;
    let pod = pod_key(sample.label("namespace")?, sample.label("pod")?);
    let containers = pods.entry(pod).or_default();
    let index = match containers.iter().position(|(known, _)| **known == *name) {
        Some(index) => index,
        None => {
            containers.push((name.into(), Point::default()));
            containers.len() - 1
        }
    };
    containers.get_mut(index).map(|(_, point)| point)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a cast from a float saturates"
)]
fn nanos(seconds: f64) -> u64 {
    (seconds * 1e9) as u64
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a cast from a float saturates"
)]
fn whole(value: f64) -> u64 {
    value as u64
}
