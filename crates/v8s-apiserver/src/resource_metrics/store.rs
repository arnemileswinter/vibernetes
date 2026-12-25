use std::collections::HashMap;

/// One reading of a node or a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Point {
    /// When the container started; CPU time counts from here. Zero for a node.
    pub start_ms: i64,
    pub timestamp_ms: i64,
    /// CPU time used since the start, in nanoseconds of one core.
    pub cpu_nanos: u64,
    /// Working set in bytes.
    pub memory: u64,
}

/// The readings of a pod's containers, by name.
pub(super) type Containers = Vec<(Box<str>, Point)>;

/// What one round of scraping read.
#[derive(Debug, Default)]
pub(super) struct Batch {
    pub nodes: HashMap<Box<str>, Point>,
    /// By `namespace/name`, each container once.
    pub pods: HashMap<Box<str>, Containers>,
}

impl Batch {
    pub(super) fn merge(&mut self, other: Self) {
        self.nodes.extend(other.nodes);
        for (pod, containers) in other.pods {
            self.pods.entry(pod).or_insert(containers);
        }
    }
}

/// CPU and memory use between two readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Billionths of a core, averaged over the window.
    pub cpu_nanocores: u64,
    pub memory_bytes: u64,
    /// The later reading.
    pub timestamp_ms: i64,
    pub window_ms: i64,
}

#[derive(Debug, Clone, Copy)]
struct Readings {
    last: Point,
    /// The reading before, while it is of the same run of the container.
    prev: Option<Point>,
}

impl Readings {
    fn usage(&self) -> Option<Usage> {
        let (last, prev) = (self.last, self.prev?);
        if last.start_ms < prev.start_ms || last.cpu_nanos < prev.cpu_nanos {
            return None;
        }
        let window_ms = last.timestamp_ms - prev.timestamp_ms;
        if window_ms <= 0 {
            return None;
        }
        #[expect(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a rate of CPU time, far below either limit"
        )]
        let cpu_nanocores =
            ((last.cpu_nanos - prev.cpu_nanos) as f64 / (window_ms as f64 / 1000.0)) as u64;
        Some(Usage {
            cpu_nanocores,
            memory_bytes: last.memory,
            timestamp_ms: last.timestamp_ms,
            window_ms,
        })
    }

    /// The readings after `new` arrived; `known` is what was held for the same subject.
    fn next(known: Option<&Self>, new: Point) -> Self {
        let prev = known.and_then(|known| {
            if new.timestamp_ms > known.last.timestamp_ms {
                Some(known.last)
            } else {
                known
                    .prev
                    .filter(|prev| prev.timestamp_ms < new.timestamp_ms)
            }
        });
        Self { last: new, prev }
    }
}

struct Container {
    name: Box<str>,
    readings: Readings,
}

/// The last two readings of every node and container: all the API needs to state a rate.
/// One entry per node and per container the kubelets report, so it is as large as the
/// cluster and no larger.
#[derive(Default)]
pub(super) struct Samples {
    nodes: HashMap<Box<str>, Readings>,
    pods: HashMap<Box<str>, Box<[Container]>>,
}

impl Samples {
    /// Takes in a round of scraping. What the round did not read is forgotten.
    /// `resolution_ms` is the time between rounds.
    pub(super) fn store(&mut self, batch: Batch, resolution_ms: i64) {
        self.nodes = batch
            .nodes
            .into_iter()
            .map(|(node, new)| {
                let readings = Readings::next(self.nodes.get(&node), new);
                (node, readings)
            })
            .collect();
        self.pods = batch
            .pods
            .into_iter()
            .map(|(pod, containers)| {
                let known = self.pods.get(&pod);
                let containers = containers
                    .into_iter()
                    .map(|(name, new)| {
                        let readings = container_readings(
                            known.and_then(|known| known.iter().find(|c| c.name == name)),
                            new,
                            resolution_ms,
                        );
                        Container { name, readings }
                    })
                    .collect();
                (pod, containers)
            })
            .collect();
    }

    pub(super) fn node(&self, name: &str) -> Option<Usage> {
        self.nodes.get(name)?.usage()
    }

    /// The containers of a pod with their use, the earliest of their timestamps and its
    /// window. `None` until every container has two readings.
    pub(super) fn pod(&self, namespace: &str, name: &str) -> Option<PodUsage> {
        let containers = self.pods.get(&*pod_key(namespace, name))?;
        let mut usage = PodUsage {
            timestamp_ms: 0,
            window_ms: 0,
            containers: Vec::new(),
        };
        for container in containers {
            container.readings.prev?;
            let Some(used) = container.readings.usage() else {
                continue;
            };
            if usage.containers.is_empty() || used.timestamp_ms < usage.timestamp_ms {
                usage.timestamp_ms = used.timestamp_ms;
                usage.window_ms = used.window_ms;
            }
            usage.containers.push((container.name.clone(), used));
        }
        Some(usage)
    }

    pub(super) fn len(&self) -> (usize, usize) {
        (self.nodes.len(), self.pods.len())
    }
}

/// A container read for the first time within its first round gets a rate from its start,
/// when it had used nothing, unless that is less than ten seconds ago and the rate would
/// be noise. A restarted container starts over.
fn container_readings(known: Option<&Container>, new: Point, resolution_ms: i64) -> Readings {
    const FRESH_MIN_MS: i64 = 10_000;
    let age = new.timestamp_ms - new.start_ms;
    if new.start_ms < new.timestamp_ms && age < resolution_ms && age >= FRESH_MIN_MS {
        let start = Point {
            timestamp_ms: new.start_ms,
            cpu_nanos: 0,
            ..new
        };
        return Readings {
            last: new,
            prev: Some(start),
        };
    }
    let known = known
        .map(|container| &container.readings)
        .filter(|known| new.start_ms < known.last.timestamp_ms);
    Readings::next(known, new)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodUsage {
    pub timestamp_ms: i64,
    pub window_ms: i64,
    pub containers: Vec<(Box<str>, Usage)>,
}

pub(super) fn pod_key(namespace: &str, name: &str) -> Box<str> {
    format!("{namespace}/{name}").into()
}
