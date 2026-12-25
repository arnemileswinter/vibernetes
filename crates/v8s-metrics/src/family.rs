use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

use crate::encode::Encoder;
use crate::metric::{Counter, Gauge, Histogram, Metric};

/// Something an endpoint exposes: a family, or a function that writes values it reads
/// when asked.
pub trait Collect: Sync {
    fn collect(&self, out: &mut Encoder);
}

impl<F: Fn(&mut Encoder) + Sync> Collect for F {
    fn collect(&self, out: &mut Encoder) {
        self(out);
    }
}

/// Collectors exposed together, such as the families of one crate.
#[derive(Clone, Copy)]
pub struct Group(pub &'static [&'static dyn Collect]);

impl Collect for Group {
    fn collect(&self, out: &mut Encoder) {
        for collector in self.0 {
            collector.collect(out);
        }
    }
}

pub type CounterVec<const N: usize> = Family<Counter, N>;
pub type GaugeVec<const N: usize> = Family<Gauge, N>;
pub type HistogramVec<const N: usize> = Family<Histogram, N>;

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Observations that went nowhere because their family already had all its series.
pub fn dropped_series() -> u64 {
    DROPPED.load(Relaxed)
}

/// One metric name with `N` labels and at most `capacity` series. A label set beyond the
/// capacity gets a series that is never exposed, so a label fed from request data cannot
/// grow memory.
pub struct Family<M: Metric, const N: usize> {
    name: &'static str,
    help: &'static str,
    labels: [&'static str; N],
    spec: M::Spec,
    capacity: usize,
    slots: OnceLock<Box<[Slot<M, N>]>>,
    len: AtomicUsize,
    sink: OnceLock<M>,
}

type Slot<M, const N: usize> = OnceLock<Box<Series<M, N>>>;

struct Series<M, const N: usize> {
    values: [Box<str>; N],
    metric: M,
}

impl<M: Metric, const N: usize> Family<M, N> {
    pub const fn new(
        name: &'static str,
        help: &'static str,
        labels: [&'static str; N],
        capacity: usize,
        spec: M::Spec,
    ) -> Self {
        Self {
            name,
            help,
            labels,
            spec,
            capacity,
            slots: OnceLock::new(),
            len: AtomicUsize::new(0),
            sink: OnceLock::new(),
        }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn label_names(&self) -> &[&'static str] {
        &self.labels
    }

    /// The series for these label values, created on first use.
    pub fn with(&self, values: &[&str; N]) -> &M {
        let slots = self.slots();
        let mask = slots.len() - 1;
        let mut index = hash(values) & mask;
        loop {
            let Some(slot) = slots.get(index) else {
                return self.sink();
            };
            let series = match slot.get() {
                Some(series) => series,
                None => {
                    if self.len.fetch_add(1, Relaxed) >= self.capacity {
                        self.len.fetch_sub(1, Relaxed);
                        DROPPED.fetch_add(1, Relaxed);
                        return self.sink();
                    }
                    let mut created = false;
                    let series = slot.get_or_init(|| {
                        created = true;
                        Box::new(Series {
                            values: values.map(Box::from),
                            metric: M::new(self.spec),
                        })
                    });
                    if !created {
                        self.len.fetch_sub(1, Relaxed);
                    }
                    series
                }
            };
            if series
                .values
                .iter()
                .zip(values)
                .all(|(have, want)| **have == **want)
            {
                return &series.metric;
            }
            index = (index + 1) & mask;
        }
    }

    /// Series currently exposed.
    pub fn len(&self) -> usize {
        self.len.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // Twice the capacity, so a probe always ends at a free slot.
    fn slots(&self) -> &[Slot<M, N>] {
        self.slots.get_or_init(|| {
            let len = (self.capacity.max(1) * 2).next_power_of_two();
            (0..len).map(|_| OnceLock::new()).collect()
        })
    }

    fn sink(&self) -> &M {
        self.sink.get_or_init(|| M::new(self.spec))
    }
}

impl<M: Metric> Family<M, 0> {
    pub fn get(&self) -> &M {
        self.with(&[])
    }
}

impl<M: Metric, const N: usize> Collect for Family<M, N> {
    fn collect(&self, out: &mut Encoder) {
        if N == 0 {
            self.with(&[""; N]);
        }
        let mut series: Vec<&Series<M, N>> = self
            .slots()
            .iter()
            .filter_map(|slot| slot.get().map(|series| &**series))
            .collect();
        if series.is_empty() {
            return;
        }
        series.sort_unstable_by(|a, b| a.values.cmp(&b.values));
        out.family(self.name, self.help, M::KIND);
        let mut labels = [("", ""); N];
        for one in series {
            for (pair, (name, value)) in labels.iter_mut().zip(self.labels.iter().zip(&one.values))
            {
                *pair = (*name, &**value);
            }
            one.metric.write(&labels, out);
        }
    }
}

// FNV-1a, with a separator so that ("ab", "c") and ("a", "bc") differ.
fn hash<const N: usize>(values: &[&str; N]) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for value in values {
        for byte in value.bytes().chain([0xff]) {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "only the low bits are used"
    )]
    let folded = (hash ^ (hash >> 32)) as usize;
    folded
}
