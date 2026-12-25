use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use prometheus_client::encoding::{EncodeLabel, EncodeLabelSet, LabelSetEncoder};
use prometheus_client::metrics::family::{self, MetricConstructor};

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

/// One metric name with `N` labels and at most `capacity` series, over a family of
/// `prometheus-client`, which itself grows without bound. A label set beyond the capacity
/// gets a series that is never exposed, so a label fed from request data cannot grow
/// memory.
pub struct Family<M: Metric, const N: usize> {
    name: &'static str,
    help: &'static str,
    labels: [&'static str; N],
    spec: M::Spec,
    capacity: usize,
    inner: OnceLock<Inner<M, N>>,
}

struct Inner<M: Metric, const N: usize> {
    series: family::Family<Labels<N>, M, Make<M>>,
    sink: M,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Labels<const N: usize> {
    names: [&'static str; N],
    values: [Box<str>; N],
}

impl<const N: usize> EncodeLabelSet for Labels<N> {
    fn encode(&self, encoder: &mut LabelSetEncoder) -> Result<(), std::fmt::Error> {
        for (name, value) in self.names.iter().zip(&self.values) {
            (*name, &**value).encode(encoder.encode_label())?;
        }
        Ok(())
    }
}

struct Make<M: Metric>(M::Spec);

impl<M: Metric> Clone for Make<M> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<M: Metric> MetricConstructor<M> for Make<M> {
    fn new_metric(&self) -> M {
        M::new(self.0)
    }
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
            inner: OnceLock::new(),
        }
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn label_names(&self) -> &[&'static str] {
        &self.labels
    }

    /// The series for these label values, created on first use.
    pub fn with(&self, values: &[&str; N]) -> M {
        let inner = self.inner();
        let labels = Labels {
            names: self.labels,
            values: values.map(Box::from),
        };
        // Two threads may both pass the check with one place left; the family then holds
        // one series more than its capacity for each such race, never more.
        if inner.series.len() >= self.capacity.max(1) && !inner.series.contains(&labels) {
            DROPPED.fetch_add(1, Relaxed);
            return inner.sink.clone();
        }
        inner.series.get_or_create_owned(&labels)
    }

    /// Series currently exposed.
    pub fn len(&self) -> usize {
        self.inner().series.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn inner(&self) -> &Inner<M, N> {
        self.inner.get_or_init(|| Inner {
            series: family::Family::new_with_constructor(Make(self.spec)),
            sink: M::new(self.spec),
        })
    }
}

impl<M: Metric> Family<M, 0> {
    pub fn get(&self) -> M {
        self.with(&[])
    }
}

impl<M: Metric, const N: usize> Collect for Family<M, N> {
    fn collect(&self, out: &mut Encoder) {
        if N == 0 {
            self.with(&[""; N]);
        }
        if !self.is_empty() {
            out.metric(self.name, self.help, self.inner().series.clone());
        }
    }
}
