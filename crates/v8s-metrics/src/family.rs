use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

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
    /// Series made so far; none is ever removed.
    made: Arc<AtomicUsize>,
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

/// Makes the series of a family and counts them, which the family itself does not tell.
struct Make<M: Metric> {
    spec: M::Spec,
    made: Arc<AtomicUsize>,
}

impl<M: Metric> Clone for Make<M> {
    fn clone(&self) -> Self {
        Self {
            spec: self.spec,
            made: self.made.clone(),
        }
    }
}

impl<M: Metric> MetricConstructor<M> for Make<M> {
    fn new_metric(&self) -> M {
        self.made.fetch_add(1, Relaxed);
        M::new(self.spec)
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
        if let Some(series) = inner.series.get(&labels) {
            return M::clone(&series);
        }
        // Threads that pass this check together each add a series, so a family can end
        // up over its capacity by the number of threads racing here, never by more.
        if inner.made.load(Relaxed) >= self.capacity.max(1) {
            DROPPED.fetch_add(1, Relaxed);
            return inner.sink.clone();
        }
        inner.series.get_or_create_owned(&labels)
    }

    /// Series currently exposed.
    pub fn len(&self) -> usize {
        self.inner().made.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn inner(&self) -> &Inner<M, N> {
        self.inner.get_or_init(|| {
            let made = Arc::new(AtomicUsize::new(0));
            let make = Make {
                spec: self.spec,
                made: made.clone(),
            };
            Inner {
                series: family::Family::new_with_constructor(make),
                made,
                sink: M::new(self.spec),
            }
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
