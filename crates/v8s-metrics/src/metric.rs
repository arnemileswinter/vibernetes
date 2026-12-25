use std::sync::atomic::AtomicU64;

use prometheus_client::encoding::{EncodeMetric, MetricEncoder};
use prometheus_client::metrics::{MetricType, TypedMetric, counter, gauge, histogram};

/// What a [`crate::Family`] holds one of per series: a metric of `prometheus-client`
/// under the method names the tree uses.
pub trait Metric: EncodeMetric + TypedMetric + Clone + Send + Sync + 'static {
    type Spec: Copy + Send + Sync + 'static;
    fn new(spec: Self::Spec) -> Self;
}

macro_rules! encoded_as {
    ($metric:ty, $kind:expr) => {
        impl TypedMetric for $metric {
            const TYPE: MetricType = $kind;
        }

        impl EncodeMetric for $metric {
            fn encode(&self, encoder: MetricEncoder) -> Result<(), std::fmt::Error> {
                self.0.encode(encoder)
            }

            fn metric_type(&self) -> MetricType {
                $kind
            }
        }
    };
}

#[derive(Debug, Clone, Default)]
pub struct Counter(counter::Counter<u64, AtomicU64>);

impl Counter {
    pub fn inc(&self) {
        self.0.inc();
    }

    pub fn add(&self, n: u64) {
        self.0.inc_by(n);
    }

    pub fn get(&self) -> u64 {
        self.0.get()
    }
}

encoded_as!(Counter, MetricType::Counter);

impl Metric for Counter {
    type Spec = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Gauge(gauge::Gauge<f64, AtomicU64>);

impl Gauge {
    pub fn set(&self, value: f64) {
        self.0.set(value);
    }

    pub fn add(&self, delta: f64) {
        self.0.inc_by(delta);
    }

    pub fn inc(&self) {
        self.0.inc();
    }

    pub fn dec(&self) {
        self.0.dec();
    }

    pub fn get(&self) -> f64 {
        self.0.get()
    }
}

encoded_as!(Gauge, MetricType::Gauge);

impl Metric for Gauge {
    type Spec = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone)]
pub struct Histogram(histogram::Histogram);

impl Histogram {
    pub fn observe(&self, value: f64) {
        self.0.observe(value);
    }

    pub fn count(&self) -> u64 {
        self.0.count()
    }

    pub fn sum(&self) -> f64 {
        self.0.sum()
    }
}

encoded_as!(Histogram, MetricType::Histogram);

/// Upper bounds are ascending and exclude `+Inf`, which every histogram has.
impl Metric for Histogram {
    type Spec = &'static [f64];

    fn new(bounds: &'static [f64]) -> Self {
        Self(histogram::Histogram::new(bounds.iter().copied()))
    }
}
