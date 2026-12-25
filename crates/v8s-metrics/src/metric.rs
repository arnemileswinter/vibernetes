use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::encode::{Encoder, Kind};

/// What a [`crate::Family`] holds one of per series.
pub trait Metric: Send + Sync + Sized {
    type Spec: Copy + Send + Sync;
    const KIND: Kind;
    fn new(spec: Self::Spec) -> Self;
    fn write(&self, labels: &[(&str, &str)], out: &mut Encoder);
}

#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Relaxed);
    }

    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

impl Metric for Counter {
    type Spec = ();
    const KIND: Kind = Kind::Counter;

    fn new((): ()) -> Self {
        Self::default()
    }

    #[expect(clippy::cast_precision_loss, reason = "the formats carry floats")]
    fn write(&self, labels: &[(&str, &str)], out: &mut Encoder) {
        out.sample("", labels, self.get() as f64);
    }
}

#[derive(Debug, Default)]
pub struct Gauge(AtomicU64);

impl Gauge {
    pub fn set(&self, value: f64) {
        self.0.store(value.to_bits(), Relaxed);
    }

    pub fn add(&self, delta: f64) {
        add_float(&self.0, delta);
    }

    pub fn inc(&self) {
        self.add(1.0);
    }

    pub fn dec(&self) {
        self.add(-1.0);
    }

    pub fn get(&self) -> f64 {
        f64::from_bits(self.0.load(Relaxed))
    }
}

impl Metric for Gauge {
    type Spec = ();
    const KIND: Kind = Kind::Gauge;

    fn new((): ()) -> Self {
        Self::default()
    }

    fn write(&self, labels: &[(&str, &str)], out: &mut Encoder) {
        out.sample("", labels, self.get());
    }
}

fn add_float(cell: &AtomicU64, delta: f64) {
    let mut current = cell.load(Relaxed);
    loop {
        let next = (f64::from_bits(current) + delta).to_bits();
        match cell.compare_exchange_weak(current, next, Relaxed, Relaxed) {
            Ok(_) => return,
            Err(seen) => current = seen,
        }
    }
}

/// Upper bounds are ascending and exclude `+Inf`, which every histogram has.
#[derive(Debug)]
pub struct Histogram {
    bounds: &'static [f64],
    buckets: OnceLock<Box<[AtomicU64]>>,
    sum: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, value: f64) {
        let index = self.bounds.partition_point(|bound| *bound < value);
        if let Some(bucket) = self.buckets().get(index) {
            bucket.fetch_add(1, Relaxed);
        }
        add_float(&self.sum, value);
    }

    pub fn count(&self) -> u64 {
        self.buckets()
            .iter()
            .map(|bucket| bucket.load(Relaxed))
            .sum()
    }

    pub fn sum(&self) -> f64 {
        f64::from_bits(self.sum.load(Relaxed))
    }

    fn buckets(&self) -> &[AtomicU64] {
        self.buckets
            .get_or_init(|| (0..=self.bounds.len()).map(|_| AtomicU64::new(0)).collect())
    }
}

impl Metric for Histogram {
    type Spec = &'static [f64];
    const KIND: Kind = Kind::Histogram;

    fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            buckets: OnceLock::new(),
            sum: AtomicU64::new(0),
        }
    }

    fn write(&self, labels: &[(&str, &str)], out: &mut Encoder) {
        let counts: Vec<u64> = self
            .buckets()
            .iter()
            .map(|bucket| bucket.load(Relaxed))
            .collect();
        out.histogram(labels, self.bounds, &counts, self.sum());
    }
}
