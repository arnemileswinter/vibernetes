//! Metrics: the counters, gauges, histograms and text encoders of `prometheus-client`,
//! and what it lacks: families with a fixed number of series, samples with their own
//! time, the metrics of the process, and a reader of the text format.
//!
//! A metric is a `static` [`Family`]. Whatever serves an endpoint passes the families and
//! other [`Collect`]ors it exposes to [`render`]. No other crate of the tree names
//! `prometheus-client`.

mod encode;
mod family;
mod metric;
mod parse;
mod process;

pub use encode::{Encoder, Format, Kind, render};
pub use family::{Collect, CounterVec, Family, GaugeVec, Group, HistogramVec, dropped_series};
pub use metric::{Counter, Gauge, Histogram, Metric};
pub use parse::{ParseError, Sample, duplicates, missing, parse};
pub use process::Process;

#[cfg(test)]
mod tests;
