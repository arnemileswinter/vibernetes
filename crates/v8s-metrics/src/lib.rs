//! Metrics: counters, gauges and histograms in families with a fixed number of series,
//! written in the Prometheus text format or OpenMetrics, and a reader for the former.
//!
//! A metric is a `static` [`Family`]; [`Family::with`] finds its series without taking a
//! lock. Whatever serves an endpoint passes the families and other [`Collect`]ors it
//! exposes to [`render`].

mod encode;
mod family;
mod metric;
mod parse;
mod process;

pub use encode::{Encoder, Format, Kind, render};
pub use family::{Collect, CounterVec, Family, GaugeVec, Group, HistogramVec, dropped_series};
pub use metric::{Counter, Gauge, Histogram, Metric};
pub use parse::{ParseError, Sample, missing, parse};
pub use process::Process;

#[cfg(test)]
mod tests;
