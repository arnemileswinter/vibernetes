use std::borrow::Cow;
use std::fmt::Write as _;

use prometheus_client::collector::Collector;
use prometheus_client::encoding::{
    DescriptorEncoder, EncodeMetric, NoLabelSet, prometheus_text, text,
};
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;

use crate::family::Collect;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Prometheus text format 0.0.4.
    Text,
    OpenMetrics,
}

impl Format {
    /// OpenMetrics only when the `Accept` header ranks it above plain text.
    pub fn negotiate(accept: Option<&str>) -> Self {
        let (mut open_metrics, mut text) = (0.0_f32, 0.0_f32);
        for range in accept.unwrap_or_default().split(',') {
            let mut parts = range.split(';').map(str::trim);
            let media = parts.next().unwrap_or_default();
            let quality = parts
                .find_map(|part| part.strip_prefix("q="))
                .and_then(|q| q.parse().ok())
                .unwrap_or(1.0_f32);
            match media {
                "application/openmetrics-text" => open_metrics = open_metrics.max(quality),
                "text/plain" | "text/*" | "*/*" => text = text.max(quality),
                _ => {}
            }
        }
        if open_metrics > text {
            Self::OpenMetrics
        } else {
            Self::Text
        }
    }

    pub fn content_type(self) -> &'static str {
        match self {
            Self::Text => "text/plain; version=0.0.4; charset=utf-8",
            Self::OpenMetrics => "application/openmetrics-text; version=1.0.0; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Counter,
    Gauge,
    Histogram,
    Untyped,
}

/// The document for these collectors, complete.
pub fn render(format: Format, collectors: &[&dyn Collect]) -> String {
    let mut out = Encoder::new(format);
    for collector in collectors {
        collector.collect(&mut out);
    }
    out.finish()
}

/// Takes families one after the other, [`Encoder::family`] and then its samples, and has
/// `prometheus-client` write them in [`Encoder::finish`].
pub struct Encoder {
    format: Format,
    families: Vec<Recorded>,
}

enum Recorded {
    Samples {
        name: String,
        help: String,
        kind: Kind,
        samples: Vec<Sample>,
    },
    Metric {
        name: &'static str,
        help: &'static str,
        metric: Box<dyn EncodeMetric + Send + Sync>,
    },
}

struct Sample {
    labels: Vec<(String, String)>,
    value: Value,
    timestamp_ms: Option<i64>,
}

enum Value {
    Number(f64),
    Histogram {
        sum: f64,
        count: u64,
        buckets: Vec<(f64, u64)>,
    },
}

impl Encoder {
    pub fn new(format: Format) -> Self {
        Self {
            format,
            families: Vec::new(),
        }
    }

    pub fn format(&self) -> Format {
        self.format
    }

    pub fn collect(&mut self, collector: &dyn Collect) {
        collector.collect(self);
    }

    /// Starts a family. A counter is typed as one only under a name that ends in
    /// `_total`, the one name both formats allow it.
    pub fn family(&mut self, name: &str, help: &str, kind: Kind) {
        self.families.push(Recorded::Samples {
            name: name.to_owned(),
            help: help.to_owned(),
            kind,
            samples: Vec::new(),
        });
    }

    /// A sample of the current family.
    pub fn sample(&mut self, labels: &[(&str, &str)], value: f64) {
        self.push(labels, Value::Number(value), None);
    }

    /// A sample taken at `timestamp_ms`, in milliseconds since the Unix epoch.
    pub fn sample_at(&mut self, labels: &[(&str, &str)], value: f64, timestamp_ms: i64) {
        self.push(labels, Value::Number(value), Some(timestamp_ms));
    }

    /// `counts` are per bucket, not cumulative, with one more entry than `bounds` for the
    /// observations above the last bound.
    pub fn histogram(&mut self, labels: &[(&str, &str)], bounds: &[f64], counts: &[u64], sum: f64) {
        let bounds = bounds.iter().copied().chain([f64::INFINITY]);
        let value = Value::Histogram {
            sum,
            count: counts.iter().sum(),
            buckets: bounds.zip(counts.iter().copied()).collect(),
        };
        self.push(labels, value, None);
    }

    /// A metric of `prometheus-client` as a family of its own.
    pub(crate) fn metric(
        &mut self,
        name: &'static str,
        help: &'static str,
        metric: impl EncodeMetric + Send + Sync + 'static,
    ) {
        self.families.push(Recorded::Metric {
            name,
            help,
            metric: Box::new(metric),
        });
    }

    pub fn finish(self) -> String {
        let format = self.format;
        // The encoders of prometheus-client have no place for a sample's own time.
        let (timed, untimed): (Vec<Recorded>, Vec<Recorded>) =
            self.families.into_iter().partition(Recorded::is_timed);
        let mut registry = Registry::default();
        registry.register_collector(Box::new(Document {
            format,
            families: untimed,
        }));
        let mut out = String::new();
        let written = match format {
            Format::Text => prometheus_text::encode(&mut out, &registry),
            Format::OpenMetrics => text::encode_registry(&mut out, &registry),
        };
        if written.is_err() {
            out.clear();
        }
        for family in &timed {
            family.write_timed(format, &mut out);
        }
        if format == Format::OpenMetrics {
            out.push_str("# EOF\n");
        }
        out
    }

    fn push(&mut self, labels: &[(&str, &str)], value: Value, timestamp_ms: Option<i64>) {
        if let Some(Recorded::Samples { samples, .. }) = self.families.last_mut() {
            samples.push(Sample {
                labels: labels
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                value,
                timestamp_ms,
            });
        }
    }
}

/// The name a family is described under and its type: a counter without its `_total`,
/// which the encoders append.
fn described(name: &str, kind: Kind) -> (&str, MetricType) {
    match kind {
        Kind::Counter => match name.strip_suffix("_total") {
            Some(base) => (base, MetricType::Counter),
            None => (name, MetricType::Unknown),
        },
        Kind::Gauge => (name, MetricType::Gauge),
        Kind::Histogram => (name, MetricType::Histogram),
        Kind::Untyped => (name, MetricType::Unknown),
    }
}

impl Recorded {
    fn is_timed(&self) -> bool {
        match self {
            Self::Samples { samples, .. } => samples.iter().any(|s| s.timestamp_ms.is_some()),
            Self::Metric { .. } => false,
        }
    }

    fn encode(
        &self,
        format: Format,
        encoder: &mut DescriptorEncoder,
    ) -> Result<(), std::fmt::Error> {
        match self {
            Self::Metric { name, help, metric } => {
                let help = help_for(format, help);
                let kind = match metric.metric_type() {
                    MetricType::Counter => Kind::Counter,
                    MetricType::Gauge | MetricType::Info => Kind::Gauge,
                    MetricType::Histogram => Kind::Histogram,
                    MetricType::Unknown => Kind::Untyped,
                };
                let (name, metric_type) = described(name, kind);
                metric.encode(encoder.encode_descriptor(name, &help, None, metric_type)?)
            }
            Self::Samples {
                name,
                help,
                kind,
                samples,
            } => {
                let (name, metric_type) = described(name, *kind);
                let help = help_for(format, help);
                let mut family = encoder.encode_descriptor(name, &help, None, metric_type)?;
                for sample in samples {
                    let mut one = family.encode_family(&sample.labels)?;
                    match &sample.value {
                        Value::Number(value) if metric_type == MetricType::Counter => {
                            one.encode_counter::<NoLabelSet, f64, f64>(value, None)?;
                        }
                        Value::Number(value) => one.encode_gauge(value)?,
                        Value::Histogram {
                            sum,
                            count,
                            buckets,
                        } => one.encode_histogram::<NoLabelSet>(*sum, *count, buckets, None)?,
                    }
                }
                Ok(())
            }
        }
    }

    // What prometheus-client lacks: a family whose samples carry their own time, as the
    // kubelet's resource metrics do.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a timestamp in seconds is a float"
    )]
    fn write_timed(&self, format: Format, out: &mut String) {
        let Self::Samples {
            name,
            help,
            kind,
            samples,
        } = self
        else {
            return;
        };
        let open_metrics = format == Format::OpenMetrics;
        let (base, metric_type) = described(name, *kind);
        let (family, suffix) = if open_metrics && metric_type == MetricType::Counter {
            (base, "_total")
        } else {
            (&**name, "")
        };
        let kind = match metric_type {
            MetricType::Counter => "counter",
            MetricType::Gauge | MetricType::Info => "gauge",
            MetricType::Histogram => "histogram",
            MetricType::Unknown if open_metrics => "unknown",
            MetricType::Unknown => "untyped",
        };
        let help = escaped_help(format, help);
        let _ = writeln!(out, "# HELP {family} {help}\n# TYPE {family} {kind}");
        for sample in samples {
            let Value::Number(value) = sample.value else {
                continue;
            };
            out.push_str(family);
            out.push_str(suffix);
            let mut separator = '{';
            for (label, text) in &sample.labels {
                let text = text
                    .replace('\\', "\\\\")
                    .replace('\n', "\\n")
                    .replace('"', "\\\"");
                let _ = write!(out, "{separator}{label}=\"{text}\"");
                separator = ',';
            }
            if separator == ',' {
                out.push('}');
            }
            if value.is_finite() {
                let _ = write!(out, " {value}");
            } else if value.is_nan() {
                out.push_str(" NaN");
            } else {
                out.push_str(if value > 0.0 { " +Inf" } else { " -Inf" });
            }
            match sample.timestamp_ms {
                Some(at) if open_metrics => {
                    let _ = writeln!(out, " {}", at as f64 / 1000.0);
                }
                Some(at) => {
                    let _ = writeln!(out, " {at}");
                }
                None => out.push('\n'),
            }
        }
    }
}

/// A help text as the encoder of `format` must be given it: the one for OpenMetrics
/// writes it as it comes, the one for the text format escapes it.
fn help_for(format: Format, help: &str) -> Cow<'_, str> {
    match format {
        Format::Text => Cow::Borrowed(help),
        Format::OpenMetrics => escaped_help(format, help),
    }
}

fn escaped_help(format: Format, help: &str) -> Cow<'_, str> {
    let quote = format == Format::OpenMetrics;
    if !help.contains(|c: char| c == '\\' || c == '\n' || (quote && c == '"')) {
        return Cow::Borrowed(help);
    }
    let mut out = String::with_capacity(help.len() + 2);
    for c in help.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quote => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

struct Document {
    format: Format,
    families: Vec<Recorded>,
}

impl std::fmt::Debug for Document {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Document").finish_non_exhaustive()
    }
}

impl Collector for Document {
    fn encode(&self, mut encoder: DescriptorEncoder) -> Result<(), std::fmt::Error> {
        for family in &self.families {
            family.encode(self.format, &mut encoder)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_metrics_wins_only_when_ranked_first() {
        let prometheus = "application/openmetrics-text;version=1.0.0;q=0.5,application/openmetrics-text;version=0.0.1;q=0.4,text/plain;version=0.0.4;q=0.3,*/*;q=0.2";
        assert_eq!(Format::negotiate(Some(prometheus)), Format::OpenMetrics);
        assert_eq!(
            Format::negotiate(Some("text/plain;version=0.0.4;q=0.5,*/*;q=0.1")),
            Format::Text
        );
        assert_eq!(Format::negotiate(Some("*/*")), Format::Text);
        assert_eq!(
            Format::negotiate(Some("application/openmetrics-text; q=0.1, text/plain")),
            Format::Text
        );
        assert_eq!(
            Format::negotiate(Some("application/openmetrics-text")),
            Format::OpenMetrics
        );
        assert_eq!(Format::negotiate(None), Format::Text);
    }
}
