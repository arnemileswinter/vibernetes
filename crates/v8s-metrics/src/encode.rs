use std::fmt::Write as _;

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

/// Writes families one after the other: [`Encoder::family`], then its samples.
pub struct Encoder {
    out: String,
    format: Format,
    name: String,
    kind: Kind,
}

impl Encoder {
    pub fn new(format: Format) -> Self {
        Self {
            out: String::new(),
            format,
            name: String::new(),
            kind: Kind::Untyped,
        }
    }

    pub fn format(&self) -> Format {
        self.format
    }

    pub fn collect(&mut self, collector: &dyn Collect) {
        collector.collect(self);
    }

    /// Starts a family. OpenMetrics names a counter family without its `_total`, which
    /// its samples carry.
    pub fn family(&mut self, name: &str, help: &str, kind: Kind) {
        self.name.clear();
        self.name.push_str(name);
        self.kind = kind;
        let open_metrics = self.format == Format::OpenMetrics;
        if open_metrics
            && kind == Kind::Counter
            && let Some(base) = name.strip_suffix("_total")
        {
            self.name.truncate(base.len());
        }
        let _ = write!(self.out, "# HELP {} ", self.name);
        for c in help.chars() {
            match c {
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '"' if open_metrics => self.out.push_str("\\\""),
                c => self.out.push(c),
            }
        }
        let kind = match kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
            Kind::Histogram => "histogram",
            Kind::Untyped if open_metrics => "unknown",
            Kind::Untyped => "untyped",
        };
        let _ = writeln!(self.out, "\n# TYPE {} {kind}", self.name);
    }

    /// A sample of the current family; `suffix` is appended to the family's name.
    pub fn sample(&mut self, suffix: &str, labels: &[(&str, &str)], value: f64) {
        self.line(suffix, labels, None, value, None);
    }

    /// A sample taken at `timestamp_ms`, in milliseconds since the Unix epoch.
    pub fn sample_at(
        &mut self,
        suffix: &str,
        labels: &[(&str, &str)],
        value: f64,
        timestamp_ms: i64,
    ) {
        self.line(suffix, labels, None, value, Some(timestamp_ms));
    }

    /// `counts` are per bucket, not cumulative, with one more entry than `bounds` for the
    /// observations above the last bound.
    #[expect(clippy::cast_precision_loss, reason = "the formats carry floats")]
    pub fn histogram(&mut self, labels: &[(&str, &str)], bounds: &[f64], counts: &[u64], sum: f64) {
        let mut cumulative = 0;
        for (index, count) in counts.iter().enumerate() {
            cumulative += count;
            let bound = bounds.get(index).copied().unwrap_or(f64::INFINITY);
            self.line("_bucket", labels, Some(bound), cumulative as f64, None);
        }
        self.line("_sum", labels, None, sum, None);
        self.line("_count", labels, None, cumulative as f64, None);
    }

    pub fn finish(mut self) -> String {
        if self.format == Format::OpenMetrics {
            self.out.push_str("# EOF\n");
        }
        self.out
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "a timestamp in seconds is a float"
    )]
    fn line(
        &mut self,
        suffix: &str,
        labels: &[(&str, &str)],
        le: Option<f64>,
        value: f64,
        timestamp_ms: Option<i64>,
    ) {
        let open_metrics = self.format == Format::OpenMetrics;
        self.out.push_str(&self.name);
        self.out.push_str(suffix);
        if open_metrics && self.kind == Kind::Counter && suffix.is_empty() {
            self.out.push_str("_total");
        }
        let mut separator = '{';
        for (name, value) in labels {
            self.out.push(separator);
            separator = ',';
            self.out.push_str(name);
            self.out.push_str("=\"");
            for c in value.chars() {
                match c {
                    '\\' => self.out.push_str("\\\\"),
                    '\n' => self.out.push_str("\\n"),
                    '"' => self.out.push_str("\\\""),
                    c => self.out.push(c),
                }
            }
            self.out.push('"');
        }
        if let Some(le) = le {
            self.out.push(separator);
            separator = ',';
            self.out.push_str("le=\"");
            float(&mut self.out, le, open_metrics);
            self.out.push('"');
        }
        if separator == ',' {
            self.out.push('}');
        }
        self.out.push(' ');
        float(&mut self.out, value, open_metrics);
        if let Some(timestamp) = timestamp_ms {
            self.out.push(' ');
            if open_metrics {
                let _ = write!(self.out, "{}", timestamp as f64 / 1000.0);
            } else {
                let _ = write!(self.out, "{timestamp}");
            }
        }
        self.out.push('\n');
    }
}

// The shortest decimal that reads back as the same number, in scientific notation below
// 1e-4 and from 1e6 up: the spelling scrapers and queries see from other exporters
// (`le="1e+06"`). OpenMetrics requires a float to look like one.
fn float(out: &mut String, value: f64, open_metrics: bool) {
    if value.is_nan() {
        out.push_str("NaN");
    } else if value == f64::INFINITY {
        out.push_str("+Inf");
    } else if value == f64::NEG_INFINITY {
        out.push_str("-Inf");
    } else {
        let scientific = format!("{value:e}");
        let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
        let exponent: i32 = exponent.parse().unwrap_or(0);
        if value != 0.0 && !(-4..6).contains(&exponent) {
            let sign = if exponent < 0 { '-' } else { '+' };
            let _ = write!(out, "{mantissa}e{sign}{:02}", exponent.abs());
        } else {
            let start = out.len();
            let _ = write!(out, "{value}");
            if open_metrics && !out[start..].contains('.') {
                out.push_str(".0");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spelled(value: f64, open_metrics: bool) -> String {
        let mut out = String::new();
        float(&mut out, value, open_metrics);
        out
    }

    #[test]
    fn floats_are_spelled_as_other_exporters_spell_them() {
        for (value, text) in [
            (0.0, "0"),
            (1.0, "1"),
            (0.005, "0.005"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (100_000.0, "100000"),
            (1_000_000.0, "1e+06"),
            (1_234_567.0, "1.234567e+06"),
            (1e9, "1e+09"),
            (2.5e-7, "2.5e-07"),
            (1e100, "1e+100"),
            (-3.5, "-3.5"),
            (f64::INFINITY, "+Inf"),
            (f64::NEG_INFINITY, "-Inf"),
            (f64::NAN, "NaN"),
        ] {
            assert_eq!(spelled(value, false), text);
        }
        assert_eq!(spelled(1.0, true), "1.0");
        assert_eq!(spelled(0.5, true), "0.5");
        assert_eq!(spelled(1e6, true), "1e+06");
        assert_eq!(spelled(f64::INFINITY, true), "+Inf");
    }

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
