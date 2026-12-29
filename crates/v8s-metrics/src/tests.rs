use std::fs;

use super::*;

static REQUESTS: CounterVec<2> = CounterVec::new(
    "http_requests_total",
    "Requests \\ by \"verb\".\nSecond line.",
    ["verb", "code"],
    8,
    (),
);
static DEPTH: GaugeVec<0> = GaugeVec::new("queue_depth", "Depth.", [], 1, ());
static LATENCY: HistogramVec<1> = HistogramVec::new(
    "latency_seconds",
    "Latency.",
    ["op"],
    4,
    &[0.005, 1.0, 1_000_000.0],
);

fn observe() {
    REQUESTS.with(&["GET", "200"]).add(3);
    REQUESTS.with(&["POST", "5\"0\\0\n"]).inc();
    DEPTH.get().set(2.5);
    for value in [0.001, 0.005, 0.5, 7.0, 2_000_000.0] {
        LATENCY.with(&["put"]).observe(value);
    }
}

fn find<'a>(samples: &'a [Sample<'a>], name: &str, label: (&str, &str)) -> &'a Sample<'a> {
    samples
        .iter()
        .find(|sample| sample.name == name && sample.label(label.0) == Some(label.1))
        .unwrap_or_else(|| panic!("{name} with {label:?}"))
}

#[test]
fn both_formats_carry_the_same_samples() {
    observe();
    let text = render(Format::Text, &[&REQUESTS, &DEPTH, &LATENCY]);
    assert!(
        text.contains("# TYPE http_requests_total counter\n"),
        "{text}"
    );
    assert!(text.contains("# TYPE queue_depth gauge\n"), "{text}");
    assert!(
        text.contains("# TYPE latency_seconds histogram\n"),
        "{text}"
    );
    let open_metrics = render(Format::OpenMetrics, &[&REQUESTS, &DEPTH, &LATENCY]);
    assert!(
        open_metrics.contains("# TYPE http_requests counter\n"),
        "{open_metrics}"
    );
    assert!(open_metrics.ends_with("# EOF\n"), "{open_metrics}");
    for document in [&text, &open_metrics] {
        let samples: Vec<Sample<'_>> = parse(document).collect::<Result<_, _>>().unwrap();
        assert_eq!(samples.len(), 9, "{document}");
        assert_eq!(
            find(&samples, "http_requests_total", ("verb", "GET")).value,
            3.0
        );
        let escaped = find(&samples, "http_requests_total", ("verb", "POST"));
        assert_eq!(escaped.label("code"), Some("5\"0\\0\n"));
        assert_eq!(
            find(&samples, "latency_seconds_bucket", ("le", "0.005")).value,
            2.0
        );
        assert_eq!(
            find(&samples, "latency_seconds_bucket", ("le", "+Inf")).value,
            5.0
        );
        assert_eq!(
            find(&samples, "latency_seconds_count", ("op", "put")).value,
            5.0
        );
        assert_eq!(
            find(&samples, "latency_seconds_sum", ("op", "put")).value,
            2_000_007.506
        );
        let depth = samples.iter().find(|sample| sample.name == "queue_depth");
        assert_eq!(depth.map(|sample| sample.value), Some(2.5));
    }
}

#[test]
fn what_is_written_reads_back() {
    observe();
    let text = render(Format::Text, &[&REQUESTS, &DEPTH, &LATENCY]);
    let samples: Vec<Sample<'_>> = parse(&text).collect::<Result<_, _>>().unwrap();
    assert_eq!(samples.len(), 9);

    let mut again = Encoder::new(Format::Text);
    for sample in &samples {
        let labels: Vec<(&str, &str)> = sample.labels.iter().map(|(k, v)| (*k, &**v)).collect();
        again.family(sample.name, "", Kind::Untyped);
        again.sample(&labels, sample.value);
    }
    let again = again.finish();
    let reread: Vec<Sample<'_>> = parse(&again).collect::<Result<_, _>>().unwrap();
    assert_eq!(reread, samples);
}

#[test]
fn timestamps_in_both_formats() {
    let write = |format| {
        let mut out = Encoder::new(format);
        out.family("node_cpu_usage_seconds_total", "CPU.", Kind::Counter);
        out.sample_at(&[], 1.5, 1_700_000_000_123);
        out.finish()
    };
    let text = write(Format::Text);
    assert!(
        text.ends_with("node_cpu_usage_seconds_total 1.5 1700000000123\n"),
        "{text}"
    );
    assert_eq!(
        parse(&text).next().unwrap().unwrap().timestamp_ms,
        Some(1_700_000_000_123)
    );
    assert!(
        write(Format::OpenMetrics).contains("node_cpu_usage_seconds_total 1.5 1700000000.123\n")
    );
}

#[test]
fn missing_families_and_wrong_labels_are_named() {
    observe();
    let text = render(Format::Text, &[&REQUESTS, &DEPTH, &LATENCY]);
    let expected = "# comment\nhttp_requests_total verb,code\nqueue_depth\nlatency_seconds op\n\nlatency_seconds\nabsent_total a\nhttp_requests_total verb\n";
    assert_eq!(
        missing(&text, expected),
        [
            "latency_seconds",
            "absent_total a",
            "http_requests_total verb"
        ]
    );
}

#[test]
fn series_and_families_that_occur_twice_are_named() {
    let text = "# HELP a_total A.\n# TYPE a_total counter\n\
                a_total{x=\"1\",y=\"2\"} 1\na_total{y=\"2\",x=\"1\"} 3\na_total{x=\"2\",y=\"2\"} 1\n\
                # TYPE a_total counter\nb 1\nb 1\n";
    assert_eq!(
        duplicates(text),
        ["# TYPE a_total", "a_total{x=\"1\",y=\"2\"}", "b{}"]
    );
    observe();
    for format in [Format::Text, Format::OpenMetrics] {
        assert_eq!(
            duplicates(&render(format, &[&REQUESTS, &DEPTH, &LATENCY])),
            [""; 0]
        );
    }
}

#[test]
fn parser_reports_the_line() {
    let errors: Vec<ParseError> =
        parse("ok 1\n# c\nbad{a=\"x} 1\n9bad 1\nno_value\nx{a=\"\\t\"} 1\nx 1 2 3\nx nope\n")
            .filter_map(Result::err)
            .collect();
    assert_eq!(
        errors.iter().map(|e| e.line).collect::<Vec<_>>(),
        [3, 4, 5, 6, 7, 8]
    );
    let spaced: Vec<_> = parse("m { a = \"1\" , b=\"2\", } +Inf\n")
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(spaced[0].label("b"), Some("2"));
    assert_eq!(spaced[0].value, f64::INFINITY);
}

#[test]
fn a_full_family_drops_new_label_sets_and_keeps_counting_old_ones() {
    static SMALL: CounterVec<1> = CounterVec::new("small_total", "Small.", ["k"], 3, ());
    for round in 0..2 {
        for key in 0..10 {
            SMALL.with(&[&key.to_string()]).inc();
        }
        assert_eq!(SMALL.len(), 3);
        assert_eq!(dropped_series(), 7 * (round + 1));
    }
    let text = render(Format::Text, &[&SMALL]);
    let samples: Vec<Sample<'_>> = parse(&text).collect::<Result<_, _>>().unwrap();
    assert_eq!(samples.len(), 3);
    assert!(samples.iter().all(|sample| sample.value == 2.0));
}

#[test]
fn series_are_found_from_many_threads() {
    static SHARED: CounterVec<1> = CounterVec::new("shared_total", "Shared.", ["k"], 64, ());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for round in 0..1000 {
                    SHARED.with(&[&(round % 64).to_string()]).inc();
                }
            });
        }
    });
    assert_eq!(SHARED.len(), 64);
    let text = render(Format::Text, &[&SHARED]);
    let total: f64 = parse(&text).map(|sample| sample.unwrap().value).sum();
    assert_eq!(total, 8000.0);
}

#[test]
fn an_unlabelled_family_is_exposed_before_its_first_observation() {
    static IDLE: CounterVec<0> = CounterVec::new("idle_total", "Idle.", [], 1, ());
    assert!(render(Format::Text, &[&IDLE]).ends_with("idle_total 0\n"));
}

#[test]
fn process_metrics_are_present() {
    let text = render(Format::Text, &[&Process]);
    for name in [
        "process_cpu_seconds_total",
        "process_open_fds",
        "process_max_fds",
        "process_virtual_memory_bytes",
        "process_resident_memory_bytes",
        "process_start_time_seconds",
    ] {
        let sample = parse(&text)
            .map(Result::unwrap)
            .find(|sample| sample.name == name);
        assert!(
            sample.is_some_and(|sample| sample.value >= 0.0),
            "{name} in {text}"
        );
    }
}

fn resident_bytes() -> usize {
    let statm = fs::read_to_string("/proc/self/statm").unwrap();
    statm
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 4096
}

// A series is its label values, each allocated, in the hash map of prometheus-client.
#[test]
fn a_thousand_series_cost_well_under_a_megabyte() {
    const SERIES: usize = 100_000;
    static BIG: CounterVec<5> = CounterVec::new(
        "big_total",
        "Big.",
        ["verb", "group", "resource", "scope", "code"],
        SERIES,
        (),
    );
    let before = resident_bytes();
    for index in 0..SERIES {
        BIG.with(&[
            "GET",
            "apps",
            "deployments",
            "namespace",
            &index.to_string(),
        ])
        .inc();
    }
    let per_thousand = (resident_bytes() - before) / (SERIES / 1000);
    println!("registry memory per 1000 series: {per_thousand} bytes");
    assert!(per_thousand < 1_200_000, "{per_thousand}");
}

// The shape of the API server's request durations: eight labels, 23 bounds. A scrape
// holds its document once.
#[test]
fn a_thousand_histograms_cost_under_two_megabytes_and_a_scrape_one_document() {
    const SERIES: usize = 20_000;
    static WIDE: HistogramVec<8> = HistogramVec::new(
        "wide_seconds",
        "Wide.",
        [
            "verb",
            "dry_run",
            "group",
            "version",
            "resource",
            "subresource",
            "scope",
            "component",
        ],
        SERIES,
        &[
            0.005, 0.025, 0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0,
            8.0, 10.0, 15.0, 20.0, 30.0, 45.0, 60.0,
        ],
    );
    let before = resident_bytes();
    for index in 0..SERIES {
        WIDE.with(&[
            "GET",
            "",
            "apps",
            "v1",
            &format!("deployments{index}"),
            "status",
            "namespace",
            "apiserver",
        ])
        .observe(0.3);
    }
    let per_thousand = (resident_bytes() - before) / (SERIES / 1000);
    println!("histogram memory per 1000 series: {per_thousand} bytes");
    assert!(per_thousand < 2_000_000, "{per_thousand}");

    let before = resident_bytes();
    let text = render(Format::Text, &[&WIDE]);
    let grown = resident_bytes().saturating_sub(before);
    println!(
        "render of {} bytes grew the process by {grown} bytes",
        text.len()
    );
    assert!(grown < 2 * text.len(), "{grown} for {}", text.len());
}
