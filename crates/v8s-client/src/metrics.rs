//! What the client of an agent reports: its requests and the renewal of the node's
//! certificates.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use v8s_metrics::{CounterVec, Encoder, HistogramVec, Kind};

static REQUESTS: CounterVec<3> = CounterVec::new(
    "rest_client_requests_total",
    "Number of HTTP requests, partitioned by status code, method, and host.",
    ["code", "host", "method"],
    256,
    (),
);
static REQUEST_DURATION: HistogramVec<2> = HistogramVec::new(
    "rest_client_request_duration_seconds",
    "Request latency in seconds. Broken down by verb, and host.",
    ["host", "verb"],
    32,
    &[
        0.005, 0.025, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0,
    ],
);
static CLIENT_RENEW_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_certificate_manager_client_expiration_renew_errors",
    "Counter of certificate renewal errors.",
    [],
    1,
    (),
);
static SERVING_RENEW_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_server_expiration_renew_errors",
    "Counter of certificate renewal errors.",
    [],
    1,
    (),
);

/// When the node's client certificate expires, in seconds since the Unix epoch.
static CLIENT_EXPIRY: Mutex<Option<i64>> = Mutex::new(None);

/// A request ended with the HTTP status `code`, or without an answer. `took` is absent
/// for watches, which last as long as they are wanted.
pub(crate) fn requested(method: &str, host: &str, code: Option<u16>, took: Option<Duration>) {
    let code = code.map_or_else(|| "<error>".to_owned(), |code| code.to_string());
    REQUESTS.with(&[&code, host, method]).inc();
    if let Some(took) = took {
        REQUEST_DURATION
            .with(&[host, method])
            .observe(took.as_secs_f64());
    }
}

/// The node identifies itself with a certificate that expires at `not_after`.
pub(crate) fn client_certificate(not_after: i64) {
    *CLIENT_EXPIRY.lock().unwrap_or_else(PoisonError::into_inner) = Some(not_after);
}

pub(crate) fn client_certificate_not_renewed() {
    CLIENT_RENEW_ERRORS.get().inc();
}

/// Counts a failure to replace the certificate the node's own API serves.
pub fn serving_certificate_not_renewed() {
    SERVING_RENEW_ERRORS.get().inc();
}

pub fn collect_metrics(out: &mut Encoder) {
    out.collect(&REQUESTS);
    out.collect(&REQUEST_DURATION);
    out.collect(&CLIENT_RENEW_ERRORS);
    out.collect(&SERVING_RENEW_ERRORS);
    out.family(
        "kubelet_certificate_manager_client_ttl_seconds",
        "Gauge of the TTL (time-to-live) of the Kubelet's client certificate. The value is in seconds until certificate expiry (negative if already expired). If client certificate is invalid or unused, the value will be +INF.",
        Kind::Gauge,
    );
    let expiry = *CLIENT_EXPIRY.lock().unwrap_or_else(PoisonError::into_inner);
    let left = expiry.map_or(f64::INFINITY, |expiry| {
        expiry.saturating_sub(crate::identity::now()) as f64
    });
    out.sample(&[], left);
}

#[cfg(test)]
mod tests {
    use v8s_metrics::Format;

    use super::*;

    #[test]
    fn requests_and_the_certificate() {
        let host = "metrics.test:6443";
        requested("GET", host, Some(200), Some(Duration::from_millis(50)));
        requested("GET", host, Some(200), None);
        requested("POST", host, None, Some(Duration::from_secs(1)));
        client_certificate(crate::identity::now() + 1000);
        client_certificate_not_renewed();
        serving_certificate_not_renewed();
        let mut out = Encoder::new(Format::Text);
        collect_metrics(&mut out);
        let text = out.finish();
        assert_eq!(v8s_metrics::duplicates(&text), [""; 0]);
        let samples: Vec<_> = v8s_metrics::parse(&text).collect::<Result<_, _>>().unwrap();
        let value = |name: &str, labels: &[(&str, &str)]| {
            samples
                .iter()
                .find(|sample| {
                    sample.name == name
                        && labels
                            .iter()
                            .all(|(label, value)| sample.label(label) == Some(*value))
                })
                .unwrap_or_else(|| panic!("{name}{labels:?} in {text}"))
                .value
        };
        let host = ("host", host);
        assert_eq!(
            value(
                "rest_client_requests_total",
                &[host, ("method", "GET"), ("code", "200")]
            ),
            2.0
        );
        assert_eq!(
            value(
                "rest_client_requests_total",
                &[host, ("method", "POST"), ("code", "<error>")]
            ),
            1.0
        );
        assert_eq!(
            value(
                "rest_client_request_duration_seconds_count",
                &[host, ("verb", "GET")]
            ),
            1.0
        );
        let left = value("kubelet_certificate_manager_client_ttl_seconds", &[]);
        assert!(left <= 1000.0 && left > 900.0, "{left}");
        for errors in [
            "kubelet_certificate_manager_client_expiration_renew_errors",
            "kubelet_server_expiration_renew_errors",
        ] {
            assert!(value(errors, &[]) >= 1.0);
        }
    }
}
