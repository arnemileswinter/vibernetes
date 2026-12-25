//! The proxy's counters under the `kubeproxy_*` names of the upstream proxy.

use v8s_metrics::{Collect, Encoder, Kind};

use crate::status::Status;

// A duration of which only the count and the sum are kept: a histogram whose one bucket
// is the unbounded one.
fn duration(out: &mut Encoder, name: &str, help: &str, count: u64, sum: f64) {
    out.family(name, help, Kind::Histogram);
    out.histogram(&[], &[], &[count], sum);
}

fn single(out: &mut Encoder, name: &str, help: &str, kind: Kind, value: u64) {
    out.family(name, help, kind);
    out.sample(&[], value as f64);
}

impl Collect for Status {
    fn collect(&self, out: &mut Encoder) {
        let m = self.metrics();
        duration(
            out,
            "kubeproxy_sync_proxy_rules_duration_seconds",
            "SyncProxyRules latency in seconds",
            m.sync_proxy_rules_count,
            m.sync_proxy_rules_duration_seconds_sum,
        );
        duration(
            out,
            "kubeproxy_sync_full_proxy_rules_duration_seconds",
            "SyncProxyRules latency in seconds for full resyncs",
            m.sync_full_proxy_rules_count,
            m.sync_full_proxy_rules_duration_seconds_sum,
        );
        duration(
            out,
            "kubeproxy_sync_partial_proxy_rules_duration_seconds",
            "SyncProxyRules latency in seconds for partial resyncs",
            m.sync_partial_proxy_rules_count,
            m.sync_partial_proxy_rules_duration_seconds_sum,
        );
        out.family(
            "kubeproxy_sync_proxy_rules_last_timestamp_seconds",
            "The last time proxy rules were successfully synced",
            Kind::Gauge,
        );
        out.sample(&[], m.sync_proxy_rules_last_timestamp_seconds);
        out.family(
            "kubeproxy_sync_proxy_rules_last_queued_timestamp_seconds",
            "The last time a sync of proxy rules was queued",
            Kind::Gauge,
        );
        out.sample(&[], m.sync_proxy_rules_last_queued_timestamp_seconds);
        single(
            out,
            "kubeproxy_sync_proxy_rules_service_changes_total",
            "Cumulative proxy rules Service changes",
            Kind::Counter,
            m.sync_proxy_rules_service_changes_total,
        );
        single(
            out,
            "kubeproxy_sync_proxy_rules_endpoint_changes_total",
            "Cumulative proxy rules Endpoint changes",
            Kind::Counter,
            m.sync_proxy_rules_endpoint_changes_total,
        );
        single(
            out,
            "kubeproxy_sync_proxy_rules_nftables_sync_failures_total",
            "Cumulative proxy nftables rule sync failures",
            Kind::Counter,
            m.sync_proxy_rules_nftables_sync_failures_total,
        );
        single(
            out,
            "kubeproxy_sync_proxy_rules_nftables_cleanup_failures_total",
            "Cumulative proxy nftables rule cleanup failures",
            Kind::Counter,
            m.sync_proxy_rules_nftables_cleanup_failures_total,
        );
        out.family(
            "kubeproxy_sync_proxy_rules_no_local_endpoints_total",
            "Number of services with a Local traffic policy and no endpoints",
            Kind::Gauge,
        );
        for (policy, count) in [
            ("external", m.sync_proxy_rules_no_local_endpoints_external),
            ("internal", m.sync_proxy_rules_no_local_endpoints_internal),
        ] {
            out.sample(&[("traffic_policy", policy)], count as f64);
        }
        single(
            out,
            "kubeproxy_conntrack_reconciler_deleted_entries_total",
            "Cumulative conntrack flows deleted by conntrack reconciler",
            Kind::Counter,
            m.conntrack_reconciler_deleted_entries_total,
        );
        duration(
            out,
            "kubeproxy_conntrack_reconciler_sync_duration_seconds",
            "ReconcileConntrackFlows latency in seconds",
            m.conntrack_reconciler_sync_count,
            m.conntrack_reconciler_sync_duration_seconds_sum,
        );
        crate::tables::collect(out);
    }
}

#[cfg(test)]
mod tests {
    use v8s_metrics::{Format, parse, render};

    use super::*;

    #[test]
    fn counters_are_published_under_the_upstream_names() {
        let status = Status::new();
        status.update(|metrics| {
            metrics.sync_proxy_rules_count = 3;
            metrics.sync_proxy_rules_duration_seconds_sum = 0.75;
            metrics.sync_proxy_rules_endpoint_changes_total = 7;
            metrics.sync_proxy_rules_no_local_endpoints_internal = 2;
        });
        let text = render(Format::Text, &[&status]);
        let value = |name: &str, label: Option<(&str, &str)>| {
            parse(&text)
                .map(Result::unwrap)
                .find(|s| s.name == name && label.is_none_or(|(k, v)| s.label(k) == Some(v)))
                .map(|s| s.value)
        };
        assert_eq!(
            value("kubeproxy_sync_proxy_rules_duration_seconds_count", None),
            Some(3.0)
        );
        assert_eq!(
            value("kubeproxy_sync_proxy_rules_duration_seconds_sum", None),
            Some(0.75)
        );
        assert_eq!(
            value(
                "kubeproxy_sync_proxy_rules_duration_seconds_bucket",
                Some(("le", "+Inf"))
            ),
            Some(3.0)
        );
        assert_eq!(
            value("kubeproxy_sync_proxy_rules_endpoint_changes_total", None),
            Some(7.0)
        );
        assert_eq!(
            value(
                "kubeproxy_sync_proxy_rules_no_local_endpoints_total",
                Some(("traffic_policy", "internal"))
            ),
            Some(2.0)
        );
        assert!(text.contains("# TYPE kubeproxy_sync_proxy_rules_duration_seconds histogram"));
    }
}
