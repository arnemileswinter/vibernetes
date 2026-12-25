//! What a request to a deprecated built-in API leaves behind: a warning for the client,
//! annotations of the audit record and a series of the metrics.

use v8s_api::ident::api_version;
use v8s_metrics::GaugeVec;

use crate::registry::ResourceInfo;
use crate::remarks;

struct Deprecated {
    /// Group, version and resource.
    api: [&'static str; 3],
    since: &'static str,
    /// The release that no longer serves it, where one is set.
    removed: Option<&'static str>,
    /// Version and kind of what to use instead.
    replacement: Option<&'static str>,
}

/// The served APIs that upstream marks deprecated as of v1.38.
const DEPRECATED: [Deprecated; 1] = [Deprecated {
    api: ["", "v1", "endpoints"],
    since: "1.33",
    removed: None,
    replacement: Some("discovery.k8s.io/v1 EndpointSlice"),
}];

pub(crate) static REQUESTED: GaugeVec<5> = GaugeVec::new(
    "apiserver_requested_deprecated_apis",
    "Gauge of deprecated APIs that have been requested, broken out by API group, version, resource, subresource, and removed_release.",
    [
        "group",
        "version",
        "resource",
        "subresource",
        "removed_release",
    ],
    DEPRECATED.len(),
    (),
);

impl Deprecated {
    fn warning(&self, kind: &str) -> String {
        let [group, version, _] = self.api;
        let api_version = api_version(group, version);
        let unavailable = self.removed.map(|v| format!(", unavailable in v{v}+"));
        let instead = self.replacement.map(|api| format!("; use {api}"));
        format!(
            "{api_version} {kind} is deprecated in v{}+{}{}",
            self.since,
            unavailable.unwrap_or_default(),
            instead.unwrap_or_default()
        )
    }

    fn remark(&self, kind: &str) {
        remarks::warn(&self.warning(kind));
        remarks::annotate("k8s.io/deprecated", "true");
        if let Some(removed) = self.removed {
            remarks::annotate("k8s.io/removed-release", removed);
        }
        let [group, version, resource] = self.api;
        let removed = self.removed.unwrap_or_default();
        REQUESTED
            .with(&[group, version, resource, "", removed])
            .set(1.0);
    }
}

/// Remarks on a request to `resource` itself, if that is deprecated.
pub(crate) fn remark(resource: &ResourceInfo) {
    let gvr = &resource.gvr;
    let api = [&*gvr.group, &*gvr.version, &*gvr.resource];
    if let Some(deprecated) = DEPRECATED.iter().find(|entry| entry.api == api) {
        deprecated.remark(&resource.gvk.kind);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use v8s_api::ident::GroupVersionResource;

    use super::*;
    use crate::registry::Catalog;

    #[tokio::test]
    async fn requests_to_deprecated_apis_are_remarked_on() {
        let catalog = Catalog::builtin();
        let remarks_on = async |group: &str, resource: &str| {
            let gvr = GroupVersionResource::new(group, "v1", resource);
            let info = catalog.get(&gvr).unwrap();
            remarks::collect(async {
                remark(&info);
                remarks::annotations()
            })
            .await
        };
        let (annotations, warnings) = remarks_on("", "endpoints").await;
        assert_eq!(
            warnings,
            ["v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice"]
        );
        assert_eq!(
            annotations,
            BTreeMap::from([("k8s.io/deprecated".to_owned(), "true".to_owned())])
        );
        let requested = REQUESTED.with(&["", "v1", "endpoints", "", ""]);
        assert!((requested.get() - 1.0).abs() < f64::EPSILON);

        let (annotations, warnings) = remarks_on("discovery.k8s.io", "endpointslices").await;
        assert!(warnings.is_empty() && annotations.is_empty());
    }

    #[test]
    fn a_warning_names_the_release_that_drops_the_api() {
        let leaving = Deprecated {
            api: ["batch", "v1beta1", "cronjobs"],
            since: "1.21",
            removed: Some("1.25"),
            replacement: Some("batch/v1 CronJob"),
        };
        assert_eq!(
            leaving.warning("CronJob"),
            "batch/v1beta1 CronJob is deprecated in v1.21+, unavailable in v1.25+; use batch/v1 CronJob"
        );
    }
}
