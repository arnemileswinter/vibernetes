//! What a request to a deprecated API leaves behind: a warning for the client,
//! annotations of the audit record and a series of the metrics.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use v8s_api::ident::{GroupVersionResource, api_version};
use v8s_metrics::{Encoder, Kind};

use crate::registry::{Catalog, ResourceInfo};
use crate::remarks;

struct BuiltIn {
    /// Group, version and resource.
    api: [&'static str; 3],
    since: &'static str,
    /// The release that no longer serves it, where one is set.
    removed: Option<&'static str>,
    /// Version and kind of what to use instead.
    replacement: Option<&'static str>,
}

/// The served built-in APIs that upstream marks deprecated as of v1.38.
const BUILT_IN: [BuiltIn; 1] = [BuiltIn {
    api: ["", "v1", "endpoints"],
    since: "1.33",
    removed: None,
    replacement: Some("discovery.k8s.io/v1 EndpointSlice"),
}];

impl BuiltIn {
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
}

/// That one version of a resource is deprecated. It lives as long as the version is
/// served, and what it remembers of requests with it.
pub(crate) struct Deprecation {
    warning: Box<str>,
    removed: Option<&'static str>,
    /// The subresources that were requested, the resource itself as an empty name.
    requested: Mutex<BTreeSet<&'static str>>,
}

impl Deprecation {
    pub fn new(warning: String) -> Self {
        Self {
            warning: warning.into(),
            removed: None,
            requested: Mutex::default(),
        }
    }

    pub fn of_built_in(gvr: &GroupVersionResource, kind: &str) -> Option<Self> {
        let api = [&*gvr.group, &*gvr.version, &*gvr.resource];
        let entry = BUILT_IN.iter().find(|entry| entry.api == api)?;
        Some(Self {
            removed: entry.removed,
            ..Self::new(entry.warning(kind))
        })
    }

    fn requested(&self) -> BTreeSet<&'static str> {
        let requested = self.requested.lock();
        requested.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Takes over what `previous`, which this replaces, has seen.
    pub fn succeed(&self, previous: &Self) {
        let seen = previous.requested();
        let requested = self.requested.lock();
        requested
            .unwrap_or_else(PoisonError::into_inner)
            .extend(seen);
    }
}

/// Remarks on a request to `resource` or a subresource it has, if that is deprecated.
pub(crate) fn remark(resource: &ResourceInfo, subresource: &str) {
    let Some(deprecation) = &resource.deprecation else {
        return;
    };
    let mut known = std::iter::once(&"").chain(resource.subresources.iter());
    let Some(&requested) = known.find(|name| **name == subresource) else {
        return;
    };
    remarks::warn(&deprecation.warning);
    remarks::annotate("k8s.io/deprecated", "true");
    if let Some(removed) = deprecation.removed {
        remarks::annotate("k8s.io/removed-release", removed);
    }
    let seen = deprecation.requested.lock();
    seen.unwrap_or_else(PoisonError::into_inner)
        .insert(requested);
}

/// Writes a series for each deprecated API of `catalog` that was requested.
pub(crate) fn collect(catalog: &Catalog, out: &mut Encoder) {
    let mut series = BTreeSet::new();
    for info in catalog.iter() {
        let Some(deprecation) = &info.deprecation else {
            continue;
        };
        for subresource in deprecation.requested() {
            series.insert([
                info.gvr.group.to_string(),
                info.gvr.version.to_string(),
                info.gvr.resource.to_string(),
                subresource.to_owned(),
                deprecation.removed.unwrap_or_default().to_owned(),
            ]);
        }
    }
    if series.is_empty() {
        return;
    }
    out.family(
        "apiserver_requested_deprecated_apis",
        "Gauge of deprecated APIs that have been requested, broken out by API group, version, resource, subresource, and removed_release.",
        Kind::Gauge,
    );
    for [group, version, resource, subresource, removed] in &series {
        out.sample(
            &[
                ("group", group),
                ("version", version),
                ("resource", resource),
                ("subresource", subresource),
                ("removed_release", removed),
            ],
            1.0,
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use v8s_metrics::{Format, parse};

    use super::*;

    /// Resource, version and subresource of every series.
    pub(crate) fn series(catalog: &Catalog) -> Vec<String> {
        let mut out = Encoder::new(Format::Text);
        collect(catalog, &mut out);
        let text = out.finish();
        parse(&text)
            .map(|sample| {
                let sample = sample.unwrap();
                let label = |name: &str| sample.label(name).unwrap_or_default().to_owned();
                let (resource, version) = (label("resource"), label("version"));
                format!("{resource}/{version}/{}", label("subresource"))
            })
            .collect()
    }

    #[tokio::test]
    async fn requests_to_deprecated_apis_are_remarked_on() {
        let catalog = Catalog::builtin();
        let remarks_on = async |group: &str, resource: &str, subresource: &str| {
            let gvr = GroupVersionResource::new(group, "v1", resource);
            let info = catalog.get(&gvr).unwrap();
            remarks::collect(async {
                remark(&info, subresource);
                remarks::annotations()
            })
            .await
        };
        let nothing = (BTreeMap::new(), Vec::new());
        let current = remarks_on("discovery.k8s.io", "endpointslices", "").await;
        assert_eq!(current, nothing);
        assert_eq!(remarks_on("", "endpoints", "absent").await, nothing);
        assert!(series(&catalog).is_empty());

        let (annotations, warnings) = remarks_on("", "endpoints", "").await;
        assert_eq!(
            warnings,
            ["v1 Endpoints is deprecated in v1.33+; use discovery.k8s.io/v1 EndpointSlice"]
        );
        assert_eq!(
            annotations,
            BTreeMap::from([("k8s.io/deprecated".to_owned(), "true".to_owned())])
        );
        assert_eq!(series(&catalog), ["endpoints/v1/"]);
    }

    #[test]
    fn a_warning_names_the_release_that_drops_the_api() {
        let leaving = BuiltIn {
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
