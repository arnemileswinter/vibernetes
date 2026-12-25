//! What a request asks for, read from its method, path and query: the
//! attributes authorization, audit and routing act on.

use http::Method;
use thiserror::Error;
use v8s_api::meta::validation::is_path_segment_name;
use v8s_api::selector::{FieldSelector, Selector};

use crate::query;

/// The request attributes derived from the URL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestInfo {
    /// Whether the request addresses an API resource or subresource.
    pub is_resource_request: bool,
    /// The decoded URL path.
    pub path: String,
    /// The API verb for resource requests (`get`, `list`, `watch`, `create`,
    /// `update`, `patch`, `delete`, `deletecollection`, `proxy`); the
    /// lowercase HTTP method otherwise.
    pub verb: String,
    pub api_prefix: String,
    pub api_group: String,
    pub api_version: String,
    pub namespace: String,
    /// The resource, not the kind: `pods`.
    pub resource: String,
    pub subresource: String,
    /// Empty for collection requests unless a `metadata.name` field
    /// selector pins a single object.
    pub name: String,
    /// The path from the resource on: `[resource, name, subresource, ...]`.
    pub parts: Vec<String>,
    /// The raw selectors, only for verbs that honour them.
    pub field_selector: String,
    pub label_selector: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestInfoError {
    #[error("invalid URL escape in path")]
    InvalidPath,
    #[error("unable to determine kind and namespace from url, {0}")]
    Incomplete(String),
}

/// Path segments that select an action instead of a resource.
const SPECIAL_VERBS: [&str; 2] = ["proxy", "watch"];
/// Subresources of a namespace, to tell `/namespaces/ns/status` from a
/// resource named `status` inside the namespace.
const NAMESPACE_SUBRESOURCES: [&str; 2] = ["status", "finalize"];

impl RequestInfo {
    /// `path` and `query` are taken as they arrive, still percent-encoded.
    pub fn resolve(
        method: &Method,
        path: &str,
        query: Option<&str>,
    ) -> Result<Self, RequestInfoError> {
        let path = decode_path(path)?;
        let query = query.unwrap_or("");
        let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        let mut info = Self {
            verb: method.as_str().to_ascii_lowercase(),
            path: path.clone(),
            ..Self::default()
        };

        // `/api/<version>/<resource>` or `/apis/<group>/<version>/<resource>` at least.
        let groupless = segments[0] == "api";
        if !(groupless || segments[0] == "apis") || segments.len() < if groupless { 3 } else { 4 } {
            return Ok(info);
        }
        info.api_prefix = segments[0].to_owned();
        let mut parts = &segments[1..];
        if !groupless {
            info.api_group = parts[0].to_owned();
            parts = &parts[1..];
        }
        info.is_resource_request = true;
        info.api_version = parts[0].to_owned();
        parts = &parts[1..];

        let verb_in_path = SPECIAL_VERBS.contains(&parts[0]);
        if verb_in_path {
            if parts.len() < 2 {
                return Err(RequestInfoError::Incomplete(path));
            }
            info.verb = parts[0].to_owned();
            parts = &parts[1..];
        } else {
            info.verb = match *method {
                Method::POST => "create",
                Method::GET | Method::HEAD => "get",
                Method::PUT => "update",
                Method::PATCH => "patch",
                Method::DELETE => "delete",
                _ => "",
            }
            .to_owned();
        }

        if parts[0] == "namespaces" && parts.len() > 1 {
            info.namespace = parts[1].to_owned();
            // Anything after the namespace name that is not one of its
            // subresources is a resource inside the namespace.
            if parts.len() > 2 && !NAMESPACE_SUBRESOURCES.contains(&parts[2]) {
                parts = &parts[2..];
            }
        }

        info.parts = parts.iter().map(|part| (*part).to_owned()).collect();
        info.resource = parts[0].to_owned();
        if let Some(name) = parts.get(1) {
            info.name = (*name).to_owned();
        }
        // Everything after a root `proxy` verb's object is the proxied path.
        if let Some(subresource) = parts.get(2)
            && info.verb != "proxy"
        {
            info.subresource = (*subresource).to_owned();
        }

        if info.name.is_empty() && info.verb == "get" {
            let options = ListOptions::read(query);
            info.verb = if options.watch { "watch" } else { "list" }.to_owned();
            if let Some(name) = options.single_name {
                info.name = name;
            }
        }
        if info.name.is_empty() && info.verb == "delete" {
            info.verb = "deletecollection".to_owned();
        }

        // The verb-in-path forms do not support selectors consistently.
        if !verb_in_path && matches!(info.verb.as_str(), "list" | "watch" | "deletecollection") {
            let first = |key| {
                query::values(query, key)
                    .next()
                    .map(std::borrow::Cow::into_owned)
            };
            info.field_selector = first("fieldSelector").unwrap_or_default();
            info.label_selector = first("labelSelector").unwrap_or_default();
        }
        Ok(info)
    }
}

/// The parts of the list options that decide verb and name.
struct ListOptions {
    watch: bool,
    /// The object a `metadata.name` field selector restricts the request to.
    single_name: Option<String>,
}

impl ListOptions {
    fn read(query: &str) -> Self {
        let first = |key| query::values(query, key).next();
        let watch = first("watch")
            .is_some_and(|value| !matches!(&*value.to_ascii_lowercase(), "false" | "0"));

        // The name is only taken from options that decode as a whole.
        let integers_ok = ["timeoutSeconds", "limit"]
            .into_iter()
            .all(|key| first(key).is_none_or(|value| value.parse::<i64>().is_ok()));
        let labels_ok = first("labelSelector").is_none_or(|value| Selector::parse(&value).is_ok());
        let fields = first("fieldSelector").map(|value| FieldSelector::parse(&value));
        let single_name = match fields {
            Some(Ok(selector)) if integers_ok && labels_ok => selector
                .requires_exact_match("metadata.name")
                .filter(|name| is_path_segment_name(name).is_empty())
                .map(str::to_owned),
            _ => None,
        };
        Self { watch, single_name }
    }
}

/// Decodes percent-escapes as Go's `net/url` does for `URL.Path`.
fn decode_path(path: &str) -> Result<String, RequestInfoError> {
    if !path.contains('%') {
        return Ok(path.to_owned());
    }
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let mut hex = || char::from(bytes.next()?).to_digit(16);
        let (Some(hi), Some(lo)) = (hex(), hex()) else {
            return Err(RequestInfoError::InvalidPath);
        };
        out.push(u8::try_from(hi * 16 + lo).map_err(|_| RequestInfoError::InvalidPath)?);
    }
    String::from_utf8(out).map_err(|_| RequestInfoError::InvalidPath)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(method: &Method, url: &str) -> RequestInfo {
        let (path, query) = match url.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (url, None),
        };
        RequestInfo::resolve(method, path, query).unwrap()
    }

    #[test]
    fn resource_requests() {
        const GET: Method = Method::GET;
        // method, url, verb, group, version, namespace, resource, subresource, name, parts
        type Case = (
            Method,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static [&'static str],
        );
        #[rustfmt::skip]
        let cases: &[Case] = &[
            // resource paths
            (GET, "/api/v1/namespaces", "list", "", "v1", "", "namespaces", "", "", &["namespaces"]),
            (GET, "/api/v1/namespaces/other", "get", "", "v1", "other", "namespaces", "", "other", &["namespaces", "other"]),
            (GET, "/api/v1/namespaces/other/pods", "list", "", "v1", "other", "pods", "", "", &["pods"]),
            (GET, "/api/v1/namespaces/other/pods/foo", "get", "", "v1", "other", "pods", "", "foo", &["pods", "foo"]),
            (Method::HEAD, "/api/v1/namespaces/other/pods/foo", "get", "", "v1", "other", "pods", "", "foo", &["pods", "foo"]),
            (GET, "/api/v1/pods", "list", "", "v1", "", "pods", "", "", &["pods"]),
            (Method::HEAD, "/api/v1/pods", "list", "", "v1", "", "pods", "", "", &["pods"]),
            // special verbs
            (GET, "/api/v1/proxy/namespaces/other/pods/foo", "proxy", "", "v1", "other", "pods", "", "foo", &["pods", "foo"]),
            (GET, "/api/v1/proxy/namespaces/other/pods/foo/subpath/not/a/subresource", "proxy", "", "v1", "other", "pods", "", "foo", &["pods", "foo", "subpath", "not", "a", "subresource"]),
            (GET, "/api/v1/watch/pods", "watch", "", "v1", "", "pods", "", "", &["pods"]),
            (GET, "/api/v1/pods?watch=true", "watch", "", "v1", "", "pods", "", "", &["pods"]),
            (GET, "/api/v1/pods?watch=false", "list", "", "v1", "", "pods", "", "", &["pods"]),
            (GET, "/api/v1/watch/namespaces/other/pods", "watch", "", "v1", "other", "pods", "", "", &["pods"]),
            (GET, "/api/v1/namespaces/other/pods?watch=1", "watch", "", "v1", "other", "pods", "", "", &["pods"]),
            (GET, "/api/v1/namespaces/other/pods?watch=0", "list", "", "v1", "other", "pods", "", "", &["pods"]),
            // subresource identification
            (GET, "/api/v1/namespaces/other/pods/foo/status", "get", "", "v1", "other", "pods", "status", "foo", &["pods", "foo", "status"]),
            (GET, "/api/v1/namespaces/other/pods/foo/proxy/subpath", "get", "", "v1", "other", "pods", "proxy", "foo", &["pods", "foo", "proxy", "subpath"]),
            (Method::PUT, "/api/v1/namespaces/other/finalize", "update", "", "v1", "other", "namespaces", "finalize", "other", &["namespaces", "other", "finalize"]),
            (Method::PUT, "/api/v1/namespaces/other/status", "update", "", "v1", "other", "namespaces", "status", "other", &["namespaces", "other", "status"]),
            // verb identification
            (Method::PATCH, "/api/v1/namespaces/other/pods/foo", "patch", "", "v1", "other", "pods", "", "foo", &["pods", "foo"]),
            (Method::DELETE, "/api/v1/namespaces/other/pods/foo", "delete", "", "v1", "other", "pods", "", "foo", &["pods", "foo"]),
            (Method::POST, "/api/v1/namespaces/other/pods", "create", "", "v1", "other", "pods", "", "", &["pods"]),
            // deletecollection verb identification
            (Method::DELETE, "/api/v1/nodes", "deletecollection", "", "v1", "", "nodes", "", "", &["nodes"]),
            (Method::DELETE, "/api/v1/namespaces", "deletecollection", "", "v1", "", "namespaces", "", "", &["namespaces"]),
            (Method::DELETE, "/api/v1/namespaces/other/pods", "deletecollection", "", "v1", "other", "pods", "", "", &["pods"]),
            (Method::DELETE, "/apis/extensions/v1/namespaces/other/pods", "deletecollection", "extensions", "v1", "other", "pods", "", "", &["pods"]),
            // api group and version identification
            (Method::POST, "/apis/extensions/v1/namespaces/other/pods", "create", "extensions", "v1", "other", "pods", "", "", &["pods"]),
            (Method::POST, "/apis/extensions/v1beta3/namespaces/other/pods", "create", "extensions", "v1beta3", "other", "pods", "", "", &["pods"]),
        ];
        for (method, url, verb, group, version, namespace, resource, subresource, name, parts) in
            cases
        {
            let info = resolve(method, url);
            assert!(info.is_resource_request, "{url}");
            assert_eq!(info.verb, *verb, "{url}");
            assert_eq!(
                info.api_prefix,
                if group.is_empty() { "api" } else { "apis" },
                "{url}"
            );
            assert_eq!(info.api_group, *group, "{url}");
            assert_eq!(info.api_version, *version, "{url}");
            assert_eq!(info.namespace, *namespace, "{url}");
            assert_eq!(info.resource, *resource, "{url}");
            assert_eq!(info.subresource, *subresource, "{url}");
            assert_eq!(info.name, *name, "{url}");
            assert_eq!(info.parts, *parts, "{url}");
        }
    }

    #[test]
    fn resource_and_non_resource_paths() {
        let cases = [
            ("/api/version/resource", true),
            ("/apis/group/version/resource/name/subresource", true),
            ("/api/version/resource/name/subresource", true),
            ("/apis/batch/v1/job", true),
            ("/apis/batch/v1/job/foo", true),
            ("/apis/batch/v1/job/foo/scale", true),
            ("/not-api/version/resource", false),
            ("/apis/extensions/v1beta1", false),
            ("/apis/extensions/v1beta1/", false),
            ("/api/version", false),
            ("/api/version/", false),
            ("/apis/group/version/", false),
            ("/badprefix/version/resource", false),
            ("/apis/version/resource", false),
            ("/api", false),
            ("/", false),
            ("", false),
        ];
        for (url, expected) in cases {
            assert_eq!(
                resolve(&Method::GET, url).is_resource_request,
                expected,
                "{url}"
            );
        }
    }

    #[test]
    fn non_resource_requests_keep_path_and_lowercase_method() {
        let info = resolve(&Method::GET, "/healthz/etcd?verbose");
        assert_eq!(
            info,
            RequestInfo {
                path: "/healthz/etcd".into(),
                verb: "get".into(),
                ..RequestInfo::default()
            }
        );
        assert_eq!(resolve(&Method::OPTIONS, "/apis").verb, "options");
        // Other methods on a resource have no API verb.
        let info = resolve(&Method::OPTIONS, "/api/v1/pods");
        assert!(info.is_resource_request);
        assert_eq!(info.verb, "");
    }

    #[test]
    fn selectors() {
        const G: Method = Method::GET;
        // method, url, name, verb, field selector, label selector
        let cases = [
            (G, "/apis/group/version/resource", "", "list", "", ""),
            (
                G,
                "/apis/group/version/resource?fieldSelector=metadata.name=name1",
                "name1",
                "list",
                "metadata.name=name1",
                "",
            ),
            (
                G,
                "/apis/group/version/resource?watch=true&fieldSelector=metadata.name=name1",
                "name1",
                "watch",
                "metadata.name=name1",
                "",
            ),
            (
                G,
                "/apis/group/version/resource?fieldSelector=foo=bar&labelSelector=baz=qux",
                "",
                "list",
                "foo=bar",
                "baz=qux",
            ),
            // An invalid selector names no object, and the verb is still found.
            (
                G,
                "/apis/group/version/resource?fieldSelector=metadata.name=name1,foo",
                "",
                "list",
                "metadata.name=name1,foo",
                "",
            ),
            (
                G,
                "/apis/group/version/resource?fieldSelector=metadata.name=name1,foo&watch=true",
                "",
                "watch",
                "metadata.name=name1,foo",
                "",
            ),
            (
                G,
                "/apis/group/version/resource?fieldSelector=metadata.name=name1,foo&watch=false",
                "",
                "list",
                "metadata.name=name1,foo",
                "",
            ),
            (
                Method::DELETE,
                "/apis/group/version/resource?fieldSelector=foo=bar&labelSelector=baz=qux",
                "",
                "deletecollection",
                "foo=bar",
                "baz=qux",
            ),
            // Of a repeated parameter the first value counts.
            (
                G,
                "/apis/group/version/resource?fieldSelector=metadata.name=foo&fieldSelector=metadata.name=bar&labelSelector=foo=bar&labelSelector=foo=baz",
                "foo",
                "list",
                "metadata.name=foo",
                "foo=bar",
            ),
            (
                G,
                "/apis/group/version/resource/name?fieldSelector=foo=bar&labelSelector=foo=bar",
                "name",
                "get",
                "",
                "",
            ),
            (
                G,
                "/apis/group/version/watch/resource?fieldSelector=metadata.name=foo&labelSelector=foo=bar",
                "",
                "watch",
                "",
                "",
            ),
            (
                G,
                "/apis/group/version/watch/resource/name?fieldSelector=metadata.name=foo&labelSelector=foo=bar",
                "name",
                "watch",
                "",
                "",
            ),
        ];
        for (method, url, name, verb, field_selector, label_selector) in cases {
            let info = resolve(&method, url);
            assert_eq!(info.name, name, "{url}");
            assert_eq!(info.verb, verb, "{url}");
            assert_eq!(info.field_selector, field_selector, "{url}");
            assert_eq!(info.label_selector, label_selector, "{url}");
        }
    }

    #[test]
    fn name_from_selector_needs_fully_valid_list_options() {
        let base = "/api/v1/pods?fieldSelector=metadata.name%3Dp1";
        assert_eq!(resolve(&Method::GET, base).name, "p1");
        assert_eq!(
            resolve(&Method::GET, &format!("{base}&limit=5&timeoutSeconds=3")).name,
            "p1"
        );
        for broken in ["limit=many", "timeoutSeconds=", "labelSelector=a+in+("] {
            let info = resolve(&Method::GET, &format!("{base}&{broken}"));
            assert_eq!(
                (info.name.as_str(), info.verb.as_str()),
                ("", "list"),
                "{broken}"
            );
        }
        // A name that could not be a path segment is not taken.
        for name in ["a%2Fb", "..", ".", "a%25b"] {
            let url = format!("/api/v1/pods?fieldSelector=metadata.name%3D{name}");
            assert_eq!(resolve(&Method::GET, &url).name, "", "{name}");
        }
        assert_eq!(
            resolve(
                &Method::GET,
                "/api/v1/pods?fieldSelector=metadata.name!%3Dp1"
            )
            .name,
            ""
        );
        // The watch flag is lenient: anything but false and 0 is true.
        assert_eq!(resolve(&Method::GET, "/api/v1/pods?watch").verb, "watch");
        assert_eq!(
            resolve(&Method::GET, "/api/v1/pods?watch=FALSE").verb,
            "list"
        );
        assert_eq!(
            resolve(&Method::GET, "/api/v1/pods?watch=yes").verb,
            "watch"
        );
    }

    #[test]
    fn paths_are_decoded_before_they_are_split() {
        let info = resolve(&Method::GET, "/api/v1/namespaces/a%2Fpods/b");
        assert_eq!(info.path, "/api/v1/namespaces/a/pods/b");
        assert_eq!(
            (
                info.namespace.as_str(),
                info.resource.as_str(),
                info.name.as_str()
            ),
            ("a", "pods", "b")
        );
        assert_eq!(
            resolve(&Method::GET, "/api/v1/n%6Fdes/n1").resource,
            "nodes"
        );
        for bad in ["/api/v1/pods/%zz", "/api/v1/pods/%4", "/api/v1/pods/%ff"] {
            assert_eq!(
                RequestInfo::resolve(&Method::GET, bad, None),
                Err(RequestInfoError::InvalidPath),
                "{bad}"
            );
        }
    }

    #[test]
    fn special_verb_without_a_resource_is_an_error() {
        for path in ["/api/v1/watch", "/apis/apps/v1/proxy"] {
            assert_eq!(
                RequestInfo::resolve(&Method::GET, path, None),
                Err(RequestInfoError::Incomplete(path.to_owned())),
            );
        }
        // `watch` as a resource name of a group is reached through the group's path.
        assert_eq!(
            resolve(&Method::GET, "/api/v1/watch/namespaces").resource,
            "namespaces"
        );
    }

    #[test]
    fn namespace_edge_cases() {
        // A namespaced resource called like a namespace subresource is shadowed by it.
        let info = resolve(&Method::GET, "/api/v1/namespaces/ns/status");
        assert_eq!(
            (info.resource.as_str(), info.subresource.as_str()),
            ("namespaces", "status")
        );
        let info = resolve(&Method::GET, "/api/v1/namespaces/ns/statuses/x");
        assert_eq!(
            (info.resource.as_str(), info.name.as_str()),
            ("statuses", "x")
        );
        let info = resolve(
            &Method::GET,
            "/apis/apps/v1/namespaces/ns/deployments/d/scale",
        );
        assert_eq!(info.api_group, "apps");
        assert_eq!(info.subresource, "scale");
    }
}
