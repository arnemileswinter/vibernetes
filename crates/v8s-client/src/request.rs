//! Request targets: the path of a collection or an object and its query string.

use std::fmt::Write;

use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn percent_encode(out: &mut String, text: &str) {
    for &byte in text.as_bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

fn segment(out: &mut String, text: &str) {
    out.push('/');
    percent_encode(out, text);
}

fn prefix(base: &str, gvr: &GroupVersionResource, namespace: Option<&str>) -> String {
    let mut path = String::with_capacity(96);
    path.push_str(base);
    if gvr.group.is_empty() {
        path.push_str("/api");
    } else {
        path.push_str("/apis");
        segment(&mut path, &gvr.group);
    }
    segment(&mut path, &gvr.version);
    if let Some(namespace) = namespace {
        path.push_str("/namespaces");
        segment(&mut path, namespace);
    }
    segment(&mut path, &gvr.resource);
    path
}

pub(crate) fn collection(base: &str, scope: &ResourceScope) -> String {
    prefix(base, &scope.gvr, scope.namespace.as_deref())
}

pub(crate) fn object(base: &str, target: &ResourceRef) -> String {
    let mut path = prefix(base, &target.gvr, target.namespace.as_deref());
    segment(&mut path, &target.name);
    if let Some(subresource) = &target.subresource {
        // A subresource may itself have segments, such as `proxy/metrics`.
        for part in subresource.split('/') {
            segment(&mut path, part);
        }
    }
    path
}

/// A path being given its query parameters.
pub(crate) struct Target {
    text: String,
    has_query: bool,
}

impl Target {
    pub(crate) fn new(path: String) -> Self {
        Self {
            text: path,
            has_query: false,
        }
    }

    pub(crate) fn param(&mut self, key: &str, value: &str) -> &mut Self {
        self.text.push(if self.has_query { '&' } else { '?' });
        self.has_query = true;
        self.text.push_str(key);
        self.text.push('=');
        percent_encode(&mut self.text, value);
        self
    }

    pub(crate) fn optional(&mut self, key: &str, value: Option<&str>) -> &mut Self {
        if let Some(value) = value {
            self.param(key, value);
        }
        self
    }

    pub(crate) fn finish(self) -> String {
        self.text
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::ident::GroupVersionResource;

    use super::*;

    #[test]
    fn core_and_named_groups_namespaced_and_not() {
        let pods = GroupVersionResource::new("", "v1", "pods");
        let csrs =
            GroupVersionResource::new("certificates.k8s.io", "v1", "certificatesigningrequests");
        assert_eq!(
            collection("", &ResourceScope::all(pods.clone())),
            "/api/v1/pods"
        );
        assert_eq!(
            collection("", &ResourceScope::namespaced(pods.clone(), "kube-system")),
            "/api/v1/namespaces/kube-system/pods"
        );
        assert_eq!(
            object(
                "/base",
                &ResourceRef::namespaced(pods, "default", "web-0").subresource("status")
            ),
            "/base/api/v1/namespaces/default/pods/web-0/status"
        );
        assert_eq!(
            object(
                "",
                &ResourceRef::cluster(csrs, "node-csr-1").subresource("approval")
            ),
            "/apis/certificates.k8s.io/v1/certificatesigningrequests/node-csr-1/approval"
        );
    }

    #[test]
    fn names_and_values_cannot_change_the_shape_of_the_target() {
        let pods = GroupVersionResource::new("", "v1", "pods");
        assert_eq!(
            object("", &ResourceRef::namespaced(pods.clone(), "a/b", "x?y#z")),
            "/api/v1/namespaces/a%2Fb/pods/x%3Fy%23z"
        );
        let mut target = Target::new(collection("", &ResourceScope::all(pods)));
        target
            .param("labelSelector", "app in (a,b),tier!=x y")
            .optional("continue", None)
            .optional("limit", Some("5"));
        assert_eq!(
            target.finish(),
            "/api/v1/pods?labelSelector=app%20in%20%28a%2Cb%29%2Ctier%21%3Dx%20y&limit=5"
        );
    }
}
