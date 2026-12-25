//! Signer names and the names of the ClusterTrustBundles that belong to them.

use v8s_api::meta::validation::{
    DNS1123_LABEL_MAX_LENGTH, DNS1123_SUBDOMAIN_MAX_LENGTH, is_dns1123_label, is_dns1123_subdomain,
    name_is_dns_subdomain,
};
use v8s_api::status::field::{Error, ErrorList, Path};

/// Whether the signer is one of those Kubernetes itself defines.
pub(super) fn is_kubernetes_signer(signer: &str) -> bool {
    let host = signer.split('/').next().unwrap_or_default();
    host == "kubernetes.io" || host.ends_with(".kubernetes.io")
}

/// The signer a ClusterTrustBundle name implies, if it has the prefixed form.
pub(super) fn signer_of_trust_bundle_name(name: &str) -> Option<String> {
    name.rfind(':').map(|at| name[..at].replace(':', "/"))
}

pub(super) fn validate(path: &Path, signer: &str) -> ErrorList {
    let mut errors = ErrorList::new();
    if signer.is_empty() {
        return Error::required(path, "").into();
    }
    let segments: Vec<&str> = signer.split('/').collect();
    let &[domain, name] = segments.as_slice() else {
        return Error::invalid(
            path,
            signer,
            "must be a fully qualified domain and path of the form 'example.com/signer-name'",
        )
        .into();
    };
    if domain.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errors.push(Error::too_long(path, DNS1123_SUBDOMAIN_MAX_LENGTH));
    }
    for label in domain.split('.') {
        let messages = is_dns1123_label(label);
        if !messages.is_empty() {
            for message in messages {
                errors.push(Error::invalid(
                    path,
                    domain,
                    format!("validating label {label:?}: {message}"),
                ));
            }
            break;
        }
    }
    if !domain.contains('.') {
        errors.push(Error::invalid(
            path,
            domain,
            "should be a domain with at least two segments separated by dots",
        ));
    }
    for label in name.split('.') {
        let messages = is_dns1123_subdomain(label);
        if !messages.is_empty() {
            for message in messages {
                errors.push(Error::invalid(
                    path,
                    name,
                    format!("validating label {label:?}: {message}"),
                ));
            }
            break;
        }
    }
    let max = 2 * DNS1123_SUBDOMAIN_MAX_LENGTH + DNS1123_LABEL_MAX_LENGTH + 2;
    if signer.len() > max {
        errors.push(Error::too_long(path, max));
    }
    errors
}

/// Why `name` cannot name a ClusterTrustBundle of `signer`; `signer` is empty for a bundle
/// without one.
pub(super) fn trust_bundle_name_errors(signer: &str, name: &str, prefix: bool) -> Vec<String> {
    if signer.is_empty() {
        if name.contains(':') {
            return vec![
                "ClusterTrustBundle without signer name must not have \":\" in its name".to_owned(),
            ];
        }
        return name_is_dns_subdomain(name, prefix);
    }
    let required = format!("{}:", signer.replace('/', ":"));
    match name.strip_prefix(&required) {
        Some(rest) => name_is_dns_subdomain(rest, prefix),
        None => vec![format!(
            "ClusterTrustBundle for signerName {signer} must be named with prefix {required}"
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bodies(signer: &str) -> Vec<String> {
        validate(&Path::new("signerName"), signer)
            .iter()
            .map(Error::body)
            .collect()
    }

    #[test]
    fn signer_names() {
        for good in [
            "kubernetes.io/kube-apiserver-client",
            "example.com/a.b",
            "a.b/c",
        ] {
            assert_eq!(bodies(good), [""; 0], "{good}");
        }
        assert_eq!(bodies(""), ["Required value"]);
        assert_eq!(
            bodies("nodomain"),
            [
                "Invalid value: \"nodomain\": must be a fully qualified domain and path of the form \
              'example.com/signer-name'"
            ]
        );
        assert_eq!(
            bodies("example/foo"),
            [
                "Invalid value: \"example\": should be a domain with at least two segments \
              separated by dots"
            ]
        );
        assert_eq!(bodies("example.com/-foo").len(), 1);
        assert_eq!(bodies("ex_ample.com/foo").len(), 1);
    }

    #[test]
    fn trust_bundle_names() {
        assert!(trust_bundle_name_errors("", "bundle", false).is_empty());
        assert_eq!(trust_bundle_name_errors("", "a:b", false).len(), 1);
        assert!(
            trust_bundle_name_errors("example.com/foo", "example.com:foo:bar", false).is_empty()
        );
        assert_eq!(
            trust_bundle_name_errors("example.com/foo", "bar", false),
            [
                "ClusterTrustBundle for signerName example.com/foo must be named with prefix \
              example.com:foo:"
            ]
        );
    }
}
