use std::collections::BTreeMap;

use v8s_api::meta::validation::ValidateNameFn;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, string};
use super::apimachinery::immutable;
use super::{Column, Context, NAME_COLUMN, Strategy, signername, x509};

const MAX_TRUST_BUNDLE_SIZE: usize = 1024 * 1024;
const OMITTED: &str = "<value omitted>";

pub struct ClusterTrustBundle;

/// The name is judged together with the signer, in [`validate`].
fn any_name(_name: &str, _prefix: bool) -> Vec<String> {
    Vec::new()
}

fn spec_str<'a>(object: &'a Value, key: &str) -> &'a str {
    field(object, "spec").map_or("", |spec| string(spec, key))
}

/// Refuses PEM headers, blocks that are not X.509 certificates and repeated trust
/// anchors, and asks for at least one anchor.
fn validate_trust_bundle(path: &Path, bundle: &str) -> ErrorList {
    if bundle.len() > MAX_TRUST_BUNDLE_SIZE {
        return Error::too_long(path, MAX_TRUST_BUNDLE_SIZE).into();
    }
    let mut errors = ErrorList::new();
    let mut anchors: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    let mut rest = bundle;
    let mut entry = 0;
    while let Some((block, after)) = x509::decode(rest) {
        if block.kind != x509::CERTIFICATE {
            let detail = format!("entry {entry} has bad block type: {}", block.kind);
            errors.push(Error::invalid(path, OMITTED, detail));
        } else if block.has_headers {
            let detail = format!("entry {entry} has PEM block headers");
            errors.push(Error::invalid(path, OMITTED, detail));
        } else if x509::certificate(&block.der).is_none() {
            let detail = format!("entry {entry} does not parse as X.509");
            errors.push(Error::invalid(path, OMITTED, detail));
        } else {
            anchors.entry(block.der).or_default().push(entry);
        }
        entry += 1;
        rest = after;
    }
    if !errors.is_empty() {
        return errors;
    }
    if anchors.is_empty() {
        errors.push(Error::invalid(
            path,
            OMITTED,
            "at least one trust anchor must be provided",
        ));
    }
    for indices in anchors.values().filter(|indices| indices.len() > 1) {
        let indices: Vec<String> = indices.iter().map(ToString::to_string).collect();
        let detail = format!("duplicate trust anchor (indices [{}])", indices.join(" "));
        errors.push(Error::invalid(path, OMITTED, detail));
    }
    errors
}

fn validate(object: &Value, parse_bundle: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    let signer = spec_str(object, "signerName");
    let name = object
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !name.is_empty() {
        let path = Path::new("metadata").child("name");
        for message in signername::trust_bundle_name_errors(signer, name, false) {
            errors.push(Error::invalid(&path, name, message));
        }
    }
    let spec = Path::new("spec");
    if !signer.is_empty() {
        errors.append(signername::validate(&spec.child("signerName"), signer));
    }
    if parse_bundle {
        let bundle = spec_str(object, "trustBundle");
        errors.append(validate_trust_bundle(&spec.child("trustBundle"), bundle));
    }
    errors
}

fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let changed = spec_str(object, "trustBundle") != spec_str(old, "trustBundle");
    let mut errors = validate(object, changed);
    let signer = |object| Value::from(spec_str(object, "signerName"));
    errors.append(immutable(
        Some(&signer(object)),
        Some(&signer(old)),
        &Path::new("spec").child("signerName"),
    ));
    errors
}

impl Strategy for ClusterTrustBundle {
    fn name_validator(&self) -> ValidateNameFn {
        any_name
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 2] = [
            NAME_COLUMN,
            Column::new(
                "SignerName",
                "string",
                "signerName indicates the associated signer, if any.",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let signer = match spec_str(object, "signerName") {
            "" => "<none>",
            signer => signer,
        };
        vec![signer.into()]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, true)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate_update(object, old)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    const NOT_A_CERTIFICATE: &str =
        "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";

    fn bundle(name: &str, signer: &str, trust: &str) -> Value {
        let mut object = json!({"metadata": {"name": name}, "spec": {"trustBundle": trust}});
        if !signer.is_empty() {
            object["spec"]["signerName"] = signer.into();
        }
        object
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn trust_error(detail: &str) -> String {
        format!("spec.trustBundle: Invalid value: \"<value omitted>\": {detail}")
    }

    #[test]
    fn create_table() {
        let first = x509::testing::authority("first", 1_000_000, 2_000_000);
        let second = x509::testing::authority("second", 1_000_000, 2_000_000);
        let with_headers = first.replacen('\n', "\nk: v\n\n", 1);
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            (
                "empty",
                bundle("foo", "", ""),
                vec![trust_error("at least one trust anchor must be provided")],
            ),
            ("one anchor, no signer", bundle("foo", "", &first), vec![]),
            (
                "no signer, name with a colon",
                bundle("k8s.io:bar:foo", "", &first),
                vec![
                    "metadata.name: Invalid value: \"k8s.io:bar:foo\": ClusterTrustBundle without \
                     signer name must not have \":\" in its name"
                        .into(),
                ],
            ),
            (
                "no signer, name that is not a subdomain",
                bundle("k8s.io/foo", "", &first),
                vec![format!(
                    "metadata.name: Invalid value: \"k8s.io/foo\": {}",
                    v8s_api::meta::validation::name_is_dns_subdomain("k8s.io/foo", false)[0]
                )],
            ),
            (
                "signer, name without its prefix",
                bundle("foo", "k8s.io/bar", &first),
                vec![
                    "metadata.name: Invalid value: \"foo\": ClusterTrustBundle for signerName \
                     k8s.io/bar must be named with prefix k8s.io:bar:"
                        .into(),
                ],
            ),
            (
                "signer and prefixed name",
                bundle("k8s.io:bar:foo", "k8s.io/bar", &first),
                vec![],
            ),
            (
                "invalid signer",
                bundle("k8s.io:bar:foo", "invalid", &first),
                vec![
                    "metadata.name: Invalid value: \"k8s.io:bar:foo\": ClusterTrustBundle for \
                     signerName invalid must be named with prefix invalid:"
                        .into(),
                    "spec.signerName: Invalid value: \"invalid\": must be a fully qualified \
                     domain and path of the form 'example.com/signer-name'"
                        .into(),
                ],
            ),
            (
                "text that holds no block",
                bundle("foo", "", "not pem"),
                vec![trust_error("at least one trust anchor must be provided")],
            ),
            (
                "block of another type",
                bundle(
                    "foo",
                    "",
                    "-----BEGIN NOTACERTIFICATE-----\nAQID\n-----END NOTACERTIFICATE-----\n",
                ),
                vec![trust_error("entry 0 has bad block type: NOTACERTIFICATE")],
            ),
            (
                "block with headers",
                bundle("foo", "", &with_headers),
                vec![trust_error("entry 0 has PEM block headers")],
            ),
            (
                "block that is not X.509",
                bundle("foo", "", &format!("{first}{NOT_A_CERTIFICATE}")),
                vec![trust_error("entry 1 does not parse as X.509")],
            ),
            (
                "two anchors with text between them",
                bundle("foo", "", &format!("{first}some notes\n{second}")),
                vec![],
            ),
            (
                "repeated anchor",
                bundle("foo", "", &format!("{first}{second}{first}")),
                vec![trust_error("duplicate trust anchor (indices [0 2])")],
            ),
            (
                "too large",
                bundle("foo", "", &"a".repeat(MAX_TRUST_BUNDLE_SIZE + 1)),
                vec!["spec.trustBundle: Too long: may not be more than 1048576 bytes".into()],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&validate(&object, true)), expected, "{name}");
        }
    }

    #[test]
    fn update_table() {
        let good = x509::testing::authority("good", 1_000_000, 2_000_000);
        let other = x509::testing::authority("other", 1_000_000, 2_000_000);
        let immutable = |signer: &str| {
            format!("spec.signerName: Invalid value: {signer:?}: field is immutable")
        };
        let cases: Vec<(&str, Value, Value, Vec<String>)> = vec![
            (
                "an unchanged bundle is not read again",
                bundle("foo", "", NOT_A_CERTIFICATE),
                bundle("foo", "", NOT_A_CERTIFICATE),
                vec![],
            ),
            (
                "a changed bundle is",
                bundle("foo", "", NOT_A_CERTIFICATE),
                bundle("foo", "", &good),
                vec![trust_error("entry 0 does not parse as X.509")],
            ),
            (
                "new anchors",
                bundle("foo", "", &other),
                bundle("foo", "", &good),
                vec![],
            ),
            (
                "signer changed",
                bundle("k8s.io:foo:bar", "k8s.io/foo2", &good),
                bundle("k8s.io:foo:bar", "k8s.io/foo", &good),
                vec![
                    "metadata.name: Invalid value: \"k8s.io:foo:bar\": ClusterTrustBundle for \
                     signerName k8s.io/foo2 must be named with prefix k8s.io:foo2:"
                        .into(),
                    immutable("k8s.io/foo2"),
                ],
            ),
            (
                "signer removed",
                bundle("k8s.io:foo:bar", "", &good),
                bundle("k8s.io:foo:bar", "k8s.io/foo", &good),
                vec![
                    "metadata.name: Invalid value: \"k8s.io:foo:bar\": ClusterTrustBundle without \
                     signer name must not have \":\" in its name"
                        .into(),
                    immutable(""),
                ],
            ),
        ];
        for (name, new, old, expected) in cases {
            assert_eq!(texts(&validate_update(&new, &old)), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn generation_follows_the_spec() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            "certificates.k8s.io",
            "v1",
            "clustertrustbundles",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let body = bundle(
            "example.com:signer:a",
            "example.com/signer",
            &x509::testing::authority("a", 1_000_000, 2_000_000),
        );
        let refused = registry
            .create(
                &user,
                &scope,
                bundle("a", "example.com/signer", "").to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("must be named with prefix example.com:signer:")
        );
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(object["metadata"]["generation"], 1);
        assert_eq!(
            ClusterTrustBundle.cells(&object),
            [json!("example.com/signer")]
        );

        object["spec"]["trustBundle"] = x509::testing::authority("b", 1_000_000, 2_000_000).into();
        let updated = registry
            .update(
                &user,
                &scope.object("example.com:signer:a"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        let updated: Value = serde_json::from_slice(&updated.object).unwrap();
        assert_eq!(updated["metadata"]["generation"], 2);
    }
}
