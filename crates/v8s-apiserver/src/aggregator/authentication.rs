//! The `kube-system/extension-apiserver-authentication` ConfigMap, from which extension
//! API servers learn how this server authenticates clients and asserts identities.

use std::collections::BTreeMap;

use http::header::HeaderName;
use serde_json::{Map, Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use crate::authn::RequestHeaderConfig;
use crate::pki::Pki;
use crate::registry::{Registry, WriteOptions, system_user};

pub const NAMESPACE: &str = "kube-system";
pub const NAME: &str = "extension-apiserver-authentication";

static CONFIG_MAPS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "configmaps");

const CLIENT_CA: &str = "client-ca-file";
const REQUEST_HEADER_CA: &str = "requestheader-client-ca-file";
const LISTS: [&str; 5] = [
    "requestheader-username-headers",
    "requestheader-uid-headers",
    "requestheader-group-headers",
    "requestheader-extra-headers-prefix",
    "requestheader-allowed-names",
];

/// What the ConfigMap publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationInfo {
    /// PEM bundle of the authorities client certificates chain to.
    pub client_ca: String,
    /// PEM bundle of the authorities front-proxy certificates chain to.
    pub request_header_ca: String,
    pub request_header: RequestHeaderConfig,
}

impl AuthenticationInfo {
    #[must_use]
    pub fn new(pki: &Pki, request_header: RequestHeaderConfig) -> Self {
        Self {
            client_ca: pki.cluster_ca().trust_pem(),
            request_header_ca: pki.front_proxy_ca().trust_pem(),
            request_header,
        }
    }
}

/// `x-remote-user` as `X-Remote-User`, the spelling the upstream flags default to.
fn canonical(header: &str) -> String {
    let mut upper = true;
    header
        .chars()
        .map(|c| {
            let out = if upper { c.to_ascii_uppercase() } else { c };
            upper = c == '-';
            out
        })
        .collect()
}

fn certificates(pem: &str) -> Vec<&str> {
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = pem;
    while let (Some(start), Some(end)) = (rest.find("-----BEGIN CERTIFICATE-----"), rest.find(END))
    {
        if end < start {
            rest = &rest[end + END.len()..];
            continue;
        }
        blocks.push(&rest[start..end + END.len()]);
        rest = &rest[end + END.len()..];
    }
    blocks
}

/// The union of two PEM bundles, existing certificates first, each once.
fn union_pem(existing: &str, current: &str) -> String {
    let mut blocks: Vec<&str> = Vec::new();
    for block in certificates(existing)
        .into_iter()
        .chain(certificates(current))
    {
        if !blocks.contains(&block) {
            blocks.push(block);
        }
    }
    blocks.iter().fold(String::new(), |mut pem, block| {
        pem.push_str(block);
        pem.push('\n');
        pem
    })
}

fn union_list(existing: Option<&str>, current: Vec<String>) -> String {
    let mut all: Vec<String> = existing
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default();
    for value in current {
        if !all.contains(&value) {
            all.push(value);
        }
    }
    Value::from(all).to_string()
}

/// The ConfigMap's `data`. What `existing` already publishes stays, so that extension
/// API servers trust the outgoing and the incoming authority while one is replaced.
#[must_use]
pub fn data(info: &AuthenticationInfo, existing: &BTreeMap<String, String>) -> Map<String, Value> {
    let names = |headers: &[HeaderName]| headers.iter().map(|h| canonical(h.as_str())).collect();
    let config = &info.request_header;
    let lists: [Vec<String>; 5] = [
        names(&config.name_headers),
        names(&config.uid_headers),
        names(&config.group_headers),
        config.extra_prefixes.iter().map(|p| canonical(p)).collect(),
        config.allowed_names.clone(),
    ];
    let old = |key: &str| existing.get(key).map(String::as_str);
    let mut data = Map::new();
    data.insert(
        CLIENT_CA.to_owned(),
        union_pem(old(CLIENT_CA).unwrap_or_default(), &info.client_ca).into(),
    );
    data.insert(
        REQUEST_HEADER_CA.to_owned(),
        union_pem(
            old(REQUEST_HEADER_CA).unwrap_or_default(),
            &info.request_header_ca,
        )
        .into(),
    );
    for (key, list) in LISTS.into_iter().zip(lists) {
        data.insert(key.to_owned(), union_list(old(key), list).into());
    }
    data
}

/// Creates or updates the ConfigMap. Run at startup and whenever an authority changes.
pub async fn reconcile(registry: &Registry, info: &AuthenticationInfo) -> Result<(), Status> {
    let user = system_user(super::autoregister::USER);
    let scope = ResourceScope::namespaced(CONFIG_MAPS.clone(), NAMESPACE);
    let target = scope.object(NAME);
    let options = WriteOptions::default();
    let mut object = match registry.get(&target) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes).map_err(Status::internal_error)?,
        Err(status) if status.code == 404 => {
            let object = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": NAME, "namespace": NAMESPACE},
                "data": data(info, &BTreeMap::new()),
            });
            let body = object.to_string();
            return registry
                .create(&user, &scope, body.as_bytes(), &options)
                .await
                .map(drop);
        }
        Err(status) => return Err(status),
    };
    let existing: BTreeMap<String, String> =
        serde_json::from_value(object["data"].clone()).unwrap_or_default();
    let wanted = Value::Object(data(info, &existing));
    if object["data"] == wanted {
        return Ok(());
    }
    object["data"] = wanted;
    registry
        .update(&user, &target, object.to_string().as_bytes(), &options)
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n";
    const B: &str = "-----BEGIN CERTIFICATE-----\nQg==\n-----END CERTIFICATE-----\n";

    fn info(client_ca: &str) -> AuthenticationInfo {
        AuthenticationInfo {
            client_ca: client_ca.to_owned(),
            request_header_ca: B.to_owned(),
            request_header: RequestHeaderConfig::new(vec!["front-proxy-client".to_owned()]),
        }
    }

    #[test]
    fn data_has_the_upstream_keys_and_encodings() {
        let data = data(&info(A), &BTreeMap::new());
        let expected = json!({
            "client-ca-file": A,
            "requestheader-client-ca-file": B,
            "requestheader-username-headers": r#"["X-Remote-User"]"#,
            "requestheader-uid-headers": r#"["X-Remote-Uid"]"#,
            "requestheader-group-headers": r#"["X-Remote-Group"]"#,
            "requestheader-extra-headers-prefix": r#"["X-Remote-Extra-"]"#,
            "requestheader-allowed-names": r#"["front-proxy-client"]"#,
        });
        assert_eq!(Value::Object(data), expected);
    }

    #[test]
    fn a_replaced_authority_is_published_next_to_the_one_it_replaces() {
        let first = data(&info(A), &BTreeMap::new());
        let existing: BTreeMap<String, String> =
            serde_json::from_value(Value::Object(first.clone())).unwrap();
        assert_eq!(data(&info(A), &existing), first);
        let rotated = data(&info(B), &existing);
        assert_eq!(rotated["client-ca-file"], format!("{A}{B}"));
        assert_eq!(rotated["requestheader-client-ca-file"], B);
        assert_eq!(
            rotated["requestheader-allowed-names"],
            r#"["front-proxy-client"]"#
        );
    }
}
