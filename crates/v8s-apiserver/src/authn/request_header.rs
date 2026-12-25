//! Identity asserted in headers by an authenticating proxy. The headers
//! count only on connections whose client certificate chains to the
//! front-proxy authority and names an allowed proxy.

use std::collections::BTreeMap;

use http::header::HeaderName;
use http::{HeaderMap, HeaderValue};

use super::{Authenticator, AuthnError, Credentials, UserInfo};
use crate::tls::ClientAuthority;

/// The header names a proxy asserts an identity with. For each of name and
/// UID the first header with a value counts; groups and extras accumulate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeaderConfig {
    /// Common names of proxy certificates that may assert identities.
    /// Empty: any certificate of the front-proxy authority may.
    pub allowed_names: Vec<String>,
    pub name_headers: Vec<HeaderName>,
    pub uid_headers: Vec<HeaderName>,
    pub group_headers: Vec<HeaderName>,
    /// Lowercase prefixes; the rest of a header's name is the extra key.
    pub extra_prefixes: Vec<String>,
}

impl RequestHeaderConfig {
    /// The conventional `X-Remote-*` headers.
    pub fn new(allowed_names: Vec<String>) -> Self {
        Self {
            allowed_names,
            name_headers: vec![HeaderName::from_static("x-remote-user")],
            uid_headers: vec![HeaderName::from_static("x-remote-uid")],
            group_headers: vec![HeaderName::from_static("x-remote-group")],
            extra_prefixes: vec!["x-remote-extra-".to_owned()],
        }
    }

    pub(super) fn clear(&self, headers: &mut HeaderMap) {
        for name in self
            .name_headers
            .iter()
            .chain(&self.uid_headers)
            .chain(&self.group_headers)
        {
            headers.remove(name);
        }
        let extras: Vec<HeaderName> = headers
            .keys()
            .filter(|name| {
                self.extra_prefixes
                    .iter()
                    .any(|prefix| name.as_str().starts_with(prefix.as_str()))
            })
            .cloned()
            .collect();
        for name in extras {
            headers.remove(name);
        }
    }

    fn user(&self, headers: &HeaderMap) -> Option<UserInfo> {
        let first = |names: &[HeaderName]| {
            names
                .iter()
                .filter_map(|name| headers.get(name))
                .map(text)
                .find(|value| !value.is_empty())
        };
        let name = first(&self.name_headers)?;
        let uid = first(&self.uid_headers).unwrap_or_default();
        let groups = self
            .group_headers
            .iter()
            .flat_map(|name| headers.get_all(name))
            .map(text)
            .filter(|group| !group.is_empty())
            .collect();
        let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for prefix in &self.extra_prefixes {
            for name in headers.keys() {
                if let Some(key) = name.as_str().strip_prefix(prefix.as_str()) {
                    extra
                        .entry(unescape(key))
                        .or_default()
                        .extend(headers.get_all(name).iter().map(text));
                }
            }
        }
        Some(UserInfo {
            name,
            uid,
            groups,
            extra,
        })
    }
}

fn text(value: &HeaderValue) -> String {
    String::from_utf8_lossy(value.as_bytes()).into_owned()
}

/// Percent-decodes an extra key; a key that does not decode is taken as it is.
fn unescape(key: &str) -> String {
    let mut out = Vec::with_capacity(key.len());
    let mut bytes = key.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let mut hex = || char::from(bytes.next()?).to_digit(16);
        let (Some(hi), Some(lo)) = (hex(), hex()) else {
            return key.to_owned();
        };
        out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'%'));
    }
    String::from_utf8(out).unwrap_or_else(|_| key.to_owned())
}

pub struct RequestHeader {
    config: RequestHeaderConfig,
}

impl RequestHeader {
    pub fn new(config: RequestHeaderConfig) -> Self {
        Self { config }
    }
}

impl Authenticator for RequestHeader {
    fn authenticate(&self, credentials: &Credentials<'_>) -> Result<Option<UserInfo>, AuthnError> {
        let Some(certificate) = credentials.peer_certificate else {
            return Ok(None);
        };
        if certificate.authority != ClientAuthority::FrontProxy {
            return Ok(None);
        }
        if certificate.is_expired(credentials.now) {
            return Err(AuthnError::CertificateExpired);
        }
        let common_name = certificate.common_name.as_deref().unwrap_or_default();
        if !self.config.allowed_names.is_empty()
            && !self.config.allowed_names.iter().any(|n| n == common_name)
        {
            return Err(AuthnError::ProxyNotAllowed(common_name.to_owned()));
        }
        Ok(self.config.user(credentials.headers))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::tls::PeerCertificate;

    type Headers<'a> = &'a [(&'a str, &'a str)];

    fn config(
        names: &[&str],
        uids: &[&str],
        groups: &[&str],
        extras: &[&str],
    ) -> RequestHeaderConfig {
        let header = |names: &[&str]| {
            names
                .iter()
                .map(|n| HeaderName::try_from(*n).unwrap())
                .collect()
        };
        RequestHeaderConfig {
            allowed_names: vec![],
            name_headers: header(names),
            uid_headers: header(uids),
            group_headers: header(groups),
            extra_prefixes: extras.iter().map(|p| p.to_ascii_lowercase()).collect(),
        }
    }

    fn headers(pairs: Headers<'_>) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::try_from(*name).unwrap(),
                HeaderValue::try_from(*value).unwrap(),
            );
        }
        map
    }

    fn user(name: &str, uid: &str, groups: &[&str], extra: &[(&str, &[&str])]) -> UserInfo {
        UserInfo {
            name: name.to_owned(),
            uid: uid.to_owned(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            extra: extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.iter().map(|v| (*v).to_owned()).collect()))
                .collect(),
        }
    }

    #[test]
    fn identity_from_headers() {
        let extra_config = config(
            &["X-Remote-User"],
            &["X-Remote-UID"],
            &["X-Remote-Group-1", "X-Remote-Group-2"],
            &["X-Remote-Extra-1-", "X-Remote-Extra-2-"],
        );
        let extra_headers: Headers<'_> = &[
            ("X-Group-Remote", "snorlax"),
            ("X-Remote-User", "Bob"),
            ("X-Remote-Uid", "2ca80fb0-60ea-4ecf-951c-89af843b0402"),
            ("X-Remote-Group-1", "one-a"),
            ("X-Remote-Group-1", "one-b"),
            ("X-Remote-Group-2", "two-a"),
            ("X-Remote-Group-2", "two-b"),
            ("X-Remote-extra-1-key1", "alfa"),
            ("X-Remote-extra-1-key1", "bravo"),
            ("X-Remote-Extra-1-Key2", "charlie"),
            ("X-Remote-Extra-1-Key2", "delta"),
            ("X-Remote-Extra-1-", "india"),
            ("X-Remote-Extra-1-", "juliet"),
            ("X-Remote-extra-2-", "kilo"),
            ("X-Remote-extra-2-", "lima"),
            ("X-Remote-extra-2-Key1", "echo"),
            ("X-Remote-extra-2-Key1", "foxtrot"),
            ("X-Remote-Extra-2-key2", "golf"),
            ("X-Remote-Extra-2-key2", "hotel"),
        ];
        let cases: Vec<(&str, RequestHeaderConfig, Headers<'_>, Option<UserInfo>)> = vec![
            ("empty", config(&[], &[], &[], &[]), &[], None),
            (
                "user no match",
                config(&["X-Remote-User"], &[], &[], &[]),
                &[],
                None,
            ),
            (
                "user match",
                config(&["X-Remote-User"], &[], &[], &[]),
                &[("X-Remote-User", "Bob")],
                Some(user("Bob", "", &[], &[])),
            ),
            (
                "user exact match",
                config(&["X-Remote-User"], &[], &[], &[]),
                &[
                    ("Prefixed-X-Remote-User-With-Suffix", "Bob"),
                    ("X-Remote-User-With-Suffix", "Bob"),
                ],
                None,
            ),
            (
                "user first match",
                config(
                    &[
                        "X-Remote-User",
                        "A-Second-X-Remote-User",
                        "Another-X-Remote-User",
                    ],
                    &[],
                    &[],
                    &[],
                ),
                &[
                    ("X-Remote-User", ""),
                    ("X-Remote-User", "First header, second value"),
                    ("A-Second-X-Remote-User", "Second header, first value"),
                    ("A-Second-X-Remote-User", "Second header, second value"),
                    ("Another-X-Remote-User", "Third header, first value"),
                ],
                Some(user("Second header, first value", "", &[], &[])),
            ),
            (
                "user case-insensitive",
                config(&["x-REMOTE-user"], &[], &[], &[]),
                &[("X-Remote-User", "Bob")],
                Some(user("Bob", "", &[], &[])),
            ),
            (
                "groups none",
                config(&["X-Remote-User"], &[], &["X-Remote-Group"], &[]),
                &[("X-Remote-User", "Bob")],
                Some(user("Bob", "", &[], &[])),
            ),
            (
                "groups all matches",
                config(
                    &["X-Remote-User"],
                    &[],
                    &["X-Remote-Group-1", "X-Remote-Group-2"],
                    &[],
                ),
                &[
                    ("X-Remote-User", "Bob"),
                    ("X-Remote-Group-1", "one-a"),
                    ("X-Remote-Group-1", "one-b"),
                    ("X-Remote-Group-2", "two-a"),
                    ("X-Remote-Group-2", "two-b"),
                ],
                Some(user("Bob", "", &["one-a", "one-b", "two-a", "two-b"], &[])),
            ),
            (
                "groups case-insensitive",
                config(&["X-REMOTE-User"], &[], &["X-REMOTE-Group"], &[]),
                &[("X-Remote-User", "Bob"), ("X-Remote-Group", "Users")],
                Some(user("Bob", "", &["Users"], &[])),
            ),
            (
                "uid none",
                config(&["X-Remote-User"], &["X-Remote-Uid"], &[], &[]),
                &[("X-Remote-User", "Bob")],
                Some(user("Bob", "", &[], &[])),
            ),
            (
                "uid exact match",
                config(&["X-Remote-User"], &["X-Remote-Uid"], &[], &[]),
                &[
                    ("X-Remote-User", "Bob"),
                    ("X-Remote-Uid-1", "8f5ea9d1-a5ed-4d02-80a2-26709216350b"),
                    ("X-Remote-Uid-2", "c7644180-c774-4a9b-81e5-3eef76f087ab"),
                ],
                Some(user("Bob", "", &[], &[])),
            ),
            (
                "uid first match",
                config(
                    &["X-Remote-User"],
                    &["X-Remote-Uid-1", "X-Remote-Uid-2"],
                    &[],
                    &[],
                ),
                &[
                    ("X-Remote-User", "Bob"),
                    ("X-Remote-Uid-1", "8f5ea9d1-a5ed-4d02-80a2-26709216350b"),
                    ("X-Remote-Uid-2", "c7644180-c774-4a9b-81e5-3eef76f087ab"),
                ],
                Some(user(
                    "Bob",
                    "8f5ea9d1-a5ed-4d02-80a2-26709216350b",
                    &[],
                    &[],
                )),
            ),
            (
                "extra prefix matches case-insensitive with unrelated headers",
                extra_config,
                extra_headers,
                Some(user(
                    "Bob",
                    "2ca80fb0-60ea-4ecf-951c-89af843b0402",
                    &["one-a", "one-b", "two-a", "two-b"],
                    &[
                        ("key1", &["alfa", "bravo", "echo", "foxtrot"]),
                        ("key2", &["charlie", "delta", "golf", "hotel"]),
                        ("", &["india", "juliet", "kilo", "lima"]),
                    ],
                )),
            ),
            (
                "escaped extra keys",
                config(
                    &["X-Remote-User"],
                    &["X-Remote-Uid"],
                    &["X-Remote-Group"],
                    &["X-Remote-Extra-"],
                ),
                &[
                    ("X-Remote-User", "Bob"),
                    ("X-Remote-Uid", "2ca80fb0-60ea-4ecf-951c-89af843b0402"),
                    ("X-Remote-Group", "one-a"),
                    ("X-Remote-Group", "one-b"),
                    ("X-Remote-Extra-Alpha", "alphabetical"),
                    ("X-Remote-Extra-Alph4num3r1c", "alphanumeric"),
                    ("X-Remote-Extra-Percent%20encoded", "percent encoded"),
                    (
                        "X-Remote-Extra-Almost%zzpercent%xxencoded",
                        "not quite percent encoded",
                    ),
                    (
                        "X-Remote-Extra-Example.com%2fpercent%2520encoded",
                        "url with double percent encoding",
                    ),
                    (
                        "X-Remote-Extra-Example.com%2F%E4%BB%8A%E6%97%A5%E3%81%AF",
                        "url with unicode",
                    ),
                    (
                        "X-Remote-Extra-Abc123!#$+.-_*^`~|'",
                        "header key legal characters",
                    ),
                ],
                Some(user(
                    "Bob",
                    "2ca80fb0-60ea-4ecf-951c-89af843b0402",
                    &["one-a", "one-b"],
                    &[
                        ("alpha", &["alphabetical"]),
                        ("alph4num3r1c", &["alphanumeric"]),
                        ("percent encoded", &["percent encoded"]),
                        ("almost%zzpercent%xxencoded", &["not quite percent encoded"]),
                        (
                            "example.com/percent%20encoded",
                            &["url with double percent encoding"],
                        ),
                        ("example.com/今日は", &["url with unicode"]),
                        ("abc123!#$+.-_*^`~|'", &["header key legal characters"]),
                    ],
                )),
            ),
        ];
        for (name, config, request, expected) in cases {
            let mut request = headers(request);
            assert_eq!(config.user(&request), expected, "{name}");
            if expected.is_some() {
                config.clear(&mut request);
                let left: Vec<&str> = request.keys().map(HeaderName::as_str).collect();
                let untouched =
                    |n: &&str| n.starts_with("x-group") || n.starts_with("x-remote-uid-");
                assert!(left.iter().all(untouched), "{name}: {left:?}");
            }
        }
    }

    fn certificate(authority: ClientAuthority, common_name: &str) -> PeerCertificate {
        PeerCertificate {
            authority,
            common_name: Some(common_name.to_owned()),
            organizations: vec![],
            uids: vec![],
            fingerprint: [0; 32],
            key_pin: [0; 48],
            not_after: 1000,
        }
    }

    fn authenticate(
        allowed: &[&str],
        certificate: Option<&PeerCertificate>,
        now: u64,
    ) -> Result<Option<UserInfo>, AuthnError> {
        let allowed = allowed.iter().map(|n| (*n).to_owned()).collect();
        let request = headers(&[
            ("X-Remote-User", "Bob"),
            ("X-Remote-Group", "system:masters"),
        ]);
        RequestHeader::new(RequestHeaderConfig::new(allowed)).authenticate(&Credentials {
            peer_certificate: certificate,
            headers: &request,
            now: SystemTime::UNIX_EPOCH + Duration::from_secs(now),
        })
    }

    #[test]
    fn headers_count_only_behind_a_front_proxy_certificate() {
        let proxy = certificate(ClientAuthority::FrontProxy, "front-proxy-client");
        let user = authenticate(&["front-proxy-client"], Some(&proxy), 10)
            .unwrap()
            .unwrap();
        assert_eq!(
            (user.name.as_str(), user.groups.as_slice()),
            ("Bob", &["system:masters".to_owned()][..])
        );
        assert!(authenticate(&[], Some(&proxy), 10).unwrap().is_some());

        // No certificate, or one of the cluster authority: the headers are ignored.
        assert!(
            authenticate(&["front-proxy-client"], None, 10)
                .unwrap()
                .is_none()
        );
        let cluster = certificate(ClientAuthority::Cluster, "front-proxy-client");
        assert!(
            authenticate(&["front-proxy-client"], Some(&cluster), 10)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn proxy_must_be_allowed_and_its_certificate_valid() {
        let other = certificate(ClientAuthority::FrontProxy, "other-proxy");
        assert!(matches!(
            authenticate(&["front-proxy-client"], Some(&other), 10),
            Err(AuthnError::ProxyNotAllowed(name)) if name == "other-proxy"
        ));
        let proxy = certificate(ClientAuthority::FrontProxy, "front-proxy-client");
        assert!(matches!(
            authenticate(&["front-proxy-client"], Some(&proxy), 1001),
            Err(AuthnError::CertificateExpired)
        ));
    }

    #[test]
    fn clearing_removes_every_asserted_identity_header() {
        let mut request = headers(&[
            ("X-Remote-User", "Bob"),
            ("X-Remote-Uid", "1"),
            ("X-Remote-Group", "a"),
            ("X-Remote-Group", "b"),
            ("X-Remote-Extra-Scopes", "x"),
            ("Authorization", "Bearer abc"),
            ("Accept", "*/*"),
        ]);
        super::super::clear_credentials(&mut request, &RequestHeaderConfig::new(vec![]));
        assert_eq!(
            request.keys().map(HeaderName::as_str).collect::<Vec<_>>(),
            ["accept"]
        );
    }
}
