//! A pod's `/etc/hosts` content and the hostname its sandbox gets.
#![cfg_attr(not(test), expect(dead_code, reason = "used by the pod worker"))]

use std::fmt::Write as _;

use k8s_openapi::api::core::v1::{HostAlias, Pod};
use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain};

/// Content of the managed `/etc/hosts` of a pod with its own network namespace.
pub(crate) fn managed_hosts(
    pod_ips: &[String],
    hostname: &str,
    domain: &str,
    aliases: &[HostAlias],
) -> Vec<u8> {
    let mut out = String::from(
        "# Kubernetes-managed hosts file.\n\
         127.0.0.1\tlocalhost\n\
         ::1\tlocalhost ip6-localhost ip6-loopback\n\
         fe00::0\tip6-localnet\n\
         fe00::0\tip6-mcastprefix\n\
         fe00::1\tip6-allnodes\n\
         fe00::2\tip6-allrouters\n",
    );
    for ip in pod_ips {
        if domain.is_empty() {
            let _ = writeln!(out, "{ip}\t{hostname}");
        } else {
            let _ = writeln!(out, "{ip}\t{hostname}.{domain}\t{hostname}");
        }
    }
    push_aliases(&mut out, aliases);
    out.into_bytes()
}

/// Content of `/etc/hosts` of a hostNetwork pod: the node's own file under a header, followed
/// by the aliases.
pub(crate) fn host_network_hosts(node_hosts: &[u8], aliases: &[HostAlias]) -> Vec<u8> {
    let mut out = b"# Kubernetes-managed hosts file (host network).\n".to_vec();
    out.extend_from_slice(node_hosts);
    let mut block = String::new();
    push_aliases(&mut block, aliases);
    out.extend_from_slice(block.as_bytes());
    out
}

fn push_aliases(out: &mut String, aliases: &[HostAlias]) {
    if aliases.is_empty() {
        return;
    }
    out.push_str("\n# Entries added by HostAliases.\n");
    for alias in aliases {
        let names = alias.hostnames.as_deref().unwrap_or_default().join("\t");
        let _ = writeln!(out, "{}\t{names}", alias.ip);
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HostnameError {
    #[error("pod HostnameOverride {hostname:?} is not a valid DNS subdomain: {problems}")]
    InvalidHostnameOverride { hostname: String, problems: String },
    #[error("pod Hostname {hostname:?} is not a valid DNS label: {problems}")]
    InvalidHostname { hostname: String, problems: String },
    #[error("pod Subdomain {subdomain:?} is not a valid DNS label: {problems}")]
    InvalidSubdomain { subdomain: String, problems: String },
    #[error("hostname for pod {pod:?} was invalid: {hostname:?}")]
    NothingLeftAfterTruncation { pod: String, hostname: String },
    #[error(
        "failed to construct FQDN from pod hostname and cluster domain, FQDN {fqdn} is too long \
         ({max} characters is the max, {requested} characters requested)",
        max = SANDBOX_HOSTNAME_MAX_LENGTH,
        requested = .fqdn.len()
    )]
    FqdnTooLong { fqdn: String },
}

const HOSTNAME_MAX_LENGTH: usize = 63;
/// The kernel's nodename field holds 64 characters and a terminating NUL.
const SANDBOX_HOSTNAME_MAX_LENGTH: usize = 64;

/// The pod's (hostname, domain). The domain is empty unless the pod has a subdomain.
pub(crate) fn pod_hostname_and_domain(
    pod: &Pod,
    cluster_domain: &str,
) -> Result<(String, String), HostnameError> {
    let pod_name = pod.metadata.name.as_deref().unwrap_or_default();
    let spec = pod.spec.as_ref();

    if let Some(hostname) = spec.and_then(|s| s.hostname_override.as_deref()) {
        let problems = is_dns1123_subdomain(hostname);
        if !problems.is_empty() {
            return Err(HostnameError::InvalidHostnameOverride {
                hostname: hostname.to_owned(),
                problems: problems.join(";"),
            });
        }
        return Ok((truncate_hostname(pod_name, hostname)?, String::new()));
    }

    let mut hostname = pod_name;
    if let Some(custom) = spec
        .and_then(|s| s.hostname.as_deref())
        .filter(|h| !h.is_empty())
    {
        let problems = is_dns1123_label(custom);
        if !problems.is_empty() {
            return Err(HostnameError::InvalidHostname {
                hostname: custom.to_owned(),
                problems: problems.join(";"),
            });
        }
        hostname = custom;
    }
    let hostname = truncate_hostname(pod_name, hostname)?;

    let mut domain = String::new();
    if let Some(subdomain) = spec
        .and_then(|s| s.subdomain.as_deref())
        .filter(|s| !s.is_empty())
    {
        let problems = is_dns1123_label(subdomain);
        if !problems.is_empty() {
            return Err(HostnameError::InvalidSubdomain {
                subdomain: subdomain.to_owned(),
                problems: problems.join(";"),
            });
        }
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        domain = format!("{subdomain}.{namespace}.svc.{cluster_domain}");
    }

    Ok((hostname, domain))
}

fn truncate_hostname(pod_name: &str, hostname: &str) -> Result<String, HostnameError> {
    if hostname.len() <= HOSTNAME_MAX_LENGTH {
        return Ok(hostname.to_owned());
    }
    let mut end = HOSTNAME_MAX_LENGTH;
    while !hostname.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = hostname[..end].trim_end_matches(['-', '.']);
    if truncated.is_empty() {
        return Err(HostnameError::NothingLeftAfterTruncation {
            pod: pod_name.to_owned(),
            hostname: hostname.to_owned(),
        });
    }
    tracing::warn!(
        pod = pod_name,
        truncated,
        "pod hostname too long, truncated"
    );
    Ok(truncated.to_owned())
}

/// The hostname given to the sandbox: the FQDN when the pod asks for it and has a domain,
/// else the hostname.
pub(crate) fn sandbox_hostname(
    pod: &Pod,
    hostname: &str,
    domain: &str,
) -> Result<String, HostnameError> {
    let as_fqdn = pod
        .spec
        .as_ref()
        .and_then(|s| s.set_hostname_as_fqdn)
        .unwrap_or(false);
    if domain.is_empty() || !as_fqdn {
        return Ok(hostname.to_owned());
    }
    let fqdn = format!("{hostname}.{domain}");
    if fqdn.len() > SANDBOX_HOSTNAME_MAX_LENGTH {
        return Err(HostnameError::FqdnTooLong { fqdn });
    }
    Ok(fqdn)
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::PodSpec;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn alias(ip: &str, names: &[&str]) -> HostAlias {
        HostAlias {
            ip: ip.to_owned(),
            hostnames: Some(names.iter().map(|n| (*n).to_owned()).collect()),
        }
    }

    const NODE_HOSTS_1: &str = "# hosts file for testing.
127.0.0.1	localhost
::1	localhost ip6-localhost ip6-loopback
fe00::0	ip6-localnet
fe00::0	ip6-mcastprefix
fe00::1	ip6-allnodes
fe00::2	ip6-allrouters
123.45.67.89	some.domain
";
    const NODE_HOSTS_2: &str = "# another hosts file for testing.
127.0.0.1	localhost
::1	localhost ip6-localhost ip6-loopback
fe00::0	ip6-localnet
fe00::0	ip6-mcastprefix
fe00::1	ip6-allnodes
fe00::2	ip6-allrouters
12.34.56.78	another.domain
";

    #[test]
    fn host_network_hosts_content() {
        let cases: [(&str, Vec<HostAlias>, String); 4] = [
            (
                NODE_HOSTS_1,
                vec![],
                format!("# Kubernetes-managed hosts file (host network).\n{NODE_HOSTS_1}"),
            ),
            (
                NODE_HOSTS_2,
                vec![],
                format!("# Kubernetes-managed hosts file (host network).\n{NODE_HOSTS_2}"),
            ),
            (
                NODE_HOSTS_1,
                vec![alias("123.45.67.89", &["foo", "bar", "baz"])],
                format!(
                    "# Kubernetes-managed hosts file (host network).\n{NODE_HOSTS_1}
# Entries added by HostAliases.
123.45.67.89	foo	bar	baz
"
                ),
            ),
            (
                NODE_HOSTS_2,
                vec![
                    alias("123.45.67.89", &["foo", "bar", "baz"]),
                    alias("45.67.89.123", &["park", "doo", "boo"]),
                ],
                format!(
                    "# Kubernetes-managed hosts file (host network).\n{NODE_HOSTS_2}
# Entries added by HostAliases.
123.45.67.89	foo	bar	baz
45.67.89.123	park	doo	boo
"
                ),
            ),
        ];
        for (node_hosts, aliases, expected) in cases {
            let actual = host_network_hosts(node_hosts.as_bytes(), &aliases);
            assert_eq!(String::from_utf8(actual).unwrap(), expected);
        }
    }

    const MANAGED_PREFIX: &str = "# Kubernetes-managed hosts file.
127.0.0.1	localhost
::1	localhost ip6-localhost ip6-loopback
fe00::0	ip6-localnet
fe00::0	ip6-mcastprefix
fe00::1	ip6-allnodes
fe00::2	ip6-allrouters
";

    #[test]
    fn managed_hosts_content() {
        let cases: [(&[&str], &str, Vec<HostAlias>, &str); 5] = [
            (&["123.45.67.89"], "", vec![], "123.45.67.89	podFoo\n"),
            (
                &["203.0.113.1"],
                "domainFoo",
                vec![],
                "203.0.113.1	podFoo.domainFoo	podFoo\n",
            ),
            (
                &["203.0.113.1"],
                "domainFoo",
                vec![alias("123.45.67.89", &["foo", "bar", "baz"])],
                "203.0.113.1	podFoo.domainFoo	podFoo

# Entries added by HostAliases.
123.45.67.89	foo	bar	baz
",
            ),
            (
                &["203.0.113.1"],
                "domainFoo",
                vec![
                    alias("123.45.67.89", &["foo", "bar", "baz"]),
                    alias("45.67.89.123", &["park", "doo", "boo"]),
                ],
                "203.0.113.1	podFoo.domainFoo	podFoo

# Entries added by HostAliases.
123.45.67.89	foo	bar	baz
45.67.89.123	park	doo	boo
",
            ),
            (
                &["203.0.113.1", "fd00::6"],
                "domainFoo",
                vec![],
                "203.0.113.1	podFoo.domainFoo	podFoo
fd00::6	podFoo.domainFoo	podFoo
",
            ),
        ];
        for (ips, domain, aliases, tail) in cases {
            let ips: Vec<String> = ips.iter().map(|ip| (*ip).to_owned()).collect();
            let actual = managed_hosts(&ips, "podFoo", domain, &aliases);
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                format!("{MANAGED_PREFIX}{tail}")
            );
        }
    }

    #[test]
    fn truncates_long_hostnames() {
        let cases = [
            ("test.pod.hostname", "test.pod.hostname"),
            (
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.1234567.1234567.",
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.1234567",
            ),
            (
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.123456.1234567.",
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.123456",
            ),
            (
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.123456-1234567.",
                "1234567.1234567.1234567.1234567.1234567.1234567.1234567.123456",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(truncate_hostname("test-pod", input).unwrap(), expected);
        }
    }

    #[test]
    fn hostname_of_only_separators_is_an_error() {
        let err = truncate_hostname("test-pod", &"-".repeat(70)).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "hostname for pod \"test-pod\" was invalid: \"{}\"",
                "-".repeat(70)
            )
        );
    }

    struct HostnameCase<'a> {
        name: &'static str,
        pod_name: String,
        hostname: &'a str,
        subdomain: &'static str,
        hostname_override: Option<&'static str>,
        expected: Result<(String, &'static str), &'static str>,
    }

    impl HostnameCase<'_> {
        fn new(name: &'static str, expected: Result<(&str, &'static str), &'static str>) -> Self {
            Self {
                name,
                pod_name: "test-pod".to_owned(),
                hostname: "",
                subdomain: "",
                hostname_override: None,
                expected: expected.map(|(h, d)| (h.to_owned(), d)),
            }
        }
    }

    #[test]
    fn pod_hostname_and_domain_cases() {
        let long = "a".repeat(64);
        let cases = [
            HostnameCase::new(
                "Default behavior - pod name as hostname",
                Ok(("test-pod", "")),
            ),
            HostnameCase {
                hostname: "custom-hostname",
                ..HostnameCase::new(
                    "Custom Hostname - uses pod.Spec.Hostname",
                    Ok(("custom-hostname", "")),
                )
            },
            HostnameCase {
                subdomain: "my-subdomain",
                ..HostnameCase::new(
                    "Custom Subdomain - constructs FQDN",
                    Ok(("test-pod", "my-subdomain.default.svc.cluster.local")),
                )
            },
            HostnameCase {
                hostname: "custom-hostname",
                subdomain: "my-subdomain",
                ..HostnameCase::new(
                    "Custom Hostname and Subdomain - uses both",
                    Ok(("custom-hostname", "my-subdomain.default.svc.cluster.local")),
                )
            },
            HostnameCase {
                hostname: "custom-hostname",
                subdomain: "my-subdomain",
                hostname_override: Some("override-hostname"),
                ..HostnameCase::new(
                    "HostnameOverride - overrides all",
                    Ok(("override-hostname", "")),
                )
            },
            HostnameCase {
                hostname: "custom-hostname",
                subdomain: "my-subdomain",
                hostname_override: Some("Invalid-Hostname-!"),
                ..HostnameCase::new(
                    "HostnameOverride - overrides all - invalid hostname",
                    Err("pod HostnameOverride \"Invalid-Hostname-!\" is not a valid DNS subdomain"),
                )
            },
            HostnameCase {
                hostname_override: Some("valid.hostname"),
                ..HostnameCase::new(
                    "HostnameOverride - overrides all - valid DNS hostname",
                    Ok(("valid.hostname", "")),
                )
            },
            HostnameCase {
                pod_name: "a".repeat(65),
                ..HostnameCase::new(
                    "Hostname Truncation - pod name is too long",
                    Ok((&"a".repeat(63), "")),
                )
            },
            HostnameCase {
                hostname: "Invalid-Hostname-!",
                ..HostnameCase::new(
                    "Validation - invalid hostname",
                    Err("pod Hostname \"Invalid-Hostname-!\" is not a valid DNS label"),
                )
            },
            HostnameCase {
                subdomain: "invalid_subdomain",
                ..HostnameCase::new(
                    "Validation - invalid subdomain",
                    Err("pod Subdomain \"invalid_subdomain\" is not a valid DNS label"),
                )
            },
            HostnameCase {
                hostname: &long,
                ..HostnameCase::new(
                    "Validation - too long hostname",
                    Err("must be no more than 63 characters"),
                )
            },
        ];
        for case in cases {
            let pod = Pod {
                metadata: ObjectMeta {
                    name: Some(case.pod_name.clone()),
                    namespace: Some("default".to_owned()),
                    ..ObjectMeta::default()
                },
                spec: Some(PodSpec {
                    hostname: Some(case.hostname.to_owned()),
                    subdomain: Some(case.subdomain.to_owned()),
                    hostname_override: case.hostname_override.map(str::to_owned),
                    ..PodSpec::default()
                }),
                ..Pod::default()
            };
            let actual = pod_hostname_and_domain(&pod, "cluster.local");
            match (actual, case.expected) {
                (Ok((hostname, domain)), Ok((expected_hostname, expected_domain))) => {
                    assert_eq!(hostname, expected_hostname, "{}", case.name);
                    assert_eq!(domain, expected_domain, "{}", case.name);
                }
                (Err(err), Err(contains)) => {
                    assert!(err.to_string().contains(contains), "{}: {err}", case.name);
                }
                (actual, expected) => {
                    panic!("{}: got {actual:?}, want {expected:?}", case.name)
                }
            }
        }
    }

    #[test]
    fn invalid_label_error_lists_every_problem() {
        let pod = Pod {
            spec: Some(PodSpec {
                hostname: Some("A".repeat(64)),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        let err = pod_hostname_and_domain(&pod, "cluster.local").unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "pod Hostname \"{}\" is not a valid DNS label: must be no more than 63 \
                 characters;a lowercase RFC 1123 label must consist of lower case alphanumeric \
                 characters or '-', and must start and end with an alphanumeric character (e.g. \
                 'my-name',  or '123-abc', regex used for validation is \
                 '[a-z0-9]([-a-z0-9]*[a-z0-9])?')",
                "A".repeat(64)
            )
        );
    }

    #[test]
    fn sandbox_hostname_cases() {
        const LONG_DOMAIN: &str = "1234567.1234567.1234567.1234567.1234567.1234567.1234567";
        let cases = [
            ("test.pod.hostname", "", false, Some("test.pod.hostname")),
            ("test.pod.hostname", "", true, Some("test.pod.hostname")),
            (
                "test.pod.hostname",
                "svc.subdomain.local",
                false,
                Some("test.pod.hostname"),
            ),
            (
                "test.pod.hostname",
                "svc.subdomain.local",
                true,
                Some("test.pod.hostname.svc.subdomain.local"),
            ),
            (
                "1234567.1234567",
                LONG_DOMAIN,
                false,
                Some("1234567.1234567"),
            ),
            ("1234567.1234567", LONG_DOMAIN, true, None),
        ];
        for (hostname, domain, as_fqdn, expected) in cases {
            let pod = Pod {
                spec: Some(PodSpec {
                    set_hostname_as_fqdn: Some(as_fqdn),
                    ..PodSpec::default()
                }),
                ..Pod::default()
            };
            let actual = sandbox_hostname(&pod, hostname, domain);
            match expected {
                Some(expected) => assert_eq!(actual.unwrap(), expected),
                None => assert_eq!(
                    actual.unwrap_err().to_string(),
                    "failed to construct FQDN from pod hostname and cluster domain, FQDN \
                     1234567.1234567.1234567.1234567.1234567.1234567.1234567.1234567.1234567 is \
                     too long (64 characters is the max, 71 characters requested)"
                ),
            }
        }
    }

    #[test]
    fn sandbox_hostname_without_the_field_is_the_hostname() {
        let actual = sandbox_hostname(&Pod::default(), "web-0", "web.default.svc.cluster.local");
        assert_eq!(actual.unwrap(), "web-0");
    }
}
