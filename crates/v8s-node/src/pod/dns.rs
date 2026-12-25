//! DNS resolver configuration of a pod's sandbox.

use std::io::Read as _;
use std::net::IpAddr;
use std::path::PathBuf;

use k8s_openapi::api::core::v1::{Pod, PodDNSConfig, PodDNSConfigOption};
use v8s_api::meta::validation::DNS1123_SUBDOMAIN_MAX_LENGTH;

use crate::cri::v1::DnsConfig;
use crate::{ClusterDns, SharedClusterDns};

const MAX_NAMESERVERS: usize = 3;
const MAX_SEARCH_PATHS: usize = 32;
const MAX_SEARCH_LIST_CHARS: usize = 2048;
const MAX_RESOLV_CONF_LENGTH: usize = 10 << 20;

pub(crate) struct DnsConfigurer {
    cluster: SharedClusterDns,
    /// Empty: pods that inherit the node's resolver get a loopback nameserver instead.
    resolv_conf: PathBuf,
    node_ips: Vec<IpAddr>,
    /// Why the node has no resolver configuration its pods could inherit, when it has
    /// looked for one and found none.
    no_host_resolver: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum DnsError {
    #[error("open {}: {source}", .path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Encountered error while parsing resolv conf file. Error: {0}")]
    Parse(#[from] ResolvConfError),
    #[error("the pod is to resolve names as its node does, and the node cannot tell it how. {0}")]
    NoHostResolver(String),
    #[error(
        "the pod is to resolve names through the cluster, whose DNS settings are not known yet"
    )]
    NotKnownYet,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ResolvConfError {
    #[error("nameserver list is empty ")]
    EmptyNameserver,
    #[error("the read limit is reached")]
    TooLarge,
}

pub(crate) struct PodDns {
    pub config: DnsConfig,
    /// Warning events for the pod as (reason, message).
    pub warnings: Vec<(&'static str, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodDnsType {
    Cluster,
    Host,
    None,
}

impl DnsConfigurer {
    pub(crate) fn new(cluster: SharedClusterDns, resolv_conf: PathBuf) -> Self {
        Self {
            cluster,
            resolv_conf,
            node_ips: Vec::new(),
            no_host_resolver: None,
        }
    }

    /// Pods that would inherit the node's resolvers outside the host network are not
    /// set up: there is nothing for them to inherit, for the reason given.
    pub(crate) fn without_host_resolver(mut self, reason: Option<String>) -> Self {
        self.no_host_resolver = reason;
        self
    }

    /// The node's addresses decide the family of the loopback nameserver a pod falls back to.
    pub(crate) fn with_node_ips(mut self, node_ips: Vec<IpAddr>) -> Self {
        self.node_ips = node_ips;
        self
    }

    pub(crate) fn pod_dns(&self, pod: &Pod) -> Result<PodDns, DnsError> {
        let mut warnings = Vec::new();
        let mut config = self.host_dns()?;
        let spec = pod.spec.as_ref();
        let host_network = spec.and_then(|s| s.host_network).unwrap_or(false);
        let policy = spec
            .and_then(|s| s.dns_policy.as_deref())
            .unwrap_or_default();
        let mut dns_type = pod_dns_type(policy, host_network).unwrap_or_else(|| {
            tracing::error!(policy, "invalid dnsPolicy, using ClusterFirst");
            PodDnsType::Cluster
        });
        let cluster = match self.cluster.known() {
            Some(cluster) => cluster,
            None if dns_type == PodDnsType::Cluster => return Err(DnsError::NotKnownYet),
            None => ClusterDns::default(),
        };
        if dns_type == PodDnsType::Cluster && cluster.servers.is_empty() {
            let meta = &pod.metadata;
            warnings.push((
                "MissingClusterDNS",
                format!(
                    "pod: \"{}_{}({})\". kubelet does not have ClusterDNS IP configured and \
                     cannot create Pod using \"ClusterFirst\" policy. Falling back to \
                     \"Default\" policy.",
                    meta.name.as_deref().unwrap_or_default(),
                    meta.namespace.as_deref().unwrap_or_default(),
                    meta.uid.as_deref().unwrap_or_default(),
                ),
            ));
            dns_type = PodDnsType::Host;
        }

        match dns_type {
            PodDnsType::None => config = DnsConfig::default(),
            PodDnsType::Cluster => {
                config.servers = cluster
                    .servers
                    .iter()
                    .map(|ip| ip.to_canonical().to_string())
                    .collect();
                let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
                config.searches =
                    cluster_first_searches(&cluster.domain, config.searches, namespace);
                config.options = vec!["ndots:5".to_owned()];
            }
            PodDnsType::Host => {
                if !host_network && let Some(reason) = &self.no_host_resolver {
                    return Err(DnsError::NoHostResolver(reason.clone()));
                }
                if self.resolv_conf.as_os_str().is_empty() {
                    config.servers = self.loopback_nameservers();
                    config.searches = vec![".".to_owned()];
                } else if !host_network {
                    config.servers.retain(|server| usable_in_pod(server));
                    if config.servers.is_empty() {
                        config.servers = self.loopback_nameservers();
                    }
                }
            }
        }

        if let Some(pod_config) = spec.and_then(|s| s.dns_config.as_ref()) {
            append_pod_config(&mut config, pod_config);
        }
        fit_nameservers(&mut config.servers, &mut warnings);
        fit_searches(&mut config.searches, &mut warnings);
        Ok(PodDns { config, warnings })
    }

    fn host_dns(&self) -> Result<DnsConfig, DnsError> {
        if self.resolv_conf.as_os_str().is_empty() {
            return Ok(DnsConfig::default());
        }
        let read_error = |source| DnsError::Read {
            path: self.resolv_conf.clone(),
            source,
        };
        let file = std::fs::File::open(&self.resolv_conf).map_err(read_error)?;
        let mut bytes = Vec::new();
        file.take(MAX_RESOLV_CONF_LENGTH as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(read_error)?;
        Ok(parse_resolv_conf(&bytes)?)
    }

    fn loopback_nameservers(&self) -> Vec<String> {
        if self.node_ips.is_empty() {
            return vec!["127.0.0.1".to_owned()];
        }
        self.node_ips
            .iter()
            .map(|ip| match ip.to_canonical() {
                IpAddr::V4(_) => "127.0.0.1".to_owned(),
                IpAddr::V6(_) => "::1".to_owned(),
            })
            .collect()
    }
}

fn cluster_first_searches(
    domain: &str,
    host_searches: Vec<String>,
    namespace: &str,
) -> Vec<String> {
    if domain.is_empty() {
        return host_searches;
    }
    let mut searches = vec![
        format!("{namespace}.svc.{domain}"),
        format!("svc.{domain}"),
        domain.to_owned(),
    ];
    searches.extend(host_searches);
    omit_duplicates(&mut searches);
    searches
}

/// None for a policy the API does not know.
fn pod_dns_type(policy: &str, host_network: bool) -> Option<PodDnsType> {
    match policy {
        "None" => Some(PodDnsType::None),
        "ClusterFirstWithHostNet" => Some(PodDnsType::Cluster),
        "ClusterFirst" if !host_network => Some(PodDnsType::Cluster),
        "ClusterFirst" | "Default" => Some(PodDnsType::Host),
        _ => None,
    }
}

/// A nameserver inherited from the node works in a pod only if it is an address without a
/// zone: a zone names an interface of the host network namespace.
fn usable_in_pod(nameserver: &str) -> bool {
    nameserver.parse::<IpAddr>().is_ok()
}

pub(crate) fn parse_resolv_conf(bytes: &[u8]) -> Result<DnsConfig, ResolvConfError> {
    if bytes.len() > MAX_RESOLV_CONF_LENGTH {
        return Err(ResolvConfError::TooLarge);
    }
    let text = String::from_utf8_lossy(bytes);
    let mut config = DnsConfig::default();
    let mut empty_nameserver = false;
    for line in text.split('\n') {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        match fields.next() {
            Some("nameserver") => match fields.next() {
                Some(server) => config.servers.push(server.to_owned()),
                None => empty_nameserver = true,
            },
            // The last search line wins. A name with and without trailing dot counts once.
            Some("search") => {
                config.searches = fields
                    .filter(|search| *search != ".")
                    .map(|search| search.strip_suffix('.').unwrap_or(search).to_owned())
                    .collect();
            }
            Some("options") => {
                for option in fields {
                    set_option(&mut config.options, option);
                }
            }
            _ => {}
        }
    }
    if empty_nameserver {
        return Err(ResolvConfError::EmptyNameserver);
    }
    Ok(config)
}

fn option_name(option: &str) -> &str {
    option.split_once(':').map_or(option, |(name, _)| name)
}

fn set_option(options: &mut Vec<String>, option: &str) {
    let name = option_name(option);
    match options.iter_mut().find(|o| option_name(o) == name) {
        Some(existing) => option.clone_into(existing),
        None => options.push(option.to_owned()),
    }
}

/// Options of the pod's dnsConfig overwrite existing ones of the same name.
fn merge_options(existing: &[String], pod_options: &[PodDNSConfigOption]) -> Vec<String> {
    fn upsert<'a>(merged: &mut Vec<(&'a str, &'a str)>, name: &'a str, value: &'a str) {
        match merged.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = value,
            None => merged.push((name, value)),
        }
    }
    let mut merged = Vec::new();
    for option in existing {
        let (name, value) = option.split_once(':').unwrap_or((option, ""));
        upsert(&mut merged, name, value);
    }
    for option in pod_options {
        upsert(
            &mut merged,
            option.name.as_deref().unwrap_or_default(),
            option.value.as_deref().unwrap_or_default(),
        );
    }
    merged
        .into_iter()
        .map(|(name, value)| {
            if value.is_empty() {
                name.to_owned()
            } else {
                format!("{name}:{value}")
            }
        })
        .collect()
}

fn omit_duplicates(values: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    values.retain(|value| seen.insert(value.clone()));
}

fn append_pod_config(config: &mut DnsConfig, pod_config: &PodDNSConfig) {
    config
        .servers
        .extend(pod_config.nameservers.iter().flatten().cloned());
    omit_duplicates(&mut config.servers);
    config
        .searches
        .extend(pod_config.searches.iter().flatten().cloned());
    omit_duplicates(&mut config.searches);
    config.options = merge_options(
        &config.options,
        pod_config.options.as_deref().unwrap_or_default(),
    );
}

fn fit_nameservers(nameservers: &mut Vec<String>, warnings: &mut Vec<(&'static str, String)>) {
    if nameservers.len() <= MAX_NAMESERVERS {
        return;
    }
    nameservers.truncate(MAX_NAMESERVERS);
    warnings.push((
        "DNSConfigForming",
        format!(
            "Nameserver limits were exceeded, some nameservers have been omitted, the applied \
             nameserver line is: {}",
            nameservers.join(" ")
        ),
    ));
}

fn fit_searches(searches: &mut Vec<String>, warnings: &mut Vec<(&'static str, String)>) {
    let given = searches.len();
    searches.truncate(MAX_SEARCH_PATHS);
    // Some resolvers abort on a search path longer than a DNS name may be.
    searches.retain(|search| search.len() <= DNS1123_SUBDOMAIN_MAX_LENGTH);

    let mut line_length =
        searches.iter().map(String::len).sum::<usize>() + searches.len().saturating_sub(1);
    while line_length > MAX_SEARCH_LIST_CHARS {
        let Some(dropped) = searches.pop() else {
            break;
        };
        line_length = line_length.saturating_sub(dropped.len() + 1);
    }

    if searches.len() != given {
        warnings.push((
            "DNSConfigForming",
            format!(
                "Search Line limits were exceeded, some search paths have been omitted, the \
                 applied search line is: {}",
                searches.join(" ")
            ),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use k8s_openapi::api::core::v1::PodSpec;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    const HOST_NAMESERVER: &str = "8.8.8.8";
    const HOST_DOMAIN: &str = "host.domain";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "v8s-node-dns-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn resolv_conf(&self, content: &str) -> PathBuf {
            let path = self.0.join("resolv.conf");
            std::fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    fn sorted(mut values: Vec<String>) -> Vec<String> {
        values.sort();
        values
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn configurer(cluster_dns: &[&str], cluster_domain: &str, resolv_conf: &Path) -> DnsConfigurer {
        DnsConfigurer::new(
            ClusterDns {
                servers: cluster_dns.iter().map(|s| ip(s)).collect(),
                domain: cluster_domain.to_owned(),
            }
            .into(),
            resolv_conf.to_owned(),
        )
    }

    fn pod(
        namespace: &str,
        policy: &str,
        host_network: bool,
        dns_config: Option<PodDNSConfig>,
    ) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some("test_pod".to_owned()),
                namespace: Some(namespace.to_owned()),
                ..ObjectMeta::default()
            },
            spec: Some(PodSpec {
                dns_policy: Some(policy.to_owned()),
                host_network: Some(host_network),
                dns_config,
                ..PodSpec::default()
            }),
            ..Pod::default()
        }
    }

    fn option(name: &str, value: Option<&str>) -> PodDNSConfigOption {
        PodDNSConfigOption {
            name: Some(name.to_owned()),
            value: value.map(str::to_owned),
        }
    }

    fn assert_config(actual: &DnsConfig, servers: &[&str], searches: &[&str], options: &[&str]) {
        assert_eq!(actual.servers, strings(servers));
        assert_eq!(actual.searches, strings(searches));
        assert_eq!(sorted(actual.options.clone()), sorted(strings(options)));
    }

    #[test]
    fn parses_resolv_conf() {
        type Case = (
            &'static str,
            &'static [&'static str],
            &'static [&'static str],
            &'static [&'static str],
        );
        let valid: &[Case] = &[
            ("", &[], &[], &[]),
            (" ", &[], &[], &[]),
            ("\n", &[], &[], &[]),
            ("\t\n\t", &[], &[], &[]),
            ("#comment\n", &[], &[], &[]),
            (" #comment\n", &[], &[], &[]),
            ("#comment\n#comment", &[], &[], &[]),
            (
                "#comment\nnameserver 1.2.3.4\nsearch",
                &["1.2.3.4"],
                &[],
                &[],
            ),
            ("nameserver 1.2.3.4", &["1.2.3.4"], &[], &[]),
            (" nameserver 1.2.3.4", &["1.2.3.4"], &[], &[]),
            ("\tnameserver 1.2.3.4", &["1.2.3.4"], &[], &[]),
            ("nameserver\t1.2.3.4", &["1.2.3.4"], &[], &[]),
            ("nameserver \t 1.2.3.4", &["1.2.3.4"], &[], &[]),
            (
                "nameserver 1.2.3.4\nnameserver 5.6.7.8",
                &["1.2.3.4", "5.6.7.8"],
                &[],
                &[],
            ),
            ("nameserver 1.2.3.4 #comment", &["1.2.3.4"], &[], &[]),
            ("search ", &[], &[], &[]),
            ("search .", &[], &[], &[]),
            ("search . foo", &[], &["foo"], &[]),
            ("search foo .", &[], &["foo"], &[]),
            ("search foo .  bar", &[], &["foo", "bar"], &[]),
            ("search foo", &[], &["foo"], &[]),
            ("search foo bar", &[], &["foo", "bar"], &[]),
            ("search foo. bar", &[], &["foo", "bar"], &[]),
            ("search foo bar bat\n", &[], &["foo", "bar", "bat"], &[]),
            ("search foo\nsearch bar", &[], &["bar"], &[]),
            (
                "nameserver 1.2.3.4\nsearch foo bar",
                &["1.2.3.4"],
                &["foo", "bar"],
                &[],
            ),
            (
                "nameserver 1.2.3.4\nsearch foo\nnameserver 5.6.7.8\nsearch bar",
                &["1.2.3.4", "5.6.7.8"],
                &["bar"],
                &[],
            ),
            (
                "#comment\nnameserver 1.2.3.4\n#comment\nsearch foo\ncomment",
                &["1.2.3.4"],
                &["foo"],
                &[],
            ),
            ("options ", &[], &[], &[]),
            (
                "options ndots:5 attempts:2",
                &[],
                &[],
                &["ndots:5", "attempts:2"],
            ),
            (
                "options ndots:1 ndots:5 attempts:2",
                &[],
                &[],
                &["ndots:5", "attempts:2"],
            ),
            (
                "options ndots:1 edns0 attempts:2 single-request-reopen",
                &[],
                &[],
                &["edns0", "attempts:2", "single-request-reopen", "ndots:1"],
            ),
            (
                "options ndots:1\noptions ndots:5 attempts:3",
                &[],
                &[],
                &["ndots:5", "attempts:3"],
            ),
            (
                "options ndots:1 timeout:3 timeout:1 attempts:3\noptions ndots:5",
                &[],
                &[],
                &["ndots:5", "timeout:1", "attempts:3"],
            ),
            (
                "options ndots:1 attempts:3\noptions ndots:1 attempts:3 ndots:5",
                &[],
                &[],
                &["ndots:5", "attempts:3"],
            ),
            (
                "nameserver 1.2.3.4\nsearch foo\nnameserver 5.6.7.8\nsearch bar\noptions ndots:5 attempts:4",
                &["1.2.3.4", "5.6.7.8"],
                &["bar"],
                &["ndots:5", "attempts:4"],
            ),
        ];
        for (i, (data, servers, searches, options)) in valid.iter().enumerate() {
            let parsed = parse_resolv_conf(data.as_bytes()).unwrap();
            assert_eq!(parsed.servers, strings(servers), "case {i}: nameservers");
            assert_eq!(parsed.searches, strings(searches), "case {i}: searches");
            assert_eq!(
                sorted(parsed.options),
                sorted(strings(options)),
                "case {i}: options"
            );
        }

        for data in ["#comment\nnameserver", "#comment\nnameserver\nsearch"] {
            assert_eq!(
                parse_resolv_conf(data.as_bytes()),
                Err(ResolvConfError::EmptyNameserver),
                "{data:?}"
            );
        }
    }

    #[test]
    fn resolv_conf_keeps_options_in_first_seen_order() {
        let parsed = parse_resolv_conf(b"options ndots:1 edns0\noptions ndots:5 debug").unwrap();
        assert_eq!(parsed.options, strings(&["ndots:5", "edns0", "debug"]));
    }

    #[test]
    fn oversized_resolv_conf_is_rejected() {
        let bytes = vec![b'#'; MAX_RESOLV_CONF_LENGTH + 1];
        assert_eq!(parse_resolv_conf(&bytes), Err(ResolvConfError::TooLarge));
        assert!(parse_resolv_conf(&bytes[1..]).is_ok());
    }

    #[test]
    fn filters_unusable_inherited_nameservers() {
        let cases: [(&str, &[&str], &[&str]); 8] = [
            ("IPv4 nameserver is preserved", &["1.1.1.1"], &["1.1.1.1"]),
            (
                "global IPv6 nameserver is preserved",
                &["2001:4860:4860::8888"],
                &["2001:4860:4860::8888"],
            ),
            (
                "scoped link-local IPv6 with numeric zone is removed",
                &["fe80::1%3"],
                &[],
            ),
            (
                "scoped link-local IPv6 with named zone is removed",
                &["fe80::1%eth0"],
                &[],
            ),
            ("zoned global IPv6 is removed", &["2001:db8::1%eth0"], &[]),
            (
                "unscoped link-local IPv6 is outside the filter scope",
                &["fe80::1"],
                &["fe80::1"],
            ),
            (
                "mixed nameservers remove only zoned nameservers",
                &[
                    "1.1.1.1",
                    "fe80::1%3",
                    "2001:db8::1%eth0",
                    "2001:4860:4860::8888",
                ],
                &["1.1.1.1", "2001:4860:4860::8888"],
            ),
            ("malformed input is removed", &["not-an-ip"], &[]),
        ];
        for (desc, nameservers, expected) in cases {
            let mut nameservers = strings(nameservers);
            nameservers.retain(|server| usable_in_pod(server));
            assert_eq!(nameservers, strings(expected), "{desc}");
        }
    }

    #[test]
    fn search_list_fits_limits() {
        let mut list_2048_chars = vec!["A".repeat(128)];
        list_2048_chars.extend(std::iter::repeat_n("A".repeat(127), 15));
        let mut list_2050_chars = list_2048_chars.clone();
        list_2050_chars.push("B".to_owned());

        let numbered = |count: usize| {
            let mut list = strings(&["testNS.svc.TEST", "svc.TEST", "TEST"]);
            list.extend((4..=count).map(|n| n.to_string()));
            list
        };
        let with_long_path = {
            let mut list = strings(&["testNS.svc.TEST", "svc.TEST", "TEST", "AAA"]);
            list.push("B".repeat(256));
            list.push("BBB".to_owned());
            list
        };
        let without_long_path = strings(&["testNS.svc.TEST", "svc.TEST", "TEST", "AAA", "BBB"]);

        let unchanged = |list: Vec<String>| (list.clone(), list, false);
        let cases = vec![
            (
                "valid: 3 search paths",
                unchanged(strings(&["testNS.svc.TEST", "svc.TEST", "TEST"])),
            ),
            (
                "valid: 5 search paths",
                unchanged(without_long_path.clone()),
            ),
            (
                "invalid: longer than 256 characters in search path list",
                (with_long_path.clone(), without_long_path.clone(), true),
            ),
            (
                "valid: 2048 characters in search path list",
                unchanged(list_2048_chars.clone()),
            ),
            (
                "invalid: 2050 characters in search path list",
                (list_2050_chars, list_2048_chars, true),
            ),
            (
                "invalid: 256 characters search path",
                (with_long_path, without_long_path, true),
            ),
            (
                "valid: 7 search paths",
                unchanged(strings(&[
                    "testNS.svc.TEST",
                    "svc.TEST",
                    "TEST",
                    "AAA",
                    "BBB",
                    "CCC",
                    "DDD",
                ])),
            ),
            ("valid: 32 search paths", unchanged(numbered(32))),
            (
                "invalid: 33 search paths",
                (numbered(33), numbered(32), true),
            ),
        ];
        for (desc, (mut searches, expected, exceeded)) in cases {
            let mut warnings = Vec::new();
            fit_searches(&mut searches, &mut warnings);
            assert_eq!(searches, expected, "{desc}");
            let expected_warnings = if exceeded {
                vec![(
                    "DNSConfigForming",
                    format!(
                        "Search Line limits were exceeded, some search paths have been omitted, \
                         the applied search line is: {}",
                        expected.join(" ")
                    ),
                )]
            } else {
                vec![]
            };
            assert_eq!(warnings, expected_warnings, "{desc}");
        }
    }

    #[test]
    fn nameservers_fit_limits() {
        let cases: [(&str, &[&str], &[&str], bool); 3] = [
            ("valid: 1 nameserver", &["127.0.0.1"], &["127.0.0.1"], false),
            (
                "valid: 3 nameservers",
                &["127.0.0.1", "10.0.0.10", "8.8.8.8"],
                &["127.0.0.1", "10.0.0.10", "8.8.8.8"],
                false,
            ),
            (
                "invalid: 4 nameservers, trimmed to 3",
                &["127.0.0.1", "10.0.0.10", "8.8.8.8", "1.2.3.4"],
                &["127.0.0.1", "10.0.0.10", "8.8.8.8"],
                true,
            ),
        ];
        for (desc, nameservers, expected, exceeded) in cases {
            let mut nameservers = strings(nameservers);
            let mut warnings = Vec::new();
            fit_nameservers(&mut nameservers, &mut warnings);
            assert_eq!(nameservers, strings(expected), "{desc}");
            let expected_warnings = if exceeded {
                vec![(
                    "DNSConfigForming",
                    "Nameserver limits were exceeded, some nameservers have been omitted, the \
                     applied nameserver line is: 127.0.0.1 10.0.0.10 8.8.8.8"
                        .to_owned(),
                )]
            } else {
                vec![]
            };
            assert_eq!(warnings, expected_warnings, "{desc}");
        }
    }

    #[test]
    fn merges_options() {
        let existing = strings(&["ndots:5", "debug"]);
        let cases: [(&str, Vec<PodDNSConfigOption>, &[&str]); 3] = [
            ("Empty dnsConfigOptions", vec![], &["ndots:5", "debug"]),
            (
                "No duplicated entries",
                vec![
                    option("single-request", None),
                    option("attempts", Some("3")),
                ],
                &["ndots:5", "debug", "single-request", "attempts:3"],
            ),
            (
                "Overwrite duplicated entries",
                vec![
                    option("ndots", Some("3")),
                    option("debug", None),
                    option("single-request", None),
                    option("attempts", Some("3")),
                ],
                &["ndots:3", "debug", "single-request", "attempts:3"],
            ),
        ];
        for (desc, pod_options, expected) in cases {
            assert_eq!(
                merge_options(&existing, &pod_options),
                strings(expected),
                "{desc}"
            );
        }
    }

    #[test]
    fn dns_type_of_policy() {
        let cases = [
            (
                "valid DNSClusterFirst without hostnetwork",
                "ClusterFirst",
                false,
                Some(PodDnsType::Cluster),
            ),
            (
                "valid DNSClusterFirstWithHostNet with hostnetwork",
                "ClusterFirstWithHostNet",
                true,
                Some(PodDnsType::Cluster),
            ),
            (
                "valid DNSClusterFirstWithHostNet without hostnetwork",
                "ClusterFirstWithHostNet",
                false,
                Some(PodDnsType::Cluster),
            ),
            (
                "valid DNSDefault without hostnetwork",
                "Default",
                false,
                Some(PodDnsType::Host),
            ),
            (
                "valid DNSDefault with hostnetwork",
                "Default",
                true,
                Some(PodDnsType::Host),
            ),
            (
                "DNSClusterFirst with hostnetwork, fallback to DNSDefault",
                "ClusterFirst",
                true,
                Some(PodDnsType::Host),
            ),
            ("valid DNSNone", "None", false, Some(PodDnsType::None)),
            (
                "invalid DNS policy, should return error",
                "invalidPolicy",
                false,
                None,
            ),
        ];
        for (desc, policy, host_network, expected) in cases {
            assert_eq!(pod_dns_type(policy, host_network), expected, "{desc}");
        }
    }

    fn host_network_pods() -> [Pod; 4] {
        let policies = [
            ("ClusterFirstWithHostNet", true),
            ("ClusterFirst", true),
            ("ClusterFirst", false),
            ("Default", true),
        ];
        policies.map(|(policy, host_network)| pod("", policy, host_network, None))
    }

    #[test]
    fn pod_that_inherits_resolvers_the_node_lacks_is_refused() {
        let pod = |spec: serde_json::Value| -> Pod {
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": "p", "namespace": "ns", "uid": "u"},
                "spec": spec,
            }))
            .unwrap()
        };
        let configurer = configurer(&["203.0.113.1"], "kubernetes.io", Path::new(""))
            .without_host_resolver(Some("Name one with --resolv-conf.".to_owned()));
        let error = configurer
            .pod_dns(&pod(
                serde_json::json!({"dnsPolicy": "Default", "containers": []}),
            ))
            .err()
            .unwrap();
        assert!(error.to_string().ends_with("Name one with --resolv-conf."));
        // Cluster DNS and the host network do not depend on it.
        for spec in [
            serde_json::json!({"dnsPolicy": "ClusterFirst", "containers": []}),
            serde_json::json!({"dnsPolicy": "Default", "hostNetwork": true, "containers": []}),
        ] {
            assert!(configurer.pod_dns(&pod(spec)).is_ok());
        }
    }

    #[test]
    fn pod_dns_without_resolv_conf() {
        let configurer = configurer(&["203.0.113.1"], "kubernetes.io", Path::new(""));
        let configs = host_network_pods().map(|pod| {
            let dns = configurer.pod_dns(&pod).unwrap();
            assert!(dns.warnings.is_empty());
            dns.config
        });
        let cluster_searches = [".svc.kubernetes.io", "svc.kubernetes.io", "kubernetes.io"];
        assert_config(
            &configs[0],
            &["203.0.113.1"],
            &cluster_searches,
            &["ndots:5"],
        );
        assert_config(&configs[1], &["127.0.0.1"], &["."], &[]);
        assert_config(
            &configs[2],
            &["203.0.113.1"],
            &cluster_searches,
            &["ndots:5"],
        );
        assert_config(&configs[3], &["127.0.0.1"], &["."], &[]);
    }

    #[test]
    fn pod_dns_with_resolv_conf() {
        let dir = TempDir::new();
        let path = dir.resolv_conf("nameserver 8.8.8.8\nsearch host.domain kubernetes.io\n");
        let configurer = configurer(&["203.0.113.1"], "kubernetes.io", &path);
        let configs = host_network_pods().map(|pod| configurer.pod_dns(&pod).unwrap().config);
        let cluster_searches = [
            ".svc.kubernetes.io",
            "svc.kubernetes.io",
            "kubernetes.io",
            "host.domain",
        ];
        let host_searches = ["host.domain", "kubernetes.io"];
        assert_config(
            &configs[0],
            &["203.0.113.1"],
            &cluster_searches,
            &["ndots:5"],
        );
        assert_config(&configs[1], &["8.8.8.8"], &host_searches, &[]);
        assert_config(
            &configs[2],
            &["203.0.113.1"],
            &cluster_searches,
            &["ndots:5"],
        );
        assert_config(&configs[3], &["8.8.8.8"], &host_searches, &[]);
    }

    #[test]
    fn cluster_search_list_is_capped_with_a_warning() {
        let dir = TempDir::new();
        let host_searches: Vec<String> = (0..31).map(|n| format!("d{n}.example")).collect();
        let path = dir.resolv_conf(&format!("search {}\n", host_searches.join(" ")));
        let configurer = configurer(&["203.0.113.1"], "kubernetes.io", &path);

        let dns = configurer
            .pod_dns(&pod("testNS", "ClusterFirst", false, None))
            .unwrap();
        let mut expected = strings(&[
            "testNS.svc.kubernetes.io",
            "svc.kubernetes.io",
            "kubernetes.io",
        ]);
        expected.extend_from_slice(&host_searches[..29]);
        assert_eq!(dns.config.searches, expected);
        assert_eq!(
            dns.warnings,
            vec![(
                "DNSConfigForming",
                format!(
                    "Search Line limits were exceeded, some search paths have been omitted, the \
                     applied search line is: {}",
                    expected.join(" ")
                )
            )]
        );
    }

    #[test]
    fn pod_dns_filters_unusable_inherited_nameservers() {
        struct Case {
            desc: &'static str,
            host_network: bool,
            policy: &'static str,
            host_nameservers: &'static [&'static str],
            node_ips: &'static [&'static str],
            dns_config: Option<PodDNSConfig>,
            servers: &'static [&'static str],
            searches: &'static [&'static str],
            options: &'static [&'static str],
        }
        const HOST_NAMESERVERS: &[&str] = &["1.1.1.1", "fe80::1%3", "2001:4860:4860::8888"];
        const CLUSTER_SEARCHES: &[&str] = &[
            "testNS.svc.kubernetes.io",
            "svc.kubernetes.io",
            "kubernetes.io",
            HOST_DOMAIN,
        ];
        let base = || Case {
            desc: "",
            host_network: false,
            policy: "Default",
            host_nameservers: HOST_NAMESERVERS,
            node_ips: &[],
            dns_config: None,
            servers: &[],
            searches: &[HOST_DOMAIN],
            options: &[],
        };
        let cases = [
            Case {
                desc: "DNSDefault without host network filters inherited zoned nameservers in podDNSHost path",
                servers: &["1.1.1.1", "2001:4860:4860::8888"],
                ..base()
            },
            Case {
                desc: "DNSDefault with host network preserves inherited zoned nameservers",
                host_network: true,
                servers: HOST_NAMESERVERS,
                ..base()
            },
            Case {
                desc: "DNSClusterFirst is not filtered",
                policy: "ClusterFirst",
                servers: &["10.0.0.10"],
                searches: CLUSTER_SEARCHES,
                options: &["ndots:5"],
                ..base()
            },
            Case {
                desc: "DNSClusterFirstWithHostNet is not filtered",
                host_network: true,
                policy: "ClusterFirstWithHostNet",
                servers: &["10.0.0.10"],
                searches: CLUSTER_SEARCHES,
                options: &["ndots:5"],
                ..base()
            },
            Case {
                desc: "DNSNone is not filtered",
                policy: "None",
                searches: &[],
                ..base()
            },
            Case {
                desc: "DNSDefault without host network falls back to localhost when all inherited zoned nameservers are filtered",
                host_nameservers: &["fe80::1%3", "fe80::2%eth0", "2001:db8::1%eth0"],
                servers: &["127.0.0.1"],
                ..base()
            },
            Case {
                desc: "DNSDefault without host network falls back to ::1 for IPv6 node when all inherited nameservers are filtered",
                host_nameservers: &["fe80::1%3"],
                node_ips: &["2001:db8::1"],
                servers: &["::1"],
                ..base()
            },
            Case {
                desc: "explicit zoned nameserver is appended after localhost fallback",
                host_nameservers: &["fe80::1%3"],
                dns_config: Some(PodDNSConfig {
                    nameservers: Some(strings(&["fe80::2%eth0"])),
                    ..PodDNSConfig::default()
                }),
                servers: &["127.0.0.1", "fe80::2%eth0"],
                ..base()
            },
        ];
        for case in cases {
            let dir = TempDir::new();
            let mut content: String = case
                .host_nameservers
                .iter()
                .map(|server| format!("nameserver {server}\n"))
                .collect();
            content.push_str(&format!("search {HOST_DOMAIN}\n"));
            let path = dir.resolv_conf(&content);
            let configurer = configurer(&["10.0.0.10"], "kubernetes.io", &path)
                .with_node_ips(case.node_ips.iter().map(|s| ip(s)).collect());

            let pod = pod("testNS", case.policy, case.host_network, case.dns_config);
            let dns = configurer.pod_dns(&pod).unwrap();
            assert_eq!(dns.config.servers, strings(case.servers), "{}", case.desc);
            assert_eq!(dns.config.searches, strings(case.searches), "{}", case.desc);
            assert_eq!(dns.config.options, strings(case.options), "{}", case.desc);
        }
    }

    #[test]
    fn pod_dns_merges_the_pod_dns_config() {
        let dir = TempDir::new();
        let path = dir.resolv_conf(&format!(
            "nameserver {HOST_NAMESERVER}\nsearch {HOST_DOMAIN}\n"
        ));
        let configurer = configurer(&["10.0.0.10"], "kubernetes.io", &path);

        let merged = || {
            Some(PodDNSConfig {
                nameservers: Some(strings(&["10.0.0.11"])),
                searches: Some(strings(&["my.domain"])),
                options: Some(vec![option("ndots", Some("3")), option("debug", None)]),
            })
        };
        let cluster_searches: &[&str] = &[
            "testNS.svc.kubernetes.io",
            "svc.kubernetes.io",
            "kubernetes.io",
            HOST_DOMAIN,
            "my.domain",
        ];
        type Expected<'a> = (&'a [&'a str], &'a [&'a str], &'a [&'a str]);
        let cases: [(&str, bool, &str, Option<PodDNSConfig>, Expected); 5] = [
            (
                "DNSNone without DNSConfig should have empty DNS settings",
                false,
                "None",
                None,
                (&[], &[], &[]),
            ),
            (
                "DNSNone with DNSConfig should have a merged DNS settings",
                false,
                "None",
                Some(PodDNSConfig {
                    nameservers: Some(strings(&["203.0.113.1"])),
                    searches: Some(strings(&["my.domain", "second.domain"])),
                    options: Some(vec![option("ndots", Some("3")), option("debug", None)]),
                }),
                (
                    &["203.0.113.1"],
                    &["my.domain", "second.domain"],
                    &["ndots:3", "debug"],
                ),
            ),
            (
                "DNSClusterFirst with DNSConfig should have a merged DNS settings",
                false,
                "ClusterFirst",
                merged(),
                (
                    &["10.0.0.10", "10.0.0.11"],
                    cluster_searches,
                    &["ndots:3", "debug"],
                ),
            ),
            (
                "DNSClusterFirstWithHostNet with DNSConfig should have a merged DNS settings",
                true,
                "ClusterFirstWithHostNet",
                merged(),
                (
                    &["10.0.0.10", "10.0.0.11"],
                    cluster_searches,
                    &["ndots:3", "debug"],
                ),
            ),
            (
                "DNSDefault with DNSConfig should have a merged DNS settings",
                false,
                "Default",
                merged(),
                (
                    &[HOST_NAMESERVER, "10.0.0.11"],
                    &[HOST_DOMAIN, "my.domain"],
                    &["ndots:3", "debug"],
                ),
            ),
        ];
        for (desc, host_network, policy, dns_config, (servers, searches, options)) in cases {
            let dns = configurer
                .pod_dns(&pod("testNS", policy, host_network, dns_config))
                .unwrap();
            assert_eq!(dns.config.servers, strings(servers), "{desc}");
            assert_eq!(dns.config.searches, strings(searches), "{desc}");
            assert_eq!(dns.config.options, strings(options), "{desc}");
            assert!(dns.warnings.is_empty(), "{desc}");
        }
    }

    #[test]
    fn cluster_first_searches_put_the_cluster_domains_first() {
        let host = strings(&["host.domain", "TEST", "other.domain"]);
        assert_eq!(
            cluster_first_searches("TEST", host.clone(), "testNS"),
            strings(&[
                "testNS.svc.TEST",
                "svc.TEST",
                "TEST",
                "host.domain",
                "other.domain"
            ])
        );
        assert_eq!(cluster_first_searches("", host.clone(), "testNS"), host);
    }

    #[test]
    fn only_pods_that_resolve_through_the_cluster_wait_for_its_settings() {
        let settings = SharedClusterDns::default();
        settings.await_settings();
        let configurer = DnsConfigurer::new(settings.clone(), PathBuf::new());
        let waits = |policy: &str, host_network: bool| {
            let made = configurer.pod_dns(&pod("testNS", policy, host_network, None));
            matches!(made, Err(DnsError::NotKnownYet))
        };
        assert!(waits("ClusterFirst", false));
        assert!(waits("ClusterFirstWithHostNet", true));
        for policy in ["ClusterFirst", "Default", "None"] {
            assert!(!waits(policy, true), "{policy}");
        }
        settings.set(ClusterDns::default());
        assert!(!waits("ClusterFirst", false));
    }

    #[test]
    fn what_the_cluster_tells_later_holds_for_the_next_pod() {
        let settings = SharedClusterDns::default();
        let configurer = DnsConfigurer::new(settings.clone(), PathBuf::new());
        let pod = pod("testNS", "ClusterFirst", false, None);
        let before = configurer.pod_dns(&pod).unwrap();
        assert_eq!(before.warnings[0].0, "MissingClusterDNS");
        settings.set(ClusterDns {
            servers: vec![ip("10.0.0.10")],
            domain: "example.internal".to_owned(),
        });
        let after = configurer.pod_dns(&pod).unwrap();
        assert_config(
            &after.config,
            &["10.0.0.10"],
            &[
                "testNS.svc.example.internal",
                "svc.example.internal",
                "example.internal",
            ],
            &["ndots:5"],
        );
        assert!(after.warnings.is_empty());
    }

    #[test]
    fn cluster_first_without_cluster_dns_falls_back_to_the_node_resolver() {
        let dir = TempDir::new();
        let path = dir.resolv_conf(&format!(
            "nameserver {HOST_NAMESERVER}\nsearch {HOST_DOMAIN}\noptions timeout:1\n"
        ));
        let configurer = configurer(&[], "kubernetes.io", &path);
        let mut pod = pod("testNS", "ClusterFirst", false, None);
        pod.metadata.uid = Some("12345678".to_owned());

        let dns = configurer.pod_dns(&pod).unwrap();
        assert_config(
            &dns.config,
            &[HOST_NAMESERVER],
            &[HOST_DOMAIN],
            &["timeout:1"],
        );
        assert_eq!(
            dns.warnings,
            vec![(
                "MissingClusterDNS",
                "pod: \"test_pod_testNS(12345678)\". kubelet does not have ClusterDNS IP \
                 configured and cannot create Pod using \"ClusterFirst\" policy. Falling back to \
                 \"Default\" policy."
                    .to_owned()
            )]
        );
    }

    #[test]
    fn unknown_policy_is_treated_as_cluster_first() {
        let configurer = configurer(&["10.0.0.10"], "kubernetes.io", Path::new(""));
        let dns = configurer
            .pod_dns(&pod("testNS", "invalidPolicy", true, None))
            .unwrap();
        assert_eq!(dns.config.servers, strings(&["10.0.0.10"]));
        assert_eq!(dns.config.options, strings(&["ndots:5"]));
    }

    #[test]
    fn cluster_dns_addresses_are_written_canonically() {
        let configurer = configurer(
            &["::ffff:10.0.0.10", "fd00:0:0::a"],
            "kubernetes.io",
            Path::new(""),
        );
        let dns = configurer
            .pod_dns(&pod("testNS", "ClusterFirst", false, None))
            .unwrap();
        assert_eq!(dns.config.servers, strings(&["10.0.0.10", "fd00::a"]));
    }

    #[test]
    fn too_many_nameservers_are_cut_with_a_warning() {
        let configurer = configurer(&["10.0.0.10"], "kubernetes.io", Path::new(""));
        let dns_config = PodDNSConfig {
            nameservers: Some(strings(&["10.0.0.11", "10.0.0.12", "10.0.0.13"])),
            ..PodDNSConfig::default()
        };
        let dns = configurer
            .pod_dns(&pod("testNS", "ClusterFirst", false, Some(dns_config)))
            .unwrap();
        assert_eq!(
            dns.config.servers,
            strings(&["10.0.0.10", "10.0.0.11", "10.0.0.12"])
        );
        assert_eq!(dns.warnings.len(), 1);
        assert_eq!(dns.warnings[0].0, "DNSConfigForming");
    }

    #[test]
    fn unreadable_or_invalid_resolv_conf_is_an_error() {
        let dir = TempDir::new();
        let missing = configurer(&[], "", &dir.0.join("absent"));
        let pod = pod("testNS", "None", false, None);
        assert!(matches!(missing.pod_dns(&pod), Err(DnsError::Read { .. })));

        let invalid = configurer(&[], "", &dir.resolv_conf("nameserver\n"));
        let Err(err) = invalid.pod_dns(&pod) else {
            panic!("expected an error");
        };
        assert_eq!(
            err.to_string(),
            "Encountered error while parsing resolv conf file. Error: nameserver list is empty "
        );
    }
}
