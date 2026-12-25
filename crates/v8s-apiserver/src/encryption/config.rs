//! `EncryptionConfiguration` of `apiserver.config.k8s.io/v1`, read strictly.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use v8s_api::meta::validation::name_is_dns_subdomain;
use v8s_api::patch::yaml;

const API_VERSION: &str = "apiserver.config.k8s.io/v1";
const KIND: &str = "EncryptionConfiguration";
const AES_KEY_SIZES: &[usize] = &[16, 24, 32];
const SECRETBOX_KEY_SIZES: &[usize] = &[32];
const KMS_TIMEOUT: Duration = Duration::from_secs(3);
/// One less than the bytes a unix socket address holds.
const MAX_SOCKET: usize = 107;

/// Which stored objects an entry is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Scope {
    Resource { group: String, resource: String },
    Group(String),
    All,
}

impl Scope {
    /// Splits at the first dot, as upstream does: `*.` is every resource of the core group.
    fn parse(text: &str) -> Self {
        let (resource, group) = text.split_once('.').unwrap_or((text, ""));
        match (resource, group) {
            ("*", "*") => Self::All,
            ("*", group) => Self::Group(group.to_owned()),
            (resource, group) => Self::Resource {
                group: group.to_owned(),
                resource: resource.to_owned(),
            },
        }
    }

    fn group(&self) -> &str {
        match self {
            Self::Resource { group, .. } | Self::Group(group) => group,
            Self::All => "*",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resource { group, resource } if group.is_empty() => f.write_str(resource),
            Self::Resource { group, resource } => write!(f, "{resource}.{group}"),
            Self::Group(group) => write!(f, "*.{group}"),
            Self::All => f.write_str("*.*"),
        }
    }
}

pub(super) struct LocalKey {
    pub name: String,
    pub secret: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PluginSettings {
    pub name: String,
    /// Path of the plugin's unix socket.
    pub socket: String,
    pub timeout: Duration,
}

pub(super) enum Provider {
    /// Keys in the file itself; the kind is upstream's name of the cipher.
    Local {
        kind: &'static str,
        keys: Vec<LocalKey>,
    },
    Plugin(PluginSettings),
    Identity,
}

pub(super) struct Entry {
    pub scopes: Vec<Scope>,
    /// The first one writes, all of them read.
    pub providers: Vec<Provider>,
}

/// Every problem of a configuration, each with the path of its field.
#[derive(Debug, thiserror::Error)]
#[error("{}", .0.join("; "))]
pub struct ConfigError(Vec<String>);

impl ConfigError {
    fn one(problem: impl Into<String>) -> Self {
        Self(vec![problem.into()])
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    api_version: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    resources: Vec<ResourceConfiguration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceConfiguration {
    #[serde(default)]
    resources: Vec<String>,
    #[serde(default)]
    providers: Vec<ProviderConfiguration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderConfiguration {
    aesgcm: Option<Keys>,
    aescbc: Option<Keys>,
    secretbox: Option<Keys>,
    identity: Option<Identity>,
    kms: Option<Kms>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    #[serde(default)]
    keys: Vec<Key>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    #[serde(default)]
    name: String,
    #[serde(default)]
    secret: Secret,
}

/// Text that no error shows, not even one about its type.
#[derive(Default)]
struct Secret(String);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(text) => Ok(Self(text)),
            _ => Err(serde::de::Error::custom("secret: expected a string")),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kms {
    #[serde(default, rename = "apiVersion")]
    api_version: String,
    #[serde(default)]
    name: String,
    cachesize: Option<i32>,
    #[serde(default)]
    endpoint: String,
    timeout: Option<String>,
}

/// Reads and checks a configuration file.
pub(super) fn parse(text: &[u8]) -> Result<Vec<Entry>, ConfigError> {
    if text.is_empty() {
        return Err(ConfigError::one("the file is empty"));
    }
    let value = yaml::to_value(text).map_err(|e| ConfigError::one(e.to_string()))?;
    let duplicates = yaml::duplicate_keys(text);
    if !duplicates.is_empty() {
        return Err(ConfigError(duplicates));
    }
    let configuration: Configuration =
        serde_json::from_value(value).map_err(|e| ConfigError::one(without_value(&e)))?;
    if (&*configuration.api_version, &*configuration.kind) != (API_VERSION, KIND) {
        return Err(ConfigError::one(format!(
            "expected kind {KIND} of apiVersion {API_VERSION}"
        )));
    }
    let mut check = Check::default();
    let entries = check.configuration(configuration);
    if check.problems.is_empty() {
        Ok(entries)
    } else {
        Err(ConfigError(check.problems))
    }
}

/// serde quotes what it finds in the wrong place, and that may be a secret.
fn without_value(error: &serde_json::Error) -> String {
    let text = error.to_string();
    for kind in ["invalid type: ", "invalid value: "] {
        if let Some((_, found)) = text.split_once(kind) {
            let expected = found.rsplit_once(", expected ");
            let expected = expected.map_or("something else", |(_, expected)| expected);
            return format!("{kind}expected {expected}");
        }
    }
    text
}

#[derive(Default)]
struct Check {
    problems: Vec<String>,
    plugins: BTreeSet<String>,
    /// The rules of the entries before this one.
    earlier: BTreeSet<Scope>,
}

impl Check {
    fn required(&mut self, path: &str, detail: &str) {
        self.problems
            .push(format!("{path}: Required value: {detail}"));
    }

    fn invalid(&mut self, path: &str, value: &str, detail: &str) {
        self.problems
            .push(format!("{path}: Invalid value: {value:?}: {detail}"));
    }

    fn configuration(&mut self, configuration: Configuration) -> Vec<Entry> {
        if configuration.resources.is_empty() {
            self.required("resources", "at least one resources is required");
        }
        let entries = configuration.resources.into_iter().enumerate();
        entries
            .map(|(i, entry)| {
                let path = format!("resources[{i}].resources");
                if entry.resources.is_empty() {
                    self.required(&path, &format!("at least one {path} is required"));
                }
                let scopes = self.scopes(&entry.resources, &path);
                let path = format!("resources[{i}].providers");
                if entry.providers.is_empty() {
                    self.required(&path, &format!("at least one {path} is required"));
                }
                let providers = entry.providers.into_iter().enumerate();
                let providers = providers
                    .filter_map(|(j, provider)| self.provider(provider, &format!("{path}[{j}]")))
                    .collect();
                Entry { scopes, providers }
            })
            .collect()
    }

    fn scopes(&mut self, names: &[String], path: &str) -> Vec<Scope> {
        let scopes: Vec<Scope> = names.iter().map(|name| Scope::parse(name)).collect();
        let listed = names.join(" ");
        let distinct: BTreeSet<&Scope> = scopes.iter().collect();
        if distinct.len() < scopes.len() {
            self.invalid(
                path,
                &listed,
                "the same resource cannot be specified multiple times",
            );
        }
        let overlaps = scopes.iter().any(|wide| match wide {
            Scope::All => distinct.len() > 1,
            Scope::Group(group) => distinct
                .iter()
                .any(|other| *other != wide && other.group() == group),
            Scope::Resource { .. } => false,
        });
        if overlaps {
            self.invalid(
                path,
                &listed,
                "using overlapping resources such as 'secrets' and '*.' in the same resource list \
                 is not allowed as they will be masked",
            );
        }
        for (j, (name, scope)) in names.iter().zip(&scopes).enumerate() {
            let problem = match (name.as_str(), scope) {
                _ if name.chars().any(char::is_uppercase) => {
                    Some("resource name should not contain capital letters")
                }
                ("", _) => Some("a resource is named by <resource> or <resource>.<group>"),
                ("*", _) => Some(
                    "use '*.' to encrypt all the resources from core API group or *.* to encrypt \
                     all resources",
                ),
                ("apiserveripinfo" | "serviceipallocations" | "servicenodeportallocations", _) => {
                    Some("resources which do not have REST API/s cannot be encrypted")
                }
                (_, scope) if scope.group() == "events.k8s.io" => Some(
                    "'*.events.k8s.io' objects are stored using the 'events' API group in etcd. \
                     Use 'events' instead in the config file",
                ),
                (_, scope) if scope.group() == "extensions" => {
                    Some("'extensions' group has been removed and cannot be used for encryption")
                }
                (_, Scope::Resource { group, .. }) if group == "*" => {
                    Some("encrypting the same resource across groups is not supported")
                }
                _ => None,
            };
            if let Some(problem) = problem {
                self.invalid(&format!("{path}[{j}]"), name, problem);
            }
        }
        for scope in &scopes {
            let group = Scope::Group(scope.group().to_owned());
            let wider = [group, Scope::All];
            if let Some(mask) = wider.iter().find(|wide| self.earlier.contains(*wide)) {
                let (scope, mask) = (scope.to_string(), mask.to_string());
                self.problems.push(format!(
                    "resource {scope:?} is masked by earlier rule {mask:?}"
                ));
            }
        }
        self.earlier.extend(scopes.iter().cloned());
        scopes
    }

    fn provider(&mut self, provider: ProviderConfiguration, path: &str) -> Option<Provider> {
        let ProviderConfiguration {
            aesgcm,
            aescbc,
            secretbox,
            identity,
            kms,
        } = provider;
        let given = [
            aesgcm.is_some(),
            aescbc.is_some(),
            secretbox.is_some(),
            identity.is_some(),
            kms.is_some(),
        ];
        match given.into_iter().filter(|given| *given).count() {
            1 => {}
            0 => {
                self.problems.push(format!(
                    "{path}: Invalid value: provider does not contain any of the expected \
                     providers: KMS, AESGCM, AESCBC, Secretbox, Identity"
                ));
                return None;
            }
            _ => {
                self.problems.push(format!(
                    "{path}: Invalid value: more than one provider specified in a single element, \
                     should split into different list elements"
                ));
                return None;
            }
        }
        if let Some(kms) = kms {
            return self.kms(kms, &format!("{path}.kms")).map(Provider::Plugin);
        }
        let local = [
            ("aesgcm", aesgcm, AES_KEY_SIZES),
            ("aescbc", aescbc, AES_KEY_SIZES),
            ("secretbox", secretbox, SECRETBOX_KEY_SIZES),
        ];
        for (kind, keys, sizes) in local {
            if let Some(keys) = keys {
                let keys = self.keys(keys, &format!("{path}.{kind}.keys"), sizes);
                return Some(Provider::Local { kind, keys });
            }
        }
        Some(Provider::Identity)
    }

    fn keys(&mut self, keys: Keys, path: &str, sizes: &[usize]) -> Vec<LocalKey> {
        if keys.keys.is_empty() {
            self.required(path, "at least one keys is required");
        }
        let mut checked = Vec::with_capacity(keys.keys.len());
        for (i, key) in keys.keys.into_iter().enumerate() {
            if key.name.is_empty() {
                let path = format!("{path}[{i}].name");
                self.required(&path, "name is a mandatory field for a key");
            }
            let path = format!("{path}[{i}].secret");
            if key.secret.0.is_empty() {
                self.required(&path, "secret is a mandatory field for a key");
                continue;
            }
            match STANDARD.decode(&key.secret.0) {
                Ok(secret) if sizes.contains(&secret.len()) => checked.push(LocalKey {
                    name: key.name,
                    secret,
                }),
                Ok(secret) => {
                    let len = secret.len();
                    let sizes: Vec<String> = sizes.iter().map(ToString::to_string).collect();
                    let sizes = sizes.join(" ");
                    let detail = format!(
                        "secret is not of the expected length, got {len}, expected one of [{sizes}]"
                    );
                    self.invalid(&path, "REDACTED", &detail);
                }
                Err(_) => self.invalid(&path, "REDACTED", "secrets must be base64 encoded"),
            }
        }
        checked
    }

    fn kms(&mut self, kms: Kms, path: &str) -> Option<PluginSettings> {
        let before = self.problems.len();
        match &*kms.api_version {
            "v2" => {}
            "" | "v1" => self.problems.push(format!(
                "{path}.apiVersion: KMSv1 is deprecated and will only receive security updates \
                 going forward. Use KMSv2 instead"
            )),
            other => self.invalid(
                &format!("{path}.apiVersion"),
                other,
                "unsupported apiVersion apiVersion for KMS provider, only v1 and v2 are supported",
            ),
        }
        let name = format!("{path}.name");
        if kms.name.is_empty() {
            self.required(&name, "name is a mandatory field for a provider");
        } else if kms.name.contains(':') {
            let detail = format!(
                "invalid KMS provider name {}, must not contain ':'",
                kms.name
            );
            self.invalid(&name, &kms.name, &detail);
        } else if !self.plugins.insert(kms.name.clone()) {
            let detail = format!(
                "duplicate KMS provider name {}, names must be unique",
                kms.name
            );
            self.invalid(&name, &kms.name, &detail);
        }
        if let Some(size) = kms.cachesize {
            let path = format!("{path}.cachesize");
            self.invalid(&path, &size.to_string(), "cachesize is not supported in v2");
        }
        let timeout = match &kms.timeout {
            None => Some(KMS_TIMEOUT),
            Some(text) => text
                .parse::<v8s_api::time::Duration>()
                .ok()
                .and_then(v8s_api::time::Duration::to_std)
                .filter(|timeout| !timeout.is_zero()),
        };
        if timeout.is_none() {
            let given = kms.timeout.as_deref().unwrap_or_default();
            let path = format!("{path}.timeout");
            self.invalid(&path, given, "timeout should be a positive value");
        }
        let endpoint = format!("{path}.endpoint");
        let socket = kms.endpoint.strip_prefix("unix://");
        if kms.endpoint.is_empty() {
            self.required(&endpoint, "endpoint is a mandatory field for a kms");
        } else if let Some(socket) = socket {
            if socket.starts_with("/@") || socket.starts_with('@') {
                let detail = "an abstract socket has no owner and no mode, so anybody on the \
                              machine could stand in for the plugin; give the path of a socket";
                self.invalid(&endpoint, &kms.endpoint, detail);
            } else if !socket.starts_with('/')
                || socket.len() > MAX_SOCKET
                || socket.contains(['?', '#', '%'])
            {
                let detail = "expected unix:// and the absolute, plain path of a socket";
                self.invalid(&endpoint, &kms.endpoint, detail);
            }
        } else {
            let scheme = kms.endpoint.split("://").next().unwrap_or_default();
            let detail =
                format!("unsupported scheme {scheme:?} for KMS provider, only unix is supported");
            self.invalid(&endpoint, &kms.endpoint, &detail);
        }
        if self.problems.len() > before {
            return None;
        }
        Some(PluginSettings {
            socket: socket?.to_owned(),
            timeout: timeout?,
            name: kms.name,
        })
    }
}

/// Whether `name` is a domain of at least two labels.
pub(super) fn is_fully_qualified(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.contains('.')
        && name_is_dns_subdomain(name, false).is_empty()
        && name.split('.').all(|label| label.len() <= 63)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> String {
        match parse(text.as_bytes()) {
            Ok(_) => panic!("taken: {text}"),
            Err(error) => error.to_string(),
        }
    }

    fn with(entries: &str) -> String {
        format!("apiVersion: {API_VERSION}\nkind: {KIND}\nresources:\n{entries}")
    }

    fn resources(names: &str) -> String {
        with(&format!(
            "- resources: [{names}]\n  providers:\n  - identity: {{}}\n"
        ))
    }

    fn provider(provider: &str) -> String {
        with(&format!(
            "- resources: [secrets]\n  providers:\n  - {provider}\n"
        ))
    }

    #[test]
    fn a_whole_configuration() {
        let text = with(
            "- resources: [secrets, widgets.example.com]
  providers:
  - kms: {apiVersion: v2, name: vault, endpoint: 'unix:///run/kms.sock', timeout: 1500ms}
  - aescbc: {keys: [{name: a, secret: AAAAAAAAAAAAAAAAAAAAAA==}]}
  - identity: {}
- resources: ['*.apps', '*.']
  providers:
  - identity: {}
- resources: ['*.*']
  providers:
  - secretbox: {keys: [{name: b, secret: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=}]}
",
        );
        let entries = parse(text.as_bytes()).unwrap();
        let scopes: Vec<Vec<String>> = entries
            .iter()
            .map(|entry| entry.scopes.iter().map(ToString::to_string).collect())
            .collect();
        assert_eq!(
            scopes,
            [
                vec!["secrets", "widgets.example.com"],
                vec!["*.apps", "*."],
                vec!["*.*"],
            ]
        );
        let [
            Provider::Plugin(plugin),
            Provider::Local { kind, keys },
            Provider::Identity,
        ] = &entries[0].providers[..]
        else {
            panic!("other providers");
        };
        assert_eq!(plugin.socket, "/run/kms.sock");
        assert_eq!(plugin.timeout, Duration::from_millis(1500));
        assert_eq!((*kind, &*keys[0].name), ("aescbc", "a"));
        assert_eq!(keys[0].secret, [0; 16]);
    }

    #[test]
    fn resources_are_named_as_upstream_wants_them() {
        for (names, problem) in [
            ("Secrets", "capital letters"),
            ("'*'", "use '*.'"),
            ("serviceipallocations", "do not have REST"),
            ("events.events.k8s.io", "Use 'events' instead"),
            ("'*.extensions'", "'extensions' group has been removed"),
            ("'secrets.*'", "across groups"),
            ("secrets, secrets", "multiple times"),
            ("secrets, '*.'", "overlapping"),
            ("pods.apps, '*.*'", "overlapping"),
        ] {
            let error = refused(&resources(names));
            assert!(error.contains(problem), "{names}: {error}");
        }
        assert!(parse(resources("secrets, '*.apps'").as_bytes()).is_ok());
        let entry =
            |names: &str| format!("- resources: [{names}]\n  providers:\n  - identity: {{}}\n");
        let masked = with(&format!("{}{}", entry("'*.'"), entry("secrets")));
        assert_eq!(
            refused(&masked),
            "resource \"secrets\" is masked by earlier rule \"*.\""
        );
        let repeated = with(&format!("{}{}", entry("secrets"), entry("secrets, '*.*'")));
        assert!(refused(&repeated).contains("overlapping"));
        let repeated = with(&format!("{}{}", entry("secrets"), entry("secrets")));
        assert_eq!(parse(repeated.as_bytes()).unwrap().len(), 2);
    }

    #[test]
    fn providers_are_checked() {
        for (given, problem) in [
            ("{}", "does not contain any"),
            (
                "identity: {}\n    aescbc: {keys: []}",
                "more than one provider",
            ),
            ("aescbc: {keys: []}", "at least one keys"),
            ("aescbc: {keys: [{secret: AAAA}]}", "keys[0].name: Required"),
            ("aesgcm: {keys: [{name: a}]}", "keys[0].secret: Required"),
            (
                "secretbox: {keys: [{name: a, secret: AAAA}]}",
                "got 3, expected one of [32]",
            ),
            (
                "kms: {name: a, endpoint: 'unix:///a'}",
                "KMSv1 is deprecated",
            ),
            (
                "kms: {apiVersion: v3, name: a, endpoint: 'unix:///a'}",
                "unsupported apiVersion",
            ),
            (
                "kms: {apiVersion: v2, name: 'a:b', endpoint: 'unix:///a'}",
                "must not contain ':'",
            ),
            ("kms: {apiVersion: v2, name: a}", "endpoint is a mandatory"),
            (
                "kms: {apiVersion: v2, name: a, endpoint: 'tcp://a'}",
                "unsupported scheme \"tcp\"",
            ),
            (
                "kms: {apiVersion: v2, name: a, endpoint: 'unix:///@a'}",
                "abstract",
            ),
            (
                "kms: {apiVersion: v2, name: a, endpoint: 'unix://a'}",
                "absolute",
            ),
            (
                "kms: {apiVersion: v2, name: a, endpoint: 'unix:///a', timeout: 0s}",
                "positive",
            ),
            (
                "kms: {apiVersion: v2, name: a, endpoint: 'unix:///a', cachesize: 1}",
                "cachesize",
            ),
            ("rot13: {}", "unknown field"),
        ] {
            let error = refused(&provider(given));
            assert!(error.contains(problem), "{given}: {error}");
        }
        let twice = "kms: &p {apiVersion: v2, name: a, endpoint: 'unix:///a'}\n  - kms: *p";
        assert!(refused(&provider(twice)).contains("duplicate KMS provider name"));
    }

    #[test]
    fn no_error_shows_a_secret() {
        for secret in ["hunter2!", "12345678", "{hunter2: 1}", "aHVudGVyMg=="] {
            let given = format!("aescbc: {{keys: [{{name: a, secret: {secret}}}]}}");
            let error = refused(&provider(&given));
            for shown in ["hunter2", "12345678", "aHVudGVyMg"] {
                assert!(!error.contains(shown), "{error}");
            }
        }
        for misplaced in ["aescbc: hunter2", "aescbc: {keys: hunter2}", "hunter2"] {
            let error = refused(&provider(misplaced));
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn other_files_are_refused() {
        for text in [
            "",
            "a: [",
            "kind: Pod",
            "apiVersion: v1\nkind: EncryptionConfig",
        ] {
            refused(text);
        }
        let twice = format!("{}kind: {KIND}\n", resources("secrets"));
        assert!(refused(&twice).contains("already set"));
        assert!(refused(&with("  []")).contains("at least one resources"));
    }

    #[test]
    fn a_domain_has_two_labels() {
        assert!(is_fully_qualified("kms.example.com") && is_fully_qualified("a.b."));
        for name in ["", "kms", "kms.", "Kms.example.com", "a..b"] {
            assert!(!is_fully_qualified(name), "{name}");
        }
    }
}
