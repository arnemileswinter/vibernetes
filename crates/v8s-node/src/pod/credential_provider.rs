//! Image credential providers: programs the node's operator installs that hand out
//! registry credentials for the images they are configured for. The agent runs one when
//! an image matches, speaking `credentialprovider.kubelet.k8s.io` on its standard input
//! and output, and keeps the answer for as long as the provider allows.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::ResourceScope;

use super::pulled_images::Source;
use super::runtime_pod::{name, namespace, uid};
use crate::api::SERVICE_ACCOUNTS;
use crate::cri::v1;

const CONFIG_KIND: &str = "CredentialProviderConfig";
const CONFIG_API_VERSIONS: [&str; 3] = [
    "kubelet.config.k8s.io/v1",
    "kubelet.config.k8s.io/v1beta1",
    "kubelet.config.k8s.io/v1alpha1",
];
const API_GROUP: &str = "credentialprovider.kubelet.k8s.io";
const API_V1: &str = "credentialprovider.kubelet.k8s.io/v1";
/// Time a provider has to answer; it is killed after that.
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);
/// Answers kept; beyond that the oldest to expire make room.
const CACHE_ENTRIES: usize = 1024;
/// How much of a provider's complaint is passed on.
const STDERR_MAX: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error("reading {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}: {reason}", path.display())]
    Invalid { path: PathBuf, reason: String },
    #[error("credential provider {name:?} is configured more than once")]
    Duplicate { name: String },
    #[error("credential provider {name:?} has no program {}", path.display())]
    NoProgram { name: String, path: PathBuf },
}

/// What the credentials a token-based provider returns are good for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenCache {
    /// Every pod of the service account.
    ServiceAccount,
    /// The one token they were returned for.
    Token,
}

/// A provider that works with a token of the pod's service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenAttributes {
    pub audience: String,
    pub cache: TokenCache,
    /// Pods without a service account are not for this provider.
    pub require_service_account: bool,
    /// Annotations of the service account the provider is told; without the required
    /// ones it is not run.
    pub required_annotations: Vec<String>,
    pub optional_annotations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Provider {
    /// Also the name of its program in the providers' directory.
    pub name: String,
    pub match_images: Vec<String>,
    pub default_cache: Duration,
    pub api_version: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub token: Option<TokenAttributes>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEnv {
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawToken {
    #[serde(default)]
    service_account_token_audience: String,
    #[serde(default)]
    cache_type: String,
    require_service_account: Option<bool>,
    #[serde(default)]
    required_service_account_annotation_keys: Vec<String>,
    #[serde(default)]
    optional_service_account_annotation_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProvider {
    #[serde(default)]
    name: String,
    #[serde(default)]
    match_images: Vec<String>,
    default_cache_duration: Option<String>,
    #[serde(default)]
    api_version: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: Vec<RawEnv>,
    token_attributes: Option<RawToken>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConfig {
    #[serde(default)]
    api_version: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    providers: Vec<RawProvider>,
}

/// A duration as Go writes it: `300ms`, `12h`, `1h30m`, `0`.
pub(crate) fn parse_duration(text: &str) -> Option<Duration> {
    if text == "0" {
        return Some(Duration::ZERO);
    }
    let mut total = 0.0_f64;
    let mut rest = text;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .filter(|end| *end > 0)?;
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += number * seconds;
        rest = &rest[unit..];
    }
    Duration::try_from_secs_f64(total).ok()
}

/// `host`, `port` and `path` of an image name or a pattern for image names.
fn split(image: &str) -> (&str, &str, &str) {
    let (authority, path) = image.split_once('/').unwrap_or((image, ""));
    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    (host, port, path)
}

/// Shell pattern matching as for file names: `*`, `?`, classes like `[a-z]` and
/// `[^0-9]`, and `\` before a character meant literally. A malformed pattern matches
/// nothing.
fn glob(pattern: &str, text: &str) -> bool {
    let (pattern, text): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), text.chars().collect());
    glob_from(&pattern, &text)
}

fn glob_from(pattern: &[char], text: &[char]) -> bool {
    let Some((&first, rest)) = pattern.split_first() else {
        return text.is_empty();
    };
    match (first, text.split_first()) {
        ('*', _) => (0..=text.len()).any(|skipped| glob_from(rest, &text[skipped..])),
        (_, None) => false,
        ('?', Some((_, tail))) => glob_from(rest, tail),
        ('[', Some((&c, tail))) => match class(rest, c) {
            Some((true, rest)) => glob_from(rest, tail),
            _ => false,
        },
        ('\\', Some((c, tail))) => match rest.split_first() {
            Some((literal, rest)) => literal == c && glob_from(rest, tail),
            None => false,
        },
        (literal, Some((&c, tail))) => literal == c && glob_from(rest, tail),
    }
}

/// Whether `c` is in the class whose text follows its `[`, and what follows its `]`;
/// `None` for a class that is not well formed.
fn class(mut pattern: &[char], c: char) -> Option<(bool, &[char])> {
    let negated = pattern.first() == Some(&'^');
    if negated {
        pattern = &pattern[1..];
    }
    let mut matched = false;
    let mut ranges = 0;
    loop {
        if ranges > 0 && pattern.first() == Some(&']') {
            return Some((matched != negated, &pattern[1..]));
        }
        let (low, rest) = class_member(pattern)?;
        let (high, rest) = match rest.split_first() {
            Some((&'-', rest)) => class_member(rest)?,
            _ => (low, rest),
        };
        matched |= low <= c && c <= high;
        ranges += 1;
        pattern = rest;
    }
}

fn class_member(pattern: &[char]) -> Option<(char, &[char])> {
    match pattern.split_first()? {
        (&('-' | ']'), _) => None,
        (&'\\', rest) => rest.split_first().map(|(c, rest)| (*c, rest)),
        (c, rest) => Some((*c, rest)),
    }
}

/// Whether the pattern, a registry host with globs per label, optionally with a port
/// and a path, covers the image: same port, as many labels and each matching, and the
/// pattern's path a prefix of the image's.
pub(crate) fn matches(pattern: &str, image: &str) -> bool {
    let (pattern_host, pattern_port, pattern_path) = split(pattern);
    let (host, port, path) = split(image);
    let (pattern_labels, labels): (Vec<&str>, Vec<&str>) =
        (pattern_host.split('.').collect(), host.split('.').collect());
    pattern_port == port
        && pattern_labels.len() == labels.len()
        && path.starts_with(pattern_path)
        && pattern_labels
            .iter()
            .zip(&labels)
            .all(|(pattern, label)| glob(pattern, label))
}

fn provider(raw: RawProvider) -> Result<Provider, String> {
    let name = raw.name;
    if name.is_empty() {
        return Err("providers.name: Required value".to_owned());
    }
    if name.contains(['/', '\\', ' ']) || name == "." || name == ".." {
        return Err(format!(
            "providers.name: Invalid value: {name:?}: must be the name of a program"
        ));
    }
    if raw.match_images.is_empty() {
        return Err(format!("provider {name:?}: matchImages: Required value"));
    }
    for pattern in &raw.match_images {
        let (host, _, _) = split(pattern);
        if host.is_empty() || pattern.contains("://") || pattern.contains(char::is_whitespace) {
            return Err(format!(
                "provider {name:?}: matchImages: Invalid value: {pattern:?}"
            ));
        }
    }
    let default_cache = raw
        .default_cache_duration
        .as_deref()
        .ok_or_else(|| format!("provider {name:?}: defaultCacheDuration: Required value"))
        .and_then(|text| {
            parse_duration(text).ok_or_else(|| {
                format!("provider {name:?}: defaultCacheDuration: Invalid value: {text:?}")
            })
        })?;
    let version = raw.api_version.strip_prefix(API_GROUP).unwrap_or_default();
    if !["/v1", "/v1beta1", "/v1alpha1"].contains(&version) {
        return Err(format!(
            "provider {name:?}: apiVersion: Unsupported value: {:?}",
            raw.api_version
        ));
    }
    let token = match raw.token_attributes {
        None => None,
        Some(token) => {
            if raw.api_version != API_V1 {
                return Err(format!(
                    "provider {name:?}: tokenAttributes: Forbidden: needs apiVersion {API_V1}"
                ));
            }
            if token.service_account_token_audience.is_empty() {
                return Err(format!(
                    "provider {name:?}: tokenAttributes.serviceAccountTokenAudience: Required value"
                ));
            }
            let cache = match token.cache_type.as_str() {
                "ServiceAccount" => TokenCache::ServiceAccount,
                "Token" => TokenCache::Token,
                other => {
                    return Err(format!(
                        "provider {name:?}: tokenAttributes.cacheType: Unsupported value: {other:?}"
                    ));
                }
            };
            let Some(require_service_account) = token.require_service_account else {
                return Err(format!(
                    "provider {name:?}: tokenAttributes.requireServiceAccount: Required value"
                ));
            };
            let required = token.required_service_account_annotation_keys;
            let optional = token.optional_service_account_annotation_keys;
            if !required.is_empty() && !require_service_account {
                return Err(format!(
                    "provider {name:?}: tokenAttributes.requireServiceAccount: Invalid value: \
                     false: required annotation keys need a service account"
                ));
            }
            let mut keys: Vec<&String> = required.iter().chain(&optional).collect();
            keys.sort();
            if keys.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(format!(
                    "provider {name:?}: tokenAttributes: annotation keys must be unique"
                ));
            }
            Some(TokenAttributes {
                audience: token.service_account_token_audience,
                cache,
                require_service_account,
                required_annotations: required,
                optional_annotations: optional,
            })
        }
    };
    Ok(Provider {
        name,
        match_images: raw.match_images,
        default_cache,
        api_version: raw.api_version,
        args: raw.args,
        env: raw.env.into_iter().map(|e| (e.name, e.value)).collect(),
        token,
    })
}

/// The providers of one configuration document, YAML or JSON.
pub(crate) fn parse(text: &[u8]) -> Result<Vec<Provider>, String> {
    let value = v8s_api::patch::yaml::to_value(text).map_err(|error| error.to_string())?;
    let raw: RawConfig = serde_json::from_value(value).map_err(|error| error.to_string())?;
    if raw.kind != CONFIG_KIND || !CONFIG_API_VERSIONS.contains(&raw.api_version.as_str()) {
        return Err(format!(
            "not a {CONFIG_KIND} of {}: {} {}",
            CONFIG_API_VERSIONS[0], raw.api_version, raw.kind
        ));
    }
    raw.providers.into_iter().map(provider).collect()
}

/// The providers configured at `path`, a file or a directory of files read in the order
/// of their names, each with its program in `bin_dir`.
pub(crate) fn load(path: &Path, bin_dir: &Path) -> Result<Vec<Provider>, ConfigError> {
    let read_error = |path: &Path| {
        let path = path.to_owned();
        move |source| ConfigError::Read { path, source }
    };
    let mut files: Vec<PathBuf> = if std::fs::metadata(path).map_err(read_error(path))?.is_dir() {
        std::fs::read_dir(path)
            .map_err(read_error(path))?
            .flatten()
            .map(|entry| entry.path())
            .filter(|file| {
                let hidden = file
                    .file_name()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
                !hidden && file.is_file()
            })
            .collect()
    } else {
        vec![path.to_owned()]
    };
    files.sort();
    let mut providers: Vec<Provider> = Vec::new();
    for file in files {
        let text = std::fs::read(&file).map_err(read_error(&file))?;
        let parsed = parse(&text).map_err(|reason| ConfigError::Invalid {
            path: file.clone(),
            reason,
        })?;
        for provider in parsed {
            if providers.iter().any(|known| known.name == provider.name) {
                return Err(ConfigError::Duplicate {
                    name: provider.name,
                });
            }
            let program = bin_dir.join(&provider.name);
            if !program.is_file() {
                return Err(ConfigError::NoProgram {
                    name: provider.name,
                    path: program,
                });
            }
            providers.push(provider);
        }
    }
    Ok(providers)
}

impl crate::Config {
    /// Checks the configuration of the image credential providers, so that a node
    /// does not start with one it cannot use.
    ///
    /// # Errors
    /// What is wrong with the configuration or a provider's program.
    pub fn check_image_credential_providers(&self) -> Result<(), String> {
        let Some(path) = &self.image_credential_provider_config else {
            return Ok(());
        };
        let Some(bin_dir) = &self.image_credential_provider_bin_dir else {
            return Err(
                "image credential providers need the directory of their programs".to_owned(),
            );
        };
        load(path, bin_dir)
            .map(|_| ())
            .map_err(|error| error.to_string())
    }
}

#[derive(Deserialize)]
struct ResponseAuth {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    #[serde(default)]
    api_version: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    cache_key_type: String,
    cache_duration: Option<String>,
    #[serde(default)]
    auth: BTreeMap<String, ResponseAuth>,
}

/// Credentials for the images a pattern covers, and whose they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Credential {
    pub pattern: String,
    pub auth: v1::AuthConfig,
    pub source: Source,
}

type Answer = Arc<Vec<(String, v1::AuthConfig)>>;

/// The service account side of a call to a token-based provider.
struct Account {
    token: String,
    annotations: BTreeMap<String, String>,
    /// What tells the answers for this account, or this token, from others.
    cache_key: String,
    source: Source,
}

pub(crate) struct Providers {
    providers: Vec<Provider>,
    bin_dir: PathBuf,
    client: Arc<dyn Client>,
    digest: fn(&[u8]) -> [u8; 32],
    cache: Mutex<HashMap<String, (Instant, Answer)>>,
    /// One call at a time: those that wait find the answer of the one before them.
    calling: tokio::sync::Mutex<()>,
}

impl Providers {
    pub(crate) fn new(
        providers: Vec<Provider>,
        bin_dir: PathBuf,
        client: Arc<dyn Client>,
        digest: fn(&[u8]) -> [u8; 32],
    ) -> Self {
        Self {
            providers,
            bin_dir,
            client,
            digest,
            cache: Mutex::new(HashMap::new()),
            calling: tokio::sync::Mutex::new(()),
        }
    }

    fn cached(&self, keys: &[String]) -> Option<Answer> {
        let now = Instant::now();
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        keys.iter()
            .filter_map(|key| cache.get(key))
            .find(|(expires, _)| *expires > now)
            .map(|(_, answer)| answer.clone())
    }

    fn keep(&self, key: String, lifetime: Duration, answer: Answer) {
        let now = Instant::now();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|_, (expires, _)| *expires > now);
        if cache.len() >= CACHE_ENTRIES
            && let Some(soonest) = cache
                .iter()
                .min_by_key(|(_, (expires, _))| *expires)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&soonest);
        }
        cache.insert(key, (now + lifetime, answer));
    }

    /// The service account a token-based provider is called for. `Ok(None)` when the
    /// pod has none and the provider does not insist; an error when it is not to be
    /// called for this pod.
    async fn account(&self, token: &TokenAttributes, pod: &Pod) -> Result<Option<Account>, String> {
        let account = pod
            .spec
            .as_ref()
            .and_then(|spec| spec.service_account_name.as_deref())
            .unwrap_or_default();
        if account.is_empty() {
            return if token.require_service_account {
                Err("the pod has no service account".to_owned())
            } else {
                Ok(None)
            };
        }
        let target = ResourceScope::namespaced(SERVICE_ACCOUNTS, namespace(pod)).object(account);
        let object = self
            .client
            .get(&target)
            .await
            .map_err(|status| format!("reading service account {account:?}: {status}"))?;
        let stored: Value = serde_json::from_slice(&object.bytes)
            .map_err(|error| format!("decoding service account {account:?}: {error}"))?;
        let annotation = |key: &String| {
            stored["metadata"]["annotations"][key.as_str()]
                .as_str()
                .map(|value| (key.clone(), value.to_owned()))
        };
        let mut annotations = BTreeMap::new();
        for key in &token.required_annotations {
            let (key, value) = annotation(key).ok_or_else(|| {
                format!("service account {account:?} lacks the annotation {key:?}")
            })?;
            annotations.insert(key, value);
        }
        annotations.extend(token.optional_annotations.iter().filter_map(annotation));
        let request = json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenRequest",
            "spec": {
                "audiences": [token.audience],
                "boundObjectRef": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": name(pod),
                    "uid": uid(pod),
                },
            },
        });
        let answer = self
            .client
            .create_subresource(
                &target.clone().subresource("token"),
                Bytes::from(request.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map_err(|status| format!("requesting a token of {account:?}: {status}"))?;
        let answer: Value = serde_json::from_slice(&answer)
            .map_err(|error| format!("decoding the token of {account:?}: {error}"))?;
        let value = answer["status"]["token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("the token request of {account:?} returned no token"))?
            .to_owned();
        let account_uid = object.meta.uid.to_string();
        let cache_key = match token.cache {
            TokenCache::ServiceAccount => {
                format!("{}/{account}/{account_uid}/{annotations:?}", namespace(pod))
            }
            TokenCache::Token => (self.digest)(value.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        Ok(Some(Account {
            token: value,
            annotations,
            cache_key,
            source: Source::ServiceAccount {
                namespace: namespace(pod).to_owned(),
                name: account.to_owned(),
                uid: account_uid,
            },
        }))
    }

    /// Runs the provider's program for `image`.
    async fn call(
        &self,
        provider: &Provider,
        image: &str,
        account: Option<&Account>,
    ) -> Result<Response, String> {
        let mut request = json!({
            "apiVersion": provider.api_version,
            "kind": "CredentialProviderRequest",
            "image": image,
        });
        if let Some(account) = account {
            request["serviceAccountToken"] = json!(account.token);
            if !account.annotations.is_empty() {
                request["serviceAccountAnnotations"] = json!(account.annotations);
            }
        }
        let mut command = tokio::process::Command::new(self.bin_dir.join(&provider.name));
        crate::passed::hide_from(command.as_std_mut());
        let mut child = command
            .args(&provider.args)
            .envs(provider.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("starting: {error}"))?;
        let finished = async {
            if let Some(mut stdin) = child.stdin.take() {
                // A program that does not read its input is judged by what it answers.
                let _ = stdin.write_all(request.to_string().as_bytes()).await;
            }
            child.wait_with_output().await
        };
        // Dropping the child at the deadline kills it.
        let output = tokio::time::timeout(EXEC_TIMEOUT, finished)
            .await
            .map_err(|_| format!("no answer within {EXEC_TIMEOUT:?}"))?
            .map_err(|error| format!("running: {error}"))?;
        if !output.status.success() {
            let complaint = String::from_utf8_lossy(&output.stderr);
            let complaint: String = complaint.trim().chars().take(STDERR_MAX).collect();
            return Err(format!("{}: {complaint}", output.status));
        }
        let response: Response = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("undecodable answer: {error}"))?;
        if response.kind != "CredentialProviderResponse" {
            return Err(format!("answered with a {:?}", response.kind));
        }
        if response.api_version != provider.api_version {
            return Err(format!(
                "answered in {:?}, asked in {:?}",
                response.api_version, provider.api_version
            ));
        }
        Ok(response)
    }

    /// What one provider knows for `image`, from its last answer if that still holds.
    async fn provide(
        &self,
        provider: &Provider,
        image: &str,
        account: Option<&Account>,
    ) -> Result<Answer, String> {
        let scope = account.map_or("", |account| account.cache_key.as_str());
        let key = |kind: &str| format!("{}\n{scope}\n{kind}", provider.name);
        let (host, port, _) = split(image);
        let registry = if port.is_empty() {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let keys = [
            key(&format!("image {image}")),
            key(&format!("registry {registry}")),
            key("global"),
        ];
        if let Some(answer) = self.cached(&keys) {
            return Ok(answer);
        }
        let _calling = self.calling.lock().await;
        if let Some(answer) = self.cached(&keys) {
            return Ok(answer);
        }
        let response = self.call(provider, image, account).await?;
        let [by_image, by_registry, global] = keys;
        let cache_key = match response.cache_key_type.as_str() {
            "Image" => by_image,
            "Registry" => by_registry,
            "Global" => global,
            other => return Err(format!("unknown cacheKeyType {other:?}")),
        };
        let lifetime = match response.cache_duration.as_deref() {
            Some(text) => {
                parse_duration(text).ok_or_else(|| format!("invalid cacheDuration {text:?}"))?
            }
            None => provider.default_cache,
        };
        let answer: Answer = Arc::new(
            response
                .auth
                .into_iter()
                .map(|(pattern, auth)| {
                    let auth = v1::AuthConfig {
                        username: auth.username,
                        password: auth.password,
                        ..v1::AuthConfig::default()
                    };
                    (pattern, auth)
                })
                .collect(),
        );
        if !lifetime.is_zero() {
            self.keep(cache_key, lifetime, answer.clone());
        }
        Ok(answer)
    }

    /// The credentials the configured providers have for `image`, a name with its
    /// registry and without tag or digest, pulled for `pod`. Providers earlier in the
    /// configuration come first. One that fails is left out, with a warning.
    pub(crate) async fn credentials(&self, image: &str, pod: &Pod) -> Vec<Credential> {
        let mut found = Vec::new();
        for provider in &self.providers {
            if !provider.match_images.iter().any(|p| matches(p, image)) {
                continue;
            }
            let account = match &provider.token {
                None => None,
                Some(token) => match self.account(token, pod).await {
                    Ok(account) => account,
                    Err(reason) => {
                        tracing::debug!(
                            provider = %provider.name,
                            image,
                            %reason,
                            "credential provider not asked"
                        );
                        continue;
                    }
                },
            };
            let answer = match self.provide(provider, image, account.as_ref()).await {
                Ok(answer) => answer,
                Err(reason) => {
                    tracing::warn!(
                        provider = %provider.name,
                        image,
                        %reason,
                        "credential provider failed"
                    );
                    continue;
                }
            };
            let source = account.map_or(Source::Node, |account| account.source);
            found.extend(answer.iter().map(|(pattern, auth)| Credential {
                pattern: pattern.clone(),
                auth: auth.clone(),
                source: source.clone(),
            }));
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use v8s_api::client::fake::FakeClient;

    use super::*;

    const CONFIG: &str = r#"
apiVersion: kubelet.config.k8s.io/v1
kind: CredentialProviderConfig
providers:
- name: first
  matchImages: ["*.registry.test", "registry.test:5000/team"]
  defaultCacheDuration: 10m
  apiVersion: credentialprovider.kubelet.k8s.io/v1
  args: [--flag]
  env: [{name: REGION, value: north}]
- name: second
  matchImages: [registry.test]
  defaultCacheDuration: "0"
  apiVersion: credentialprovider.kubelet.k8s.io/v1beta1
"#;

    #[test]
    fn globs_match_as_file_name_patterns_do() {
        assert!(glob("*", ""));
        assert!(glob("a*c", "abbc"));
        assert!(!glob("a?c", "ac"));
        assert!(glob("reg-[0-9][a-c]", "reg-7b"));
        assert!(!glob("reg-[^0-9]", "reg-7"));
        assert!(glob("reg-[^0-9]", "reg-x"));
        assert!(glob("a\\*", "a*") && !glob("a\\*", "ab"));
        assert!(glob("[a\\-z]", "-"));
        for malformed in ["[", "[a", "[a-", "[-a]", "a\\"] {
            assert!(!glob(malformed, "a"), "{malformed}");
        }
        assert!(matches(
            "*.registry-[0-9].io:5000/team",
            "eu.registry-1.io:5000/team/app:1"
        ));
        assert!(!matches(
            "*.registry-[0-9].io:5000/team",
            "eu.registry-x.io:5000/team/app:1"
        ));
    }

    #[test]
    fn durations_as_go_writes_them() {
        let cases = [
            ("0", Some(0)),
            ("0s", Some(0)),
            ("300ms", Some(300)),
            ("1.5s", Some(1500)),
            ("10m", Some(600_000)),
            ("1h30m", Some(5_400_000)),
            ("12h", Some(43_200_000)),
            ("", None),
            ("10", None),
            ("m", None),
            ("1d", None),
            ("-1s", None),
        ];
        for (text, millis) in cases {
            assert_eq!(
                parse_duration(text),
                millis.map(Duration::from_millis),
                "{text}"
            );
        }
    }

    #[test]
    fn images_match_by_labels_port_and_path() {
        let cases = [
            ("registry.test", "registry.test/app", true),
            ("registry.test", "registry.test:5000/app", false),
            ("registry.test:5000", "registry.test:5000/app", true),
            (
                "registry.test:5000/team",
                "registry.test:5000/team/app",
                true,
            ),
            (
                "registry.test:5000/team",
                "registry.test:5000/other/app",
                false,
            ),
            ("*.registry.test", "a.registry.test/app", true),
            ("*.registry.test", "a.b.registry.test/app", false),
            ("*.registry.test", "registry.test/app", false),
            ("app*.k8s.io", "app-1.k8s.io/x", true),
            ("k8s.*", "k8s.io/x", true),
            ("*.*.registry.io", "a.b.registry.io/x", true),
            ("gcr.io", "k8s.gcr.io/x", false),
        ];
        for (pattern, image, want) in cases {
            assert_eq!(matches(pattern, image), want, "{pattern} {image}");
        }
    }

    #[test]
    fn the_configuration_is_read_and_checked() {
        let providers = parse(CONFIG.as_bytes()).unwrap();
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].name, "first");
        assert_eq!(providers[0].default_cache, Duration::from_secs(600));
        assert_eq!(providers[0].args, ["--flag"]);
        assert_eq!(
            providers[0].env,
            [("REGION".to_owned(), "north".to_owned())]
        );
        assert_eq!(providers[1].default_cache, Duration::ZERO);

        let broken = |from: &str, to: &str| parse(CONFIG.replace(from, to).as_bytes()).unwrap_err();
        assert!(broken("name: first", "name: a/b").contains("providers.name"));
        assert!(broken("defaultCacheDuration: 10m", "").contains("defaultCacheDuration"));
        assert!(broken("kubelet.k8s.io/v1beta1", "kubelet.k8s.io/v2").contains("apiVersion"));
        assert!(broken("[registry.test]", "[]").contains("matchImages"));
        assert!(broken("[registry.test]", "['https://registry.test']").contains("matchImages"));
        assert!(broken("kind: CredentialProviderConfig", "kind: Other").contains("not a"));

        let token = "  tokenAttributes:\n    serviceAccountTokenAudience: registry\n    \
                     cacheType: ServiceAccount\n    requireServiceAccount: true\n    \
                     requiredServiceAccountAnnotationKeys: [example.com/role]\n";
        let with_token = CONFIG.replace("  args: [--flag]\n", token);
        let attributes = parse(with_token.as_bytes()).unwrap()[0]
            .token
            .clone()
            .unwrap();
        assert_eq!(attributes.audience, "registry");
        assert_eq!(attributes.cache, TokenCache::ServiceAccount);
        assert_eq!(attributes.required_annotations, ["example.com/role"]);
        let on_beta = format!("{CONFIG}{token}");
        assert!(
            parse(on_beta.as_bytes())
                .unwrap_err()
                .contains("tokenAttributes")
        );
        let optional = with_token.replace(
            "requireServiceAccount: true",
            "requireServiceAccount: false",
        );
        assert!(
            parse(optional.as_bytes())
                .unwrap_err()
                .contains("requireServiceAccount")
        );
    }

    fn digest(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in data.iter().enumerate() {
            out[index % 32] = out[index % 32].wrapping_mul(31).wrapping_add(*byte);
        }
        out
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("v8s-creds-{test}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("bin")).unwrap();
            Self(dir)
        }

        /// A provider that appends what it is asked to `<name>.calls` and answers with
        /// `response`.
        fn program(&self, name: &str, response: &str) {
            let path = self.0.join("bin").join(name);
            let calls = self.0.join(format!("{name}.calls"));
            let script = format!(
                "#!/bin/sh\ncat >> '{}'\necho \"$REGION $1\" >> '{}'\ncat <<'EOF'\n{response}\nEOF\n",
                calls.display(),
                calls.display()
            );
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn calls(&self, name: &str) -> String {
            std::fs::read_to_string(self.0.join(format!("{name}.calls"))).unwrap_or_default()
        }

        fn providers(&self, config: &str) -> Providers {
            let file = self.0.join("config.yaml");
            std::fs::write(&file, config).unwrap();
            let providers = load(&file, &self.0.join("bin")).unwrap();
            Providers::new(
                providers,
                self.0.join("bin"),
                Arc::new(FakeClient::new()),
                digest,
            )
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn response(version: &str, key: &str, duration: &str, auth: &str) -> String {
        format!(
            r#"{{"apiVersion": "credentialprovider.kubelet.k8s.io/{version}",
                "kind": "CredentialProviderResponse", "cacheKeyType": "{key}"{duration},
                "auth": {auth}}}"#
        )
    }

    #[tokio::test]
    async fn providers_are_run_for_their_images_and_their_answers_kept() {
        let scratch = Scratch::new("run");
        scratch.program(
            "first",
            &response(
                "v1",
                "Registry",
                "",
                r#"{"*.registry.test": {"username": "one", "password": "p1"}}"#,
            ),
        );
        scratch.program(
            "second",
            &response(
                "v1beta1",
                "Image",
                r#", "cacheDuration": "5m""#,
                r#"{"registry.test": {"username": "two", "password": "p2"}}"#,
            ),
        );
        let providers = scratch.providers(CONFIG);
        let pod = Pod::default();

        let found = providers.credentials("a.registry.test/app", &pod).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].pattern, "*.registry.test");
        assert_eq!(found[0].auth.username, "one");
        assert_eq!(found[0].auth.password, "p1");
        assert_eq!(found[0].source, Source::Node);
        let asked = scratch.calls("first");
        assert!(
            asked.contains(r#""image":"a.registry.test/app""#),
            "{asked}"
        );
        assert!(asked.contains(r#""kind":"CredentialProviderRequest""#));
        assert!(asked.contains("north --flag"), "{asked}");
        assert!(scratch.calls("second").is_empty());

        // Kept for the registry: another image of it does not run the program again.
        providers.credentials("a.registry.test/other", &pod).await;
        assert_eq!(scratch.calls("first"), asked);
        // Another registry does.
        providers.credentials("b.registry.test/app", &pod).await;
        assert_ne!(scratch.calls("first"), asked);

        // Kept by image: the next image runs the second program again.
        assert_eq!(
            providers.credentials("registry.test/app", &pod).await[0]
                .auth
                .username,
            "two"
        );
        let asked = scratch.calls("second");
        providers.credentials("registry.test/app", &pod).await;
        assert_eq!(scratch.calls("second"), asked);
        providers.credentials("registry.test/other", &pod).await;
        assert_ne!(scratch.calls("second"), asked);

        assert!(
            providers
                .credentials("elsewhere.test/app", &pod)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn providers_that_fail_are_left_out() {
        let scratch = Scratch::new("fail");
        scratch.program(
            "first",
            &response(
                "v1beta1",
                "Registry",
                "",
                r#"{"x": {"username": "u", "password": "p"}}"#,
            ),
        );
        scratch.program("second", "no json");
        let providers = scratch.providers(CONFIG);
        let pod = Pod::default();
        // The first answers in another version than it was asked in.
        assert!(
            providers
                .credentials("a.registry.test/app", &pod)
                .await
                .is_empty()
        );
        assert!(
            providers
                .credentials("registry.test/app", &pod)
                .await
                .is_empty()
        );

        std::fs::remove_file(scratch.0.join("bin/second")).unwrap();
        let file = scratch.0.join("config.yaml");
        let error = load(&file, &scratch.0.join("bin")).unwrap_err();
        assert!(matches!(error, ConfigError::NoProgram { name, .. } if name == "second"));
    }

    #[tokio::test]
    async fn a_duration_of_zero_keeps_nothing() {
        let scratch = Scratch::new("zero");
        scratch.program("first", &response("v1", "Global", "", "{}"));
        scratch.program(
            "second",
            &response(
                "v1beta1",
                "Global",
                "",
                r#"{"registry.test": {"username": "u", "password": "p"}}"#,
            ),
        );
        let providers = scratch.providers(CONFIG);
        let pod = Pod::default();
        providers.credentials("registry.test/app", &pod).await;
        let asked = scratch.calls("second");
        providers.credentials("registry.test/app", &pod).await;
        assert_ne!(scratch.calls("second"), asked);
    }

    #[tokio::test]
    async fn token_providers_need_the_pods_service_account() {
        let scratch = Scratch::new("token");
        scratch.program("first", &response("v1", "Registry", "", "{}"));
        scratch.program("second", &response("v1beta1", "Registry", "", "{}"));
        let token = "  tokenAttributes:\n    serviceAccountTokenAudience: registry\n    \
                     cacheType: ServiceAccount\n    requireServiceAccount: true\n";
        let providers = scratch.providers(&CONFIG.replace("  args: [--flag]\n", token));
        // A pod without a service account is not for this provider.
        let pod = Pod::default();
        assert!(
            providers
                .credentials("a.registry.test/app", &pod)
                .await
                .is_empty()
        );
        assert!(scratch.calls("first").is_empty());
    }
}
