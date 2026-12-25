//! Makes a container's image present on the node: pull policy, pull secrets and
//! credential providers, who may use an image that is already there, back-off.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine;
use k8s_openapi::api::core::v1::{Container, ObjectReference, Pod, Secret};
use serde::Deserialize;
use tokio::time::Instant;
use v8s_api::client::Client;
use v8s_api::ident::ResourceScope;

use super::backoff::Backoff;
use super::credential_provider::{self, Providers};
use super::pulled_images::{PulledImages, Source, Verdict};
use super::runtime_pod::{namespace, uid};
use crate::Config;
use crate::api::SECRETS;
use crate::cri::{Runtime, v1};
use crate::events::{EventRecorder, NORMAL, WARNING};

const BACKOFF_INITIAL: Duration = Duration::from_secs(10);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// Reasons of failed pulls kept; beyond it they are dropped.
const MAX_FAILURES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ImageError {
    #[error("Container image {0:?} is not present with pull policy of Never")]
    NeverPull(String),
    #[error("{0}")]
    Pull(String),
    #[error("{0}")]
    RegistryUnavailable(String),
    #[error("{0}")]
    SignatureInvalid(String),
    #[error("{0}")]
    BackOff(String),
    #[error("Failed to inspect image {image:?}: {cause}")]
    Inspect { image: String, cause: String },
    #[error("Failed to apply default image tag {0:?}: couldn't parse image name")]
    InvalidName(String),
}

/// What the runtime begins its message with when it knows why the pull failed.
const REGISTRY_UNAVAILABLE: &str = "RegistryUnavailable";
const SIGNATURE_INVALID: &str = "SignatureValidationFailed";

impl ImageError {
    /// What the runtime's `failure` to pull `image` says.
    fn of_pull(image: &str, failure: &str) -> Self {
        if let Some(rest) = failure.strip_prefix(REGISTRY_UNAVAILABLE) {
            return Self::RegistryUnavailable(format!(
                "image pull failed for {image} because the registry is unavailable{rest}"
            ));
        }
        if let Some(rest) = failure.strip_prefix(SIGNATURE_INVALID) {
            return Self::SignatureInvalid(format!(
                "image pull failed for {image} because the signature validation failed{rest}"
            ));
        }
        Self::Pull(failure.to_owned())
    }

    /// The reason shown in the container's waiting state.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::NeverPull(_) => "ErrImageNeverPull",
            Self::Pull(_) => "ErrImagePull",
            Self::RegistryUnavailable(_) => REGISTRY_UNAVAILABLE,
            Self::SignatureInvalid(_) => SIGNATURE_INVALID,
            Self::BackOff(_) => "ImagePullBackOff",
            Self::Inspect { .. } => "ImageInspectError",
            Self::InvalidName(_) => "InvalidImageName",
        }
    }
}

/// An image present on the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PresentImage {
    /// What the runtime calls it; containers are created from this.
    pub reference: String,
    pub uid: Option<i64>,
    pub username: String,
    pub size_bytes: u64,
}

/// Splits `registry/repository` off an image name, with the defaults of an unqualified name.
fn split_registry(name: &str) -> (&str, String) {
    match name.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first, rest.to_owned())
        }
        Some(_) => ("docker.io", name.to_owned()),
        None => ("docker.io", format!("library/{name}")),
    }
}

/// The image name with `:latest` when it carries neither tag nor digest. An untagged name
/// is also qualified with its registry.
pub(crate) fn with_default_tag(image: &str) -> Option<String> {
    if image.is_empty() || image.chars().any(char::is_whitespace) {
        return None;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    if image.contains('@') || last.contains(':') {
        return Some(image.to_owned());
    }
    let (registry, repository) = split_registry(image);
    Some(format!("{registry}/{repository}:latest"))
}

fn is_latest(image: &str) -> bool {
    !image.contains('@') && image.ends_with(":latest")
}

#[derive(Deserialize, Default)]
struct RegistryEntry {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    auth: String,
}

#[derive(Deserialize)]
struct DockerConfigJson {
    #[serde(default)]
    auths: BTreeMap<String, RegistryEntry>,
}

/// The image name with its registry and without tag or digest: what credentials are
/// looked up and remembered by.
fn repository_of(image: &str) -> String {
    let (registry, repository) = split_registry(image);
    let path = repository.split(['@', ':']).next().unwrap_or_default();
    format!("{registry}/{path}")
}

struct KeyringEntry {
    pattern: String,
    auth: v1::AuthConfig,
    source: Source,
    /// From a credential provider and not from a pull secret.
    provided: bool,
}

/// Credentials by registry pattern, as pull secrets hold and credential providers
/// return them.
#[derive(Default)]
struct Keyring {
    entries: Vec<KeyringEntry>,
}

impl Keyring {
    /// Adds the registry entries of the pull secret `secret`.
    fn add(&mut self, entries: BTreeMap<String, RegistryEntry>, secret: &Secret) {
        for (registry, entry) in entries {
            let (mut username, mut password) = (entry.username, entry.password);
            if !entry.auth.is_empty() {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(entry.auth.trim_end_matches('='))
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&entry.auth))
                    .or_else(|_| {
                        base64::engine::general_purpose::STANDARD_NO_PAD
                            .decode(entry.auth.trim_end_matches('='))
                    });
                if let Ok(decoded) = decoded
                    && let Some((user, pass)) = String::from_utf8_lossy(&decoded).split_once(':')
                {
                    username = user.to_owned();
                    password = pass.trim_end_matches('\0').to_owned();
                }
            }
            let pattern = registry
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned();
            let hashed = format!("{username}\0{password}");
            let credential_hash = v8s_crypto::digest::sha256(hashed.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let metadata = &secret.metadata;
            self.entries.push(KeyringEntry {
                pattern,
                auth: v1::AuthConfig {
                    username,
                    password,
                    ..v1::AuthConfig::default()
                },
                source: Source::Secret {
                    namespace: metadata.namespace.clone().unwrap_or_default(),
                    name: metadata.name.clone().unwrap_or_default(),
                    uid: metadata.uid.clone().unwrap_or_default(),
                    credential_hash,
                },
                provided: false,
            });
        }
    }

    fn add_secret(&mut self, secret: &Secret) {
        let Some(data) = &secret.data else { return };
        if let Some(raw) = data.get(".dockerconfigjson")
            && let Ok(config) = serde_json::from_slice::<DockerConfigJson>(&raw.0)
        {
            self.add(config.auths, secret);
        }
        if let Some(raw) = data.get(".dockercfg")
            && let Ok(auths) = serde_json::from_slice(&raw.0)
        {
            self.add(auths, secret);
        }
    }

    fn add_provided(&mut self, credentials: Vec<credential_provider::Credential>) {
        self.entries
            .extend(credentials.into_iter().map(|credential| KeyringEntry {
                pattern: credential.pattern,
                auth: credential.auth,
                source: credential.source,
                provided: true,
            }));
    }

    /// The credentials to try for `image` and whose they are: those of the pod's pull
    /// secrets before those of credential providers, the most specific first.
    fn lookup(&self, image: &str) -> Vec<(v1::AuthConfig, Source)> {
        let (registry, repository) = split_registry(image);
        let path = repository
            .split(['@', ':'])
            .next()
            .unwrap_or_default()
            .to_owned();
        let whole = format!("{registry}/{path}");
        let mut matches: Vec<&KeyringEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                if entry.provided {
                    credential_provider::matches(&entry.pattern, &whole)
                } else {
                    pattern_matches(&entry.pattern, registry, &path)
                }
            })
            .collect();
        matches.sort_by_key(|entry| (entry.provided, std::cmp::Reverse(entry.pattern.len())));
        matches
            .into_iter()
            .map(|entry| (entry.auth.clone(), entry.source.clone()))
            .collect()
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let (pattern_labels, host_labels): (Vec<_>, Vec<_>) =
        (pattern.split('.').collect(), host.split('.').collect());
    pattern_labels.len() == host_labels.len()
        && pattern_labels
            .iter()
            .zip(&host_labels)
            .all(|(p, h)| match p.split_once('*') {
                None => p == h,
                Some((before, after)) => {
                    h.len() >= before.len() + after.len()
                        && h.starts_with(before)
                        && h.ends_with(after)
                }
            })
}

fn pattern_matches(pattern: &str, registry: &str, repository: &str) -> bool {
    let (host, path) = match pattern.split_once('/') {
        Some((host, path)) => (host, path),
        None => (pattern, ""),
    };
    let docker_hub = ["docker.io", "index.docker.io", "registry-1.docker.io"];
    let host_ok = if docker_hub.contains(&registry) {
        docker_hub.contains(&host)
    } else {
        host_matches(host, registry)
    };
    if !host_ok {
        return false;
    }
    // The legacy hub key ends in its API version, which is not a repository.
    if path.is_empty() || (docker_hub.contains(&host) && (path == "v1" || path == "v2")) {
        return true;
    }
    repository == path
        || repository
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) struct ImageManager<R> {
    runtime: Arc<R>,
    client: Arc<dyn Client>,
    events: EventRecorder,
    backoff: Backoff,
    /// How many pulls run at a time; one keeps memory and I/O bounded on small nodes.
    pulls: tokio::sync::Semaphore,
    providers: Option<Providers>,
    /// Why the last pull failed, by the key of its back-off.
    failures: Mutex<HashMap<String, String>>,
    /// With whose credentials images were pulled.
    pulled: Arc<PulledImages>,
}

impl<R: Runtime> ImageManager<R> {
    /// The records of pulls, for who removes images to drop theirs.
    pub(crate) fn pull_records(&self) -> Arc<PulledImages> {
        self.pulled.clone()
    }

    /// With the node's configuration: how many pulls run at a time, the credential
    /// providers, and where pulls are remembered.
    pub(crate) fn new(
        runtime: Arc<R>,
        client: Arc<dyn Client>,
        events: EventRecorder,
        config: &Config,
    ) -> Self {
        let pulls = if config.serialize_image_pulls {
            1
        } else {
            config
                .max_parallel_image_pulls
                .and_then(|most| usize::try_from(most.max(1)).ok())
                .map_or(tokio::sync::Semaphore::MAX_PERMITS, |most| {
                    most.min(tokio::sync::Semaphore::MAX_PERMITS)
                })
        };
        let providers = config
            .image_credential_provider_config
            .as_ref()
            .and_then(|path| {
                let bin_dir = config
                    .image_credential_provider_bin_dir
                    .clone()
                    .unwrap_or_default();
                match credential_provider::load(path, &bin_dir) {
                    Ok(providers) => Some(Providers::new(
                        providers,
                        bin_dir,
                        client.clone(),
                        v8s_crypto::digest::sha256,
                    )),
                    Err(error) => {
                        tracing::error!(%error, "no image credential providers");
                        None
                    }
                }
            });
        Self {
            runtime,
            client,
            events,
            backoff: Backoff::new(BACKOFF_INITIAL, BACKOFF_MAX),
            pulls: tokio::sync::Semaphore::new(pulls),
            failures: Mutex::new(HashMap::new()),
            providers,
            pulled: Arc::new(PulledImages::new(
                config.root_dir.join("image_manager"),
                v8s_crypto::digest::sha256,
            )),
        }
    }

    fn failures(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the pod may use the image that is on the node as `present`.
    async fn may_use(
        &self,
        pod: &Pod,
        object: &ObjectReference,
        image: &str,
        present: &PresentImage,
    ) -> bool {
        let pulled = &self.pulled;
        let repository = repository_of(image);
        match pulled.verdict(image, &present.reference, &repository) {
            Verdict::Open => true,
            Verdict::Pull => false,
            Verdict::Credentials => {
                let offered: Vec<Source> = self
                    .keyring(pod, object, image)
                    .await
                    .lookup(image)
                    .into_iter()
                    .map(|(_, source)| source)
                    .collect();
                pulled.admits(&present.reference, &repository, &offered)
            }
        }
    }

    async fn keyring(&self, pod: &Pod, object: &ObjectReference, image: &str) -> Keyring {
        let mut keyring = Keyring::default();
        let secrets = pod
            .spec
            .iter()
            .flat_map(|s| s.image_pull_secrets.iter().flatten());
        for reference in secrets {
            let target =
                ResourceScope::namespaced(SECRETS, namespace(pod)).object(reference.name.as_str());
            match self.client.get(&target).await.map(|o| o.decode::<Secret>()) {
                Ok(Ok(secret)) => keyring.add_secret(&secret),
                _ => self.events.record(
                    object,
                    WARNING,
                    "FailedToRetrieveImagePullSecret",
                    format!(
                        "Unable to retrieve some image pull secrets ({}); attempting to pull the image may not succeed.",
                        reference.name
                    ),
                ),
            }
        }
        if let Some(providers) = &self.providers {
            keyring.add_provided(providers.credentials(&repository_of(image), pod).await);
        }
        keyring
    }

    async fn inspect(&self, image: &str) -> Result<Option<PresentImage>, ImageError> {
        let spec = v1::ImageSpec {
            image: image.to_owned(),
            ..v1::ImageSpec::default()
        };
        match self.runtime.image_status(spec).await {
            Ok(found) => Ok(found.map(|i| PresentImage {
                reference: if i.id.is_empty() {
                    image.to_owned()
                } else {
                    i.id
                },
                uid: i.uid.map(|u| u.value),
                username: i.username,
                size_bytes: i.size,
            })),
            Err(error) => Err(ImageError::Inspect {
                image: image.to_owned(),
                cause: error.message,
            }),
        }
    }

    /// Ensures the image of `container` is on the node, pulling it when its policy says so.
    pub(crate) async fn ensure(
        &self,
        pod: &Pod,
        container: &Container,
        object: &ObjectReference,
        sandbox_config: &v1::PodSandboxConfig,
    ) -> Result<PresentImage, ImageError> {
        self.ensure_reference(
            pod,
            container.image.as_deref().unwrap_or_default(),
            container.image_pull_policy.as_deref(),
            object,
            sandbox_config,
        )
        .await
    }

    /// Ensures the image `requested` is on the node, pulling it when `policy` says so.
    pub(crate) async fn ensure_reference(
        &self,
        pod: &Pod,
        requested: &str,
        policy: Option<&str>,
        object: &ObjectReference,
        sandbox_config: &v1::PodSandboxConfig,
    ) -> Result<PresentImage, ImageError> {
        let fail = |error: ImageError, reason: &str| {
            self.events
                .record(object, WARNING, reason, error.to_string());
            error
        };
        let image = with_default_tag(requested).ok_or_else(|| {
            fail(
                ImageError::InvalidName(requested.to_owned()),
                "InspectFailed",
            )
        })?;
        let present = self
            .inspect(&image)
            .await
            .map_err(|e| fail(e, "InspectFailed"))?;
        let policy = match policy {
            Some(policy) if !policy.is_empty() => policy,
            _ if is_latest(&image) => "Always",
            _ => "IfNotPresent",
        };
        match (policy, present) {
            ("Never" | "IfNotPresent", Some(present)) => {
                if self.may_use(pod, object, &image, &present).await {
                    self.events.record(
                        object,
                        NORMAL,
                        "Pulled",
                        format!(
                            "Container image {requested:?} already present on machine and can be accessed by the pod"
                        ),
                    );
                    return Ok(present);
                }
                // On the node, but pulled with credentials the pod does not show.
                if policy == "Never" {
                    return Err(fail(
                        ImageError::NeverPull(requested.to_owned()),
                        "ErrImageNeverPull",
                    ));
                }
            }
            ("Never", None) => {
                return Err(fail(
                    ImageError::NeverPull(requested.to_owned()),
                    "ErrImageNeverPull",
                ));
            }
            _ => {}
        }

        let key = format!("{}_{image}", uid(pod));
        if self
            .backoff
            .is_in_backoff_since_update(&key, Instant::now())
        {
            let mut message = format!("Back-off pulling image {requested:?}");
            self.events
                .record(object, NORMAL, "BackOff", message.as_str());
            if let Some(failure) = self.failures().get(&key) {
                message = format!("{message}: {failure}");
            }
            return Err(ImageError::BackOff(message));
        }
        self.failures().remove(&key);
        let keyring = self.keyring(pod, object, &image).await;
        let mut attempts: Vec<Option<(v1::AuthConfig, Source)>> =
            keyring.lookup(&image).into_iter().map(Some).collect();
        if attempts.is_empty() {
            attempts.push(None);
        }
        self.events.record(
            object,
            NORMAL,
            "Pulling",
            format!("Pulling image {requested:?}"),
        );
        let waiting_since = Instant::now();
        let turn = self.pulls.acquire().await;
        let started = Instant::now();
        self.pulled.begin(&image);
        let mut failure = String::new();
        // Whose credentials the pull succeeded with; `Some(None)` for none at all.
        let mut pulled: Option<Option<Source>> = None;
        for attempt in attempts {
            let spec = v1::ImageSpec {
                image: image.clone(),
                ..v1::ImageSpec::default()
            };
            let (auth, source) = attempt.unzip();
            match self
                .runtime
                .pull_image(spec, auth, Some(sandbox_config.clone()))
                .await
            {
                Ok(_) => {
                    pulled = Some(source);
                    break;
                }
                Err(error) => failure = error.message,
            }
        }
        drop(turn);
        let Some(source) = pulled else {
            self.pulled.failed(&image);
            crate::metrics::image_pulled(uid(pod), waiting_since.elapsed(), None);
            self.backoff.next(&key, Instant::now());
            self.events.record(
                object,
                WARNING,
                "Failed",
                format!("Failed to pull image {requested:?}: {failure}"),
            );
            let error = ImageError::of_pull(requested, &failure);
            let mut failures = self.failures();
            if failures.len() >= MAX_FAILURES {
                failures.clear();
            }
            failures.insert(key, format!("{}: {error}", error.reason()));
            return Err(error);
        };
        let present = self
            .inspect(&image)
            .await
            .map_err(|e| fail(e, "InspectFailed"))?
            .ok_or_else(|| {
                fail(
                    ImageError::Pull(format!(
                        "Failed to pull image {requested:?}: image is absent after the pull"
                    )),
                    "Failed",
                )
            })?;
        crate::metrics::image_pulled(uid(pod), waiting_since.elapsed(), Some(present.size_bytes));
        self.pulled.pulled(
            &image,
            &present.reference,
            &repository_of(&image),
            source.as_ref(),
        );
        self.events.record(
            object,
            NORMAL,
            "Pulled",
            format!(
                "Successfully pulled image {requested:?} in {:?} ({:?} including waiting)",
                started.elapsed(),
                waiting_since.elapsed()
            ),
        );
        Ok(present)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_runtime_may_say_why_a_pull_failed() {
        let cases = [
            ("test", "ErrImagePull", "test"),
            (
                "RegistryUnavailable",
                "RegistryUnavailable",
                "image pull failed for test because the registry is unavailable",
            ),
            (
                "RegistryUnavailable: foo",
                "RegistryUnavailable",
                "image pull failed for test because the registry is unavailable: foo",
            ),
            (
                "SignatureValidationFailed",
                "SignatureValidationFailed",
                "image pull failed for test because the signature validation failed",
            ),
            (
                "SignatureValidationFailed: bar",
                "SignatureValidationFailed",
                "image pull failed for test because the signature validation failed: bar",
            ),
        ];
        for (failure, reason, message) in cases {
            let error = ImageError::of_pull("test", failure);
            assert_eq!(error.reason(), reason, "{failure}");
            assert_eq!(error.to_string(), message, "{failure}");
        }
    }

    #[test]
    fn default_tag() {
        let cases = [
            ("busybox", Some("docker.io/library/busybox:latest")),
            ("busybox:1.36", Some("busybox:1.36")),
            ("user/app", Some("docker.io/user/app:latest")),
            (
                "registry.k8s.io/pause",
                Some("registry.k8s.io/pause:latest"),
            ),
            ("localhost:5000/app", Some("localhost:5000/app:latest")),
            ("localhost:5000/app:v1", Some("localhost:5000/app:v1")),
            ("app@sha256:abc", Some("app@sha256:abc")),
            ("", None),
            ("bad name", None),
        ];
        for (image, want) in cases {
            assert_eq!(with_default_tag(image).as_deref(), want, "{image}");
        }
    }

    fn keyring(json: &str) -> Keyring {
        let mut keyring = Keyring::default();
        let secret: Secret = serde_json::from_value(serde_json::json!({
            "metadata": {"namespace": "ns", "name": "regcred", "uid": "secret-uid"}
        }))
        .unwrap();
        keyring.add(
            serde_json::from_str::<DockerConfigJson>(json)
                .unwrap()
                .auths,
            &secret,
        );
        keyring
    }

    #[test]
    fn credentials_match_by_registry_and_path() {
        // "user:pass" and "hub:secret"
        let keyring = keyring(
            r#"{"auths": {
                "registry.example.com": {"auth": "dXNlcjpwYXNz"},
                "https://registry.example.com/team/": {"username": "team", "password": "t"},
                "*.wild.example.org": {"username": "wild", "password": "w"},
                "https://index.docker.io/v1/": {"auth": "aHViOnNlY3JldA=="}
            }}"#,
        );
        let users = |image: &str| -> Vec<String> {
            keyring
                .lookup(image)
                .into_iter()
                .map(|(auth, _)| auth.username)
                .collect()
        };
        assert_eq!(users("registry.example.com/team/app:1"), ["team", "user"]);
        assert_eq!(users("registry.example.com/teammate/app:1"), ["user"]);
        assert_eq!(users("a.wild.example.org/x"), ["wild"]);
        assert!(users("a.b.wild.example.org/x").is_empty());
        assert_eq!(users("docker.io/library/busybox:latest"), ["hub"]);
        assert_eq!(users("busybox"), ["hub"]);
        assert!(users("other.example.com/app").is_empty());
        let (auth, source) = keyring.lookup("registry.example.com/x").remove(0);
        assert_eq!(auth.password, "pass");
        let Source::Secret {
            namespace,
            name,
            uid,
            credential_hash,
        } = source
        else {
            panic!("not from a secret: {source:?}");
        };
        assert_eq!(
            (namespace.as_str(), name.as_str(), uid.as_str()),
            ("ns", "regcred", "secret-uid")
        );
        assert_eq!(credential_hash.len(), 64);
    }

    #[test]
    fn provided_credentials_follow_those_of_pull_secrets() {
        let mut keyring =
            keyring(r#"{"auths": {"registry.example.com": {"auth": "dXNlcjpwYXNz"}}}"#);
        let provided = |pattern: &str, username: &str| credential_provider::Credential {
            pattern: pattern.to_owned(),
            auth: v1::AuthConfig {
                username: username.to_owned(),
                ..v1::AuthConfig::default()
            },
            source: Source::Node,
        };
        keyring.add_provided(vec![
            provided("*.example.com", "glob"),
            provided("registry.example.com/team", "team"),
            provided("other.example.com", "other"),
        ]);
        let users: Vec<String> = keyring
            .lookup("registry.example.com/team/app:1")
            .into_iter()
            .map(|(auth, _)| auth.username)
            .collect();
        assert_eq!(users, ["user", "team", "glob"]);
        assert_eq!(repository_of("busybox:1.36"), "docker.io/library/busybox");
        assert_eq!(
            repository_of("registry.example.com:5000/team/app@sha256:abc"),
            "registry.example.com:5000/team/app"
        );
    }
}
