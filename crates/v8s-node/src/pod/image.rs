//! Makes a container's image present on the node: pull policy, pull secrets, back-off.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use k8s_openapi::api::core::v1::{Container, ObjectReference, Pod, Secret};
use serde::Deserialize;
use tokio::time::Instant;
use v8s_api::client::Client;
use v8s_api::ident::ResourceScope;

use super::backoff::Backoff;
use super::runtime_pod::{namespace, uid};
use crate::api::SECRETS;
use crate::cri::{Runtime, v1};
use crate::events::{EventRecorder, NORMAL, WARNING};

const BACKOFF_INITIAL: Duration = Duration::from_secs(10);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ImageError {
    #[error("Container image {0:?} is not present with pull policy of Never")]
    NeverPull(String),
    #[error("{0}")]
    Pull(String),
    #[error("Back-off pulling image {0:?}")]
    BackOff(String),
    #[error("Failed to inspect image {image:?}: {cause}")]
    Inspect { image: String, cause: String },
    #[error("Failed to apply default image tag {0:?}: couldn't parse image name")]
    InvalidName(String),
}

impl ImageError {
    /// The reason shown in the container's waiting state.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::NeverPull(_) => "ErrImageNeverPull",
            Self::Pull(_) => "ErrImagePull",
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

/// Credentials by registry pattern, as pull secrets hold them.
#[derive(Default)]
struct Keyring {
    entries: Vec<(String, v1::AuthConfig)>,
}

impl Keyring {
    fn add(&mut self, entries: BTreeMap<String, RegistryEntry>) {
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
            self.entries.push((
                pattern,
                v1::AuthConfig {
                    username,
                    password,
                    ..v1::AuthConfig::default()
                },
            ));
        }
    }

    fn add_secret(&mut self, secret: &Secret) {
        let Some(data) = &secret.data else { return };
        if let Some(raw) = data.get(".dockerconfigjson")
            && let Ok(config) = serde_json::from_slice::<DockerConfigJson>(&raw.0)
        {
            self.add(config.auths);
        }
        if let Some(raw) = data.get(".dockercfg")
            && let Ok(auths) = serde_json::from_slice(&raw.0)
        {
            self.add(auths);
        }
    }

    /// The credentials to try for `image`, most specific first.
    fn lookup(&self, image: &str) -> Vec<v1::AuthConfig> {
        let (registry, repository) = split_registry(image);
        let path = repository
            .split(['@', ':'])
            .next()
            .unwrap_or_default()
            .to_owned();
        let mut matches: Vec<(usize, &v1::AuthConfig)> = self
            .entries
            .iter()
            .filter(|(pattern, _)| pattern_matches(pattern, registry, &path))
            .map(|(pattern, auth)| (pattern.len(), auth))
            .collect();
        matches.sort_by_key(|found| std::cmp::Reverse(found.0));
        matches.into_iter().map(|(_, auth)| auth.clone()).collect()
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
    /// One pull at a time keeps memory and I/O bounded on small nodes.
    pulling: tokio::sync::Mutex<()>,
}

impl<R: Runtime> ImageManager<R> {
    pub(crate) fn new(runtime: Arc<R>, client: Arc<dyn Client>, events: EventRecorder) -> Self {
        Self {
            runtime,
            client,
            events,
            backoff: Backoff::new(BACKOFF_INITIAL, BACKOFF_MAX),
            pulling: tokio::sync::Mutex::new(()),
        }
    }

    async fn keyring(&self, pod: &Pod, object: &ObjectReference) -> Keyring {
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
                self.events.record(
                    object,
                    NORMAL,
                    "Pulled",
                    format!("Container image {requested:?} already present on machine"),
                );
                return Ok(present);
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
            self.events.record(
                object,
                NORMAL,
                "BackOff",
                format!("Back-off pulling image {requested:?}"),
            );
            return Err(ImageError::BackOff(requested.to_owned()));
        }
        let keyring = self.keyring(pod, object).await;
        let mut attempts: Vec<Option<v1::AuthConfig>> =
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
        let serial = self.pulling.lock().await;
        let started = Instant::now();
        let mut failure = String::new();
        let mut pulled = false;
        for auth in attempts {
            let spec = v1::ImageSpec {
                image: image.clone(),
                ..v1::ImageSpec::default()
            };
            match self
                .runtime
                .pull_image(spec, auth, Some(sandbox_config.clone()))
                .await
            {
                Ok(_) => {
                    pulled = true;
                    break;
                }
                Err(error) => failure = error.message,
            }
        }
        drop(serial);
        if !pulled {
            self.backoff.next(&key, Instant::now());
            return Err(fail(
                ImageError::Pull(format!("Failed to pull image {requested:?}: {failure}")),
                "Failed",
            ));
        }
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
        keyring.add(
            serde_json::from_str::<DockerConfigJson>(json)
                .unwrap()
                .auths,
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
                .map(|a| a.username)
                .collect()
        };
        assert_eq!(users("registry.example.com/team/app:1"), ["team", "user"]);
        assert_eq!(users("registry.example.com/teammate/app:1"), ["user"]);
        assert_eq!(users("a.wild.example.org/x"), ["wild"]);
        assert!(users("a.b.wild.example.org/x").is_empty());
        assert_eq!(users("docker.io/library/busybox:latest"), ["hub"]);
        assert_eq!(users("busybox"), ["hub"]);
        assert!(users("other.example.com/app").is_empty());
        assert_eq!(keyring.lookup("registry.example.com/x")[0].password, "pass");
    }
}
