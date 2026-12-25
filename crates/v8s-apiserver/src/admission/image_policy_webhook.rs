use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, json};
use tracing::warn;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::recent::Recent;
use super::webhook_client::{Busy, CallError, Client, Endpoint};
use super::{AsyncPlugin, BoxFuture, Operation, Outcome, Request};

const API_VERSION: &str = "imagepolicy.k8s.io/v1alpha1";
const KIND: &str = "ImageReview";
const ANNOTATIONS: &str = ".image-policy.k8s.io/";
const AUDIT_PREFIX: &str = "imagepolicywebhook.image-policy.k8s.io/";
const TIMEOUT: Duration = Duration::from_secs(30);
const REMEMBERED_ANSWERS: usize = 1024;
const ATTEMPTS: u32 = 5;
const BACKOFF_FACTOR: f64 = 1.5;
const BACKOFF_JITTER: f64 = 0.2;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct File {
    image_policy: Policy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    kube_config_file: PathBuf,
    #[serde(default, rename = "allowTTL")]
    allow_ttl: i64,
    #[serde(default, rename = "denyTTL")]
    deny_ttl: i64,
    #[serde(default)]
    retry_backoff: i64,
    #[serde(default)]
    default_allow: bool,
}

/// Where images are reviewed, how long an answer holds and what happens without one.
#[derive(Debug)]
pub struct ImagePolicyWebhookConfiguration {
    kubeconfig: PathBuf,
    allow_ttl: Duration,
    deny_ttl: Duration,
    retry_backoff: Duration,
    default_allow: bool,
}

/// A duration given in `unit`: -1 for none, 0 for the default.
fn duration(
    name: &str,
    value: i64,
    unit: Duration,
    longest: Duration,
    default: Duration,
) -> Result<Duration, String> {
    match value {
        -1 => Ok(Duration::ZERO),
        0 => Ok(default),
        _ => u32::try_from(value)
            .ok()
            .and_then(|value| unit.checked_mul(value))
            .filter(|duration| *duration <= longest)
            .ok_or_else(|| {
                format!("{name}: valid value is between {unit:?} and {longest:?}, got {value}")
            }),
    }
}

impl ImagePolicyWebhookConfiguration {
    /// # Errors
    /// When the value has another shape or a duration is out of range.
    pub(super) fn from_value(value: Value) -> Result<Self, String> {
        const HALF_HOUR: Duration = Duration::from_secs(30 * 60);
        const FIVE_MINUTES: Duration = Duration::from_secs(5 * 60);
        let file: File = serde_json::from_value(value).map_err(|e| e.to_string())?;
        let policy = file.image_policy;
        let second = Duration::from_secs(1);
        Ok(Self {
            kubeconfig: policy.kube_config_file,
            allow_ttl: duration(
                "allowTTL",
                policy.allow_ttl,
                second,
                HALF_HOUR,
                FIVE_MINUTES,
            )?,
            deny_ttl: duration("denyTTL", policy.deny_ttl, second, HALF_HOUR, second * 30)?,
            retry_backoff: duration(
                "retryBackoff",
                policy.retry_backoff,
                Duration::from_millis(1),
                FIVE_MINUTES,
                Duration::from_millis(500),
            )?,
            default_allow: policy.default_allow,
        })
    }

    pub(super) fn kubeconfig(&self) -> &Path {
        &self.kubeconfig
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Answer {
    allowed: bool,
    reason: String,
    audit_annotations: std::collections::BTreeMap<String, String>,
}

fn read_answer(body: &[u8]) -> Result<Answer, String> {
    let mut review: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let text = |key: &str| review.get(key).and_then(Value::as_str).unwrap_or_default();
    let (api_version, kind) = (text("apiVersion"), text("kind"));
    if api_version != API_VERSION || kind != KIND {
        return Err(format!(
            "expected an ImageReview of {API_VERSION}, got {api_version:?}, Kind={kind:?}"
        ));
    }
    match review.get_mut("status").map(Value::take) {
        None | Some(Value::Null) => Ok(Answer::default()),
        Some(status) => serde_json::from_value(status).map_err(|e| e.to_string()),
    }
}

/// Why there is no answer.
enum Unanswered {
    /// The webhook was not asked.
    Busy(Busy),
    Failed(String),
}

struct Remembered {
    answer: Answer,
    until: Instant,
}

/// Lets another server decide which images pods may run.
pub struct ImagePolicyWebhook {
    configuration: ImagePolicyWebhookConfiguration,
    endpoint: Endpoint,
    client: Arc<Client>,
    answers: Mutex<Recent<Option<Remembered>>>,
}

/// What the webhook is asked about a pod.
fn review_spec(request: &Request<'_>, pod: &Value) -> Value {
    let lists: &[&str] = match request.subresource {
        "ephemeralcontainers" => &["/spec/ephemeralContainers"],
        _ => &["/spec/initContainers", "/spec/containers"],
    };
    let containers: Vec<Value> = lists
        .iter()
        .filter_map(|list| pod.pointer(list).and_then(Value::as_array))
        .flatten()
        .map(|container| match container.get("image") {
            Some(image) if *image != "" => json!({"image": image}),
            _ => json!({}),
        })
        .collect();
    let annotations: Map<String, Value> = pod
        .pointer("/metadata/annotations")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(key, _)| key.contains(ANNOTATIONS))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut spec = Map::new();
    if !containers.is_empty() {
        spec.insert("containers".to_owned(), containers.into());
    }
    if !annotations.is_empty() {
        spec.insert("annotations".to_owned(), annotations.into());
    }
    spec.insert("namespace".to_owned(), request.namespace.into());
    Value::Object(spec)
}

impl ImagePolicyWebhook {
    pub(super) fn new(
        configuration: ImagePolicyWebhookConfiguration,
        endpoint: Endpoint,
        client: Arc<Client>,
    ) -> Self {
        Self {
            configuration,
            endpoint,
            client,
            answers: Mutex::new(Recent::new(REMEMBERED_ANSWERS)),
        }
    }

    fn remembered(&self, spec: &str) -> Option<Answer> {
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let remembered = answers.entry(spec, || None).as_ref()?;
        (Instant::now() < remembered.until).then(|| remembered.answer.clone())
    }

    fn remember(&self, spec: &str, answer: &Answer) {
        let ttl = if answer.allowed {
            self.configuration.allow_ttl
        } else {
            self.configuration.deny_ttl
        };
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        *answers.entry(spec, || None) = Some(Remembered {
            answer: answer.clone(),
            until: Instant::now() + ttl,
        });
    }

    async fn post(&self, review: Bytes) -> Result<Result<Bytes, CallError>, Busy> {
        let mut wait = self.configuration.retry_backoff;
        for _ in 1..ATTEMPTS {
            let turn = self.client.turn(&self.endpoint).await?;
            match self.client.post(turn, review.clone(), TIMEOUT).await {
                Err(error) if error.is_transient => {
                    let random = v8s_crypto::random::bytes::<4>().map_or(0, u32::from_ne_bytes);
                    let spread = f64::from(random) / f64::from(u32::MAX) * BACKOFF_JITTER;
                    tokio::time::sleep(wait.mul_f64(1.0 + spread)).await;
                    wait = wait.mul_f64(BACKOFF_FACTOR);
                }
                answer => return Ok(answer),
            }
        }
        let turn = self.client.turn(&self.endpoint).await?;
        Ok(self.client.post(turn, review, TIMEOUT).await)
    }

    async fn ask(&self, spec: &Value) -> Result<Answer, Unanswered> {
        let review = json!({"apiVersion": API_VERSION, "kind": KIND, "spec": spec});
        let body = self.post(review.to_string().into()).await;
        let body = body.map_err(Unanswered::Busy)?;
        let body = body.map_err(|e| Unanswered::Failed(e.to_string()))?;
        read_answer(&body).map_err(Unanswered::Failed)
    }

    async fn review(
        &self,
        request: &Request<'_>,
        pod: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let spec = review_spec(request, pod);
        let key = spec.to_string();
        let answer = match self.remembered(&key) {
            Some(answer) => answer,
            None => match self.ask(&spec).await {
                Ok(answer) => {
                    self.remember(&key, &answer);
                    answer
                }
                Err(Unanswered::Busy(busy)) => return Err(busy.status("ImagePolicyWebhook")),
                Err(Unanswered::Failed(error)) if self.configuration.default_allow => {
                    warn!(%error, "images admitted without a review");
                    outcome
                        .audit_annotations
                        .push((format!("{AUDIT_PREFIX}failed-open"), "true".to_owned()));
                    return Ok(());
                }
                Err(Unanswered::Failed(error)) => return Err(request.forbidden(pod, error)),
            },
        };
        for (key, value) in answer.audit_annotations {
            let key = format!("{AUDIT_PREFIX}{key}");
            if is_qualified_name(&key).is_empty() {
                outcome.audit_annotations.push((key, value));
            } else {
                warn!(
                    key,
                    "an audit annotation of the image policy has no valid name"
                );
            }
        }
        match (answer.allowed, answer.reason.as_str()) {
            (true, _) => Ok(()),
            (false, "") => {
                Err(request.forbidden(pod, "one or more images rejected by webhook backend"))
            }
            (false, reason) => Err(request.forbidden(
                pod,
                format_args!("image policy webhook backend denied one or more images: {reason}"),
            )),
        }
    }
}

impl AsyncPlugin for ImagePolicyWebhook {
    fn name(&self) -> &'static str {
        "ImagePolicyWebhook"
    }

    fn validate<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        let is_reviewed = request.is_resource("", "pods")
            && matches!(request.operation, Operation::Create | Operation::Update)
            && matches!(request.subresource, "" | "ephemeralcontainers" | "dynamic");
        if !is_reviewed {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.review(request, object, outcome))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configuration(policy: &Value) -> Result<ImagePolicyWebhookConfiguration, String> {
        ImagePolicyWebhookConfiguration::from_value(json!({"imagePolicy": policy}))
    }

    #[test]
    fn durations_have_defaults_and_bounds() {
        let read = configuration(&json!({"kubeConfigFile": "/k"})).unwrap();
        assert_eq!(
            (read.allow_ttl, read.deny_ttl, read.retry_backoff),
            (
                Duration::from_secs(300),
                Duration::from_secs(30),
                Duration::from_millis(500)
            )
        );
        assert!(!read.default_allow);
        let read = configuration(&json!({
            "kubeConfigFile": "/k", "allowTTL": 1800, "denyTTL": -1, "retryBackoff": 1,
            "defaultAllow": true,
        }))
        .unwrap();
        assert_eq!(
            (read.allow_ttl, read.deny_ttl, read.retry_backoff),
            (
                Duration::from_secs(1800),
                Duration::ZERO,
                Duration::from_millis(1)
            )
        );
        assert!(read.default_allow);
        for (policy, expected) in [
            (json!({"allowTTL": 1}), "missing field `kubeConfigFile`"),
            (
                json!({"kubeConfigFile": "/k", "allowTTL": 1801}),
                "allowTTL: valid value is between 1s and 1800s, got 1801",
            ),
            (json!({"kubeConfigFile": "/k", "denyTTL": -2}), "denyTTL"),
            (
                json!({"kubeConfigFile": "/k", "retryBackoff": 300_001}),
                "retryBackoff",
            ),
            (json!({"kubeConfigFile": "/k", "ttl": 1}), "unknown field"),
        ] {
            let refused = configuration(&policy).unwrap_err();
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[test]
    fn only_an_image_review_is_an_answer() {
        let answer = read_answer(
            json!({
                "apiVersion": API_VERSION,
                "kind": KIND,
                "status": {"allowed": true, "auditAnnotations": {"a": "b"}},
            })
            .to_string()
            .as_bytes(),
        );
        assert!(answer.unwrap().allowed);
        for body in [
            json!({"status": {"allowed": true}}),
            json!({"apiVersion": "v1", "kind": KIND, "status": {"allowed": true}}),
            json!([]),
        ] {
            assert!(read_answer(body.to_string().as_bytes()).is_err(), "{body}");
        }
    }
}
