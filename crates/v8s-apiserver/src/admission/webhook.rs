//! What the mutating and the validating webhook plugin share: a webhook as configured,
//! whether it applies to a request, and one call to it.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use v8s_api::ident::{GroupVersionKind, GroupVersionResource};
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_cel::{Env, Type};

use super::configuration::Compiled;
use super::manifests::{self, Directory, Manifests};
use super::matching::{Criteria, Matched, is_admission_configuration};
use super::plugin_configuration::decode;
use super::policy::{Conditions, Inputs};
use super::webhook_client::{Client, Endpoint, WebhookUsers};
use super::{Operation, Options, Request};
use crate::authz::Authorizer;
use crate::metrics::{self, Step, WebhookRejection};
use crate::registry::{Registry, new_uid};

const DEFAULT_TIMEOUT_SECONDS: u64 = 10;
const MAX_TIMEOUT_SECONDS: u64 = 30;
/// What a call without a verdict is counted as.
const NO_VERDICT: u16 = 503;
const REVIEW_API_VERSION: &str = "admission.k8s.io/v1";
const REVIEW_KIND: &str = "AdmissionReview";

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

/// What the operator sets for one of the webhook plugins.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct WebhookConfiguration {
    #[serde(default)]
    kube_config_file: PathBuf,
    #[serde(default)]
    static_manifests_dir: PathBuf,
    #[serde(default)]
    static_order: StaticOrder,
}

/// Where the webhooks of manifests are called relative to those of the API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
enum StaticOrder {
    #[default]
    StaticFirst,
    StaticLast,
    /// By the names of the configurations.
    ByName,
}

impl WebhookConfiguration {
    /// # Errors
    /// When the value is of another kind or names a file by a relative path.
    pub(super) fn from_value(value: Value) -> Result<Self, String> {
        let kind = (
            "apiserver.config.k8s.io/v1",
            "WebhookAdmissionConfiguration",
        );
        let configuration: Self = decode(value, kind)?;
        let file = &configuration.kube_config_file;
        if !file.as_os_str().is_empty() && !file.is_absolute() {
            return Err(format!(
                "kubeConfigFile: Invalid value: {file:?}: must be an absolute file path"
            ));
        }
        if configuration.static_order != StaticOrder::StaticFirst
            && configuration.static_manifests_dir.as_os_str().is_empty()
        {
            return Err(
                "staticOrder: Invalid value: may only be set when staticManifestsDir is set"
                    .to_owned(),
            );
        }
        Ok(configuration)
    }

    /// The file whose users the server is to the webhooks.
    pub(super) fn kubeconfig(&self) -> Option<&PathBuf> {
        Some(&self.kube_config_file).filter(|file| !file.as_os_str().is_empty())
    }
}

/// One entry of `webhooks` of a webhook configuration.
pub(super) struct Hook {
    pub(super) configuration: String,
    pub(super) name: String,
    /// Distinguishes webhooks of the same name within a request.
    pub(super) uid: String,
    criteria: Result<Criteria, String>,
    conditions: Conditions,
    endpoint: Result<Endpoint, String>,
    pub(super) fail_open: bool,
    side_effects: String,
    timeout: Duration,
    pub(super) reinvoke_if_needed: bool,
    accepts_v1: bool,
}

/// The webhook configurations of one kind: those in the operator's files and those of
/// the API.
pub(super) struct Configurations {
    manifests: Option<Manifests<Vec<Arc<Vec<Hook>>>>>,
    order: StaticOrder,
    stored: Compiled<Vec<Hook>>,
}

/// Webhooks in manifests are reached by URL, which works before the cluster has Services.
fn check_manifest(configuration: &Value) -> Result<(), String> {
    let webhooks = configuration.get("webhooks").and_then(Value::as_array);
    for webhook in webhooks.into_iter().flatten() {
        let client_config = webhook.get("clientConfig").unwrap_or(&Value::Null);
        if text(client_config, "url").is_empty() {
            return Err(format!(
                "webhook {:?} in {:?}: clientConfig.url is required for static manifests",
                text(webhook, "name"),
                manifests::name(configuration)
            ));
        }
    }
    Ok(())
}

impl Configurations {
    /// The configurations of `resource`, whose webhooks the server is one of `users` to.
    ///
    /// # Errors
    /// With what is wrong with the manifests.
    pub(super) fn new(
        resource: GroupVersionResource,
        settings: &WebhookConfiguration,
        users: WebhookUsers,
        registry: &Registry,
    ) -> Result<Self, String> {
        if settings.static_order != StaticOrder::StaticFirst
            && resource.resource == "validatingwebhookconfigurations"
        {
            return Err(
                "staticOrder: Invalid value: only \"StaticFirst\" is supported by \
                 ValidatingAdmissionWebhook"
                    .to_owned(),
            );
        }
        let users = Arc::new(users);
        let manifests = Directory::open(&settings.static_manifests_dir, registry)?
            .map(|directory| {
                let users = Arc::clone(&users);
                Manifests::load(directory, vec![resource.clone()], move |objects| {
                    let configurations = objects.iter().flatten();
                    configurations
                        .map(|configuration| {
                            check_manifest(configuration)?;
                            Ok(Arc::new(hooks(configuration, &users)))
                        })
                        .collect::<Result<Vec<_>, String>>()
                })
            })
            .transpose()?;
        Ok(Self {
            manifests,
            order: settings.static_order,
            stored: Compiled::new(resource, move |configuration| hooks(configuration, &users)),
        })
    }

    /// Whether no webhook may see the request: those of the API do not see writes of
    /// policies and webhook configurations.
    pub(super) fn skip(&self, request: &Request<'_>) -> bool {
        self.manifests.is_none() && is_admission_configuration(request)
    }

    /// The webhooks that may see the request, by configuration, in the order they are
    /// called.
    pub(super) fn load(&self, request: &Request<'_>) -> Result<Vec<Arc<Vec<Hook>>>, Status> {
        let mut found = match &self.manifests {
            Some(manifests) => manifests.current().to_vec(),
            None => Vec::new(),
        };
        if is_admission_configuration(request) {
            return Ok(found);
        }
        let mut stored = self.stored.load(request.registry)?;
        if self.order == StaticOrder::StaticLast {
            stored.append(&mut found);
            return Ok(stored);
        }
        found.append(&mut stored);
        if self.order == StaticOrder::ByName {
            let name = |hooks: &Arc<Vec<Hook>>| hooks.first().map(|h| h.configuration.clone());
            found.sort_by_cached_key(name);
        }
        Ok(found)
    }
}

/// The webhooks of one configuration, in the order they are written.
fn hooks(configuration: &Value, users: &WebhookUsers) -> Vec<Hook> {
    let configuration_name = configuration
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let conditions_env = Env::new()
        .variable("object", Type::Dyn)
        .variable("oldObject", Type::Dyn)
        .variable("request", Type::Dyn)
        .authorizer(true);
    configuration
        .get("webhooks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(index, webhook)| {
            let name = text(webhook, "name");
            let timeout = webhook
                .get("timeoutSeconds")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_TIMEOUT_SECONDS)
                .clamp(1, MAX_TIMEOUT_SECONDS);
            Hook {
                configuration: configuration_name.to_owned(),
                name: name.to_owned(),
                uid: format!("{configuration_name}/{name}/{index}"),
                criteria: Criteria::of_webhook(webhook),
                conditions: Conditions::compile(webhook, &conditions_env),
                endpoint: Endpoint::parse(
                    webhook.get("clientConfig").unwrap_or(&Value::Null),
                    users,
                ),
                fail_open: text(webhook, "failurePolicy") == "Ignore",
                side_effects: text(webhook, "sideEffects").to_owned(),
                timeout: Duration::from_secs(timeout),
                reinvoke_if_needed: text(webhook, "reinvocationPolicy") == "IfNeeded",
                accepts_v1: webhook
                    .get("admissionReviewVersions")
                    .and_then(Value::as_array)
                    .is_some_and(|versions| versions.iter().any(|v| v == "v1")),
            }
        })
        .collect()
}

/// Why a webhook did not allow a request.
pub(super) enum Failure {
    /// The webhook could not be asked or answered wrongly; its failure policy decides.
    Calling(String),
    /// The webhook, or a rule about calling it, refuses the request, whatever its
    /// failure policy.
    Rejected(Status),
}

/// What a webhook answered.
pub(super) struct Verdict {
    pub(super) refusal: Option<Status>,
    /// The JSON patch, decoded from its base64 form.
    pub(super) patch: Option<Vec<u8>>,
    pub(super) audit_annotations: Vec<(String, String)>,
    pub(super) warnings: Vec<String>,
}

fn options(request: &Request<'_>) -> Value {
    let mut options = match &request.options {
        Options::None => return Value::Null,
        Options::Write {
            field_manager,
            field_validation,
        } => {
            let kind = match request.operation {
                Operation::Create => "CreateOptions",
                _ => "UpdateOptions",
            };
            let mut options = json!({"kind": kind});
            if let Some(manager) = field_manager {
                options["fieldManager"] = (*manager).into();
            }
            if !field_validation.is_empty() {
                options["fieldValidation"] = (*field_validation).into();
            }
            options
        }
        Options::Delete(delete) => {
            let mut options = json!({"kind": "DeleteOptions"});
            if let Some(seconds) = delete.grace_period_seconds {
                options["gracePeriodSeconds"] = seconds.into();
            }
            if let Some(policy) = delete.propagation_policy {
                options["propagationPolicy"] = policy.as_str().into();
            }
            options
        }
    };
    options["apiVersion"] = "meta.k8s.io/v1".into();
    if request.dry_run {
        options["dryRun"] = json!(["All"]);
    }
    options
}

fn kind_json(kind: &GroupVersionKind) -> Value {
    json!({"group": kind.group, "version": kind.version, "kind": kind.kind})
}

fn resource_json(resource: &GroupVersionResource) -> Value {
    json!({
        "group": resource.group,
        "version": resource.version,
        "resource": resource.resource,
    })
}

/// The `request` of an AdmissionReview, also what policies see as `request`.
pub(super) fn admission_request(request: &Request<'_>, object: &Value, uid: &str) -> Value {
    let (requested_kind, requested_resource) = request.requested;
    let mut user = json!({"username": request.user.name});
    if !request.user.uid.is_empty() {
        user["uid"] = request.user.uid.as_str().into();
    }
    if !request.user.groups.is_empty() {
        user["groups"] = json!(request.user.groups);
    }
    if !request.user.extra.is_empty() {
        user["extra"] = json!(request.user.extra);
    }
    let mut review = json!({
        "uid": uid,
        "kind": kind_json(request.kind),
        "resource": resource_json(request.resource),
        "requestKind": kind_json(requested_kind),
        "requestResource": resource_json(requested_resource),
        "operation": request.operation.as_str(),
        "userInfo": user,
        "object": object,
        "oldObject": request.old_object,
        "dryRun": request.dry_run,
        "options": options(request),
    });
    if !request.subresource.is_empty() {
        review["subResource"] = request.subresource.into();
        review["requestSubResource"] = request.subresource.into();
    }
    if !request.name.is_empty() {
        review["name"] = request.name.into();
    }
    if !request.namespace.is_empty() {
        review["namespace"] = request.namespace.into();
    }
    review
}

fn verify(uid: &str, mutating: bool, review: &Value) -> Result<Verdict, String> {
    let response = review
        .get("response")
        .filter(|response| response.is_object())
        .ok_or("webhook response was absent")?;
    let answered = text(response, "uid");
    if answered != uid {
        return Err(format!("expected response.uid={uid:?}, got {answered:?}"));
    }
    let (api_version, kind) = (text(review, "apiVersion"), text(review, "kind"));
    if api_version != REVIEW_API_VERSION || kind != REVIEW_KIND {
        return Err(format!(
            "expected webhook response of admission.k8s.io/v1, Kind=AdmissionReview, got \
             {api_version}, Kind={kind}"
        ));
    }
    let patch = text(response, "patch");
    let patch_type = response.get("patchType").and_then(Value::as_str);
    let patch = if mutating {
        if patch.is_empty() {
            if patch_type.is_some() {
                return Err("webhook returned response.patchType but not response.patch".into());
            }
            None
        } else {
            match patch_type {
                None => {
                    return Err("webhook returned response.patch but not response.patchType".into());
                }
                Some("JSONPatch") => {}
                Some(other) => {
                    return Err(format!(
                        "webhook returned invalid response.patchType of {other:?}"
                    ));
                }
            }
            Some(
                STANDARD
                    .decode(patch)
                    .map_err(|e| format!("response.patch is not base64: {e}"))?,
            )
        }
    } else {
        if !patch.is_empty() {
            return Err("validating webhook may not return response.patch".into());
        }
        if patch_type.is_some() {
            return Err("validating webhook may not return response.patchType".into());
        }
        None
    };
    Ok(Verdict {
        refusal: None,
        patch,
        audit_annotations: response
            .get("auditAnnotations")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
            .collect(),
        warnings: response
            .get("warnings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|warning| warning.as_str().map(str::to_owned))
            .collect(),
    })
}

/// The refusal of a webhook as the client sees it.
fn denial(webhook: &str, result: Option<&Value>) -> Status {
    let denied_by = format!("admission webhook {webhook:?} denied the request");
    let mut status = result
        .and_then(|result| serde_json::from_value::<Status>(result.clone()).ok())
        .unwrap_or_else(|| Status::bad_request(""));
    let reason = result.map_or("", |result| text(result, "reason"));
    status.message = match (status.message.as_str(), reason) {
        ("", "") => format!("{denied_by} without explanation"),
        ("", reason) => format!("{denied_by}: {reason}"),
        (message, _) => format!("{denied_by}: {message}"),
    };
    // A refusal never travels with a code that says success.
    status.code = status.code.max(400);
    status
}

impl Hook {
    /// The form of the resource the webhook is to be called for, if it is to be called.
    /// A match condition that fails refuses the request unless the webhook's failures
    /// are ignored.
    pub(super) fn applies(
        &self,
        request: &Request<'_>,
        object: &Value,
        authorizer: &dyn Authorizer,
    ) -> Result<Option<Matched>, Status> {
        let criteria = self.criteria.as_ref().map_err(Status::internal_error)?;
        let Some(matched) = criteria.rules_match(request) else {
            return Ok(None);
        };
        if !criteria.selectors_match(request, object)? {
            return Ok(None);
        }
        match self
            .conditions
            .matches(&Inputs::of_webhook(request, object, authorizer))
        {
            Ok(matches) => Ok(matches.then_some(matched)),
            Err(_) if self.fail_open => Ok(None),
            Err(e) => Err(request.forbidden(object, e)),
        }
    }

    /// Asks the webhook about `request`, in the form the webhook's rules named.
    pub(super) async fn call(
        &self,
        client: &Client,
        request: &Request<'_>,
        object: &Value,
        mutating: bool,
    ) -> Result<Verdict, Failure> {
        let calling = |reason: String| {
            Failure::Calling(format!("failed calling webhook {:?}: {reason}", self.name))
        };
        if request.dry_run {
            match self.side_effects.as_str() {
                "None" | "NoneOnDryRun" => {}
                "" => return Err(calling("Webhook SideEffects is nil".to_owned())),
                _ => {
                    return Err(Failure::Rejected(Status::bad_request(format!(
                        "admission webhook {:?} does not support dry run",
                        self.name
                    ))));
                }
            }
        }
        if !self.accepts_v1 {
            return Err(calling(
                "could not create admission objects: webhook does not accept known \
                 AdmissionReview versions (v1)"
                    .to_owned(),
            ));
        }
        let endpoint = self
            .endpoint
            .as_ref()
            .map_err(|e| calling(format!("could not get REST client: {e}")))?;
        let uid = new_uid().map_err(Failure::Rejected)?;
        let review = || {
            let review = json!({
                "apiVersion": REVIEW_API_VERSION,
                "kind": REVIEW_KIND,
                "request": admission_request(request, object, &uid),
            });
            Bytes::from(review.to_string())
        };
        let answer = client
            .post(endpoint, self.timeout, review)
            .await
            .map_err(|e| calling(format!("failed to call webhook: {e}")))?;
        let review: Value = serde_json::from_slice(&answer)
            .map_err(|e| calling(format!("failed to call webhook: {e}")))?;
        let mut verdict = verify(&uid, mutating, &review)
            .map_err(|e| calling(format!("received invalid webhook response: {e}")))?;
        if review.pointer("/response/allowed").and_then(Value::as_bool) != Some(true) {
            verdict.refusal = Some(denial(&self.name, review.pointer("/response/status")));
        }
        Ok(verdict)
    }
}

impl Hook {
    /// Counts a call that began at `started`, by the status it refused with or what kept
    /// it from a verdict, and says in the log that a failure was passed over.
    pub(super) fn count(
        &self,
        step: Step,
        operation: Operation,
        started: Instant,
        verdict: Result<Option<&Status>, &Failure>,
    ) {
        let (rejection, code) = match verdict {
            Ok(None) => (None, 200),
            Ok(Some(status)) | Err(Failure::Rejected(status)) => {
                (Some(WebhookRejection::NoError), status.code)
            }
            Err(Failure::Calling(reason)) if self.fail_open => {
                tracing::warn!(
                    webhook = self.name,
                    configuration = self.configuration,
                    reason,
                    "a webhook failed and its failurePolicy lets the request pass"
                );
                metrics::admission_webhook_fail_open(&self.name, step);
                (None, NO_VERDICT)
            }
            Err(Failure::Calling(_)) => (Some(WebhookRejection::CallingWebhookError), NO_VERDICT),
        };
        let operation = operation.as_str();
        if let Some(why) = rejection {
            metrics::admission_webhook_rejection(&self.name, step, operation, why, code);
        }
        let (rejected, took) = (rejection.is_some(), started.elapsed());
        metrics::admission_webhook(&self.name, step, operation, rejected, code, took);
    }
}

/// The client both plugins call through.
pub(super) type SharedClient = Arc<Client>;
