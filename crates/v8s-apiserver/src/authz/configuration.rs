//! The authorizers of an `AuthorizationConfiguration` file and their order.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path as Field};
use v8s_api::time;

use super::Decision;
use super::webhook::{MatchCondition, Settings, WebhookAuthorizer};
use crate::config_file::{self, Watched};
use crate::kubeconfig;

pub use crate::config_file::ConfigError;

const KIND: &str = "AuthorizationConfiguration";
const MAX_MATCH_CONDITIONS: usize = 64;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

const WEBHOOK: &str = "Webhook";
const TYPES: [&str; 4] = ["AlwaysDeny", "Node", "RBAC", WEBHOOK];

/// One authorizer of the chain. What belongs to the privileged group is decided before
/// any of them.
pub enum Link {
    /// Has no opinion on anything and says so.
    AlwaysDeny,
    Node,
    Rbac,
    Webhook(Webhook),
}

/// A webhook in the chain.
pub struct Webhook(pub(crate) WebhookAuthorizer);

/// The authorizers of a server that is not configured otherwise.
#[must_use]
pub fn default_chain() -> Vec<Link> {
    vec![Link::Node, Link::Rbac]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    authorizers: Option<Vec<Configured>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configured {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    webhook: Option<WebhookFields>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct WebhookFields {
    #[serde(rename = "authorizedTTL")]
    authorized_ttl: Option<time::Duration>,
    cache_authorized_requests: Option<bool>,
    #[serde(rename = "unauthorizedTTL")]
    unauthorized_ttl: Option<time::Duration>,
    cache_unauthorized_requests: Option<bool>,
    timeout: Option<time::Duration>,
    subject_access_review_version: String,
    match_condition_subject_access_review_version: String,
    failure_policy: String,
    connection_info: Connection,
    match_conditions: Option<Vec<Condition>>,
    conditions_review: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct Connection {
    #[serde(rename = "type")]
    kind: String,
    kube_config_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Condition {
    #[serde(default)]
    expression: String,
}

/// A duration that is not given counts as zero and falls to the default.
fn duration(given: Option<time::Duration>, default: Duration) -> Option<Duration> {
    match given {
        None => Some(default),
        Some(given) if given.nanos() == 0 => Some(default),
        Some(given) => given.to_std(),
    }
}

fn conditions(
    fields: &WebhookFields,
    field: &Field,
    errors: &mut ErrorList,
) -> Vec<MatchCondition> {
    let field = field.child("matchConditions");
    let given = fields.match_conditions.as_deref().unwrap_or_default();
    if given.len() > MAX_MATCH_CONDITIONS {
        errors.push(Error::too_many(&field, given.len(), MAX_MATCH_CONDITIONS));
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut compiled = Vec::with_capacity(given.len());
    for (index, Condition { expression }) in given.iter().enumerate() {
        let field = field.index(index).child("expression");
        if expression.trim().is_empty() {
            errors.push(Error::required(&field, ""));
        } else if !seen.insert(expression) {
            errors.push(Error::duplicate(&field, expression.as_str()));
        } else {
            match MatchCondition::compile(expression) {
                Ok(condition) => compiled.push(condition),
                Err(e) => errors.push(Error::invalid(&field, expression.as_str(), e)),
            }
        }
    }
    compiled
}

/// A file that cannot be found goes to `absent`: it may come later.
fn check_connection(
    connection: &Connection,
    field: &Field,
    errors: &mut ErrorList,
    absent: &mut ErrorList,
) {
    let field = field.child("connectionInfo");
    let file = field.child("kubeConfigFile");
    let path = connection.kube_config_file.as_deref().unwrap_or_default();
    match connection.kind.as_str() {
        "" => errors.push(Error::required(&field.child("type"), "")),
        "KubeConfigFile" => {
            if path.is_empty() {
                errors.push(Error::required(&file, ""));
            } else if !Path::new(path).is_absolute() {
                errors.push(Error::invalid(&file, path, "must be an absolute path"));
            } else {
                match std::fs::metadata(path) {
                    Ok(metadata) if metadata.is_file() => {}
                    Ok(_) => errors.push(Error::invalid(&file, path, "must be a regular file")),
                    Err(e) => {
                        let list = match e.kind() {
                            std::io::ErrorKind::NotFound => absent,
                            _ => errors,
                        };
                        let detail = format!("error loading file: {e}");
                        list.push(Error::invalid(&file, path, detail));
                    }
                }
            }
        }
        "InClusterConfig" => errors.push(Error::invalid(
            &field.child("type"),
            "InClusterConfig",
            "unable to load in-cluster configuration: the server does not run in a pod",
        )),
        other => errors.push(Error::not_supported(
            &field.child("type"),
            other,
            &["InClusterConfig", "KubeConfigFile"],
        )),
    }
}

/// The settings of a webhook. They are only complete if no error was found.
fn settings(
    name: &str,
    fields: &WebhookFields,
    field: &Field,
    errors: &mut ErrorList,
    absent: &mut ErrorList,
) -> Settings {
    let timeout = match fields.timeout.filter(|timeout| timeout.nanos() != 0) {
        None => {
            errors.push(Error::required(&field.child("timeout"), ""));
            None
        }
        Some(given) => given
            .to_std()
            .filter(|timeout| *timeout <= MAX_TIMEOUT)
            .or_else(|| {
                errors.push(Error::invalid(
                    &field.child("timeout"),
                    given.to_string(),
                    "must be > 0s and <= 30s",
                ));
                None
            }),
    };
    let mut ttl =
        |given: Option<time::Duration>, name: &str, default: u64, cached: Option<bool>| {
            let ttl = duration(given, Duration::from_secs(default)).unwrap_or_else(|| {
                let given = given.unwrap_or_default().to_string();
                errors.push(Error::invalid(&field.child(name), given, "must be > 0s"));
                Duration::ZERO
            });
            if cached == Some(false) {
                Duration::ZERO
            } else {
                ttl
            }
        };
    let authorized_ttl = ttl(
        fields.authorized_ttl,
        "authorizedTTL",
        5 * 60,
        fields.cache_authorized_requests,
    );
    let unauthorized_ttl = ttl(
        fields.unauthorized_ttl,
        "unauthorizedTTL",
        30,
        fields.cache_unauthorized_requests,
    );
    let version_field = field.child("subjectAccessReviewVersion");
    match fields.subject_access_review_version.as_str() {
        "v1" => {}
        "" => errors.push(Error::required(&version_field, "")),
        other => errors.push(Error::not_supported(&version_field, other, &["v1"])),
    }
    let condition_field = field.child("matchConditionSubjectAccessReviewVersion");
    let conditioned = fields
        .match_conditions
        .as_ref()
        .is_some_and(|conditions| !conditions.is_empty());
    match fields
        .match_condition_subject_access_review_version
        .as_str()
    {
        "v1" => {}
        "" if !conditioned => {}
        "" => errors.push(Error::required(
            &condition_field,
            "required if match conditions are specified",
        )),
        other => errors.push(Error::not_supported(&condition_field, other, &["v1"])),
    }
    let policy_field = field.child("failurePolicy");
    let on_failure = match fields.failure_policy.as_str() {
        "NoOpinion" => Decision::NoOpinion,
        "Deny" => Decision::Deny,
        "" => {
            errors.push(Error::required(&policy_field, ""));
            Decision::Deny
        }
        other => {
            let known = ["NoOpinion", "Deny"];
            errors.push(Error::not_supported(&policy_field, other, &known));
            Decision::Deny
        }
    };
    check_connection(&fields.connection_info, field, errors, absent);
    if fields.conditions_review.is_some() {
        errors.push(Error::forbidden(
            &field.child("conditionsReview"),
            "the ConditionalAuthorization feature gate must be on to use this field",
        ));
    }
    Settings {
        name: name.to_owned(),
        timeout: timeout.unwrap_or(MAX_TIMEOUT),
        authorized_ttl,
        unauthorized_ttl,
        on_failure,
        conditions: conditions(fields, field, errors),
    }
}

/// The authorizers of a document, and the types other than `Webhook` among them.
fn chain(text: &[u8]) -> Result<(Vec<Link>, BTreeSet<String>), ConfigError> {
    let document: Document = config_file::decode(text, KIND)?;
    let configured = document.authorizers.unwrap_or_default();
    let root = Field::new("authorizers");
    let mut errors = ErrorList::new();
    let mut absent = ErrorList::new();
    if configured.is_empty() {
        errors.push(Error::required(
            &root,
            "at least one authorization mode must be defined",
        ));
    }
    let mut types = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut links = Vec::new();
    let mut webhooks = Vec::new();
    for (index, authorizer) in configured.iter().enumerate() {
        let field = root.index(index);
        let Configured {
            kind,
            name,
            webhook,
        } = authorizer;
        let type_field = field.child("type");
        if kind.is_empty() {
            errors.push(Error::required(&type_field, ""));
            continue;
        }
        if !TYPES.contains(&kind.as_str()) {
            errors.push(Error::not_supported(&type_field, kind.as_str(), &TYPES));
            continue;
        }
        if kind != WEBHOOK && !types.insert(kind.clone()) {
            errors.push(Error::duplicate(&type_field, kind.as_str()));
            continue;
        }
        let name_field = field.child("name");
        if name.is_empty() {
            errors.push(Error::required(&name_field, ""));
        } else if !names.insert(name) {
            errors.push(Error::duplicate(&name_field, name.as_str()));
        } else if let [first, rest @ ..] = is_dns1123_subdomain(name).as_slice() {
            let mut reasons = first.clone();
            for reason in rest {
                reasons.push_str(", ");
                reasons.push_str(reason);
            }
            errors.push(Error::invalid(
                &name_field,
                name.as_str(),
                format!("authorizer name is invalid: {reasons}"),
            ));
        } else if kind != WEBHOOK && *name != kind.to_lowercase() {
            errors.push(Error::invalid(
                &name_field,
                name.as_str(),
                format!(
                    "expected name {} for authorizer {kind}",
                    kind.to_lowercase()
                ),
            ));
        }
        match (kind.as_str(), webhook) {
            (WEBHOOK, Some(webhook)) => {
                let settings = settings(name, webhook, &field, &mut errors, &mut absent);
                let file = webhook.connection_info.kube_config_file.clone();
                webhooks.push((links.len(), settings, file.unwrap_or_default()));
            }
            (WEBHOOK, None) => errors.push(Error::required(
                &field.child("webhook"),
                "required when type=Webhook",
            )),
            (_, Some(_)) => errors.push(Error::invalid(
                &field.child("webhook"),
                "non-null",
                "may only be specified when type=Webhook",
            )),
            ("AlwaysDeny", None) => links.push(Link::AlwaysDeny),
            ("Node", None) => links.push(Link::Node),
            _ => links.push(Link::Rbac),
        }
    }
    ConfigError::check(&errors)?;
    if let Some(message) = absent.aggregate() {
        return Err(ConfigError::Absent(message));
    }
    // Each webhook goes where it was named, counting those already put in before it.
    for (before, (position, settings, file)) in webhooks.into_iter().enumerate() {
        let remote = kubeconfig::load(Path::new(&file))?;
        let webhook = Webhook(WebhookAuthorizer::new(settings, remote));
        links.insert(before + position, Link::Webhook(webhook));
    }
    Ok((links, types))
}

/// An `AuthorizationConfiguration` file in use.
pub struct AuthorizationConfig {
    file: Watched,
    /// The built-in authorizers the server started with; no later content may drop one.
    required: BTreeSet<String>,
    /// Whether the content is valid and only waits for a file it names.
    waiting: bool,
}

impl AuthorizationConfig {
    /// # Errors
    /// When the file cannot be read or does not hold a valid configuration.
    pub fn open(path: &Path) -> Result<(Self, Vec<Link>), ConfigError> {
        let file = Watched::open(path)?;
        let (links, required) = chain(file.content())?;
        let config = Self {
            file,
            required,
            waiting: false,
        };
        Ok((config, links))
    }

    /// Waits for new content of the file and returns its authorizers. Content that is
    /// not valid is logged and changes nothing. Content that names a kubeconfig which
    /// cannot be used is tried again until it can be or the file changes.
    pub async fn changed(&mut self) -> Vec<Link> {
        loop {
            if !self.file.poll().await && !self.waiting {
                continue;
            }
            let reloaded = reload(self.file.content(), &self.required);
            self.waiting = matches!(
                reloaded,
                Err(ConfigError::Read { .. }
                    | ConfigError::Writable(_)
                    | ConfigError::Secret(_)
                    | ConfigError::Absent(_)
                    | ConfigError::Setup { .. })
            );
            match reloaded {
                Ok(links) => {
                    tracing::info!("the authorization configuration was reloaded");
                    return links;
                }
                Err(error) => {
                    tracing::error!(%error, "the authorization configuration is not reloaded");
                }
            }
        }
    }
}

fn reload(text: &[u8], required: &BTreeSet<String>) -> Result<Vec<Link>, ConfigError> {
    let (links, types) = chain(text)?;
    let missing: Vec<&str> = required.difference(&types).map(String::as_str).collect();
    if missing.is_empty() {
        Ok(links)
    } else {
        Err(ConfigError::Invalid(format!(
            "missing required types: [{}]",
            missing.join(" ")
        )))
    }
}

#[cfg(test)]
#[path = "configuration_tests.rs"]
mod tests;
