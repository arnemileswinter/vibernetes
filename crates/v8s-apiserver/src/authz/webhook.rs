//! Authorization by a webhook: the SubjectAccessReviews it answers, the conditions that
//! keep requests from it, what its failures mean and how long its answers hold.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use serde_json::{Map, Value, json};
use v8s_api::schema::OwnedSchema;
use v8s_api::selector::{FieldSelector, Operator, Selector};
use v8s_cel::{Activation, Budget, Env, MATCH_CONDITIONS_BUDGET, Program, Type};

use super::{Attributes, Authorization, Authorizer, Decision};
use crate::expiring::Expiring;
use crate::remote::{CallError, Remote};
use crate::settle::Asker;

const MAX_CACHED_ANSWERS: usize = 8192;
/// Bytes of a question with its answer; longer ones are not kept. A client chooses most
/// of the question: its names, groups and extra fields as well as what it asks for.
const MAX_CACHED_BYTES: usize = 10_000;

const REQUEST: &str = "request";

/// The version of the reviews a webhook speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewVersion {
    V1,
    V1Beta1,
}

impl ReviewVersion {
    pub fn api_version(self) -> &'static str {
        match self {
            Self::V1 => "authorization.k8s.io/v1",
            Self::V1Beta1 => "authorization.k8s.io/v1beta1",
        }
    }
}

/// `request` of a match condition: a `v1` SubjectAccessReviewSpec.
static REQUEST_SCHEMA: LazyLock<Option<OwnedSchema>> = LazyLock::new(|| {
    let text = || json!({"type": "string"});
    let texts = || json!({"type": "array", "items": text()});
    let selector = || {
        json!({"type": "object", "properties": {
            "rawSelector": text(),
            "requirements": {"type": "array", "items": {"type": "object", "properties": {
                "key": text(), "operator": text(), "values": texts(),
            }}},
        }})
    };
    let schema = json!({"type": "object", "properties": {
        "user": text(),
        "groups": texts(),
        "uid": text(),
        "extra": {"type": "object", "additionalProperties": texts()},
        "nonResourceAttributes": {"type": "object", "properties": {
            "path": text(), "verb": text(),
        }},
        "resourceAttributes": {"type": "object", "properties": {
            "namespace": text(),
            "verb": text(),
            "group": text(),
            "version": text(),
            "resource": text(),
            "subresource": text(),
            "name": text(),
            "fieldSelector": selector(),
            "labelSelector": selector(),
        }},
    }});
    OwnedSchema::from_openapi(&schema).ok()
});

/// One `matchConditions` entry.
#[derive(Debug)]
pub(crate) struct MatchCondition {
    source: String,
    program: Program,
}

impl MatchCondition {
    /// # Errors
    /// With what is wrong with the expression.
    pub fn compile(source: &str) -> Result<Self, String> {
        let schema = REQUEST_SCHEMA
            .as_ref()
            .ok_or_else(|| "the type of the request is not usable".to_owned())?;
        let program = Env::new()
            .variable(REQUEST, Type::Schema(schema.root()))
            .compile(source)
            .map_err(|e| format!("compilation failed: {}", e.message))?;
        match program.output() {
            None | Some("bool") => Ok(Self {
                source: source.to_owned(),
                program,
            }),
            Some(other) => Err(format!("must evaluate to bool but got {other}")),
        }
    }
}

/// Whether the webhook is to be asked about `request`. A condition that is false decides
/// before one that fails.
fn matches(conditions: &[MatchCondition], request: &Value) -> Result<bool, String> {
    if conditions.is_empty() {
        return Ok(true);
    }
    let schema = REQUEST_SCHEMA
        .as_ref()
        .ok_or_else(|| "the type of the request is not usable".to_owned())?;
    let value = v8s_cel::Value::from_json_typed(request, schema.root());
    let activation = Activation::new().bind(REQUEST, value);
    let mut budget = Budget::new(MATCH_CONDITIONS_BUDGET).with_deadline(crate::limits::deadline());
    let mut errors = Vec::new();
    for MatchCondition { source, program } in conditions {
        match program.eval(&activation, &mut budget) {
            Ok(value) => match value.as_bool() {
                Some(true) => {}
                Some(false) => return Ok(false),
                None => errors.push(format!(
                    "cel evaluation error: expression '{source}' eval result type should be \
                     bool but got {}",
                    value.type_name()
                )),
            },
            Err(error) => errors.push(format!(
                "cel evaluation error: expression '{source}' resulted in error: {error}"
            )),
        }
    }
    if errors.is_empty() {
        Ok(true)
    } else {
        Err(errors.join(", "))
    }
}

/// The terms of a field selector. A selector only narrows a request, so one that cannot
/// be read is left out: the webhook then judges the wider request.
fn field_requirements(selector: &str) -> Vec<Value> {
    let Ok(selector) = FieldSelector::parse(selector) else {
        return Vec::new();
    };
    selector
        .requirements()
        .iter()
        .map(|requirement| {
            let operator = match requirement.operator {
                Operator::NotEquals | Operator::NotIn => "NotIn",
                _ => "In",
            };
            json!({
                "key": &*requirement.field,
                "operator": operator,
                "values": [&*requirement.value],
            })
        })
        .collect()
}

/// As [`field_requirements`], for a label selector.
fn label_requirements(selector: &str) -> Vec<Value> {
    let Ok(selector) = Selector::parse(selector) else {
        return Vec::new();
    };
    selector
        .requirements()
        .iter()
        .filter_map(|requirement| {
            let operator = match requirement.operator() {
                Operator::Equals | Operator::DoubleEquals | Operator::In => "In",
                Operator::NotEquals | Operator::NotIn => "NotIn",
                Operator::Exists => "Exists",
                Operator::DoesNotExist => "DoesNotExist",
                Operator::GreaterThan | Operator::LessThan => return None,
            };
            let mut term = json!({"key": requirement.key(), "operator": operator});
            let values: Vec<&str> = requirement.values().collect();
            if !values.is_empty() {
                term["values"] = values.into();
            }
            Some(term)
        })
        .collect()
}

/// The `v1` SubjectAccessReviewSpec of a request, with every text field, empty or not.
fn review_spec(attributes: &Attributes<'_>) -> Value {
    let user = attributes.user;
    let mut spec = json!({
        "user": user.name,
        "uid": user.uid,
        "groups": user.groups,
        "extra": user.extra,
    });
    if attributes.is_resource_request {
        let mut resource = json!({
            "namespace": attributes.namespace,
            "verb": attributes.verb,
            "group": attributes.api_group,
            "version": attributes.api_version,
            "resource": attributes.resource,
            "subresource": attributes.subresource,
            "name": attributes.name,
        });
        for (name, requirements) in [
            (
                "fieldSelector",
                field_requirements(attributes.field_selector),
            ),
            (
                "labelSelector",
                label_requirements(attributes.label_selector),
            ),
        ] {
            if !requirements.is_empty() {
                resource[name] = json!({"requirements": requirements});
            }
        }
        spec["resourceAttributes"] = resource;
    } else {
        spec["nonResourceAttributes"] = json!({
            "path": attributes.path,
            "verb": attributes.verb,
        });
    }
    spec
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

/// The spec as it is sent: without empty fields, and named as the version names them.
fn wire_spec(spec: Value, version: ReviewVersion) -> Value {
    let Value::Object(fields) = spec else {
        return spec;
    };
    let attributes = ["resourceAttributes", "nonResourceAttributes"];
    let mut wire = Map::new();
    for (name, mut value) in fields {
        if attributes.contains(&name.as_str()) {
            if let Value::Object(inner) = &mut value {
                inner.retain(|_, value| !is_blank(value));
            }
        } else if is_blank(&value) {
            continue;
        }
        let name = match version {
            ReviewVersion::V1Beta1 if name == "groups" => "group".to_owned(),
            _ => name,
        };
        wire.insert(name, value);
    }
    Value::Object(wire)
}

/// What a webhook answered.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Answer {
    decision: Decision,
    reason: String,
    /// What is wrong with an answer that decides nevertheless.
    error: &'static str,
}

/// Reads the review a webhook returned. An answer that says two things at once is a
/// refusal, and one that is no answer an error.
fn answer(body: &[u8], version: ReviewVersion) -> Result<Answer, String> {
    let review: Value =
        serde_json::from_slice(body).map_err(|_| "the response is not JSON".to_owned())?;
    let expected = [
        ("kind", "SubjectAccessReview"),
        ("apiVersion", version.api_version()),
    ];
    for (name, expected) in expected {
        match review.get(name) {
            None => {}
            Some(Value::String(found)) if found == expected => {}
            Some(_) => return Err(format!("the response is not a {expected}")),
        }
    }
    let status = review
        .get("status")
        .filter(|status| status.is_object())
        .ok_or_else(|| "the response has no status".to_owned())?;
    let flag = |name: &str| match status.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("status.{name} is not a boolean")),
    };
    let (allowed, denied) = (flag("allowed")?, flag("denied")?);
    if !denied && !is_blank(status.get("conditionalDecision").unwrap_or(&Value::Null)) {
        return Err(
            "webhook subject access review returned unrequested conditional decision".to_owned(),
        );
    }
    let decision = match (denied, allowed) {
        (true, _) => Decision::Deny,
        (false, true) => Decision::Allow,
        (false, false) => Decision::NoOpinion,
    };
    let reason = status.get("reason").and_then(Value::as_str).unwrap_or("");
    let error = if allowed && denied {
        "webhook subject access review returned both allow and deny response"
    } else {
        ""
    };
    Ok(Answer {
        decision,
        reason: reason.to_owned(),
        error,
    })
}

/// How a webhook is used.
pub(crate) struct Settings {
    pub name: String,
    pub timeout: Duration,
    /// How long an answer that allows holds, and one that does not. Zero is not at all.
    pub authorized_ttl: Duration,
    pub unauthorized_ttl: Duration,
    pub version: ReviewVersion,
    /// What a failure means: `Deny` or `NoOpinion`.
    pub on_failure: Decision,
    pub conditions: Vec<MatchCondition>,
}

/// Why there is no answer.
#[derive(Debug, Clone)]
enum Unanswered {
    /// The webhook was not asked, because too many wait for it already.
    Busy,
    Failed(String),
}

struct Shared {
    settings: Settings,
    remote: Remote,
    answers: Expiring<String, Answer>,
}

impl Shared {
    async fn ask(&self, key: String) -> Result<Answer, Unanswered> {
        let version = self.settings.version;
        let body = format!(
            r#"{{"apiVersion":"{}","kind":"SubjectAccessReview","metadata":{{}},"spec":{key},"status":{{"allowed":false}}}}"#,
            version.api_version()
        );
        let body = self
            .remote
            .post(body.into(), self.settings.timeout)
            .await
            .map_err(|error| match error {
                CallError::Busy => Unanswered::Busy,
                error => Unanswered::Failed(error.to_string()),
            })?;
        let answer = answer(&body, version).map_err(Unanswered::Failed)?;
        if key.len() + answer.reason.len() <= MAX_CACHED_BYTES {
            let ttl = match answer.decision {
                Decision::Allow => self.settings.authorized_ttl,
                Decision::Deny | Decision::NoOpinion => self.settings.unauthorized_ttl,
            };
            self.answers.put(key, answer.clone(), ttl);
        }
        Ok(answer)
    }
}

pub(crate) struct WebhookAuthorizer {
    shared: Arc<Shared>,
    asker: Asker,
}

impl WebhookAuthorizer {
    pub fn new(settings: Settings, remote: Remote) -> Self {
        Self {
            shared: Arc::new(Shared {
                settings,
                remote,
                answers: Expiring::new(MAX_CACHED_ANSWERS),
            }),
            asker: Asker::new(),
        }
    }

    /// The log gets the error. The caller is told only which authorizer failed: the error
    /// can name hosts and quote what they answered.
    fn failed(&self, error: &str) -> Authorization {
        let Settings {
            name, on_failure, ..
        } = &self.shared.settings;
        tracing::error!(authorizer = name, error, "an authorization webhook failed");
        Authorization {
            decision: *on_failure,
            reason: String::new(),
            error: format!("authorizer {name:?} could not decide"),
        }
    }
}

impl Authorizer for WebhookAuthorizer {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let settings = &self.shared.settings;
        let spec = review_spec(attributes);
        match matches(&settings.conditions, &spec) {
            Ok(true) => {}
            Ok(false) => return Authorization::no_opinion(""),
            Err(error) => return self.failed(&error),
        }
        let key = wire_spec(spec, settings.version).to_string();
        let answer = self.shared.answers.get(&key).map(Ok).or_else(|| {
            self.asker.ask(&key, || {
                let (shared, key) = (Arc::clone(&self.shared), key.clone());
                async move { shared.ask(key).await }
            })
        });
        match answer {
            Some(Ok(answer)) => Authorization {
                decision: answer.decision,
                reason: answer.reason,
                error: answer.error.to_owned(),
            },
            Some(Err(Unanswered::Failed(error))) => self.failed(&error),
            // The policy is about failures of the webhook. This is none, and whoever
            // fills the queue must not get a decision without it.
            Some(Err(Unanswered::Busy)) => {
                let name = &settings.name;
                tracing::error!(
                    authorizer = name,
                    "too many calls of a webhook are in flight"
                );
                Authorization {
                    decision: Decision::Deny,
                    reason: String::new(),
                    error: format!("authorizer {name:?} is overloaded"),
                }
            }
            // Not an answer yet; see `settle`.
            None => Authorization {
                decision: Decision::Deny,
                reason: String::new(),
                error: format!("authorizer {:?} was not asked", settings.name),
            },
        }
    }
}

#[cfg(test)]
#[path = "webhook_tests.rs"]
mod tests;
