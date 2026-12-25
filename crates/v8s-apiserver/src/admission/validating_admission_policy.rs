use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::{Reason, Status, StatusCause};
use v8s_api::value::Value;
use v8s_cel::{Budget, RUNTIME_BUDGET};

use super::configuration::Compiled;
use super::equivalent::View;
use super::matching::{Criteria, is_admission_configuration};
use super::policy::{
    Binding, Expression, Failure, Inputs, Preamble, environment, equivalent_versions,
};
use super::{AsyncPlugin, BoxFuture, Outcome, Request};
use crate::authz::Authorizer;
use crate::limits;
use crate::registry::ResourceInfo;
use crate::settle::settled_with;

const POLICIES: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingadmissionpolicies",
);
const BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingadmissionpolicybindings",
);
const FAILURE_ANNOTATION: &str = "validation.policy.admission.k8s.io/validation_failure";
const MAX_VALIDATION_FAILURES: usize = 50;
const MAX_ANNOTATION_VALUE_BYTES: usize = 10 * 1024;
const MAX_MESSAGE_BYTES: usize = 5 * 1024;

struct Validation {
    expression: Expression,
    message: String,
    message_expression: Option<Expression>,
    reason: String,
}

struct Policy {
    name: String,
    fail_open: bool,
    /// `None` without `matchConstraints`: such a policy matches nothing.
    criteria: Option<Result<Criteria, String>>,
    param_kind: Option<Value>,
    preamble: Preamble,
    validations: Vec<Validation>,
    audit_annotations: Vec<(String, Expression)>,
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

fn entries<'a>(holder: &'a Value, field: &str) -> impl Iterator<Item = &'a Value> {
    holder
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn compile(policy: &Value) -> Policy {
    let spec = policy.get("spec").unwrap_or(&Value::Null);
    let preamble = Preamble::compile(spec, false);
    let with_authorizer = environment(&preamble.variable_names, true, false);
    let plain = environment(&preamble.variable_names, false, false);
    let validations = entries(spec, "validations")
        .map(|validation| Validation {
            expression: Expression::compile(&with_authorizer, text(validation, "expression")),
            message: text(validation, "message").to_owned(),
            message_expression: validation
                .get("messageExpression")
                .and_then(Value::as_str)
                .filter(|expression| !expression.is_empty())
                .map(|expression| Expression::compile(&plain, expression)),
            reason: text(validation, "reason").to_owned(),
        })
        .collect();
    let audit_annotations = entries(spec, "auditAnnotations")
        .map(|annotation| {
            (
                text(annotation, "key").to_owned(),
                Expression::compile(&plain, text(annotation, "valueExpression")),
            )
        })
        .collect();
    Policy {
        name: policy
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        fail_open: text(spec, "failurePolicy") == "Ignore",
        criteria: spec
            .get("matchConstraints")
            .filter(|constraints| constraints.is_object())
            .map(Criteria::of_match_resources),
        param_kind: spec
            .get("paramKind")
            .filter(|kind| kind.is_object())
            .cloned(),
        preamble,
        validations,
        audit_annotations,
    }
}

/// One validation that did not hold, or an error that counts as one.
#[derive(Clone)]
struct Denial {
    message: String,
    /// Empty stands for `Invalid`.
    reason: String,
    /// The index among the policy's validations, for the audit annotation.
    index: usize,
}

/// Evaluates the policies bound by ValidatingAdmissionPolicyBindings on the object as
/// it will be stored.
pub struct ValidatingAdmissionPolicy {
    authorizer: Arc<dyn Authorizer>,
    policies: Compiled<Policy>,
    bindings: Compiled<Binding>,
}

/// What the request's policies decided so far.
#[derive(Default, Clone)]
struct Verdict {
    /// The policy, the binding if one is to blame, and the denial.
    denied: Vec<(String, Option<String>, Denial)>,
    audited: Vec<Value>,
}

/// The reason and code a denial is answered with, by the reason its validation names.
pub(super) fn denial_answer(reason: &str) -> (Reason, u16) {
    match reason {
        "Unauthorized" => (Reason::Unauthorized, 401),
        "Forbidden" => (Reason::Forbidden, 403),
        "RequestEntityTooLarge" => (Reason::RequestEntityTooLarge, 413),
        _ => (Reason::Invalid, 422),
    }
}

impl ValidatingAdmissionPolicy {
    pub(super) fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self {
            authorizer,
            policies: Compiled::new(POLICIES, compile),
            bindings: Compiled::new(BINDINGS, Binding::parse),
        }
    }

    /// The outcome of one policy for one parameter object: the validations that did
    /// not hold and the audit annotations to publish.
    fn evaluate(
        policy: &Policy,
        inputs: &Inputs<'_>,
        param: &Value,
    ) -> (Vec<Denial>, Vec<(String, String)>) {
        let error = |message: String, index| -> Vec<Denial> {
            if policy.fail_open {
                Vec::new()
            } else {
                vec![Denial {
                    message,
                    reason: String::new(),
                    index,
                }]
            }
        };
        match policy.preamble.conditions.matches(inputs) {
            Ok(true) => {}
            Ok(false) => return (Vec::new(), Vec::new()),
            Err(message) => return (error(message, 0), Vec::new()),
        }
        let params = v8s_cel::Value::from_json(param);
        let variables = policy.preamble.lazy();
        let with_authorizer = inputs.activation(&params, Some(&variables), true);
        let plain = inputs.activation(&params, Some(&variables), false);
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline());
        let mut denials = Vec::new();
        let mut results = Vec::with_capacity(policy.validations.len());
        for validation in &policy.validations {
            match validation.expression.eval(&with_authorizer, &mut budget) {
                Err(Failure::OutOfBudget) => {
                    return (
                        error(Failure::OutOfBudget.message().to_owned(), 0),
                        Vec::new(),
                    );
                }
                result => results.push(result),
            }
        }
        for (index, (validation, result)) in policy.validations.iter().zip(results).enumerate() {
            match result {
                Ok(value) if value.as_bool() == Some(true) => {}
                Ok(_) => {
                    let evaluated = validation
                        .message_expression
                        .as_ref()
                        .and_then(|expression| expression.eval(&plain, &mut budget).ok())
                        .and_then(|value| value.as_str().map(|message| message.trim().to_owned()))
                        .filter(|message| {
                            message.len() <= MAX_MESSAGE_BYTES && !message.contains('\n')
                        })
                        .unwrap_or_default();
                    let message = match (evaluated.as_str(), validation.message.trim()) {
                        ("", "") => {
                            format!("failed expression: {}", validation.expression.source.trim())
                        }
                        ("", message) => message.to_owned(),
                        (message, _) => message.to_owned(),
                    };
                    denials.push(Denial {
                        message,
                        reason: validation.reason.clone(),
                        index,
                    });
                }
                Err(failure) => denials.extend(error(failure.message().to_owned(), index)),
            }
        }

        let mut annotations = Vec::new();
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline());
        for (key, expression) in &policy.audit_annotations {
            match expression.eval(&plain, &mut budget) {
                Ok(value) => match (value.as_str(), value.type_name()) {
                    (Some(text), _) => {
                        let text = text.trim();
                        if !text.is_empty() {
                            annotations.push((key.clone(), text.to_owned()));
                        }
                    }
                    (None, "null_type") => {}
                    (None, other) => denials.push(Denial {
                        message: format!(
                            "valueExpression '{}' resulted in unsupported return type: {other}. \
                             Return type must be either string or null.",
                            expression.source
                        ),
                        reason: String::new(),
                        index: 0,
                    }),
                },
                Err(failure) => denials.extend(error(failure.message().to_owned(), 0)),
            }
        }
        (denials, annotations)
    }

    async fn dispatch(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let policies = self.policies.load(request.registry)?;
        if policies.is_empty() {
            return Ok(());
        }
        let bindings = self.bindings.load(request.registry)?;
        let loaded = (policies.as_slice(), bindings.as_slice());
        let mut state = (Verdict::default(), std::mem::take(outcome));
        let gathered = self.gather(request, object, loaded, &mut state).await;
        let verdict;
        (verdict, *outcome) = state;
        gathered?;
        Self::conclude(request, object, verdict, outcome)
    }

    /// Evaluates the policies on every form of the request's resource they name.
    async fn gather(
        &self,
        request: &Request<'_>,
        object: &Value,
        loaded: (&[Arc<Policy>], &[Arc<Binding>]),
        state: &mut (Verdict, Outcome),
    ) -> Result<(), Status> {
        let collected = settled_with(state, |(verdict, outcome)| {
            let selected = (request, None);
            self.collect(selected, request, object, loaded, verdict, outcome)
        });
        collected.await??;
        let selecting = loaded
            .0
            .iter()
            .filter_map(|policy| policy.criteria.as_ref()?.as_ref().ok());
        for version in equivalent_versions(selecting, request) {
            let view = View::of(request, object, &version).await?;
            let asked = view.request(request);
            let selected = (request, Some(&version));
            let collected = settled_with(state, |(verdict, outcome)| {
                self.collect(selected, &asked, &view.object, loaded, verdict, outcome)
            });
            collected.await??;
        }
        Ok(())
    }

    /// Evaluates the policies that selected one form of the request's resource:
    /// `selected` is the request as it came and that form, `None` for the requested
    /// one; `request` and `object` are what the policies see.
    fn collect(
        &self,
        selected: (&Request<'_>, Option<&Arc<ResourceInfo>>),
        request: &Request<'_>,
        object: &Value,
        (policies, bindings): (&[Arc<Policy>], &[Arc<Binding>]),
        verdict: &mut Verdict,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let (original, version) = selected;
        let mut inputs = None;
        for policy in policies {
            let configuration_error = |verdict: &mut Verdict, binding: Option<&str>, e: String| {
                if !policy.fail_open {
                    let what = if binding.is_some() {
                        "binding"
                    } else {
                        "policy"
                    };
                    verdict.denied.push((
                        policy.name.clone(),
                        binding.map(str::to_owned),
                        Denial {
                            message: format!("failed to configure {what}: {e}"),
                            reason: String::new(),
                            index: 0,
                        },
                    ));
                }
            };
            let matched = match &policy.criteria {
                None => continue,
                Some(Err(_)) if version.is_some() => continue,
                Some(Err(e)) => Err(e.clone()),
                Some(Ok(criteria)) => {
                    if !criteria
                        .narrows_to(original)
                        .is_some_and(|matched| matched.is(version))
                    {
                        continue;
                    }
                    criteria
                        .selectors_match(request, object)
                        .map_err(|status| status.message)
                }
            };
            match matched {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    configuration_error(&mut *verdict, None, e);
                    continue;
                }
            }
            let mut published: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for binding in bindings.iter().filter(|b| b.policy == policy.name) {
                let params = binding.applies(original, object).and_then(|applies| {
                    if applies {
                        binding
                            .params(request, policy.param_kind.as_ref())
                            .map(Some)
                    } else {
                        Ok(None)
                    }
                });
                let params = match params {
                    Ok(Some(params)) => params,
                    Ok(None) => continue,
                    Err(e) => {
                        configuration_error(&mut *verdict, Some(binding.name.as_str()), e);
                        continue;
                    }
                };
                let inputs = match &inputs {
                    Some(inputs) => inputs,
                    None => inputs.insert(Inputs::new(request, object, &*self.authorizer)?),
                };
                for param in &params {
                    let (denials, annotations) = Self::evaluate(policy, inputs, param);
                    for denial in denials {
                        for action in &binding.actions {
                            match action.as_str() {
                                "Deny" => verdict.denied.push((
                                    policy.name.clone(),
                                    Some(binding.name.clone()),
                                    Denial {
                                        message: denial.message.clone(),
                                        reason: denial.reason.clone(),
                                        index: denial.index,
                                    },
                                )),
                                "Audit" => verdict.audited.push(json!({
                                    "message": denial.message,
                                    "policy": binding.policy,
                                    "binding": binding.name,
                                    "expressionIndex": denial.index,
                                    "validationActions": binding.actions,
                                })),
                                "Warn" => outcome.warnings.push(format!(
                                    "Validation failed for ValidatingAdmissionPolicy '{}' with \
                                     binding '{}': {}",
                                    policy.name, binding.name, denial.message
                                )),
                                _ => {}
                            }
                        }
                    }
                    for (key, mut value) in annotations {
                        let mut end = value.len().min(MAX_ANNOTATION_VALUE_BYTES);
                        while !value.is_char_boundary(end) {
                            end -= 1;
                        }
                        value.truncate(end);
                        let values = published.entry(key).or_default();
                        if !values.contains(&value) {
                            values.push(value);
                        }
                    }
                }
            }
            for (key, values) in published {
                outcome
                    .audit_annotations
                    .push((format!("{}/{key}", policy.name), values.join(", ")));
            }
        }

        Ok(())
    }

    /// Publishes what the policies found and refuses the request if one denied it.
    fn conclude(
        request: &Request<'_>,
        object: &Value,
        mut verdict: Verdict,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !verdict.audited.is_empty() {
            verdict.audited.truncate(MAX_VALIDATION_FAILURES);
            outcome.audit_annotations.push((
                FAILURE_ANNOTATION.to_owned(),
                Value::Array(verdict.audited).to_string(),
            ));
        }
        let Some((policy, binding, denial)) = verdict.denied.into_iter().next() else {
            return Ok(());
        };
        let message = match binding {
            Some(binding) => format!(
                "ValidatingAdmissionPolicy '{policy}' with binding '{binding}' denied request: {}",
                denial.message
            ),
            None => format!(
                "ValidatingAdmissionPolicy '{policy}' denied request: {}",
                denial.message
            ),
        };
        let mut status = request.forbidden(object, &message);
        (status.reason, status.code) = denial_answer(&denial.reason);
        if let Some(details) = &mut status.details {
            details.causes.push(StatusCause {
                message,
                ..StatusCause::default()
            });
        }
        Err(status)
    }
}

impl AsyncPlugin for ValidatingAdmissionPolicy {
    fn name(&self) -> &'static str {
        "ValidatingAdmissionPolicy"
    }

    fn validate<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        if is_admission_configuration(request) {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.dispatch(request, object, outcome))
    }
}
