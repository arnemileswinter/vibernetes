use std::collections::BTreeSet;
use std::sync::Arc;

use v8s_api::apply::FieldManager;
use v8s_api::ident::GroupVersionResource;
use v8s_api::patch::json as json_patch;
use v8s_api::schema::Floats;
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::{MAX_REQUEST_BODY, Value};
use v8s_cel::{Budget, NotJson, RUNTIME_BUDGET};

use super::equivalent::View;
use super::manifests::Directory;
use super::matching::{Criteria, Matched};
use super::policy::{
    Binding, Expression, Failure, Inputs, Policies, Preamble, environment, with_bindings,
};
use super::{AsyncPlugin, BoxFuture, Operation, Outcome, Request};
use crate::authz::Authorizer;
use crate::limits;
use crate::settle::settled_with;

const POLICIES: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingadmissionpolicies",
);
const BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingadmissionpolicybindings",
);
const MAX_COPY_BYTES: usize = MAX_REQUEST_BODY;
/// Never stored, like the time of its entry: the merge is not a claim of ownership.
const MERGE_MANAGER: &str = "admission-policy";

enum Mutation {
    /// The expression yields the fields to set, merged like an apply configuration.
    Apply(Expression),
    /// The expression yields a list of JSON patch operations.
    JsonPatch(Expression),
    Unknown(String),
}

struct Policy {
    name: String,
    fail_open: bool,
    criteria: Option<Result<Criteria, String>>,
    param_kind: Option<Value>,
    preamble: Preamble,
    mutations: Vec<Mutation>,
    reinvoke_if_needed: bool,
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

fn compile(policy: &Value) -> Policy {
    let spec = policy.get("spec").unwrap_or(&Value::Null);
    let preamble = Preamble::compile(spec, true);
    let env = environment(&preamble.variable_names, true, true);
    let expression = |mutation: &Value, field: &str| {
        Expression::compile(
            &env,
            mutation
                .pointer(&format!("/{field}/expression"))
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )
    };
    let mutations = spec
        .get("mutations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|mutation| match text(mutation, "patchType") {
            "ApplyConfiguration" => Mutation::Apply(expression(mutation, "applyConfiguration")),
            "JSONPatch" => Mutation::JsonPatch(expression(mutation, "jsonPatch")),
            other => Mutation::Unknown(other.to_owned()),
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
        mutations,
        reinvoke_if_needed: text(spec, "reinvocationPolicy") == "IfNeeded",
    }
}

/// Which policy bindings run again when the object changed after they saw it.
#[derive(Debug, Default, Clone)]
pub struct Reinvocation {
    last_output: Option<Value>,
    previously_invoked: BTreeSet<String>,
    reinvoke: BTreeSet<String>,
}

impl Reinvocation {
    fn require_previously_invoked(&mut self) {
        self.reinvoke.append(&mut self.previously_invoked);
    }
}

/// Applies the mutations of the policies bound by MutatingAdmissionPolicyBindings, in
/// the order of the policies' names and then of the bindings'.
pub struct MutatingAdmissionPolicy {
    authorizer: Arc<dyn Authorizer>,
    policies: Policies<Policy>,
}

impl MutatingAdmissionPolicy {
    /// # Errors
    /// With what is wrong with the manifests in `directory`.
    pub(super) fn new(
        authorizer: Arc<dyn Authorizer>,
        directory: Option<Directory>,
    ) -> Result<Self, String> {
        Ok(Self {
            authorizer,
            policies: Policies::new(POLICIES, BINDINGS, compile, directory)?,
        })
    }

    /// The object after the policy's mutations for one parameter object, or `None`
    /// when the match conditions keep the policy away.
    fn mutate(
        policy: &Policy,
        request: &Request<'_>,
        inputs: &mut Inputs<'_>,
        object: &Value,
        param: &Value,
    ) -> Result<Option<Value>, Failure> {
        if !policy.preamble.conditions.matches(inputs)? {
            return Ok(None);
        }
        let params = v8s_cel::Value::from_json(param);
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline());
        let mut current = object.clone();
        for mutation in &policy.mutations {
            // Each mutation sees what the ones before it made of the object.
            inputs.set_object(&current);
            let variables = policy.preamble.lazy();
            let activation = inputs.activation(&params, Some(&variables), true);
            let evaluate = |expression: &Expression, budget: &mut Budget| {
                let value = expression.eval(&activation, budget)?;
                value.to_json().map_err(|e| {
                    let message = format!("expression '{}': {e}", expression.source);
                    match e {
                        NotJson::Kind(_) => Failure::Error(message),
                        NotJson::TooLarge | NotJson::TooDeep => Failure::Unknown(message),
                    }
                })
            };
            current = match mutation {
                Mutation::Apply(expression) => {
                    let mut patch = evaluate(expression, &mut budget)?;
                    if !patch.is_object() {
                        return Err(Failure::Error(format!(
                            "expression '{}' must evaluate to an object",
                            expression.source
                        )));
                    }
                    let api_version = match request.kind.group.as_str() {
                        "" => request.kind.version.to_string(),
                        group => format!("{group}/{}", request.kind.version),
                    };
                    patch["apiVersion"] = api_version.as_str().into();
                    patch["kind"] = request.kind.kind.as_str().into();
                    let info = request
                        .registry
                        .resource(request.resource)
                        .map_err(|status| status.message)?;
                    let form = info.form(Some(request.subresource));
                    // The options of a connect request are of no form.
                    let schema = form.schema.filter(|_| request.kind == form.kind);
                    let managed = current.pointer("/metadata/managedFields").cloned();
                    let mut merged =
                        FieldManager::new(schema, &api_version, request.kind.kind.as_str())
                            .apply(
                                Some(&current),
                                &patch,
                                MERGE_MANAGER,
                                true,
                                Time::from_unix(0),
                            )
                            .map_err(|status| status.message)?;
                    if let Some(metadata) =
                        merged.get_mut("metadata").and_then(Value::as_object_mut)
                    {
                        match managed {
                            Some(managed) => metadata.insert("managedFields".to_owned(), managed),
                            None => metadata.remove("managedFields"),
                        };
                    }
                    merged
                }
                Mutation::JsonPatch(expression) => {
                    let patch = evaluate(expression, &mut budget)?;
                    json_patch::apply(&current, patch.to_string().as_bytes(), MAX_COPY_BYTES)
                        .map_err(|e| format!("JSON Patch: {e}"))?
                }
                Mutation::Unknown(kind) => {
                    return Err(format!("unsupported patch type {kind:?}").into());
                }
            };
        }
        Ok(Some(current))
    }

    async fn dispatch(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let loaded = self.policies.load(request)?;
        if loaded.is_empty() {
            return Ok(());
        }
        if outcome.reinvocation && outcome.policies.last_output.as_ref() != Some(&*object) {
            outcome.policies.require_previously_invoked();
        }
        for (policy, bindings) in with_bindings(&loaded) {
            let matched = match &policy.criteria {
                None => continue,
                Some(Err(e)) => Err(e.clone()),
                Some(Ok(criteria)) => match criteria.narrows_to(request) {
                    None => continue,
                    Some(matched) => criteria
                        .selectors_match(request, object)
                        .map(|selected| selected.then_some(matched))
                        .map_err(|status| status.message),
                },
            };
            let matched = match matched {
                Ok(Some(matched)) => matched,
                Ok(None) => continue,
                Err(_) if policy.fail_open => continue,
                Err(e) => {
                    return Err(request.forbidden(
                        object,
                        format_args!(
                            "MutatingAdmissionPolicy '{}' failed to configure policy: {e}",
                            policy.name
                        ),
                    ));
                }
            };
            match matched {
                Matched::Requested => {
                    self.settle(policy, bindings, request, request, object, outcome)
                        .await?;
                }
                // A policy that named another form of the resource mutates the object
                // in that form.
                Matched::Equivalent(version) => {
                    let view = View::of(request, object, &version).await?;
                    let asked = view.request(request);
                    let mut seen = view.object.clone();
                    self.settle(policy, bindings, request, &asked, &mut seen, outcome)
                        .await?;
                    if seen != view.object {
                        *object = view.back(seen).await?;
                    }
                }
            }
        }
        outcome.policies.last_output = Some(object.clone());
        Ok(())
    }

    async fn settle(
        &self,
        policy: &Policy,
        bindings: &[Arc<Binding>],
        original: &Request<'_>,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let mut state = (std::mem::take(object), std::mem::take(outcome));
        let applied = settled_with(&mut state, |(object, outcome)| {
            self.apply(policy, bindings, original, request, object, outcome)
        })
        .await;
        (*object, *outcome) = state;
        applied?
    }

    /// Runs one policy through its bindings. `original` is the request as it came,
    /// `request` and `object` what the policy sees.
    fn apply(
        &self,
        policy: &Policy,
        bindings: &[Arc<Binding>],
        original: &Request<'_>,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let mut inputs = None;
        for binding in bindings.iter().filter(|b| b.policy == policy.name) {
            let key = format!("{}/{}", policy.name, binding.name);
            if outcome.reinvocation && !outcome.policies.reinvoke.contains(&key) {
                continue;
            }
            let denied = |object: &Value, e: String| {
                request.forbidden(
                    object,
                    format_args!(
                        "MutatingAdmissionPolicy '{}' with binding '{}' denied request: {e}",
                        policy.name, binding.name
                    ),
                )
            };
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
                Err(_) if policy.fail_open => continue,
                Err(e) => {
                    return Err(denied(object, format!("failed to configure binding: {e}")));
                }
            };
            let inputs = match &mut inputs {
                Some(inputs) => inputs,
                None => inputs.insert(Inputs::new(request, object, &*self.authorizer)?),
            };
            let mut changed = false;
            for param in &params {
                let mutated = Self::mutate(policy, request, inputs, object, param);
                // CEL has numbers of its own: a whole one is an integer.
                let mutated = mutated.and_then(|mut mutated| {
                    if let Some(mutated) = &mut mutated {
                        request.reshape(mutated, Floats::Converted)?;
                    }
                    Ok(mutated)
                });
                match mutated {
                    Ok(Some(mutated)) => {
                        changed |= mutated != *object;
                        *object = mutated;
                    }
                    Ok(None) => {}
                    Err(Failure::Unknown(e)) => return Err(denied(object, e)),
                    Err(_) if policy.fail_open => {}
                    Err(e) => return Err(denied(object, e.message().to_owned())),
                }
                inputs.set_object(object);
            }
            if changed {
                outcome.policies.require_previously_invoked();
                outcome.mutated_externally = true;
            }
            if policy.reinvoke_if_needed {
                outcome.policies.previously_invoked.insert(key);
            }
        }
        Ok(())
    }
}

impl AsyncPlugin for MutatingAdmissionPolicy {
    fn name(&self) -> &'static str {
        "MutatingAdmissionPolicy"
    }

    fn admit<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a mut Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        let skipped = self.policies.skip(request)
            || request.operation == Operation::Delete
            || object.is_null();
        if skipped {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.dispatch(request, object, outcome))
    }
}
