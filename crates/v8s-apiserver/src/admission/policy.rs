//! What the validating and the mutating admission policy plugin share: compiled
//! expressions, the variables they see, bindings and their parameters.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use v8s_api::ident::{GroupVersionResource, parse_api_version};
use v8s_api::selector::LabelSelector;
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_cel::{
    AccessCheck, Activation, Budget, Decision, Env, EvalError, LazyVariables, Program, Target, Type,
};

use super::Request;
use super::configuration::Compiled;
use super::manifests::{Directory, Manifests, name};
use super::matching::{Criteria, Matched, is_admission_configuration};
use super::plugin_configuration::decode;
use super::webhook::admission_request;
use crate::authz::{Attributes, Authorizer};
use crate::limits;
use crate::registry::{Registry, ResourceInfo, UserInfo};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

const OUT_OF_BUDGET: &str = "validation failed due to running out of cost budget, no further \
                             validation rules will be run";

/// The environment policy expressions compile in. `variables` are the names of the
/// policy's variables an expression may refer to.
pub(super) fn environment(variables: &[String], authorizer: bool, mutation: bool) -> Env<'static> {
    Env::new()
        .variable("object", Type::Dyn)
        .variable("oldObject", Type::Dyn)
        .variable("request", Type::AdmissionRequest)
        .variable("params", Type::Dyn)
        .variable("namespaceObject", Type::Namespace)
        .lazy_variables("variables", variables.iter().cloned())
        .authorizer(authorizer)
        .mutation(mutation)
}

/// Why an expression has no result.
pub(super) enum Failure {
    /// The request's expressions together spent more than they may.
    OutOfBudget,
    Error(String),
    /// Its evaluation was given up. That is no error of the expression, so a
    /// `failurePolicy` of `Ignore` does not cover it.
    Unknown(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::Error(error)
    }
}

impl Failure {
    pub(super) fn message(&self) -> &str {
        match self {
            Self::OutOfBudget => OUT_OF_BUDGET,
            Self::Error(message) | Self::Unknown(message) => message,
        }
    }
}

/// An expression from a policy, compiled once per stored state of the policy.
pub(super) struct Expression {
    pub(super) source: String,
    program: Result<Program, String>,
}

impl Expression {
    pub(super) fn compile(env: &Env<'_>, source: &str) -> Self {
        Self {
            source: source.to_owned(),
            program: env.compile(source).map_err(|e| e.message),
        }
    }

    pub(super) fn program(&self) -> Option<&Program> {
        self.program.as_ref().ok()
    }

    pub(super) fn eval(
        &self,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<v8s_cel::Value, Failure> {
        let program = self
            .program
            .as_ref()
            .map_err(|e| Failure::Error(format!("compilation error: {e}")))?;
        program.eval(activation, budget).map_err(|e| match e {
            EvalError::BudgetExhausted => Failure::OutOfBudget,
            other => {
                let message = format!("expression '{}' resulted in error: {other}", self.source);
                if other.is_unknown() {
                    Failure::Unknown(message)
                } else {
                    Failure::Error(message)
                }
            }
        })
    }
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

/// The `matchConditions` of a policy or webhook.
pub(super) struct Conditions(Vec<Expression>);

impl Conditions {
    pub(super) fn compile(holder: &Value, env: &Env<'_>) -> Self {
        Self(
            entries(holder, "matchConditions")
                .map(|condition| Expression::compile(env, text(condition, "expression")))
                .collect(),
        )
    }

    /// Whether every condition holds, or may hold as far as is known. A condition that is
    /// false decides before one that fails.
    pub(super) fn matches(&self, inputs: &Inputs<'_>) -> Result<bool, String> {
        if self.0.is_empty() {
            return Ok(true);
        }
        let mut budget =
            Budget::new(v8s_cel::MATCH_CONDITIONS_BUDGET).with_deadline(limits::deadline());
        let activation = inputs.activation(&v8s_cel::Value::from_json(&Value::Null), None, true);
        let mut errors = Vec::new();
        for condition in &self.0 {
            match condition.eval(&activation, &mut budget) {
                Ok(value) if value.as_bool() == Some(false) => return Ok(false),
                Ok(_) | Err(Failure::Unknown(_)) => {}
                Err(failure) => errors.push(failure.message().to_owned()),
            }
        }
        match errors.as_slice() {
            [] => Ok(true),
            [one] => Err(one.clone()),
            many => Err(format!("[{}]", many.join(", "))),
        }
    }
}

/// The `variables` and `matchConditions` of a policy.
pub(super) struct Preamble {
    pub(super) variable_names: Vec<String>,
    variables: Vec<Expression>,
    pub(super) conditions: Conditions,
}

impl Preamble {
    pub(super) fn compile(spec: &Value, mutation: bool) -> Self {
        let mut variable_names = Vec::new();
        let mut variables = Vec::new();
        for variable in entries(spec, "variables") {
            // A variable sees the ones written before it.
            let env = environment(&variable_names, true, mutation);
            variables.push(Expression::compile(&env, text(variable, "expression")));
            variable_names.push(text(variable, "name").to_owned());
        }
        Self {
            variable_names,
            variables,
            conditions: Conditions::compile(spec, &environment(&[], true, false)),
        }
    }

    /// The variables for one evaluation; they are computed when first used.
    pub(super) fn lazy(&self) -> LazyVariables<'_> {
        LazyVariables::new(
            self.variable_names
                .iter()
                .zip(&self.variables)
                .filter_map(|(name, variable)| Some((name.as_str(), variable.program()?))),
        )
    }
}

/// Answers `authorizer` checks of an expression for the request's user.
pub(super) struct ForUser<'a> {
    authorizer: &'a dyn Authorizer,
    user: &'a UserInfo,
}

impl v8s_cel::Authorizer for ForUser<'_> {
    fn check(&self, check: &AccessCheck) -> Decision {
        let account;
        let user = match &check.service_account {
            Some((namespace, name)) => {
                account = UserInfo {
                    name: format!("system:serviceaccount:{namespace}:{name}"),
                    groups: vec![
                        "system:serviceaccounts".to_owned(),
                        format!("system:serviceaccounts:{namespace}"),
                        "system:authenticated".to_owned(),
                    ],
                    ..UserInfo::default()
                };
                &account
            }
            None => self.user,
        };
        let blank = Attributes {
            user,
            verb: &check.verb,
            is_resource_request: false,
            path: "",
            namespace: "",
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            name: "",
            field_selector: "",
            label_selector: "",
        };
        let attributes = match &check.target {
            Target::Path(path) => Attributes { path, ..blank },
            Target::Resource(resource) => Attributes {
                is_resource_request: true,
                namespace: &resource.namespace,
                api_group: &resource.group,
                api_version: "*",
                resource: &resource.resource,
                subresource: &resource.subresource,
                name: &resource.name,
                field_selector: &resource.field_selector,
                label_selector: &resource.label_selector,
                ..blank
            },
        };
        let authorization = self.authorizer.authorize(&attributes);
        Decision {
            allowed: authorization.is_allowed(),
            reason: authorization.reason,
            error: None,
        }
    }
}

/// What every expression of a request sees.
pub(super) struct Inputs<'a> {
    object: v8s_cel::Value,
    old_object: v8s_cel::Value,
    request: v8s_cel::Value,
    namespace: v8s_cel::Value,
    authorizer: ForUser<'a>,
}

impl<'a> Inputs<'a> {
    /// For the match conditions of a webhook, which do not see the namespace.
    pub(super) fn of_webhook(
        request: &'a Request<'a>,
        object: &Value,
        authorizer: &'a dyn Authorizer,
    ) -> Self {
        let old = request.old_object.unwrap_or(&Value::Null);
        Self {
            object: v8s_cel::Value::from_json(object),
            old_object: v8s_cel::Value::from_json(old),
            request: v8s_cel::Value::from_json(&admission_request(request, object, "")),
            namespace: v8s_cel::Value::from_json(&Value::Null),
            authorizer: ForUser {
                authorizer,
                user: request.user,
            },
        }
    }

    pub(super) fn new(
        request: &'a Request<'a>,
        object: &Value,
        authorizer: &'a dyn Authorizer,
    ) -> Result<Self, Status> {
        let namespace = if request.namespace.is_empty() || request.is_resource("", "namespaces") {
            Value::Null
        } else {
            request
                .get(&NAMESPACES, None, request.namespace)?
                .ok_or_else(|| Status::not_found(&NAMESPACES.group_resource(), request.namespace))?
        };
        let old = request.old_object.unwrap_or(&Value::Null);
        Ok(Self {
            object: v8s_cel::Value::from_json(object),
            old_object: v8s_cel::Value::from_json(old),
            request: v8s_cel::Value::from_json(&admission_request(request, object, "")),
            namespace: v8s_cel::Value::from_json(&namespace),
            authorizer: ForUser {
                authorizer,
                user: request.user,
            },
        })
    }

    /// Replaces `object` after a mutation.
    pub(super) fn set_object(&mut self, object: &Value) {
        self.object = v8s_cel::Value::from_json(object);
    }

    pub(super) fn activation<'b>(
        &'b self,
        params: &v8s_cel::Value,
        variables: Option<&'b LazyVariables<'b>>,
        authorizer: bool,
    ) -> Activation<'b> {
        let mut activation = Activation::new()
            .bind("object", self.object.clone())
            .bind("oldObject", self.old_object.clone())
            .bind("request", self.request.clone())
            .bind("params", params.clone())
            .bind("namespaceObject", self.namespace.clone());
        if let Some(variables) = variables {
            activation = activation.bind_lazy("variables", variables);
        }
        if authorizer {
            activation = activation.authorizer(&self.authorizer);
        }
        activation
    }
}

/// The other forms of the request's resource that criteria select, each once. What
/// selected one of them sees the request in that form.
pub(super) fn equivalent_versions<'a>(
    criteria: impl Iterator<Item = &'a Criteria>,
    request: &Request<'_>,
) -> Vec<Arc<ResourceInfo>> {
    let mut versions: Vec<Arc<ResourceInfo>> = Vec::new();
    for criteria in criteria {
        if let Some(Matched::Equivalent(version)) = criteria.narrows_to(request)
            && !versions.iter().any(|known| known.gvr == version.gvr)
        {
            versions.push(version);
        }
    }
    versions
}

/// The configuration of one of the policy plugins.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyConfiguration {
    #[serde(default)]
    static_manifests_dir: PathBuf,
}

/// The directory that the configuration of a policy plugin, a `kind`, names.
///
/// # Errors
/// When the value is of another kind or does not name a directory.
pub(super) fn manifest_directory(
    value: Value,
    kind: &str,
    registry: &Registry,
) -> Result<Option<Directory>, String> {
    let configuration: PolicyConfiguration = decode(value, ("apiserver.config.k8s.io/v1", kind))?;
    Directory::open(&configuration.static_manifests_dir, registry)
}

/// Policies and the bindings that can bind them.
pub(super) struct Bound<P> {
    pub(super) policies: Vec<Arc<P>>,
    pub(super) bindings: Vec<Arc<Binding>>,
}

/// Each policy with the bindings that can bind it.
pub(super) fn with_bindings<P>(loaded: &[Arc<Bound<P>>]) -> Vec<(&P, &[Arc<Binding>])> {
    loaded
        .iter()
        .flat_map(|bound| {
            let bindings = bound.bindings.as_slice();
            bound
                .policies
                .iter()
                .map(move |policy| (&**policy, bindings))
        })
        .collect()
}

/// The policies of one kind: those in the operator's files, then those of the API.
/// Neither's bindings bind the other's policies.
pub(super) struct Policies<P> {
    manifests: Option<Manifests<Bound<P>>>,
    policies: Compiled<P>,
    bindings: Compiled<Binding>,
}

/// Checks what only manifests are held to: they use no parameters, and their bindings
/// are for policies among them.
fn check_manifests(policies: &[Value], bindings: &[Value]) -> Result<(), String> {
    let has = |object: &Value, pointer: &str| {
        object
            .pointer(pointer)
            .is_some_and(|field| !field.is_null())
    };
    for policy in policies {
        if has(policy, "/spec/paramKind") {
            return Err(format!(
                "policy {:?}: spec.paramKind is not supported for static manifests",
                name(policy)
            ));
        }
    }
    for binding in bindings {
        let policy = text(binding.get("spec").unwrap_or(&Value::Null), "policyName");
        if has(binding, "/spec/paramRef") {
            return Err(format!(
                "binding {:?}: spec.paramRef is not supported for static manifests",
                name(binding)
            ));
        }
        if !policies.iter().any(|known| name(known) == policy) {
            return Err(format!(
                "binding {:?} references policy {policy:?} which does not exist in the manifest \
                 directory",
                name(binding)
            ));
        }
    }
    Ok(())
}

impl<P: Send + Sync + 'static> Policies<P> {
    /// # Errors
    /// With what is wrong with the manifests in `directory`.
    pub(super) fn new(
        policies: GroupVersionResource,
        bindings: GroupVersionResource,
        compile: fn(&Value) -> P,
        directory: Option<Directory>,
    ) -> Result<Self, String> {
        let load = |directory| {
            let resources = vec![policies.clone(), bindings.clone()];
            Manifests::load(directory, resources, move |objects| {
                let [policies, bindings] = objects else {
                    return Err("expected policies and bindings".to_owned());
                };
                check_manifests(policies, bindings)?;
                Ok(Bound {
                    policies: policies.iter().map(|p| Arc::new(compile(p))).collect(),
                    bindings: bindings
                        .iter()
                        .map(|b| Arc::new(Binding::parse(b)))
                        .collect(),
                })
            })
        };
        Ok(Self {
            manifests: directory.map(load).transpose()?,
            policies: Compiled::new(policies, compile),
            bindings: Compiled::new(bindings, Binding::parse),
        })
    }

    /// Whether no policy may see the request: those of the API do not see writes of
    /// policies and webhook configurations.
    pub(super) fn skip(&self, request: &Request<'_>) -> bool {
        self.manifests.is_none() && is_admission_configuration(request)
    }

    /// The policies that may see the request.
    pub(super) fn load(&self, request: &Request<'_>) -> Result<Vec<Arc<Bound<P>>>, Status> {
        let mut found: Vec<_> = self.manifests.iter().map(Manifests::current).collect();
        if !is_admission_configuration(request) {
            let policies = self.policies.load(request.registry)?;
            if !policies.is_empty() {
                let bindings = self.bindings.load(request.registry)?;
                found.push(Arc::new(Bound { policies, bindings }));
            }
        }
        found.retain(|bound| !bound.policies.is_empty());
        Ok(found)
    }
}

/// A policy binding: which policy, narrowed to which requests, with which parameters.
pub(super) struct Binding {
    pub(super) name: String,
    pub(super) policy: String,
    pub(super) criteria: Result<Criteria, String>,
    param_ref: Option<Value>,
    /// Only on bindings of validating policies.
    pub(super) actions: Vec<String>,
}

impl Binding {
    pub(super) fn parse(binding: &Value) -> Self {
        let spec = binding.get("spec").unwrap_or(&Value::Null);
        Self {
            name: binding
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            policy: text(spec, "policyName").to_owned(),
            criteria: match spec.get("matchResources") {
                Some(resources) if resources.is_object() => Criteria::of_match_resources(resources),
                _ => Ok(Criteria::everything()),
            },
            param_ref: spec.get("paramRef").filter(|r| r.is_object()).cloned(),
            actions: entries(spec, "validationActions")
                .filter_map(|action| action.as_str().map(str::to_owned))
                .collect(),
        }
    }

    /// Whether the binding applies; one without `matchResources` narrows nothing.
    pub(super) fn applies(&self, request: &Request<'_>, object: &Value) -> Result<bool, String> {
        let criteria = self.criteria.as_ref().map_err(Clone::clone)?;
        Ok(criteria.narrows_to(request).is_some()
            && criteria
                .selectors_match(request, object)
                .map_err(|status| status.message)?)
    }

    /// The parameter objects the policy is evaluated with, one evaluation each. A
    /// policy without parameters is evaluated once with none.
    pub(super) fn params(
        &self,
        request: &Request<'_>,
        param_kind: Option<&Value>,
    ) -> Result<Vec<Value>, String> {
        let (Some(kind), Some(reference)) = (param_kind, &self.param_ref) else {
            return Ok(vec![Value::Null]);
        };
        let (api_version, kind) = (text(kind, "apiVersion"), text(kind, "kind"));
        let info = parse_api_version(api_version)
            .ok()
            .and_then(|(group, version)| {
                request.registry.catalog().iter().find(|info| {
                    info.gvk.group == group && info.gvk.version == version && info.gvk.kind == kind
                })
            })
            .ok_or_else(|| format!("paramKind kind `{api_version}.{kind}` not known"))?;
        let namespace = if info.namespaced {
            match (text(reference, "namespace"), request.namespace) {
                ("", "") => {
                    return Err(
                        "cannot use namespaced paramRef in policy binding that matches \
                                cluster-scoped resources"
                            .to_owned(),
                    );
                }
                ("", namespace) | (namespace, _) => Some(namespace),
            }
        } else if text(reference, "namespace").is_empty() {
            None
        } else {
            return Err(
                "paramRef.namespace must not be provided for a cluster-scoped `paramKind`"
                    .to_owned(),
            );
        };
        let selector = reference.get("selector").filter(|s| !s.is_null());
        let found = match (text(reference, "name"), selector) {
            ("", None) => return Err("one of name or selector must be provided".to_owned()),
            ("", Some(selector)) => {
                let selector = serde_json::from_value::<LabelSelector>(selector.clone())
                    .map_err(|e| e.to_string())?
                    .as_selector()
                    .map_err(|e| e.to_string())?;
                request
                    .list(&info.gvr, namespace)
                    .map_err(|status| status.message)?
                    .into_iter()
                    .filter(|param| selector.matches(&super::matching::labels(param)))
                    .collect()
            }
            (_, Some(_)) => {
                return Err("paramRef.name and paramRef.selector are mutually exclusive".to_owned());
            }
            (name, None) => request
                .get(&info.gvr, namespace, name)
                .map_err(|status| status.message)?
                .into_iter()
                .collect::<Vec<_>>(),
        };
        if found.is_empty() && text(reference, "parameterNotFoundAction") == "Deny" {
            return Err(
                "no params found for policy binding with `Deny` parameterNotFoundAction".to_owned(),
            );
        }
        Ok(found)
    }
}
