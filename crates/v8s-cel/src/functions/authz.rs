//! The Kubernetes authorizer library: `authorizer.group(g).resource(r).check(verb)`.

use ::std::sync::Arc;

use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain};

use super::{Cx, Function, Library, new_string, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

/// Answers the authorization checks expressions make. The check runs while the
/// expression is evaluated, so it must not block for long.
pub trait Authorizer: Send + Sync {
    fn check(&self, check: &AccessCheck) -> Decision;
}

/// One check an expression asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessCheck {
    /// The service account to check instead of the request's user, as
    /// `(namespace, name)`.
    pub service_account: Option<(String, String)>,
    pub verb: String,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A non-resource path; the verb is an HTTP method in lower case.
    Path(String),
    Resource(ResourceTarget),
}

/// A resource to check, in any version of its group. Empty strings stand for "not
/// set".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResourceTarget {
    pub group: String,
    pub resource: String,
    pub subresource: String,
    pub namespace: String,
    pub name: String,
    /// Unparsed, as the expression gave it.
    pub field_selector: String,
    /// Unparsed, as the expression gave it.
    pub label_selector: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
    /// Set when the authorizer failed to decide.
    pub error: Option<String>,
}

type ServiceAccount = Option<(String, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authz {
    Authorizer(ServiceAccount),
    Path(ServiceAccount, String),
    Group(ServiceAccount, String),
    Resource(ServiceAccount, ResourceTarget),
    Decision(Decision),
}

impl Authz {
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::Authorizer(_) => "kubernetes.authorization.Authorizer",
            Self::Path(..) => "kubernetes.authorization.PathCheck",
            Self::Group(..) => "kubernetes.authorization.GroupCheck",
            Self::Resource(..) => "kubernetes.authorization.ResourceCheck",
            Self::Decision(_) => "kubernetes.authorization.Decision",
        }
    }
}

/// The value of the `authorizer` variable.
pub(crate) fn root() -> Value {
    Value::Authz(Arc::new(Authz::Authorizer(None)))
}

fn authz(value: &Value) -> Result<&Authz> {
    match value {
        Value::Authz(authz) => Ok(authz),
        _ => Err(EvalError::NoOverload),
    }
}

fn wrap(authz: Authz) -> Result {
    Ok(Value::Authz(Arc::new(authz)))
}

fn path(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Authz::Authorizer(account) = authz(&args[0])? else {
        return Err(EvalError::NoOverload);
    };
    let path = string(&args[1])?;
    if path.trim().is_empty() {
        return Err(EvalError::new("path must not be empty"));
    }
    wrap(Authz::Path(account.clone(), path.to_owned()))
}

fn group(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Authz::Authorizer(account) = authz(&args[0])? else {
        return Err(EvalError::NoOverload);
    };
    wrap(Authz::Group(account.clone(), string(&args[1])?.to_owned()))
}

fn service_account(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Authz::Authorizer(_) = authz(&args[0])? else {
        return Err(EvalError::NoOverload);
    };
    let (namespace, name) = (string(&args[1])?, string(&args[2])?);
    if !is_dns1123_subdomain(name).is_empty() {
        return Err(EvalError::new("Invalid service account name"));
    }
    if !is_dns1123_label(namespace).is_empty() {
        return Err(EvalError::new("Invalid service account namespace"));
    }
    wrap(Authz::Authorizer(Some((
        namespace.to_owned(),
        name.to_owned(),
    ))))
}

fn resource(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Authz::Group(account, group) = authz(&args[0])? else {
        return Err(EvalError::NoOverload);
    };
    let resource = string(&args[1])?;
    if resource.trim().is_empty() {
        return Err(EvalError::new("resource must not be empty"));
    }
    wrap(Authz::Resource(
        account.clone(),
        ResourceTarget {
            group: group.clone(),
            resource: resource.to_owned(),
            ..ResourceTarget::default()
        },
    ))
}

fn refine(args: &[Value], set: fn(&mut ResourceTarget, String)) -> Result {
    let Authz::Resource(account, target) = authz(&args[0])? else {
        return Err(EvalError::NoOverload);
    };
    let mut target = target.clone();
    set(&mut target, string(&args[1])?.to_owned());
    wrap(Authz::Resource(account.clone(), target))
}

fn subresource(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    refine(args, |target, value| target.subresource = value)
}

fn namespace(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    refine(args, |target, value| target.namespace = value)
}

fn name(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    refine(args, |target, value| target.name = value)
}

fn field_selector(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    refine(args, |target, value| target.field_selector = value)
}

fn label_selector(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    refine(args, |target, value| target.label_selector = value)
}

fn check(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (account, target) = match authz(&args[0])? {
        Authz::Path(account, path) => (account, Target::Path(path.clone())),
        Authz::Resource(account, target) => (account, Target::Resource(target.clone())),
        _ => return Err(EvalError::NoOverload),
    };
    let verb = string(&args[1])?.to_owned();
    let Some(authorizer) = cx.authorizer else {
        return Err(EvalError::new("no authorizer is available"));
    };
    let decision = authorizer.check(&AccessCheck {
        service_account: account.clone(),
        verb,
        target,
    });
    wrap(Authz::Decision(decision))
}

fn decision(value: &Value) -> Result<&Decision> {
    match authz(value)? {
        Authz::Decision(decision) => Ok(decision),
        _ => Err(EvalError::NoOverload),
    }
}

fn allowed(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let decision = decision(&args[0])?;
    Ok(Value::Bool(decision.allowed && decision.error.is_none()))
}

fn reason(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, &*decision(&args[0])?.reason)
}

fn errored(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(decision(&args[0])?.error.is_some()))
}

fn error(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, decision(&args[0])?.error.as_deref().unwrap_or(""))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::member("path", 2..=2, path).of(Library::Authz),
    Function::member("group", 2..=2, group).of(Library::Authz),
    Function::member("serviceAccount", 3..=3, service_account).of(Library::Authz),
    Function::member("resource", 2..=2, resource).of(Library::Authz),
    Function::member("subresource", 2..=2, subresource).of(Library::Authz),
    Function::member("namespace", 2..=2, namespace).of(Library::Authz),
    Function::member("name", 2..=2, name).of(Library::Authz),
    Function::member("fieldSelector", 2..=2, field_selector).of(Library::Authz),
    Function::member("labelSelector", 2..=2, label_selector).of(Library::Authz),
    Function::member("check", 2..=2, check).of(Library::Authz),
    Function::member("allowed", 1..=1, allowed).of(Library::Authz),
    Function::member("reason", 1..=1, reason).of(Library::Authz),
    Function::member("errored", 1..=1, errored).of(Library::Authz),
    Function::member("error", 1..=1, error).of(Library::Authz),
];
