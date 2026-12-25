//! Who writes an admission policy or one of its bindings must be able to read the
//! parameters it refers to: a policy shows what it reads in its messages.

use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::Context;
use super::access::{field, string};
use crate::authz::{Attributes, Authorizer};

const ALL: &str = "*";

/// The group, version and resource a `paramKind` stands for, each `*` as far as the kind
/// does not say: then the author needs the right for all of them.
fn target(ctx: &Context<'_>, param_kind: &Value) -> (String, String, String) {
    let (api_version, kind) = (string(param_kind, "apiVersion"), string(param_kind, "kind"));
    let parts: Vec<&str> = api_version.split('/').collect();
    let (group, version) = match parts[..] {
        [version] if !version.is_empty() => ("", version),
        [group, version] if !group.is_empty() && !version.is_empty() => (group, version),
        _ => return (ALL.to_owned(), ALL.to_owned(), ALL.to_owned()),
    };
    let resource = ctx
        .registry
        .catalog()
        .iter()
        .find(|info| {
            info.gvk.group == group && info.gvk.version == version && info.gvk.kind == kind
        })
        .map_or_else(|| ALL.to_owned(), |info| info.gvr.resource.to_string());
    (group.to_owned(), version.to_owned(), resource)
}

fn spec_field<'a>(object: &'a Value, key: &str) -> Option<&'a Value> {
    object.get("spec").and_then(|spec| field(spec, key))
}

fn policy_name(binding: &Value) -> &str {
    binding
        .get("spec")
        .map_or("", |spec| string(spec, "policyName"))
}

fn may_read(
    ctx: &Context<'_>,
    verb: &str,
    (group, version, resource): &(String, String, String),
    namespace: &str,
    name: &str,
) -> bool {
    let attributes = Attributes {
        user: ctx.user,
        verb,
        is_resource_request: true,
        path: "",
        namespace,
        api_group: group,
        api_version: version,
        resource,
        subresource: "",
        name,
        field_selector: "",
        label_selector: "",
    };
    ctx.registry
        .authorizer()
        .authorize(&attributes)
        .is_allowed()
}

/// A policy's `paramKind`, when it is new to the policy, must be one whose objects the
/// author may all get.
pub(super) fn authorize_param_kind(
    ctx: &Context<'_>,
    object: &Value,
    old: Option<&Value>,
) -> ErrorList {
    let Some(kind) = spec_field(object, "paramKind") else {
        return ErrorList::new();
    };
    if old.and_then(|old| spec_field(old, "paramKind")) == Some(kind) {
        return ErrorList::new();
    }
    if may_read(ctx, "get", &target(ctx, kind), ALL, ALL) {
        return ErrorList::new();
    }
    let detail = format!(
        "user {} must have \"get\" permission on all objects of the referenced paramKind \
         (kind={}, apiVersion={})",
        ctx.user.name,
        string(kind, "kind"),
        string(kind, "apiVersion"),
    );
    Error::forbidden(&Path::new("spec").child("paramKind"), detail).into()
}

/// A binding's `paramRef`, when it or the policy is new to the binding, must name what
/// the author may read: the one object, or all that a selector could match.
/// `policies` is the resource of the policies the binding binds.
pub(super) fn authorize_param_ref(
    ctx: &Context<'_>,
    object: &Value,
    old: Option<&Value>,
    policies: &GroupVersionResource,
) -> ErrorList {
    let Some(param_ref) = spec_field(object, "paramRef") else {
        return ErrorList::new();
    };
    let unchanged = |old: &Value| {
        spec_field(old, "paramRef") == Some(param_ref) && policy_name(old) == policy_name(object)
    };
    if old.is_some_and(unchanged) {
        return ErrorList::new();
    }
    let policy: Option<Value> = ctx
        .registry
        .get(&ResourceRef::cluster(policies.clone(), policy_name(object)))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let param_kind = policy
        .as_ref()
        .and_then(|policy| spec_field(policy, "paramKind"));
    let all = || (ALL.to_owned(), ALL.to_owned(), ALL.to_owned());
    let wanted = param_kind.map_or_else(all, |kind| target(ctx, kind));
    let name = string(param_ref, "name");
    let verb = if name.is_empty() { "list" } else { "get" };
    if may_read(ctx, verb, &wanted, string(param_ref, "namespace"), name) {
        return ErrorList::new();
    }
    let user = &ctx.user.name;
    let everything = format!(
        "to determine minimum required permissions and user {user} does not have \"{verb}\" \
         permission for all groups, versions and resources"
    );
    let detail = match (&policy, param_kind) {
        (None, _) => format!("unable to get policy {} {everything}", policy_name(object)),
        (Some(_), Some(kind)) if wanted.2 == ALL => format!(
            "unable to resolve paramKind {}.{} {everything}",
            string(kind, "apiVersion"),
            string(kind, "kind"),
        ),
        _ => format!(
            "user {user} does not have \"{verb}\" permission on the object referenced by paramRef"
        ),
    };
    Error::forbidden(&Path::new("spec").child("paramRef"), detail).into()
}
