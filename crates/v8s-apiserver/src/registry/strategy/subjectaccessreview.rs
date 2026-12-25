//! SubjectAccessReview and LocalSubjectAccessReview: asks the authorizer whether a named
//! subject may do something. Nothing is stored.

use serde_json::json;
use v8s_api::ident::GroupKind;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::{Context, Strategy};
use crate::authn::UserInfo;
use crate::authz::{Attributes, Authorizer, Decision};
use crate::registry::objectmeta::meta_str;

pub struct SubjectAccessReview {
    pub local: bool,
}

pub(super) const GROUP: &str = "authorization.k8s.io";

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A selector of the review as the raw string a request would carry.
fn selector(attributes: &Value, name: &str) -> String {
    let Some(selector) = attributes.get(name) else {
        return String::new();
    };
    if let Some(raw) = selector.get("rawSelector").and_then(Value::as_str) {
        return raw.to_owned();
    }
    let requirements = selector.get("requirements").and_then(Value::as_array);
    let mut terms = Vec::new();
    for requirement in requirements.into_iter().flatten() {
        let key = text(requirement, "/key");
        let values: Vec<&str> = requirement
            .get("values")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        match (text(requirement, "/operator"), values.as_slice()) {
            ("In", [value]) => terms.push(format!("{key}={value}")),
            ("NotIn", [value]) => terms.push(format!("{key}!={value}")),
            ("In", values) => terms.push(format!("{key} in ({})", values.join(","))),
            ("NotIn", values) => terms.push(format!("{key} notin ({})", values.join(","))),
            ("Exists", _) => terms.push(key.to_owned()),
            ("DoesNotExist", _) => terms.push(format!("!{key}")),
            _ => {}
        }
    }
    terms.join(",")
}

/// Checks that the spec asks about exactly one of a resource and a path.
pub(super) fn spec_errors(kind: &str, object: &Value) -> Result<(), Status> {
    let spec = object.get("spec").cloned().unwrap_or_default();
    let resource = spec.get("resourceAttributes").is_some_and(Value::is_object);
    let path = spec
        .get("nonResourceAttributes")
        .is_some_and(Value::is_object);
    let field = Path::new("spec");
    let mut errors = ErrorList::new();
    if resource && path {
        errors.push(Error::invalid(
            &field.child("nonResourceAttributes"),
            "",
            "cannot be specified in combination with resourceAttributes",
        ));
    } else if !resource && !path {
        errors.push(Error::invalid(
            &field.child("resourceAttributes"),
            "",
            "exactly one of nonResourceAttributes or resourceAttributes must be specified",
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Status::invalid(&GroupKind::new(GROUP, kind), "", &errors))
    }
}

/// Authorizes what the spec describes for `user` and writes the review's status.
pub(super) fn decide(authorizer: &dyn Authorizer, user: &UserInfo, object: &mut Value) {
    let spec = object.get("spec").cloned().unwrap_or_default();
    let (field_selector, label_selector);
    let attributes = if let Some(resource) = spec.get("resourceAttributes") {
        field_selector = selector(resource, "fieldSelector");
        label_selector = selector(resource, "labelSelector");
        Attributes {
            user,
            verb: text(resource, "/verb"),
            is_resource_request: true,
            path: "",
            namespace: text(resource, "/namespace"),
            api_group: text(resource, "/group"),
            api_version: text(resource, "/version"),
            resource: text(resource, "/resource"),
            subresource: text(resource, "/subresource"),
            name: text(resource, "/name"),
            field_selector: &field_selector,
            label_selector: &label_selector,
        }
    } else {
        Attributes {
            user,
            verb: text(&spec, "/nonResourceAttributes/verb"),
            is_resource_request: false,
            path: text(&spec, "/nonResourceAttributes/path"),
            namespace: "",
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            name: "",
            field_selector: "",
            label_selector: "",
        }
    };
    let authorization = authorizer.authorize(&attributes);
    let mut status = json!({"allowed": authorization.is_allowed()});
    if authorization.decision == Decision::Deny {
        status["denied"] = true.into();
    }
    if !authorization.reason.is_empty() {
        status["reason"] = authorization.reason.into();
    }
    object["status"] = status;
}

fn strings(spec: &Value, name: &str) -> Vec<String> {
    let values = spec.get(name).and_then(Value::as_array);
    values
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

impl Strategy for SubjectAccessReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        let kind = if self.local {
            "LocalSubjectAccessReview"
        } else {
            "SubjectAccessReview"
        };
        if let Err(status) = spec_errors(kind, object) {
            return Some(Err(status));
        }
        let spec = object.get("spec").cloned().unwrap_or_default();
        let user = UserInfo {
            name: text(&spec, "/user").to_owned(),
            uid: text(&spec, "/uid").to_owned(),
            groups: strings(&spec, "groups"),
            extra: spec
                .get("extra")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(key, _)| (key.clone(), strings(&spec["extra"], key)))
                .collect(),
        };
        let mut errors = ErrorList::new();
        if user.name.is_empty() && user.groups.is_empty() {
            errors.push(Error::invalid(
                &Path::new("spec").child("user"),
                "",
                "at least one of user or group must be specified",
            ));
        }
        let namespace = text(&spec, "/resourceAttributes/namespace");
        if self.local && namespace != meta_str(object, "namespace") {
            errors.push(Error::invalid(
                &Path::new("spec")
                    .child("resourceAttributes")
                    .child("namespace"),
                namespace,
                "must match metadata.namespace",
            ));
        }
        if !errors.is_empty() {
            return Some(Err(Status::invalid(
                &GroupKind::new(GROUP, kind),
                "",
                &errors,
            )));
        }
        decide(&ctx.registry.authorizer(), &user, object);
        Some(Ok(()))
    }
}
