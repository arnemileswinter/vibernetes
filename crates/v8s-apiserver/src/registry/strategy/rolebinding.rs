//! RoleBindings and ClusterRoleBindings: defaults, validation and the check that a
//! writer binds only roles whose permissions they hold or may bind.

use serde_json::json;
use v8s_api::ident::GroupResource;
use v8s_api::meta::validation::{ValidateNameFn, is_path_segment_name, name_is_path_segment};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};
use crate::authz::rbac::{
    API_GROUP, RoleRef, RuleError, confirm_no_escalation, may_bind, role_rules,
};
use crate::registry::objectmeta::meta_str;

pub struct RoleBinding {
    pub cluster: bool,
}

static COLUMNS: [Column; 6] = [
    NAME_COLUMN,
    Column {
        name: "Role",
        kind: "string",
        format: "",
        description: "Role is the role being referenced.",
        priority: 0,
    },
    AGE_COLUMN,
    Column {
        name: "Users",
        kind: "string",
        format: "",
        description: "Users in the roleBinding",
        priority: 1,
    },
    Column {
        name: "Groups",
        kind: "string",
        format: "",
        description: "Groups in the roleBinding",
        priority: 1,
    },
    Column {
        name: "ServiceAccounts",
        kind: "string",
        format: "",
        description: "ServiceAccounts in the roleBinding",
        priority: 1,
    },
];

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn subjects(object: &Value) -> &[Value] {
    object
        .get("subjects")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn role_ref(object: &Value) -> RoleRef {
    RoleRef {
        api_group: text(object, "/roleRef/apiGroup").to_owned(),
        kind: text(object, "/roleRef/kind").to_owned(),
        name: text(object, "/roleRef/name").to_owned(),
    }
}

impl RoleBinding {
    fn resource(&self) -> &'static str {
        if self.cluster {
            "clusterrolebindings"
        } else {
            "rolebindings"
        }
    }
}

impl Strategy for RoleBinding {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_path_segment
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let of_kind = |kind: &str| -> Value {
            subjects(object)
                .iter()
                .filter(|subject| text(subject, "/kind") == kind)
                .map(|subject| match text(subject, "/namespace") {
                    namespace if kind == "ServiceAccount" => {
                        format!("{namespace}/{}", text(subject, "/name"))
                    }
                    _ => text(subject, "/name").to_owned(),
                })
                .collect::<Vec<_>>()
                .join(", ")
                .into()
        };
        let role = format!(
            "{}/{}",
            text(object, "/roleRef/kind"),
            text(object, "/roleRef/name")
        );
        vec![
            role.into(),
            of_kind("User"),
            of_kind("Group"),
            of_kind("ServiceAccount"),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(reference) = object.get_mut("roleRef").and_then(Value::as_object_mut) {
            let group = reference.entry("apiGroup").or_insert_with(|| "".into());
            if group.as_str().is_some_and(str::is_empty) {
                *group = API_GROUP.into();
            }
        }
        let subjects = object.get_mut("subjects").and_then(Value::as_array_mut);
        for subject in subjects.into_iter().flatten() {
            let kind = text(subject, "/kind").to_owned();
            let Some(subject) = subject.as_object_mut() else {
                continue;
            };
            let unset = subject
                .get("apiGroup")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty);
            if unset && matches!(kind.as_str(), "User" | "Group") {
                subject.insert("apiGroup".to_owned(), json!(API_GROUP));
            }
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        self.prepare_for_create(ctx, object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        let path = Path::new("roleRef");
        let reference = role_ref(object);
        if reference.api_group != API_GROUP {
            errors.push(Error::not_supported(
                &path.child("apiGroup"),
                reference.api_group.as_str(),
                &[API_GROUP],
            ));
        }
        let kinds: &[&str] = if self.cluster {
            &["ClusterRole"]
        } else {
            &["Role", "ClusterRole"]
        };
        if !kinds.contains(&reference.kind.as_str()) {
            errors.push(Error::not_supported(
                &path.child("kind"),
                reference.kind.as_str(),
                kinds,
            ));
        }
        if reference.name.is_empty() {
            errors.push(Error::required(&path.child("name"), ""));
        } else {
            for message in is_path_segment_name(&reference.name) {
                errors.push(Error::invalid(
                    &path.child("name"),
                    reference.name.as_str(),
                    message,
                ));
            }
        }
        for (index, subject) in subjects(object).iter().enumerate() {
            let path = Path::new("subjects").index(index);
            let (kind, group) = (text(subject, "/kind"), text(subject, "/apiGroup"));
            if text(subject, "/name").is_empty() {
                errors.push(Error::required(&path.child("name"), ""));
            }
            match kind {
                "ServiceAccount" => {
                    if !group.is_empty() {
                        errors.push(Error::not_supported(&path.child("apiGroup"), group, &[""]));
                    }
                    if self.cluster && text(subject, "/namespace").is_empty() {
                        errors.push(Error::required(&path.child("namespace"), ""));
                    }
                }
                "User" | "Group" => {
                    if group != API_GROUP {
                        errors.push(Error::not_supported(
                            &path.child("apiGroup"),
                            group,
                            &[API_GROUP],
                        ));
                    }
                }
                other => errors.push(Error::not_supported(
                    &path.child("kind"),
                    other,
                    &["ServiceAccount", "User", "Group"],
                )),
            }
        }
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = self.validate(ctx, object);
        if object.get("roleRef") != old.get("roleRef") {
            errors.push(Error::invalid(
                &Path::new("roleRef"),
                object
                    .get("roleRef")
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                "cannot change roleRef",
            ));
        }
        errors
    }

    fn admit(&self, ctx: &Context<'_>, object: &Value, old: Option<&Value>) -> Result<(), Status> {
        let unchanged = |old: &Value| {
            old.get("roleRef") == object.get("roleRef")
                && old.get("subjects") == object.get("subjects")
        };
        if old.is_some_and(unchanged) {
            return Ok(());
        }
        let (name, namespace) = (meta_str(object, "name"), meta_str(object, "namespace"));
        let reference = role_ref(object);
        if may_bind(&ctx.registry.authorizer(), ctx.user, &reference, namespace) {
            return Ok(());
        }
        let rules = role_rules(ctx.registry, &reference, namespace).map_err(|e| match e {
            RuleError::ClusterRoleNotFound(role) => {
                Status::not_found(&GroupResource::new(API_GROUP, "clusterroles"), &role)
            }
            RuleError::RoleNotFound(role) => {
                Status::not_found(&GroupResource::new(API_GROUP, "roles"), &role)
            }
            other => Status::internal_error(other),
        })?;
        confirm_no_escalation(ctx.registry, ctx.user, namespace, &rules).map_err(|e| {
            Status::forbidden(&GroupResource::new(API_GROUP, self.resource()), name, e)
        })
    }
}
