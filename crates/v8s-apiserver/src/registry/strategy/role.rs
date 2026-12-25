//! Roles and ClusterRoles: rule validation and the check that a writer grants only
//! what they hold.

use v8s_api::ident::GroupResource;
use v8s_api::meta::validation::{ValidateNameFn, name_is_path_segment};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::{Column, Context, Strategy};
use crate::authz::Attributes;
use crate::authz::rbac::{API_GROUP, PolicyRule, confirm_no_escalation, may_escalate};
use crate::registry::objectmeta::meta_str;

pub struct Role {
    pub cluster: bool,
}

pub(super) static CREATED_AT_COLUMNS: [Column; 2] = [
    super::NAME_COLUMN,
    Column {
        name: "Created At",
        kind: "string",
        format: "",
        description: "CreationTimestamp is a timestamp representing the server time when this \
                      object was created.",
        priority: 0,
    },
];

pub(super) fn created_at(object: &Value) -> Vec<Value> {
    vec![
        object
            .pointer("/metadata/creationTimestamp")
            .cloned()
            .unwrap_or_default(),
    ]
}

pub(super) fn rules(object: &Value) -> Vec<PolicyRule> {
    object
        .get("rules")
        .cloned()
        .and_then(|rules| serde_json::from_value(rules).ok())
        .unwrap_or_default()
}

impl Role {
    fn resource(&self) -> &'static str {
        if self.cluster {
            "clusterroles"
        } else {
            "roles"
        }
    }
}

impl Strategy for Role {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_path_segment
    }

    fn columns(&self) -> &'static [Column] {
        &CREATED_AT_COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        created_at(object)
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        let path = Path::new("rules");
        for (index, rule) in rules(object).iter().enumerate() {
            let path = path.index(index);
            if rule.verbs.is_empty() {
                errors.push(Error::required(
                    &path.child("verbs"),
                    "verbs must contain at least one value",
                ));
            }
            if !rule.non_resource_urls.is_empty() {
                if !self.cluster {
                    errors.push(Error::invalid(
                        &path.child("nonResourceURLs"),
                        rule.non_resource_urls.join(","),
                        "namespaced rules cannot apply to non-resource URLs",
                    ));
                }
                if !rule.api_groups.is_empty()
                    || !rule.resources.is_empty()
                    || !rule.resource_names.is_empty()
                {
                    errors.push(Error::invalid(
                        &path.child("nonResourceURLs"),
                        rule.non_resource_urls.join(","),
                        "rules cannot apply to both regular resources and non-resource URLs",
                    ));
                }
                continue;
            }
            if rule.api_groups.is_empty() {
                errors.push(Error::required(
                    &path.child("apiGroups"),
                    "resource rules must supply at least one api group",
                ));
            }
            if rule.resources.is_empty() {
                errors.push(Error::required(
                    &path.child("resources"),
                    "resource rules must supply at least one resource",
                ));
            }
        }
        errors
    }

    fn admit(&self, ctx: &Context<'_>, object: &Value, old: Option<&Value>) -> Result<(), Status> {
        if old.is_some_and(|old| old.get("rules") == object.get("rules")) {
            return Ok(());
        }
        let (name, namespace) = (meta_str(object, "name"), meta_str(object, "namespace"));
        let request = Attributes {
            user: ctx.user,
            verb: if old.is_some() { "update" } else { "create" },
            is_resource_request: true,
            path: "",
            namespace,
            api_group: API_GROUP,
            api_version: "v1",
            resource: self.resource(),
            subresource: "",
            name,
            field_selector: "",
            label_selector: "",
        };
        if may_escalate(&ctx.registry.authorizer(), &request) {
            return Ok(());
        }
        confirm_no_escalation(ctx.registry, ctx.user, namespace, &rules(object)).map_err(|e| {
            Status::forbidden(&GroupResource::new(API_GROUP, self.resource()), name, e)
        })
    }
}
