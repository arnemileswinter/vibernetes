//! SelfSubjectRulesReview: the rules that apply to the requester in a namespace.

use serde_json::json;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Context, Strategy};
use crate::authz::PRIVILEGED_GROUP;
use crate::authz::configuration::Link;
use crate::authz::node::node_name;
use crate::authz::rbac::rules_for;

/// What the node authorizer answers for a node: its rights follow from the objects
/// bound to the node and are not listed.
const NODE_RULES: &str = "node authorizer does not support user rule resolution";

const WEBHOOK_RULES: &str = "webhook authorizer does not support user rule resolution";

pub struct SelfSubjectRulesReview;

impl Strategy for SelfSubjectRulesReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        let namespace = object.pointer("/spec/namespace").and_then(Value::as_str);
        let Some(namespace) = namespace.filter(|namespace| !namespace.is_empty()) else {
            return Some(Err(Status::bad_request("no namespace on request")));
        };
        let mut resource_rules = Vec::new();
        let mut non_resource_rules = Vec::new();
        if ctx
            .user
            .groups
            .iter()
            .any(|group| group == PRIVILEGED_GROUP)
        {
            resource_rules.push(json!({"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"]}));
            non_resource_rules.push(json!({"verbs": ["*"], "nonResourceURLs": ["*"]}));
        }
        let is_node = node_name(ctx.user).is_some();
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        for link in ctx.registry.authorizers().iter() {
            match link {
                Link::Node if is_node => errors.push(NODE_RULES.to_owned()),
                Link::Rbac => {
                    let (granted, failed) = rules_for(ctx.registry, ctx.user, namespace);
                    rules.extend(granted);
                    errors.extend(failed.iter().map(ToString::to_string));
                }
                Link::Webhook(_) => errors.push(WEBHOOK_RULES.to_owned()),
                Link::Node | Link::AlwaysDeny => {}
            }
        }
        for rule in rules {
            if !rule.resources.is_empty() {
                let mut entry = json!({
                    "verbs": rule.verbs,
                    "apiGroups": rule.api_groups,
                    "resources": rule.resources,
                });
                if !rule.resource_names.is_empty() {
                    entry["resourceNames"] = rule.resource_names.into();
                }
                resource_rules.push(entry);
            }
            if !rule.non_resource_urls.is_empty() {
                non_resource_rules.push(json!({
                    "verbs": rule.verbs,
                    "nonResourceURLs": rule.non_resource_urls,
                }));
            }
        }
        let mut status = json!({
            "resourceRules": resource_rules,
            "nonResourceRules": non_resource_rules,
            "incomplete": !errors.is_empty(),
        });
        match &errors[..] {
            [] => {}
            [one] => status["evaluationError"] = one.as_str().into(),
            many => status["evaluationError"] = format!("[{}]", many.join(", ")).into(),
        }
        object["status"] = status;
        Some(Ok(()))
    }
}
