mod configuration;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef};
use v8s_api::quantity::Quantity;
use v8s_api::status::Status;
use v8s_api::value::Value;

pub use self::configuration::{LimitedScope, ResourceQuotaConfiguration};
use super::{AsyncPlugin, BoxFuture, Operation, Outcome, Request, check_readable};
use crate::registry::system_user;

static QUOTAS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "resourcequotas");

/// How often a charge is recomputed after another request changed the same quota first.
const RETRIES: usize = 3;

/// Resources that are never stored, and events, which were never charged.
const IGNORED: [(&str, &str); 9] = [
    ("", "bindings"),
    ("authentication.k8s.io", "tokenreviews"),
    ("authentication.k8s.io", "selfsubjectreviews"),
    ("authorization.k8s.io", "subjectaccessreviews"),
    ("authorization.k8s.io", "selfsubjectaccessreviews"),
    ("authorization.k8s.io", "localsubjectaccessreviews"),
    ("authorization.k8s.io", "selfsubjectrulesreviews"),
    ("", "events"),
    ("events.k8s.io", "events"),
];

pub type ResourceList = BTreeMap<String, Quantity>;

/// What one write is, as far as quota is concerned.
#[derive(Debug, Clone, Copy)]
pub struct Charge<'a> {
    pub resource: &'a GroupResource,
    pub operation: Operation,
    pub subresource: &'a str,
    pub object: &'a Value,
    pub old_object: Option<&'a Value>,
}

/// How objects of each resource count against a quota. The usage controller measures
/// with the same rules, so the implementation is shared with it and supplied by the
/// server.
pub trait QuotaEvaluator: Send + Sync {
    /// Whether this write can change what the object uses.
    fn handles(&self, charge: &Charge<'_>) -> bool;

    fn usage(&self, resource: &GroupResource, object: &Value) -> Result<ResourceList, String>;

    /// Whether the quota's scopes select the object.
    fn matches(
        &self,
        resource: &GroupResource,
        quota: &Value,
        object: &Value,
    ) -> Result<bool, String>;

    /// The names among `names` this resource is measured in.
    fn matching_resources(&self, resource: &GroupResource, names: &[String]) -> Vec<String>;

    /// What an object must declare to be charged against `required`.
    fn constraints(
        &self,
        resource: &GroupResource,
        required: &[String],
        object: &Value,
    ) -> Result<(), String>;

    /// Of the limited scopes the object is in, those no scope of a quota is about that
    /// the object is in as well.
    fn uncovered_scopes(
        &self,
        resource: &GroupResource,
        limited: &[LimitedScope],
        quotas: &[Value],
        object: &Value,
    ) -> Result<Vec<LimitedScope>, String>;
}

/// Charges a write against every ResourceQuota of its namespace. The charge is a
/// conditional update of the quota's status in the transaction of the write itself, so
/// concurrent writers and several servers see one count, and no quota is ever charged
/// for an object that is not stored; nothing is counted in memory.
pub struct ResourceQuota {
    evaluator: Arc<dyn QuotaEvaluator>,
    configuration: ResourceQuotaConfiguration,
}

impl ResourceQuota {
    #[must_use]
    pub fn new(
        evaluator: Arc<dyn QuotaEvaluator>,
        configuration: ResourceQuotaConfiguration,
    ) -> Self {
        Self {
            evaluator,
            configuration,
        }
    }
}

fn resource_list(quota: &Value, pointer: &str) -> ResourceList {
    quota
        .pointer(pointer)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| {
            let quantity = match value {
                Value::String(text) => text.parse().ok()?,
                Value::Number(number) => number.to_string().parse().ok()?,
                _ => return None,
            };
            Some((name.clone(), quantity))
        })
        .collect()
}

fn mask(list: &ResourceList, names: &[String]) -> ResourceList {
    list.iter()
        .filter(|(name, _)| names.contains(name))
        .map(|(name, quantity)| (name.clone(), quantity.clone()))
        .collect()
}

fn names(list: &ResourceList) -> Vec<String> {
    list.keys().cloned().collect()
}

fn without_zeros(mut list: ResourceList) -> ResourceList {
    list.retain(|_, quantity| !quantity.is_zero());
    list
}

/// `a - b` for the names of `a`, with nothing below zero.
fn increase(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut result = a.clone();
    for (name, quantity) in &mut result {
        if let Some(before) = b.get(name) {
            quantity.sub(before);
            if quantity.sign() < 0 {
                *quantity = Quantity::default();
            }
        }
    }
    result
}

fn pretty(list: &ResourceList) -> String {
    list.iter()
        .map(|(name, quantity)| format!("{name}={quantity}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// A quota with the new usage a charge leads to.
struct Charged {
    name: String,
    quota: Value,
    used: ResourceList,
}

/// What a charge needs a quota for.
#[derive(Default)]
struct Limited {
    /// Parts of the names of what is used.
    names: Vec<String>,
    /// Scopes of the object no quota is about.
    scopes: Vec<LimitedScope>,
}

impl ResourceQuota {
    fn limited(&self, charge: &Charge<'_>, quotas: &[Value]) -> Result<Limited, Status> {
        let limits = &self.configuration.limited_resources;
        let scopes: Vec<LimitedScope> = limits
            .iter()
            .flat_map(|limit| limit.match_scopes.iter().cloned())
            .collect();
        let scopes = if scopes.is_empty() {
            scopes
        } else {
            self.evaluator
                .uncovered_scopes(charge.resource, &scopes, quotas, charge.object)
                .map_err(Status::unclassified)?
        };
        let names = limits
            .iter()
            .filter(|limit| limit.is(charge.resource))
            .flat_map(|limit| limit.match_contains.iter().cloned())
            .collect();
        Ok(Limited { names, scopes })
    }

    /// The quotas this charge changes, with their new usage; or why it is refused.
    fn check(
        &self,
        request: &Request<'_>,
        charge: &Charge<'_>,
        quotas: Vec<Value>,
        limited: &Limited,
    ) -> Result<Vec<Charged>, Status> {
        let (resource, object) = (charge.resource, charge.object);
        let forbidden = |cause: String| request.forbidden(object, cause);
        let internal = |cause: String| Status::internal_error(cause);

        let mut interesting = Vec::new();
        let mut covered: BTreeSet<String> = BTreeSet::new();
        for quota in quotas {
            check_readable("ResourceQuota", &quota)?;
            let name = quota
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if !self
                .evaluator
                .matches(resource, &quota, object)
                .map_err(internal)?
            {
                continue;
            }
            let hard = names(&resource_list(&quota, "/status/hard"));
            let restricted = self.evaluator.matching_resources(resource, &hard);
            self.evaluator
                .constraints(resource, &restricted, object)
                .map_err(|e| forbidden(format!("failed quota: {name}: {e}")))?;
            let used = resource_list(&quota, "/status/used");
            let unknown: BTreeSet<&str> = restricted
                .iter()
                .filter(|name| !used.contains_key(*name))
                .map(String::as_str)
                .collect();
            if !unknown.is_empty() {
                let mut all: Vec<&str> = restricted.iter().map(String::as_str).collect();
                all.sort_unstable();
                return Err(forbidden(format!(
                    "status unknown for quota: {name}, resources: {}",
                    all.join(",")
                )));
            }
            interesting.push((name, quota));
            covered.extend(restricted);
        }
        let is_limited = !limited.names.is_empty() || !limited.scopes.is_empty();
        if interesting.is_empty() && !is_limited {
            return Ok(Vec::new());
        }

        let usage = self.evaluator.usage(resource, object).map_err(internal)?;
        let negative: Vec<&str> = usage
            .iter()
            .filter(|(_, quantity)| quantity.sign() < 0)
            .map(|(name, _)| name.as_str())
            .collect();
        if !negative.is_empty() {
            return Err(forbidden(format!(
                "quota usage is negative for resource(s): {}",
                negative.join(",")
            )));
        }
        let previous = match (charge.operation, charge.old_object) {
            (Operation::Update, None) => {
                return Err(forbidden(
                    "unable to get previous usage since prior version of object was not found"
                        .to_owned(),
                ));
            }
            (Operation::Update, Some(old)) => Some((
                old,
                increase(
                    &usage,
                    &self.evaluator.usage(resource, old).map_err(internal)?,
                ),
            )),
            _ => None,
        };

        let mut charges = Vec::new();
        let is_free = interesting.is_empty();
        for (name, quota) in interesting {
            // An object the quota already counted is charged for its growth only.
            let delta = match &previous {
                Some((old, delta))
                    if self
                        .evaluator
                        .matches(resource, &quota, old)
                        .map_err(internal)? =>
                {
                    delta
                }
                _ => &usage,
            };
            let delta = without_zeros(delta.clone());
            if !delta.is_empty() {
                charges.push((name, quota, delta));
            }
        }
        let growth = previous.as_ref().map_or(&usage, |(_, delta)| delta);
        let consumes = if is_free {
            growth.values().any(|quantity| !quantity.is_zero())
        } else {
            !charges.is_empty()
        };
        if is_limited && consumes {
            let uncovered: Vec<&str> = usage
                .iter()
                .filter(|(name, quantity)| {
                    quantity.sign() > 0
                        && !covered.contains(*name)
                        && limited.names.iter().any(|part| name.contains(part))
                })
                .map(|(name, _)| name.as_str())
                .collect();
            if !uncovered.is_empty() {
                return Err(forbidden(format!(
                    "insufficient quota to consume: {}",
                    uncovered.join(",")
                )));
            }
            if !limited.scopes.is_empty() {
                let scopes: Vec<String> = limited.scopes.iter().map(ToString::to_string).collect();
                return Err(Status::unclassified(format!(
                    "insufficient quota to match these scopes: [{}]",
                    scopes.join(" ")
                )));
            }
        }

        let mut charged = Vec::new();
        for (name, quota, delta) in charges {
            let hard = resource_list(&quota, "/status/hard");
            let before = resource_list(&quota, "/status/used");
            let requested = mask(&delta, &names(&hard));
            let mut used = before.clone();
            for (name, quantity) in &requested {
                used.entry(name.clone()).or_default().add(quantity);
            }
            if charge.subresource != "status"
                || (resource.group.is_empty() && resource.resource == "pods")
            {
                let exceeded: Vec<String> = requested
                    .keys()
                    .filter(|name| match (used.get(*name), hard.get(*name)) {
                        (Some(used), Some(hard)) => used > hard,
                        _ => false,
                    })
                    .cloned()
                    .collect();
                if !exceeded.is_empty() {
                    return Err(forbidden(format!(
                        "exceeded quota: {name}, requested: {}, used: {}, limited: {}",
                        pretty(&mask(&requested, &exceeded)),
                        pretty(&mask(&before, &exceeded)),
                        pretty(&mask(&hard, &exceeded)),
                    )));
                }
            }
            if used != before {
                charged.push(Charged { name, quota, used });
            }
        }
        Ok(charged)
    }

    async fn evaluate(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let resource = request.group_resource();
        let charge = Charge {
            resource: &resource,
            operation: request.operation,
            subresource: request.subresource,
            object,
            old_object: request.old_object,
        };
        if !self.evaluator.handles(&charge) {
            return Ok(());
        }
        let server = system_user("system:apiserver");
        let mut quotas = request.list(&QUOTAS, Some(request.namespace))?;
        let mut limited = self.limited(&charge, &quotas)?;
        let mut last = None;
        for _ in 0..=RETRIES {
            let charged = self.check(request, &charge, quotas, &limited)?;
            // The rounds after the first see only the quotas they redo.
            limited = Limited::default();
            if request.dry_run {
                return Ok(());
            }
            let mut lost = Vec::new();
            for Charged {
                name,
                mut quota,
                used,
            } in charged
            {
                let used: serde_json::Map<String, Value> = used
                    .iter()
                    .map(|(name, quantity)| (name.clone(), quantity.to_string().into()))
                    .collect();
                quota["status"]["used"] = Value::Object(used);
                let target =
                    ResourceRef::namespaced(QUOTAS.clone(), request.namespace, name.as_str())
                        .subresource("status");
                // The body carries the version that was read, so the update is conditional.
                let staged = request
                    .registry
                    .stage_update(
                        &server,
                        &target,
                        quota.to_string().as_bytes(),
                        &mut outcome.staged,
                    )
                    .await;
                if let Err(status) = staged {
                    lost.push(name);
                    last = Some(status);
                }
            }
            if lost.is_empty() {
                return Ok(());
            }
            // Quotas charged in this round stay charged; only the lost ones are redone.
            quotas = request
                .list(&QUOTAS, Some(request.namespace))?
                .into_iter()
                .filter(|quota| {
                    quota
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| lost.iter().any(|l| l == name))
                })
                .collect();
        }
        Err(last.unwrap_or_else(|| Status::internal_error("resource quota evaluation failed")))
    }
}

impl AsyncPlugin for ResourceQuota {
    fn name(&self) -> &'static str {
        "ResourceQuota"
    }

    fn validate<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        let skipped = request.namespace.is_empty()
            || !matches!(request.operation, Operation::Create | Operation::Update)
            || IGNORED
                .iter()
                .any(|(group, resource)| request.is_resource(group, resource));
        if skipped {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.evaluate(request, object, outcome))
    }

    fn stages(&self) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "resource_quota_tests.rs"]
pub(super) mod tests;
