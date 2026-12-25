//! What the admission chain needs from outside the API server: the quota rules it
//! shares with the usage controller.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use v8s_api::ident::GroupResource;
use v8s_api::time::Time;
use v8s_api::value::{Value, to_canonical_bytes};
use v8s_apiserver::admission::{
    Chain, Charge, Dependencies, Operation, PodSecurityConfiguration, QuotaEvaluator, ResourceList,
};
use v8s_apiserver::registry::Registry;
use v8s_controllers::resourcequota::evaluator::{Evaluator, Quota};

/// The chain of built-in plugins for `registry`.
pub fn chain(registry: &Registry) -> Chain {
    Chain::standard(Dependencies {
        authorizer: Arc::new(registry.authorizer()),
        quota: Arc::new(Quotas),
        pod_security: PodSecurityConfiguration::default(),
    })
}

/// Charges writes as the ResourceQuota controller measures what is stored.
struct Quotas;

fn now() -> Time {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    Time::from_unix(i64::try_from(seconds).unwrap_or(i64::MAX))
}

impl QuotaEvaluator for Quotas {
    fn handles(&self, charge: &Charge<'_>) -> bool {
        let created = charge.operation == Operation::Create;
        let updated = charge.operation == Operation::Update;
        match (charge.resource.resource.as_str(), charge.subresource) {
            ("pods", "") if charge.resource.group.is_empty() => created,
            ("pods", "resize") if charge.resource.group.is_empty() => updated,
            ("services" | "persistentvolumeclaims", "") if charge.resource.group.is_empty() => {
                created || updated
            }
            (_, "") => created,
            _ => false,
        }
    }

    fn usage(&self, resource: &GroupResource, object: &Value) -> Result<ResourceList, String> {
        Evaluator::for_resource(resource)
            .usage(&to_canonical_bytes(object), now())
            .map_err(|e| e.to_string())
    }

    fn matches(
        &self,
        resource: &GroupResource,
        quota: &Value,
        object: &Value,
    ) -> Result<bool, String> {
        let quota = Quota::from_json(&to_canonical_bytes(quota)).map_err(|e| e.to_string())?;
        Evaluator::for_resource(resource)
            .matches(&quota, &to_canonical_bytes(object))
            .map_err(|e| e.to_string())
    }

    fn matching_resources(&self, resource: &GroupResource, names: &[String]) -> Vec<String> {
        Evaluator::for_resource(resource).matching_resources(names)
    }

    fn constraints(
        &self,
        resource: &GroupResource,
        required: &[String],
        object: &Value,
    ) -> Result<(), String> {
        Evaluator::for_resource(resource)
            .constraints(required, &to_canonical_bytes(object))
            .map_err(|e| e.to_string())
    }
}
