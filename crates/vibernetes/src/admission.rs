//! What the admission chain needs from outside the API server: the quota rules it
//! shares with the usage controller, and connections to admission webhooks.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::net::TcpStream;
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceScope};
use v8s_api::time::Time;
use v8s_api::value::{Value, to_canonical_bytes};
use v8s_apiserver::admission::{
    AdmissionConfiguration, BoxFuture, Chain, Charge, ConfigurationError, Connection,
    DefaultTolerationSeconds, Dependencies, Dialer, LimitedScope, Operation, PluginSelection,
    QuotaEvaluator, ResourceList, Target,
};
use v8s_apiserver::egress::{EndpointResolver, ServiceResolver};
use v8s_apiserver::registry::{ListOptions, Registry};
use v8s_controllers::resourcequota::evaluator::{
    ClaimLookup, Evaluator, LookupError, Quota, ScopeRequirement,
};

/// The chain of built-in plugins for `registry`, with what the `AdmissionConfiguration`
/// file at `configuration` sets for them and as `selection` chooses among them.
pub fn chain(
    registry: &Registry,
    configuration: Option<&Path>,
    selection: PluginSelection,
    default_tolerations: DefaultTolerationSeconds,
) -> Result<Chain, ConfigurationError> {
    let configuration = configuration
        .map(AdmissionConfiguration::load)
        .transpose()?
        .unwrap_or_default();
    Chain::standard(Dependencies {
        registry: registry.clone(),
        authorizer: Arc::new(registry.authorizer()),
        quota: Arc::new(Quotas(Arc::new(Stored(registry.clone())))),
        dialer: Arc::new(Endpoints(EndpointResolver::new(Arc::new(registry.clone())))),
        kubeconfigs: Arc::new(crate::webhook_kubeconfig::Files),
        configuration,
        default_tolerations,
        selection,
    })
}

/// What charging a ResourceClaim looks up, as stored now.
struct Stored(Registry);

impl Stored {
    fn list(
        &self,
        resource: GroupVersionResource,
        namespace: Option<&str>,
    ) -> Result<Vec<Vec<u8>>, LookupError> {
        let scope = ResourceScope {
            gvr: resource,
            namespace: namespace.map(Into::into),
        };
        let listed = self
            .0
            .list(&scope, &ListOptions::default())
            .map_err(|status| LookupError(status.message))?;
        Ok(listed.items.iter().map(|item| item.to_vec()).collect())
    }
}

impl ClaimLookup for Stored {
    fn device_classes(&self) -> Result<Vec<Vec<u8>>, LookupError> {
        let classes = GroupVersionResource::from_static("resource.k8s.io", "v1", "deviceclasses");
        self.list(classes, None)
    }

    fn pod(&self, namespace: &str, name: &str) -> Option<Vec<u8>> {
        let scope = ResourceScope {
            gvr: GroupVersionResource::from_static("", "v1", "pods"),
            namespace: Some(namespace.into()),
        };
        let pod = self.0.get(&scope.object(name)).ok()?;
        Some(pod.to_vec())
    }

    fn claims(&self, namespace: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        let claims = GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
        self.list(claims, Some(namespace))
    }
}

/// Charges writes as the ResourceQuota controller measures what is stored.
struct Quotas(Arc<dyn ClaimLookup>);

impl Quotas {
    fn evaluator(&self, resource: &GroupResource) -> Evaluator {
        Evaluator::for_resource(resource).with_claim_lookup(self.0.clone())
    }
}

fn now() -> Time {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    Time::from_unix(i64::try_from(seconds).unwrap_or(i64::MAX))
}

/// Whether the pod counts in the Terminating scope: it has a deadline.
fn terminating(pod: &Value) -> bool {
    pod.pointer("/spec/activeDeadlineSeconds")
        .and_then(Value::as_i64)
        .is_some_and(|seconds| seconds >= 0)
}

impl QuotaEvaluator for Quotas {
    fn handles(&self, charge: &Charge<'_>) -> bool {
        let created = charge.operation == Operation::Create;
        let updated = charge.operation == Operation::Update;
        match (charge.resource.resource.as_str(), charge.subresource) {
            ("pods", "") if charge.resource.group.is_empty() => {
                // An update that gives or takes the deadline moves the pod between the
                // Terminating and the NotTerminating scope.
                let moved = charge
                    .old_object
                    .is_some_and(|old| terminating(old) != terminating(charge.object));
                created || (updated && moved)
            }
            ("pods", "resize") if charge.resource.group.is_empty() => updated,
            ("services" | "persistentvolumeclaims", "") if charge.resource.group.is_empty() => {
                created || updated
            }
            ("resourceclaims", "") if charge.resource.group == "resource.k8s.io" => {
                created || updated
            }
            (_, "") => created,
            _ => false,
        }
    }

    fn usage(&self, resource: &GroupResource, object: &Value) -> Result<ResourceList, String> {
        self.evaluator(resource)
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
        self.evaluator(resource)
            .matches(&quota, &to_canonical_bytes(object))
            .map_err(|e| e.to_string())
    }

    fn matching_resources(&self, resource: &GroupResource, names: &[String]) -> Vec<String> {
        self.evaluator(resource).matching_resources(names)
    }

    fn constraints(
        &self,
        resource: &GroupResource,
        required: &[String],
        object: &Value,
    ) -> Result<(), String> {
        self.evaluator(resource)
            .constraints(required, &to_canonical_bytes(object))
            .map_err(|e| e.to_string())
    }

    fn uncovered_scopes(
        &self,
        resource: &GroupResource,
        limited: &[LimitedScope],
        quotas: &[Value],
        object: &Value,
    ) -> Result<Vec<LimitedScope>, String> {
        let evaluator = self.evaluator(resource);
        let object = to_canonical_bytes(object);
        let limited: Vec<ScopeRequirement> = limited
            .iter()
            .map(|scope| ScopeRequirement {
                scope_name: scope.scope_name.clone(),
                operator: scope.operator.clone(),
                values: scope.values.clone(),
            })
            .collect();
        let limited = evaluator
            .matching_scopes(&object, &limited)
            .map_err(|e| e.to_string())?;
        if limited.is_empty() {
            return Ok(Vec::new());
        }
        let mut covered = Vec::new();
        for quota in quotas {
            let quota = Quota::from_json(&to_canonical_bytes(quota)).map_err(|e| e.to_string())?;
            let matched = evaluator.matching_scopes(&object, &quota.scope_requirements());
            covered.extend(matched.map_err(|e| e.to_string())?);
        }
        let uncovered = evaluator.uncovered_quota_scopes(&limited, &covered);
        Ok(uncovered
            .into_iter()
            .map(|scope| LimitedScope {
                scope_name: scope.scope_name,
                operator: scope.operator,
                values: scope.values,
            })
            .collect())
    }
}

/// Reaches a webhook's Service at one of its ready endpoints, so that calls work
/// without a service proxy on the server's host.
struct Endpoints(EndpointResolver);

impl Dialer for Endpoints {
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, io::Result<Box<dyn Connection>>> {
        Box::pin(async move {
            let stream = match target {
                Target::Service {
                    namespace,
                    name,
                    port,
                } => {
                    let to = self
                        .0
                        .resolve(namespace, name, *port)
                        .await
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    TcpStream::connect(to.addr).await?
                }
                Target::Host { host, port } => TcpStream::connect((host.as_str(), *port)).await?,
            };
            Ok(Box::new(stream) as Box<dyn Connection>)
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn update<'a>(pods: &'a GroupResource, object: &'a Value, old: &'a Value) -> Charge<'a> {
        Charge {
            resource: pods,
            operation: Operation::Update,
            subresource: "",
            object,
            old_object: Some(old),
        }
    }

    /// A cluster without device classes, pods or claims.
    struct NoClaims;

    impl ClaimLookup for NoClaims {
        fn device_classes(&self) -> Result<Vec<Vec<u8>>, LookupError> {
            Ok(Vec::new())
        }

        fn pod(&self, _: &str, _: &str) -> Option<Vec<u8>> {
            None
        }

        fn claims(&self, _: &str) -> Result<Vec<Vec<u8>>, LookupError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_pod_update_that_changes_its_scope_is_charged() {
        let pods = GroupResource::new("", "pods");
        let quotas = Quotas(Arc::new(NoClaims));
        let lasting = json!({"metadata": {"name": "p"}, "spec": {}});
        let bounded = json!({"metadata": {"name": "p"}, "spec": {"activeDeadlineSeconds": 30}});
        assert!(quotas.handles(&update(&pods, &bounded, &lasting)));
        assert!(quotas.handles(&update(&pods, &lasting, &bounded)));
        assert!(!quotas.handles(&update(&pods, &lasting, &lasting)));
        assert!(!quotas.handles(&update(&pods, &bounded, &bounded)));

        let terminating = json!({
            "metadata": {"name": "q"},
            "spec": {"hard": {"pods": "0"}, "scopes": ["Terminating"]},
            "status": {"hard": {"pods": "0"}},
        });
        assert!(!quotas.matches(&pods, &terminating, &lasting).unwrap());
        assert!(quotas.matches(&pods, &terminating, &bounded).unwrap());
    }

    #[test]
    fn a_priority_class_is_covered_by_a_quota_about_priority_classes() {
        let pods = GroupResource::new("", "pods");
        let quotas = Quotas(Arc::new(NoClaims));
        let limited = [LimitedScope {
            scope_name: "PriorityClass".to_owned(),
            operator: "In".to_owned(),
            values: vec!["cluster-services".to_owned()],
        }];
        let pod = |class: &str| json!({"spec": {"priorityClassName": class}});
        let quota = |classes: &[&str]| {
            json!({"spec": {"scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "In", "values": classes},
            ]}}})
        };
        for (class, quotas_of, uncovered) in [
            ("other", vec![], 0),
            ("cluster-services", vec![], 1),
            ("cluster-services", vec![quota(&["other"])], 1),
            (
                "cluster-services",
                vec![quota(&["other", "cluster-services"])],
                0,
            ),
        ] {
            let found = quotas.uncovered_scopes(&pods, &limited, &quotas_of, &pod(class));
            assert_eq!(
                found.unwrap(),
                limited[..uncovered],
                "{class} {quotas_of:?}"
            );
        }
        let services = GroupResource::new("", "services");
        let found = quotas.uncovered_scopes(&services, &limited, &[], &pod("cluster-services"));
        assert!(found.unwrap().is_empty());
    }
}
