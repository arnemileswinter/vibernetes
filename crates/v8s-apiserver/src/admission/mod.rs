//! Admission: the plugins every write passes between authorization and the store.
//!
//! [`Chain`] runs its plugins in order, first all mutations ([`Chain::admit`]), then,
//! on the object as it will be stored, all checks ([`Chain::validate`]). The registry
//! calls both for every create, update and delete; handlers call them for connect
//! requests. One plugin lives in one file named after it.

mod certificate_approval;
mod certificate_signing;
mod certificate_subject_restriction;
mod cluster_trust_bundle_attest;
mod configuration;
mod default_ingress_class;
mod default_storage_class;
mod default_toleration_seconds;
mod deny_service_external_ips;
mod equivalent;
mod expression_check;
mod limit_ranger;
mod matching;
mod mutating_admission_policy;
#[cfg(test)]
mod mutating_admission_policy_tests;
mod mutating_admission_webhook;
mod namespace_lifecycle;
mod node_declared_feature_validator;
mod node_restriction;
mod owner_references_permission_enforcement;
mod persistent_volume_claim_resize;
mod plugin_configuration;
mod pod_resize_validator;
mod pod_security;
mod pod_topology_labels;
mod policy;
mod priority;
mod resource_quota;
mod runtime_class;
mod service_account;
mod storage_object_in_use_protection;
mod taint_nodes_by_condition;
#[cfg(test)]
mod tests;
mod type_checking;
mod validating_admission_policy;
#[cfg(test)]
mod validating_admission_policy_tests;
mod validating_admission_webhook;
mod webhook;
mod webhook_client;
#[cfg(test)]
mod webhook_tests;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tracing::warn;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{
    GroupResource, GroupVersionKind, GroupVersionResource, ResourceRef, ResourceScope,
};
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::schema::{prune, prune_metadata};
use v8s_api::status::Status;
use v8s_api::value::Value;

pub use self::certificate_approval::CertificateApproval;
pub use self::certificate_signing::CertificateSigning;
pub use self::certificate_subject_restriction::CertificateSubjectRestriction;
pub use self::cluster_trust_bundle_attest::ClusterTrustBundleAttest;
pub use self::default_ingress_class::DefaultIngressClass;
pub use self::default_storage_class::DefaultStorageClass;
pub use self::default_toleration_seconds::DefaultTolerationSeconds;
pub use self::deny_service_external_ips::DenyServiceExternalIPs;
pub use self::expression_check::check_expression;
pub use self::limit_ranger::LimitRanger;
pub use self::mutating_admission_policy::MutatingAdmissionPolicy;
pub use self::mutating_admission_webhook::MutatingAdmissionWebhook;
pub use self::namespace_lifecycle::NamespaceLifecycle;
pub use self::node_declared_feature_validator::NodeDeclaredFeatureValidator;
pub use self::node_restriction::NodeRestriction;
pub use self::owner_references_permission_enforcement::OwnerReferencesPermissionEnforcement;
pub use self::persistent_volume_claim_resize::PersistentVolumeClaimResize;
pub use self::plugin_configuration::{AdmissionConfiguration, ConfigurationError};
pub use self::pod_resize_validator::PodResizeValidator;
pub use self::pod_security::{
    Level, LevelVersion, PodSecurity, PodSecurityConfiguration, Policy, Version,
};
pub use self::pod_topology_labels::PodTopologyLabels;
pub use self::priority::Priority;
pub use self::resource_quota::{Charge, QuotaEvaluator, ResourceList, ResourceQuota};
pub use self::runtime_class::RuntimeClass;
pub use self::service_account::ServiceAccount;
pub use self::storage_object_in_use_protection::StorageObjectInUseProtection;
pub use self::taint_nodes_by_condition::TaintNodesByCondition;
pub use self::type_checking::{ExpressionWarning, check_types};
pub use self::validating_admission_policy::ValidatingAdmissionPolicy;
pub use self::validating_admission_webhook::ValidatingAdmissionWebhook;
pub use self::webhook_client::{Connection, Dialer, Target};
use crate::authz::{Attributes, Authorization, Authorizer};
use crate::registry::{ListOptions, Registry, UserInfo};
use crate::remarks;
use crate::settle::settled_with;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Update,
    Delete,
    Connect,
}

impl Operation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
        }
    }
}

/// The options of the request, as an admission review reports them.
#[derive(Debug, Clone, PartialEq)]
pub enum Options<'a> {
    None,
    /// `CreateOptions`, `UpdateOptions` or `PatchOptions` by operation.
    Write {
        field_manager: Option<&'a str>,
        field_validation: &'a str,
    },
    Delete(&'a DeleteOptions),
}

/// What is asked, by whom. The object itself is passed alongside: it is `Null` when the
/// operation has none (delete), and the options object of a connect request.
pub struct Request<'a> {
    pub registry: &'a Registry,
    pub operation: Operation,
    pub user: &'a UserInfo,
    pub resource: &'a GroupVersionResource,
    pub kind: &'a GroupVersionKind,
    /// Empty for the resource itself.
    pub subresource: &'a str,
    /// Empty for cluster-scoped resources.
    pub namespace: &'a str,
    /// Empty for a create that leaves the name to `generateName`.
    pub name: &'a str,
    /// The stored object for update and delete.
    pub old_object: Option<&'a Value>,
    pub options: Options<'a>,
    pub dry_run: bool,
}

impl Request<'_> {
    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        self.resource.group_resource()
    }

    /// Whether the request is for the given resource, whatever its version.
    #[must_use]
    pub fn is_resource(&self, group: &str, resource: &str) -> bool {
        self.resource.group == group && self.resource.resource == resource
    }

    /// Drops from `object` what the schema of its resource does not declare, as decoding
    /// a request does: a webhook or a policy cannot add such fields either.
    pub(super) fn prune(&self, object: &mut Value) {
        let Ok(info) = self.registry.resource(self.resource) else {
            return;
        };
        // The body of a subresource may be of another kind than the resource.
        if *self.kind != info.gvk {
            return;
        }
        if let Some(schema) = info.schema() {
            let custom = info.is_custom();
            drop(prune(object, schema, custom));
            if custom {
                drop(prune_metadata(object, schema, true));
            }
        }
    }

    /// A 403 naming the object as upstream names it: by its name, else its `generateName`.
    #[must_use]
    pub fn forbidden(&self, object: &Value, cause: impl std::fmt::Display) -> Status {
        let meta = |key| object.pointer(key).and_then(Value::as_str).unwrap_or("");
        let name = if object.is_object() {
            match meta("/metadata/name") {
                "" => meta("/metadata/generateName"),
                name => name,
            }
        } else {
            self.name
        };
        Status::forbidden(&self.group_resource(), name, cause)
    }

    /// The stored object, `None` when it does not exist.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn get(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<Value>, Status> {
        let target = ResourceRef {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
            name: name.into(),
            subresource: None,
        };
        match self.registry.get(&target) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(Status::internal_error),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(Status::internal_error(status.message)),
        }
    }

    /// The name of the class marked as default by one of the annotations; of several,
    /// the newest, then the first by name.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn default_class(
        &self,
        gvr: &GroupVersionResource,
        annotations: &[&str],
    ) -> Result<Option<String>, Status> {
        let meta = |class: &Value, key: &str| {
            class
                .pointer(&format!("/metadata/{key}"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let mut defaults: Vec<(String, String)> = self
            .list(gvr, None)?
            .iter()
            .filter(|class| {
                annotations.iter().any(|annotation| {
                    class
                        .pointer("/metadata/annotations")
                        .and_then(|a| a.get(annotation))
                        .and_then(Value::as_str)
                        == Some("true")
                })
            })
            .map(|class| (meta(class, "creationTimestamp"), meta(class, "name")))
            .collect();
        defaults.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(defaults.into_iter().next().map(|(_, name)| name))
    }

    /// Every stored object of a resource, in one namespace or in all.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn list(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
    ) -> Result<Vec<Value>, Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        let listed = self
            .registry
            .list(&scope, &ListOptions::default())
            .map_err(|status| Status::internal_error(status.message))?;
        listed
            .items
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(Status::internal_error))
            .collect()
    }
}

/// An access to a resource that a plugin asks the authorizer about.
#[derive(Debug, Clone, Copy)]
pub(super) struct Access<'a> {
    pub verb: &'a str,
    pub group: &'a str,
    pub version: &'a str,
    pub resource: &'a str,
    pub subresource: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
}

impl Access<'_> {
    pub(super) fn authorize(&self, authorizer: &dyn Authorizer, user: &UserInfo) -> Authorization {
        authorizer.authorize(&Attributes {
            user,
            verb: self.verb,
            is_resource_request: true,
            path: "",
            namespace: self.namespace,
            api_group: self.group,
            api_version: self.version,
            resource: self.resource,
            subresource: self.subresource,
            name: self.name,
            field_selector: "",
            label_selector: "",
        })
    }
}

/// Whether the user holds `verb` on the signer, by its name or by its whole domain.
pub(crate) fn allowed_for_signer(
    authorizer: &dyn Authorizer,
    user: &UserInfo,
    verb: &str,
    signer: &str,
) -> bool {
    let domain = format!("{}/*", signer.split('/').next().unwrap_or_default());
    [signer, &domain].into_iter().any(|name| {
        Access {
            verb,
            group: "certificates.k8s.io",
            version: "*",
            resource: "signers",
            subresource: "",
            namespace: "",
            name,
        }
        .authorize(authorizer, user)
        .is_allowed()
    })
}

#[derive(Debug, Default, Clone)]
pub struct Outcome {
    /// One entry per `Warning` header.
    pub warnings: Vec<String>,
    pub audit_annotations: Vec<(String, String)>,
    /// How many of the annotations are in the audit record.
    published: usize,
    /// A webhook or policy changed the object: it must be defaulted again, and the
    /// built-in plugins see it once more.
    pub mutated_externally: bool,
    /// Set while the mutating plugins run a second time.
    pub reinvocation: bool,
    pub(super) webhooks: mutating_admission_webhook::Reinvocation,
    pub(super) policies: mutating_admission_policy::Reinvocation,
}

impl Outcome {
    /// Puts what the plugins noted into the audit record of the request, refused or not.
    /// The client of a refused request gets its warnings from here: there is no result
    /// that carries them.
    fn publish(&mut self, refused: bool) {
        for (key, value) in &self.audit_annotations[self.published..] {
            if key.contains('/') && is_qualified_name(key).is_empty() {
                remarks::annotate(key, value);
            } else {
                tracing::warn!(
                    key,
                    "an audit annotation is dropped: its key is not a prefix and a name"
                );
            }
        }
        self.published = self.audit_annotations.len();
        if refused {
            for warning in &self.warnings {
                remarks::warn(warning);
            }
        }
    }
}

/// A plugin that decides from the request and the registry's state alone.
pub trait Plugin: Send + Sync {
    fn name(&self) -> &'static str;

    /// May change the object. Runs before validation of the object.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn admit(
        &self,
        _request: &Request<'_>,
        _object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        Ok(())
    }

    /// Sees the object as it will be stored.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn validate(
        &self,
        _request: &Request<'_>,
        _object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        Ok(())
    }
}

/// A plugin that waits for something: another server, or a write of its own.
pub trait AsyncPlugin: Send + Sync {
    fn name(&self) -> &'static str;

    fn admit<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a mut Value,
        _outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn validate<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a Value,
        _outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

pub enum Step {
    Sync(Box<dyn Plugin>),
    Async(Box<dyn AsyncPlugin>),
}

impl Step {
    pub fn sync(plugin: impl Plugin + 'static) -> Self {
        Self::Sync(Box::new(plugin))
    }

    pub fn asynchronous(plugin: impl AsyncPlugin + 'static) -> Self {
        Self::Async(Box::new(plugin))
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sync(plugin) => plugin.name(),
            Self::Async(plugin) => plugin.name(),
        }
    }
}

/// What the built-in plugins need from the rest of the server.
pub struct Dependencies {
    pub authorizer: Arc<dyn Authorizer>,
    pub quota: Arc<dyn QuotaEvaluator>,
    /// Connects to admission webhooks.
    pub dialer: Arc<dyn Dialer>,
    /// What the operator set for single plugins.
    pub configuration: AdmissionConfiguration,
    /// Whether Services may gain `spec.externalIPs`.
    pub allow_service_external_ips: bool,
    pub default_tolerations: DefaultTolerationSeconds,
}

pub struct Chain {
    steps: Vec<Step>,
}

impl Chain {
    #[must_use]
    pub fn new(steps: Vec<Step>) -> Self {
        Self { steps }
    }

    /// The built-in plugins in the order upstream runs them. The mutating phase and
    /// the validating phase both walk this order.
    ///
    /// # Errors
    /// When a plugin cannot be made from what the configuration holds for it.
    pub fn standard(dependencies: Dependencies) -> Result<Self, ConfigurationError> {
        let Dependencies {
            authorizer,
            quota,
            dialer,
            mut configuration,
            allow_service_external_ips,
            default_tolerations,
        } = dependencies;
        let pod_security = configuration
            .take("PodSecurity", PodSecurityConfiguration::from_value)?
            .unwrap_or_default();
        for plugin in configuration.remaining() {
            warn!(
                plugin,
                "the configuration of this admission plugin has no effect"
            );
        }
        let webhooks = Arc::new(webhook_client::Client::new(dialer));
        let mut steps = vec![
            Step::sync(NamespaceLifecycle),
            Step::sync(LimitRanger),
            Step::sync(ServiceAccount),
            Step::sync(NodeRestriction::new(Arc::clone(&authorizer))),
            Step::sync(TaintNodesByCondition),
            Step::sync(PodSecurity::new(pod_security)),
            Step::sync(Priority),
            Step::sync(default_tolerations),
            Step::sync(DefaultStorageClass),
            Step::sync(StorageObjectInUseProtection),
            Step::sync(OwnerReferencesPermissionEnforcement::new(Arc::clone(
                &authorizer,
            ))),
            Step::sync(PersistentVolumeClaimResize),
            Step::sync(RuntimeClass),
            Step::sync(CertificateApproval::new(Arc::clone(&authorizer))),
            Step::sync(CertificateSigning::new(Arc::clone(&authorizer))),
            Step::sync(ClusterTrustBundleAttest::new(Arc::clone(&authorizer))),
            Step::sync(CertificateSubjectRestriction),
            Step::sync(DefaultIngressClass),
            Step::sync(DenyServiceExternalIPs),
            Step::sync(PodTopologyLabels),
            Step::sync(NodeDeclaredFeatureValidator),
            Step::sync(PodResizeValidator),
            Step::asynchronous(MutatingAdmissionPolicy::new(Arc::clone(&authorizer))),
            Step::asynchronous(MutatingAdmissionWebhook::new(
                Arc::clone(&webhooks),
                Arc::clone(&authorizer),
            )),
            Step::asynchronous(ValidatingAdmissionPolicy::new(Arc::clone(&authorizer))),
            Step::asynchronous(ValidatingAdmissionWebhook::new(webhooks, authorizer)),
            Step::asynchronous(ResourceQuota::new(quota)),
        ];
        if allow_service_external_ips {
            steps.retain(|step| step.name() != DenyServiceExternalIPs.name());
        }
        Ok(Self::new(steps))
    }

    /// The names of the plugins in the order they run.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.steps.iter().map(Step::name)
    }

    async fn mutate(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            match step {
                Step::Sync(plugin) => {
                    let mut state = (std::mem::take(object), std::mem::take(outcome));
                    let admitted = settled_with(&mut state, |(object, outcome)| {
                        plugin.admit(request, object, outcome)
                    })
                    .await;
                    (*object, *outcome) = state;
                    admitted??;
                }
                Step::Async(plugin) => plugin.admit(request, object, outcome).await?,
            }
        }
        Ok(())
    }

    /// Runs the mutating phase. When a webhook or policy changed the object, every
    /// plugin runs once more so that none decides on an object it has not seen.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let mut result = self.mutate(request, object, outcome).await;
        if result.is_ok() && outcome.mutated_externally {
            outcome.reinvocation = true;
            result = self.mutate(request, object, outcome).await;
            outcome.reinvocation = false;
        }
        outcome.publish(result.is_err());
        result
    }

    async fn check(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            match step {
                Step::Sync(plugin) => {
                    let mut state = std::mem::take(outcome);
                    let validated = settled_with(&mut state, |outcome| {
                        plugin.validate(request, object, outcome)
                    })
                    .await;
                    *outcome = state;
                    validated??;
                }
                Step::Async(plugin) => plugin.validate(request, object, outcome).await?,
            }
        }
        Ok(())
    }

    /// Runs the validating phase.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let result = self.check(request, object, outcome).await;
        outcome.publish(result.is_err());
        result
    }
}
