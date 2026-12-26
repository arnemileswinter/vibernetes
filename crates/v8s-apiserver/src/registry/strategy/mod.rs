//! Per-resource behaviour. Everything a resource does differently from plain storage is a
//! method here; the registry itself has no resource-specific code.
//!
//! A resource without special behaviour uses [`Plain`] and needs no code. To give a
//! resource behaviour, add a file named after it in this directory with a type that
//! implements [`Strategy`], and one line for it in [`for_resource`].

mod access;
mod admission_params;
pub mod admissionregistration;
mod apimachinery;
mod certificatesigningrequest;
mod clustertrustbundle;
mod conditions;
mod configmap;
mod controllerrevision;
mod cronjob;
mod csidriver;
mod csinode;
mod csistoragecapacity;
mod daemonset;
mod deployment;
mod deviceclaim;
mod deviceclass;
mod devicetaintrule;
mod endpoints;
mod endpointslice;
mod event;
mod features;
#[cfg(test)]
mod fixture;
mod flowcontrol;
mod flowschema;
mod horizontalpodautoscaler;
mod ingress;
mod ingressclass;
mod ipaddress;
mod job;
mod lease;
mod limitrange;
mod mutatingadmissionpolicy;
mod mutatingadmissionpolicybinding;
mod mutatingwebhookconfiguration;
mod namespace;
mod networkpolicy;
mod node;
mod persistentvolume;
mod persistentvolumeclaim;
mod pod;
mod podcertificaterequest;
mod poddisruptionbudget;
mod podspec;
mod podtemplate;
mod priorityclass;
mod prioritylevelconfiguration;
mod replicaset;
mod replicationcontroller;
mod resourceclaim;
mod resourceclaimtemplate;
mod resourcequota;
mod resources;
mod resourceslice;
mod role;
mod rolebinding;
mod runtimeclass;
mod scale;
mod secret;
mod selfsubjectaccessreview;
mod selfsubjectreview;
mod selfsubjectrulesreview;
mod service;
mod serviceaccount;
mod servicecidr;
mod signername;
mod statefulset;
mod storageclass;
mod storageversionmigration;
mod subjectaccessreview;
mod tokenreview;
mod validatingadmissionpolicy;
mod validatingadmissionpolicybinding;
mod validatingwebhookconfiguration;
mod volumeattachment;
mod volumeattributesclass;
mod webhookconfiguration;
mod x509;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::meta::validation::{ValidateNameFn, name_is_dns_subdomain};
use v8s_api::status::Status;
use v8s_api::status::field::ErrorList;
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::Op;

pub(crate) use self::apimachinery::domain_prefixed_path;
pub use self::pod::default_and_validate as default_and_validate_pod;
pub(crate) use self::pod::qos as pod_qos;
pub(crate) use self::podspec::{Options as PodOptions, validate_tolerations};
pub(crate) use self::resources::is_extended;
pub use self::service::{ClaimFinding, ClaimFindings, InvalidServiceNetwork, ServiceNetwork};
pub use self::statefulset::set_defaults as default_stateful_set;
use super::convert::Conversion;
use super::resource::{ResourceInfo, StorageClass};
use super::{Registry, UserInfo, WriteOptions};

/// What a write of an object does to the store besides writing the object.
#[derive(Default)]
pub struct Effects {
    /// Committed in one transaction with the object.
    pub ops: Vec<Op>,
    /// The object to store instead, when the effects decide part of it.
    pub object: Option<Value>,
}

pub type SubresourceFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, Status>> + Send + 'a>>;

/// What a strategy may look at besides the object it is given.
pub struct Context<'a> {
    pub registry: &'a Registry,
    pub info: &'a ResourceInfo,
    pub user: &'a UserInfo,
    /// The verb of the request: `create`, `update`, `patch` or `delete`.
    pub verb: &'a str,
    /// The resource the request names, when its objects are those of `info`'s resource.
    pub alias: Option<&'a GroupVersionResource>,
    /// The subresource an update goes through, if any.
    pub subresource: Option<&'a str>,
    pub now: Time,
}

/// When `metadata.generation` is set and incremented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    /// Never set.
    Untracked,
    /// 1 at creation, never changed.
    Fixed,
    /// 1 at creation, incremented when anything outside `metadata` and `status` changes.
    Spec,
}

/// A column of the resource's table representation.
#[derive(Debug, Clone, Copy)]
pub struct Column {
    pub name: &'static str,
    /// OpenAPI type and format of the cells.
    pub kind: &'static str,
    pub format: &'static str,
    pub description: &'static str,
    /// 0 is always shown; higher values only in wide output.
    pub priority: i32,
}

impl Column {
    #[must_use]
    pub const fn new(name: &'static str, kind: &'static str, description: &'static str) -> Self {
        Self {
            name,
            kind,
            format: "",
            description,
            priority: 0,
        }
    }

    #[must_use]
    pub const fn wide(mut self) -> Self {
        self.priority = 1;
        self
    }
}

pub const NAME_COLUMN: Column = Column {
    name: "Name",
    kind: "string",
    format: "name",
    description: "Name must be unique within a namespace. Is required when creating resources, \
                  although some resources may allow a client to request the generation of an \
                  appropriate name automatically. Name is primarily intended for creation \
                  idempotence and configuration definition. Cannot be updated. More info: \
                  https://kubernetes.io/docs/concepts/overview/working-with-objects/names#names",
    priority: 0,
};

pub const AGE_COLUMN: Column = Column::new(
    "Age",
    "string",
    "CreationTimestamp is a timestamp representing the server time when this object was \
     created. It is not guaranteed to be set in happens-before order across separate \
     operations. Clients may not set this value. It is represented in RFC3339 form and is in \
     UTC.\n\nPopulated by the system. Read-only. Null for lists. More info: \
     https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata",
);

const DEFAULT_COLUMNS: [Column; 2] = [NAME_COLUMN, AGE_COLUMN];

pub const CREATED_AT_COLUMN: Column = Column {
    name: "Created At",
    kind: "date",
    ..AGE_COLUMN
};

/// The columns upstream shows for a resource it has no printer for.
static CREATED_AT_COLUMNS: [Column; 2] = [NAME_COLUMN, CREATED_AT_COLUMN];

pub fn created_at(object: &Value) -> Value {
    object
        .pointer("/metadata/creationTimestamp")
        .cloned()
        .unwrap_or_default()
}

/// How long before `now` the timestamp is.
pub fn time_since(timestamp: Option<&Value>, now: Time) -> String {
    timestamp
        .and_then(Value::as_str)
        .and_then(|at| at.parse::<Time>().ok())
        .map_or_else(
            || "<unknown>".to_owned(),
            |at| human_duration(now.unix() - at.unix()),
        )
}

/// A resource whose objects are those of another resource in a different shape.
pub trait Alias: Send + Sync {
    /// The resource the objects live in.
    fn target(&self) -> GroupVersionResource;
    /// An object of the alias in the shape of the target.
    fn as_target(&self, object: Value) -> Value;
    /// An object of the target in the shape of the alias.
    fn as_alias(&self, object: Value) -> Value;
}

/// A table column that is data of the resource's definition rather than code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomColumn {
    pub name: String,
    pub kind: String,
    pub format: String,
    pub description: String,
    pub priority: i32,
}

/// A duration the way table cells show it: the two most significant units, `3d4h`.
#[must_use]
pub fn human_duration(seconds: i64) -> String {
    let pair = |major: i64, major_unit: &str, minor: i64, minor_unit: &str| {
        if minor == 0 {
            format!("{major}{major_unit}")
        } else {
            format!("{major}{major_unit}{minor}{minor_unit}")
        }
    };
    let (minutes, hours) = (seconds / 60, seconds / 3600);
    let (days, years) = (hours / 24, hours / 24 / 365);
    match seconds {
        ..-1 => "<invalid>".to_owned(),
        -1 => "0s".to_owned(),
        0..120 => format!("{seconds}s"),
        _ if minutes < 10 => pair(minutes, "m", seconds % 60, "s"),
        _ if minutes < 180 => format!("{minutes}m"),
        _ if hours < 8 => pair(hours, "h", minutes % 60, "m"),
        _ if hours < 48 => format!("{hours}h"),
        _ if hours < 192 => pair(days, "d", hours % 24, "h"),
        _ if hours < 17520 => format!("{days}d"),
        _ if hours < 70080 => pair(years, "y", days % 365, "d"),
        _ => format!("{years}y"),
    }
}

pub trait Strategy: Send + Sync + 'static {
    /// Set for a resource that stores nothing of its own; no other method is then asked.
    fn alias(&self) -> Option<&'static dyn Alias> {
        None
    }

    /// How object names are checked.
    fn name_validator(&self) -> ValidateNameFn {
        name_is_dns_subdomain
    }

    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Durable
    }

    /// Objects expire this long after their last write. Volatile resources only.
    fn ttl(&self) -> Option<Duration> {
        None
    }

    /// An update of a missing object creates it.
    fn allow_create_on_update(&self) -> bool {
        false
    }

    /// A delete answers with the deleted object rather than a `Status`.
    fn returns_deleted_object(&self) -> bool {
        false
    }

    /// Fields a field selector may name besides `metadata.name` and `metadata.namespace`.
    fn selectable_fields(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether a field selector may name `field`.
    fn is_selectable(&self, field: &str) -> bool {
        self.selectable_fields().contains(&field)
    }

    /// The value of a selectable field. The default reads the dotted path from the object.
    fn field(&self, object: &Value, name: &str) -> String {
        field_at(object, name)
    }

    /// Table columns. The first is the name; cells for it and for `Age` are filled in by
    /// the table printer, [`Strategy::cells`] provides the ones in between.
    fn columns(&self) -> &'static [Column] {
        &DEFAULT_COLUMNS
    }

    /// Columns that replace [`Strategy::columns`], the name first. [`Strategy::cells`]
    /// then provides a cell for every column but the name.
    fn custom_columns(&self) -> Option<&[CustomColumn]> {
        None
    }

    /// Cells for the columns other than `Name` and `Age`, in their order.
    fn cells(&self, _object: &Value) -> Vec<Value> {
        Vec::new()
    }

    /// Whether the object is marked as the default of its kind. In a list, the newest one
    /// so marked is shown as the default.
    fn is_default(&self, _object: &Value) -> bool {
        false
    }

    /// How objects get from the version they are stored in to the served one and back.
    /// `None` for a resource whose objects are stored as they are served.
    fn conversion(&self) -> Option<&dyn Conversion> {
        None
    }

    /// Runs first on a create or update, `old` being the stored object of an update:
    /// completes `object` from it and from the state of the cluster, or refuses the write.
    fn begin(
        &self,
        _ctx: &Context<'_>,
        _object: &mut Value,
        _old: Option<&Value>,
    ) -> Result<(), Status> {
        Ok(())
    }

    /// Sets defaults and drops what a client may not set, before validation.
    fn prepare_for_create(&self, _ctx: &Context<'_>, _object: &mut Value) {}

    fn prepare_for_update(&self, _ctx: &Context<'_>, _object: &mut Value, _old: &Value) {}

    fn validate(&self, _ctx: &Context<'_>, _object: &Value) -> ErrorList {
        ErrorList::new()
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, _old: &Value) -> ErrorList {
        self.validate(ctx, object)
    }

    /// What to tell the writer of a valid object. `old` is `None` for a create.
    fn warnings(&self, _ctx: &Context<'_>, _object: &Value, _old: Option<&Value>) -> Vec<String> {
        Vec::new()
    }

    /// Refuses names that cannot be given to an object created through the API.
    fn validate_api_name(&self, _name: &str) -> ErrorList {
        ErrorList::new()
    }

    /// A check that fails the write with its own status instead of a validation error,
    /// run after validation. `old` is `None` for a create.
    fn admit(
        &self,
        _ctx: &Context<'_>,
        _object: &Value,
        _old: Option<&Value>,
    ) -> Result<(), Status> {
        Ok(())
    }

    /// Brings a valid object into the one form that is stored.
    fn canonicalize(&self, _object: &mut Value) {}

    /// The update a subresource other than `status` makes: the stored object with the
    /// parts of `object` the subresource may write. `None` if there is no such subresource.
    fn update_subresource(
        &self,
        _subresource: &str,
        _object: Value,
        _old: &Value,
    ) -> Option<Value> {
        None
    }

    /// Subresources that are a kind of their own (`scale`): reads answer with
    /// [`Strategy::subresource_view`] and [`Strategy::update_subresource`] is given one.
    fn foreign_subresources(&self) -> &'static [&'static str] {
        &[]
    }

    fn subresource_view(&self, _subresource: &str, _object: &Value) -> Option<Value> {
        None
    }

    /// A subresource that is created rather than updated (`binding`, `eviction`). The
    /// result is the response body. `None` if there is no such subresource.
    fn create_subresource<'a>(
        &'a self,
        _ctx: &'a Context<'a>,
        _target: &'a ResourceRef,
        _body: Value,
        _options: &'a WriteOptions,
    ) -> Option<SubresourceFuture<'a>> {
        None
    }

    /// Store operations that must commit with the write: claims for what `object` names,
    /// releases for what only `old` held. `object` is `None` when the object is removed.
    /// Called again with the same arguments when one of its operations met a conflict.
    fn side_effects(
        &self,
        _ctx: &Context<'_>,
        _object: Option<&Value>,
        _old: Option<&Value>,
    ) -> Result<Effects, Status> {
        Ok(Effects::default())
    }

    /// The grace period of a delete, if the resource is deleted gracefully: the object
    /// stays, marked as deleting, until it is deleted again with a period of zero.
    fn grace_period(&self, _object: &Value, _requested: Option<i64>) -> Option<i64> {
        None
    }

    /// Called when a delete passed its preconditions; an error refuses it. Returns true
    /// if the object must outlive the request for a reason other than
    /// `metadata.finalizers`; it may then record that in the object.
    fn begin_delete(&self, _object: &mut Value) -> Result<bool, Status> {
        Ok(false)
    }

    /// For resources that are not stored: computes the answer to a create into `object`.
    fn review(&self, _ctx: &Context<'_>, _object: &mut Value) -> Option<Result<(), Status>> {
        None
    }
}

/// An object every cluster has from the start.
pub struct BootstrapObject {
    pub gvr: GroupVersionResource,
    pub namespace: Option<&'static str>,
    pub object: Value,
}

/// The objects the strategies want to exist, created at each start if missing.
pub(super) fn bootstrap_objects(registry: &Registry) -> Vec<BootstrapObject> {
    let mut objects = priorityclass::bootstrap_objects();
    objects.extend(service::bootstrap_objects(registry.service_network()));
    objects.extend(flowcontrol::bootstrap_objects());
    objects
}

/// Says in the log what stored objects ask for in vain.
pub(super) fn warn_of_unenforced(registry: &Registry) {
    serviceaccount::warn_of_unenforced(registry);
}

/// Whether a stored FlowSchema or PriorityLevelConfiguration no longer says what the
/// bootstrap object `wanted` says.
pub(super) fn flow_spec_differs(live: &Value, wanted: &Value) -> bool {
    flowcontrol::spec_differs(live, wanted)
}

/// The strategy of resources without special behaviour.
pub struct Plain;

impl Strategy for Plain {}

/// The value at a dotted path as a field selector sees it: scalars as text, anything else
/// and absent values as the empty string.
#[must_use]
pub fn field_at(object: &Value, path: &str) -> String {
    let mut value = object;
    for key in path.split('.') {
        match value.get(key) {
            Some(next) => value = next,
            None => return String::new(),
        }
    }
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// The strategy of a resource at a served version. Versions other than the stored one
/// have a strategy of their own only where their objects differ.
pub(super) fn for_version(group: &str, version: &str, resource: &str) -> &'static dyn Strategy {
    match (group, version, resource) {
        ("autoscaling", "v1", "horizontalpodautoscalers") => {
            &horizontalpodautoscaler::HorizontalPodAutoscalerV1
        }
        _ => for_resource(group, resource),
    }
}

fn for_resource(group: &str, resource: &str) -> &'static dyn Strategy {
    match (group, resource) {
        ("autoscaling", "horizontalpodautoscalers") => {
            &horizontalpodautoscaler::HorizontalPodAutoscaler
        }
        ("", "configmaps") => &configmap::ConfigMap,
        ("admissionregistration.k8s.io", "mutatingadmissionpolicies") => {
            &mutatingadmissionpolicy::MutatingAdmissionPolicy
        }
        ("admissionregistration.k8s.io", "mutatingadmissionpolicybindings") => {
            &mutatingadmissionpolicybinding::MutatingAdmissionPolicyBinding
        }
        ("admissionregistration.k8s.io", "mutatingwebhookconfigurations") => {
            &mutatingwebhookconfiguration::MutatingWebhookConfiguration
        }
        ("admissionregistration.k8s.io", "validatingadmissionpolicies") => {
            &validatingadmissionpolicy::ValidatingAdmissionPolicy
        }
        ("admissionregistration.k8s.io", "validatingadmissionpolicybindings") => {
            &validatingadmissionpolicybinding::ValidatingAdmissionPolicyBinding
        }
        ("admissionregistration.k8s.io", "validatingwebhookconfigurations") => {
            &validatingwebhookconfiguration::ValidatingWebhookConfiguration
        }
        ("flowcontrol.apiserver.k8s.io", "flowschemas") => &flowschema::FlowSchema,
        ("flowcontrol.apiserver.k8s.io", "prioritylevelconfigurations") => {
            &prioritylevelconfiguration::PriorityLevelConfiguration
        }
        ("storage.k8s.io", "csidrivers") => &csidriver::CsiDriver,
        ("storage.k8s.io", "csinodes") => &csinode::CsiNode,
        ("storage.k8s.io", "csistoragecapacities") => &csistoragecapacity::CsiStorageCapacity,
        ("storage.k8s.io", "storageclasses") => &storageclass::StorageClass,
        ("storage.k8s.io", "volumeattachments") => &volumeattachment::VolumeAttachment,
        ("storage.k8s.io", "volumeattributesclasses") => {
            &volumeattributesclass::VolumeAttributesClass
        }
        ("storagemigration.k8s.io", "storageversionmigrations") => {
            &storageversionmigration::StorageVersionMigration
        }
        ("", "endpoints") => &endpoints::Endpoints,
        ("", "events") => &event::Event,
        ("events.k8s.io", "events") => &event::GroupEvent,
        ("", "limitranges") => &limitrange::LimitRange,
        ("", "namespaces") => &namespace::Namespace,
        ("", "nodes") => &node::Node,
        ("", "persistentvolumeclaims") => &persistentvolumeclaim::PersistentVolumeClaim,
        ("", "persistentvolumes") => &persistentvolume::PersistentVolume,
        ("", "pods") => &pod::Pod,
        ("", "podtemplates") => &podtemplate::PodTemplate,
        ("", "replicationcontrollers") => &replicationcontroller::ReplicationController,
        ("", "resourcequotas") => &resourcequota::ResourceQuota,
        ("", "secrets") => &secret::Secret,
        ("", "services") => &service::Service,
        ("", "serviceaccounts") => &serviceaccount::ServiceAccount,
        ("apiextensions.k8s.io", "customresourcedefinitions") => {
            &crate::crd::CustomResourceDefinition
        }
        ("apiregistration.k8s.io", "apiservices") => {
            &crate::aggregator::apiservice::ApiServiceStrategy
        }
        ("authentication.k8s.io", "selfsubjectreviews") => &selfsubjectreview::SelfSubjectReview,
        ("authentication.k8s.io", "tokenreviews") => &tokenreview::TokenReview,
        ("authorization.k8s.io", "localsubjectaccessreviews") => {
            &subjectaccessreview::SubjectAccessReview { local: true }
        }
        ("authorization.k8s.io", "selfsubjectaccessreviews") => {
            &selfsubjectaccessreview::SelfSubjectAccessReview
        }
        ("authorization.k8s.io", "selfsubjectrulesreviews") => {
            &selfsubjectrulesreview::SelfSubjectRulesReview
        }
        ("authorization.k8s.io", "subjectaccessreviews") => {
            &subjectaccessreview::SubjectAccessReview { local: false }
        }
        ("certificates.k8s.io", "certificatesigningrequests") => {
            &certificatesigningrequest::CertificateSigningRequest
        }
        ("certificates.k8s.io", "clustertrustbundles") => &clustertrustbundle::ClusterTrustBundle,
        ("certificates.k8s.io", "podcertificaterequests") => {
            &podcertificaterequest::PodCertificateRequest
        }
        ("coordination.k8s.io", "leases") => &lease::Lease,
        ("discovery.k8s.io", "endpointslices") => &endpointslice::EndpointSlice,
        ("networking.k8s.io", "ingressclasses") => &ingressclass::IngressClass,
        ("networking.k8s.io", "ingresses") => &ingress::Ingress,
        ("networking.k8s.io", "ipaddresses") => &ipaddress::IpAddress,
        ("networking.k8s.io", "networkpolicies") => &networkpolicy::NetworkPolicy,
        ("apps", "controllerrevisions") => &controllerrevision::ControllerRevision,
        ("apps", "daemonsets") => &daemonset::DaemonSet,
        ("apps", "deployments") => &deployment::Deployment,
        ("apps", "replicasets") => &replicaset::ReplicaSet,
        ("apps", "statefulsets") => &statefulset::StatefulSet,
        ("batch", "cronjobs") => &cronjob::CronJob,
        ("batch", "jobs") => &job::Job,
        ("policy", "poddisruptionbudgets") => &poddisruptionbudget::PodDisruptionBudget,
        ("networking.k8s.io", "servicecidrs") => &servicecidr::ServiceCidr,
        ("node.k8s.io", "runtimeclasses") => &runtimeclass::RuntimeClass,
        ("rbac.authorization.k8s.io", "clusterrolebindings") => {
            &rolebinding::RoleBinding { cluster: true }
        }
        ("rbac.authorization.k8s.io", "clusterroles") => &role::Role { cluster: true },
        ("rbac.authorization.k8s.io", "rolebindings") => {
            &rolebinding::RoleBinding { cluster: false }
        }
        ("rbac.authorization.k8s.io", "roles") => &role::Role { cluster: false },
        ("resource.k8s.io", "deviceclasses") => &deviceclass::DeviceClass,
        ("resource.k8s.io", "devicetaintrules") => &devicetaintrule::DeviceTaintRule,
        ("resource.k8s.io", "resourceclaims") => &resourceclaim::ResourceClaim,
        ("resource.k8s.io", "resourceclaimtemplates") => {
            &resourceclaimtemplate::ResourceClaimTemplate
        }
        ("resource.k8s.io", "resourceslices") => &resourceslice::ResourceSlice,
        ("scheduling.k8s.io", "priorityclasses") => &priorityclass::PriorityClass,
        _ => &Plain,
    }
}
