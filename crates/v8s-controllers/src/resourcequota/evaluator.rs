//! What an object costs against a ResourceQuota.
//!
//! Everything here is a pure function of object bytes, so the quota controller and the
//! ResourceQuota admission plugin charge the same amounts by construction.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use v8s_api::ident::GroupResource;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::meta::{StringMap, annotations};
use v8s_api::quantity::{Format, Quantity};
use v8s_api::selector::Operator;
use v8s_api::selector::labels::Requirement;
use v8s_api::time::Time;

/// Amounts by resource name, as in `spec.hard` and `status.used` of a ResourceQuota.
pub type ResourceList = BTreeMap<String, Quantity>;

const PODS: &str = "pods";
const SERVICES: &str = "services";
const PERSISTENT_VOLUME_CLAIMS: &str = "persistentvolumeclaims";
const CPU: &str = "cpu";
const MEMORY: &str = "memory";
const EPHEMERAL_STORAGE: &str = "ephemeral-storage";
const STORAGE: &str = "storage";
const REQUESTS_STORAGE: &str = "requests.storage";
const SERVICES_NODE_PORTS: &str = "services.nodeports";
const SERVICES_LOAD_BALANCERS: &str = "services.loadbalancers";
const REQUESTS_PREFIX: &str = "requests.";
const LIMITS_PREFIX: &str = "limits.";
const HUGE_PAGES_PREFIX: &str = "hugepages-";
const REQUESTS_HUGE_PAGES_PREFIX: &str = "requests.hugepages-";
const DEVICE_CLASS_PREFIX: &str = "deviceclass.resource.kubernetes.io/";
const RESOURCE_CLAIMS: &str = "resourceclaims";
const RESOURCE_GROUP: &str = "resource.k8s.io";
/// What follows a device class in the name its devices are charged under.
const DEVICES_PER_CLASS_SUFFIX: &str = ".deviceclass.resource.k8s.io/devices";
const EXTENDED_RESOURCE_CLAIM_ANNOTATION: &str = "resource.kubernetes.io/extended-resource-claim";
/// The most devices one request can be allocated, charged for a request that asks for all.
const ALLOCATION_RESULTS_MAX_SIZE: i64 = 32;
const STORAGE_CLASS_SUFFIX: &str = ".storageclass.storage.k8s.io/";
const STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

const SCOPE_TERMINATING: &str = "Terminating";
const SCOPE_NOT_TERMINATING: &str = "NotTerminating";
const SCOPE_BEST_EFFORT: &str = "BestEffort";
const SCOPE_NOT_BEST_EFFORT: &str = "NotBestEffort";
const SCOPE_PRIORITY_CLASS: &str = "PriorityClass";
const SCOPE_CROSS_NAMESPACE_POD_AFFINITY: &str = "CrossNamespacePodAffinity";
const SCOPE_VOLUME_ATTRIBUTES_CLASS: &str = "VolumeAttributesClass";

/// Resources whose object count also goes by a bare name.
const COUNT_ALIASES: [&str; 4] = [
    "configmaps",
    "resourcequotas",
    "replicationcontrollers",
    "secrets",
];

#[derive(Debug, thiserror::Error)]
pub enum EvaluatorError {
    #[error("malformed object: {0}")]
    Decode(String),
    #[error("failed to parse and convert selector: {0}")]
    Selector(String),
    #[error("must specify {0}")]
    MissingResources(String),
    #[error("looking up what a ResourceClaim is charged by: {0}")]
    Lookup(#[from] LookupError),
}

/// A [`ClaimLookup`] could not read what it was asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct LookupError(pub String);

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, EvaluatorError> {
    serde_json::from_slice(bytes).map_err(|e| EvaluatorError::Decode(e.to_string()))
}

fn one() -> Quantity {
    Quantity::new(1, Format::DecimalSI)
}

fn count(n: usize) -> Quantity {
    Quantity::new(i64::try_from(n).unwrap_or(i64::MAX), Format::DecimalSI)
}

/// The quota resource name counting objects of a resource: `count/<resource>.<group>`.
#[must_use]
pub fn object_count_name(resource: &GroupResource) -> String {
    if resource.group.is_empty() {
        format!("count/{}", resource.resource)
    } else {
        format!("count/{}.{}", resource.resource, resource.group)
    }
}

/// Each name of `a` that is in `b`, once, sorted.
#[must_use]
pub fn intersection(a: &[String], b: &[String]) -> Vec<String> {
    let set: BTreeSet<&String> = a.iter().filter(|name| b.contains(name)).collect();
    set.into_iter().cloned().collect()
}

/// Each name of `a` that is not in `b`, once, sorted.
#[must_use]
pub fn difference(a: &[String], b: &[String]) -> Vec<String> {
    let set: BTreeSet<&String> = a.iter().filter(|name| !b.contains(name)).collect();
    set.into_iter().cloned().collect()
}

#[must_use]
pub fn resource_names(resources: &ResourceList) -> Vec<String> {
    resources.keys().cloned().collect()
}

/// Whether both lists hold the same names with equal amounts.
#[must_use]
pub fn equals(a: &ResourceList, b: &ResourceList) -> bool {
    a.len() == b.len() && a.iter().all(|(name, value)| b.get(name) == Some(value))
}

/// Whether `a` stays within `b` for every name both have, and the names where it does not.
#[must_use]
pub fn less_than_or_equal(a: &ResourceList, b: &ResourceList) -> (bool, Vec<String>) {
    let exceeded: Vec<String> = b
        .iter()
        .filter(|(name, value)| a.get(*name).is_some_and(|other| other > *value))
        .map(|(name, _)| name.clone())
        .collect();
    (exceeded.is_empty(), exceeded)
}

/// The larger amount per name over both lists.
#[must_use]
pub fn max(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut result = a.clone();
    max_into(&mut result, b);
    result
}

#[must_use]
pub fn add(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut result = a.clone();
    for (name, value) in b {
        match result.get_mut(name) {
            Some(sum) => sum.add(value),
            None => {
                result.insert(name.clone(), value.clone());
            }
        }
    }
    result
}

#[must_use]
pub fn subtract(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut result = a.clone();
    for (name, value) in b {
        match result.get_mut(name) {
            Some(rest) => rest.sub(value),
            None => {
                let mut negated = value.clone();
                negated.neg();
                result.insert(name.clone(), negated);
            }
        }
    }
    result
}

/// `a - b` with every amount below zero, and every name only `b` has, at zero.
#[must_use]
pub fn subtract_with_non_negative_result(a: &ResourceList, b: &ResourceList) -> ResourceList {
    let mut result = subtract(a, b);
    for (name, value) in &mut result {
        if value.sign() <= 0 || !a.contains_key(name) {
            *value = Quantity::default();
        }
    }
    result
}

/// The entries of `resources` under one of `names`.
#[must_use]
pub fn mask(resources: &ResourceList, names: &[String]) -> ResourceList {
    resources
        .iter()
        .filter(|(name, _)| names.contains(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

#[must_use]
pub fn is_zero(a: &ResourceList) -> bool {
    a.values().all(Quantity::is_zero)
}

#[must_use]
pub fn remove_zeros(a: &ResourceList) -> ResourceList {
    a.iter()
        .filter(|(_, value)| !value.is_zero())
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The names with an amount below zero.
#[must_use]
pub fn is_negative(a: &ResourceList) -> Vec<String> {
    a.iter()
        .filter(|(_, value)| value.sign() < 0)
        .map(|(name, _)| name.clone())
        .collect()
}

/// One requirement of a quota's scope: a bare scope is the requirement that it `Exists`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeRequirement {
    pub scope_name: String,
    pub operator: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

impl ScopeRequirement {
    #[must_use]
    pub fn exists(scope_name: &str) -> Self {
        Self {
            scope_name: scope_name.to_owned(),
            operator: "Exists".to_owned(),
            values: Vec::new(),
        }
    }

    /// Whether an object matches that carries `value` for this scope, or carries none.
    fn selects(&self, value: Option<&str>) -> Result<bool, EvaluatorError> {
        let operator = match self.operator.as_str() {
            "In" => Operator::In,
            "NotIn" => Operator::NotIn,
            "Exists" => Operator::Exists,
            "DoesNotExist" => Operator::DoesNotExist,
            other => {
                return Err(EvaluatorError::Selector(format!(
                    "{other:?} is not a valid scope selector operator"
                )));
            }
        };
        let requirement = Requirement::new(&self.scope_name, operator, self.values.clone())
            .map_err(|e| EvaluatorError::Selector(e.to_string()))?;
        let labels: StringMap = value
            .map(|value| (self.scope_name.as_str(), value))
            .into_iter()
            .collect();
        Ok(requirement.matches(&labels))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeSelector {
    #[serde(default)]
    match_expressions: Option<Vec<ScopeRequirement>>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaSpec {
    #[serde(default)]
    pub hard: Option<ResourceList>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    scope_selector: Option<ScopeSelector>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QuotaStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard: Option<ResourceList>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<ResourceList>,
}

/// The parts of a ResourceQuota that decide what it charges.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct Quota {
    #[serde(default)]
    pub spec: QuotaSpec,
    #[serde(default)]
    pub status: QuotaStatus,
}

impl Quota {
    /// # Errors
    /// When the bytes are not a ResourceQuota.
    pub fn from_json(bytes: &[u8]) -> Result<Self, EvaluatorError> {
        decode(bytes)
    }

    /// Everything an object must match to be charged to this quota.
    #[must_use]
    pub fn scope_requirements(&self) -> Vec<ScopeRequirement> {
        let scopes = self.spec.scopes.iter().flatten();
        let selected = self
            .spec
            .scope_selector
            .iter()
            .flat_map(|selector| selector.match_expressions.iter().flatten());
        scopes
            .map(|scope| ScopeRequirement::exists(scope))
            .chain(selected.cloned())
            .collect()
    }
}

/// What the charge of a ResourceClaim depends on beyond the claim: the device classes,
/// which may give their devices an extended resource name, and the pod a claim for
/// extended resources was made for, which is charged the same devices as requests.
pub trait ClaimLookup: Send + Sync {
    /// Every DeviceClass, as JSON.
    ///
    /// # Errors
    /// When the classes cannot be read. A claim is then not charged at all rather than
    /// charged without the names its classes give.
    fn device_classes(&self) -> Result<Vec<Vec<u8>>, LookupError>;
    /// The pod of this name, as JSON; none also when it cannot be read.
    fn pod(&self, namespace: &str, name: &str) -> Option<Vec<u8>>;
    /// The ResourceClaims of the namespace, as JSON.
    ///
    /// # Errors
    /// When the claims cannot be read. A claim is then charged in full, without regard to
    /// what its pod is charged already.
    fn claims(&self, namespace: &str) -> Result<Vec<Vec<u8>>, LookupError>;
}

/// The lookup of an evaluator, if it has one. Evaluators compare by what they charge.
#[derive(Clone, Default)]
struct Lookup(Option<Arc<dyn ClaimLookup>>);

impl fmt::Debug for Lookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "Lookup" } else { "None" })
    }
}

impl PartialEq for Lookup {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

impl Eq for Lookup {}

impl Lookup {
    fn classes(&self) -> Result<Vec<serde_json::Value>, LookupError> {
        let Some(lookup) = &self.0 else {
            return Ok(Vec::new());
        };
        let classes = lookup.device_classes()?;
        Ok(classes
            .iter()
            .filter_map(|class| serde_json::from_slice(class).ok())
            .collect())
    }

    /// The extended resource name the class gives its devices, if it names one.
    fn extended_resource(&self, class: &str) -> Result<Option<String>, LookupError> {
        Ok(self
            .classes()?
            .iter()
            .find(|found| found["metadata"]["name"] == class)
            .and_then(|found| found["spec"]["extendedResourceName"].as_str())
            .filter(|name| !name.is_empty())
            .map(str::to_owned))
    }

    /// Whether devices of some class go by this extended resource name: the name a class
    /// gives, or the implicit name of a class that exists.
    fn has_extended_resource(&self, resource: &str) -> Result<bool, LookupError> {
        let implicit = resource.strip_prefix(DEVICE_CLASS_PREFIX);
        Ok(self.classes()?.iter().any(|class| match implicit {
            Some(name) => class["metadata"]["name"] == name,
            None => class["spec"]["extendedResourceName"] == resource,
        }))
    }

    /// What the pod is charged that `claim` was made for, if the claim carries the pod's
    /// extended resources and is the one the pod counts: the pod names it, or, while the
    /// pod names none, it is the oldest such claim of the pod.
    fn pod_usage(&self, claim: &serde_json::Value, now: Time) -> Option<ResourceList> {
        let lookup = self.0.as_ref()?;
        let owner = extended_claim_owner(claim)?;
        let namespace = claim["metadata"]["namespace"].as_str()?;
        let pod = lookup.pod(namespace, owner["name"].as_str()?)?;
        let fields: serde_json::Value = serde_json::from_slice(&pod).ok()?;
        if fields["metadata"]["uid"] != owner["uid"] {
            return None;
        }
        let name = &claim["metadata"]["name"];
        let created = |claim: &serde_json::Value| {
            let at = claim["metadata"]["creationTimestamp"].as_str();
            at.and_then(|at| at.parse::<Time>().ok())
        };
        match &fields["status"]["extendedResourceClaimStatus"] {
            serde_json::Value::Null => {
                let older = lookup.claims(namespace).ok()?.iter().any(|other| {
                    let Ok(other) = serde_json::from_slice::<serde_json::Value>(other) else {
                        return false;
                    };
                    let same_pod = extended_claim_owner(&other)
                        .is_some_and(|other| other["uid"] == owner["uid"]);
                    same_pod
                        && (created(&other), other["metadata"]["name"].as_str())
                            < (created(claim), name.as_str())
                });
                if older {
                    return None;
                }
            }
            status if status["resourceClaimName"] != *name => return None,
            _ => {}
        }
        Some(pod_usage(&decode(&pod).ok()?, now))
    }
}

/// The reference to the pod that controls a claim made for the pod's extended resources.
fn extended_claim_owner(claim: &serde_json::Value) -> Option<&serde_json::Value> {
    let metadata = &claim["metadata"];
    if metadata["annotations"][EXTENDED_RESOURCE_CLAIM_ANNOTATION] != "true" {
        return None;
    }
    let owners = metadata["ownerReferences"].as_array()?;
    let controller = owners.iter().find(|owner| owner["controller"] == true)?;
    (controller["kind"] == "Pod" && controller["apiVersion"] == "v1").then_some(controller)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pods,
    Services,
    PersistentVolumeClaims,
    ResourceClaims,
    ObjectCount,
}

/// How objects of one resource are charged. Every resource has an evaluator: at the least its
/// objects are counted under `count/<resource>.<group>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluator {
    resource: GroupResource,
    kind: Kind,
    /// The names an object of the resource is always charged one of.
    counts: Vec<String>,
    lookup: Lookup,
}

impl Evaluator {
    #[must_use]
    pub fn for_resource(resource: &GroupResource) -> Self {
        let core = resource.group.is_empty();
        let kind = match &*resource.resource {
            PODS if core => Kind::Pods,
            SERVICES if core => Kind::Services,
            PERSISTENT_VOLUME_CLAIMS if core => Kind::PersistentVolumeClaims,
            RESOURCE_CLAIMS if resource.group == RESOURCE_GROUP => Kind::ResourceClaims,
            _ => Kind::ObjectCount,
        };
        let mut counts = vec![object_count_name(resource)];
        if core && COUNT_ALIASES.contains(&&*resource.resource) {
            counts.push(resource.resource.to_string());
        }
        Self {
            resource: resource.clone(),
            kind,
            counts,
            lookup: Lookup::default(),
        }
    }

    /// The evaluator charging ResourceClaims also by the extended resource names of
    /// their device classes. Without a lookup they are charged per device class only.
    #[must_use]
    pub fn with_claim_lookup(mut self, lookup: Arc<dyn ClaimLookup>) -> Self {
        self.lookup = Lookup(Some(lookup));
        self
    }

    /// Whether ResourceClaims are charged under the quota name of an extended resource:
    /// `requests.` and the implicit name of a class that also gives an explicit one, or
    /// `requests.` and a name devices of some class go by. While the classes cannot be
    /// read every such name may be one: the usage then fails instead of leaving it out.
    fn charges_extended_resource(&self, name: &str) -> bool {
        let Some(requested) = name.strip_prefix(REQUESTS_PREFIX) else {
            return false;
        };
        if let Some(class) = requested.strip_prefix(DEVICE_CLASS_PREFIX) {
            match self.lookup.extended_resource(class) {
                Ok(Some(_)) | Err(_) => return true,
                Ok(None) => {}
            }
        }
        is_extended_resource_name_for_quota(name)
            && self.lookup.has_extended_resource(requested).unwrap_or(true)
    }

    /// What the devices of a claim are charged as extended resources, beyond what the
    /// pod the claim was made for is charged for the same names already.
    fn extended_usage(
        &self,
        devices: &ResourceList,
        pod: Option<ResourceList>,
    ) -> Result<ResourceList, LookupError> {
        let mut extended = ResourceList::new();
        if self.lookup.0.is_none() {
            return Ok(extended);
        }
        for (name, quantity) in devices {
            let Some(class) = name.strip_suffix(DEVICES_PER_CLASS_SUFFIX) else {
                continue;
            };
            if class.is_empty() {
                continue;
            }
            let implicit = format!("{REQUESTS_PREFIX}{DEVICE_CLASS_PREFIX}{class}");
            extended.insert(implicit, quantity.clone());
            if let Some(resource) = self.lookup.extended_resource(class)? {
                extended.insert(format!("{REQUESTS_PREFIX}{resource}"), quantity.clone());
            }
        }
        let beyond_pod = subtract(
            &extended,
            &mask(&pod.unwrap_or_default(), &resource_names(&extended)),
        );
        Ok(beyond_pod
            .into_iter()
            .filter(|(_, quantity)| quantity.sign() > 0)
            .collect())
    }

    #[must_use]
    pub fn group_resource(&self) -> &GroupResource {
        &self.resource
    }

    /// The names among `names` that objects of this resource are charged under.
    #[must_use]
    pub fn matching_resources(&self, names: &[String]) -> Vec<String> {
        match self.kind {
            Kind::ObjectCount => intersection(names, &self.counts),
            Kind::ResourceClaims => names
                .iter()
                .filter(|name| {
                    **name == self.counts[0]
                        || name.ends_with(DEVICES_PER_CLASS_SUFFIX)
                        || self.charges_extended_resource(name)
                })
                .cloned()
                .collect(),
            Kind::Services => {
                let own = [
                    self.counts[0].as_str(),
                    SERVICES,
                    SERVICES_NODE_PORTS,
                    SERVICES_LOAD_BALANCERS,
                ]
                .map(str::to_owned);
                intersection(names, &own)
            }
            Kind::Pods => {
                let own = [
                    self.counts[0].as_str(),
                    CPU,
                    MEMORY,
                    EPHEMERAL_STORAGE,
                    "requests.cpu",
                    "requests.memory",
                    "requests.ephemeral-storage",
                    "limits.cpu",
                    "limits.memory",
                    "limits.ephemeral-storage",
                    PODS,
                ]
                .map(str::to_owned);
                let mut result = intersection(names, &own);
                for name in names {
                    if name.starts_with(HUGE_PAGES_PREFIX)
                        || name.starts_with(REQUESTS_HUGE_PAGES_PREFIX)
                    {
                        result.push(name.clone());
                    }
                    if is_extended_resource_name_for_quota(name) {
                        result.push(name.clone());
                    }
                }
                result
            }
            Kind::PersistentVolumeClaims => names
                .iter()
                .filter(|name| {
                    **name == self.counts[0]
                        || *name == PERSISTENT_VOLUME_CLAIMS
                        || *name == REQUESTS_STORAGE
                        || [PERSISTENT_VOLUME_CLAIMS, REQUESTS_STORAGE]
                            .iter()
                            .any(|own| {
                                name.strip_suffix(own)
                                    .is_some_and(|class| class.ends_with(STORAGE_CLASS_SUFFIX))
                            })
                })
                .cloned()
                .collect(),
        }
    }

    /// What the object is charged. A pod that has finished, or whose deletion grace period
    /// has passed at `now`, is charged its count only.
    ///
    /// # Errors
    /// When the object does not decode as its resource, or what a ResourceClaim is charged
    /// by cannot be looked up.
    pub fn usage(&self, object: &[u8], now: Time) -> Result<ResourceList, EvaluatorError> {
        match self.kind {
            Kind::Pods => Ok(pod_usage(&decode(object)?, now)),
            Kind::Services => Ok(service_usage(&decode(object)?)),
            Kind::PersistentVolumeClaims => Ok(claim_usage(
                &decode(object)?,
                &annotations(object).map_err(|e| EvaluatorError::Decode(e.to_string()))?,
            )),
            Kind::ResourceClaims => {
                let claim: serde_json::Value = decode(object)?;
                let mut devices = device_usage(&claim);
                let extended = self.extended_usage(&devices, self.lookup.pod_usage(&claim, now))?;
                devices.extend(extended);
                Ok(add(&self.count_usage(), &devices))
            }
            Kind::ObjectCount => Ok(self.count_usage()),
        }
    }

    /// Whether what an object is charged depends on more than its existence.
    pub(super) fn charges_by_content(&self) -> bool {
        self.kind != Kind::ObjectCount
    }

    fn count_usage(&self) -> ResourceList {
        self.counts
            .iter()
            .map(|name| (name.clone(), one()))
            .collect()
    }

    /// Whether the object is within one requirement of a quota's scope. Only pods and claims
    /// have scopes; nothing else ever matches one.
    ///
    /// # Errors
    /// When the object does not decode or the requirement is not a valid selector.
    pub fn matches_scope(
        &self,
        scope: &ScopeRequirement,
        object: &[u8],
    ) -> Result<bool, EvaluatorError> {
        match self.kind {
            Kind::Pods => pod_matches_scope(scope, &decode(object)?),
            Kind::PersistentVolumeClaims => claim_matches_scope(scope, &decode(object)?),
            Kind::Services | Kind::ResourceClaims | Kind::ObjectCount => Ok(false),
        }
    }

    /// The requirements among `scopes` the object matches.
    ///
    /// # Errors
    /// As [`Self::matches_scope`].
    pub fn matching_scopes(
        &self,
        object: &[u8],
        scopes: &[ScopeRequirement],
    ) -> Result<Vec<ScopeRequirement>, EvaluatorError> {
        let mut matched = Vec::new();
        if !matches!(self.kind, Kind::Pods | Kind::PersistentVolumeClaims) {
            return Ok(matched);
        }
        for scope in scopes {
            if self.matches_scope(scope, object)? {
                matched.push(scope.clone());
            }
        }
        Ok(matched)
    }

    /// The limited scopes no matched quota scope covers.
    #[must_use]
    pub fn uncovered_quota_scopes(
        &self,
        limited: &[ScopeRequirement],
        matched: &[ScopeRequirement],
    ) -> Vec<ScopeRequirement> {
        if !matches!(self.kind, Kind::Pods | Kind::PersistentVolumeClaims) {
            return Vec::new();
        }
        limited
            .iter()
            .filter(|scope| !matched.iter().any(|m| m.scope_name == scope.scope_name))
            .cloned()
            .collect()
    }

    /// Whether the quota charges this object: it limits one of the resource's names and the
    /// object is within all of its scopes.
    ///
    /// # Errors
    /// As [`Self::matches_scope`].
    pub fn matches(&self, quota: &Quota, object: &[u8]) -> Result<bool, EvaluatorError> {
        let hard = quota.status.hard.as_ref().map(resource_names);
        let limited = !self
            .matching_resources(&hard.unwrap_or_default())
            .is_empty();
        let mut in_scope = true;
        for scope in quota.scope_requirements() {
            in_scope &= self.matches_scope(&scope, object)?;
        }
        Ok(limited && in_scope)
    }

    /// Checks that the object states every one of `required` that it must: a pod under a
    /// quota on cpu or memory has to give requests or limits for them.
    ///
    /// # Errors
    /// [`EvaluatorError::MissingResources`] naming what is missing per container.
    pub fn constraints(&self, required: &[String], object: &[u8]) -> Result<(), EvaluatorError> {
        match self.kind {
            Kind::Pods => pod_constraints(required, &decode(object)?),
            _ => Ok(()),
        }
    }

    /// The total charged under `resources` by the objects within all of `scopes`.
    ///
    /// # Errors
    /// When an object does not decode.
    pub fn usage_stats<'a>(
        &self,
        resources: &[String],
        scopes: &[ScopeRequirement],
        objects: impl IntoIterator<Item = &'a [u8]>,
        now: Time,
    ) -> Result<ResourceList, EvaluatorError> {
        let mut used: ResourceList = resources
            .iter()
            .map(|name| (name.clone(), Quantity::default()))
            .collect();
        for object in objects {
            let mut in_scope = true;
            for scope in scopes {
                match self.matches_scope(scope, object) {
                    Ok(matched) => in_scope &= matched,
                    // An unusable scope ends the count with what it has.
                    Err(EvaluatorError::Selector(_)) => return Ok(used),
                    Err(error) => return Err(error),
                }
            }
            if in_scope {
                used = add(&used, &self.usage(object, now)?);
            }
        }
        Ok(used)
    }

    /// Whether a change of the object can lower what quotas charge for it, so that they need
    /// recalculating.
    #[must_use]
    pub fn requires_replenish(&self, old: &[u8], new: &[u8], now: Time) -> bool {
        match self.kind {
            // The devices a claim asks for never change.
            Kind::ObjectCount | Kind::ResourceClaims => false,
            Kind::Services => {
                let quota_type = |bytes| {
                    decode::<Service>(bytes).map(|service| match service.spec.type_.as_str() {
                        kind @ ("NodePort" | "LoadBalancer") => kind.to_owned(),
                        _ => String::new(),
                    })
                };
                !matches!((quota_type(old), quota_type(new)), (Ok(a), Ok(b)) if a == b)
            }
            Kind::PersistentVolumeClaims => {
                let (Ok(old), Ok(new)) = (decode::<Claim>(old), decode::<Claim>(new)) else {
                    return true;
                };
                let allocated = |claim: &Claim| {
                    claim
                        .status
                        .allocated_resources
                        .as_ref()
                        .and_then(|r| r.get(STORAGE))
                        .cloned()
                        .unwrap_or_default()
                };
                allocated(&old) != allocated(&new)
                    || volume_attributes_classes(&old) != volume_attributes_classes(&new)
            }
            Kind::Pods => {
                let (Ok(old), Ok(new)) = (decode::<Pod>(old), decode::<Pod>(new)) else {
                    return true;
                };
                is_terminating(&old) != is_terminating(&new)
                    || !equals(&pod_usage(&old, now), &pod_usage(&new, now))
            }
        }
    }
}

/// The resources a quota's hard names can be charged by: the fixed evaluators plus whatever
/// `count/<resource>.<group>` names say. With a lookup, ResourceClaims are among them for
/// the extended resource names of device classes.
#[must_use]
pub fn limited_resources(
    hard: &[String],
    lookup: Option<&Arc<dyn ClaimLookup>>,
) -> BTreeSet<GroupResource> {
    let fixed = [PODS, SERVICES, PERSISTENT_VOLUME_CLAIMS]
        .into_iter()
        .chain(COUNT_ALIASES)
        .map(|resource| GroupResource::new("", resource))
        .chain([GroupResource::new(RESOURCE_GROUP, RESOURCE_CLAIMS)]);
    let counted = hard.iter().filter_map(|name| {
        let counted = name.strip_prefix("count/")?;
        let (resource, group) = counted.split_once('.').unwrap_or((counted, ""));
        (!resource.is_empty()).then(|| GroupResource::new(group, resource))
    });
    fixed
        .chain(counted)
        .filter(|resource| {
            let mut evaluator = Evaluator::for_resource(resource);
            evaluator.lookup = Lookup(lookup.cloned());
            !evaluator.matching_resources(hard).is_empty()
        })
        .collect()
}

/// The devices a ResourceClaim asks for, per device class. A request with alternatives is
/// charged the most any of them asks of a class; a request for all devices is charged the
/// most it can be allocated.
fn device_usage(claim: &serde_json::Value) -> ResourceList {
    let list = |value: &serde_json::Value| value.as_array().cloned().unwrap_or_default();
    let asked = |request: &serde_json::Value| {
        let class = request["deviceClassName"].as_str().unwrap_or_default();
        let devices = match request["allocationMode"].as_str() {
            Some("ExactCount") => request["count"].as_i64().unwrap_or_default(),
            Some("All") => ALLOCATION_RESULTS_MAX_SIZE,
            _ => 0,
        };
        (format!("{class}{DEVICES_PER_CLASS_SUFFIX}"), devices)
    };
    let mut used = ResourceList::new();
    for request in list(&claim["spec"]["devices"]["requests"]) {
        let mut most: BTreeMap<String, i64> = BTreeMap::new();
        let alternatives = list(&request["firstAvailable"]);
        if alternatives.is_empty() && request["exactly"].is_object() {
            most.extend([asked(&request["exactly"])]);
        }
        for alternative in &alternatives {
            let (name, devices) = asked(alternative);
            let highest = most.entry(name).or_default();
            *highest = devices.max(*highest);
        }
        let charged: ResourceList = most
            .into_iter()
            .map(|(name, devices)| (name, Quantity::new(devices, Format::DecimalSI)))
            .collect();
        used = add(&used, &charged);
    }
    used
}

fn is_native_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

fn is_extended_resource_name(name: &str) -> bool {
    !is_native_resource(name)
        && !name.starts_with(REQUESTS_PREFIX)
        && is_qualified_name(&format!("{REQUESTS_PREFIX}{name}")).is_empty()
}

fn is_extended_resource_name_for_quota(name: &str) -> bool {
    let Some(requested) = name.strip_prefix(REQUESTS_PREFIX) else {
        return false;
    };
    !is_native_resource(name) || requested.starts_with(DEVICE_CLASS_PREFIX)
}

#[derive(Debug, Default, Deserialize)]
struct Requirements {
    #[serde(default)]
    requests: Option<ResourceList>,
    #[serde(default)]
    limits: Option<ResourceList>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Container {
    #[serde(default)]
    name: String,
    #[serde(default)]
    resources: Option<Requirements>,
    #[serde(default)]
    restart_policy: Option<String>,
}

impl Container {
    fn requests(&self) -> Option<&ResourceList> {
        self.resources.as_ref()?.requests.as_ref()
    }

    fn limits(&self) -> Option<&ResourceList> {
        self.resources.as_ref()?.limits.as_ref()
    }
}

#[derive(Debug, Default, Deserialize)]
struct ContainerState {
    #[serde(default)]
    running: Option<IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerStatus {
    #[serde(default)]
    name: String,
    #[serde(default)]
    allocated_resources: Option<ResourceList>,
    #[serde(default)]
    resources: Option<Requirements>,
    #[serde(default)]
    state: Option<ContainerState>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffinityTerm {
    #[serde(default)]
    namespaces: Option<Vec<IgnoredAny>>,
    #[serde(default)]
    namespace_selector: Option<IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WeightedAffinityTerm {
    #[serde(default)]
    pod_affinity_term: AffinityTerm,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodAffinity {
    #[serde(default)]
    required_during_scheduling_ignored_during_execution: Option<Vec<AffinityTerm>>,
    #[serde(default)]
    preferred_during_scheduling_ignored_during_execution: Option<Vec<WeightedAffinityTerm>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affinity {
    #[serde(default)]
    pod_affinity: Option<PodAffinity>,
    #[serde(default)]
    pod_anti_affinity: Option<PodAffinity>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    #[serde(default)]
    containers: Option<Vec<Container>>,
    #[serde(default)]
    init_containers: Option<Vec<Container>>,
    #[serde(default)]
    overhead: Option<ResourceList>,
    #[serde(default)]
    resources: Option<Requirements>,
    #[serde(default)]
    active_deadline_seconds: Option<i64>,
    #[serde(default)]
    priority_class_name: Option<String>,
    #[serde(default)]
    affinity: Option<Affinity>,
}

#[derive(Debug, Default, Deserialize)]
struct PodCondition {
    #[serde(default, rename = "type")]
    type_: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtraNodeAllocatable {
    #[serde(default)]
    container_name: Option<String>,
    #[serde(default)]
    requests: Option<ResourceList>,
    #[serde(default)]
    limits: Option<ResourceList>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodStatus {
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    qos_class: Option<String>,
    #[serde(default)]
    conditions: Option<Vec<PodCondition>>,
    #[serde(default)]
    container_statuses: Option<Vec<ContainerStatus>>,
    #[serde(default)]
    init_container_statuses: Option<Vec<ContainerStatus>>,
    #[serde(default)]
    resources: Option<Requirements>,
    #[serde(default)]
    allocated_resources: Option<ResourceList>,
    #[serde(default)]
    extra_node_allocatable_resources: Option<Vec<ExtraNodeAllocatable>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodMeta {
    #[serde(default)]
    deletion_timestamp: Option<Time>,
    #[serde(default)]
    deletion_grace_period_seconds: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct Pod {
    #[serde(default)]
    metadata: PodMeta,
    #[serde(default)]
    spec: PodSpec,
    #[serde(default)]
    status: PodStatus,
}

impl Pod {
    fn containers(&self) -> &[Container] {
        self.spec.containers.as_deref().unwrap_or_default()
    }

    fn init_containers(&self) -> &[Container] {
        self.spec.init_containers.as_deref().unwrap_or_default()
    }

    fn resize_infeasible(&self) -> bool {
        self.status
            .conditions
            .iter()
            .flatten()
            .find(|condition| condition.type_ == "PodResizePending")
            .is_some_and(|condition| condition.reason.as_deref() == Some("Infeasible"))
    }

    /// What the scheduler granted the pod as a whole beyond its containers' own amounts.
    fn extra_node_allocatable(&self) -> Option<&ExtraNodeAllocatable> {
        self.status
            .extra_node_allocatable_resources
            .iter()
            .flatten()
            .find(|extra| {
                extra
                    .container_name
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
            })
    }
}

fn is_supported_pod_level_resource(name: &str) -> bool {
    name == CPU || name == MEMORY || name.starts_with(HUGE_PAGES_PREFIX)
}

fn is_limit_only_resource(name: &str) -> bool {
    name == "swap" || name == "pids"
}

fn add_into(list: &mut ResourceList, new: Option<&ResourceList>) {
    for (name, quantity) in new.into_iter().flatten() {
        if is_limit_only_resource(name) {
            continue;
        }
        match list.get_mut(name) {
            Some(value) => value.add(quantity),
            None => {
                list.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn max_into(list: &mut ResourceList, new: &ResourceList) {
    for (name, quantity) in new {
        if is_limit_only_resource(name) {
            continue;
        }
        if list.get(name).is_none_or(|value| quantity > value) {
            list.insert(name.clone(), quantity.clone());
        }
    }
}

/// `list` less `overhead`, floored at zero, for the names `list` has.
fn less_overhead(list: &ResourceList, overhead: Option<&ResourceList>) -> ResourceList {
    let mut result = list.clone();
    for (name, quantity) in overhead.into_iter().flatten() {
        if let Some(value) = result.get_mut(name) {
            value.sub(quantity);
            if value.sign() < 0 {
                *value = Quantity::default();
            }
        }
    }
    result
}

type ContainerAmounts = fn(Option<&Container>, Option<&ContainerStatus>, bool) -> ResourceList;

fn spec_requests(c: Option<&Container>, _: Option<&ContainerStatus>, _: bool) -> ResourceList {
    c.and_then(Container::requests).cloned().unwrap_or_default()
}

fn allocated_requests(
    c: Option<&Container>,
    status: Option<&ContainerStatus>,
    infeasible: bool,
) -> ResourceList {
    if let Some(allocated) = status.and_then(|s| s.allocated_resources.as_ref()) {
        return allocated.clone();
    }
    if infeasible {
        return ResourceList::new();
    }
    spec_requests(c, None, false)
}

fn actuated_requests(
    c: Option<&Container>,
    status: Option<&ContainerStatus>,
    infeasible: bool,
) -> ResourceList {
    let actuated = status
        .and_then(|s| s.resources.as_ref())
        .and_then(|r| r.requests.as_ref());
    match actuated {
        Some(actuated) => actuated.clone(),
        None => allocated_requests(c, status, infeasible),
    }
}

fn spec_limits(c: Option<&Container>, _: Option<&ContainerStatus>, _: bool) -> ResourceList {
    c.and_then(Container::limits).cloned().unwrap_or_default()
}

fn actuated_limits(
    c: Option<&Container>,
    status: Option<&ContainerStatus>,
    infeasible: bool,
) -> ResourceList {
    let actuated = status
        .and_then(|s| s.resources.as_ref())
        .and_then(|r| r.limits.as_ref());
    match actuated {
        Some(actuated) => actuated.clone(),
        None if infeasible => ResourceList::new(),
        None => spec_limits(c, None, false),
    }
}

/// Each container with its status, then each running status whose container has been removed
/// from the spec.
fn with_statuses<'a>(
    containers: &'a [Container],
    statuses: &'a [ContainerStatus],
) -> impl Iterator<Item = (Option<&'a Container>, Option<&'a ContainerStatus>)> {
    let paired = containers.iter().map(move |container| {
        let status = statuses.iter().find(|s| s.name == container.name);
        (Some(container), status)
    });
    let removed = statuses
        .iter()
        .filter(|status| status.state.as_ref().is_some_and(|s| s.running.is_some()))
        .filter(move |status| !containers.iter().any(|c| c.name == status.name))
        .map(|status| (None, Some(status)));
    paired.chain(removed)
}

/// The amounts a pod's containers need together: the sum of the regular and sidecar
/// containers, or the most any init container needs while it runs, whichever is larger.
fn aggregate(pod: &Pod, amounts: ContainerAmounts) -> ResourceList {
    let infeasible = pod.resize_infeasible();
    let statuses = pod.status.container_statuses.as_deref().unwrap_or_default();
    let init_statuses = pod
        .status
        .init_container_statuses
        .as_deref()
        .unwrap_or_default();
    let mut result = ResourceList::new();
    for (container, status) in with_statuses(pod.containers(), statuses) {
        add_into(&mut result, Some(&amounts(container, status, infeasible)));
    }
    let mut sidecars = ResourceList::new();
    let mut init = ResourceList::new();
    for (container, status) in with_statuses(pod.init_containers(), init_statuses) {
        let own = amounts(container, status, infeasible);
        let sidecar = container.is_some_and(|c| c.restart_policy.as_deref() == Some("Always"));
        if sidecar {
            add_into(&mut result, Some(&own));
            add_into(&mut sidecars, Some(&own));
            max_into(&mut init, &sidecars);
        } else {
            let mut combined = ResourceList::new();
            add_into(&mut combined, Some(&own));
            add_into(&mut combined, Some(&sidecars));
            max_into(&mut init, &combined);
        }
    }
    max_into(&mut result, &init);
    result
}

fn max_of(lists: &[&ResourceList]) -> ResourceList {
    let mut result = ResourceList::new();
    for (i, list) in lists.iter().enumerate() {
        if i == 0 {
            result = (*list).clone();
        } else {
            max_into(&mut result, list);
        }
    }
    result
}

/// What the pod requests, counting the larger of what its spec asks for and what its status
/// says it holds while a resize is under way.
fn pod_requests(pod: &Pod) -> ResourceList {
    let overhead = pod.spec.overhead.as_ref();
    let extra = pod
        .extra_node_allocatable()
        .and_then(|e| e.requests.as_ref());
    let infeasible = pod.resize_infeasible();
    let pod_status_requests = pod
        .status
        .resources
        .as_ref()
        .and_then(|r| r.requests.as_ref());

    let mut spec = aggregate(pod, spec_requests);
    add_into(&mut spec, extra);
    let (allocated, actuated) = match (&pod.status.allocated_resources, pod_status_requests) {
        (Some(allocated), Some(actuated)) => (
            less_overhead(allocated, overhead),
            less_overhead(actuated, overhead),
        ),
        _ => {
            let mut allocated = aggregate(pod, allocated_requests);
            add_into(&mut allocated, extra);
            (allocated, aggregate(pod, actuated_requests))
        }
    };
    let mut requests = if infeasible {
        max_of(&[&actuated, &allocated])
    } else {
        max_of(&[&spec, &actuated, &allocated])
    };

    let pod_level = pod
        .spec
        .resources
        .as_ref()
        .and_then(|r| r.requests.as_ref());
    if let Some(pod_level) = pod_level
        && pod_level
            .keys()
            .any(|name| is_supported_pod_level_resource(name))
    {
        let empty = ResourceList::new();
        let mut effective = if infeasible { &empty } else { pod_level }.clone();
        for status in [pod_status_requests, pod.status.allocated_resources.as_ref()]
            .into_iter()
            .flatten()
        {
            max_into(&mut effective, &less_overhead(status, overhead));
        }
        let held = pod.status.resources.is_some() || pod.status.allocated_resources.is_some();
        for (name, quantity) in if held { &effective } else { pod_level } {
            if is_supported_pod_level_resource(name) {
                requests.insert(name.clone(), quantity.clone());
            }
        }
    }
    add_into(&mut requests, overhead);
    requests
}

fn pod_limits(pod: &Pod) -> ResourceList {
    let overhead = pod.spec.overhead.as_ref();
    let extra = pod.extra_node_allocatable().and_then(|e| e.limits.as_ref());
    let infeasible = pod.resize_infeasible();
    let pod_status_limits = pod
        .status
        .resources
        .as_ref()
        .and_then(|r| r.limits.as_ref());

    let mut spec = aggregate(pod, spec_limits);
    add_into(&mut spec, extra);
    let actuated = match pod_status_limits {
        Some(actuated) => less_overhead(actuated, overhead),
        None => aggregate(pod, actuated_limits),
    };
    let mut limits = if infeasible {
        actuated
    } else {
        max_of(&[&spec, &actuated])
    };

    // A limit holds for the pod only if every container sets it.
    let all_containers = || pod.init_containers().iter().chain(pod.containers());
    for name in [CPU, MEMORY] {
        let unset = |c: &Container| {
            c.limits()
                .and_then(|l| l.get(name))
                .is_none_or(Quantity::is_zero)
        };
        if limits.contains_key(name) && all_containers().any(unset) {
            limits.remove(name);
        }
    }
    if extra.is_some_and(|extra| !extra.is_empty())
        && !all_containers().any(|c| {
            c.limits()
                .is_some_and(|l| l.contains_key(EPHEMERAL_STORAGE))
        })
    {
        limits.remove(EPHEMERAL_STORAGE);
    }

    let pod_level = pod.spec.resources.as_ref();
    let pod_level_set = pod_level.is_some_and(|resources| {
        let names = resources.requests.iter().chain(&resources.limits);
        names
            .flat_map(BTreeMap::keys)
            .any(|name| is_supported_pod_level_resource(name))
    });
    if pod_level_set {
        let empty = ResourceList::new();
        let spec_limits = pod_level.and_then(|r| r.limits.as_ref()).unwrap_or(&empty);
        let mut effective = if infeasible && pod.status.resources.is_some() {
            &empty
        } else {
            spec_limits
        }
        .clone();
        if let Some(status) = pod_status_limits {
            max_into(&mut effective, &less_overhead(status, overhead));
        }
        for (name, quantity) in &effective {
            if is_supported_pod_level_resource(name) {
                limits.insert(name.clone(), quantity.clone());
            }
        }
    }
    for (name, quantity) in overhead.into_iter().flatten() {
        if let Some(value) = limits.get_mut(name)
            && !value.is_zero()
        {
            value.add(quantity);
        }
    }
    limits
}

/// The quota names a set of requests and limits is charged under.
fn compute_usage(requests: &ResourceList, limits: &ResourceList) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert(PODS.to_owned(), one());
    for name in [CPU, MEMORY, EPHEMERAL_STORAGE] {
        if let Some(request) = requests.get(name) {
            result.insert(name.to_owned(), request.clone());
            result.insert(format!("{REQUESTS_PREFIX}{name}"), request.clone());
        }
        if let Some(limit) = limits.get(name) {
            result.insert(format!("{LIMITS_PREFIX}{name}"), limit.clone());
        }
    }
    for (name, request) in requests {
        if name.starts_with(HUGE_PAGES_PREFIX) {
            result.insert(name.clone(), request.clone());
            result.insert(format!("{REQUESTS_PREFIX}{name}"), request.clone());
        }
        if is_extended_resource_name(name) || name.starts_with(DEVICE_CLASS_PREFIX) {
            result.insert(format!("{REQUESTS_PREFIX}{name}"), request.clone());
        }
    }
    result
}

/// Whether the pod still holds resources: it has not finished and, if deleted, its grace
/// period has not passed.
fn pod_holds_resources(pod: &Pod, now: Time) -> bool {
    if matches!(pod.status.phase.as_deref(), Some("Failed" | "Succeeded")) {
        return false;
    }
    match (
        pod.metadata.deletion_timestamp,
        pod.metadata.deletion_grace_period_seconds,
    ) {
        (Some(deleted_at), Some(grace)) => now.unix() <= deleted_at.unix().saturating_add(grace),
        _ => true,
    }
}

fn pod_usage(pod: &Pod, now: Time) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert("count/pods".to_owned(), one());
    if !pod_holds_resources(pod, now) {
        return result;
    }
    add(
        &result,
        &compute_usage(&pod_requests(pod), &pod_limits(pod)),
    )
}

fn is_terminating(pod: &Pod) -> bool {
    pod.spec.active_deadline_seconds.is_some_and(|s| s >= 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Qos {
    BestEffort,
    Burstable,
    Guaranteed,
}

fn requirements_qos(resources: Option<&Requirements>) -> Qos {
    let empty = ResourceList::new();
    let requests = resources
        .and_then(|r| r.requests.as_ref())
        .unwrap_or(&empty);
    let limits = resources.and_then(|r| r.limits.as_ref()).unwrap_or(&empty);
    if requests.is_empty() && limits.is_empty() {
        return Qos::BestEffort;
    }
    let zero = Quantity::default();
    let mut qos = None;
    for name in [CPU, MEMORY] {
        let request = requests.get(name).unwrap_or(&zero);
        let limit = limits.get(name).unwrap_or(&zero);
        let resource_qos = if request != limit {
            return Qos::Burstable;
        } else if request.is_zero() {
            Qos::BestEffort
        } else {
            Qos::Guaranteed
        };
        match qos {
            None => qos = Some(resource_qos),
            Some(previous) if previous != resource_qos => return Qos::Burstable,
            Some(_) => {}
        }
    }
    qos.unwrap_or(Qos::BestEffort)
}

fn is_best_effort(pod: &Pod) -> bool {
    if let Some(class) = pod.status.qos_class.as_deref().filter(|c| !c.is_empty()) {
        return class == "BestEffort";
    }
    if let Some(pod_level) = &pod.spec.resources {
        let has = |list: &Option<ResourceList>| {
            list.as_ref()
                .is_some_and(|l| l.contains_key(CPU) || l.contains_key(MEMORY))
        };
        if has(&pod_level.requests) || has(&pod_level.limits) {
            return requirements_qos(Some(pod_level)) == Qos::BestEffort;
        }
    }
    let mut qos = None;
    for container in pod.init_containers().iter().chain(pod.containers()) {
        let container_qos = requirements_qos(container.resources.as_ref());
        match qos {
            _ if container_qos == Qos::Burstable => return false,
            None => qos = Some(container_qos),
            Some(previous) if previous != container_qos => return false,
            Some(_) => {}
        }
    }
    qos.unwrap_or(Qos::BestEffort) == Qos::BestEffort
}

fn uses_cross_namespace_pod_affinity(pod: &Pod) -> bool {
    let crosses = |term: &AffinityTerm| {
        term.namespaces.as_ref().is_some_and(|n| !n.is_empty()) || term.namespace_selector.is_some()
    };
    let Some(affinity) = &pod.spec.affinity else {
        return false;
    };
    [&affinity.pod_affinity, &affinity.pod_anti_affinity]
        .into_iter()
        .flatten()
        .any(|affinity| {
            affinity
                .required_during_scheduling_ignored_during_execution
                .iter()
                .flatten()
                .any(crosses)
                || affinity
                    .preferred_during_scheduling_ignored_during_execution
                    .iter()
                    .flatten()
                    .any(|weighted| crosses(&weighted.pod_affinity_term))
        })
}

fn pod_matches_scope(scope: &ScopeRequirement, pod: &Pod) -> Result<bool, EvaluatorError> {
    Ok(match scope.scope_name.as_str() {
        SCOPE_TERMINATING => is_terminating(pod),
        SCOPE_NOT_TERMINATING => !is_terminating(pod),
        SCOPE_BEST_EFFORT => is_best_effort(pod),
        SCOPE_NOT_BEST_EFFORT => !is_best_effort(pod),
        SCOPE_PRIORITY_CLASS => {
            let class = pod
                .spec
                .priority_class_name
                .as_deref()
                .filter(|c| !c.is_empty());
            if scope.operator == "Exists" {
                class.is_some()
            } else {
                scope.selects(class)?
            }
        }
        SCOPE_CROSS_NAMESPACE_POD_AFFINITY => uses_cross_namespace_pod_affinity(pod),
        _ => false,
    })
}

fn pod_constraints(required: &[String], pod: &Pod) -> Result<(), EvaluatorError> {
    const VALIDATED: [&str; 6] = [
        CPU,
        MEMORY,
        "requests.cpu",
        "requests.memory",
        "limits.cpu",
        "limits.memory",
    ];
    let empty = ResourceList::new();
    let stated = |resources: Option<&Requirements>| {
        compute_usage(
            resources
                .and_then(|r| r.requests.as_ref())
                .unwrap_or(&empty),
            resources.and_then(|r| r.limits.as_ref()).unwrap_or(&empty),
        )
    };
    let mut required: BTreeSet<&str> = required
        .iter()
        .map(String::as_str)
        .filter(|name| VALIDATED.contains(name))
        .collect();
    if let Some(pod_level) = &pod.spec.resources {
        let covered = stated(Some(pod_level));
        required.retain(|name| !covered.contains_key(*name));
    }
    let mut missing = BTreeMap::<&str, BTreeSet<&str>>::new();
    for container in pod.containers().iter().chain(pod.init_containers()) {
        let has = stated(container.resources.as_ref());
        for name in &required {
            if !has.contains_key(*name) {
                missing.entry(name).or_default().insert(&container.name);
            }
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let messages: Vec<String> = missing
        .iter()
        .map(|(name, containers)| {
            let containers: Vec<&str> = containers.iter().copied().collect();
            format!("{name} for: {}", containers.join(","))
        })
        .collect();
    Err(EvaluatorError::MissingResources(messages.join("; ")))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServicePort {
    #[serde(default)]
    node_port: Option<i32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceSpec {
    #[serde(default, rename = "type")]
    type_: String,
    #[serde(default)]
    ports: Option<Vec<ServicePort>>,
    #[serde(default)]
    allocate_load_balancer_node_ports: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct Service {
    #[serde(default)]
    spec: ServiceSpec,
}

fn service_usage(service: &Service) -> ResourceList {
    let ports = service.spec.ports.as_deref().unwrap_or_default();
    let (node_ports, load_balancers) = match service.spec.type_.as_str() {
        "NodePort" => (ports.len(), 0),
        "LoadBalancer" if service.spec.allocate_load_balancer_node_ports == Some(false) => {
            let assigned = |port: &&ServicePort| port.node_port.is_some_and(|p| p != 0);
            (ports.iter().filter(assigned).count(), 1)
        }
        "LoadBalancer" => (ports.len(), 1),
        _ => (0, 0),
    };
    [
        ("count/services", one()),
        (SERVICES, one()),
        (SERVICES_NODE_PORTS, count(node_ports)),
        (SERVICES_LOAD_BALANCERS, count(load_balancers)),
    ]
    .into_iter()
    .map(|(name, quantity)| (name.to_owned(), quantity))
    .collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimSpec {
    #[serde(default)]
    resources: Option<Requirements>,
    #[serde(default)]
    storage_class_name: Option<String>,
    #[serde(default)]
    volume_attributes_class_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModifyVolumeStatus {
    #[serde(default)]
    target_volume_attributes_class_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaimStatus {
    #[serde(default)]
    allocated_resources: Option<ResourceList>,
    #[serde(default)]
    current_volume_attributes_class_name: Option<String>,
    #[serde(default)]
    modify_volume_status: Option<ModifyVolumeStatus>,
}

#[derive(Debug, Default, Deserialize)]
struct Claim {
    #[serde(default)]
    spec: ClaimSpec,
    #[serde(default)]
    status: ClaimStatus,
}

fn rounded_up(quantity: &Quantity) -> Quantity {
    let mut rounded = quantity.clone();
    rounded.round_up(0);
    rounded
}

fn claim_usage(claim: &Claim, annotations: &StringMap) -> ResourceList {
    let mut result = ResourceList::new();
    result.insert(PERSISTENT_VOLUME_CLAIMS.to_owned(), one());
    result.insert("count/persistentvolumeclaims".to_owned(), one());
    let class = annotations
        .get(STORAGE_CLASS_ANNOTATION)
        .or(claim.spec.storage_class_name.as_deref())
        .filter(|class| !class.is_empty());
    if let Some(class) = class {
        result.insert(
            format!("{class}{STORAGE_CLASS_SUFFIX}{PERSISTENT_VOLUME_CLAIMS}"),
            one(),
        );
    }
    let requested = claim
        .spec
        .resources
        .as_ref()
        .and_then(|r| r.requests.as_ref())
        .and_then(|r| r.get(STORAGE))
        .map(rounded_up);
    if let Some(mut storage) = requested {
        let allocated = claim
            .status
            .allocated_resources
            .as_ref()
            .and_then(|r| r.get(STORAGE));
        if let Some(allocated) = allocated
            && *allocated > storage
        {
            storage = rounded_up(allocated);
        }
        if let Some(class) = class {
            result.insert(
                format!("{class}{STORAGE_CLASS_SUFFIX}{REQUESTS_STORAGE}"),
                storage.clone(),
            );
        }
        result.insert(REQUESTS_STORAGE.to_owned(), storage);
    }
    result
}

fn volume_attributes_classes(claim: &Claim) -> BTreeSet<&str> {
    [
        claim.spec.volume_attributes_class_name.as_deref(),
        claim.status.current_volume_attributes_class_name.as_deref(),
        claim
            .status
            .modify_volume_status
            .as_ref()
            .and_then(|s| s.target_volume_attributes_class_name.as_deref()),
    ]
    .into_iter()
    .flatten()
    .filter(|name| !name.is_empty())
    .collect()
}

fn claim_matches_scope(scope: &ScopeRequirement, claim: &Claim) -> Result<bool, EvaluatorError> {
    if scope.scope_name != SCOPE_VOLUME_ATTRIBUTES_CLASS {
        return Ok(false);
    }
    let classes = volume_attributes_classes(claim);
    if scope.operator == "Exists" {
        return Ok(!classes.is_empty());
    }
    if classes.is_empty() {
        return scope.selects(None);
    }
    for class in classes {
        if scope.selects(Some(class))? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
