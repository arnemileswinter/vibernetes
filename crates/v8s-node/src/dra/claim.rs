//! What the agent reads of a ResourceClaim, and which claims a pod uses.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Container, Pod, PodResourceClaim};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde::Deserialize;

use super::DraError;
use crate::pod::runtime_pod::{name, namespace, uid};

/// Resource names with this prefix are served by a device class, whatever their form.
const DEVICE_CLASS_PREFIX: &str = "deviceclass.resource.kubernetes.io/";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DeviceResult {
    pub driver: String,
    #[serde(default)]
    pub skip_node_operations: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DeviceAllocation {
    #[serde(default)]
    results: Vec<DeviceResult>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Allocation {
    #[serde(default)]
    devices: DeviceAllocation,
}

#[derive(Debug, Default, Deserialize)]
struct Consumer {
    #[serde(default)]
    uid: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    allocation: Option<Allocation>,
    #[serde(default)]
    reserved_for: Vec<Consumer>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct Claim {
    metadata: ObjectMeta,
    #[serde(default)]
    status: Status,
}

impl Claim {
    pub(super) fn name(&self) -> &str {
        self.metadata.name.as_deref().unwrap_or_default()
    }

    pub(super) fn namespace(&self) -> &str {
        self.metadata.namespace.as_deref().unwrap_or_default()
    }

    pub(super) fn uid(&self) -> &str {
        self.metadata.uid.as_deref().unwrap_or_default()
    }

    pub(super) fn allocation(&self) -> Option<&Allocation> {
        self.status.allocation.as_ref()
    }

    pub(super) fn results(&self) -> &[DeviceResult] {
        self.allocation()
            .map_or(&[], |allocation| &allocation.devices.results)
    }

    /// Fails unless the claim was generated for the pod.
    pub(super) fn check_created_for(&self, pod: &Pod) -> Result<(), DraError> {
        let described = || {
            format!(
                "ResourceClaim {}/{} was not created for Pod {}/{}",
                self.namespace(),
                self.name(),
                namespace(pod),
                name(pod)
            )
        };
        if self.namespace() != namespace(pod) {
            return Err(DraError(format!(
                "ResourceClaim {}/{} is not in the same namespace as Pod {}/{}",
                self.namespace(),
                self.name(),
                namespace(pod),
                name(pod)
            )));
        }
        let controlled = self
            .metadata
            .owner_references
            .iter()
            .flatten()
            .any(|owner| owner.controller == Some(true) && owner.uid == uid(pod));
        if !controlled {
            return Err(DraError(format!("{} (Pod is not owner)", described())));
        }
        Ok(())
    }

    pub(super) fn is_reserved_for(&self, pod: &Pod) -> bool {
        self.status
            .reserved_for
            .iter()
            .any(|consumer| consumer.uid == uid(pod))
    }
}

/// A claim of a pod by its object name.
pub(super) struct PodClaim {
    pub claim_name: String,
    /// The claim was generated from a template, so it must be the one made for this pod.
    pub generated: bool,
}

/// The claim object behind an entry of `spec.resourceClaims`. `None` when the pod's
/// status says the entry needs no claim.
pub(super) fn claim_of(pod: &Pod, entry: &PodResourceClaim) -> Result<Option<PodClaim>, DraError> {
    if let Some(claim_name) = &entry.resource_claim_name {
        return Ok(Some(PodClaim {
            claim_name: claim_name.clone(),
            generated: false,
        }));
    }
    if entry.resource_claim_template_name.is_none() {
        return Err(DraError(format!(
            "pod \"{}/{}\", spec.resourceClaim \"{}\": none of the supported fields are set",
            namespace(pod),
            name(pod),
            entry.name
        )));
    }
    let statuses = pod
        .status
        .as_ref()
        .and_then(|status| status.resource_claim_statuses.as_ref());
    match statuses
        .into_iter()
        .flatten()
        .find(|s| s.name == entry.name)
    {
        Some(status) => Ok(status
            .resource_claim_name
            .clone()
            .map(|claim_name| PodClaim {
                claim_name,
                generated: true,
            })),
        None => Err(DraError(format!(
            "pod \"{}/{}\": ResourceClaim not created yet",
            namespace(pod),
            name(pod)
        ))),
    }
}

/// The claim that backs the pod's extended resources, if the scheduler made one.
pub(super) fn extended_resource_claim(pod: &Pod) -> Option<&str> {
    pod.status
        .as_ref()?
        .extended_resource_claim_status
        .as_ref()
        .map(|status| status.resource_claim_name.as_str())
}

/// Every claim the pod uses, each once however often the pod names it.
pub(super) fn claims_of(pod: &Pod) -> Result<Vec<PodClaim>, DraError> {
    let entries = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.resource_claims.as_ref());
    let mut claims: BTreeMap<String, bool> = BTreeMap::new();
    for entry in entries.into_iter().flatten() {
        if let Some(claim) = claim_of(pod, entry)? {
            *claims.entry(claim.claim_name).or_default() |= claim.generated;
        }
    }
    if let Some(claim_name) = extended_resource_claim(pod) {
        claims.entry(claim_name.to_owned()).or_default();
    }
    let claims = claims.into_iter().map(|(claim_name, generated)| PodClaim {
        claim_name,
        generated,
    });
    Ok(claims.collect())
}

fn is_native_resource(resource: &str) -> bool {
    !resource.contains('/') || resource.contains("kubernetes.io/")
}

/// Whether a resource name may be served by a device class.
fn is_dra_extended_resource(resource: &str) -> bool {
    resource.starts_with(DEVICE_CLASS_PREFIX)
        || (!is_native_resource(resource) && !resource.starts_with("requests."))
}

/// The requests of the pod's extended-resource claim that serve this container.
pub(super) fn extended_resource_requests<'a>(
    pod: &'a Pod,
    container: &'a Container,
) -> impl Iterator<Item = &'a str> {
    let requested = move |resource: &str| {
        container
            .resources
            .as_ref()
            .and_then(|resources| resources.requests.as_ref())
            .and_then(|requests| requests.get(resource))
            .is_some_and(|quantity| !is_zero(&quantity.0))
            && is_dra_extended_resource(resource)
    };
    pod.status
        .as_ref()
        .and_then(|status| status.extended_resource_claim_status.as_ref())
        .into_iter()
        .flat_map(|status| &status.request_mappings)
        .filter(move |mapping| {
            mapping.container_name == container.name && requested(&mapping.resource_name)
        })
        .map(|mapping| mapping.request_name.as_str())
}

fn is_zero(quantity: &str) -> bool {
    let digits = quantity.trim_start_matches(['+', '-']);
    let number_end = digits
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(digits.len());
    digits[..number_end].chars().all(|c| c == '0' || c == '.')
}

/// The first segment of a request reference, which may name a subrequest after a slash.
pub(super) fn base_request(reference: &str) -> &str {
    reference.split('/').next().unwrap_or(reference)
}
