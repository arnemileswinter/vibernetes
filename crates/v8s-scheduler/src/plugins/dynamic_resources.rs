//! Places pods by the devices their ResourceClaims ask for: a claim that is allocated
//! ties the pod to the nodes its devices can be used on, one that is not gets devices
//! allocated for the node under consideration.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::dra::allocator::{AllocateError, Allocator, Node, OPTIONAL_NODE_OPERATIONS};
use crate::dra::slice::{Slice, selector_matches};
use crate::dra::{AllocatedState, Claim, ClaimSpec, Class, Resources, Selectors, api};
use crate::model::{
    ContainerDeviceRequests, NodeInfo, Pod, ResourceClaimSource, is_device_resource,
};
use crate::plugins::{Plugin, Rejection};

/// Consumers a claim can be reserved for.
const MAX_RESERVED_FOR: usize = 256;
/// Alternatives a request can name.
const MAX_ALTERNATIVES: i64 = 8;

fn unresolvable(reason: impl Into<std::borrow::Cow<'static, str>>) -> Rejection {
    Rejection::unresolvable(Plugin::DynamicResources, reason)
}

type ExtendedClaimParts = (ClaimSpec, Vec<ExtendedRequest>, Vec<RequestMapping>);

/// The claims of one pod and what allocating the open ones needs.
#[derive(Debug, Clone)]
pub struct State {
    /// In the order the pod names them.
    claims: Vec<Arc<Claim>>,
    /// Indices into `claims` of those without an allocation.
    open: Vec<usize>,
    allocated: AllocatedState,
    slices: Vec<Arc<Slice>>,
    classes: Arc<BTreeMap<Box<str>, Arc<Class>>>,
    selectors: Arc<Selectors>,
    seed: u64,
    now: i64,
    binding_timeout: i64,
    extended: Option<Extended>,
    /// The resources of the pod that devices can stand in for.
    delegated: Vec<Box<str>>,
}

/// The pod's requests for extended resources, as far as devices may have to serve them.
#[derive(Debug, Clone)]
struct Extended {
    /// A claim an earlier attempt made for them; it has to go before another is made.
    stale: Option<Arc<Claim>>,
    /// What the pod asks in total, with the class whose devices stand in.
    resources: Vec<(Box<str>, Option<Arc<Class>>)>,
    containers: Vec<ContainerDeviceRequests>,
    claim_name: Box<str>,
}

/// One request of the claim made for a pod's extended resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedRequest {
    pub name: String,
    pub class: Box<str>,
    pub count: i64,
}

/// Which request of that claim serves a container's request for a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMapping {
    pub container: Box<str>,
    pub resource: Box<str>,
    pub request: String,
}

/// The claim that placing the pod on a node makes for its extended resources.
#[derive(Debug, Clone)]
pub struct ExtendedClaim {
    /// By name.
    pub requests: Vec<ExtendedRequest>,
    pub mappings: Vec<RequestMapping>,
    pub allocation: api::AllocationResult,
}

/// What placing the pod on a node does to its claims.
#[derive(Debug, Clone, Default)]
pub struct Placement {
    pub claims: Vec<Reservation>,
    pub extended: Option<ExtendedClaim>,
}

// What the container asks of the resource beyond what `reusable` requests provide.
fn container_request(
    index: usize,
    container: &ContainerDeviceRequests,
    resource: &str,
    class: &Class,
    reusable: &[Option<ExtendedRequest>],
) -> (Option<ExtendedRequest>, Vec<RequestMapping>) {
    let mut mappings = Vec::new();
    let wanted = container
        .requests
        .iter()
        .find(|(name, ..)| &**name == resource);
    let Some((_, wanted, place)) = wanted else {
        return (None, mappings);
    };
    let mapping = |request: &str| RequestMapping {
        container: container.name.clone(),
        resource: resource.into(),
        request: request.to_owned(),
    };
    let mut sum = 0i64;
    for request in reusable.iter().flatten() {
        sum = sum.saturating_add(request.count);
        mappings.push(mapping(&request.name));
        if sum >= *wanted {
            return (None, mappings);
        }
    }
    let name = format!("container-{index}-request-{place}");
    mappings.push(mapping(&name));
    let request = ExtendedRequest {
        name,
        class: class.name.clone(),
        count: wanted.saturating_sub(sum),
    };
    (Some(request), mappings)
}

/// The requests of the claim for these resources and which container uses which. Init
/// containers that run one after the other share the largest of their requests and
/// what the containers that outlive them hold.
fn extended_requests(
    containers: &[ContainerDeviceRequests],
    resources: &[(&str, &Class)],
) -> (Vec<ExtendedRequest>, Vec<RequestMapping>) {
    let mut requests = Vec::new();
    let mut mappings = Vec::new();
    for (resource, class) in resources {
        let mut long_lived: Vec<Option<ExtendedRequest>> = vec![None; containers.len()];
        for (index, container) in containers.iter().enumerate() {
            if !container.short_lived {
                let (request, mapped) = container_request(index, container, resource, class, &[]);
                long_lived[index] = request;
                mappings.extend(mapped);
            }
        }
        let mut largest: Option<ExtendedRequest> = None;
        let mut names = Vec::new();
        let mut short_lived = Vec::new();
        for (index, container) in containers.iter().enumerate() {
            if container.short_lived {
                let reusable = &long_lived[index..];
                let (request, mapped) =
                    container_request(index, container, resource, class, reusable);
                if let Some(request) = request {
                    names.push(request.name.clone());
                    if largest.as_ref().is_none_or(|l| l.count < request.count) {
                        largest = Some(request);
                    }
                }
                short_lived.extend(mapped);
            }
        }
        if let Some(largest) = &largest {
            for mapping in &mut short_lived {
                if names.contains(&mapping.request) {
                    mapping.request.clone_from(&largest.name);
                }
            }
        }
        requests.extend(largest);
        requests.extend(long_lived.into_iter().flatten());
        mappings.extend(short_lived);
    }
    requests.sort_by(|a, b| a.name.cmp(&b.name));
    (requests, mappings)
}

/// What placing the pod on a node does to one of its claims.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub claim: Arc<Claim>,
    /// The devices to allocate; `None` for a claim that has its devices.
    pub allocation: Option<api::AllocationResult>,
}

fn pod_claims(pod: &Pod, resources: &Resources) -> Result<Vec<Arc<Claim>>, Rejection> {
    let meta = pod.meta();
    let (namespace, pod_name) = (&*meta.namespace, &*meta.name);
    let mut claims = Vec::with_capacity(pod.resource_claims.len());
    for pod_claim in &pod.resource_claims {
        let (name, generated): (&str, bool) = match &pod_claim.source {
            ResourceClaimSource::Claim(name) => (name, false),
            ResourceClaimSource::Generated(name) => (name, true),
            ResourceClaimSource::Missing => {
                return Err(unresolvable(format!(
                    "pod \"{namespace}/{pod_name}\": ResourceClaim not created yet"
                )));
            }
            ResourceClaimSource::Unsupported => {
                return Err(unresolvable(format!(
                    "pod \"{namespace}/{pod_name}\", spec.resourceClaim {:?}: none of the \
                     supported fields are set",
                    &*pod_claim.name
                )));
            }
        };
        let Some(claim) = resources.claim(namespace, name) else {
            return Err(unresolvable(format!(
                "resourceclaim.resource.k8s.io \"{name}\" not found"
            )));
        };
        if claim.meta.is_deleting() {
            return Err(unresolvable(format!(
                "resourceclaim \"{name}\" is being deleted"
            )));
        }
        let owned = claim
            .meta
            .controller()
            .is_some_and(|owner| owner.uid == meta.uid);
        if generated && !owned {
            return Err(unresolvable(format!(
                "ResourceClaim {namespace}/{name} was not created for Pod \
                 {namespace}/{pod_name} (Pod is not owner)"
            )));
        }
        claims.push(Arc::clone(claim));
    }
    Ok(claims)
}

/// # Errors
/// When the pod's claims cannot be satisfied on any node as things are.
pub fn pre_filter(pod: &Pod, resources: &Resources) -> Result<Option<State>, Rejection> {
    let asked = pod.info.requests.requests.scalar.iter();
    let extended: Vec<(Box<str>, Option<Arc<Class>>)> = asked
        .filter(|(name, amount)| **amount != 0 && is_device_resource(name))
        .map(|(name, _)| (name.clone(), resources.device_class(name).cloned()))
        .collect();
    let delegated: Vec<Box<str>> = extended
        .iter()
        .filter(|(_, class)| class.is_some())
        .map(|(name, _)| name.clone())
        .collect();
    if pod.resource_claims.is_empty() && delegated.is_empty() {
        return Ok(None);
    }
    if !resources.synced {
        return Err(unresolvable(
            "resource claims and devices are not known yet",
        ));
    }
    let claims = pod_claims(pod, resources)?;
    let uid = &*pod.meta().uid;
    let mut open = Vec::new();
    for (index, claim) in claims.iter().enumerate() {
        let name = format!("{}/{}", claim.meta.namespace, claim.meta.name);
        if claim.status.allocation.is_some() {
            if claim.status.reserved_for.len() >= MAX_RESERVED_FOR && !claim.is_reserved_for(uid) {
                return Err(unresolvable("resourceclaim in use"));
            }
            continue;
        }
        if resources.is_pending(&claim.meta.uid) {
            return Err(unresolvable(format!(
                "resource claim {name} is in the process of being allocated"
            )));
        }
        for request in &claim.spec.spec.requests {
            let class = |class: &str, request: &str| {
                if resources.classes().contains_key(class) {
                    Ok(())
                } else {
                    Err(unresolvable(format!(
                        "request {request}: device class {class} does not exist"
                    )))
                }
            };
            if let Some(exactly) = &request.exactly {
                class(&exactly.device_class_name, &request.name)?;
            } else if request.first_available.is_empty() {
                return Err(unresolvable(format!(
                    "resource claim {name}, request {}: unknown request type",
                    request.name
                )));
            }
            for sub in &request.first_available {
                let qualified = format!("{}/{}", request.name, sub.name);
                class(&sub.request.device_class_name, &qualified)?;
            }
        }
        open.push(index);
    }
    let meta = pod.meta();
    let extended = (!delegated.is_empty()).then(|| Extended {
        stale: resources.extended_claim(&meta.namespace, uid).cloned(),
        resources: extended,
        containers: pod.device_requests.clone(),
        claim_name: format!("{}/<extended-resources>", meta.namespace).into(),
    });
    let allocating = !open.is_empty() || extended.is_some();
    Ok(Some(State {
        claims,
        open,
        allocated: if allocating {
            resources.allocated()
        } else {
            AllocatedState::default()
        },
        slices: if allocating {
            resources.slices()
        } else {
            Vec::new()
        },
        classes: Arc::clone(resources.classes()),
        selectors: Arc::clone(resources.selectors()),
        seed: resources.seed,
        now: resources.now,
        binding_timeout: resources.binding_timeout,
        extended,
        delegated,
    }))
}

fn optional_node_operations(node: &NodeInfo) -> bool {
    node.declared_features
        .iter()
        .any(|feature| &**feature == OPTIONAL_NODE_OPERATIONS)
}

impl State {
    // Whether the allocated claim's devices can be used by a pod on the node.
    fn available(&self, claim: &Claim, node: &NodeInfo) -> bool {
        let Some(allocation) = &claim.status.allocation else {
            return true;
        };
        if let Some(selector) = &allocation.node_selector
            && !selector_matches(selector, node)
        {
            return false;
        }
        let results = &allocation.devices.results;
        if results.iter().any(|r| !r.skip_node_operations.is_empty())
            && !optional_node_operations(node)
        {
            return false;
        }
        match claim.ready_for_binding() {
            Err(_) => false,
            Ok(ready) => ready || !claim.binding_timed_out(self.now, self.binding_timeout),
        }
    }

    fn unavailable(&self, node: &NodeInfo) -> impl Iterator<Item = (usize, &Arc<Claim>)> {
        let claims = self.claims.iter().enumerate();
        claims.filter(move |(_, claim)| !self.available(claim, node))
    }

    /// The first of the pod's claims whose devices keep the pod off one of `nodes` and
    /// that nothing else uses: giving its devices up lets the pod go elsewhere.
    #[must_use]
    pub fn to_deallocate<'a>(
        &self,
        nodes: impl Iterator<Item = &'a NodeInfo>,
        pod_uid: &str,
    ) -> Option<&Arc<Claim>> {
        nodes
            .flat_map(|node| self.unavailable(node))
            .filter(|(_, claim)| !claim.is_reserved_for_others(pod_uid))
            .min_by_key(|(index, _)| *index)
            .map(|(_, claim)| claim)
    }

    /// The resources of the pod that devices can stand in for on nodes without them.
    #[must_use]
    pub fn delegated(&self) -> &[Box<str>] {
        &self.delegated
    }

    /// The claim an earlier attempt made for the pod's extended resources.
    #[must_use]
    pub fn stale_extended(&self) -> Option<&Arc<Claim>> {
        self.extended.as_ref()?.stale.as_ref()
    }

    // The claim to make for the extended resources that this node leaves to devices.
    fn extended_claim(&self, node: &NodeInfo) -> Result<Option<ExtendedClaimParts>, Rejection> {
        let Some(extended) = &self.extended else {
            return Ok(None);
        };
        if extended.stale.is_some() {
            return Err(unresolvable("cannot schedule extended resource claim"));
        }
        let mut by_devices = Vec::new();
        for (name, class) in &extended.resources {
            let allocatable = node.allocatable.scalar.get(name).copied();
            match class {
                Some(class) if allocatable.unwrap_or(0) == 0 => {
                    if class.extended_resource_request {
                        return Err(unresolvable(format!(
                            "device class {} sets extendedResourceRequest, which requires the \
                             DRAExtendedResourceCapacity feature",
                            class.name
                        )));
                    }
                    by_devices.push((&**name, &**class));
                }
                _ if allocatable.is_none() => return Err(unresolvable("cannot fit resource")),
                _ => {}
            }
        }
        if by_devices.is_empty() {
            return Ok(None);
        }
        let (requests, mappings) = extended_requests(&extended.containers, &by_devices);
        let mut spec = ClaimSpec {
            name: extended.claim_name.clone(),
            ..ClaimSpec::default()
        };
        spec.spec.requests = requests
            .iter()
            .map(|request| api::DeviceRequest {
                name: request.name.clone(),
                exactly: Some(api::ExactDeviceRequest {
                    device_class_name: request.class.to_string(),
                    allocation_mode: "ExactCount".to_owned(),
                    count: request.count,
                    ..api::ExactDeviceRequest::default()
                }),
                ..api::DeviceRequest::default()
            })
            .collect();
        Ok(Some((spec, requests, mappings)))
    }

    fn allocate(
        &self,
        node: &NodeInfo,
        extended: Option<&ClaimSpec>,
    ) -> Result<Vec<api::AllocationResult>, Rejection> {
        if self.open.is_empty() && extended.is_none() {
            return Ok(Vec::new());
        }
        let claims: Vec<&ClaimSpec> = self
            .open
            .iter()
            .map(|index| &self.claims[*index].spec)
            .chain(extended)
            .collect();
        let allocator = Allocator::new(
            &self.allocated,
            &self.classes,
            &self.slices,
            &self.selectors,
            self.seed,
        );
        let node = Node {
            info: node,
            optional_node_operations: optional_node_operations(node),
        };
        match allocator.allocate(node, &claims) {
            Ok(Some(allocations)) => Ok(allocations),
            Ok(None) => Err(unresolvable("cannot allocate all claims")),
            Err(AllocateError::TimedOut) => Err(unresolvable(format!(
                "node {}: timed out trying to allocate devices",
                node.info.name()
            ))),
            Err(AllocateError::Failed(reason) | AllocateError::FailedOnNode(reason)) => {
                Err(unresolvable(reason))
            }
        }
    }

    /// # Errors
    /// When a claim's devices cannot be used on the node or cannot be allocated there.
    pub fn filter(&self, node: &NodeInfo) -> Result<(), Rejection> {
        self.reserve(node).map(drop)
    }

    /// Whether nodes differ in how well they serve the claims: only where a request
    /// names alternatives.
    #[must_use]
    pub fn scores(&self) -> bool {
        let mut requests = self.claims.iter().flat_map(|c| &c.spec.spec.requests);
        requests.any(|request| !request.first_available.is_empty())
    }

    /// Higher the earlier in each request's list of alternatives the one is that the
    /// node can provide.
    #[must_use]
    pub fn score(&self, node: &NodeInfo) -> i64 {
        let Ok(placement) = self.reserve(node) else {
            return 0;
        };
        let mut score = 0;
        for reservation in &placement.claims {
            let claim = &reservation.claim;
            let allocation = claim.status.allocation.as_ref();
            let Some(allocation) = allocation.or(reservation.allocation.as_ref()) else {
                continue;
            };
            for request in &claim.spec.spec.requests {
                for (rank, sub) in (0..MAX_ALTERNATIVES).zip(&request.first_available) {
                    let name = format!("{}/{}", request.name, sub.name);
                    if allocation.devices.results.iter().any(|r| r.request == name) {
                        score += MAX_ALTERNATIVES - rank;
                    }
                }
            }
        }
        score
    }

    /// What placing the pod on the node means for each of its claims.
    ///
    /// # Errors
    /// As [`State::filter`].
    pub fn reserve(&self, node: &NodeInfo) -> Result<Placement, Rejection> {
        let extended = self.extended_claim(node)?;
        if self.unavailable(node).next().is_some() {
            return Err(unresolvable("resourceclaim not available on the node"));
        }
        let spec = extended.as_ref().map(|(spec, ..)| spec);
        let mut allocations = self.allocate(node, spec)?.into_iter();
        let claims = self
            .claims
            .iter()
            .map(|claim| Reservation {
                claim: Arc::clone(claim),
                allocation: match claim.status.allocation {
                    Some(_) => None,
                    None => allocations.next(),
                },
            })
            .collect();
        let extended =
            extended
                .zip(allocations.next())
                .map(|((_, requests, mappings), allocation)| ExtendedClaim {
                    requests,
                    mappings,
                    allocation,
                });
        Ok(Placement { claims, extended })
    }
}
