//! Places pods by the devices their ResourceClaims ask for: a claim that is allocated
//! ties the pod to the nodes its devices can be used on, one that is not gets devices
//! allocated for the node under consideration. Devices that take CPU, memory or other
//! resources of their node count against what the node has left.

use std::collections::{BTreeMap, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::dra::allocator::{
    AllocateError, Allocator, FILTER_TIMEOUT, MAX_DEVICES_PER_CLAIM, Node, OPTIONAL_NODE_OPERATIONS,
};
use crate::dra::extra_resources::{self, Entry, NodeAllocatable, PodShape, Use, Users};
use crate::dra::slice::{Slice, selector_matches};
use crate::dra::{AllocatedState, Claim, ClaimSpec, Class, Resources, Selectors, api};
use crate::model::{
    ContainerDeviceRequests, NodeInfo, Pod, ResourceClaimSource, is_device_resource,
};
use crate::plugins::{Plugin, Rejection};
use crate::resources::Resources as Requests;

/// Consumers a claim can be reserved for.
const MAX_RESERVED_FOR: usize = 256;
/// Alternatives a request can name.
const MAX_ALTERNATIVES: i64 = 8;
/// Claims of one pod with the requests and devices of those to allocate, all together:
/// every attempt goes through them for every node, and every other pod waits for it.
const MAX_ASKED: usize = 4096;

fn unresolvable(reason: impl Into<std::borrow::Cow<'static, str>>) -> Rejection {
    Rejection::unresolvable(Plugin::DynamicResources, reason)
}

type ExtendedClaimParts = (ClaimSpec, Vec<ExtendedRequest>, Vec<RequestMapping>);

/// What a profile sets for devices.
#[derive(Debug, Clone)]
pub struct Args {
    /// Time for allocating the claims of a pod on one node; zero for no limit. One
    /// attempt has no more for all the nodes it tries: every other pod waits for it.
    pub filter_timeout: Duration,
    /// How long allocated devices may take to meet their binding conditions.
    pub binding_timeout: Duration,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            filter_timeout: FILTER_TIMEOUT,
            binding_timeout: Duration::from_secs(600),
        }
    }
}

impl Args {
    /// The binding timeout in seconds.
    #[must_use]
    pub fn binding_seconds(&self) -> i64 {
        i64::try_from(self.binding_timeout.as_secs()).unwrap_or(i64::MAX)
    }
}

/// The claims of one pod and what allocating the open ones needs.
#[derive(Debug, Clone)]
pub struct State {
    /// Each once, in the order the pod names them.
    claims: Vec<Arc<Claim>>,
    /// Indices into `claims` of those without an allocation.
    open: Vec<usize>,
    allocated: AllocatedState,
    slices: Vec<Arc<Slice>>,
    classes: Arc<BTreeMap<Box<str>, Arc<Class>>>,
    selectors: Arc<Selectors>,
    seed: u64,
    now: i64,
    filter_timeout: Duration,
    /// Nanoseconds that allocating has taken in this attempt.
    spent: Arc<AtomicU64>,
    binding_timeout: i64,
    extended: Option<Extended>,
    /// The resources of the pod that devices can stand in for.
    delegated: Vec<Box<str>>,
    /// The slices with devices that take resources of their node; the rest of what
    /// follows is only looked at when there are any.
    taking: Vec<Arc<Slice>>,
    pod: Option<Arc<PodShape>>,
    pod_uid: Box<str>,
    /// The pod's names for each of `claims`, sorted.
    names: Vec<Vec<Box<str>>>,
    /// What the pod asks of its node as it is.
    requests: Requests,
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
    /// What the pod's status is to say its devices take of the node; empty when they
    /// take nothing.
    pub extra_resources: Vec<Entry>,
}

// What the container asks of the resource beyond what `reusable` requests provide.
fn container_request(
    index: usize,
    container: &ContainerDeviceRequests,
    resource: &str,
    class: &Class,
    reusable: &[(usize, ExtendedRequest)],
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
    for (_, request) in reusable {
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
/// what the containers that outlive them hold. `None` for more requests than a claim can
/// have devices: each asks for one at least.
fn extended_requests(
    containers: &[ContainerDeviceRequests],
    resources: &[(&str, &Class)],
) -> Option<(Vec<ExtendedRequest>, Vec<RequestMapping>)> {
    let mut requests = Vec::new();
    let mut mappings = Vec::new();
    for (resource, class) in resources {
        let mut long_lived: Vec<(usize, ExtendedRequest)> = Vec::new();
        for (index, container) in containers.iter().enumerate() {
            if !container.short_lived {
                let (request, mapped) = container_request(index, container, resource, class, &[]);
                long_lived.extend(request.map(|request| (index, request)));
                mappings.extend(mapped);
                if requests.len() + long_lived.len() > MAX_DEVICES_PER_CLAIM {
                    return None;
                }
            }
        }
        let mut largest: Option<ExtendedRequest> = None;
        let mut own = Vec::new();
        let mut short_lived = Vec::new();
        for (index, container) in containers.iter().enumerate() {
            if container.short_lived {
                let later = long_lived.partition_point(|(at, _)| *at < index);
                let reusable = &long_lived[later..];
                let (request, mapped) =
                    container_request(index, container, resource, class, reusable);
                short_lived.extend(mapped);
                if let Some(request) = request {
                    // Its mapping comes after those of what it reuses.
                    own.push(short_lived.len() - 1);
                    if largest.as_ref().is_none_or(|l| l.count < request.count) {
                        largest = Some(request);
                    }
                }
            }
        }
        if let Some(largest) = &largest {
            for index in own {
                short_lived[index].request.clone_from(&largest.name);
            }
        }
        requests.extend(largest);
        requests.extend(long_lived.into_iter().map(|(_, request)| request));
        mappings.extend(short_lived);
        if requests.len() > MAX_DEVICES_PER_CLAIM {
            return None;
        }
    }
    requests.sort_by(|a, b| a.name.cmp(&b.name));
    Some((requests, mappings))
}

/// What placing the pod on a node does to one of its claims.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub claim: Arc<Claim>,
    /// The devices to allocate; `None` for a claim that has its devices.
    pub allocation: Option<api::AllocationResult>,
}

type NamedClaims = (Vec<Arc<Claim>>, Vec<Vec<Box<str>>>);

/// The claims of the pod, each once, and the pod's names for them.
fn pod_claims(pod: &Pod, resources: &Resources) -> Result<NamedClaims, Rejection> {
    let meta = pod.meta();
    let (namespace, pod_name) = (&*meta.namespace, &*meta.name);
    let (mut claims, mut names): NamedClaims = (Vec::new(), Vec::new());
    let mut known: HashMap<&str, usize> = HashMap::new();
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
        let place = *known.entry(&claim.meta.uid).or_insert(claims.len());
        if place == claims.len() {
            claims.push(Arc::clone(claim));
            names.push(Vec::new());
        }
        names[place].push(pod_claim.name.clone());
    }
    for names in &mut names {
        names.sort_unstable();
    }
    Ok((claims, names))
}

/// The requests of a claim and the devices it can get for them.
fn size(claim: &ClaimSpec) -> usize {
    let devices = |spec: &api::ExactDeviceRequest| match spec.allocation_mode.as_str() {
        "All" => MAX_DEVICES_PER_CLAIM,
        _ => usize::try_from(spec.count).map_or(1, |count| count.clamp(1, MAX_DEVICES_PER_CLAIM)),
    };
    let requests = claim.spec.requests.iter().map(|request| {
        let alternatives = request.first_available.iter().map(|sub| &sub.request);
        let specs = request.exactly.iter().chain(alternatives);
        1 + request.first_available.len() + specs.map(devices).max().unwrap_or(1)
    });
    requests.sum()
}

/// Whether the requests are of a kind and for classes that exist.
fn known_requests(claim: &Claim, resources: &Resources) -> Result<(), Rejection> {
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
                "resource claim {}, request {}: unknown request type",
                claim.spec.name, request.name
            )));
        }
        for sub in &request.first_available {
            let qualified = format!("{}/{}", request.name, sub.name);
            class(&sub.request.device_class_name, &qualified)?;
        }
    }
    Ok(())
}

/// # Errors
/// When the pod's claims cannot be satisfied on any node as things are.
pub fn pre_filter(
    pod: &Pod,
    resources: &Resources,
    args: &Args,
) -> Result<Option<State>, Rejection> {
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
    let (claims, names) = pod_claims(pod, resources)?;
    let uid = &*pod.meta().uid;
    let mut open = Vec::new();
    let mut asked_for = claims.len();
    for (index, claim) in claims.iter().enumerate() {
        let name = format!("{}/{}", claim.meta.namespace, claim.meta.name);
        if claim.status.allocation.is_some() {
            if claim.status.reserved_for.len() >= MAX_RESERVED_FOR && !claim.is_reserved_for(uid) {
                return Err(unresolvable("resourceclaim in use"));
            }
            continue;
        }
        asked_for = asked_for.saturating_add(size(&claim.spec));
        if resources.is_pending(&claim.meta.uid) {
            return Err(unresolvable(format!(
                "resource claim {name} is in the process of being allocated"
            )));
        }
        known_requests(claim, resources)?;
        open.push(index);
    }
    if asked_for > MAX_ASKED {
        return Err(unresolvable(format!(
            "the pod's resource claims, their requests and the devices these ask for are \
             {asked_for} together, more than the limit of {MAX_ASKED}"
        )));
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
        taking: resources.slices_taking_node_resources(),
        pod: pod.extra_resources.clone(),
        pod_uid: meta.uid.clone(),
        names,
        requests: pod.info.requests.requests.clone(),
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
        filter_timeout: args.filter_timeout,
        spent: Arc::default(),
        binding_timeout: args.binding_seconds(),
        extended,
        delegated,
    }))
}

/// The time left for allocating, in the form the allocator takes it: zero is no limit.
fn time_left(limit: Duration, spent: Duration) -> Result<Duration, AllocateError> {
    let left = limit.saturating_sub(spent);
    if left.is_zero() && !limit.is_zero() {
        return Err(AllocateError::TimedOut);
    }
    Ok(left)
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
        let Some((requests, mappings)) = extended_requests(&extended.containers, &by_devices)
        else {
            return Err(Rejection::failed(
                Plugin::DynamicResources,
                format!(
                    "the pod's extended resources take more than the claim limit of \
                     {MAX_DEVICES_PER_CLAIM} devices"
                ),
            ));
        };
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
        let node = Node {
            info: node,
            optional_node_operations: optional_node_operations(node),
        };
        let spent = Duration::from_nanos(self.spent.load(Ordering::Relaxed));
        let allocated = time_left(self.filter_timeout, spent).and_then(|left| {
            let started = Instant::now();
            // The expressions and numbers in claims and slices come from users: one that
            // breaks the allocator is the problem of the pod that asks for it.
            let allocated = catch_unwind(AssertUnwindSafe(|| {
                Allocator::new(
                    &self.allocated,
                    &self.classes,
                    &self.slices,
                    &self.selectors,
                    self.seed,
                )
                .with_timeout(left)
                .allocate(node, &claims)
            }));
            let took = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.spent.fetch_add(took, Ordering::Relaxed);
            allocated.unwrap_or_else(|_| {
                Err(AllocateError::Failed(
                    "allocating the devices panicked".to_owned(),
                ))
            })
        });
        match allocated {
            Ok(Some(allocations)) => Ok(allocations),
            Ok(None) => Err(unresolvable("cannot allocate all claims")),
            Err(AllocateError::FailedOnNode(reason)) => Err(unresolvable(reason)),
            Err(AllocateError::Failed(reason)) => {
                Err(Rejection::failed(Plugin::DynamicResources, reason))
            }
            Err(error @ AllocateError::TimedOut) => {
                let reason = format!("node {}: {error}", node.info.name());
                Err(Rejection::failed(Plugin::DynamicResources, reason))
            }
        }
    }

    // What the allocated device takes of its node, if anything.
    fn takes(&self, result: &api::DeviceRequestAllocationResult) -> Option<&NodeAllocatable> {
        let slices = self.taking.iter();
        slices
            .filter(|slice| *slice.pool == *result.pool && *slice.driver == *result.driver)
            .flat_map(|slice| slice.devices.iter())
            .map(|device| (device, &*device.extra().node_allocatable))
            .find(|(device, takes)| *device.name == *result.device && !takes.is_empty())
            .map(|(_, takes)| takes)
    }

    // A claim with a device that stands for a resource of its node is one pod's: the
    // node sets the resource aside for that pod alone.
    fn unshared(&self, node: &NodeInfo) -> Result<(), Rejection> {
        for claim in &self.claims {
            let Some(allocation) = &claim.status.allocation else {
                continue;
            };
            let results = allocation.devices.results.iter();
            let mapped = results
                .filter(|result| result.admin_access != Some(true))
                .filter_map(|result| self.takes(result))
                .any(|takes| takes.iter().any(|(_, taken)| taken.mapping.is_some()));
            let used_on_node = || {
                let mut others = node.pods.iter().filter(|other| {
                    other.meta.uid != self.pod_uid && other.meta.namespace == claim.meta.namespace
                });
                others.any(|other| other.resource_claims.contains(&claim.meta.name))
            };
            let taken = || {
                !claim.status.reserved_for.is_empty()
                    && (!claim.is_reserved_for(&self.pod_uid) || used_on_node())
            };
            if mapped && taken() {
                return Err(unresolvable(format!(
                    "node allocatable resource claim {} has a mapped device and cannot be \
                     shared across pods",
                    claim.meta.name
                )));
            }
        }
        Ok(())
    }

    // What the pod's status is to say its devices take of the node, once the node is
    // known to have it.
    fn extra_resources(
        &self,
        node: &NodeInfo,
        claims: &[Reservation],
        extended: Option<&ExtendedClaim>,
    ) -> Result<Vec<Entry>, Rejection> {
        let Some(pod) = self.pod.as_ref().filter(|_| !self.taking.is_empty()) else {
            return Ok(Vec::new());
        };
        let takes = |results: &[api::DeviceRequestAllocationResult]| {
            let mut counted = results.iter().filter(|r| r.admin_access != Some(true));
            counted.any(|result| self.takes(result).is_some())
        };
        let mut held: Vec<(&Claim, &api::AllocationResult, &[Box<str>], String)> = Vec::new();
        for (reservation, names) in claims.iter().zip(&self.names) {
            let claim = &*reservation.claim;
            let allocation = reservation.allocation.as_ref();
            let Some(allocation) = allocation.or(claim.status.allocation.as_ref()) else {
                continue;
            };
            if !takes(&allocation.devices.results) {
                continue;
            }
            let label = format!("{}/{}", claim.meta.namespace, claim.meta.name);
            held.push((claim, allocation, names.as_slice(), label));
        }
        let mut uses: Vec<Use<'_>> = held
            .iter()
            .map(|(claim, allocation, names, label)| Use {
                uid: &claim.meta.uid,
                claim: label,
                results: &allocation.devices.results,
                users: Users::Naming(names),
            })
            .collect();
        let extended = extended.filter(|claim| takes(&claim.allocation.devices.results));
        let mappings: Vec<(&str, &str)> = extended
            .iter()
            .flat_map(|claim| &claim.mappings)
            .map(|mapping| (mapping.request.as_str(), &*mapping.container))
            .collect();
        if let Some(extended) = extended {
            uses.push(Use {
                uid: "",
                claim: "<extended-resources>",
                results: &extended.allocation.devices.results,
                users: Users::Mapped(&mappings),
            });
        }
        if uses.is_empty() {
            return Ok(Vec::new());
        }
        let declared = &node.declared_features;
        if !declared
            .iter()
            .any(|f| &**f == extra_resources::NODE_FEATURE)
        {
            return Err(unresolvable(extra_resources::undeclared()));
        }
        let entries = extra_resources::entries(pod, &uses, |result| self.takes(result))
            .map_err(unresolvable)?;
        pod.covered(&entries).map_err(unresolvable)?;
        let lacking = extra_resources::lacking(&pod.demand(&self.requests, &entries), node);
        if lacking.is_empty() {
            return Ok(entries);
        }
        Err(Rejection {
            plugin: Plugin::DynamicResources,
            unresolvable: lacking.iter().any(|(_, unresolvable)| *unresolvable),
            failed: false,
            reasons: lacking
                .into_iter()
                .map(|(reason, _)| reason.into())
                .collect(),
        })
    }

    /// # Errors
    /// When a claim's devices cannot be used on the node or cannot be allocated there,
    /// or take more of the node than it has left.
    pub fn filter(&self, node: &NodeInfo) -> Result<(), Rejection> {
        self.reserve(node).map(drop)
    }

    /// What the pod asks of the node with what its devices take there; `None` if they
    /// take nothing.
    #[must_use]
    pub fn demand(&self, node: &NodeInfo) -> Option<Requests> {
        let pod = self.pod.as_ref().filter(|_| !self.taking.is_empty())?;
        let entries = self.reserve(node).ok()?.extra_resources;
        (!entries.is_empty()).then(|| pod.demand(&self.requests, &entries))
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

    /// What a pod does to its claims that goes to a node whose devices nobody looked at:
    /// it uses them as they are.
    ///
    /// # Errors
    /// For a claim that has no devices yet, if they are to be reserved.
    pub fn reserve_unseen(&self, reserves: bool) -> Result<Placement, Rejection> {
        let allocated = |claim: &Arc<Claim>| claim.status.allocation.is_some();
        if reserves && !self.claims.iter().all(allocated) {
            return Err(unresolvable("claim allocation not found for node"));
        }
        Ok(Placement {
            claims: self
                .claims
                .iter()
                .map(|claim| Reservation {
                    claim: Arc::clone(claim),
                    allocation: None,
                })
                .collect(),
            ..Placement::default()
        })
    }

    /// What placing the pod on the node means for each of its claims.
    ///
    /// # Errors
    /// As [`State::filter`].
    pub fn reserve(&self, node: &NodeInfo) -> Result<Placement, Rejection> {
        let extended = self.extended_claim(node)?;
        self.unshared(node)?;
        if self.unavailable(node).next().is_some() {
            return Err(unresolvable("resourceclaim not available on the node"));
        }
        let spec = extended.as_ref().map(|(spec, ..)| spec);
        let mut allocations = self.allocate(node, spec)?.into_iter();
        let claims: Vec<Reservation> = self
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
        let extra_resources = self.extra_resources(node, &claims, extended.as_ref())?;
        Ok(Placement {
            claims,
            extended,
            extra_resources,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nodes_share_the_time_of_an_attempt() {
        let seconds = Duration::from_secs;
        assert_eq!(time_left(seconds(10), seconds(3)), Ok(seconds(7)));
        for spent in [10, 11] {
            let left = time_left(seconds(10), seconds(spent));
            assert_eq!(left, Err(AllocateError::TimedOut));
        }
        assert_eq!(time_left(Duration::ZERO, seconds(3)), Ok(Duration::ZERO));
    }

    fn container(name: &str, short_lived: bool, count: i64) -> ContainerDeviceRequests {
        ContainerDeviceRequests {
            name: name.into(),
            short_lived,
            requests: vec![("example.com/gpu".into(), count, 0)],
        }
    }

    #[test]
    fn init_containers_share_the_largest_request_and_what_outlives_them() {
        let class = Class {
            name: "gpu".into(),
            ..Class::default()
        };
        let containers = [
            container("sidecar", false, 1),
            container("small", true, 3),
            container("large", true, 5),
            container("fits", true, 2),
            container("main", false, 2),
        ];
        let resources = [("example.com/gpu", &class)];
        let (requests, mappings) = extended_requests(&containers, &resources).unwrap();
        let requests: Vec<_> = requests
            .iter()
            .map(|r| (r.name.as_str(), r.count))
            .collect();
        let (sidecar, large, main) = (
            "container-0-request-0",
            "container-2-request-0",
            "container-4-request-0",
        );
        assert_eq!(requests, [(sidecar, 1), (large, 3), (main, 2)]);
        let mappings: Vec<_> = mappings
            .iter()
            .map(|m| (&*m.container, m.request.as_str()))
            .collect();
        let expected = [
            ("sidecar", sidecar),
            ("main", main),
            ("small", main),
            ("small", large),
            ("large", main),
            ("large", large),
            ("fits", main),
        ];
        assert_eq!(mappings, expected);
    }

    #[test]
    fn a_pod_asks_for_no_more_devices_than_a_claim_can_have() {
        let class = Class::default();
        let resources = [("example.com/gpu", &class)];
        let mut containers = vec![container("init", true, 1); 10_000];
        containers.extend(vec![container("c", false, 1); MAX_DEVICES_PER_CLAIM]);
        let (requests, mappings) = extended_requests(&containers, &resources).unwrap();
        assert_eq!(requests.len(), MAX_DEVICES_PER_CLAIM);
        assert_eq!(mappings.len(), containers.len());
        containers.push(container("c", false, 1));
        assert!(extended_requests(&containers, &resources).is_none());
    }
}
