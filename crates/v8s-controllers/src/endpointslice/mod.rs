//! EndpointSlices for Services with a selector: one set of slices per Service and address
//! type, at most [`MAX_ENDPOINTS_PER_SLICE`] endpoints each, grouped by the ports the pods
//! resolve the Service's ports to.

mod hints;
pub mod metrics;
pub(crate) mod pod;
mod selectors;
pub(crate) mod tracker;
pub(crate) mod trigger;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{ObjectReference, Service};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;

use self::hints::{HintEvent, TopologyCache, node_differs};
use self::metrics::{Measured, Totals};
use self::pod::EndpointPod;
pub use self::selectors::ServiceSelectors;
use self::tracker::WriteTracker;
use self::trigger::TriggerTimes;
use crate::framework::resource::{NODES, PODS};
use crate::framework::{
    Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, rewritten,
};
use crate::serviceaccount::namespace_is_terminating;

pub(crate) static SERVICES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "services");
pub(crate) const ENDPOINT_SLICES: GroupVersionResource =
    GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices");

pub const MAX_ENDPOINTS_PER_SLICE: usize = 100;

pub(crate) const LABEL_SERVICE_NAME: &str = "kubernetes.io/service-name";
pub(crate) const LABEL_MANAGED_BY: &str = "endpointslice.kubernetes.io/managed-by";
pub(crate) const LABEL_HEADLESS: &str = "service.kubernetes.io/headless";
const LABEL_ZONE: &str = "topology.kubernetes.io/zone";
const CONTROLLER_NAME: &str = "endpointslice-controller.k8s.io";

/// The IP family of the endpoints in one slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressType {
    IPv4,
    IPv6,
}

impl AddressType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IPv4 => "IPv4",
            Self::IPv6 => "IPv6",
        }
    }
}

/// What the controller needs of a Service.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServiceView {
    pub(crate) namespace: String,
    pub(crate) name: String,
    pub(crate) uid: String,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) deleting: bool,
    pub(crate) service: Service,
}

impl ServiceView {
    pub(crate) fn new(service: Service) -> Self {
        Self {
            namespace: service.metadata.namespace.clone().unwrap_or_default(),
            name: service.metadata.name.clone().unwrap_or_default(),
            uid: service.metadata.uid.clone().unwrap_or_default(),
            labels: service.metadata.labels.clone().unwrap_or_default(),
            deleting: service.metadata.deletion_timestamp.is_some(),
            service,
        }
    }

    fn key(&self) -> ObjectKey {
        ObjectKey::new(&self.namespace, &self.name)
    }

    pub(crate) fn publishes_not_ready(&self) -> bool {
        self.service
            .spec
            .as_ref()
            .and_then(|s| s.publish_not_ready_addresses)
            .unwrap_or(false)
    }

    fn cluster_ip(&self) -> &str {
        self.service
            .spec
            .as_ref()
            .and_then(|s| s.cluster_ip.as_deref())
            .unwrap_or_default()
    }

    pub(crate) fn is_headless(&self) -> bool {
        self.cluster_ip() == "None"
    }

    /// Whether the Service has a virtual IP, as opposed to being headless or not yet
    /// allocated one.
    pub(crate) fn has_cluster_ip(&self) -> bool {
        !matches!(self.cluster_ip(), "" | "None")
    }

    pub(crate) fn ports(&self) -> &[k8s_openapi::api::core::v1::ServicePort] {
        self.service
            .spec
            .as_ref()
            .and_then(|s| s.ports.as_deref())
            .unwrap_or_default()
    }

    /// The selector, unless the Service has none or is of a type that has no endpoints.
    pub(crate) fn selector(&self) -> Option<&BTreeMap<String, String>> {
        let spec = self.service.spec.as_ref()?;
        if spec.type_.as_deref() == Some("ExternalName") {
            return None;
        }
        spec.selector.as_ref().filter(|s| !s.is_empty())
    }

    /// Whether the Service's first IP family is IPv6, inferred from its cluster IP or its
    /// pods when the Service does not say.
    pub(crate) fn primary_family_is_ipv6(&self, pods: &[EndpointPod]) -> bool {
        let families = self
            .service
            .spec
            .as_ref()
            .and_then(|s| s.ip_families.as_deref())
            .unwrap_or_default();
        if let Some(first) = families.first() {
            return first == "IPv6";
        }
        if self.has_cluster_ip() {
            return self.cluster_ip().contains(':');
        }
        pods.first()
            .is_some_and(|pod| pod.addresses(false).is_empty() && !pod.addresses(true).is_empty())
    }

    /// The address types the Service has endpoints for, among those the cluster runs.
    fn address_types(&self, cluster: &[AddressType]) -> Vec<AddressType> {
        let families = self
            .service
            .spec
            .as_ref()
            .and_then(|s| s.ip_families.as_deref())
            .unwrap_or_default();
        if families.is_empty() {
            return cluster.first().copied().into_iter().collect();
        }
        cluster
            .iter()
            .copied()
            .filter(|t| families.iter().any(|f| f == t.as_str()))
            .collect()
    }
}

/// The ports of one slice in a canonical order: what slices are grouped by.
type PortKey = Vec<(String, i32, String, Option<String>)>;

fn port_key(ports: &[EndpointPort]) -> PortKey {
    let mut key: PortKey = ports
        .iter()
        .map(|p| {
            (
                p.name.clone().unwrap_or_default(),
                p.port.unwrap_or_default(),
                p.protocol.clone().unwrap_or_default(),
                p.app_protocol.clone(),
            )
        })
        .collect();
    key.sort();
    key
}

/// The identity of an endpoint within a Service: a changed endpoint with the same identity is
/// updated in place.
type EndpointKey = (Vec<String>, String, String, String);

fn endpoint_key(endpoint: &Endpoint) -> EndpointKey {
    let mut addresses = endpoint.addresses.clone();
    addresses.sort();
    let target = endpoint.target_ref.as_ref();
    (
        addresses,
        endpoint.hostname.clone().unwrap_or_default(),
        target.and_then(|t| t.namespace.clone()).unwrap_or_default(),
        target.and_then(|t| t.name.clone()).unwrap_or_default(),
    )
}

fn same_beyond_key(a: &Endpoint, b: &Endpoint) -> bool {
    let target = |e: &Endpoint| {
        e.target_ref.clone().map(|mut t| {
            t.resource_version = None;
            t
        })
    };
    let conditions = |e: &Endpoint| {
        let c = e.conditions.clone().unwrap_or_default();
        (c.ready, c.serving, c.terminating)
    };
    a.node_name == b.node_name
        && a.zone == b.zone
        && conditions(a) == conditions(b)
        && target(a) == target(b)
}

/// The slice ports a pod resolves the Service's ports to; ports the pod has no match for are
/// left out.
fn endpoint_ports(service: &ServiceView, pod: &EndpointPod) -> Vec<EndpointPort> {
    service
        .ports()
        .iter()
        .filter_map(|port| {
            let protocol = port.protocol.as_deref().unwrap_or("TCP");
            let number = match &port.target_port {
                Some(target) => pod.find_port(target, protocol)?,
                None => port.port,
            };
            Some(EndpointPort {
                name: Some(port.name.clone().unwrap_or_default()),
                port: Some(number),
                protocol: Some(protocol.to_owned()),
                app_protocol: port.app_protocol.clone(),
            })
        })
        .collect()
}

pub(crate) fn pod_reference(pod: &EndpointPod) -> ObjectReference {
    ObjectReference {
        kind: Some("Pod".to_owned()),
        namespace: Some(pod.namespace.to_string()),
        name: Some(pod.name.to_string()),
        uid: Some(pod.uid.to_string()),
        ..ObjectReference::default()
    }
}

fn pod_endpoint(
    pod: &EndpointPod,
    zone: Option<&str>,
    service: &ServiceView,
    address_type: AddressType,
) -> Endpoint {
    let serving = pod.is_ready();
    let ready = service.publishes_not_ready() || (serving && !pod.terminating);
    Endpoint {
        addresses: pod.addresses(address_type == AddressType::IPv6),
        conditions: Some(EndpointConditions {
            ready: Some(ready),
            serving: Some(serving),
            terminating: Some(pod.terminating),
        }),
        target_ref: Some(pod_reference(pod)),
        node_name: Some(pod.node_name().to_owned()).filter(|n| !n.is_empty()),
        zone: zone.filter(|z| !z.is_empty()).map(str::to_owned),
        hostname: pod
            .has_hostname_under(&service.namespace, &service.name)
            .then(|| pod.hostname().to_owned()),
        ..Endpoint::default()
    }
}

fn is_reserved_label(key: &str) -> bool {
    matches!(key, LABEL_SERVICE_NAME | LABEL_MANAGED_BY | LABEL_HEADLESS)
}

/// The labels a slice of the Service carries, and whether the slice's own labels differ from
/// the Service's.
fn slice_labels(slice: &EndpointSlice, service: &ServiceView) -> (BTreeMap<String, String>, bool) {
    let own = |labels: &BTreeMap<String, String>| -> BTreeMap<String, String> {
        labels
            .iter()
            .filter(|(key, _)| !is_reserved_label(key))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let current = slice.metadata.labels.as_ref().map(own).unwrap_or_default();
    let mut labels = own(&service.labels);
    let changed = current != labels;
    if !service.has_cluster_ip() {
        labels.insert(LABEL_HEADLESS.to_owned(), String::new());
    }
    labels.insert(LABEL_SERVICE_NAME.to_owned(), service.name.clone());
    labels.insert(LABEL_MANAGED_BY.to_owned(), CONTROLLER_NAME.to_owned());
    (labels, changed)
}

/// The longest name a generated suffix still fits behind.
const MAX_GENERATE_NAME: usize = 253;

fn new_slice(
    service: &ServiceView,
    ports: Vec<EndpointPort>,
    address_type: AddressType,
) -> EndpointSlice {
    let mut prefix = format!("{}-", service.name);
    if prefix.len() > MAX_GENERATE_NAME {
        prefix.pop();
    }
    let mut slice = EndpointSlice {
        metadata: ObjectMeta {
            generate_name: Some(prefix),
            namespace: Some(service.namespace.clone()),
            owner_references: Some(vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Service".to_owned(),
                name: service.name.clone(),
                uid: service.uid.clone(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            }]),
            ..ObjectMeta::default()
        },
        address_type: address_type.as_str().to_owned(),
        endpoints: Some(Vec::new()),
        ports: Some(ports),
    };
    slice.metadata.labels = Some(slice_labels(&slice, service).0);
    slice
}

fn owned_by(slice: &EndpointSlice, service: &ServiceView) -> bool {
    slice
        .metadata
        .owner_references
        .iter()
        .flatten()
        .any(|o| o.uid == service.uid && o.kind == "Service" && o.api_version == "v1")
}

fn name_of(slice: &EndpointSlice) -> &str {
    slice.metadata.name.as_deref().unwrap_or_default()
}

fn endpoints_of(slice: &EndpointSlice) -> &[Endpoint] {
    slice.endpoints.as_deref().unwrap_or_default()
}

/// The writes that bring a Service's slices to the desired state.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Plan {
    pub(crate) create: Vec<EndpointSlice>,
    pub(crate) update: Vec<EndpointSlice>,
    pub(crate) delete: Vec<EndpointSlice>,
    /// Pods that could not be represented.
    pub(crate) errors: Vec<String>,
    events: Vec<HintEvent>,
    /// By address type.
    measured: Vec<Measured>,
}

/// Distributes the desired endpoints of one port set over the existing slices with that port
/// set: endpoints stay in the slice they are in, removed ones leave it, new ones fill up
/// slices that change anyway, then the fullest slice they fit into, then new slices. Returns
/// how many endpoints are added and removed.
fn reconcile_port_set(
    service: &ServiceView,
    existing: &[&EndpointSlice],
    mut desired: BTreeMap<EndpointKey, Endpoint>,
    ports: &[EndpointPort],
    address_type: AddressType,
    max: usize,
    plan: &mut Plan,
) -> (usize, usize) {
    let mut removed = 0;
    let mut slices: BTreeMap<String, EndpointSlice> = BTreeMap::new();
    let mut unchanged = BTreeSet::new();
    let mut to_update = BTreeSet::new();

    for slice in existing {
        let name = name_of(slice).to_owned();
        let mut kept = Vec::new();
        let mut endpoint_updated = false;
        for endpoint in endpoints_of(slice) {
            if let Some(wanted) = desired.remove(&endpoint_key(endpoint)) {
                endpoint_updated |= !same_beyond_key(&wanted, endpoint);
                kept.push(wanted);
            }
        }
        removed += endpoints_of(slice).len() - kept.len();
        let (labels, labels_changed) = slice_labels(slice, service);
        if endpoint_updated || kept.len() != endpoints_of(slice).len() {
            if kept.is_empty() {
                plan.delete.push((*slice).clone());
                continue;
            }
            let mut new = (*slice).clone();
            new.endpoints = Some(kept);
            new.metadata.labels = Some(labels);
            slices.insert(name.clone(), new);
            to_update.insert(name);
        } else if labels_changed {
            let mut new = (*slice).clone();
            new.metadata.labels = Some(labels);
            slices.insert(name.clone(), new);
            to_update.insert(name);
        } else {
            slices.insert(name.clone(), (*slice).clone());
            unchanged.insert(name);
        }
    }

    let added = desired.len();
    if !desired.is_empty() && !to_update.is_empty() {
        let mut fullest_first: Vec<&String> = to_update.iter().collect();
        fullest_first.sort_by_key(|name| std::cmp::Reverse(endpoints_of(&slices[*name]).len()));
        let fullest_first: Vec<String> = fullest_first.into_iter().cloned().collect();
        for name in fullest_first {
            let Some(endpoints) = slices.get_mut(&name).and_then(|s| s.endpoints.as_mut()) else {
                continue;
            };
            while endpoints.len() < max {
                let Some((_, endpoint)) = desired.pop_first() else {
                    break;
                };
                endpoints.push(endpoint);
            }
        }
    }

    while !desired.is_empty() {
        // The unchanged slice that the remainder fills most completely.
        let fill = (desired.len() < max)
            .then(|| {
                unchanged
                    .iter()
                    .filter_map(|name| {
                        let room =
                            max.checked_sub(desired.len() + endpoints_of(&slices[name]).len())?;
                        Some((room, name))
                    })
                    .min()
                    .map(|(_, name)| name.clone())
            })
            .flatten();
        let mut slice = match &fill {
            Some(name) => slices[name].clone(),
            None => new_slice(service, ports.to_vec(), address_type),
        };
        let endpoints = slice.endpoints.get_or_insert_default();
        while endpoints.len() < max {
            let Some((_, endpoint)) = desired.pop_first() else {
                break;
            };
            endpoints.push(endpoint);
        }
        match fill {
            Some(name) => {
                unchanged.remove(&name);
                slices.insert(name.clone(), slice);
                to_update.insert(name);
            }
            None => plan.create.push(slice),
        }
    }

    for name in to_update {
        if let Some(slice) = slices.remove(&name) {
            plan.update.push(slice);
        }
    }
    (added, removed)
}

/// Whether `slice` already is the empty slice a Service without endpoints keeps.
fn is_placeholder(slice: &EndpointSlice, placeholder: &EndpointSlice) -> bool {
    let owners = |s: &EndpointSlice| -> Vec<String> {
        s.metadata
            .owner_references
            .iter()
            .flatten()
            .map(|o| o.uid.clone())
            .collect()
    };
    slice.metadata.namespace == placeholder.metadata.namespace
        && owners(slice) == owners(placeholder)
        && slice.metadata.labels.clone().unwrap_or_default()
            == placeholder.metadata.labels.clone().unwrap_or_default()
        && slice.address_type == placeholder.address_type
        && endpoints_of(slice).is_empty()
        && slice.ports.as_ref().is_none_or(Vec::is_empty)
}

/// The plan for the slices of one address type. `zone_of` answers for a node name: `None`
/// when there is no such node, otherwise its zone, possibly empty.
fn reconcile_address_type(
    service: &ServiceView,
    pods: &[EndpointPod],
    zone_of: &dyn Fn(&str) -> Option<String>,
    topology: &TopologyCache,
    existing: &[&EndpointSlice],
    address_type: AddressType,
    max: usize,
) -> Plan {
    let mut plan = Plan::default();
    let mut existing_by_ports: BTreeMap<PortKey, Vec<&EndpointSlice>> = BTreeMap::new();
    for slice in existing {
        if owned_by(slice, service) {
            existing_by_ports
                .entry(port_key(slice.ports.as_deref().unwrap_or_default()))
                .or_default()
                .push(slice);
        } else {
            plan.delete.push((*slice).clone());
        }
    }

    let mut desired: BTreeMap<PortKey, (Vec<EndpointPort>, BTreeMap<EndpointKey, Endpoint>)> =
        BTreeMap::new();
    for pod in pods {
        if !pod.belongs_in_endpoints(true) {
            continue;
        }
        let ports = endpoint_ports(service, pod);
        let (_, endpoints) = desired
            .entry(port_key(&ports))
            .or_insert_with(|| (ports, BTreeMap::new()));
        let zone = zone_of(pod.node_name());
        if zone.is_none() && !service.publishes_not_ready() {
            plan.errors.push(format!(
                "skipping Pod {} for Service {}/{}: Node {} Not Found",
                pod.name,
                service.namespace,
                service.name,
                pod.node_name()
            ));
            continue;
        }
        let endpoint = pod_endpoint(pod, zone.as_deref(), service, address_type);
        if !endpoint.addresses.is_empty() {
            endpoints.insert(endpoint_key(&endpoint), endpoint);
        }
    }

    for (key, slices) in &existing_by_ports {
        if !desired.contains_key(key) {
            plan.delete.extend(slices.iter().map(|s| (*s).clone()));
        }
    }
    let mut measured = Measured::default();
    for (key, (ports, endpoints)) in desired {
        measured.want(endpoints.len(), max);
        let slices = existing_by_ports
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let (added, removed) = reconcile_port_set(
            service,
            slices,
            endpoints,
            &ports,
            address_type,
            max,
            &mut plan,
        );
        measured.added += added;
        measured.removed += removed;
    }

    // A Service without endpoints keeps one empty slice.
    if existing.len() == plan.delete.len() && plan.create.is_empty() {
        let placeholder = new_slice(service, Vec::new(), address_type);
        if plan.delete.len() == 1 && is_placeholder(&plan.delete[0], &placeholder) {
            plan.delete.clear();
        } else {
            plan.create.push(placeholder);
        }
    }
    measured.desired_slices = measured.desired_slices.max(1);
    measured.slices = existing.len() + plan.create.len() - plan.delete.len();
    hints::assign(topology, service, address_type, existing, &mut plan);

    // Reuse the names of slices that would be deleted for slices that would be created.
    let mut index = 0;
    while index < plan.delete.len() && !plan.create.is_empty() {
        if owned_by(&plan.delete[index], service) {
            let recycled = plan.delete.remove(index);
            if let Some(mut slice) = plan.create.pop() {
                slice.metadata.name = recycled.metadata.name;
                plan.update.push(slice);
            }
        } else {
            index += 1;
        }
    }
    measured.changed = plan.create.len() + plan.update.len() + plan.delete.len();
    plan.measured.push(measured);
    if service.deleting {
        plan.create.clear();
    }
    plan
}

/// The plan for all slices of a Service. `existing` are the slices labelled as belonging to
/// it and managed by this controller.
fn reconcile(
    service: &ServiceView,
    pods: &[EndpointPod],
    zone_of: &dyn Fn(&str) -> Option<String>,
    topology: &TopologyCache,
    existing: &[EndpointSlice],
    cluster_address_types: &[AddressType],
    max: usize,
) -> Plan {
    let wanted = service.address_types(cluster_address_types);
    let mut plan = Plan::default();
    for address_type in &wanted {
        let slices: Vec<&EndpointSlice> = existing
            .iter()
            .filter(|s| s.address_type == address_type.as_str())
            .collect();
        let part = reconcile_address_type(
            service,
            pods,
            zone_of,
            topology,
            &slices,
            *address_type,
            max,
        );
        plan.create.extend(part.create);
        plan.update.extend(part.update);
        plan.delete.extend(part.delete);
        plan.errors.extend(part.errors);
        plan.events.extend(part.events);
        plan.measured.extend(part.measured);
    }
    // Slices of an address type the Service no longer has.
    for gone in [AddressType::IPv4, AddressType::IPv6] {
        let has_slices = existing.iter().any(|s| s.address_type == gone.as_str());
        if has_slices && !wanted.contains(&gone) {
            topology.remove(&service.key(), gone);
        }
    }
    plan.delete.extend(
        existing
            .iter()
            .filter(|s| !wanted.iter().any(|t| t.as_str() == s.address_type))
            .cloned(),
    );
    plan
}

/// The owners, by the service-name label, that a slice event asks to sync on behalf of the
/// controller called `manager`: none when the event is that controller's own write arriving.
pub(crate) fn owners_to_sync(
    tracker: &WriteTracker,
    manager: &str,
    old: Option<&Object>,
    new: Option<&Object>,
) -> Vec<ObjectKey> {
    let managed = |slice: &Object| slice.meta.labels.get(LABEL_MANAGED_BY) == Some(manager);
    let owner = |slice: &Object| {
        slice
            .meta
            .labels
            .get(LABEL_SERVICE_NAME)
            .filter(|name| !name.is_empty())
            .map(|name| ObjectKey::new(&slice.meta.namespace, name))
    };
    let Some(subject) = new.or(old) else {
        return Vec::new();
    };
    let own = managed(subject)
        && owner(subject).is_some_and(|owner| {
            tracker.observe(
                &owner,
                &subject.meta.name,
                new.map(|slice| &*slice.meta.resource_version),
            )
        });
    if let (Some(old), Some(new)) = (old, new) {
        if owner(old) != owner(new) {
            return owner(old).into_iter().chain(owner(new)).collect();
        }
        if managed(old) != managed(new) {
            return owner(new).into_iter().collect();
        }
    }
    if own || !managed(subject) {
        return Vec::new();
    }
    owner(subject).into_iter().collect()
}

/// The pods of the Service's namespace its selector matches.
pub(crate) fn selected_pods(
    pods: &Informer,
    namespace: &str,
    selector: &BTreeMap<String, String>,
) -> Result<Vec<EndpointPod>, Status> {
    pods.in_namespace(namespace)
        .iter()
        .filter(|pod| {
            selector
                .iter()
                .all(|(key, value)| pod.meta.labels.get(key) == Some(value.as_str()))
        })
        .map(|pod| EndpointPod::decode(pod).map_err(internal))
        .collect()
}

pub(crate) fn internal(error: impl std::fmt::Display) -> Status {
    Status::internal_error(error)
}

pub(crate) fn encode<T: serde::Serialize>(object: &T) -> Result<Bytes, Status> {
    serde_json::to_vec(object)
        .map(Bytes::from)
        .map_err(internal)
}

/// The body that makes `slice` of the cached slice of that name.
pub(crate) fn encode_update(slices: &Informer, slice: &EndpointSlice) -> Result<Bytes, Status> {
    let namespace = slice.metadata.namespace.as_deref().unwrap_or_default();
    let name = name_of(slice);
    let stored = slices
        .get(namespace, name)
        .ok_or_else(|| Status::not_found(&ENDPOINT_SLICES.group_resource(), name))?;
    rewritten(&stored, slice).map_err(internal)
}

/// The Service as the object events are about.
pub(crate) fn service_owner(meta: &v8s_api::meta::ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &SERVICES,
        api_version: "v1",
        kind: "Service",
        meta,
    }
}

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error("EndpointSlice informer cache is out of date")]
    Stale,
    #[error(transparent)]
    Api(#[from] Status),
}

impl From<SyncError> for Error {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::Stale => Self::Invalid(error.to_string()),
            SyncError::Api(status) => Self::Api(status),
        }
    }
}

pub struct EndpointSliceController {
    client: Arc<dyn Client>,
    recorder: EventRecorder,
    services: Arc<Informer>,
    pods: Arc<Informer>,
    nodes: Arc<Informer>,
    slices: Arc<Informer>,
    address_types: Vec<AddressType>,
    selectors: Arc<ServiceSelectors>,
    topology: TopologyCache,
    totals: Totals,
    queue: WorkQueue<ObjectKey>,
    tracker: WriteTracker,
    triggers: TriggerTimes,
}

/// Changes to a Service's slices by others are picked up no sooner than this, so that a burst
/// of them costs one sync.
const SLICE_CHANGE_DELAY: Duration = Duration::from_secs(1);

/// A method of controller `C` that takes in a change from an informer.
pub(crate) type ChangeHandler<C> = fn(&C, &Change<ObjectKey>);

pub(crate) fn old_and_new(change: &Change<ObjectKey>) -> (Option<&Object>, Option<&Object>) {
    match change {
        Change::Added { new, .. } => (None, Some(new)),
        Change::Updated { old, new, .. } => (Some(old), Some(new)),
        Change::Deleted { old, .. } => (Some(old), None),
    }
}

impl EndpointSliceController {
    /// `address_types` are the IP families of the cluster, the primary one first.
    #[must_use]
    pub fn new(
        ctx: &Context,
        selectors: Arc<ServiceSelectors>,
        address_types: Vec<AddressType>,
    ) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("endpointslice-controller"),
            recorder: ctx.recorder("endpoint-slice-controller"),
            services: ctx.informers.informer(&SERVICES),
            pods: ctx.informers.informer(&PODS),
            nodes: ctx.informers.informer(&NODES),
            slices: ctx.informers.informer(&ENDPOINT_SLICES),
            address_types,
            selectors,
            topology: TopologyCache::default(),
            totals: Totals::new(&metrics::FAMILIES),
            queue: WorkQueue::default(),
            tracker: WriteTracker::default(),
            triggers: TriggerTimes::default(),
        });
        let handlers: [(&Arc<Informer>, ChangeHandler<Self>); 4] = [
            (&controller.services, Self::on_service_change),
            (&controller.pods, Self::on_pod_change),
            (&controller.nodes, Self::on_node_change),
            (&controller.slices, Self::on_slice_change),
        ];
        for (informer, handler) in handlers {
            let weak: Weak<Self> = Arc::downgrade(&controller);
            informer.on_change(move |change| {
                if let Some(controller) = weak.upgrade() {
                    handler(&controller, change);
                }
            });
        }
        controller
    }

    fn on_service_change(&self, change: &Change<ObjectKey>) {
        self.queue.add(change.key().clone());
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        for service in self.selectors.affected_by(change) {
            self.queue.add(service);
        }
    }

    fn on_node_change(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        if node_differs(old, new)
            && let Some(service) = self.topology.nodes_changed()
        {
            self.queue.add(service);
        }
    }

    fn on_slice_change(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        for service in owners_to_sync(&self.tracker, CONTROLLER_NAME, old, new) {
            self.queue.add_after(service, SLICE_CHANGE_DELAY);
        }
    }

    /// Brings the slices of the Service under `key` in line with its pods. Fails when the
    /// cache is behind this controller's writes, a pod cannot be represented, or a write
    /// fails; all are worth retrying.
    async fn sync_service(&self, key: &ObjectKey) -> Result<(), SyncError> {
        for service in self.topology.follow(&self.nodes) {
            self.queue.add(service);
        }
        let Some(cached_service) = self.services.get_key(key) else {
            // The slices go with their owner.
            self.totals.forget(key);
            self.topology.forget(key);
            self.tracker.forget(key);
            self.triggers.forget(key);
            return Ok(());
        };
        let service = ServiceView::new(cached_service.decode().map_err(internal)?);
        let Some(selector) = service.selector() else {
            return Ok(());
        };
        let pods = selected_pods(&self.pods, &key.namespace, selector)?;
        let cached = |name: &str| {
            self.slices
                .get(&key.namespace, name)
                .map(|slice| slice.meta.resource_version.clone())
        };
        if self.tracker.is_behind(key, cached) {
            return Err(SyncError::Stale);
        }
        let existing: Vec<EndpointSlice> = self
            .slices
            .in_namespace(&key.namespace)
            .iter()
            .filter(|slice| {
                slice.meta.labels.get(LABEL_SERVICE_NAME) == Some(&*key.name)
                    && slice.meta.labels.get(LABEL_MANAGED_BY) == Some(CONTROLLER_NAME)
                    && !slice.meta.is_deleting()
            })
            .map(|slice| slice.decode().map_err(internal))
            .collect::<Result<_, _>>()?;
        let zone_of = |node: &str| {
            self.nodes.get("", node).map(|node| {
                node.meta
                    .labels
                    .get(LABEL_ZONE)
                    .unwrap_or_default()
                    .to_owned()
            })
        };
        let changed = self
            .triggers
            .next(key, cached_service.meta.creation_timestamp, &pods);
        let mut plan = reconcile(
            &service,
            &pods,
            &zone_of,
            &self.topology,
            &existing,
            &self.address_types,
            MAX_ENDPOINTS_PER_SLICE,
        );
        for slice in plan.create.iter_mut().chain(&mut plan.update) {
            trigger::annotate(&mut slice.metadata, changed);
        }
        let mut result = self.apply(key, &plan).await;
        let labels = hints::metric_labels(&service);
        self.totals.planned(key, labels[1], &plan.measured);
        if result.is_ok() {
            metrics::applied(&labels, &plan.measured);
        }
        if result.is_ok() && !plan.errors.is_empty() {
            result = Err(Status::internal_error(plan.errors.join(", ")));
        }
        if let Err(error) = &result {
            self.recorder.event(
                &service_owner(&cached_service.meta),
                EventType::Warning,
                "FailedToUpdateEndpointSlices",
                format!("Error updating Endpoint Slices for Service {key}: {error}"),
            );
        }
        for event in plan.events {
            self.recorder.event(
                &service_owner(&cached_service.meta),
                event.event_type,
                event.reason,
                event.message,
            );
        }
        if self.topology.is_behind(key) {
            self.queue.add(key.clone());
        }
        Ok(result?)
    }

    async fn apply(&self, service: &ObjectKey, plan: &Plan) -> Result<(), Status> {
        let scope = ResourceScope::namespaced(ENDPOINT_SLICES, &*service.namespace);
        let failed = |what: &str, name: &str, status: &Status| {
            Status::internal_error(format_args!(
                "failed to {what} {name} EndpointSlice for Service {service}: {status}"
            ))
        };
        for slice in &plan.create {
            match self
                .client
                .create(&scope, encode(slice)?, &WriteOptions::default())
                .await
            {
                Ok(created) => {
                    metrics::wrote("create");
                    self.tracker
                        .wrote(service, &created.meta.name, &created.meta.resource_version);
                }
                Err(status) if namespace_is_terminating(&status) => return Ok(()),
                Err(status) => return Err(failed("create", "", &status)),
            }
        }
        for slice in &plan.update {
            let name = name_of(slice);
            match self
                .client
                .update(
                    &scope.object(name),
                    encode_update(&self.slices, slice)?,
                    &WriteOptions::default(),
                )
                .await
            {
                Ok(updated) => {
                    metrics::wrote("update");
                    self.tracker
                        .wrote(service, name, &updated.meta.resource_version);
                }
                Err(status) => return Err(failed("update", name, &status)),
            }
        }
        for slice in &plan.delete {
            let name = name_of(slice);
            match self
                .client
                .delete(&scope.object(name), &DeleteOptions::default())
                .await
            {
                Ok(_) => {
                    metrics::wrote("delete");
                    self.tracker.deleted(service, name);
                }
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(failed("delete", name, &status)),
            }
        }
        Ok(())
    }
}

impl Reconciler for EndpointSliceController {
    fn name(&self) -> &'static str {
        "endpointslice-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.services]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let result = self.sync_service(key).await;
            metrics::synced(&result);
            Ok(result?)
        })
    }

    fn is_passing(&self, _: &Error) -> bool {
        true
    }
}

#[cfg(test)]
pub(crate) mod tests;
