//! Legacy `v1` Endpoints for Services with a selector.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use k8s_openapi::api::core::v1::{EndpointAddress, EndpointPort, EndpointSubset, Endpoints};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::endpointslice::pod::EndpointPod;
use crate::endpointslice::tracker::WriteTracker;
use crate::endpointslice::trigger::{self, TriggerTimes};
use crate::endpointslice::{
    ChangeHandler, LABEL_HEADLESS, SERVICES, ServiceSelectors, ServiceView, encode, internal,
    pod_reference, selected_pods,
};
use crate::framework::resource::PODS;
use crate::framework::{
    Context, Error, EventRecorder, EventType, Informer, Informers, Owner, Reconciler, Shutdown,
    rewritten, run_workers,
};
use crate::serviceaccount::namespace_is_terminating;

pub(crate) const ENDPOINTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "endpoints");

/// The most addresses one Endpoints object carries; more are cut off and the object is marked.
pub const MAX_CAPACITY: usize = 1000;
const OVER_CAPACITY_ANNOTATION: &str = "endpoints.kubernetes.io/over-capacity";
const TRUNCATED: &str = "truncated";
const LABEL_MANAGED_BY: &str = "endpoints.kubernetes.io/managed-by";
const CONTROLLER_NAME: &str = "endpoint-controller";
pub(crate) const LEADER_ANNOTATION: &str = "control-plane.alpha.kubernetes.io/leader";

type PortKey = (Option<String>, i32, Option<String>, Option<String>);
type AddressKey = (String, String);
type Readiness = BTreeMap<AddressKey, bool>;

fn port_key(port: &EndpointPort) -> PortKey {
    (
        port.name.clone(),
        port.port,
        port.protocol.clone(),
        port.app_protocol.clone(),
    )
}

fn address_key(address: &EndpointAddress) -> AddressKey {
    (
        address.ip.clone(),
        address
            .target_ref
            .as_ref()
            .and_then(|t| t.uid.clone())
            .unwrap_or_default(),
    )
}

fn some_if_filled<T>(items: Vec<T>) -> Option<Vec<T>> {
    (!items.is_empty()).then_some(items)
}

/// The canonical form of a list of subsets: every address once per set of ports that share
/// exactly the same addresses, ready only if it is ready wherever it appears, everything in
/// a stable order.
pub(crate) fn repack_subsets(subsets: &[EndpointSubset]) -> Vec<EndpointSubset> {
    let mut addresses: BTreeMap<AddressKey, EndpointAddress> = BTreeMap::new();
    // `None` stands for a subset without ports.
    let mut by_port: BTreeMap<Option<PortKey>, (Option<EndpointPort>, Readiness)> = BTreeMap::new();
    for subset in subsets {
        let ports: Vec<Option<&EndpointPort>> = match subset.ports.as_deref() {
            None | Some([]) => vec![None],
            Some(ports) => ports.iter().map(Some).collect(),
        };
        let ready = subset.addresses.iter().flatten().map(|a| (a, true));
        let not_ready = subset
            .not_ready_addresses
            .iter()
            .flatten()
            .map(|a| (a, false));
        for (address, ready) in ready.chain(not_ready) {
            let key = address_key(address);
            addresses
                .entry(key.clone())
                .or_insert_with(|| address.clone());
            for port in &ports {
                let (_, readiness) = by_port
                    .entry(port.map(port_key))
                    .or_insert_with(|| (port.cloned(), BTreeMap::new()));
                readiness
                    .entry(key.clone())
                    .and_modify(|was| *was &= ready)
                    .or_insert(ready);
            }
        }
    }

    let mut by_addresses: BTreeMap<Readiness, Vec<EndpointPort>> = BTreeMap::new();
    for (_, (port, readiness)) in by_port {
        by_addresses.entry(readiness).or_default().extend(port);
    }
    by_addresses
        .into_iter()
        .map(|(readiness, ports)| {
            let pick = |wanted: bool| {
                some_if_filled(
                    readiness
                        .iter()
                        .filter(|(_, ready)| **ready == wanted)
                        .filter_map(|(key, _)| addresses.get(key).cloned())
                        .collect(),
                )
            };
            EndpointSubset {
                addresses: pick(true),
                not_ready_addresses: pick(false),
                ports: some_if_filled(ports),
            }
        })
        .collect()
}

/// The subsets the Service's pods amount to.
fn desired_subsets(service: &ServiceView, pods: &[EndpointPod], ipv6: bool) -> Vec<EndpointSubset> {
    let mut subsets = Vec::new();
    for pod in pods {
        if !pod.belongs_in_endpoints(service.publishes_not_ready()) {
            continue;
        }
        let Some(ip) = pod.addresses(ipv6).into_iter().next() else {
            continue;
        };
        let address = EndpointAddress {
            ip,
            node_name: Some(pod.node_name().to_owned()),
            target_ref: Some(pod_reference(pod)),
            hostname: pod
                .has_hostname_under(&service.namespace, &service.name)
                .then(|| pod.hostname().to_owned()),
        };
        let ready = service.publishes_not_ready() || pod.is_ready();
        let subset = |ports: Option<Vec<EndpointPort>>| {
            let addresses = Some(vec![address.clone()]);
            if ready {
                EndpointSubset {
                    addresses,
                    not_ready_addresses: None,
                    ports,
                }
            } else {
                EndpointSubset {
                    addresses: None,
                    not_ready_addresses: addresses,
                    ports,
                }
            }
        };
        if service.ports().is_empty() {
            if service.is_headless() {
                subsets.push(subset(None));
            }
            continue;
        }
        for port in service.ports() {
            let protocol = port.protocol.as_deref().unwrap_or("TCP");
            let number = match &port.target_port {
                Some(target) => pod.find_port(target, protocol),
                None => Some(port.port),
            };
            let Some(number) = number else {
                continue;
            };
            subsets.push(subset(Some(vec![EndpointPort {
                name: port.name.clone().filter(|n| !n.is_empty()),
                port: number,
                protocol: Some(protocol.to_owned()),
                app_protocol: port.app_protocol.clone(),
            }])));
        }
    }
    repack_subsets(&subsets)
}

fn address_count(subsets: &[EndpointSubset]) -> usize {
    subsets
        .iter()
        .map(|s| {
            s.addresses.as_ref().map_or(0, Vec::len)
                + s.not_ready_addresses.as_ref().map_or(0, Vec::len)
        })
        .sum()
}

/// Cuts the subsets down to [`MAX_CAPACITY`] addresses, not-ready ones first, each subset
/// keeping its share. Returns whether anything was cut.
fn truncate(subsets: &mut [EndpointSubset]) -> bool {
    let ready: usize = subsets
        .iter()
        .map(|s| s.addresses.as_ref().map_or(0, Vec::len))
        .sum();
    let total = address_count(subsets);
    if total <= MAX_CAPACITY {
        return false;
    }
    let truncate_ready = ready > MAX_CAPACITY;
    let (max, of) = if truncate_ready {
        (MAX_CAPACITY, ready)
    } else {
        (MAX_CAPACITY - ready, total - ready)
    };
    let mut can_be_added = max;
    for subset in subsets {
        let list = if truncate_ready {
            subset.not_ready_addresses = None;
            &mut subset.addresses
        } else {
            &mut subset.not_ready_addresses
        };
        let Some(addresses) = list else {
            continue;
        };
        let share = (addresses.len() * max).div_ceil(of).min(can_be_added);
        addresses.truncate(share);
        can_be_added -= addresses.len();
        if addresses.is_empty() {
            *list = None;
        }
    }
    true
}

fn without_versions(subsets: &[EndpointSubset]) -> Vec<EndpointSubset> {
    let mut subsets = repack_subsets(subsets);
    for subset in &mut subsets {
        for address in subset
            .addresses
            .iter_mut()
            .chain(&mut subset.not_ready_addresses)
            .flatten()
        {
            if let Some(target) = &mut address.target_ref {
                target.resource_version = None;
            }
        }
    }
    subsets
}

fn labels_correct(current: &BTreeMap<String, String>, service: &BTreeMap<String, String>) -> bool {
    if current.get(LABEL_MANAGED_BY).map(String::as_str) != Some(CONTROLLER_NAME) {
        return false;
    }
    let own: Vec<_> = current
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), LABEL_HEADLESS | LABEL_MANAGED_BY))
        .collect();
    own.len() == service.len()
        && own
            .iter()
            .all(|(key, value)| service.get(*key) == Some(*value))
}

/// The Endpoints object the Service should have, or `None` when `current` already is it.
/// `changed` is when the change happened that it is written for.
fn next_endpoints(
    current: Option<&Endpoints>,
    service: &ServiceView,
    mut subsets: Vec<EndpointSubset>,
    changed: Option<Time>,
) -> Option<Endpoints> {
    if let Some(current) = current {
        let current_subsets = current.subsets.as_deref().unwrap_or_default();
        let annotations = current.metadata.annotations.as_ref();
        let capacity_correct = address_count(current_subsets) <= MAX_CAPACITY
            && !annotations.is_some_and(|a| a.contains_key(OVER_CAPACITY_ANNOTATION));
        let labels = current.metadata.labels.clone().unwrap_or_default();
        if without_versions(current_subsets) == without_versions(&subsets)
            && labels_correct(&labels, &service.labels)
            && capacity_correct
        {
            return None;
        }
    }
    let mut new = current.cloned().unwrap_or_else(|| Endpoints {
        metadata: ObjectMeta {
            name: Some(service.name.clone()),
            namespace: Some(service.namespace.clone()),
            ..ObjectMeta::default()
        },
        subsets: None,
    });
    trigger::annotate(&mut new.metadata, changed);
    let annotations = new.metadata.annotations.get_or_insert_default();
    if truncate(&mut subsets) {
        annotations.insert(OVER_CAPACITY_ANNOTATION.to_owned(), TRUNCATED.to_owned());
    } else {
        annotations.remove(OVER_CAPACITY_ANNOTATION);
    }
    if annotations.is_empty() {
        new.metadata.annotations = None;
    }
    let mut labels = service.labels.clone();
    if service.has_cluster_ip() {
        labels.remove(LABEL_HEADLESS);
    } else {
        labels.insert(LABEL_HEADLESS.to_owned(), String::new());
    }
    labels.insert(LABEL_MANAGED_BY.to_owned(), CONTROLLER_NAME.to_owned());
    new.metadata.labels = Some(labels);
    new.subsets = some_if_filled(subsets);
    Some(new)
}

pub struct EndpointsController {
    client: Arc<dyn Client>,
    recorder: EventRecorder,
    services: Arc<Informer>,
    pods: Arc<Informer>,
    endpoints: Arc<Informer>,
    selectors: Arc<ServiceSelectors>,
    queue: WorkQueue<ObjectKey>,
    tracker: WriteTracker,
    triggers: TriggerTimes,
}

impl EndpointsController {
    #[must_use]
    pub fn new(ctx: &Context, selectors: Arc<ServiceSelectors>) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("endpoint-controller"),
            recorder: ctx.recorder("endpoint-controller"),
            services: ctx.informers.informer(&SERVICES),
            pods: ctx.informers.informer(&PODS),
            endpoints: ctx.informers.informer(&ENDPOINTS),
            selectors,
            queue: WorkQueue::default(),
            tracker: WriteTracker::default(),
            triggers: TriggerTimes::default(),
        });
        let handlers: [(&Arc<Informer>, ChangeHandler<Self>); 3] = [
            (&controller.services, Self::on_service_change),
            (&controller.pods, Self::on_pod_change),
            (&controller.endpoints, Self::on_endpoints_change),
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

    /// Runs the workers until shutdown, after looking once for Endpoints left behind by
    /// Services deleted while nothing was watching.
    pub async fn run(
        self: Arc<Self>,
        informers: Arc<Informers>,
        workers: usize,
        mut shutdown: Shutdown,
    ) {
        tokio::select! {
            () = informers.wait_synced() => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        self.queue_leftovers();
        run_workers(informers, self, workers, shutdown).await;
    }

    fn on_service_change(&self, change: &Change<ObjectKey>) {
        self.queue.add(change.key().clone());
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        for service in self.selectors.affected_by(change) {
            self.queue.add(service);
        }
    }

    fn on_endpoints_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, new } | Change::Updated { key, new, .. } => {
                let shown = &*new.meta.resource_version;
                self.tracker.observe(key, &key.name, Some(shown));
            }
            Change::Deleted { key, .. } => {
                self.tracker.observe(key, &key.name, None);
                self.queue.add(key.clone());
            }
        }
    }

    /// Queues every Endpoints object but leader-election records, so that those whose
    /// Service is gone are removed.
    fn queue_leftovers(&self) {
        for endpoints in self.endpoints.list() {
            let is_leader_record = v8s_api::meta::annotations(&endpoints.bytes)
                .is_ok_and(|a| a.contains_key(LEADER_ANNOTATION));
            if !is_leader_record {
                self.queue.add(ObjectKey::of(&endpoints));
            }
        }
    }

    /// Brings the Endpoints object of the Service under `key` in line with its pods, or
    /// deletes it when the Service is gone. Fails when the cache is behind this controller's
    /// writes or a write fails.
    async fn sync_service(&self, key: &ObjectKey) -> Result<(), Status> {
        let scope = ResourceScope::namespaced(ENDPOINTS, &*key.namespace);
        let target = scope.object(&*key.name);
        let Some(cached_service) = self.services.get_key(key) else {
            self.tracker.forget(key);
            self.triggers.forget(key);
            return match self.client.delete(&target, &DeleteOptions::default()).await {
                Ok(_) => Ok(()),
                Err(status) if status.is_not_found() => Ok(()),
                Err(status) => Err(status),
            };
        };
        let service = ServiceView::new(cached_service.decode().map_err(internal)?);
        let Some(selector) = service.selector() else {
            return Ok(());
        };
        let pods = selected_pods(&self.pods, &key.namespace, selector)?;
        let changed = self
            .triggers
            .next(key, cached_service.meta.creation_timestamp, &pods);
        let ipv6 = service.primary_family_is_ipv6(&pods);
        let subsets = desired_subsets(&service, &pods, ipv6);

        let cached = self.endpoints.get_key(key);
        let shown = |_: &str| cached.as_ref().map(|e| e.meta.resource_version.clone());
        if self.tracker.is_behind(key, shown) {
            return Err(Status::internal_error(format_args!(
                "endpoints informer cache is out of date for endpoints {key}"
            )));
        }
        let current: Option<Endpoints> = cached
            .as_ref()
            .map(|e| e.decode().map_err(internal))
            .transpose()?;
        let Some(new) = next_endpoints(current.as_ref(), &service, subsets, changed) else {
            return Ok(());
        };
        let options = WriteOptions::default();
        let written = if let Some(stored) = &cached {
            let body = rewritten(stored, &new).map_err(internal)?;
            self.client.update(&target, body, &options).await
        } else {
            self.client.create(&scope, encode(&new)?, &options).await
        };
        match written {
            Ok(written) => {
                self.tracker
                    .wrote(key, &key.name, &written.meta.resource_version);
                Ok(())
            }
            // The namespace is going away, and the Endpoints with it.
            Err(status) if current.is_none() && namespace_is_terminating(&status) => Ok(()),
            Err(status) => {
                let (reason, message) = if current.is_some() {
                    (
                        "FailedToUpdateEndpoint",
                        format!("Failed to update endpoint {key}: {status}"),
                    )
                } else {
                    (
                        "FailedToCreateEndpoint",
                        format!("Failed to create endpoint for service {key}: {status}"),
                    )
                };
                let regarding = v8s_api::meta::ObjectMeta {
                    namespace: key.namespace.clone(),
                    name: key.name.clone(),
                    uid: cached
                        .as_ref()
                        .map(|e| e.meta.uid.clone())
                        .unwrap_or_default(),
                    ..v8s_api::meta::ObjectMeta::default()
                };
                let regarding = Owner {
                    resource: &ENDPOINTS,
                    api_version: "v1",
                    kind: "Endpoints",
                    meta: &regarding,
                };
                self.recorder
                    .event(&regarding, EventType::Warning, reason, message);
                Err(status)
            }
        }
    }
}

impl Reconciler for EndpointsController {
    fn name(&self) -> &'static str {
        "endpoint-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.services]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move { Ok(self.sync_service(key).await?) })
    }

    fn is_passing(&self, _: &Error) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
