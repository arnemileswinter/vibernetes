//! Mirrors Endpoints that users maintain for Services without a selector into EndpointSlices,
//! which is what the service proxy and DNS read.

pub mod metrics;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use k8s_openapi::api::core::v1::{EndpointAddress, Endpoints};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use serde::Deserialize;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::meta;
use v8s_api::status::Status;

use crate::endpoints::{ENDPOINTS, LEADER_ANNOTATION, repack_subsets};
use crate::endpointslice::metrics::{Measured, Totals};
use crate::endpointslice::tracker::WriteTracker;
use crate::endpointslice::{
    AddressType, ChangeHandler, ENDPOINT_SLICES, LABEL_MANAGED_BY, LABEL_SERVICE_NAME, SERVICES,
    encode, encode_update, internal, old_and_new, owners_to_sync,
};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};
use crate::serviceaccount::namespace_is_terminating;

const CONTROLLER_NAME: &str = "endpointslicemirroring-controller.k8s.io";
pub(crate) const LABEL_SKIP_MIRROR: &str = "endpointslice.kubernetes.io/skip-mirror";
const TRIGGER_TIME_ANNOTATION: &str = "endpoints.kubernetes.io/last-change-trigger-time";
const LAST_APPLIED_ANNOTATION: &str = "kubectl.kubernetes.io/last-applied-configuration";

/// The most addresses of one Endpoints subset that are mirrored.
pub const MAX_ENDPOINTS_PER_SUBSET: usize = 1000;

type PortKey = Vec<(String, i32, String, Option<String>)>;
type SliceKey = (AddressType, PortKey);
type EndpointKey = (String, String, String, String);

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

fn endpoint_key(endpoint: &Endpoint) -> EndpointKey {
    let target = endpoint.target_ref.as_ref();
    (
        endpoint.addresses.first().cloned().unwrap_or_default(),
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

fn mirrored_endpoint(address: &EndpointAddress, ready: bool) -> Option<(AddressType, Endpoint)> {
    let ip: IpAddr = address.ip.parse().ok()?;
    let address_type = if ip.is_ipv6() {
        AddressType::IPv6
    } else {
        AddressType::IPv4
    };
    let endpoint = Endpoint {
        addresses: vec![ip.to_string()],
        conditions: Some(EndpointConditions {
            ready: Some(ready),
            ..EndpointConditions::default()
        }),
        target_ref: address.target_ref.clone(),
        node_name: address.node_name.clone(),
        hostname: address.hostname.clone().filter(|h| !h.is_empty()),
        ..Endpoint::default()
    };
    Some((address_type, endpoint))
}

fn mirrored_annotations(endpoints: &Endpoints) -> BTreeMap<String, String> {
    endpoints
        .metadata
        .annotations
        .iter()
        .flatten()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                TRIGGER_TIME_ANNOTATION | LAST_APPLIED_ANNOTATION
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn new_slice(
    endpoints: &Endpoints,
    ports: Vec<EndpointPort>,
    address_type: AddressType,
    name: Option<String>,
) -> EndpointSlice {
    let owner = endpoints.metadata.name.clone().unwrap_or_default();
    let mut labels = endpoints.metadata.labels.clone().unwrap_or_default();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), owner.clone());
    labels.insert(LABEL_MANAGED_BY.to_owned(), CONTROLLER_NAME.to_owned());
    let mut prefix = format!("{owner}-");
    if prefix.len() > 253 {
        prefix.pop();
    }
    EndpointSlice {
        metadata: ObjectMeta {
            generate_name: name.is_none().then_some(prefix),
            name,
            namespace: endpoints.metadata.namespace.clone(),
            labels: Some(labels),
            annotations: Some(mirrored_annotations(endpoints)),
            owner_references: Some(vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "Endpoints".to_owned(),
                name: owner,
                uid: endpoints.metadata.uid.clone().unwrap_or_default(),
                controller: Some(true),
                block_owner_deletion: Some(true),
            }]),
            ..ObjectMeta::default()
        },
        address_type: address_type.as_str().to_owned(),
        endpoints: Some(Vec::new()),
        ports: Some(ports),
    }
}

#[derive(Debug, Default, PartialEq)]
struct Plan {
    create: Vec<EndpointSlice>,
    update: Vec<EndpointSlice>,
    delete: Vec<EndpointSlice>,
    /// Addresses that are not IP addresses.
    invalid: usize,
    /// Addresses not mirrored, invalid ones included.
    skipped: usize,
    /// Endpoints that change within the slice they are in.
    updated: usize,
    measured: Measured,
}

impl Plan {
    /// Counts the endpoints that come, change and go in the slice that gets the `desired`
    /// ones.
    fn count(&mut self, slice: Option<&EndpointSlice>, desired: &BTreeMap<EndpointKey, Endpoint>) {
        let mut kept = 0;
        for endpoint in slice
            .and_then(|s| s.endpoints.as_ref())
            .into_iter()
            .flatten()
        {
            match desired.get(&endpoint_key(endpoint)) {
                Some(wanted) => {
                    kept += 1;
                    self.updated += usize::from(!same_beyond_key(wanted, endpoint));
                }
                None => self.measured.removed += 1,
            }
        }
        self.measured.added += desired.len().saturating_sub(kept);
    }
}

/// Whether the slice already mirrors `desired` for `endpoints`.
fn is_current(
    slice: &EndpointSlice,
    endpoints: &Endpoints,
    desired: &BTreeMap<EndpointKey, Endpoint>,
) -> bool {
    let existing = slice.endpoints.as_deref().unwrap_or_default();
    let same_endpoints = existing.len() == desired.len()
        && existing.iter().all(|e| {
            desired
                .get(&endpoint_key(e))
                .is_some_and(|d| same_beyond_key(d, e))
        });
    let own_labels: BTreeMap<_, _> = slice
        .metadata
        .labels
        .iter()
        .flatten()
        .filter(|(key, _)| !matches!(key.as_str(), LABEL_MANAGED_BY | LABEL_SERVICE_NAME))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let owner_replaced = slice.metadata.owner_references.iter().flatten().any(|o| {
        o.kind == "Endpoints"
            && Some(&o.name) == endpoints.metadata.name.as_ref()
            && Some(&o.uid) != endpoints.metadata.uid.as_ref()
    });
    same_endpoints
        && own_labels == endpoints.metadata.labels.clone().unwrap_or_default()
        && slice.metadata.annotations.clone().unwrap_or_default() == mirrored_annotations(endpoints)
        && !owner_replaced
}

/// One slice per address type and set of ports of the Endpoints object.
fn mirror(endpoints: &Endpoints, existing: &[EndpointSlice], max_per_subset: usize) -> Plan {
    let mut plan = Plan::default();
    let mut desired: BTreeMap<SliceKey, (Vec<EndpointPort>, BTreeMap<EndpointKey, Endpoint>)> =
        BTreeMap::new();
    let mut port_sets = BTreeSet::new();
    for subset in repack_subsets(endpoints.subsets.as_deref().unwrap_or_default()) {
        let ports: Vec<EndpointPort> = subset
            .ports
            .iter()
            .flatten()
            .map(|p| EndpointPort {
                name: Some(p.name.clone().unwrap_or_default()),
                port: Some(p.port),
                protocol: Some(p.protocol.clone().unwrap_or_else(|| "TCP".to_owned())),
                app_protocol: p.app_protocol.clone(),
            })
            .collect();
        port_sets.insert(port_key(&ports));
        let ready = subset.addresses.iter().flatten().map(|a| (a, true));
        let not_ready = subset
            .not_ready_addresses
            .iter()
            .flatten()
            .map(|a| (a, false));
        let mut total = 0;
        let mut added = 0;
        for (address, ready) in ready.chain(not_ready) {
            total += 1;
            if added >= max_per_subset {
                continue;
            }
            let Some((address_type, endpoint)) = mirrored_endpoint(address, ready) else {
                plan.invalid += 1;
                continue;
            };
            added += 1;
            desired
                .entry((address_type, port_key(&ports)))
                .or_insert_with(|| (ports.clone(), BTreeMap::new()))
                .1
                .insert(endpoint_key(&endpoint), endpoint);
        }
        plan.skipped += total - added;
    }

    let mut existing_by_key: BTreeMap<SliceKey, Vec<&EndpointSlice>> = BTreeMap::new();
    for slice in existing {
        let address_type = if slice.address_type == AddressType::IPv6.as_str() {
            AddressType::IPv6
        } else {
            AddressType::IPv4
        };
        existing_by_key
            .entry((
                address_type,
                port_key(slice.ports.as_deref().unwrap_or_default()),
            ))
            .or_default()
            .push(slice);
    }
    for (key, slices) in &existing_by_key {
        if !desired.contains_key(key) {
            if port_sets.contains(&key.1) {
                let endpoints = slices.iter().flat_map(|s| s.endpoints.iter().flatten());
                plan.measured.removed += endpoints.count();
            }
            plan.delete.extend(slices.iter().map(|s| (*s).clone()));
        }
    }
    for (key, (ports, endpoints_wanted)) in desired {
        let slices = existing_by_key
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or_default();
        plan.measured.want(endpoints_wanted.len(), max_per_subset);
        plan.count(slices.first().copied(), &endpoints_wanted);
        plan.delete
            .extend(slices.iter().skip(1).map(|s| (*s).clone()));
        if slices
            .first()
            .is_some_and(|s| is_current(s, endpoints, &endpoints_wanted))
        {
            continue;
        }
        let name = slices.first().and_then(|s| s.metadata.name.clone());
        let mut slice = new_slice(endpoints, ports, key.0, name);
        slice.endpoints = Some(
            endpoints_wanted
                .into_values()
                .take(max_per_subset)
                .collect(),
        );
        if slice.metadata.name.is_some() {
            plan.update.push(slice);
        } else {
            plan.create.push(slice);
        }
    }

    plan.measured.slices = existing.len() + plan.create.len() - plan.delete.len();

    // Reuse the names of slices that would be deleted for slices that would be created.
    let mut index = 0;
    while index < plan.create.len() {
        let address_type = &plan.create[index].address_type;
        match plan
            .delete
            .iter()
            .position(|s| s.address_type == *address_type)
        {
            Some(recyclable) => {
                let recycled = plan.delete.remove(recyclable);
                let mut slice = plan.create.remove(index);
                slice.metadata.name = recycled.metadata.name;
                slice.metadata.generate_name = None;
                plan.update.push(slice);
            }
            None => index += 1,
        }
    }
    if endpoints.metadata.deletion_timestamp.is_some() {
        plan.create.clear();
    }
    plan
}

/// Whether an Endpoints object is one to mirror at all.
fn should_mirror(endpoints: &Object) -> bool {
    endpoints.meta.labels.get(LABEL_SKIP_MIRROR) != Some("true")
        && !meta::annotations(&endpoints.bytes).is_ok_and(|a| a.contains_key(LEADER_ANNOTATION))
}

fn has_selector(service: &Object) -> bool {
    #[derive(Deserialize)]
    struct Wire {
        #[serde(default)]
        spec: Option<Spec>,
    }
    #[derive(Deserialize)]
    struct Spec {
        #[serde(default)]
        selector: Option<BTreeMap<String, String>>,
    }
    service
        .decode::<Wire>()
        .ok()
        .and_then(|s| s.spec?.selector)
        .is_some_and(|s| !s.is_empty())
}

pub struct EndpointSliceMirroringController {
    client: Arc<dyn Client>,
    recorder: EventRecorder,
    endpoints: Arc<Informer>,
    services: Arc<Informer>,
    slices: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    tracker: WriteTracker,
    totals: Totals,
}

impl EndpointSliceMirroringController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("endpointslicemirroring-controller"),
            recorder: ctx.recorder("endpoint-slice-mirroring-controller"),
            endpoints: ctx.informers.informer(&ENDPOINTS),
            services: ctx.informers.informer(&SERVICES),
            slices: ctx.informers.informer(&ENDPOINT_SLICES),
            queue: WorkQueue::default(),
            tracker: WriteTracker::default(),
            totals: Totals::new(&metrics::FAMILIES),
        });
        let handlers: [(&Arc<Informer>, ChangeHandler<Self>); 3] = [
            (&controller.endpoints, Self::on_endpoints_change),
            (&controller.services, Self::on_service_change),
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

    fn on_endpoints_change(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        if old.is_some_and(should_mirror) || new.is_some_and(should_mirror) {
            self.queue.add(change.key().clone());
        }
    }

    /// A Service gaining or losing its selector, or coming or going without one, decides
    /// whether its Endpoints are mirrored.
    fn on_service_change(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        let relevant = match (old, new) {
            (Some(old), Some(new)) => has_selector(old) != has_selector(new),
            (Some(only), None) | (None, Some(only)) => !has_selector(only),
            (None, None) => false,
        };
        if relevant {
            self.queue.add(change.key().clone());
        }
    }

    fn on_slice_change(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        for endpoints in owners_to_sync(&self.tracker, CONTROLLER_NAME, old, new) {
            self.queue.add(endpoints);
        }
    }

    fn mirrored(&self, key: &ObjectKey) -> Vec<Object> {
        self.slices
            .in_namespace(&key.namespace)
            .into_iter()
            .filter(|slice| {
                slice.meta.labels.get(LABEL_SERVICE_NAME) == Some(&*key.name)
                    && slice.meta.labels.get(LABEL_MANAGED_BY) == Some(CONTROLLER_NAME)
            })
            .collect()
    }

    /// Whether the Endpoints object under `key` is to be mirrored: it and its Service exist
    /// and the Service has no selector.
    fn source(&self, key: &ObjectKey) -> Option<Object> {
        let endpoints = self.endpoints.get_key(key).filter(should_mirror)?;
        let service = self.services.get_key(key)?;
        (!has_selector(&service)).then_some(endpoints)
    }

    /// Mirrors the Endpoints object under `key`, or removes its mirror when it is not to be
    /// mirrored. Fails when the cache is behind this controller's writes or a write fails.
    async fn sync_endpoints(&self, key: &ObjectKey) -> Result<(), Status> {
        let scope = ResourceScope::namespaced(ENDPOINT_SLICES, &*key.namespace);
        let existing = self.mirrored(key);
        let Some(source) = self.source(key) else {
            self.tracker.forget(key);
            self.totals.forget(key);
            let mut first_error = None;
            for slice in &existing {
                match self
                    .client
                    .delete(&scope.object(&*slice.meta.name), &DeleteOptions::default())
                    .await
                {
                    Ok(_) => {}
                    Err(status) if status.is_not_found() => {}
                    Err(status) => first_error = first_error.or(Some(status)),
                }
            }
            return first_error.map_or(Ok(()), Err);
        };
        let endpoints: Endpoints = source.decode().map_err(internal)?;
        let cached = |name: &str| {
            self.slices
                .get(&key.namespace, name)
                .map(|slice| slice.meta.resource_version.clone())
        };
        if self.tracker.is_behind(key, cached) {
            return Err(Status::internal_error(
                "EndpointSlice informer cache is out of date",
            ));
        }
        let existing: Vec<EndpointSlice> = existing
            .iter()
            .map(|slice| slice.decode().map_err(internal))
            .collect::<Result<_, _>>()?;
        let plan = mirror(&endpoints, &existing, MAX_ENDPOINTS_PER_SUBSET);
        metrics::planned(plan.updated, plan.skipped);
        self.totals
            .planned(key, "", std::slice::from_ref(&plan.measured));
        let regarding = Owner {
            resource: &ENDPOINTS,
            api_version: "v1",
            kind: "Endpoints",
            meta: &source.meta,
        };
        if plan.invalid > 0 {
            self.recorder.event(
                &regarding,
                EventType::Warning,
                "InvalidIPAddress",
                format!(
                    "Skipped {} invalid IP addresses when mirroring to EndpointSlices",
                    plan.invalid
                ),
            );
        }
        if plan.skipped > plan.invalid {
            self.recorder.event(
                &regarding,
                EventType::Warning,
                "TooManyAddressesToMirror",
                format!(
                    "A max of {MAX_ENDPOINTS_PER_SUBSET} addresses can be mirrored to \
                     EndpointSlices per Endpoints subset. {} addresses were skipped",
                    plan.skipped
                ),
            );
        }
        let options = WriteOptions::default();
        for slice in &plan.create {
            match self.client.create(&scope, encode(slice)?, &options).await {
                Ok(created) => {
                    metrics::wrote("create");
                    self.tracker
                        .wrote(key, &created.meta.name, &created.meta.resource_version);
                }
                Err(status) if namespace_is_terminating(&status) => return Ok(()),
                Err(status) => return Err(status),
            }
        }
        for slice in &plan.update {
            let name = slice.metadata.name.as_deref().unwrap_or_default();
            let updated = self
                .client
                .update(
                    &scope.object(name),
                    encode_update(&self.slices, slice)?,
                    &options,
                )
                .await?;
            metrics::wrote("update");
            self.tracker
                .wrote(key, name, &updated.meta.resource_version);
        }
        for slice in &plan.delete {
            let name = slice.metadata.name.as_deref().unwrap_or_default();
            match self
                .client
                .delete(&scope.object(name), &DeleteOptions::default())
                .await
            {
                Ok(_) => {
                    metrics::wrote("delete");
                    self.tracker.deleted(key, name);
                }
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status),
            }
        }
        Ok(())
    }
}

impl Reconciler for EndpointSliceMirroringController {
    fn name(&self) -> &'static str {
        "endpointslicemirroring-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.endpoints]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let started = Instant::now();
            let result = self.sync_endpoints(key).await;
            metrics::synced(started.elapsed());
            Ok(result?)
        })
    }

    fn is_passing(&self, _: &Error) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
