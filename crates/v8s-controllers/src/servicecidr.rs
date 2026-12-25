//! Keeps ServiceCIDRs usable and safe to delete: marks each one ready, and holds a deleted
//! one back with a finalizer for as long as it is the only range containing an address
//! that a Service holds.

use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::Status;

use crate::cidr::Cidr;
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, update_status,
};

pub(crate) const SERVICE_CIDRS: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "servicecidrs");
pub(crate) const IP_ADDRESSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ipaddresses");

const NAME: &str = "service-cidr-controller";
pub const FINALIZER: &str = "networking.k8s.io/service-cidr-finalizer";
const MANAGED_BY_LABEL: &str = "ipaddress.kubernetes.io/managed-by";
const ALLOCATOR: &str = "ipallocator.k8s.io";
const READY: &str = "Ready";
const TERMINATING: &str = "Terminating";
const READY_MESSAGE: &str = "Kubernetes Service CIDR is ready";
const IN_USE_MESSAGE: &str = "There are still IPAddresses referencing the ServiceCIDR, please \
                              remove them or create a new ServiceCIDR";
/// How long a deleted range stays after its last address is gone, so that every API server
/// has stopped allocating from it.
const DELETION_GRACE_PERIOD: Duration = Duration::from_secs(10);

/// The ranges of a ServiceCIDR.
fn cidrs(object: &Object) -> Vec<Cidr> {
    let value: Value = object.decode().unwrap_or_default();
    value
        .pointer("/spec/cidrs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|cidr| cidr.as_str()?.parse().ok())
        .collect()
}

/// Whether `cidr` has `ip` as an address a Service can hold: not its network address, nor
/// the broadcast address of an IPv4 range.
fn holds(cidr: &Cidr, ip: IpAddr) -> bool {
    cidr.contains(ip) && cidr.nth(0) != Some(ip) && (ip.is_ipv6() || cidr.last() != ip)
}

fn names(ranges: &[(Object, Vec<Cidr>)], matches: impl Fn(&Cidr) -> bool) -> Vec<&str> {
    ranges
        .iter()
        .filter(|(_, cidrs)| cidrs.iter().any(&matches))
        .map(|(object, _)| &*object.meta.name)
        .collect()
}

/// The address an IPAddress object of the Service allocator stands for.
fn allocated(address: &Object) -> Option<IpAddr> {
    let managed = address
        .meta
        .labels
        .get(MANAGED_BY_LABEL)
        .is_some_and(|by| by == ALLOCATOR);
    managed.then(|| address.meta.name.parse().ok()).flatten()
}

/// Whether nothing is lost with `deleted`: each of its ranges lies within another
/// ServiceCIDR, or no allocated address has it as its only range.
fn can_delete(deleted: &Object, ranges: &[(Object, Vec<Cidr>)], addresses: &[Object]) -> bool {
    let name = &*deleted.meta.name;
    let only_this = |containing: Vec<&str>| containing.is_empty() || containing == [name];
    let own = cidrs(deleted);
    let has_parent = !own.iter().any(|cidr| {
        only_this(names(ranges, |other| {
            other.overlaps(cidr) && other.prefix() <= cidr.prefix()
        }))
    });
    if has_parent {
        return true;
    }
    !addresses.iter().filter_map(allocated).any(|ip| {
        own.iter().any(|cidr| cidr.is_ipv6() == ip.is_ipv6())
            && names(ranges, |cidr| holds(cidr, ip)) == [name]
    })
}

pub struct ServiceCidrController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    events: EventRecorder,
    service_cidrs: Arc<Informer>,
    ip_addresses: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl ServiceCidrController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("service-cidrs-controller"),
            clock: ctx.clock.clone(),
            events: ctx.recorder(NAME),
            service_cidrs: ctx.informers.informer(&SERVICE_CIDRS),
            ip_addresses: ctx.informers.informer(&IP_ADDRESSES),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.service_cidrs.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            controller.queue.add(change.key().clone());
            if let Change::Added { new, .. } = change {
                for name in controller.overlapping(new) {
                    controller.queue.add(ObjectKey::new("", &name));
                }
            }
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.ip_addresses.on_change(move |change| {
            let (Change::Added { new: address, .. } | Change::Deleted { old: address, .. }) =
                change
            else {
                return;
            };
            if let Some(controller) = weak.upgrade() {
                for name in controller.containing(address) {
                    controller.queue.add(ObjectKey::new("", &name));
                }
            }
        });
        controller
    }

    fn ranges(&self) -> Vec<(Object, Vec<Cidr>)> {
        self.service_cidrs
            .list()
            .into_iter()
            .map(|object| {
                let cidrs = cidrs(&object);
                (object, cidrs)
            })
            .collect()
    }

    /// The ServiceCIDRs that share addresses with `service_cidr`.
    fn overlapping(&self, service_cidr: &Object) -> Vec<String> {
        let own = cidrs(service_cidr);
        let ranges = self.ranges();
        let mut found: Vec<String> =
            names(&ranges, |other| own.iter().any(|cidr| cidr.overlaps(other)))
                .into_iter()
                .map(str::to_owned)
                .collect();
        found.sort_unstable();
        found
    }

    /// The ServiceCIDRs an allocated address lies in.
    fn containing(&self, address: &Object) -> Vec<String> {
        let Some(ip) = allocated(address) else {
            return Vec::new();
        };
        let ranges = self.ranges();
        let mut found: Vec<String> = names(&ranges, |cidr| holds(cidr, ip))
            .into_iter()
            .map(str::to_owned)
            .collect();
        found.sort_unstable();
        found
    }

    async fn set_finalizers(
        &self,
        service_cidr: &Object,
        finalizers: Vec<&str>,
    ) -> Result<(), Status> {
        let patch = json!({"metadata": {
            "finalizers": finalizers,
            "resourceVersion": &*service_cidr.meta.resource_version,
        }});
        let target = ResourceRef::cluster(SERVICE_CIDRS, &*service_cidr.meta.name);
        match self
            .client
            .patch(
                &target,
                Patch::merge(Bytes::from(patch.to_string())),
                &WriteOptions::default(),
            )
            .await
        {
            Err(status) if !status.is_not_found() => Err(status),
            _ => Ok(()),
        }
    }

    /// Sets the Ready condition unless it already says the same.
    async fn set_ready(
        &self,
        service_cidr: &Object,
        status: &str,
        reason: &str,
        message: &str,
    ) -> Result<(), Error> {
        let current: Value = service_cidr.decode()?;
        let conditions = current
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let up_to_date = conditions.iter().any(|condition| {
            condition["type"] == READY
                && condition["status"] == status
                && condition["reason"].as_str().unwrap_or_default() == reason
                && condition["message"] == message
        });
        if up_to_date {
            return Ok(());
        }
        let mut conditions: Vec<Value> = conditions
            .into_iter()
            .filter(|condition| condition["type"] != READY)
            .collect();
        conditions.push(json!({
            "type": READY,
            "status": status,
            "reason": reason,
            "message": message,
            "lastTransitionTime": self.clock.now().strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        }));
        let status = json!({"conditions": conditions});
        update_status(&*self.client, &SERVICE_CIDRS, service_cidr, &status).await?;
        Ok(())
    }

    async fn reconcile(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(service_cidr) = self.service_cidrs.get_key(key) else {
            return Ok(());
        };
        let meta = &service_cidr.meta;
        let protected = meta.finalizers.iter().any(|f| &**f == FINALIZER);
        if let Some(deleted_at) = meta.deletion_timestamp {
            if !can_delete(&service_cidr, &self.ranges(), &self.ip_addresses.list()) {
                return self
                    .set_ready(&service_cidr, "False", TERMINATING, IN_USE_MESSAGE)
                    .await;
            }
            let since = self
                .clock
                .now()
                .as_second()
                .saturating_sub(deleted_at.unix());
            let grace = i64::try_from(DELETION_GRACE_PERIOD.as_secs()).unwrap_or(i64::MAX);
            if since < grace {
                let wait = u64::try_from(grace - since).unwrap_or_default();
                self.queue.add_after(key.clone(), Duration::from_secs(wait));
                return Ok(());
            }
            if protected {
                let rest = meta
                    .finalizers
                    .iter()
                    .map(|f| &**f)
                    .filter(|f| *f != FINALIZER)
                    .collect();
                self.set_finalizers(&service_cidr, rest).await?;
            }
            return Ok(());
        }
        if !protected {
            let mut all: Vec<&str> = meta.finalizers.iter().map(|f| &**f).collect();
            all.push(FINALIZER);
            self.set_finalizers(&service_cidr, all).await?;
            // The status follows with the object the finalizer write produces.
            return Ok(());
        }
        if let Err(error) = self
            .set_ready(&service_cidr, "True", "", READY_MESSAGE)
            .await
        {
            let owner = Owner {
                resource: &SERVICE_CIDRS,
                api_version: "networking.k8s.io/v1",
                kind: "ServiceCIDR",
                meta,
            };
            self.events.event(
                &owner,
                EventType::Warning,
                "KubernetesServiceCIDRError",
                "The ServiceCIDR Status can not be set to Ready=True",
            );
            return Err(error);
        }
        Ok(())
    }
}

impl Reconciler for ServiceCidrController {
    fn name(&self) -> &'static str {
        NAME
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.service_cidrs]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.reconcile(key))
    }

    fn is_passing(&self, _: &Error) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
