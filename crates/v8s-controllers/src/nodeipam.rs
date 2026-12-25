//! Node IPAM: gives every node a pod subnet out of the cluster ranges, one per range.
//!
//! A subnet is assigned once, in `spec.podCIDRs`, and never changed. Subnets of deleted nodes
//! are free again; after a restart the subnets nodes already hold are taken before any new
//! one is handed out.

pub mod metrics;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use serde::Deserialize;
use serde_json::json;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, Patch, WriteOptions};
use v8s_api::ident::ResourceRef;
use v8s_api::status::Status;

use self::metrics::Running;
use crate::cidr::Cidr;
use crate::framework::resource::NODES;
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};

const NAME: &str = "nodeipam";
const COMPONENT: &str = "cidrAllocator";
/// The most subnets one cluster range is split into: 2^16, which bounds a [`CidrSet`]'s
/// bitmap to 8 KiB.
pub const MAX_SUBNET_BITS: u8 = 16;
const UPDATE_RETRIES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIpamConfig {
    /// The ranges pod subnets come from: at most one per IP family. A node gets a subnet of
    /// each, in this order.
    pub cluster_cidrs: Vec<Cidr>,
    /// Prefix length of a node's subnet in an IPv4 range.
    pub node_mask_size_ipv4: u8,
    /// Prefix length of a node's subnet in an IPv6 range.
    pub node_mask_size_ipv6: u8,
}

impl NodeIpamConfig {
    /// `/24` per node in IPv4 ranges, `/64` in IPv6 ranges.
    #[must_use]
    pub const fn new(cluster_cidrs: Vec<Cidr>) -> Self {
        Self {
            cluster_cidrs,
            node_mask_size_ipv4: 24,
            node_mask_size_ipv6: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IpamError {
    #[error("node subnets of /{node} do not fit the cluster range {cluster}")]
    SubnetLargerThanRange { cluster: Cidr, node: u8 },
    #[error(
        "node subnets of /{node} split the cluster range {cluster} into more than 2^16 subnets"
    )]
    TooManySubnets { cluster: Cidr, node: u8 },
    #[error("at most one cluster range per IP family")]
    DuplicateFamily,
    #[error("there are no remaining CIDRs left to allocate in the accepted range")]
    Exhausted,
    #[error("cidr {cidr} is out the range of cluster cidr {cluster}")]
    OutOfRange { cidr: Cidr, cluster: Cidr },
}

/// Which node subnets of one cluster range are taken: one bit per subnet.
#[derive(Debug)]
struct CidrSet {
    cluster: Cidr,
    node_prefix: u8,
    count: u32,
    used: Box<[u64]>,
    allocated: u32,
    next_candidate: u32,
}

impl CidrSet {
    fn new(cluster: Cidr, node_prefix: u8) -> Result<Self, IpamError> {
        let count = cluster.subnet_count(node_prefix);
        if count == 0 {
            return Err(IpamError::SubnetLargerThanRange {
                cluster,
                node: node_prefix,
            });
        }
        if node_prefix - cluster.prefix() > MAX_SUBNET_BITS {
            return Err(IpamError::TooManySubnets {
                cluster,
                node: node_prefix,
            });
        }
        Ok(Self {
            cluster,
            node_prefix,
            count,
            used: vec![0; (count as usize).div_ceil(64)].into(),
            allocated: 0,
            next_candidate: 0,
        })
    }

    fn is_used(&self, index: u32) -> bool {
        self.used[(index / 64) as usize] & (1 << (index % 64)) != 0
    }

    fn set(&mut self, index: u32, used: bool) {
        if self.is_used(index) == used {
            return;
        }
        self.used[(index / 64) as usize] ^= 1 << (index % 64);
        if used {
            self.allocated += 1;
        } else {
            self.allocated -= 1;
        }
    }

    /// The next free subnet after the one handed out last, so that a subnet just released
    /// is not reused at once.
    fn allocate_next(&mut self) -> Result<Cidr, IpamError> {
        if self.allocated == self.count {
            return Err(IpamError::Exhausted);
        }
        let mut candidate = self.next_candidate;
        while self.is_used(candidate) {
            candidate = (candidate + 1) % self.count;
        }
        self.next_candidate = (candidate + 1) % self.count;
        self.set(candidate, true);
        self.cluster
            .subnet(candidate, self.node_prefix)
            .ok_or(IpamError::Exhausted)
    }

    fn mark(&mut self, cidr: &Cidr, used: bool) -> Result<(), IpamError> {
        let subnets = self.cluster.overlapping_subnets(cidr, self.node_prefix);
        if subnets.is_empty() {
            return Err(IpamError::OutOfRange {
                cidr: *cidr,
                cluster: self.cluster,
            });
        }
        for index in subnets {
            self.set(index, used);
        }
        Ok(())
    }

    /// Takes every node subnet that `cidr` overlaps.
    fn occupy(&mut self, cidr: &Cidr) -> Result<(), IpamError> {
        self.mark(cidr, true)
    }

    fn release(&mut self, cidr: &Cidr) -> Result<(), IpamError> {
        self.mark(cidr, false)
    }
}

#[derive(Debug)]
struct Allocator {
    sets: Vec<CidrSet>,
    /// Whether the subnets of the nodes that existed at start have been taken.
    primed: bool,
}

impl Allocator {
    fn new(config: &NodeIpamConfig) -> Result<Self, IpamError> {
        let mut sets = Vec::with_capacity(config.cluster_cidrs.len());
        for (index, cluster) in config.cluster_cidrs.iter().enumerate() {
            if config.cluster_cidrs[..index]
                .iter()
                .any(|other| other.is_ipv6() == cluster.is_ipv6())
            {
                return Err(IpamError::DuplicateFamily);
            }
            let node_prefix = if cluster.is_ipv6() {
                config.node_mask_size_ipv6
            } else {
                config.node_mask_size_ipv4
            };
            sets.push(CidrSet::new(*cluster, node_prefix)?);
        }
        Ok(Self {
            sets,
            primed: false,
        })
    }

    fn each(
        &mut self,
        node: &str,
        cidrs: &[String],
        mark: fn(&mut CidrSet, &Cidr) -> Result<(), IpamError>,
    ) -> Result<(), Error> {
        for (index, text) in cidrs.iter().enumerate() {
            let cidr: Cidr = text.parse().map_err(|_| {
                Error::Invalid(format!("failed to parse CIDR {text} on node {node}"))
            })?;
            let Some(set) = self.sets.get_mut(index) else {
                return Err(Error::Invalid(format!(
                    "node {node} has an allocated cidr {text} at index {index} that does not \
                     exist in cluster cidrs configuration"
                )));
            };
            mark(set, &cidr).map_err(|error| Error::Invalid(format!("node {node}: {error}")))?;
        }
        Ok(())
    }

    fn occupy(&mut self, node: &str, cidrs: &[String]) -> Result<(), Error> {
        self.each(node, cidrs, CidrSet::occupy)
    }

    fn release(&mut self, node: &str, cidrs: &[String]) -> Result<(), Error> {
        self.each(node, cidrs, CidrSet::release)
    }

    /// One subnet of every range, or none at all.
    fn allocate(&mut self) -> Result<Vec<Cidr>, IpamError> {
        let mut allocated = Vec::with_capacity(self.sets.len());
        for index in 0..self.sets.len() {
            match self.sets[index].allocate_next() {
                Ok(cidr) => allocated.push(cidr),
                Err(error) => {
                    self.give_back(&allocated);
                    return Err(error);
                }
            }
        }
        Ok(allocated)
    }

    fn give_back(&mut self, cidrs: &[Cidr]) {
        for (set, cidr) in self.sets.iter_mut().zip(cidrs) {
            // A subnet this allocator handed out lies in its range.
            let _ = set.release(cidr);
        }
    }
}

/// The pod subnets a node holds.
fn pod_cidrs(node: &Object) -> Result<Vec<String>, serde_json::Error> {
    #[derive(Deserialize)]
    struct Node {
        #[serde(default)]
        spec: Option<Spec>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Spec {
        #[serde(default, rename = "podCIDR")]
        pod_cidr: Option<String>,
        #[serde(default, rename = "podCIDRs")]
        pod_cidrs: Option<Vec<String>>,
    }
    let spec = node.decode::<Node>()?.spec;
    Ok(match spec {
        Some(Spec {
            pod_cidrs: Some(cidrs),
            ..
        }) if !cidrs.is_empty() => cidrs,
        Some(Spec {
            pod_cidr: Some(cidr),
            ..
        }) if !cidr.is_empty() => vec![cidr],
        _ => Vec::new(),
    })
}

pub struct NodeIpamController {
    client: Arc<dyn Client>,
    nodes: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    recorder: EventRecorder,
    allocator: Mutex<Allocator>,
    /// None without ranges to assign from.
    _running: Option<Running>,
}

impl NodeIpamController {
    /// # Errors
    /// When the node subnet size does not fit a cluster range.
    pub fn new(ctx: &Context, config: &NodeIpamConfig) -> Result<Arc<Self>, IpamError> {
        let controller = Arc::new(Self {
            client: ctx.client_for("node-controller"),
            nodes: ctx.informers.informer(&NODES),
            queue: WorkQueue::default(),
            recorder: ctx.recorder(COMPONENT),
            allocator: Mutex::new(Allocator::new(config)?),
            _running: (!config.cluster_cidrs.is_empty()).then(|| Running::start(NAME)),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.nodes.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_node_change(change);
            }
        });
        Ok(controller)
    }

    fn allocator(&self) -> MutexGuard<'_, Allocator> {
        self.allocator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn on_node_change(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, .. } | Change::Updated { key, .. } => self.queue.add(key.clone()),
            Change::Deleted { key, old } => {
                let released = pod_cidrs(old)
                    .map_err(Error::from)
                    .and_then(|cidrs| self.allocator().release(&key.name, &cidrs));
                if let Err(error) = released {
                    tracing::warn!(node = &*key.name, %error, "pod CIDRs of deleted node not released");
                }
            }
        }
    }

    fn record(&self, node: &Object, status: &str) {
        let regarding = Owner {
            resource: &NODES,
            api_version: "v1",
            kind: "Node",
            meta: &node.meta,
        };
        let message = format!("Node {} status is now: {status}", node.meta.name);
        self.recorder
            .event(&regarding, EventType::Normal, status, message);
    }

    /// Takes the subnets of every node in the cache, once. Nodes whose subnets cannot be
    /// taken report that at their own sync.
    fn prime(&self) {
        let mut allocator = self.allocator();
        if allocator.primed {
            return;
        }
        allocator.primed = true;
        for node in self.nodes.list() {
            if let Ok(cidrs) = pod_cidrs(&node)
                && let Err(error) = allocator.occupy(&node.meta.name, &cidrs)
            {
                tracing::warn!(node = %node.meta.name, %error, "the pod subnets of a node are not in the cluster's ranges; they are not reserved");
            }
        }
    }

    async fn sync_node(&self, key: &ObjectKey) -> Result<(), Error> {
        self.prime();
        let Some(node) = self.nodes.get_key(key).filter(|n| !n.meta.is_deleting()) else {
            return Ok(());
        };
        let held = pod_cidrs(&node)?;
        if !held.is_empty() {
            return self.allocator().occupy(&key.name, &held);
        }
        let allocated = match self.allocator().allocate() {
            Ok(allocated) => allocated,
            Err(error) => {
                self.record(&node, "CIDRNotAvailable");
                return Err(Error::Invalid(format!(
                    "failed to allocate cidr for node {}: {error}",
                    key.name
                )));
            }
        };
        if allocated.is_empty() {
            return Ok(());
        }
        let assigned = self.assign(&node, &allocated).await;
        if let Err(Error::Api(status)) = &assigned {
            self.record(&node, "CIDRAssignmentFailed");
            // After a timeout the write may still have happened.
            if !status.is_server_timeout() {
                self.allocator().give_back(&allocated);
            }
        }
        assigned
    }

    /// Writes the subnets to the node unless it has got some in the meantime, which the
    /// cache may not show yet. After an API error the caller gives the subnets back.
    async fn assign(&self, node: &Object, allocated: &[Cidr]) -> Result<(), Error> {
        let target = ResourceRef::cluster(NODES.clone(), &*node.meta.name);
        let cidrs: Vec<String> = allocated.iter().map(ToString::to_string).collect();
        match self.client.get(&target).await {
            Ok(latest) => {
                let held = pod_cidrs(&latest)?;
                if held == cidrs {
                    return Ok(());
                }
                if !held.is_empty() || latest.meta.uid != node.meta.uid {
                    let mut allocator = self.allocator();
                    allocator.give_back(allocated);
                    return allocator.occupy(&node.meta.name, &held);
                }
            }
            Err(status) if status.is_not_found() => {
                self.allocator().give_back(allocated);
                return Ok(());
            }
            Err(status) => return Err(status.into()),
        }
        let patch = json!({
            "metadata": {"uid": &*node.meta.uid},
            "spec": {"podCIDR": cidrs[0], "podCIDRs": cidrs},
        })
        .to_string();
        let mut last = Status::internal_error("node not patched");
        for _ in 0..UPDATE_RETRIES {
            let patch = Patch::merge(patch.clone());
            match self
                .client
                .patch(&target, patch, &WriteOptions::default())
                .await
            {
                Ok(_) => return Ok(()),
                Err(status) => last = status,
            }
        }
        Err(last.into())
    }
}

impl Reconciler for NodeIpamController {
    fn name(&self) -> &'static str {
        NAME
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.nodes]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_node(key))
    }
}

#[cfg(test)]
mod tests;
