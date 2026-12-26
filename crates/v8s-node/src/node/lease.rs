//! The lease of the node, whose renewals tell the control plane that the node is alive.

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};
use serde_json::{Map, Value, json};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
use v8s_api::client::{Client, Object, Result, answered_within};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

use super::{HEARTBEAT_ANSWER, UPDATE_PERIOD};
use crate::api::{self, LEASES, NODES};
use crate::{Clock, supervision};

const DURATION_SECONDS: i32 = 40;
const NAMESPACE: &str = "kube-node-lease";
/// The least time between the starts of two attempts at a renewal, from the third on. It
/// doubles with each.
const RETRY_MIN: Duration = Duration::from_millis(200);
const RETRY_MAX: Duration = Duration::from_secs(7);
/// An agent whose other work has not moved for this long is not vouched for any more: a
/// lease that it alone renews would keep pods on a node where nobody looks after them.
const STUCK_AFTER: Duration = Duration::from_secs(180);

pub(super) struct NodeLease {
    client: Arc<dyn Client>,
    clock: Clock,
    node: String,
    /// The lease as the last renewal left it, which spares the next one to read it.
    known: Option<Value>,
    period: Duration,
    /// When the other work of the agent last moved.
    moved: Option<watch::Receiver<Instant>>,
}

impl NodeLease {
    pub(super) fn new(client: Arc<dyn Client>, clock: Clock, node: &str) -> Self {
        Self {
            client,
            clock,
            node: node.to_owned(),
            known: None,
            period: UPDATE_PERIOD,
            moved: None,
        }
    }

    /// Renews the lease only while the agent keeps telling `moved` the time.
    pub(super) fn while_moving(mut self, moved: watch::Receiver<Instant>) -> Self {
        self.moved = Some(moved);
        self
    }

    #[cfg(test)]
    pub(super) fn set_period(&mut self, period: Duration) {
        self.period = period;
    }

    /// [`Self::keep`] on a thread of its own, until the returned future is dropped: a node
    /// whose agent is busy with its pods, or waits for a disk, is no node that is gone. The
    /// client must not need the runtime of the caller to be answered. Returns only when the
    /// thread could not go on.
    pub(super) async fn keep_apart(mut self) {
        let (kept, dropped) = oneshot::channel::<()>();
        let (runs, ended) = oneshot::channel::<()>();
        let spawned = std::thread::Builder::new()
            .name("node-lease".to_owned())
            .spawn(move || {
                // Dropped when the thread ends, however it ends.
                let _runs = runs;
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => runtime.block_on(async {
                        tokio::select! {
                            () = self.keep() => {}
                            _ = dropped => {}
                        }
                    }),
                    Err(error) => tracing::error!(%error, "no runtime for the node lease"),
                }
            });
        if let Err(error) = spawned {
            tracing::error!(%error, "no thread for the node lease");
            return;
        }
        let _ = ended.await;
        drop(kept);
    }

    /// Whether the agent has stopped moving.
    fn is_agent_stuck(&self) -> bool {
        let moved = self.moved.as_ref().map(|moved| *moved.borrow());
        moved.is_some_and(|at| at.elapsed() >= STUCK_AFTER)
    }

    /// Keeps the lease current until it is dropped.
    pub(super) async fn keep(&mut self) {
        let mut due = interval(self.period);
        due.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            due.tick().await;
            if self.is_agent_stuck() {
                tracing::error!("the node agent is stuck: its lease is not renewed");
                continue;
            }
            self.renew().await;
        }
    }

    /// Creates or renews the lease, trying until it is done.
    pub(super) async fn renew(&mut self) {
        let mut pause = Duration::ZERO;
        loop {
            let began = Instant::now();
            let attempt = answered_within(HEARTBEAT_ANSWER, self.try_renew());
            match supervision::contained("node lease", "", attempt).await {
                Some(Ok(())) => return,
                Some(Err(error)) if error.is_not_found() => {
                    tracing::debug!(%error, "node lease not renewed");
                }
                Some(Err(error)) => tracing::warn!(%error, "node lease renewal failed"),
                None => {}
            }
            if self.is_agent_stuck() {
                return;
            }
            // One that took its time has waited enough.
            sleep_until(began + pause).await;
            pause = (pause * 2).clamp(RETRY_MIN, RETRY_MAX);
        }
    }

    /// What others put on the lease stays. After a failure it is read again: the write may
    /// have been carried out although its answer never came.
    async fn try_renew(&mut self) -> Result<()> {
        let target = ResourceRef::namespaced(LEASES, NAMESPACE, self.node.as_str());
        let mut lease = match self.known.take() {
            Some(known) => known,
            None => match self.client.get(&target).await {
                Ok(existing) => decode(&existing)?,
                Err(status) if status.is_not_found() => {
                    self.known = Some(decode(&self.create().await?)?);
                    return Ok(());
                }
                Err(status) => return Err(status),
            },
        };
        if lease["metadata"]["ownerReferences"].is_null()
            && let Ok(owner) = self.owner().await
        {
            lease["metadata"]["ownerReferences"] = json!([owner]);
        }
        let ours: Map<String, Value> = serde_json::to_value(self.spec())
            .and_then(serde_json::from_value)
            .map_err(Status::internal_error)?;
        for (field, value) in ours {
            lease["spec"][field] = value;
        }
        let renewed = api::update(&*self.client, &target, &lease).await?;
        self.known = Some(decode(&renewed)?);
        Ok(())
    }

    async fn create(&self) -> Result<Object> {
        let lease = Lease {
            metadata: ObjectMeta {
                name: Some(self.node.clone()),
                namespace: Some(NAMESPACE.to_owned()),
                owner_references: Some(vec![self.owner().await?]),
                ..ObjectMeta::default()
            },
            spec: Some(self.spec()),
        };
        let scope = ResourceScope::namespaced(LEASES, NAMESPACE);
        api::create(&*self.client, &scope, &lease).await
    }

    fn spec(&self) -> LeaseSpec {
        LeaseSpec {
            holder_identity: Some(self.node.clone()),
            lease_duration_seconds: Some(DURATION_SECONDS),
            renew_time: Some(api::micro_time(self.clock.unix_nanos())),
            ..LeaseSpec::default()
        }
    }

    /// The Node object, with which the lease is to go.
    async fn owner(&self) -> Result<OwnerReference> {
        let node = ResourceRef::cluster(NODES, self.node.as_str());
        let node = self.client.get(&node).await?;
        Ok(OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Node".to_owned(),
            name: self.node.clone(),
            uid: node.meta.uid.to_string(),
            ..OwnerReference::default()
        })
    }
}

fn decode(lease: &Object) -> Result<Value> {
    lease.decode().map_err(Status::internal_error)
}
