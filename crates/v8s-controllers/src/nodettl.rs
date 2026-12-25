//! Node TTL: annotates every node with how long its kubelet may use a cached Secret or
//! ConfigMap before it asks again, longer the more nodes the cluster has.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use serde_json::json;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Patch, WriteOptions};
use v8s_api::ident::ResourceRef;
use v8s_api::meta::annotations;

use crate::framework::resource::NODES;
use crate::framework::{Context, Error, Informer, Reconciler};

pub(crate) const TTL_ANNOTATION: &str = "node.alpha.kubernetes.io/ttl";

/// The sizes overlap, so that a cluster at a boundary does not go back and forth.
struct Step {
    size_min: usize,
    size_max: usize,
    ttl_seconds: i64,
}

const fn step(size_min: usize, size_max: usize, ttl_seconds: i64) -> Step {
    Step {
        size_min,
        size_max,
        ttl_seconds,
    }
}

const STEPS: [Step; 5] = [
    step(0, 100, 0),
    step(90, 500, 15),
    step(450, 1000, 30),
    step(900, 2000, 60),
    step(1800, usize::MAX, 300),
];

#[derive(Debug, Default)]
struct ClusterSize {
    nodes: usize,
    /// Index into [`STEPS`].
    step: usize,
}

impl ClusterSize {
    fn grow(&mut self) {
        self.nodes += 1;
        if self.nodes > STEPS[self.step].size_max {
            self.step += 1;
        }
    }

    fn shrink(&mut self) {
        self.nodes = self.nodes.saturating_sub(1);
        if self.nodes < STEPS[self.step].size_min {
            self.step -= 1;
        }
    }

    fn ttl_seconds(&self) -> i64 {
        STEPS[self.step].ttl_seconds
    }
}

pub struct NodeTtlController {
    client: Arc<dyn Client>,
    nodes: Arc<Informer>,
    size: Mutex<ClusterSize>,
    queue: WorkQueue<ObjectKey>,
}

impl NodeTtlController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("ttl-controller"),
            nodes: ctx.informers.informer(&NODES),
            size: Mutex::default(),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.nodes.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_node_change(change);
            }
        });
        controller
    }

    /// A node learns of a new TTL with its next update: nodes report often enough.
    fn on_node_change(&self, change: &Change<ObjectKey>) {
        let mut size = self.size.lock().unwrap_or_else(PoisonError::into_inner);
        match change {
            Change::Added { .. } => size.grow(),
            Change::Updated { .. } => {}
            Change::Deleted { .. } => {
                size.shrink();
                return;
            }
        }
        drop(size);
        self.queue.add(change.key().clone());
    }

    async fn sync_node(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(node) = self.nodes.get_key(key) else {
            return Ok(());
        };
        let wanted = self
            .size
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ttl_seconds();
        let current = annotations(&node.bytes)
            .map_err(|error| Error::Invalid(error.to_string()))?
            .get(TTL_ANNOTATION)
            .and_then(|ttl| ttl.parse::<i64>().ok());
        if current == Some(wanted) {
            return Ok(());
        }
        let patch = json!({"metadata": {"annotations": {TTL_ANNOTATION: wanted.to_string()}}});
        let target = ResourceRef::cluster(NODES.clone(), &*key.name);
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }
}

impl Reconciler for NodeTtlController {
    fn name(&self) -> &'static str {
        "node-ttl"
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
