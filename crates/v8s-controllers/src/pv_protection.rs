//! PV protection: keeps the `kubernetes.io/pv-protection` finalizer on every
//! PersistentVolume and holds a deleted one back while it is bound to a claim.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::PERSISTENT_VOLUMES;
use crate::framework::{Context, Error, Informer, Reconciler};

const FINALIZER: &str = "kubernetes.io/pv-protection";

fn has_finalizer(volume: &Object) -> bool {
    volume.meta.finalizers.iter().any(|f| &**f == FINALIZER)
}

fn needs_work(volume: &Object) -> bool {
    volume.meta.is_deleting() == has_finalizer(volume)
}

pub struct PvProtectionController {
    client: Arc<dyn Client>,
    volumes: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl PvProtectionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("pv-protection-controller"),
            volumes: ctx.informers.informer(&PERSISTENT_VOLUMES),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.volumes.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && needs_work(new)
            {
                controller.queue.add(key.clone());
            }
        });
        controller
    }

    async fn sync_volume(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(volume) = self.volumes.get_key(key) else {
            return Ok(());
        };
        if !needs_work(&volume) {
            return Ok(());
        }
        let mut body: Value = volume.decode()?;
        let mut finalizers: Vec<&str> = volume.meta.finalizers.iter().map(|f| &**f).collect();
        if volume.meta.is_deleting() {
            if body["status"]["phase"] == "Bound" {
                return Ok(());
            }
            finalizers.retain(|f| *f != FINALIZER);
        } else {
            finalizers.push(FINALIZER);
        }
        body["metadata"]["finalizers"] = json!(finalizers);
        let target = ResourceRef::cluster(PERSISTENT_VOLUMES.clone(), &*key.name);
        let body = Bytes::from(body.to_string());
        self.client
            .update(&target, body, &WriteOptions::default())
            .await?;
        Ok(())
    }
}

impl Reconciler for PvProtectionController {
    fn name(&self) -> &'static str {
        "pv-protection"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.volumes]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_volume(key))
    }
}

#[cfg(test)]
mod tests;
