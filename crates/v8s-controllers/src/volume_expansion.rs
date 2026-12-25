//! Volume expansion: notices a bound PersistentVolumeClaim that asks for more than it has
//! and says who will act on it. No volume plugin lives in this process, so resizing is the
//! work of the external resizer and, for the file system, of the node agent.

use std::sync::{Arc, Weak};

use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::{PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};
use crate::pv_binder::{Claim, PRE_RESIZE_CAPACITY, Volume};

fn is_bound(claim: &Object) -> Option<Claim> {
    Claim::decode(claim.clone())
        .ok()
        .filter(|claim| claim.status.phase == "Bound")
}

pub struct VolumeExpansionController {
    client: Arc<dyn Client>,
    claims: Arc<Informer>,
    recorder: EventRecorder,
    queue: WorkQueue<ObjectKey>,
}

impl VolumeExpansionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("expand-controller"),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            recorder: ctx.recorder("volume_expand"),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.claims.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            let grew = match change {
                Change::Added { new, .. } => is_bound(new).is_some(),
                Change::Updated { old, new, .. } => {
                    match (Claim::decode(old.clone()), is_bound(new)) {
                        (Ok(old), Some(new)) => {
                            new.request() > old.request() || new.capacity() > old.capacity()
                        }
                        _ => false,
                    }
                }
                Change::Deleted { .. } => false,
            };
            if grew {
                controller.queue.add(change.key().clone());
            }
        });
        controller
    }

    async fn sync_claim(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(claim) = self.claims.get_key(key) else {
            return Ok(());
        };
        let claim = Claim::decode(claim)?;
        let name = &claim.spec.volume_name;
        let target = ResourceRef::cluster(PERSISTENT_VOLUMES.clone(), name.as_str());
        let volume = match self.client.get(&target).await {
            Ok(volume) => Volume::decode(volume)?,
            Err(status) => {
                return Err(Error::Invalid(format!(
                    "failed to get PV \"{name}\": {status}"
                )));
            }
        };
        let meta = &claim.object.meta;
        let bound = volume.spec.claim_ref.as_ref().is_some_and(|reference| {
            reference.namespace == *meta.namespace && reference.uid == *meta.uid
        });
        if !bound {
            return Err(Error::Invalid(format!(
                "persistent Volume is not bound to PVC being updated : {key}"
            )));
        }
        if claim.request() <= claim.capacity() && !volume.has_annotation(PRE_RESIZE_CAPACITY) {
            return Ok(());
        }
        let regarding = Owner {
            resource: &PERSISTENT_VOLUME_CLAIMS,
            api_version: "v1",
            kind: "PersistentVolumeClaim",
            meta,
        };
        self.recorder.event(
            &regarding,
            EventType::Normal,
            "ExternalExpanding",
            "waiting for an external controller to expand this PVC",
        );
        Ok(())
    }
}

impl Reconciler for VolumeExpansionController {
    fn name(&self) -> &'static str {
        "volume-expansion"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        // It writes nothing but an event about a claim that grew.
        Vec::new()
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_claim(key))
    }
}

#[cfg(test)]
mod tests;
