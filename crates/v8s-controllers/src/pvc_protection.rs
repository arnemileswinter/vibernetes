//! PVC protection: keeps the `kubernetes.io/pvc-protection` finalizer on every
//! PersistentVolumeClaim, holds a deleted claim back while a pod uses it, and records in the
//! `Unused` condition of a bound claim whether any pod references it.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, ListOptions, Object, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};

use crate::framework::resource::{PERSISTENT_VOLUME_CLAIMS, PODS};
use crate::framework::{Clock, Context, Error, Informer, Reconciler};
use crate::pod_claims::PodVolumes;

const FINALIZER: &str = "kubernetes.io/pvc-protection";
const UNUSED: &str = "Unused";

fn has_finalizer(claim: &Object) -> bool {
    claim.meta.finalizers.iter().any(|f| &**f == FINALIZER)
}

fn unused_condition(claim: &Value) -> Option<&Value> {
    claim["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|condition| condition["type"] == UNUSED)
}

fn needs_work(claim: &Object) -> bool {
    claim.meta.is_deleting() == has_finalizer(claim)
        || claim
            .decode::<Value>()
            .is_ok_and(|claim| unused_condition(&claim).is_none())
}

#[derive(Clone, Copy)]
enum Usage {
    /// A pod on a node may still have the volume mounted.
    BlocksDeletion,
    /// A pod that has not finished refers to the claim.
    Referenced,
}

fn pod_uses(object: &Object, claim: &Object, usage: Usage) -> bool {
    let Ok(pod) = object.decode::<PodVolumes>() else {
        return false;
    };
    let deleting = object.meta.is_deleting();
    match usage {
        Usage::BlocksDeletion if pod.spec.node_name.is_empty() => return false,
        Usage::Referenced if pod.is_terminated(deleting) => return false,
        _ => {}
    }
    let shut_down = deleting && object.meta.deletion_grace_period_seconds == Some(0);
    pod.claims(&object.meta.name).any(|(_, name, ephemeral)| {
        name == *claim.meta.name
            && (!ephemeral
                || (claim
                    .meta
                    .controller()
                    .is_some_and(|o| o.uid == object.meta.uid)
                    && !(shut_down && matches!(usage, Usage::BlocksDeletion))))
    })
}

pub struct PvcProtectionController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    claims: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl PvcProtectionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("pvc-protection-controller"),
            clock: ctx.clock.clone(),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.claims.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && needs_work(new)
            {
                controller.queue.add(key.clone());
            }
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            let (old, new) = match change {
                Change::Added { new, .. } => (None, new),
                Change::Updated { old, new, .. } => {
                    ((old.meta.uid != new.meta.uid).then_some(old), new)
                }
                Change::Deleted { old, .. } => (None, old),
            };
            for object in old.into_iter().chain([new]) {
                controller.enqueue_claims_of(object);
            }
        });
        controller
    }

    fn enqueue_claims_of(&self, object: &Object) {
        let Ok(pod) = object.decode::<PodVolumes>() else {
            return;
        };
        for (_, claim, _) in pod.claims(&object.meta.name) {
            self.queue
                .add(ObjectKey::new(&object.meta.namespace, &claim));
        }
    }

    /// Asks the cache, and the API before believing that no pod uses the claim: the cache
    /// may not have seen a pod yet.
    async fn is_used(&self, claim: &Object, usage: Usage) -> Result<bool, Error> {
        let namespace = &*claim.meta.namespace;
        let cached = self.pods.in_namespace(namespace);
        if cached.iter().any(|pod| pod_uses(pod, claim, usage)) {
            return Ok(true);
        }
        let scope = ResourceScope::namespaced(PODS.clone(), namespace);
        let live = self.client.list(&scope, &ListOptions::default()).await?;
        Ok(live.items.iter().any(|pod| pod_uses(pod, claim, usage)))
    }

    async fn update(&self, claim: &Object, body: &Value, status: bool) -> Result<(), Error> {
        let meta = &claim.meta;
        let mut target = ResourceRef::namespaced(
            PERSISTENT_VOLUME_CLAIMS.clone(),
            &*meta.namespace,
            &*meta.name,
        );
        if status {
            target = target.subresource("status");
        }
        let body = Bytes::from(body.to_string());
        self.client
            .update(&target, body, &WriteOptions::default())
            .await?;
        Ok(())
    }

    async fn sync_claim(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(claim) = self.claims.get_key(key) else {
            return Ok(());
        };
        let mut body: Value = claim.decode()?;
        let deleting = claim.meta.is_deleting();

        if !deleting && body["status"]["phase"] == "Bound" {
            let used = self.is_used(&claim, Usage::Referenced).await?;
            let current = unused_condition(&body).map(|c| c["status"] == "True");
            if current != Some(!used) {
                let (status, reason, message) = if used {
                    (
                        "False",
                        "PodUsingPVC",
                        "A pod is currently referencing this PVC",
                    )
                } else {
                    (
                        "True",
                        "NoPodsUsingPVC",
                        "No pods are currently referencing this PVC",
                    )
                };
                let condition = json!({
                    "type": UNUSED,
                    "status": status,
                    "lastTransitionTime": Time(self.clock.now()),
                    "reason": reason,
                    "message": message,
                });
                let conditions = &mut body["status"]["conditions"];
                match conditions
                    .as_array_mut()
                    .and_then(|all| all.iter_mut().find(|c| c["type"] == UNUSED))
                {
                    Some(existing) => *existing = condition,
                    None => match conditions.as_array_mut() {
                        Some(all) => all.push(condition),
                        None => *conditions = json!([condition]),
                    },
                }
                // The finalizer follows on the update this causes.
                return self.update(&claim, &body, true).await;
            }
        }

        if deleting == has_finalizer(&claim) {
            let mut finalizers: Vec<&str> = claim.meta.finalizers.iter().map(|f| &**f).collect();
            if deleting {
                if self.is_used(&claim, Usage::BlocksDeletion).await? {
                    return Ok(());
                }
                finalizers.retain(|f| *f != FINALIZER);
            } else {
                finalizers.push(FINALIZER);
            }
            body["metadata"]["finalizers"] = json!(finalizers);
            self.update(&claim, &body, false).await?;
        }
        Ok(())
    }
}

impl Reconciler for PvcProtectionController {
    fn name(&self) -> &'static str {
        "pvc-protection"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.claims]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_claim(key))
    }
}

#[cfg(test)]
mod tests;
