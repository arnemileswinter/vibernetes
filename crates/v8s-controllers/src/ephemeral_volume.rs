//! Ephemeral volumes: creates the PersistentVolumeClaim each generic ephemeral volume of a
//! pod asks for, owned by the pod so that it goes with it.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::ResourceScope;

use crate::framework::resource::{PERSISTENT_VOLUME_CLAIMS, PODS};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};
use crate::pod_claims::{PodVolumes, ephemeral_claim_name};

fn has_ephemeral_volumes(pod: &Object) -> bool {
    !pod.meta.is_deleting()
        && pod
            .decode::<PodVolumes>()
            .is_ok_and(|pod| pod.spec.volumes.iter().any(|v| v.ephemeral.is_some()))
}

pub struct EphemeralVolumeController {
    client: Arc<dyn Client>,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
    recorder: EventRecorder,
    queue: WorkQueue<ObjectKey>,
}

impl EphemeralVolumeController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("ephemeral-volume-controller"),
            pods: ctx.informers.informer(&PODS),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            recorder: ctx.recorder("ephemeral_volume"),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && has_ephemeral_volumes(new)
            {
                controller.queue.add(key.clone());
            }
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.claims.on_change(move |change| {
            // A claim deleted by hand is created again.
            if let Some(controller) = weak.upgrade()
                && let Change::Deleted { old, .. } = change
                && let Some(owner) = old.meta.controller()
                && &*owner.kind == "Pod"
            {
                let pod = ObjectKey::new(&old.meta.namespace, &owner.name);
                controller.queue.add(pod);
            }
        });
        controller
    }

    async fn sync_pod(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(pod) = self.pods.get_key(key) else {
            return Ok(());
        };
        if pod.meta.is_deleting() {
            return Ok(());
        }
        let spec: Value = pod.decode()?;
        for volume in spec["spec"]["volumes"].as_array().into_iter().flatten() {
            let Some(template) = volume["ephemeral"].get("volumeClaimTemplate") else {
                continue;
            };
            let name = volume["name"].as_str().unwrap_or_default();
            if let Err(error) = self.ensure_claim(&pod, name, template).await {
                let regarding = Owner {
                    resource: &PODS,
                    api_version: "v1",
                    kind: "Pod",
                    meta: &pod.meta,
                };
                let message = format!("ephemeral volume {name}: {error}");
                self.recorder
                    .event(&regarding, EventType::Warning, "FailedBinding", message);
                return Err(Error::Invalid(format!(
                    "pod {key}, ephemeral volume {name}: {error}"
                )));
            }
        }
        Ok(())
    }

    async fn ensure_claim(
        &self,
        pod: &Object,
        volume: &str,
        template: &Value,
    ) -> Result<(), Error> {
        let meta = &pod.meta;
        let name = ephemeral_claim_name(&meta.name, volume);
        if let Some(claim) = self.claims.get(&meta.namespace, &name) {
            if claim.meta.controller().is_some_and(|o| o.uid == meta.uid) {
                return Ok(());
            }
            return Err(Error::Invalid(format!(
                "PVC {}/{name} was not created for pod {}/{} (pod is not owner)",
                meta.namespace, meta.namespace, meta.name
            )));
        }
        let mut metadata = json!({
            "name": name,
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "Pod",
                "name": &*meta.name,
                "uid": &*meta.uid,
                "controller": true,
                "blockOwnerDeletion": true,
            }],
        });
        for field in ["annotations", "labels"] {
            if let Some(value) = template["metadata"].get(field).filter(|v| !v.is_null()) {
                metadata[field] = value.clone();
            }
        }
        let claim = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": metadata,
            "spec": template["spec"],
        });
        let scope = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS.clone(), &*meta.namespace);
        let body = Bytes::from(claim.to_string());
        match self
            .client
            .create(&scope, body, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) => Err(Error::Invalid(format!("create PVC {name}: {status}"))),
        }
    }
}

impl Reconciler for EphemeralVolumeController {
    fn name(&self) -> &'static str {
        "ephemeral-volume"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.pods]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_pod(key))
    }
}

#[cfg(test)]
mod tests;
