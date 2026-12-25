//! VolumeAttributesClass protection: keeps the `kubernetes.io/vac-protection` finalizer on
//! every VolumeAttributesClass and holds a deleted one back while a PersistentVolume or a
//! PersistentVolumeClaim names it.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::{
    PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES, VOLUME_ATTRIBUTES_CLASSES,
};
use crate::framework::{Context, Error, Informer, Reconciler};

const FINALIZER: &str = "kubernetes.io/vac-protection";

/// Where a volume or a claim names a class.
const REFERENCES: [&str; 3] = [
    "/spec/volumeAttributesClassName",
    "/status/currentVolumeAttributesClassName",
    "/status/modifyVolumeStatus/targetVolumeAttributesClassName",
];

fn has_finalizer(class: &Object) -> bool {
    class.meta.finalizers.iter().any(|f| &**f == FINALIZER)
}

fn needs_work(class: &Object) -> bool {
    class.meta.is_deleting() == has_finalizer(class)
}

/// The classes a volume or a claim names.
fn classes_of(object: &Object) -> Vec<String> {
    let Ok(body) = object.decode::<Value>() else {
        return Vec::new();
    };
    REFERENCES
        .iter()
        .filter_map(|pointer| body.pointer(pointer)?.as_str())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

pub struct VacProtectionController {
    client: Arc<dyn Client>,
    classes: Arc<Informer>,
    volumes: Arc<Informer>,
    claims: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl VacProtectionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("volumeattributesclass-protection-controller"),
            classes: ctx.informers.informer(&VOLUME_ATTRIBUTES_CLASSES),
            volumes: ctx.informers.informer(&PERSISTENT_VOLUMES),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.classes.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && needs_work(new)
            {
                controller.queue.add(key.clone());
            }
        });
        for users in [&controller.volumes, &controller.claims] {
            let weak: Weak<Self> = Arc::downgrade(&controller);
            users.on_change(move |change| {
                let Some(controller) = weak.upgrade() else {
                    return;
                };
                // A class is freed when a user stops naming it or goes away.
                let (old, new) = match change {
                    Change::Updated { old, new, .. } => (old, Some(new)),
                    Change::Deleted { old, .. } => (old, None),
                    Change::Added { .. } => return,
                };
                let kept = new.map(classes_of).unwrap_or_default();
                for class in classes_of(old) {
                    if !kept.contains(&class) {
                        controller.queue.add(ObjectKey::new("", &class));
                    }
                }
            });
        }
        controller
    }

    fn is_used(&self, class: &str) -> bool {
        let (volumes, claims) = (self.volumes.list(), self.claims.list());
        volumes
            .iter()
            .chain(&claims)
            .any(|user| classes_of(user).iter().any(|name| name == class))
    }

    async fn sync_class(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(class) = self.classes.get_key(key) else {
            return Ok(());
        };
        if !needs_work(&class) {
            return Ok(());
        }
        let mut body: Value = class.decode()?;
        let mut finalizers: Vec<&str> = class.meta.finalizers.iter().map(|f| &**f).collect();
        if class.meta.is_deleting() {
            if self.is_used(&key.name) {
                return Ok(());
            }
            finalizers.retain(|f| *f != FINALIZER);
        } else {
            finalizers.push(FINALIZER);
        }
        body["metadata"]["finalizers"] = json!(finalizers);
        let target = ResourceRef::cluster(VOLUME_ATTRIBUTES_CLASSES.clone(), &*key.name);
        let body = Bytes::from(body.to_string());
        self.client
            .update(&target, body, &WriteOptions::default())
            .await?;
        Ok(())
    }
}

impl Reconciler for VacProtectionController {
    fn name(&self) -> &'static str {
        "vac-protection"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.classes]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_class(key))
    }
}

#[cfg(test)]
mod tests;
