//! Persistent volume binder: binds PersistentVolumeClaims to PersistentVolumes, hands claims
//! without a volume to their external provisioner, and releases and reclaims volumes whose
//! claim is gone.
//!
//! The binding is written in four steps, volume first, and every step is repeated by the
//! next sync when one fails: `pv.spec.claimRef`, `pv.status.phase`, `pvc.spec.volumeName`
//! with the `bind-completed` annotation, `pvc.status`. The claim's `volumeName` is the
//! authoritative half.
//!
//! No volume plugin lives in this process: volumes are provisioned and deleted by external
//! provisioners, and nothing recycles.

pub mod metrics;
mod model;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use self::metrics::Operations;
use self::model::{
    BETA_STORAGE_PROVISIONER, MIGRATED_TO, PROVISIONED_BY, STORAGE_PROVISIONER, find_best_match,
    volume_mismatch, volume_mode_mismatch,
};
pub(crate) use self::model::{
    BIND_COMPLETED, BOUND_BY_CONTROLLER, Claim, PRE_RESIZE_CAPACITY, SELECTED_NODE, Volume,
};
use crate::framework::resource::{
    PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES, PODS, STORAGE_CLASSES,
};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};
use crate::pod_claims::pods_using_claim;

/// How often a claim without a volume looks for one again.
const RESYNC: Duration = Duration::from_secs(15);

const DEFAULT_CLASS: &str = "storageclass.kubernetes.io/is-default-class";
const BETA_DEFAULT_CLASS: &str = "storageclass.beta.kubernetes.io/is-default-class";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageClass {
    #[serde(default)]
    provisioner: String,
    #[serde(default)]
    volume_binding_mode: Option<String>,
}

fn revision(object: &Object) -> u64 {
    object.meta.resource_version.parse().unwrap_or_default()
}

/// What this controller wrote and the informers may not show yet. An entry leaves when its
/// informer has caught up with it or lost the object, so there are never more entries than
/// claims and volumes.
#[derive(Default)]
struct Written(Mutex<BTreeMap<ObjectKey, Object>>);

impl Written {
    fn insert(&self, object: Object) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ObjectKey::of(&object), object);
    }

    /// The newer of what the informer holds and what was written.
    fn latest(&self, key: &ObjectKey, cached: Option<Object>) -> Option<Object> {
        let mut written = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match (cached, written.get(key)) {
            (Some(cached), Some(own))
                if own.meta.uid == cached.meta.uid && revision(own) > revision(&cached) =>
            {
                Some(own.clone())
            }
            (cached, Some(_)) => {
                written.remove(key);
                cached
            }
            (cached, None) => cached,
        }
    }
}

fn target(resource: &GroupVersionResource, object: &Object) -> ResourceRef {
    if object.meta.namespace.is_empty() {
        ResourceRef::cluster(resource.clone(), &*object.meta.name)
    } else {
        ResourceRef::namespaced(
            resource.clone(),
            &*object.meta.namespace,
            &*object.meta.name,
        )
    }
}

fn set_annotation(body: &mut Value, key: &str, value: &str) {
    body["metadata"]["annotations"][key] = value.into();
}

fn remove_annotation(body: &mut Value, key: &str) {
    if let Some(metadata) = body["metadata"].as_object_mut() {
        let empty = metadata
            .get_mut("annotations")
            .and_then(Value::as_object_mut)
            .is_some_and(|annotations| {
                annotations.remove(key);
                annotations.is_empty()
            });
        if empty {
            metadata.remove("annotations");
        }
    }
}

pub struct PvBinder {
    client: Arc<dyn Client>,
    claims: Arc<Informer>,
    volumes: Arc<Informer>,
    classes: Arc<Informer>,
    pods: Arc<Informer>,
    recorder: EventRecorder,
    /// Claims under their namespace and name, volumes under their name alone.
    queue: WorkQueue<ObjectKey>,
    written: Written,
    operations: Operations,
}

impl PvBinder {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("persistent-volume-binder"),
            claims: ctx.informers.informer(&PERSISTENT_VOLUME_CLAIMS),
            volumes: ctx.informers.informer(&PERSISTENT_VOLUMES),
            classes: ctx.informers.informer(&STORAGE_CLASSES),
            pods: ctx.informers.informer(&PODS),
            recorder: ctx.recorder("persistentvolume-controller"),
            queue: WorkQueue::default(),
            written: Written::default(),
            operations: Operations::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.claims.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            match change {
                Change::Added { key, .. } | Change::Updated { key, .. } => {
                    controller.queue.add(key.clone());
                }
                Change::Deleted { key, old } => {
                    controller.operations.abandoned(key);
                    if let Ok(claim) = Claim::decode(old.clone())
                        && !claim.spec.volume_name.is_empty()
                    {
                        let volume = ObjectKey::new("", &claim.spec.volume_name);
                        controller.queue.add(volume);
                    }
                }
            }
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.volumes.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            match change {
                Change::Added { key, .. } | Change::Updated { key, .. } => {
                    controller.queue.add(key.clone());
                }
                Change::Deleted { key, old } => {
                    controller.operations.completed(key);
                    if let Ok(volume) = Volume::decode(old.clone())
                        && let Some(claim) = &volume.spec.claim_ref
                    {
                        let claim = ObjectKey::new(&claim.namespace, &claim.name);
                        controller.queue.add(claim);
                    }
                }
            }
        });
        controller
    }

    fn claim(&self, key: &ObjectKey) -> Result<Option<Claim>, Error> {
        self.written
            .latest(key, self.claims.get_key(key))
            .map(Claim::decode)
            .transpose()
    }

    fn volume(&self, name: &str) -> Result<Option<Volume>, Error> {
        let key = ObjectKey::new("", name);
        self.written
            .latest(&key, self.volumes.get_key(&key))
            .map(Volume::decode)
            .transpose()
    }

    fn all_volumes(&self) -> Result<Vec<Volume>, Error> {
        self.volumes
            .list()
            .into_iter()
            .filter_map(|cached| {
                let key = ObjectKey::of(&cached);
                self.written.latest(&key, Some(cached))
            })
            .map(Volume::decode)
            .collect()
    }

    async fn live_claim(&self, namespace: &str, name: &str) -> Result<Option<Claim>, Error> {
        let target = ResourceRef::namespaced(PERSISTENT_VOLUME_CLAIMS.clone(), namespace, name);
        match self.client.get(&target).await {
            Ok(object) => Claim::decode(object).map(Some),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    async fn write(
        &self,
        resource: &GroupVersionResource,
        object: &Object,
        status: bool,
        change: impl FnOnce(&mut Value),
    ) -> Result<Object, Error> {
        let mut body: Value = object.decode()?;
        change(&mut body);
        let mut target = target(resource, object);
        if status {
            target = target.subresource("status");
        }
        let body = Bytes::from(body.to_string());
        let new = self
            .client
            .update(&target, body, &WriteOptions::default())
            .await?;
        self.written.insert(new.clone());
        Ok(new)
    }

    fn claim_event(&self, claim: &Claim, event_type: EventType, reason: &str, message: &str) {
        let regarding = Owner {
            resource: &PERSISTENT_VOLUME_CLAIMS,
            api_version: "v1",
            kind: "PersistentVolumeClaim",
            meta: &claim.object.meta,
        };
        self.recorder.event(&regarding, event_type, reason, message);
    }

    fn volume_event(&self, volume: &Volume, event_type: EventType, reason: &str, message: &str) {
        let regarding = Owner {
            resource: &PERSISTENT_VOLUMES,
            api_version: "v1",
            kind: "PersistentVolume",
            meta: &volume.object.meta,
        };
        self.recorder.event(&regarding, event_type, reason, message);
    }

    fn class(&self, name: &str) -> Result<Option<StorageClass>, Error> {
        match self.classes.get("", name) {
            Some(class) => Ok(Some(class.decode()?)),
            None => Ok(None),
        }
    }

    fn is_delay_binding(&self, claim: &Claim) -> Result<bool, Error> {
        let class = claim.class();
        if class.is_empty() {
            return Ok(false);
        }
        Ok(self
            .class(class)?
            .is_some_and(|c| c.volume_binding_mode.as_deref() == Some("WaitForFirstConsumer")))
    }

    /// The newest default class; of several created at the same time the first by name.
    fn default_class(&self) -> Option<Object> {
        self.classes
            .list()
            .into_iter()
            .filter(|class| {
                v8s_api::meta::annotations(&class.bytes).is_ok_and(|annotations| {
                    annotations.get(DEFAULT_CLASS) == Some("true")
                        || annotations.get(BETA_DEFAULT_CLASS) == Some("true")
                })
            })
            .min_by(|a, b| {
                b.meta
                    .creation_timestamp
                    .cmp(&a.meta.creation_timestamp)
                    .then_with(|| a.meta.name.cmp(&b.meta.name))
            })
    }

    async fn sync_claim(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(claim) = self.claim(key)? else {
            self.operations.abandoned(key);
            return Ok(());
        };
        if claim.has_annotation(BIND_COMPLETED) {
            self.sync_bound_claim(claim).await
        } else {
            let result = self.sync_unbound_claim(claim).await;
            self.queue.add_after(key.clone(), RESYNC);
            result
        }
    }

    async fn sync_unbound_claim(&self, claim: Claim) -> Result<(), Error> {
        if claim.spec.volume_name.is_empty() {
            let delay_binding = self.is_delay_binding(&claim)?;
            let volumes = self.all_volumes()?;
            let found = find_best_match(&claim, &volumes, delay_binding).map_err(|error| {
                Error::Invalid(format!(
                    "error finding PV for claim \"{}\": {error}",
                    claim.key()
                ))
            })?;
            if let Some(volume) = found {
                let key = ObjectKey::of(&claim.object);
                let bound = self.bind(volume, claim).await;
                match bound {
                    Ok(()) => self.operations.completed(&key),
                    Err(_) => self.operations.failed(&key),
                }
                return bound;
            }
            if self.assign_default_class(&claim).await? {
                return Ok(());
            }
            if delay_binding && !claim.has_annotation(SELECTED_NODE) {
                self.wait_for_consumer_event(&claim);
            } else if !claim.class().is_empty() {
                return self.provision(&claim).await;
            } else {
                self.claim_event(
                    &claim,
                    EventType::Normal,
                    "FailedBinding",
                    "no persistent volumes available for this claim and no storage class is set",
                );
            }
            self.update_claim_status(claim, "Pending", None).await?;
            return Ok(());
        }

        let Some(volume) = self.volume(&claim.spec.volume_name)? else {
            self.update_claim_status(claim, "Pending", None).await?;
            return Ok(());
        };
        if volume.spec.claim_ref.is_none() {
            if let Some(reason) = volume_mismatch(&volume, &claim) {
                let message = format!(
                    "Cannot bind to requested volume \"{}\": {reason}",
                    volume.name()
                );
                self.claim_event(&claim, EventType::Warning, "VolumeMismatch", &message);
                self.update_claim_status(claim, "Pending", None).await?;
                return Ok(());
            }
            return self.bind(&volume, claim).await;
        }
        if volume.is_bound_to(&claim) {
            return self.bind(&volume, claim).await;
        }
        let message = format!(
            "volume \"{}\" already bound to a different claim.",
            volume.name()
        );
        self.claim_event(&claim, EventType::Warning, "FailedBinding", &message);
        if claim.has_annotation(BOUND_BY_CONTROLLER) {
            return Err(Error::Invalid(format!(
                "invalid binding of claim \"{}\" to volume \"{}\": volume already claimed by \
                 another claim",
                claim.key(),
                volume.name()
            )));
        }
        self.update_claim_status(claim, "Pending", None).await?;
        Ok(())
    }

    async fn sync_bound_claim(&self, claim: Claim) -> Result<(), Error> {
        let lost = |message: &'static str| ("ClaimLost", message);
        let (reason, message) = if claim.spec.volume_name.is_empty() {
            lost("Bound claim has lost reference to PersistentVolume. Data on the volume is lost!")
        } else {
            match self.volume(&claim.spec.volume_name)? {
                None => {
                    lost("Bound claim has lost its PersistentVolume. Data on the volume is lost!")
                }
                Some(volume) => match &volume.spec.claim_ref {
                    Some(reference) if reference.uid != *claim.object.meta.uid => (
                        "ClaimMisbound",
                        "Two claims are bound to the same volume, this one is bound incorrectly",
                    ),
                    _ => return self.bind(&volume, claim).await,
                },
            }
        };
        if claim.status.phase != "Lost" {
            let claim = self.update_claim_status(claim, "Lost", None).await?;
            self.claim_event(&claim, EventType::Warning, reason, message);
        }
        Ok(())
    }

    fn wait_for_consumer_event(&self, claim: &Claim) {
        let meta = &claim.object.meta;
        let waiting: Vec<String> = pods_using_claim(&self.pods, &meta.namespace, &meta.name)
            .into_iter()
            .filter(|(object, pod)| {
                !pod.is_terminated(object.meta.is_deleting()) && pod.spec.node_name.is_empty()
            })
            .map(|(object, _)| object.meta.name.to_string())
            .collect();
        let (reason, message) = match waiting.as_slice() {
            [] => (
                "WaitForFirstConsumer",
                "waiting for first consumer to be created before binding".to_owned(),
            ),
            [pod] => (
                "WaitForPodScheduled",
                format!("waiting for pod {pod} to be scheduled"),
            ),
            pods => (
                "WaitForPodScheduled",
                format!("waiting for pods {} to be scheduled", pods.join(",")),
            ),
        };
        self.claim_event(claim, EventType::Normal, reason, &message);
    }

    /// Gives a claim that names no class the default one. Returns whether it did.
    async fn assign_default_class(&self, claim: &Claim) -> Result<bool, Error> {
        if claim.has_class() {
            return Ok(false);
        }
        let Some(class) = self.default_class() else {
            return Ok(false);
        };
        let result = self
            .write(&PERSISTENT_VOLUME_CLAIMS, &claim.object, false, |body| {
                body["spec"]["storageClassName"] = (&*class.meta.name).into();
            })
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(error) => Err(Error::Invalid(format!(
                "can't update PersistentVolumeClaim[\"{}\"]: {error}",
                claim.key()
            ))),
        }
    }

    /// Names the provisioner on the claim, for the external provisioner to act on.
    async fn provision(&self, claim: &Claim) -> Result<(), Error> {
        let class = claim.class();
        let provisioner = match self.class(class)? {
            None => Err(format!("storageclass.storage.k8s.io \"{class}\" not found")),
            // Provisioners in this namespace were volume plugins of the controller manager.
            Some(class) if class.provisioner.starts_with("kubernetes.io/") => Err(format!(
                "no volume plugin matched name: {}",
                class.provisioner
            )),
            Some(class) => Ok(class.provisioner),
        };
        let provisioner = match provisioner {
            Ok(provisioner) => provisioner,
            Err(message) => {
                self.claim_event(claim, EventType::Warning, "ProvisioningFailed", &message);
                return Ok(());
            }
        };
        let key = ObjectKey::of(&claim.object);
        self.operations
            .begin(&key, "provision", Some(provisioner.clone()));
        if claim.annotations.get(STORAGE_PROVISIONER) != Some(&provisioner) {
            let saved = self
                .write(&PERSISTENT_VOLUME_CLAIMS, &claim.object, false, |body| {
                    set_annotation(body, BETA_STORAGE_PROVISIONER, &provisioner);
                    set_annotation(body, STORAGE_PROVISIONER, &provisioner);
                })
                .await;
            if let Err(error) = saved {
                self.operations.failed(&key);
                let message = format!("Error saving claim: {error}");
                self.claim_event(claim, EventType::Warning, "ProvisioningFailed", &message);
                return Err(error);
            }
        }
        let message = format!(
            "Waiting for a volume to be created either by the external provisioner \
             '{provisioner}' or manually by the system administrator. If volume creation is \
             delayed, please verify that the provisioner is running and correctly registered."
        );
        self.claim_event(claim, EventType::Normal, "ExternalProvisioning", &message);
        Ok(())
    }

    async fn update_claim_status(
        &self,
        claim: Claim,
        phase: &str,
        volume: Option<&Volume>,
    ) -> Result<Claim, Error> {
        // A null removes the field.
        let mut changes: Vec<(&str, Value)> = Vec::new();
        let status = &claim.status;
        if status.phase != phase {
            changes.push(("phase", phase.into()));
        }
        match volume {
            None => {
                if !status.access_modes.is_empty() {
                    changes.push(("accessModes", Value::Null));
                }
                if !status.capacity.is_empty() {
                    changes.push(("capacity", Value::Null));
                }
                if status.current_volume_attributes_class_name.is_some() {
                    changes.push(("currentVolumeAttributesClassName", Value::Null));
                }
            }
            Some(volume) => {
                if status.access_modes != volume.spec.access_modes {
                    changes.push(("accessModes", json!(volume.spec.access_modes)));
                }
                if status.phase != phase {
                    let Some(capacity) = volume.storage() else {
                        return Err(Error::Invalid(format!(
                            "PersistentVolume \"{}\" is without a storage capacity",
                            volume.name()
                        )));
                    };
                    if let Some(before_resize) = volume.annotations.get(PRE_RESIZE_CAPACITY) {
                        let before_resize =
                            before_resize.parse().unwrap_or_else(|_| capacity.clone());
                        let mut claimed = status.capacity.clone();
                        claimed.insert("storage".to_owned(), before_resize);
                        changes.push(("capacity", json!(claimed)));
                    } else if status.capacity.get("storage") != Some(capacity) {
                        changes.push(("capacity", json!(volume.spec.capacity)));
                    }
                }
                let class = &volume.spec.volume_attributes_class_name;
                if status.phase == "Pending"
                    && phase == "Bound"
                    && status.current_volume_attributes_class_name != *class
                {
                    changes.push(("currentVolumeAttributesClassName", json!(class)));
                }
            }
        }
        if changes.is_empty() {
            return Ok(claim);
        }
        let new = self
            .write(&PERSISTENT_VOLUME_CLAIMS, &claim.object, true, |body| {
                for (field, value) in changes {
                    if value.is_null() {
                        if let Some(status) = body["status"].as_object_mut() {
                            status.remove(field);
                        }
                    } else {
                        body["status"][field] = value;
                    }
                }
            })
            .await?;
        Claim::decode(new)
    }

    async fn update_volume_phase(
        &self,
        volume: Volume,
        phase: &str,
        message: &str,
    ) -> Result<Volume, Error> {
        if volume.status.phase == phase {
            return Ok(volume);
        }
        let new = self
            .write(&PERSISTENT_VOLUMES, &volume.object, true, |body| {
                body["status"]["phase"] = phase.into();
                if message.is_empty() {
                    if let Some(status) = body["status"].as_object_mut() {
                        status.remove("message");
                    }
                } else {
                    body["status"]["message"] = message.into();
                }
            })
            .await?;
        Volume::decode(new)
    }

    async fn fail_volume(&self, volume: Volume, reason: &str, message: &str) -> Result<(), Error> {
        if volume.status.phase != "Failed" {
            let volume = self.update_volume_phase(volume, "Failed", message).await?;
            self.volume_event(&volume, EventType::Warning, reason, message);
        }
        Ok(())
    }

    async fn bind(&self, volume: &Volume, claim: Claim) -> Result<(), Error> {
        let reference = &volume.spec.claim_ref;
        let meta = &claim.object.meta;
        let refers = reference.as_ref().is_some_and(|r| {
            r.name == *meta.name && r.namespace == *meta.namespace && r.uid == *meta.uid
        });
        let mark = !volume.is_bound_to(&claim) && !volume.has_annotation(BOUND_BY_CONTROLLER);
        let object = if refers && !mark {
            volume.object.clone()
        } else {
            self.write(&PERSISTENT_VOLUMES, &volume.object, false, |body| {
                if !refers {
                    body["spec"]["claimRef"] = json!({
                        "kind": "PersistentVolumeClaim",
                        "apiVersion": "v1",
                        "namespace": &*meta.namespace,
                        "name": &*meta.name,
                        "uid": &*meta.uid,
                        "resourceVersion": &*meta.resource_version,
                    });
                }
                if mark {
                    set_annotation(body, BOUND_BY_CONTROLLER, "yes");
                }
            })
            .await?
        };
        let volume = self
            .update_volume_phase(Volume::decode(object)?, "Bound", "")
            .await?;

        let name = volume.name();
        let set_volume = claim.spec.volume_name != name;
        let complete = !claim.has_annotation(BIND_COMPLETED);
        let claim = if set_volume || complete {
            let new = self
                .write(&PERSISTENT_VOLUME_CLAIMS, &claim.object, false, |body| {
                    if set_volume {
                        body["spec"]["volumeName"] = name.into();
                        set_annotation(body, BOUND_BY_CONTROLLER, "yes");
                    }
                    set_annotation(body, BIND_COMPLETED, "yes");
                })
                .await?;
            Claim::decode(new)?
        } else {
            claim
        };
        self.update_claim_status(claim, "Bound", Some(&volume))
            .await?;
        Ok(())
    }

    async fn unbind(&self, volume: Volume) -> Result<(), Error> {
        let by_controller = volume.has_annotation(BOUND_BY_CONTROLLER);
        let new = self
            .write(&PERSISTENT_VOLUMES, &volume.object, false, |body| {
                if by_controller {
                    if let Some(spec) = body["spec"].as_object_mut() {
                        spec.remove("claimRef");
                    }
                    remove_annotation(body, BOUND_BY_CONTROLLER);
                } else if let Some(reference) = body["spec"]["claimRef"].as_object_mut() {
                    reference.remove("uid");
                }
            })
            .await?;
        self.update_volume_phase(Volume::decode(new)?, "Available", "")
            .await?;
        Ok(())
    }

    async fn sync_volume(&self, name: &str) -> Result<(), Error> {
        let Some(volume) = self.volume(name)? else {
            return Ok(());
        };
        let Some(reference) = volume.spec.claim_ref.as_ref().filter(|r| !r.uid.is_empty()) else {
            // Unused, or reserved for a claim that will bind it.
            self.update_volume_phase(volume, "Available", "").await?;
            return Ok(());
        };
        let key = ObjectKey::new(&reference.namespace, &reference.name);
        let released = matches!(&*volume.status.phase, "Released" | "Failed");
        let mut claim = self.claim(&key)?;
        // The cache may be behind: a volume is not released on its word alone.
        let stale = match &claim {
            None => !released,
            Some(claim) => *claim.object.meta.uid != reference.uid,
        };
        if stale {
            claim = self
                .live_claim(&reference.namespace, &reference.name)
                .await?;
        }
        let claim = claim.filter(|claim| *claim.object.meta.uid == reference.uid);

        let Some(claim) = claim else {
            return self.release(volume, released).await;
        };
        if claim.spec.volume_name.is_empty() {
            if volume_mode_mismatch(&claim, &volume) {
                let message = format!(
                    "Cannot bind PersistentVolume to requested PersistentVolumeClaim \"{}\" due \
                     to incompatible volumeMode.",
                    claim.object.meta.name
                );
                self.volume_event(&volume, EventType::Warning, "VolumeMismatch", &message);
                let message = format!(
                    "Cannot bind PersistentVolume \"{}\" to requested PersistentVolumeClaim due \
                     to incompatible volumeMode.",
                    volume.name()
                );
                self.claim_event(&claim, EventType::Warning, "VolumeMismatch", &message);
                return Ok(());
            }
            // The claim completes the binding.
            self.queue.add(key);
            return Ok(());
        }
        if claim.spec.volume_name == volume.name() {
            self.update_volume_phase(volume, "Bound", "").await?;
            return Ok(());
        }
        // The claim is bound to another volume.
        if volume.has_annotation(PROVISIONED_BY)
            && volume.spec.persistent_volume_reclaim_policy == "Delete"
        {
            return self.release(volume, released).await;
        }
        self.unbind(volume).await
    }

    async fn release(&self, volume: Volume, released: bool) -> Result<(), Error> {
        let volume = if released {
            volume
        } else {
            self.update_volume_phase(volume, "Released", "").await?
        };
        if volume
            .annotations
            .get(MIGRATED_TO)
            .is_some_and(|d| !d.is_empty())
        {
            return Ok(());
        }
        match &*volume.spec.persistent_volume_reclaim_policy {
            "Retain" => Ok(()),
            "Recycle" => self.recycle(volume).await,
            "Delete" => self.delete(volume).await,
            _ => {
                self.fail_volume(
                    volume,
                    "VolumeUnknownReclaimPolicy",
                    "Volume has unrecognized PersistentVolumeReclaimPolicy",
                )
                .await
            }
        }
    }

    async fn recycle(&self, volume: Volume) -> Result<(), Error> {
        let Some(reference) = &volume.spec.claim_ref else {
            return Ok(());
        };
        let users: Vec<String> =
            pods_using_claim(&self.pods, &reference.namespace, &reference.name)
                .into_iter()
                .filter(|(object, pod)| !pod.is_terminated(object.meta.is_deleting()))
                .map(|(object, _)| format!("{}/{}", object.meta.namespace, object.meta.name))
                .collect();
        let key = ObjectKey::new(&reference.namespace, &reference.name);
        if !users.is_empty() && self.claim(&key)?.is_none() {
            let message = format!("Volume is used by pods: {}", users.join(","));
            self.volume_event(&volume, EventType::Normal, "VolumeFailedRecycle", &message);
            return Ok(());
        }
        self.fail_volume(
            volume,
            "VolumeFailedRecycle",
            "No recycler plugin found for the volume!",
        )
        .await
    }

    /// Deleting is the external provisioner's work; a volume no provisioner answers for
    /// fails.
    async fn delete(&self, volume: Volume) -> Result<(), Error> {
        let provisioner = volume.annotations.get(PROVISIONED_BY).map_or("", |p| p);
        let key = ObjectKey::of(&volume.object);
        let message = if provisioner.starts_with("kubernetes.io/") {
            format!("no volume plugin matched name: {provisioner}")
        } else if !provisioner.is_empty() || volume.spec.csi.is_some() {
            // Named by the class, as the annotation may hold any name.
            let class = self.class(volume.class()).ok().flatten();
            self.operations
                .begin(&key, "delete", class.map(|class| class.provisioner));
            return Ok(());
        } else {
            format!(
                "error getting deleter volume plugin for volume \"{}\": no deletable volume \
                 plugin matched",
                volume.name()
            )
        };
        self.operations.begin(&key, "delete", None);
        let failed = self
            .fail_volume(volume, "VolumeFailedDelete", &message)
            .await;
        if failed.is_err() {
            self.operations.failed(&key);
        }
        failed
    }
}

impl Reconciler for PvBinder {
    fn name(&self) -> &'static str {
        "persistentvolume-binder"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            if key.namespace.is_empty() {
                self.sync_volume(&key.name).await
            } else {
                self.sync_claim(key).await
            }
        })
    }
}

#[cfg(test)]
mod tests;
