//! What the scheduler knows about storage: claims, volumes, classes and what CSI drivers
//! publish about nodes, decoded once per object version, plus the bindings decided here
//! that the API has yet to echo.

use std::collections::BTreeMap;
use std::sync::Arc;

use v8s_api::client::Object;
use v8s_api::meta::{self, ObjectMeta, StringMap};
use v8s_api::quantity::Quantity;
use v8s_api::selector::labels::{LabelSelector, Selector};

use crate::model::{ModelError, NodeInfo, NodeSelectorTerm};
use crate::plugins::volume_binding::Scoring;
use crate::view;

pub const ANN_BIND_COMPLETED: &str = "pv.kubernetes.io/bind-completed";
pub const ANN_BOUND_BY_CONTROLLER: &str = "pv.kubernetes.io/bound-by-controller";
pub const ANN_SELECTED_NODE: &str = "volume.kubernetes.io/selected-node";
const ANN_BETA_STORAGE_CLASS: &str = "volume.beta.kubernetes.io/storage-class";
const STORAGE: &str = "storage";

/// A set of access modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccessModes(u8);

impl AccessModes {
    pub const READ_WRITE_ONCE_POD: Self = Self(8);

    fn new(modes: &[String]) -> Self {
        Self(modes.iter().fold(0, |set, mode| {
            set | match mode.as_str() {
                "ReadWriteOnce" => 1,
                "ReadOnlyMany" => 2,
                "ReadWriteMany" => 4,
                "ReadWriteOncePod" => 8,
                _ => 0,
            }
        }))
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Debug, Clone)]
pub struct Claim {
    pub meta: Arc<ObjectMeta>,
    pub class: Box<str>,
    pub volume_name: Box<str>,
    pub bind_completed: bool,
    pub has_annotations: bool,
    pub selected_node: Option<Box<str>>,
    pub access_modes: AccessModes,
    pub block: bool,
    pub request: Option<Quantity>,
    pub selector: Option<Selector>,
    pub attributes_class: Box<str>,
    pub lost: bool,
}

impl Claim {
    /// # Errors
    /// When the bytes are not a claim or its selector is invalid.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let claim: view::PersistentVolumeClaim = object.decode()?;
        let annotations = annotations(object)?;
        let spec = claim.spec;
        Ok(Self {
            meta: Arc::clone(&object.meta),
            class: class(
                &annotations,
                spec.storage_class_name.as_deref().unwrap_or(""),
            ),
            volume_name: spec.volume_name.into(),
            bind_completed: annotations.contains_key(ANN_BIND_COMPLETED),
            has_annotations: !annotations.is_empty(),
            selected_node: annotations.get(ANN_SELECTED_NODE).map(Into::into),
            access_modes: AccessModes::new(&spec.access_modes),
            block: spec.volume_mode.as_deref() == Some("Block"),
            request: spec.resources.requests.get(STORAGE).cloned(),
            selector: spec
                .selector
                .as_ref()
                .map(LabelSelector::as_selector)
                .transpose()?,
            attributes_class: spec.volume_attributes_class_name.into(),
            lost: claim.status.phase == "Lost",
        })
    }

    #[must_use]
    pub fn key(&self) -> Box<str> {
        claim_key(&self.meta.namespace, &self.meta.name)
    }

    #[must_use]
    pub fn is_bound(&self) -> bool {
        !self.volume_name.is_empty() && self.bind_completed
    }

    #[must_use]
    pub fn requested(&self) -> Quantity {
        self.request.clone().unwrap_or_default()
    }

    fn with_selected_node(&self, node: &str) -> Self {
        Self {
            has_annotations: true,
            selected_node: Some(node.into()),
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimRef {
    pub namespace: Box<str>,
    pub name: Box<str>,
    pub uid: Box<str>,
}

#[derive(Debug, Clone)]
pub struct Volume {
    pub meta: Arc<ObjectMeta>,
    pub class: Box<str>,
    pub capacity: Quantity,
    pub access_modes: AccessModes,
    pub block: bool,
    pub claim_ref: Option<ClaimRef>,
    pub bound_by_controller: bool,
    pub available: bool,
    /// Required node selector terms: one of them must match. `None` without affinity.
    pub node_affinity: Option<Vec<NodeSelectorTerm>>,
    /// Driver and volume handle of a CSI volume.
    pub csi: Option<(Box<str>, Box<str>)>,
    pub attributes_class: Box<str>,
}

impl Volume {
    /// # Errors
    /// When the bytes are not a volume.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let volume: view::PersistentVolume = object.decode()?;
        let annotations = annotations(object)?;
        let spec = volume.spec;
        Ok(Self {
            meta: Arc::clone(&object.meta),
            class: class(&annotations, &spec.storage_class_name),
            capacity: spec.capacity.get(STORAGE).cloned().unwrap_or_default(),
            access_modes: AccessModes::new(&spec.access_modes),
            block: spec.volume_mode.as_deref() == Some("Block"),
            claim_ref: spec.claim_ref.map(|r| ClaimRef {
                namespace: r.namespace.into(),
                name: r.name.into(),
                uid: r.uid.into(),
            }),
            bound_by_controller: annotations.contains_key(ANN_BOUND_BY_CONTROLLER),
            available: volume.status.phase == "Available",
            node_affinity: spec.node_affinity.and_then(|a| a.required).map(|required| {
                required
                    .node_selector_terms
                    .iter()
                    .map(NodeSelectorTerm::new)
                    .collect()
            }),
            csi: spec
                .csi
                .map(|csi| (csi.driver.into(), csi.volume_handle.into())),
            attributes_class: spec.volume_attributes_class_name.into(),
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.meta.name
    }

    #[must_use]
    pub fn fits_node(&self, node: &NodeInfo) -> bool {
        self.node_affinity
            .as_ref()
            .is_none_or(|terms| terms.iter().any(|term| term.matches(node)))
    }

    /// Whether the volume is reserved for or bound to this claim.
    #[must_use]
    pub fn is_bound_to(&self, claim: &Claim) -> bool {
        self.claim_ref.as_ref().is_some_and(|r| {
            r.name == claim.meta.name
                && r.namespace == claim.meta.namespace
                && (r.uid.is_empty() || r.uid == claim.meta.uid)
        })
    }

    /// The volume as it will be once bound to `claim`, or `None` if it already says so.
    fn bound_to(&self, claim: &Claim) -> Option<Self> {
        let wanted = ClaimRef {
            namespace: claim.meta.namespace.clone(),
            name: claim.meta.name.clone(),
            uid: claim.meta.uid.clone(),
        };
        let mark = !self.is_bound_to(claim) && !self.bound_by_controller;
        if self.claim_ref.as_ref() == Some(&wanted) && !mark {
            return None;
        }
        Some(Self {
            claim_ref: Some(wanted),
            bound_by_controller: self.bound_by_controller || mark,
            ..self.clone()
        })
    }
}

/// Label keys and the values admissible for each.
pub type TopologyTerm = Vec<(Box<str>, Vec<Box<str>>)>;

#[derive(Debug)]
pub struct StorageClass {
    pub provisioner: Box<str>,
    /// `None` when the class does not say.
    pub wait_for_first_consumer: Option<bool>,
    /// Terms of key and admissible values; a node must satisfy one, if there are any.
    pub allowed_topologies: Vec<TopologyTerm>,
}

impl StorageClass {
    #[must_use]
    pub fn allows(&self, node: &NodeInfo) -> bool {
        self.allowed_topologies.is_empty()
            || self.allowed_topologies.iter().any(|term| {
                !term.is_empty()
                    && term.iter().all(|(key, values)| {
                        node.labels()
                            .get(key)
                            .is_some_and(|value| values.iter().any(|v| &**v == value))
                    })
            })
    }
}

#[derive(Debug, Default)]
pub struct CsiNode {
    /// Driver name and the number of volumes it can attach to the node, if limited.
    pub drivers: Vec<(Box<str>, Option<i64>)>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CsiDriver {
    pub storage_capacity: bool,
    pub prevent_pod_scheduling_if_missing: bool,
}

#[derive(Debug)]
pub struct Capacity {
    pub class: Box<str>,
    pub node_topology: Option<Selector>,
    pub capacity: Option<Quantity>,
    pub maximum_volume_size: Option<Quantity>,
}

impl Capacity {
    /// The largest volume that can be created.
    #[must_use]
    pub fn limit(&self) -> Option<&Quantity> {
        self.maximum_volume_size.as_ref().or(self.capacity.as_ref())
    }
}

#[derive(Debug)]
pub struct Attachment {
    pub attacher: Box<str>,
    pub node: Box<str>,
    pub volume: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Claim,
    Volume,
    StorageClass,
    CsiNode,
    CsiDriver,
    Capacity,
    Attachment,
}

fn annotations(object: &Object) -> Result<StringMap, ModelError> {
    Ok(meta::annotations(&object.bytes)?)
}

fn class(annotations: &StringMap, spec: &str) -> Box<str> {
    annotations
        .get(ANN_BETA_STORAGE_CLASS)
        .unwrap_or(spec)
        .into()
}

#[must_use]
pub fn claim_key(namespace: &str, name: &str) -> Box<str> {
    format!("{namespace}/{name}").into()
}

fn revision(meta: &ObjectMeta) -> Option<u64> {
    meta.resource_version.parse().ok()
}

type Map<T> = Arc<BTreeMap<Box<str>, Arc<T>>>;

/// Storage as one scheduling cycle sees it. A clone shares everything but the handful of
/// assumed objects, one or two per pod that waits for its volumes.
#[derive(Debug, Clone, Default)]
pub struct Volumes {
    claims: Map<Claim>,
    volumes: Map<Volume>,
    assumed_claims: BTreeMap<Box<str>, Arc<Claim>>,
    assumed_volumes: BTreeMap<Box<str>, Arc<Volume>>,
    classes: Map<StorageClass>,
    csi_nodes: Map<CsiNode>,
    csi_drivers: Map<CsiDriver>,
    capacities: Map<Capacity>,
    attachments: Map<Attachment>,
    pub scoring: Scoring,
}

impl Volumes {
    #[must_use]
    pub fn new(scoring: Scoring) -> Self {
        Self {
            scoring,
            ..Self::default()
        }
    }

    /// Takes in a new version of an object.
    ///
    /// # Errors
    /// When the object cannot be decoded; what was known of it is forgotten.
    pub fn set(&mut self, resource: Resource, object: &Object) -> Result<(), ModelError> {
        let meta = &object.meta;
        let result = self.decode(resource, object);
        if result.is_err() {
            self.remove(resource, meta);
        }
        result
    }

    fn decode(&mut self, resource: Resource, object: &Object) -> Result<(), ModelError> {
        let meta = &object.meta;
        let name = meta.name.clone();
        // An assumed object gives way to a version at least as new as the one it was made of.
        let newer = |assumed: &ObjectMeta| match (revision(meta), revision(assumed)) {
            (Some(new), Some(assumed)) => new >= assumed,
            _ => true,
        };
        match resource {
            Resource::Claim => {
                let claim = Arc::new(Claim::decode(object)?);
                let key = claim.key();
                if self
                    .assumed_claims
                    .get(&key)
                    .is_some_and(|a| newer(&a.meta))
                {
                    self.assumed_claims.remove(&key);
                }
                Arc::make_mut(&mut self.claims).insert(key, claim);
            }
            Resource::Volume => {
                let volume = Arc::new(Volume::decode(object)?);
                if self
                    .assumed_volumes
                    .get(&name)
                    .is_some_and(|a| newer(&a.meta))
                {
                    self.assumed_volumes.remove(&name);
                }
                Arc::make_mut(&mut self.volumes).insert(name, volume);
            }
            Resource::StorageClass => {
                let class: view::StorageClass = object.decode()?;
                let class = StorageClass {
                    provisioner: class.provisioner.into(),
                    wait_for_first_consumer: class
                        .volume_binding_mode
                        .map(|mode| mode == "WaitForFirstConsumer"),
                    allowed_topologies: class
                        .allowed_topologies
                        .into_iter()
                        .map(|term| {
                            term.match_label_expressions
                                .into_iter()
                                .map(|r| {
                                    let values = r.values.into_iter().map(Into::into).collect();
                                    (r.key.into(), values)
                                })
                                .collect()
                        })
                        .collect(),
                };
                Arc::make_mut(&mut self.classes).insert(name, Arc::new(class));
            }
            Resource::CsiNode => {
                let node: view::CsiNode = object.decode()?;
                let drivers = node
                    .spec
                    .drivers
                    .into_iter()
                    .map(|d| {
                        let count = d.allocatable.and_then(|a| a.count).map(i64::from);
                        (d.name.into(), count)
                    })
                    .collect();
                Arc::make_mut(&mut self.csi_nodes).insert(name, Arc::new(CsiNode { drivers }));
            }
            Resource::CsiDriver => {
                let driver: view::CsiDriver = object.decode()?;
                let driver = CsiDriver {
                    storage_capacity: driver.spec.storage_capacity,
                    prevent_pod_scheduling_if_missing: driver
                        .spec
                        .prevent_pod_scheduling_if_missing,
                };
                Arc::make_mut(&mut self.csi_drivers).insert(name, Arc::new(driver));
            }
            Resource::Capacity => {
                let capacity: view::CsiStorageCapacity = object.decode()?;
                let capacity = Capacity {
                    class: capacity.storage_class_name.into(),
                    node_topology: capacity
                        .node_topology
                        .as_ref()
                        .map(LabelSelector::as_selector)
                        .transpose()?,
                    capacity: capacity.capacity,
                    maximum_volume_size: capacity.maximum_volume_size,
                };
                Arc::make_mut(&mut self.capacities)
                    .insert(claim_key(&meta.namespace, &name), Arc::new(capacity));
            }
            Resource::Attachment => {
                let spec = object.decode::<view::VolumeAttachment>()?.spec;
                let attachment = Attachment {
                    attacher: spec.attacher.into(),
                    node: spec.node_name.into(),
                    volume: spec.source.persistent_volume_name.map(Into::into),
                };
                Arc::make_mut(&mut self.attachments).insert(name, Arc::new(attachment));
            }
        }
        Ok(())
    }

    pub fn remove(&mut self, resource: Resource, meta: &ObjectMeta) {
        let name = &*meta.name;
        let namespaced = claim_key(&meta.namespace, name);
        match resource {
            Resource::Claim => {
                self.assumed_claims.remove(&namespaced);
                Arc::make_mut(&mut self.claims).remove(&namespaced);
            }
            Resource::Volume => {
                self.assumed_volumes.remove(name);
                Arc::make_mut(&mut self.volumes).remove(name);
            }
            Resource::StorageClass => {
                Arc::make_mut(&mut self.classes).remove(name);
            }
            Resource::CsiNode => {
                Arc::make_mut(&mut self.csi_nodes).remove(name);
            }
            Resource::CsiDriver => {
                Arc::make_mut(&mut self.csi_drivers).remove(name);
            }
            Resource::Capacity => {
                Arc::make_mut(&mut self.capacities).remove(&namespaced);
            }
            Resource::Attachment => {
                Arc::make_mut(&mut self.attachments).remove(name);
            }
        }
    }

    /// The claim as the scheduler counts on it.
    #[must_use]
    pub fn claim(&self, namespace: &str, name: &str) -> Option<&Arc<Claim>> {
        let key = claim_key(namespace, name);
        self.assumed_claims
            .get(&key)
            .or_else(|| self.claims.get(&key))
    }

    /// The volume as the scheduler counts on it.
    #[must_use]
    pub fn volume(&self, name: &str) -> Option<&Arc<Volume>> {
        self.assumed_volumes
            .get(name)
            .or_else(|| self.volumes.get(name))
    }

    /// The claim as the API has it, unless a newer assumed version is still awaited.
    #[must_use]
    pub fn settled_claim(&self, key: &str) -> Settled<&Arc<Claim>> {
        if self.assumed_claims.contains_key(key) {
            return Settled::Pending;
        }
        self.claims.get(key).map_or(Settled::Gone, Settled::Is)
    }

    /// As [`Self::settled_claim`], for a volume.
    #[must_use]
    pub fn settled_volume(&self, name: &str) -> Settled<&Arc<Volume>> {
        if self.assumed_volumes.contains_key(name) {
            return Settled::Pending;
        }
        self.volumes.get(name).map_or(Settled::Gone, Settled::Is)
    }

    /// The volumes of a class, in name order.
    #[must_use]
    pub fn volumes_of_class(&self, class: &str) -> Vec<Arc<Volume>> {
        self.volumes
            .values()
            .map(|volume| self.assumed_volumes.get(volume.name()).unwrap_or(volume))
            .filter(|volume| &*volume.class == class)
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn class(&self, name: &str) -> Option<&Arc<StorageClass>> {
        self.classes.get(name)
    }

    #[must_use]
    pub fn csi_node(&self, node: &str) -> Option<&Arc<CsiNode>> {
        self.csi_nodes.get(node)
    }

    #[must_use]
    pub fn csi_driver(&self, name: &str) -> Option<&Arc<CsiDriver>> {
        self.csi_drivers.get(name)
    }

    pub fn capacities(&self) -> impl Iterator<Item = &Arc<Capacity>> {
        self.capacities.values()
    }

    pub fn attachments(&self, node: &str) -> impl Iterator<Item = &Arc<Attachment>> {
        self.attachments.values().filter(move |a| &*a.node == node)
    }

    /// Counts on the volume being bound to the claim. Returns the volume to write, or
    /// `None` when it says so already.
    pub fn assume_binding(&mut self, volume: &Volume, claim: &Claim) -> Option<Arc<Volume>> {
        let bound = Arc::new(volume.bound_to(claim)?);
        self.assumed_volumes
            .insert(volume.name().into(), Arc::clone(&bound));
        Some(bound)
    }

    /// Counts on the claim being provisioned for `node`.
    pub fn assume_selected_node(&mut self, claim: &Claim, node: &str) {
        self.assumed_claims
            .insert(claim.key(), Arc::new(claim.with_selected_node(node)));
    }

    /// The API accepted an assumed object as `written`; the assumption holds until the
    /// watch delivers that version.
    pub fn written(&mut self, resource: Resource, written: &Arc<ObjectMeta>) {
        match resource {
            Resource::Volume => {
                if let Some(assumed) = self.assumed_volumes.get_mut(&*written.name) {
                    Arc::make_mut(assumed).meta = Arc::clone(written);
                }
            }
            Resource::Claim => {
                let key = claim_key(&written.namespace, &written.name);
                if let Some(assumed) = self.assumed_claims.get_mut(&key) {
                    Arc::make_mut(assumed).meta = Arc::clone(written);
                }
            }
            _ => {}
        }
    }

    pub fn restore_volume(&mut self, name: &str) {
        self.assumed_volumes.remove(name);
    }

    pub fn restore_claim(&mut self, key: &str) {
        self.assumed_claims.remove(key);
    }
}

/// An object the scheduler wrote to, as far as the watch has caught up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled<T> {
    /// The scheduler's own write is still to arrive.
    Pending,
    Gone,
    Is(T),
}
