//! Claims and volumes as the binder reads them, and the rules that match one to the other.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::IgnoredAny;
use v8s_api::client::Object;
use v8s_api::quantity::Quantity;
use v8s_api::selector::labels::LabelSelector;

use crate::framework::Error;

pub(crate) const BIND_COMPLETED: &str = "pv.kubernetes.io/bind-completed";
pub(crate) const BOUND_BY_CONTROLLER: &str = "pv.kubernetes.io/bound-by-controller";
pub(crate) const SELECTED_NODE: &str = "volume.kubernetes.io/selected-node";
pub(crate) const PROVISIONED_BY: &str = "pv.kubernetes.io/provisioned-by";
pub(crate) const MIGRATED_TO: &str = "pv.kubernetes.io/migrated-to";
pub(crate) const STORAGE_PROVISIONER: &str = "volume.kubernetes.io/storage-provisioner";
pub(crate) const BETA_STORAGE_PROVISIONER: &str = "volume.beta.kubernetes.io/storage-provisioner";
pub(crate) const PRE_RESIZE_CAPACITY: &str = "volume.alpha.kubernetes.io/pre-resize-capacity";
const BETA_STORAGE_CLASS: &str = "volume.beta.kubernetes.io/storage-class";
const STORAGE: &str = "storage";

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize, Default)]
struct Meta {
    #[serde(default, deserialize_with = "nullable")]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClaimSpec {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) access_modes: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    resources: Resources,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) volume_name: String,
    #[serde(default)]
    pub(crate) storage_class_name: Option<String>,
    #[serde(default)]
    volume_mode: Option<String>,
    #[serde(default)]
    selector: Option<LabelSelector>,
    #[serde(default)]
    volume_attributes_class_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct Resources {
    #[serde(default, deserialize_with = "nullable")]
    requests: BTreeMap<String, Quantity>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClaimStatus {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) phase: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) access_modes: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) capacity: BTreeMap<String, Quantity>,
    #[serde(default)]
    pub(crate) current_volume_attributes_class_name: Option<String>,
}

#[derive(Deserialize)]
struct RawClaim {
    #[serde(default, deserialize_with = "nullable")]
    metadata: Meta,
    #[serde(default, deserialize_with = "nullable")]
    spec: ClaimSpec,
    #[serde(default, deserialize_with = "nullable")]
    status: ClaimStatus,
}

pub(crate) struct Claim {
    pub(crate) object: Object,
    pub(crate) annotations: BTreeMap<String, String>,
    pub(crate) spec: ClaimSpec,
    pub(crate) status: ClaimStatus,
}

impl Claim {
    pub(crate) fn decode(object: Object) -> Result<Self, Error> {
        let raw: RawClaim = object.decode()?;
        Ok(Self {
            object,
            annotations: raw.metadata.annotations,
            spec: raw.spec,
            status: raw.status,
        })
    }

    pub(crate) fn key(&self) -> String {
        format!("{}/{}", self.object.meta.namespace, self.object.meta.name)
    }

    pub(crate) fn has_annotation(&self, key: &str) -> bool {
        self.annotations.contains_key(key)
    }

    pub(crate) fn has_class(&self) -> bool {
        self.has_annotation(BETA_STORAGE_CLASS) || self.spec.storage_class_name.is_some()
    }

    /// The requested class; empty when none is.
    pub(crate) fn class(&self) -> &str {
        self.annotations
            .get(BETA_STORAGE_CLASS)
            .or(self.spec.storage_class_name.as_ref())
            .map_or("", String::as_str)
    }

    fn volume_mode(&self) -> &str {
        self.spec.volume_mode.as_deref().unwrap_or("Filesystem")
    }

    pub(crate) fn request(&self) -> Quantity {
        self.spec
            .resources
            .requests
            .get(STORAGE)
            .cloned()
            .unwrap_or_default()
    }

    /// The size the claim has been given.
    pub(crate) fn capacity(&self) -> Quantity {
        self.status
            .capacity
            .get(STORAGE)
            .cloned()
            .unwrap_or_default()
    }

    fn attributes_class(&self) -> &str {
        self.spec
            .volume_attributes_class_name
            .as_deref()
            .unwrap_or_default()
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct ClaimRef {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) namespace: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) uid: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VolumeSpec {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) capacity: BTreeMap<String, Quantity>,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) access_modes: Vec<String>,
    #[serde(default)]
    pub(crate) claim_ref: Option<ClaimRef>,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) persistent_volume_reclaim_policy: String,
    #[serde(default, deserialize_with = "nullable")]
    storage_class_name: String,
    #[serde(default)]
    volume_mode: Option<String>,
    #[serde(default)]
    pub(crate) volume_attributes_class_name: Option<String>,
    #[serde(default)]
    pub(crate) csi: Option<IgnoredAny>,
}

#[derive(Deserialize, Default)]
pub(crate) struct VolumeStatus {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) phase: String,
}

#[derive(Deserialize)]
struct RawVolume {
    #[serde(default, deserialize_with = "nullable")]
    metadata: Meta,
    #[serde(default, deserialize_with = "nullable")]
    spec: VolumeSpec,
    #[serde(default, deserialize_with = "nullable")]
    status: VolumeStatus,
}

pub(crate) struct Volume {
    pub(crate) object: Object,
    pub(crate) annotations: BTreeMap<String, String>,
    pub(crate) spec: VolumeSpec,
    pub(crate) status: VolumeStatus,
}

impl Volume {
    pub(crate) fn decode(object: Object) -> Result<Self, Error> {
        let raw: RawVolume = object.decode()?;
        Ok(Self {
            object,
            annotations: raw.metadata.annotations,
            spec: raw.spec,
            status: raw.status,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.object.meta.name
    }

    pub(crate) fn has_annotation(&self, key: &str) -> bool {
        self.annotations.contains_key(key)
    }

    pub(crate) fn class(&self) -> &str {
        self.annotations
            .get(BETA_STORAGE_CLASS)
            .map_or(&self.spec.storage_class_name, |class| class)
    }

    fn volume_mode(&self) -> &str {
        self.spec.volume_mode.as_deref().unwrap_or("Filesystem")
    }

    pub(crate) fn storage(&self) -> Option<&Quantity> {
        self.spec.capacity.get(STORAGE)
    }

    fn attributes_class(&self) -> &str {
        self.spec
            .volume_attributes_class_name
            .as_deref()
            .unwrap_or_default()
    }

    /// Whether the volume's claim reference names this claim; a reference without UID
    /// names whichever claim has the name.
    pub(crate) fn is_bound_to(&self, claim: &Claim) -> bool {
        self.spec.claim_ref.as_ref().is_some_and(|reference| {
            reference.name == *claim.object.meta.name
                && reference.namespace == *claim.object.meta.namespace
                && (reference.uid.is_empty() || reference.uid == *claim.object.meta.uid)
        })
    }
}

pub(crate) fn volume_mode_mismatch(claim: &Claim, volume: &Volume) -> bool {
    claim.volume_mode() != volume.volume_mode()
}

fn access_modes_satisfied(claim: &Claim, volume: &Volume) -> bool {
    claim
        .spec
        .access_modes
        .iter()
        .all(|mode| volume.spec.access_modes.contains(mode))
}

/// Why a volume a claim asks for by name cannot serve it.
pub(crate) fn volume_mismatch(volume: &Volume, claim: &Claim) -> Option<String> {
    if volume.object.meta.is_deleting() {
        return Some(format!(
            "the volume is marked for deletion \"{}\"",
            volume.name()
        ));
    }
    let reason = if volume.storage().cloned().unwrap_or_default() < claim.request() {
        "requested PV is too small"
    } else if volume.class() != claim.class() {
        "storageClassName does not match"
    } else if volume.attributes_class() != claim.attributes_class() {
        "volumeAttributesClassName does not match"
    } else if volume_mode_mismatch(claim, volume) {
        "incompatible volumeMode"
    } else if !access_modes_satisfied(claim, volume) {
        "incompatible accessMode"
    } else {
        return None;
    };
    Some(reason.to_owned())
}

/// The access modes as a set, or `None` when one of them is unknown.
fn mode_set(modes: &[String]) -> Option<u8> {
    modes.iter().try_fold(0, |set, mode| {
        Some(
            set | match &**mode {
                "ReadWriteOnce" => 1,
                "ReadOnlyMany" => 2,
                "ReadWriteMany" => 4,
                "ReadWriteOncePod" => 8,
                _ => return None,
            },
        )
    })
}

/// The volume to bind an unbound claim to: among the volumes whose access modes include
/// the requested ones, those with the fewest modes are tried first, and of these the one
/// pre-bound to the claim or else the smallest that fits. With delayed binding only a
/// pre-bound volume is taken.
pub(crate) fn find_best_match<'v>(
    claim: &Claim,
    volumes: &'v [Volume],
    delay_binding: bool,
) -> Result<Option<&'v Volume>, Error> {
    let Some(requested) = mode_set(&claim.spec.access_modes) else {
        return Ok(None);
    };
    let mut groups: BTreeMap<(u32, u8), Vec<&Volume>> = BTreeMap::new();
    for volume in volumes {
        if let Some(modes) = mode_set(&volume.spec.access_modes)
            && modes & requested == requested
        {
            groups
                .entry((modes.count_ones(), modes))
                .or_default()
                .push(volume);
        }
    }
    let selector = match &claim.spec.selector {
        Some(selector) => Some(selector.as_selector().map_err(|error| {
            Error::Invalid(format!(
                "error creating internal label selector for claim: {}: {error}",
                claim.key()
            ))
        })?),
        None => None,
    };
    let requested = claim.request();
    for group in groups.values() {
        let mut smallest: Option<(&Volume, Quantity)> = None;
        for volume in group {
            if volume.spec.claim_ref.is_some() && !volume.is_bound_to(claim) {
                continue;
            }
            let capacity = volume.storage().cloned().unwrap_or_default();
            if capacity < requested
                || volume_mode_mismatch(claim, volume)
                || volume.attributes_class() != claim.attributes_class()
                || volume.object.meta.is_deleting()
            {
                continue;
            }
            if volume.is_bound_to(claim) {
                return Ok(Some(volume));
            }
            if delay_binding
                || volume.status.phase != "Available"
                || selector
                    .as_ref()
                    .is_some_and(|s| !s.matches(&volume.object.meta.labels))
                || volume.class() != claim.class()
            {
                continue;
            }
            if smallest.as_ref().is_none_or(|(_, least)| *least > capacity) {
                smallest = Some((volume, capacity));
            }
        }
        if let Some((volume, _)) = smallest {
            return Ok(Some(volume));
        }
    }
    Ok(None)
}
