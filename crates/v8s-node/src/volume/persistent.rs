//! Persistent volume claims of a pod: from the claim to its bound volume and on to what
//! backs the volume.

use std::collections::BTreeMap;
use std::path::PathBuf;

use k8s_openapi::api::core::v1::{
    Node, NodeSelectorRequirement, NodeSelectorTerm, ObjectReference, PersistentVolume,
    PersistentVolumeClaim, Pod,
};
use v8s_api::ident::{ResourceRef, ResourceScope};

use super::csi::Growth;
use super::san::SanError;
use super::usage::Meter;
use super::{
    MountedVolume, Notice, PodVolumes, VolumeError, VolumeManager, check_host_path, io_error,
    local, nfs,
};
use crate::api::{NODES, PERSISTENT_VOLUME_CLAIMS, PERSISTENT_VOLUMES};
use crate::events::WARNING;
use crate::pod::generate::pod_dir;

/// The finalizer that keeps a claim until no pod uses it any more.
const PROTECTION: &str = "kubernetes.io/pvc-protection";
/// The group that may use the volume.
const GROUP: &str = "pv.beta.kubernetes.io/gid";

fn requirement_matches(requirement: &NodeSelectorRequirement, value: Option<&str>) -> bool {
    let values = requirement.values.as_deref().unwrap_or_default();
    let number = |text: &str| text.parse::<i64>().ok();
    let compare = |wanted: std::cmp::Ordering| {
        matches!(
            (value.and_then(number), values),
            (Some(have), [limit]) if number(limit).is_some_and(|limit| have.cmp(&limit) == wanted)
        )
    };
    match requirement.operator.as_str() {
        "In" => value.is_some_and(|v| values.iter().any(|allowed| allowed == v)),
        "NotIn" => !value.is_some_and(|v| values.iter().any(|denied| denied == v)),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        "Gt" => compare(std::cmp::Ordering::Greater),
        "Lt" => compare(std::cmp::Ordering::Less),
        _ => false,
    }
}

fn term_matches(
    term: &NodeSelectorTerm,
    node_name: &str,
    labels: &BTreeMap<String, String>,
) -> bool {
    let expressions = term.match_expressions.as_deref().unwrap_or_default();
    let fields = term.match_fields.as_deref().unwrap_or_default();
    if expressions.is_empty() && fields.is_empty() {
        return false;
    }
    expressions
        .iter()
        .all(|r| requirement_matches(r, labels.get(&r.key).map(String::as_str)))
        && fields.iter().all(|r| {
            let value = (r.key == "metadata.name").then_some(node_name);
            requirement_matches(r, value)
        })
}

/// Whether the volume may be used on the node with these labels.
fn node_affinity_matches(
    volume: &PersistentVolume,
    node_name: &str,
    labels: &BTreeMap<String, String>,
) -> bool {
    let Some(required) = volume
        .spec
        .as_ref()
        .and_then(|spec| spec.node_affinity.as_ref())
        .and_then(|affinity| affinity.required.as_ref())
    else {
        return true;
    };
    required
        .node_selector_terms
        .iter()
        .any(|term| term_matches(term, node_name, labels))
}

fn claim_reference(claim: &PersistentVolumeClaim) -> ObjectReference {
    ObjectReference {
        api_version: Some("v1".to_owned()),
        kind: Some("PersistentVolumeClaim".to_owned()),
        name: claim.metadata.name.clone(),
        namespace: claim.metadata.namespace.clone(),
        uid: claim.metadata.uid.clone(),
        resource_version: claim.metadata.resource_version.clone(),
        field_path: None,
    }
}

fn volume_reference(volume: &PersistentVolume) -> ObjectReference {
    ObjectReference {
        api_version: Some("v1".to_owned()),
        kind: Some("PersistentVolume".to_owned()),
        name: volume.metadata.name.clone(),
        uid: volume.metadata.uid.clone(),
        resource_version: volume.metadata.resource_version.clone(),
        ..ObjectReference::default()
    }
}

impl VolumeManager {
    /// The claim and the volume it is bound to.
    async fn bound_volume(
        &self,
        namespace: &str,
        claim_name: &str,
    ) -> Result<(PersistentVolumeClaim, PersistentVolume), VolumeError> {
        let target =
            ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, namespace).object(claim_name);
        let object = match self.client.get(&target).await {
            Ok(object) => object,
            Err(status) if status.is_not_found() => {
                return Err(VolumeError::SourceNotFound {
                    kind: "persistentvolumeclaim",
                    name: claim_name.to_owned(),
                });
            }
            Err(status) => return Err(status.into()),
        };
        let unusable = |why: &str| {
            VolumeError::Claim(format!(
                "PersistentVolumeClaim {namespace}/{claim_name} {why}"
            ))
        };
        let claim: PersistentVolumeClaim = object
            .decode()
            .map_err(|error| unusable(&format!("cannot be decoded: {error}")))?;
        // A protected claim stays as long as a pod uses it, which may be this one.
        let protected = claim
            .metadata
            .finalizers
            .iter()
            .flatten()
            .any(|finalizer| finalizer == PROTECTION);
        if claim.metadata.deletion_timestamp.is_some() && !protected {
            return Err(unusable("is being deleted"));
        }
        let phase = claim.status.as_ref().and_then(|s| s.phase.as_deref());
        let volume_name = claim
            .spec
            .as_ref()
            .and_then(|s| s.volume_name.as_deref())
            .unwrap_or_default();
        if phase != Some("Bound") || volume_name.is_empty() {
            return Err(unusable("is not bound"));
        }
        let object = match self
            .client
            .get(&ResourceRef::cluster(PERSISTENT_VOLUMES, volume_name))
            .await
        {
            Ok(object) => object,
            Err(status) if status.is_not_found() => {
                return Err(VolumeError::SourceNotFound {
                    kind: "persistentvolume",
                    name: volume_name.to_owned(),
                });
            }
            Err(status) => return Err(status.into()),
        };
        let volume: PersistentVolume = object
            .decode()
            .map_err(|error| unusable(&format!("has a volume that cannot be decoded: {error}")))?;
        let bound_to = volume
            .spec
            .as_ref()
            .and_then(|spec| spec.claim_ref.as_ref())
            .and_then(|reference| reference.uid.as_deref());
        if bound_to != claim.metadata.uid.as_deref() {
            return Err(unusable(&format!(
                "is bound to PersistentVolume {volume_name}, which is bound to another claim"
            )));
        }
        Ok((claim, volume))
    }

    async fn check_node_affinity(&self, volume: &PersistentVolume) -> Result<(), VolumeError> {
        let has_affinity = volume
            .spec
            .as_ref()
            .is_some_and(|spec| spec.node_affinity.is_some());
        if !has_affinity {
            return Ok(());
        }
        let node: Node = self
            .client
            .get(&ResourceRef::cluster(NODES, self.node_name.as_str()))
            .await?
            .decode()
            .map_err(|error| VolumeError::Claim(format!("decoding the node: {error}")))?;
        let labels = node.metadata.labels.unwrap_or_default();
        if node_affinity_matches(volume, &self.node_name, &labels) {
            return Ok(());
        }
        Err(VolumeError::Claim(format!(
            "PersistentVolume {} has a node affinity that does not match this node",
            volume.metadata.name.as_deref().unwrap_or_default()
        )))
    }

    /// Makes the persistent volume behind `volume_name`, a volume of the pod, ready. A
    /// claim `created_for_pod` backs an ephemeral volume and has to be owned by the pod.
    pub(super) async fn set_up_claim(
        &self,
        pod: &Pod,
        volume_name: &str,
        claim_name: &str,
        read_only: bool,
        created_for_pod: bool,
        volumes: &mut PodVolumes,
    ) -> Result<MountedVolume, VolumeError> {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let (claim, volume) = self.bound_volume(namespace, claim_name).await?;
        // A claim that merely has the name of the pod's ephemeral volume is not the pod's.
        let owned = claim
            .metadata
            .owner_references
            .iter()
            .flatten()
            .any(|owner| {
                owner.controller == Some(true) && Some(&owner.uid) == pod.metadata.uid.as_ref()
            });
        if created_for_pod && !owned {
            return Err(VolumeError::Claim(format!(
                "PersistentVolumeClaim {namespace}/{claim_name} was not created for the pod"
            )));
        }
        let name = volume.metadata.name.clone().unwrap_or_default();
        let Some(spec) = volume.spec.as_ref() else {
            return Err(VolumeError::UnsupportedSource("unknown"));
        };
        crate::metrics::claim_bound(pod, claim_name, spec);
        let group = volume
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(GROUP))
            .and_then(|group| group.parse::<u32>().ok());
        if let Some(group) = group {
            volumes.groups.insert(volume_name.to_owned(), group);
        }
        let block = spec.volume_mode.as_deref() == Some("Block");
        let mounted = |path: PathBuf, relabel: bool| MountedVolume {
            path,
            read_only,
            block,
            relabel,
        };
        let selinux_label = self.selinux.mount_label(pod, volume_name)?;
        if !self.csi.is_published(uid, &name) {
            self.check_node_affinity(&volume).await?;
        }
        if block {
            volumes.devices.insert(volume_name.to_owned());
        }
        if let Some(source) = &spec.csi {
            let published = self
                .csi
                .set_up_persistent(pod, &volume, &claim, read_only, selinux_label)
                .await?;
            if let Some(growth) = published.growth {
                let node = &self.node_name;
                let (type_, reason, message) = match growth {
                    Growth::Done => (
                        "Normal",
                        "FileSystemResizeSuccessful",
                        format!(
                            "MountVolume.NodeExpandVolume succeeded for volume {name:?} {node}"
                        ),
                    ),
                    Growth::ReadOnly => (
                        WARNING,
                        "FileSystemResizeFailed",
                        format!(
                            "MountVolume.NodeExpandVolume failed for volume {name:?} requested \
                             read-only file system"
                        ),
                    ),
                };
                volumes.notices.push(Notice {
                    claim: Some(claim_reference(&claim)),
                    type_,
                    reason,
                    message,
                });
            }
            if let Some(wait) = published.refresh_in {
                volumes.refresh_within(wait);
            }
            let meter = Meter::Csi {
                driver: source.driver.clone(),
                volume_handle: published.volume_handle,
                path: published.path.clone(),
            };
            volumes.meter(volume_name, Some(claim_name), meter);
            return Ok(mounted(published.path, published.relabel));
        }
        if let Some(source) = &spec.host_path {
            check_host_path(&source.path, source.type_.as_deref().unwrap_or_default())?;
            return Ok(mounted(PathBuf::from(&source.path), false));
        }
        if let Some(source) = &spec.local {
            let fs_group = pod
                .spec
                .as_ref()
                .and_then(|s| s.security_context.as_ref())
                .filter(|_| !read_only)
                .cloned();
            let options = spec.mount_options.clone().unwrap_or_default();
            let volume = source.path.clone();
            // It may go through every file of the volume.
            let set_up = tokio::task::spawn_blocking(move || {
                local::set_up(&volume, block, &options, fs_group.as_ref())
            });
            set_up.await.unwrap_or_else(|error| {
                let error = std::io::Error::other(error);
                Err(io_error("setting up the local volume")(error))
            })?;
            let path = PathBuf::from(&source.path);
            let meter = if block {
                Meter::Device(path.clone())
            } else {
                Meter::Filesystem(path.clone())
            };
            volumes.meter(volume_name, Some(claim_name), meter);
            return Ok(mounted(path, !block && !read_only));
        }
        if let Some(source) = &spec.nfs {
            let target = pod_dir(&self.root_dir, uid)
                .map_err(io_error("placing the volume"))?
                .join("volumes")
                .join(nfs::PLUGIN_DIR)
                .join(&name);
            let mut options = spec.mount_options.clone().unwrap_or_default();
            if read_only || source.read_only == Some(true) {
                options.push("ro".to_owned());
            }
            let place = self.place(&target)?;
            nfs::mount(&source.server, &source.path, options, &place).await?;
            let meter = Meter::Filesystem(target.clone());
            volumes.meter(volume_name, Some(claim_name), meter);
            return Ok(mounted(target, false));
        }
        let disk = self
            .set_up_persistent_disk(pod, &volume, read_only, selinux_label)
            .await
            .map_err(|error| match error {
                VolumeError::San(SanError::OtherFilesystem(source)) => {
                    let volume = Box::new(volume_reference(&volume));
                    VolumeError::OtherFilesystem { volume, source }
                }
                error => error,
            })?;
        if let Some(mounted) = disk {
            let meter = if block {
                Meter::Device(mounted.path.clone())
            } else {
                Meter::Filesystem(mounted.path.clone())
            };
            volumes.meter(volume_name, Some(claim_name), meter);
            return Ok(mounted);
        }
        Err(VolumeError::UnsupportedSource(
            super::unsupported_persistent_source(spec),
        ))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn volume(terms: serde_json::Value) -> PersistentVolume {
        let mut body = json!({"metadata": {"name": "pv"}});
        body["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"] = terms;
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn node_affinity_of_a_volume() {
        let labels = BTreeMap::from([
            ("zone".to_owned(), "a".to_owned()),
            ("disks".to_owned(), "4".to_owned()),
        ]);
        let expression = |key: &str, operator: &str, values: &[&str]| json!([{"matchExpressions": [{"key": key, "operator": operator, "values": values}]}]);
        let cases = [
            ("in", expression("zone", "In", &["a", "b"]), true),
            (
                "not among the values",
                expression("zone", "In", &["b"]),
                false,
            ),
            ("not in", expression("zone", "NotIn", &["b"]), true),
            (
                "not in, but it is",
                expression("zone", "NotIn", &["a"]),
                false,
            ),
            ("exists", expression("zone", "Exists", &[]), true),
            ("missing label", expression("rack", "Exists", &[]), false),
            (
                "does not exist",
                expression("rack", "DoesNotExist", &[]),
                true,
            ),
            ("greater", expression("disks", "Gt", &["3"]), true),
            ("not less", expression("disks", "Lt", &["3"]), false),
            (
                "the node's name",
                json!([{"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["node-1"]}]}]),
                true,
            ),
            (
                "another node's name",
                json!([{"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["node-2"]}]}]),
                false,
            ),
            (
                "any term suffices",
                json!([
                    {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["b"]}]},
                    {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["a"]}]},
                ]),
                true,
            ),
            (
                "all requirements of a term",
                json!([{"matchExpressions": [
                    {"key": "zone", "operator": "In", "values": ["a"]},
                    {"key": "rack", "operator": "Exists"},
                ]}]),
                false,
            ),
            ("an empty term matches nothing", json!([{}]), false),
        ];
        for (name, terms, expected) in cases {
            assert_eq!(
                node_affinity_matches(&volume(terms), "node-1", &labels),
                expected,
                "{name}"
            );
        }
        let unrestricted: PersistentVolume =
            serde_json::from_value(json!({"metadata": {"name": "pv"}, "spec": {}})).unwrap();
        assert!(node_affinity_matches(&unrestricted, "node-1", &labels));
    }
}
