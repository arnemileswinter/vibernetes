//! The PersistentVolumeClaims a pod uses, as the storage controllers need to know them.

use serde::Deserialize;
use serde::de::IgnoredAny;
use v8s_api::client::Object;

use crate::attachdetach::san::{Fc, Iscsi};
use crate::framework::Informer;

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PodVolumes {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) spec: Spec,
    #[serde(default, deserialize_with = "nullable")]
    status: Status,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Spec {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) node_name: String,
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) volumes: Vec<Volume>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Volume {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) persistent_volume_claim: Option<ClaimSource>,
    #[serde(default)]
    pub(crate) ephemeral: Option<IgnoredAny>,
    #[serde(default)]
    pub(crate) iscsi: Option<Iscsi>,
    #[serde(default)]
    pub(crate) fc: Option<Fc>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClaimSource {
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) claim_name: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default, deserialize_with = "nullable")]
    phase: String,
    #[serde(default, deserialize_with = "nullable")]
    init_container_statuses: Vec<ContainerStatus>,
    #[serde(default, deserialize_with = "nullable")]
    container_statuses: Vec<ContainerStatus>,
    #[serde(default, deserialize_with = "nullable")]
    ephemeral_container_statuses: Vec<ContainerStatus>,
}

#[derive(Deserialize, Default)]
struct ContainerStatus {
    #[serde(default, deserialize_with = "nullable")]
    state: State,
}

#[derive(Deserialize, Default)]
struct State {
    #[serde(default)]
    terminated: Option<IgnoredAny>,
    #[serde(default)]
    waiting: Option<IgnoredAny>,
}

/// The claim a generic ephemeral volume of a pod stands for.
pub(crate) fn ephemeral_claim_name(pod: &str, volume: &str) -> String {
    format!("{pod}-{volume}")
}

impl PodVolumes {
    /// The pod's volumes that are claims, as `(volume, claim name, is ephemeral)`.
    pub(crate) fn claims<'a>(
        &'a self,
        pod: &'a str,
    ) -> impl Iterator<Item = (&'a Volume, String, bool)> {
        self.spec.volumes.iter().filter_map(move |volume| {
            if let Some(source) = &volume.persistent_volume_claim {
                Some((volume, source.claim_name.clone(), false))
            } else if volume.ephemeral.is_some() {
                Some((volume, ephemeral_claim_name(pod, &volume.name), true))
            } else {
                None
            }
        })
    }

    /// Whether the pod will never run a container again: it finished, or it is being deleted
    /// and no container is left running.
    pub(crate) fn is_terminated(&self, deleting: bool) -> bool {
        let stopped = |statuses: &[ContainerStatus]| {
            statuses
                .iter()
                .all(|s| s.state.terminated.is_some() || s.state.waiting.is_some())
        };
        matches!(&*self.status.phase, "Failed" | "Succeeded")
            || (deleting
                && stopped(&self.status.init_container_statuses)
                && stopped(&self.status.container_statuses)
                && stopped(&self.status.ephemeral_container_statuses))
    }
}

/// The pods of `namespace` with a volume that names the claim `claim`.
pub(crate) fn pods_using_claim(
    pods: &Informer,
    namespace: &str,
    claim: &str,
) -> Vec<(Object, PodVolumes)> {
    pods.in_namespace(namespace)
        .into_iter()
        .filter_map(|object| {
            let pod: PodVolumes = object.decode().ok()?;
            let uses = pod
                .claims(&object.meta.name)
                .any(|(_, name, _)| name == claim);
            uses.then_some((object, pod))
        })
        .collect()
}
