//! The features this node declares in its status, and what a pod needs of them. A pod
//! that needs one the node does not declare is not run here; the scheduler and the API
//! server decide by the same list.

use k8s_openapi::api::core::v1::{Pod, Volume};
use serde::Deserialize;
use serde::de::IgnoredAny;
use v8s_api::client::Object;

use super::actions::is_restartable_init;
use super::admission::Rejection;

/// By name, in order. Only what this agent does is named, and only what the cluster
/// around it does too: extra node resources of resource claims are counted here, but
/// no scheduler of ours accounts for them, so the node does not offer them.
pub(crate) const DECLARED: [&str; 7] = [
    "DRAOptionalNodeOperations",
    "ExtendWebSocketsToKubelet",
    "InPlacePodLevelResourcesVerticalScaling",
    "InPlacePodVerticalScalingInitContainers",
    "InPlacePodVerticalScalingMemoryBackedVolumes",
    "PodCertificateMLDSA",
    "RestartAllContainersOnContainerExits",
];

const EXTRA_NODE_ALLOCATABLE: &str = "DRAExtraNodeAllocatableResources";
const INIT_CONTAINER_RESIZE: &str = "InPlacePodVerticalScalingInitContainers";
const MEMORY_VOLUME_RESIZE: &str = "InPlacePodVerticalScalingMemoryBackedVolumes";

/// The part of a pod's status that tells of resources its claims add to the node's.
#[derive(Deserialize, Default)]
struct WithExtraResources {
    #[serde(default)]
    status: ExtraResources,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ExtraResources {
    #[serde(default)]
    extra_node_allocatable_resources: Vec<IgnoredAny>,
}

/// Whether the pod's containers are to get node resources out of its resource claims.
pub(crate) fn uses_extra_node_allocatable(object: &Object) -> bool {
    object
        .decode::<WithExtraResources>()
        .is_ok_and(|pod| !pod.status.extra_node_allocatable_resources.is_empty())
}

/// The features a pod needs of the node it runs on.
fn needed_to_run(uses_extra_node_allocatable: bool) -> Vec<&'static str> {
    uses_extra_node_allocatable
        .then_some(EXTRA_NODE_ALLOCATABLE)
        .into_iter()
        .collect()
}

fn memory_backed(volume: &Volume) -> Option<Option<&str>> {
    let empty_dir = volume.empty_dir.as_ref()?;
    (empty_dir.medium.as_deref() == Some("Memory"))
        .then(|| empty_dir.size_limit.as_ref().map(|limit| limit.0.as_str()))
}

/// The features the change from `old` to `new` needs of the node the pod runs on.
fn needed_for_update(old: &Pod, new: &Pod) -> Vec<&'static str> {
    let (Some(old), Some(new)) = (old.spec.as_ref(), new.spec.as_ref()) else {
        return Vec::new();
    };
    let mut needed = Vec::new();
    let resized_init = old
        .init_containers
        .iter()
        .flatten()
        .zip(new.init_containers.iter().flatten())
        .any(|(before, after)| {
            !is_restartable_init(before) && before.resources != after.resources
        });
    if resized_init {
        needed.push(INIT_CONTAINER_RESIZE);
    }
    let resized_volume = new.volumes.iter().flatten().any(|after| {
        let Some(limit) = memory_backed(after) else {
            return false;
        };
        old.volumes
            .iter()
            .flatten()
            .find(|before| before.name == after.name)
            .and_then(memory_backed)
            .is_some_and(|before| before != limit)
    });
    if resized_volume {
        needed.push(MEMORY_VOLUME_RESIZE);
    }
    needed
}

fn missing(needed: Vec<&'static str>, declared: &[&str]) -> Vec<&'static str> {
    needed
        .into_iter()
        .filter(|feature| !declared.contains(feature))
        .collect()
}

fn rejection(missing: &[&str]) -> Option<Rejection> {
    (!missing.is_empty()).then(|| Rejection {
        reason: "PodFeatureUnsupported".to_owned(),
        message: format!(
            "Pod requires node features that are not available: {}",
            missing.join(", ")
        ),
    })
}

/// Turns away a pod that needs a feature this node does not declare.
pub(crate) fn admit(uses_extra_node_allocatable: bool) -> Option<Rejection> {
    rejection(&missing(
        needed_to_run(uses_extra_node_allocatable),
        &DECLARED,
    ))
}

/// What to say of a change to a running pod that needs features this node does not
/// declare; `None` when it needs none.
pub(crate) fn update_warning(old: &Pod, new: &Pod) -> Option<String> {
    let missing = missing(needed_for_update(old, new), &DECLARED);
    (!missing.is_empty()).then(|| {
        format!(
            "Pod requires node features that are not available: {}",
            missing.join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn pod(spec: Value) -> Pod {
        serde_json::from_value(json!({"metadata": {"name": "p"}, "spec": spec})).unwrap()
    }

    #[test]
    fn the_declared_features_are_in_order() {
        assert!(DECLARED.is_sorted());
    }

    #[test]
    fn a_pod_that_needs_an_undeclared_feature_is_turned_away() {
        assert_eq!(admit(false), None);
        let rejection = admit(true).unwrap();
        assert_eq!(rejection.reason, "PodFeatureUnsupported");
        assert_eq!(
            rejection.message,
            "Pod requires node features that are not available: DRAExtraNodeAllocatableResources"
        );
    }

    #[test]
    fn updates_need_the_features_that_carry_them_out() {
        let with = |init_cpu: &str, limit: Value| {
            pod(json!({
                "initContainers": [{"name": "i", "image": "x",
                    "resources": {"requests": {"cpu": init_cpu}}}],
                "containers": [{"name": "a", "image": "x"}],
                "volumes": [{"name": "m", "emptyDir": limit}, {"name": "d", "emptyDir": {}}],
            }))
        };
        let memory = |limit: &str| json!({"medium": "Memory", "sizeLimit": limit});
        let before = with("1", memory("1Gi"));
        assert!(needed_for_update(&before, &before).is_empty());
        assert_eq!(
            needed_for_update(&before, &with("2", memory("1Gi"))),
            [INIT_CONTAINER_RESIZE]
        );
        assert_eq!(
            needed_for_update(&before, &with("1", memory("2Gi"))),
            [MEMORY_VOLUME_RESIZE]
        );
        assert_eq!(
            needed_for_update(&before, &with("1", json!({"medium": "Memory"}))),
            [MEMORY_VOLUME_RESIZE]
        );
        // Both are declared here, so no change of the kind is warned about.
        assert_eq!(update_warning(&before, &with("2", memory("2Gi"))), None);
    }
}
