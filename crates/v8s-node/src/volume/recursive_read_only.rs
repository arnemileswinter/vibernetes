//! Volume mounts that are read-only together with everything mounted below them.

use k8s_openapi::api::core::v1::{Pod, VolumeMount};

use crate::cri::v1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum RecursiveReadOnlyError {
    #[error("volume {0:?} requested recursive read-only mode, but it is not read-only")]
    Writable(String),
    #[error(
        "volume {volume:?} requested recursive read-only mode, but it is not compatible with \
         propagation {propagation:?}"
    )]
    Propagation { volume: String, propagation: String },
    #[error(
        "volume {0:?} requested recursive read-only mode, but it is not supported by the runtime"
    )]
    Unsupported(String),
    #[error("unknown recursive read-only mode {0:?}")]
    UnknownMode(String),
}

fn requested(mount: &VolumeMount) -> Option<&str> {
    mount
        .recursive_read_only
        .as_deref()
        .filter(|mode| *mode != "Disabled")
}

/// Whether any mount of the pod asks for the recursive mode.
pub(crate) fn wanted(pod: &Pod) -> bool {
    pod.spec.iter().any(|spec| {
        let containers = spec
            .containers
            .iter()
            .chain(spec.init_containers.iter().flatten())
            .map(|container| &container.volume_mounts);
        let ephemeral = spec
            .ephemeral_containers
            .iter()
            .flatten()
            .map(|container| &container.volume_mounts);
        containers
            .chain(ephemeral)
            .flat_map(|mounts| mounts.iter().flatten())
            .any(|mount| requested(mount).is_some())
    })
}

/// Whether the runtime's `handler` can mount this way, by what the runtime reported about
/// its handlers. A handler it did not report supports nothing.
pub(crate) fn supported(handlers: &[v1::RuntimeHandler], handler: &str) -> bool {
    handlers
        .iter()
        .find(|known| known.name == handler)
        .and_then(|known| known.features.as_ref())
        .is_some_and(|features| features.recursive_read_only_mounts)
}

/// Whether `mount` is to be read-only recursively on a runtime that can do so or not.
pub(crate) fn resolve(
    mount: &VolumeMount,
    supported: bool,
) -> Result<bool, RecursiveReadOnlyError> {
    let Some(mode) = requested(mount) else {
        return Ok(false);
    };
    let volume = || mount.name.clone();
    if mount.read_only != Some(true) {
        return Err(RecursiveReadOnlyError::Writable(volume()));
    }
    if let Some(propagation) = mount.mount_propagation.as_deref()
        && propagation != "None"
    {
        return Err(RecursiveReadOnlyError::Propagation {
            volume: volume(),
            propagation: propagation.to_owned(),
        });
    }
    match mode {
        "IfPossible" => Ok(supported),
        "Enabled" if supported => Ok(true),
        "Enabled" => Err(RecursiveReadOnlyError::Unsupported(volume())),
        other => Err(RecursiveReadOnlyError::UnknownMode(other.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn the_mode_follows_the_mount_and_the_runtime() {
        let resolved = |mut mount: Value, supported: bool| {
            mount["name"] = json!("v");
            mount["mountPath"] = json!("/v");
            let mount: VolumeMount = serde_json::from_value(mount).unwrap();
            resolve(&mount, supported).map_err(|error| error.to_string())
        };
        for (mount, supported, want) in [
            (json!({}), true, false),
            (json!({"readOnly": true}), true, false),
            (
                json!({"readOnly": true, "recursiveReadOnly": "Disabled"}),
                true,
                false,
            ),
            (
                json!({"readOnly": true, "recursiveReadOnly": "IfPossible"}),
                true,
                true,
            ),
            (
                json!({"readOnly": true, "recursiveReadOnly": "IfPossible"}),
                false,
                false,
            ),
            (
                json!({"readOnly": true, "recursiveReadOnly": "IfPossible", "mountPropagation": "None"}),
                true,
                true,
            ),
            (
                json!({"readOnly": true, "recursiveReadOnly": "Enabled"}),
                true,
                true,
            ),
            (
                json!({"readOnly": true, "recursiveReadOnly": "Enabled", "mountPropagation": "None"}),
                true,
                true,
            ),
        ] {
            assert_eq!(resolved(mount.clone(), supported), Ok(want), "{mount}");
        }
        for mode in ["IfPossible", "Enabled"] {
            for propagation in ["HostToContainer", "Bidirectional"] {
                let mount = json!({"readOnly": true, "recursiveReadOnly": mode,
                    "mountPropagation": propagation});
                assert_eq!(
                    resolved(mount, true).unwrap_err(),
                    format!(
                        "volume \"v\" requested recursive read-only mode, but it is not \
                         compatible with propagation {propagation:?}"
                    )
                );
            }
            for supported in [true, false] {
                assert_eq!(
                    resolved(json!({"recursiveReadOnly": mode}), supported).unwrap_err(),
                    "volume \"v\" requested recursive read-only mode, but it is not read-only"
                );
            }
        }
        assert_eq!(
            resolved(
                json!({"readOnly": true, "recursiveReadOnly": "Enabled"}),
                false
            )
            .unwrap_err(),
            "volume \"v\" requested recursive read-only mode, but it is not supported by the \
             runtime"
        );
        assert_eq!(
            resolved(json!({"readOnly": true, "recursiveReadOnly": "foo"}), true).unwrap_err(),
            "unknown recursive read-only mode \"foo\""
        );
    }

    #[test]
    fn support_is_that_of_the_handler() {
        let handler = |name: &str, recursive_read_only_mounts| v1::RuntimeHandler {
            name: name.to_owned(),
            features: Some(v1::RuntimeHandlerFeatures {
                recursive_read_only_mounts,
                ..Default::default()
            }),
        };
        let handlers = [
            handler("", true),
            handler("old", false),
            v1::RuntimeHandler {
                name: "silent".to_owned(),
                features: None,
            },
        ];
        assert!(supported(&handlers, ""));
        assert!(!supported(&handlers, "old"));
        assert!(!supported(&handlers, "silent"));
        assert!(!supported(&handlers, "unknown"));
        assert!(!supported(&[], ""));
    }

    #[test]
    fn a_pod_wants_it_with_any_of_its_containers() {
        let pod = |spec: Value| -> Pod { serde_json::from_value(json!({"spec": spec})).unwrap() };
        let containers = |mode: &str| {
            json!([{"name": "a", "volumeMounts": [
                {"name": "v", "mountPath": "/v", "recursiveReadOnly": mode}]}])
        };
        assert!(!wanted(&Pod::default()));
        assert!(!wanted(&pod(json!({"containers": containers("Disabled")}))));
        assert!(wanted(&pod(json!({"containers": containers("Enabled")}))));
        assert!(wanted(&pod(
            json!({"containers": [], "initContainers": containers("IfPossible")})
        )));
        assert!(wanted(&pod(
            json!({"containers": [], "ephemeralContainers": containers("IfPossible")})
        )));
    }
}
