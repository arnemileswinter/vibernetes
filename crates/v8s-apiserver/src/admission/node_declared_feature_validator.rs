use std::collections::HashMap;

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::pod_resize_validator::changes_bound_pod;
use super::{Operation, Outcome, Plugin, Request};

static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const NODE_ALLOCATABLE_FEATURE: &str = "DRAExtraNodeAllocatableResources";

/// An update of a bound pod that needs something of its node must find the node
/// declaring it in `status.declaredFeatures`; so must a ResourceSlice whose devices
/// add to what a node can allocate.
pub struct NodeDeclaredFeatureValidator;

fn list<'a>(holder: &'a Value, pointer: &str) -> impl Iterator<Item = &'a Value> {
    holder
        .pointer(pointer)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn containers<'a>(
    pod: &'a Value,
    kinds: &'static [&'static str],
) -> impl Iterator<Item = &'a Value> {
    kinds.iter().flat_map(move |kind| {
        pod.pointer("/spec")
            .and_then(|spec| spec.get(*kind))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    })
}

const RUNNING: &[&str] = &["containers", "initContainers"];
const ALL: &[&str] = &["containers", "initContainers", "ephemeralContainers"];

fn names<'a>(pod: &'a Value, pointer: &str) -> Vec<&'a str> {
    list(pod, pointer)
        .map(|item| item.get("name").and_then(Value::as_str).unwrap_or(""))
        .collect()
}

fn is_sidecar(container: &Value) -> bool {
    container.get("restartPolicy").and_then(Value::as_str) == Some("Always")
}

fn memory_volume(volume: &Value) -> Option<&Value> {
    volume
        .get("emptyDir")
        .filter(|dir| dir.get("medium").and_then(Value::as_str) == Some("Memory"))
}

fn quantity(value: Option<&Value>) -> Option<v8s_api::quantity::Quantity> {
    value?.as_str()?.parse().ok()
}

/// A feature of a node a pod can depend on: whether the pod as it is to be placed
/// needs it, and whether a change of the pod needs it.
struct Feature {
    name: &'static str,
    placed: fn(&Value) -> bool,
    updated: fn(&Value, &Value) -> bool,
}

fn never(_: &Value) -> bool {
    false
}

fn unchanged(_: &Value, _: &Value) -> bool {
    false
}

/// By name, as the names are reported.
const FEATURES: &[Feature] = &[
    Feature {
        name: "CgroupNamespacesSupport",
        placed: |pod| {
            containers(pod, RUNNING)
                .any(|c| c.get("hostCgroupNamespace").is_some_and(|v| !v.is_null()))
        },
        updated: unchanged,
    },
    Feature {
        name: "CgroupOptions",
        placed: |pod| {
            containers(pod, ALL).any(|c| {
                c.pointer("/securityContext/cgroupOptions/mountMode")
                    .is_some_and(|mode| !mode.is_null())
            })
        },
        updated: unchanged,
    },
    Feature {
        name: NODE_ALLOCATABLE_FEATURE,
        placed: |pod| {
            list(pod, "/status/extraNodeAllocatableResources")
                .next()
                .is_some()
        },
        updated: unchanged,
    },
    Feature {
        name: "DRAOptionalNodeOperations",
        placed: never,
        updated: unchanged,
    },
    Feature {
        name: "DynamicContainers",
        placed: never,
        updated: |old, new| names(old, "/spec/containers") != names(new, "/spec/containers"),
    },
    Feature {
        name: "DynamicNodeLocalEphemeralVolumes",
        placed: never,
        updated: |old, new| names(old, "/spec/volumes") != names(new, "/spec/volumes"),
    },
    Feature {
        name: "ExtendWebSocketsToKubelet",
        placed: never,
        updated: unchanged,
    },
    Feature {
        name: "InPlacePodLevelResourcesVerticalScaling",
        placed: never,
        updated: |old, new| {
            let resources = |pod: &Value| {
                pod.pointer("/spec/resources")
                    .filter(|r| !r.is_null())
                    .cloned()
            };
            resources(old) != resources(new)
        },
    },
    Feature {
        name: "InPlacePodVerticalScalingInitContainers",
        placed: never,
        updated: |old, new| {
            let after: Vec<&Value> = list(new, "/spec/initContainers").collect();
            list(old, "/spec/initContainers")
                .enumerate()
                .any(|(index, before)| {
                    !is_sidecar(before)
                        && after.get(index).and_then(|c| c.get("resources"))
                            != before.get("resources")
                })
        },
    },
    Feature {
        name: "InPlacePodVerticalScalingMemoryBackedVolumes",
        placed: never,
        updated: |old, new| {
            let mut named = HashMap::new();
            for volume in list(old, "/spec/volumes") {
                named.entry(volume.get("name")).or_insert(volume);
            }
            list(new, "/spec/volumes").any(|volume| {
                let Some(after) = memory_volume(volume) else {
                    return false;
                };
                let before = named
                    .get(&volume.get("name"))
                    .copied()
                    .and_then(memory_volume);
                before.is_some_and(|before| {
                    quantity(before.get("sizeLimit")) != quantity(after.get("sizeLimit"))
                })
            })
        },
    },
    Feature {
        name: "NetworkIsolatedPods",
        placed: |pod| pod.pointer("/spec/podNetwork").and_then(Value::as_str) == Some("Isolated"),
        updated: unchanged,
    },
    Feature {
        name: "PerPodPIDLimit",
        placed: |pod| pod.pointer("/spec/resources/limits/pids").is_some(),
        updated: unchanged,
    },
    Feature {
        name: "PodCertificateMLDSA",
        placed: |pod| {
            list(pod, "/spec/volumes")
                .flat_map(|volume| list(volume, "/projected/sources"))
                .filter_map(|source| source.pointer("/podCertificate/keyType")?.as_str())
                .any(|key| matches!(key, "MLDSA44" | "MLDSA65" | "MLDSA87"))
        },
        updated: unchanged,
    },
    Feature {
        name: "RestartAllContainersOnContainerExits",
        placed: |pod| {
            containers(pod, RUNNING)
                .flat_map(|c| list(c, "/restartPolicyRules"))
                .any(|rule| {
                    rule.get("action").and_then(Value::as_str) == Some("RestartAllContainers")
                })
        },
        updated: unchanged,
    },
    Feature {
        name: "SecurityProfileOCI",
        placed: |pod| {
            let oci = |holder: &Value| {
                holder
                    .pointer("/securityContext/seccompProfile/type")
                    .and_then(Value::as_str)
                    == Some("OCI")
            };
            pod.get("spec").is_some_and(oci) || containers(pod, ALL).any(oci)
        },
        updated: unchanged,
    },
    Feature {
        name: "UserNamespacesHostNetworkSupport",
        placed: |pod| {
            pod.pointer("/spec/hostNetwork").and_then(Value::as_bool) == Some(true)
                && pod.pointer("/spec/hostUsers").and_then(Value::as_bool) == Some(false)
        },
        updated: unchanged,
    },
    Feature {
        name: "VolumeBindMountOptions",
        placed: |pod| {
            containers(pod, ALL)
                .flat_map(|c| list(c, "/volumeMounts"))
                .any(|mount| list(mount, "/bindMountOptions").next().is_some())
        },
        updated: unchanged,
    },
];

/// The features the update of a pod needs of the node the pod runs on: those the
/// change itself needs and those the pod newly depends on.
pub(super) fn required(old: &Value, new: &Value) -> Vec<&'static str> {
    FEATURES
        .iter()
        .filter(|feature| {
            (feature.updated)(old, new) || ((feature.placed)(new) && !(feature.placed)(old))
        })
        .map(|feature| feature.name)
        .collect()
}

fn declares(node: &Value, feature: &str) -> bool {
    list(node, "/status/declaredFeatures").any(|declared| declared.as_str() == Some(feature))
}

impl NodeDeclaredFeatureValidator {
    fn node(request: &Request<'_>, object: &Value, name: &str) -> Result<Value, Status> {
        request
            .get(&NODES, None, name)
            .map_err(|e| {
                request.forbidden(
                    object,
                    format_args!("failed to get node {name:?}: {}", e.message),
                )
            })?
            .ok_or_else(|| request.forbidden(object, format_args!("node {name:?} not found")))
    }

    fn validate_pod(request: &Request<'_>, pod: &Value) -> Result<(), Status> {
        if request.operation != Operation::Update
            || !matches!(request.subresource, "" | "resize" | "dynamic")
            || !changes_bound_pod(pod, request.old_object)
        {
            return Ok(());
        }
        let Some(old) = request.old_object else {
            return Ok(());
        };
        let required = required(old, pod);
        if required.is_empty() {
            return Ok(());
        }
        let name = pod
            .pointer("/spec/nodeName")
            .and_then(Value::as_str)
            .unwrap_or("");
        let node = Self::node(request, pod, name)?;
        let missing: Vec<&str> = required
            .into_iter()
            .filter(|feature| !declares(&node, feature))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(request.forbidden(
            pod,
            format_args!(
                "pod update requires features {} which are not available on node {name:?}",
                missing.join(", ")
            ),
        ))
    }

    /// Every node a device with `nodeAllocatableResources` maps to must declare that
    /// it accounts for them.
    fn validate_slice(request: &Request<'_>, slice: &Value) -> Result<(), Status> {
        if !matches!(request.operation, Operation::Create | Operation::Update) {
            return Ok(());
        }
        let spec = slice.get("spec").unwrap_or(&Value::Null);
        let per_device = spec.get("perDeviceNodeSelection").and_then(Value::as_bool) == Some(true);
        let unsupported = |node: &Value| {
            let name = node
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            request.forbidden(
                slice,
                format_args!("node {name:?} does not support {NODE_ALLOCATABLE_FEATURE} feature"),
            )
        };
        let mut nodes: Option<Vec<Value>> = None;
        for device in list(spec, "/devices") {
            let adds = device.get("nodeAllocatableResources").is_some_and(|added| {
                added.as_object().is_some_and(|map| !map.is_empty())
                    || added.as_array().is_some_and(|items| !items.is_empty())
            });
            if !adds {
                continue;
            }
            let device_name = device.get("name").and_then(Value::as_str).unwrap_or("");
            let holder = if per_device { device } else { spec };
            let single = holder.get("nodeName").and_then(Value::as_str).unwrap_or("");
            let selector = holder
                .get("nodeSelector")
                .filter(|selector| selector.is_object());
            let all = holder.get("allNodes").and_then(Value::as_bool) == Some(true);
            if !single.is_empty() {
                let node = request
                    .get(&NODES, None, single)
                    .map_err(|e| {
                        request.forbidden(
                            slice,
                            format_args!(
                                "failed to get node {single:?} for device {device_name:?}: {}",
                                e.message
                            ),
                        )
                    })?
                    .ok_or_else(|| {
                        request.forbidden(
                            slice,
                            format_args!("node {single:?} not found for device {device_name:?}"),
                        )
                    })?;
                if !declares(&node, NODE_ALLOCATABLE_FEATURE) {
                    return Err(unsupported(&node));
                }
                continue;
            }
            if selector.is_none() && !all {
                return Err(request.forbidden(
                    slice,
                    format_args!(
                        "device {device_name:?} in ResourceSlice has NodeAllocatableResources but \
                         does not map to any nodes"
                    ),
                ));
            }
            let listed = match &mut nodes {
                Some(listed) => listed,
                None => nodes.insert(request.list(&NODES, None).map_err(|e| {
                    request.forbidden(
                        slice,
                        format_args!(
                            "failed to list nodes for device {device_name:?}: {}",
                            e.message
                        ),
                    )
                })?),
            };
            for node in listed.iter() {
                let selected = match selector {
                    Some(selector) => node_selector_matches(selector, node),
                    None => all,
                };
                if selected && !declares(node, NODE_ALLOCATABLE_FEATURE) {
                    return Err(unsupported(node));
                }
            }
        }
        Ok(())
    }
}

/// Whether a core `NodeSelector` selects the node: any of its terms, each by all of
/// its label and field requirements. A term without requirements selects nothing.
pub(super) fn node_selector_matches(selector: &Value, node: &Value) -> bool {
    let label = |key: &str| {
        node.pointer("/metadata/labels")
            .and_then(|labels| labels.get(key))
            .and_then(Value::as_str)
    };
    let field = |key: &str| match key {
        "metadata.name" => node.pointer("/metadata/name").and_then(Value::as_str),
        _ => None,
    };
    let holds = |requirement: &Value, value: Option<&str>| {
        let values: Vec<&str> = list(requirement, "/values")
            .filter_map(Value::as_str)
            .collect();
        let number = |text: &str| text.parse::<i64>().ok();
        match requirement
            .get("operator")
            .and_then(Value::as_str)
            .unwrap_or("")
        {
            "In" => value.is_some_and(|value| values.contains(&value)),
            "NotIn" => value.is_none_or(|value| !values.contains(&value)),
            "Exists" => value.is_some(),
            "DoesNotExist" => value.is_none(),
            "Gt" => matches!(
                (value.and_then(number), values.first().copied().and_then(number)),
                (Some(have), Some(bound)) if have > bound
            ),
            "Lt" => matches!(
                (value.and_then(number), values.first().copied().and_then(number)),
                (Some(have), Some(bound)) if have < bound
            ),
            _ => false,
        }
    };
    fn key(requirement: &Value) -> &str {
        requirement.get("key").and_then(Value::as_str).unwrap_or("")
    }
    list(selector, "/nodeSelectorTerms").any(|term| {
        let expressions: Vec<&Value> = list(term, "/matchExpressions").collect();
        let fields: Vec<&Value> = list(term, "/matchFields").collect();
        (!expressions.is_empty() || !fields.is_empty())
            && expressions.iter().all(|r| holds(r, label(key(r))))
            && fields.iter().all(|r| holds(r, field(key(r))))
    })
}

impl Plugin for NodeDeclaredFeatureValidator {
    fn name(&self) -> &'static str {
        "NodeDeclaredFeatureValidator"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.is_resource("", "pods") {
            Self::validate_pod(request, object)
        } else if request.is_resource("resource.k8s.io", "resourceslices")
            && request.subresource.is_empty()
        {
            Self::validate_slice(request, object)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn pod() -> Value {
        json!({
            "metadata": {"name": "p"},
            "spec": {
                "nodeName": "n",
                "initContainers": [
                    {"name": "init", "resources": {"requests": {"cpu": "1"}}},
                    {"name": "side", "restartPolicy": "Always", "resources": {"requests": {"cpu": "1"}}},
                ],
                "containers": [{"name": "c", "resources": {"requests": {"cpu": "1"}}}],
                "volumes": [{"name": "scratch", "emptyDir": {"medium": "Memory", "sizeLimit": "1Gi"}}],
            },
        })
    }

    #[test]
    fn a_plain_resize_needs_nothing_of_the_node() {
        let old = pod();
        let mut new = old.clone();
        new["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "2".into();
        new["spec"]["initContainers"][1]["resources"]["requests"]["cpu"] = "2".into();
        assert!(required(&old, &new).is_empty());
    }

    #[test]
    fn each_kind_of_change_names_its_feature() {
        let old = pod();
        let mut init = old.clone();
        init["spec"]["initContainers"][0]["resources"]["requests"]["cpu"] = "2".into();
        assert_eq!(
            required(&old, &init),
            ["InPlacePodVerticalScalingInitContainers"]
        );

        let mut pod_level = old.clone();
        pod_level["spec"]["resources"] = json!({"requests": {"cpu": "4"}});
        assert_eq!(
            required(&old, &pod_level),
            ["InPlacePodLevelResourcesVerticalScaling"]
        );

        let mut volume = old.clone();
        volume["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = "2Gi".into();
        assert_eq!(
            required(&old, &volume),
            ["InPlacePodVerticalScalingMemoryBackedVolumes"]
        );
        // The same size written differently is no change.
        volume["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = "1024Mi".into();
        assert!(required(&old, &volume).is_empty());

        let mut added = old.clone();
        added["spec"]["containers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "late"}));
        assert_eq!(required(&old, &added), ["DynamicContainers"]);
    }

    #[test]
    fn what_the_pod_already_depended_on_is_not_asked_again() {
        let mut old = pod();
        old["spec"]["hostNetwork"] = true.into();
        let mut new = old.clone();
        new["spec"]["hostUsers"] = false.into();
        assert_eq!(required(&old, &new), ["UserNamespacesHostNetworkSupport"]);
        assert!(required(&new, &new).is_empty());
    }

    #[test]
    fn node_selectors_select_by_any_term_and_all_of_its_requirements() {
        let node = json!({"metadata": {"name": "n", "labels": {"zone": "a", "cores": "8"}}});
        let terms = |terms: Value| json!({"nodeSelectorTerms": terms});
        let zone = |zone: &str| json!({"key": "zone", "operator": "In", "values": [zone]});
        assert!(node_selector_matches(
            &terms(json!([{"matchExpressions": [zone("b")]}, {"matchExpressions": [zone("a")]}])),
            &node
        ));
        assert!(!node_selector_matches(
            &terms(json!([{"matchExpressions": [zone("a"), zone("b")]}])),
            &node
        ));
        assert!(node_selector_matches(
            &terms(json!([{
                "matchExpressions": [{"key": "cores", "operator": "Gt", "values": ["4"]}],
                "matchFields": [{"key": "metadata.name", "operator": "In", "values": ["n"]}],
            }])),
            &node
        ));
        assert!(!node_selector_matches(&terms(json!([{}])), &node));
    }
}
