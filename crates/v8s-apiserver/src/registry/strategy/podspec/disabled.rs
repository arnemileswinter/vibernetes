//! What feature gates that are off keep out of pods and pod templates: a field goes unless
//! the stored object uses it already.

use v8s_api::value::Value;

use super::super::access::{existing_mut, field, list, list_mut, remove, set, string};
use super::super::features;
use super::CONTAINER_LISTS;

const STATUS_LISTS: [&str; 3] = [
    "containerStatuses",
    "initContainerStatuses",
    "ephemeralContainerStatuses",
];

/// What pods said of their init containers before the spec had a field for them.
const INIT_CONTAINER_ANNOTATIONS: [&str; 4] = [
    "pod.beta.kubernetes.io/init-containers",
    "pod.alpha.kubernetes.io/init-containers",
    "pod.beta.kubernetes.io/init-container-statuses",
    "pod.alpha.kubernetes.io/init-container-statuses",
];

fn any_in(holder: Option<&Value>, lists: &[&str], uses: impl Fn(&Value) -> bool) -> bool {
    holder.is_some_and(|holder| lists.iter().any(|key| list(holder, key).iter().any(&uses)))
}

fn each_in(holder: &mut Value, lists: &[&str], mut change: impl FnMut(&mut Value)) {
    for key in lists {
        for element in list_mut(holder, key) {
            change(element);
        }
    }
}

/// Removes the annotations that no gate brings back.
pub(crate) fn drop_init_container_annotations(metadata: &mut Value) {
    if let Some(annotations) = existing_mut(metadata, "annotations") {
        for key in INIT_CONTAINER_ANNOTATIONS {
            remove(annotations, key);
        }
    }
}

/// Drops from the metadata and spec of a pod or of a pod template.
pub(crate) fn drop_disabled_fields(pod: &mut Value, old: Option<&Value>) {
    if let Some(metadata) = existing_mut(pod, "metadata") {
        drop_init_container_annotations(metadata);
    }
    if let Some(spec) = existing_mut(pod, "spec") {
        drop_from_spec(spec, old.and_then(|old| field(old, "spec")));
    }
}

fn drop_from_spec(spec: &mut Value, old: Option<&Value>) {
    let set_before = |key: &str| old.is_some_and(|old| field(old, key).is_some());
    if !features::GENERIC_WORKLOAD && !set_before("schedulingGroup") {
        remove(spec, "schedulingGroup");
    }
    if !features::EVICTION_REQUEST_API
        && old.is_none_or(|old| list(old, "evictionResponders").is_empty())
    {
        remove(spec, "evictionResponders");
    }
    // `Isolated` is left to validation, which refuses it: without the field the pod would
    // be on the network it asked to be kept from.
    if !features::NETWORK_ISOLATED_PODS
        && !set_before("podNetwork")
        && string(spec, "podNetwork") == "Default"
    {
        remove(spec, "podNetwork");
    }
    if !features::CGROUP_NAMESPACES_SUPPORT
        && !any_in(old, &CONTAINER_LISTS, |container| {
            field(container, "hostCgroupNamespace").is_some()
        })
    {
        each_in(spec, &CONTAINER_LISTS, |container| {
            remove(container, "hostCgroupNamespace");
        });
    }
    if !features::CGROUP_OPTIONS
        && !any_in(old, &CONTAINER_LISTS, |container| {
            field(container, "securityContext")
                .is_some_and(|context| field(context, "cgroupOptions").is_some())
        })
    {
        each_in(spec, &CONTAINER_LISTS, |container| {
            if let Some(context) = existing_mut(container, "securityContext") {
                remove(context, "cgroupOptions");
            }
        });
    }
    if !features::VOLUME_BIND_MOUNT_OPTIONS
        && !any_in(old, &CONTAINER_LISTS, |container| {
            list(container, "volumeMounts")
                .iter()
                .any(|mount| !list(mount, "bindMountOptions").is_empty())
        })
    {
        each_in(spec, &CONTAINER_LISTS, |container| {
            each_in(container, &["volumeMounts"], |mount| {
                remove(mount, "bindMountOptions");
            });
        });
    }
}

/// Drops from the status of a pod.
pub(crate) fn drop_disabled_status_fields(status: &mut Value, old: Option<&Value>) {
    if !features::IMAGE_VOLUME_WITH_DIGEST
        && !any_in(old, &STATUS_LISTS, |container| {
            list(container, "volumeMounts")
                .iter()
                .any(|mount| field(mount, "volumeStatus").is_some())
        })
    {
        each_in(status, &STATUS_LISTS, |container| {
            each_in(container, &["volumeMounts"], |mount| {
                remove(mount, "volumeStatus");
            });
        });
    }
    drop_volume_statuses(status, old);
}

fn has_host_phase(volume: &Value) -> bool {
    !string(volume, "hostPhase").is_empty()
}

fn has_health(volume: &Value) -> bool {
    field(volume, "healthStatus").is_some()
}

/// An entry goes with the last thing it says; one that only names its volume stays while
/// either field is allowed.
fn drop_volume_statuses(status: &mut Value, old: Option<&Value>) {
    let health = features::CSI_VOLUME_HEALTH || any_in(old, &["volumeStatuses"], has_health);
    let phase = features::DYNAMIC_NODE_LOCAL_EPHEMERAL_VOLUMES
        || any_in(old, &["volumeStatuses"], has_host_phase);
    if health && phase {
        return;
    }
    let mut kept = Vec::new();
    if health || phase {
        for volume in list(status, "volumeStatuses") {
            let mut left = volume.clone();
            if !health {
                remove(&mut left, "healthStatus");
            }
            if !phase {
                remove(&mut left, "hostPhase");
            }
            let said = has_health(volume) || has_host_phase(volume);
            if !said || has_health(&left) || has_host_phase(&left) {
                kept.push(left);
            }
        }
    }
    if kept.is_empty() {
        remove(status, "volumeStatuses");
    } else {
        set(status, "volumeStatuses", kept);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::super::fixture::Fixture;
    use super::*;

    /// What is left of `new` on a create or over `old`, and that `old` is only read.
    fn dropped(new: &Value, old: Option<&Value>) -> Value {
        let mut pod = new.clone();
        drop_disabled_fields(&mut pod, old);
        pod
    }

    fn status_dropped(new: &Value, old: Option<&Value>) -> Value {
        let mut status = new.clone();
        drop_disabled_status_fields(&mut status, old);
        status
    }

    /// Every pairing of a pod that uses a field with one that does not.
    fn kept_only_where_used(with: &Value, without: &Value) {
        assert_eq!(&dropped(with, None), without, "create");
        assert_eq!(&dropped(with, Some(without)), without, "first use");
        assert_eq!(&dropped(with, Some(with)), with, "used before");
        for old in [None, Some(without), Some(with)] {
            assert_eq!(&dropped(without, old), without, "unused");
        }
    }

    fn containers(init: &Value, main: &Value, ephemeral: &Value) -> Value {
        json!({"spec": {
            "initContainers": [init],
            "containers": [main],
            "ephemeralContainers": [ephemeral],
        }})
    }

    #[test]
    fn fields_of_the_spec() {
        for (key, value) in [
            ("schedulingGroup", json!({"podGroupName": "pg"})),
            (
                "evictionResponders",
                json!([{"name": "graceful-eviction.raspberry.io"}]),
            ),
        ] {
            let mut with = json!({"spec": {}});
            with["spec"][key] = value;
            kept_only_where_used(&with, &json!({"spec": {}}));
        }
    }

    #[test]
    fn the_host_cgroup_namespace() {
        kept_only_where_used(
            &containers(
                &json!({"name": "init", "hostCgroupNamespace": false}),
                &json!({"name": "ctr", "hostCgroupNamespace": true}),
                &json!({"name": "eph", "hostCgroupNamespace": true}),
            ),
            &containers(
                &json!({"name": "init"}),
                &json!({"name": "ctr"}),
                &json!({"name": "eph"}),
            ),
        );
    }

    #[test]
    fn cgroup_options() {
        let all = |context: &Value| {
            let container = json!({"name": "c", "securityContext": context});
            containers(&container, &container, &container)
        };
        let with = all(&json!({"cgroupOptions": {"mountMode": "ReadWrite"}}));
        let without = all(&json!({}));
        kept_only_where_used(&with, &without);
        for old in [
            json!({"cgroupOptions": {}}),
            json!({"cgroupOptions": {"mountMode": "ReadOnly"}}),
        ] {
            assert_eq!(dropped(&with, Some(&all(&old))), with);
        }
        let ephemeral_only = containers(
            &json!({"name": "c", "securityContext": {}}),
            &json!({"name": "c", "securityContext": {}}),
            &json!({"name": "c", "securityContext": {"cgroupOptions": {"mountMode": "ReadWrite"}}}),
        );
        assert_eq!(dropped(&with, Some(&ephemeral_only)), with);
        assert_eq!(dropped(&ephemeral_only, Some(&without)), without);
    }

    #[test]
    fn bind_mount_options() {
        let mounts = |mount: Value| {
            let container = json!({"name": "c", "volumeMounts": [mount]});
            containers(&container, &container, &container)
        };
        let with = mounts(json!({
            "name": "vol", "mountPath": "/mnt", "bindMountOptions": ["noexec"],
        }));
        let without = mounts(json!({"name": "vol", "mountPath": "/mnt"}));
        kept_only_where_used(&with, &without);
        let empty = mounts(json!({"name": "vol", "mountPath": "/mnt", "bindMountOptions": []}));
        assert_eq!(dropped(&with, Some(&empty)), without);
    }

    #[test]
    fn the_pod_network() {
        let pod = |network: Option<&str>| match network {
            Some(network) => json!({"spec": {"podNetwork": network}}),
            None => json!({"spec": {}}),
        };
        let (default, isolated) = (Some("Default"), Some("Isolated"));
        for (new, old, want) in [
            (default, None, None),
            (default, default, default),
            (default, isolated, default),
            (isolated, None, isolated),
            (None, None, None),
        ] {
            let old = old.map(|old| pod(Some(old)));
            assert_eq!(
                dropped(&pod(new), old.as_ref()),
                pod(want),
                "{new:?} {old:?}"
            );
        }
    }

    #[test]
    fn annotations_of_init_containers_always_go() {
        let mut annotations = json!({"kept": "yes"});
        for key in INIT_CONTAINER_ANNOTATIONS {
            annotations[key] = "[]".into();
        }
        let pod = json!({"metadata": {"annotations": annotations}});
        let want = json!({"metadata": {"annotations": {"kept": "yes"}}});
        assert_eq!(dropped(&pod, None), want);
        assert_eq!(dropped(&pod, Some(&pod)), want);
    }

    #[test]
    fn the_digest_of_an_image_volume() {
        for key in STATUS_LISTS {
            let status = |mount: Value| {
                let mut status = json!({});
                status[key] = json!([{"name": "c", "volumeMounts": [mount]}]);
                status
            };
            let with = status(json!({
                "name": "v", "volumeStatus": {"image": {"imageRef": "i@sha256:0"}},
            }));
            let without = status(json!({"name": "v"}));
            assert_eq!(status_dropped(&with, None), without, "{key}");
            assert_eq!(status_dropped(&with, Some(&without)), without, "{key}");
            assert_eq!(status_dropped(&with, Some(&with)), with, "{key}");
        }
    }

    #[test]
    fn the_message_of_a_device_stays() {
        let status = json!({"containerStatuses": [{"allocatedResourcesStatus": [{
            "name": "claim:gpu",
            "resources": [{"resourceID": "d", "health": "Unhealthy", "message": "too hot"}],
        }]}]});
        assert_eq!(status_dropped(&status, None), status);
    }

    #[test]
    fn volume_statuses() {
        let health = json!({"healthConditions": [
            {"status": "Healthy", "reason": "VolumeHealthy"},
        ]});
        let status = json!({"volumeStatuses": [
            {"name": "csi-only", "healthStatus": health},
            {"name": "dyn-only", "hostPhase": "Mounted"},
            {"name": "both", "healthStatus": health, "hostPhase": "Mounted"},
            {"name": "empty-only"},
        ]});
        let old_phase = json!({"volumeStatuses": [{"name": "v", "hostPhase": "Pending"}]});
        let old_health = json!({"volumeStatuses": [{"name": "v", "healthStatus": health}]});
        let name_only = json!({"volumeStatuses": [{"name": "v"}]});
        for old in [None, Some(&json!({})), Some(&name_only)] {
            assert_eq!(status_dropped(&status, old), json!({}));
            assert_eq!(status_dropped(&name_only, old), json!({}));
        }
        assert_eq!(
            status_dropped(&status, Some(&old_phase)),
            json!({"volumeStatuses": [
                {"name": "dyn-only", "hostPhase": "Mounted"},
                {"name": "both", "hostPhase": "Mounted"},
                {"name": "empty-only"},
            ]})
        );
        assert_eq!(
            status_dropped(&status, Some(&old_health)),
            json!({"volumeStatuses": [
                {"name": "csi-only", "healthStatus": health},
                {"name": "both", "healthStatus": health},
                {"name": "empty-only"},
            ]})
        );
    }

    #[tokio::test]
    async fn pods_and_every_template_go_through_it() {
        let container = json!({"name": "c", "image": "i", "hostCgroupNamespace": true});
        let labels = json!({"app": "x"});
        let template = |restart: &str| {
            json!({
                "metadata": {
                    "labels": labels,
                    "annotations": {"pod.beta.kubernetes.io/init-containers": "[]"},
                },
                "spec": {"containers": [container], "restartPolicy": restart},
            })
        };
        let selected = json!({
            "selector": {"matchLabels": labels}, "template": template("Always"),
        });
        let job = json!({"template": template("Never")});
        for (group, resource, kind, body, at) in [
            (
                "apps",
                "deployments",
                "Deployment",
                json!({"spec": selected}),
                "/spec/template",
            ),
            (
                "apps",
                "daemonsets",
                "DaemonSet",
                json!({"spec": selected}),
                "/spec/template",
            ),
            (
                "apps",
                "statefulsets",
                "StatefulSet",
                json!({"spec": selected}),
                "/spec/template",
            ),
            (
                "apps",
                "replicasets",
                "ReplicaSet",
                json!({"spec": selected}),
                "/spec/template",
            ),
            (
                "",
                "replicationcontrollers",
                "ReplicationController",
                json!({"spec": {"selector": labels, "template": template("Always")}}),
                "/spec/template",
            ),
            (
                "batch",
                "jobs",
                "Job",
                json!({"spec": job}),
                "/spec/template",
            ),
            (
                "batch",
                "cronjobs",
                "CronJob",
                json!({"spec": {"schedule": "0 0 * * *", "jobTemplate": {"spec": job}}}),
                "/spec/jobTemplate/spec/template",
            ),
            (
                "",
                "podtemplates",
                "PodTemplate",
                json!({"template": template("Always")}),
                "/template",
            ),
            ("", "pods", "Pod", template("Always"), ""),
        ] {
            let mut body = body;
            body["apiVersion"] = match group {
                "" => "v1".into(),
                group => format!("{group}/v1").into(),
            };
            body["kind"] = kind.into();
            body["metadata"]["name"] = "x".into();
            let f = Fixture::new(group, resource).await;
            let mut stored = f.create(body).await.unwrap();
            let gone = |object: &Value| {
                let pod = object.pointer(at).unwrap();
                pod.pointer("/spec/containers/0/hostCgroupNamespace")
                    .is_none()
                    && pod.pointer("/spec/containers/0/name").is_some()
                    && pod
                        .pointer("/metadata/annotations/pod.beta.kubernetes.io~1init-containers")
                        .is_none()
            };
            assert!(gone(&stored), "{resource}: {stored}");
            let pod = stored.pointer_mut(at).unwrap();
            pod["spec"]["containers"][0]["hostCgroupNamespace"] = true.into();
            let updated = f.update(None, &stored).await.unwrap();
            assert!(gone(&updated), "{resource}: {updated}");
        }
    }

    #[tokio::test]
    async fn the_status_of_a_pod_goes_through_it() {
        let f = Fixture::new("", "pods").await;
        let mut pod = f
            .create(json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "p"},
                "spec": {"containers": [{"name": "c", "image": "i"}]},
            }))
            .await
            .unwrap();
        pod["status"]["volumeStatuses"] = json!([{"name": "v", "hostPhase": "Mounted"}]);
        let updated = f.update(Some("status"), &pod).await.unwrap();
        assert_eq!(updated["status"].get("volumeStatuses"), None);
    }
}
