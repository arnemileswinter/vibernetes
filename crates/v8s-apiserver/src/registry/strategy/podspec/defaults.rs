//! Defaults of a pod spec, of a pod template and of a whole pod.

use v8s_api::value::Value;

use super::super::access::{
    child_mut, default_to, existing_mut, int, is_true, list, list_mut, remove, set, string,
};
use super::super::features;
use super::super::resources::quantity;
use super::{containers, volumes};

const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];

/// Rounds every quantity of the `ResourceList` field up to whole milli-units, the finest
/// grain the API keeps.
fn round_resource_list(holder: &mut Value, key: &str) {
    let Some(entries) = holder.get_mut(key).and_then(Value::as_object_mut) else {
        return;
    };
    for value in entries.values_mut() {
        if let Some(mut rounded) = quantity(value)
            && !rounded.round_up(v8s_api::quantity::MILLI)
        {
            *value = rounded.to_string().into();
        }
    }
}

/// Fills in every default of a `PodSpec`, its containers and its volumes: what upstream
/// applies to the spec of a pod and of a pod template alike.
pub(crate) fn set_defaults(spec: &mut Value) {
    if !spec.is_object() {
        return;
    }
    let account = match (
        string(spec, "serviceAccountName"),
        string(spec, "serviceAccount"),
    ) {
        ("", deprecated) => deprecated.to_owned(),
        (name, _) => name.to_owned(),
    };
    if !account.is_empty() {
        set(spec, "serviceAccountName", account.clone());
        set(spec, "serviceAccount", account);
    }
    default_to(spec, "dnsPolicy", "ClusterFirst");
    default_to(spec, "restartPolicy", "Always");
    child_mut(spec, "securityContext");
    default_to(spec, "terminationGracePeriodSeconds", 30);
    default_to(spec, "schedulerName", "default-scheduler");
    for volume in list_mut(spec, "volumes") {
        volumes::set_defaults(volume);
    }
    for key in CONTAINER_LISTS {
        for container in list_mut(spec, key) {
            containers::set_defaults(container);
        }
    }
    round_resource_list(spec, "overhead");
    if let Some(resources) = existing_mut(spec, "resources") {
        round_resource_list(resources, "limits");
        round_resource_list(resources, "requests");
    }
}

/// Removes from a pod spec what a feature gate that is off keeps out of it, unless the
/// stored spec holds it already.
pub(crate) fn drop_disabled_fields(spec: &mut Value, old_spec: Option<&Value>) {
    let in_use =
        old_spec.is_some_and(|old| old.get("schedulingGroup").is_some_and(|g| !g.is_null()));
    if !features::GENERIC_WORKLOAD && !in_use {
        remove(spec, "schedulingGroup");
    }
}

/// Fills in the defaults of a `PodTemplateSpec`.
pub(crate) fn set_template_defaults(template: &mut Value) {
    if let Some(spec) = template.get_mut("spec") {
        drop_disabled_fields(spec, None);
        set_defaults(spec);
    }
}

/// Fills in every default of a `Pod`: those of its spec, those upstream applies to pods
/// but not to templates, and the pair of `status.podIP` and `status.podIPs`.
pub(crate) fn set_pod_defaults(pod: &mut Value) {
    if let Some(spec) = existing_mut(pod, "spec") {
        if int(spec, "terminationGracePeriodSeconds").is_some_and(|grace| grace < 0) {
            set(spec, "terminationGracePeriodSeconds", 1);
        }
        let host_network = is_true(spec, "hostNetwork");
        for key in ["containers", "initContainers"] {
            for container in list_mut(spec, key) {
                containers::default_requests_from_limits(container);
                if host_network {
                    containers::default_host_network_ports(container);
                }
            }
        }
        default_to(spec, "enableServiceLinks", true);
        if features::H2C_CONTAINER_PROBE {
            for key in CONTAINER_LISTS {
                for container in list_mut(spec, key) {
                    containers::default_http_probe_protocol(container);
                }
            }
        }
        set_defaults(spec);
    }
    if let Some(status) = existing_mut(pod, "status") {
        let ip = string(status, "podIP").to_owned();
        let first = list(status, "podIPs")
            .first()
            .map(|entry| string(entry, "ip").to_owned());
        match (ip.is_empty(), first) {
            (false, first) if first.as_deref() != Some(&ip) => {
                set(status, "podIPs", serde_json::json!([{ "ip": ip }]));
            }
            (true, Some(first)) => set(status, "podIP", first),
            _ => {}
        }
    }
}
