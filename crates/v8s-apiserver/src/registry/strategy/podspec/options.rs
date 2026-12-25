//! What a pod spec may keep because the spec it replaces already has it.

use std::collections::BTreeMap;

use v8s_api::meta::validation::is_label_value;
use v8s_api::status::field::Path;
use v8s_api::value::Value;

use super::super::access::{boolean, field, is_true, list, map, string};
use super::super::apimachinery::label_selector;
use super::super::features;
use super::super::resources::{huge_page_value_error, is_huge_page, resource_list};
use super::scheduling::{
    validate_match_label_keys_and_mismatch_label_keys, validate_pod_affinity_term_selector,
};
use super::security::{has_valid_deletion_cost, validate_host_sysctl};
use super::{Options, containers, volumes};

fn all_containers(spec: &Value) -> impl Iterator<Item = &Value> {
    ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .flat_map(move |key| list(spec, key))
}

fn resources_of(holder: &Value) -> &Value {
    holder.get("resources").unwrap_or(&Value::Null)
}

fn has_indivisible_huge_pages_value(holder: &Value, key: &str) -> bool {
    resource_list(holder, key).any(|(name, quantity)| {
        is_huge_page(name) && huge_page_value_error(name, &quantity).is_some()
    })
}

fn uses_indivisible_huge_pages_values(spec: &Value) -> bool {
    all_containers(spec)
        .map(resources_of)
        .chain([resources_of(spec)])
        .any(|r| {
            has_indivisible_huge_pages_value(r, "limits")
                || has_indivisible_huge_pages_value(r, "requests")
        })
        || has_indivisible_huge_pages_value(spec, "overhead")
}

fn pod_affinity_terms(spec: &Value) -> impl Iterator<Item = &Value> {
    ["podAffinity", "podAntiAffinity"]
        .into_iter()
        .filter_map(|key| field(spec, "affinity").and_then(|a| field(a, key)))
        .flat_map(|affinity| {
            let required = list(affinity, "requiredDuringSchedulingIgnoredDuringExecution").iter();
            let preferred = list(affinity, "preferredDuringSchedulingIgnoredDuringExecution")
                .iter()
                .filter_map(|weighted| weighted.get("podAffinityTerm"));
            required.chain(preferred)
        })
}

fn has_invalid_label_value_in_affinity_selector(spec: &Value) -> bool {
    pod_affinity_terms(spec)
        .any(|term| !validate_pod_affinity_term_selector(term, false, &Path::default()).is_empty())
}

/// Whether a `matchExpressions` value of any term of the `NodeSelector` is not a valid
/// label value.
pub(crate) fn node_selector_has_invalid_label_value(selector: &Value) -> bool {
    list(selector, "nodeSelectorTerms")
        .iter()
        .flat_map(|term| list(term, "matchExpressions"))
        .flat_map(|requirement| list(requirement, "values"))
        .any(|value| !is_label_value(value.as_str().unwrap_or_default()).is_empty())
}

fn has_invalid_label_value_in_required_node_affinity(spec: &Value) -> bool {
    field(spec, "affinity")
        .and_then(|a| field(a, "nodeAffinity"))
        .and_then(|n| field(n, "requiredDuringSchedulingIgnoredDuringExecution"))
        .is_some_and(node_selector_has_invalid_label_value)
}

fn has_invalid_topology_spread_constraint_label_selector(spec: &Value) -> bool {
    list(spec, "topologySpreadConstraints")
        .iter()
        .any(|c| !label_selector(field(c, "labelSelector"), &Path::default(), false).is_empty())
}

fn has_invalid_topology_spread_constraint_match_label_keys(spec: &Value) -> bool {
    list(spec, "topologySpreadConstraints").iter().any(|c| {
        !validate_match_label_keys_and_mismatch_label_keys(
            &Path::default(),
            list(c, "matchLabelKeys"),
            &[],
            field(c, "labelSelector"),
        )
        .is_empty()
    })
}

fn has_init_container_limits_exceeding_pod_limits(spec: &Value) -> bool {
    let pod_limits: BTreeMap<_, _> = resource_list(resources_of(spec), "limits").collect();
    list(spec, "initContainers").iter().any(|container| {
        resource_list(resources_of(container), "limits").any(|(name, limit)| {
            pod_limits
                .get(name)
                .is_some_and(|pod_limit| limit > *pod_limit)
        })
    })
}

fn swap_limit_in_use(spec: &Value) -> bool {
    let has = |holder: &Value| map(resources_of(holder), "limits").contains_key("swap");
    has(spec) || all_containers(spec).any(has)
}

impl Options {
    /// The options for a pod spec that replaces `old_spec`, or is new. `old_meta` is the
    /// metadata of the object the old spec is in.
    pub(crate) fn new(
        _spec: Option<&Value>,
        old_spec: Option<&Value>,
        old_meta: Option<&Value>,
    ) -> Self {
        let old = |probe: fn(&Value) -> bool| old_spec.is_some_and(probe);
        let mut options = Self {
            allow_invalid_pod_deletion_cost: !features::POD_DELETION_COST,
            allow_pod_pid_limit: features::PER_POD_PID_LIMIT
                || old(|spec| map(resources_of(spec), "limits").contains_key("pid")),
            allow_container_restart_policy_rules: features::CONTAINER_RESTART_RULES
                || old(containers::container_restart_rules_in_use),
            allow_restart_all_containers: features::RESTART_ALL_CONTAINERS_ON_CONTAINER_EXITS
                || old(containers::restart_all_containers_action_in_use),
            allow_existing_restart_container_for_non_sidecar_init_container: old(
                containers::has_restart_container_for_non_sidecar_init_container,
            ),
            allow_mldsa_pod_certificate_key_types: features::POD_CERTIFICATE_MLDSA
                || old(|spec| volumes::has_mldsa_pod_certificate_projection(list(spec, "volumes"))),
            allow_security_profile_oci: features::SECURITY_PROFILE_OCI
                || old(containers::seccomp_profile_oci_in_use),
            allow_init_container_limits_exceeding_pod_limits:
                !features::POD_LEVEL_RESOURCES_FIX_INIT_CONTAINER_LIMITS
                    || old(has_init_container_limits_exceeding_pod_limits),
            allow_workload_controlled_swap: features::WORKLOAD_CONTROLLED_SWAP
                || old(swap_limit_in_use),
            allow_env_files_validation: features::ENV_FILES
                || old(containers::has_env_file_key_ref),
            allow_user_namespaces_host_network_support:
                features::USER_NAMESPACES_HOST_NETWORK_SUPPORT
                    || old(|spec| {
                        boolean(spec, "hostUsers") == Some(false) && is_true(spec, "hostNetwork")
                    }),
            allow_pod_network: features::NETWORK_ISOLATED_PODS
                || old(|spec| field(spec, "podNetwork").is_some()),
            allow_only_recursive_selinux_change_policy: !features::SELINUX_MOUNT
                && !old(|spec| {
                    field(spec, "securityContext")
                        .is_some_and(|c| field(c, "seLinuxChangePolicy").is_some())
                }),
            allow_taint_toleration_comparison_operators:
                features::TAINT_TOLERATION_COMPARISON_OPERATORS
                    || old(|spec| {
                        list(spec, "tolerations")
                            .iter()
                            .any(|t| ["Lt", "Gt"].contains(&string(t, "operator")))
                    }),
            allow_indivisible_huge_pages_values: old(uses_indivisible_huge_pages_values),
            allow_invalid_label_value_in_selector: old(
                has_invalid_label_value_in_affinity_selector,
            ),
            allow_invalid_label_value_in_required_node_affinity: old(
                has_invalid_label_value_in_required_node_affinity,
            ),
            allow_invalid_topology_spread_constraint_label_selector: old(
                has_invalid_topology_spread_constraint_label_selector,
            ),
            old_pod_violates_match_label_keys_validation:
                features::MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD
                    && features::MATCH_LABEL_KEYS_IN_POD_TOPOLOGY_SPREAD_SELECTOR_MERGE
                    && old(has_invalid_topology_spread_constraint_match_label_keys),
            allow_non_local_projected_token_path: old(volumes::has_non_local_projected_token_path),
            allow_namespaced_sysctls_for_host_net_and_host_ipc: old(|spec| {
                field(spec, "securityContext").is_some_and(|context| {
                    list(context, "sysctls").iter().any(|sysctl| {
                        validate_host_sysctl(string(sysctl, "name"), spec, &Path::default())
                            .is_some()
                    })
                })
            }),
            allow_user_namespaces_with_volume_devices: old(
                containers::has_user_namespaces_with_volume_devices,
            ),
            allow_empty_image_volume_reference: old(volumes::has_empty_image_volume_reference),
            allow_sys_admin_when_privilege_escalation_false: old(
                containers::has_sys_admin_and_privilege_escalation_false,
            ),
            resource_is_pod: false,
        };
        if let Some(meta) = old_meta
            && !options.allow_invalid_pod_deletion_cost
        {
            options.allow_invalid_pod_deletion_cost = !has_valid_deletion_cost(meta);
        }
        options
    }
}
