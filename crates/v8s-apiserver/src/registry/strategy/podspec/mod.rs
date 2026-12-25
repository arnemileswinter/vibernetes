//! The pod specification: defaulting and validation shared by Pod and by every resource
//! that embeds a pod template.
//!
//! [`set_defaults`] and [`validate`] work on a `PodSpec`; [`set_template_defaults`] and
//! [`validate_template`] on a `PodTemplateSpec`; [`set_pod_defaults`] on a whole `Pod`.
//! [`Options`] carries what validation tolerates because the stored object already has it.

pub(super) mod containers;
mod defaults;
mod disabled;
mod options;
mod scheduling;
mod security;
#[cfg(test)]
mod tests;
pub(super) mod volumes;

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::{ValidateNameFn, name_is_dns_subdomain};
use v8s_api::quantity::Quantity;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{boolean, field, int, is_true, list, string, string_map};
use super::apimachinery::{
    self, dns1123_label, dns1123_subdomain, inclusive_range_error, legacy_ip, qualified_name,
};
use super::resources::{self, RequirementOptions, resource_list};

pub(crate) use self::defaults::{set_defaults, set_pod_defaults, set_template_defaults};
pub(crate) use self::disabled::{
    drop_disabled_fields, drop_disabled_status_fields, drop_init_container_annotations,
};
pub(crate) use self::options::node_selector_has_invalid_label_value;
pub(crate) use self::scheduling::{
    validate_affinity, validate_node_selector, validate_only_added_tolerations,
    validate_only_deleted_scheduling_gates, validate_tolerations, validate_topology_selector_term,
};
pub(crate) use self::security::{
    validate_app_armor_annotations_and_fields_match_on_create,
    validate_pod_specific_annotation_updates, validate_pod_specific_annotations,
    validate_seccomp_annotations_and_fields,
};

const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];
const MAX_DNS_NAMESERVERS: usize = 3;
const MAX_DNS_SEARCH_PATHS: usize = 32;
const MAX_DNS_SEARCH_LIST_CHARS: usize = 2048;
const MIRROR_POD_ANNOTATION: &str = "kubernetes.io/config.mirror";
const WINDOWS: &str = "windows";
const LINUX: &str = "linux";

/// What validation tolerates, mostly because the object being replaced already has it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Options {
    pub allow_invalid_pod_deletion_cost: bool,
    pub allow_invalid_label_value_in_selector: bool,
    pub allow_indivisible_huge_pages_values: bool,
    pub allow_invalid_topology_spread_constraint_label_selector: bool,
    pub allow_non_local_projected_token_path: bool,
    pub allow_namespaced_sysctls_for_host_net_and_host_ipc: bool,
    /// The spec belongs to a Pod, not to a template.
    pub resource_is_pod: bool,
    pub allow_only_recursive_selinux_change_policy: bool,
    pub allow_pod_pid_limit: bool,
    pub allow_invalid_label_value_in_required_node_affinity: bool,
    pub old_pod_violates_match_label_keys_validation: bool,
    pub allow_env_files_validation: bool,
    pub allow_container_restart_policy_rules: bool,
    pub allow_existing_restart_container_for_non_sidecar_init_container: bool,
    pub allow_user_namespaces_with_volume_devices: bool,
    pub allow_taint_toleration_comparison_operators: bool,
    pub allow_user_namespaces_host_network_support: bool,
    pub allow_pod_network: bool,
    pub allow_restart_all_containers: bool,
    pub allow_empty_image_volume_reference: bool,
    pub allow_sys_admin_when_privilege_escalation_false: bool,
    pub allow_security_profile_oci: bool,
    pub allow_mldsa_pod_certificate_key_types: bool,
    pub allow_init_container_limits_exceeding_pod_limits: bool,
    pub allow_workload_controlled_swap: bool,
}

impl Options {
    /// The options for a pod template that replaces `old_template`, or is new.
    pub(crate) fn for_template(template: Option<&Value>, old_template: Option<&Value>) -> Self {
        Self::new(
            template.and_then(|t| t.get("spec")),
            old_template.and_then(|t| t.get("spec")),
            old_template.and_then(|t| t.get("metadata")),
        )
    }

    fn requirements(&self) -> RequirementOptions {
        RequirementOptions {
            allow_workload_controlled_swap: self.allow_workload_controlled_swap,
            allow_pod_pid_limit: self.allow_pod_pid_limit,
            allow_indivisible_huge_pages_values: self.allow_indivisible_huge_pages_values,
        }
    }
}

/// Every container of a pod spec with its path: init containers, containers, ephemeral
/// containers.
fn all_containers<'a>(spec: &'a Value, path: &Path) -> Vec<(&'a Value, Path)> {
    ["initContainers", "containers", "ephemeralContainers"]
        .into_iter()
        .flat_map(|key| {
            let at = path.child(key);
            list(spec, key)
                .iter()
                .enumerate()
                .map(move |(i, container)| (container, at.index(i)))
        })
        .collect()
}

fn name_errors(name: &str, path: &Path, validator: ValidateNameFn) -> ErrorList {
    validator(name, false)
        .into_iter()
        .map(|message| Error::invalid(path, name, message))
        .collect()
}

fn not_supported_or_required(value: &str, path: &Path, valid: &[&str]) -> ErrorList {
    if value.is_empty() {
        return Error::required(path, "").into();
    }
    if valid.contains(&value) {
        return ErrorList::new();
    }
    Error::not_supported(path, value, valid).into()
}

/// Validates a `PodSpec` located at `path`. `meta` is the metadata of the pod it belongs
/// to, absent for a template.
pub(crate) fn validate(
    spec: &Value,
    meta: Option<&Value>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let grace_period = int(spec, "terminationGracePeriodSeconds");
    if grace_period.is_none() {
        errors.push(Error::required(
            &path.child("terminationGracePeriodSeconds"),
            "",
        ));
    }
    let host_users = boolean(spec, "hostUsers") != Some(false);
    let (volumes, volume_errors) =
        volumes::validate(list(spec, "volumes"), meta, &path.child("volumes"), options);
    errors.append(volume_errors);
    let claims = list(spec, "resourceClaims");
    let claim_names: BTreeSet<&str> = claims
        .iter()
        .map(|claim| string(claim, "name"))
        .filter(|name| !name.is_empty())
        .collect();
    errors.append(validate_resource_claims(
        meta,
        claims,
        &path.child("resourceClaims"),
    ));
    let restart_policy = string(spec, "restartPolicy");
    let dns_policy = string(spec, "dnsPolicy");
    let os = field(spec, "os");
    let scope = containers::PodScope {
        volumes: &volumes,
        claim_names: &claim_names,
        grace_period,
        restart_policy,
        host_users,
        os: os.map(|os| string(os, "name")),
    };
    let regular = list(spec, "containers");
    let init = list(spec, "initContainers");
    errors.append(containers::validate_containers(
        regular,
        &scope,
        &path.child("containers"),
        options,
    ));
    errors.append(containers::validate_init_containers(
        init,
        regular,
        &scope,
        &path.child("initContainers"),
        options,
    ));
    errors.append(containers::validate_ephemeral_containers(
        list(spec, "ephemeralContainers"),
        regular,
        init,
        &scope,
        &path.child("ephemeralContainers"),
        options,
    ));
    errors.append(validate_pod_resources(spec, &claim_names, path, options));
    errors.append(validate_host_network_deps(spec, path, options));
    errors.append(not_supported_or_required(
        restart_policy,
        &path.child("restartPolicy"),
        &["Always", "OnFailure", "Never"],
    ));
    errors.append(not_supported_or_required(
        dns_policy,
        &path.child("dnsPolicy"),
        &["ClusterFirstWithHostNet", "ClusterFirst", "Default", "None"],
    ));
    errors.append(apimachinery::labels(
        string_map(spec, "nodeSelector"),
        &path.child("nodeSelector"),
    ));
    errors.append(security::validate_pod_security_context(spec, path, options));
    if options.allow_security_profile_oci {
        errors.append(security::validate_privileged_containers_seccomp_oci(
            spec, path,
        ));
    }
    if is_true(spec, "shareProcessNamespace") && is_true(spec, "hostPID") {
        errors.push(Error::invalid(
            &path.child("shareProcessNamespace"),
            true,
            "ShareProcessNamespace and HostPID cannot both be enabled",
        ));
    }
    errors.append(validate_image_pull_secrets(
        list(spec, "imagePullSecrets"),
        &path.child("imagePullSecrets"),
    ));
    errors.append(validate_affinity(
        field(spec, "affinity"),
        options,
        &path.child("affinity"),
    ));
    errors.append(validate_dns_config(
        field(spec, "dnsConfig"),
        dns_policy,
        &path.child("dnsConfig"),
    ));
    for (i, gate) in list(spec, "readinessGates").iter().enumerate() {
        errors.append(qualified_name(
            string(gate, "conditionType"),
            &path.child("readinessGates").index(i).child("conditionType"),
        ));
    }
    errors.append(scheduling::validate_scheduling_gates(
        list(spec, "schedulingGates"),
        &path.child("schedulingGates"),
    ));
    errors.append(scheduling::validate_topology_spread_constraints(
        list(spec, "topologySpreadConstraints"),
        &path.child("topologySpreadConstraints"),
        options,
    ));
    errors.append(security::validate_windows_host_process_pod(spec, path));
    errors.append(security::validate_host_users(spec, path, options));
    errors.append(validate_hostname_override(spec, path));
    errors.append(validate_pod_network(spec, path, options));

    let service_account = string(spec, "serviceAccountName");
    if !service_account.is_empty() {
        errors.append(name_errors(
            service_account,
            &path.child("serviceAccountName"),
            name_is_dns_subdomain,
        ));
    }
    let deprecated = string(spec, "serviceAccount");
    if deprecated != service_account {
        errors.push(Error::invalid(
            &path.child("deprecatedServiceAccount"),
            deprecated,
            format!("must be the same as serviceAccountName: {service_account:?}"),
        ));
    }
    let node_name = string(spec, "nodeName");
    if !node_name.is_empty() {
        errors.append(name_errors(
            node_name,
            &path.child("nodeName"),
            name_is_dns_subdomain,
        ));
    }
    if let Some(deadline) = int(spec, "activeDeadlineSeconds")
        && !(1..=i64::from(i32::MAX)).contains(&deadline)
    {
        errors.push(Error::invalid(
            &path.child("activeDeadlineSeconds"),
            deadline,
            inclusive_range_error(1, i64::from(i32::MAX)),
        ));
    }
    for key in ["hostname", "subdomain"] {
        let name = string(spec, key);
        if !name.is_empty() {
            errors.append(dns1123_label(name, &path.child(key)));
        }
    }
    errors.append(validate_tolerations(
        list(spec, "tolerations"),
        &path.child("tolerations"),
        options,
    ));
    errors.append(validate_host_aliases(
        list(spec, "hostAliases"),
        &path.child("hostAliases"),
    ));
    let priority_class = string(spec, "priorityClassName");
    if !priority_class.is_empty() {
        errors.append(name_errors(
            priority_class,
            &path.child("priorityClassName"),
            name_is_dns_subdomain,
        ));
    }
    if let Some(name) = spec.get("runtimeClassName").and_then(Value::as_str) {
        errors.append(name_errors(
            name,
            &path.child("runtimeClassName"),
            name_is_dns_subdomain,
        ));
    }
    if let Some(policy) = spec.get("preemptionPolicy").and_then(Value::as_str) {
        errors.append(not_supported_or_required(
            policy,
            &path.child("preemptionPolicy"),
            &["PreemptLowerPriority", "Never"],
        ));
    }
    if let Some(overhead) = field(spec, "overhead") {
        errors.append(validate_overhead(
            overhead,
            &path.child("overhead"),
            options,
        ));
    }
    if let Some(os) = os {
        let os_errors = validate_os(os, &path.child("os"));
        if !os_errors.is_empty() {
            errors.append(os_errors);
        } else if string(os, "name") == LINUX {
            errors.append(security::validate_linux(spec, path));
        } else if string(os, "name") == WINDOWS {
            errors.append(security::validate_windows(spec, path));
        }
    }
    if let Some(group) = field(spec, "schedulingGroup") {
        let at = path.child("schedulingGroup");
        match group.get("podGroupName").and_then(Value::as_str) {
            None => errors.push(Error::invalid(
                &at.child("podGroupName"),
                BadValue::Json(Value::Null),
                "must specify one of: `podGroupName`",
            )),
            Some(name) => errors.append(name_errors(
                name,
                &at.child("podGroupName"),
                name_is_dns_subdomain,
            )),
        }
        if !list(spec, "evictionResponders").is_empty() {
            errors.push(Error::forbidden(
                &at,
                "may not be set when evictionResponders is set",
            ));
        }
    }
    errors.append(validate_file_key_ref_volumes(spec, path));
    errors
}

fn validate_resource_claims(meta: Option<&Value>, claims: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mirror = meta
        .is_some_and(|m| super::access::map(m, "annotations").contains_key(MIRROR_POD_ANNOTATION));
    let mut names = BTreeSet::new();
    for (i, claim) in claims.iter().enumerate() {
        if mirror {
            errors.push(Error::forbidden(
                &Path::new(""),
                "static pods do not support resource claims",
            ));
            continue;
        }
        let at = path.index(i);
        let name = string(claim, "name");
        if name.is_empty() {
            errors.push(Error::required(&at.child("name"), ""));
        } else if names.contains(name) {
            errors.push(Error::duplicate(&at.child("name"), name));
        } else {
            errors.append(dns1123_label(name, &at.child("name")));
            names.insert(name);
        }
        let claim_name = claim.get("resourceClaimName").and_then(Value::as_str);
        let template_name = claim
            .get("resourceClaimTemplateName")
            .and_then(Value::as_str);
        if claim_name.is_some() && template_name.is_some() {
            errors.push(Error::invalid(
                &at,
                BadValue::Json(claim.clone()),
                "at most one of `resourceClaimName` or `resourceClaimTemplateName` may be \
                 specified",
            ));
        }
        if claim_name.is_none() && template_name.is_none() {
            errors.push(Error::invalid(
                &at,
                BadValue::Json(claim.clone()),
                "must specify one of: `resourceClaimName`, `resourceClaimTemplateName`",
            ));
        }
        for (key, value) in [
            ("resourceClaimName", claim_name),
            ("resourceClaimTemplateName", template_name),
        ] {
            if let Some(value) = value {
                errors.append(name_errors(value, &at.child(key), name_is_dns_subdomain));
            }
        }
    }
    errors
}

fn is_restartable_init_container(container: &Value) -> bool {
    string(container, "restartPolicy") == "Always"
}

fn add_to(total: &mut BTreeMap<String, Quantity>, list: &BTreeMap<String, Quantity>) {
    for (name, quantity) in list {
        match total.get_mut(name) {
            Some(sum) => sum.add(quantity),
            None => {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn max_into(total: &mut BTreeMap<String, Quantity>, list: &BTreeMap<String, Quantity>) {
    for (name, quantity) in list {
        match total.get_mut(name) {
            Some(max) if *quantity > *max => *max = quantity.clone(),
            Some(_) => {}
            None => {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
}

/// What the containers of a pod need together: the sum over the containers and the
/// restartable init containers, or the largest need while init containers run.
fn aggregate_container_resources(spec: &Value, key: &str) -> BTreeMap<String, Quantity> {
    let of = |container: &Value| -> BTreeMap<String, Quantity> {
        field(container, "resources")
            .map(|r| {
                resource_list(r, key)
                    .map(|(n, q)| (n.to_owned(), q))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut result = BTreeMap::new();
    for container in list(spec, "containers") {
        add_to(&mut result, &of(container));
    }
    let mut restartable = BTreeMap::new();
    let mut init_max = BTreeMap::new();
    for container in list(spec, "initContainers") {
        let own = of(container);
        if is_restartable_init_container(container) {
            add_to(&mut result, &own);
            add_to(&mut restartable, &own);
            max_into(&mut init_max, &restartable);
        } else {
            let mut combined = own;
            add_to(&mut combined, &restartable);
            max_into(&mut init_max, &combined);
        }
    }
    max_into(&mut result, &init_max);
    result
}

fn validate_pod_resources(
    spec: &Value,
    claim_names: &BTreeSet<&str>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let Some(pod_resources) = field(spec, "resources") else {
        return ErrorList::new();
    };
    let at = path.child("resources");
    if field(spec, "os").is_some_and(|os| string(os, "name") == WINDOWS) {
        return Error::forbidden(&at, "may not be set for a windows pod").into();
    }
    let mut errors = ErrorList::new();
    if field(pod_resources, "claims").is_some() {
        errors.push(Error::forbidden(
            &at.child("claims"),
            "claims may not be set for Resources at pod-level",
        ));
    }
    errors.append(resources::validate_pod_requirements(
        pod_resources,
        claim_names,
        &at,
        options.requirements(),
    ));

    let pod_requests: BTreeMap<&str, Quantity> = resource_list(pod_resources, "requests").collect();
    let pod_limits: BTreeMap<&str, Quantity> = resource_list(pod_resources, "limits").collect();
    for (name, needed) in aggregate_container_resources(spec, "requests") {
        if let Some(request) = pod_requests.get(name.as_str())
            && needed > *request
        {
            errors.push(Error::invalid(
                &at.child("requests").key(&name),
                request.to_string(),
                format!(
                    "must be greater than or equal to aggregate container requests of {needed}"
                ),
            ));
        }
    }
    for (name, needed) in aggregate_container_resources(spec, "limits") {
        if !resources::is_huge_page(&name) {
            continue;
        }
        if let Some(limit) = pod_limits.get(name.as_str())
            && needed > *limit
        {
            errors.push(Error::invalid(
                &at.child("limits").key(&name),
                limit.to_string(),
                format!("must be greater than or equal to aggregate container limits of {needed}"),
            ));
        }
    }
    let limits_of = |container: &'_ Value| -> Vec<(String, Quantity)> {
        field(container, "resources")
            .map(|r| {
                resource_list(r, "limits")
                    .map(|(n, q)| (n.to_owned(), q))
                    .collect()
            })
            .unwrap_or_default()
    };
    for (i, container) in list(spec, "containers").iter().enumerate() {
        for (name, limit) in limits_of(container) {
            if let Some(pod_limit) = pod_limits.get(name.as_str())
                && limit > *pod_limit
            {
                errors.push(Error::invalid(
                    &at.child("containers").index(i).key(&name).child("limits"),
                    limit.to_string(),
                    format!("must be less than or equal to pod limits of {pod_limit}"),
                ));
            }
        }
    }
    for (i, container) in list(spec, "initContainers").iter().enumerate() {
        for (name, limit) in limits_of(container) {
            if options.allow_init_container_limits_exceeding_pod_limits
                && !resources::is_limit_only(&name)
            {
                continue;
            }
            if let Some(pod_limit) = pod_limits.get(name.as_str())
                && limit > *pod_limit
            {
                errors.push(Error::invalid(
                    &path
                        .child("initContainers")
                        .index(i)
                        .child("resources")
                        .child("limits")
                        .key(&name),
                    limit.to_string(),
                    format!("must be less than or equal to pod limits of {pod_limit}"),
                ));
            }
        }
    }
    errors
}

fn validate_host_network_deps(spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    if !is_true(spec, "hostNetwork") {
        return errors;
    }
    for (i, container) in list(spec, "containers").iter().enumerate() {
        for (j, port) in list(container, "ports").iter().enumerate() {
            let host_port = int(port, "hostPort").unwrap_or(0);
            let container_port = int(port, "containerPort").unwrap_or(0);
            if (options.resource_is_pod || host_port != 0) && host_port != container_port {
                errors.push(Error::invalid(
                    &path
                        .child("containers")
                        .index(i)
                        .child("ports")
                        .index(j)
                        .child("hostPort"),
                    host_port,
                    "must match `containerPort` when `hostNetwork` is true",
                ));
            }
        }
    }
    errors
}

fn validate_image_pull_secrets(secrets: &[Value], path: &Path) -> ErrorList {
    secrets
        .iter()
        .enumerate()
        .filter(|(_, secret)| {
            secret
                .as_object()
                .is_some_and(|fields| fields.keys().any(|key| key != "name"))
        })
        .map(|(i, secret)| {
            Error::invalid(
                &path.index(i),
                BadValue::Json(secret.clone()),
                "only name may be set",
            )
        })
        .collect()
}

fn validate_dns_config(config: Option<&Value>, policy: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if policy == "None" {
        let Some(config) = config else {
            return Error::required(path, "must provide `dnsConfig` when `dnsPolicy` is None")
                .into();
        };
        if list(config, "nameservers").is_empty() {
            return Error::required(
                &path.child("nameservers"),
                "must provide at least one DNS nameserver when `dnsPolicy` is None",
            )
            .into();
        }
    }
    let Some(config) = config else {
        return errors;
    };
    let nameservers = list(config, "nameservers");
    if nameservers.len() > MAX_DNS_NAMESERVERS {
        errors.push(Error::invalid(
            &path.child("nameservers"),
            BadValue::Json(nameservers.into()),
            format!("must not have more than {MAX_DNS_NAMESERVERS} nameservers"),
        ));
    }
    for (i, nameserver) in nameservers.iter().enumerate() {
        errors.append(legacy_ip(
            &path.child("nameservers").index(i),
            nameserver.as_str().unwrap_or_default(),
            true,
            &[],
        ));
    }
    let searches: Vec<&str> = super::access::strings(config, "searches").collect();
    let shown = || BadValue::Json(list(config, "searches").into());
    if searches.len() > MAX_DNS_SEARCH_PATHS {
        errors.push(Error::invalid(
            &path.child("searches"),
            shown(),
            format!("must not have more than {MAX_DNS_SEARCH_PATHS} search paths"),
        ));
    }
    if searches.join(" ").len() > MAX_DNS_SEARCH_LIST_CHARS {
        errors.push(Error::invalid(
            &path.child("searches"),
            shown(),
            format!(
                "must not have more than {MAX_DNS_SEARCH_LIST_CHARS} characters (including \
                 spaces) in the search list"
            ),
        ));
    }
    for (i, search) in searches.iter().enumerate() {
        if *search != "." {
            let search = search.strip_suffix('.').unwrap_or(search);
            errors.append(dns_search(search, &path.child("searches").index(i)));
        }
    }
    for (i, option) in list(config, "options").iter().enumerate() {
        if string(option, "name").is_empty() {
            errors.push(Error::required(
                &path.child("options").index(i),
                "must not be empty",
            ));
        }
    }
    errors
}

/// A DNS search path: a subdomain whose labels may also hold and start with `_`.
fn dns_search(value: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if value.len() > 253 {
        errors.push(Error::invalid(
            path,
            value,
            apimachinery::max_len_error(253),
        ));
    }
    let label = |label: &str| {
        let body = label.strip_prefix('_').unwrap_or(label).as_bytes();
        let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        body.first().is_some_and(alnum)
            && body.last().is_some_and(alnum)
            && body.iter().all(|b| alnum(b) || matches!(b, b'-' | b'_'))
    };
    if !value.split('.').all(label) {
        errors.push(Error::invalid(
            path,
            value,
            apimachinery::regex_error(
                "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric \
                 characters, '_', '-' or '.', and must start and end with an alphanumeric \
                 character",
                "_?[a-z0-9]([-_a-z0-9]*[a-z0-9])?(\\._?[a-z0-9]([-_a-z0-9]*[a-z0-9])?)*",
                &["example.com"],
            ),
        ));
    }
    errors
}

fn validate_hostname_override(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(hostname) = spec.get("hostnameOverride").and_then(Value::as_str) else {
        return errors;
    };
    let at = path.child("hostnameOverride");
    if is_true(spec, "setHostnameAsFQDN") {
        errors.push(Error::forbidden(
            &at,
            "may not be specified when setHostnameAsFQDN is true",
        ));
    }
    if is_true(spec, "hostNetwork") {
        errors.push(Error::forbidden(
            &at,
            "may not be specified when hostNetwork is true",
        ));
    }
    if hostname.len() > 64 {
        errors.push(Error::too_long(&at, 64));
    }
    errors.append(dns1123_subdomain(hostname, &at));
    errors
}

fn validate_pod_network(spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(network) = spec.get("podNetwork").and_then(Value::as_str) else {
        return errors;
    };
    let at = path.child("podNetwork");
    if !options.allow_pod_network {
        errors.push(Error::forbidden(
            &at,
            "the NetworkIsolatedPods feature gate is disabled",
        ));
    }
    if is_true(spec, "hostNetwork") {
        errors.push(Error::forbidden(
            &at,
            "may not be set when hostNetwork is true",
        ));
    }
    if network != "Isolated" {
        return errors;
    }
    const DETAIL: &str = "may not be set when podNetwork is \"Isolated\"";
    for (container, at) in all_containers(spec, path) {
        for probe in ["livenessProbe", "readinessProbe", "startupProbe"] {
            let Some(handler) = field(container, probe) else {
                continue;
            };
            for action in ["httpGet", "tcpSocket", "grpc"] {
                if field(handler, action).is_some() {
                    errors.push(Error::forbidden(&at.child(probe).child(action), DETAIL));
                }
            }
        }
        for hook in ["postStart", "preStop"] {
            let Some(handler) = field(container, "lifecycle").and_then(|l| field(l, hook)) else {
                continue;
            };
            for action in ["httpGet", "tcpSocket"] {
                if field(handler, action).is_some() {
                    errors.push(Error::forbidden(
                        &at.child("lifecycle").child(hook).child(action),
                        DETAIL,
                    ));
                }
            }
        }
        for (i, port) in list(container, "ports").iter().enumerate() {
            if int(port, "hostPort").unwrap_or(0) > 0 {
                errors.push(Error::forbidden(
                    &at.child("ports").index(i).child("hostPort"),
                    DETAIL,
                ));
            }
        }
    }
    errors
}

fn validate_host_aliases(aliases: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, alias) in aliases.iter().enumerate() {
        let at = path.index(i);
        errors.append(legacy_ip(&at.child("ip"), string(alias, "ip"), true, &[]));
        for (j, hostname) in super::access::strings(alias, "hostnames").enumerate() {
            errors.append(dns1123_subdomain(hostname, &at.child("hostnames").index(j)));
        }
    }
    errors
}

fn validate_overhead(overhead: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    if options.allow_workload_controlled_swap {
        for name in overhead.as_object().into_iter().flat_map(|o| o.keys()) {
            if resources::is_limit_only(name) {
                errors.push(Error::forbidden(
                    &path.key(name),
                    format!("{name} may not be specified in overhead"),
                ));
            }
        }
    }
    let requirements = serde_json::json!({ "limits": overhead });
    errors.append(resources::validate_container_requirements(
        &requirements,
        &BTreeSet::new(),
        path,
        options.requirements(),
    ));
    errors
}

fn validate_os(os: &Value, path: &Path) -> ErrorList {
    let name = string(os, "name");
    if name.is_empty() {
        return Error::required(&path.child("name"), "").into();
    }
    if name != LINUX && name != WINDOWS {
        return Error::not_supported(path, name, &[LINUX, WINDOWS]).into();
    }
    ErrorList::new()
}

fn validate_file_key_ref_volumes(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let volumes: BTreeMap<&str, &Value> = list(spec, "volumes")
        .iter()
        .map(|volume| (string(volume, "name"), volume))
        .collect();
    for (container, at) in all_containers(spec, path) {
        for (j, env) in list(container, "env").iter().enumerate() {
            let Some(reference) = field(env, "valueFrom").and_then(|v| field(v, "fileKeyRef"))
            else {
                continue;
            };
            let name = string(reference, "volumeName");
            let at = at
                .child("env")
                .index(j)
                .child("valueFrom")
                .child("fileKeyRef")
                .child("volumeName");
            match volumes.get(name) {
                None => errors.push(Error::not_found(&at, name)),
                Some(volume) if field(volume, "emptyDir").is_none() => errors.push(Error::invalid(
                    &at,
                    name,
                    "referenced volume must be of type emptyDir",
                )),
                Some(_) => {}
            }
        }
    }
    errors
}

/// Validates a `PodTemplateSpec` located at `path`: its labels, annotations and spec.
pub(crate) fn validate_template(template: &Value, path: &Path, options: &Options) -> ErrorList {
    let empty = Value::Object(v8s_api::value::Map::new());
    let meta = field(template, "metadata").unwrap_or(&empty);
    let spec = field(template, "spec").unwrap_or(&empty);
    let annotations = path.child("annotations");
    let mut errors = apimachinery::labels(string_map(meta, "labels"), &path.child("labels"));
    errors.append(apimachinery::annotations(
        string_map(meta, "annotations"),
        &annotations,
    ));
    errors.append(validate_pod_specific_annotations(
        meta,
        spec,
        &annotations,
        options,
    ));
    let spec_path = path.child("spec");
    errors.append(validate(spec, None, &spec_path, options));
    errors.append(validate_seccomp_annotations_and_fields(
        meta, spec, &spec_path,
    ));
    errors.append(validate_app_armor_annotations_and_fields_match_on_create(
        meta, spec, &spec_path,
    ));
    if !list(spec, "ephemeralContainers").is_empty() {
        errors.push(Error::forbidden(
            &spec_path.child("ephemeralContainers"),
            "ephemeral containers not allowed in pod template",
        ));
    }
    errors
}

/// Validates the template of a controller that selects its pods with the label map
/// `selector`: the template must carry those labels, restart always and have no deadline.
pub(crate) fn validate_template_for_selector<'a>(
    template: Option<&Value>,
    selector: impl IntoIterator<Item = (&'a str, &'a str)>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let Some(template) = template else {
        return Error::required(path, "").into();
    };
    let mut errors = ErrorList::new();
    let labels = field(template, "metadata")
        .map(|m| super::access::map(m, "labels"))
        .cloned()
        .unwrap_or_default();
    let matches = selector
        .into_iter()
        .all(|(key, value)| labels.get(key).and_then(Value::as_str) == Some(value));
    if !matches {
        errors.push(Error::invalid(
            &path.child("metadata").child("labels"),
            BadValue::Json(Value::Object(labels)),
            "`selector` does not match template `labels`",
        ));
    }
    errors.append(validate_template(template, path, options));
    let spec = template.get("spec").unwrap_or(&Value::Null);
    let restart_policy = string(spec, "restartPolicy");
    if restart_policy != "Always" {
        errors.push(Error::not_supported(
            &path.child("spec").child("restartPolicy"),
            restart_policy,
            &["Always"],
        ));
    }
    if int(spec, "activeDeadlineSeconds").is_some() {
        errors.push(Error::forbidden(
            &path.child("spec").child("activeDeadlineSeconds"),
            "activeDeadlineSeconds in ReplicationController is not Supported",
        ));
    }
    errors
}

/// The names and the images of a template's containers, each joined by commas: the
/// `Containers` and `Images` table cells of every workload.
pub(crate) fn container_cells(template: &Value) -> (String, String) {
    let containers = list(template.get("spec").unwrap_or(&Value::Null), "containers");
    let join = |key: &str| {
        containers
            .iter()
            .map(|container| string(container, key))
            .collect::<Vec<_>>()
            .join(",")
    };
    (join("name"), join("image"))
}
