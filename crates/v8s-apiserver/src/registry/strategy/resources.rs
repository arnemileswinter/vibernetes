//! Resource names and quantities: which names are valid where, and the rules for
//! `ResourceList` and `ResourceRequirements` values.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::is_qualified_name;
use v8s_api::quantity::Quantity;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{list, map, string};
use super::apimachinery::dns1123_label;

pub(super) const CPU: &str = "cpu";
pub(super) const MEMORY: &str = "memory";
pub(super) const STORAGE: &str = "storage";
pub(super) const EPHEMERAL_STORAGE: &str = "ephemeral-storage";
pub(super) const PODS: &str = "pods";
pub(super) const PID: &str = "pid";
pub(super) const SWAP: &str = "swap";
pub(super) const HUGE_PAGES_PREFIX: &str = "hugepages-";
pub(super) const REQUESTS_HUGE_PAGES_PREFIX: &str = "requests.hugepages-";
pub(super) const DEFAULT_NAMESPACE_PREFIX: &str = "kubernetes.io/";
pub(super) const REQUESTS_PREFIX: &str = "requests.";
const MIN_POD_PID_LIMIT: i64 = 128;
const MAX_POD_PID_LIMIT: i64 = 16384;

const STANDARD_CONTAINER: [&str; 3] = [CPU, MEMORY, EPHEMERAL_STORAGE];
const OBJECT_COUNTS: [&str; 8] = [
    PODS,
    "resourcequotas",
    "services",
    "replicationcontrollers",
    "secrets",
    "configmaps",
    "persistentvolumeclaims",
    "services.nodeports",
];
const COMPUTE_QUOTAS: [&str; 6] = [
    "requests.cpu",
    "requests.memory",
    "requests.ephemeral-storage",
    "limits.cpu",
    "limits.memory",
    "limits.ephemeral-storage",
];
const LOAD_BALANCERS: &str = "services.loadbalancers";
const REQUESTS_STORAGE: &str = "requests.storage";

/// The quantity a value holds, written as a string or as a bare number.
pub(super) fn quantity(value: &Value) -> Option<Quantity> {
    match value {
        Value::String(s) => s.parse().ok(),
        Value::Number(n) => n.to_string().parse().ok(),
        _ => None,
    }
}

/// The entries of a `ResourceList` field that hold a quantity.
pub(super) fn resource_list<'a>(
    object: &'a Value,
    key: &str,
) -> impl Iterator<Item = (&'a str, Quantity)> {
    map(object, key)
        .iter()
        .filter_map(|(name, value)| Some((name.as_str(), quantity(value)?)))
}

pub(super) fn is_huge_page(name: &str) -> bool {
    name.starts_with(HUGE_PAGES_PREFIX)
}

pub(super) fn is_quota_huge_page(name: &str) -> bool {
    is_huge_page(name) || name.starts_with(REQUESTS_HUGE_PAGES_PREFIX)
}

pub(super) fn is_standard_container(name: &str) -> bool {
    STANDARD_CONTAINER.contains(&name) || is_huge_page(name)
}

pub(super) fn is_native(name: &str) -> bool {
    !name.contains('/') || name.contains(DEFAULT_NAMESPACE_PREFIX)
}

pub(crate) fn is_extended(name: &str) -> bool {
    !is_native(name)
        && !name.starts_with(REQUESTS_PREFIX)
        && is_qualified_name(&format!("{REQUESTS_PREFIX}{name}")).is_empty()
}

pub(super) fn is_overcommit_allowed(name: &str) -> bool {
    is_native(name) && !is_huge_page(name)
}

pub(super) fn is_standard_quota(name: &str) -> bool {
    STANDARD_CONTAINER.contains(&name)
        || COMPUTE_QUOTAS.contains(&name)
        || OBJECT_COUNTS.contains(&name)
        || name == LOAD_BALANCERS
        || name == REQUESTS_STORAGE
        || is_quota_huge_page(name)
}

pub(super) fn is_standard(name: &str) -> bool {
    is_standard_quota(name) || name == STORAGE
}

pub(super) fn is_integer_resource(name: &str) -> bool {
    OBJECT_COUNTS.contains(&name) || name == LOAD_BALANCERS || name == PID || is_extended(name)
}

fn is_pod_level(name: &str) -> bool {
    name == CPU || name == MEMORY || is_huge_page(name)
}

pub(super) fn is_limit_only(name: &str) -> bool {
    name == SWAP || name == PID
}

pub(super) fn validate_name(name: &str, path: &Path) -> ErrorList {
    let errors: ErrorList = is_qualified_name(name)
        .into_iter()
        .map(|message| Error::invalid(path, name, message))
        .collect();
    if errors.is_empty() && !name.contains('/') && !is_standard(name) {
        return Error::invalid(
            path,
            name,
            "must be a standard resource type or fully qualified",
        )
        .into();
    }
    errors
}

/// What [`validate_requirements`] needs to know about the object the requirements are in.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct RequirementOptions {
    pub allow_workload_controlled_swap: bool,
    pub allow_pod_pid_limit: bool,
    pub allow_indivisible_huge_pages_values: bool,
}

pub(super) fn validate_container_name(
    name: &str,
    path: &Path,
    options: RequirementOptions,
) -> ErrorList {
    if name == SWAP && options.allow_workload_controlled_swap {
        return ErrorList::new();
    }
    let mut errors = validate_name(name, path);
    if !name.contains('/') {
        if !is_standard_container(name) {
            errors.push(Error::invalid(
                path,
                name,
                "must be a standard resource for containers",
            ));
        }
    } else if !is_native(name) && !is_extended(name) {
        errors.push(Error::invalid(
            path,
            name,
            "doesn't follow extended resource name standard",
        ));
    }
    errors
}

fn validate_pod_level_name(name: &str, path: &Path, options: RequirementOptions) -> ErrorList {
    if name == PID || name == SWAP && options.allow_workload_controlled_swap {
        return ErrorList::new();
    }
    let errors = validate_name(name, path);
    if errors.is_empty() && !is_pod_level(name) {
        return Error::not_supported(path, name, &[CPU, HUGE_PAGES_PREFIX, MEMORY]).into();
    }
    errors
}

pub(super) fn validate_quota_name(name: &str, path: &Path) -> ErrorList {
    let mut errors = validate_name(name, path);
    if !name.contains('/') && !is_standard_quota(name) {
        errors.push(Error::invalid(
            path,
            name,
            "must be a standard resource for quota",
        ));
    }
    errors
}

fn is_integer_value(quantity: &Quantity) -> bool {
    quantity.cmp(&Quantity::new(quantity.value(), quantity.format())) == Ordering::Equal
}

/// A quantity is not negative, and whole for resources that are counted.
pub(super) fn validate_quantity_value(name: &str, quantity: &Quantity, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if quantity.sign() < 0 {
        errors.push(Error::invalid(
            path,
            quantity.to_string(),
            super::apimachinery::NEGATIVE,
        ));
    }
    if is_integer_resource(name) && !is_integer_value(quantity) {
        errors.push(Error::invalid(
            path,
            quantity.to_string(),
            "must be an integer",
        ));
    }
    errors
}

pub(super) fn huge_page_value_error(name: &str, quantity: &Quantity) -> Option<String> {
    let divisible = name
        .strip_prefix(HUGE_PAGES_PREFIX)
        .and_then(|size| size.parse::<Quantity>().ok())
        .filter(|size| size.sign() > 0 && is_integer_value(size))
        .is_some_and(|size| quantity.value() % size.value() == 0);
    (!divisible).then(|| format!("{quantity} is not positive integer multiple of {name}"))
}

fn validate_claim_names(claims: &[Value], pod_claims: &BTreeSet<&str>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    for (i, claim) in claims.iter().enumerate() {
        if errors.is_full() {
            break;
        }
        let at = path.index(i);
        let (name, request) = (string(claim, "name"), string(claim, "request"));
        if name.is_empty() {
            errors.push(Error::required(&at, ""));
            continue;
        }
        if names.contains(name) {
            errors.push(Error::duplicate(&at, name));
        } else {
            let mut key = name.to_owned();
            if !request.is_empty() {
                errors.append(dns1123_label(request, &at.child("request")));
                key = format!("{name}/{request}");
            }
            if names.contains(&key) {
                errors.push(Error::duplicate(&at, key.as_str()));
            } else if request.is_empty() {
                let with_request = format!("{name}/");
                for _ in names
                    .range(with_request.clone()..)
                    .take_while(|key| key.starts_with(&with_request))
                {
                    errors.push(Error::duplicate(&at, name));
                }
            }
            names.insert(key);
        }
        if !pod_claims.contains(name) {
            let mut error = Error::not_found(&at, name);
            error.detail = if pod_claims.is_empty() {
                "must be one of the names in pod.spec.resourceClaims which is empty".to_owned()
            } else {
                let known: Vec<&str> = pod_claims.iter().copied().collect();
                format!(
                    "must be one of the names in pod.spec.resourceClaims: {}",
                    known.join(", ")
                )
            };
            errors.push(error);
        }
    }
    errors
}

fn validate_requirements(
    requirements: &Value,
    name_errors: fn(&str, &Path, RequirementOptions) -> ErrorList,
    pod_claims: &BTreeSet<&str>,
    path: &Path,
    options: RequirementOptions,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let (limits_path, requests_path) = (path.child("limits"), path.child("requests"));
    let is_compute = |name: &str| name == CPU || name == MEMORY;
    let huge_page_errors = |name: &str, quantity: &Quantity, at: &Path| -> ErrorList {
        if options.allow_indivisible_huge_pages_values {
            return ErrorList::new();
        }
        huge_page_value_error(name, quantity)
            .map(|message| Error::invalid(at, quantity.to_string(), message))
            .into_iter()
            .collect()
    };
    let (mut compute, mut huge_pages) = (false, false);
    let limits: BTreeMap<&str, Quantity> = resource_list(requirements, "limits").collect();
    for (name, quantity) in &limits {
        let at = limits_path.key(name);
        errors.append(name_errors(name, &at, options));
        errors.append(validate_quantity_value(name, quantity, &at));
        if is_huge_page(name) {
            huge_pages = true;
            errors.append(huge_page_errors(name, quantity, &at));
        }
        compute |= is_compute(name);
    }
    for (name, quantity) in resource_list(requirements, "requests") {
        let at = requests_path.key(name);
        let names = name_errors(name, &at, options);
        let name_ok = names.is_empty();
        errors.append(names);
        errors.append(validate_quantity_value(name, &quantity, &at));
        if is_limit_only(name) {
            if name_ok {
                errors.push(Error::forbidden(
                    &at,
                    format!("{name} may only be specified in limits, not requests"),
                ));
            }
            continue;
        }
        match limits.get(name) {
            Some(limit) => {
                if quantity != *limit && !is_overcommit_allowed(name) {
                    errors.push(Error::invalid(
                        &requests_path,
                        quantity.to_string(),
                        format!("must be equal to {name} limit of {limit}"),
                    ));
                } else if quantity > *limit {
                    errors.push(Error::invalid(
                        &requests_path,
                        quantity.to_string(),
                        format!("must be less than or equal to {name} limit of {limit}"),
                    ));
                }
            }
            None if !is_overcommit_allowed(name) => errors.push(Error::required(
                &limits_path,
                "Limit must be set for non overcommitable resources",
            )),
            None => {}
        }
        if is_huge_page(name) {
            huge_pages = true;
            errors.append(huge_page_errors(name, &quantity, &at));
        }
        compute |= is_compute(name);
    }
    if !compute && huge_pages {
        errors.push(Error::forbidden(path, "HugePages require cpu or memory"));
    }
    errors.append(validate_claim_names(
        list(requirements, "claims"),
        pod_claims,
        &path.child("claims"),
    ));
    errors
}

/// The `resources` of a container.
pub(super) fn validate_container_requirements(
    requirements: &Value,
    pod_claims: &BTreeSet<&str>,
    path: &Path,
    options: RequirementOptions,
) -> ErrorList {
    validate_requirements(
        requirements,
        validate_container_name,
        pod_claims,
        path,
        options,
    )
}

/// The pod-level `resources` of a pod spec.
pub(super) fn validate_pod_requirements(
    requirements: &Value,
    pod_claims: &BTreeSet<&str>,
    path: &Path,
    options: RequirementOptions,
) -> ErrorList {
    let mut errors = validate_requirements(
        requirements,
        validate_pod_level_name,
        pod_claims,
        path,
        options,
    );
    if let Some(limit) = resource_list(requirements, "limits").find(|(name, _)| *name == PID) {
        let at = path.child("limits").key(PID);
        let value = limit.1.value();
        if !options.allow_pod_pid_limit {
            errors.push(Error::forbidden(
                &at,
                "requires the PerPodPIDLimit feature gate",
            ));
        } else if !(MIN_POD_PID_LIMIT..=MAX_POD_PID_LIMIT).contains(&value) {
            errors.push(Error::invalid(
                &at,
                limit.1.to_string(),
                format!("pids limit must be between {MIN_POD_PID_LIMIT} and {MAX_POD_PID_LIMIT}"),
            ));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn container(requirements: &Value) -> Vec<String> {
        validate_container_requirements(
            requirements,
            &BTreeSet::new(),
            &Path::new("resources"),
            RequirementOptions::default(),
        )
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    #[test]
    fn accepts_ordinary_requirements() {
        for good in [
            json!({"limits": {"cpu": "10", "memory": "10G", "my.org/resource": "10"}}),
            json!({"requests": {"cpu": "100m", "memory": 1024}, "limits": {"cpu": 1}}),
            json!({"limits": {"hugepages-2Mi": "4Mi", "cpu": 1},
                   "requests": {"hugepages-2Mi": "4Mi"}}),
            json!({"limits": {"example.com/gpu": 2}, "requests": {"example.com/gpu": "2"}}),
            json!({}),
        ] {
            assert_eq!(container(&good), [""; 0], "{good}");
        }
    }

    #[test]
    fn reports_bad_requirements_as_upstream() {
        assert_eq!(
            container(&json!({"limits": {"disk": "1"}})),
            [
                "resources.limits[disk]: Invalid value: \"disk\": must be a standard resource \
                 type or fully qualified",
                "resources.limits[disk]: Invalid value: \"disk\": must be a standard resource for \
                 containers"
            ]
        );
        assert_eq!(
            container(&json!({"limits": {"cpu": "1"}, "requests": {"cpu": "2"}})),
            [
                "resources.requests: Invalid value: \"2\": must be less than or equal to cpu limit \
              of 1"
            ]
        );
        assert_eq!(
            container(&json!({"requests": {"example.com/gpu": "2"}})),
            [
                "resources.limits: Required value: Limit must be set for non overcommitable \
              resources"
            ]
        );
        assert_eq!(
            container(&json!({"limits": {"example.com/gpu": "500m"}})),
            ["resources.limits[example.com/gpu]: Invalid value: \"500m\": must be an integer"]
        );
        assert_eq!(
            container(&json!({"limits": {"cpu": "-1"}})),
            ["resources.limits[cpu]: Invalid value: \"-1\": must be greater than or equal to 0"]
        );
        assert_eq!(
            container(&json!({"limits": {"hugepages-2Mi": "2Mi"}})),
            ["resources: Forbidden: HugePages require cpu or memory"]
        );
        assert_eq!(
            container(&json!({"limits": {"hugepages-2Mi": "3Mi", "cpu": 1}})),
            [
                "resources.limits[hugepages-2Mi]: Invalid value: \"3Mi\": 3Mi is not positive \
              integer multiple of hugepages-2Mi"
            ]
        );
        assert_eq!(
            container(&json!({"limits": {"swap": "1Gi"}})).len(),
            2,
            "swap needs its gate"
        );
        assert_eq!(
            container(&json!({"claims": [{"name": "a"}, {"name": ""}]})),
            [
                "resources.claims[0]: Not found: \"a\": must be one of the names in \
                 pod.spec.resourceClaims which is empty",
                "resources.claims[1]: Required value"
            ]
        );
    }

    #[test]
    fn pod_level_requirements() {
        let check = |requirements: Value, allow_pid: bool| -> Vec<String> {
            validate_pod_requirements(
                &requirements,
                &BTreeSet::new(),
                &Path::new("resources"),
                RequirementOptions {
                    allow_pod_pid_limit: allow_pid,
                    ..RequirementOptions::default()
                },
            )
            .iter()
            .map(ToString::to_string)
            .collect()
        };
        assert_eq!(
            check(json!({"limits": {"cpu": 1, "memory": "1Gi"}}), false),
            [""; 0]
        );
        assert_eq!(
            check(json!({"limits": {"ephemeral-storage": "1Gi"}}), false),
            [
                "resources.limits[ephemeral-storage]: Unsupported value: \"ephemeral-storage\": \
              supported values: \"cpu\", \"hugepages-\", \"memory\""
            ]
        );
        assert_eq!(
            check(json!({"limits": {"pid": 10}}), false),
            ["resources.limits[pid]: Forbidden: requires the PerPodPIDLimit feature gate"]
        );
        assert_eq!(check(json!({"limits": {"pid": 128}}), true), [""; 0]);
        assert_eq!(
            check(json!({"limits": {"pid": 0}}), true),
            [
                "resources.limits[pid]: Invalid value: \"0\": pids limit must be between 128 and \
              16384"
            ]
        );
    }

    #[test]
    fn name_classes() {
        assert!(is_extended("example.com/gpu"));
        assert!(!is_extended("kubernetes.io/thing"));
        assert!(!is_extended("requests.example.com/gpu"));
        assert!(is_native("cpu") && is_native("kubernetes.io/x"));
        assert!(is_standard("storage") && !is_standard_quota("storage"));
        assert!(is_standard_quota("requests.hugepages-2Mi"));
        assert!(is_integer_resource("pods") && !is_integer_resource("cpu"));
        assert!(validate_quota_name("requests.cpu", &Path::new("x")).is_empty());
        assert_eq!(validate_quota_name("storage", &Path::new("x")).len(), 1);
    }
}
