//! The containers of a pod: defaults and validation of containers, init containers and
//! ephemeral containers with their ports, environment, mounts, probes, lifecycle hooks,
//! resources and security context.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::name_is_dns_subdomain;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::super::access::{
    boolean, default_to, existing_mut, field, int, is_true, list, list_mut, map, set, string,
    strings,
};
use super::super::apimachinery::{
    dns1123_label, inclusive_range_error, is_http_header_name, is_relaxed_env_var_name,
    is_valid_port_name, is_valid_port_num, nonnegative, qualified_name,
};
use super::super::configmap::key_errors;
use super::super::resources::{self, RequirementOptions, quantity};
use super::Options;
use super::security::validate_windows_security_context_options;
use super::volumes::Volumes;

const EPHEMERAL: &str = "cannot be set for an Ephemeral Container";
const NOT_SIDECAR: &str = "may not be set for init containers without restartPolicy=Always";
const ONE_HANDLER: &str = "may not specify more than 1 handler type";
const MAX_ID: i64 = i32::MAX as i64;
const MAX_LOCALHOST_PROFILE_LENGTH: usize = 4095;
const MEMORY_DIVISORS: [&str; 13] = [
    "1", "1k", "1M", "1G", "1T", "1P", "1E", "1Ki", "1Mi", "1Gi", "1Ti", "1Pi", "1Ei",
];
const MEMORY_DIVISOR_TEXT: &str = "1, 1k, 1M, 1G, 1T, 1P, 1E, 1Ki, 1Mi, 1Gi, 1Ti, 1Pi, 1Ei";
/// The `fieldRef` paths an environment variable may name.
const ENV_FIELD_PATHS: [&str; 9] = [
    "metadata.name",
    "metadata.namespace",
    "metadata.uid",
    "spec.nodeName",
    "spec.serviceAccountName",
    "status.hostIP",
    "status.hostIPs",
    "status.podIP",
    "status.podIPs",
];
/// The `resourceFieldRef` resources of a container, sorted.
pub(crate) const CONTAINER_RESOURCE_FIELDS: [&str; 6] = [
    "limits.cpu",
    "limits.ephemeral-storage",
    "limits.memory",
    "requests.cpu",
    "requests.ephemeral-storage",
    "requests.memory",
];
pub(crate) const HUGE_PAGES_FIELD_PREFIXES: [&str; 2] =
    ["limits.hugepages-", "requests.hugepages-"];
const LINUX_SIGNALS: [&str; 34] = [
    "SIGABRT",
    "SIGALRM",
    "SIGBUS",
    "SIGCHLD",
    "SIGCLD",
    "SIGCONT",
    "SIGFPE",
    "SIGHUP",
    "SIGILL",
    "SIGINT",
    "SIGIO",
    "SIGIOT",
    "SIGKILL",
    "SIGPIPE",
    "SIGPOLL",
    "SIGPROF",
    "SIGPWR",
    "SIGQUIT",
    "SIGSEGV",
    "SIGSTKFLT",
    "SIGSTOP",
    "SIGSYS",
    "SIGTERM",
    "SIGTRAP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGUSR1",
    "SIGUSR2",
    "SIGVTALRM",
    "SIGWINCH",
    "SIGXCPU",
    "SIGXFSZ",
];

/// What the validation of a container needs to know about its pod.
pub(crate) struct PodScope<'a> {
    pub volumes: &'a Volumes<'a>,
    /// The names in `spec.resourceClaims`.
    pub claim_names: &'a BTreeSet<&'a str>,
    /// `spec.terminationGracePeriodSeconds`.
    pub grace_period: Option<i64>,
    /// `spec.restartPolicy`, empty if unset.
    pub restart_policy: &'a str,
    /// `spec.hostUsers`, true if unset.
    pub host_users: bool,
    /// `spec.os.name`.
    pub os: Option<&'a str>,
}

/// Every container of a pod spec with the path of its list under the spec: containers,
/// then init containers, then ephemeral containers.
pub(crate) fn all_containers(spec: &Value) -> impl Iterator<Item = (&'static str, usize, &Value)> {
    ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .flat_map(move |key| {
            list(spec, key)
                .iter()
                .enumerate()
                .map(move |(i, container)| (key, i, container))
        })
}

fn is_restartable_init_container(container: &Value) -> bool {
    string(container, "restartPolicy") == "Always"
}

fn invalid_each(path: &Path, value: &str, messages: Vec<String>) -> ErrorList {
    messages
        .into_iter()
        .map(|message| Error::invalid(path, value, message))
        .collect()
}

/// A `spec.containers[*].image` of a pod, as opposed to one in a template: no padding.
pub(crate) fn validate_container_only_for_pod(container: &Value, path: &Path) -> ErrorList {
    let image = string(container, "image");
    if image.len() != image.trim().len() {
        return Error::invalid(
            &path.child("image"),
            image,
            "must not have leading or trailing whitespace",
        )
        .into();
    }
    ErrorList::new()
}

pub(crate) fn validate_containers_only_for_pod(containers: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, container) in containers.iter().enumerate() {
        errors.append(validate_container_only_for_pod(container, &path.index(i)));
    }
    errors
}

/// The image of a container that an update sets.
pub(crate) fn validate_container_image(image: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if image.is_empty() {
        errors.push(Error::required(path, ""));
    }
    if image.trim().len() != image.len() {
        errors.push(Error::invalid(
            path,
            image,
            "must not have leading or trailing whitespace",
        ));
    }
    errors
}

fn not_supported(path: &Path, value: &str, valid: &[&str]) -> Error {
    Error::not_supported(path, value, valid)
}

fn validate_ports(ports: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, port) in ports.iter().enumerate() {
        let at = path.index(i);
        let name = string(port, "name");
        if !name.is_empty() {
            let messages = is_valid_port_name(name);
            if !messages.is_empty() {
                errors.append(invalid_each(&at.child("name"), name, messages));
            } else if !names.insert(name) {
                errors.push(Error::duplicate(&at.child("name"), name));
            }
        }
        match int(port, "containerPort").unwrap_or(0) {
            0 => errors.push(Error::required(&at.child("containerPort"), "")),
            number => {
                for message in is_valid_port_num(number) {
                    errors.push(Error::invalid(&at.child("containerPort"), number, message));
                }
            }
        }
        let host_port = int(port, "hostPort").unwrap_or(0);
        if host_port != 0 {
            for message in is_valid_port_num(host_port) {
                errors.push(Error::invalid(&at.child("hostPort"), host_port, message));
            }
        }
        match string(port, "protocol") {
            "" => errors.push(Error::required(&at.child("protocol"), "")),
            "TCP" | "UDP" | "SCTP" => {}
            other => errors.push(not_supported(
                &at.child("protocol"),
                other,
                &["SCTP", "TCP", "UDP"],
            )),
        }
    }
    errors
}

/// Reports host ports that `seen` already holds and adds the others to it. A host port
/// is identified by protocol, host IP and number.
pub(crate) fn accumulate_unique_host_ports(
    containers: &[Value],
    seen: &mut BTreeSet<String>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for (ci, container) in containers.iter().enumerate() {
        let ports = path.index(ci).child("ports");
        for (pi, port) in list(container, "ports").iter().enumerate() {
            let number = int(port, "hostPort").unwrap_or(0);
            if number == 0 {
                continue;
            }
            let key = format!(
                "{}/{}/{number}",
                string(port, "protocol"),
                string(port, "hostIP")
            );
            if seen.contains(&key) {
                errors.push(Error::duplicate(
                    &ports.index(pi).child("hostPort"),
                    key.as_str(),
                ));
            } else {
                seen.insert(key);
            }
        }
    }
    errors
}

fn check_host_port_conflicts(containers: &[Value], path: &Path) -> ErrorList {
    accumulate_unique_host_ports(containers, &mut BTreeSet::new(), path)
}

fn path_has_backsteps(target: &str) -> bool {
    target.split('/').any(|part| part == "..")
}

fn validate_path_no_backsteps(target: &str, path: &Path) -> ErrorList {
    if path_has_backsteps(target) {
        return Error::invalid(path, target, "must not contain '..'").into();
    }
    ErrorList::new()
}

fn validate_local_descending_path(target: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if target.starts_with('/') {
        errors.push(Error::invalid(path, target, "must be a relative path"));
    }
    errors.append(validate_path_no_backsteps(target, path));
    errors
}

/// Splits `metadata.labels['key']` into the path and the subscript.
fn split_maybe_subscripted_path(field_path: &str) -> Option<(&str, &str)> {
    let (path, subscript) = field_path.strip_suffix("']")?.split_once("['")?;
    (!path.is_empty()).then_some((path, subscript))
}

/// Validates an `ObjectFieldSelector` against the field paths its place supports.
pub(crate) fn validate_object_field_selector(
    selector: &Value,
    expressions: &[&str],
    path: &Path,
) -> ErrorList {
    let (version, field_path) = (
        string(selector, "apiVersion"),
        string(selector, "fieldPath"),
    );
    if version.is_empty() {
        return Error::required(&path.child("apiVersion"), "").into();
    }
    if field_path.is_empty() {
        return Error::required(&path.child("fieldPath"), "").into();
    }
    let subscripted = split_maybe_subscripted_path(field_path);
    let conversion_error = if version != "v1" {
        Some(format!("unsupported pod version: {version}"))
    } else if let Some((prefix, _)) = subscripted {
        (!matches!(prefix, "metadata.annotations" | "metadata.labels"))
            .then(|| format!("field label does not support subscript: {field_path}"))
    } else {
        const CONVERTIBLE: [&str; 15] = [
            "metadata.annotations",
            "metadata.labels",
            "metadata.name",
            "metadata.namespace",
            "metadata.uid",
            "spec.nodeName",
            "spec.restartPolicy",
            "spec.serviceAccountName",
            "spec.schedulerName",
            "status.phase",
            "status.hostIP",
            "status.hostIPs",
            "status.podIP",
            "status.podIPs",
            "spec.host",
        ];
        (!CONVERTIBLE.contains(&field_path))
            .then(|| format!("field label not supported: {field_path}"))
    };
    if let Some(error) = conversion_error {
        return Error::invalid(
            &path.child("fieldPath"),
            field_path,
            format!("error converting fieldPath: {error}"),
        )
        .into();
    }
    match subscripted {
        Some(("metadata.annotations", subscript)) => {
            qualified_name(&subscript.to_lowercase(), path)
        }
        Some((_, subscript)) => qualified_name(subscript, path),
        None => {
            let internal = if field_path == "spec.host" {
                "spec.nodeName"
            } else {
                field_path
            };
            if expressions.contains(&internal) {
                return ErrorList::new();
            }
            let mut sorted = expressions.to_vec();
            sorted.sort_unstable();
            not_supported(&path.child("fieldPath"), internal, &sorted).into()
        }
    }
}

fn validate_resource_divisor(resource: &str, divisor: Option<&Value>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(divisor) = divisor.and_then(quantity).filter(|q| !q.is_zero()) else {
        return errors;
    };
    let divisor = divisor.to_string();
    let at = path.child("divisor");
    let in_memory_set = MEMORY_DIVISORS.contains(&divisor.as_str());
    match resource {
        "limits.cpu" | "requests.cpu" if !matches!(divisor.as_str(), "1m" | "1") => {
            errors.push(Error::invalid(
                &at,
                resource,
                "only divisor's values 1m and 1 are supported with the cpu resource",
            ));
        }
        "limits.memory" | "requests.memory" if !in_memory_set => {
            errors.push(Error::invalid(
                &at,
                resource,
                format!(
                    "only divisor's values {MEMORY_DIVISOR_TEXT} are supported with the memory \
                     resource"
                ),
            ));
        }
        "limits.ephemeral-storage" | "requests.ephemeral-storage" if !in_memory_set => {
            errors.push(Error::invalid(
                &at,
                resource,
                format!(
                    "only divisor's values {MEMORY_DIVISOR_TEXT} are supported with the local \
                     ephemeral storage resource"
                ),
            ));
        }
        _ => {}
    }
    if HUGE_PAGES_FIELD_PREFIXES
        .iter()
        .any(|prefix| resource.starts_with(prefix))
        && !in_memory_set
    {
        errors.push(Error::invalid(
            &at,
            resource,
            format!(
                "only divisor's values {MEMORY_DIVISOR_TEXT} are supported with the hugepages \
                 resource"
            ),
        ));
    }
    errors
}

/// Validates a `ResourceFieldSelector`. `expressions` must be sorted; `volume` is true
/// where the selector must name its container.
pub(crate) fn validate_container_resource_field_selector(
    selector: &Value,
    expressions: &[&str],
    prefixes: &[&str],
    path: &Path,
    volume: bool,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let resource = string(selector, "resource");
    if volume && string(selector, "containerName").is_empty() {
        errors.push(Error::required(&path.child("containerName"), ""));
    } else if resource.is_empty() {
        errors.push(Error::required(&path.child("resource"), ""));
    } else if !expressions.contains(&resource)
        && !prefixes.iter().any(|prefix| resource.starts_with(prefix))
    {
        errors.push(not_supported(
            &path.child("resource"),
            resource,
            expressions,
        ));
    }
    errors.append(validate_resource_divisor(
        resource,
        field(selector, "divisor"),
        path,
    ));
    errors
}

fn validate_key_selector(selector: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let (name, key) = (string(selector, "name"), string(selector, "key"));
    errors.append(invalid_each(
        &path.child("name"),
        name,
        name_is_dns_subdomain(name, false),
    ));
    if key.is_empty() {
        errors.push(Error::required(&path.child("key"), ""));
    } else {
        errors.append(invalid_each(&path.child("key"), key, key_errors(key)));
    }
    errors
}

fn validate_file_key_selector(selector: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let key = string(selector, "key");
    if key.is_empty() {
        errors.push(Error::required(&path.child("key"), ""));
    } else {
        errors.append(invalid_each(
            &path.child("key"),
            key,
            is_relaxed_env_var_name(key),
        ));
    }
    let volume = string(selector, "volumeName");
    if volume.is_empty() {
        errors.push(Error::required(&path.child("volumeName"), ""));
    } else {
        errors.append(dns1123_label(volume, &path.child("volumeName")));
    }
    let file = string(selector, "path");
    if file.is_empty() {
        errors.push(Error::required(&path.child("path"), ""));
    } else {
        errors.append(validate_path_no_backsteps(file, &path.child("path")));
    }
    errors
}

fn validate_env_value_from(var: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(from) = field(var, "valueFrom") else {
        return errors;
    };
    let mut sources = 0;
    if let Some(selector) = field(from, "fieldRef") {
        sources += 1;
        errors.append(validate_object_field_selector(
            selector,
            &ENV_FIELD_PATHS,
            &path.child("fieldRef"),
        ));
    }
    if let Some(selector) = field(from, "resourceFieldRef") {
        sources += 1;
        errors.append(validate_container_resource_field_selector(
            selector,
            &CONTAINER_RESOURCE_FIELDS,
            &HUGE_PAGES_FIELD_PREFIXES,
            &path.child("resourceFieldRef"),
            false,
        ));
    }
    for key in ["configMapKeyRef", "secretKeyRef"] {
        if let Some(selector) = field(from, key) {
            sources += 1;
            errors.append(validate_key_selector(selector, &path.child(key)));
        }
    }
    if let Some(selector) = field(from, "fileKeyRef") {
        sources += 1;
        errors.append(validate_file_key_selector(
            selector,
            &path.child("fileKeyRef"),
        ));
    }
    if sources == 0 {
        let detail = if options.allow_env_files_validation {
            "must specify one of: `fieldRef`, `resourceFieldRef`, `configMapKeyRef`, \
             `secretKeyRef` or `fileKeyRef`"
        } else {
            "must specify one of: `fieldRef`, `resourceFieldRef`, `configMapKeyRef` or \
             `secretKeyRef`"
        };
        errors.push(Error::invalid(path, "", detail));
    } else if !string(var, "value").is_empty() {
        errors.push(Error::invalid(
            path,
            "",
            "may not be specified when `value` is not empty",
        ));
    } else if sources > 1 {
        errors.push(Error::invalid(
            path,
            "",
            "may not have more than one field specified at a time",
        ));
    }
    errors
}

/// Validates the `env` of a container located at `path`.
pub(crate) fn validate_env(vars: &[Value], path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, var) in vars.iter().enumerate() {
        let at = path.index(i);
        let name = string(var, "name");
        if name.is_empty() {
            errors.push(Error::required(&at.child("name"), ""));
        } else {
            errors.append(invalid_each(
                &at.child("name"),
                name,
                is_relaxed_env_var_name(name),
            ));
        }
        errors.append(validate_env_value_from(
            var,
            &at.child("valueFrom"),
            options,
        ));
    }
    errors
}

/// Validates the `envFrom` of a container located at `path`.
pub(crate) fn validate_env_from(sources: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, source) in sources.iter().enumerate() {
        let at = path.index(i);
        let prefix = string(source, "prefix");
        if !prefix.is_empty() {
            errors.append(invalid_each(
                &at.child("prefix"),
                prefix,
                is_relaxed_env_var_name(prefix),
            ));
        }
        let mut count = 0;
        for key in ["configMapRef", "secretRef"] {
            let Some(reference) = field(source, key) else {
                continue;
            };
            count += 1;
            let name = string(reference, "name");
            let name_path = at.child(key).child("name");
            if name.is_empty() {
                errors.push(Error::required(&name_path, ""));
            } else {
                errors.append(invalid_each(
                    &name_path,
                    name,
                    name_is_dns_subdomain(name, true),
                ));
            }
        }
        if count == 0 {
            errors.push(Error::invalid(
                path,
                "",
                "must specify one of: `configMapRef` or `secretRef`",
            ));
        } else if count > 1 {
            errors.push(Error::invalid(
                path,
                "",
                "may not have more than one field specified at a time",
            ));
        }
    }
    errors
}

fn is_privileged(container: &Value) -> bool {
    field(container, "securityContext").is_some_and(|sc| is_true(sc, "privileged"))
}

fn validate_mount_propagation(mode: &str, container: Option<&Value>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if !matches!(mode, "Bidirectional" | "HostToContainer" | "None") {
        errors.push(not_supported(
            path,
            mode,
            &["Bidirectional", "HostToContainer", "None"],
        ));
    }
    if let Some(container) = container
        && mode == "Bidirectional"
        && !is_privileged(container)
    {
        errors.push(Error::forbidden(
            path,
            "Bidirectional mount propagation is available only to privileged containers",
        ));
    }
    errors
}

fn validate_mount_recursive_read_only(mount: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if field(mount, "recursiveReadOnly").is_none() {
        return errors;
    }
    match string(mount, "recursiveReadOnly") {
        "Disabled" => {}
        "Enabled" | "IfPossible" => {
            if !is_true(mount, "readOnly") {
                errors.push(Error::forbidden(
                    path,
                    "may only be specified when readOnly is true",
                ));
            }
            if field(mount, "mountPropagation").is_some()
                && string(mount, "mountPropagation") != "None"
            {
                errors.push(Error::forbidden(
                    path,
                    "may only be specified when mountPropagation is None or not specified",
                ));
            }
        }
        other => errors.push(not_supported(
            path,
            other,
            &["Disabled", "Enabled", "IfPossible"],
        )),
    }
    errors
}

fn validate_bind_mount_options(options: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, option) in options.iter().enumerate() {
        let option = option.as_str().unwrap_or_default();
        if !matches!(option, "nodev" | "noexec" | "nosuid") {
            errors.push(not_supported(
                &path.index(i),
                option,
                &["nodev", "noexec", "nosuid"],
            ));
        }
        if !seen.insert(option) {
            errors.push(Error::duplicate(&path.index(i), option));
        }
    }
    errors
}

/// Name to path of mounts or devices; the last entry of a name wins.
fn name_map<'a>(entries: &'a [Value], path_key: &str) -> BTreeMap<&'a str, &'a str> {
    entries
        .iter()
        .map(|entry| (string(entry, "name"), string(entry, path_key)))
        .collect()
}

/// Validates the `volumeMounts` of a container located at `path`. `devices` maps the
/// names of its volume devices to their paths; `container` is absent where there is no
/// security context to consult.
pub(crate) fn validate_volume_mounts(
    mounts: &[Value],
    devices: &BTreeMap<&str, &str>,
    volumes: &Volumes<'_>,
    container: Option<&Value>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut mount_points = BTreeSet::new();
    for (i, mount) in mounts.iter().enumerate() {
        let at = path.index(i);
        let (name, mount_path) = (string(mount, "name"), string(mount, "mountPath"));
        if name.is_empty() {
            errors.push(Error::required(&at.child("name"), ""));
        }
        if !volumes.contains_key(name) {
            errors.push(Error::not_found(&at.child("name"), name));
        }
        if mount_path.is_empty() {
            errors.push(Error::required(&at.child("mountPath"), ""));
        }
        if !mount_points.insert(mount_path) {
            errors.push(Error::invalid(
                &at.child("mountPath"),
                mount_path,
                "must be unique",
            ));
        }
        if devices.contains_key(name) {
            errors.push(Error::invalid(
                &at.child("name"),
                name,
                "must not already exist in volumeDevices",
            ));
        }
        if devices.values().any(|device| *device == mount_path) {
            errors.push(Error::invalid(
                &at.child("mountPath"),
                mount_path,
                "must not already exist as a path in volumeDevices",
            ));
        }
        let (sub_path, sub_path_expr) = (string(mount, "subPath"), string(mount, "subPathExpr"));
        if !sub_path.is_empty() {
            errors.append(validate_local_descending_path(
                sub_path,
                &path.child("subPath"),
            ));
        }
        if !sub_path_expr.is_empty() {
            if !sub_path.is_empty() {
                errors.push(Error::invalid(
                    &at.child("subPathExpr"),
                    sub_path_expr,
                    "subPathExpr and subPath are mutually exclusive",
                ));
            }
            errors.append(validate_local_descending_path(
                sub_path_expr,
                &path.child("subPathExpr"),
            ));
        }
        if field(mount, "mountPropagation").is_some() {
            errors.append(validate_mount_propagation(
                string(mount, "mountPropagation"),
                container,
                &path.child("mountPropagation"),
            ));
        }
        errors.append(validate_mount_recursive_read_only(
            mount,
            &path.child("recursiveReadOnly"),
        ));
        let bind_options = list(mount, "bindMountOptions");
        let bind_path = at.child("bindMountOptions");
        errors.append(validate_bind_mount_options(bind_options, &bind_path));
        if !bind_options.is_empty()
            && volumes
                .get(name)
                .is_some_and(|volume| field(volume, "image").is_some())
        {
            errors.push(Error::invalid(
                &bind_path,
                BadValue::Json(Value::Array(bind_options.to_vec())),
                "bindMountOptions may not be used with image volumes",
            ));
        }
    }
    errors
}

/// Validates the `volumeDevices` of a container located at `path`. `mounts` maps the
/// names of its volume mounts to their paths.
pub(crate) fn validate_volume_devices(
    devices: &[Value],
    mounts: &BTreeMap<&str, &str>,
    volumes: &Volumes<'_>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let (mut paths, mut names) = (BTreeSet::new(), BTreeSet::new());
    for (i, device) in devices.iter().enumerate() {
        let at = path.index(i);
        let (name, device_path) = (string(device, "name"), string(device, "devicePath"));
        let volume = volumes.get(name);
        if name.is_empty() {
            errors.push(Error::required(&at.child("name"), ""));
        }
        if names.contains(name) {
            errors.push(Error::invalid(&at.child("name"), name, "must be unique"));
        }
        match volume {
            Some(volume) => {
                let claim = field(volume, "persistentVolumeClaim").is_some()
                    || field(volume, "ephemeral").is_some();
                if !claim {
                    errors.push(Error::invalid(
                        &at.child("name"),
                        name,
                        "can only use volume source type of PersistentVolumeClaim or Ephemeral \
                         for block mode",
                    ));
                }
            }
            None => errors.push(Error::not_found(&at.child("name"), name)),
        }
        if device_path.is_empty() {
            errors.push(Error::required(&at.child("devicePath"), ""));
        }
        if paths.contains(device_path) {
            errors.push(Error::invalid(
                &at.child("devicePath"),
                device_path,
                "must be unique",
            ));
        }
        if !device_path.is_empty() && path_has_backsteps(device_path) {
            errors.push(Error::invalid(
                &at.child("devicePath"),
                device_path,
                "can not contain backsteps ('..')",
            ));
        } else {
            paths.insert(device_path);
        }
        if mounts.contains_key(name) {
            errors.push(Error::invalid(
                &at.child("name"),
                name,
                "must not already exist in volumeMounts",
            ));
        }
        if mounts.values().any(|mount| *mount == device_path) {
            errors.push(Error::invalid(
                &at.child("devicePath"),
                device_path,
                "must not already exist as a path in volumeMounts",
            ));
        }
        if !name.is_empty() {
            names.insert(name);
        }
    }
    errors
}

/// A port given as a number or as the name of a container port.
pub(crate) fn validate_port_num_or_name(port: Option<&Value>, path: &Path) -> ErrorList {
    match port {
        Some(Value::String(name)) => invalid_each(path, name, is_valid_port_name(name)),
        other => {
            let number = other.and_then(Value::as_i64).unwrap_or(0);
            is_valid_port_num(number)
                .into_iter()
                .map(|message| Error::invalid(path, number, message))
                .collect()
        }
    }
}

fn validate_http_get(action: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if string(action, "path").is_empty() {
        errors.push(Error::required(&path.child("path"), ""));
    }
    errors.append(validate_port_num_or_name(
        field(action, "port"),
        &path.child("port"),
    ));
    let scheme = string(action, "scheme");
    if !matches!(scheme, "HTTP" | "HTTPS") {
        errors.push(not_supported(
            &path.child("scheme"),
            scheme,
            &["HTTP", "HTTPS"],
        ));
    }
    for header in list(action, "httpHeaders") {
        let name = string(header, "name");
        errors.append(invalid_each(
            &path.child("httpHeaders"),
            name,
            is_http_header_name(name),
        ));
    }
    if field(action, "protocol").is_some() {
        let protocol = string(action, "protocol");
        let host = string(action, "host");
        if !matches!(protocol, "HTTP1" | "HTTP2") {
            errors.push(not_supported(
                &path.child("protocol"),
                protocol,
                &["HTTP1", "HTTP2"],
            ));
        } else if protocol == "HTTP2" && scheme != "HTTP" {
            errors.push(Error::invalid(
                &path.child("protocol"),
                protocol,
                "is only supported with HTTP (H2C)",
            ));
        } else if protocol == "HTTP2" && !host.is_empty() {
            errors.push(Error::invalid(
                &path.child("host"),
                host,
                "must be empty when `protocol` is \"HTTP2\"",
            ));
        }
    }
    errors
}

fn validate_grpc(action: &Value, path: &Path) -> ErrorList {
    let mut errors = validate_port_num_or_name(field(action, "port"), &path.child("port"));
    if field(action, "mode").is_some() && !matches!(string(action, "mode"), "Plaintext" | "TLS") {
        errors.push(not_supported(
            &path.child("mode"),
            string(action, "mode"),
            &["Plaintext", "TLS"],
        ));
    }
    errors
}

fn validate_sleep(action: &Value, grace_period: Option<i64>, path: &Path) -> ErrorList {
    let seconds = int(action, "seconds").unwrap_or(0);
    match grace_period {
        Some(grace) if seconds < 0 || seconds > grace => Error::invalid(
            path,
            seconds,
            format!("must be non-negative and less than terminationGracePeriodSeconds ({grace})"),
        )
        .into(),
        _ => ErrorList::new(),
    }
}

/// Validates the one action of a probe or lifecycle hook; `kinds` are the actions its
/// place allows, in the order upstream checks them.
fn validate_handler(
    handler: &Value,
    kinds: &[&str],
    grace_period: Option<i64>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut count = 0;
    for kind in kinds {
        let Some(action) = field(handler, kind) else {
            continue;
        };
        let at = path.child(kind);
        if count > 0 {
            errors.push(Error::forbidden(&at, ONE_HANDLER));
            continue;
        }
        count += 1;
        match *kind {
            "exec" => {
                if list(action, "command").is_empty() {
                    errors.push(Error::required(&at.child("command"), ""));
                }
            }
            "httpGet" => errors.append(validate_http_get(action, &at)),
            "tcpSocket" => errors.append(validate_port_num_or_name(
                field(action, "port"),
                &at.child("port"),
            )),
            "grpc" => errors.append(validate_grpc(action, &at)),
            _ => errors.append(validate_sleep(action, grace_period, &at)),
        }
    }
    if count == 0 {
        errors.push(Error::required(path, "must specify a handler type"));
    }
    errors
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeKind {
    Liveness,
    Readiness,
    Startup,
}

fn validate_probe(
    probe: Option<&Value>,
    kind: ProbeKind,
    grace_period: Option<i64>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(probe) = probe else {
        return errors;
    };
    errors.append(validate_handler(
        probe,
        &["exec", "httpGet", "tcpSocket", "grpc"],
        grace_period,
        path,
    ));
    for key in [
        "initialDelaySeconds",
        "timeoutSeconds",
        "periodSeconds",
        "successThreshold",
        "failureThreshold",
    ] {
        errors.append(nonnegative(int(probe, key).unwrap_or(0), &path.child(key)));
    }
    let grace = int(probe, "terminationGracePeriodSeconds");
    let grace_path = path.child("terminationGracePeriodSeconds");
    if let Some(grace) = grace.filter(|g| *g <= 0) {
        errors.push(Error::invalid(&grace_path, grace, "must be greater than 0"));
    }
    if kind == ProbeKind::Readiness {
        if let Some(grace) = grace {
            errors.push(Error::invalid(
                &grace_path,
                grace,
                "must not be set for readinessProbes",
            ));
        }
    } else {
        let threshold = int(probe, "successThreshold").unwrap_or(0);
        if threshold != 1 {
            errors.push(Error::invalid(
                &path.child("successThreshold"),
                threshold,
                "must be 1",
            ));
        }
    }
    errors
}

fn validate_probes(container: &Value, grace_period: Option<i64>, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (key, kind) in [
        ("livenessProbe", ProbeKind::Liveness),
        ("readinessProbe", ProbeKind::Readiness),
        ("startupProbe", ProbeKind::Startup),
    ] {
        errors.append(validate_probe(
            field(container, key),
            kind,
            grace_period,
            &path.child(key),
        ));
    }
    errors
}

fn linux_signals() -> Vec<String> {
    let mut signals: Vec<String> = LINUX_SIGNALS.iter().map(|s| (*s).to_owned()).collect();
    signals.push("SIGRTMIN".to_owned());
    signals.push("SIGRTMAX".to_owned());
    signals.extend((1..=15).map(|i| format!("SIGRTMIN+{i}")));
    signals.extend((1..=14).map(|i| format!("SIGRTMAX-{i}")));
    signals.sort_unstable();
    signals
}

fn validate_stop_signal(signal: &str, path: &Path, os: Option<&str>) -> ErrorList {
    match os {
        None => Error::forbidden(
            path,
            "may not be set for containers with empty `spec.os.name`",
        )
        .into(),
        Some("windows") if !matches!(signal, "SIGKILL" | "SIGTERM") => {
            not_supported(path, signal, &["SIGKILL", "SIGTERM"]).into()
        }
        Some("linux") => {
            let supported = linux_signals();
            if supported.iter().any(|s| s == signal) {
                return ErrorList::new();
            }
            let supported: Vec<&str> = supported.iter().map(String::as_str).collect();
            not_supported(path, signal, &supported).into()
        }
        Some(_) => ErrorList::new(),
    }
}

fn validate_lifecycle(
    lifecycle: &Value,
    grace_period: Option<i64>,
    path: &Path,
    os: Option<&str>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for key in ["postStart", "preStop"] {
        let Some(handler) = field(lifecycle, key) else {
            continue;
        };
        let path = path.child(key);
        if field(handler, "tcpSocket").is_some() {
            errors.push(Error::forbidden(
                &path.child("tcpSocket"),
                "not supported in lifecycle hooks; use exec, httpGet or sleep",
            ));
            continue;
        }
        errors.append(validate_handler(
            handler,
            &["exec", "httpGet", "sleep"],
            grace_period,
            &path,
        ));
    }
    if field(lifecycle, "stopSignal").is_some() {
        errors.append(validate_stop_signal(
            string(lifecycle, "stopSignal"),
            &path.child("stopSignal"),
            os,
        ));
    }
    errors
}

fn validate_pull_policy(policy: &str, path: &Path) -> ErrorList {
    match policy {
        "Always" | "IfNotPresent" | "Never" => ErrorList::new(),
        "" => Error::required(path, "").into(),
        other => not_supported(path, other, &["Always", "IfNotPresent", "Never"]).into(),
    }
}

fn validate_resize_policy(policies: &[Value], path: &Path, pod_restart_policy: &str) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, policy) in policies.iter().enumerate() {
        let (resource, restart) = (
            string(policy, "resourceName"),
            string(policy, "restartPolicy"),
        );
        if !seen.insert(resource) {
            errors.push(Error::duplicate(&path.index(i), resource));
        }
        match resource {
            "cpu" | "memory" => {}
            "" => errors.push(Error::required(path, "")),
            other => errors.push(not_supported(path, other, &["cpu", "memory"])),
        }
        match restart {
            "NotRequired" | "RestartContainer" => {}
            "" => errors.push(Error::required(path, "")),
            other => errors.push(not_supported(
                path,
                other,
                &["NotRequired", "RestartContainer"],
            )),
        }
        if pod_restart_policy == "Never" && restart != "NotRequired" {
            errors.push(Error::invalid(
                path,
                restart,
                "must be 'NotRequired' when pod `restartPolicy` is 'Never'",
            ));
        }
    }
    errors
}

fn validate_container_restart_policy(
    container: &Value,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let policy_path = path.child("restartPolicy");
    let rules = list(container, "restartPolicyRules");
    match field(container, "restartPolicy") {
        None if rules.is_empty() => return errors,
        None => errors.push(Error::required(
            &policy_path,
            "must specify restartPolicy when restart rules are used",
        )),
        Some(_) => {
            let policy = string(container, "restartPolicy");
            if !matches!(policy, "Always" | "Never" | "OnFailure") {
                errors.push(not_supported(
                    &policy_path,
                    policy,
                    &["Always", "Never", "OnFailure"],
                ));
            }
        }
    }
    let rules_path = path.child("restartPolicyRules");
    if rules.len() > 20 {
        errors.push(Error::too_many(&rules_path, rules.len(), 20));
    }
    let actions: &[&str] = if options.allow_restart_all_containers {
        &["Restart", "RestartAllContainers"]
    } else {
        &["Restart"]
    };
    for (i, rule) in rules.iter().enumerate() {
        let at = rules_path.index(i);
        let action = string(rule, "action");
        if !actions.contains(&action) {
            errors.push(not_supported(&at.child("action"), action, actions));
        }
        let codes_path = at.child("exitCodes");
        let Some(codes) = field(rule, "exitCodes") else {
            errors.push(Error::required(&codes_path, "must be specified"));
            continue;
        };
        let operator = string(codes, "operator");
        if !matches!(operator, "In" | "NotIn") {
            errors.push(not_supported(
                &codes_path.child("operator"),
                operator,
                &["In", "NotIn"],
            ));
        }
        let values = list(codes, "values").len();
        if values > 255 {
            errors.push(Error::too_many(&codes_path.child("values"), values, 255));
        }
    }
    errors
}

fn validate_init_container_restart_policy(
    container: &Value,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let has_rules = !list(container, "restartPolicyRules").is_empty();
    if field(container, "restartPolicy").is_none() {
        if has_rules {
            return Error::required(
                &path.child("restartPolicy"),
                "must specify restartPolicy when restart rules are used",
            )
            .into();
        }
        return ErrorList::new();
    }
    let policy = string(container, "restartPolicy");
    let always = policy == "Always";
    if !options.allow_container_restart_policy_rules {
        if always {
            return ErrorList::new();
        }
        return not_supported(&path.child("restartPolicy"), policy, &["Always"]).into();
    }
    if always && !options.allow_restart_all_containers {
        if has_rules {
            return Error::forbidden(
                &path.child("restartPolicyRules"),
                "restartPolicyRules are not allowed for init containers with restart policy \
                 Always",
            )
            .into();
        }
        return ErrorList::new();
    }
    validate_container_restart_policy(container, path, options)
}

fn requirement_options(options: &Options) -> RequirementOptions {
    RequirementOptions {
        allow_workload_controlled_swap: options.allow_workload_controlled_swap,
        allow_pod_pid_limit: options.allow_pod_pid_limit,
        allow_indivisible_huge_pages_values: options.allow_indivisible_huge_pages_values,
    }
}

fn seccomp_type_error(kind: &str, path: &Path, allow_oci: bool) -> Option<Error> {
    match kind {
        "Localhost" | "RuntimeDefault" | "Unconfined" => None,
        "OCI" if allow_oci => None,
        "" => Some(Error::required(
            path,
            "type is required when seccompProfile is set",
        )),
        other => {
            let supported: &[&str] = if allow_oci {
                &["Localhost", "RuntimeDefault", "Unconfined", "OCI"]
            } else {
                &["Localhost", "RuntimeDefault", "Unconfined"]
            };
            Some(not_supported(path, other, supported))
        }
    }
}

/// Validates a `SeccompProfile`, at pod or container level.
pub(crate) fn validate_seccomp_profile(profile: &Value, path: &Path, allow_oci: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    let kind = string(profile, "type");
    errors
        .0
        .extend(seccomp_type_error(kind, &path.child("type"), allow_oci));
    let localhost_path = path.child("localhostProfile");
    match (kind, field(profile, "localhostProfile")) {
        ("Localhost", None) => errors.push(Error::required(
            &localhost_path,
            "must be set when seccomp type is Localhost",
        )),
        ("Localhost", Some(_)) => errors.append(validate_local_descending_path(
            string(profile, "localhostProfile"),
            &localhost_path,
        )),
        (_, Some(_)) => errors.push(Error::invalid(
            &localhost_path,
            BadValue::Json(profile.clone()),
            "can only be set when seccomp type is Localhost",
        )),
        (_, None) => {}
    }
    errors
}

/// Validates an `AppArmorProfile`, at pod or container level.
pub(crate) fn validate_app_armor_profile(profile: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let localhost_path = path.child("localhostProfile");
    let localhost = field(profile, "localhostProfile").map(|v| v.as_str().unwrap_or_default());
    let required = "must be set when AppArmor type is Localhost";
    match string(profile, "type") {
        "Localhost" => match localhost {
            None => errors.push(Error::required(&localhost_path, required)),
            Some(name) => {
                if name.trim() != name {
                    errors.push(Error::invalid(
                        &localhost_path,
                        name,
                        "must not be padded with whitespace",
                    ));
                } else if name.is_empty() {
                    errors.push(Error::required(&localhost_path, required));
                }
                if name.len() > MAX_LOCALHOST_PROFILE_LENGTH {
                    errors.push(Error::too_long(
                        &localhost_path,
                        MAX_LOCALHOST_PROFILE_LENGTH,
                    ));
                }
            }
        },
        "RuntimeDefault" | "Unconfined" => {
            if let Some(name) = localhost {
                errors.push(Error::invalid(
                    &localhost_path,
                    name,
                    "can only be set when AppArmor type is Localhost",
                ));
            }
        }
        "" => errors.push(Error::required(
            &path.child("type"),
            "type is required when appArmorProfile is set",
        )),
        other => errors.push(not_supported(
            &path.child("type"),
            other,
            &["Localhost", "RuntimeDefault", "Unconfined"],
        )),
    }
    errors
}

fn adds_sys_admin(security_context: &Value) -> bool {
    field(security_context, "capabilities")
        .is_some_and(|capabilities| strings(capabilities, "add").any(|c| c == "CAP_SYS_ADMIN"))
}

fn cgroup_mount_mode(security_context: &Value) -> Option<&str> {
    field(security_context, "cgroupOptions")?
        .get("mountMode")?
        .as_str()
}

/// Validates the `securityContext` of a container. Privileged containers are allowed, as
/// in every cluster that runs system workloads.
pub(crate) fn validate_security_context(
    security_context: Option<&Value>,
    path: &Path,
    host_users: bool,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(sc) = security_context else {
        return errors;
    };
    for key in ["runAsUser", "runAsGroup"] {
        if let Some(id) = int(sc, key).filter(|id| !(0..=MAX_ID).contains(id)) {
            errors.push(Error::invalid(
                &path.child(key),
                id,
                inclusive_range_error(0, MAX_ID),
            ));
        }
    }
    if field(sc, "procMount").is_some() {
        let proc_mount = string(sc, "procMount");
        let at = path.child("procMount");
        if !matches!(proc_mount, "Default" | "Unmasked") {
            errors.push(not_supported(&at, proc_mount, &["Default", "Unmasked"]));
        }
        if host_users && proc_mount == "Unmasked" {
            errors.push(Error::invalid(
                &at,
                proc_mount,
                "`hostUsers` must be false to use `Unmasked`",
            ));
        }
    }
    if let Some(profile) = field(sc, "seccompProfile") {
        errors.append(validate_seccomp_profile(
            profile,
            &path.child("seccompProfile"),
            options.allow_security_profile_oci,
        ));
    }
    let privileged = is_true(sc, "privileged");
    if boolean(sc, "allowPrivilegeEscalation") == Some(false) {
        if privileged {
            errors.push(Error::invalid(
                path,
                BadValue::Json(sc.clone()),
                "cannot set `allowPrivilegeEscalation` to false and `privileged` to true",
            ));
        }
        if !options.allow_sys_admin_when_privilege_escalation_false && adds_sys_admin(sc) {
            errors.push(Error::invalid(
                path,
                BadValue::Json(sc.clone()),
                "cannot set `allowPrivilegeEscalation` to false and `capabilities.Add` \
                 CAP_SYS_ADMIN",
            ));
        }
    }
    errors.append(validate_windows_security_context_options(
        field(sc, "windowsOptions"),
        &path.child("windowsOptions"),
    ));
    if let Some(profile) = field(sc, "appArmorProfile") {
        errors.append(validate_app_armor_profile(
            profile,
            &path.child("appArmorProfile"),
        ));
    }
    if privileged && cgroup_mount_mode(sc) == Some("ReadOnly") {
        errors.push(Error::invalid(
            &path.child("cgroupOptions").child("mountMode"),
            "ReadOnly",
            "cannot be set to ReadOnly when `privileged` is true",
        ));
    }
    errors
}

fn validate_host_cgroup_namespace(container: &Value, path: &Path) -> ErrorList {
    let read_write = is_true(container, "hostCgroupNamespace")
        && !is_privileged(container)
        && field(container, "securityContext").and_then(cgroup_mount_mode) == Some("ReadWrite");
    if read_write {
        return Error::invalid(
            &path
                .child("securityContext")
                .child("cgroupOptions")
                .child("mountMode"),
            "ReadWrite",
            "cannot be set to ReadWrite when `hostCgroupNamespace` is true, unless `privileged` \
             is true",
        )
        .into();
    }
    ErrorList::new()
}

fn validate_container_common(
    container: &Value,
    pod: &PodScope<'_>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let name = string(container, "name");
    if name.is_empty() {
        errors.push(Error::required(&path.child("name"), ""));
    } else {
        errors.append(dns1123_label(name, &path.child("name")));
    }
    if string(container, "image").is_empty() {
        errors.push(Error::required(&path.child("image"), ""));
    }
    let policy_path = path.child("terminationMessagePolicy");
    match string(container, "terminationMessagePolicy") {
        "File" | "FallbackToLogsOnError" => {}
        "" => errors.push(Error::required(&policy_path, "")),
        other => errors.push(not_supported(
            &policy_path,
            other,
            &["File", "FallbackToLogsOnError"],
        )),
    }
    let mounts = list(container, "volumeMounts");
    let devices = list(container, "volumeDevices");
    errors.append(validate_ports(
        list(container, "ports"),
        &path.child("ports"),
    ));
    errors.append(validate_env(
        list(container, "env"),
        &path.child("env"),
        options,
    ));
    errors.append(validate_env_from(
        list(container, "envFrom"),
        &path.child("envFrom"),
    ));
    errors.append(validate_volume_mounts(
        mounts,
        &name_map(devices, "devicePath"),
        pod.volumes,
        Some(container),
        &path.child("volumeMounts"),
    ));
    errors.append(validate_volume_devices(
        devices,
        &name_map(mounts, "mountPath"),
        pod.volumes,
        &path.child("volumeDevices"),
    ));
    errors.append(validate_pull_policy(
        string(container, "imagePullPolicy"),
        &path.child("imagePullPolicy"),
    ));
    if let Some(requirements) = field(container, "resources") {
        errors.append(resources::validate_container_requirements(
            requirements,
            pod.claim_names,
            &path.child("resources"),
            requirement_options(options),
        ));
    }
    errors.append(validate_resize_policy(
        list(container, "resizePolicy"),
        &path.child("resizePolicy"),
        pod.restart_policy,
    ));
    errors.append(validate_security_context(
        field(container, "securityContext"),
        &path.child("securityContext"),
        pod.host_users,
        options,
    ));
    errors.append(validate_host_cgroup_namespace(container, path));
    errors
}

/// Validates `spec.containers` located at `path`.
pub(crate) fn validate_containers(
    containers: &[Value],
    pod: &PodScope<'_>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    if containers.is_empty() {
        return Error::required(path, "").into();
    }
    let mut errors = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, container) in containers.iter().enumerate() {
        let at = path.index(i);
        errors.append(validate_container_common(container, pod, &at, options));
        let name = string(container, "name");
        if !names.insert(name) {
            errors.push(Error::duplicate(&at.child("name"), name));
        }
        if let Some(lifecycle) = field(container, "lifecycle") {
            errors.append(validate_lifecycle(
                lifecycle,
                pod.grace_period,
                &at.child("lifecycle"),
                pod.os,
            ));
        }
        errors.append(validate_probes(container, pod.grace_period, &at));
        if options.allow_container_restart_policy_rules {
            errors.append(validate_container_restart_policy(container, &at, options));
        } else if field(container, "restartPolicy").is_some() {
            errors.push(Error::forbidden(
                &at.child("restartPolicy"),
                "may not be set for non-init containers",
            ));
        }
    }
    errors.append(check_host_port_conflicts(containers, path));
    errors
}

/// Validates `spec.initContainers` located at `path`; `regular` are `spec.containers`.
pub(crate) fn validate_init_containers(
    containers: &[Value],
    regular: &[Value],
    pod: &PodScope<'_>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut names: BTreeSet<&str> = regular.iter().map(|c| string(c, "name")).collect();
    for (i, container) in containers.iter().enumerate() {
        let at = path.index(i);
        errors.append(validate_container_common(container, pod, &at, options));
        errors.append(validate_init_container_restart_policy(
            container, &at, options,
        ));
        let sidecar = is_restartable_init_container(container);
        let name = string(container, "name");
        if names.contains(name) {
            errors.push(Error::duplicate(&at.child("name"), name));
        } else if !name.is_empty() {
            names.insert(name);
        }
        // Upstream reports conflicts within one init container at index 0.
        errors.append(check_host_port_conflicts(
            std::slice::from_ref(container),
            path,
        ));
        if sidecar {
            if let Some(lifecycle) = field(container, "lifecycle") {
                errors.append(validate_lifecycle(
                    lifecycle,
                    pod.grace_period,
                    &at.child("lifecycle"),
                    pod.os,
                ));
            }
            errors.append(validate_probes(container, pod.grace_period, &at));
        } else {
            for key in [
                "lifecycle",
                "livenessProbe",
                "readinessProbe",
                "startupProbe",
            ] {
                if field(container, key).is_some() {
                    errors.push(Error::forbidden(&at.child(key), NOT_SIDECAR));
                }
            }
        }
        if !sidecar && !options.allow_existing_restart_container_for_non_sidecar_init_container {
            for (j, policy) in list(container, "resizePolicy").iter().enumerate() {
                if string(policy, "restartPolicy") == "RestartContainer" {
                    errors.push(Error::invalid(
                        &at.child("resizePolicy").index(j).child("restartPolicy"),
                        "RestartContainer",
                        "must not be set to 'RestartContainer' for non-sidecar initContainers",
                    ));
                }
            }
        }
    }
    errors
}

/// Whether a field of an ephemeral container holds something other than its zero value.
fn is_set(container: &Value, key: &str) -> bool {
    match field(container, key) {
        None => false,
        Some(Value::Object(fields)) if key == "resources" => !fields.is_empty(),
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => !value.is_empty(),
        Some(_) => true,
    }
}

/// Validates `spec.ephemeralContainers` located at `path`.
pub(crate) fn validate_ephemeral_containers(
    ephemeral: &[Value],
    containers: &[Value],
    init_containers: &[Value],
    pod: &PodScope<'_>,
    path: &Path,
    options: &Options,
) -> ErrorList {
    /// Fields of a container that an ephemeral container has but may not use, in the
    /// order of the type.
    const FORBIDDEN: [&str; 10] = [
        "ports",
        "resources",
        "resizePolicy",
        "restartPolicy",
        "restartPolicyRules",
        "livenessProbe",
        "readinessProbe",
        "startupProbe",
        "lifecycle",
        "hostCgroupNamespace",
    ];
    let mut errors = ErrorList::new();
    let other_names: BTreeSet<&str> = containers
        .iter()
        .chain(init_containers)
        .map(|c| string(c, "name"))
        .collect();
    let mut names = other_names.clone();
    for (i, container) in ephemeral.iter().enumerate() {
        let at = path.index(i);
        errors.append(validate_container_common(container, pod, &at, options));
        errors.append(validate_container_only_for_pod(container, &at));
        let name = string(container, "name");
        if !names.insert(name) {
            errors.push(Error::duplicate(&at.child("name"), name));
        }
        let target = string(container, "targetContainerName");
        if !target.is_empty() && !other_names.contains(target) {
            errors.push(Error::not_found(&at.child("targetContainerName"), target));
        }
        for key in FORBIDDEN {
            if is_set(container, key) {
                errors.push(Error::forbidden(&at.child(key), EPHEMERAL));
            }
        }
        if field(container, "securityContext")
            .is_some_and(|sc| field(sc, "cgroupOptions").is_some())
        {
            errors.push(Error::forbidden(
                &at.child("securityContext").child("cgroupOptions"),
                EPHEMERAL,
            ));
        }
        for (j, mount) in list(container, "volumeMounts").iter().enumerate() {
            for key in ["subPath", "subPathExpr"] {
                if !string(mount, key).is_empty() {
                    errors.push(Error::forbidden(
                        &at.child("volumeMounts").index(j).child(key),
                        EPHEMERAL,
                    ));
                }
            }
        }
    }
    errors
}

/// `ContainerRestartRulesInUse`: a container of the spec uses a restart policy that
/// needs the restart rules feature.
pub(crate) fn container_restart_rules_in_use(spec: &Value) -> bool {
    list(spec, "initContainers").iter().any(|c| {
        field(c, "restartPolicy").is_some() && string(c, "restartPolicy") != "Always"
            || !list(c, "restartPolicyRules").is_empty()
    }) || list(spec, "containers")
        .iter()
        .any(|c| field(c, "restartPolicy").is_some())
}

pub(crate) fn restart_all_containers_action_in_use(spec: &Value) -> bool {
    let restarts_all = |c: &Value| {
        list(c, "restartPolicyRules")
            .iter()
            .any(|rule| string(rule, "action") == "RestartAllContainers")
    };
    list(spec, "containers").iter().any(restarts_all)
        || list(spec, "initContainers").iter().any(|c| {
            restarts_all(c)
                || is_restartable_init_container(c) && !list(c, "restartPolicyRules").is_empty()
        })
}

pub(crate) fn has_restart_container_for_non_sidecar_init_container(spec: &Value) -> bool {
    list(spec, "initContainers").iter().any(|c| {
        !is_restartable_init_container(c)
            && list(c, "resizePolicy")
                .iter()
                .any(|p| string(p, "restartPolicy") == "RestartContainer")
    })
}

/// A container of the spec takes an environment variable from a file.
pub(crate) fn has_env_file_key_ref(spec: &Value) -> bool {
    all_containers(spec).any(|(_, _, c)| {
        list(c, "env").iter().any(|var| {
            field(var, "valueFrom").is_some_and(|from| field(from, "fileKeyRef").is_some())
        })
    })
}

/// A container of the spec adds `CAP_SYS_ADMIN` without allowing privilege escalation.
pub(crate) fn has_sys_admin_and_privilege_escalation_false(spec: &Value) -> bool {
    all_containers(spec).any(|(_, _, c)| {
        field(c, "securityContext")
            .is_some_and(|sc| !is_true(sc, "allowPrivilegeEscalation") && adds_sys_admin(sc))
    })
}

pub(crate) fn has_user_namespaces_with_volume_devices(spec: &Value) -> bool {
    boolean(spec, "hostUsers") == Some(false)
        && all_containers(spec).any(|(_, _, c)| !list(c, "volumeDevices").is_empty())
}

/// The pod or one of its containers uses a seccomp profile of type `OCI`.
pub(crate) fn seccomp_profile_oci_in_use(spec: &Value) -> bool {
    let uses_oci = |holder: &Value| {
        field(holder, "securityContext")
            .and_then(|sc| field(sc, "seccompProfile"))
            .is_some_and(|profile| string(profile, "type") == "OCI")
    };
    uses_oci(spec) || all_containers(spec).any(|(_, _, c)| uses_oci(c))
}

/// The tag an image reference pulls, `latest` if it names neither tag nor digest, and
/// none if the reference cannot be parsed.
fn image_tag(image: &str) -> Option<&str> {
    let (name, digest) = match image.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (image, None),
    };
    let last = name.rsplit('/').next().unwrap_or(name);
    let (repository, tag) = match last.rsplit_once(':') {
        Some((_, tag)) => (&name[..name.len() - tag.len() - 1], Some(tag)),
        None => (name, None),
    };
    let valid_tag = |tag: &str| {
        !tag.is_empty()
            && tag.len() <= 128
            && !tag.starts_with(['.', '-'])
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    let path = repository
        .split_once('/')
        .map_or(repository, |(_, path)| path);
    let valid_repository = !repository.is_empty()
        && !repository.split('/').any(str::is_empty)
        && path.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b'/')
        })
        && repository.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'[' | b']')
        });
    let valid_digest = digest.is_none_or(|d| {
        d.split_once(':')
            .is_some_and(|(algorithm, hex)| !algorithm.is_empty() && hex.len() >= 32)
    });
    if !valid_repository || !valid_digest || tag.is_some_and(|tag| !valid_tag(tag)) {
        return None;
    }
    match (tag, digest) {
        (Some(tag), _) => Some(tag),
        (None, Some(_)) => Some(""),
        (None, None) => Some("latest"),
    }
}

fn round_resource_list(requirements: &mut Value, key: &str) {
    let Some(entries) = requirements.get_mut(key).and_then(Value::as_object_mut) else {
        return;
    };
    for value in entries.values_mut() {
        let Some(mut parsed) = quantity(value) else {
            continue;
        };
        if !parsed.round_up(v8s_api::quantity::MILLI) {
            *value = parsed.to_string().into();
        }
    }
}

fn default_probe(probe: &mut Value) {
    for (key, value) in [
        ("timeoutSeconds", 1),
        ("periodSeconds", 10),
        ("successThreshold", 1),
        ("failureThreshold", 3),
    ] {
        if int(probe, key).unwrap_or(0) == 0 {
            set(probe, key, value);
        }
    }
    if let Some(action) = existing_mut(probe, "grpc")
        && field(action, "service").is_none()
    {
        set(action, "service", "");
    }
}

fn default_http_get(handler: &mut Value) {
    if let Some(action) = existing_mut(handler, "httpGet") {
        default_to(action, "path", "/");
        default_to(action, "scheme", "HTTP");
    }
}

/// The parts of a container that hold a handler: its probes and its lifecycle hooks.
fn for_each_handler(container: &mut Value, mut visit: impl FnMut(&mut Value, bool)) {
    for key in ["livenessProbe", "readinessProbe", "startupProbe"] {
        if let Some(probe) = existing_mut(container, key) {
            visit(probe, true);
        }
    }
    if let Some(lifecycle) = existing_mut(container, "lifecycle") {
        for key in ["postStart", "preStop"] {
            if let Some(handler) = existing_mut(lifecycle, key) {
                visit(handler, false);
            }
        }
    }
}

/// Fills in the defaults of one container, init container or ephemeral container that
/// hold wherever the container is, in a pod or in a template.
pub(crate) fn set_defaults(container: &mut Value) {
    if string(container, "imagePullPolicy").is_empty() {
        let policy = if image_tag(string(container, "image")) == Some("latest") {
            "Always"
        } else {
            "IfNotPresent"
        };
        set(container, "imagePullPolicy", policy);
    }
    default_to(container, "terminationMessagePath", "/dev/termination-log");
    default_to(container, "terminationMessagePolicy", "File");
    for port in list_mut(container, "ports") {
        default_to(port, "protocol", "TCP");
    }
    for var in list_mut(container, "env") {
        let Some(from) = existing_mut(var, "valueFrom") else {
            continue;
        };
        if let Some(selector) = existing_mut(from, "fieldRef") {
            default_to(selector, "apiVersion", "v1");
        }
        if let Some(selector) = existing_mut(from, "fileKeyRef") {
            default_to(selector, "optional", false);
        }
    }
    if let Some(requirements) = existing_mut(container, "resources") {
        round_resource_list(requirements, "limits");
        round_resource_list(requirements, "requests");
    }
    for_each_handler(container, |handler, probe| {
        if probe {
            default_probe(handler);
        }
        default_http_get(handler);
    });
}

/// Pod only: a resource with a limit and no request requests its limit.
pub(crate) fn default_requests_from_limits(container: &mut Value) {
    let Some(requirements) = existing_mut(container, "resources") else {
        return;
    };
    let limits: Vec<(String, Value)> = map(requirements, "limits")
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), resources::SWAP | resources::PID))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if limits.is_empty() {
        return;
    }
    if field(requirements, "requests").is_none() {
        set(requirements, "requests", Value::Object(Default::default()));
    }
    if let Some(requests) = requirements
        .get_mut("requests")
        .and_then(Value::as_object_mut)
    {
        for (name, value) in limits {
            requests.entry(name).or_insert(value);
        }
    }
}

/// Pod only, with `hostNetwork`: a port without host port uses its container port.
pub(crate) fn default_host_network_ports(container: &mut Value) {
    for port in list_mut(container, "ports") {
        if int(port, "hostPort").unwrap_or(0) == 0
            && let Some(number) = field(port, "containerPort").cloned()
        {
            set(port, "hostPort", number);
        }
    }
}

/// Pod only: HTTP probes and hooks speak HTTP/1.1 unless they say otherwise.
pub(crate) fn default_http_probe_protocol(container: &mut Value) {
    for_each_handler(container, |handler, _| {
        if let Some(action) = existing_mut(handler, "httpGet") {
            default_to(action, "protocol", "HTTP1");
        }
    });
}
