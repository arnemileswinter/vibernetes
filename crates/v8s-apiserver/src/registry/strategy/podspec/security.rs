//! Pod-wide security settings: the pod security context with its sysctls, user
//! namespaces, the rules per operating system, and the annotations with a meaning for the
//! spec.

use std::collections::BTreeSet;

use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::super::access::{boolean, field, int, is_true, list, map, string};
use super::super::apimachinery::inclusive_range_error;
use super::{MIRROR_POD_ANNOTATION, Options, WINDOWS, all_containers, containers};

const MAX_ID: i64 = i32::MAX as i64;
const SYSCTL_MAX_LENGTH: usize = 253;
const SYSCTL_FORMAT: &str =
    "^([a-z0-9]([-_a-z0-9]*[a-z0-9])?[\\./])*[a-z0-9]([-_a-z0-9]*[a-z0-9])?$";
const MAX_GMSA_CREDENTIAL_SPEC_KIB: usize = 64;
const MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH: usize = 256;
const MAX_RUN_AS_USER_NAME_USER_LENGTH: usize = 104;
const DELETION_COST_ANNOTATION: &str = "controller.kubernetes.io/pod-deletion-cost";
const SECCOMP_POD_ANNOTATION: &str = "seccomp.security.alpha.kubernetes.io/pod";
const SECCOMP_CONTAINER_ANNOTATION_PREFIX: &str = "container.seccomp.security.alpha.kubernetes.io/";
const APP_ARMOR_ANNOTATION_PREFIX: &str = "container.apparmor.security.beta.kubernetes.io/";
const IPC_SYSCTLS: [&str; 11] = [
    "kernel.sem",
    "kernel.shmall",
    "kernel.shmmax",
    "kernel.shmmni",
    "kernel.shm_rmid_forced",
    "kernel.shm",
    "kernel.msgmax",
    "kernel.msgmnb",
    "kernel.msgmni",
    "kernel.msg",
    "fs.mqueue",
];

fn id_errors(object: &Value, key: &str, path: &Path) -> ErrorList {
    match int(object, key) {
        Some(id) if !(0..=MAX_ID).contains(&id) => {
            Error::invalid(&path.child(key), id, inclusive_range_error(0, MAX_ID)).into()
        }
        _ => ErrorList::new(),
    }
}

fn is_valid_sysctl_name(name: &str) -> bool {
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let segment = |segment: &str| {
        let bytes = segment.as_bytes();
        bytes.first().is_some_and(alnum)
            && bytes.last().is_some_and(alnum)
            && bytes.iter().all(|b| alnum(b) || matches!(b, b'-' | b'_'))
    };
    name.len() <= SYSCTL_MAX_LENGTH && name.split(['.', '/']).all(segment)
}

#[derive(PartialEq, Eq)]
enum SysctlNamespace {
    Net,
    Ipc,
    Other,
}

fn sysctl_namespace(sysctl: &str) -> SysctlNamespace {
    // The slash form swaps the roles of '.' and '/'.
    let slashed = sysctl
        .find(['.', '/'])
        .is_some_and(|i| sysctl[i..].starts_with('/'));
    let mut name: String = if slashed {
        sysctl
            .chars()
            .map(|c| match c {
                '.' => '/',
                '/' => '.',
                c => c,
            })
            .collect()
    } else {
        sysctl.to_owned()
    };
    if let Some(star) = name.find('*') {
        name.truncate(star);
    }
    if name.starts_with("net.") {
        SysctlNamespace::Net
    } else if IPC_SYSCTLS.contains(&name.as_str()) || name.starts_with("fs.mqueue.") {
        SysctlNamespace::Ipc
    } else {
        SysctlNamespace::Other
    }
}

/// Why `sysctl` cannot be set in a pod that shares the host's namespace for it.
pub(super) fn validate_host_sysctl(sysctl: &str, spec: &Value, path: &Path) -> Option<Error> {
    match sysctl_namespace(sysctl) {
        SysctlNamespace::Net if is_true(spec, "hostNetwork") => Some(Error::invalid(
            path,
            sysctl,
            "may not be specified when 'hostNetwork' is true",
        )),
        SysctlNamespace::Ipc if is_true(spec, "hostIPC") => Some(Error::invalid(
            path,
            sysctl,
            "may not be specified when 'hostIPC' is true",
        )),
        _ => None,
    }
}

fn validate_sysctls(context: &Value, spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, sysctl) in list(context, "sysctls").iter().enumerate() {
        let name = string(sysctl, "name");
        let at = path.index(i).child("name");
        if name.is_empty() {
            errors.push(Error::required(&at, ""));
        } else if !is_valid_sysctl_name(name) {
            errors.push(Error::invalid(
                &at,
                name,
                format!(
                    "must have at most {SYSCTL_MAX_LENGTH} characters and match regex \
                     {SYSCTL_FORMAT}"
                ),
            ));
        } else if names.contains(name) {
            errors.push(Error::duplicate(&at, name));
        }
        if !options.allow_namespaced_sysctls_for_host_net_and_host_ipc
            && let Some(error) = validate_host_sysctl(name, spec, &at)
        {
            errors.push(error);
        }
        names.insert(name);
    }
    errors
}

fn enum_errors(object: &Value, key: &str, path: &Path, valid: &[&str]) -> ErrorList {
    match object.get(key).and_then(Value::as_str) {
        Some(value) if !valid.contains(&value) => {
            Error::not_supported(&path.child(key), value, valid).into()
        }
        _ => ErrorList::new(),
    }
}

/// Validates `WindowsSecurityContextOptions`, at pod or container level.
pub(crate) fn validate_windows_security_context_options(
    options: Option<&Value>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(options) = options else {
        return errors;
    };
    if let Some(name) = options
        .get("gmsaCredentialSpecName")
        .and_then(Value::as_str)
    {
        for message in is_dns1123_subdomain(name) {
            errors.push(Error::invalid(
                &path.child("gmsaCredentialSpecName"),
                name,
                message,
            ));
        }
    }
    if let Some(spec) = options.get("gmsaCredentialSpec").and_then(Value::as_str) {
        let at = path.child("gmsaCredentialSpec");
        if spec.is_empty() {
            errors.push(Error::invalid(
                &at,
                spec,
                "gmsaCredentialSpec cannot be an empty string",
            ));
        } else if spec.len() > MAX_GMSA_CREDENTIAL_SPEC_KIB * 1024 {
            errors.push(Error::invalid(
                &at,
                spec,
                format!("gmsaCredentialSpec size must be under {MAX_GMSA_CREDENTIAL_SPEC_KIB} KiB"),
            ));
        }
    }
    let Some(user_name) = options.get("runAsUserName").and_then(Value::as_str) else {
        return errors;
    };
    let at = path.child("runAsUserName");
    let mut fail = |message: String| errors.push(Error::invalid(&at, user_name, message));
    if user_name.is_empty() {
        fail("runAsUserName cannot be an empty string".to_owned());
    } else if user_name.chars().any(|c| c.is_ascii_control()) {
        fail("runAsUserName cannot contain control characters".to_owned());
    } else if user_name.matches('\\').count() > 1 {
        fail("runAsUserName cannot contain more than one backslash".to_owned());
    } else {
        let (domain, user) = match user_name.split_once('\\') {
            Some((domain, user)) => (Some(domain), user),
            None => (None, user_name),
        };
        if domain.unwrap_or_default().len() >= MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH {
            fail(format!(
                "runAsUserName's Domain length must be under \
                 {MAX_RUN_AS_USER_NAME_DOMAIN_LENGTH} characters"
            ));
        }
        if domain.is_some_and(|d| !is_net_bios_name(d) && !is_windows_dns_domain(d)) {
            fail("runAsUserName's Domain doesn't match the NetBios nor the DNS format".to_owned());
        }
        if user.is_empty() {
            fail("runAsUserName's User cannot be empty".to_owned());
        } else if user.len() > MAX_RUN_AS_USER_NAME_USER_LENGTH {
            fail(format!(
                "runAsUserName's User length must not be longer than \
                 {MAX_RUN_AS_USER_NAME_USER_LENGTH} characters"
            ));
        }
        if !user.is_empty() && user.chars().all(|c| c == '.' || c == ' ') {
            fail("runAsUserName's User cannot contain only periods or spaces".to_owned());
        }
        if user.chars().any(|c| "\"/\\:;|=,+*?<>@[]".contains(c)) {
            fail(
                "runAsUserName's User cannot contain the following characters: \"/\\:;|=,+*?<>@[]"
                    .to_owned(),
            );
        }
    }
    errors
}

fn is_net_bios_name(domain: &str) -> bool {
    let allowed = |c: char| !"\\/:*?\"<>|".contains(c);
    let count = domain.chars().count();
    (1..=15).contains(&count) && !domain.starts_with('.') && domain.chars().all(allowed)
}

fn is_windows_dns_domain(domain: &str) -> bool {
    domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        (1..=63).contains(&bytes.len())
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

pub(super) fn validate_pod_security_context(
    spec: &Value,
    spec_path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(context) = field(spec, "securityContext") else {
        return errors;
    };
    let path = spec_path.child("securityContext");
    for key in ["fsGroup", "runAsUser", "runAsGroup"] {
        errors.append(id_errors(context, key, &path));
    }
    for (i, group) in list(context, "supplementalGroups").iter().enumerate() {
        if let Some(group) = group.as_i64().filter(|g| !(0..=MAX_ID).contains(g)) {
            errors.push(Error::invalid(
                &path.child("supplementalGroups").index(i),
                group,
                inclusive_range_error(0, MAX_ID),
            ));
        }
    }
    errors.append(validate_sysctls(
        context,
        spec,
        &path.child("sysctls"),
        options,
    ));
    errors.append(enum_errors(
        context,
        "fsGroupChangePolicy",
        &path,
        &["Always", "OnRootMismatch"],
    ));
    if let Some(profile) = field(context, "seccompProfile") {
        errors.append(containers::validate_seccomp_profile(
            profile,
            &path.child("seccompProfile"),
            options.allow_security_profile_oci,
        ));
    }
    errors.append(validate_windows_security_context_options(
        field(context, "windowsOptions"),
        &path.child("windowsOptions"),
    ));
    if let Some(profile) = field(context, "appArmorProfile") {
        errors.append(containers::validate_app_armor_profile(
            profile,
            &path.child("appArmorProfile"),
        ));
    }
    errors.append(enum_errors(
        context,
        "supplementalGroupsPolicy",
        &path,
        &["Merge", "Strict"],
    ));
    let selinux_policies: &[&str] = if options.allow_only_recursive_selinux_change_policy {
        &["Recursive"]
    } else {
        &["MountOption", "Recursive"]
    };
    errors.append(enum_errors(
        context,
        "seLinuxChangePolicy",
        &path,
        selinux_policies,
    ));
    errors
}

fn seccomp_profile_of(holder: &Value) -> Option<&Value> {
    field(holder, "securityContext").and_then(|context| field(context, "seccompProfile"))
}

pub(super) fn validate_privileged_containers_seccomp_oci(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let pod_profile = seccomp_profile_of(spec);
    for (container, at) in all_containers(spec, path) {
        let privileged =
            field(container, "securityContext").is_some_and(|c| is_true(c, "privileged"));
        let profile = seccomp_profile_of(container).or(pod_profile);
        if privileged && profile.is_some_and(|p| string(p, "type") == "OCI") {
            errors.push(Error::forbidden(
                &at.child("securityContext").child("privileged"),
                "privileged containers cannot use a seccomp profile of type OCI; set a \
                 seccompProfile of another type on the container",
            ));
        }
    }
    errors
}

fn host_process(holder: &Value) -> Option<bool> {
    field(holder, "securityContext")
        .and_then(|context| field(context, "windowsOptions"))
        .and_then(|options| boolean(options, "hostProcess"))
}

pub(super) fn validate_windows_host_process_pod(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let pod_host_process = host_process(spec);
    let host_network = is_true(spec, "hostNetwork");
    let containers = all_containers(spec, path);
    let mut host_process_containers = 0;
    for (container, at) in &containers {
        let own = host_process(container);
        if let (Some(pod), Some(own)) = (pod_host_process, own)
            && pod != own
        {
            errors.push(Error::invalid(
                &at.child("securityContext")
                    .child("windowsOptions")
                    .child("hostProcess"),
                own,
                format!("pod hostProcess value must be identical if both are specified, was {pod}"),
            ));
        }
        if own.or(pod_host_process) == Some(true) {
            host_process_containers += 1;
        }
    }
    if host_process_containers > 0 {
        if host_process_containers != containers.len() {
            errors.push(Error::invalid(
                path,
                "",
                "If pod contains any hostProcess containers then all containers must be \
                 HostProcess containers",
            ));
        }
        if !host_network {
            errors.push(Error::invalid(
                &path.child("hostNetwork"),
                host_network,
                "hostNetwork must be true if pod contains any hostProcess containers",
            ));
        }
    }
    errors
}

fn cgroup_mount_mode(container: &Value) -> Option<&str> {
    field(container, "securityContext")
        .and_then(|context| field(context, "cgroupOptions"))
        .and_then(|options| options.get("mountMode"))
        .and_then(Value::as_str)
}

pub(super) fn validate_host_users(spec: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    if boolean(spec, "hostUsers") != Some(false) {
        return errors;
    }
    const DETAIL: &str = "when `hostUsers` is false";
    let containers = all_containers(spec, path);
    if is_true(spec, "hostNetwork") {
        if !options.allow_user_namespaces_host_network_support {
            errors.push(Error::forbidden(&path.child("hostNetwork"), DETAIL));
        } else {
            for (container, at) in &containers {
                if cgroup_mount_mode(container) == Some("ReadWrite") {
                    errors.push(Error::invalid(
                        &at.child("securityContext")
                            .child("cgroupOptions")
                            .child("mountMode"),
                        "ReadWrite",
                        "cannot be set to ReadWrite when `hostUsers` is false and `hostNetwork` \
                         is true",
                    ));
                }
            }
        }
    }
    if is_true(spec, "hostPID") {
        errors.push(Error::forbidden(&path.child("HostPID"), DETAIL));
    }
    if is_true(spec, "hostIPC") {
        errors.push(Error::forbidden(&path.child("HostIPC"), DETAIL));
    }
    for (container, at) in &containers {
        if is_true(container, "hostCgroupNamespace") {
            errors.push(Error::forbidden(&at.child("hostCgroupNamespace"), DETAIL));
        }
    }
    if !options.allow_user_namespaces_with_volume_devices {
        for (container, at) in &containers {
            if !list(container, "volumeDevices").is_empty() {
                errors.push(Error::forbidden(&at.child("volumeDevices"), DETAIL));
            }
        }
    }
    errors
}

pub(super) fn validate_linux(spec: &Value, path: &Path) -> ErrorList {
    const DETAIL: &str = "windows options cannot be set for a linux pod";
    let has_options = |holder: &Value| {
        field(holder, "securityContext").is_some_and(|c| field(c, "windowsOptions").is_some())
    };
    let mut errors = ErrorList::new();
    if has_options(spec) {
        errors.push(Error::forbidden(
            &path.child("securityContext").child("windowsOptions"),
            DETAIL,
        ));
    }
    for (container, at) in all_containers(spec, path) {
        if has_options(container) {
            errors.push(Error::forbidden(
                &at.child("securityContext").child("windowsOptions"),
                DETAIL,
            ));
        }
    }
    errors
}

fn has_swap_limit(holder: &Value) -> bool {
    field(holder, "resources").is_some_and(|r| map(r, "limits").contains_key("swap"))
}

pub(super) fn validate_windows(spec: &Value, path: &Path) -> ErrorList {
    const DETAIL: &str = "cannot be set for a windows pod";
    let mut errors = ErrorList::new();
    let mut forbid = |at: Path| errors.push(Error::forbidden(&at, DETAIL));
    if let Some(context) = field(spec, "securityContext") {
        let at = path.child("securityContext");
        for key in [
            "appArmorProfile",
            "seLinuxOptions",
            "seccompProfile",
            "fsGroup",
            "fsGroupChangePolicy",
        ] {
            if field(context, key).is_some() {
                forbid(at.child(key));
            }
        }
        if !list(context, "sysctls").is_empty() {
            forbid(at.child("sysctls"));
        }
        for key in [
            "runAsUser",
            "runAsGroup",
            "supplementalGroups",
            "supplementalGroupsPolicy",
            "seLinuxChangePolicy",
        ] {
            if field(context, key).is_some() {
                forbid(at.child(key));
            }
        }
    }
    if boolean(spec, "hostUsers").is_some() {
        forbid(path.child("hostUsers"));
    }
    for key in ["hostPID", "hostIPC"] {
        if is_true(spec, key) {
            forbid(path.child(key));
        }
    }
    if boolean(spec, "shareProcessNamespace").is_some() {
        forbid(path.child("shareProcessNamespace"));
    }
    if has_swap_limit(spec) {
        forbid(path.child("resources").child("limits").key("swap"));
    }
    for (container, at) in all_containers(spec, path) {
        if has_swap_limit(container) {
            forbid(at.child("resources").child("limits").key("swap"));
        }
        if boolean(container, "hostCgroupNamespace").is_some() {
            forbid(at.child("hostCgroupNamespace"));
        }
        let Some(context) = field(container, "securityContext") else {
            continue;
        };
        for key in [
            "appArmorProfile",
            "seLinuxOptions",
            "seccompProfile",
            "capabilities",
            "readOnlyRootFilesystem",
            "privileged",
            "allowPrivilegeEscalation",
            "procMount",
            "runAsUser",
            "runAsGroup",
            "cgroupOptions",
        ] {
            if field(context, key).is_some() {
                forbid(at.child("securityContext").child(key));
            }
        }
    }
    errors
}

fn deletion_cost_is_valid(annotations: &v8s_api::value::Map<String, Value>) -> bool {
    let Some(value) = annotations
        .get(DELETION_COST_ANNOTATION)
        .and_then(Value::as_str)
    else {
        return true;
    };
    let first_digit_ok =
        value.starts_with('-') || value == "0" || value.starts_with(|c| ('1'..='9').contains(&c));
    first_digit_ok && value.parse::<i32>().is_ok()
}

/// Whether the pod's deletion cost annotation, if any, is a 32-bit integer.
pub(super) fn has_valid_deletion_cost(meta: &Value) -> bool {
    deletion_cost_is_valid(map(meta, "annotations"))
}

/// Validates the annotations of a pod or template that carry meaning for its spec.
/// `meta` is the object metadata, `path` that of its annotations.
pub(crate) fn validate_pod_specific_annotations(
    meta: &Value,
    spec: &Value,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let annotations = map(meta, "annotations");
    let text = |key: &str| annotations.get(key).and_then(Value::as_str);
    if let Some(mirror) = text(MIRROR_POD_ANNOTATION)
        && string(spec, "nodeName").is_empty()
    {
        errors.push(Error::invalid(
            &path.key(MIRROR_POD_ANNOTATION),
            mirror,
            "must set spec.nodeName if mirror pod annotation is set",
        ));
    }
    if !options.allow_invalid_pod_deletion_cost && !deletion_cost_is_valid(annotations) {
        errors.push(Error::invalid(
            &path.key(DELETION_COST_ANNOTATION),
            text(DELETION_COST_ANNOTATION).unwrap_or_default(),
            "must be a 32bit integer",
        ));
    }
    for key in annotations.keys() {
        let replacement = if key.starts_with(APP_ARMOR_ANNOTATION_PREFIX) {
            "use securityContext.appArmorProfile"
        } else if key == SECCOMP_POD_ANNOTATION
            || key.starts_with(SECCOMP_CONTAINER_ANNOTATION_PREFIX)
        {
            "use securityContext.seccompProfile"
        } else {
            continue;
        };
        errors.push(Error::forbidden(&path.key(key), replacement));
    }
    errors
}

/// Validates the pod-specific annotations of an updated pod against those it had.
/// `meta` and `old_meta` are the object metadata, `path` that of the annotations.
pub(crate) fn validate_pod_specific_annotation_updates(
    meta: &Value,
    spec: &Value,
    old_meta: &Value,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let (new, old) = (map(meta, "annotations"), map(old_meta, "annotations"));
    for (key, old_value) in old {
        if new.get(key) == Some(old_value) {
            continue;
        }
        if key == MIRROR_POD_ANNOTATION {
            errors.push(Error::forbidden(
                &path.key(key),
                "may not remove or update mirror pod annotation",
            ));
        }
    }
    if new.contains_key(MIRROR_POD_ANNOTATION) && !old.contains_key(MIRROR_POD_ANNOTATION) {
        errors.push(Error::forbidden(
            &path.key(MIRROR_POD_ANNOTATION),
            "may not add mirror pod annotation",
        ));
    }
    errors.append(validate_pod_specific_annotations(meta, spec, path, options));
    errors
}
