//! Security contexts, namespaces and sysctls of a pod as the runtime expects them.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

use k8s_openapi::api::core::v1::{
    AppArmorProfile, Capabilities, Container, Pod, PodSecurityContext, PodSpec, SELinuxOptions,
    SeccompProfile, SecurityContext,
};

use crate::cri::v1;
use crate::cri::v1::security_profile::ProfileType;

/// Where `Localhost` seccomp profiles are resolved.
pub(crate) const SECCOMP_PROFILE_ROOT: &str = "/var/lib/kubelet/seccomp";

/// Annotations that asked for an AppArmor or a seccomp profile before pods had fields for
/// them.
const PROFILE_ANNOTATION_PREFIXES: [&str; 3] = [
    "container.apparmor.security.beta.kubernetes.io/",
    "container.seccomp.security.alpha.kubernetes.io/",
    "seccomp.security.alpha.kubernetes.io/",
];
const APPARMOR_RUNTIME_DEFAULT: &str = "runtime/default";
const APPARMOR_UNCONFINED: &str = "unconfined";
const APPARMOR_LOCALHOST_PREFIX: &str = "localhost/";

const SYSCTL_MAX_LENGTH: usize = 253;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SecurityError {
    #[error(
        "annotation {0} is not supported: name the profile in securityContext.appArmorProfile or securityContext.seccompProfile"
    )]
    ProfileAnnotation(String),
    #[error("container's runAsUser breaks non-root policy (pod: {pod:?}, container: {container})")]
    RunAsUserIsRoot { pod: String, container: String },
    #[error(
        "container has runAsNonRoot and image has non-numeric user ({username}), cannot verify user is non-root (pod: {pod:?}, container: {container})"
    )]
    NonNumericImageUser {
        username: String,
        pod: String,
        container: String,
    },
    #[error(
        "container has runAsNonRoot and image will run as root (pod: {pod:?}, container: {container})"
    )]
    ImageRunsAsRoot { pod: String, container: String },
    #[error(
        "container has runAsNonRoot and image has an invalid user id ({uid}). (Must be 1-(2147483647)): must be between 0 and 2147483647, inclusive (pod: {pod:?}, container: {container})"
    )]
    InvalidImageUserId {
        uid: i64,
        pod: String,
        container: String,
    },
    #[error("localhostProfile must be set if seccompProfile type is Localhost")]
    SeccompLocalhostProfileMissing,
    #[error("seccompProfile type \"OCI\" requires the SecurityProfileOCI feature gate")]
    SeccompOciDisabled,
    #[error(
        "unsupported seccompProfile type {0:?} (supported: Unconfined, RuntimeDefault, Localhost, OCI)"
    )]
    UnsupportedSeccompProfileType(String),
    #[error("missing localhost apparmor profile name")]
    AppArmorLocalhostProfileMissing,
    #[error("unknown apparmor profile type: {0:?}")]
    UnknownAppArmorProfileType(String),
    #[error("unsupported supplementalGroupsPolicy: {0}")]
    UnsupportedSupplementalGroupsPolicy(String),
    #[error(
        "sysctl {0:?} must have at most 253 characters and match regex ([a-z0-9]([-_a-z0-9]*[a-z0-9])?[\\./])*([a-z0-9][-_a-z0-9]*)?[a-z0-9*]"
    )]
    InvalidSysctlPattern(String),
    #[error("the sysctls {0:?} are not known to be namespaced")]
    SysctlNotNamespaced(String),
}

pub(crate) fn network_namespace(pod: &Pod) -> v1::NamespaceMode {
    if spec_flag(pod, |s| s.host_network) {
        v1::NamespaceMode::Node
    } else {
        v1::NamespaceMode::Pod
    }
}

pub(crate) fn pod_namespaces(pod: &Pod) -> v1::NamespaceOption {
    let ipc = if spec_flag(pod, |s| s.host_ipc) {
        v1::NamespaceMode::Node
    } else {
        v1::NamespaceMode::Pod
    };
    let pid = if spec_flag(pod, |s| s.host_pid) {
        v1::NamespaceMode::Node
    } else if spec_flag(pod, |s| s.share_process_namespace) {
        v1::NamespaceMode::Pod
    } else {
        v1::NamespaceMode::Container
    };
    v1::NamespaceOption {
        network: network_namespace(pod).into(),
        pid: pid.into(),
        ipc: ipc.into(),
        ..Default::default()
    }
}

pub(crate) fn sandbox_security_context(
    pod: &Pod,
) -> Result<v1::LinuxSandboxSecurityContext, SecurityError> {
    let mut context = v1::LinuxSandboxSecurityContext {
        namespace_options: Some(pod_namespaces(pod)),
        privileged: has_privileged_container(pod),
        // The sandbox never follows the pod's profile, so that a pod can ask
        // for a profile that would not let the sandbox itself start.
        seccomp: Some(security_profile(ProfileType::RuntimeDefault)),
        ..Default::default()
    };
    if let Some(sc) = pod_security_context(pod) {
        context.run_as_user = sc.run_as_user.map(int64);
        context.run_as_group = sc.run_as_group.map(int64);
        context.supplemental_groups.extend(sc.fs_group);
        context
            .supplemental_groups
            .extend(sc.supplemental_groups.iter().flatten());
        context.supplemental_groups_policy = supplemental_groups_policy(sc)?.into();
        context.selinux_options = sc.se_linux_options.as_ref().map(selinux_options);
    }
    Ok(context)
}

pub(crate) fn sandbox_sysctls(pod: &Pod) -> HashMap<String, String> {
    pod_security_context(pod)
        .and_then(|sc| sc.sysctls.as_ref())
        .into_iter()
        .flatten()
        .map(|s| (normalize_sysctl_name(&s.name), s.value.clone()))
        .collect()
}

/// Patterns in `allowed_unsafe` that `validate_sysctl_patterns` rejects allow nothing.
pub(crate) fn admit_sysctls(
    pod: &Pod,
    allowed_unsafe: &[String],
    kernel_version: (u32, u32),
) -> Result<(), String> {
    let Some(spec) = pod.spec.as_ref() else {
        return Ok(());
    };
    let sysctls = spec
        .security_context
        .as_ref()
        .and_then(|sc| sc.sysctls.as_deref())
        .unwrap_or_default();
    if sysctls.is_empty() {
        return Ok(());
    }
    let allowlist = SysctlAllowlist::new(allowed_unsafe, kernel_version);
    let host = HostNamespaces {
        net: spec.host_network.unwrap_or(false),
        ipc: spec.host_ipc.unwrap_or(false),
        users: spec.host_users.unwrap_or(true),
    };
    for sysctl in sysctls {
        allowlist
            .validate(&sysctl.name, host)
            .map_err(|e| format!("forbidden sysctl: {e}"))?;
    }
    Ok(())
}

/// Checks the configured unsafe sysctl patterns once, where the configuration is read.
pub(crate) fn validate_sysctl_patterns(patterns: &[String]) -> Result<(), SecurityError> {
    patterns
        .iter()
        .try_for_each(|p| parse_sysctl_pattern(p).map(|_| ()))
}

/// Turns away a pod that asks for a profile in an annotation: it would run without it.
pub(super) fn refuse_profile_annotations(pod: &Pod) -> Result<(), SecurityError> {
    for (key, _) in pod.metadata.annotations.iter().flatten() {
        let mut prefixes = PROFILE_ANNOTATION_PREFIXES.iter();
        if prefixes.any(|prefix| key.starts_with(prefix)) {
            return Err(SecurityError::ProfileAnnotation(key.clone()));
        }
    }
    Ok(())
}

pub(crate) fn container_security_context(
    pod: &Pod,
    container: &Container,
    image_uid: Option<i64>,
    image_username: &str,
    target_id: Option<&str>,
    seccomp_default: bool,
) -> Result<v1::LinuxContainerSecurityContext, SecurityError> {
    refuse_profile_annotations(pod)?;
    let effective = effective_security_context(pod, container);
    verify_run_as_non_root(pod, container, &effective, image_uid, image_username)?;
    let pod_sc = pod_security_context(pod);

    let (apparmor, apparmor_legacy) = apparmor_profile(pod, container)?;
    let mut context = v1::LinuxContainerSecurityContext {
        capabilities: effective.capabilities.as_ref().map(capabilities),
        selinux_options: effective.se_linux_options.as_ref().map(selinux_options),
        run_as_user: effective.run_as_user.map(int64),
        run_as_group: effective.run_as_group.map(int64),
        privileged: effective.privileged.unwrap_or(false),
        readonly_rootfs: effective.read_only_root_filesystem.unwrap_or(false),
        seccomp: Some(seccomp_profile(
            pod_sc,
            container.security_context.as_ref(),
            seccomp_default,
        )?),
        apparmor,
        no_new_privs: no_new_privileges(&effective),
        masked_paths: masked_paths(effective.proc_mount.as_deref()),
        readonly_paths: readonly_paths(effective.proc_mount.as_deref()),
        ..Default::default()
    };
    set_legacy_apparmor_profile(&mut context, apparmor_legacy);

    if context.run_as_user.is_none() {
        context.run_as_user = image_uid.map(int64);
        context.run_as_username = image_username.to_owned();
    }

    let mut namespaces = pod_namespaces(pod);
    if let Some(target) = target_id
        && namespaces.pid == i32::from(v1::NamespaceMode::Container)
    {
        namespaces.pid = v1::NamespaceMode::Target.into();
        namespaces.target_id = target.to_owned();
    }
    context.namespace_options = Some(namespaces);

    if let Some(sc) = pod_sc {
        context.supplemental_groups.extend(sc.fs_group);
        context
            .supplemental_groups
            .extend(sc.supplemental_groups.iter().flatten());
        context.supplemental_groups_policy = supplemental_groups_policy(sc)?.into();
    }
    Ok(context)
}

fn spec_flag(pod: &Pod, flag: impl Fn(&PodSpec) -> Option<bool>) -> bool {
    pod.spec.as_ref().and_then(flag).unwrap_or(false)
}

fn pod_security_context(pod: &Pod) -> Option<&PodSecurityContext> {
    pod.spec.as_ref()?.security_context.as_ref()
}

fn int64(value: i64) -> v1::Int64Value {
    v1::Int64Value { value }
}

fn security_profile(profile_type: ProfileType) -> v1::SecurityProfile {
    v1::SecurityProfile {
        profile_type: profile_type.into(),
        ..Default::default()
    }
}

fn selinux_options(options: &SELinuxOptions) -> v1::SeLinuxOption {
    v1::SeLinuxOption {
        user: options.user.clone().unwrap_or_default(),
        role: options.role.clone().unwrap_or_default(),
        r#type: options.type_.clone().unwrap_or_default(),
        level: options.level.clone().unwrap_or_default(),
    }
}

fn capabilities(capabilities: &Capabilities) -> v1::Capability {
    v1::Capability {
        add_capabilities: capabilities.add.clone().unwrap_or_default(),
        drop_capabilities: capabilities.drop.clone().unwrap_or_default(),
        ..Default::default()
    }
}

fn has_privileged_container(pod: &Pod) -> bool {
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let privileged =
        |sc: Option<&SecurityContext>| sc.and_then(|sc| sc.privileged).unwrap_or(false);
    spec.containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .any(|c| privileged(c.security_context.as_ref()))
        || spec
            .ephemeral_containers
            .iter()
            .flatten()
            .any(|c| privileged(c.security_context.as_ref()))
}

/// Whether the pod's processes are to have no groups but those the pod names.
pub(crate) fn wants_strict_groups(pod: &Pod) -> bool {
    pod_security_context(pod).is_some_and(|sc| {
        let policy = sc.supplemental_groups_policy.as_deref();
        policy == Some("Strict")
    })
}

fn supplemental_groups_policy(
    sc: &PodSecurityContext,
) -> Result<v1::SupplementalGroupsPolicy, SecurityError> {
    match sc.supplemental_groups_policy.as_deref() {
        None | Some("Merge") => Ok(v1::SupplementalGroupsPolicy::Merge),
        Some("Strict") => Ok(v1::SupplementalGroupsPolicy::Strict),
        Some(other) => Err(SecurityError::UnsupportedSupplementalGroupsPolicy(
            other.to_owned(),
        )),
    }
}

/// The container's security context laid over what the pod's provides for containers.
fn effective_security_context(pod: &Pod, container: &Container) -> SecurityContext {
    let mut effective = pod_security_context(pod)
        .map(|sc| SecurityContext {
            se_linux_options: sc.se_linux_options.clone(),
            run_as_user: sc.run_as_user,
            run_as_group: sc.run_as_group,
            run_as_non_root: sc.run_as_non_root,
            ..Default::default()
        })
        .unwrap_or_default();
    let Some(sc) = container.security_context.as_ref() else {
        return effective;
    };
    if sc.se_linux_options.is_some() {
        effective.se_linux_options.clone_from(&sc.se_linux_options);
    }
    if sc.capabilities.is_some() {
        effective.capabilities.clone_from(&sc.capabilities);
    }
    if sc.proc_mount.is_some() {
        effective.proc_mount.clone_from(&sc.proc_mount);
    }
    effective.privileged = sc.privileged.or(effective.privileged);
    effective.run_as_user = sc.run_as_user.or(effective.run_as_user);
    effective.run_as_group = sc.run_as_group.or(effective.run_as_group);
    effective.run_as_non_root = sc.run_as_non_root.or(effective.run_as_non_root);
    effective.read_only_root_filesystem = sc
        .read_only_root_filesystem
        .or(effective.read_only_root_filesystem);
    effective.allow_privilege_escalation = sc
        .allow_privilege_escalation
        .or(effective.allow_privilege_escalation);
    effective
}

fn pod_description(pod: &Pod) -> String {
    format!(
        "{}_{}({})",
        pod.metadata.name.as_deref().unwrap_or_default(),
        pod.metadata.namespace.as_deref().unwrap_or_default(),
        pod.metadata.uid.as_deref().unwrap_or_default(),
    )
}

fn verify_run_as_non_root(
    pod: &Pod,
    container: &Container,
    effective: &SecurityContext,
    image_uid: Option<i64>,
    image_username: &str,
) -> Result<(), SecurityError> {
    if effective.run_as_non_root != Some(true) {
        return Ok(());
    }
    let pod_name = || pod_description(pod);
    let container_name = || container.name.clone();
    if let Some(uid) = effective.run_as_user {
        if uid == 0 {
            return Err(SecurityError::RunAsUserIsRoot {
                pod: pod_name(),
                container: container_name(),
            });
        }
        return Ok(());
    }
    match image_uid {
        None if !image_username.is_empty() => Err(SecurityError::NonNumericImageUser {
            username: image_username.to_owned(),
            pod: pod_name(),
            container: container_name(),
        }),
        Some(0) => Err(SecurityError::ImageRunsAsRoot {
            pod: pod_name(),
            container: container_name(),
        }),
        Some(uid) if !(0..=i64::from(i32::MAX)).contains(&uid) => {
            Err(SecurityError::InvalidImageUserId {
                uid,
                pod: pod_name(),
                container: container_name(),
            })
        }
        _ => Ok(()),
    }
}

fn no_new_privileges(effective: &SecurityContext) -> bool {
    effective.allow_privilege_escalation == Some(false)
}

static DEFAULT_MASKED_PATHS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut paths: Vec<String> = [
        "/proc/asound",
        "/proc/acpi",
        "/proc/interrupts",
        "/proc/kcore",
        "/proc/keys",
        "/proc/latency_stats",
        "/proc/timer_list",
        "/proc/timer_stats",
        "/proc/sched_debug",
        "/proc/scsi",
        "/sys/firmware",
        "/sys/devices/virtual/powercap",
    ]
    .map(str::to_owned)
    .into();
    paths.extend(
        possible_cpus()
            .map(|cpu| format!("/sys/devices/system/cpu/cpu{cpu}/thermal_throttle"))
            .filter(|path| Path::new(path).exists()),
    );
    paths
});

const DEFAULT_READONLY_PATHS: [&str; 5] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

fn possible_cpus() -> Box<dyn Iterator<Item = u32>> {
    let listed = std::fs::read_to_string("/sys/devices/system/cpu/possible")
        .ok()
        .and_then(|list| parse_cpu_list(&list));
    match listed {
        Some(ranges) => Box::new(ranges.into_iter().flat_map(|(start, end)| start..=end)),
        None => {
            let count = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
            Box::new(0..u32::try_from(count).unwrap_or(u32::MAX))
        }
    }
}

fn parse_cpu_list(list: &str) -> Option<Vec<(u32, u32)>> {
    list.trim()
        .split(',')
        .map(|range| match range.split_once('-') {
            Some((start, end)) => Some((start.parse().ok()?, end.parse().ok()?)),
            None => {
                let cpu = range.parse().ok()?;
                Some((cpu, cpu))
            }
        })
        .collect()
}

fn unmasked(proc_mount: Option<&str>) -> bool {
    proc_mount == Some("Unmasked")
}

fn masked_paths(proc_mount: Option<&str>) -> Vec<String> {
    if unmasked(proc_mount) {
        return Vec::new();
    }
    DEFAULT_MASKED_PATHS.clone()
}

fn readonly_paths(proc_mount: Option<&str>) -> Vec<String> {
    if unmasked(proc_mount) {
        return Vec::new();
    }
    DEFAULT_READONLY_PATHS.map(str::to_owned).into()
}

fn seccomp_profile(
    pod_sc: Option<&PodSecurityContext>,
    container_sc: Option<&SecurityContext>,
    fallback_to_runtime_default: bool,
) -> Result<v1::SecurityProfile, SecurityError> {
    let profile = container_sc
        .and_then(|sc| sc.seccomp_profile.as_ref())
        .or_else(|| pod_sc.and_then(|sc| sc.seccomp_profile.as_ref()));
    field_seccomp_profile(profile, SECCOMP_PROFILE_ROOT, fallback_to_runtime_default)
}

fn field_seccomp_profile(
    profile: Option<&SeccompProfile>,
    profile_root: &str,
    fallback_to_runtime_default: bool,
) -> Result<v1::SecurityProfile, SecurityError> {
    let Some(profile) = profile else {
        return Ok(security_profile(if fallback_to_runtime_default {
            ProfileType::RuntimeDefault
        } else {
            ProfileType::Unconfined
        }));
    };
    match profile.type_.as_str() {
        "Unconfined" => Ok(security_profile(ProfileType::Unconfined)),
        "RuntimeDefault" => Ok(security_profile(ProfileType::RuntimeDefault)),
        "Localhost" => match profile.localhost_profile.as_deref() {
            Some(name) if !name.is_empty() => Ok(v1::SecurityProfile {
                profile_type: ProfileType::Localhost.into(),
                localhost_ref: format!(
                    "{}/{}",
                    profile_root.trim_end_matches('/'),
                    name.trim_start_matches('/')
                ),
                ..Default::default()
            }),
            _ => Err(SecurityError::SeccompLocalhostProfileMissing),
        },
        "OCI" => Err(SecurityError::SeccompOciDisabled),
        other => Err(SecurityError::UnsupportedSeccompProfileType(
            other.to_owned(),
        )),
    }
}

/// The container's profile, or else the pod's.
pub(super) fn selected_apparmor_profile<'a>(
    pod: &'a Pod,
    container: &'a Container,
) -> Option<&'a AppArmorProfile> {
    let own = container.security_context.as_ref();
    own.and_then(|sc| sc.app_armor_profile.as_ref())
        .or_else(|| pod_security_context(pod)?.app_armor_profile.as_ref())
}

/// The profile and its spelling in the legacy string field older runtimes read.
fn apparmor_profile(
    pod: &Pod,
    container: &Container,
) -> Result<(Option<v1::SecurityProfile>, String), SecurityError> {
    let Some(profile) = selected_apparmor_profile(pod, container) else {
        return Ok((None, String::new()));
    };
    match profile.type_.as_str() {
        "RuntimeDefault" => Ok((
            Some(security_profile(ProfileType::RuntimeDefault)),
            APPARMOR_RUNTIME_DEFAULT.to_owned(),
        )),
        "Unconfined" => Ok((
            Some(security_profile(ProfileType::Unconfined)),
            APPARMOR_UNCONFINED.to_owned(),
        )),
        "Localhost" => {
            let name = profile
                .localhost_profile
                .as_ref()
                .ok_or(SecurityError::AppArmorLocalhostProfileMissing)?;
            Ok((
                Some(v1::SecurityProfile {
                    profile_type: ProfileType::Localhost.into(),
                    localhost_ref: name.clone(),
                    ..Default::default()
                }),
                format!("{APPARMOR_LOCALHOST_PREFIX}{name}"),
            ))
        }
        other => Err(SecurityError::UnknownAppArmorProfileType(other.to_owned())),
    }
}

#[expect(
    deprecated,
    reason = "runtimes that predate the structured field read this one"
)]
fn set_legacy_apparmor_profile(context: &mut v1::LinuxContainerSecurityContext, profile: String) {
    context.apparmor_profile = profile;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SysctlNamespace {
    Ipc,
    Net,
    Uts,
    User,
}

impl SysctlNamespace {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ipc => "IPC",
            Self::Net => "Net",
            Self::Uts => "UTS",
            Self::User => "User",
        }
    }
}

fn sysctl_namespace(name: &str) -> Option<SysctlNamespace> {
    match name {
        "kernel.domainname" => return Some(SysctlNamespace::Uts),
        "kernel.sem"
        | "kernel.shmall"
        | "kernel.shmmax"
        | "kernel.shmmni"
        | "kernel.shm_rmid_forced"
        | "kernel.shm"
        | "kernel.msgmax"
        | "kernel.msgmnb"
        | "kernel.msgmni"
        | "kernel.msg" => return Some(SysctlNamespace::Ipc),
        _ => {}
    }
    [
        ("net.", SysctlNamespace::Net),
        ("fs.mqueue.", SysctlNamespace::Ipc),
        ("user.", SysctlNamespace::User),
    ]
    .into_iter()
    .find_map(|(prefix, ns)| name.starts_with(prefix).then_some(ns))
}

/// `net/ipv4/conf/eno2.100/rp_filter` and `net.ipv4.conf.eno2/100.rp_filter` name the
/// same sysctl; the second spelling is the one the runtime takes.
fn normalize_sysctl_name(name: &str) -> String {
    match name.find(['.', '/']) {
        Some(first) if name.as_bytes()[first] == b'/' => name
            .chars()
            .map(|c| match c {
                '.' => '/',
                '/' => '.',
                other => other,
            })
            .collect(),
        _ => name.to_owned(),
    }
}

fn is_sysctl_segment(segment: &str) -> bool {
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let bytes = segment.as_bytes();
    match (bytes.first(), bytes.last()) {
        (Some(&first), Some(&last)) => {
            edge(first) && edge(last) && bytes.iter().all(|&b| edge(b) || b == b'-' || b == b'_')
        }
        _ => false,
    }
}

fn is_sysctl_pattern(pattern: &str) -> bool {
    if pattern.len() > SYSCTL_MAX_LENGTH {
        return false;
    }
    let mut segments = pattern.split(['.', '/']);
    let Some(last) = segments.next_back() else {
        return false;
    };
    let last_ok = match last.strip_suffix('*') {
        Some("") => true,
        Some(stem) => {
            let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
            let bytes = stem.as_bytes();
            edge(bytes[0]) && bytes.iter().all(|&b| edge(b) || b == b'-' || b == b'_')
        }
        None => is_sysctl_segment(last),
    };
    last_ok && segments.all(is_sysctl_segment)
}

struct SysctlPattern {
    namespace: SysctlNamespace,
    name_or_prefix: String,
    prefixed: bool,
}

fn parse_sysctl_pattern(pattern: &str) -> Result<SysctlPattern, SecurityError> {
    if !is_sysctl_pattern(pattern) {
        return Err(SecurityError::InvalidSysctlPattern(pattern.to_owned()));
    }
    let mut name_or_prefix = normalize_sysctl_name(pattern);
    let prefixed = match name_or_prefix.find('*') {
        Some(star) => {
            name_or_prefix.truncate(star);
            true
        }
        None => false,
    };
    match sysctl_namespace(&name_or_prefix) {
        Some(namespace) => Ok(SysctlPattern {
            namespace,
            name_or_prefix,
            prefixed,
        }),
        None => Err(SecurityError::SysctlNotNamespaced(name_or_prefix)),
    }
}

/// Sysctls that are namespaced and isolated well enough to allow in any pod, each with
/// the first kernel that namespaces it where that is newer than any supported kernel.
const SAFE_SYSCTLS: [(&str, Option<(u32, u32)>); 14] = [
    ("kernel.shm_rmid_forced", None),
    ("net.ipv4.ip_local_port_range", None),
    ("net.ipv4.tcp_syncookies", None),
    ("net.ipv4.ping_group_range", None),
    ("net.ipv4.ip_unprivileged_port_start", None),
    ("net.ipv4.ip_local_reserved_ports", Some((3, 16))),
    ("net.ipv4.tcp_keepalive_time", Some((4, 5))),
    ("net.ipv4.tcp_fin_timeout", Some((4, 6))),
    ("net.ipv4.tcp_keepalive_intvl", Some((4, 5))),
    ("net.ipv4.tcp_keepalive_probes", Some((4, 5))),
    ("net.ipv4.tcp_rmem", Some((4, 15))),
    ("net.ipv4.tcp_wmem", Some((4, 15))),
    ("net.ipv4.tcp_slow_start_after_idle", Some((4, 15))),
    ("net.ipv4.tcp_notsent_lowat", Some((4, 6))),
];

fn safe_sysctls(kernel_version: (u32, u32)) -> impl Iterator<Item = &'static str> {
    SAFE_SYSCTLS
        .into_iter()
        .filter(move |(_, since)| since.is_none_or(|since| kernel_version >= since))
        .map(|(name, _)| name)
}

#[derive(Clone, Copy)]
struct HostNamespaces {
    net: bool,
    ipc: bool,
    users: bool,
}

struct SysctlAllowlist {
    patterns: Vec<SysctlPattern>,
}

impl SysctlAllowlist {
    fn new(allowed_unsafe: &[String], kernel_version: (u32, u32)) -> Self {
        let patterns = safe_sysctls(kernel_version)
            .filter_map(|p| parse_sysctl_pattern(p).ok())
            .chain(
                allowed_unsafe
                    .iter()
                    .filter_map(|p| parse_sysctl_pattern(p).ok()),
            )
            .collect();
        Self { patterns }
    }

    fn validate(&self, sysctl: &str, host: HostNamespaces) -> Result<(), String> {
        let sysctl = normalize_sysctl_name(sysctl);
        let matched = self
            .patterns
            .iter()
            .find(|p| !p.prefixed && p.name_or_prefix == sysctl)
            .or_else(|| {
                self.patterns
                    .iter()
                    .find(|p| p.prefixed && sysctl.starts_with(&p.name_or_prefix))
            });
        let Some(pattern) = matched else {
            return Err(format!("{sysctl:?} not allowlisted"));
        };
        let shared_with_host = match pattern.namespace {
            SysctlNamespace::Ipc => host.ipc,
            SysctlNamespace::Net => host.net,
            SysctlNamespace::User => host.users,
            SysctlNamespace::Uts => false,
        };
        if shared_with_host {
            return Err(format!(
                "{sysctl:?} not allowed with host {} enabled",
                pattern.namespace.as_str()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::Sysctl;

    use super::*;

    fn pod_with(spec: PodSpec) -> Pod {
        let mut pod = Pod {
            spec: Some(spec),
            ..Default::default()
        };
        pod.metadata.uid = Some("12345678".into());
        pod.metadata.name = Some("bar".into());
        pod.metadata.namespace = Some("new".into());
        pod
    }

    fn container(sc: Option<SecurityContext>) -> Container {
        Container {
            name: "foo".into(),
            image: Some("busybox".into()),
            security_context: sc,
            ..Default::default()
        }
    }

    fn pod_of(pod_sc: Option<PodSecurityContext>, sc: Option<SecurityContext>) -> Pod {
        pod_with(PodSpec {
            security_context: pod_sc,
            containers: vec![container(sc)],
            ..Default::default()
        })
    }

    fn first(pod: &Pod) -> &Container {
        &pod.spec.as_ref().unwrap().containers[0]
    }

    fn seccomp(type_: &str, localhost: Option<&str>) -> SeccompProfile {
        SeccompProfile {
            type_: type_.into(),
            localhost_profile: localhost.map(str::to_owned),
        }
    }

    fn localhost_seccomp(name: &str) -> v1::SecurityProfile {
        v1::SecurityProfile {
            profile_type: ProfileType::Localhost.into(),
            localhost_ref: format!("{SECCOMP_PROFILE_ROOT}/{name}"),
            ..Default::default()
        }
    }

    #[test]
    fn run_as_non_root_is_verified() {
        let non_root = |user: Option<i64>| SecurityContext {
            run_as_non_root: Some(true),
            run_as_user: user,
            ..Default::default()
        };
        let cases = [
            ("security context not set", None, Some(0), "", false),
            (
                "runAsUser non-root",
                Some(non_root(Some(1000))),
                None,
                "",
                false,
            ),
            (
                "runAsNonRoot not set",
                Some(SecurityContext {
                    run_as_user: Some(0),
                    ..Default::default()
                }),
                Some(0),
                "",
                false,
            ),
            (
                "runAsNonRoot false, image user root",
                Some(SecurityContext {
                    run_as_non_root: Some(false),
                    ..Default::default()
                }),
                Some(0),
                "",
                false,
            ),
            (
                "runAsNonRoot false, runAsUser root",
                Some(SecurityContext {
                    run_as_non_root: Some(false),
                    run_as_user: Some(0),
                    ..Default::default()
                }),
                Some(0),
                "",
                false,
            ),
            ("runAsUser root", Some(non_root(Some(0))), Some(0), "", true),
            ("image user root", Some(non_root(None)), Some(0), "", true),
            (
                "image username set",
                Some(non_root(None)),
                None,
                "test",
                true,
            ),
            (
                "image user non-root",
                Some(non_root(None)),
                Some(1000),
                "",
                false,
            ),
            ("no user anywhere", Some(non_root(None)), None, "", false),
            (
                "image user too large",
                Some(non_root(None)),
                Some(2_147_483_648),
                "",
                true,
            ),
            (
                "image user negative",
                Some(non_root(None)),
                Some(-1000),
                "",
                true,
            ),
            (
                "image user i32::MAX",
                Some(non_root(None)),
                Some(i64::from(i32::MAX)),
                "",
                false,
            ),
        ];
        for (desc, sc, uid, username, fail) in cases {
            let pod = pod_of(None, sc);
            let result = container_security_context(&pod, first(&pod), uid, username, None, true);
            assert_eq!(result.is_err(), fail, "{desc}");
        }
    }

    #[test]
    fn run_as_non_root_messages() {
        let non_root = Some(SecurityContext {
            run_as_non_root: Some(true),
            ..Default::default()
        });
        let pod = pod_of(None, non_root);
        let message = |uid, username| {
            container_security_context(&pod, first(&pod), uid, username, None, true)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            message(Some(0), ""),
            "container has runAsNonRoot and image will run as root (pod: \"bar_new(12345678)\", container: foo)"
        );
        assert_eq!(
            message(None, "test"),
            "container has runAsNonRoot and image has non-numeric user (test), cannot verify user is non-root (pod: \"bar_new(12345678)\", container: foo)"
        );
        assert_eq!(
            message(Some(-1), ""),
            "container has runAsNonRoot and image has an invalid user id (-1). (Must be 1-(2147483647)): must be between 0 and 2147483647, inclusive (pod: \"bar_new(12345678)\", container: foo)"
        );
        let pod = pod_of(
            Some(PodSecurityContext {
                run_as_non_root: Some(true),
                ..Default::default()
            }),
            Some(SecurityContext {
                run_as_user: Some(0),
                ..Default::default()
            }),
        );
        assert_eq!(
            container_security_context(&pod, first(&pod), None, "", None, true)
                .unwrap_err()
                .to_string(),
            "container's runAsUser breaks non-root policy (pod: \"bar_new(12345678)\", container: foo)"
        );
    }

    #[test]
    fn namespaces_for_pod() {
        let modes = |spec: PodSpec| {
            let ns = pod_namespaces(&pod_with(spec));
            (ns.ipc(), ns.network(), ns.pid())
        };
        use v1::NamespaceMode::{Container, Node, Pod as PodMode};
        assert_eq!(
            {
                let ns = pod_namespaces(&Pod::default());
                (ns.ipc(), ns.network(), ns.pid())
            },
            (PodMode, PodMode, Container)
        );
        assert_eq!(modes(PodSpec::default()), (PodMode, PodMode, Container));
        assert_eq!(
            modes(PodSpec {
                host_ipc: Some(true),
                host_network: Some(true),
                host_pid: Some(true),
                ..Default::default()
            }),
            (Node, Node, Node)
        );
        assert_eq!(
            modes(PodSpec {
                share_process_namespace: Some(true),
                ..Default::default()
            }),
            (PodMode, PodMode, PodMode)
        );
        assert_eq!(
            modes(PodSpec {
                share_process_namespace: Some(false),
                ..Default::default()
            }),
            (PodMode, PodMode, Container)
        );
        assert_eq!(network_namespace(&Pod::default()), PodMode);
    }

    #[test]
    fn sandbox_follows_pod_security_context() {
        let pod = pod_of(
            Some(PodSecurityContext {
                se_linux_options: Some(SELinuxOptions {
                    user: Some("qux".into()),
                    ..Default::default()
                }),
                run_as_user: Some(1000),
                run_as_group: Some(10),
                fs_group: Some(7),
                supplemental_groups: Some(vec![8, 9]),
                ..Default::default()
            }),
            None,
        );
        let sc = sandbox_security_context(&pod).unwrap();
        assert_eq!(
            sc.selinux_options,
            Some(v1::SeLinuxOption {
                user: "qux".into(),
                ..Default::default()
            })
        );
        assert_eq!(sc.run_as_user, Some(int64(1000)));
        assert_eq!(sc.run_as_group, Some(int64(10)));
        assert_eq!(sc.supplemental_groups, [7, 8, 9]);
        assert!(!sc.privileged);
    }

    #[test]
    fn sandbox_is_privileged_with_any_privileged_container() {
        let privileged = Some(SecurityContext {
            privileged: Some(true),
            ..Default::default()
        });
        let pod = pod_with(PodSpec {
            containers: vec![container(None)],
            init_containers: Some(vec![container(privileged)]),
            ..Default::default()
        });
        assert!(sandbox_security_context(&pod).unwrap().privileged);
    }

    #[test]
    fn sandbox_supplemental_groups_policy() {
        let with_policy = |policy: Option<&str>| {
            sandbox_security_context(&pod_of(
                Some(PodSecurityContext {
                    supplemental_groups_policy: policy.map(str::to_owned),
                    ..Default::default()
                }),
                None,
            ))
        };
        use v1::SupplementalGroupsPolicy::{Merge, Strict};
        assert_eq!(
            with_policy(None).unwrap().supplemental_groups_policy(),
            Merge
        );
        assert_eq!(
            with_policy(Some("Merge"))
                .unwrap()
                .supplemental_groups_policy(),
            Merge
        );
        assert_eq!(
            with_policy(Some("Strict"))
                .unwrap()
                .supplemental_groups_policy(),
            Strict
        );
        assert_eq!(
            with_policy(Some("UnSupported")).unwrap_err().to_string(),
            "unsupported supplementalGroupsPolicy: UnSupported"
        );
    }

    #[test]
    fn sandbox_seccomp_is_always_runtime_default() {
        let unconfined = seccomp("Unconfined", None);
        let pods = [
            pod_of(None, None),
            pod_of(
                Some(PodSecurityContext {
                    seccomp_profile: Some(unconfined.clone()),
                    ..Default::default()
                }),
                None,
            ),
            pod_of(
                None,
                Some(SecurityContext {
                    seccomp_profile: Some(unconfined),
                    ..Default::default()
                }),
            ),
        ];
        for pod in pods {
            assert_eq!(
                sandbox_security_context(&pod).unwrap().seccomp,
                Some(security_profile(ProfileType::RuntimeDefault))
            );
        }
    }

    type SeccompCase = (
        &'static str,
        Option<SeccompProfile>,
        Option<SeccompProfile>,
        Result<v1::SecurityProfile, &'static str>,
    );

    fn seccomp_cases(default: ProfileType) -> Vec<SeccompCase> {
        let unconfined = security_profile(ProfileType::Unconfined);
        let runtime_default = security_profile(ProfileType::RuntimeDefault);
        const MISSING: &str = "localhostProfile must be set if seccompProfile type is Localhost";
        const UNKNOWN: &str = "unsupported seccompProfile type \"Unknown\" (supported: Unconfined, RuntimeDefault, Localhost, OCI)";
        const EMPTY: &str = "unsupported seccompProfile type \"\" (supported: Unconfined, RuntimeDefault, Localhost, OCI)";
        vec![
            ("no seccomp", None, None, Ok(security_profile(default))),
            (
                "pod unconfined",
                Some(seccomp("Unconfined", None)),
                None,
                Ok(unconfined.clone()),
            ),
            (
                "container unconfined",
                None,
                Some(seccomp("Unconfined", None)),
                Ok(unconfined),
            ),
            (
                "pod runtime default",
                Some(seccomp("RuntimeDefault", None)),
                None,
                Ok(runtime_default.clone()),
            ),
            (
                "container runtime default",
                None,
                Some(seccomp("RuntimeDefault", None)),
                Ok(runtime_default.clone()),
            ),
            (
                "pod localhost",
                Some(seccomp("Localhost", Some("filename"))),
                None,
                Ok(localhost_seccomp("filename")),
            ),
            (
                "pod localhost without profile",
                Some(seccomp("Localhost", None)),
                None,
                Err(MISSING),
            ),
            (
                "container localhost without profile",
                None,
                Some(seccomp("Localhost", None)),
                Err(MISSING),
            ),
            (
                "container localhost",
                None,
                Some(seccomp("Localhost", Some("filename2"))),
                Ok(localhost_seccomp("filename2")),
            ),
            (
                "container field over pod field",
                Some(seccomp("Unconfined", None)),
                Some(seccomp("RuntimeDefault", None)),
                Ok(runtime_default),
            ),
            (
                "container localhost over pod localhost",
                Some(seccomp("Localhost", Some("field-pod-profile.json"))),
                Some(seccomp("Localhost", Some("field-cont-profile.json"))),
                Ok(localhost_seccomp("field-cont-profile.json")),
            ),
            (
                "unknown pod type",
                Some(seccomp("Unknown", None)),
                None,
                Err(UNKNOWN),
            ),
            (
                "unknown container type",
                None,
                Some(seccomp("Unknown", None)),
                Err(UNKNOWN),
            ),
            ("empty pod type", Some(seccomp("", None)), None, Err(EMPTY)),
            (
                "empty container type",
                None,
                Some(seccomp("", None)),
                Err(EMPTY),
            ),
        ]
    }

    fn check_seccomp(fallback_to_runtime_default: bool, default: ProfileType) {
        for (desc, pod_profile, container_profile, expected) in seccomp_cases(default) {
            let pod_sc = pod_profile.map(|p| PodSecurityContext {
                seccomp_profile: Some(p),
                ..Default::default()
            });
            let container_sc = container_profile.map(|p| SecurityContext {
                seccomp_profile: Some(p),
                ..Default::default()
            });
            let actual = seccomp_profile(
                pod_sc.as_ref(),
                container_sc.as_ref(),
                fallback_to_runtime_default,
            )
            .map_err(|e| e.to_string());
            assert_eq!(actual, expected.map_err(str::to_owned), "{desc}");
        }
    }

    #[test]
    fn seccomp_profile_without_default() {
        check_seccomp(false, ProfileType::Unconfined);
    }

    #[test]
    fn seccomp_profile_with_runtime_default() {
        check_seccomp(true, ProfileType::RuntimeDefault);
    }

    #[test]
    fn seccomp_oci_is_gated() {
        let sc = SecurityContext {
            seccomp_profile: Some(seccomp("OCI", None)),
            ..Default::default()
        };
        assert!(matches!(
            seccomp_profile(None, Some(&sc), false),
            Err(SecurityError::SeccompOciDisabled)
        ));
    }

    fn apparmor(type_: &str, localhost: Option<&str>) -> AppArmorProfile {
        AppArmorProfile {
            type_: type_.into(),
            localhost_profile: localhost.map(str::to_owned),
        }
    }

    #[test]
    fn apparmor_profile_from_pod_field() {
        let localhost = v1::SecurityProfile {
            profile_type: ProfileType::Localhost.into(),
            localhost_ref: "test".into(),
            ..Default::default()
        };
        let cases = [
            (None, Some((None, ""))),
            (
                Some(apparmor("RuntimeDefault", None)),
                Some((
                    Some(security_profile(ProfileType::RuntimeDefault)),
                    "runtime/default",
                )),
            ),
            (
                Some(apparmor("Unconfined", None)),
                Some((
                    Some(security_profile(ProfileType::Unconfined)),
                    "unconfined",
                )),
            ),
            (
                Some(apparmor("Localhost", Some("test"))),
                Some((Some(localhost), "localhost/test")),
            ),
            (Some(apparmor("Localhost", None)), None),
            (Some(apparmor("foo", None)), None),
        ];
        for (profile, expected) in cases {
            let pod = pod_of(
                Some(PodSecurityContext {
                    app_armor_profile: profile.clone(),
                    ..Default::default()
                }),
                None,
            );
            let actual = apparmor_profile(&pod, first(&pod)).ok();
            assert_eq!(
                actual,
                expected.map(|(p, legacy)| (p, legacy.to_owned())),
                "{profile:?}"
            );
        }
    }

    #[test]
    fn apparmor_profile_precedence() {
        let pod = pod_of(
            Some(PodSecurityContext {
                app_armor_profile: Some(apparmor("Unconfined", None)),
                ..Default::default()
            }),
            None,
        );
        let (_, legacy) = apparmor_profile(&pod, first(&pod)).unwrap();
        assert_eq!(legacy, "unconfined");

        let own = container(Some(SecurityContext {
            app_armor_profile: Some(apparmor("RuntimeDefault", None)),
            ..Default::default()
        }));
        let (_, legacy) = apparmor_profile(&pod, &own).unwrap();
        assert_eq!(legacy, "runtime/default");
    }

    #[test]
    fn a_container_of_a_pod_with_a_profile_annotation_is_not_made() {
        for (key, value) in [
            (
                "container.apparmor.security.beta.kubernetes.io/foo",
                "localhost/strict",
            ),
            (
                "container.apparmor.security.beta.kubernetes.io/other",
                "unconfined",
            ),
            (
                "container.seccomp.security.alpha.kubernetes.io/foo",
                "runtime/default",
            ),
            (
                "seccomp.security.alpha.kubernetes.io/pod",
                "runtime/default",
            ),
        ] {
            let mut pod = pod_of(None, None);
            pod.metadata.annotations = Some([(key.to_owned(), value.to_owned())].into());
            let made = container_security_context(&pod, first(&pod), None, "", None, true);
            assert!(
                matches!(made, Err(SecurityError::ProfileAnnotation(named)) if named == key),
                "{key}"
            );
        }
    }

    #[test]
    fn no_new_privileges_follows_allow_privilege_escalation() {
        let with = |allow| SecurityContext {
            allow_privilege_escalation: allow,
            ..Default::default()
        };
        assert!(!no_new_privileges(&with(None)));
        assert!(no_new_privileges(&with(Some(false))));
        assert!(!no_new_privileges(&with(Some(true))));
    }

    #[test]
    fn proc_mount_selects_masked_and_readonly_paths() {
        assert_eq!(masked_paths(None), *DEFAULT_MASKED_PATHS);
        assert_eq!(masked_paths(Some("Default")), *DEFAULT_MASKED_PATHS);
        assert!(masked_paths(Some("Unmasked")).is_empty());
        assert_eq!(readonly_paths(None), DEFAULT_READONLY_PATHS);
        assert_eq!(readonly_paths(Some("Default")), DEFAULT_READONLY_PATHS);
        assert!(readonly_paths(Some("Unmasked")).is_empty());
        assert!(DEFAULT_MASKED_PATHS.starts_with(&["/proc/asound".to_owned()]));
    }

    #[test]
    fn cpu_list_parses_ranges() {
        assert_eq!(parse_cpu_list("0-3\n"), Some(vec![(0, 3)]));
        assert_eq!(parse_cpu_list("0,2-3"), Some(vec![(0, 0), (2, 3)]));
        assert_eq!(parse_cpu_list("x"), None);
    }

    #[test]
    fn container_overrides_pod_security_context() {
        let pod = pod_of(
            Some(PodSecurityContext {
                run_as_user: Some(1),
                run_as_group: Some(2),
                fs_group: Some(3),
                supplemental_groups: Some(vec![4]),
                supplemental_groups_policy: Some("Strict".into()),
                se_linux_options: Some(SELinuxOptions {
                    level: Some("pod".into()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            Some(SecurityContext {
                run_as_user: Some(10),
                privileged: Some(true),
                read_only_root_filesystem: Some(true),
                allow_privilege_escalation: Some(false),
                proc_mount: Some("Unmasked".into()),
                capabilities: Some(Capabilities {
                    add: Some(vec!["NET_ADMIN".into()]),
                    drop: Some(vec!["ALL".into()]),
                }),
                ..Default::default()
            }),
        );
        let sc = container_security_context(&pod, first(&pod), Some(99), "", None, true).unwrap();
        assert_eq!(sc.run_as_user, Some(int64(10)));
        assert_eq!(sc.run_as_group, Some(int64(2)));
        assert_eq!(sc.run_as_username, "");
        assert!(sc.privileged && sc.readonly_rootfs && sc.no_new_privs);
        assert!(sc.masked_paths.is_empty() && sc.readonly_paths.is_empty());
        assert_eq!(sc.supplemental_groups, [3, 4]);
        assert_eq!(
            sc.supplemental_groups_policy(),
            v1::SupplementalGroupsPolicy::Strict
        );
        assert_eq!(sc.selinux_options.unwrap().level, "pod");
        let caps = sc.capabilities.unwrap();
        assert_eq!(caps.add_capabilities, ["NET_ADMIN"]);
        assert_eq!(caps.drop_capabilities, ["ALL"]);
        assert_eq!(
            sc.seccomp,
            Some(security_profile(ProfileType::RuntimeDefault))
        );
        assert_eq!(sc.apparmor, None);
    }

    #[test]
    fn image_user_fills_in_for_missing_run_as_user() {
        let pod = pod_of(None, None);
        let sc = container_security_context(&pod, first(&pod), Some(2), "", None, true).unwrap();
        assert_eq!(sc.run_as_user, Some(int64(2)));
        let sc =
            container_security_context(&pod, first(&pod), None, "testUser", None, true).unwrap();
        assert_eq!(sc.run_as_user, None);
        assert_eq!(sc.run_as_username, "testUser");
        assert_eq!(sc.readonly_paths, DEFAULT_READONLY_PATHS);
    }

    #[test]
    fn target_container_only_replaces_a_private_pid_namespace() {
        let pod = pod_of(None, None);
        let ns = container_security_context(&pod, first(&pod), None, "", Some("abc"), true)
            .unwrap()
            .namespace_options
            .unwrap();
        assert_eq!(ns.pid(), v1::NamespaceMode::Target);
        assert_eq!(ns.target_id, "abc");

        let mut shared = pod_of(None, None);
        shared.spec.as_mut().unwrap().share_process_namespace = Some(true);
        let ns = container_security_context(&shared, first(&shared), None, "", Some("abc"), true)
            .unwrap()
            .namespace_options
            .unwrap();
        assert_eq!(ns.pid(), v1::NamespaceMode::Pod);
        assert_eq!(ns.target_id, "");
    }

    #[test]
    fn sysctl_names_normalize_to_dots() {
        for (input, output) in [
            ("kernel.shm_rmid_forced", "kernel.shm_rmid_forced"),
            ("kernel/shm_rmid_forced", "kernel.shm_rmid_forced"),
            (
                "net.ipv4.conf.eno2/100.rp_filter",
                "net.ipv4.conf.eno2/100.rp_filter",
            ),
            (
                "net/ipv4/conf/eno2.100/rp_filter",
                "net.ipv4.conf.eno2/100.rp_filter",
            ),
            (
                "net/ipv4/ip_local_port_range",
                "net.ipv4.ip_local_port_range",
            ),
            ("kernel/msgmax", "kernel.msgmax"),
            ("kernel/sem", "kernel.sem"),
            ("", ""),
        ] {
            assert_eq!(normalize_sysctl_name(input), output);
        }
    }

    #[test]
    fn sysctl_namespaces() {
        use SysctlNamespace::{Ipc, Net, User, Uts};
        for (name, ns) in [
            ("kernel.shm_rmid_forced", Some(Ipc)),
            ("net.a.b.c", Some(Net)),
            ("fs.mqueue.a.b.c", Some(Ipc)),
            ("kernel.domainname", Some(Uts)),
            ("user.max_user_namespaces", Some(User)),
            ("foo", None),
        ] {
            assert_eq!(sysctl_namespace(name), ns, "{name}");
        }
    }

    #[test]
    fn safe_sysctls_depend_on_the_kernel() {
        let base = [
            "kernel.shm_rmid_forced",
            "net.ipv4.ip_local_port_range",
            "net.ipv4.tcp_syncookies",
            "net.ipv4.ping_group_range",
            "net.ipv4.ip_unprivileged_port_start",
        ];
        assert_eq!(safe_sysctls((0, 0)).collect::<Vec<_>>(), base);
        let mut with_reserved_ports = base.to_vec();
        with_reserved_ports.push("net.ipv4.ip_local_reserved_ports");
        assert_eq!(
            safe_sysctls((3, 18)).collect::<Vec<_>>(),
            with_reserved_ports
        );
        assert_eq!(
            safe_sysctls((5, 15)).collect::<Vec<_>>(),
            SAFE_SYSCTLS.map(|(name, _)| name)
        );
    }

    #[test]
    fn sysctl_patterns_are_validated() {
        let strings = |patterns: &[&str]| -> Vec<String> {
            patterns.iter().map(|p| (*p).to_owned()).collect()
        };
        for valid in [
            &["kernel.msg*", "kernel.sem"],
            &["kernel/msg*", "kernel/sem"],
        ] {
            assert!(
                validate_sysctl_patterns(&strings(valid)).is_ok(),
                "{valid:?}"
            );
        }
        for invalid in [
            " kernel.msg*",
            "kernel.msg* ",
            "net.-",
            "net.*.foo",
            "net.*/foo",
            "foo",
            "foo*",
        ] {
            assert!(
                validate_sysctl_patterns(&strings(&[invalid])).is_err(),
                "{invalid:?}"
            );
        }
        assert_eq!(
            validate_sysctl_patterns(&strings(&["foo*"]))
                .unwrap_err()
                .to_string(),
            "the sysctls \"foo\" are not known to be namespaced"
        );
    }

    #[test]
    fn sysctl_allowlist_admits_and_rejects() {
        let allowed: Vec<String> = ["kernel.msg*", "kernel.sem", "net.b.*", "user.*"]
            .map(str::to_owned)
            .into();
        let pod = |sysctl: &str, host_net: bool, host_ipc: bool, host_users: bool| {
            let mut pod = pod_of(
                Some(PodSecurityContext {
                    sysctls: Some(vec![Sysctl {
                        name: sysctl.into(),
                        value: sysctl.into(),
                    }]),
                    ..Default::default()
                }),
                None,
            );
            let spec = pod.spec.as_mut().unwrap();
            spec.host_network = Some(host_net);
            spec.host_ipc = Some(host_ipc);
            spec.host_users = Some(host_users);
            pod
        };
        for sysctl in [
            "kernel.shm_rmid_forced",
            "kernel/shm_rmid_forced",
            "net.ipv4.ip_local_port_range",
            "kernel.msgmax",
            "kernel.sem",
            "kernel/sem",
            "user.max_user_namespaces",
        ] {
            let pod = pod(sysctl, false, false, false);
            assert_eq!(admit_sysctls(&pod, &allowed, (6, 1)), Ok(()), "{sysctl}");
        }
        for (sysctl, host_net, host_ipc, host_users) in [
            ("kernel.shm_rmid_forced", false, true, false),
            ("net.ipv4.ip_local_port_range", true, false, false),
            ("user.max_user_namespaces", false, false, true),
            ("foo", false, false, false),
            ("net.a.b.c", false, false, false),
            ("net.ipv4.ip_local_port_range.a.b.c", false, false, false),
            ("kernel.msgmax", false, true, false),
            ("kernel.sem", false, true, false),
            ("net.b.c", true, false, false),
        ] {
            let pod = pod(sysctl, host_net, host_ipc, host_users);
            assert!(admit_sysctls(&pod, &allowed, (6, 1)).is_err(), "{sysctl}");
        }
        assert_eq!(admit_sysctls(&pod_of(None, None), &allowed, (6, 1)), Ok(()));
        assert_eq!(
            admit_sysctls(&pod("net.a.b.c", false, false, false), &allowed, (6, 1)),
            Err("forbidden sysctl: \"net.a.b.c\" not allowlisted".to_owned())
        );
        assert_eq!(
            admit_sysctls(&pod("kernel/sem", false, true, false), &allowed, (6, 1)),
            Err("forbidden sysctl: \"kernel.sem\" not allowed with host IPC enabled".to_owned())
        );
        assert!(
            admit_sysctls(&pod("net.ipv4.tcp_rmem", false, false, false), &[], (4, 14)).is_err()
        );
    }

    #[test]
    fn sandbox_sysctls_are_normalized() {
        let pod = pod_of(
            Some(PodSecurityContext {
                sysctls: Some(vec![
                    Sysctl {
                        name: "kernel/shm_rmid_forced".into(),
                        value: "1".into(),
                    },
                    Sysctl {
                        name: "net.ipv4.conf.eno2/100.rp_filter".into(),
                        value: "2".into(),
                    },
                ]),
                ..Default::default()
            }),
            None,
        );
        let expected: HashMap<String, String> = [
            ("kernel.shm_rmid_forced".to_owned(), "1".to_owned()),
            (
                "net.ipv4.conf.eno2/100.rp_filter".to_owned(),
                "2".to_owned(),
            ),
        ]
        .into();
        assert_eq!(sandbox_sysctls(&pod), expected);
        assert!(sandbox_sysctls(&Pod::default()).is_empty());
    }
}
