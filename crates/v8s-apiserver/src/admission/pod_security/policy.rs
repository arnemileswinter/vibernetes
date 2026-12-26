//! The Pod Security Standards: what the baseline and the restricted level forbid in a
//! pod, as of each Kubernetes minor version.

use std::collections::BTreeSet;

use v8s_api::schema::{Tables, find_untyped};
use v8s_api::value::Value;

use super::api::{Level, LevelVersion, Version};

/// Why one check forbids a pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Finding {
    pub(super) reason: String,
    pub(super) detail: String,
}

type CheckFn = fn(&Value, &Value) -> Option<Finding>;

/// One form of a check: in force from `minor` until the check's next form.
struct Versioned {
    minor: u32,
    check: CheckFn,
    /// Baseline checks this restricted check replaces.
    overrides: &'static [&'static str],
}

struct Check {
    id: &'static str,
    versions: &'static [Versioned],
}

const fn since(minor: u32, check: CheckFn) -> Versioned {
    Versioned {
        minor,
        check,
        overrides: &[],
    }
}

const fn replacing(minor: u32, check: CheckFn, overrides: &'static [&'static str]) -> Versioned {
    Versioned {
        minor,
        check,
        overrides,
    }
}

/// In the order their findings are reported: sorted by ID.
const BASELINE: &[Check] = &[
    Check {
        id: "appArmorProfile",
        versions: &[since(0, app_armor_profile)],
    },
    Check {
        id: "capabilities_baseline",
        versions: &[since(0, capabilities_baseline)],
    },
    Check {
        id: "hostNamespaces",
        versions: &[since(0, host_namespaces)],
    },
    Check {
        id: "hostPathVolumes",
        versions: &[since(0, host_path_volumes)],
    },
    Check {
        id: "hostPorts",
        versions: &[since(0, host_ports)],
    },
    Check {
        id: "hostProbesAndHostLifecycle",
        versions: &[since(34, host_probes_and_lifecycle)],
    },
    Check {
        id: "privileged",
        versions: &[since(0, privileged)],
    },
    Check {
        id: "procMount",
        versions: &[since(0, proc_mount), since(35, proc_mount_user_namespace)],
    },
    Check {
        id: "seLinuxOptions",
        versions: &[
            since(0, se_linux_options_1_0),
            since(31, se_linux_options_1_31),
        ],
    },
    Check {
        id: "seccompProfile_baseline",
        versions: &[
            since(0, seccomp_annotations),
            since(19, seccomp_profile_baseline),
        ],
    },
    Check {
        id: "sysctls",
        versions: &[
            since(0, sysctls_1_0),
            since(27, sysctls_1_27),
            since(29, sysctls_1_29),
            since(32, sysctls_1_32),
            since(37, sysctls_1_37),
        ],
    },
    Check {
        id: "windowsHostProcess",
        versions: &[since(0, windows_host_process)],
    },
];

const RESTRICTED: &[Check] = &[
    Check {
        id: "allowPrivilegeEscalation",
        versions: &[
            since(8, allow_privilege_escalation),
            since(25, allow_privilege_escalation_linux),
        ],
    },
    Check {
        id: "capabilities_restricted",
        versions: &[
            replacing(22, capabilities_restricted, &["capabilities_baseline"]),
            replacing(
                25,
                capabilities_restricted_linux,
                &["capabilities_baseline"],
            ),
        ],
    },
    Check {
        id: "cgroupOptions",
        versions: &[since(0, cgroup_options)],
    },
    Check {
        id: "procMount_restricted",
        versions: &[replacing(35, proc_mount, &["procMount"])],
    },
    Check {
        id: "restrictedVolumes",
        versions: &[replacing(0, restricted_volumes, &["hostPathVolumes"])],
    },
    Check {
        id: "runAsNonRoot",
        versions: &[
            since(0, run_as_non_root),
            since(35, run_as_non_root_user_namespace),
        ],
    },
    Check {
        id: "runAsUser",
        versions: &[
            since(23, run_as_user),
            since(35, run_as_user_user_namespace),
        ],
    },
    Check {
        id: "seccompProfile_restricted",
        versions: &[
            replacing(19, seccomp_profile_restricted, &["seccompProfile_baseline"]),
            replacing(
                25,
                seccomp_profile_restricted_linux,
                &["seccompProfile_baseline"],
            ),
        ],
    },
];

/// The newest version any check changed in; later versions equal it.
const MAX_MINOR: u32 = 37;

fn in_force(check: &Check, minor: u32) -> Option<&Versioned> {
    check.versions.iter().rev().find(|v| v.minor <= minor)
}

/// The IDs of all checks, baseline first.
#[cfg(test)]
pub(super) fn check_ids() -> impl Iterator<Item = &'static str> {
    BASELINE.iter().chain(RESTRICTED).map(|check| check.id)
}

/// What the level forbids in the pod at the version. Empty when the pod is allowed.
pub(super) fn evaluate(policy: LevelVersion, metadata: &Value, spec: &Value) -> Vec<Finding> {
    if policy.level == Level::Privileged {
        return Vec::new();
    }
    let minor = match policy.version {
        Version::Latest => MAX_MINOR,
        Version::Minor(minor) => minor.min(MAX_MINOR),
    };
    if let Some(finding) = unreadable(metadata, spec) {
        return vec![finding];
    }
    let restricted: Vec<&Versioned> = if policy.level == Level::Restricted {
        RESTRICTED
            .iter()
            .filter_map(|check| in_force(check, minor))
            .collect()
    } else {
        Vec::new()
    };
    let baseline = BASELINE.iter().filter_map(|check| {
        let overridden = restricted.iter().any(|r| r.overrides.contains(&check.id));
        in_force(check, minor).filter(|_| !overridden)
    });
    baseline
        .chain(restricted.iter().copied())
        .filter_map(|versioned| (versioned.check)(metadata, spec))
        .collect()
}

/// A value that is not of the type of its field. The checks would take it for one that is
/// not set, so none of them is asked.
fn unreadable(metadata: &Value, spec: &Value) -> Option<Finding> {
    let pod = Tables::builtin().kind("", "v1", "Pod")?;
    [("metadata", metadata), ("spec", spec)]
        .into_iter()
        .find_map(|(field, value)| {
            let path = find_untyped(value, pod.child(field)?)?;
            finding(
                "unreadable field",
                format!("{path:?} of the pod's {field} is not of its type"),
            )
        })
}

fn is_windows(spec: &Value) -> bool {
    spec.pointer("/os/name").and_then(Value::as_str) == Some("windows")
}

fn in_user_namespace(spec: &Value) -> bool {
    spec.get("hostUsers").and_then(Value::as_bool) == Some(false)
}

fn finding(reason: &str, detail: String) -> Option<Finding> {
    Some(Finding {
        reason: reason.to_owned(),
        detail,
    })
}

fn join_quote<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    let items: Vec<String> = items
        .into_iter()
        .map(|item| item.as_ref().to_owned())
        .collect();
    if items.is_empty() {
        String::new()
    } else {
        format!("\"{}\"", items.join("\", \""))
    }
}

const fn pluralize(singular: &'static str, plural: &'static str, count: usize) -> &'static str {
    if count == 1 { singular } else { plural }
}

fn containers_named(names: &[&str]) -> String {
    format!(
        "{} {}",
        pluralize("container", "containers", names.len()),
        join_quote(names)
    )
}

fn list<'a>(value: &'a Value, field: &str) -> &'a [Value] {
    value
        .get(field)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn name(container: &Value) -> &str {
    text(container, "/name")
}

fn containers(spec: &Value) -> impl Iterator<Item = &Value> {
    ["initContainers", "containers", "ephemeralContainers"]
        .into_iter()
        .flat_map(move |kind| list(spec, kind))
}

/// A field of the security context that is set, of the pod or of a container.
fn security<'a>(holder: &'a Value, field: &str) -> Option<&'a Value> {
    holder
        .get("securityContext")
        .and_then(|context| context.get(field))
        .filter(|value| !value.is_null())
}

fn annotations(metadata: &Value) -> impl Iterator<Item = (&str, &str)> {
    metadata
        .get("annotations")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.as_str(), value.as_str()?)))
}

fn allow_privilege_escalation(_: &Value, spec: &Value) -> Option<Finding> {
    let bad: Vec<&str> = containers(spec)
        .filter(|c| security(c, "allowPrivilegeEscalation").and_then(Value::as_bool) != Some(false))
        .map(name)
        .collect();
    if bad.is_empty() {
        return None;
    }
    finding(
        "allowPrivilegeEscalation != false",
        format!(
            "{} must set securityContext.allowPrivilegeEscalation=false",
            containers_named(&bad)
        ),
    )
}

fn allow_privilege_escalation_linux(metadata: &Value, spec: &Value) -> Option<Finding> {
    if is_windows(spec) {
        return None;
    }
    allow_privilege_escalation(metadata, spec)
}

fn app_armor_profile(metadata: &Value, spec: &Value) -> Option<Finding> {
    let forbidden_type = |holder: &Value| -> Option<String> {
        let profile = security(holder, "appArmorProfile")?;
        match text(profile, "/type") {
            "RuntimeDefault" | "Localhost" => None,
            other => Some(other.to_owned()),
        }
    };
    let mut setters = Vec::new();
    let mut values = BTreeSet::new();
    if let Some(value) = forbidden_type(spec) {
        setters.push("pod".to_owned());
        values.insert(value);
    }
    let mut bad = Vec::new();
    for container in containers(spec) {
        if let Some(value) = forbidden_type(container) {
            bad.push(name(container));
            values.insert(value);
        }
    }
    if !bad.is_empty() {
        setters.push(containers_named(&bad));
    }
    let mut forbidden: Vec<String> = annotations(metadata)
        .filter(|(key, value)| {
            key.starts_with("container.apparmor.security.beta.kubernetes.io/")
                && !(value.is_empty()
                    || *value == "runtime/default"
                    || value.starts_with("localhost/"))
        })
        .map(|(key, value)| format!("{key}={value:?}"))
        .collect();
    let mut values: Vec<String> = values.into_iter().collect();
    if !forbidden.is_empty() {
        forbidden.sort();
        setters.push(pluralize("annotation", "annotations", forbidden.len()).to_owned());
        values.append(&mut forbidden);
    }
    if setters.is_empty() {
        return None;
    }
    finding(
        pluralize(
            "forbidden AppArmor profile",
            "forbidden AppArmor profiles",
            values.len(),
        ),
        format!(
            "{} must not set AppArmor profile type to {}",
            setters.join(" and "),
            join_quote(&values)
        ),
    )
}

const DEFAULT_CAPABILITIES: [&str; 13] = [
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];

fn capabilities<'a>(container: &'a Value, field: &str) -> impl Iterator<Item = &'a str> {
    security(container, "capabilities")
        .map_or(&[][..], |capabilities| list(capabilities, field))
        .iter()
        .filter_map(Value::as_str)
}

/// The containers adding a capability outside `allowed`, and those capabilities.
fn added_outside<'a>(spec: &'a Value, allowed: &[&str]) -> (Vec<&'a str>, BTreeSet<&'a str>) {
    let mut bad = Vec::new();
    let mut added = BTreeSet::new();
    for container in containers(spec) {
        let mut any = false;
        for capability in capabilities(container, "add").filter(|c| !allowed.contains(c)) {
            any = true;
            added.insert(capability);
        }
        if any {
            bad.push(name(container));
        }
    }
    (bad, added)
}

fn capabilities_baseline(_: &Value, spec: &Value) -> Option<Finding> {
    let (bad, added) = added_outside(spec, &DEFAULT_CAPABILITIES);
    if bad.is_empty() {
        return None;
    }
    finding(
        "non-default capabilities",
        format!(
            "{} must not include {} in securityContext.capabilities.add",
            containers_named(&bad),
            join_quote(&added)
        ),
    )
}

fn capabilities_restricted(_: &Value, spec: &Value) -> Option<Finding> {
    let missing_drop: Vec<&str> = containers(spec)
        .filter(|c| !capabilities(c, "drop").any(|capability| capability == "ALL"))
        .map(name)
        .collect();
    let (adding, forbidden) = added_outside(spec, &["NET_BIND_SERVICE"]);
    let mut details = Vec::new();
    if !missing_drop.is_empty() {
        details.push(format!(
            "{} must set securityContext.capabilities.drop=[\"ALL\"]",
            containers_named(&missing_drop)
        ));
    }
    if !adding.is_empty() {
        details.push(format!(
            "{} must not include {} in securityContext.capabilities.add",
            containers_named(&adding),
            join_quote(&forbidden)
        ));
    }
    if details.is_empty() {
        return None;
    }
    finding("unrestricted capabilities", details.join("; "))
}

fn capabilities_restricted_linux(metadata: &Value, spec: &Value) -> Option<Finding> {
    if is_windows(spec) {
        return None;
    }
    capabilities_restricted(metadata, spec)
}

fn cgroup_options(_: &Value, spec: &Value) -> Option<Finding> {
    let mut bad = Vec::new();
    let mut modes = BTreeSet::new();
    for container in containers(spec) {
        let mode = security(container, "cgroupOptions")
            .and_then(|options| options.get("mountMode"))
            .and_then(Value::as_str);
        if let Some(mode) = mode.filter(|mode| *mode != "ReadOnly") {
            bad.push(name(container));
            modes.insert(mode);
        }
    }
    if bad.is_empty() {
        return None;
    }
    finding(
        "cgroupOptions",
        format!(
            "{} must not set securityContext.cgroupOptions.mountMode to {}",
            containers_named(&bad),
            join_quote(&modes)
        ),
    )
}

fn host_namespaces(_: &Value, spec: &Value) -> Option<Finding> {
    let mut found: Vec<String> = ["hostNetwork", "hostPID", "hostIPC"]
        .into_iter()
        .filter(|field| spec.get(field).and_then(Value::as_bool) == Some(true))
        .map(|field| format!("{field}=true"))
        .collect();
    let host_cgroup: Vec<&str> = containers(spec)
        .filter(|c| c.get("hostCgroupNamespace").and_then(Value::as_bool) == Some(true))
        .map(name)
        .collect();
    if !host_cgroup.is_empty() {
        found.push(format!(
            "{} must not set hostCgroupNamespace=true",
            containers_named(&host_cgroup)
        ));
    }
    if found.is_empty() {
        return None;
    }
    finding("host namespaces", found.join(", "))
}

fn set(volume: &Value, source: &str) -> bool {
    volume.get(source).is_some_and(|value| !value.is_null())
}

fn host_path_volumes(_: &Value, spec: &Value) -> Option<Finding> {
    let volumes: Vec<&str> = list(spec, "volumes")
        .iter()
        .filter(|volume| set(volume, "hostPath"))
        .map(name)
        .collect();
    if volumes.is_empty() {
        return None;
    }
    finding(
        "hostPath volumes",
        format!(
            "{} {}",
            pluralize("volume", "volumes", volumes.len()),
            join_quote(&volumes)
        ),
    )
}

fn host_ports(_: &Value, spec: &Value) -> Option<Finding> {
    let mut bad = Vec::new();
    // Upstream sorts the numbers as text.
    let mut ports = BTreeSet::new();
    for container in containers(spec) {
        let mut uses = false;
        for port in list(container, "ports") {
            let host_port = port.get("hostPort").and_then(Value::as_i64).unwrap_or(0);
            if host_port != 0 {
                uses = true;
                ports.insert(host_port.to_string());
            }
        }
        if uses {
            bad.push(name(container));
        }
    }
    if bad.is_empty() {
        return None;
    }
    finding(
        "hostPort",
        format!(
            "{} {} {} {}",
            containers_named(&bad),
            pluralize("uses", "use", bad.len()),
            pluralize("hostPort", "hostPorts", ports.len()),
            ports.into_iter().collect::<Vec<_>>().join(", ")
        ),
    )
}

fn host_probes_and_lifecycle(_: &Value, spec: &Value) -> Option<Finding> {
    const HANDLERS: [&str; 5] = [
        "/livenessProbe",
        "/readinessProbe",
        "/startupProbe",
        "/lifecycle/postStart",
        "/lifecycle/preStop",
    ];
    let mut bad = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    for container in containers(spec) {
        for handler in HANDLERS.iter().filter_map(|h| container.pointer(h)) {
            for host in [
                text(handler, "/httpGet/host"),
                text(handler, "/tcpSocket/host"),
            ] {
                if !host.is_empty() {
                    bad.insert(name(container));
                    hosts.insert(host);
                }
            }
        }
    }
    if bad.is_empty() {
        return None;
    }
    finding(
        "probe or lifecycle host",
        format!(
            "{} {} {} {} {}",
            pluralize("container", "containers", bad.len()),
            join_quote(&bad),
            pluralize("uses", "use", bad.len()),
            pluralize(
                "probe or lifecycle host",
                "probe or lifecycle hosts",
                hosts.len()
            ),
            join_quote(&hosts)
        ),
    )
}

fn privileged(_: &Value, spec: &Value) -> Option<Finding> {
    let bad: Vec<&str> = containers(spec)
        .filter(|c| security(c, "privileged").and_then(Value::as_bool) == Some(true))
        .map(name)
        .collect();
    if bad.is_empty() {
        return None;
    }
    finding(
        "privileged",
        format!(
            "{} must not set securityContext.privileged=true",
            containers_named(&bad)
        ),
    )
}

fn proc_mount(_: &Value, spec: &Value) -> Option<Finding> {
    let mut bad = Vec::new();
    let mut types = BTreeSet::new();
    for container in containers(spec) {
        let mount = security(container, "procMount").and_then(Value::as_str);
        if let Some(mount) = mount.filter(|mount| *mount != "Default") {
            bad.push(name(container));
            types.insert(mount);
        }
    }
    if bad.is_empty() {
        return None;
    }
    finding(
        "procMount",
        format!(
            "{} must not set securityContext.procMount to {}",
            containers_named(&bad),
            join_quote(&types)
        ),
    )
}

fn proc_mount_user_namespace(metadata: &Value, spec: &Value) -> Option<Finding> {
    if in_user_namespace(spec) {
        return None;
    }
    proc_mount(metadata, spec)
}

fn restricted_volumes(_: &Value, spec: &Value) -> Option<Finding> {
    const ALLOWED: [&str; 9] = [
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "image",
        "persistentVolumeClaim",
        "projected",
        "secret",
    ];
    const KNOWN: [&str; 21] = [
        "hostPath",
        "gcePersistentDisk",
        "awsElasticBlockStore",
        "gitRepo",
        "nfs",
        "iscsi",
        "glusterfs",
        "rbd",
        "flexVolume",
        "cinder",
        "cephfs",
        "flocker",
        "fc",
        "azureFile",
        "vsphereVolume",
        "quobyte",
        "azureDisk",
        "photonPersistentDisk",
        "portworxVolume",
        "scaleIO",
        "storageos",
    ];
    let mut bad = Vec::new();
    let mut types = BTreeSet::new();
    for volume in list(spec, "volumes") {
        if ALLOWED.iter().any(|source| set(volume, source)) {
            continue;
        }
        bad.push(name(volume));
        types.insert(
            KNOWN
                .into_iter()
                .find(|source| set(volume, source))
                .unwrap_or("unknown"),
        );
    }
    if bad.is_empty() {
        return None;
    }
    finding(
        "restricted volume types",
        format!(
            "{} {} {} {} {}",
            pluralize("volume", "volumes", bad.len()),
            join_quote(&bad),
            pluralize("uses", "use", bad.len()),
            pluralize(
                "restricted volume type",
                "restricted volume types",
                types.len()
            ),
            join_quote(&types)
        ),
    )
}

fn run_as_non_root(_: &Value, spec: &Value) -> Option<Finding> {
    let mut setters = Vec::new();
    let pod = security(spec, "runAsNonRoot").and_then(Value::as_bool);
    if pod == Some(false) {
        setters.push("pod".to_owned());
    }
    let mut explicit = Vec::new();
    let mut implicit = Vec::new();
    for container in containers(spec) {
        match security(container, "runAsNonRoot").and_then(Value::as_bool) {
            Some(false) => explicit.push(name(container)),
            Some(true) => {}
            None if pod == Some(true) => {}
            None => implicit.push(name(container)),
        }
    }
    if !explicit.is_empty() {
        setters.push(containers_named(&explicit));
    }
    if !setters.is_empty() {
        return finding(
            "runAsNonRoot != true",
            format!(
                "{} must not set securityContext.runAsNonRoot=false",
                setters.join(" and ")
            ),
        );
    }
    if implicit.is_empty() {
        return None;
    }
    finding(
        "runAsNonRoot != true",
        format!(
            "pod or {} must set securityContext.runAsNonRoot=true",
            containers_named(&implicit)
        ),
    )
}

fn run_as_non_root_user_namespace(metadata: &Value, spec: &Value) -> Option<Finding> {
    if in_user_namespace(spec) {
        return None;
    }
    run_as_non_root(metadata, spec)
}

fn run_as_user(_: &Value, spec: &Value) -> Option<Finding> {
    let root = |holder: &Value| security(holder, "runAsUser").and_then(Value::as_i64) == Some(0);
    let mut setters = Vec::new();
    if root(spec) {
        setters.push("pod".to_owned());
    }
    let bad: Vec<&str> = containers(spec).filter(|c| root(c)).map(name).collect();
    if !bad.is_empty() {
        setters.push(containers_named(&bad));
    }
    if setters.is_empty() {
        return None;
    }
    finding(
        "runAsUser=0",
        format!("{} must not set runAsUser=0", setters.join(" and ")),
    )
}

fn run_as_user_user_namespace(metadata: &Value, spec: &Value) -> Option<Finding> {
    if in_user_namespace(spec) {
        return None;
    }
    run_as_user(metadata, spec)
}

fn se_linux_options(spec: &Value, allowed: &[&str]) -> Option<Finding> {
    let mut types = BTreeSet::new();
    let (mut user, mut role) = (false, false);
    let mut valid = |holder: &Value| {
        let Some(options) = security(holder, "seLinuxOptions") else {
            return true;
        };
        let mut valid = true;
        let kind = text(options, "/type");
        if !allowed.contains(&kind) {
            valid = false;
            types.insert(kind.to_owned());
        }
        if !text(options, "/user").is_empty() {
            valid = false;
            user = true;
        }
        if !text(options, "/role").is_empty() {
            valid = false;
            role = true;
        }
        valid
    };
    let mut setters = Vec::new();
    if !valid(spec) {
        setters.push("pod".to_owned());
    }
    let mut bad = Vec::new();
    for container in containers(spec) {
        if !valid(container) {
            bad.push(name(container));
        }
    }
    if !bad.is_empty() {
        setters.push(containers_named(&bad));
    }
    if setters.is_empty() {
        return None;
    }
    let mut data = Vec::new();
    if !types.is_empty() {
        data.push(format!(
            "{} {}",
            pluralize("type", "types", types.len()),
            join_quote(&types)
        ));
    }
    if user {
        data.push("user may not be set".to_owned());
    }
    if role {
        data.push("role may not be set".to_owned());
    }
    finding(
        "seLinuxOptions",
        format!(
            "{} set forbidden securityContext.seLinuxOptions: {}",
            setters.join(" and "),
            data.join("; ")
        ),
    )
}

fn se_linux_options_1_0(_: &Value, spec: &Value) -> Option<Finding> {
    se_linux_options(
        spec,
        &["", "container_t", "container_init_t", "container_kvm_t"],
    )
}

fn se_linux_options_1_31(_: &Value, spec: &Value) -> Option<Finding> {
    se_linux_options(
        spec,
        &[
            "",
            "container_t",
            "container_init_t",
            "container_kvm_t",
            "container_engine_t",
        ],
    )
}

fn seccomp_annotations(metadata: &Value, spec: &Value) -> Option<Finding> {
    const POD: &str = "seccomp.security.alpha.kubernetes.io/pod";
    let keys: BTreeSet<String> = std::iter::once(POD.to_owned())
        .chain(
            containers(spec)
                .map(|c| format!("container.seccomp.security.alpha.kubernetes.io/{}", name(c))),
        )
        .collect();
    let forbidden: BTreeSet<String> = annotations(metadata)
        .filter(|(key, value)| {
            keys.contains(*key)
                && !(*value == "runtime/default"
                    || *value == "docker/default"
                    || value.starts_with("localhost/"))
        })
        .map(|(key, value)| format!("{key}={value:?}"))
        .collect();
    if forbidden.is_empty() {
        return None;
    }
    finding(
        "seccompProfile",
        format!(
            "forbidden {} {}",
            pluralize("annotation", "annotations", forbidden.len()),
            forbidden.into_iter().collect::<Vec<_>>().join(", ")
        ),
    )
}

/// The seccomp type of a holder: `None` unset, `Ok` allowed, `Err` the forbidden type.
fn seccomp(holder: &Value) -> Option<Result<(), &str>> {
    let profile = security(holder, "seccompProfile")?;
    Some(match text(profile, "/type") {
        "Localhost" | "RuntimeDefault" => Ok(()),
        other => Err(other),
    })
}

fn seccomp_profile(spec: &Value, required: bool) -> Option<Finding> {
    let mut setters = Vec::new();
    let mut values = BTreeSet::new();
    let pod = seccomp(spec);
    if let Some(Err(value)) = pod {
        setters.push("pod".to_owned());
        values.insert(value);
    }
    let mut explicit = Vec::new();
    let mut implicit = Vec::new();
    for container in containers(spec) {
        match seccomp(container) {
            Some(Err(value)) => {
                explicit.push(name(container));
                values.insert(value);
            }
            Some(Ok(())) => {}
            None if pod == Some(Ok(())) => {}
            None => implicit.push(name(container)),
        }
    }
    if !explicit.is_empty() {
        setters.push(containers_named(&explicit));
    }
    if !setters.is_empty() {
        return finding(
            "seccompProfile",
            format!(
                "{} must not set securityContext.seccompProfile.type to {}",
                setters.join(" and "),
                join_quote(&values)
            ),
        );
    }
    if !required || implicit.is_empty() {
        return None;
    }
    finding(
        "seccompProfile",
        format!(
            "pod or {} must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \
             \"Localhost\"",
            containers_named(&implicit)
        ),
    )
}

fn seccomp_profile_baseline(_: &Value, spec: &Value) -> Option<Finding> {
    seccomp_profile(spec, false)
}

fn seccomp_profile_restricted(_: &Value, spec: &Value) -> Option<Finding> {
    seccomp_profile(spec, true)
}

fn seccomp_profile_restricted_linux(_: &Value, spec: &Value) -> Option<Finding> {
    if is_windows(spec) {
        return None;
    }
    seccomp_profile(spec, true)
}

/// Each version allowed more: every older list is a prefix of this one.
const SYSCTLS: [&str; 14] = [
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_notsent_lowat",
];

fn sysctls(spec: &Value, allowed: &[&str]) -> Option<Finding> {
    let forbidden: Vec<&str> = security(spec, "sysctls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(name)
        .filter(|sysctl| !allowed.contains(sysctl))
        .collect();
    if forbidden.is_empty() {
        return None;
    }
    finding("forbidden sysctls", forbidden.join(", "))
}

fn sysctls_1_0(_: &Value, spec: &Value) -> Option<Finding> {
    sysctls(spec, &SYSCTLS[..5])
}

fn sysctls_1_27(_: &Value, spec: &Value) -> Option<Finding> {
    sysctls(spec, &SYSCTLS[..6])
}

fn sysctls_1_29(_: &Value, spec: &Value) -> Option<Finding> {
    sysctls(spec, &SYSCTLS[..10])
}

fn sysctls_1_32(_: &Value, spec: &Value) -> Option<Finding> {
    sysctls(spec, &SYSCTLS[..12])
}

fn sysctls_1_37(_: &Value, spec: &Value) -> Option<Finding> {
    sysctls(spec, &SYSCTLS)
}

fn windows_host_process(_: &Value, spec: &Value) -> Option<Finding> {
    let host_process = |holder: &Value| {
        security(holder, "windowsOptions")
            .and_then(|options| options.get("hostProcess"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    let mut setters = Vec::new();
    if host_process(spec) {
        setters.push("pod".to_owned());
    }
    let bad: Vec<&str> = containers(spec)
        .filter(|c| host_process(c))
        .map(name)
        .collect();
    if !bad.is_empty() {
        setters.push(containers_named(&bad));
    }
    if setters.is_empty() {
        return None;
    }
    finding(
        "hostProcess",
        format!(
            "{} must not set securityContext.windowsOptions.hostProcess=true",
            setters.join(" and ")
        ),
    )
}
