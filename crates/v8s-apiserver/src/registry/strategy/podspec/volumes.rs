//! The volumes of a pod: defaults and validation of every volume source. The sources a
//! PersistentVolume shares with a pod are validated here too.

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::meta::validation::{is_qualified_name, name_is_dns_subdomain};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

use super::super::access::{
    child_mut, default_to, existing_mut, field, int, is_true, list, list_mut, map, opt_string,
    string,
};
use super::super::apimachinery::{
    dns1123_label, dns1123_subdomain, inclusive_range_error, label_selector,
};
use super::super::persistentvolumeclaim;
use super::super::resources::quantity;
use super::super::signername;
use super::{Options, containers};

#[cfg(test)]
mod tests;

const FILE_MODE: &str = "must be a number between 0 and 0777 (octal), both inclusive";
const EMPTY_DIR_MODE: &str = "must be a number between 0 and 01777 (octal), both inclusive";
const ONE_TYPE: &str = "may not specify more than 1 volume type";
const DEFAULT_FILE_MODE: i64 = 0o644;
const TOTAL_ANNOTATION_SIZE_LIMIT: usize = 256 * 1024;
const MAX_EXPIRATION_SECONDS: i64 = 91 * 24 * 60 * 60;
const KUBERNETES_MAX_EXPIRATION_SECONDS: i64 = 24 * 60 * 60;

const HOST_PATH_TYPES: [&str; 8] = [
    "",
    "BlockDevice",
    "CharDevice",
    "Directory",
    "DirectoryOrCreate",
    "File",
    "FileOrCreate",
    "Socket",
];
const PULL_POLICIES: [&str; 3] = ["Always", "IfNotPresent", "Never"];
const KEY_TYPES: [&str; 6] = [
    "RSA3072",
    "RSA4096",
    "ECDSAP256",
    "ECDSAP384",
    "ECDSAP521",
    "ED25519",
];
const MLDSA_KEY_TYPES: [&str; 3] = ["MLDSA44", "MLDSA65", "MLDSA87"];
/// The pod fields a downward API volume file may expose.
const VOLUME_FIELD_PATHS: [&str; 5] = [
    "metadata.annotations",
    "metadata.labels",
    "metadata.name",
    "metadata.namespace",
    "metadata.uid",
];

/// The valid volumes of a pod by name. Each value is the whole `Volume` object, so its
/// source is the one field besides `name`.
pub(crate) type Volumes<'a> = BTreeMap<&'a str, &'a Value>;

/// Validates `spec.volumes` located at `path` and returns the volumes by name for the
/// checks of mounts and devices. `pod_meta` is absent for templates.
pub(crate) fn validate<'a>(
    volumes: &'a [Value],
    pod_meta: Option<&Value>,
    path: &Path,
    options: &Options,
) -> (Volumes<'a>, ErrorList) {
    let mut errors = ErrorList::new();
    let pod_name = pod_meta.map_or("", |meta| string(meta, "name"));
    let created_claims: BTreeSet<String> = volumes
        .iter()
        .filter(|volume| !pod_name.is_empty() && field(volume, "ephemeral").is_some())
        .map(|volume| format!("{pod_name}-{}", string(volume, "name")))
        .collect();
    let mut names = BTreeSet::new();
    let mut valid = Volumes::new();
    for (i, volume) in volumes.iter().enumerate() {
        let at = path.index(i);
        let name_path = at.child("name");
        let name = string(volume, "name");
        let mut found = validate_source(volume, &at, name, pod_name, options);
        if name.is_empty() {
            found.push(Error::required(&name_path, ""));
        } else {
            found.append(dns1123_label(name, &name_path));
        }
        if names.contains(name) {
            found.push(Error::duplicate(&name_path, name));
        }
        if found.is_empty() {
            names.insert(name);
            valid.insert(name, volume);
        } else {
            errors.append(found);
        }
        let claim = field(volume, "persistentVolumeClaim").map(|c| string(c, "claimName"));
        if let Some(claim) = claim.filter(|claim| created_claims.contains(*claim)) {
            errors.push(Error::invalid(
                &at.child("persistentVolumeClaim").child("claimName"),
                claim,
                "must not reference a PVC that gets created for an ephemeral volume",
            ));
        }
    }
    (valid, errors)
}

type SourceValidator = fn(&Value, &Path, &Options) -> ErrorList;

/// The sources after `emptyDir`, in the order they are checked: the JSON field, the path
/// segment an excess source is reported at, the one its own errors are reported under, and
/// its validation.
const SOURCES: [(&str, &str, &str, SourceValidator); 29] = [
    ("hostPath", "hostPath", "hostPath", |s, p, _| {
        host_path(s, p)
    }),
    ("gitRepo", "gitRepo", "gitRepo", |s, p, _| git_repo(s, p)),
    (
        "gcePersistentDisk",
        "gcePersistentDisk",
        "persistentDisk",
        |s, p, _| gce_persistent_disk(s, p),
    ),
    (
        "awsElasticBlockStore",
        "awsElasticBlockStore",
        "awsElasticBlockStore",
        |s, p, _| aws_elastic_block_store(s, p),
    ),
    ("secret", "secret", "secret", |s, p, _| secret(s, p)),
    ("nfs", "nfs", "nfs", |s, p, _| nfs(s, p)),
    ("iscsi", "iscsi", "iscsi", |s, p, _| iscsi(s, p, None)),
    ("glusterfs", "glusterfs", "glusterfs", |s, p, _| {
        glusterfs(s, p, false)
    }),
    ("flocker", "flocker", "flocker", |s, p, _| flocker(s, p)),
    (
        "persistentVolumeClaim",
        "persistentVolumeClaim",
        "persistentVolumeClaim",
        |s, p, _| required_strings(s, p, &["claimName"]),
    ),
    ("rbd", "rbd", "rbd", |s, p, _| rbd(s, p)),
    ("cinder", "cinder", "cinder", |s, p, _| cinder(s, p, false)),
    ("cephfs", "cephFS", "cephfs", |s, p, _| cephfs(s, p)),
    ("quobyte", "quobyte", "quobyte", |s, p, _| quobyte(s, p)),
    ("downwardAPI", "downwarAPI", "downwardAPI", |s, p, _| {
        downward_api(s, p)
    }),
    ("fc", "fc", "fc", |s, p, _| fc(s, p)),
    ("flexVolume", "flexVolume", "flexVolume", |s, p, _| {
        flex_volume(s, p)
    }),
    ("configMap", "configMap", "configMap", |s, p, _| {
        config_map(s, p)
    }),
    ("azureFile", "azureFile", "azureFile", |s, p, _| {
        azure_file(s, p, false)
    }),
    (
        "vsphereVolume",
        "vsphereVolume",
        "vsphereVolume",
        |s, p, _| required_strings(s, p, &["volumePath"]),
    ),
    (
        "photonPersistentDisk",
        "photonPersistentDisk",
        "photonPersistentDisk",
        |s, p, _| required_strings(s, p, &["pdID"]),
    ),
    (
        "portworxVolume",
        "portworxVolume",
        "portworxVolume",
        |s, p, _| required_strings(s, p, &["volumeID"]),
    ),
    ("azureDisk", "azureDisk", "azureDisk", |s, p, _| {
        azure_disk(s, p)
    }),
    ("storageos", "storageos", "storageos", |s, p, _| {
        storage_os(s, p, false)
    }),
    ("projected", "projected", "projected", projected),
    ("scaleIO", "scaleIO", "scaleIO", |s, p, _| scale_io(s, p)),
    ("csi", "csi", "csi", |s, p, _| csi(s, p)),
    ("ephemeral", "ephemeral", "ephemeral", |s, p, _| {
        ephemeral(s, p)
    }),
    ("image", "image", "image", image),
];

fn validate_source(
    volume: &Value,
    path: &Path,
    name: &str,
    pod_name: &str,
    options: &Options,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut count = 0;
    if let Some(empty_dir) = field(volume, "emptyDir") {
        count += 1;
        let at = path.child("emptyDir");
        if field(empty_dir, "sizeLimit")
            .and_then(quantity)
            .is_some_and(|limit| limit.sign() < 0)
        {
            errors.push(Error::forbidden(
                &at.child("sizeLimit"),
                "SizeLimit field must be a valid resource quantity",
            ));
        }
        errors.append(mode(empty_dir, "mode", &at, 0o1777, EMPTY_DIR_MODE));
    }
    for (key, excess, under, validator) in SOURCES {
        let Some(source) = field(volume, key) else {
            continue;
        };
        if count > 0 {
            errors.push(Error::forbidden(&path.child(excess), ONE_TYPE));
        } else {
            count += 1;
            errors.append(validator(source, &path.child(under), options));
            if key == "ephemeral" && !pod_name.is_empty() && !name.is_empty() {
                let claim = format!("{pod_name}-{name}");
                for message in name_is_dns_subdomain(&claim, false) {
                    errors.push(Error::invalid(
                        &path.child("name"),
                        name,
                        format!("PVC name {claim:?}: {message}"),
                    ));
                }
            }
        }
        if key == "iscsi"
            && field(source, "initiatorName").is_some()
            && name.len() + 1 + string(source, "targetPortal").len() > 64
        {
            errors.push(Error::invalid(&path.child("name"), name, ISCSI_TOO_LONG));
        }
    }
    if count == 0 {
        errors.push(Error::required(path, "must specify a volume type"));
    }
    errors
}

const ISCSI_TOO_LONG: &str = "Total length of <volume name>:<iscsi.targetPortal> must be under 64 \
                              characters if iscsi.initiatorName is specified.";

/// A `Required` error for each of the string fields that is empty.
fn required_strings(source: &Value, path: &Path, keys: &[&str]) -> ErrorList {
    keys.iter()
        .filter(|key| string(source, key).is_empty())
        .map(|key| Error::required(&path.child(key), ""))
        .collect()
}

fn mode(source: &Value, key: &str, path: &Path, max: i64, message: &str) -> ErrorList {
    match int(source, key) {
        Some(mode) if !(0..=max).contains(&mode) => {
            Error::invalid(&path.child(key), mode, message).into()
        }
        _ => ErrorList::new(),
    }
}

fn user(source: &Value, key: &str, path: &Path) -> ErrorList {
    match int(source, key) {
        Some(user) if !(0..=i64::from(i32::MAX)).contains(&user) => Error::invalid(
            &path.child(key),
            user,
            inclusive_range_error(0, i64::from(i32::MAX)),
        )
        .into(),
        _ => ErrorList::new(),
    }
}

fn path_no_backsteps(target: &str, path: &Path) -> ErrorList {
    if target.split('/').any(|part| part == "..") {
        return Error::invalid(path, target, "must not contain '..'").into();
    }
    ErrorList::new()
}

fn local_descending_path(target: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if target.starts_with('/') {
        errors.push(Error::invalid(path, target, "must be a relative path"));
    }
    errors.append(path_no_backsteps(target, path));
    errors
}

/// A relative path that stays below its root and does not look like a reserved name.
pub(crate) fn local_non_reserved_path(target: &str, path: &Path) -> ErrorList {
    let mut errors = local_descending_path(target, path);
    if target.starts_with("..") && !target.starts_with("../") {
        errors.push(Error::invalid(path, target, "must not start with '..'"));
    }
    errors
}

pub(crate) fn host_path(source: &Value, path: &Path) -> ErrorList {
    let target = string(source, "path");
    if target.is_empty() {
        return Error::required(&path.child("path"), "").into();
    }
    let mut errors = path_no_backsteps(target, &path.child("path"));
    if let Some(kind) = opt_string(source, "type")
        && !HOST_PATH_TYPES.contains(&kind)
    {
        errors.push(Error::not_supported(
            &path.child("type"),
            kind,
            &HOST_PATH_TYPES,
        ));
    }
    errors
}

fn git_repo(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["repository"]);
    errors.append(local_descending_path(
        string(source, "directory"),
        &path.child("directory"),
    ));
    errors
}

fn is_iqn(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    let target = |b: u8| !b",;*&$|".contains(&b) && !b.is_ascii_whitespace();
    let bytes = name.as_bytes();
    // `iqn.YYYY-MM.` anywhere, then an authority, a colon and a target up to the end.
    (0..bytes.len()).any(|start| {
        let Some(rest) = bytes.get(start..).and_then(|b| b.strip_prefix(b"iqn.")) else {
            return false;
        };
        let dated = rest.len() > 8
            && rest[..4].iter().all(u8::is_ascii_digit)
            && rest[4] == b'-'
            && rest[5..7].iter().all(u8::is_ascii_digit)
            && rest[7] == b'.';
        dated
            && (9..rest.len()).any(|colon| {
                rest[colon] == b':'
                    && rest[8..colon].iter().all(|b| alnum(*b))
                    && colon + 1 < rest.len()
                    && rest[colon + 1..].iter().all(|b| target(*b))
            })
    })
}

fn is_prefixed_id(name: &str, prefix: &str, length: usize) -> bool {
    name.strip_prefix(prefix).is_some_and(|rest| {
        let mut chars = rest.chars();
        chars.next().is_some_and(|c| c != '\n')
            && chars.as_str().len() == length
            && chars.all(|c| c.is_ascii_alphanumeric())
    })
}

/// The error for an iSCSI qualified name, if it has one. `prefix_message` is the text for
/// a name of an unknown kind.
fn iscsi_name_error(name: &str, prefix_message: &'static str) -> Option<&'static str> {
    let valid = if name.starts_with("iqn") {
        is_iqn(name)
    } else if name.starts_with("eui") {
        is_prefixed_id(name, "eui", 16)
    } else if name.starts_with("naa") {
        is_prefixed_id(name, "naa", 32)
    } else {
        return Some(prefix_message);
    };
    (!valid).then_some("must be valid format")
}

/// An iSCSI source of a pod volume, or of the PersistentVolume named `volume`.
pub(crate) fn iscsi(source: &Value, path: &Path, volume: Option<&str>) -> ErrorList {
    const PREFIX: &str = "must be valid format starting with iqn, eui, or naa";
    let prefix_message = if volume.is_some() {
        "must be valid format"
    } else {
        PREFIX
    };
    let portal = string(source, "targetPortal");
    let mut errors = required_strings(source, path, &["targetPortal"]);
    if let Some(volume) = volume
        && field(source, "initiatorName").is_some()
        && volume.len() + 1 + portal.len() > 64
    {
        errors.push(Error::invalid(
            &path.child("targetportal"),
            portal,
            ISCSI_TOO_LONG,
        ));
    }
    let iqn = string(source, "iqn");
    if iqn.is_empty() {
        errors.push(Error::required(&path.child("iqn"), ""));
    } else if let Some(message) = iscsi_name_error(iqn, prefix_message) {
        errors.push(Error::invalid(&path.child("iqn"), iqn, message));
    }
    let lun = int(source, "lun").unwrap_or(0);
    if !(0..=255).contains(&lun) {
        errors.push(Error::invalid(
            &path.child("lun"),
            lun,
            inclusive_range_error(0, 255),
        ));
    }
    let secret = field(source, "secretRef");
    if (is_true(source, "chapAuthDiscovery") || is_true(source, "chapAuthSession"))
        && secret.is_none()
    {
        errors.push(Error::required(&path.child("secretRef"), ""));
    }
    if let (Some(secret), Some(_)) = (secret, volume)
        && string(secret, "name").is_empty()
    {
        errors.push(Error::required(&path.child("secretRef").child("name"), ""));
    }
    if let Some(initiator) = opt_string(source, "initiatorName")
        && let Some(message) = iscsi_name_error(initiator, prefix_message)
    {
        errors.push(Error::invalid(
            &path.child("initiatorname"),
            initiator,
            message,
        ));
    }
    errors
}

pub(crate) fn fc(source: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let wwns = list(source, "targetWWNs");
    let wwids = list(source, "wwids");
    if wwns.is_empty() && wwids.is_empty() {
        errors.push(Error::required(
            &path.child("targetWWNs"),
            "must specify either targetWWNs or wwids, but not both",
        ));
    }
    if !wwns.is_empty() && !wwids.is_empty() {
        errors.push(Error::invalid(
            &path.child("targetWWNs"),
            BadValue::Json(Value::Array(wwns.to_vec())),
            "targetWWNs and wwids can not be specified simultaneously",
        ));
    }
    if !wwns.is_empty() {
        match int(source, "lun") {
            None => errors.push(Error::required(
                &path.child("lun"),
                "lun is required if targetWWNs is specified",
            )),
            Some(lun) if !(0..=255).contains(&lun) => errors.push(Error::invalid(
                &path.child("lun"),
                lun,
                inclusive_range_error(0, 255),
            )),
            Some(_) => {}
        }
    }
    errors
}

fn partition(source: &Value, path: &Path) -> ErrorList {
    let partition = int(source, "partition").unwrap_or(0);
    if (0..=255).contains(&partition) {
        return ErrorList::new();
    }
    Error::invalid(
        &path.child("partition"),
        partition,
        inclusive_range_error(1, 255),
    )
    .into()
}

pub(crate) fn gce_persistent_disk(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["pdName"]);
    errors.append(partition(source, path));
    errors
}

pub(crate) fn aws_elastic_block_store(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["volumeID"]);
    errors.append(partition(source, path));
    errors
}

fn key_to_path(item: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(item, path, &["key", "path"]);
    errors.append(local_non_reserved_path(
        string(item, "path"),
        &path.child("path"),
    ));
    errors.append(mode(item, "mode", path, 0o777, FILE_MODE));
    errors.append(user(item, "user", path));
    errors
}

/// A secret or config map volume: `name_key` is the field that names the object.
fn keyed_object(source: &Value, path: &Path, name_key: &str) -> ErrorList {
    let mut errors = required_strings(source, path, &[name_key]);
    errors.append(mode(source, "defaultMode", path, 0o777, FILE_MODE));
    errors.append(user(source, "defaultUser", path));
    for (i, item) in list(source, "items").iter().enumerate() {
        errors.append(key_to_path(item, &path.child("items").index(i)));
    }
    errors
}

fn secret(source: &Value, path: &Path) -> ErrorList {
    keyed_object(source, path, "secretName")
}

fn config_map(source: &Value, path: &Path) -> ErrorList {
    keyed_object(source, path, "name")
}

pub(crate) fn nfs(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["server", "path"]);
    let target = string(source, "path");
    if !target.starts_with('/') {
        errors.push(Error::invalid(
            &path.child("path"),
            target,
            "must be an absolute path",
        ));
    }
    errors
}

/// Whether `pair` is a host and a port the way Go splits them.
fn is_host_port(pair: &str) -> bool {
    let Some((host, port)) = pair.rsplit_once(':') else {
        return false;
    };
    let host_ok = match host.strip_prefix('[') {
        Some(rest) => rest
            .strip_suffix(']')
            .is_some_and(|h| !h.contains(['[', ']'])),
        None => !host.contains([':', '[', ']']),
    };
    host_ok && !port.contains(['[', ']'])
}

pub(crate) fn quobyte(source: &Value, path: &Path) -> ErrorList {
    const PAIRS: &str = "must be a host:port pair or multiple pairs separated by commas";
    let mut errors = ErrorList::new();
    let registry = string(source, "registry");
    if registry.is_empty() {
        errors.push(Error::required(&path.child("registry"), PAIRS));
    } else if string(source, "tenant").len() >= 65 {
        errors.push(Error::required(
            &path.child("tenant"),
            "must be a UUID and may not exceed a length of 64 characters",
        ));
    } else {
        for _ in registry.split(',').filter(|pair| !is_host_port(pair)) {
            errors.push(Error::invalid(&path.child("registry"), registry, PAIRS));
        }
    }
    errors.append(required_strings(source, path, &["volume"]));
    errors
}

/// A Glusterfs source; that of a PersistentVolume may name the namespace of its endpoints.
pub(crate) fn glusterfs(source: &Value, path: &Path, persistent: bool) -> ErrorList {
    let mut errors = required_strings(source, path, &["endpoints", "path"]);
    if let (true, Some(namespace)) = (persistent, opt_string(source, "endpointsNamespace")) {
        let at = path.child("endpointsNamespace");
        if namespace.is_empty() {
            errors.push(Error::invalid(
                &at,
                namespace,
                "if the endpointnamespace is set, it must be a valid namespace name",
            ));
        } else {
            errors.append(dns1123_label(namespace, &at));
        }
    }
    errors
}

pub(crate) fn flocker(source: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let (name, uuid) = (string(source, "datasetName"), string(source, "datasetUUID"));
    if name.is_empty() && uuid.is_empty() {
        errors.push(Error::required(
            path,
            "one of datasetName and datasetUUID is required",
        ));
    }
    if !name.is_empty() && !uuid.is_empty() {
        errors.push(Error::invalid(
            path,
            "resource",
            "datasetName and datasetUUID can not be specified simultaneously",
        ));
    }
    if name.contains('/') {
        errors.push(Error::invalid(
            &path.child("datasetName"),
            name,
            "must not contain '/'",
        ));
    }
    errors
}

fn downward_api_file(file: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(file, path, &["path"]);
    errors.append(local_non_reserved_path(
        string(file, "path"),
        &path.child("path"),
    ));
    let resource_ref = field(file, "resourceFieldRef");
    if let Some(field_ref) = field(file, "fieldRef") {
        errors.append(containers::validate_object_field_selector(
            field_ref,
            &VOLUME_FIELD_PATHS,
            &path.child("fieldRef"),
        ));
        if resource_ref.is_some() {
            errors.push(Error::invalid(
                path,
                "resource",
                "fieldRef and resourceFieldRef can not be specified simultaneously",
            ));
        }
    } else if let Some(resource_ref) = resource_ref {
        errors.append(containers::validate_container_resource_field_selector(
            resource_ref,
            &containers::CONTAINER_RESOURCE_FIELDS,
            &containers::HUGE_PAGES_FIELD_PREFIXES,
            &path.child("resourceFieldRef"),
            true,
        ));
    } else {
        errors.push(Error::required(
            path,
            "one of fieldRef and resourceFieldRef is required",
        ));
    }
    errors.append(mode(file, "mode", path, 0o777, FILE_MODE));
    errors.append(user(file, "user", path));
    errors
}

fn downward_api(source: &Value, path: &Path) -> ErrorList {
    let mut errors = mode(source, "defaultMode", path, 0o777, FILE_MODE);
    errors.append(user(source, "defaultUser", path));
    for file in list(source, "items") {
        errors.append(downward_api_file(file, path));
    }
    errors
}

fn user_annotations(annotations: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut size = 0;
    for (key, value) in annotations.as_object().into_iter().flatten() {
        let lower = key.to_lowercase();
        size += key.len() + value.as_str().map_or(0, str::len);
        let messages = is_qualified_name(&lower);
        if !messages.is_empty() {
            for message in messages {
                errors.push(Error::invalid(path, lower.as_str(), message));
            }
        } else if lower.split('/').count() != 2 {
            errors.push(Error::invalid(
                path,
                lower.as_str(),
                "must be a domain-prefixed key (such as \"acme.io/foo\")",
            ));
        }
    }
    if size > TOTAL_ANNOTATION_SIZE_LIMIT {
        errors.push(Error::too_long(path, TOTAL_ANNOTATION_SIZE_LIMIT));
    }
    errors
}

const DUPLICATE_PATHS: &str = "conflicting duplicate paths";

fn cluster_trust_bundle(
    bundle: &Value,
    volume_path: &Path,
    path: &Path,
    paths: &mut BTreeSet<String>,
) -> ErrorList {
    let mut errors = ErrorList::new();
    match (opt_string(bundle, "name"), opt_string(bundle, "signerName")) {
        (Some(_), Some(_)) => errors.push(Error::invalid(
            path,
            BadValue::Json(bundle.clone()),
            "only one of name and signerName may be used",
        )),
        (Some(name), None) => {
            if name.is_empty() {
                errors.push(Error::required(
                    &path.child("name"),
                    "must be a valid object name",
                ));
            }
            let signer = signername::signer_of_trust_bundle_name(name).unwrap_or_default();
            for message in signername::trust_bundle_name_errors(&signer, name, false) {
                errors.push(Error::invalid(
                    &path.child("name"),
                    name,
                    format!("not a valid clustertrustbundlename: {message}"),
                ));
            }
            if let Some(selector) = field(bundle, "labelSelector") {
                errors.push(Error::invalid(
                    &path.child("labelSelector"),
                    BadValue::Json(selector.clone()),
                    "labelSelector must be unset if name is specified",
                ));
            }
        }
        (None, Some(signer)) => {
            if signer.is_empty() {
                errors.push(Error::required(
                    &path.child("signerName"),
                    "must be a valid signer name",
                ));
            }
            errors.append(signername::validate(&path.child("signerName"), signer));
            errors.append(label_selector(
                field(bundle, "labelSelector"),
                &path.child("labelSelector"),
                false,
            ));
        }
        (None, None) => errors.push(Error::required(
            path,
            "either name or signerName must be specified",
        )),
    }
    let target = string(bundle, "path");
    errors.append(required_strings(bundle, path, &["path"]));
    errors.append(user(bundle, "user", path));
    errors.append(local_non_reserved_path(target, &path.child("path")));
    if !paths.insert(target.to_owned()) {
        errors.push(Error::invalid(volume_path, target, DUPLICATE_PATHS));
    }
    errors
}

fn pod_certificate(
    certificate: &Value,
    volume_path: &Path,
    path: &Path,
    paths: &mut BTreeSet<String>,
    options: &Options,
) -> ErrorList {
    let signer = string(certificate, "signerName");
    let mut errors = signername::validate(&path.child("signerName"), signer);
    if let Some(annotations) = field(certificate, "userAnnotations") {
        errors.append(user_annotations(
            annotations,
            &path.child("userAnnotations"),
        ));
    }
    errors.append(user(certificate, "user", path));
    let key_type = string(certificate, "keyType");
    let mldsa = MLDSA_KEY_TYPES.contains(&key_type);
    if mldsa && !options.allow_mldsa_pod_certificate_key_types {
        errors.push(Error::not_supported(
            &path.child("keyType"),
            key_type,
            &KEY_TYPES,
        ));
    } else if !mldsa && !KEY_TYPES.contains(&key_type) {
        let mut supported = KEY_TYPES.to_vec();
        if options.allow_mldsa_pod_certificate_key_types {
            supported.extend(MLDSA_KEY_TYPES);
        }
        errors.push(Error::not_supported(
            &path.child("keyType"),
            key_type,
            &supported,
        ));
    }
    if let Some(seconds) = int(certificate, "maxExpirationSeconds") {
        let at = path.child("maxExpirationSeconds");
        if seconds < 3600 {
            errors.push(Error::invalid(
                &at,
                seconds,
                "if provided, maxExpirationSeconds must be >= 3600",
            ));
        }
        let max = if signername::is_kubernetes_signer(signer) {
            KUBERNETES_MAX_EXPIRATION_SECONDS
        } else {
            MAX_EXPIRATION_SECONDS
        };
        if seconds > max {
            errors.push(Error::invalid(
                &at,
                seconds,
                format!("if provided, maxExpirationSeconds must be <= {max}"),
            ));
        }
    }
    let mut count = 0;
    for key in ["credentialBundlePath", "keyPath", "certificateChainPath"] {
        let target = string(certificate, key);
        if target.is_empty() {
            continue;
        }
        count += 1;
        errors.append(local_non_reserved_path(target, &path.child(key)));
        if !paths.insert(target.to_owned()) {
            errors.push(Error::invalid(volume_path, target, DUPLICATE_PATHS));
        }
    }
    if count == 0 {
        errors.push(Error::required(
            path,
            "specify at least one of credentialBundlePath, keyPath, and certificateChainPath",
        ));
    }
    errors
}

fn projected(source: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = mode(source, "defaultMode", path, 0o777, FILE_MODE);
    errors.append(user(source, "defaultUser", path));
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for (i, projection) in list(source, "sources").iter().enumerate() {
        let at = path.child("sources").index(i);
        let mut count = 0;
        for key in ["secret", "configMap"] {
            let Some(object) = field(projection, key) else {
                continue;
            };
            count += 1;
            let under = at.child(key);
            errors.append(required_strings(object, &under, &["name"]));
            for (j, item) in list(object, "items").iter().enumerate() {
                errors.append(key_to_path(item, &under.child("items").index(j)));
                let target = string(item, "path");
                if !target.is_empty() && !paths.insert(target.to_owned()) {
                    errors.push(Error::invalid(
                        path,
                        string(object, "name"),
                        DUPLICATE_PATHS,
                    ));
                }
            }
        }
        if let Some(downward) = field(projection, "downwardAPI") {
            count += 1;
            for file in list(downward, "items") {
                errors.append(downward_api_file(file, &at.child("downwardAPI")));
                let target = string(file, "path");
                if !target.is_empty() && !paths.insert(target.to_owned()) {
                    errors.push(Error::invalid(path, target, DUPLICATE_PATHS));
                }
            }
        }
        if let Some(token) = field(projection, "serviceAccountToken") {
            count += 1;
            let under = at.child("serviceAccountToken");
            match int(token, "expirationSeconds") {
                None => errors.push(Error::required(&under.child("expirationSeconds"), "")),
                Some(seconds) => {
                    if seconds < 600 {
                        errors.push(Error::invalid(
                            &under.child("expirationSeconds"),
                            seconds,
                            "may not specify a duration less than 10 minutes",
                        ));
                    }
                    if seconds > 1 << 32 {
                        errors.push(Error::invalid(
                            &under.child("expirationSeconds"),
                            seconds,
                            "may not specify a duration larger than 2^32 seconds",
                        ));
                    }
                }
            }
            let target = string(token, "path");
            if target.is_empty() {
                errors.push(Error::required(&path.child("path"), ""));
            } else if !options.allow_non_local_projected_token_path {
                errors.append(local_non_reserved_path(target, &path.child("path")));
            }
            errors.append(user(token, "user", &under));
        }
        if let Some(bundle) = field(projection, "clusterTrustBundle") {
            count += 1;
            errors.append(cluster_trust_bundle(
                bundle,
                path,
                &at.child("clusterTrustBundle"),
                &mut paths,
            ));
        }
        if let Some(certificate) = field(projection, "podCertificate") {
            count += 1;
            errors.append(pod_certificate(
                certificate,
                path,
                &at.child("podCertificate"),
                &mut paths,
                options,
            ));
        }
        if count > 1 {
            errors.push(Error::forbidden(
                &at,
                "may not specify more than 1 volume type per source",
            ));
        }
    }
    errors
}

pub(crate) fn rbd(source: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if list(source, "monitors").is_empty() {
        errors.push(Error::required(&path.child("monitors"), ""));
    }
    errors.append(required_strings(source, path, &["image"]));
    errors
}

/// A reference to a secret; that of a PersistentVolume also names the namespace.
fn secret_reference(source: &Value, path: &Path, persistent: bool) -> ErrorList {
    let Some(secret) = field(source, "secretRef") else {
        return ErrorList::new();
    };
    let keys: &[&str] = if persistent {
        &["name", "namespace"]
    } else {
        &["name"]
    };
    required_strings(secret, &path.child("secretRef"), keys)
}

pub(crate) fn cinder(source: &Value, path: &Path, persistent: bool) -> ErrorList {
    let mut errors = required_strings(source, path, &["volumeID"]);
    errors.append(secret_reference(source, path, persistent));
    errors
}

pub(crate) fn cephfs(source: &Value, path: &Path) -> ErrorList {
    if list(source, "monitors").is_empty() {
        return Error::required(&path.child("monitors"), "").into();
    }
    ErrorList::new()
}

pub(crate) fn flex_volume(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["driver"]);
    for key in map(source, "options").keys() {
        let namespace = key.split_once('/').map_or(key.as_str(), |(ns, _)| ns);
        let normalized = format!(".{}", namespace.to_lowercase());
        if normalized.ends_with(".kubernetes.io") || normalized.ends_with(".k8s.io") {
            errors.push(Error::invalid(
                &path.child("options").key(key),
                key.as_str(),
                "kubernetes.io and k8s.io namespaces are reserved",
            ));
        }
    }
    errors
}

pub(crate) fn azure_file(source: &Value, path: &Path, persistent: bool) -> ErrorList {
    let mut errors = required_strings(source, path, &["secretName", "shareName"]);
    if persistent && opt_string(source, "secretNamespace") == Some("") {
        errors.push(Error::required(&path.child("secretNamespace"), ""));
    }
    errors
}

pub(crate) fn azure_disk(source: &Value, path: &Path) -> ErrorList {
    let mut errors = required_strings(source, path, &["diskName", "diskURI"]);
    let uri = string(source, "diskURI");
    if let Some(caching) = opt_string(source, "cachingMode")
        && !["None", "ReadOnly", "ReadWrite"].contains(&caching)
    {
        errors.push(Error::not_supported(
            &path.child("cachingMode"),
            caching,
            &["None", "ReadOnly", "ReadWrite"],
        ));
    }
    let Some(kind) = opt_string(source, "kind") else {
        return errors;
    };
    if !["Dedicated", "Managed", "Shared"].contains(&kind) {
        errors.push(Error::not_supported(
            &path.child("kind"),
            kind,
            &["Dedicated", "Managed", "Shared"],
        ));
    }
    if kind == "Managed" && !uri.starts_with("/subscriptions/") {
        errors.push(Error::not_supported(
            &path.child("diskURI"),
            uri,
            &[
                "/subscriptions/{sub-id}/resourcegroups/{group-name}/providers/microsoft.compute/\
               disks/{disk-id}",
            ],
        ));
    }
    if kind != "Managed" && !uri.starts_with("https://") {
        errors.push(Error::not_supported(
            &path.child("diskURI"),
            uri,
            &["https://{account-name}.blob.core.windows.net/{container-name}/{disk-name}.vhd"],
        ));
    }
    errors
}

pub(crate) fn scale_io(source: &Value, path: &Path) -> ErrorList {
    required_strings(source, path, &["gateway", "system", "volumeName"])
}

pub(crate) fn storage_os(source: &Value, path: &Path, persistent: bool) -> ErrorList {
    let mut errors = ErrorList::new();
    let name = string(source, "volumeName");
    if name.is_empty() {
        errors.push(Error::required(&path.child("volumeName"), ""));
    } else {
        errors.append(dns1123_label(name, &path.child("volumeName")));
    }
    let namespace = string(source, "volumeNamespace");
    if !namespace.is_empty() {
        errors.append(dns1123_label(namespace, &path.child("volumeNamespace")));
    }
    errors.append(secret_reference(source, path, persistent));
    errors
}

/// The name of a CSI driver: a DNS subdomain of up to 63 characters, in any case.
pub(crate) fn csi_driver_name(name: &str, path: &Path) -> ErrorList {
    if name.is_empty() {
        return Error::required(path, "").into();
    }
    let mut errors = ErrorList::new();
    if name.len() > 63 {
        errors.push(Error::too_long(path, 63));
    }
    for error in &dns1123_subdomain(&name.to_lowercase(), path) {
        errors.push(Error::invalid(path, name, error.detail.clone()));
    }
    errors
}

fn csi(source: &Value, path: &Path) -> ErrorList {
    let mut errors = csi_driver_name(string(source, "driver"), &path.child("driver"));
    if let Some(secret) = field(source, "nodePublishSecretRef") {
        let name = string(secret, "name");
        if name.is_empty() {
            errors.push(Error::required(
                &path.child("nodePublishSecretRef").child("name"),
                "",
            ));
        } else {
            for message in name_is_dns_subdomain(name, false) {
                errors.push(Error::invalid(&path.child("name"), name, message));
            }
        }
    }
    errors
}

fn ephemeral(source: &Value, path: &Path) -> ErrorList {
    let at = path.child("volumeClaimTemplate");
    match field(source, "volumeClaimTemplate") {
        None => Error::required(&at, "").into(),
        Some(template) => persistentvolumeclaim::validate_claim_template(
            template,
            &at,
            persistentvolumeclaim::template_options(None),
        ),
    }
}

fn image(source: &Value, path: &Path, options: &Options) -> ErrorList {
    let mut errors = ErrorList::new();
    if !options.allow_empty_image_volume_reference && string(source, "reference").is_empty() {
        errors.push(Error::required(&path.child("reference"), ""));
    }
    match string(source, "pullPolicy") {
        "" => errors.push(Error::required(&path.child("pullPolicy"), "")),
        policy if !PULL_POLICIES.contains(&policy) => errors.push(Error::not_supported(
            &path.child("pullPolicy"),
            policy,
            &PULL_POLICIES,
        )),
        _ => {}
    }
    errors
}

fn projected_sources(spec: &Value) -> impl Iterator<Item = &Value> {
    list(spec, "volumes")
        .iter()
        .filter_map(|volume| field(volume, "projected"))
        .flat_map(|projected| list(projected, "sources"))
}

/// Whether a service account token of the pod spec is projected to a path that today's
/// validation rejects.
pub(crate) fn has_non_local_projected_token_path(spec: &Value) -> bool {
    projected_sources(spec)
        .filter_map(|source| field(source, "serviceAccountToken"))
        .any(|token| !local_non_reserved_path(string(token, "path"), &Path::default()).is_empty())
}

/// Whether one of the volumes projects a pod certificate with an ML-DSA key.
pub(crate) fn has_mldsa_pod_certificate_projection(volumes: &[Value]) -> bool {
    volumes
        .iter()
        .filter_map(|volume| field(volume, "projected"))
        .flat_map(|projected| list(projected, "sources"))
        .filter_map(|source| field(source, "podCertificate"))
        .any(|certificate| MLDSA_KEY_TYPES.contains(&string(certificate, "keyType")))
}

/// Whether an image volume of the pod spec names no image.
pub(crate) fn has_empty_image_volume_reference(spec: &Value) -> bool {
    list(spec, "volumes")
        .iter()
        .filter_map(|volume| field(volume, "image"))
        .any(|image| string(image, "reference").is_empty())
}

/// The tag of an image reference: `latest` when it names neither tag nor digest, empty
/// when it names only a digest.
fn image_tag(reference: &str) -> &str {
    let (name, digest) = match reference.split_once('@') {
        Some((name, _)) => (name, true),
        None => (reference, false),
    };
    let last = name.rsplit('/').next().unwrap_or_default();
    match last.split_once(':') {
        Some((_, tag)) => tag,
        None if digest || reference.is_empty() => "",
        None => "latest",
    }
}

fn default_field_refs(source: &mut Value) {
    for item in list_mut(source, "items") {
        if let Some(field_ref) = existing_mut(item, "fieldRef") {
            default_to(field_ref, "apiVersion", "v1");
        }
    }
}

/// The defaults of the sources a pod volume and a PersistentVolume have in common.
pub(crate) fn set_shared_source_defaults(holder: &mut Value) {
    if let Some(host_path) = existing_mut(holder, "hostPath")
        && opt_string(host_path, "type").is_none()
    {
        default_to(host_path, "type", "");
    }
    if let Some(iscsi) = existing_mut(holder, "iscsi") {
        default_to(iscsi, "iscsiInterface", "default");
    }
    if let Some(rbd) = existing_mut(holder, "rbd") {
        default_to(rbd, "pool", "rbd");
        default_to(rbd, "user", "admin");
        default_to(rbd, "keyring", "/etc/ceph/keyring");
    }
    if let Some(disk) = existing_mut(holder, "azureDisk") {
        for (key, value) in [
            ("cachingMode", Value::from("ReadWrite")),
            ("fsType", Value::from("ext4")),
            ("readOnly", Value::from(false)),
            ("kind", Value::from("Shared")),
        ] {
            if field(disk, key).is_none() {
                default_to(disk, key, value);
            }
        }
    }
    if let Some(scale_io) = existing_mut(holder, "scaleIO") {
        default_to(scale_io, "storageMode", "ThinProvisioned");
        default_to(scale_io, "fsType", "xfs");
    }
}

/// Fills in the defaults of one `Volume`.
pub(crate) fn set_defaults(volume: &mut Value) {
    let Some(fields) = volume.as_object_mut() else {
        return;
    };
    if fields
        .iter()
        .all(|(key, value)| key == "name" || value.is_null())
    {
        fields.insert("emptyDir".to_owned(), Value::Object(Map::new()));
    }
    if let Some(image) = existing_mut(volume, "image")
        && string(image, "pullPolicy").is_empty()
    {
        let policy = if image_tag(string(image, "reference")) == "latest" {
            "Always"
        } else {
            "IfNotPresent"
        };
        default_to(image, "pullPolicy", policy);
    }
    set_shared_source_defaults(volume);
    for key in ["secret", "configMap", "downwardAPI", "projected"] {
        if let Some(source) = existing_mut(volume, key) {
            default_to(source, "defaultMode", DEFAULT_FILE_MODE);
        }
    }
    if let Some(downward) = existing_mut(volume, "downwardAPI") {
        default_field_refs(downward);
    }
    if let Some(projected) = existing_mut(volume, "projected") {
        for source in list_mut(projected, "sources") {
            if let Some(downward) = existing_mut(source, "downwardAPI") {
                default_field_refs(downward);
            }
            if let Some(token) = existing_mut(source, "serviceAccountToken") {
                default_to(token, "expirationSeconds", 3600);
            }
        }
    }
    if let Some(template) =
        existing_mut(volume, "ephemeral").and_then(|e| existing_mut(e, "volumeClaimTemplate"))
        && let Some(spec) = child_mut(template, "spec")
    {
        persistentvolumeclaim::set_spec_defaults(spec);
    }
}
