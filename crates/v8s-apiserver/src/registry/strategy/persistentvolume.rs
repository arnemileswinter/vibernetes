//! PersistentVolumes.

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, child_mut, default_to, existing_mut, field, list, list_mut, map, remove, set, string,
};
use super::apimachinery::{NOT_POSITIVE, dns1123_label, dns1123_subdomain, immutable};
use super::features::MUTABLE_PV_NODE_AFFINITY;
use super::persistentvolumeclaim::{
    NOT_A_QUANTITY, access_modes_cell, class_cell, optional_cell, phase_cell, round_resource_list,
    validate_access_modes, validate_class_name, validate_volume_mode,
};
use super::podspec::{self, volumes};
use super::resources::{STORAGE, quantity};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct PersistentVolume;

const MOUNT_OPTION_ANNOTATION: &str = "volume.beta.kubernetes.io/mount-options";
const RECLAIM_POLICIES: [&str; 3] = ["Delete", "Recycle", "Retain"];
const ONE_TYPE: &str = "may not specify more than 1 volume type";
/// The sources whose plugins honour the mount option annotation.
const MOUNT_OPTION_SOURCES: [&str; 13] = [
    "gcePersistentDisk",
    "awsElasticBlockStore",
    "glusterfs",
    "nfs",
    "quobyte",
    "iscsi",
    "cinder",
    "rbd",
    "cephfs",
    "azureFile",
    "vsphereVolume",
    "azureDisk",
    "photonPersistentDisk",
];
/// Node label keys that may be replaced by their successor in the node affinity.
const BETA_TO_GA_LABELS: [(&str, &str); 5] = [
    (
        "failure-domain.beta.kubernetes.io/zone",
        "topology.kubernetes.io/zone",
    ),
    (
        "failure-domain.beta.kubernetes.io/region",
        "topology.kubernetes.io/region",
    ),
    ("beta.kubernetes.io/os", "kubernetes.io/os"),
    ("beta.kubernetes.io/arch", "kubernetes.io/arch"),
    (
        "beta.kubernetes.io/instance-type",
        "node.kubernetes.io/instance-type",
    ),
];

type SourceValidator = fn(&Value, &Path, &str) -> ErrorList;

/// The sources in the order they are checked: the JSON field, the path segment an excess
/// source is reported at, the one its own errors are reported under, and its validation,
/// which also gets the name of the volume.
const SOURCES: [(&str, &str, &str, SourceValidator); 22] = [
    ("hostPath", "hostPath", "hostPath", |s, p, _| {
        volumes::host_path(s, p)
    }),
    (
        "gcePersistentDisk",
        "gcePersistentDisk",
        "persistentDisk",
        |s, p, _| volumes::gce_persistent_disk(s, p),
    ),
    (
        "awsElasticBlockStore",
        "awsElasticBlockStore",
        "awsElasticBlockStore",
        |s, p, _| volumes::aws_elastic_block_store(s, p),
    ),
    ("glusterfs", "glusterfs", "glusterfs", |s, p, _| {
        volumes::glusterfs(s, p, true)
    }),
    ("flocker", "flocker", "flocker", |s, p, _| {
        volumes::flocker(s, p)
    }),
    ("nfs", "nfs", "nfs", |s, p, _| volumes::nfs(s, p)),
    ("rbd", "rbd", "rbd", |s, p, _| volumes::rbd(s, p)),
    ("quobyte", "quobyte", "quobyte", |s, p, _| {
        volumes::quobyte(s, p)
    }),
    ("cephfs", "cephFS", "cephfs", |s, p, _| {
        volumes::cephfs(s, p)
    }),
    ("iscsi", "iscsi", "iscsi", |s, p, name| {
        volumes::iscsi(s, p, Some(name))
    }),
    ("cinder", "cinder", "cinder", |s, p, _| {
        volumes::cinder(s, p, true)
    }),
    ("fc", "fc", "fc", |s, p, _| volumes::fc(s, p)),
    ("flexVolume", "flexVolume", "flexVolume", |s, p, _| {
        volumes::flex_volume(s, p)
    }),
    ("azureFile", "azureFile", "azureFile", |s, p, _| {
        volumes::azure_file(s, p, true)
    }),
    (
        "vsphereVolume",
        "vsphereVolume",
        "vsphereVolume",
        |s, p, _| required(s, p, "volumePath"),
    ),
    (
        "photonPersistentDisk",
        "photonPersistentDisk",
        "photonPersistentDisk",
        |s, p, _| required(s, p, "pdID"),
    ),
    (
        "portworxVolume",
        "portworxVolume",
        "portworxVolume",
        |s, p, _| required(s, p, "volumeID"),
    ),
    ("azureDisk", "azureDisk", "azureDisk", |s, p, _| {
        volumes::azure_disk(s, p)
    }),
    ("scaleIO", "scaleIO", "scaleIO", |s, p, _| {
        volumes::scale_io(s, p)
    }),
    ("local", "local", "local", |s, p, _| local(s, p)),
    ("storageos", "storageos", "storageos", |s, p, _| {
        volumes::storage_os(s, p, true)
    }),
    ("csi", "csi", "csi", |s, p, _| csi(s, p)),
];

fn required(source: &Value, path: &Path, key: &str) -> ErrorList {
    if string(source, key).is_empty() {
        return Error::required(&path.child(key), "").into();
    }
    ErrorList::new()
}

fn local(source: &Value, path: &Path) -> ErrorList {
    let target = string(source, "path");
    let mut errors = required(source, path, "path");
    if target.split('/').any(|part| part == "..") {
        errors.push(Error::invalid(
            &path.child("path"),
            target,
            "must not contain '..'",
        ));
    }
    errors
}

fn csi(source: &Value, path: &Path) -> ErrorList {
    let mut errors = volumes::csi_driver_name(string(source, "driver"), &path.child("driver"));
    errors.append(required(source, path, "volumeHandle"));
    for key in [
        "controllerPublishSecretRef",
        "controllerExpandSecretRef",
        "nodePublishSecretRef",
        "nodeExpandSecretRef",
    ] {
        let Some(secret) = field(source, key) else {
            continue;
        };
        let at = path.child(key);
        let (name, namespace) = (string(secret, "name"), string(secret, "namespace"));
        if name.is_empty() {
            errors.push(Error::required(&at.child("name"), ""));
        } else {
            errors.append(dns1123_subdomain(name, &at.child("name")));
        }
        if namespace.is_empty() {
            errors.push(Error::required(&at.child("namespace"), ""));
        } else {
            errors.append(dns1123_label(namespace, &at.child("namespace")));
        }
    }
    errors
}

/// Whether an absolute path names the root once `.` and `..` are resolved.
fn is_root(path: &str) -> bool {
    let mut depth = 0_usize;
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => depth = depth.saturating_sub(1),
            _ => depth += 1,
        }
    }
    path.starts_with('/') && depth == 0
}

fn validate_spec(
    spec: &Value,
    name: &str,
    allow_invalid_label_values: bool,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    if list(spec, "accessModes").is_empty() {
        errors.push(Error::required(&path.child("accessModes"), ""));
    }
    errors.append(validate_access_modes(spec, path));
    let capacity = map(spec, "capacity");
    let capacity_path = path.child("capacity");
    if capacity.is_empty() {
        errors.push(Error::required(&capacity_path, ""));
    }
    if !capacity.contains_key(STORAGE) || capacity.len() > 1 {
        errors.push(Error::not_supported(
            &capacity_path,
            BadValue::Json(Value::Object(capacity.clone())),
            &[STORAGE],
        ));
    }
    for (resource, value) in capacity {
        let Some(amount) = quantity(value) else {
            continue;
        };
        let at = capacity_path.key(resource);
        if amount.sign() < 0 {
            errors.push(Error::invalid(&at, amount.to_string(), NOT_A_QUANTITY));
        }
        if amount.sign() <= 0 {
            errors.push(Error::invalid(&at, amount.to_string(), NOT_POSITIVE));
        }
    }
    let policy = string(spec, "persistentVolumeReclaimPolicy");
    if !policy.is_empty() && !RECLAIM_POLICIES.contains(&policy) {
        errors.push(Error::not_supported(
            &path.child("persistentVolumeReclaimPolicy"),
            policy,
            &RECLAIM_POLICIES,
        ));
    }
    let affinity = field(spec, "nodeAffinity");
    if let Some(affinity) = affinity {
        let at = path.child("nodeAffinity").child("required");
        match field(affinity, "required") {
            Some(selector) => errors.append(podspec::validate_node_selector(
                selector,
                allow_invalid_label_values,
                &at,
            )),
            None => errors.push(Error::required(
                &at,
                "must specify required node constraints",
            )),
        }
    }
    let mut count = 0;
    for (key, excess, under, validator) in SOURCES {
        let Some(source) = field(spec, key) else {
            continue;
        };
        // A flex volume is checked even next to another source.
        if count > 0 && key != "flexVolume" {
            errors.push(Error::forbidden(&path.child(excess), ONE_TYPE));
            continue;
        }
        count += 1;
        errors.append(validator(source, &path.child(under), name));
        if key == "local" && affinity.is_none() {
            errors.push(Error::required(
                &path.child("nodeAffinity"),
                "Local volume requires node affinity",
            ));
        }
    }
    if count == 0 {
        errors.push(Error::required(path, "must specify a volume type"));
    }
    if policy == "Recycle"
        && field(spec, "hostPath").is_some_and(|host| is_root(string(host, "path")))
    {
        errors.push(Error::forbidden(
            &path.child("persistentVolumeReclaimPolicy"),
            "may not be 'recycle' for a hostPath mount of '/'",
        ));
    }
    let class = string(spec, "storageClassName");
    if !class.is_empty() {
        errors.append(validate_class_name(class, &path.child("storageClassName")));
    }
    errors.append(validate_volume_mode(spec, path));
    if let Some(attributes_class) = field(spec, "volumeAttributesClassName") {
        let at = path.child("volumeAttributesClassName");
        match attributes_class.as_str().unwrap_or_default() {
            "" => errors.push(Error::required(&at, "an empty string is disallowed")),
            class => errors.append(validate_class_name(class, &at)),
        }
        if field(spec, "csi").is_none() {
            errors.push(Error::required(
                &path.child("csi"),
                "has to be specified when using volumeAttributesClassName",
            ));
        }
    }
    errors
}

fn validate_volume(volume: &Value, old: Option<&Value>) -> ErrorList {
    let empty = Value::Null;
    let allow_invalid_label_values = old
        .and_then(|old| at(old, "spec/nodeAffinity/required"))
        .is_some_and(podspec::node_selector_has_invalid_label_value);
    let spec = field(volume, "spec").unwrap_or(&empty);
    let mut errors = validate_spec(
        spec,
        volume
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        allow_invalid_label_values,
        &Path::new("spec"),
    );
    let annotated = volume
        .pointer("/metadata/annotations")
        .is_some_and(|annotations| annotations.get(MOUNT_OPTION_ANNOTATION).is_some());
    if annotated
        && !MOUNT_OPTION_SOURCES
            .iter()
            .any(|key| field(spec, key).is_some())
    {
        errors.push(Error::forbidden(
            &Path::new("metadata")
                .child("annotations")
                .child(MOUNT_OPTION_ANNOTATION),
            "may not specify mount options for this volume type",
        ));
    }
    errors
}

/// The old node affinity with each label key replaced by its successor where the new
/// affinity uses that successor in the same place.
fn with_graduated_keys(old: &Value, new: &Value) -> Value {
    let mut masked = old.clone();
    let terms = |affinity: &Value| -> Vec<Value> {
        at(affinity, "required/nodeSelectorTerms")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let new_terms = terms(new);
    let Some(required) = existing_mut(&mut masked, "required") else {
        return masked;
    };
    for (term, new_term) in list_mut(required, "nodeSelectorTerms")
        .iter_mut()
        .zip(&new_terms)
    {
        for group in ["matchExpressions", "matchFields"] {
            for (requirement, new_requirement) in
                list_mut(term, group).iter_mut().zip(list(new_term, group))
            {
                let new_key = string(new_requirement, "key");
                let graduated = BETA_TO_GA_LABELS
                    .iter()
                    .any(|(beta, ga)| *beta == string(requirement, "key") && *ga == new_key);
                if graduated {
                    set(requirement, "key", new_key);
                }
            }
        }
    }
    masked
}

fn validate_update(volume: &Value, old: &Value) -> ErrorList {
    let mut errors = validate_volume(volume, Some(old));
    let empty = Value::Null;
    let spec = field(volume, "spec").unwrap_or(&empty);
    let old_spec = field(old, "spec").unwrap_or(&empty);
    let same_source = SOURCES.iter().all(|(key, ..)| {
        let (new, old) = (field(spec, key), field(old_spec, key));
        if *key == "csi"
            && let (Some(new), Some(old)) = (new, old)
            && field(old, "controllerExpandSecretRef").is_none()
        {
            let mut new = new.clone();
            remove(&mut new, "controllerExpandSecretRef");
            return new == *old;
        }
        new == old
    });
    if !same_source {
        errors.push(Error::forbidden(
            &Path::new("spec").child("persistentvolumesource"),
            "spec.persistentvolumesource is immutable after creation",
        ));
    }
    errors.append(immutable(
        field(spec, "volumeMode"),
        field(old_spec, "volumeMode"),
        &Path::new("volumeMode"),
    ));
    if !MUTABLE_PV_NODE_AFFINITY && let Some(old_affinity) = field(old_spec, "nodeAffinity") {
        let new_affinity = field(spec, "nodeAffinity");
        if new_affinity.is_none_or(|new| with_graduated_keys(old_affinity, new) != *new) {
            errors.push(Error::invalid(
                &Path::new("nodeAffinity"),
                new_affinity.map_or(BadValue::Json(Value::Null), BadValue::from),
                "field is immutable, except for updating from beta label to GA",
            ));
        }
    }
    if field(old_spec, "volumeAttributesClassName").is_some()
        && field(spec, "volumeAttributesClassName").is_none()
    {
        errors.push(Error::forbidden(
            &Path::new("spec").child("volumeAttributesClassName"),
            "update from non-nil value to nil is forbidden",
        ));
    }
    errors
}

fn set_defaults(volume: &mut Value) {
    if let Some(status) = child_mut(volume, "status") {
        default_to(status, "phase", "Pending");
    }
    if let Some(spec) = child_mut(volume, "spec") {
        default_to(spec, "persistentVolumeReclaimPolicy", "Retain");
        default_to(spec, "volumeMode", "Filesystem");
        round_resource_list(spec, "capacity");
        volumes::set_shared_source_defaults(spec);
    }
}

fn phase(volume: &Value) -> &str {
    at(volume, "status/phase")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Strategy for PersistentVolume {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["name"]
    }

    fn field(&self, object: &Value, _name: &str) -> String {
        super::field_at(object, "metadata.name")
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 11] = [
            NAME_COLUMN,
            Column::new(
                "Capacity",
                "string",
                "capacity is the description of the persistent volume's resources and capacity. \
                 More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#capacity",
            ),
            Column::new(
                "Access Modes",
                "string",
                "accessModes contains all ways the volume can be mounted. More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#access-modes",
            ),
            Column::new(
                "Reclaim Policy",
                "string",
                "persistentVolumeReclaimPolicy defines what happens to a persistent volume when \
                 released from its claim. Valid options are Retain (default for manually created \
                 PersistentVolumes), Delete (default for dynamically provisioned \
                 PersistentVolumes), and Recycle (deprecated). Recycle must be supported by the \
                 volume plugin underlying this PersistentVolume. More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#reclaiming",
            ),
            Column::new(
                "Status",
                "string",
                "phase indicates if a volume is available, bound to a claim, or released by a \
                 claim. More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#phase",
            ),
            Column::new(
                "Claim",
                "string",
                "claimRef is part of a bi-directional binding between PersistentVolume and \
                 PersistentVolumeClaim. Expected to be non-nil when bound. claim.VolumeName is \
                 the authoritative bind between PV and PVC. More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#binding",
            ),
            Column::new("StorageClass", "string", "StorageClass of the pv"),
            Column::new(
                "VolumeAttributesClass",
                "string",
                "VolumeAttributesClass of the pv",
            ),
            Column::new(
                "Reason",
                "string",
                "reason is a brief CamelCase string that describes any failure and is meant for \
                 machine parsing and tidy display in the CLI.",
            ),
            AGE_COLUMN,
            Column::new(
                "VolumeMode",
                "string",
                "volumeMode defines if a volume is intended to be used with a formatted \
                 filesystem or to remain in raw block state. Value of Filesystem is implied when \
                 not included in spec.",
            )
            .wide(),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let empty = Value::Null;
        let spec = field(object, "spec").unwrap_or(&empty);
        let claim = field(spec, "claimRef").map_or_else(String::new, |claim| {
            format!("{}/{}", string(claim, "namespace"), string(claim, "name"))
        });
        vec![
            at(spec, "capacity/storage")
                .and_then(quantity)
                .unwrap_or_default()
                .to_string()
                .into(),
            access_modes_cell(spec).into(),
            string(spec, "persistentVolumeReclaimPolicy").into(),
            phase_cell(object),
            claim.into(),
            class_cell(object),
            optional_cell(object, "volumeAttributesClassName"),
            at(object, "status/reason")
                .cloned()
                .unwrap_or_else(|| "".into()),
            optional_cell(object, "volumeMode"),
        ]
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object);
        if let Some(status) = child_mut(object, "status") {
            set(status, "lastPhaseTransitionTime", ctx.now.to_string());
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        set_defaults(object);
        if ctx.subresource != Some("status") {
            return;
        }
        let old_time = at(old, "status/lastPhaseTransitionTime");
        let new_time = at(object, "status/lastPhaseTransitionTime");
        let stamp = if phase(old) == phase(object) {
            match (new_time, old_time) {
                (None, Some(old_time)) => old_time.clone(),
                _ => return,
            }
        } else if new_time.is_none() || new_time == old_time {
            ctx.now.to_string().into()
        } else {
            return;
        };
        if let Some(status) = child_mut(object, "status") {
            set(status, "lastPhaseTransitionTime", stamp);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_volume(object, None)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource != Some("status") {
            return validate_update(object, old);
        }
        let versioned = object
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .is_some_and(|version| !version.is_empty());
        if versioned {
            return ErrorList::new();
        }
        Error::required(&Path::new("resourceVersion"), "").into()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::super::super::{Registry, WriteOptions};
    use super::*;

    #[expect(
        clippy::needless_pass_by_value,
        reason = "reads better at the call sites"
    )]
    fn volume(name: &str, spec: Value) -> Value {
        json!({"metadata": {"name": name, "resourceVersion": "1"}, "spec": spec})
    }

    fn good_spec() -> Value {
        json!({
            "capacity": {"storage": "10G"},
            "accessModes": ["ReadWriteOnce"],
            "hostPath": {"path": "/foo", "type": "Directory"},
        })
    }

    fn tweaked(tweak: impl FnOnce(&mut Value)) -> Value {
        let mut spec = good_spec();
        tweak(&mut spec);
        spec
    }

    fn errors(volume: &Value) -> Vec<String> {
        validate_volume(volume, None)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "reads better at the call sites"
    )]
    fn affinity(key: &str, values: Value) -> Value {
        json!({"required": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": key, "operator": "In", "values": values}]}]}})
    }

    #[test]
    fn volumes() {
        let valid = [
            ("good-volume", good_spec()),
            (
                "good-volume-with-capacity-unit",
                tweaked(|s| s["capacity"]["storage"] = "10Gi".into()),
            ),
            (
                "good-volume-without-capacity-unit",
                tweaked(|s| s["capacity"]["storage"] = "10".into()),
            ),
            (
                "good-volume-with-storage-class",
                tweaked(|s| s["storageClassName"] = "valid".into()),
            ),
            (
                "good-volume-with-retain-policy",
                tweaked(|s| s["persistentVolumeReclaimPolicy"] = "Retain".into()),
            ),
            (
                "good-volume-with-volume-mode",
                tweaked(|s| s["volumeMode"] = "Block".into()),
            ),
            (
                "with-read-write-once-pod",
                tweaked(|s| s["accessModes"] = json!(["ReadWriteOncePod"])),
            ),
            (
                "volume-node-affinity",
                tweaked(|s| {
                    s["nodeAffinity"] = affinity("test-label-key", json!(["test-label-value"]));
                }),
            ),
            (
                "local-with-affinity",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["local"] = json!({"path": "/foo"});
                    s["nodeAffinity"] = affinity("a", json!(["b"]));
                }),
            ),
            (
                "csi-with-volume-attributes-class",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["csi"] = json!({"driver": "test-driver", "volumeHandle": "test-123"});
                    s["volumeAttributesClassName"] = "valid".into();
                }),
            ),
            (
                "host mount of / with delete",
                tweaked(|s| {
                    s["hostPath"]["path"] = "/".into();
                    s["persistentVolumeReclaimPolicy"] = "Delete".into();
                }),
            ),
        ];
        for (name, spec) in valid {
            assert_eq!(errors(&volume("foo", spec)), [""; 0], "{name}");
        }
        let invalid: Vec<(&str, Value, &[&str])> = vec![
            (
                "invalid-accessmode",
                tweaked(|s| s["accessModes"] = json!(["fakemode"])),
                &[
                    "spec.accessModes: Unsupported value: \"fakemode\": supported values: \"ReadOnlyMany\", \"ReadWriteMany\", \"ReadWriteOnce\", \"ReadWriteOncePod\"",
                ],
            ),
            (
                "invalid-reclaimpolicy",
                tweaked(|s| s["persistentVolumeReclaimPolicy"] = "fakeReclaimPolicy".into()),
                &[
                    "spec.persistentVolumeReclaimPolicy: Unsupported value: \"fakeReclaimPolicy\": supported values: \"Delete\", \"Recycle\", \"Retain\"",
                ],
            ),
            (
                "invalid-volume-mode",
                tweaked(|s| s["volumeMode"] = "fakeVolumeMode".into()),
                &[
                    "spec.volumeMode: Unsupported value: \"fakeVolumeMode\": supported values: \"Block\", \"Filesystem\"",
                ],
            ),
            (
                "with-read-write-once-pod-and-others",
                tweaked(|s| s["accessModes"] = json!(["ReadWriteOncePod", "ReadWriteMany"])),
                &[
                    "spec.accessModes: Forbidden: may not use ReadWriteOncePod with other access modes",
                ],
            ),
            (
                "missing-volume-source",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                }),
                &["spec: Required value: must specify a volume type"],
            ),
            (
                "missing-capacity",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("capacity");
                }),
                &[
                    "spec.capacity: Required value",
                    "spec.capacity: Unsupported value: {}: supported values: \"storage\"",
                ],
            ),
            (
                "bad-volume-zero-capacity",
                tweaked(|s| s["capacity"]["storage"] = "0".into()),
                &["spec.capacity[storage]: Invalid value: \"0\": must be greater than zero"],
            ),
            (
                "negative-capacity",
                tweaked(|s| s["capacity"]["storage"] = "-1".into()),
                &[
                    "spec.capacity[storage]: Invalid value: \"-1\": must be a valid resource quantity",
                    "spec.capacity[storage]: Invalid value: \"-1\": must be greater than zero",
                ],
            ),
            (
                "missing-accessmodes",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("accessModes");
                }),
                &["spec.accessModes: Required value"],
            ),
            (
                "too-many-sources",
                tweaked(|s| s["gcePersistentDisk"] = json!({"pdName": "foo", "fsType": "ext4"})),
                &["spec.gcePersistentDisk: Forbidden: may not specify more than 1 volume type"],
            ),
            (
                "flex-next-to-another-source-is-still-checked",
                tweaked(|s| s["flexVolume"] = json!({})),
                &["spec.flexVolume.driver: Required value"],
            ),
            (
                "host mount of / with recycle reclaim policy",
                tweaked(|s| {
                    s["hostPath"]["path"] = "/".into();
                    s["persistentVolumeReclaimPolicy"] = "Recycle".into();
                }),
                &[
                    "spec.persistentVolumeReclaimPolicy: Forbidden: may not be 'recycle' for a hostPath mount of '/'",
                ],
            ),
            (
                "host mount of / with recycle reclaim policy 2",
                tweaked(|s| {
                    s["hostPath"]["path"] = "/a/..".into();
                    s["persistentVolumeReclaimPolicy"] = "Recycle".into();
                }),
                &[
                    "spec.hostPath.path: Invalid value: \"/a/..\": must not contain '..'",
                    "spec.persistentVolumeReclaimPolicy: Forbidden: may not be 'recycle' for a hostPath mount of '/'",
                ],
            ),
            (
                "invalid-storage-class-name",
                tweaked(|s| s["storageClassName"] = "-invalid-".into()),
                &[
                    "spec.storageClassName: Invalid value: \"-invalid-\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ],
            ),
            (
                "bad-hostpath-volume-backsteps",
                tweaked(|s| s["hostPath"]["path"] = "/foo/..".into()),
                &["spec.hostPath.path: Invalid value: \"/foo/..\": must not contain '..'"],
            ),
            (
                "volume-empty-node-affinity",
                tweaked(|s| s["nodeAffinity"] = json!({})),
                &[
                    "spec.nodeAffinity.required: Required value: must specify required node constraints",
                ],
            ),
            (
                "volume-bad-node-affinity",
                tweaked(|s| {
                    s["nodeAffinity"] = json!({"required": {"nodeSelectorTerms": [
                {"matchExpressions": [{"operator": "In", "values": ["test-label-value"]}]}]}});
                }),
                &[
                    "spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].key: Invalid value: \"\": name part must be non-empty",
                    "spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].key: Invalid value: \"\": name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')",
                ],
            ),
            (
                "local-without-affinity",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["local"] = json!({"path": "/a/../b"});
                }),
                &[
                    "spec.local.path: Invalid value: \"/a/../b\": must not contain '..'",
                    "spec.nodeAffinity: Required value: Local volume requires node affinity",
                ],
            ),
            (
                "invalid-empty-volume-attributes-class-name",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["csi"] = json!({"driver": "test-driver", "volumeHandle": "test-123"});
                    s["volumeAttributesClassName"] = "".into();
                }),
                &["spec.volumeAttributesClassName: Required value: an empty string is disallowed"],
            ),
            (
                "volume-attributes-class-without-csi",
                tweaked(|s| s["volumeAttributesClassName"] = "-invalid-".into()),
                &[
                    "spec.volumeAttributesClassName: Invalid value: \"-invalid-\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                    "spec.csi: Required value: has to be specified when using volumeAttributesClassName",
                ],
            ),
            (
                "csi-secret-references",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["csi"] = json!({"driver": "Bad_Driver", "controllerPublishSecretRef": {"name": "s"},
                                  "nodePublishSecretRef": {"name": "Bad", "namespace": "ns"}});
                }),
                &[
                    "spec.csi.driver: Invalid value: \"Bad_Driver\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                    "spec.csi.volumeHandle: Required value",
                    "spec.csi.controllerPublishSecretRef.namespace: Required value",
                    "spec.csi.nodePublishSecretRef.name: Invalid value: \"Bad\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ],
            ),
            (
                "persistent-source-rules",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["glusterfs"] =
                        json!({"endpoints": "e", "path": "p", "endpointsNamespace": ""});
                }),
                &[
                    "spec.glusterfs.endpointsNamespace: Invalid value: \"\": if the endpointnamespace is set, it must be a valid namespace name",
                ],
            ),
            (
                "iscsi-of-a-volume",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["iscsi"] = json!({"targetPortal": "a".repeat(62), "iqn": "bogus", "lun": 1,
                                    "initiatorName": "iqn.2015-02.example.com:init", "secretRef": {}});
                }),
                &[
                    "spec.iscsi.targetportal: Invalid value: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\": Total length of <volume name>:<iscsi.targetPortal> must be under 64 characters if iscsi.initiatorName is specified.",
                    "spec.iscsi.iqn: Invalid value: \"bogus\": must be valid format",
                    "spec.iscsi.secretRef.name: Required value",
                ],
            ),
        ];
        for (name, spec, expected) in invalid {
            assert_eq!(errors(&volume("foo", spec)), expected, "{name}");
        }

        let mut annotated = volume("foo", good_spec());
        annotated["metadata"]["annotations"] = json!({MOUNT_OPTION_ANNOTATION: "ro"});
        assert_eq!(
            errors(&annotated),
            [
                "metadata.annotations.volume.beta.kubernetes.io/mount-options: Forbidden: may not \
              specify mount options for this volume type"
            ]
        );
        annotated["spec"] = tweaked(|s| {
            s.as_object_mut().unwrap().remove("hostPath");
            s["nfs"] = json!({"server": "s", "path": "/p"});
        });
        assert_eq!(errors(&annotated), [""; 0]);
    }

    fn update(new: &Value, old: &Value) -> Vec<String> {
        validate_update(new, old)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    const SOURCE_IMMUTABLE: &str = "spec.persistentvolumesource: Forbidden: \
                                    spec.persistentvolumesource is immutable after creation";

    #[test]
    fn volume_updates() {
        let old = volume("foo", good_spec());
        assert_eq!(update(&old, &old), [""; 0]);
        // Capacity, class, policy and the claim reference are free to change.
        let rebound = volume(
            "foo",
            tweaked(|s| {
                s["capacity"]["storage"] = "20G".into();
                s["storageClassName"] = "other".into();
                s["persistentVolumeReclaimPolicy"] = "Delete".into();
                s["claimRef"] = json!({"namespace": "ns", "name": "claim"});
            }),
        );
        assert_eq!(update(&rebound, &old), [""; 0]);
        assert_eq!(
            update(
                &volume("foo", tweaked(|s| s["hostPath"]["path"] = "/bar".into())),
                &old
            ),
            [SOURCE_IMMUTABLE]
        );
        let other_source = volume(
            "foo",
            tweaked(|s| {
                s.as_object_mut().unwrap().remove("hostPath");
                s["nfs"] = json!({"server": "s", "path": "/p"});
            }),
        );
        assert_eq!(update(&other_source, &old), [SOURCE_IMMUTABLE]);

        let csi = |tweak: &dyn Fn(&mut Value)| {
            volume(
                "foo",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("hostPath");
                    s["csi"] = json!({"driver": "test-driver", "volumeHandle": "test-123"});
                    tweak(s);
                }),
            )
        };
        let secret = json!({"name": "secret", "namespace": "default"});
        let expandable = csi(&|s| s["csi"]["controllerExpandSecretRef"] = secret.clone());
        assert_eq!(update(&expandable, &csi(&|_| {})), [""; 0]);
        assert_eq!(update(&csi(&|_| {}), &expandable), [SOURCE_IMMUTABLE]);
        let renamed = csi(&|s| {
            s["csi"]["controllerExpandSecretRef"] =
                json!({"name": "other", "namespace": "default"});
        });
        assert_eq!(update(&renamed, &expandable), [SOURCE_IMMUTABLE]);
        assert_eq!(
            update(
                &csi(&|s| s["csi"]["nodePublishSecretRef"] = secret.clone()),
                &csi(&|_| {})
            ),
            [SOURCE_IMMUTABLE]
        );

        // Volume mode.
        let mode = |mode: Option<&str>| {
            volume(
                "foo",
                tweaked(|s| {
                    if let Some(mode) = mode {
                        s["volumeMode"] = mode.into();
                    }
                }),
            )
        };
        let immutable = |shown: &str| {
            vec![format!(
                "volumeMode: Invalid value: {shown}: field is immutable"
            )]
        };
        assert_eq!(
            update(&mode(Some("Filesystem")), &mode(Some("Filesystem"))),
            [""; 0]
        );
        assert_eq!(
            update(&mode(Some("Block")), &mode(Some("Filesystem"))),
            immutable("\"Block\"")
        );
        assert_eq!(
            update(&mode(Some("Filesystem")), &mode(Some("Block"))),
            immutable("\"Filesystem\"")
        );
        assert_eq!(
            update(&mode(Some("Filesystem")), &mode(None)),
            immutable("\"Filesystem\"")
        );
        assert_eq!(
            update(&mode(Some("Block")), &mode(None)),
            immutable("\"Block\"")
        );
        assert_eq!(
            update(&mode(None), &mode(Some("Filesystem"))),
            immutable("null")
        );
        assert_eq!(update(&mode(None), &mode(Some("Block"))), immutable("null"));
        assert_eq!(update(&mode(None), &mode(None)), [""; 0]);

        // Node affinity: fixed once set, except for a label key that graduated.
        let with_affinity = |affinity: Option<Value>| {
            volume(
                "foo",
                tweaked(|s| {
                    if let Some(affinity) = affinity {
                        s["nodeAffinity"] = affinity;
                    }
                }),
            )
        };
        let zone = |key: &str, value: &str| Some(affinity(key, json!([value])));
        let fixed = "field is immutable, except for updating from beta label to GA";
        assert_eq!(
            update(&with_affinity(zone("a", "b")), &with_affinity(None)),
            [""; 0]
        );
        assert_eq!(
            update(
                &with_affinity(zone("a", "b")),
                &with_affinity(zone("a", "b"))
            ),
            [""; 0]
        );
        for (beta, ga) in BETA_TO_GA_LABELS {
            assert_eq!(
                update(
                    &with_affinity(zone(ga, "b")),
                    &with_affinity(zone(beta, "b"))
                ),
                [""; 0],
                "{beta}"
            );
            assert_eq!(
                update(
                    &with_affinity(zone(beta, "b")),
                    &with_affinity(zone(ga, "b"))
                )
                .len(),
                1,
                "{ga}"
            );
            assert_eq!(
                update(
                    &with_affinity(zone(ga, "c")),
                    &with_affinity(zone(beta, "b"))
                )
                .len(),
                1,
                "{beta}"
            );
        }
        assert_eq!(
            update(
                &with_affinity(zone("topology.kubernetes.io/region", "b")),
                &with_affinity(zone("failure-domain.beta.kubernetes.io/zone", "b"))
            )
            .len(),
            1
        );
        let changed = update(
            &with_affinity(zone("a", "c")),
            &with_affinity(zone("a", "b")),
        );
        assert_eq!(changed.len(), 1);
        assert!(
            changed[0].starts_with("nodeAffinity: Invalid value: {") && changed[0].ends_with(fixed),
            "{changed:?}"
        );
        assert_eq!(
            update(&with_affinity(None), &with_affinity(zone("a", "b"))),
            [format!("nodeAffinity: Invalid value: null: {fixed}")]
        );
        // A stored affinity with an invalid value keeps validating.
        assert_eq!(
            update(
                &with_affinity(zone("a", "-b-")),
                &with_affinity(zone("a", "-b-"))
            ),
            [""; 0]
        );
        assert_eq!(
            update(&with_affinity(zone("a", "-b-")), &with_affinity(None)).len(),
            1
        );

        // VolumeAttributesClass may change but not disappear.
        assert_eq!(
            update(
                &csi(&|s| s["volumeAttributesClassName"] = "gold".into()),
                &csi(&|_| {})
            ),
            [""; 0]
        );
        assert_eq!(
            update(
                &csi(&|s| s["volumeAttributesClassName"] = "gold".into()),
                &csi(&|s| s["volumeAttributesClassName"] = "silver".into())
            ),
            [""; 0]
        );
        assert_eq!(
            update(
                &csi(&|_| {}),
                &csi(&|s| s["volumeAttributesClassName"] = "silver".into())
            ),
            [
                "spec.volumeAttributesClassName: Forbidden: update from non-nil value to nil is forbidden"
            ]
        );
    }

    #[test]
    fn defaults_and_cells() {
        let mut volume = volume(
            "foo",
            json!({"capacity": {"storage": "1.00001"}, "rbd": {}, "hostPath": {"path": "/"}}),
        );
        set_defaults(&mut volume);
        assert_eq!(
            volume["spec"],
            json!({"capacity": {"storage": "1001m"}, "persistentVolumeReclaimPolicy": "Retain", "volumeMode": "Filesystem",
                   "rbd": {"pool": "rbd", "user": "admin", "keyring": "/etc/ceph/keyring"},
                   "hostPath": {"path": "/", "type": ""}})
        );
        assert_eq!(volume["status"], json!({"phase": "Pending"}));

        let mut shown = super::tests::volume(
            "foo",
            tweaked(|s| {
                s["accessModes"] = json!(["ReadWriteMany", "ReadWriteOnce"]);
                s["persistentVolumeReclaimPolicy"] = "Delete".into();
                s["storageClassName"] = "fast".into();
            }),
        );
        shown["status"] = json!({"phase": "Available"});
        assert_eq!(
            PersistentVolume.cells(&shown),
            [
                "10G",
                "RWO,RWX",
                "Delete",
                "Available",
                "",
                "fast",
                "<unset>",
                "",
                "<unset>"
            ]
            .map(Value::from)
        );
        shown["spec"]["claimRef"] = json!({"namespace": "ns", "name": "claim"});
        shown["spec"]["volumeMode"] = "Block".into();
        shown["status"] = json!({"phase": "Failed", "reason": "Broken"});
        assert_eq!(
            PersistentVolume.cells(&shown),
            [
                "10G", "RWO,RWX", "Delete", "Failed", "ns/claim", "fast", "<unset>", "Broken",
                "Block"
            ]
            .map(Value::from)
        );
        assert!(
            is_root("/") && is_root("//") && is_root("/a/..") && is_root("/./") && is_root("/..")
        );
        assert!(!is_root("/a") && !is_root("") && !is_root("a/..") && !is_root("/a/../b"));
    }

    static VOLUMES: GroupVersionResource =
        GroupVersionResource::from_static("", "v1", "persistentvolumes");

    #[tokio::test]
    async fn volumes_through_the_registry() {
        let store = Store::open(
            Box::new(Memory::new()),
            Registry::store_config(Config::default()),
        )
        .unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let user = crate::registry::system_user("test");
        let scope = ResourceScope::all(VOLUMES.clone());
        let parse = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };
        let options = WriteOptions::default();

        let body =
            json!({"metadata": {"name": "pv"}, "spec": good_spec(), "status": {"phase": "Bound"}});
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(created["status"]["phase"], "Pending");
        let stamped = created["status"]["lastPhaseTransitionTime"].clone();
        assert!(stamped.is_string());
        assert_eq!(created["spec"]["persistentVolumeReclaimPolicy"], "Retain");
        assert_eq!(created["spec"]["volumeMode"], "Filesystem");

        let invalid = json!({"metadata": {"name": "bad"}, "spec": {}});
        let refused = registry
            .create(&user, &scope, invalid.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);

        let at = scope.object("pv");
        let mut moved = created.clone();
        moved["spec"]["hostPath"]["path"] = "/elsewhere".into();
        let refused = registry
            .update(&user, &at, moved.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);

        let mut claimed = created.clone();
        claimed["spec"]["claimRef"] = json!({"namespace": "default", "name": "claim"});
        claimed["status"] = json!({"phase": "Bound"});
        let claimed = registry
            .update(&user, &at, claimed.to_string().as_bytes(), &options)
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(claimed["spec"]["claimRef"]["name"], "claim");
        assert_eq!(claimed["status"]["phase"], "Pending");

        let status_at = at.clone().subresource("status");
        let mut same_phase = claimed.clone();
        same_phase["status"] = json!({"phase": "Pending", "message": "waiting"});
        let same_phase = registry
            .update(
                &user,
                &status_at,
                same_phase.to_string().as_bytes(),
                &options,
            )
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(same_phase["status"]["lastPhaseTransitionTime"], stamped);
        assert_eq!(same_phase["status"]["message"], "waiting");

        let mut bound = same_phase.clone();
        bound["status"] =
            json!({"phase": "Bound", "lastPhaseTransitionTime": "2001-01-01T00:00:00Z"});
        bound["spec"]["capacity"]["storage"] = "1".into();
        let bound = registry
            .update(&user, &status_at, bound.to_string().as_bytes(), &options)
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(bound["status"]["phase"], "Bound");
        assert_eq!(
            bound["status"]["lastPhaseTransitionTime"],
            "2001-01-01T00:00:00Z"
        );
        assert_eq!(bound["spec"]["capacity"]["storage"], "10G");

        let mut released = bound.clone();
        released["status"] = json!({"phase": "Released"});
        let released = registry
            .update(&user, &status_at, released.to_string().as_bytes(), &options)
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(released["status"]["phase"], "Released");
        assert_ne!(
            released["status"]["lastPhaseTransitionTime"],
            "2001-01-01T00:00:00Z"
        );
    }
}
