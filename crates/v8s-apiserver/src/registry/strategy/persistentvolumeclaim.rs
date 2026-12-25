//! PersistentVolumeClaims, and the claim spec and claim template other resources embed.

use std::collections::BTreeMap;

use v8s_api::meta::validation::{
    is_dns1123_subdomain, is_qualified_name, name_is_dns_label, name_is_dns_subdomain,
};
use v8s_api::quantity::{MILLI, Quantity};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, child_mut, default_to, existing_mut, field, list, map, opt_string, remove, set, string,
    string_map, strings,
};
use super::apimachinery::{self, IMMUTABLE, NOT_POSITIVE, immutable, label_selector, regex_error};
use super::features::{CROSS_NAMESPACE_VOLUME_DATA_SOURCE, CSI_VOLUME_HEALTH};
use super::resources::{STORAGE, is_native, quantity, validate_quantity_value};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct PersistentVolumeClaim;

pub(super) const BETA_STORAGE_CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";
pub(super) const ACCESS_MODES: [&str; 4] = [
    "ReadOnlyMany",
    "ReadWriteMany",
    "ReadWriteOnce",
    "ReadWriteOncePod",
];
pub(super) const VOLUME_MODES: [&str; 2] = ["Block", "Filesystem"];
pub(super) const NOT_A_QUANTITY: &str = "must be a valid resource quantity";
const RESIZE_STATUSES: [&str; 5] = [
    "ControllerResizeInProgress",
    "ControllerResizeInfeasible",
    "NodeResizeInProgress",
    "NodeResizeInfeasible",
    "NodeResizePending",
];

/// What validation of a claim spec tolerates because the stored object already has it.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SpecOptions {
    allow_invalid_label_value_in_selector: bool,
    allow_invalid_api_group_in_data_source_or_ref: bool,
}

fn has_invalid_selector(spec: &Value) -> bool {
    !label_selector(field(spec, "selector"), &Path::default(), false).is_empty()
}

fn claim_options(old: Option<&Value>) -> SpecOptions {
    let Some(old_spec) = old.and_then(|old| field(old, "spec")) else {
        return SpecOptions::default();
    };
    SpecOptions {
        allow_invalid_label_value_in_selector: has_invalid_selector(old_spec),
        allow_invalid_api_group_in_data_source_or_ref: ["dataSource", "dataSourceRef"]
            .iter()
            .any(|key| at(old_spec, &format!("{key}/apiGroup")).is_some()),
    }
}

/// The options for a claim template, given the template it replaces if there is one.
pub(super) fn template_options(old_template: Option<&Value>) -> SpecOptions {
    SpecOptions {
        allow_invalid_label_value_in_selector: old_template
            .and_then(|old| field(old, "spec"))
            .is_some_and(has_invalid_selector),
        allow_invalid_api_group_in_data_source_or_ref: false,
    }
}

/// Access modes are known and `ReadWriteOncePod` stands alone.
pub(super) fn validate_access_modes(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let (mut once_pod, mut other) = (false, false);
    for mode in strings(spec, "accessModes") {
        if !ACCESS_MODES.contains(&mode) {
            errors.push(Error::not_supported(
                &path.child("accessModes"),
                mode,
                &ACCESS_MODES,
            ));
        } else if mode == "ReadWriteOncePod" {
            once_pod = true;
        } else {
            other = true;
        }
    }
    if once_pod && other {
        errors.push(Error::forbidden(
            &path.child("accessModes"),
            "may not use ReadWriteOncePod with other access modes",
        ));
    }
    errors
}

/// The name of a StorageClass or VolumeAttributesClass in the string field `key`.
pub(super) fn validate_class_name(name: &str, path: &Path) -> ErrorList {
    name_is_dns_subdomain(name, false)
        .into_iter()
        .map(|message| Error::invalid(path, name, message))
        .collect()
}

pub(super) fn validate_volume_mode(spec: &Value, path: &Path) -> ErrorList {
    match opt_string(spec, "volumeMode") {
        Some(mode) if !VOLUME_MODES.contains(&mode) => {
            Error::not_supported(&path.child("volumeMode"), mode, &VOLUME_MODES).into()
        }
        _ => ErrorList::new(),
    }
}

fn validate_data_source(source: &Value, path: &Path, options: SpecOptions) -> ErrorList {
    let mut errors = ErrorList::new();
    for key in ["name", "kind"] {
        if string(source, key).is_empty() {
            errors.push(Error::required(&path.child(key), ""));
        }
    }
    let group = string(source, "apiGroup");
    let kind = string(source, "kind");
    if group.is_empty() && kind != "PersistentVolumeClaim" {
        errors.push(Error::invalid(
            path,
            kind,
            "must be 'PersistentVolumeClaim' when referencing the default apiGroup",
        ));
    }
    if !group.is_empty() && !options.allow_invalid_api_group_in_data_source_or_ref {
        for message in is_dns1123_subdomain(group) {
            errors.push(Error::invalid(&path.child("apiGroup"), group, message));
        }
    }
    let namespace = string(source, "namespace");
    for message in name_is_dns_label(namespace, false)
        .into_iter()
        .filter(|_| !namespace.is_empty())
    {
        errors.push(Error::invalid(&path.child("namespace"), namespace, message));
    }
    errors
}

/// A `PersistentVolumeClaimSpec` located at `path`.
pub(super) fn validate_claim_spec(spec: &Value, path: &Path, options: SpecOptions) -> ErrorList {
    let mut errors = ErrorList::new();
    if list(spec, "accessModes").is_empty() {
        errors.push(Error::required(
            &path.child("accessModes"),
            "at least 1 access mode is required",
        ));
    }
    errors.append(label_selector(
        field(spec, "selector"),
        &path.child("selector"),
        options.allow_invalid_label_value_in_selector,
    ));
    errors.append(validate_access_modes(spec, path));
    let storage_path = path.child("resources").key(STORAGE);
    match at(spec, "resources/requests/storage").and_then(quantity) {
        None => errors.push(Error::required(&storage_path, "")),
        Some(storage) if storage.sign() <= 0 => {
            errors.push(Error::invalid(
                &storage_path,
                storage.to_string(),
                NOT_POSITIVE,
            ));
        }
        Some(storage) => errors.append(validate_quantity_value(STORAGE, &storage, &storage_path)),
    }
    let class = string(spec, "storageClassName");
    if !class.is_empty() {
        errors.append(validate_class_name(class, &path.child("storageClassName")));
    }
    errors.append(validate_volume_mode(spec, path));
    let source = field(spec, "dataSource");
    let source_ref = field(spec, "dataSourceRef");
    if let Some(source) = source {
        // A local reference has no namespace to check.
        let local = Value::Object(
            source
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(key, _)| *key != "namespace")
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        );
        errors.append(validate_data_source(
            &local,
            &path.child("dataSource"),
            options,
        ));
    }
    if let Some(source_ref) = source_ref {
        errors.append(validate_data_source(
            source_ref,
            &path.child("dataSourceRef"),
            options,
        ));
    }
    let shown = path.child("dataSource");
    if source_ref.is_some_and(|r| !string(r, "namespace").is_empty()) {
        if source.is_some() {
            errors.push(Error::invalid(
                path,
                shown.as_str(),
                "may not be specified when dataSourceRef.namespace is specified",
            ));
        }
    } else if let (Some(source), Some(source_ref)) = (source, source_ref)
        && ["apiGroup", "kind", "name"]
            .iter()
            .any(|key| opt_string(source, key) != opt_string(source_ref, key))
    {
        errors.push(Error::invalid(
            path,
            shown.as_str(),
            "must match dataSourceRef",
        ));
    }
    let attributes_class = string(spec, "volumeAttributesClassName");
    if !attributes_class.is_empty() {
        errors.append(validate_class_name(
            attributes_class,
            &path.child("volumeAttributesClassName"),
        ));
    }
    errors
}

/// The metadata of a template: labels and annotations, and nothing else.
pub(super) fn validate_template_object_meta(meta: &Value, path: &Path) -> ErrorList {
    /// The other fields of `ObjectMeta`, in the order of the type.
    const FORBIDDEN: [&str; 13] = [
        "name",
        "generateName",
        "namespace",
        "selfLink",
        "uid",
        "resourceVersion",
        "generation",
        "creationTimestamp",
        "deletionTimestamp",
        "deletionGracePeriodSeconds",
        "ownerReferences",
        "finalizers",
        "managedFields",
    ];
    let mut errors =
        apimachinery::annotations(string_map(meta, "annotations"), &path.child("annotations"));
    errors.append(apimachinery::labels(
        string_map(meta, "labels"),
        &path.child("labels"),
    ));
    for key in FORBIDDEN {
        let zero = match field(meta, key) {
            None => true,
            Some(Value::String(s)) => s.is_empty(),
            Some(Value::Number(n)) => n.as_i64() == Some(0),
            Some(Value::Array(a)) => a.is_empty(),
            Some(_) => false,
        };
        if !zero {
            errors.push(Error::forbidden(&path.child(key), "cannot be set"));
        }
    }
    errors
}

/// A `PersistentVolumeClaimTemplate` located at `path`.
pub(super) fn validate_claim_template(
    template: &Value,
    path: &Path,
    options: SpecOptions,
) -> ErrorList {
    let empty = Value::Null;
    let mut errors = validate_template_object_meta(
        field(template, "metadata").unwrap_or(&empty),
        &path.child("metadata"),
    );
    errors.append(validate_claim_spec(
        field(template, "spec").unwrap_or(&empty),
        &path.child("spec"),
        options,
    ));
    errors
}

/// Rounds the quantities of a `ResourceList` field up to whole milli-units.
pub(super) fn round_resource_list(object: &mut Value, key: &str) {
    let Some(entries) = object.get_mut(key).and_then(Value::as_object_mut) else {
        return;
    };
    for value in entries.values_mut() {
        if let Some(mut parsed) = quantity(value)
            && !parsed.round_up(MILLI)
        {
            *value = parsed.to_string().into();
        }
    }
}

/// The defaults of a `PersistentVolumeClaimSpec`.
pub(super) fn set_spec_defaults(spec: &mut Value) {
    default_to(spec, "volumeMode", "Filesystem");
    if let Some(resources) = existing_mut(spec, "resources") {
        round_resource_list(resources, "limits");
        round_resource_list(resources, "requests");
    }
}

fn set_defaults(claim: &mut Value) {
    if let Some(spec) = child_mut(claim, "spec") {
        set_spec_defaults(spec);
    }
    if let Some(status) = child_mut(claim, "status") {
        default_to(status, "phase", "Pending");
        round_resource_list(status, "capacity");
        round_resource_list(status, "allocatedResources");
    }
}

fn is_claim_or_snapshot(source: &Value) -> bool {
    matches!(
        (string(source, "apiGroup"), string(source, "kind")),
        ("", "PersistentVolumeClaim") | ("snapshot.storage.k8s.io", "VolumeSnapshot")
    )
}

/// Keeps `dataSource` and `dataSourceRef` in step, dropping what the cluster does not
/// act on unless the stored claim already uses a data source.
fn reconcile_data_sources(spec: &mut Value, old_spec: Option<&Value>) {
    let old_has = |key| old_spec.is_some_and(|old| field(old, key).is_some());
    if !CROSS_NAMESPACE_VOLUME_DATA_SOURCE
        && !at(spec, "dataSourceRef/namespace")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .is_empty()
        && !old_has("dataSourceRef")
    {
        remove(spec, "dataSourceRef");
    }
    if !old_has("dataSource")
        && !old_has("dataSourceRef")
        && field(spec, "dataSourceRef").is_none()
        && field(spec, "dataSource").is_some_and(|source| !is_claim_or_snapshot(source))
    {
        remove(spec, "dataSource");
    }
    normalize_data_sources(spec);
}

fn normalize_data_sources(spec: &mut Value) {
    let (from, to) = match (field(spec, "dataSource"), field(spec, "dataSourceRef")) {
        (Some(_), None) => ("dataSource", "dataSourceRef"),
        (None, Some(source_ref)) if string(source_ref, "namespace").is_empty() => {
            ("dataSourceRef", "dataSource")
        }
        _ => return,
    };
    let copy: serde_json::Map<String, Value> = map(spec, from)
        .iter()
        .filter(|(key, _)| ["apiGroup", "kind", "name"].contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    set(spec, to, Value::Object(copy));
}

fn storage_class(claim: &Value) -> Option<&str> {
    at(claim, "spec/storageClassName").and_then(Value::as_str)
}

fn class_annotation(claim: &Value) -> Option<&str> {
    claim
        .pointer("/metadata/annotations")
        .and_then(|annotations| annotations.get(BETA_STORAGE_CLASS_ANNOTATION))
        .and_then(Value::as_str)
}

fn storage_request(claim: &Value) -> Quantity {
    at(claim, "spec/resources/requests/storage")
        .and_then(quantity)
        .unwrap_or_default()
}

/// Whether two specs are the same, comparing quantities by value.
fn same_spec(a: &Value, b: &Value) -> bool {
    let quantities = |spec: &Value, key: &str| -> BTreeMap<String, Option<Quantity>> {
        at(spec, &format!("resources/{key}"))
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, value)| (name.clone(), quantity(value)))
            .collect()
    };
    let rest = |spec: &Value| {
        let mut rest = spec.clone();
        if let Some(resources) = existing_mut(&mut rest, "resources") {
            remove(resources, "limits");
            remove(resources, "requests");
        }
        rest
    };
    rest(a) == rest(b)
        && ["limits", "requests"]
            .iter()
            .all(|key| quantities(a, key) == quantities(b, key))
}

fn validate_spec_update(claim: &Value, old: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let empty = Value::Object(serde_json::Map::new());
    let mut new_spec = field(claim, "spec").unwrap_or(&empty).clone();
    let mut old_spec = field(old, "spec").unwrap_or(&empty).clone();
    if string(&old_spec, "volumeName").is_empty() {
        match field(&new_spec, "volumeName").cloned() {
            Some(name) => set(&mut old_spec, "volumeName", name),
            None => remove(&mut old_spec, "volumeName"),
        }
    }
    let (old_class, new_class) = (storage_class(old), storage_class(claim));
    let (old_annotation, new_annotation) = (class_annotation(old), class_annotation(claim));
    let upgrade_from_annotation = old_annotation.is_some()
        && old_class.is_none()
        && new_class.is_some()
        && new_class == old_annotation
        && (new_annotation.is_none() || new_annotation == old_annotation);
    if upgrade_from_annotation {
        remove(&mut new_spec, "storageClassName");
    } else {
        if new_annotation.unwrap_or_default() != old_annotation.unwrap_or_default() {
            errors.push(Error::invalid(
                &Path::new("metadata")
                    .child("annotations")
                    .child(BETA_STORAGE_CLASS_ANNOTATION),
                new_annotation.unwrap_or_default(),
                IMMUTABLE,
            ));
        }
        if new_class.is_some()
            && old_class.is_none()
            && (old_annotation.is_none() || new_class == old_annotation)
        {
            remove(&mut new_spec, "storageClassName");
        }
    }
    if at(claim, "status/phase").and_then(Value::as_str) == Some("Bound") {
        if let Some(requests) =
            existing_mut(&mut new_spec, "resources").and_then(|r| existing_mut(r, "requests"))
        {
            let storage = at(old, "spec/resources/requests/storage").cloned();
            set(requests, STORAGE, storage.unwrap_or_else(|| "0".into()));
        }
        match field(&old_spec, "volumeAttributesClassName").cloned() {
            Some(class) => set(&mut new_spec, "volumeAttributesClassName", class),
            None => remove(&mut new_spec, "volumeAttributesClassName"),
        }
    }
    if !same_spec(&new_spec, &old_spec) {
        errors.push(Error::forbidden(
            &Path::new("spec"),
            "spec is immutable after creation except resources.requests and \
             volumeAttributesClassName for bound claims",
        ));
    }
    let new_size = storage_request(claim);
    if new_size < storage_request(old) {
        let status_size = at(old, "status/capacity/storage")
            .and_then(quantity)
            .unwrap_or_default();
        if new_size <= status_size {
            errors.push(Error::forbidden(
                &Path::new("spec")
                    .child("resources")
                    .child("requests")
                    .child("storage"),
                "field can not be less than status.capacity",
            ));
        }
    }
    errors.append(immutable(
        at(claim, "spec/volumeMode"),
        at(old, "spec/volumeMode"),
        &Path::new("volumeMode"),
    ));
    let new_attributes = at(claim, "spec/volumeAttributesClassName");
    if new_attributes != at(old, "spec/volumeAttributesClassName")
        && at(old, "status/currentVolumeAttributesClassName").is_some()
    {
        let path = Path::new("spec").child("volumeAttributesClassName");
        match new_attributes.and_then(Value::as_str) {
            None => errors.push(Error::forbidden(
                &path,
                "update to nil is forbidden when status.currentVolumeAttributesClassName is not \
                 nil",
            )),
            Some("") => errors.push(Error::forbidden(
                &path,
                "update to empty string is forbidden when \
                 status.currentVolumeAttributesClassName is not nil",
            )),
            Some(_) => {}
        }
    }
    errors
}

fn validate_resource_key(name: &str, path: &Path) -> ErrorList {
    let errors: ErrorList = is_qualified_name(name)
        .into_iter()
        .map(|message| Error::invalid(path, name, message))
        .collect();
    if errors.is_empty() && is_native(name) && name != STORAGE {
        return Error::not_supported(path, name, &[STORAGE]).into();
    }
    errors
}

fn is_condition_reason(reason: &str) -> bool {
    let bytes = reason.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.last().is_some_and(word)
        && bytes.iter().all(|b| word(b) || matches!(b, b',' | b':'))
}

fn validate_health_status(status: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(health) = field(status, "healthStatus") else {
        return errors;
    };
    for (i, condition) in list(health, "healthConditions").iter().enumerate() {
        let reason = string(condition, "reason");
        if !reason.is_empty() && !is_condition_reason(reason) {
            errors.push(Error::invalid(
                &path.child("healthConditions").index(i).child("reason"),
                reason,
                regex_error(
                    "a condition reason must start with alphabetic character, optionally \
                     followed by a string of alphanumeric characters or '_,:', and must end \
                     with an alphanumeric character or '_'",
                    "[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?",
                    &[
                        "my_name",
                        "MY_NAME",
                        "MyName",
                        "ReasonA,ReasonB",
                        "ReasonA:ReasonB",
                    ],
                ),
            ));
        }
    }
    errors
}

fn validate_status_update(claim: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if at(claim, "metadata/resourceVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .is_empty()
    {
        errors.push(Error::required(&Path::new("resourceVersion"), ""));
    }
    if at(claim, "spec/accessModes")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        errors.push(Error::required(&Path::new("Spec").child("accessModes"), ""));
    }
    let empty = Value::Null;
    let status = field(claim, "status").unwrap_or(&empty);
    let status_path = Path::new("status");
    let capacity_path = status_path.child("capacity");
    for (name, value) in map(status, "capacity") {
        if let Some(capacity) = quantity(value).filter(|capacity| capacity.sign() < 0) {
            errors.push(Error::invalid(
                &capacity_path.key(name),
                capacity.to_string(),
                NOT_A_QUANTITY,
            ));
        }
    }
    errors.append(validate_health_status(
        status,
        &status_path.child("healthStatus"),
    ));
    let statuses_path = status_path.child("allocatedResourceStatuses");
    for (name, value) in string_map(status, "allocatedResourceStatuses") {
        errors.append(validate_resource_key(name, &statuses_path));
        if !RESIZE_STATUSES.contains(&value) {
            errors.push(Error::not_supported(&statuses_path, name, &RESIZE_STATUSES));
        }
    }
    let allocated_path = status_path.child("allocatedResources");
    for (name, value) in map(status, "allocatedResources") {
        let key_errors = validate_resource_key(name, &allocated_path);
        if !key_errors.is_empty() {
            errors.append(key_errors);
            continue;
        }
        let Some(allocated) = quantity(value) else {
            continue;
        };
        if allocated.sign() < 0 {
            errors.push(Error::invalid(
                &allocated_path.key(name),
                allocated.to_string(),
                NOT_A_QUANTITY,
            ));
        } else {
            errors.append(validate_quantity_value(
                STORAGE,
                &allocated,
                &allocated_path.key(name),
            ));
        }
    }
    errors
}

/// Access modes the way a table shows them.
pub(super) fn access_modes_cell(holder: &Value) -> String {
    [
        ("ReadWriteOnce", "RWO"),
        ("ReadOnlyMany", "ROX"),
        ("ReadWriteMany", "RWX"),
        ("ReadWriteOncePod", "RWOP"),
    ]
    .iter()
    .filter(|(mode, _)| strings(holder, "accessModes").any(|m| m == *mode))
    .map(|(_, short)| *short)
    .collect::<Vec<_>>()
    .join(",")
}

/// The phase cell of a claim or volume, which deletion overrides.
pub(super) fn phase_cell(object: &Value) -> Value {
    if object.pointer("/metadata/deletionTimestamp").is_some() {
        return "Terminating".into();
    }
    at(object, "status/phase")
        .cloned()
        .unwrap_or_else(|| "".into())
}

/// The cell for an optional spec field that tables show as `<unset>` when absent.
pub(super) fn optional_cell(object: &Value, key: &str) -> Value {
    at(object, &format!("spec/{key}"))
        .cloned()
        .unwrap_or_else(|| "<unset>".into())
}

/// The class cell: the legacy annotation wins over the spec field.
pub(super) fn class_cell(object: &Value) -> Value {
    class_annotation(object)
        .or_else(|| storage_class(object))
        .unwrap_or_default()
        .into()
}

impl Strategy for PersistentVolumeClaim {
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
        const COLUMNS: [Column; 9] = [
            NAME_COLUMN,
            Column::new(
                "Status",
                "string",
                "phase represents the current phase of PersistentVolumeClaim.",
            ),
            Column::new(
                "Volume",
                "string",
                "volumeName is the binding reference to the PersistentVolume backing this claim.",
            ),
            Column::new(
                "Capacity",
                "string",
                "capacity represents the actual resources of the underlying volume.",
            ),
            Column::new(
                "Access Modes",
                "string",
                "accessModes contains the actual access modes the volume backing the PVC has. \
                 More info: \
                 https://kubernetes.io/docs/concepts/storage/persistent-volumes#access-modes-1",
            ),
            Column::new("StorageClass", "string", "StorageClass of the pvc"),
            Column::new(
                "VolumeAttributesClass",
                "string",
                "VolumeAttributesClass of the pvc",
            ),
            AGE_COLUMN,
            Column::new(
                "VolumeMode",
                "string",
                "volumeMode defines what type of volume is required by the claim. Value of \
                 Filesystem is implied when not included in claim spec.",
            )
            .wide(),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let volume = at(object, "spec/volumeName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let (capacity, modes) = if volume.is_empty() {
            (String::new(), String::new())
        } else {
            let empty = Value::Null;
            (
                at(object, "status/capacity/storage")
                    .and_then(quantity)
                    .unwrap_or_default()
                    .to_string(),
                access_modes_cell(field(object, "status").unwrap_or(&empty)),
            )
        };
        vec![
            phase_cell(object),
            volume.into(),
            capacity.into(),
            modes.into(),
            class_cell(object),
            optional_cell(object, "volumeAttributesClassName"),
            optional_cell(object, "volumeMode"),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object);
        if let Some(spec) = existing_mut(object, "spec") {
            reconcile_data_sources(spec, None);
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        set_defaults(object);
        if ctx.subresource == Some("status") {
            if !CSI_VOLUME_HEALTH
                && at(old, "status/healthStatus").is_none()
                && let Some(status) = existing_mut(object, "status")
            {
                remove(status, "healthStatus");
            }
        } else if let Some(spec) = existing_mut(object, "spec") {
            reconcile_data_sources(spec, field(old, "spec"));
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let empty = Value::Null;
        validate_claim_spec(
            field(object, "spec").unwrap_or(&empty),
            &Path::new("spec"),
            SpecOptions::default(),
        )
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return validate_status_update(object);
        }
        let empty = Value::Null;
        let mut errors = validate_claim_spec(
            field(object, "spec").unwrap_or(&empty),
            &Path::new("spec"),
            claim_options(Some(old)),
        );
        errors.append(validate_spec_update(object, old));
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::super::super::{Registry, WriteOptions};
    use super::*;

    fn good_spec() -> Value {
        json!({
            "selector": {"matchExpressions": [{"key": "key2", "operator": "Exists"}]},
            "accessModes": ["ReadWriteOnce", "ReadOnlyMany"],
            "resources": {"requests": {"storage": "10G"}},
            "storageClassName": "valid",
        })
    }

    fn tweaked(tweak: impl FnOnce(&mut Value)) -> Value {
        let mut spec = good_spec();
        tweak(&mut spec);
        spec
    }

    fn spec_errors(spec: &Value) -> Vec<String> {
        validate_claim_spec(spec, &Path::new("spec"), SpecOptions::default())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn claim_specs() {
        let valid = [
            good_spec(),
            tweaked(|s| s["volumeAttributesClassName"] = "valid".into()),
            tweaked(|s| s["volumeAttributesClassName"] = "".into()),
            tweaked(|s| s["storageClassName"] = "".into()),
            tweaked(|s| s["volumeMode"] = "Block".into()),
            tweaked(|s| s["accessModes"] = json!(["ReadWriteOncePod"])),
            tweaked(|s| s["selector"] = json!({"matchLabels": {"a": "b"}})),
            tweaked(|s| {
                s["dataSource"] = json!({"kind": "PersistentVolumeClaim", "name": "other"});
            }),
            tweaked(|s| {
                s["dataSource"] = json!({"apiGroup": "snapshot.storage.k8s.io", "kind": "VolumeSnapshot", "name": "snap"});
                s["dataSourceRef"] = s["dataSource"].clone();
            }),
            tweaked(
                |s| s["dataSourceRef"] = json!({"apiGroup": "example.com", "kind": "Thing", "name": "x", "namespace": "ns"}),
            ),
        ];
        for spec in &valid {
            assert_eq!(spec_errors(spec), [""; 0], "{spec}");
        }
        let invalid: Vec<(&str, Value, &[&str])> = vec![
            (
                "with-read-write-once-pod-and-others",
                tweaked(|s| s["accessModes"] = json!(["ReadWriteOncePod", "ReadWriteMany"])),
                &[
                    "spec.accessModes: Forbidden: may not use ReadWriteOncePod with other access modes",
                ],
            ),
            (
                "invalid-claim-zero-capacity",
                tweaked(|s| s["resources"]["requests"]["storage"] = "0G".into()),
                &["spec.resources[storage]: Invalid value: \"0\": must be greater than zero"],
            ),
            (
                "invalid-label-selector",
                tweaked(
                    |s| s["selector"]["matchExpressions"][0] = json!({"key": "key2", "operator": "InvalidOp", "values": ["value1", "value2"]}),
                ),
                &[
                    "spec.selector.matchExpressions[0].operator: Invalid value: \"InvalidOp\": not a valid selector operator",
                ],
            ),
            (
                "invalid-accessmode",
                tweaked(|s| s["accessModes"] = json!(["fakemode"])),
                &[
                    "spec.accessModes: Unsupported value: \"fakemode\": supported values: \"ReadOnlyMany\", \"ReadWriteMany\", \"ReadWriteOnce\", \"ReadWriteOncePod\"",
                ],
            ),
            (
                "no-access-modes",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("accessModes");
                }),
                &["spec.accessModes: Required value: at least 1 access mode is required"],
            ),
            (
                "no-resource-requests",
                tweaked(|s| {
                    s.as_object_mut().unwrap().remove("resources");
                }),
                &["spec.resources[storage]: Required value"],
            ),
            (
                "invalid-resource-requests",
                tweaked(|s| s["resources"] = json!({"requests": {"memory": "10G"}})),
                &["spec.resources[storage]: Required value"],
            ),
            (
                "negative-storage-request",
                tweaked(|s| s["resources"]["requests"]["storage"] = "-10G".into()),
                &["spec.resources[storage]: Invalid value: \"-10G\": must be greater than zero"],
            ),
            (
                "invalid-storage-class-name",
                tweaked(|s| s["storageClassName"] = "-invalid-".into()),
                &[
                    "spec.storageClassName: Invalid value: \"-invalid-\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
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
                "mismatch-data-source-and-ref",
                tweaked(|s| {
                    s["dataSource"] = json!({"kind": "PersistentVolumeClaim", "name": "pvc1"});
                    s["dataSourceRef"] = json!({"kind": "PersistentVolumeClaim", "name": "pvc2"});
                }),
                &["spec: Invalid value: \"spec.dataSource\": must match dataSourceRef"],
            ),
            (
                "data-source-next-to-a-namespaced-ref",
                tweaked(|s| {
                    s["dataSource"] = json!({"kind": "PersistentVolumeClaim", "name": "pvc1"});
                    s["dataSourceRef"] =
                        json!({"kind": "PersistentVolumeClaim", "name": "pvc1", "namespace": "ns"});
                }),
                &[
                    "spec: Invalid value: \"spec.dataSource\": may not be specified when dataSourceRef.namespace is specified",
                ],
            ),
            (
                "invalid-apigroup-in-data-source",
                tweaked(|s| {
                    s["dataSource"] = json!({"apiGroup": "Foo.bar/", "kind": "Thing", "name": "x"});
                }),
                &[
                    "spec.dataSource.apiGroup: Invalid value: \"Foo.bar/\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ],
            ),
            (
                "invalid-apigroup-in-data-source-ref",
                tweaked(|s| {
                    s["dataSourceRef"] =
                        json!({"apiGroup": "Foo.bar/", "kind": "Thing", "name": "x"});
                })
                .clone(),
                &[
                    "spec.dataSourceRef.apiGroup: Invalid value: \"Foo.bar/\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ],
            ),
            (
                "data-source-of-the-core-group-that-is-no-claim",
                tweaked(|s| s["dataSource"] = json!({"kind": "Pod"})),
                &[
                    "spec.dataSource.name: Required value",
                    "spec.dataSource: Invalid value: \"Pod\": must be 'PersistentVolumeClaim' when referencing the default apiGroup",
                ],
            ),
            (
                "invalid-volume-attributes-class-name",
                tweaked(|s| s["volumeAttributesClassName"] = "-invalid-".into()),
                &[
                    "spec.volumeAttributesClassName: Invalid value: \"-invalid-\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                ],
            ),
        ];
        for (name, spec, expected) in invalid {
            assert_eq!(spec_errors(&spec), expected, "{name}");
        }
        let tolerant = SpecOptions {
            allow_invalid_label_value_in_selector: true,
            allow_invalid_api_group_in_data_source_or_ref: true,
        };
        let stored = tweaked(|s| {
            s["selector"] =
                json!({"matchExpressions": [{"key": "a", "operator": "In", "values": ["-bad-"]}]});
            s["dataSourceRef"] = json!({"apiGroup": "Foo.bar/", "kind": "Thing", "name": "x"});
        });
        assert_eq!(spec_errors(&stored).len(), 2);
        assert!(validate_claim_spec(&stored, &Path::new("spec"), tolerant).is_empty());
        let old = json!({"spec": stored});
        let options = claim_options(Some(&old));
        assert!(options.allow_invalid_label_value_in_selector);
        assert!(options.allow_invalid_api_group_in_data_source_or_ref);
        assert!(template_options(Some(&old)).allow_invalid_label_value_in_selector);
        assert!(!template_options(None).allow_invalid_label_value_in_selector);
    }

    #[test]
    fn claim_templates() {
        let errors = |meta: Value| -> Vec<String> {
            let template = json!({"metadata": meta, "spec": good_spec()});
            validate_claim_template(&template, &Path::new("t"), SpecOptions::default())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(errors(json!({})), [""; 0]);
        assert_eq!(
            errors(
                json!({"labels": {"apps.kubernetes.io/name": "test"}, "annotations": {"foo": "bar"}})
            ),
            [""; 0]
        );
        for (name, meta) in [
            ("name", json!({"name": "foo"})),
            ("namespace", json!({"namespace": "ns"})),
            ("generateName", json!({"generateName": "pvc-"})),
            (
                "uid",
                json!({"uid": "ac051fac-2ead-46d9-b8b4-4e0fbeb7455d"}),
            ),
            ("resourceVersion", json!({"resourceVersion": "1"})),
            ("generation", json!({"generation": 100})),
            (
                "creationTimestamp",
                json!({"creationTimestamp": "2026-01-01T00:00:00Z"}),
            ),
            (
                "deletionGracePeriodSeconds",
                json!({"deletionGracePeriodSeconds": 10}),
            ),
            (
                "ownerReferences",
                json!({"ownerReferences": [{"apiVersion": "v1", "kind": "pod", "name": "foo", "uid": "u"}]}),
            ),
            ("finalizers", json!({"finalizers": ["example.com/foo"]})),
            (
                "managedFields",
                json!({"managedFields": [{"manager": "foo"}]}),
            ),
        ] {
            assert_eq!(
                errors(meta),
                [format!("t.metadata.{name}: Forbidden: cannot be set")],
                "{name}"
            );
        }
        assert_eq!(
            errors(json!({"labels": {"hello-world": "hyphen not allowed"}})).len(),
            1
        );
        assert_eq!(
            errors(json!({"annotations": {"hello world": "x"}})).len(),
            1
        );
        assert_eq!(
            errors(json!({"generation": 0, "name": "", "finalizers": []})),
            [""; 0]
        );
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "reads better at the call sites"
    )]
    fn claim(spec: Value) -> Value {
        json!({"metadata": {"name": "c", "namespace": "ns", "resourceVersion": "1"}, "spec": spec})
    }

    fn update_errors(new: &Value, old: &Value) -> Vec<String> {
        validate_spec_update(new, old)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    const SPEC_IMMUTABLE: &str = "spec: Forbidden: spec is immutable after creation except \
                                  resources.requests and volumeAttributesClassName for bound claims";

    #[test]
    fn claim_updates() {
        let unbound = || claim(tweaked(|s| s["volumeMode"] = "Filesystem".into()));
        let bound = |tweak: &dyn Fn(&mut Value)| {
            let mut bound = unbound();
            bound["spec"]["volumeName"] = "volume".into();
            bound["status"] = json!({"phase": "Bound", "capacity": {"storage": "10G"}});
            tweak(&mut bound);
            bound
        };
        let with = |mut claim: Value, pointer: &str, value: Value| {
            *claim.pointer_mut(pointer).unwrap() = value;
            claim
        };
        let set = |mut claim: Value, key: &str, value: Value| {
            claim["spec"][key] = value;
            claim
        };

        assert_eq!(update_errors(&unbound(), &unbound()), [""; 0]);
        // Binding sets the volume name once.
        assert_eq!(
            update_errors(&set(unbound(), "volumeName", "volume".into()), &unbound()),
            [""; 0]
        );
        assert_eq!(
            update_errors(
                &set(bound(&|_| {}), "volumeName", "other".into()),
                &bound(&|_| {})
            ),
            [SPEC_IMMUTABLE]
        );
        assert_eq!(
            update_errors(
                &set(unbound(), "accessModes", json!(["ReadWriteMany"])),
                &unbound()
            ),
            [SPEC_IMMUTABLE]
        );
        // The same size written differently is no change.
        assert_eq!(
            update_errors(
                &with(
                    unbound(),
                    "/spec/resources/requests/storage",
                    "10000M".into()
                ),
                &unbound()
            ),
            [""; 0]
        );
        // Only bound claims resize.
        assert_eq!(
            update_errors(
                &with(unbound(), "/spec/resources/requests/storage", "15G".into()),
                &unbound()
            ),
            [SPEC_IMMUTABLE]
        );
        let grown = with(
            bound(&|_| {}),
            "/spec/resources/requests/storage",
            "15G".into(),
        );
        assert_eq!(update_errors(&grown, &bound(&|_| {})), [""; 0]);
        assert_eq!(
            update_errors(
                &with(
                    bound(&|_| {}),
                    "/spec/resources/requests/storage",
                    "5G".into()
                ),
                &bound(&|_| {})
            ),
            [
                "spec.resources.requests.storage: Forbidden: field can not be less than status.capacity"
            ]
        );
        // Shrinking back is allowed down to what the volume has, exclusively.
        assert_eq!(
            update_errors(
                &with(
                    bound(&|_| {}),
                    "/spec/resources/requests/storage",
                    "12G".into()
                ),
                &grown
            ),
            [""; 0]
        );
        assert_eq!(
            update_errors(&bound(&|_| {}), &grown),
            [
                "spec.resources.requests.storage: Forbidden: field can not be less than status.capacity"
            ]
        );

        // Volume mode.
        assert_eq!(
            update_errors(&set(unbound(), "volumeMode", "Block".into()), &unbound()),
            [
                SPEC_IMMUTABLE,
                "volumeMode: Invalid value: \"Block\": field is immutable"
            ]
        );

        // Storage class: from the annotation to the field, and from nothing to a class.
        let no_class = || {
            claim(tweaked(|s| {
                s.as_object_mut().unwrap().remove("storageClassName");
            }))
        };
        let annotated = |class: &str| {
            let mut claim = no_class();
            claim["metadata"]["annotations"] = json!({BETA_STORAGE_CLASS_ANNOTATION: class});
            claim
        };
        assert_eq!(
            update_errors(
                &set(annotated("fast"), "storageClassName", "fast".into()),
                &annotated("fast")
            ),
            [""; 0]
        );
        assert_eq!(
            update_errors(
                &set(no_class(), "storageClassName", "fast".into()),
                &annotated("fast")
            ),
            [""; 0]
        );
        assert_eq!(
            update_errors(
                &set(annotated("fast"), "storageClassName", "slow".into()),
                &annotated("fast")
            ),
            [SPEC_IMMUTABLE]
        );
        assert_eq!(
            update_errors(
                &set(annotated("slow"), "storageClassName", "fast".into()),
                &annotated("fast")
            ),
            [
                "metadata.annotations.volume.beta.kubernetes.io/storage-class: Invalid value: \
                 \"slow\": field is immutable",
            ]
        );
        assert_eq!(
            update_errors(
                &set(no_class(), "storageClassName", "fast".into()),
                &no_class()
            ),
            [""; 0]
        );
        assert_eq!(
            update_errors(
                &no_class(),
                &set(no_class(), "storageClassName", "fast".into())
            ),
            [SPEC_IMMUTABLE]
        );
        assert_eq!(
            update_errors(
                &set(unbound(), "storageClassName", "other".into()),
                &unbound()
            ),
            [SPEC_IMMUTABLE]
        );

        // VolumeAttributesClass: free on bound claims, fixed on others, never unset once applied.
        let class = |claim: Value, name: &str| set(claim, "volumeAttributesClassName", name.into());
        assert_eq!(
            update_errors(&class(bound(&|_| {}), "gold"), &bound(&|_| {})),
            [""; 0]
        );
        assert_eq!(
            update_errors(
                &class(bound(&|_| {}), "gold"),
                &class(bound(&|_| {}), "silver")
            ),
            [""; 0]
        );
        assert_eq!(
            update_errors(&class(unbound(), "gold"), &unbound()),
            [SPEC_IMMUTABLE]
        );
        let applied = |name: &str| {
            class(
                bound(&|c| c["status"]["currentVolumeAttributesClassName"] = "silver".into()),
                name,
            )
        };
        assert_eq!(
            update_errors(&bound(&|_| {}), &applied("silver")),
            [
                "spec.volumeAttributesClassName: Forbidden: update to nil is forbidden when \
              status.currentVolumeAttributesClassName is not nil"
            ]
        );
        assert_eq!(
            update_errors(&class(bound(&|_| {}), ""), &applied("silver")),
            [
                "spec.volumeAttributesClassName: Forbidden: update to empty string is forbidden when \
              status.currentVolumeAttributesClassName is not nil"
            ]
        );
        assert_eq!(update_errors(&applied("gold"), &applied("silver")), [""; 0]);
    }

    #[test]
    fn claim_status_updates() {
        let errors = |status: Value| -> Vec<String> {
            let mut claim = claim(good_spec());
            claim["status"] = status;
            validate_status_update(&claim)
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            errors(json!({"phase": "Bound", "capacity": {"storage": "10G"}})),
            [""; 0]
        );
        assert_eq!(
            errors(
                json!({"allocatedResources": {"storage": "10G", "example.com/foo": "1"},
                          "allocatedResourceStatuses": {"storage": "ControllerResizeInfeasible"}})
            ),
            [""; 0]
        );
        assert_eq!(
            errors(json!({"capacity": {"storage": "-10G"}})),
            [
                "status.capacity[storage]: Invalid value: \"-10G\": must be a valid resource quantity"
            ]
        );
        assert_eq!(
            errors(json!({"allocatedResourceStatuses": {"storage": "Nope"}})),
            [
                "status.allocatedResourceStatuses: Unsupported value: \"storage\": supported values: \
              \"ControllerResizeInProgress\", \"ControllerResizeInfeasible\", \
              \"NodeResizeInProgress\", \"NodeResizeInfeasible\", \"NodeResizePending\""
            ]
        );
        assert_eq!(
            errors(json!({"allocatedResourceStatuses": {"memory": "NodeResizePending"}})),
            [
                "status.allocatedResourceStatuses: Unsupported value: \"memory\": supported values: \
              \"storage\""
            ]
        );
        assert_eq!(
            errors(json!({"allocatedResources": {"cpu": "1", "storage": "-1"}})),
            [
                "status.allocatedResources: Unsupported value: \"cpu\": supported values: \
                 \"storage\"",
                "status.allocatedResources[storage]: Invalid value: \"-1\": must be a valid \
                 resource quantity",
            ]
        );
        assert_eq!(
            errors(json!({"healthStatus": {"healthConditions": [{"reason": "Fine"}, {"reason": "not fine"}, {}]}})).len(),
            1
        );
        let mut bare = json!({"metadata": {"name": "c"}, "spec": {}});
        bare["status"] = json!({});
        assert_eq!(
            validate_status_update(&bare)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "resourceVersion: Required value",
                "Spec.accessModes: Required value"
            ]
        );
    }

    #[test]
    fn data_sources_are_reconciled() {
        let reconciled = |mut spec: Value, old: Option<Value>| {
            reconcile_data_sources(&mut spec, old.as_ref());
            spec
        };
        let claim_source = json!({"kind": "PersistentVolumeClaim", "name": "a"});
        let custom = json!({"apiGroup": "example.com", "kind": "Thing", "name": "a"});
        assert_eq!(
            reconciled(json!({"dataSource": claim_source}), None),
            json!({"dataSource": claim_source, "dataSourceRef": claim_source})
        );
        assert_eq!(reconciled(json!({"dataSource": custom}), None), json!({}));
        assert_eq!(
            reconciled(json!({"dataSourceRef": custom}), None),
            json!({"dataSource": custom, "dataSourceRef": custom})
        );
        assert_eq!(
            reconciled(
                json!({"dataSource": custom}),
                Some(json!({"dataSource": custom}))
            ),
            json!({"dataSource": custom, "dataSourceRef": custom})
        );
        let namespaced =
            json!({"kind": "PersistentVolumeClaim", "name": "a", "namespace": "other"});
        assert_eq!(
            reconciled(json!({"dataSourceRef": namespaced}), None),
            json!({})
        );
        assert_eq!(
            reconciled(
                json!({"dataSourceRef": namespaced}),
                Some(json!({"dataSourceRef": namespaced}))
            ),
            json!({"dataSourceRef": namespaced})
        );
    }

    #[test]
    fn cells_follow_the_binding() {
        let mut claim = claim(good_spec());
        claim["status"] = json!({"phase": "Pending"});
        assert_eq!(
            PersistentVolumeClaim.cells(&claim),
            ["Pending", "", "", "", "valid", "<unset>", "<unset>"].map(Value::from)
        );
        claim["spec"]["volumeName"] = "pv".into();
        claim["spec"]["volumeMode"] = "Block".into();
        claim["spec"]["volumeAttributesClassName"] = "gold".into();
        claim["metadata"]["annotations"] = json!({BETA_STORAGE_CLASS_ANNOTATION: "legacy"});
        claim["status"] = json!({"phase": "Bound", "capacity": {"storage": "10Gi"},
            "accessModes": ["ReadWriteOncePod", "ReadWriteMany", "ReadOnlyMany", "ReadWriteOnce", "ReadWriteOnce"]});
        assert_eq!(
            PersistentVolumeClaim.cells(&claim),
            [
                "Bound",
                "pv",
                "10Gi",
                "RWO,ROX,RWX,RWOP",
                "legacy",
                "gold",
                "Block"
            ]
            .map(Value::from)
        );
        claim["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z".into();
        assert_eq!(PersistentVolumeClaim.cells(&claim)[0], "Terminating");
        assert_eq!(PersistentVolumeClaim.field(&claim, "name"), "c");
    }

    static CLAIMS: GroupVersionResource =
        GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");

    #[tokio::test]
    async fn claims_through_the_registry() {
        let store = Store::open(
            Box::new(Memory::new()),
            Registry::store_config(Config::default()),
        )
        .unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let user = crate::registry::system_user("test");
        let scope = ResourceScope::namespaced(CLAIMS.clone(), "default");
        let parse = |bytes: &[u8]| -> Value { serde_json::from_slice(bytes).unwrap() };
        let body = json!({"metadata": {"name": "data"},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1.00001"}},
                     "dataSource": {"apiGroup": "example.com", "kind": "Thing", "name": "x"}},
            "status": {"phase": "Bound"}});
        let created = registry
            .create(
                &user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(created["status"], json!({"phase": "Pending"}));
        assert_eq!(created["spec"]["volumeMode"], "Filesystem");
        assert_eq!(created["spec"]["resources"]["requests"]["storage"], "1001m");
        assert!(created["spec"].get("dataSource").is_none());
        assert!(created["metadata"].get("generation").is_none());

        let invalid = json!({"metadata": {"name": "bad"}, "spec": {}});
        let refused = registry
            .create(
                &user,
                &scope,
                invalid.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);

        let at = scope.object("data");
        let mut bound = created.clone();
        bound["spec"]["volumeName"] = "pv".into();
        let bound = registry
            .update(
                &user,
                &at,
                bound.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(bound["spec"]["volumeName"], "pv");

        let mut resized = bound.clone();
        resized["spec"]["resources"]["requests"]["storage"] = "2".into();
        let refused = registry
            .update(
                &user,
                &at,
                resized.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);

        let mut status = bound.clone();
        status["status"] =
            json!({"phase": "Bound", "capacity": {"storage": "2"}, "healthStatus": {}});
        status["spec"]["volumeName"] = "ignored".into();
        let reported = registry
            .update(
                &user,
                &at.clone().subresource("status"),
                status.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(
            reported["status"],
            json!({"phase": "Bound", "capacity": {"storage": "2"}})
        );
        assert_eq!(reported["spec"]["volumeName"], "pv");

        let mut resized = reported.clone();
        resized["spec"]["resources"]["requests"]["storage"] = "3".into();
        let resized = registry
            .update(
                &user,
                &at,
                resized.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
            .unwrap();
        assert_eq!(resized["spec"]["resources"]["requests"]["storage"], "3");
    }
}
