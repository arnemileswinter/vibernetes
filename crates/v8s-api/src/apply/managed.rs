//! Field ownership as objects carry it: the `managedFields` entries of the
//! object metadata, kept up to date on every write.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::path::{PathElement, path_string};
use super::set::Set;
use super::typed;
use super::types::TypeRef;
use super::update::{
    Conflict, ConvertError, Converter, Held, Managers, Typed, UpdateError, Updater, VersionedSet,
};
use crate::gofmt::{self, quote};
use crate::schema::Schema;
use crate::status::{Reason, Status, StatusCause};
use crate::time::Time;

const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";
const MAX_ANNOTATIONS_BYTES: usize = 256 * 1024;
/// How many managers that only update are remembered one by one; older ones
/// are folded into one entry per version.
const MAX_UPDATE_MANAGERS: usize = 10;
const CURRENT: &str = "current-operation";

/// Why an object could not be converted to another version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversionError {
    /// The version is not served any more.
    UnknownVersion,
    Failed(String),
}

/// An object at another version of its API.
pub struct Converted<'a> {
    pub object: Value,
    /// `None` for a kind without schema.
    pub schema: Option<Schema<'a>>,
}

/// Converts objects of one kind between the versions of its API. Field
/// ownership is recorded at the version of the request that wrote the
/// fields, and compared at that version.
pub trait VersionConverter<'a> {
    /// # Errors
    ///
    /// The version is unknown or the object does not convert.
    fn convert(&self, object: &Value, api_version: &str) -> Result<Converted<'a>, ConversionError>;
}

/// The result of tracking an update: the object with its `managedFields`.
/// If tracking failed the object keeps the entries of the live object and
/// `error` says why.
#[derive(Debug, Clone, PartialEq)]
pub struct Updated {
    pub object: Value,
    pub error: Option<String>,
}

/// Tracks field ownership for the objects of one kind at one version.
pub struct FieldManager<'a> {
    ty: TypeRef<'a>,
    api_version: &'a str,
    kind: &'a str,
    subresource: &'a str,
    reset_fields: Option<&'a BTreeMap<String, Set>>,
    converter: Option<&'a dyn VersionConverter<'a>>,
    zero: Value,
    pub(super) max_update_managers: usize,
}

#[derive(Clone, Default)]
struct Managed {
    fields: Managers,
    /// When each manager last changed what it owns, as stored.
    times: BTreeMap<String, Option<String>>,
}

enum ApplyError {
    Status(Status),
    Conflicts(Vec<Conflict>),
    Failed(String),
}

fn text<'v>(object: &'v Value, path: &[&str]) -> &'v str {
    path.iter()
        .try_fold(object, |at, key| at.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn managed_fields(object: &Value) -> Option<&Value> {
    object.get("metadata")?.get("managedFields")
}

fn set_managed_fields(object: &mut Value, entries: Option<Value>) {
    let Some(object) = object.as_object_mut() else {
        return;
    };
    match entries {
        Some(entries) => {
            let metadata = object
                .entry("metadata")
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(metadata) = metadata.as_object_mut() {
                metadata.insert("managedFields".to_owned(), entries);
            }
        }
        None => {
            if let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) {
                metadata.remove("managedFields");
            }
        }
    }
}

/// `group/version, Kind=kind` of an object.
fn kind_of(object: &Value) -> String {
    let api_version = text(object, &["apiVersion"]);
    let kind = text(object, &["kind"]);
    match api_version.split('/').collect::<Vec<_>>().as_slice() {
        [version] => format!("/{version}, Kind={kind}"),
        [group, version] => format!("{group}/{version}, Kind={kind}"),
        _ => "/, Kind=".to_owned(),
    }
}

/// `namespace/name; kind` of an object, for messages.
fn described(object: &Value) -> String {
    format!(
        "{}/{}; {}",
        text(object, &["metadata", "namespace"]),
        text(object, &["metadata", "name"]),
        kind_of(object)
    )
}

/// The key a manager's fields are kept under: what identifies its entry.
fn identifier(manager: &str, operation: &str, api_version: &str, subresource: &str) -> String {
    let mut out = String::from("{");
    for (name, value) in [
        ("manager", manager),
        ("operation", operation),
        ("apiVersion", api_version),
        ("subresource", subresource),
    ] {
        if value.is_empty() {
            continue;
        }
        if out.len() > 1 {
            out.push(',');
        }
        gofmt::write_json_string(name, &mut out);
        out.push(':');
        gofmt::write_json_string(value, &mut out);
    }
    out.push('}');
    out
}

/// A manager as conflict messages name it.
fn manager_name(identifier: &str) -> String {
    let Ok(entry) = serde_json::from_str::<Value>(identifier) else {
        return quote(identifier);
    };
    let mut name = quote(text(&entry, &["manager"]));
    let subresource = text(&entry, &["subresource"]);
    if !subresource.is_empty() {
        name = format!("{name} with subresource {}", quote(subresource));
    }
    if text(&entry, &["operation"]) == "Update" {
        name = format!("{name} using {}", text(&entry, &["apiVersion"]));
    }
    name
}

fn conflict_status(conflicts: &[Conflict]) -> Status {
    let causes = conflicts
        .iter()
        .map(|conflict| StatusCause {
            cause_type: "FieldManagerConflict".to_owned(),
            message: format!("conflict with {}", manager_name(&conflict.manager)),
            field: path_string(&conflict.path),
        })
        .collect();
    let message = if let [only] = conflicts {
        format!(
            "Apply failed with 1 conflict: conflict with {}: {}",
            manager_name(&only.manager),
            path_string(&only.path)
        )
    } else {
        let mut by_manager: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for conflict in conflicts {
            by_manager
                .entry(&conflict.manager)
                .or_default()
                .push(format!("- {}", path_string(&conflict.path)));
        }
        let mut lines = Vec::new();
        for (manager, paths) in by_manager {
            lines.push(format!("conflicts with {}:", manager_name(manager)));
            lines.extend(paths);
        }
        format!(
            "Apply failed with {} conflicts: {}",
            conflicts.len(),
            lines.join("\n")
        )
    };
    Status::apply_conflict(causes, message)
}

/// An error that is not an API status reaches the client as is.
pub(crate) fn unclassified(message: String) -> Status {
    Status {
        code: 500,
        reason: Reason::Unknown,
        message,
        details: None,
    }
}

fn seconds(time: Option<&str>) -> i64 {
    time.and_then(|time| time.parse::<Time>().ok())
        .map_or(0, Time::unix)
}

fn decode(entries: Option<&Value>) -> Result<Managed, String> {
    let mut managed = Managed::default();
    let entries = match entries {
        None | Some(Value::Null) => return Ok(managed),
        Some(Value::Array(entries)) => entries,
        Some(_) => return Err("managedFields must be a list".to_owned()),
    };
    for (at, entry) in entries.iter().enumerate() {
        let operation = text(entry, &["operation"]);
        if operation != "Apply" && operation != "Update" {
            return Err("operation must be `Apply` or `Update`".to_owned());
        }
        let api_version = text(entry, &["apiVersion"]);
        if api_version.is_empty() {
            return Err("apiVersion must not be empty".to_owned());
        }
        match text(entry, &["fieldsType"]) {
            "FieldsV1" => {}
            "" => return Err(format!("missing fieldsType in managed fields entry {at}")),
            other => {
                return Err(format!(
                    "invalid fieldsType {} in managed fields entry {at}",
                    quote(other)
                ));
            }
        }
        let applied = operation == "Apply";
        let id = identifier(
            text(entry, &["manager"]),
            operation,
            if applied { "" } else { api_version },
            text(entry, &["subresource"]),
        );
        let set = Set::from_fields_v1(entry.get("fieldsV1").unwrap_or(&Value::Null))
            .map_err(|e| format!("error decoding versioned set: error decoding set: {e}"))?;
        managed.times.insert(
            id.clone(),
            entry.get("time").and_then(Value::as_str).map(str::to_owned),
        );
        managed.fields.insert(
            id,
            VersionedSet {
                set,
                api_version: api_version.to_owned(),
                applied,
            },
        );
    }
    Ok(managed)
}

/// The entries to store: applied before updated, then oldest first.
fn encode(managed: &Managed) -> Option<Value> {
    if managed.fields.is_empty() {
        return None;
    }
    let mut entries: Vec<(Vec<String>, i64, Value)> = Vec::with_capacity(managed.fields.len());
    for (id, owned) in &managed.fields {
        let identity: Value = serde_json::from_str(id).unwrap_or_default();
        let operation = if owned.applied {
            "Apply"
        } else {
            text(&identity, &["operation"])
        };
        let manager = text(&identity, &["manager"]);
        let subresource = text(&identity, &["subresource"]);
        let time = managed.times.get(id).and_then(Option::as_deref);
        let mut entry = Map::new();
        for (name, value) in [
            ("manager", manager),
            ("operation", operation),
            ("apiVersion", owned.api_version.as_str()),
            ("time", time.unwrap_or_default()),
            ("fieldsType", "FieldsV1"),
            ("subresource", subresource),
        ] {
            if !value.is_empty() {
                entry.insert(name.to_owned(), Value::from(value));
            }
        }
        entry.insert("fieldsV1".to_owned(), owned.set.to_fields_v1());
        entries.push((
            vec![
                operation.to_owned(),
                manager.to_owned(),
                owned.api_version.clone(),
                subresource.to_owned(),
            ],
            seconds(time),
            Value::Object(entry),
        ));
    }
    entries.sort_by(|a, b| (&a.0[0], a.1, &a.0[1..]).cmp(&(&b.0[0], b.1, &b.0[1..])));
    Some(Value::Array(
        entries.into_iter().map(|(_, _, entry)| entry).collect(),
    ))
}

/// A request that sends `managedFields: []` or one empty entry forgets all
/// ownership.
fn is_reset(entries: Option<&Value>) -> bool {
    match entries.and_then(Value::as_array).map(Vec::as_slice) {
        Some([]) => true,
        Some([Value::Object(only)]) => only.values().all(|value| match value {
            Value::Null => true,
            Value::String(s) => s.is_empty(),
            _ => false,
        }),
        _ => false,
    }
}

fn strip_set() -> Set {
    let field = PathElement::field;
    let mut set = Set::new();
    for name in ["apiVersion", "kind", "metadata"] {
        set.insert(&[field(name)]);
    }
    for name in [
        "name",
        "namespace",
        "creationTimestamp",
        "selfLink",
        "uid",
        "clusterName",
        "generation",
        "managedFields",
        "resourceVersion",
    ] {
        set.insert(&[field("metadata"), field(name)]);
    }
    set
}

/// Nobody owns the identity of an object.
fn strip(managed: &mut Managed, manager: &str) {
    if let Some(owned) = managed.fields.get_mut(manager) {
        owned.set = owned.set.difference(&strip_set());
        if owned.set.is_empty() {
            managed.fields.remove(manager);
        }
    }
}

fn last_applied(object: &Value) -> &str {
    text(object, &["metadata", "annotations", LAST_APPLIED])
}

/// The annotation value for `patch`: the patch without the annotation.
fn build_last_applied(patch: &Value) -> String {
    let mut patch = patch.clone();
    if let Some(annotations) = patch
        .get_mut("metadata")
        .and_then(|metadata| metadata.get_mut("annotations"))
        .and_then(Value::as_object_mut)
    {
        annotations.remove(LAST_APPLIED);
    }
    let mut encoded = gofmt::json(&patch);
    encoded.push('\n');
    encoded
}

fn set_last_applied(object: &mut Value, value: String) {
    let Some(annotations) = object
        .get_mut("metadata")
        .and_then(|metadata| metadata.get_mut("annotations"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    annotations.insert(LAST_APPLIED.to_owned(), Value::String(value));
    let size: usize = annotations
        .iter()
        .map(|(key, value)| key.len() + value.as_str().map_or(0, str::len))
        .sum();
    if size > MAX_ANNOTATIONS_BYTES {
        annotations.remove(LAST_APPLIED);
    }
}

/// The object a new object of a built-in kind starts from: every field that
/// is serialised even when unset, with the value it then has.
#[must_use]
pub fn builtin_zero_object(schema: Schema<'_>) -> Value {
    let mut object = Map::new();
    for field in schema.fields() {
        let Some(default) = field.default() else {
            continue;
        };
        let value = match serde_json::from_str(default) {
            Ok(Value::Object(members)) if members.is_empty() => builtin_zero_object(field.schema()),
            Ok(value) => value,
            Err(_) => continue,
        };
        object.insert(field.name().to_owned(), value);
    }
    Value::Object(object)
}

struct Versions<'m, 'a>(&'m FieldManager<'a>);

impl<'a: 'v, 'v> Converter<'v> for Versions<'_, 'a> {
    fn convert(&self, object: &Typed<'v>, version: &str) -> Result<Typed<'v>, ConvertError> {
        if text(&object.value, &["apiVersion"]) == version {
            return Ok(object.clone());
        }
        let Some(converter) = self.0.converter else {
            return Err(ConvertError::MissingVersion);
        };
        match converter.convert(&object.value, version) {
            Ok(converted) => Ok(Typed {
                value: converted.object.into(),
                ty: converted.schema.map_or(TypeRef::Deduced, TypeRef::object),
            }),
            Err(ConversionError::UnknownVersion) => Err(ConvertError::MissingVersion),
            Err(ConversionError::Failed(reason)) => Err(ConvertError::Failed(reason)),
        }
    }
}

impl<'a> FieldManager<'a> {
    /// A manager for objects of `kind` written at `api_version`. Without a
    /// schema every list is owned as a whole and every map field by field.
    #[must_use]
    pub fn new(schema: Option<Schema<'a>>, api_version: &'a str, kind: &'a str) -> Self {
        Self {
            ty: schema.map_or(TypeRef::Deduced, TypeRef::object),
            api_version,
            kind,
            subresource: "",
            reset_fields: None,
            converter: None,
            zero: json!({"apiVersion": api_version, "kind": kind}),
            max_update_managers: MAX_UPDATE_MANAGERS,
        }
    }

    /// Writes go through this subresource; its entries are kept apart.
    #[must_use]
    pub fn with_subresource(mut self, subresource: &'a str) -> Self {
        self.subresource = subresource;
        self
    }

    /// Per API version, the fields a write through this endpoint cannot
    /// change and therefore does not come to own.
    #[must_use]
    pub fn with_reset_fields(mut self, fields: &'a BTreeMap<String, Set>) -> Self {
        self.reset_fields = Some(fields);
        self
    }

    /// Without a converter, what managers own at other versions is dropped.
    #[must_use]
    pub fn with_converter(mut self, converter: &'a dyn VersionConverter<'a>) -> Self {
        self.converter = Some(converter);
        self
    }

    /// The object a new object of the kind starts from, [`builtin_zero_object`]
    /// for a built-in kind. What a first apply finds in an object beyond it
    /// is recorded as owned by `before-first-apply`. Without one, that is
    /// every field.
    #[must_use]
    pub fn with_zero_object(mut self, zero: Value) -> Self {
        self.zero = zero;
        self
    }

    fn updater<'u, 'v>(
        &self,
        converter: &'u Versions<'u, 'a>,
        none: &'u BTreeMap<String, Set>,
    ) -> Updater<'u, 'v>
    where
        'a: 'v,
        'v: 'u,
    {
        Updater {
            converter,
            ignored: self.reset_fields.unwrap_or(none),
            return_input_on_noop: false,
        }
    }

    fn typed<'v>(&self, object: &'v Value) -> Typed<'v>
    where
        'a: 'v,
    {
        Typed {
            value: Held::Borrowed(object),
            ty: self.ty,
        }
    }

    /// The object to store after `manager` replaced `live` with `new`:
    /// `new` with `managedFields` that record what the manager changed.
    /// `live` is `None` when `new` is being created.
    #[must_use]
    pub fn update(
        &self,
        live: Option<&Value>,
        mut new: Value,
        manager: &str,
        now: Time,
    ) -> Updated {
        let live = live.unwrap_or(&self.zero);
        let managed = self.live_or_new(live, &new);
        set_managed_fields(&mut new, None);
        match self.track(live, &new, managed, manager, now) {
            Ok(managed) => {
                set_managed_fields(&mut new, encode(&managed));
                Updated {
                    object: new,
                    error: None,
                }
            }
            Err(error) => {
                set_managed_fields(&mut new, managed_fields(live).cloned());
                Updated {
                    object: new,
                    error: Some(error),
                }
            }
        }
    }

    /// The ownership to start from: what the request sends, if it sends any
    /// and does not go through a subresource, else what is stored.
    fn live_or_new(&self, live: &Value, new: &Value) -> Managed {
        let stored = || decode(managed_fields(live)).unwrap_or_default();
        if !self.subresource.is_empty() {
            return stored();
        }
        let sent = managed_fields(new);
        if is_reset(sent) {
            return Managed::default();
        }
        match decode(sent) {
            Ok(managed) if !managed.fields.is_empty() => managed,
            _ => stored(),
        }
    }

    /// An object that exists and has no `managedFields` is not tracked until
    /// something is applied to it.
    fn track(
        &self,
        live: &Value,
        new: &Value,
        managed: Managed,
        manager: &str,
        now: Time,
    ) -> Result<Managed, String> {
        if managed.fields.is_empty() && !text(live, &["metadata", "uid"]).is_empty() {
            return Ok(managed);
        }
        self.record_update(live, new, managed, manager, now)
    }

    fn record_update(
        &self,
        live: &Value,
        new: &Value,
        mut managed: Managed,
        manager: &str,
        now: Time,
    ) -> Result<Managed, String> {
        let manager = if manager.is_empty() {
            "unknown"
        } else {
            manager
        };
        let id = identifier(manager, "Update", self.api_version, self.subresource);

        typed::validate(self.ty, new, true).map_err(|e| {
            format!(
                "failed to convert new object ({}) to smd typed: {e}",
                described(new)
            )
        })?;
        typed::validate(self.ty, live, true).map_err(|e| {
            format!(
                "failed to convert live object ({}) to smd typed: {e}",
                described(live)
            )
        })?;
        let (converter, none) = (Versions(self), BTreeMap::new());
        let fields = std::mem::take(&mut managed.fields);
        managed.fields = self
            .updater(&converter, &none)
            .updated(
                &self.typed(live),
                &self.typed(new),
                self.api_version,
                fields,
                CURRENT,
            )
            .map_err(|e| {
                let reason = match e {
                    UpdateError::Failed(reason) => reason,
                    UpdateError::Conflicts(conflicts) => conflicts
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n"),
                };
                format!(
                    "failed to update ManagedFields ({}): {reason}",
                    described(new)
                )
            })?;
        strip(&mut managed, CURRENT);

        if let Some(changed) = managed.fields.remove(CURRENT) {
            let set = match managed.fields.get(&id) {
                Some(previous) => changed.set.union(&previous.set),
                None => changed.set,
            };
            managed.fields.insert(
                id.clone(),
                VersionedSet {
                    set,
                    api_version: changed.api_version,
                    applied: changed.applied,
                },
            );
            managed.times.insert(id, Some(now.to_string()));
        }
        self.cap(&mut managed);
        Ok(managed)
    }

    /// Folds the oldest managers that only update into one `ancient-changes`
    /// entry per version until no more than the maximum remain.
    fn cap(&self, managed: &mut Managed) {
        let mut updaters: Vec<(i64, String)> = managed
            .fields
            .iter()
            .filter(|(_, owned)| !owned.applied)
            .map(|(id, _)| {
                let time = managed.times.get(id).and_then(Option::as_deref);
                (seconds(time), id.clone())
            })
            .collect();
        let mut remaining = updaters.len();
        if remaining <= self.max_update_managers {
            return;
        }
        updaters.sort();
        let mut first_of_version: BTreeMap<String, String> = BTreeMap::new();
        for (_, id) in updaters {
            if remaining <= self.max_update_managers {
                break;
            }
            let Some(owned) = managed.fields.get(&id).cloned() else {
                continue;
            };
            let Some(first) = first_of_version.get(&owned.api_version) else {
                first_of_version.insert(owned.api_version.clone(), id);
                continue;
            };
            let bucket = identifier("ancient-changes", "Update", &owned.api_version, "");
            if !managed.fields.contains_key(&bucket)
                && let Some(oldest) = managed.fields.remove(first)
            {
                managed.fields.insert(bucket.clone(), oldest);
            }
            if let Some(folded) = managed.fields.get_mut(&bucket) {
                folded.set = owned.set.union(&folded.set);
                folded.applied = owned.applied;
            }
            managed.fields.remove(&id);
            remaining -= 1;
            let time = managed.times.get(&id).cloned().unwrap_or_default();
            managed.times.insert(bucket, time);
        }
    }

    /// Applies `patch`, the fields `manager` wants to own with the values
    /// it wants them to have, to `live`, or creates the object if there is
    /// none. Returns the object to store.
    ///
    /// # Errors
    ///
    /// 400 for a patch of another kind or with `managedFields`; 409 with the
    /// fields in conflict if another manager owns a field with a different
    /// value and `force` is not set; 500 for a patch that does not fit the
    /// schema.
    pub fn apply(
        &self,
        live: Option<&Value>,
        patch: &Value,
        manager: &str,
        force: bool,
        now: Time,
    ) -> Result<Value, Status> {
        let live = live.unwrap_or(&self.zero);
        let managed = decode(managed_fields(live))
            .map_err(|e| unclassified(format!("failed to decode managed fields: {e}")))?;
        let patch_kind = kind_of(patch);
        if patch_kind != kind_of(&json!({"apiVersion": self.api_version, "kind": self.kind})) {
            return Err(Status::bad_request(format!(
                "invalid object type: {patch_kind}"
            )));
        }
        let (mut object, managed) = self
            .apply_for_kubectl(live, patch, managed, manager, force, now)
            .map_err(|e| match e {
                ApplyError::Status(status) => status,
                ApplyError::Conflicts(conflicts) => conflict_status(&conflicts),
                ApplyError::Failed(message) => unclassified(message),
            })?;
        if manager == "kubectl" && !last_applied(&object).is_empty() {
            set_last_applied(&mut object, build_last_applied(patch));
        }
        set_managed_fields(&mut object, encode(&managed));
        Ok(object)
    }

    /// `kubectl` moving from client-side to server-side apply conflicts with
    /// its own earlier writes; where the live object still has what the
    /// last-applied annotation says, those conflicts are overridden.
    fn apply_for_kubectl(
        &self,
        live: &Value,
        patch: &Value,
        managed: Managed,
        manager: &str,
        force: bool,
        now: Time,
    ) -> Result<(Value, Managed), ApplyError> {
        if manager != "kubectl" {
            return self.record_apply(live, patch, managed, manager, force, now);
        }
        let conflicts = match self.record_apply(live, patch, managed.clone(), manager, force, now) {
            Err(ApplyError::Conflicts(conflicts)) => conflicts,
            other => return other,
        };
        let Some(allowed) = self.unchanged_since_last_applied(live) else {
            return Err(ApplyError::Conflicts(conflicts));
        };
        let remaining: Vec<Conflict> = conflicts
            .into_iter()
            .filter(|conflict| !allowed.has(&conflict.path))
            .collect();
        if !remaining.is_empty() {
            return Err(ApplyError::Conflicts(remaining));
        }
        self.record_apply(live, patch, managed, manager, true, now)
    }

    /// The fields of the last-applied annotation that the live object still
    /// has with the same value.
    fn unchanged_since_last_applied(&self, live: &Value) -> Option<Set> {
        let annotation = last_applied(live);
        if annotation.is_empty() {
            return None;
        }
        typed::validate(self.ty, live, false).ok()?;
        let last: Value = serde_json::from_str(annotation).ok()?;
        if !last.is_object()
            || text(&last, &["kind"]).is_empty()
            || text(&last, &["apiVersion"]) != self.api_version
        {
            return None;
        }
        typed::validate(self.ty, &last, false).ok()?;
        let set = typed::field_set(self.ty, &last).ok()?;
        let comparison = typed::compare(self.ty, &last, live).ok()?;
        Some(
            set.difference(&comparison.modified)
                .difference(&comparison.added)
                .difference(&comparison.removed),
        )
    }

    fn record_apply(
        &self,
        live: &Value,
        patch: &Value,
        mut managed: Managed,
        manager: &str,
        force: bool,
        now: Time,
    ) -> Result<(Value, Managed), ApplyError> {
        if managed.fields.is_empty() {
            managed = self
                .record_update(&self.zero, live, managed, "before-first-apply", now)
                .map_err(|e| {
                    ApplyError::Failed(format!("failed to create manager for existing fields: {e}"))
                })?;
        }
        let manager = if manager.is_empty() {
            "unknown"
        } else {
            manager
        };
        let id = identifier(manager, "Apply", "", self.subresource);

        if managed_fields(patch).is_some_and(Value::is_array) {
            return Err(ApplyError::Status(Status::bad_request(
                "metadata.managedFields must be nil",
            )));
        }
        typed::validate(self.ty, patch, false).map_err(|e| {
            ApplyError::Failed(format!(
                "failed to create typed patch object ({}): {e}",
                described(patch)
            ))
        })?;
        typed::validate(self.ty, live, true).map_err(|e| {
            ApplyError::Failed(format!(
                "failed to create typed live object ({}): {e}",
                described(live)
            ))
        })?;
        let (converter, none) = (Versions(self), BTreeMap::new());
        let fields = std::mem::take(&mut managed.fields);
        let (applied, fields) = self
            .updater(&converter, &none)
            .applied(
                &self.typed(live),
                &self.typed(patch),
                self.api_version,
                fields,
                &id,
                force,
            )
            .map_err(|e| match e {
                UpdateError::Conflicts(conflicts) => ApplyError::Conflicts(conflicts),
                UpdateError::Failed(reason) => ApplyError::Failed(reason),
            })?;
        managed.fields = fields;
        strip(&mut managed, &id);
        let object = match applied {
            Some(applied) if applied.value.is_object() => {
                managed.times.insert(id, Some(now.to_string()));
                applied.value.into_value()
            }
            Some(applied) => {
                return Err(ApplyError::Failed(format!(
                    "failed to convert value to unstructured for type {}",
                    gofmt::type_name(&applied.value)
                )));
            }
            None => {
                let mut unchanged = live.clone();
                set_managed_fields(&mut unchanged, None);
                unchanged
            }
        };
        Ok((object, managed))
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::schema::Tables;

    #[derive(Deserialize)]
    struct Failure {
        message: String,
        #[serde(default)]
        code: u16,
        #[serde(default)]
        causes: Vec<StatusCause>,
    }

    #[derive(Deserialize)]
    struct Case {
        op: String,
        group: String,
        version: String,
        kind: String,
        subresource: String,
        cap: usize,
        live: Value,
        obj: Value,
        manager: String,
        #[serde(default)]
        force: bool,
        now: String,
        out: Option<Value>,
        error: Option<Failure>,
    }

    #[test]
    fn zero_object_has_the_always_serialised_fields() {
        let schema = Tables::builtin().kind("apps", "v1", "Deployment").unwrap();
        assert_eq!(
            builtin_zero_object(schema),
            json!({
                "metadata": {},
                "spec": {"strategy": {}, "template": {"metadata": {}, "spec": {}}},
                "status": {},
            })
        );
    }

    #[test]
    fn conflicts_below_a_long_key_are_bounded() {
        let fields = FieldManager::new(None, "v1", "Test");
        let now = Time::from_unix(1_767_225_600);
        let status = |key: usize| {
            let config = |value: u32| {
                let below: Map<String, Value> =
                    (0..1000).map(|i| (format!("f{i}"), value.into())).collect();
                json!({"apiVersion": "v1", "kind": "Test", "k".repeat(key): below})
            };
            let live = fields.apply(None, &config(1), "a", false, now).unwrap();
            fields
                .apply(Some(&live), &config(2), "b", false, now)
                .unwrap_err()
        };
        assert_eq!(status(10).details.unwrap().causes.len(), 1000);
        let refused = status(20 << 10);
        assert_eq!((refused.code, refused.details), (500, None));
        assert!(
            refused.message.contains("too many fields"),
            "{}",
            refused.message.len()
        );
    }

    /// Every version has the same schema.
    struct SameSchema<'a>(Schema<'a>);

    impl<'a> VersionConverter<'a> for SameSchema<'a> {
        fn convert(&self, object: &Value, _: &str) -> Result<Converted<'a>, ConversionError> {
            Ok(Converted {
                object: object.clone(),
                schema: Some(self.0),
            })
        }
    }

    /// Every call the reference field manager tests make, replayed against
    /// the built-in schemas.
    #[test]
    fn reference_operations() {
        let cases: Vec<Case> = serde_json::from_str(include_str!("testdata/managed.json")).unwrap();
        let (mut applies, mut updates, mut failed) = (0, 0, Vec::new());
        for case in &cases {
            let schema = Tables::builtin()
                .kind(&case.group, &case.version, &case.kind)
                .unwrap_or_else(|| panic!("no schema for {}", case.kind));
            let api_version = if case.group.is_empty() {
                case.version.clone()
            } else {
                format!("{}/{}", case.group, case.version)
            };
            let converter = SameSchema(schema);
            let mut manager = FieldManager::new(Some(schema), &api_version, &case.kind)
                .with_subresource(&case.subresource)
                .with_converter(&converter);
            manager.max_update_managers = case.cap;
            let now: Time = case.now.parse().unwrap();
            let got = if case.op == "apply" {
                applies += 1;
                manager.apply(Some(&case.live), &case.obj, &case.manager, case.force, now)
            } else {
                updates += 1;
                let updated =
                    manager.update(Some(&case.live), case.obj.clone(), &case.manager, now);
                match updated.error {
                    None => Ok(updated.object),
                    Some(error) => Err(unclassified(error)),
                }
            };
            let matches = match (&got, &case.out, &case.error) {
                (Ok(got), Some(want), None) => got == want,
                (Err(got), None, Some(want)) => {
                    got.message == want.message
                        && (want.code == 0 || got.code == want.code)
                        && got.details.as_ref().map_or(&[][..], |d| &d.causes) == want.causes
                }
                _ => false,
            };
            if !matches {
                failed.push(format!(
                    "{} {} by {}\n live {}\n obj  {}\n want {} {}\n got  {}",
                    case.op,
                    case.kind,
                    case.manager,
                    case.live,
                    case.obj,
                    case.out
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    case.error.as_ref().map_or("", |e| &e.message),
                    match &got {
                        Ok(object) => object.to_string(),
                        Err(status) => format!("{status:?}"),
                    }
                ));
            }
        }
        failed.truncate(4);
        assert!(failed.is_empty(), "{}", failed.join("\n\n"));
        assert_eq!((applies, updates), (65, 63));
    }
}
