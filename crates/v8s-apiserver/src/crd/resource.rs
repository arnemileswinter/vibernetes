//! The behaviour of one served version of a custom resource: what its definition says,
//! applied through the same strategy hooks built-in resources use.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use v8s_api::ident::GroupResource;
use v8s_api::schema::{
    Correlated, OwnedSchema, apply_defaults, prune, validate, validate_lists, validate_resources,
    validate_update,
};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, ErrorType, Path};
use v8s_api::time::Time;
use v8s_api::value::{MAX_DEPTH, go_json, go_print, height};

use super::cel_schema::Place;
use super::jsonpath::JsonPath;
use super::rules::Rules;
use super::types::{Column, Definition, Scale, Version};
use super::warnings;
use crate::registry::strategy::{Context, CustomColumn, Strategy, human_duration};
use crate::registry::{Conversion, ConvertFuture, Target};

const NAME_DESCRIPTION: &str = "Name must be unique within a namespace. Is required when creating resources, although some resources may allow a client to request the generation of an appropriate name automatically. Name is primarily intended for creation idempotence and configuration definition. Cannot be updated. More info: https://kubernetes.io/docs/concepts/overview/working-with-objects/names#names";
const AGE_DESCRIPTION: &str = "CreationTimestamp is a timestamp representing the server time when this object was created. It is not guaranteed to be set in happens-before order across separate operations. Clients may not set this value. It is represented in RFC3339 form and is in UTC.\n\nPopulated by the system. Read-only. Null for lists. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata";

/// Converts objects between the versions of one definition by asking outside the
/// process.
pub trait Converter: Send + Sync {
    /// `objects` in `api_version`, one per input and in order.
    fn convert<'a>(&'a self, objects: Vec<Value>, api_version: &'a str) -> ConvertFuture<'a>;
}

struct ScalePaths {
    spec_replicas: Vec<String>,
    status_replicas: Vec<String>,
    label_selector: Option<Vec<String>>,
}

fn split(path: &str) -> Vec<String> {
    path.strip_prefix('.')
        .unwrap_or(path)
        .split('.')
        .map(str::to_owned)
        .collect()
}

fn dotted(fields: &[String]) -> String {
    format!(".{}", fields.join("."))
}

fn go_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "<nil>",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float64",
        Value::Number(_) => "int64",
        Value::String(_) => "string",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
    }
}

/// The value at a path of field names. An error when something on the way is not an
/// object.
fn nested<'a>(object: &'a Value, fields: &[String]) -> Result<Option<&'a Value>, String> {
    let mut value = object;
    for (depth, field) in fields.iter().enumerate() {
        match value {
            Value::Object(map) => match map.get(field) {
                Some(next) => value = next,
                None => return Ok(None),
            },
            other => {
                return Err(format!(
                    "{} accessor error: {other} is of the type {}, expected map[string]interface{{}}",
                    dotted(&fields[..depth]),
                    go_type(other),
                ));
            }
        }
    }
    Ok(Some(value))
}

fn nested_typed<'a, T>(
    object: &'a Value,
    fields: &[String],
    expected: &str,
    get: impl Fn(&'a Value) -> Option<T>,
) -> Result<Option<T>, String> {
    let Some(value) = nested(object, fields)? else {
        return Ok(None);
    };
    get(value).map(Some).ok_or_else(|| {
        format!(
            "{} accessor error: {value} is of the type {}, expected {expected}",
            dotted(fields),
            go_type(value),
        )
    })
}

fn nested_int(object: &Value, fields: &[String]) -> Result<Option<i64>, String> {
    nested_typed(object, fields, "int64", Value::as_i64)
}

fn nested_str<'a>(object: &'a Value, fields: &[String]) -> Result<Option<&'a str>, String> {
    nested_typed(object, fields, "string", Value::as_str)
}

fn set_nested(object: &mut Value, fields: &[String], new: Value) -> bool {
    let Some((last, parents)) = fields.split_last() else {
        return false;
    };
    let mut value = object;
    for field in parents {
        let Value::Object(map) = value else {
            return false;
        };
        value = map
            .entry(field.clone())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    match value {
        Value::Object(map) => {
            map.insert(last.clone(), new);
            true
        }
        _ => false,
    }
}

impl ScalePaths {
    fn new(scale: &Scale) -> Self {
        Self {
            spec_replicas: split(&scale.spec_replicas_path),
            status_replicas: split(&scale.status_replicas_path),
            label_selector: scale.label_selector_path.as_deref().map(split),
        }
    }

    fn view(&self, object: &Value) -> Value {
        let mut metadata = Map::new();
        for key in [
            "name",
            "namespace",
            "uid",
            "resourceVersion",
            "creationTimestamp",
        ] {
            if let Some(value) = object.pointer(&format!("/metadata/{key}")) {
                metadata.insert(key.to_owned(), value.clone());
            }
        }
        let replicas = |fields| nested_int(object, fields).ok().flatten().unwrap_or(0);
        let mut spec = Map::new();
        let spec_replicas = replicas(&self.spec_replicas);
        if spec_replicas != 0 {
            spec.insert("replicas".to_owned(), spec_replicas.into());
        }
        let mut status = Map::new();
        status.insert(
            "replicas".to_owned(),
            replicas(&self.status_replicas).into(),
        );
        let selector = self
            .label_selector
            .as_ref()
            .and_then(|fields| nested_str(object, fields).ok().flatten())
            .filter(|selector| !selector.is_empty());
        if let Some(selector) = selector {
            status.insert("selector".to_owned(), selector.into());
        }
        json!({
            "kind": "Scale",
            "apiVersion": "autoscaling/v1",
            "metadata": metadata,
            "spec": spec,
            "status": status,
        })
    }

    fn validate(&self, object: &Value, status_only: bool) -> ErrorList {
        let mut errors = ErrorList::new();
        let replicas = [
            (!status_only).then_some(&self.spec_replicas),
            Some(&self.status_replicas),
        ];
        for fields in replicas.into_iter().flatten() {
            let path = Path::new(&dotted(fields));
            match nested_int(object, fields) {
                Err(message) => errors.push(Error::invalid(&path, 0, &message)),
                Ok(Some(n)) if n < 0 => {
                    errors.push(Error::invalid(&path, n, "should be a non-negative integer"));
                }
                Ok(Some(n)) if n > i64::from(i32::MAX) => errors.push(Error::invalid(
                    &path,
                    n,
                    format!("should be less than or equal to {}", i32::MAX),
                )),
                Ok(_) => {}
            }
        }
        if let Some(fields) = &self.label_selector
            && let Err(message) = nested_str(object, fields)
        {
            errors.push(Error::invalid(&Path::new(&dotted(fields)), "", &message));
        }
        errors
    }
}

/// Levels that a conversion webhook may add to an object.
const CONVERSION_ROOM: usize = 16;

fn no_room_for_conversion() -> Error {
    Error::invalid(
        &Path::default(),
        &Value::Null,
        format!(
            "must nest at most {} levels deep, as a webhook converts it",
            MAX_DEPTH - CONVERSION_ROOM
        ),
    )
}

struct Cell {
    kind: String,
    path: JsonPath,
}

impl Cell {
    fn of(&self, object: &Value, now: Time) -> Value {
        let Some(value) = self.path.first(object) else {
            return Value::Null;
        };
        match (self.kind.as_str(), value) {
            ("string", Value::Null) => "<no value>".into(),
            ("string", Value::Array(_) | Value::Object(_)) => go_json(value).into(),
            ("string", _) => go_print(value).into(),
            ("integer", Value::Number(n)) => n
                .as_i64()
                .or_else(|| {
                    #[allow(
                        clippy::cast_possible_truncation,
                        reason = "a float in an integer column is shown truncated"
                    )]
                    n.as_f64().map(|f| f as i64)
                })
                .map_or(Value::Null, Value::from),
            ("number", Value::Number(_)) | ("boolean", Value::Bool(_)) => value.clone(),
            ("date", Value::String(text)) => match text.as_str() {
                "" | "null" | "0001-01-01T00:00:00Z" => "<unknown>".into(),
                text => text
                    .parse::<Time>()
                    .map_or_else(
                        |_| "<invalid>".to_owned(),
                        |time| human_duration(now.unix() - time.unix()),
                    )
                    .into(),
            },
            _ => Value::Null,
        }
    }
}

struct Selectable {
    /// The path as a field selector names it: without the leading dot.
    name: String,
    fields: Vec<String>,
}

/// What a version converts with.
pub(super) struct Versions {
    /// `group/version` of the served version.
    pub api_version: String,
    /// `group/version` new objects are stored in.
    pub storage: String,
    /// The schema of that version: what is stored is pruned to it.
    pub storage_schema: Arc<OwnedSchema>,
    /// Every stored object is in the served version.
    pub only_stored: bool,
    pub converter: Option<Arc<dyn Converter>>,
}

pub struct CustomResource {
    resource: GroupResource,
    schema: Arc<OwnedSchema>,
    rules: Option<Rules>,
    has_defaults: bool,
    has_status: bool,
    scale: Option<ScalePaths>,
    columns: Vec<CustomColumn>,
    cells: Vec<Cell>,
    selectable: Vec<Selectable>,
    versions: Versions,
    /// The definition is being deleted: its instances are on their way out.
    terminating: bool,
}

/// Whether a schema sets a default anywhere.
fn has_default(schema: &Value) -> bool {
    let Some(schema) = schema.as_object() else {
        return false;
    };
    schema.contains_key("default")
        || schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|properties| properties.values().any(has_default))
        || ["items", "additionalProperties"]
            .iter()
            .any(|key| schema.get(*key).is_some_and(has_default))
}

/// The columns up to the first whose path is malformed.
fn columns_of<S>(version: &Version<S>) -> (Vec<CustomColumn>, Vec<Cell>) {
    let default = [Column {
        name: "Age".to_owned(),
        kind: "date".to_owned(),
        description: AGE_DESCRIPTION.to_owned(),
        json_path: ".metadata.creationTimestamp".to_owned(),
        ..Column::default()
    }];
    let declared = if version.additional_printer_columns.is_empty() {
        &default[..]
    } else {
        &version.additional_printer_columns
    };
    let mut columns = vec![CustomColumn {
        name: "Name".to_owned(),
        kind: "string".to_owned(),
        format: "name".to_owned(),
        description: NAME_DESCRIPTION.to_owned(),
        priority: 0,
    }];
    let mut cells = Vec::new();
    for column in declared {
        let Ok(path) = JsonPath::parse(&column.json_path) else {
            break;
        };
        let description = if column.description.is_empty() {
            format!(
                "Custom resource definition column (in JSONPath format): {}",
                column.json_path
            )
        } else {
            column.description.clone()
        };
        columns.push(CustomColumn {
            name: column.name.clone(),
            kind: column.kind.clone(),
            format: column.format.clone(),
            description,
            priority: column.priority,
        });
        cells.push(Cell {
            kind: column.kind.clone(),
            path,
        });
    }
    (columns, cells)
}

impl CustomResource {
    pub(super) fn new<S>(
        crd: &Definition<S>,
        version: &Version<S>,
        raw_schema: &Value,
        schema: Arc<OwnedSchema>,
        versions: Versions,
    ) -> Self {
        let names = &crd.status.accepted_names;
        let subresources = version.subresources.as_ref();
        let (columns, cells) = columns_of(version);
        let has_defaults = has_default(raw_schema);
        Self {
            resource: GroupResource::new(crd.spec.group.as_str(), names.plural.as_str()),
            rules: Rules::compile(raw_schema, Place::Resource),
            schema,
            has_defaults,
            has_status: subresources.is_some_and(|s| s.status.is_some()),
            scale: subresources
                .and_then(|s| s.scale.as_ref())
                .map(ScalePaths::new),
            columns,
            cells,
            selectable: version
                .selectable_fields
                .iter()
                .map(|field| {
                    let fields = split(&field.json_path);
                    Selectable {
                        name: fields.join("."),
                        fields,
                    }
                })
                .collect(),
            versions,
            terminating: crd.metadata.deletion_timestamp.is_some(),
        }
    }

    pub(super) fn subresources(&self) -> Vec<&'static str> {
        let mut served = Vec::new();
        if self.has_status {
            served.push("status");
        }
        if self.scale.is_some() {
            served.push("scale");
        }
        served
    }

    fn schema_of(&self, target: Target) -> &OwnedSchema {
        match target {
            Target::Served => &self.schema,
            Target::Storage => &self.versions.storage_schema,
        }
    }

    /// Whether the object can be converted into every version: a webhook may put fields
    /// into others, and a result that nests too deep breaks each list it would be in.
    fn leaves_room_for_conversion(&self, object: &Value) -> bool {
        self.versions.converter.is_none()
            || object.as_object().is_none_or(|fields| {
                let limit = MAX_DEPTH - CONVERSION_ROOM - 1;
                let mut fields = fields.iter().filter(|(name, _)| *name != "metadata");
                fields.all(|(_, field)| height(field, limit).is_some())
            })
    }

    /// Evaluates the schema's rules, unless the object is too broken to bound their cost.
    fn check_rules<'v>(
        &'v self,
        errors: &mut ErrorList,
        object: &'v Value,
        old: Option<&Correlated<'v>>,
    ) {
        let Some(rules) = &self.rules else {
            return;
        };
        let blocked = errors.iter().any(|error| {
            matches!(
                error.error_type,
                ErrorType::NotSupported
                    | ErrorType::Required
                    | ErrorType::TooLong
                    | ErrorType::TooMany
                    | ErrorType::TypeInvalid
            )
        });
        if blocked || errors.is_full() {
            errors.push(Error::invalid(
                &Path::default(),
                &Value::Null,
                "some validation rules were not checked because the object was invalid; correct \
                 the existing errors to complete validation",
            ));
        } else {
            errors.append(rules.check(object, old));
        }
    }

    fn validate_scale(&self, object: &Value, status_only: bool) -> ErrorList {
        self.scale
            .as_ref()
            .map_or_else(ErrorList::new, |scale| scale.validate(object, status_only))
    }

    /// Checks what a conversion outside the process made of `original`, and keeps the
    /// metadata a conversion may not change.
    fn accept_converted(
        &self,
        converted: &mut Value,
        original: &Value,
        api_version: &str,
    ) -> Result<(), Status> {
        let failed = |message: String| {
            Status::internal_error(format!(
                "conversion webhook for {} failed: {message}",
                self.resource
            ))
        };
        let text = |object: &Value, pointer: &str| {
            object
                .pointer(pointer)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        if text(converted, "/apiVersion") != api_version {
            return Err(failed(format!(
                "invalid converted object: must have the apiVersion {api_version}, has {:?}",
                text(converted, "/apiVersion"),
            )));
        }
        if text(converted, "/kind") != text(original, "/kind") {
            return Err(failed(format!(
                "invalid converted object: must have the kind {:?}, has {:?}",
                text(original, "/kind"),
                text(converted, "/kind"),
            )));
        }
        for key in ["name", "namespace", "uid"] {
            let pointer = format!("/metadata/{key}");
            if text(converted, &pointer) != text(original, &pointer) {
                return Err(failed(format!(
                    "invalid converted object: must have the same metadata.{key}"
                )));
            }
        }
        // Only labels and annotations of the metadata may be converted.
        let mut metadata = match original.get("metadata") {
            Some(Value::Object(metadata)) => metadata.clone(),
            _ => Map::new(),
        };
        for key in ["labels", "annotations"] {
            match converted.pointer(&format!("/metadata/{key}")) {
                Some(Value::Object(map)) => {
                    if let Some((name, _)) = map.iter().find(|(_, v)| !v.is_string()) {
                        return Err(failed(format!(
                            "invalid converted object: metadata.{key}[{name}] must be a string"
                        )));
                    }
                    metadata.insert(key.to_owned(), Value::Object(map.clone()));
                }
                Some(Value::Null) | None => {
                    metadata.remove(key);
                }
                Some(_) => {
                    return Err(failed(format!(
                        "invalid converted object: metadata.{key} must be a map of strings"
                    )));
                }
            }
        }
        match converted.as_object_mut() {
            Some(top) => {
                top.insert("metadata".to_owned(), Value::Object(metadata));
                Ok(())
            }
            None => Err(failed("invalid converted object: not an object".to_owned())),
        }
    }
}

/// For an object that is stored: it can be read also where its defaults are too large.
fn default_as_far_as_possible(object: &mut Value, schema: &OwnedSchema) {
    if let Err(error) = apply_defaults(object, schema.root()) {
        tracing::debug!(%error, "an object is shown without some of its defaults");
    }
}

fn api_version_of(object: &Value) -> &str {
    object
        .get("apiVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Conversion for CustomResource {
    fn serves_stored(&self) -> bool {
        self.versions.only_stored && !self.has_defaults
    }

    fn local(&self, object: &mut Value, target: Target) -> bool {
        let wanted = match target {
            Target::Served => &self.versions.api_version,
            Target::Storage => &self.versions.storage,
        };
        if api_version_of(object) != wanted {
            if self.versions.converter.is_some() {
                return false;
            }
            if let Some(top) = object.as_object_mut() {
                top.insert("apiVersion".to_owned(), wanted.as_str().into());
            }
            prune(object, self.schema_of(target).root(), true);
        }
        if target == Target::Served {
            default_as_far_as_possible(object, &self.schema);
        }
        true
    }

    fn leaves_process(&self) -> bool {
        self.versions.converter.is_some()
    }

    fn remote<'a>(&'a self, objects: Vec<Value>, target: Target) -> ConvertFuture<'a> {
        Box::pin(async move {
            let Some(converter) = &self.versions.converter else {
                return Ok(objects);
            };
            let wanted = match target {
                Target::Served => &self.versions.api_version,
                Target::Storage => &self.versions.storage,
            };
            let mut converted = converter.convert(objects.clone(), wanted).await?;
            if converted.len() != objects.len() {
                return Err(Status::internal_error(format!(
                    "conversion webhook for {} failed: expected {} converted objects, got {}",
                    self.resource,
                    objects.len(),
                    converted.len(),
                )));
            }
            for (converted, original) in converted.iter_mut().zip(&objects) {
                self.accept_converted(converted, original, wanted)?;
                prune(converted, self.schema_of(target).root(), true);
                if target == Target::Served {
                    default_as_far_as_possible(converted, &self.schema);
                }
            }
            Ok(converted)
        })
    }
}

impl Strategy for CustomResource {
    fn is_selectable(&self, field: &str) -> bool {
        self.selectable.iter().any(|s| s.name == field)
    }

    fn field(&self, object: &Value, name: &str) -> String {
        let value = self
            .selectable
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| nested(object, &s.fields).ok().flatten());
        match value {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }

    fn custom_columns(&self) -> Option<&[CustomColumn]> {
        Some(&self.columns)
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let now = crate::registry::now();
        self.cells.iter().map(|cell| cell.of(object, now)).collect()
    }

    fn conversion(&self) -> Option<&dyn Conversion> {
        Some(self)
    }

    fn begin(
        &self,
        _ctx: &Context<'_>,
        object: &mut Value,
        old: Option<&Value>,
    ) -> Result<(), Status> {
        if self.has_status
            && old.is_none()
            && let Some(top) = object.as_object_mut()
        {
            top.remove("status");
        }
        apply_defaults(object, self.schema.root())
            .map_err(|error| Status::request_entity_too_large(&error.to_string()))
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = validate(object, self.schema.root(), &Path::default(), true);
        errors.append(self.validate_scale(object, false));
        if !self.leaves_room_for_conversion(object) {
            errors.push(no_room_for_conversion());
        }
        self.check_rules(&mut errors, object, None);
        errors
    }

    fn warnings(&self, ctx: &Context<'_>, object: &Value, old: Option<&Value>) -> Vec<String> {
        match ctx.subresource {
            None => warnings::of_instance(object, old),
            Some(_) => Vec::new(),
        }
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let schema = self.schema.root();
        let top = Path::default();
        let changes = Correlated::new(object, old, schema);
        let mut errors = ErrorList::new();
        if ctx.subresource == Some("status") {
            if let (Some(status), Some(field)) = (object.get("status"), schema.field("status")) {
                let (schema, path) = (field.schema(), Path::new("status"));
                let changes = changes.key("status");
                errors.append(validate_update(status, schema, &path, changes.as_ref()));
                errors.append(self.validate_scale(object, true));
                errors.append(validate_resources(status, schema, &path, false));
            } else {
                errors.append(self.validate_scale(object, true));
            }
        } else {
            errors.append(validate_update(object, schema, &top, Some(&changes)));
            errors.append(self.validate_scale(object, false));
            errors.append(validate_resources(object, schema, &top, true));
        }
        // An object that already repeats an element may go on doing so.
        let repeated = validate_lists(object, schema, &top);
        if !repeated.is_empty() && validate_lists(old, schema, &top).is_empty() {
            errors.append(repeated);
        }
        if !self.leaves_room_for_conversion(object) && self.leaves_room_for_conversion(old) {
            errors.push(no_room_for_conversion());
        }
        self.check_rules(&mut errors, object, Some(&changes));
        errors
    }

    fn admit(&self, _ctx: &Context<'_>, object: &Value, old: Option<&Value>) -> Result<(), Status> {
        if self.terminating && old.is_none() {
            return Err(Status::forbidden(
                &self.resource,
                object["metadata"]["name"].as_str().unwrap_or_default(),
                "create not allowed while custom resource definition is terminating",
            ));
        }
        Ok(())
    }

    fn foreign_subresources(&self) -> &'static [&'static str] {
        if self.scale.is_some() {
            &["scale"]
        } else {
            &[]
        }
    }

    fn subresource_view(&self, subresource: &str, object: &Value) -> Option<Value> {
        match (subresource, &self.scale) {
            ("scale", Some(scale)) => Some(scale.view(object)),
            _ => None,
        }
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        let scale = self.scale.as_ref().filter(|_| subresource == "scale")?;
        let replicas = object
            .pointer("/spec/replicas")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let mut updated = old.clone();
        if !set_nested(&mut updated, &scale.spec_replicas, replicas.into()) {
            return None;
        }
        let version = object.pointer("/metadata/resourceVersion");
        if let Some(version) = version.filter(|v| v.as_str().is_some_and(|v| !v.is_empty())) {
            set_nested(
                &mut updated,
                &["metadata".to_owned(), "resourceVersion".to_owned()],
                version.clone(),
            );
        }
        Some(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(kind: &str, path: &str, object: &Value) -> Value {
        let now = "2001-01-02T12:30:00Z".parse().unwrap();
        let path = JsonPath::parse(path).unwrap();
        let kind = kind.to_owned();
        Cell { kind, path }.of(object, now)
    }

    /// The table of upstream's `Test_cellForJSONValue` (v1.38), and what a string column
    /// shows of other values.
    #[test]
    fn cells_show_values_of_their_type() {
        let cases = [
            ("integer", json!(42), json!(42)),
            ("integer", json!(3.25), json!(3)),
            ("integer", json!(true), Value::Null),
            ("integer", json!("foo"), Value::Null),
            ("number", json!(42), json!(42)),
            ("number", json!(3.25), json!(3.25)),
            ("number", json!(true), Value::Null),
            ("number", json!("foo"), Value::Null),
            ("boolean", json!(42), Value::Null),
            ("boolean", json!(3.25), Value::Null),
            ("boolean", json!(true), json!(true)),
            ("boolean", json!("foo"), Value::Null),
            ("string", json!("foo"), json!("foo")),
            ("string", json!(42), json!("42")),
            ("string", json!(2.0), json!("2")),
            ("string", json!(1e21), json!("1e+21")),
            ("string", json!(true), json!("true")),
            (
                "string",
                json!({"a": ["<b>"]}),
                json!(r#"{"a":["\u003cb\u003e"]}"#),
            ),
            ("string", Value::Null, json!("<no value>")),
            ("date", json!(42), Value::Null),
            ("date", json!(3.25), Value::Null),
            ("date", json!(true), Value::Null),
            ("date", json!("2001-01-02T00:00:00Z"), json!("12h")),
            ("date", json!("2001-01-03T00:00:00Z"), json!("<invalid>")),
            ("date", json!("soon"), json!("<invalid>")),
            ("date", json!(""), json!("<unknown>")),
            ("unknown", json!("foo"), Value::Null),
        ];
        for (kind, value, expected) in cases {
            let object = json!({"v": value});
            assert_eq!(cell(kind, ".v", &object), expected, "{kind} {object}");
        }
    }

    /// The tables of upstream's `Test_convertor_ConvertToTable` (v1.38).
    #[test]
    fn cells_show_the_first_value_found() {
        let object = json!({"spec": {
            "servers": [{"hosts": ["foo"]}, {"hosts": ["bar", "baz"]}],
            "foo": [{"bar": [1]}, {"bar": [2, 3]}],
        }});
        let null = Value::Null;
        let cases = [
            ("string", ".spec.servers[0].hosts[0]", json!("foo")),
            ("string", ".spec.servers[0].hosts", json!(r#"["foo"]"#)),
            (
                "string",
                ".spec.servers[1].hosts",
                json!(r#"["bar","baz"]"#),
            ),
            ("string", ".spec.servers[*].hosts", json!(r#"["foo"]"#)),
            ("string", ".spec.foo[0].bar[0]", json!("1")),
            ("string", ".spec.foo[0].bar", json!("[1]")),
            ("string", ".spec.foo[1].bar", json!("[2,3]")),
            ("string", ".spec.foo[*].bar", json!("[1]")),
            ("integer", ".spec.foo[0].bar[0]", json!(1)),
            ("integer", ".spec.foo[0].bar", null.clone()),
            ("integer", ".spec.foo[1].bar", null.clone()),
            ("integer", ".spec.foo[*].bar", null.clone()),
            ("string", ".spec.missing", null.clone()),
            ("string", ".spec.foo[5].bar", null),
        ];
        for (kind, path, expected) in cases {
            assert_eq!(cell(kind, path, &object), expected, "{kind} {path}");
        }
    }

    #[test]
    fn a_malformed_path_ends_the_columns() {
        let column = |name: &str, path: &str, description: &str| Column {
            name: name.to_owned(),
            kind: "string".to_owned(),
            json_path: path.to_owned(),
            description: description.to_owned(),
            ..Column::default()
        };
        let version = Version::<Value> {
            additional_printer_columns: vec![
                column("A", ".a", ""),
                column("B", ".b", "What b says."),
                column("C", ".c[", ""),
                column("D", ".d", ""),
            ],
            ..Version::default()
        };
        let (columns, cells) = columns_of(&version);
        let columns: Vec<_> = columns
            .iter()
            .map(|c| (c.name.as_str(), c.description.as_str()))
            .collect();
        let of_a = "Custom resource definition column (in JSONPath format): .a";
        assert_eq!(
            columns,
            [
                ("Name", NAME_DESCRIPTION),
                ("A", of_a),
                ("B", "What b says.")
            ]
        );
        assert_eq!(cells.len(), 2);
    }
}
