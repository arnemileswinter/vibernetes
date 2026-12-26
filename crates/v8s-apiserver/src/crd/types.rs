//! The parts of `apiextensions.k8s.io/v1` the server reads.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer};
use serde_json::Value;

pub const GROUP: &str = "apiextensions.k8s.io";
pub const CLEANUP_FINALIZER: &str = "customresourcecleanup.apiextensions.k8s.io";
pub const API_APPROVED_ANNOTATION: &str = "api-approved.kubernetes.io";

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(
    default,
    rename_all = "camelCase",
    bound(deserialize = "S: Deserialize<'de> + Default")
)]
pub struct Definition<S = Validation> {
    pub metadata: Metadata,
    pub spec: Spec<S>,
    pub status: Status,
}

/// Stands for a schema that is not read: a definition is mostly schema, and most who
/// read one want the rest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped;

impl<'de> Deserialize<'de> for Skipped {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| Self)
    }
}

/// A definition without the schemas of its versions.
pub type Outline = Definition<Skipped>;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Metadata {
    pub name: String,
    pub annotations: BTreeMap<String, String>,
    pub finalizers: Vec<String>,
    pub creation_timestamp: String,
    pub deletion_timestamp: Option<String>,
    pub resource_version: String,
    pub uid: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(
    default,
    rename_all = "camelCase",
    bound(deserialize = "S: Deserialize<'de> + Default")
)]
pub struct Spec<S = Validation> {
    pub group: String,
    pub names: Names,
    pub scope: String,
    pub versions: Vec<Version<S>>,
    pub conversion: Option<Conversion>,
    pub preserve_unknown_fields: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Names {
    pub plural: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub singular: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub short_names: Vec<String>,
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub list_kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(
    default,
    rename_all = "camelCase",
    bound(deserialize = "S: Deserialize<'de> + Default")
)]
pub struct Version<S = Validation> {
    pub name: String,
    pub served: bool,
    pub storage: bool,
    pub deprecated: bool,
    pub deprecation_warning: Option<String>,
    pub schema: Option<S>,
    pub subresources: Option<Subresources>,
    pub additional_printer_columns: Vec<Column>,
    pub selectable_fields: Vec<SelectableField>,
}

/// How many schemas may be within each other. Reading one takes far more of the stack than
/// a level of any other value does.
pub const MAX_SCHEMA_LEVELS: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Validation {
    #[serde(rename = "openAPIV3Schema", deserialize_with = "bounded")]
    pub open_api_v3_schema: Option<Props>,
}

fn bounded<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Props>, D::Error> {
    let schema = Value::deserialize(deserializer)?;
    if schema.is_null() {
        return Ok(None);
    }
    if !levels_fit(&schema, MAX_SCHEMA_LEVELS) {
        return Err(serde::de::Error::custom(format_args!(
            "a schema nests deeper than {MAX_SCHEMA_LEVELS} levels"
        )));
    }
    let mut read = Props::default();
    read.read(schema).map_err(serde::de::Error::custom)?;
    Ok(Some(read))
}

/// Takes the schemas that nest too deep to be read out of a definition. Returns whether
/// there were any.
pub fn drop_unreadable_schemas(definition: &mut Value) -> bool {
    let mut dropped = false;
    let versions = definition.pointer_mut("/spec/versions");
    for version in versions.and_then(Value::as_array_mut).into_iter().flatten() {
        let schema = version.pointer("/schema/openAPIV3Schema");
        if schema.is_some_and(|schema| !levels_fit(schema, MAX_SCHEMA_LEVELS)) {
            version["schema"] = Value::Null;
            dropped = true;
        }
    }
    dropped
}

/// Whether no more than `levels` schemas are within each other, `schema` included.
fn levels_fit(schema: &Value, levels: usize) -> bool {
    let Some(fields) = schema.as_object() else {
        return true;
    };
    let Some(below) = levels.checked_sub(1) else {
        return false;
    };
    fields.iter().all(|(name, value)| match name.as_str() {
        "properties" | "patternProperties" | "definitions" => value
            .as_object()
            .is_none_or(|schemas| schemas.values().all(|schema| levels_fit(schema, below))),
        "items"
        | "not"
        | "additionalProperties"
        | "additionalItems"
        | "allOf"
        | "anyOf"
        | "oneOf" => match value {
            Value::Array(schemas) => schemas.iter().all(|schema| levels_fit(schema, below)),
            schema => levels_fit(schema, below),
        },
        _ => true,
    })
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Subresources {
    pub status: Option<Value>,
    pub scale: Option<Scale>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Scale {
    pub spec_replicas_path: String,
    pub status_replicas_path: String,
    pub label_selector_path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub format: String,
    pub description: String,
    pub priority: i32,
    pub json_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SelectableField {
    pub json_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Conversion {
    pub strategy: String,
    pub webhook: Option<WebhookConversion>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WebhookConversion {
    pub client_config: Option<ClientConfig>,
    pub conversion_review_versions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ClientConfig {
    pub url: Option<String>,
    pub service: Option<ServiceReference>,
    /// Base64 of PEM, as on the wire.
    pub ca_bundle: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServiceReference {
    pub namespace: String,
    pub name: String,
    pub path: Option<String>,
    pub port: Option<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Status {
    pub conditions: Vec<Condition>,
    pub accepted_names: Names,
    pub stored_versions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub message: String,
}

impl<S> Definition<S> {
    #[must_use]
    pub fn condition(&self, kind: &str) -> Option<&Condition> {
        self.status.conditions.iter().find(|c| c.kind == kind)
    }

    #[must_use]
    pub fn condition_is_true(&self, kind: &str) -> bool {
        self.condition(kind).is_some_and(|c| c.status == "True")
    }

    #[must_use]
    pub fn storage_version(&self) -> Option<&Version<S>> {
        self.spec.versions.iter().find(|v| v.storage)
    }
}

/// `items`: one schema, or the array form that is never accepted.
#[derive(Debug, Clone, PartialEq)]
pub enum Items {
    Schema(Box<Props>),
    Array(Vec<Props>),
}

/// `additionalProperties` and `additionalItems`: a schema or a boolean.
#[derive(Debug, Clone, PartialEq)]
pub enum PropsOrBool {
    Schema(Box<Props>),
    Bool(bool),
}

impl PropsOrBool {
    #[must_use]
    pub fn schema(&self) -> Option<&Props> {
        match self {
            Self::Schema(schema) => Some(schema),
            Self::Bool(_) => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ValidationRule {
    pub rule: String,
    pub message: String,
    pub message_expression: String,
    pub reason: Option<String>,
    pub field_path: String,
    pub optional_old_self: Option<bool>,
}

/// `JSONSchemaProps`. The derived `Props::deserialize` leaves out the schemas below; the
/// trait's, which `serde_json::from_value` goes by, reads them too.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase", remote = "Self")]
pub struct Props {
    pub id: String,
    #[serde(rename = "$schema")]
    pub schema: String,
    #[serde(rename = "$ref")]
    pub reference: Option<String>,
    pub description: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub format: String,
    pub title: String,
    pub default: Option<Value>,
    pub maximum: Option<f64>,
    pub exclusive_maximum: bool,
    pub minimum: Option<f64>,
    pub exclusive_minimum: bool,
    pub max_length: Option<i64>,
    pub min_length: Option<i64>,
    pub pattern: String,
    pub max_items: Option<i64>,
    pub min_items: Option<i64>,
    pub unique_items: bool,
    pub multiple_of: Option<f64>,
    #[serde(rename = "enum")]
    pub enumeration: Vec<Value>,
    pub max_properties: Option<i64>,
    pub min_properties: Option<i64>,
    pub required: Vec<String>,
    #[serde(skip)]
    pub items: Option<Items>,
    #[serde(skip)]
    pub all_of: Vec<Props>,
    #[serde(skip)]
    pub one_of: Vec<Props>,
    #[serde(skip)]
    pub any_of: Vec<Props>,
    #[serde(skip)]
    pub not: Option<Box<Props>>,
    #[serde(skip)]
    pub properties: BTreeMap<String, Props>,
    #[serde(skip)]
    pub additional_properties: Option<PropsOrBool>,
    #[serde(skip)]
    pub pattern_properties: BTreeMap<String, Props>,
    pub dependencies: BTreeMap<String, Value>,
    #[serde(skip)]
    pub additional_items: Option<PropsOrBool>,
    #[serde(skip)]
    pub definitions: BTreeMap<String, Props>,
    pub external_docs: Option<Value>,
    pub example: Option<Value>,
    pub nullable: bool,
    #[serde(rename = "x-kubernetes-preserve-unknown-fields")]
    pub x_preserve_unknown_fields: Option<bool>,
    #[serde(rename = "x-kubernetes-embedded-resource")]
    pub x_embedded_resource: bool,
    #[serde(rename = "x-kubernetes-int-or-string")]
    pub x_int_or_string: bool,
    #[serde(rename = "x-kubernetes-list-map-keys")]
    pub x_list_map_keys: Vec<String>,
    #[serde(rename = "x-kubernetes-list-type")]
    pub x_list_type: Option<String>,
    #[serde(rename = "x-kubernetes-map-type")]
    pub x_map_type: Option<String>,
    #[serde(rename = "x-kubernetes-validations")]
    pub x_validations: Vec<ValidationRule>,
}

/// The schemas directly below another one, not read yet.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Below {
    items: Option<Value>,
    all_of: Vec<Value>,
    one_of: Vec<Value>,
    any_of: Vec<Value>,
    not: Option<Value>,
    properties: BTreeMap<String, Value>,
    additional_properties: Option<Value>,
    pattern_properties: BTreeMap<String, Value>,
    additional_items: Option<Value>,
    definitions: BTreeMap<String, Value>,
}

impl Below {
    fn take(schema: &mut Value) -> serde_json::Result<Self> {
        const FIELDS: [&str; 10] = [
            "items",
            "allOf",
            "oneOf",
            "anyOf",
            "not",
            "properties",
            "additionalProperties",
            "patternProperties",
            "additionalItems",
            "definitions",
        ];
        let mut below = serde_json::Map::new();
        if let Some(fields) = schema.as_object_mut() {
            below.extend(FIELDS.iter().filter_map(|name| fields.remove_entry(*name)));
        }
        serde_json::from_value(Value::Object(below))
    }
}

impl<'de> Deserialize<'de> for Props {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut schema = Self::default();
        schema
            .read(Value::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)?;
        Ok(schema)
    }
}

/// Schemas are read one level at a time: the code that reads the fields of one takes far
/// more of the stack than this, and has returned before the next level begins.
impl Props {
    fn read(&mut self, mut schema: Value) -> serde_json::Result<()> {
        let below = Below::take(&mut schema)?;
        self.read_fields(schema)?;
        match below.items {
            Some(Value::Array(schemas)) => {
                let mut items = Vec::new();
                Self::read_list(&mut items, schemas)?;
                self.items = Some(Items::Array(items));
            }
            Some(schema) => self.items = Some(Items::Schema(Self::read_boxed(schema)?)),
            None => {}
        }
        Self::read_list(&mut self.all_of, below.all_of)?;
        Self::read_list(&mut self.one_of, below.one_of)?;
        Self::read_list(&mut self.any_of, below.any_of)?;
        self.not = below.not.map(Self::read_boxed).transpose()?;
        Self::read_named(&mut self.properties, below.properties)?;
        Self::read_named(&mut self.pattern_properties, below.pattern_properties)?;
        Self::read_named(&mut self.definitions, below.definitions)?;
        self.additional_properties = Self::read_or_bool(below.additional_properties)?;
        self.additional_items = Self::read_or_bool(below.additional_items)?;
        Ok(())
    }

    fn read_fields(&mut self, schema: Value) -> serde_json::Result<()> {
        *self = Self::deserialize(schema)?;
        Ok(())
    }

    fn read_boxed(schema: Value) -> serde_json::Result<Box<Self>> {
        let mut read = Box::<Self>::default();
        read.read(schema)?;
        Ok(read)
    }

    fn read_or_bool(schema: Option<Value>) -> serde_json::Result<Option<PropsOrBool>> {
        Ok(match schema {
            None => None,
            Some(Value::Bool(allows)) => Some(PropsOrBool::Bool(allows)),
            Some(schema) => Some(PropsOrBool::Schema(Self::read_boxed(schema)?)),
        })
    }

    fn read_list(read: &mut Vec<Self>, schemas: Vec<Value>) -> serde_json::Result<()> {
        read.resize_with(schemas.len(), Self::default);
        read.iter_mut()
            .zip(schemas)
            .try_for_each(|(read, schema)| read.read(schema))
    }

    fn read_named(
        read: &mut BTreeMap<String, Self>,
        schemas: BTreeMap<String, Value>,
    ) -> serde_json::Result<()> {
        for (name, schema) in schemas {
            read.entry(name).or_default().read(schema)?;
        }
        Ok(())
    }
}

impl Props {
    /// The single item schema, if `items` is one.
    #[must_use]
    pub fn item(&self) -> Option<&Props> {
        match self.items.as_ref()? {
            Items::Schema(schema) => Some(schema),
            Items::Array(_) => None,
        }
    }

    /// Whether `pred` holds for this schema or any schema nested in it.
    pub fn any(&self, pred: &mut dyn FnMut(&Props) -> bool) -> bool {
        if pred(self) {
            return true;
        }
        let nested =
            |list: &[Props], pred: &mut dyn FnMut(&Props) -> bool| list.iter().any(|s| s.any(pred));
        match &self.items {
            Some(Items::Schema(schema)) if schema.any(pred) => return true,
            Some(Items::Array(schemas)) if nested(schemas, pred) => return true,
            _ => {}
        }
        nested(&self.all_of, pred)
            || nested(&self.any_of, pred)
            || nested(&self.one_of, pred)
            || self.not.as_ref().is_some_and(|s| s.any(pred))
            || self.properties.values().any(|s| s.any(pred))
            || [&self.additional_properties, &self.additional_items]
                .into_iter()
                .flatten()
                .filter_map(PropsOrBool::schema)
                .any(|s| s.any(pred))
            || self.pattern_properties.values().any(|s| s.any(pred))
            || self.definitions.values().any(|s| s.any(pred))
    }
}
