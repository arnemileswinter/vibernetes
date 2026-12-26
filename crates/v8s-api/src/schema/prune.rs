//! Removal of fields a schema does not declare.

use serde_json::Value;

use super::{Field, Schema, Tables};
use crate::status::field::Reported;

const META_FIELDS: [&str; 3] = ["apiVersion", "kind", "metadata"];

/// Removes every field of `value` that `schema` does not declare and returns
/// the paths of the first removed fields, as many as [`Reported`] has room
/// for, sorted, in the form strict field validation reports them.
///
/// Nothing is removed below a node that preserves unknown fields, except
/// inside the fields it does declare. Where an object is a resource of its
/// own (the root if `is_resource_root`, and every embedded resource),
/// `apiVersion`, `kind` and `metadata` are left alone whatever the schema
/// says about them; [`prune_metadata`] deals with those.
///
/// Built-in types declare their type and object metadata themselves, so they
/// are pruned with `is_resource_root` false.
pub fn prune(value: &mut Value, schema: Schema<'_>, is_resource_root: bool) -> Vec<String> {
    let mut pruner = Pruner::new();
    pruner.prune(value, Some(schema), is_resource_root);
    pruner.unknown.sort();
    pruner.unknown
}

/// Prunes the `metadata` of the root (if `is_resource_root`) and of every
/// embedded resource as object metadata, and drops a null creation
/// timestamp. Returns the paths of removed fields as [`prune`] does.
pub fn prune_metadata(
    value: &mut Value,
    schema: Schema<'_>,
    is_resource_root: bool,
) -> Vec<String> {
    let mut pruner = Pruner::new();
    pruner.metadata(value, Some(schema), is_resource_root);
    pruner.unknown.sort();
    pruner.unknown
}

pub(super) fn object_meta() -> Option<Schema<'static>> {
    Tables::builtin()
        .kind("meta.k8s.io", "v1", "PartialObjectMetadata")?
        .child("metadata")
}

struct Pruner {
    path: String,
    unknown: Vec<String>,
    reported: Reported,
}

impl Pruner {
    fn new() -> Self {
        Self {
            path: String::new(),
            unknown: Vec::new(),
            reported: Reported::default(),
        }
    }

    fn key(&mut self, key: &str) -> usize {
        let base = self.path.len();
        if base != 0 {
            self.path.push('.');
        }
        self.path.push_str(key);
        base
    }

    fn prune(&mut self, value: &mut Value, schema: Option<Schema<'_>>, resource: bool) {
        let keep = schema.is_some_and(Schema::preserve_unknown_fields);
        self.walk(value, schema, resource, keep);
    }

    /// `keep` is set below a node that preserves unknown fields.
    fn walk(&mut self, value: &mut Value, schema: Option<Schema<'_>>, resource: bool, keep: bool) {
        match value {
            Value::Object(object) => {
                let resource = resource || schema.is_some_and(Schema::embedded_resource);
                let at_root = self.path.is_empty();
                let additional = schema.and_then(Schema::additional);
                let mut removed = Vec::new();
                for (key, child) in object.iter_mut() {
                    if resource && META_FIELDS.contains(&key.as_str()) {
                        continue;
                    }
                    let declared = schema.and_then(|s| s.field(key)).map(Field::schema);
                    if declared.is_some() || additional.is_some() {
                        let base = self.key(key);
                        self.prune(child, declared.or(additional), false);
                        self.path.truncate(base);
                    } else if !keep {
                        if !META_FIELDS.contains(&key.as_str()) || !at_root {
                            let base = self.key(key);
                            if self.reported.take(self.path.len()) {
                                self.unknown.push(self.path.clone());
                            }
                            self.path.truncate(base);
                        }
                        removed.push(key.clone());
                    }
                }
                for key in removed {
                    object.remove(&key);
                }
            }
            Value::Array(array) => {
                let items = schema.and_then(Schema::items);
                for (i, child) in array.iter_mut().enumerate() {
                    let base = self.path.len();
                    self.path.push_str(&format!("[{i}]"));
                    if keep {
                        self.walk(child, items, false, true);
                    } else {
                        self.prune(child, items, false);
                    }
                    self.path.truncate(base);
                }
            }
            _ => {}
        }
    }

    fn metadata(&mut self, value: &mut Value, schema: Option<Schema<'_>>, resource: bool) {
        let Some(schema) = schema else { return };
        match value {
            Value::Object(object) => {
                if (resource || schema.embedded_resource())
                    && let Some(metadata) = object.get_mut("metadata")
                {
                    let base = self.key("metadata");
                    self.prune(metadata, object_meta(), false);
                    self.path.truncate(base);
                    if let Some(metadata) = metadata.as_object_mut()
                        && metadata
                            .get("creationTimestamp")
                            .is_some_and(Value::is_null)
                    {
                        metadata.remove("creationTimestamp");
                    }
                }
                for (key, child) in object.iter_mut() {
                    let base = self.key(key);
                    self.metadata(child, schema.child(key), false);
                    self.path.truncate(base);
                }
            }
            Value::Array(array) => {
                for (i, child) in array.iter_mut().enumerate() {
                    let base = self.path.len();
                    self.path.push_str(&format!("[{i}]"));
                    self.metadata(child, schema.items(), false);
                    self.path.truncate(base);
                }
            }
            _ => {}
        }
    }
}
