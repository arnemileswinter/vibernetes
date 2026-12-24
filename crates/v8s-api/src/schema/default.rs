//! Defaulting from schema defaults, as custom resources are defaulted.
//!
//! Built-in types are not defaulted this way: the defaults in their tables
//! mark fields that are always serialised, and their real defaults are code.

use serde_json::Value;

use super::{Field, Schema};

fn parse(default: Option<&str>) -> Option<Value> {
    serde_json::from_str(default?).ok()
}

fn non_nullable_null(value: &Value, schema: Option<Schema<'_>>) -> bool {
    value.is_null() && schema.is_some_and(|s| !s.nullable())
}

/// Sets every field that is missing, or null where the schema does not allow
/// null, to the default its schema declares.
pub fn apply_defaults(value: &mut Value, schema: Schema<'_>) {
    match value {
        Value::Object(object) => {
            for field in schema.fields() {
                let Some(default) = parse(field.default()) else {
                    continue;
                };
                match object.get(field.name()) {
                    Some(present) if !non_nullable_null(present, Some(field.schema())) => {}
                    _ => {
                        object.insert(field.name().to_owned(), default);
                    }
                }
            }
            for (key, child) in object.iter_mut() {
                if let Some(field) = schema.field(key) {
                    apply_defaults(child, field.schema());
                } else if let Some(additional) = schema.additional() {
                    default_item(child, schema, additional);
                }
            }
        }
        Value::Array(array) => {
            if let Some(items) = schema.items() {
                for child in array {
                    default_item(child, schema, items);
                }
            }
        }
        _ => {}
    }
}

fn default_item(child: &mut Value, parent: Schema<'_>, schema: Schema<'_>) {
    if non_nullable_null(child, Some(schema))
        && let Some(default) = parse(parent.item_default())
    {
        *child = default;
    }
    apply_defaults(child, schema);
}

/// Removes object fields that are null where the schema neither allows null
/// nor has a default, so that an explicit null means "unset" as it does for
/// built-in types. Run before [`apply_defaults`].
pub fn prune_nulls(value: &mut Value, schema: Option<Schema<'_>>) {
    match value {
        Value::Object(object) => {
            object.retain(|key, child| {
                let field = schema.and_then(|s| s.field(key));
                let child_schema = field.map(Field::schema).or_else(|| schema?.additional());
                let default = match field {
                    Some(field) => parse(field.default()),
                    None => parse(schema.and_then(Schema::item_default)),
                };
                if non_nullable_null(child, child_schema) && default.is_none() {
                    return false;
                }
                prune_nulls(child, child_schema);
                true
            });
        }
        Value::Array(array) => {
            let items = schema.and_then(Schema::items);
            for child in array {
                prune_nulls(child, items);
            }
        }
        _ => {}
    }
}
