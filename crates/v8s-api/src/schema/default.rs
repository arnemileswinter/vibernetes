//! Defaulting from schema defaults, as custom resources are defaulted.
//!
//! Built-in types are not defaulted this way: the defaults in their tables
//! mark fields that are always serialised, and their real defaults are code.

use serde_json::Value;

use super::typed::converted;
use super::{Field, Schema};
use crate::value::MAX_REQUEST_BODY;

fn parse(default: Option<&str>) -> Option<Value> {
    serde_json::from_str(default?).ok()
}

fn non_nullable_null(value: &Value, schema: Option<Schema<'_>>) -> bool {
    value.is_null() && schema.is_some_and(|s| !s.nullable())
}

/// The most bytes the defaults of one object may add: no object of this size can be
/// stored.
const MAX_DEFAULT_BYTES: usize = 2 * MAX_REQUEST_BODY;

/// Sets every field that is missing, or null where the schema does not allow
/// null, to the default its schema declares.
///
/// A default is repeated in every element that lacks it. An object that this makes larger
/// than any that can be stored is left without the rest of its defaults.
///
/// # Errors
/// Not every default had room.
pub fn apply_defaults(value: &mut Value, schema: Schema<'_>) -> Result<(), DefaultsTooLarge> {
    let mut room = Room {
        bytes: MAX_DEFAULT_BYTES,
        exceeded: false,
    };
    fill(value, schema, &mut room);
    if room.exceeded {
        Err(DefaultsTooLarge)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the defaults of the object take more than {MAX_DEFAULT_BYTES} bytes")]
pub struct DefaultsTooLarge;

/// The room defaults have left.
struct Room {
    bytes: usize,
    exceeded: bool,
}

/// The value of `default`, for a member called `name`, if there is `room` for it.
fn charged(default: Option<&str>, name: &str, room: &mut Room) -> Option<Value> {
    let text = default?;
    // The name comes with quotes and a colon.
    if let Some(left) = room.bytes.checked_sub(name.len() + 3 + text.len()) {
        room.bytes = left;
        parse(Some(text))
    } else {
        room.exceeded = true;
        None
    }
}

fn fill(value: &mut Value, schema: Schema<'_>, room: &mut Room) {
    match value {
        Value::Object(object) => {
            for field in schema.fields() {
                let set = object
                    .get(field.name())
                    .is_some_and(|present| !non_nullable_null(present, Some(field.schema())));
                if !set && let Some(default) = charged(field.default(), field.name(), room) {
                    object.insert(field.name().to_owned(), default);
                }
            }
            for (key, child) in object.iter_mut() {
                if let Some(field) = schema.field(key) {
                    fill(child, field.schema(), room);
                } else if let Some(additional) = schema.additional() {
                    default_item(child, schema, additional, room);
                }
            }
        }
        Value::Array(array) => {
            if let Some(items) = schema.items() {
                for child in array {
                    default_item(child, schema, items, room);
                }
            }
        }
        // A default is JSON of its own, where an integer may be written as a float.
        Value::Number(number) => {
            if let Some(integer) = converted(number, schema) {
                *number = integer;
            }
        }
        _ => {}
    }
}

fn default_item(child: &mut Value, parent: Schema<'_>, schema: Schema<'_>, room: &mut Room) {
    if non_nullable_null(child, Some(schema))
        && let Some(default) = charged(parent.item_default(), "", room)
    {
        *child = default;
    }
    fill(child, schema, room);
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
                if non_nullable_null(child, child_schema) {
                    let default = match field {
                        Some(field) => field.default(),
                        None => schema.and_then(Schema::item_default),
                    };
                    return parse(default).is_some();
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
