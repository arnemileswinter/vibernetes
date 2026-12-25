//! An updated value next to the value it replaces: which parts of one correspond to
//! which parts of the other, and whether they are the same. A rule that a stored value
//! already breaks is not held against an update that leaves the value alone.

use std::cell::OnceCell;
use std::collections::HashMap;

use serde_json::Value;

use super::{Field, Kind, ListType, Schema};

/// A value and the old value at the same place in the schema.
pub struct Correlated<'a> {
    value: &'a Value,
    old: &'a Value,
    schema: Schema<'a>,
    unchanged: OnceCell<bool>,
    /// The elements of an old list map, by key.
    entries: OnceCell<HashMap<String, &'a Value>>,
}

impl<'a> Correlated<'a> {
    #[must_use]
    pub fn new(value: &'a Value, old: &'a Value, schema: Schema<'a>) -> Self {
        Self {
            value,
            old,
            schema,
            unchanged: OnceCell::new(),
            entries: OnceCell::new(),
        }
    }

    /// The value that is replaced.
    #[must_use]
    pub fn old(&self) -> &'a Value {
        self.old
    }

    /// Whether nothing below here changed. An object with a key the schema does not
    /// describe counts as changed.
    #[must_use]
    pub fn unchanged(&self) -> bool {
        *self.unchanged.get_or_init(|| match (self.value, self.old) {
            (Value::Object(new), Value::Object(old)) => {
                new.len() == old.len()
                    && new
                        .keys()
                        .all(|name| self.key(name).is_some_and(|child| child.unchanged()))
            }
            (Value::Array(new), Value::Array(old)) => {
                new.len() == old.len()
                    && if self.schema.list_type() == ListType::Map {
                        (0..new.len())
                            .all(|at| self.index(at).is_some_and(|child| child.unchanged()))
                    } else {
                        new == old
                    }
            }
            (new, old) => new == old,
        })
    }

    /// The value under `name` of an object, if both objects have it and the schema
    /// describes it.
    #[must_use]
    pub fn key(&self, name: &str) -> Option<Self> {
        let old = self.old.as_object()?.get(name)?;
        let value = self.value.as_object()?.get(name)?;
        let schema = self.schema.field(name).map(Field::schema).or_else(|| {
            // `additionalProperties: true` describes nothing.
            self.schema
                .additional()
                .filter(|s| s.kind() != Kind::Untyped || s.preserve_unknown_fields())
        })?;
        Some(Self::new(value, old, schema))
    }

    /// The element at `at` of a list map, if the old list has one with the same key.
    /// Elements of other lists have no old value of their own.
    #[must_use]
    pub fn index(&self, at: usize) -> Option<Self> {
        if self.schema.list_type() != ListType::Map {
            return None;
        }
        let value = self.value.as_array()?.get(at)?;
        let key = entry_key(self.schema, value)?;
        let entries = self.entries.get_or_init(|| {
            let mut entries = HashMap::new();
            for item in self.old.as_array().into_iter().flatten() {
                if let Some(key) = entry_key(self.schema, item) {
                    entries.entry(key).or_insert(item);
                }
            }
            entries
        });
        Some(Self::new(
            value,
            entries.get(&key).copied()?,
            self.schema.items()?,
        ))
    }
}

/// The key of a list map element: all its key fields, which must be present scalars.
fn entry_key(schema: Schema<'_>, item: &Value) -> Option<String> {
    let mut key = String::new();
    for name in schema.list_map_keys() {
        let part = item
            .get(name)
            .filter(|part| !matches!(part, Value::Null | Value::Array(_) | Value::Object(_)))?;
        key.push_str(&part.to_string());
        key.push('\0');
    }
    (!key.is_empty()).then_some(key)
}
