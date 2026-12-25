//! Lists, and what their declared type makes of comparing and adding them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::Arc;

use crate::error::{EvalError, Result};
use crate::value::Value;

/// What `x-kubernetes-list-type` says a list is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ListKind {
    #[default]
    Atomic,
    /// Of scalars, in no order; adding skips what is there already.
    Set,
    /// Of objects told apart by these fields, in no order; adding replaces the object with
    /// the same keys.
    Map(Arc<[String]>),
}

#[derive(Debug, Clone, Default)]
pub struct List {
    items: Vec<Value>,
    kind: ListKind,
}

/// The identity of an item: equal for equal scalars of the same type.
type Identity = String;

fn scalar(value: &Value) -> Option<Identity> {
    Some(match value {
        Value::List(_) | Value::Map(_) | Value::Object(_) | Value::Optional(_) => return None,
        Value::Null => String::new(),
        Value::String(text) => format!("string {text}"),
        // Both zeros are one number.
        Value::Double(number) => format!("double {:?}", number + 0.0),
        other => format!("{other:?}"),
    })
}

fn set_item(value: &Value) -> Result<Identity> {
    scalar(value).ok_or_else(|| {
        EvalError::new("listSet operations are only supported on lists of scalar values")
    })
}

fn map_item(value: &Value, keys: &[String]) -> Vec<Identity> {
    let held = |key: &String| match value {
        Value::Map(entries) => entries.field(key).and_then(scalar),
        _ => None,
    };
    keys.iter()
        .map(|key| held(key).unwrap_or_default())
        .collect()
}

impl List {
    #[must_use]
    pub const fn new(items: Vec<Value>, kind: ListKind) -> Self {
        Self { items, kind }
    }

    pub(crate) fn push(&mut self, item: Value) {
        self.items.push(item);
    }

    /// Whether the lists are equal by the kind of this one.
    pub(crate) fn same(&self, other: &Self) -> Result<bool> {
        if self.len() != other.len() {
            return Ok(false);
        }
        match &self.kind {
            ListKind::Atomic => {
                for (item, other) in self.iter().zip(other.iter()) {
                    if !item.same(other)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            ListKind::Set => {
                let own: BTreeSet<Identity> = self.iter().map(set_item).collect::<Result<_>>()?;
                let mut seen = BTreeSet::new();
                for item in other.iter() {
                    let identity = set_item(item)?;
                    if !own.contains(&identity) {
                        return Ok(false);
                    }
                    seen.insert(identity);
                }
                Ok(seen.len() == own.len())
            }
            ListKind::Map(keys) => {
                let own: BTreeMap<Vec<Identity>, &Value> = self
                    .iter()
                    .map(|item| (map_item(item, keys), item))
                    .collect();
                let mut seen = BTreeSet::new();
                for item in other.iter() {
                    let identity = map_item(item, keys);
                    let Some(own) = own.get(&identity) else {
                        return Ok(false);
                    };
                    if !own.same(item)? {
                        return Ok(false);
                    }
                    seen.insert(identity);
                }
                Ok(seen.len() == own.len())
            }
        }
    }

    /// This list and what `other` adds to it, of the kind of this one.
    pub(crate) fn plus(&self, other: &Self) -> Result<Self> {
        let mut items = Vec::with_capacity(self.len() + other.len());
        items.extend(self.iter().cloned());
        match &self.kind {
            ListKind::Atomic => items.extend(other.iter().cloned()),
            ListKind::Set => {
                let mut held: BTreeSet<Identity> =
                    self.iter().map(set_item).collect::<Result<_>>()?;
                for item in other.iter() {
                    if held.insert(set_item(item)?) {
                        items.push(item.clone());
                    }
                }
            }
            ListKind::Map(keys) => {
                let positions: BTreeMap<Vec<Identity>, usize> = self
                    .iter()
                    .enumerate()
                    .map(|(index, item)| (map_item(item, keys), index))
                    .collect();
                for item in other.iter() {
                    match positions.get(&map_item(item, keys)) {
                        Some(position) => items[*position] = item.clone(),
                        None => items.push(item.clone()),
                    }
                }
            }
        }
        Ok(Self::new(items, self.kind.clone()))
    }
}

impl Deref for List {
    type Target = [Value];

    fn deref(&self) -> &[Value] {
        &self.items
    }
}

impl From<Vec<Value>> for List {
    fn from(items: Vec<Value>) -> Self {
        Self::new(items, ListKind::Atomic)
    }
}
