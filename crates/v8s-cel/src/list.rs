//! Lists, and what their declared type makes of comparing and adding them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::Arc;

use crate::cost::Tracker;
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
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Identity<'v> {
    /// Null, or no value.
    Nothing,
    String(&'v str),
    Bytes(&'v [u8]),
    Other(String),
}

/// How often an identity is compared when it is looked up among `count`.
fn comparisons(count: usize) -> u64 {
    1 + u64::from(count.checked_ilog2().unwrap_or(0))
}

fn scalar<'v>(
    value: &'v Value,
    times: u64,
    tracker: &mut Tracker<'_>,
) -> Result<Option<Identity<'v>>> {
    tracker.step(times)?;
    tracker.read(value.bytes().saturating_mul(times))?;
    Ok(Some(match value {
        Value::List(_) | Value::Map(_) | Value::Object(_) | Value::Optional(_) => return Ok(None),
        Value::Null => Identity::Nothing,
        Value::String(text) => Identity::String(text),
        Value::Bytes(bytes) => Identity::Bytes(bytes),
        // Both zeros are one number.
        Value::Double(number) => Identity::Other(format!("double {:?}", number + 0.0)),
        other => {
            tracker.hold_bytes(other.bytes())?;
            Identity::Other(format!("{other:?}"))
        }
    }))
}

fn set_item<'v>(value: &'v Value, times: u64, tracker: &mut Tracker<'_>) -> Result<Identity<'v>> {
    scalar(value, times, tracker)?.ok_or_else(|| {
        EvalError::new("listSet operations are only supported on lists of scalar values")
    })
}

fn map_item<'v>(
    value: &'v Value,
    keys: &[String],
    times: u64,
    tracker: &mut Tracker<'_>,
) -> Result<Vec<Identity<'v>>> {
    let mut identity = Vec::with_capacity(keys.len());
    for key in keys {
        let held = match value {
            Value::Map(entries) => entries.field(key),
            _ => None,
        };
        let held = scalar(held.unwrap_or(&Value::Null), times, tracker)?;
        identity.push(held.unwrap_or(Identity::Nothing));
    }
    Ok(identity)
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
    pub(crate) fn same(&self, other: &Self, tracker: &mut Tracker<'_>) -> Result<bool> {
        if self.len() != other.len() {
            return Ok(false);
        }
        let times = comparisons(self.len());
        match &self.kind {
            ListKind::Atomic => {
                for (item, other) in self.iter().zip(other.iter()) {
                    if !item.same(other, tracker)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            ListKind::Set => {
                let own: BTreeSet<Identity<'_>> = self
                    .iter()
                    .map(|item| set_item(item, times, tracker))
                    .collect::<Result<_>>()?;
                let mut seen = BTreeSet::new();
                for item in other.iter() {
                    let identity = set_item(item, times, tracker)?;
                    if !own.contains(&identity) {
                        return Ok(false);
                    }
                    seen.insert(identity);
                }
                Ok(seen.len() == own.len())
            }
            ListKind::Map(keys) => {
                let own: BTreeMap<Vec<Identity<'_>>, &Value> = self
                    .iter()
                    .map(|item| Ok((map_item(item, keys, times, tracker)?, item)))
                    .collect::<Result<_>>()?;
                let mut seen = BTreeSet::new();
                for item in other.iter() {
                    let identity = map_item(item, keys, times, tracker)?;
                    let Some(own) = own.get(&identity) else {
                        return Ok(false);
                    };
                    if !own.same(item, tracker)? {
                        return Ok(false);
                    }
                    seen.insert(identity);
                }
                Ok(seen.len() == own.len())
            }
        }
    }

    /// This list and what `other` adds to it, of the kind of this one.
    pub(crate) fn plus(&self, other: &Self, tracker: &mut Tracker<'_>) -> Result<Self> {
        let times = comparisons(self.len() + other.len());
        let mut items = Vec::with_capacity(self.len() + other.len());
        items.extend(self.iter().cloned());
        match &self.kind {
            ListKind::Atomic => items.extend(other.iter().cloned()),
            ListKind::Set => {
                let mut held: BTreeSet<Identity<'_>> = self
                    .iter()
                    .map(|item| set_item(item, times, tracker))
                    .collect::<Result<_>>()?;
                for item in other.iter() {
                    if held.insert(set_item(item, times, tracker)?) {
                        items.push(item.clone());
                    }
                }
            }
            ListKind::Map(keys) => {
                let positions: BTreeMap<Vec<Identity<'_>>, usize> = self
                    .iter()
                    .enumerate()
                    .map(|(index, item)| Ok((map_item(item, keys, times, tracker)?, index)))
                    .collect::<Result<_>>()?;
                for item in other.iter() {
                    match positions.get(&map_item(item, keys, times, tracker)?) {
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
