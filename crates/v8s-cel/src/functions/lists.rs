//! List functions: the cel-go `lists` extension and the Kubernetes list library.

use ::std::cmp::Ordering;

use super::std::all_comparable;
use super::{Cx, Function, has, int, list, new_list};
use crate::error::{EvalError, Result};
use crate::value::Value;

/// Elements `lists.range` may produce.
const MAX_RANGE: i64 = 1 << 20;

fn is_sorted(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    cx.tracker.walk(items, 1)?;
    if !all_comparable(items) {
        return Err(EvalError::NoOverload);
    }
    Ok(Value::Bool(items.windows(2).all(|pair| {
        pair[0].compare(&pair[1]) != Some(Ordering::Greater)
    })))
}

fn sum(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    let mut total = match items.first() {
        None => return Ok(Value::Int(0)),
        Some(first @ (Value::Int(_) | Value::Uint(_) | Value::Double(_) | Value::Duration(_))) => {
            first.clone()
        }
        Some(_) => return Err(EvalError::NoOverload),
    };
    cx.tracker.step(items.len() as u64)?;
    for item in &items[1..] {
        total = super::call(
            "_+_",
            false,
            &[total, item.clone()],
            super::Libraries::default(),
            cx,
        )?;
    }
    Ok(total)
}

fn extreme(cx: &mut Cx<'_, '_>, args: &[Value], name: &str, replace_on: Ordering) -> Result {
    let items = list(&args[0])?;
    cx.tracker.walk(items, 1)?;
    if !all_comparable(items) {
        return Err(EvalError::NoOverload);
    }
    let mut result: Option<&Value> = None;
    for item in items {
        match result {
            Some(current) if current.compare(item) != Some(replace_on) => {}
            _ => result = Some(item),
        }
    }
    result
        .cloned()
        .ok_or_else(|| EvalError::new(format!("{name} called on empty list")))
}

fn min(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    extreme(cx, args, "min", Ordering::Greater)
}

fn max(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    extreme(cx, args, "max", Ordering::Less)
}

fn position<'v>(
    cx: &mut Cx<'_, '_>,
    items: impl Iterator<Item = (usize, &'v Value)>,
    wanted: &Value,
) -> Result {
    for (index, item) in items {
        if item.same(wanted, cx.tracker)? {
            return Ok(Value::Int(i64::try_from(index).unwrap_or(i64::MAX)));
        }
    }
    Ok(Value::Int(-1))
}

fn index_of(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    position(cx, list(&args[0])?.iter().enumerate(), &args[1])
}

fn last_index_of(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    position(cx, list(&args[0])?.iter().enumerate().rev(), &args[1])
}

fn includes(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    match &args[0] {
        Value::List(items) => has(cx, items, &args[1]),
        other => other.same(&args[1], cx.tracker),
    }
    .map(Value::Bool)
}

fn slice(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    let (start, end) = (int(&args[1])?, int(&args[2])?);
    if start < 0 || end < 0 {
        return Err(EvalError::new(format!(
            "cannot slice({start}, {end}), negative indexes not supported"
        )));
    }
    if start > end {
        return Err(EvalError::new(format!(
            "cannot slice({start}, {end}), start index must be less than or equal to end index"
        )));
    }
    let size = i64::try_from(items.len()).unwrap_or(i64::MAX);
    if end > size {
        return Err(EvalError::new(format!(
            "cannot slice({start}, {end}), list is length {size}"
        )));
    }
    let range = usize::try_from(start).unwrap_or(0)..usize::try_from(end).unwrap_or(0);
    new_list(cx, items[range].to_vec())
}

fn flatten_into(
    cx: &mut Cx<'_, '_>,
    items: &[Value],
    depth: i64,
    out: &mut Vec<Value>,
) -> Result<()> {
    cx.tracker.step(1 + items.len() as u64)?;
    for item in items {
        match item {
            Value::List(inner) if depth > 0 => flatten_into(cx, inner, depth - 1, out)?,
            other => {
                cx.tracker.hold_bytes(16)?;
                out.push(other.clone());
            }
        }
    }
    Ok(())
}

fn flatten(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    let depth = match args.get(1) {
        None => 1,
        Some(depth) => int(depth)?,
    };
    if depth < 0 {
        return Err(EvalError::new("level must be non-negative"));
    }
    let mut out = Vec::new();
    flatten_into(cx, items, depth, &mut out)?;
    Ok(Value::list(out))
}

fn distinct(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let mut out: Vec<Value> = Vec::new();
    for item in list(&args[0])? {
        if !has(cx, &out, item)? {
            out.push(item.clone());
        }
    }
    new_list(cx, out)
}

fn range(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let count = int(&args[0])?;
    if count > MAX_RANGE {
        return Err(EvalError::new(format!(
            "lists.range({count}) exceeds the limit of {MAX_RANGE} elements"
        )));
    }
    new_list(cx, (0..count.max(0)).map(Value::Int).collect())
}

fn reverse(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_list(cx, list(&args[0])?.iter().rev().cloned().collect())
}

/// The items in the order of their keys.
fn sorted(cx: &mut Cx<'_, '_>, items: &[Value], keys: &[Value]) -> Result {
    let comparisons = 1 + u64::from(keys.len().checked_ilog2().unwrap_or(0));
    cx.tracker.walk(keys, comparisons)?;
    if !all_comparable(keys) {
        return Err(EvalError::new("list elements must have the same type"));
    }
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by(|a, b| keys[*a].sort_order(&keys[*b]));
    new_list(cx, order.into_iter().map(|i| items[i].clone()).collect())
}

fn sort(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    sorted(cx, items, items)
}

/// `list.sortBy(e, key)`, once the macro has computed the keys.
fn sort_by_associated_keys(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (items, keys) = (list(&args[0])?, list(&args[1])?);
    if items.len() != keys.len() {
        return Err(EvalError::new(format!(
            "@sortByAssociatedKeys() expected a list of the same size as the associated keys list, but got {} and {} elements respectively.",
            items.len(),
            keys.len()
        )));
    }
    sorted(cx, items, keys)
}

fn first(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(list(&args[0])?
        .first()
        .map_or(Value::Optional(None), |v| Value::some(v.clone())))
}

fn last(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(list(&args[0])?
        .last()
        .map_or(Value::Optional(None), |v| Value::some(v.clone())))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::member("isSorted", 1..=1, is_sorted),
    Function::member("sum", 1..=1, sum),
    Function::member("min", 1..=1, min),
    Function::member("max", 1..=1, max),
    Function::member("indexOf", 2..=2, index_of),
    Function::member("lastIndexOf", 2..=2, last_index_of),
    Function::member("includes", 2..=2, includes),
    Function::member("slice", 3..=3, slice),
    Function::member("flatten", 1..=2, flatten),
    Function::member("distinct", 1..=1, distinct),
    Function::global("lists.range", 1..=1, range),
    Function::member("reverse", 1..=1, reverse),
    Function::member("sort", 1..=1, sort),
    Function::member("@sortByAssociatedKeys", 2..=2, sort_by_associated_keys),
    Function::member("first", 1..=1, first),
    Function::member("last", 1..=1, last),
];
