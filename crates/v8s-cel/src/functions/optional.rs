//! Optional values: `optional.of`, `orValue` and friends. The `?.` and `[?]` operators
//! are part of the evaluator.

use super::{Cx, Function, list, new_list};
use crate::error::{EvalError, Result};
use crate::value::Value;

fn is_zero(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Int(i) => *i == 0,
        Value::Uint(u) => *u == 0,
        Value::Double(d) => *d == 0.0,
        Value::String(s) => s.is_empty(),
        Value::Bytes(b) => b.is_empty(),
        Value::List(items) => items.is_empty(),
        Value::Map(entries) => entries.is_empty(),
        Value::Duration(d) => d.nanos() == 0,
        Value::Timestamp(t) => t.unix() == 0,
        Value::Optional(inner) => inner.is_none(),
        _ => false,
    }
}

fn of(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::some(args[0].clone()))
}

fn of_non_zero_value(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(if is_zero(&args[0]) {
        Value::Optional(None)
    } else {
        Value::some(args[0].clone())
    })
}

fn none(_: &mut Cx<'_, '_>, _: &[Value]) -> Result {
    Ok(Value::Optional(None))
}

fn inner(value: &Value) -> Result<Option<&Value>> {
    match value {
        Value::Optional(inner) => Ok(inner.as_deref()),
        _ => Err(EvalError::NoOverload),
    }
}

fn has_value(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(inner(&args[0])?.is_some()))
}

fn value(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    inner(&args[0])?
        .cloned()
        .ok_or_else(|| EvalError::new("optional.none() dereference"))
}

fn or(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    inner(&args[1])?;
    Ok(match inner(&args[0])? {
        Some(_) => args[0].clone(),
        None => args[1].clone(),
    })
}

fn or_value(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(inner(&args[0])?.cloned().unwrap_or_else(|| args[1].clone()))
}

fn unwrap(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let items = list(&args[0])?;
    cx.tracker.step(items.len() as u64)?;
    let mut present = Vec::new();
    for item in items {
        if let Some(value) = inner(item)? {
            present.push(value.clone());
        }
    }
    new_list(cx, present)
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("optional.of", 1..=1, of),
    Function::global("optional.ofNonZeroValue", 1..=1, of_non_zero_value),
    Function::global("optional.none", 0..=0, none),
    Function::global("optional.unwrap", 1..=1, unwrap),
    Function::member("unwrapOpt", 1..=1, unwrap),
    Function::member("hasValue", 1..=1, has_value),
    Function::member("value", 1..=1, value),
    Function::member("or", 2..=2, or),
    Function::member("orValue", 2..=2, or_value),
];
