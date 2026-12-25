//! The cel-go `sets` extension.

use super::{Cx, Function, has, list};
use crate::error::Result;
use crate::value::Value;

fn has_all(cx: &mut Cx<'_, '_>, set: &[Value], wanted: &[Value]) -> Result<bool> {
    for value in wanted {
        if !has(cx, set, value)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn contains(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    has_all(cx, list(&args[0])?, list(&args[1])?).map(Value::Bool)
}

fn equivalent(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (a, b) = (list(&args[0])?, list(&args[1])?);
    Ok(Value::Bool(has_all(cx, b, a)? && has_all(cx, a, b)?))
}

fn intersects(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (a, b) = (list(&args[0])?, list(&args[1])?);
    for value in a {
        if has(cx, b, value)? {
            return Ok(Value::Bool(true));
        }
    }
    Ok(Value::Bool(false))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("sets.contains", 2..=2, contains),
    Function::global("sets.equivalent", 2..=2, equivalent),
    Function::global("sets.intersects", 2..=2, intersects),
];
