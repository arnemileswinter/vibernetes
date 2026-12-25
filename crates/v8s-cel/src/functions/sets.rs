//! The cel-go `sets` extension.

use super::{Cx, Function, list};
use crate::error::Result;
use crate::value::Value;

fn contains(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (set, wanted) = (list(&args[0])?, list(&args[1])?);
    Ok(Value::Bool(
        wanted.iter().all(|w| set.iter().any(|s| s.equals(w))),
    ))
}

fn equivalent(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (a, b) = (list(&args[0])?, list(&args[1])?);
    let within = |x: &[Value], y: &[Value]| x.iter().all(|i| y.iter().any(|j| i.equals(j)));
    Ok(Value::Bool(within(a, b) && within(b, a)))
}

fn intersects(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (a, b) = (list(&args[0])?, list(&args[1])?);
    Ok(Value::Bool(a.iter().any(|i| b.iter().any(|j| i.equals(j)))))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("sets.contains", 2..=2, contains),
    Function::global("sets.equivalent", 2..=2, equivalent),
    Function::global("sets.intersects", 2..=2, intersects),
];
