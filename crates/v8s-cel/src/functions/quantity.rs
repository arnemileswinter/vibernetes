//! The Kubernetes quantity library.

use ::std::cmp::Ordering;
use ::std::sync::Arc;

use v8s_api::quantity::{Format, Quantity};

use super::{Cx, Function, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

fn quantity(value: &Value) -> Result<&Quantity> {
    match value {
        Value::Quantity(quantity) => Ok(quantity),
        _ => Err(EvalError::NoOverload),
    }
}

fn to_quantity(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    string(&args[0])?
        .parse::<Quantity>()
        .map(|quantity| Value::Quantity(Arc::new(quantity)))
        .map_err(|error| EvalError::new(error.to_string()))
}

fn is_quantity(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(string(&args[0])?.parse::<Quantity>().is_ok()))
}

fn sign(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(i64::from(quantity(&args[0])?.sign())))
}

/// The value when it is a whole number an `int` can hold.
fn whole(quantity: &Quantity) -> Option<i64> {
    let value = quantity.value();
    (quantity.cmp_i64(value) == Ordering::Equal).then_some(value)
}

fn is_integer(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(whole(quantity(&args[0])?).is_some()))
}

fn as_integer(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    whole(quantity(&args[0])?)
        .map(Value::Int)
        .ok_or_else(|| EvalError::new("cannot convert value to integer"))
}

fn as_approximate_float(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Double(quantity(&args[0])?.as_approximate_f64()))
}

fn compare(args: &[Value]) -> Result<Ordering> {
    Ok(quantity(&args[0])?.cmp(quantity(&args[1])?))
}

fn is_greater_than(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(compare(args)? == Ordering::Greater))
}

fn is_less_than(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(compare(args)? == Ordering::Less))
}

fn compare_to(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(compare(args)? as i64))
}

fn operand(value: &Value) -> Result<Quantity> {
    match value {
        Value::Quantity(quantity) => Ok(Quantity::clone(quantity)),
        Value::Int(i) => Ok(Quantity::new(*i, Format::DecimalExponent)),
        _ => Err(EvalError::NoOverload),
    }
}

fn computed(cx: &mut Cx<'_, '_>, quantity: Quantity) -> Result {
    let value = Value::Quantity(Arc::new(quantity));
    cx.tracker.hold(&value)?;
    Ok(value)
}

fn add(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let mut sum = Quantity::clone(quantity(&args[0])?);
    sum.add(&operand(&args[1])?);
    computed(cx, sum)
}

fn sub(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let mut difference = Quantity::clone(quantity(&args[0])?);
    difference.sub(&operand(&args[1])?);
    computed(cx, difference)
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("quantity", 1..=1, to_quantity),
    Function::global("isQuantity", 1..=1, is_quantity),
    Function::global("sign", 1..=1, sign),
    Function::member("sign", 1..=1, sign),
    Function::member("isInteger", 1..=1, is_integer),
    Function::member("asInteger", 1..=1, as_integer),
    Function::member("asApproximateFloat", 1..=1, as_approximate_float),
    Function::member("isGreaterThan", 2..=2, is_greater_than),
    Function::member("isLessThan", 2..=2, is_less_than),
    Function::member("compareTo", 2..=2, compare_to),
    Function::member("add", 2..=2, add),
    Function::member("sub", 2..=2, sub),
];
