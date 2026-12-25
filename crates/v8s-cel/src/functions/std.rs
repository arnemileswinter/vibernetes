//! The CEL standard library: operators, conversions, string tests, time accessors.

use ::std::cmp::Ordering;
use ::std::sync::Arc;

use super::{Cx, Function, new_string, string};
use crate::error::{EvalError, Result};
use crate::time::{Duration, Timestamp, zone_offset};
use crate::value::{Key, MapValue, Value};

const INT_OVERFLOW: &str = "integer overflow";
const UINT_OVERFLOW: &str = "unsigned integer overflow";

fn overflow<T>(value: Option<T>, message: &str) -> Result<T> {
    value.ok_or_else(|| EvalError::new(message))
}

fn add(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    use Value::{Bytes, Double, Int, List, String, Uint};
    Ok(match (&args[0], &args[1]) {
        (Int(a), Int(b)) => Int(overflow(a.checked_add(*b), INT_OVERFLOW)?),
        (Uint(a), Uint(b)) => Uint(overflow(a.checked_add(*b), UINT_OVERFLOW)?),
        (Double(a), Double(b)) => Double(a + b),
        (String(a), String(b)) => {
            cx.tracker.hold_bytes((a.len() + b.len()) as u64)?;
            let mut out = ::std::string::String::with_capacity(a.len() + b.len());
            out.push_str(a);
            out.push_str(b);
            String(Arc::from(out))
        }
        (Bytes(a), Bytes(b)) => {
            cx.tracker.hold_bytes((a.len() + b.len()) as u64)?;
            Bytes([a.as_ref(), b.as_ref()].concat().into())
        }
        (List(a), List(b)) => {
            let sum = List(Arc::new(a.plus(b)?));
            cx.tracker.hold(&sum)?;
            sum
        }
        (Value::Timestamp(t), Value::Duration(d)) | (Value::Duration(d), Value::Timestamp(t)) => {
            Value::Timestamp(overflow(t.add(*d), "timestamp overflow")?)
        }
        (Value::Duration(a), Value::Duration(b)) => {
            Value::Duration(Duration(overflow(a.0.checked_add(b.0), INT_OVERFLOW)?))
        }
        _ => return Err(EvalError::NoOverload),
    })
}

fn subtract(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    use Value::{Double, Int, Uint};
    Ok(match (&args[0], &args[1]) {
        (Int(a), Int(b)) => Int(overflow(a.checked_sub(*b), INT_OVERFLOW)?),
        (Uint(a), Uint(b)) => Uint(overflow(a.checked_sub(*b), UINT_OVERFLOW)?),
        (Double(a), Double(b)) => Double(a - b),
        (Value::Timestamp(a), Value::Timestamp(b)) => {
            Value::Duration(overflow(a.since(*b), INT_OVERFLOW)?)
        }
        (Value::Timestamp(t), Value::Duration(d)) => {
            let negated = Duration(overflow(d.0.checked_neg(), INT_OVERFLOW)?);
            Value::Timestamp(overflow(t.add(negated), "timestamp overflow")?)
        }
        (Value::Duration(a), Value::Duration(b)) => {
            Value::Duration(Duration(overflow(a.0.checked_sub(b.0), INT_OVERFLOW)?))
        }
        _ => return Err(EvalError::NoOverload),
    })
}

fn multiply(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    use Value::{Double, Int, Uint};
    Ok(match (&args[0], &args[1]) {
        (Int(a), Int(b)) => Int(overflow(a.checked_mul(*b), INT_OVERFLOW)?),
        (Uint(a), Uint(b)) => Uint(overflow(a.checked_mul(*b), UINT_OVERFLOW)?),
        (Double(a), Double(b)) => Double(a * b),
        _ => return Err(EvalError::NoOverload),
    })
}

fn divide(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    use Value::{Double, Int, Uint};
    Ok(match (&args[0], &args[1]) {
        (Int(_), Int(0)) | (Uint(_), Uint(0)) => return Err(EvalError::new("division by zero")),
        (Int(a), Int(b)) => Int(overflow(a.checked_div(*b), INT_OVERFLOW)?),
        (Uint(a), Uint(b)) => Uint(a / b),
        (Double(a), Double(b)) => Double(a / b),
        _ => return Err(EvalError::NoOverload),
    })
}

fn modulo(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    use Value::{Int, Uint};
    Ok(match (&args[0], &args[1]) {
        (Int(_), Int(0)) | (Uint(_), Uint(0)) => return Err(EvalError::new("modulus by zero")),
        (Int(a), Int(b)) => Int(overflow(a.checked_rem(*b), INT_OVERFLOW)?),
        (Uint(a), Uint(b)) => Uint(a % b),
        _ => return Err(EvalError::NoOverload),
    })
}

fn negate(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(match &args[0] {
        Value::Int(a) => Value::Int(overflow(a.checked_neg(), INT_OVERFLOW)?),
        Value::Double(a) => Value::Double(-a),
        Value::Duration(d) => Value::Duration(Duration(overflow(d.0.checked_neg(), INT_OVERFLOW)?)),
        _ => return Err(EvalError::NoOverload),
    })
}

fn not(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    match &args[0] {
        Value::Bool(b) => Ok(Value::Bool(!b)),
        _ => Err(EvalError::NoOverload),
    }
}

fn equals(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(args[0].same(&args[1])?))
}

fn not_equals(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(!args[0].same(&args[1])?))
}

fn ordered(args: &[Value], accept: fn(Ordering) -> bool) -> Result {
    if !args[0].is_comparable_with(&args[1]) {
        return Err(EvalError::NoOverload);
    }
    Ok(Value::Bool(args[0].compare(&args[1]).is_some_and(accept)))
}

fn less(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    ordered(args, Ordering::is_lt)
}

fn less_equals(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    ordered(args, Ordering::is_le)
}

fn greater(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    ordered(args, Ordering::is_gt)
}

fn greater_equals(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    ordered(args, Ordering::is_ge)
}

fn contained(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    match &args[1] {
        Value::List(items) => {
            let mut failure = None;
            for item in items.iter() {
                match item.same(&args[0]) {
                    Ok(true) => return Ok(Value::Bool(true)),
                    Ok(false) => {}
                    Err(error) => failure = failure.or(Some(error)),
                }
            }
            failure.map_or(Ok(Value::Bool(false)), Err)
        }
        Value::Map(entries) => Ok(Value::Bool(
            Key::from_value(&args[0]).is_some_and(|key| entries.get(&key).is_some()),
        )),
        _ => Err(EvalError::NoOverload),
    }
}

/// The element at an index or key; `None` when there is none.
pub(crate) fn index_opt(container: &Value, index: &Value) -> Result<Option<Value>> {
    match container {
        Value::List(items) => {
            let Some(Key::Int(position)) = Key::from_value(index).map(|key| match key {
                Key::Uint(u) => i64::try_from(u).map_or(Key::Uint(u), Key::Int),
                other => other,
            }) else {
                return Err(EvalError::new(format!(
                    "unsupported index type '{}' in list",
                    index.type_name()
                )));
            };
            Ok(usize::try_from(position)
                .ok()
                .and_then(|position| items.get(position))
                .cloned())
        }
        Value::Map(entries) => {
            let Some(key) = Key::from_value(index) else {
                return Err(EvalError::new(format!(
                    "unsupported key type: {}",
                    index.type_name()
                )));
            };
            Ok(entries.lookup(&key).cloned())
        }
        _ => Err(EvalError::NoOverload),
    }
}

pub(crate) fn index(container: &Value, index: &Value) -> Result {
    match index_opt(container, index)? {
        Some(value) => Ok(value),
        None => Err(match (container, index) {
            (Value::List(_), index) => {
                EvalError::new(format!("index out of bounds: {}", display(index)))
            }
            (_, index) => EvalError::new(format!("no such key: {}", display(index))),
        }),
    }
}

fn index_function(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    index(&args[0], &args[1])
}

/// Inserts into the map a transform builds; a key seen twice is an error.
pub(crate) fn map_insert(map: &mut MapValue, key: &Value, value: Value) -> Result<()> {
    let Some(key) = Key::from_value(key) else {
        return Err(EvalError::new(format!(
            "unsupported key type: {}",
            key.type_name()
        )));
    };
    if map.insert(key.clone(), value).is_some() {
        return Err(EvalError::new(format!(
            "insert failed: key '{key}' already exists"
        )));
    }
    Ok(())
}

fn map_insert_function(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let Value::Map(entries) = &args[0] else {
        return Err(EvalError::NoOverload);
    };
    let mut entries = MapValue::clone(entries);
    match args {
        [_, Value::Map(more)] => {
            for (key, value) in more.iter() {
                map_insert(&mut entries, &key.to_value(), value.clone())?;
            }
        }
        [_, key, value] => map_insert(&mut entries, key, value.clone())?,
        _ => return Err(EvalError::NoOverload),
    }
    let map = Value::map(entries);
    cx.tracker.hold(&map)?;
    Ok(map)
}

fn size(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let size = match &args[0] {
        Value::String(s) => s.chars().count(),
        Value::Bytes(b) => b.len(),
        Value::List(items) => items.len(),
        Value::Map(entries) => entries.len(),
        _ => return Err(EvalError::NoOverload),
    };
    Ok(Value::Int(i64::try_from(size).unwrap_or(i64::MAX)))
}

fn contains(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(string(&args[0])?.contains(string(&args[1])?)))
}

fn starts_with(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(
        string(&args[0])?.starts_with(string(&args[1])?),
    ))
}

fn ends_with(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(string(&args[0])?.ends_with(string(&args[1])?)))
}

fn matches(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, pattern) = (string(&args[0])?, string(&args[1])?);
    Ok(Value::Bool(super::regex::compile(pattern)?.is_match(text)))
}

/// A double as Go's `strconv.FormatFloat(f, 'g', -1, 64)` writes it.
pub(crate) fn format_double(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "+Inf" } else { "-Inf" }.to_owned();
    }
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    if (-4..6).contains(&exponent) {
        return format!("{value}");
    }
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent.abs())
}

/// How a value reads inside an error message.
fn display(value: &Value) -> String {
    match value {
        Value::String(s) => s.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Uint(u) => u.to_string(),
        Value::Double(d) => format_double(*d),
        Value::Bool(b) => b.to_string(),
        other => other.type_name().to_owned(),
    }
}

fn to_string(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let text = match &args[0] {
        Value::String(_) => return Ok(args[0].clone()),
        Value::Int(i) => i.to_string(),
        Value::Uint(u) => u.to_string(),
        Value::Double(d) => format_double(*d),
        Value::Bool(b) => b.to_string(),
        Value::Bytes(b) => ::std::str::from_utf8(b)
            .map_err(|_| EvalError::new("invalid UTF-8 in bytes, cannot convert to string"))?
            .to_owned(),
        Value::Timestamp(t) => t.to_string(),
        Value::Duration(d) => d.to_string(),
        _ => return Err(EvalError::NoOverload),
    };
    new_string(cx, text)
}

fn double_to_int(value: f64) -> Option<i64> {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the range is checked and truncation towards zero is the conversion"
    )]
    (value.is_finite()
        && value > -9_223_372_036_854_775_809.0
        && value < 9_223_372_036_854_775_808.0)
        .then_some(value as i64)
}

fn to_int(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(match &args[0] {
        Value::Int(i) => *i,
        Value::Uint(u) => overflow(i64::try_from(*u).ok(), INT_OVERFLOW)?,
        Value::Double(d) => overflow(double_to_int(*d), INT_OVERFLOW)?,
        Value::String(s) => s.parse().map_err(|_| {
            EvalError::new(format!("strconv.ParseInt: parsing {s:?}: invalid syntax"))
        })?,
        Value::Timestamp(t) => t.unix(),
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_uint(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Uint(match &args[0] {
        Value::Uint(u) => *u,
        Value::Int(i) => overflow(u64::try_from(*i).ok(), UINT_OVERFLOW)?,
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the range is checked and truncation towards zero is the conversion"
        )]
        Value::Double(d) => overflow(
            (d.is_finite() && *d > -1.0 && *d < 18_446_744_073_709_551_616.0).then_some(*d as u64),
            UINT_OVERFLOW,
        )?,
        Value::String(s) => s.parse().map_err(|_| {
            EvalError::new(format!("strconv.ParseUint: parsing {s:?}: invalid syntax"))
        })?,
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_double(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    #[expect(clippy::cast_precision_loss, reason = "the conversion CEL defines")]
    Ok(Value::Double(match &args[0] {
        Value::Double(d) => *d,
        Value::Int(i) => *i as f64,
        Value::Uint(u) => *u as f64,
        Value::String(s) => s.parse().map_err(|_| {
            EvalError::new(format!("strconv.ParseFloat: parsing {s:?}: invalid syntax"))
        })?,
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_bool(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(match &args[0] {
        Value::Bool(b) => *b,
        Value::String(s) => match s.as_ref() {
            "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
            "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
            other => {
                return Err(EvalError::new(format!(
                    "strconv.ParseBool: parsing {other:?}: invalid syntax"
                )));
            }
        },
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_bytes(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    match &args[0] {
        Value::Bytes(_) => Ok(args[0].clone()),
        Value::String(s) => {
            cx.tracker.hold_bytes(s.len() as u64)?;
            Ok(Value::Bytes(s.as_bytes().into()))
        }
        _ => Err(EvalError::NoOverload),
    }
}

fn to_timestamp(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Timestamp(match &args[0] {
        Value::Timestamp(t) => *t,
        Value::String(s) => s.parse().map_err(|()| {
            EvalError::new(format!(
                "parsing time {s:?} as \"2006-01-02T15:04:05.999999999Z07:00\": invalid timestamp"
            ))
        })?,
        Value::Int(i) => overflow(Timestamp::new(*i, 0), "timestamp overflow")?,
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_duration(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Duration(match &args[0] {
        Value::Duration(d) => *d,
        Value::String(s) => s
            .parse()
            .map_err(|()| EvalError::new(format!("time: invalid duration {s:?}")))?,
        _ => return Err(EvalError::NoOverload),
    }))
}

fn to_dyn(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(args[0].clone())
}

fn type_of(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Type(Arc::from(args[0].type_name())))
}

/// The calendar field of a timestamp at `index` of [`Timestamp::fields`], shifted by
/// `adjust`; durations answer with `of_duration`.
fn time_field(
    args: &[Value],
    index: usize,
    adjust: i64,
    of_duration: Option<fn(i64) -> i64>,
) -> Result {
    match (&args[0], of_duration) {
        (Value::Timestamp(t), _) => {
            let offset = match args.get(1) {
                None => 0,
                Some(zone) => {
                    let zone = string(zone)?;
                    zone_offset(zone, *t)
                        .ok_or_else(|| EvalError::new(format!("unknown time zone {zone}")))?
                }
            };
            Ok(Value::Int(t.fields(offset)[index] + adjust))
        }
        (Value::Duration(d), Some(convert)) if args.len() == 1 => {
            Ok(Value::Int(convert(d.nanos())))
        }
        _ => Err(EvalError::NoOverload),
    }
}

fn get_full_year(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 0, 0, None)
}

fn get_month(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 1, -1, None)
}

fn get_date(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 2, 0, None)
}

fn get_day_of_month(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 2, -1, None)
}

fn get_day_of_week(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 6, 0, None)
}

fn get_day_of_year(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 7, 0, None)
}

fn get_hours(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 3, 0, Some(|nanos| nanos / 3_600_000_000_000))
}

fn get_minutes(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 4, 0, Some(|nanos| nanos / 60_000_000_000))
}

fn get_seconds(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    time_field(args, 5, 0, Some(|nanos| nanos / 1_000_000_000))
}

fn get_milliseconds(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    match &args[0] {
        Value::Timestamp(t) => {
            if let Some(zone) = args.get(1) {
                let zone = string(zone)?;
                zone_offset(zone, *t)
                    .ok_or_else(|| EvalError::new(format!("unknown time zone {zone}")))?;
            }
            Ok(Value::Int(t.millis()))
        }
        Value::Duration(d) if args.len() == 1 => {
            Ok(Value::Int(d.nanos() % 1_000_000_000 / 1_000_000))
        }
        _ => Err(EvalError::NoOverload),
    }
}

/// The sort order of values of one comparable kind.
pub(crate) fn sort_order(a: &Value, b: &Value) -> Ordering {
    a.compare(b).unwrap_or(Ordering::Equal)
}

pub(crate) fn all_comparable(items: &[Value]) -> bool {
    items
        .windows(2)
        .all(|pair| pair[0].is_comparable_with(&pair[1]))
        && items
            .first()
            .is_none_or(|first| first.is_comparable_with(first))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("_+_", 2..=2, add),
    Function::global("_-_", 2..=2, subtract),
    Function::global("_*_", 2..=2, multiply),
    Function::global("_/_", 2..=2, divide),
    Function::global("_%_", 2..=2, modulo),
    Function::global("-_", 1..=1, negate),
    Function::global("!_", 1..=1, not),
    Function::global("_==_", 2..=2, equals),
    Function::global("_!=_", 2..=2, not_equals),
    Function::global("_<_", 2..=2, less),
    Function::global("_<=_", 2..=2, less_equals),
    Function::global("_>_", 2..=2, greater),
    Function::global("_>=_", 2..=2, greater_equals),
    Function::global("@in", 2..=2, contained),
    Function::global("_[_]", 2..=2, index_function),
    Function::global("cel.@mapInsert", 2..=3, map_insert_function),
    Function::global("size", 1..=1, size),
    Function::member("size", 1..=1, size),
    Function::member("contains", 2..=2, contains),
    Function::member("startsWith", 2..=2, starts_with),
    Function::member("endsWith", 2..=2, ends_with),
    Function::member("matches", 2..=2, matches),
    Function::global("matches", 2..=2, matches),
    Function::global("string", 1..=1, to_string),
    Function::global("int", 1..=1, to_int),
    Function::global("uint", 1..=1, to_uint),
    Function::global("double", 1..=1, to_double),
    Function::global("bool", 1..=1, to_bool),
    Function::global("bytes", 1..=1, to_bytes),
    Function::global("timestamp", 1..=1, to_timestamp),
    Function::global("duration", 1..=1, to_duration),
    Function::global("dyn", 1..=1, to_dyn),
    Function::global("type", 1..=1, type_of),
    Function::member("getFullYear", 1..=2, get_full_year),
    Function::member("getMonth", 1..=2, get_month),
    Function::member("getDate", 1..=2, get_date),
    Function::member("getDayOfMonth", 1..=2, get_day_of_month),
    Function::member("getDayOfWeek", 1..=2, get_day_of_week),
    Function::member("getDayOfYear", 1..=2, get_day_of_year),
    Function::member("getHours", 1..=2, get_hours),
    Function::member("getMinutes", 1..=2, get_minutes),
    Function::member("getSeconds", 1..=2, get_seconds),
    Function::member("getMilliseconds", 1..=2, get_milliseconds),
];
