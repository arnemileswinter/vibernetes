//! The cel-go `strings` extension at the version Kubernetes enables.

use super::std::format_double;
use super::{Cx, Function, int, list, new_list, new_string, string};
use crate::cost;
use crate::error::{EvalError, Result};
use crate::value::Value;

fn out_of_range(index: i64) -> EvalError {
    EvalError::new(format!("index out of range: {index}"))
}

/// The byte offset of a code point index; the string's length for the index one past
/// the end.
fn offset(text: &str, index: i64) -> Result<usize> {
    let wanted = usize::try_from(index).map_err(|_| out_of_range(index))?;
    text.char_indices()
        .map(|(at, _)| at)
        .chain([text.len()])
        .nth(wanted)
        .ok_or_else(|| out_of_range(index))
}

fn code_points(text: &str) -> i64 {
    i64::try_from(text.chars().count()).unwrap_or(i64::MAX)
}

fn char_at(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let text = string(&args[0])?;
    let start = offset(text, int(&args[1])?)?;
    let found = text[start..].chars().next().map(String::from);
    new_string(cx, found.unwrap_or_default())
}

fn index_of(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, search) = (string(&args[0])?, string(&args[1])?);
    let from = match args.get(2) {
        None => 0,
        Some(from) => int(from)?,
    };
    let start = offset(text, from)?;
    Ok(Value::Int(
        text[start..]
            .find(search)
            .map_or(-1, |at| code_points(&text[..start + at])),
    ))
}

fn last_index_of(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, search) = (string(&args[0])?, string(&args[1])?);
    let end = match args.get(2) {
        None => text.len(),
        Some(from) => {
            let from = int(from)?;
            offset(text, from)?;
            let last = from.saturating_add(code_points(search));
            offset(text, last.min(code_points(text)))?
        }
    };
    Ok(Value::Int(
        text[..end]
            .rfind(search)
            .map_or(-1, |at| code_points(&text[..at])),
    ))
}

fn lower_ascii(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, string(&args[0])?.to_ascii_lowercase())
}

fn upper_ascii(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, string(&args[0])?.to_ascii_uppercase())
}

fn replace(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, old, new) = (string(&args[0])?, string(&args[1])?, string(&args[2])?);
    let limit = match args.get(3) {
        None => -1,
        Some(limit) => int(limit)?,
    };
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let occurrences = if old.is_empty() {
        text.chars().count() + 1
    } else {
        text.matches(old).count()
    };
    let grown = occurrences.min(limit).saturating_mul(new.len());
    cx.tracker.hold_bytes((text.len() + grown) as u64)?;
    let replaced = if old.is_empty() {
        let mut out = String::with_capacity(text.len() + grown);
        let mut done = 0;
        for c in text.chars() {
            if done < limit {
                out.push_str(new);
                done += 1;
            }
            out.push(c);
        }
        if done < limit {
            out.push_str(new);
        }
        out
    } else {
        text.replacen(old, new, limit)
    };
    Ok(Value::string(replaced))
}

fn split(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, separator) = (string(&args[0])?, string(&args[1])?);
    let limit = match args.get(2) {
        None => -1,
        Some(limit) => int(limit)?,
    };
    let parts: Vec<&str> = match usize::try_from(limit) {
        Ok(0) => Vec::new(),
        Ok(limit) if separator.is_empty() => {
            let mut parts: Vec<&str> = Vec::new();
            let mut rest = text;
            while parts.len() + 1 < limit {
                let Some(c) = rest.chars().next() else { break };
                let (head, tail) = rest.split_at(c.len_utf8());
                parts.push(head);
                rest = tail;
            }
            if !rest.is_empty() {
                parts.push(rest);
            }
            parts
        }
        Ok(limit) => text.splitn(limit, separator).collect(),
        Err(_) if separator.is_empty() => text
            .char_indices()
            .map(|(at, c)| &text[at..at + c.len_utf8()])
            .collect(),
        Err(_) => text.split(separator).collect(),
    };
    cx.tracker.hold_bytes(text.len() as u64)?;
    new_list(cx, parts.into_iter().map(Value::string).collect())
}

fn substring(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let text = string(&args[0])?;
    let start = int(&args[1])?;
    let begin = offset(text, start)?;
    let finish = match args.get(2) {
        None => text.len(),
        Some(end) => {
            let end = int(end)?;
            let finish = offset(text, end)?;
            if start > end {
                return Err(EvalError::new(format!(
                    "invalid substring range. start: {start}, end: {end}"
                )));
            }
            finish
        }
    };
    new_string(cx, &text[begin..finish])
}

fn trim(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, string(&args[0])?.trim())
}

fn join(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let separator = match args.get(1) {
        None => "",
        Some(separator) => string(separator)?,
    };
    let parts = list(&args[0])?
        .iter()
        .map(string)
        .collect::<Result<Vec<&str>>>()?;
    let length = parts.iter().map(|p| p.len()).sum::<usize>()
        + separator.len() * parts.len().saturating_sub(1);
    cx.tracker.charge(cost::join(length))?;
    cx.tracker.hold_bytes(length as u64)?;
    Ok(Value::string(parts.join(separator)))
}

fn quote(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let text = string(&args[0])?;
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    new_string(cx, out)
}

/// A value as the `%s` clause prints it.
fn display(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(&b.to_string()),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Uint(u) => out.push_str(&u.to_string()),
        Value::Double(d) => out.push_str(&format_double(*d)),
        Value::String(s) => out.push_str(s),
        Value::Bytes(b) => out.push_str(&String::from_utf8_lossy(b)),
        Value::Timestamp(t) => out.push_str(&t.to_string()),
        Value::Duration(d) => out.push_str(&d.to_string()),
        Value::Type(name) => out.push_str(name),
        Value::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                display(item, out)?;
            }
            out.push(']');
        }
        Value::Map(entries) => {
            out.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                display(&key.to_value(), out)?;
                out.push_str(": ");
                display(value, out)?;
            }
            out.push('}');
        }
        other => {
            return Err(EvalError::new(format!(
                "string clause can only be used on strings, bools, bytes, ints, doubles, maps, lists, types, durations, and timestamps, was given {}",
                other.type_name()
            )));
        }
    }
    Ok(())
}

fn radix(value: &Value, verb: char) -> Result<String> {
    let (negative, magnitude) = match value {
        Value::Int(i) => (*i < 0, i.unsigned_abs()),
        Value::Uint(u) => (false, *u),
        Value::Bool(b) if verb == 'b' => return Ok(b.to_string()),
        Value::String(s) if matches!(verb, 'x' | 'X') => {
            return Ok(s
                .bytes()
                .map(|b| {
                    if verb == 'x' {
                        format!("{b:02x}")
                    } else {
                        format!("{b:02X}")
                    }
                })
                .collect());
        }
        Value::Bytes(bytes) if matches!(verb, 'x' | 'X') => {
            return Ok(bytes
                .iter()
                .map(|b| {
                    if verb == 'x' {
                        format!("{b:02x}")
                    } else {
                        format!("{b:02X}")
                    }
                })
                .collect());
        }
        other => {
            return Err(EvalError::new(format!(
                "only integers{} are allowed for this clause, was given {}",
                if verb == 'b' {
                    " and bools"
                } else {
                    ", byte buffers, and strings"
                },
                other.type_name()
            )));
        }
    };
    let digits = match verb {
        'b' => format!("{magnitude:b}"),
        'o' => format!("{magnitude:o}"),
        'x' => format!("{magnitude:x}"),
        _ => format!("{magnitude:X}"),
    };
    Ok(if negative {
        format!("-{digits}")
    } else {
        digits
    })
}

fn format(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (template, values) = (string(&args[0])?, list(&args[1])?);
    let mut out = String::with_capacity(template.len());
    let mut next = 0;
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut verb = chars
            .next()
            .ok_or_else(|| EvalError::new("unexpected end of string"))?;
        if verb == '%' {
            out.push('%');
            continue;
        }
        let mut precision = None;
        if verb == '.' {
            let mut digits = String::new();
            loop {
                verb = chars
                    .next()
                    .ok_or_else(|| EvalError::new("unexpected end of string"))?;
                if verb.is_ascii_digit() {
                    digits.push(verb);
                } else {
                    break;
                }
            }
            precision =
                Some(digits.parse::<usize>().map_err(|_| {
                    EvalError::new("error while parsing precision: invalid number")
                })?);
        }
        let Some(value) = values.get(next) else {
            return Err(EvalError::new(format!("index {next} out of range")));
        };
        next += 1;
        match verb {
            's' => display(value, &mut out)?,
            'd' => match value {
                Value::Int(i) => out.push_str(&i.to_string()),
                Value::Uint(u) => out.push_str(&u.to_string()),
                other => {
                    return Err(EvalError::new(format!(
                        "decimal clause can only be used on integers, was given {}",
                        other.type_name()
                    )));
                }
            },
            'f' | 'e' => {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "formatting an integer as a float"
                )]
                let number = match value {
                    Value::Double(d) => *d,
                    Value::Int(i) => *i as f64,
                    Value::Uint(u) => *u as f64,
                    other => {
                        return Err(EvalError::new(format!(
                            "{} clause can only be used on doubles, was given {}",
                            if verb == 'f' {
                                "fixed-point"
                            } else {
                                "scientific"
                            },
                            other.type_name()
                        )));
                    }
                };
                let precision = precision.unwrap_or(6);
                if verb == 'f' {
                    out.push_str(&format!("{number:.precision$}"));
                } else {
                    let text = format!("{number:.precision$e}");
                    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
                    let exponent: i32 = exponent.parse().unwrap_or(0);
                    let sign = if exponent < 0 { '-' } else { '+' };
                    out.push_str(&format!("{mantissa}e{sign}{:02}", exponent.abs()));
                }
            }
            'b' | 'o' | 'x' | 'X' => out.push_str(&radix(value, verb)?),
            other => {
                return Err(EvalError::new(format!(
                    "could not parse formatting clause: unrecognized formatting clause \"{other}\""
                )));
            }
        }
        cx.tracker.hold_bytes(0)?;
        if out.len() > 4 * 1024 * 1024 {
            return Err(EvalError::MemoryLimitExceeded);
        }
    }
    new_string(cx, out)
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::member("charAt", 2..=2, char_at),
    Function::member("indexOf", 2..=3, index_of),
    Function::member("lastIndexOf", 2..=3, last_index_of),
    Function::member("lowerAscii", 1..=1, lower_ascii),
    Function::member("upperAscii", 1..=1, upper_ascii),
    Function::member("replace", 3..=4, replace),
    Function::member("split", 2..=3, split),
    Function::member("substring", 2..=3, substring),
    Function::member("trim", 1..=1, trim),
    Function::member("join", 1..=2, join),
    Function::member("format", 2..=2, format),
    Function::global("strings.quote", 1..=1, quote),
];
