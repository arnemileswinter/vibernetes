//! Regular expressions (RE2 syntax, linear time) and the Kubernetes `find`/`findAll`.

use regex_lite::Regex;

use super::{Cx, Function, int, new_list, new_string, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

/// Bytes a compiled program may take.
const SIZE_LIMIT: usize = 1 << 20;

pub(crate) fn compile(pattern: &str) -> Result<Regex> {
    regex_lite::RegexBuilder::new(pattern)
        .size_limit(SIZE_LIMIT)
        .build()
        .map_err(|error| EvalError::new(format!("Illegal regex: {error}")))
}

fn find(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, pattern) = (string(&args[0])?, string(&args[1])?);
    let found = compile(pattern)?.find(text).map_or("", |m| m.as_str());
    new_string(cx, found)
}

fn find_all(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, pattern) = (string(&args[0])?, string(&args[1])?);
    let limit = match args.get(2) {
        None => usize::MAX,
        Some(limit) => match int(limit)? {
            negative if negative < 0 => usize::MAX,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        },
    };
    let found: Vec<Value> = compile(pattern)?
        .find_iter(text)
        .take(limit)
        .map(|m| Value::string(m.as_str()))
        .collect();
    cx.tracker
        .hold_bytes(found.iter().map(Value::weight).sum())?;
    new_list(cx, found)
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::member("find", 2..=2, find),
    Function::member("findAll", 2..=3, find_all),
];
