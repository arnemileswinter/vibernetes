//! `jsonpatch.escapeKey`, for building JSON patch paths in mutating policies.

use super::{Cx, Function, Library, new_string, string};
use crate::error::Result;
use crate::value::Value;

fn escape_key(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let key = string(&args[0])?;
    let mut escaped = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '/' => escaped.push_str("~1"),
            '~' => escaped.push_str("~0"),
            other => escaped.push(other),
        }
    }
    new_string(cx, escaped)
}

pub(crate) const FUNCTIONS: &[Function] =
    &[Function::global("jsonpatch.escapeKey", 1..=1, escape_key).of(Library::JsonPatch)];
