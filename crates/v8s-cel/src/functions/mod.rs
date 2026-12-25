//! The function libraries: the CEL standard library, the cel-go extensions Kubernetes
//! turns on and the Kubernetes libraries. One file per library.

pub(crate) mod authz;
pub(crate) mod cidr;
pub(crate) mod format;
mod ip;
mod jsonpatch;
mod lists;
mod optional;
mod quantity;
pub(crate) mod re2;
mod regex;
pub(crate) mod semver;
mod sets;
pub(crate) mod std;
mod strings;
pub(crate) mod url;

use ::std::collections::HashMap;
use ::std::ops::RangeInclusive;
use ::std::sync::LazyLock;

use base64::Engine;

pub use self::authz::{AccessCheck, Authorizer, Decision, ResourceTarget, Target};
use crate::cost::Tracker;
use crate::error::{EvalError, Result};
use crate::value::Value;

/// What a function may use besides its arguments.
pub(crate) struct Cx<'a, 't> {
    pub tracker: &'a mut Tracker<'t>,
    pub authorizer: Option<&'a dyn Authorizer>,
}

/// The libraries that are not always on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Libraries {
    pub authz: bool,
    pub jsonpatch: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Library {
    Core,
    Authz,
    JsonPatch,
}

pub(crate) struct Function {
    pub name: &'static str,
    /// Called as `receiver.name(args)`.
    pub member: bool,
    /// Number of arguments, the receiver included.
    pub arity: RangeInclusive<usize>,
    pub library: Library,
    /// Fails with [`EvalError::NoOverload`] for arguments of types it does not take.
    pub call: fn(&mut Cx<'_, '_>, &[Value]) -> Result,
}

impl Function {
    const fn new(
        name: &'static str,
        member: bool,
        arity: RangeInclusive<usize>,
        call: fn(&mut Cx<'_, '_>, &[Value]) -> Result,
    ) -> Self {
        Self {
            name,
            member,
            arity,
            library: Library::Core,
            call,
        }
    }

    const fn global(
        name: &'static str,
        arity: RangeInclusive<usize>,
        call: fn(&mut Cx<'_, '_>, &[Value]) -> Result,
    ) -> Self {
        Self::new(name, false, arity, call)
    }

    /// `arity` counts the receiver.
    const fn member(
        name: &'static str,
        arity: RangeInclusive<usize>,
        call: fn(&mut Cx<'_, '_>, &[Value]) -> Result,
    ) -> Self {
        Self::new(name, true, arity, call)
    }

    const fn of(mut self, library: Library) -> Self {
        self.library = library;
        self
    }

    fn enabled(&self, libraries: Libraries) -> bool {
        match self.library {
            Library::Core => true,
            Library::Authz => libraries.authz,
            Library::JsonPatch => libraries.jsonpatch,
        }
    }
}

type Table = HashMap<(&'static str, bool), Vec<&'static Function>>;

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    let mut table = Table::new();
    let libraries: [&'static [Function]; 14] = [
        std::FUNCTIONS,
        optional::FUNCTIONS,
        strings::FUNCTIONS,
        lists::FUNCTIONS,
        sets::FUNCTIONS,
        regex::FUNCTIONS,
        url::FUNCTIONS,
        ip::FUNCTIONS,
        cidr::FUNCTIONS,
        quantity::FUNCTIONS,
        semver::FUNCTIONS,
        format::FUNCTIONS,
        authz::FUNCTIONS,
        jsonpatch::FUNCTIONS,
    ];
    for function in libraries.into_iter().flatten() {
        table
            .entry((function.name, function.member))
            .or_default()
            .push(function);
    }
    table
});

/// The name of every function, whether it is called on a receiver, and its numbers of
/// arguments with the receiver.
#[cfg(test)]
pub(crate) fn signatures() -> impl Iterator<Item = (&'static str, bool, RangeInclusive<usize>)> {
    let functions = TABLE.values().flatten();
    functions.map(|function| (function.name, function.member, function.arity.clone()))
}

/// How a call site relates to the functions that exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Known {
    Yes,
    /// The name exists but not with this number of arguments.
    WrongArity,
    No,
}

pub(crate) fn known(name: &str, member: bool, args: usize, libraries: Libraries) -> Known {
    let Some(candidates) = TABLE.get(&(name, member)) else {
        return Known::No;
    };
    let mut enabled = candidates
        .iter()
        .filter(|f| f.enabled(libraries))
        .peekable();
    if enabled.peek().is_none() {
        Known::No
    } else if enabled.any(|f| f.arity.contains(&args)) {
        Known::Yes
    } else {
        Known::WrongArity
    }
}

/// Calls the first function of that name that takes the arguments. `args` starts with
/// the receiver of a member call.
pub(crate) fn call(
    name: &str,
    member: bool,
    args: &[Value],
    libraries: Libraries,
    cx: &mut Cx<'_, '_>,
) -> Result {
    for function in TABLE.get(&(name, member)).into_iter().flatten() {
        if !function.enabled(libraries) || !function.arity.contains(&args.len()) {
            continue;
        }
        match (function.call)(cx, args) {
            Err(EvalError::NoOverload) => {}
            result => return result,
        }
    }
    Err(EvalError::NoOverload)
}

pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn string(value: &Value) -> Result<&str> {
    match value {
        Value::String(s) => Ok(s),
        _ => Err(EvalError::NoOverload),
    }
}

fn int(value: &Value) -> Result<i64> {
    match value {
        Value::Int(i) => Ok(*i),
        _ => Err(EvalError::NoOverload),
    }
}

fn list(value: &Value) -> Result<&[Value]> {
    match value {
        Value::List(items) => Ok(items),
        _ => Err(EvalError::NoOverload),
    }
}

/// Whether one of the items equals the value, even if another cannot be compared.
fn has(cx: &mut Cx<'_, '_>, items: &[Value], value: &Value) -> Result<bool> {
    let mut failure = None;
    for item in items {
        match item.same(value, cx.tracker) {
            Ok(false) => {}
            Err(error) if !error.is_fatal() => failure = failure.or(Some(error)),
            result => return result,
        }
    }
    failure.map_or(Ok(false), Err)
}

/// A new string, accounted against the memory guard.
fn new_string(cx: &mut Cx<'_, '_>, text: impl AsRef<str>) -> Result {
    let value = Value::string(text);
    cx.tracker.hold(&value)?;
    Ok(value)
}

fn new_list(cx: &mut Cx<'_, '_>, items: Vec<Value>) -> Result {
    let value = Value::list(items);
    cx.tracker.hold(&value)?;
    Ok(value)
}

/// A string as Go's `strconv.Quote` prints it, for messages that quote input.
fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
