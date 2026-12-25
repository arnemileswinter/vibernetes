//! The Kubernetes semantic version library.

use ::std::cmp::Ordering;
use ::std::sync::Arc;

use super::{Cx, Function, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    Numeric(u64),
    Text(String),
}

/// A semantic version. Build metadata is checked and dropped: it has no part in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semver {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<Identifier>,
    /// Of the text it was made from.
    len: usize,
}

/// What a part of a version takes beyond its text.
const PART: usize = 48;

fn numeric(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit())
}

fn alphanumeric(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn leading_zeroes(text: &str) -> bool {
    text.len() > 1 && text.starts_with('0')
}

fn number(text: &str, what: &str) -> ::std::result::Result<u64, String> {
    let title = format!("{}{}", what[..1].to_uppercase(), &what[1..]);
    if !numeric(text) {
        return Err(format!(
            "Invalid character(s) found in {what} number {text:?}"
        ));
    }
    if leading_zeroes(text) {
        return Err(format!(
            "{title} number must not contain leading zeroes {text:?}"
        ));
    }
    text.parse().map_err(|_| {
        let why = if text.is_empty() {
            "invalid syntax"
        } else {
            "value out of range"
        };
        format!("strconv.ParseUint: parsing {text:?}: {why}")
    })
}

impl Semver {
    pub(crate) fn parse(text: &str) -> ::std::result::Result<Self, String> {
        if text.is_empty() {
            return Err("Version string empty".to_owned());
        }
        let parts: Vec<&str> = text.splitn(3, '.').collect();
        let [major, minor, rest] = parts[..] else {
            return Err("No Major.Minor.Patch elements found".to_owned());
        };
        let major = number(major, "major")?;
        let minor = number(minor, "minor")?;
        let (rest, build) = match rest.split_once('+') {
            Some((rest, build)) => (rest, Some(build)),
            None => (rest, None),
        };
        let (patch, prerelease) = match rest.split_once('-') {
            Some((patch, prerelease)) => (patch, Some(prerelease)),
            None => (rest, None),
        };
        let patch = number(patch, "patch")?;
        let mut identifiers = Vec::new();
        for part in prerelease.into_iter().flat_map(|p| p.split('.')) {
            identifiers.push(if part.is_empty() {
                return Err("Prerelease is empty".to_owned());
            } else if numeric(part) {
                if leading_zeroes(part) {
                    return Err(format!(
                        "Numeric PreRelease version must not contain leading zeroes {part:?}"
                    ));
                }
                Identifier::Numeric(part.parse().map_err(|_| {
                    format!("strconv.ParseUint: parsing {part:?}: value out of range")
                })?)
            } else if alphanumeric(part) {
                Identifier::Text(part.to_owned())
            } else {
                return Err(format!("Invalid character(s) found in prerelease {part:?}"));
            });
        }
        for part in build.into_iter().flat_map(|b| b.split('.')) {
            if part.is_empty() {
                return Err("Build meta data is empty".to_owned());
            }
            if !alphanumeric(part) {
                return Err(format!(
                    "Invalid character(s) found in build meta data {part:?}"
                ));
            }
        }
        Ok(Self {
            major,
            minor,
            patch,
            prerelease: identifiers,
            len: text.len(),
        })
    }

    /// Parses after dropping a `v` prefix and leading zeros and filling in a missing
    /// minor or patch number.
    fn parse_normalized(text: &str) -> ::std::result::Result<Self, String> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let mut parts: Vec<String> = text.splitn(3, '.').map(str::to_owned).collect();
        for part in &mut parts {
            if part.len() > 1 {
                let trimmed = part.trim_start_matches('0');
                *part = if trimmed.starts_with(|c: char| c.is_ascii_digit()) {
                    trimmed.to_owned()
                } else {
                    format!("0{trimmed}")
                };
            }
        }
        if parts.len() < 3 {
            if parts.last().is_some_and(|last| last.contains(['+', '-'])) {
                return Err("short version cannot contain PreRelease/Build meta data".to_owned());
            }
            parts.resize(3, "0".to_owned());
        }
        Self::parse(&parts.join("."))
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn compare(&self, other: &Self) -> Ordering {
        let core =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core != Ordering::Equal {
            return core;
        }
        match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (a, b) in self.prerelease.iter().zip(&other.prerelease) {
            let order = match (a, b) {
                (Identifier::Numeric(a), Identifier::Numeric(b)) => a.cmp(b),
                (Identifier::Numeric(_), Identifier::Text(_)) => Ordering::Less,
                (Identifier::Text(_), Identifier::Numeric(_)) => Ordering::Greater,
                (Identifier::Text(a), Identifier::Text(b)) => a.cmp(b),
            };
            if order != Ordering::Equal {
                return order;
            }
        }
        self.prerelease.len().cmp(&other.prerelease.len())
    }
}

fn parse(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result<::std::result::Result<Semver, String>> {
    let text = string(&args[0])?;
    let parts = text.split('.').count();
    cx.tracker.hold_bytes((text.len() + PART * parts) as u64)?;
    let normalize = match args.get(1) {
        None => false,
        Some(Value::Bool(normalize)) => *normalize,
        Some(_) => return Err(EvalError::NoOverload),
    };
    Ok(if normalize {
        Semver::parse_normalized(text)
    } else {
        Semver::parse(text)
    })
}

fn to_semver(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    parse(cx, args)?
        .map(|version| Value::Semver(Arc::new(version)))
        .map_err(EvalError::new)
}

fn is_semver(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(parse(cx, args)?.is_ok()))
}

fn semver(value: &Value) -> Result<&Semver> {
    match value {
        Value::Semver(version) => Ok(version),
        _ => Err(EvalError::NoOverload),
    }
}

fn component(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn major(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(component(semver(&args[0])?.major))
}

fn minor(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(component(semver(&args[0])?.minor))
}

fn patch(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(component(semver(&args[0])?.patch))
}

fn is_greater_than(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(
        semver(&args[0])?.compare(semver(&args[1])?) == Ordering::Greater,
    ))
}

fn is_less_than(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(
        semver(&args[0])?.compare(semver(&args[1])?) == Ordering::Less,
    ))
}

fn compare_to(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(
        semver(&args[0])?.compare(semver(&args[1])?) as i64
    ))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("semver", 1..=2, to_semver),
    Function::global("isSemver", 1..=2, is_semver),
    Function::member("major", 1..=1, major),
    Function::member("minor", 1..=1, minor),
    Function::member("patch", 1..=1, patch),
    Function::member("isGreaterThan", 2..=2, is_greater_than),
    Function::member("isLessThan", 2..=2, is_less_than),
    Function::member("compareTo", 2..=2, compare_to),
];
