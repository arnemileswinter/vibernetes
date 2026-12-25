//! The paths by which rules and selectable fields name a field of a schema: `.name` and
//! `['any name']`, for properties and for the keys of maps.

use v8s_api::status::field::Path;

use super::types::{Props, PropsOrBool};

const NOT_A_FIELD: &str = "does not refer to a valid field";
const UNEXPECTED_END: &str = "unexpected end of JSON path";

/// The path split at its delimiters, which are tokens of their own, as are quoted names.
struct Tokens<'a>(&'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let bytes = self.0.as_bytes();
        let end = match bytes.first()? {
            b'.' | b'[' | b']' => 1,
            b'\'' => (1..bytes.len())
                .find(|i| bytes[*i] == b'\'' && bytes[*i - 1] != b'\\')
                .map_or(bytes.len(), |quote| quote + 1),
            _ => self.0.find(['.', '[', ']']).unwrap_or(bytes.len()),
        };
        let (token, rest) = self.0.split_at(end);
        self.0 = rest;
        Some(token)
    }
}

fn unquoted(token: &str) -> Result<String, String> {
    let quoted = token
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .ok_or_else(|| format!("expected single quoted string but got {token}"))?;
    let mut name = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            name.push(c);
            continue;
        }
        name.push(match chars.next() {
            Some('a') => '\x07',
            Some('b') => '\x08',
            Some('f') => '\x0c',
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('v') => '\x0b',
            Some('\'') => '\'',
            Some('\\') | None => '\\',
            Some(other) => {
                return Err(format!(
                    "invalid string literal: invalid escape char \\{other}"
                ));
            }
        });
    }
    Ok(name)
}

/// Whether names may be written in brackets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Brackets {
    Allowed,
    Refused,
}

/// Where in `schema` the path leads, and the schema there; `None` for a value of a map
/// that says nothing of its values.
pub fn resolve<'s>(
    schema: &'s Props,
    path: &str,
    brackets: Brackets,
) -> Result<(Path, Option<&'s Props>), String> {
    let mut at = Path::default();
    let mut found = Some(schema);
    let mut tokens = Tokens(path);
    while let Some(token) = tokens.next() {
        let name = match token {
            "[" if brackets == Brackets::Refused => {
                return Err("array notation is not allowed".to_owned());
            }
            "[" => unquoted(tokens.next().ok_or(UNEXPECTED_END)?)?,
            "." => tokens.next().ok_or(UNEXPECTED_END)?.to_owned(),
            other => return Err(format!("expected [ or . but got: {other}")),
        };
        let holder = found.ok_or(NOT_A_FIELD)?;
        if holder.properties.is_empty() {
            found = match &holder.additional_properties {
                Some(PropsOrBool::Schema(values)) => Some(values.as_ref()),
                Some(PropsOrBool::Bool(true)) => None,
                _ => return Err(NOT_A_FIELD.to_owned()),
            };
            at = at.key(&name);
        } else {
            found = Some(holder.properties.get(&name).ok_or(NOT_A_FIELD)?);
            at = at.child(&name);
        }
        if token == "[" {
            match tokens.next().ok_or(UNEXPECTED_END)? {
                "]" => {}
                other => return Err(format!("expected ] but got {other}")),
            }
        }
    }
    Ok((at, found))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The table of upstream's `TestValidateFieldPath` (v1.38).
    #[test]
    fn paths_are_resolved_as_upstream() {
        let number = || json!({"type": "number"});
        let schema: Props = serde_json::from_value(json!({
            "type": "object",
            "properties": {
                "foo": {"type": "object", "additionalProperties": {
                    "type": "object", "properties": {"subAdd": number()}}},
                "white space": number(),
                "'foo'bar": number(),
                "a": {"type": "object", "properties": {
                    "foo's": number(),
                    "test\u{7}": number(),
                    "bb[b": number(),
                    "bbb": {"type": "object", "properties": {"c": number(), "34": number()}},
                    "bbb.c": {"type": "object", "properties": {"a-b.3'4": number()}},
                }},
                "list": {"type": "array", "items": {
                    "type": "object", "properties": {"a": number(), "a-b.3'4": number()}}},
            },
        }))
        .unwrap();
        let resolved = |path: &str| {
            resolve(&schema, path, Brackets::Allowed).map(|(at, _)| at.as_str().to_owned())
        };
        for (path, at) in [
            (".a", "a"),
            ("['\\'foo\\'bar']", "'foo'bar"),
            (".white space", "white space"),
            ("['white space']", "white space"),
            (".a['bbb.c']", "a.bbb.c"),
            (".foo.subAdd", "foo[subAdd]"),
            (".foo['subAdd']", "foo[subAdd]"),
            (".foo['subAdd'].subAdd", "foo[subAdd].subAdd"),
            (".a.foo's", "a.foo's"),
            (".a['foo\\'s']", "a.foo's"),
            (".a['test\\a']", "a.test\u{7}"),
            (".a.bbb.34", "a.bbb.34"),
            (".a.bbb['34']", "a.bbb.34"),
            (".list", "list"),
        ] {
            assert_eq!(resolved(path).as_deref(), Ok(at), "{path}");
        }
        for (path, problem) in [
            (".\\'foo\\'bar", NOT_A_FIELD),
            (". a", NOT_A_FIELD),
            (".a.bb[b", NOT_A_FIELD),
            (".a['bbb.c'", UNEXPECTED_END),
            (".", UNEXPECTED_END),
            (".a.foo", NOT_A_FIELD),
            (".a.bbb[0]", "expected single quoted string but got 0"),
            (".list[0]", "expected single quoted string but got 0"),
            (".list. a", NOT_A_FIELD),
            (".list['a']", NOT_A_FIELD),
            ("a", "expected [ or . but got: a"),
            (".c", NOT_A_FIELD),
            (".a..b", NOT_A_FIELD),
            (".list.a-b.34", NOT_A_FIELD),
            (
                ".a['\\x']",
                "invalid string literal: invalid escape char \\x",
            ),
            (".a['bbb'x", "expected ] but got x"),
        ] {
            assert_eq!(resolved(path).unwrap_err(), problem, "{path}");
        }
        assert_eq!(
            resolve(&schema, ".a['bbb.c']", Brackets::Refused).unwrap_err(),
            "array notation is not allowed"
        );
    }
}
