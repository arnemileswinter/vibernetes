//! RFC 6902 JSON Patch with the semantics the API server has always had.
//!
//! Beyond the RFC: a negative array index counts from the end, `replace` and
//! `copy` treat a missing object key as `null`, a path through `null` or a
//! scalar is missing, and a path that does not start with `/` loses its first
//! segment.

use serde_json::{Map, Value};

use crate::gofmt::quote;
use crate::value::{MAX_DEPTH, height_within, to_canonical_bytes};

/// The most operations one patch may hold.
pub const MAX_OPERATIONS: usize = 10_000;

/// The most values all operations of one patch may visit or shift in the document. An
/// operation of a few bytes can move a large value, or all elements of a long array.
const MAX_STEPS: usize = 1 << 26;

const TOO_MANY_STEPS: &str = "the operations take too much work on this document";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JsonPatchError {
    /// The patch is not a JSON array of objects.
    #[error("{0}")]
    Decode(String),
    #[error("The allowed maximum operations in a JSON patch is {MAX_OPERATIONS}, got {0}")]
    TooManyOperations(usize),
    /// An operation does not apply to the document.
    #[error("{0}")]
    Apply(String),
}

fn apply_error<T>(message: String) -> Result<T, JsonPatchError> {
    Err(JsonPatchError::Apply(message))
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Applies `patch` to `doc`, which must be an object or an array.
///
/// `max_copy_bytes` bounds the total serialised size of the values `copy`
/// operations duplicate; zero means no bound.
///
/// # Errors
///
/// See [`JsonPatchError`]; the document is not changed on error.
pub fn apply(doc: &Value, patch: &[u8], max_copy_bytes: usize) -> Result<Value, JsonPatchError> {
    let ops = decode(patch)?;
    if ops.len() > MAX_OPERATIONS {
        return Err(JsonPatchError::TooManyOperations(ops.len()));
    }
    if !(doc.is_object() || doc.is_array()) {
        return apply_error(format!(
            "json: cannot unmarshal {} into Go value of type jsonpatch.partialDoc",
            json_kind(doc)
        ));
    }
    let mut doc = doc.clone();
    let mut copied = 0;
    let mut steps = MAX_STEPS;
    for op in ops {
        check_depth(&doc, &op, &mut steps)?;
        apply_op(&mut doc, op, &mut copied, max_copy_bytes, &mut steps)?;
    }
    Ok(doc)
}

fn shift(steps: &mut usize, elements: usize) -> Result<(), String> {
    *steps = steps.checked_sub(elements).ok_or(TOO_MANY_STEPS)?;
    Ok(())
}

fn decode(patch: &[u8]) -> Result<Vec<Map<String, Value>>, JsonPatchError> {
    let value: Value =
        serde_json::from_slice(patch).map_err(|e| JsonPatchError::Decode(e.to_string()))?;
    let ops = match value {
        Value::Null => Vec::new(),
        Value::Array(ops) => ops,
        other => {
            return Err(JsonPatchError::Decode(format!(
                "json: cannot unmarshal {} into Go value of type jsonpatch.Patch",
                json_kind(&other)
            )));
        }
    };
    ops.into_iter()
        .map(|op| match op {
            Value::Null => Ok(Map::new()),
            Value::Object(op) => Ok(op),
            other => Err(JsonPatchError::Decode(format!(
                "json: cannot unmarshal {} into Go value of type jsonpatch.Operation",
                json_kind(&other)
            ))),
        })
        .collect()
}

/// A string member of an operation; the error is the reason it is unusable.
fn pointer(op: &Map<String, Value>, member: &str) -> Result<String, String> {
    match op.get(member) {
        None | Some(Value::Null) => Err(if member == "path" {
            "operation missing path field: missing value".to_owned()
        } else {
            format!("operation, missing {member} field: missing value")
        }),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => Err(format!(
            "json: cannot unmarshal {} into Go value of type string",
            json_kind(other)
        )),
    }
}

fn unescape(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('~', Some('1')) => {
                chars.next();
                out.push('/');
            }
            ('~', Some('0')) => {
                chars.next();
                out.push('~');
            }
            _ => out.push(c),
        }
    }
    out
}

fn atoi(key: &str) -> Result<i64, String> {
    use std::num::IntErrorKind::{NegOverflow, PosOverflow};
    key.parse::<i64>().map_err(|e| {
        let reason = match e.kind() {
            PosOverflow | NegOverflow => "value out of range",
            _ => "invalid syntax",
        };
        format!("strconv.Atoi: parsing {}: {reason}", quote(key))
    })
}

fn invalid_index(index: i64) -> String {
    format!("Unable to access invalid index: {index}: invalid index referenced")
}

/// The position of an existing element; negative keys count from the end.
fn element(key: &str, len: usize) -> Result<usize, String> {
    let index = atoi(key)?;
    let len = i64::try_from(len).unwrap_or(i64::MAX);
    let at = if index < 0 { index + len } else { index };
    if at < 0 || at >= len {
        return Err(invalid_index(index));
    }
    usize::try_from(at).map_err(|_| invalid_index(index))
}

/// The container the last segment of `path` addresses, with that segment.
fn find<'a>(doc: &'a mut Value, path: &str) -> Option<(&'a mut Value, String)> {
    let mut segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 2 {
        return None;
    }
    let key = unescape(segments.pop()?);
    let mut container = doc;
    for segment in &segments[1..] {
        let segment = unescape(segment);
        let next = match container {
            Value::Object(members) => members.get_mut(&segment)?,
            Value::Array(elements) => {
                let at = element(&segment, elements.len()).ok()?;
                &mut elements[at]
            }
            _ => return None,
        };
        if !(next.is_object() || next.is_array()) {
            return None;
        }
        container = next;
    }
    Some((container, key))
}

/// The value under `key`; a missing object key reads as `null`.
fn get(container: &Value, key: &str) -> Result<Value, String> {
    match container {
        Value::Object(members) => Ok(members.get(key).cloned().unwrap_or(Value::Null)),
        Value::Array(elements) => Ok(elements[element(key, elements.len())?].clone()),
        _ => Ok(Value::Null),
    }
}

fn add(container: &mut Value, key: String, value: Value, steps: &mut usize) -> Result<(), String> {
    match container {
        Value::Object(members) => {
            members.insert(key, value);
        }
        Value::Array(elements) => {
            if key == "-" {
                elements.push(value);
                return Ok(());
            }
            let index = atoi(&key)
                .map_err(|e| format!("value was not a proper array index: '{key}': {e}"))?;
            let slots = i64::try_from(elements.len()).unwrap_or(i64::MAX - 1) + 1;
            let at = if index < 0 { index + slots } else { index };
            if at < 0 || at >= slots {
                return Err(invalid_index(index));
            }
            let at = usize::try_from(at).map_err(|_| invalid_index(index))?;
            shift(steps, elements.len() - at)?;
            elements.insert(at, value);
        }
        _ => {}
    }
    Ok(())
}

fn remove(container: &mut Value, key: &str, steps: &mut usize) -> Result<Value, String> {
    match container {
        Value::Object(members) => members
            .remove(key)
            .ok_or_else(|| format!("Unable to remove nonexistent key: {key}: missing value")),
        Value::Array(elements) => {
            let at = element(key, elements.len())?;
            shift(steps, elements.len() - at)?;
            Ok(elements.remove(at))
        }
        _ => Ok(Value::Null),
    }
}

/// The value at `path`, read like the operations read their source.
fn lookup<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let mut at = doc;
    for segment in path.split('/').skip(1) {
        let segment = unescape(segment);
        at = match at {
            Value::Object(members) => members.get(&segment)?,
            Value::Array(elements) => elements.get(element(&segment, elements.len()).ok()?)?,
            _ => return None,
        };
    }
    Some(at)
}

/// Refuses an operation that would nest the document deeper than [`MAX_DEPTH`], before
/// the value it places is copied or inserted: `copy` into the copied value's own
/// subtree would otherwise double the depth with every operation.
fn check_depth(
    doc: &Value,
    op: &Map<String, Value>,
    steps: &mut usize,
) -> Result<(), JsonPatchError> {
    let text = |member: &str| op.get(member).and_then(Value::as_str);
    let placed = match text("op") {
        Some("add" | "replace") => op.get("value"),
        Some("copy" | "move") => text("from").and_then(|from| lookup(doc, from)),
        _ => None,
    };
    let (Some(placed), Some(path)) = (placed, text("path")) else {
        return Ok(());
    };
    let above = path.bytes().filter(|byte| *byte == b'/').count();
    let fits = MAX_DEPTH
        .checked_sub(above)
        .is_some_and(|room| height_within(placed, room, steps).is_some());
    if fits {
        Ok(())
    } else if *steps == 0 {
        apply_error(TOO_MANY_STEPS.to_owned())
    } else {
        apply_error(format!(
            "Unable to complete the operation, the document would nest deeper than {MAX_DEPTH} \
             levels"
        ))
    }
}

fn apply_op(
    doc: &mut Value,
    mut op: Map<String, Value>,
    copied: &mut usize,
    max_copy_bytes: usize,
    steps: &mut usize,
) -> Result<(), JsonPatchError> {
    let kind = match op.get("op") {
        Some(Value::String(kind)) => kind.clone(),
        _ => "unknown".to_owned(),
    };
    let value = op.remove("value").unwrap_or(Value::Null);
    let path = pointer(&op, "path");
    match kind.as_str() {
        "add" => {
            let Ok(path) = path else {
                return apply_error("add operation failed to decode path: missing value".into());
            };
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "add operation does not apply: doc is missing path: \"{path}\": missing value"
                ));
            };
            add(container, key, value, steps)
                .or_else(|e| apply_error(format!("error in add for path: '{path}': {e}")))
        }
        "remove" => {
            let Ok(path) = path else {
                return apply_error("remove operation failed to decode path: missing value".into());
            };
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "remove operation does not apply: doc is missing path: \"{path}\": missing \
                     value"
                ));
            };
            match remove(container, &key, steps) {
                Ok(_) => Ok(()),
                Err(e) => apply_error(format!("error in remove for path: '{path}': {e}")),
            }
        }
        "replace" => {
            let path = path.or_else(|e| {
                apply_error(format!("replace operation failed to decode path: {e}"))
            })?;
            if path.is_empty() {
                if !(value.is_object() || value.is_array()) {
                    return apply_error(
                        "replace operation value must be object or array: %!w(<nil>)".into(),
                    );
                }
                *doc = value;
                return Ok(());
            }
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "replace operation does not apply: doc is missing path: {path}: missing value"
                ));
            };
            match container {
                Value::Array(elements) => match element(&key, elements.len()) {
                    Ok(at) => elements[at] = value,
                    Err(_) => {
                        return apply_error(format!(
                            "replace operation does not apply: doc is missing key: {path}: \
                             missing value"
                        ));
                    }
                },
                Value::Object(members) => {
                    members.insert(key, value);
                }
                _ => {}
            }
            Ok(())
        }
        "move" => {
            let from = pointer(&op, "from")
                .or_else(|e| apply_error(format!("move operation failed to decode from: {e}")))?;
            let Some((container, key)) = find(doc, &from) else {
                return apply_error(format!(
                    "move operation does not apply: doc is missing from path: {from}: missing \
                     value"
                ));
            };
            let moved = remove(container, &key, steps)
                .or_else(|e| apply_error(format!("error in move for path: '{key}': {e}")))?;
            let path = path
                .or_else(|e| apply_error(format!("move operation failed to decode path: {e}")))?;
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "move operation does not apply: doc is missing destination path: {path}: \
                     missing value"
                ));
            };
            add(container, key, moved, steps)
                .or_else(|e| apply_error(format!("error in move for path: '{path}': {e}")))
        }
        "test" => {
            let path = path
                .or_else(|e| apply_error(format!("test operation failed to decode path: {e}")))?;
            let failed = || apply_error(format!("testing value {path} failed: test failed"));
            if path.is_empty() {
                return if *doc == value { Ok(()) } else { failed() };
            }
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "test operation does not apply: is missing path: {path}: missing value"
                ));
            };
            let found = get(container, &key)
                .or_else(|e| apply_error(format!("error in test for path: '{path}': {e}")))?;
            if found == value { Ok(()) } else { failed() }
        }
        "copy" => {
            let from = pointer(&op, "from")
                .or_else(|e| apply_error(format!("copy operation failed to decode from: {e}")))?;
            let Some((container, key)) = find(doc, &from) else {
                return apply_error(format!(
                    "copy operation does not apply: doc is missing from path: {from}: missing \
                     value"
                ));
            };
            let copy = get(container, &key)
                .or_else(|e| apply_error(format!("error in copy for from: '{from}': {e}")))?;
            let Ok(path) = path else {
                return apply_error("copy operation failed to decode path: missing value".into());
            };
            let Some((container, key)) = find(doc, &path) else {
                return apply_error(format!(
                    "copy operation does not apply: doc is missing destination path: {path}: \
                     missing value"
                ));
            };
            if !copy.is_null() {
                *copied += to_canonical_bytes(&copy).len();
            }
            if max_copy_bytes > 0 && *copied > max_copy_bytes {
                return apply_error(format!(
                    "Unable to complete the copy, the accumulated size increase of copy is \
                     {copied}, exceeding the limit {max_copy_bytes}"
                ));
            }
            add(container, key, copy, steps)
                .or_else(|e| apply_error(format!("error while adding value during copy: {e}")))
        }
        other => apply_error(format!("Unexpected kind: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Deserialize)]
    struct Case {
        doc: String,
        patch: String,
        limit: usize,
        result: Option<String>,
        error: Option<String>,
    }

    fn run(doc: &str, patch: &str, limit: usize) -> Result<Value, String> {
        let doc: Value = serde_json::from_str(doc).unwrap();
        apply(&doc, patch.as_bytes(), limit).map_err(|e| match e {
            JsonPatchError::Decode(e) => format!("decode: {e}"),
            other => other.to_string(),
        })
    }

    /// Every case of the reference implementation's tables plus probes of its
    /// edge behaviour, each with the result or error text it produces.
    #[test]
    fn reference_cases() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("testdata/json_patch.json")).unwrap();
        assert_eq!(cases.len(), 151);
        for case in cases {
            let got = run(&case.doc, &case.patch, case.limit);
            let want = match (&case.result, &case.error) {
                (Some(result), None) => Ok(serde_json::from_str(result).unwrap()),
                (None, Some(error)) => Err(error.clone()),
                _ => panic!("malformed case"),
            };
            assert_eq!(got, want, "doc {} patch {}", case.doc, case.patch);
        }
    }

    #[test]
    fn strings_and_nulls_compare_by_value() {
        assert!(
            run(
                r#"{"foo":"a"}"#,
                r#"[{"op":"test","path":"/foo","value":"\u0061"}]"#,
                0
            )
            .is_ok()
        );
        assert!(
            run(
                r#"{"foo":[1,null]}"#,
                r#"[{"op":"test","path":"/foo","value":[1,null]}]"#,
                0
            )
            .is_ok()
        );
    }

    #[test]
    fn root_operations_without_value_fail() {
        assert_eq!(
            run("{}", r#"[{"op":"replace","path":""}]"#, 0).unwrap_err(),
            "replace operation value must be object or array: %!w(<nil>)"
        );
        assert_eq!(
            run("{}", r#"[{"op":"test","path":""}]"#, 0).unwrap_err(),
            "testing value  failed: test failed"
        );
    }

    #[test]
    fn syntax_errors_are_decode_errors() {
        let doc = json!({});
        assert!(matches!(
            apply(&doc, b"[{", 0),
            Err(JsonPatchError::Decode(_))
        ));
        assert!(matches!(
            apply(&json!(1), b"[]", 0),
            Err(JsonPatchError::Apply(_))
        ));
    }

    #[test]
    fn operation_count_is_bounded() {
        let op = r#"{"op":"test","path":"/a","value":1}"#;
        let at_limit = format!("[{}]", vec![op; MAX_OPERATIONS].join(","));
        let over = format!("[{}]", vec![op; MAX_OPERATIONS + 1].join(","));
        let doc = json!({"a": 1});
        assert_eq!(apply(&doc, at_limit.as_bytes(), 0), Ok(doc.clone()));
        let error = apply(&doc, over.as_bytes(), 0).unwrap_err();
        assert_eq!(error, JsonPatchError::TooManyOperations(10_001));
        assert_eq!(
            error.to_string(),
            "The allowed maximum operations in a JSON patch is 10000, got 10001"
        );
    }

    #[test]
    fn a_failed_patch_leaves_the_document_alone() {
        let doc = json!({"a": 1});
        let patch = br#"[{"op":"remove","path":"/a"},{"op":"remove","path":"/a"}]"#;
        assert!(apply(&doc, patch, 0).is_err());
        assert_eq!(doc, json!({"a": 1}));
    }

    #[test]
    fn copies_into_the_copied_value_cannot_deepen_without_bound() {
        let ops: Vec<String> = (0..13)
            .map(|i| {
                let path = "/a".repeat((1 << i) + 1);
                format!(r#"{{"op":"copy","from":"/a","path":"{path}"}}"#)
            })
            .collect();
        let patch = format!("[{}]", ops.join(","));
        assert!(patch.len() < 3 << 20);
        let error = run(r#"{"a":{}}"#, &patch, 1 << 30).unwrap_err();
        assert!(error.contains("nest deeper than 127 levels"), "{error}");

        let adds: Vec<String> = (0..200)
            .map(|i| {
                let path = "/a".repeat(i + 1);
                format!(r#"{{"op":"add","path":"{path}","value":{{}}}}"#)
            })
            .collect();
        let error = run("{}", &format!("[{}]", adds.join(",")), 0).unwrap_err();
        assert!(error.contains("nest deeper than 127 levels"), "{error}");
        let fits = format!("[{}]", adds[..126].join(","));
        assert!(run("{}", &fits, 0).is_ok());
    }

    #[test]
    fn cheap_operations_on_large_values_are_bounded() {
        let long = json!({"a": vec![0; 100_000], "b": {}});
        let there_and_back = r#"{"op":"move","from":"/a","path":"/b/a"},
            {"op":"move","from":"/b/a","path":"/a"}"#;
        let shift = r#"{"op":"add","path":"/a/0","value":0},{"op":"remove","path":"/a/0"}"#;
        for pair in [there_and_back, shift] {
            let patch = |pairs: usize| format!("[{}]", vec![pair; pairs].join(","));
            assert_eq!(apply(&long, patch(10).as_bytes(), 0).unwrap(), long);
            let error = apply(&long, patch(5000).as_bytes(), 0).unwrap_err();
            assert!(error.to_string().contains(TOO_MANY_STEPS), "{error}");
        }

        let mut steps = 1000;
        let mut list = json!(vec![0; 600]);
        assert!(remove(&mut list, "0", &mut steps).is_ok());
        assert_eq!(steps, 400);
        assert!(remove(&mut list, "0", &mut steps).is_err());
        assert_eq!(list.as_array().unwrap().len(), 599);
    }

    #[test]
    fn nested_copies_are_bounded() {
        let ops: Vec<String> = (0..64)
            .map(|i| format!(r#"{{"op":"copy","from":"/a","path":"/a/{}"}}"#, i % 2))
            .collect();
        let patch = format!("[{}]", ops.join(","));
        let error = run(r#"{"a":{"x":"0123456789"}}"#, &patch, 1 << 20).unwrap_err();
        assert!(error.starts_with("Unable to complete the copy"), "{error}");
    }
}
