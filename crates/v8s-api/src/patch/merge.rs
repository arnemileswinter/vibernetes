//! RFC 7386 JSON Merge Patch with the semantics the API server has always
//! had.
//!
//! Beyond the RFC: an array as the whole patch replaces the document, any
//! other non-object patch is an error, and `null` members are dropped from
//! objects the patch introduces but kept inside arrays that replace an
//! object.

use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MergePatchError {
    /// The patch is not JSON, or is `null` or a scalar.
    #[error("Invalid JSON Patch")]
    BadPatch,
}

/// Applies `patch` to `doc`.
///
/// # Errors
///
/// See [`MergePatchError`].
pub fn apply(doc: &Value, patch: &[u8]) -> Result<Value, MergePatchError> {
    match serde_json::from_slice(patch).map_err(|_| MergePatchError::BadPatch)? {
        Value::Object(mut patch) => match doc {
            Value::Object(doc) => {
                let mut doc = doc.clone();
                merge_objects(&mut doc, patch);
                Ok(Value::Object(doc))
            }
            _ => {
                prune_object(&mut patch);
                Ok(Value::Object(patch))
            }
        },
        Value::Array(mut patch) => {
            patch.iter_mut().for_each(prune);
            Ok(Value::Array(patch))
        }
        _ => Err(MergePatchError::BadPatch),
    }
}

fn merge_objects(doc: &mut Map<String, Value>, patch: Map<String, Value>) {
    for (key, value) in patch {
        if value.is_null() {
            doc.remove(&key);
            continue;
        }
        match (doc.get_mut(&key), value) {
            (Some(Value::Object(current)), Value::Object(value)) => merge_objects(current, value),
            (Some(Value::Object(_)), value) => {
                doc.insert(key, value);
            }
            (_, mut value) => {
                prune(&mut value);
                doc.insert(key, value);
            }
        }
    }
}

fn prune(value: &mut Value) {
    match value {
        Value::Object(members) => prune_object(members),
        Value::Array(elements) => elements.iter_mut().for_each(prune),
        _ => {}
    }
}

fn prune_object(members: &mut Map<String, Value>) {
    members.retain(|_, value| {
        prune(value);
        !value.is_null()
    });
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Case {
        doc: String,
        patch: String,
        result: Option<String>,
        error: Option<String>,
    }

    /// The reference implementation's tables, the RFC's appendix and probes
    /// of edge behaviour, each with the result or error text it produces.
    #[test]
    fn reference_cases() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("testdata/merge_patch.json")).unwrap();
        assert_eq!(cases.len(), 34);
        for case in cases {
            let doc: Value = serde_json::from_str(&case.doc).unwrap();
            let got = apply(&doc, case.patch.as_bytes()).map_err(|e| e.to_string());
            let want = match (&case.result, &case.error) {
                (Some(result), None) => Ok(serde_json::from_str(result).unwrap()),
                (None, Some(error)) => Err(error.clone()),
                _ => panic!("malformed case"),
            };
            assert_eq!(got, want, "doc {} patch {}", case.doc, case.patch);
        }
    }
}
