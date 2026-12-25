//! The conditions most status objects carry: `metav1.Condition`.

use std::collections::BTreeSet;

use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, int, string};
use super::apimachinery::{qualified_name, regex_error};

const STATUSES: [&str; 3] = ["False", "True", "Unknown"];
const MAX_REASON_LENGTH: usize = 1024;
const MAX_MESSAGE_LENGTH: usize = 32 * 1024;

fn is_reason(reason: &str) -> bool {
    let bytes = reason.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.iter().all(|b| word(b) || matches!(b, b',' | b':'))
        && (bytes.len() == 1 || bytes.last().is_some_and(word))
}

fn validate_condition(condition: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    match string(condition, "type") {
        "" => errors.push(Error::required(&path.child("type"), "is required")),
        kind => errors.append(qualified_name(kind, &path.child("type"))),
    }
    match string(condition, "status") {
        "" => errors.push(Error::required(&path.child("status"), "")),
        status if !STATUSES.contains(&status) => {
            errors.push(Error::not_supported(
                &path.child("status"),
                status,
                &STATUSES,
            ));
        }
        _ => {}
    }
    if let Some(generation) = int(condition, "observedGeneration")
        && generation < 0
    {
        let detail = "must be greater than or equal to zero";
        errors.push(Error::invalid(
            &path.child("observedGeneration"),
            generation,
            detail,
        ));
    }
    if field(condition, "lastTransitionTime").is_none() {
        errors.push(Error::required(&path.child("lastTransitionTime"), ""));
    }
    let reason = string(condition, "reason");
    let reason_path = path.child("reason");
    if reason.is_empty() {
        errors.push(Error::required(&reason_path, ""));
    } else {
        if !is_reason(reason) {
            let detail = regex_error(
                "a condition reason must start with alphabetic character, optionally followed \
                 by a string of alphanumeric characters or '_,:', and must end with an \
                 alphanumeric character or '_'",
                "[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?",
                &[
                    "my_name",
                    "MY_NAME",
                    "MyName",
                    "ReasonA,ReasonB",
                    "ReasonA:ReasonB",
                ],
            );
            errors.push(Error::invalid(&reason_path, reason, detail));
        }
        if reason.len() > MAX_REASON_LENGTH {
            errors.push(Error::too_long(&reason_path, MAX_REASON_LENGTH));
        }
    }
    if string(condition, "message").len() > MAX_MESSAGE_LENGTH {
        errors.push(Error::too_long(&path.child("message"), MAX_MESSAGE_LENGTH));
    }
    errors
}

/// Every condition is well formed and no type appears twice.
pub(super) fn validate(conditions: &[Value], path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, condition) in conditions.iter().enumerate() {
        let kind = string(condition, "type");
        if !seen.insert(kind) {
            errors.push(Error::duplicate(&path.index(i), kind));
        }
        errors.append(validate_condition(condition, &path.index(i)));
    }
    errors
}

/// Whether the condition of `kind` is there and true.
pub(super) fn is_true(conditions: &[Value], kind: &str) -> bool {
    conditions
        .iter()
        .find(|condition| string(condition, "type") == kind)
        .is_some_and(|condition| string(condition, "status") == "True")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn texts(conditions: &Value) -> Vec<String> {
        validate(
            conditions.as_array().unwrap(),
            &Path::new("status").child("conditions"),
        )
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    fn condition(kind: &str) -> Value {
        json!({
            "type": kind, "status": "True", "reason": "Because",
            "lastTransitionTime": "2024-01-01T00:00:00Z",
        })
    }

    #[test]
    fn well_formed_conditions_pass() {
        assert_eq!(texts(&json!([])), [""; 0]);
        assert_eq!(
            texts(&json!([condition("Ready"), condition("example.com/Other")])),
            [""; 0]
        );
    }

    #[test]
    fn each_rule_reports_its_field() {
        assert_eq!(
            texts(&json!([{}])),
            [
                "status.conditions[0].type: Required value: is required",
                "status.conditions[0].status: Required value",
                "status.conditions[0].lastTransitionTime: Required value",
                "status.conditions[0].reason: Required value",
            ]
        );
        let mut bad = condition("Ready");
        bad["status"] = "Maybe".into();
        bad["observedGeneration"] = (-1).into();
        bad["reason"] = "1bad".into();
        bad["message"] = "m".repeat(MAX_MESSAGE_LENGTH + 1).into();
        let found = texts(&json!([condition("Ready"), bad]));
        assert_eq!(found[0], "status.conditions[1]: Duplicate value: \"Ready\"");
        assert_eq!(
            found[1],
            "status.conditions[1].status: Unsupported value: \"Maybe\": supported values: \
             \"False\", \"True\", \"Unknown\""
        );
        assert_eq!(
            found[2],
            "status.conditions[1].observedGeneration: Invalid value: -1: must be greater than \
             or equal to zero"
        );
        assert!(found[3].starts_with(
            "status.conditions[1].reason: Invalid value: \"1bad\": a condition reason must start"
        ));
        assert_eq!(
            found[4],
            "status.conditions[1].message: Too long: may not be more than 32768 bytes"
        );
        let mut long = condition("Ready");
        long["reason"] = "r".repeat(MAX_REASON_LENGTH + 1).into();
        assert_eq!(
            texts(&json!([long])),
            ["status.conditions[0].reason: Too long: may not be more than 1024 bytes"]
        );
        for reason in ["a", "A_b", "ReasonA,ReasonB", "ReasonA:ReasonB"] {
            assert!(is_reason(reason), "{reason}");
        }
        for reason in ["", "_a", "a,", "a b"] {
            assert!(!is_reason(reason), "{reason}");
        }
    }
}
