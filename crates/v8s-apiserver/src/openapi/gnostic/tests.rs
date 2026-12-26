use serde_json::{Value, json};

use super::*;

/// `document.json` has every message and every member of version 2; `document.pb` is
/// what gnostic makes of it, with the values of any type written as JSON.
const JSON: &[u8] = include_bytes!("document.json");
const PROTOBUF: &[u8] = include_bytes!("document.pb");

fn written(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write(json, &mut out).unwrap();
    out
}

#[test]
fn a_document_becomes_what_gnostic_makes_of_it() {
    let ours = written(JSON);
    let differs = ours.iter().zip(PROTOBUF).position(|(a, b)| a != b);
    assert_eq!((differs, ours.len()), (None, PROTOBUF.len()));
}

#[test]
fn members_of_another_type_or_unknown_are_left_out() {
    let odd = json!({
        "swagger": 2,
        "unknown": {"a": 1},
        "paths": {"no-slash": {}, "/a": {"get": {"parameters": [{"in": "elsewhere"}], "tags": "a"}}},
        "definitions": {"T": {"description": null, "minLength": 1.5, "required": [1, "a"]}},
    });
    let even = json!({
        "paths": {"/a": {"get": {}}},
        "definitions": {"T": {"required": ["a"]}},
    });
    assert_eq!(
        written(odd.to_string().as_bytes()),
        written(even.to_string().as_bytes())
    );
    assert!(write(b"[]", &mut Vec::new()).is_err());
}

#[test]
fn text_of_any_kind_stays_the_same_as_yaml() {
    let value = json!({"a": "\u{7f}\u{85}\u{2028}\u{feff}é\"\n"});
    let text = yaml(&value);
    assert_eq!(text, "{\"a\":\"\\u007f\\u0085\\u2028\\ufeffé\\\"\\n\"}\n");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), value);
}
