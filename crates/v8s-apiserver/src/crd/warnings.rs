//! What a writer of a definition or of a custom resource is warned of.

use std::collections::BTreeSet;

use serde_json::Value;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::schema::known_format;
use v8s_api::status::field::BadValue;

/// Finalizers that need no domain.
const STANDARD_FINALIZERS: [&str; 3] = ["orphan", "foregroundDeletion", "kubernetes"];

fn visit(schema: &Value, see: &mut impl FnMut(&Value)) {
    if !schema.is_object() {
        return;
    }
    see(schema);
    for key in ["items", "not", "additionalProperties"] {
        if let Some(schema) = schema.get(key) {
            visit(schema, see);
        }
    }
    for key in ["allOf", "anyOf", "oneOf"] {
        for schema in schema
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            visit(schema, see);
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for schema in properties.values() {
            visit(schema, see);
        }
    }
}

/// Everything a definition would be warned of.
fn doubts(definition: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut see = |schema: &Value| {
        let text = |schema: &Value, key: &str| {
            schema
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let format = text(schema, "format");
        if !format.is_empty() && !known_format(&text(schema, "type"), &format) {
            found.insert(format!(
                "unrecognized format {}",
                BadValue::String(format.clone())
            ));
        }
        if text(schema, "x-kubernetes-list-type") == "set"
            && let Some(items) = schema.get("items")
        {
            let kind = text(items, "type");
            if kind == "object" || kind == "array" {
                found.insert(format!(
                    "x-kubernetes-list-type: set for items of type \"{kind}\" is not supported by \
                     server-side apply or CEL validation rules"
                ));
            }
        }
    };
    let versions = definition
        .pointer("/spec/versions")
        .and_then(Value::as_array);
    for version in versions.into_iter().flatten() {
        if let Some(schema) = version.pointer("/schema/openAPIV3Schema") {
            visit(schema, &mut see);
        }
    }
    let reviews = definition
        .pointer("/spec/conversion/webhook/conversionReviewVersions")
        .and_then(Value::as_array);
    if reviews.is_some_and(|versions| !versions.iter().any(|version| version == "v1")) {
        found.insert(
            "spec.conversion.webhook.conversionReviewVersions: does not include v1, the only \
             version webhooks are called with"
                .to_owned(),
        );
    }
    found
}

/// What to say about a definition that did not already apply to the one it replaces.
pub fn of_definition(definition: &Value, old: Option<&Value>) -> Vec<String> {
    let known = old.map(doubts).unwrap_or_default();
    doubts(definition).difference(&known).cloned().collect()
}

fn finalizers(object: &Value) -> BTreeSet<&str> {
    object
        .pointer("/metadata/finalizers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// What to say about the finalizers a custom resource did not have before.
pub fn of_instance(object: &Value, old: Option<&Value>) -> Vec<String> {
    let known = old.map(finalizers).unwrap_or_default();
    let mut warnings = Vec::new();
    for finalizer in finalizers(object).difference(&known) {
        let shown = BadValue::String((*finalizer).to_owned());
        let mut warn = |problem: &str| {
            warnings.push(format!("metadata.finalizers: {shown}: {problem}"));
        };
        for problem in is_qualified_name(finalizer) {
            warn(&problem);
        }
        if finalizer.contains('/') || STANDARD_FINALIZERS.contains(finalizer) {
            continue;
        }
        warn(if finalizer.contains('.') {
            "prefer a domain-qualified finalizer name including a path (/) to avoid accidental \
             conflicts with other finalizer writers"
        } else {
            "prefer a domain-qualified finalizer name to avoid accidental conflicts with other \
             finalizer writers"
        });
    }
    warnings
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[expect(clippy::needless_pass_by_value, reason = "callers pass json! literals")]
    fn definition(properties: Value) -> Value {
        json!({"spec": {"versions": [{"name": "v1", "schema": {"openAPIV3Schema": {
            "type": "object", "properties": properties}}}]}})
    }

    fn set_of(kind: &str) -> Value {
        json!({"type": "array", "x-kubernetes-list-type": "set", "items": {"type": kind}})
    }

    const OBJECT_SET: &str = "x-kubernetes-list-type: set for items of type \"object\" is not \
                              supported by server-side apply or CEL validation rules";

    /// The cases of upstream's `TestWarningsOnCreate` (v1.38).
    #[test]
    fn a_new_definition_is_warned_of_everything() {
        for (properties, warnings) in [
            (
                json!({"a": {"type": "string", "format": "date-time"}}),
                vec![],
            ),
            (
                json!({"a": {"type": "string", "format": "invalidformat"}}),
                vec!["unrecognized format \"invalidformat\""],
            ),
            (
                json!({
                    "a": {"type": "string", "format": "unknown1"},
                    "b": {"type": "integer", "format": "double"},
                    "c": {"type": "object", "properties": {
                        "d": {"type": "string", "format": "unknown2"}}},
                }),
                vec![
                    "unrecognized format \"double\"",
                    "unrecognized format \"unknown1\"",
                    "unrecognized format \"unknown2\"",
                ],
            ),
            (json!({"a": set_of("object")}), vec![OBJECT_SET]),
            (json!({"a": set_of("string")}), vec![]),
            (
                json!({"a": {"type": "array", "items": {
                    "type": "object", "properties": {"b": set_of("object")}}}}),
                vec![OBJECT_SET],
            ),
        ] {
            assert_eq!(of_definition(&definition(properties), None), warnings);
        }
    }

    #[test]
    fn a_conversion_webhook_should_list_v1() {
        let listing = |versions: Value| {
            json!({"spec": {"conversion": {"strategy": "Webhook", "webhook": {
                "conversionReviewVersions": versions}}}})
        };
        let old = listing(json!(["v1beta1"]));
        let warnings = of_definition(&old, None);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("does not include v1"));
        assert!(of_definition(&listing(json!(["v1beta1", "v1"])), None).is_empty());
    }

    /// The cases of upstream's `TestWarningsOnUpdate` (v1.38).
    #[test]
    fn an_update_is_warned_of_what_is_new() {
        let old = definition(json!({"a": {"type": "string", "format": "old"}}));
        let new = definition(json!({
            "a": {"type": "string", "format": "old"},
            "b": {"type": "string", "format": "new"},
            "c": set_of("object"),
        }));
        assert!(of_definition(&old, Some(&old)).is_empty());
        assert_eq!(
            of_definition(&new, Some(&old)),
            ["unrecognized format \"new\"", OBJECT_SET]
        );
    }

    #[test]
    fn finalizers_should_have_a_domain() {
        let object = |finalizers: Value| json!({"metadata": {"finalizers": finalizers}});
        let fine = object(json!(["example.com/f", "orphan", "kubernetes"]));
        assert!(of_instance(&fine, None).is_empty());
        let old = object(json!(["old"]));
        let new = object(json!(["old", "invalid-finalizer", "without.valid-path.io"]));
        assert_eq!(
            of_instance(&new, Some(&old)),
            [
                "metadata.finalizers: \"invalid-finalizer\": prefer a domain-qualified finalizer \
                 name to avoid accidental conflicts with other finalizer writers",
                "metadata.finalizers: \"without.valid-path.io\": prefer a domain-qualified \
                 finalizer name including a path (/) to avoid accidental conflicts with other \
                 finalizer writers",
            ]
        );
    }
}
