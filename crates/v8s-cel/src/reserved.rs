//! Words the grammar reserves. A schema has a property of such a name as `__word__`,
//! and expressions may select it by either.

/// The reserved words, as cel-go lists them.
pub const RESERVED: [&str; 21] = [
    "as",
    "break",
    "const",
    "continue",
    "else",
    "false",
    "for",
    "function",
    "if",
    "import",
    "in",
    "let",
    "loop",
    "namespace",
    "null",
    "package",
    "return",
    "true",
    "var",
    "void",
    "while",
];

/// The name a schema has for the property `field` if that is a reserved word.
pub(crate) fn declared(field: &str) -> Option<String> {
    RESERVED.contains(&field).then(|| format!("__{field}__"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::schema::OwnedSchema;

    use crate::{Activation, Budget, Env, RUNTIME_BUDGET, Type, Value};

    /// The case `recognizeKeywordAsFieldName enabled` of upstream's `TestBaseEnvironment`
    /// (v1.38), and the same field where the type is not tracked.
    #[test]
    fn a_property_is_selected_by_the_word_itself() {
        let item = json!({"type": "object", "properties": {"__namespace__": {"type": "string"}}});
        let schema = json!({"type": "object", "properties": {
            "__namespace__": {"type": "string"},
            "gadgets": {"type": "array", "items": item},
            "labels": {"type": "object", "additionalProperties": {"type": "string"}},
        }});
        let schema = OwnedSchema::from_openapi(&schema).unwrap();
        let object = json!({
            "__namespace__": "buzz",
            "gadgets": [{"__namespace__": "buzz"}],
            "labels": {"namespace": "own"},
        });
        let env = Env::new().variable("self", Type::Schema(schema.root()));
        let eval = |source: &str| {
            let activation = Activation::new().bind("self", Value::from_json(&object));
            env.compile(source)
                .unwrap()
                .eval(&activation, &mut Budget::new(RUNTIME_BUDGET))
                .unwrap()
        };
        for source in [
            "self.namespace == 'buzz'",
            "self.__namespace__ == 'buzz'",
            "has(self.namespace)",
            "self.?namespace.orValue('') == 'buzz'",
            "self.gadgets.all(gadget, has(gadget.namespace) && gadget.namespace == 'buzz')",
            "self.labels.namespace == 'own'",
        ] {
            assert_eq!(eval(source).as_bool(), Some(true), "{source}");
        }
        let refused = env.compile("self.package == 'buzz'").unwrap_err();
        assert!(refused.message.contains("undefined field 'package'"));
    }

    #[test]
    fn without_a_schema_a_name_is_only_itself() {
        let program = Env::new()
            .variable("object", Type::Dyn)
            .compile("has(object.namespace)")
            .unwrap();
        let object = Value::from_json(&json!({"__namespace__": "buzz"}));
        let activation = Activation::new().bind("object", object);
        let result = program.eval(&activation, &mut Budget::new(RUNTIME_BUDGET));
        assert_eq!(result.unwrap().as_bool(), Some(false));
    }
}
