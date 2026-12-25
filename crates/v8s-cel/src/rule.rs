//! The validation rules of custom resource definitions: their environment, and what a
//! rule has to evaluate to.

use v8s_api::schema::Schema;

use crate::{Env, Program, Type};

/// What `oldSelf` is in the expressions of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldSelf {
    Undeclared,
    /// The value before the update.
    Value,
    /// An optional of it, empty when the object is created: `optionalOldSelf`.
    Optional,
}

/// Which expression of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Rule,
    MessageExpression,
}

/// The environment of the rules on a value of that schema.
#[must_use]
pub fn env(schema: Schema<'_>, old_self: OldSelf) -> Env<'_> {
    let env = Env::new().variable("self", Type::Schema(schema));
    match old_self {
        OldSelf::Undeclared => env,
        OldSelf::Value => env.variable("oldSelf", Type::Schema(schema)),
        OldSelf::Optional => env.variable("oldSelf", Type::OptionalSchema(schema)),
    }
}

/// Compiles an expression that is about to be stored.
///
/// # Errors
/// Why it is refused, as the API reports it.
pub fn check(
    schema: Schema<'_>,
    old_self: OldSelf,
    part: Part,
    expression: &str,
) -> Result<Program, String> {
    let (prefix, result) = match part {
        Part::Rule => ("", "bool"),
        Part::MessageExpression => ("messageExpression ", "string"),
    };
    let program = env(schema, old_self)
        .check(expression)
        .map_err(|error| format!("{prefix}compilation failed: {}", error.message))?;
    if program.result_type().is(result) {
        return Ok(program);
    }
    Err(match part {
        Part::Rule => "cel expression must evaluate to a bool".to_owned(),
        Part::MessageExpression => "messageExpression must evaluate to a string".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::schema::OwnedSchema;

    use super::*;

    fn checked(old_self: OldSelf, part: Part, expression: &str) -> Result<(), String> {
        let schema = json!({"type": "object", "properties": {
            "size": {"type": "integer"},
            "name": {"type": "string"},
        }});
        let schema = OwnedSchema::from_openapi(&schema).unwrap();
        check(schema.root(), old_self, part, expression).map(drop)
    }

    #[test]
    fn a_problem_is_shown_where_it_is() {
        let problem = "compilation failed: ERROR: <input>:1:11: found no matching overload for \
                       '_==_' applied to '(int, string)'\n | self.size == 'a'\n | ..........^";
        assert_eq!(
            checked(OldSelf::Undeclared, Part::Rule, "self.size == 'a'"),
            Err(problem.to_owned())
        );
        assert_eq!(
            checked(
                OldSelf::Undeclared,
                Part::MessageExpression,
                "self.size == 'a'"
            ),
            Err(format!("messageExpression {problem}"))
        );
    }

    #[test]
    fn a_rule_is_a_bool_and_a_message_a_string() {
        let check = |part, expression| checked(OldSelf::Undeclared, part, expression);
        assert_eq!(check(Part::Rule, "self.size > 1"), Ok(()));
        assert_eq!(check(Part::MessageExpression, "self.name"), Ok(()));
        assert_eq!(
            check(Part::Rule, "self.name"),
            Err("cel expression must evaluate to a bool".to_owned())
        );
        assert_eq!(
            check(Part::MessageExpression, "self.size"),
            Err("messageExpression must evaluate to a string".to_owned())
        );
    }

    #[test]
    fn old_self_is_what_the_rule_declares() {
        let (plain, optional) = (
            "self.size >= oldSelf.size",
            "self.size >= oldSelf.size.orValue(0)",
        );
        for (old_self, accepted, refused, problem) in [
            (
                OldSelf::Undeclared,
                "self.size > 0",
                plain,
                "undeclared reference to 'oldSelf'",
            ),
            (OldSelf::Value, plain, optional, "'orValue'"),
            (OldSelf::Optional, optional, plain, "optional"),
        ] {
            assert_eq!(checked(old_self, Part::Rule, accepted), Ok(()));
            let refused = checked(old_self, Part::Rule, refused).unwrap_err();
            assert!(refused.contains(problem), "{old_self:?}: {refused}");
        }
    }
}
