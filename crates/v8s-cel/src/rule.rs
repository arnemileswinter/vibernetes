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
