//! What can be told of an expression without evaluating it.

use v8s_api::schema::{Kind, Schema};

use crate::ast::{Expr, Node};
use crate::value::Value;

const PREDICATES: [&str; 13] = [
    "_&&_",
    "_||_",
    "!_",
    "_==_",
    "_!=_",
    "_<_",
    "_<=_",
    "_>_",
    "_>=_",
    "@in",
    "startsWith",
    "endsWith",
    "matches",
];

/// The type every result of the expression has, where its form or the schema of what it
/// reads settles that.
pub(crate) fn output(root: &Node, schema: Option<Schema<'_>>) -> Option<&'static str> {
    match &root.expr {
        Expr::Literal(Value::Null) => Some("null_type"),
        Expr::Literal(Value::Bool(_)) => Some("bool"),
        Expr::Literal(Value::Int(_)) => Some("int"),
        Expr::Literal(Value::Uint(_)) => Some("uint"),
        Expr::Literal(Value::Double(_)) => Some("double"),
        Expr::Literal(Value::String(_)) => Some("string"),
        Expr::Literal(Value::Bytes(_)) => Some("bytes"),
        Expr::Literal(_) => None,
        Expr::List { .. } => Some("list"),
        Expr::Map(_) => Some("map"),
        Expr::Select { test: true, .. } => Some("bool"),
        Expr::Call { function, .. } if PREDICATES.contains(&function.as_str()) => Some("bool"),
        _ => match schema?.kind() {
            Kind::Bool => Some("bool"),
            Kind::String => Some("string"),
            Kind::List => Some("list"),
            Kind::Map | Kind::Struct => Some("map"),
            _ => None,
        },
    }
}

fn is_field(node: &Node, field: &str) -> bool {
    matches!(&node.expr, Expr::Literal(Value::String(name)) if &**name == field)
}

fn is_variable(node: &Node, variable: &str) -> bool {
    matches!(&node.expr, Expr::Ident(name) if name == variable)
}

/// Whether the expression reads `variable.field`, however that is written. Asking only
/// whether the field exists does not count.
pub(crate) fn reads(node: &Node, variable: &str, field: &str) -> bool {
    let within = |node: &Node| reads(node, variable, field);
    match &node.expr {
        Expr::Literal(_) | Expr::Ident(_) => false,
        Expr::Select {
            operand,
            field: selected,
            test,
        } => (!test && selected == field && is_variable(operand, variable)) || within(operand),
        Expr::Call {
            function,
            target,
            args,
        } => {
            let selects = matches!(function.as_str(), "_[_]" | "_?._" | "_[?_]")
                && matches!(args.as_slice(), [operand, name]
                    if is_variable(operand, variable) && is_field(name, field));
            selects || target.as_deref().is_some_and(within) || args.iter().any(within)
        }
        Expr::List { elements, .. } => elements.iter().any(within),
        Expr::Map(entries) => entries
            .iter()
            .any(|entry| within(&entry.key) || within(&entry.value)),
        Expr::Struct { fields, .. } => fields.iter().any(|entry| within(&entry.value)),
        Expr::Comprehension(comprehension) => [
            &comprehension.range,
            &comprehension.accu_init,
            &comprehension.condition,
            &comprehension.step,
            &comprehension.result,
        ]
        .into_iter()
        .any(within),
    }
}

#[cfg(test)]
mod tests {
    use crate::{Env, Program, Type};

    fn compile(source: &str) -> Program {
        Env::new()
            .variable("claims", Type::Dyn)
            .compile(source)
            .unwrap()
    }

    #[test]
    fn the_type_of_a_result() {
        for (source, output) in [
            ("claims.a == 'b'", Some("bool")),
            ("has(claims.a)", Some("bool")),
            ("'text'", Some("string")),
            ("1", Some("int")),
            ("[claims.a]", Some("list")),
            ("claims.a", None),
            ("claims.a.exists(x, x == 'b')", None),
        ] {
            assert_eq!(compile(source).output(), output, "{source}");
        }
    }

    #[test]
    fn fields_an_expression_reads() {
        for source in [
            "claims.email",
            "claims['email']",
            "claims.?email.orValue('')",
            "claims[?'email'].orValue('')",
            "['a'].map(x, x + claims.email)",
            "{'k': claims.email}",
        ] {
            assert!(compile(source).reads("claims", "email"), "{source}");
        }
        for source in ["claims.emails", "has(claims.email)", "claims.user.email"] {
            assert!(!compile(source).reads("claims", "email"), "{source}");
        }
    }
}
