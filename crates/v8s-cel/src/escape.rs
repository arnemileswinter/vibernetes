//! Field names that are no identifiers, as Kubernetes escapes them in expressions:
//! `.` is `__dot__`, `-` is `__dash__`, `/` is `__slash__`, `__` is `__underscores__`
//! and a reserved word stands between two pairs of underscores.

use crate::ast::{Expr, Node};
use crate::value::Value;

const RESERVED: [&str; 21] = [
    "true",
    "false",
    "null",
    "in",
    "as",
    "break",
    "const",
    "continue",
    "else",
    "for",
    "function",
    "if",
    "import",
    "let",
    "loop",
    "package",
    "namespace",
    "return",
    "var",
    "void",
    "while",
];

/// The name `escaped` stands for; `None` when it holds something that looks like an
/// escape and is none.
fn unescape(escaped: &str) -> Option<String> {
    let mut name = String::with_capacity(escaped.len());
    let mut rest = escaped;
    while let Some(start) = rest.find("__") {
        let after = &rest[start + 2..];
        let length = after.find('_').unwrap_or(after.len());
        if length == 0 || !after[length..].starts_with("__") {
            // No escape begins at this underscore; one may at the next.
            name.push_str(&rest[..=start]);
            rest = &rest[start + 1..];
            continue;
        }
        name.push_str(&rest[..start]);
        name.push_str(match &after[..length] {
            "underscores" => "__",
            "dot" => ".",
            "dash" => "-",
            "slash" => "/",
            word if RESERVED.contains(&word) && word.len() + 4 == escaped.len() => word,
            _ => return None,
        });
        rest = &after[length + 2..];
    }
    name.push_str(rest);
    Some(name)
}

/// Puts the names meant in place of the escaped ones wherever a field is selected or
/// looked up by a literal name.
pub(crate) fn resolve(node: &mut Node) {
    match &mut node.expr {
        Expr::Literal(_) | Expr::Ident(_) => {}
        Expr::Select { operand, field, .. } => {
            if let Some(name) = unescape(field) {
                *field = name;
            }
            resolve(operand);
        }
        Expr::Call {
            function,
            target,
            args,
        } => {
            if matches!(function.as_str(), "_[_]" | "_?._" | "_[?_]")
                && let [_, name] = args.as_mut_slice()
                && let Expr::Literal(Value::String(field)) = &mut name.expr
                && let Some(name) = unescape(field)
            {
                *field = name.into();
            }
            if let Some(target) = target {
                resolve(target);
            }
            args.iter_mut().for_each(resolve);
        }
        Expr::List { elements, .. } => elements.iter_mut().for_each(resolve),
        Expr::Map(entries) => {
            for entry in entries {
                resolve(&mut entry.key);
                resolve(&mut entry.value);
            }
        }
        Expr::Struct { fields, .. } => {
            for entry in fields {
                resolve(&mut entry.value);
            }
        }
        Expr::Comprehension(comprehension) => {
            for part in [
                &mut comprehension.range,
                &mut comprehension.accu_init,
                &mut comprehension.condition,
                &mut comprehension.step,
                &mut comprehension.result,
            ] {
                resolve(part);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{Activation, Budget, Env, RUNTIME_BUDGET, Type};

    #[test]
    fn names() {
        for (escaped, name) in [
            ("a", Some("a")),
            ("__a", Some("__a")),
            ("a__dot__b__dash__c__slash__d", Some("a.b-c/d")),
            ("a__underscores__b", Some("a__b")),
            ("__underscores__dot__underscores__", Some("__dot__")),
            ("x___dot__y", Some("x_.y")),
            ("__namespace__", Some("namespace")),
            ("a__namespace__", None),
            ("a__illegal__b", None),
        ] {
            assert_eq!(unescape(escaped).as_deref(), name, "{escaped}");
        }
    }

    #[test]
    fn fields_by_their_escaped_names() {
        let object = json!({"a.b": {"c/d": "found"}, "list": [{"e-f": "found"}]});
        for source in [
            "x.a__dot__b.c__slash__d == 'found'",
            "x['a__dot__b'].?c__slash__d.orValue('') == 'found'",
            "has(x.a__dot__b.c__slash__d)",
            "x.list.all(item, item.e__dash__f == 'found')",
            "x['a.b']['c/d'] == 'found'",
        ] {
            let compile = |escaped| {
                Env::new()
                    .variable("x", Type::Dyn)
                    .escaped_names(escaped)
                    .compile(source)
                    .unwrap()
            };
            let activation = Activation::new().bind("x", Value::from_json(&object));
            let mut budget = Budget::new(RUNTIME_BUDGET);
            let result = compile(true).eval(&activation, &mut budget).unwrap();
            assert_eq!(result.as_bool(), Some(true), "{source}");
            assert!(source.contains("__") || compile(false).eval(&activation, &mut budget).is_ok());
        }
    }
}
