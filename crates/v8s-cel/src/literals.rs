//! What is wrong with a literal although its type fits: durations, timestamps and
//! regular expressions that are none, lists and maps of mixed types, and format strings
//! that do not go with their arguments.

use crate::ast::{Expr, Node};
use crate::cost::{Budget, PER_CALL_LIMIT, Tracker};
use crate::functions::{Libraries, re2};
use crate::interp::{Activation, Interp};
use crate::typecheck::Types;
use crate::types::{Head, Ty};
use crate::value::Value;

struct Literals<'t, 's> {
    types: &'t Types<'s>,
    problems: Vec<(u64, String)>,
}

/// The problems of a type-checked expression, by node.
pub(crate) fn check(root: &Node, types: &Types<'_>) -> Vec<(u64, String)> {
    let mut literals = Literals {
        types,
        problems: Vec::new(),
    };
    literals.node(root, false);
    literals.problems
}

/// Whether the call fails on its literal arguments.
fn fails(call: &Node) -> bool {
    let activation = Activation::new();
    let mut budget = Budget::new(PER_CALL_LIMIT);
    let tracker = Tracker::new(&mut budget);
    let mut interp = Interp::new(&activation, tracker, Libraries::default(), false);
    interp.eval(call).is_err()
}

/// Whether values of the two types mix in a list: type parameters are all alike.
fn alike(a: &Ty<'_>, b: &Ty<'_>) -> bool {
    match (a, b) {
        (Ty::Param(_), Ty::Param(_)) => true,
        (Ty::Compound(head, _), Ty::Compound(other, _)) => {
            let (a, b) = (a.parts(), b.parts());
            head == other && a.len() == b.len() && a.iter().zip(b).all(|(a, b)| alike(a, b))
        }
        _ => a == b,
    }
}

impl<'s> Literals<'_, 's> {
    fn ty(&self, node: &Node) -> &Ty<'s> {
        self.types.get(&node.id).unwrap_or(&Ty::Dyn)
    }

    /// The type of an entry, unwrapped if it is written with `?`.
    fn entry(&self, node: &Node, optional: bool) -> &Ty<'s> {
        let ty = self.ty(node);
        ty.unwrapped().filter(|_| optional).unwrap_or(ty)
    }

    fn mixed(&self, first: &Ty<'_>, node: &Node, optional: bool) -> Option<(u64, String)> {
        let found = self.entry(node, optional);
        let message = || format!("expected type '{first}' but found '{found}'");
        (!alike(first, found)).then(|| (node.id, message()))
    }

    /// `formatted` for what is part of a call of `format`, where types mix.
    fn node(&mut self, node: &Node, formatted: bool) {
        match &node.expr {
            Expr::Literal(_) | Expr::Ident(_) => {}
            Expr::Select { operand, .. } => self.node(operand, formatted),
            Expr::Call {
                function,
                target,
                args,
            } => {
                let formatted = formatted || function == "format";
                if let Some(target) = target {
                    self.node(target, formatted);
                }
                for arg in args {
                    self.node(arg, formatted);
                }
                self.argument(node, function, args);
                if function == "format"
                    && let Some(target) = target
                    && let Expr::Literal(Value::String(template)) = &target.expr
                    && let [args] = args.as_slice()
                    && let Expr::List { elements, .. } = &args.expr
                {
                    let problem = self.format(node.id, template, elements);
                    self.problems.extend(problem.err());
                }
            }
            Expr::List { elements, optional } => {
                for element in elements {
                    self.node(element, formatted);
                }
                if let Some((first, rest)) = elements.split_first()
                    && !formatted
                {
                    let ty = self.entry(first, optional.contains(&0));
                    let problem = rest.iter().enumerate().find_map(|(index, element)| {
                        self.mixed(ty, element, optional.contains(&(index + 1)))
                    });
                    self.problems.extend(problem);
                }
            }
            Expr::Map(entries) => {
                for entry in entries {
                    self.node(&entry.key, formatted);
                    self.node(&entry.value, formatted);
                }
                if let Some((first, rest)) = entries.split_first()
                    && !formatted
                {
                    let keys = self.ty(&first.key);
                    let values = self.entry(&first.value, first.optional);
                    let problems: Vec<_> = rest
                        .iter()
                        .flat_map(|entry| {
                            [
                                self.mixed(keys, &entry.key, false),
                                self.mixed(values, &entry.value, entry.optional),
                            ]
                        })
                        .flatten()
                        .collect();
                    self.problems.extend(problems);
                }
            }
            Expr::Struct { fields, .. } => {
                for field in fields {
                    self.node(&field.value, formatted);
                }
            }
            Expr::Comprehension(comprehension) => {
                self.node(&comprehension.range, formatted);
                self.node(&comprehension.accu_init, formatted);
                self.node(&comprehension.condition, formatted);
                self.node(&comprehension.step, formatted);
                self.node(&comprehension.result, formatted);
            }
        }
    }

    fn argument(&mut self, call: &Node, function: &str, args: &[Node]) {
        for arg in args {
            let Expr::Literal(value) = &arg.expr else {
                continue;
            };
            let invalid = match (function, value) {
                ("duration" | "timestamp", _) => fails(call),
                ("matches" | "find" | "findAll", Value::String(pattern)) => !re2::is_valid(pattern),
                _ => false,
            };
            if invalid {
                let message = format!("invalid {function} argument");
                self.problems.push((arg.id, message));
            }
        }
    }

    /// Checks a format string against the arguments written for it.
    fn format(&self, id: u64, template: &str, args: &[Node]) -> Result<(), (u64, String)> {
        let fail = |message: String| Err((id, message));
        let unparsed =
            |message: &str| fail(format!("could not parse formatting clause: {message}"));
        let mut used = 0;
        let mut rest = template;
        while let Some((_, clause)) = rest.split_once('%') {
            if let Some(after) = clause.strip_prefix('%') {
                rest = after;
                continue;
            }
            if clause.is_empty() {
                return fail("unexpected end of string".to_owned());
            }
            let Some(arg) = args.get(used) else {
                return fail(format!("index {used} out of range"));
            };
            used += 1;
            let clause = match clause.strip_prefix('.') {
                None => clause,
                Some(precision) => {
                    let end = precision.find(|c: char| !c.is_ascii_digit());
                    let Some(end) = end else {
                        return unparsed(
                            "error while parsing precision: could not find end of precision specifier",
                        );
                    };
                    let (digits, clause) = precision.split_at(end);
                    if digits.parse::<i64>().is_err() {
                        let error = if digits.is_empty() {
                            "invalid syntax"
                        } else {
                            "value out of range"
                        };
                        return unparsed(&format!(
                            "error while parsing precision: error while converting precision to \
                             integer: strconv.Atoi: parsing \"{digits}\": {error}"
                        ));
                    }
                    clause
                }
            };
            let mut chars = clause.chars();
            let verb = chars.next().unwrap_or_default();
            rest = chars.as_str();
            let only = match verb {
                's' => {
                    if let Some(node) = self.not_text(arg) {
                        return Err((
                            node.id,
                            format!(
                                "error during formatting: string clause can only be used on strings, \
                                 bools, bytes, ints, doubles, maps, lists, types, durations, and \
                                 timestamps, was given {}",
                                self.ty(node).runtime_name()
                            ),
                        ));
                    }
                    continue;
                }
                'd' => "decimal clause can only be used on integers",
                'f' => "fixed-point clause can only be used on doubles",
                'e' => "scientific clause can only be used on doubles",
                'b' => "only integers and bools can be formatted as binary",
                'x' | 'X' => "only integers, byte buffers, and strings can be formatted as hex",
                'o' => "octal clause can only be used on integers",
                other => return unparsed(&format!("unrecognized formatting clause \"{other}\"")),
            };
            let ty = self.ty(arg);
            let fits = match ty {
                Ty::Dyn => true,
                Ty::Int | Ty::Uint => !matches!(verb, 'f' | 'e'),
                Ty::Double => matches!(verb, 'f' | 'e'),
                Ty::String => matches!(verb, 'f' | 'e' | 'x' | 'X'),
                Ty::Bytes => matches!(verb, 'x' | 'X'),
                Ty::Bool => verb == 'b',
                _ => false,
            };
            if !fits {
                let given = ty.runtime_name();
                return Err((
                    arg.id,
                    format!("error during formatting: {only}, was given {given}"),
                ));
            }
        }
        if args.len() > used {
            return fail(format!(
                "too many arguments supplied to string.format (expected {used}, got {})",
                args.len()
            ));
        }
        Ok(())
    }

    /// The first part of a value that `%s` does not write.
    fn not_text<'n>(&self, node: &'n Node) -> Option<&'n Node> {
        match self.ty(node) {
            Ty::Object(_) | Ty::Param(_) | Ty::Error | Ty::Compound(Head::Opaque(_), _) => {
                return Some(node);
            }
            _ => {}
        }
        match &node.expr {
            Expr::List { elements, .. } => elements.iter().find_map(|node| self.not_text(node)),
            Expr::Map(entries) => entries.iter().find_map(|entry| {
                self.not_text(&entry.key)
                    .or_else(|| self.not_text(&entry.value))
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Env, Type};

    fn check(source: &str) -> Result<(), String> {
        let env = Env::new().variable("x", Type::Dyn).mutation(true);
        env.check(source).map(drop).map_err(|error| error.message)
    }

    fn accepted(sources: &[&str]) {
        for source in sources {
            assert_eq!(check(source), Ok(()), "{source}");
        }
    }

    /// With where the problem is and what it says.
    fn refused(cases: &[(&str, &str, &str)]) {
        for (source, place, problem) in cases {
            let found = check(source).unwrap_err();
            let expected = format!("ERROR: <input>:{place}: {problem}\n");
            assert!(found.starts_with(&expected), "{source}: {found}");
        }
    }

    /// The tables of cel-go's `TestValidateDurationLiterals`, `TestValidateTimestampLiterals`
    /// and `TestValidateRegexLiterals` (v0.33.4).
    #[test]
    fn what_a_literal_cannot_be_converted_to() {
        accepted(&[
            "duration('2h3m4s5us')",
            "duration(x)",
            "timestamp('1000-01-01T00:00:00Z')",
            "timestamp(-6213559680)",
            "timestamp(x)",
            "'hello'.matches('el*')",
            "'hello'.matches(x)",
        ]);
        refused(&[
            ("duration('1')", "1:10", "invalid duration argument"),
            ("duration('1d')", "1:10", "invalid duration argument"),
            (
                "duration('1us')\n < duration('1nns')",
                "2:13",
                "invalid duration argument",
            ),
            (
                "timestamp('1000-00-00T00:00:00Z')",
                "1:11",
                "invalid timestamp argument",
            ),
            (
                "timestamp('1000-01-01T00:00:00ZZ')",
                "1:11",
                "invalid timestamp argument",
            ),
            (
                "timestamp(-62135596801)",
                "1:11",
                "invalid timestamp argument",
            ),
            ("'hello'.matches('x++')", "1:17", "invalid matches argument"),
            (
                "'hello'.matches('(?<name%>el*)')",
                "1:17",
                "invalid matches argument",
            ),
            (
                "'hello'.matches('??el*')",
                "1:17",
                "invalid matches argument",
            ),
            ("matches('hello', ')')", "1:18", "invalid matches argument"),
            ("'hello'.find(')')", "1:14", "invalid find argument"),
        ]);
    }

    /// The table of cel-go's `TestValidateHomogeneousAggregateLiterals` (v0.33.4).
    #[test]
    fn mixed_lists_and_maps() {
        accepted(&[
            "x in ['hello', 'world']",
            "x in ['hello', ?optional.ofNonZeroValue('')]",
            "x in [?optional.ofNonZeroValue(''), 'hello', ?optional.of('')]",
            "x in {'hello': false, 'world': true}",
            "{'hello': false, ?'world': optional.ofNonZeroValue(true)}",
            "{?'hello': optional.ofNonZeroValue(false), 'world': true}",
        ]);
        refused(&[
            (
                "x in ['hello', 0]",
                "1:16",
                "expected type 'string' but found 'int'",
            ),
            (
                "{'hello':'world', 1:'!'}",
                "1:19",
                "expected type 'string' but found 'int'",
            ),
            (
                "x in {'hello':'world', 'goodbye':true}",
                "1:34",
                "expected type 'string' but found 'bool'",
            ),
        ]);
    }

    /// The rows of cel-go's `TestStringFormat` and `TestStringFormatHeterogeneousLiterals`
    /// (v0.33.4) about compilation, with `JSONPatch` for its messages.
    #[test]
    fn format_strings() {
        accepted(&[
            "'list: %s'.format([[[1, 2, [3.0, 4]]]])",
            "'list size: %d'.format([[[1, 2, [3.0, 4]]].size()])",
            "'list element: %s'.format([[[1, 2, [3.0, 4]]][0]])",
            "'100%% of %.3f and %s'.format([1.5, x])",
        ]);
        let integers = "decimal clause can only be used on integers";
        let doubles = "clause can only be used on doubles";
        let binary = "only integers and bools can be formatted as binary";
        let hex = "only integers, byte buffers, and strings can be formatted as hex";
        let octal = "octal clause can only be used on integers";
        let text = "string clause can only be used on strings, bools, bytes, ints, doubles, maps, \
                    lists, types, durations, and timestamps, was given JSONPatch";
        let unparsed = "could not parse formatting clause: ";
        for (format, args, problem) in [
            ("%a", "1", "unrecognized formatting clause \"a\""),
            ("%d %d %d", "0, 1", "index 2 out of range"),
            ("string is %b", "'abc'", binary),
            ("%d", "duration('30m2s')", integers),
            ("octal: %o", "'a string'", octal),
            ("double is %x", "0.5", hex),
            (
                "double is %E",
                "0.5",
                "unrecognized formatting clause \"E\"",
            ),
            ("object is %s", "JSONPatch{}", text),
            ("%s", "[1, 2, JSONPatch{}]", text),
            ("%s", "{1: 'a', 2: JSONPatch{}}", text),
            ("null: %d", "null", integers),
            ("null: %e", "null", doubles),
            ("null: %f", "null", doubles),
            ("null: %x", "null", hex),
            ("null: %X", "null", hex),
            ("null: %b", "null", binary),
            ("null: %o", "null", octal),
            ("%s %s", "'abc'", "index 1 out of range"),
            (
                "%s %s",
                "'abc', 'def', 'ghi'",
                "too many arguments supplied to string.format (expected 2, got 3)",
            ),
            ("filler %", "", "unexpected end of string"),
            ("%j", "123", unparsed),
            ("int is %d", "5.2", integers),
            ("double is %f", "true", doubles),
            (
                "double is %.34",
                "5.0",
                "error while parsing precision: could not find end of precision specifier",
            ),
            ("double is %e", "true", doubles),
            ("%x is a double", "2.5", hex),
            ("%X is a double", "2.5", hex),
            ("an octal: %o", "3.14", octal),
        ] {
            let source = format!("'{format}'.format([{args}])");
            let found = check(&source).unwrap_err();
            assert!(found.contains(problem), "{source}: {found}");
        }
    }
}
