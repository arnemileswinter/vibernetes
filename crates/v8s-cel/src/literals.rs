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
        let Some(arg) = args.first() else {
            return;
        };
        let Expr::Literal(value) = &arg.expr else {
            return;
        };
        let invalid = match (function, value) {
            ("duration" | "timestamp", _) => fails(call),
            ("matches", Value::String(pattern)) => !re2::is_valid(pattern),
            _ => false,
        };
        if invalid {
            let message = format!("invalid {function} argument");
            self.problems.push((arg.id, message));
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
