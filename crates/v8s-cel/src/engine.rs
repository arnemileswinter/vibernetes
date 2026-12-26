//! The one place that names the `cel` crate. It provides the front end: lexing, parsing
//! and macro expansion with cel-go's grammar. Everything behind the tree it returns is
//! this crate's own, so replacing the front end means replacing this file.

use std::sync::Arc;

use cel::common::ast::{EntryExpr, Expr as CelExpr, IdedExpr, LiteralValue, SourceInfo};

use crate::ast::{Comprehension, Entry, Expr, Node};
use crate::value::Value;

/// Nesting the parser accepts. cel-go's default is 250; every level costs this parser
/// about 120 KiB of stack in an unoptimized build, and no real expression nests this
/// deep.
const MAX_RECURSION_DEPTH: u16 = 100;

type Extension = fn(&mut cel::Env) -> Result<(), cel::DeclarationError>;

pub(crate) struct Parser {
    env: cel::Env,
}

pub(crate) struct Parsed {
    pub root: Node,
    /// Byte offset of a node in the source, for error positions.
    source: SourceInfo,
}

impl Parsed {
    /// Line and column (1-based) of a node.
    pub fn position(&self, id: u64) -> (usize, usize) {
        let Some((start, _)) = self.source.offset_for(id) else {
            return (1, 1);
        };
        let start = start as usize;
        let mut offset = 0;
        for (index, line) in self.source.source.split_inclusive('\n').enumerate() {
            if start < offset + line.len() {
                let column = self.source.source[offset..]
                    .char_indices()
                    .take_while(|(at, _)| *at < start - offset)
                    .count();
                return (index + 1, column + 1);
            }
            offset += line.len();
        }
        (1, 1)
    }
}

impl Parser {
    /// A parser with the standard macros, optional syntax, two-variable comprehensions
    /// and `sortBy`; `cel.bind` only when asked for.
    pub fn new(bindings: bool) -> Self {
        let mut env = cel::Env::stdlib();
        let mut extensions: Vec<Extension> = vec![
            cel::extensions::two_var_comprehensions,
            cel::extensions::lists,
        ];
        if bindings {
            extensions.push(cel::extensions::bindings);
        }
        for extension in extensions {
            #[expect(
                clippy::expect_used,
                reason = "the extensions are distinct libraries of the pinned crate and \
                          register on a fresh environment"
            )]
            env.add_extension(extension)
                .expect("registering a built-in extension");
        }
        Self { env }
    }

    /// # Errors
    /// The syntax errors, one per line, in cel-go's format.
    pub fn parse(&self, source: &str, max_depth: usize) -> Result<Parsed, String> {
        let (root, mut info) = self
            .env
            .parser()
            .max_recursion_depth(MAX_RECURSION_DEPTH)
            .parse_with_source_info(source)
            .map_err(|errors| errors.to_string())?;
        let root = convert(root, max_depth, &mut info).ok_or_else(|| {
            format!("ERROR: <input>:1:1: expression recursion limit exceeded: {max_depth}")
        })?;
        Ok(Parsed { root, source: info })
    }
}

fn is_negative(literal: &LiteralValue) -> bool {
    match literal {
        LiteralValue::Int(value) => value.inner().is_negative(),
        LiteralValue::Double(value) => value.inner().is_sign_negative(),
        _ => false,
    }
}

/// The parser has a number begin with its digits, cel-go with the sign before them.
fn start_at_sign(id: u64, source: &mut SourceInfo) {
    let Some((digits, end)) = source.offset_for(id) else {
        return;
    };
    let before = source.source.get(..digits as usize);
    if let Some(sign) = before.and_then(|text| text.rfind('-')) {
        source.add_offset(id, sign as u32, end);
    }
}

/// `None` when the tree nests deeper than `depth`.
fn convert(node: IdedExpr, depth: usize, source: &mut SourceInfo) -> Option<Node> {
    let depth = depth.checked_sub(1)?;
    let mut convert = |node: IdedExpr| convert(node, depth, source);
    let expr = match node.expr {
        CelExpr::Unspecified => Expr::Literal(Value::Null),
        CelExpr::Literal(literal) => {
            if is_negative(&literal) {
                start_at_sign(node.id, source);
            }
            Expr::Literal(match literal {
                LiteralValue::Boolean(b) => Value::Bool(b.into_inner()),
                LiteralValue::Bytes(b) => Value::Bytes(b.into_inner().into()),
                LiteralValue::Double(d) => Value::Double(d.into_inner()),
                LiteralValue::Int(i) => Value::Int(i.into_inner()),
                LiteralValue::Null => Value::Null,
                LiteralValue::String(s) => Value::String(Arc::from(s.into_inner())),
                LiteralValue::UInt(u) => Value::Uint(u.into_inner()),
            })
        }
        CelExpr::Ident(name) => Expr::Ident(name),
        CelExpr::Select(select) => Expr::Select {
            operand: Box::new(convert(*select.operand)?),
            field: select.field,
            test: select.test,
        },
        CelExpr::Call(call) => Expr::Call {
            function: call.func_name,
            target: match call.target {
                Some(target) => Some(Box::new(convert(*target)?)),
                None => None,
            },
            args: call
                .args
                .into_iter()
                .map(&mut convert)
                .collect::<Option<_>>()?,
        },
        CelExpr::List(list) => Expr::List {
            elements: list
                .elements
                .into_iter()
                .map(&mut convert)
                .collect::<Option<_>>()?,
            optional: list.optional_indices,
        },
        CelExpr::Map(map) => Expr::Map(
            map.entries
                .into_iter()
                .filter_map(|entry| match entry.expr {
                    EntryExpr::MapEntry(map) => Some((entry.id, map)),
                    EntryExpr::StructField(_) => None,
                })
                .map(|(id, entry)| {
                    Some(Entry {
                        id,
                        key: convert(entry.key)?,
                        value: convert(entry.value)?,
                        optional: entry.optional,
                    })
                })
                .collect::<Option<_>>()?,
        ),
        CelExpr::Struct(structure) => Expr::Struct {
            type_name: structure.type_name,
            fields: structure
                .entries
                .into_iter()
                .filter_map(|entry| match entry.expr {
                    EntryExpr::StructField(field) => Some((entry.id, field)),
                    EntryExpr::MapEntry(_) => None,
                })
                .map(|(id, field)| {
                    Some(Entry {
                        id,
                        key: field.field,
                        value: convert(field.value)?,
                        optional: field.optional,
                    })
                })
                .collect::<Option<_>>()?,
        },
        CelExpr::Comprehension(c) => Expr::Comprehension(Box::new(Comprehension {
            range: convert(c.iter_range)?,
            iter_var: c.iter_var,
            iter_var2: c.iter_var2,
            accu_var: c.accu_var,
            accu_init: convert(c.accu_init)?,
            condition: convert(c.loop_cond)?,
            step: convert(c.loop_step)?,
            result: convert(c.result)?,
        })),
    };
    Some(Node { id: node.id, expr })
}
