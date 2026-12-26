//! What is refused before evaluation: names nothing declares, functions that do not
//! exist or do not take that many arguments, and fields a schema does not have. Types
//! of values are checked when the expression runs.

use v8s_api::schema::{Kind, Schema};

use crate::ast::{Expr, Node};
use crate::device;
use crate::functions::{self, Known, Libraries};
use crate::interp::type_ident;
use crate::reserved;
use crate::types::{ResultType, Ty};

#[derive(Debug, Clone)]
pub(crate) enum Declared<'s> {
    Dyn,
    Schema(Schema<'s>),
    /// A device, whose schema only tells the sizes: it cannot say what a capacity is.
    Device(Schema<'s>),
    /// Of a type that only matters to the type checker.
    Typed(Ty<'s>),
    /// Lazily evaluated fields, as `variables.<name>`.
    Lazy(Vec<(String, ResultType)>),
}

/// The name of a schema's type where the schema has none.
const ANONYMOUS: &str = "selfType";

/// The type of values of the schema.
pub(crate) fn schema_type(schema: Schema<'_>) -> Ty<'_> {
    let name = Some(schema.name()).filter(|name| !name.is_empty());
    Ty::of_schema(schema, name.unwrap_or(ANONYMOUS).to_owned())
}

impl<'s> Declared<'s> {
    pub fn schema(&self) -> Option<Schema<'s>> {
        match self {
            Self::Schema(schema) | Self::Device(schema) => Some(*schema),
            _ => None,
        }
    }

    pub fn ty(&self) -> Ty<'s> {
        match self {
            Self::Dyn => Ty::Dyn,
            Self::Schema(schema) => schema_type(*schema),
            Self::Device(_) => device::ty(),
            Self::Typed(ty) => ty.clone(),
            Self::Lazy(fields) => Ty::variables(
                fields
                    .iter()
                    .map(|(name, result)| (name.clone(), result.of_variable())),
            ),
        }
    }
}

pub(crate) struct Checker<'e, 's> {
    pub variables: &'e [(String, Declared<'s>)],
    pub libraries: Libraries,
    pub mutation: bool,
    scope: Vec<String>,
    /// Node id and message.
    pub problems: Vec<(u64, String)>,
}

const JSON_PATCH_FIELDS: [&str; 4] = ["op", "from", "path", "value"];

/// Handled by the evaluator, not by a function.
pub(crate) const BUILT_IN: [&str; 6] = [
    "_&&_",
    "_||_",
    "_?_:_",
    "@not_strictly_false",
    "_?._",
    "_[?_]",
];

pub(crate) fn undeclared(name: &str) -> String {
    format!("undeclared reference to '{name}'")
}

/// `a.b.c` as a dotted name and its first segment, when the node is nothing but
/// identifiers.
pub(crate) fn qualified(node: &Node) -> Option<(String, &str)> {
    match &node.expr {
        Expr::Ident(name) => Some((name.clone(), name)),
        Expr::Select {
            operand,
            field,
            test: false,
        } => {
            let (prefix, root) = qualified(operand)?;
            Some((format!("{prefix}.{field}"), root))
        }
        _ => None,
    }
}

impl<'e, 's> Checker<'e, 's> {
    pub fn new(
        variables: &'e [(String, Declared<'s>)],
        libraries: Libraries,
        mutation: bool,
    ) -> Self {
        Self {
            variables,
            libraries,
            mutation,
            scope: Vec::new(),
            problems: Vec::new(),
        }
    }

    fn declared(&self, name: &str) -> Option<&'e Declared<'s>> {
        self.variables
            .iter()
            .rev()
            .find(|(declared, _)| declared == name)
            .map(|(_, declared)| declared)
    }

    fn is_variable(&self, name: &str) -> bool {
        self.scope.iter().any(|bound| bound == name) || self.declared(name).is_some()
    }

    fn problem(&mut self, id: u64, message: String) {
        self.problems.push((id, message));
    }

    /// Checks a node and returns the schema of its value where one is known.
    pub fn node(&mut self, node: &mut Node) -> Option<Schema<'s>> {
        let id = node.id;
        if matches!(node.expr, Expr::Select { .. })
            && let Some((name, root)) = qualified(node)
            && !self.is_variable(root)
            && let Some(named) = type_ident(&name)
        {
            node.expr = Expr::Literal(named);
            return None;
        }
        match &mut node.expr {
            Expr::Literal(_) => None,
            Expr::Ident(name) => {
                // A leading dot passes over the variables of comprehensions.
                if self.scope.iter().any(|bound| bound == name) {
                    return None;
                }
                let name = name.strip_prefix('.').unwrap_or(name);
                match self.declared(name) {
                    Some(Declared::Schema(schema) | Declared::Device(schema)) => Some(*schema),
                    Some(Declared::Dyn | Declared::Typed(_)) => None,
                    Some(Declared::Lazy(_)) => {
                        self.problem(id, format!("'{name}' can only be used through its fields"));
                        None
                    }
                    None => {
                        if type_ident(name).is_none() {
                            self.problem(id, undeclared(name));
                        }
                        None
                    }
                }
            }
            Expr::Select { operand, field, .. } => {
                if let Expr::Ident(name) = &operand.expr
                    && !self.scope.iter().any(|bound| bound == name)
                    && let Some(Declared::Lazy(fields)) = self.declared(name)
                {
                    if !fields.iter().any(|(known, _)| known == field) {
                        self.problem(id, format!("undefined field '{field}'"));
                    }
                    return None;
                }
                let schema = self.node(operand)?;
                match schema.kind() {
                    Kind::Struct => {
                        let mut child = schema.child(field);
                        if child.is_none()
                            && let Some(name) = reserved::declared(field)
                            && let Some(property) = schema.child(&name)
                        {
                            *field = name;
                            child = Some(property);
                        }
                        if child.is_none() && !schema.preserve_unknown_fields() {
                            self.problem(id, format!("undefined field '{field}'"));
                        }
                        child
                    }
                    Kind::Map => schema.additional(),
                    _ => None,
                }
            }
            Expr::Call {
                function,
                target,
                args,
            } => {
                if let Some(receiver) = target
                    && let Some((namespace, root)) = qualified(receiver)
                    && !self.is_variable(root)
                {
                    let global = format!("{namespace}.{function}");
                    if functions::known(&global, false, args.len(), self.libraries) != Known::No {
                        *function = global;
                        *target = None;
                    }
                }
                let receiver = target.as_mut().map(|target| self.node(target));
                let mut first = None;
                for (index, arg) in args.iter_mut().enumerate() {
                    let schema = self.node(arg);
                    if index == 0 {
                        first = schema;
                    }
                }
                if BUILT_IN.contains(&function.as_str()) {
                    return None;
                }
                let count = args.len() + usize::from(target.is_some());
                match functions::known(function, target.is_some(), count, self.libraries) {
                    Known::Yes => {}
                    Known::No => self.problem(id, undeclared(function)),
                    Known::WrongArity => self.problem(
                        id,
                        format!(
                            "found no matching overload for '{function}' applied to {count} arguments"
                        ),
                    ),
                }
                let _ = receiver;
                match (function.as_str(), first) {
                    ("_[_]", Some(schema)) => match schema.kind() {
                        Kind::List => schema.items(),
                        Kind::Map => schema.additional(),
                        _ => None,
                    },
                    _ => None,
                }
            }
            Expr::List { elements, .. } => {
                for element in elements {
                    self.node(element);
                }
                None
            }
            Expr::Map(entries) => {
                for entry in entries {
                    self.node(&mut entry.key);
                    self.node(&mut entry.value);
                }
                None
            }
            Expr::Struct { type_name, fields } => {
                let object = type_name == "Object" || type_name.starts_with("Object.");
                let patch = type_name == "JSONPatch";
                if !self.mutation || !(object || patch) {
                    let message = undeclared(type_name);
                    self.problem(id, message);
                }
                for field in fields {
                    if patch && !JSON_PATCH_FIELDS.contains(&field.key.as_str()) {
                        let message = format!("undefined field '{}'", field.key);
                        self.problem(field.value.id, message);
                    }
                    self.node(&mut field.value);
                }
                None
            }
            Expr::Comprehension(comprehension) => {
                self.node(&mut comprehension.range);
                self.node(&mut comprehension.accu_init);
                let base = self.scope.len();
                self.scope.push(comprehension.accu_var.clone());
                self.node(&mut comprehension.result);
                self.scope.push(comprehension.iter_var.clone());
                self.scope.extend(comprehension.iter_var2.clone());
                self.node(&mut comprehension.condition);
                self.node(&mut comprehension.step);
                self.scope.truncate(base);
                None
            }
        }
    }
}
