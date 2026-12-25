//! The type of an expression before it runs, by the rules and in the words of cel-go's
//! checker. What it refuses can only fail when it runs.

use std::collections::HashMap;

use crate::ast::{Comprehension, Entry, Expr, Node};
use crate::check::{Declared, qualified, undeclared};
use crate::declarations::JSON_PATCH;
use crate::functions::Libraries;
use crate::overloads::{self, Overload};
use crate::types::{Field, Head, Param, Ty};
use crate::unify::{Mapping, most_general};
use crate::value::Value;

/// The types of all nodes, by their ids.
pub(crate) type Types<'s> = HashMap<u64, Ty<'s>>;

pub(crate) struct TypeChecker<'e, 's> {
    variables: Vec<(&'e str, Ty<'s>)>,
    libraries: Libraries,
    mutation: bool,
    /// The variables of the comprehensions around a node.
    scope: Vec<(&'e str, Ty<'s>)>,
    mapping: Mapping<'s>,
    fresh: u32,
    types: Types<'s>,
    problems: Vec<(u64, String)>,
}

/// The type a name stands for, where it is one.
fn named_type<'s>(name: &str) -> Option<Ty<'s>> {
    Some(match name {
        "bool" => Ty::Bool,
        "bytes" => Ty::Bytes,
        "double" => Ty::Double,
        "int" => Ty::Int,
        "list" => Ty::list(Ty::Dyn),
        "map" => Ty::map(Ty::Dyn, Ty::Dyn),
        "null_type" => Ty::Null,
        "optional_type" => Ty::optional(Ty::Dyn),
        "string" => Ty::String,
        "type" => Ty::with(Head::Type, Vec::new()),
        "uint" => Ty::Uint,
        "google.protobuf.Duration" => Ty::Duration,
        "google.protobuf.Timestamp" => Ty::Timestamp,
        "net.CIDR" => overloads::CIDR.ty(),
        "net.IP" => overloads::IP.ty(),
        "kubernetes.NamedFormat" => overloads::FORMAT.ty(),
        "kubernetes.Quantity" => overloads::QUANTITY.ty(),
        "kubernetes.Semver" => overloads::SEMVER.ty(),
        "kubernetes.URL" => overloads::URL.ty(),
        _ => return None,
    })
}

fn mismatch(expected: &Ty<'_>, found: &Ty<'_>) -> String {
    format!("expected type '{expected}' but found '{found}'")
}

impl<'e, 's> TypeChecker<'e, 's> {
    pub fn new(
        variables: &'e [(String, Declared<'s>)],
        libraries: Libraries,
        mutation: bool,
    ) -> Self {
        let typed = |(name, declared): &'e (String, Declared<'s>)| (name.as_str(), declared.ty());
        Self {
            variables: variables.iter().map(typed).collect(),
            libraries,
            mutation,
            scope: Vec::new(),
            mapping: Mapping::default(),
            fresh: 0,
            types: Types::new(),
            problems: Vec::new(),
        }
    }

    /// The type of the expression and of each of its nodes.
    ///
    /// # Errors
    /// What does not fit, by node.
    pub fn check(mut self, root: &'e Node) -> Result<(Ty<'s>, Types<'s>), Vec<(u64, String)>> {
        let ty = self.node(root);
        if !self.problems.is_empty() {
            return Err(self.problems);
        }
        for ty in self.types.values_mut() {
            *ty = self.mapping.resolve(ty);
        }
        Ok((self.mapping.resolve(&ty), self.types))
    }

    fn problem(&mut self, id: u64, message: String) {
        self.problems.push((id, message));
    }

    fn fresh(&mut self) -> Ty<'s> {
        let number = self.fresh;
        self.fresh += 1;
        Ty::Param(Param::Fresh(number))
    }

    /// What a name, dotted or not, stands for. A leading dot passes over the variables
    /// of comprehensions; without one, the fields of these come before dotted names.
    fn resolve(&self, name: &str) -> Option<Ty<'s>> {
        let global = name.strip_prefix('.');
        if global.is_none() {
            let first = name.split_once('.').map_or(name, |(first, _)| first);
            let local = self.scope.iter().rev().find(|(bound, _)| *bound == first);
            if let Some((_, ty)) = local {
                return (first == name).then(|| ty.clone());
            }
        }
        let name = global.unwrap_or(name);
        let variable = self.variables.iter().find(|(known, _)| *known == name);
        match variable {
            Some((_, ty)) => Some(ty.clone()),
            None => named_type(name).map(Ty::type_of),
        }
    }

    fn node(&mut self, node: &'e Node) -> Ty<'s> {
        let ty = self.type_of(node);
        self.types.insert(node.id, ty.clone());
        ty
    }

    fn type_of(&mut self, node: &'e Node) -> Ty<'s> {
        let id = node.id;
        match &node.expr {
            Expr::Literal(value) => match value {
                Value::Null => Ty::Null,
                Value::Bool(_) => Ty::Bool,
                Value::Int(_) => Ty::Int,
                Value::Uint(_) => Ty::Uint,
                Value::Double(_) => Ty::Double,
                Value::String(_) => Ty::String,
                Value::Bytes(_) => Ty::Bytes,
                _ => Ty::Dyn,
            },
            Expr::Ident(name) => match self.resolve(name) {
                Some(ty) => ty,
                None => {
                    self.problem(id, undeclared(name));
                    Ty::Error
                }
            },
            Expr::Select {
                operand,
                field,
                test,
            } => {
                if !test
                    && let Some((name, _)) = qualified(node)
                    && let Some(ty) = self.resolve(&name)
                {
                    return ty;
                }
                let ty = self.select(id, operand, field, false);
                if *test { Ty::Bool } else { ty }
            }
            Expr::Call {
                function,
                target,
                args,
            } => self.call(id, function, target.as_deref(), args),
            Expr::List { elements, optional } => {
                let mut items = None;
                for (index, element) in elements.iter().enumerate() {
                    let mut ty = self.node(element);
                    if optional.contains(&index) {
                        ty = self.present(element.id, ty);
                    }
                    items = Some(self.join(items, ty));
                }
                Ty::list(items.unwrap_or_else(|| self.fresh()))
            }
            Expr::Map(entries) => {
                let mut types = None;
                for entry in entries {
                    let key = self.node(&entry.key);
                    let mut value = self.node(&entry.value);
                    if entry.optional {
                        value = self.present(entry.value.id, value);
                    }
                    let (keys, values) = types.map_or((None, None), |(k, v)| (Some(k), Some(v)));
                    types = Some((self.join(keys, key), self.join(values, value)));
                }
                let (keys, values) = types.unwrap_or_else(|| (self.fresh(), self.fresh()));
                Ty::map(keys, values)
            }
            Expr::Struct { type_name, fields } => self.construct(id, type_name, fields),
            Expr::Comprehension(comprehension) => self.comprehension(comprehension),
        }
    }

    /// The type of an entry written with `?`, when it is there.
    fn present(&mut self, id: u64, ty: Ty<'s>) -> Ty<'s> {
        if let Some(inner) = ty.unwrapped() {
            return inner.clone();
        }
        if ty != Ty::Dyn {
            self.problem(id, mismatch(&Ty::optional(ty.clone()), &ty));
        }
        ty
    }

    /// The type of a list's items with one more.
    fn join(&mut self, items: Option<Ty<'s>>, next: Ty<'s>) -> Ty<'s> {
        match items {
            None => next,
            Some(items) if self.mapping.assignable(&items, &next) => most_general(&items, &next),
            Some(_) => Ty::Dyn,
        }
    }

    fn select(&mut self, id: u64, operand: &'e Node, field: &str, optional: bool) -> Ty<'s> {
        let operand = self.node(operand);
        let operand = self.mapping.substitute(&operand);
        let inner = operand.unwrapped();
        let optional = optional || inner.is_some();
        let ty = match inner.unwrap_or(&operand) {
            map @ Ty::Compound(Head::Map, _) => map.parts()[1].clone(),
            Ty::Object(object) => match object.field(field) {
                Field::Of(ty) => ty,
                Field::Undefined => {
                    self.problem(id, format!("undefined field '{field}'"));
                    Ty::Error
                }
                Field::Unresolved => {
                    let message = format!("unexpected failed resolution of '{}'", object.name);
                    self.problem(id, message);
                    Ty::Error
                }
            },
            param @ Ty::Param(_) => {
                self.mapping.assignable(&Ty::Dyn, param);
                Ty::Dyn
            }
            Ty::Dyn | Ty::Error => Ty::Dyn,
            other => {
                self.problem(
                    id,
                    format!("type '{other}' does not support field selection"),
                );
                Ty::Dyn
            }
        };
        let ty = if optional { Ty::optional(ty) } else { ty };
        self.mapping.substitute(&ty)
    }

    fn call(
        &mut self,
        id: u64,
        function: &str,
        target: Option<&'e Node>,
        args: &'e [Node],
    ) -> Ty<'s> {
        if function == "_?._"
            && let [operand, name] = args
            && let Expr::Literal(Value::String(field)) = &name.expr
        {
            return self.select(id, operand, field, true);
        }
        let mut types: Vec<(u64, Ty<'s>)> = Vec::with_capacity(args.len() + 1);
        for arg in args {
            types.push((arg.id, self.node(arg)));
        }
        if let Some(receiver) = target
            && let Some((namespace, _)) = qualified(receiver)
        {
            let name = format!("{namespace}.{function}");
            let name = name.strip_prefix('.').unwrap_or(&name);
            if let Some(found) = overloads::find(name, self.libraries) {
                return self.overload(id, name, &found.global, false, &types);
            }
        }
        if let Some(receiver) = target {
            types.insert(0, (receiver.id, self.node(receiver)));
        }
        match overloads::find(function, self.libraries) {
            Some(found) => {
                let member = target.is_some();
                let candidates = if member { &found.member } else { &found.global };
                self.overload(id, function, candidates, member, &types)
            }
            None => {
                self.problem(id, undeclared(function));
                Ty::Error
            }
        }
    }

    fn overload(
        &mut self,
        id: u64,
        function: &str,
        candidates: &[Overload],
        member: bool,
        args: &[(u64, Ty<'s>)],
    ) -> Ty<'s> {
        if matches!(function, "_&&_" | "_||_") {
            let mut result = Ty::Bool;
            for (id, ty) in args {
                if !self.mapping.assignable(ty, &Ty::Bool) {
                    self.problem(*id, mismatch(&Ty::Bool, ty));
                    result = Ty::Error;
                }
            }
            return result;
        }
        let types: Vec<Ty<'s>> = args.iter().map(|(_, ty)| ty.clone()).collect();
        let mut result: Option<Ty<'s>> = None;
        for candidate in candidates {
            let (params, returned) = self.instantiate(candidate);
            if !self.mapping.all_assignable(&types, &params) {
                continue;
            }
            let returned = self.mapping.substitute(&returned);
            result = Some(match result {
                Some(first) if first != returned => Ty::Dyn,
                _ => returned,
            });
        }
        result.unwrap_or_else(|| {
            let types: Vec<String> = types
                .iter()
                .map(|ty| self.mapping.resolve(ty).to_string())
                .collect();
            let applied = match types.split_first() {
                Some((receiver, args)) if member => format!("{receiver}.({})", args.join(", ")),
                _ => format!("({})", types.join(", ")),
            };
            let message =
                format!("found no matching overload for '{function}' applied to '{applied}'");
            self.problem(id, message);
            Ty::Error
        })
    }

    /// The declaration with type parameters of its own.
    fn instantiate(&mut self, overload: &Overload) -> (Vec<Ty<'s>>, Ty<'s>) {
        let args: Vec<Ty<'s>> = overload.args.iter().map(super::types::Sig::ty).collect();
        let result = overload.result.ty();
        let mut declared = Vec::new();
        for ty in args.iter().chain([&result]) {
            ty.params(&mut declared);
        }
        if declared.is_empty() {
            return (args, result);
        }
        let mut own = Mapping::default();
        for param in declared {
            own.bind(param, self.fresh());
        }
        let args = args.iter().map(|ty| own.substitute(ty)).collect();
        (args, own.substitute(&result))
    }

    fn construct(&mut self, id: u64, name: &str, fields: &'e [Entry<String>]) -> Ty<'s> {
        let ty = match name.strip_prefix('.').unwrap_or(name) {
            "JSONPatch" if self.mutation => JSON_PATCH.ty(),
            object if self.mutation && (object == "Object" || object.starts_with("Object.")) => {
                Ty::open_object(object)
            }
            other => {
                let message = if named_type(other).is_some() {
                    format!("'{other}' is not a message type")
                } else {
                    undeclared(name)
                };
                self.problem(id, message);
                return Ty::Error;
            }
        };
        for entry in fields {
            let mut value = self.node(&entry.value);
            let field = match &ty {
                Ty::Object(object) => object.field(&entry.key),
                _ => Field::Undefined,
            };
            let expected = match field {
                Field::Of(ty) => ty,
                Field::Undefined | Field::Unresolved => {
                    self.problem(entry.id, format!("undefined field '{}'", entry.key));
                    Ty::Error
                }
            };
            if entry.optional {
                value = self.present(entry.value.id, value);
            }
            if !self.mapping.assignable(&expected, &value) {
                let message = format!(
                    "expected type of field '{}' is '{expected}' but provided type is '{value}'",
                    entry.key
                );
                self.problem(entry.id, message);
            }
        }
        ty
    }

    fn comprehension(&mut self, comprehension: &'e Comprehension) -> Ty<'s> {
        let range = self.node(&comprehension.range);
        let accumulated = self.node(&comprehension.accu_init);
        let range = self.mapping.substitute(&range);
        let pair = comprehension.iter_var2.is_some();
        let (first, second) = match &range {
            Ty::Compound(Head::List, _) if pair => (Ty::Int, range.parts()[0].clone()),
            Ty::Compound(Head::List, _) => (range.parts()[0].clone(), Ty::Dyn),
            Ty::Compound(Head::Map, _) => (range.parts()[0].clone(), range.parts()[1].clone()),
            Ty::Dyn | Ty::Error | Ty::Param(_) => {
                self.mapping.assignable(&Ty::Dyn, &range);
                (Ty::Dyn, Ty::Dyn)
            }
            other => {
                let message = format!(
                    "expression of type '{other}' cannot be range of a comprehension \
                     (must be list, map, or dynamic)"
                );
                self.problem(comprehension.range.id, message);
                (Ty::Error, Ty::Error)
            }
        };
        let outer = self.scope.len();
        self.scope
            .push((&comprehension.accu_var, accumulated.clone()));
        self.scope.push((&comprehension.iter_var, first));
        if let Some(name) = &comprehension.iter_var2 {
            self.scope.push((name, second));
        }
        self.expect(&comprehension.condition, &Ty::Bool);
        self.expect(&comprehension.step, &accumulated);
        self.scope.truncate(outer + 1);
        let result = self.node(&comprehension.result);
        self.scope.truncate(outer);
        self.mapping.substitute(&result)
    }

    fn expect(&mut self, node: &'e Node, expected: &Ty<'s>) {
        let found = self.node(node);
        if !self.mapping.assignable(expected, &found) {
            self.problem(node.id, mismatch(expected, &found));
        }
    }
}

#[cfg(test)]
mod tests;
