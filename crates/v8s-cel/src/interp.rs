//! The evaluator: a walk over the expanded tree with cel-go's semantics for errors,
//! short-circuiting, comprehensions and optionals.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::ast::{Comprehension, Entry, Expr, Node};
use crate::cost::{self, Tracker};
use crate::error::{EvalError, Result};
use crate::functions::{self, Authorizer, Cx, Libraries};
use crate::reserved;
use crate::value::{Key, MapValue, ObjectValue, Value};
use crate::{NESTING_LIMIT, Program};

/// The values an expression sees.
#[derive(Default)]
pub struct Activation<'a> {
    bindings: Vec<(&'a str, Binding<'a>)>,
    authorizer: Option<&'a dyn Authorizer>,
}

enum Binding<'a> {
    Value(Value),
    Lazy(&'a LazyVariables<'a>),
}

/// Named expressions evaluated when first used and at most once: `variables.x`. An error
/// of an expression surfaces wherever the variable is used.
pub struct LazyVariables<'a> {
    entries: Vec<(&'a str, &'a Program, Mutex<Slot>)>,
    /// How deep the values of the expressions evaluated so far can nest, one within the
    /// other.
    nesting: AtomicUsize,
}

enum Slot {
    Empty,
    Evaluating,
    Done(Result),
}

impl<'a> LazyVariables<'a> {
    #[must_use]
    pub fn new(programs: impl IntoIterator<Item = (&'a str, &'a Program)>) -> Self {
        Self {
            entries: programs
                .into_iter()
                .map(|(name, program)| (name, program, Mutex::new(Slot::Empty)))
                .collect(),
            nesting: AtomicUsize::new(0),
        }
    }
}

impl<'a> Activation<'a> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds a variable. A later binding of the same name wins.
    #[must_use]
    pub fn bind(mut self, name: &'a str, value: Value) -> Self {
        self.bindings.push((name, Binding::Value(value)));
        self
    }

    #[must_use]
    pub fn bind_lazy(mut self, name: &'a str, variables: &'a LazyVariables<'a>) -> Self {
        self.bindings.push((name, Binding::Lazy(variables)));
        self
    }

    /// Sets what answers the `authorizer` variable's checks and binds that variable.
    #[must_use]
    pub fn authorizer(mut self, authorizer: &'a dyn Authorizer) -> Self {
        self.authorizer = Some(authorizer);
        self.bind("authorizer", functions::authz::root())
    }

    fn get(&self, name: &str) -> Option<&Binding<'a>> {
        self.bindings
            .iter()
            .rev()
            .find(|(bound, _)| *bound == name)
            .map(|(_, binding)| binding)
    }
}

pub(crate) struct Interp<'p, 't> {
    activation: &'p Activation<'p>,
    tracker: Tracker<'t>,
    libraries: Libraries,
    /// Whether values may have fields under the names a schema has for them.
    typed: bool,
    scope: Vec<(&'p str, Value)>,
    /// Where the stack stood when evaluation began.
    stack_base: Option<usize>,
}

/// Bytes of stack one evaluation may use.
const STACK_LIMIT: usize = 256 * 1024;

fn is_attribute(node: &Node) -> bool {
    matches!(node.expr, Expr::Ident(_) | Expr::Select { test: false, .. })
}

/// The value of a type's name used as an identifier.
pub(crate) fn type_ident(name: &str) -> Option<Value> {
    let name = match name {
        "bool" | "bytes" | "double" | "int" | "list" | "map" | "null_type" | "string" | "type"
        | "uint" | "optional_type" => name,
        "google.protobuf.Timestamp"
        | "google.protobuf.Duration"
        | "net.IP"
        | "net.CIDR"
        | "kubernetes.Quantity"
        | "kubernetes.URL"
        | "kubernetes.Semver"
        | "kubernetes.NamedFormat" => name,
        _ => return None,
    };
    Some(Value::Type(Arc::from(name)))
}

impl<'p, 't> Interp<'p, 't> {
    pub fn new(
        activation: &'p Activation<'p>,
        tracker: Tracker<'t>,
        libraries: Libraries,
        typed: bool,
    ) -> Self {
        Self {
            activation,
            tracker,
            libraries,
            typed,
            scope: Vec::new(),
            stack_base: None,
        }
    }

    pub fn finish(self) {
        self.tracker.finish();
    }

    pub fn eval(&mut self, node: &'p Node) -> Result {
        self.eval_charged(node, true)
    }

    fn eval_charged(&mut self, node: &'p Node, charge: bool) -> Result {
        let marker = 0u8;
        let here = std::ptr::from_ref(&marker).addr();
        if self.stack_base.get_or_insert(here).abs_diff(here) > STACK_LIMIT {
            return Err(EvalError::NestingLimitExceeded);
        }
        self.tracker.step(1)?;
        match &node.expr {
            Expr::Literal(value) => Ok(value.clone()),
            Expr::Ident(name) => {
                if charge {
                    self.tracker.charge(1)?;
                }
                self.ident(name)
            }
            Expr::Select {
                operand,
                field,
                test,
            } => {
                if charge && !test {
                    self.tracker.charge(1)?;
                }
                if let Expr::Ident(name) = &operand.expr
                    && !self.scope.iter().any(|(bound, _)| bound == name)
                    && let Some(Binding::Lazy(variables)) = self.activation.get(name)
                {
                    return self.lazy(variables, field, *test);
                }
                let value = self.eval_charged(operand, !is_attribute(operand))?;
                select(&value, field, *test, self.typed)
            }
            Expr::Call {
                function,
                target,
                args,
            } => self.call(function, target.as_deref(), args),
            Expr::List { elements, optional } => {
                self.tracker.charge(cost::list_create())?;
                let mut items = Vec::with_capacity(elements.len());
                for (index, element) in elements.iter().enumerate() {
                    let value = self.eval(element)?;
                    if optional.contains(&index) {
                        match value {
                            Value::Optional(Some(inner)) => items.push((*inner).clone()),
                            Value::Optional(None) => {}
                            other => return Err(not_optional(&other)),
                        }
                    } else {
                        items.push(value);
                    }
                }
                let list = Value::list(items);
                self.tracker.hold(&list)?;
                Ok(list)
            }
            Expr::Map(entries) => {
                self.tracker.charge(cost::map_create())?;
                let mut map = MapValue::default();
                for Entry {
                    key,
                    value,
                    optional,
                    ..
                } in entries
                {
                    let key = self.eval(key)?;
                    let Some(key) = Key::from_value(&key) else {
                        return Err(EvalError::new(format!(
                            "unsupported key type: {}",
                            key.type_name()
                        )));
                    };
                    let Some(value) = self.entry_value(value, *optional)? else {
                        continue;
                    };
                    if map.insert(key.clone(), value).is_some() {
                        return Err(EvalError::new(format!("Failed with repeated key: {key}")));
                    }
                }
                let map = Value::map(map);
                self.tracker.hold(&map)?;
                Ok(map)
            }
            Expr::Struct { type_name, fields } => {
                self.tracker.charge(cost::struct_create())?;
                let mut object = ObjectValue {
                    type_name: Arc::from(type_name.as_str()),
                    fields: std::collections::BTreeMap::new(),
                };
                for Entry {
                    key,
                    value,
                    optional,
                    ..
                } in fields
                {
                    if let Some(value) = self.entry_value(value, *optional)? {
                        object.fields.insert(Arc::from(key.as_str()), value);
                    }
                }
                self.tracker.hold_bytes(32 * object.fields.len() as u64)?;
                Ok(Value::Object(Arc::new(object)))
            }
            Expr::Comprehension(comprehension) => self.comprehension(comprehension),
        }
    }

    /// The value of a map entry or struct field; `None` for an absent optional one.
    fn entry_value(&mut self, node: &'p Node, optional: bool) -> Result<Option<Value>> {
        let value = self.eval(node)?;
        if !optional {
            return Ok(Some(value));
        }
        match value {
            Value::Optional(Some(inner)) => Ok(Some((*inner).clone())),
            Value::Optional(None) => Ok(None),
            other => Err(not_optional(&other)),
        }
    }

    fn ident(&self, name: &str) -> Result {
        // A leading dot passes over the variables of comprehensions.
        if let Some((_, value)) = self.scope.iter().rev().find(|(bound, _)| *bound == name) {
            return Ok(value.clone());
        }
        let name = name.strip_prefix('.').unwrap_or(name);
        match self.activation.get(name) {
            Some(Binding::Value(value)) => Ok(value.clone()),
            Some(Binding::Lazy(_)) => Err(EvalError::new(format!(
                "'{name}' can only be used through its fields"
            ))),
            None => type_ident(name)
                .ok_or_else(|| EvalError::new(format!("undeclared reference to '{name}'"))),
        }
    }

    fn lazy(&mut self, variables: &'p LazyVariables<'p>, field: &str, test: bool) -> Result {
        let Some((_, program, slot)) = variables.entries.iter().find(|(name, _, _)| *name == field)
        else {
            return if test {
                Ok(Value::Bool(false))
            } else {
                Err(EvalError::new(format!("no such key: {field}")))
            };
        };
        if test {
            return Ok(Value::Bool(true));
        }
        let lock = || {
            slot.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        {
            let mut state = lock();
            match &*state {
                Slot::Done(result) => return result.clone(),
                Slot::Evaluating => {
                    return Err(EvalError::new(format!(
                        "variable '{field}' depends on itself"
                    )));
                }
                Slot::Empty => {
                    let within = variables
                        .nesting
                        .fetch_add(program.nesting, Ordering::Relaxed);
                    if within + program.nesting > NESTING_LIMIT {
                        return Err(EvalError::NestingLimitExceeded);
                    }
                    *state = Slot::Evaluating;
                }
            }
        }
        let outer = std::mem::take(&mut self.scope);
        let result = self.eval(&program.root);
        self.scope = outer;
        // A fatal error is the request's, not the variable's: the next use meets its own.
        *lock() = match &result {
            Err(error) if error.is_fatal() => Slot::Empty,
            _ => Slot::Done(result.clone()),
        };
        result
    }

    fn call(&mut self, function: &'p str, target: Option<&'p Node>, args: &'p [Node]) -> Result {
        match (function, target, args) {
            ("_&&_", None, [left, right]) => self.logic(left, right, false),
            ("_||_", None, [left, right]) => self.logic(left, right, true),
            ("_?_:_", None, [condition, then, otherwise]) => match self.eval(condition)? {
                Value::Bool(true) => self.eval(then),
                Value::Bool(false) => self.eval(otherwise),
                _ => Err(EvalError::NoOverload),
            },
            ("@not_strictly_false", None, [value]) => {
                self.tracker.charge(1)?;
                match self.eval(value) {
                    Ok(Value::Bool(b)) => Ok(Value::Bool(b)),
                    Err(error) if error.is_fatal() => Err(error),
                    _ => Ok(Value::Bool(true)),
                }
            }
            ("_?._", None, [operand, field]) => {
                self.tracker.charge(1)?;
                let operand = self.eval(operand)?;
                let Expr::Literal(Value::String(field)) = &field.expr else {
                    return Err(EvalError::NoOverload);
                };
                let inner = match &operand {
                    Value::Optional(None) => return Ok(Value::Optional(None)),
                    Value::Optional(Some(inner)) => inner.as_ref(),
                    other => other,
                };
                match select(inner, field, true, self.typed)? {
                    Value::Bool(true) => select(inner, field, false, self.typed).map(Value::some),
                    _ => Ok(Value::Optional(None)),
                }
            }
            ("_[?_]", None, [operand, index]) => {
                self.tracker.charge(1)?;
                let operand = self.eval(operand)?;
                let index = self.eval(index)?;
                let inner = match &operand {
                    Value::Optional(None) => return Ok(Value::Optional(None)),
                    Value::Optional(Some(inner)) => inner.as_ref(),
                    other => other,
                };
                Ok(functions::std::index_opt(inner, &index)?
                    .map_or(Value::Optional(None), Value::some))
            }
            ("_[_]", None, [operand, index])
                if is_attribute(operand) && matches!(index.expr, Expr::Literal(_)) =>
            {
                // A constant index is part of the attribute it qualifies.
                let operand = self.eval(operand)?;
                let index = self.eval(index)?;
                functions::std::index(&operand, &index)
            }
            _ => {
                let mut values = Vec::with_capacity(args.len() + 1);
                if let Some(target) = target {
                    values.push(self.eval(target)?);
                }
                for arg in args {
                    values.push(self.eval(arg)?);
                }
                let cost = cost::call(function, &values, &mut self.tracker)?;
                self.tracker.charge(cost)?;
                self.tracker.read(values.iter().map(Value::bytes).sum())?;
                let mut cx = Cx {
                    tracker: &mut self.tracker,
                    authorizer: self.activation.authorizer,
                };
                functions::call(function, target.is_some(), &values, self.libraries, &mut cx)
            }
        }
    }

    /// `&&` and `||`: the absorbing value wins over an error on either side.
    fn logic(&mut self, left: &'p Node, right: &'p Node, absorbing: bool) -> Result {
        let fatal = |result: Result| match result {
            Err(error) if error.is_fatal() => Err(error),
            other => Ok(other),
        };
        let left = fatal(self.eval(left))?;
        if matches!(left, Ok(Value::Bool(b)) if b == absorbing) {
            return Ok(Value::Bool(absorbing));
        }
        let right = fatal(self.eval(right))?;
        if matches!(right, Ok(Value::Bool(b)) if b == absorbing) {
            return Ok(Value::Bool(absorbing));
        }
        match (left, right) {
            (Ok(Value::Bool(_)), Ok(Value::Bool(_))) => Ok(Value::Bool(!absorbing)),
            (Err(error), _) | (Ok(Value::Bool(_)), Err(error)) => Err(error),
            _ => Err(EvalError::NoOverload),
        }
    }

    fn comprehension(&mut self, c: &'p Comprehension) -> Result {
        let range = self.eval(&c.range)?;
        let initial = self.eval(&c.accu_init)?;
        let base = self.scope.len();
        self.scope.push((&c.accu_var, initial));
        self.scope.push((&c.iter_var, Value::Null));
        if let Some(second) = &c.iter_var2 {
            self.scope.push((second, Value::Null));
        }
        let result = self.fold(c, &range, base);
        let result = result.and_then(|()| self.eval(&c.result));
        self.scope.truncate(base);
        result
    }

    fn fold(&mut self, c: &'p Comprehension, range: &Value, base: usize) -> Result<()> {
        let two = c.iter_var2.is_some();
        match range {
            Value::List(items) => {
                for (index, item) in items.iter().enumerate() {
                    let first = if two {
                        Value::Int(i64::try_from(index).unwrap_or(i64::MAX))
                    } else {
                        item.clone()
                    };
                    if !self.iterate(c, base, first, two.then(|| item.clone()))? {
                        break;
                    }
                }
                Ok(())
            }
            Value::Map(entries) => {
                for (key, value) in entries.iter() {
                    if !self.iterate(c, base, key.to_value(), two.then(|| value.clone()))? {
                        break;
                    }
                }
                Ok(())
            }
            other => Err(EvalError::new(format!(
                "got '{}', expected iterable type",
                other.type_name()
            ))),
        }
    }

    /// One iteration. False when the loop condition ends the loop.
    fn iterate(
        &mut self,
        c: &'p Comprehension,
        base: usize,
        first: Value,
        second: Option<Value>,
    ) -> Result<bool> {
        self.scope[base + 1].1 = first;
        if let Some(second) = second {
            self.scope[base + 2].1 = second;
        }
        if !matches!(self.eval(&c.condition)?, Value::Bool(true)) {
            return Ok(false);
        }
        let next = self.step(c, base)?;
        self.scope[base].1 = next;
        Ok(true)
    }

    /// The loop step. Appending to the accumulator, which is what `map`, `filter` and
    /// the transforms do, extends it in place instead of copying it every iteration.
    fn step(&mut self, c: &'p Comprehension, base: usize) -> Result {
        let is_accu = |node: &Node| matches!(&node.expr, Expr::Ident(name) if *name == c.accu_var);
        let (filter, append) = match &c.step.expr {
            Expr::Call {
                function,
                target: None,
                args,
            } if function == "_?_:_" && args.len() == 3 && is_accu(&args[2]) => {
                (Some(&args[0]), &args[1])
            }
            _ => (None, &c.step),
        };
        let Expr::Call {
            function,
            target: None,
            args,
        } = &append.expr
        else {
            return self.eval(&c.step);
        };
        let appends = match (function.as_str(), args.as_slice()) {
            (
                "_+_",
                [
                    accu,
                    Node {
                        expr: Expr::List { elements, optional },
                        ..
                    },
                ],
            ) => is_accu(accu) && elements.len() == 1 && optional.is_empty(),
            ("cel.@mapInsert", [accu, ..]) => is_accu(accu) && args.len() == 3,
            _ => false,
        };
        if !appends {
            return self.eval(&c.step);
        }
        if let Some(filter) = filter {
            match self.eval(filter)? {
                Value::Bool(true) => {}
                Value::Bool(false) => {
                    self.tracker.charge(1)?;
                    return Ok(self.scope[base].1.clone());
                }
                _ => return Err(EvalError::NoOverload),
            }
        }
        // What the general path charges: the accumulator, the call and the literal.
        self.tracker.charge(2)?;
        if function == "_+_" {
            let Expr::List { elements, .. } = &args[1].expr else {
                return Err(EvalError::NoOverload);
            };
            self.tracker.charge(cost::list_create())?;
            let item = self.eval(&elements[0])?;
            self.tracker.hold_bytes(16)?;
            let accu = std::mem::replace(&mut self.scope[base].1, Value::Null);
            match accu {
                Value::List(mut items) => {
                    Arc::make_mut(&mut items).push(item);
                    Ok(Value::List(items))
                }
                _ => Err(EvalError::NoOverload),
            }
        } else {
            let key = self.eval(&args[1])?;
            let value = self.eval(&args[2])?;
            self.tracker.hold_bytes(32)?;
            let accu = std::mem::replace(&mut self.scope[base].1, Value::Null);
            match accu {
                Value::Map(mut entries) => {
                    functions::std::map_insert(Arc::make_mut(&mut entries), &key, value)?;
                    Ok(Value::Map(entries))
                }
                _ => Err(EvalError::NoOverload),
            }
        }
    }
}

fn not_optional(value: &Value) -> EvalError {
    EvalError::new(format!(
        "cannot initialize optional entry from non-optional value of type {}",
        value.type_name()
    ))
}

/// Field selection, or the presence test `has()` makes of it. With `typed`, a reserved
/// word also selects the property a schema has for it.
fn select(value: &Value, field: &str, test: bool, typed: bool) -> Result {
    let property = |entries: &MapValue| {
        let name = reserved::declared(field).filter(|_| typed)?;
        entries.lookup_field(&name).cloned()
    };
    match value {
        Value::Map(entries) => match entries
            .lookup_field(field)
            .cloned()
            .or_else(|| property(entries))
        {
            Some(_) if test => Ok(Value::Bool(true)),
            Some(found) => Ok(found),
            None if test => Ok(Value::Bool(false)),
            None => Err(EvalError::new(format!("no such key: {field}"))),
        },
        Value::Object(object) => match object.fields.get(field) {
            Some(_) if test => Ok(Value::Bool(true)),
            Some(found) => Ok(found.clone()),
            None if test => Ok(Value::Bool(false)),
            None => Err(EvalError::new(format!("no such key: {field}"))),
        },
        Value::Optional(None) if !test => Ok(Value::Optional(None)),
        Value::Optional(Some(inner)) if !test => match select(inner, field, true, typed)? {
            Value::Bool(true) => select(inner, field, false, typed).map(Value::some),
            _ => Ok(Value::Optional(None)),
        },
        other => Err(EvalError::new(format!(
            "type '{}' does not support field selection",
            other.type_name()
        ))),
    }
}
