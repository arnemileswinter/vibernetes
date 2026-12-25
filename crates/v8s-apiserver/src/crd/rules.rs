//! `x-kubernetes-validations`: CEL rules of a schema, checked when a definition is
//! written and evaluated on every write of a custom resource.

use serde_json::Value;
use v8s_api::schema::{OwnedSchema, Schema};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_cel::{Activation, Budget, Env, EvalError, Program, RUNTIME_BUDGET, Type};

use super::validation::{RuleChecker, RuleInfo};
use crate::limits;

fn env(kind: Type<'_>, old_self: bool) -> Env<'_> {
    let env = Env::new().variable("self", kind);
    if old_self {
        env.variable("oldSelf", kind)
    } else {
        env
    }
}

/// Checks rules against the schema node they are written on.
pub struct CelRules;

impl RuleChecker for CelRules {
    fn check(&self, schema: &Value, rule: &str, is_message: bool) -> Result<RuleInfo, String> {
        let owned = OwnedSchema::from_openapi(schema).map_err(|e| e.to_string())?;
        let kind = Type::Schema(owned.root());
        let info = |program: &Program, uses_old_self: bool| RuleInfo {
            uses_old_self,
            max_cost: program.max_cost(),
            max_cardinality: v8s_cel::max_cardinality(owned.root()),
        };
        if !is_message && let Ok(program) = env(kind, false).compile(rule) {
            return Ok(info(&program, false));
        }
        match env(kind, true).compile(rule) {
            Ok(program) => Ok(info(&program, !is_message)),
            Err(error) => Err(format!("compilation failed: {}", error.message)),
        }
    }
}

struct Rule {
    program: Program,
    text: String,
    message: String,
    message_expression: Option<Program>,
    reason: String,
    field_path: String,
    uses_old_self: bool,
    optional_old_self: bool,
}

#[derive(Default)]
struct Node {
    rules: Vec<Rule>,
    properties: Vec<(String, Node)>,
    items: Option<Box<Node>>,
    additional: Option<Box<Node>>,
}

impl Node {
    fn is_empty(&self) -> bool {
        self.rules.is_empty()
            && self.properties.is_empty()
            && self.items.is_none()
            && self.additional.is_none()
    }
}

/// The compiled rules of one schema, shaped like the schema.
pub struct Rules {
    root: Node,
}

fn text(rule: &Value, key: &str) -> String {
    rule.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn compile_rule(rule: &Value, schema: Schema<'_>) -> Option<Rule> {
    let source = text(rule, "rule");
    let kind = Type::Schema(schema);
    let (program, uses_old_self) = match env(kind, false).compile(&source) {
        Ok(program) => (program, false),
        Err(_) => (env(kind, true).compile(&source).ok()?, true),
    };
    let message_expression = Some(text(rule, "messageExpression"))
        .filter(|source| !source.is_empty())
        .and_then(|source| env(kind, true).compile(&source).ok());
    Some(Rule {
        program,
        text: source,
        message: text(rule, "message"),
        message_expression,
        reason: text(rule, "reason"),
        field_path: text(rule, "fieldPath"),
        uses_old_self,
        optional_old_self: rule.get("optionalOldSelf").and_then(Value::as_bool) == Some(true),
    })
}

fn compile(raw: &Value, schema: Schema<'_>) -> Node {
    let mut node = Node::default();
    if let Some(rules) = raw
        .get("x-kubernetes-validations")
        .and_then(Value::as_array)
    {
        node.rules = rules
            .iter()
            .filter_map(|rule| compile_rule(rule, schema))
            .collect();
    }
    if let Some(properties) = raw.get("properties").and_then(Value::as_object) {
        for (name, property) in properties {
            let Some(field) = schema.field(name) else {
                continue;
            };
            let child = compile(property, field.schema());
            if !child.is_empty() {
                node.properties.push((name.clone(), child));
            }
        }
    }
    let nested = |key: &str, schema: Option<Schema<'_>>| {
        let raw = raw.get(key).filter(|v| v.is_object())?;
        let child = compile(raw, schema?);
        (!child.is_empty()).then(|| Box::new(child))
    };
    node.items = nested("items", schema.items());
    node.additional = nested("additionalProperties", schema.additional());
    node
}

/// The element of `old` that is the same list-map entry as `item`.
fn correlated<'a>(schema: Schema<'_>, item: &Value, old: Option<&'a Value>) -> Option<&'a Value> {
    let keys: Vec<&str> = schema.list_map_keys().collect();
    if keys.is_empty() {
        return None;
    }
    old?.as_array()?
        .iter()
        .find(|candidate| keys.iter().all(|key| candidate.get(key) == item.get(key)))
}

struct Evaluation<'a> {
    budget: Budget,
    errors: &'a mut ErrorList,
    /// The budget ran out: nothing more is evaluated.
    stopped: bool,
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Object(_) => "object",
        Value::Array(_) => "array",
        Value::String(_) => "string",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "number",
        Value::Number(_) => "integer",
        Value::Null => "null",
    }
}

fn field_path(base: &Path, declared: &str) -> Path {
    let mut path = base.clone();
    for part in declared.split('.').filter(|part| !part.is_empty()) {
        path = match part.split_once('[') {
            Some((name, key)) => {
                let key = key.trim_end_matches(']').trim_matches(['\'', '"']);
                if name.is_empty() {
                    path.key(key)
                } else {
                    path.child(name).key(key)
                }
            }
            None => path.child(part),
        };
    }
    path
}

impl Rule {
    fn shown(&self) -> &str {
        if self.message.is_empty() {
            self.text.trim()
        } else {
            self.message.trim()
        }
    }

    fn default_message(&self) -> String {
        if self.message.is_empty() {
            format!("failed rule: {}", self.text.trim())
        } else {
            self.message.trim().to_owned()
        }
    }

    fn failure(&self, path: &Path, kind: &'static str, detail: String) -> Error {
        match self.reason.as_str() {
            "FieldValueForbidden" => Error::forbidden(path, detail),
            "FieldValueRequired" => Error::required(path, detail),
            "FieldValueDuplicate" => Error::duplicate(path, kind),
            _ => Error::invalid(path, kind, detail),
        }
    }

    fn run(
        &self,
        schema: Schema<'_>,
        value: &Value,
        old: Option<&Value>,
        path: &Path,
        state: &mut Evaluation<'_>,
    ) {
        if self.uses_old_self && old.is_none() && !self.optional_old_self {
            return;
        }
        let kind = type_name(value);
        let typed = |value: &Value| v8s_cel::Value::from_json_typed(value, schema);
        let activation = Activation::new()
            .bind("self", typed(value))
            .bind("oldSelf", old.map_or(v8s_cel::Value::Null, typed));
        let result = match self.program.eval(&activation, &mut state.budget) {
            Ok(result) => result,
            Err(EvalError::BudgetExhausted) => {
                state.stopped = true;
                state.errors.push(Error::invalid(
                    path,
                    kind,
                    "validation failed due to running out of cost budget, no further validation \
                     rules will be run",
                ));
                return;
            }
            Err(error @ EvalError::CostLimitExceeded) => {
                state.stopped = true;
                state.errors.push(Error::invalid(
                    path,
                    kind,
                    format!(
                        "{error}: no further validation rules will be run due to call cost \
                         exceeds limit for rule: {}",
                        self.shown()
                    ),
                ));
                return;
            }
            Err(error) => {
                let detail = if error.to_string().starts_with("no such overload") {
                    format!(
                        "{error}: call arguments did not match a supported operator, function \
                         or macro signature for rule: {}",
                        self.shown()
                    )
                } else {
                    format!("{error} evaluating rule: {}", self.shown())
                };
                state.errors.push(Error::invalid(path, kind, detail));
                return;
            }
        };
        if result.as_bool() == Some(true) {
            return;
        }
        let path = field_path(path, &self.field_path);
        let detail = self
            .message_expression
            .as_ref()
            .and_then(|program| program.eval(&activation, &mut state.budget).ok())
            .and_then(|message| message.as_str().map(|m| m.trim().to_owned()))
            .filter(|message| !message.is_empty() && !message.contains('\n'))
            .unwrap_or_else(|| self.default_message());
        state.errors.push(self.failure(&path, kind, detail));
    }
}

impl Node {
    fn check(
        &self,
        schema: Schema<'_>,
        value: &Value,
        old: Option<&Value>,
        path: &Path,
        state: &mut Evaluation<'_>,
    ) {
        if value.is_null() {
            return;
        }
        for rule in &self.rules {
            if state.stopped {
                return;
            }
            rule.run(schema, value, old, path, state);
        }
        match value {
            Value::Object(map) => {
                for (name, node) in &self.properties {
                    let (Some(value), Some(field)) = (map.get(name), schema.field(name)) else {
                        continue;
                    };
                    let old = old.and_then(|old| old.get(name));
                    node.check(field.schema(), value, old, &path.child(name), state);
                }
                if let (Some(node), Some(schema)) = (&self.additional, schema.additional()) {
                    for (name, value) in map {
                        let old = old.and_then(|old| old.get(name));
                        node.check(schema, value, old, &path.key(name), state);
                    }
                }
            }
            Value::Array(list) => {
                if let (Some(node), Some(item_schema)) = (&self.items, schema.items()) {
                    for (index, value) in list.iter().enumerate() {
                        let old = correlated(schema, value, old);
                        node.check(item_schema, value, old, &path.index(index), state);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Rules {
    /// Compiles the rules of a schema. `raw` is the `openAPIV3Schema` that `schema` was
    /// built from. `None` if it has no rules.
    #[must_use]
    pub fn compile(raw: &Value, schema: Schema<'_>) -> Option<Self> {
        let root = compile(raw, schema);
        (!root.is_empty()).then_some(Self { root })
    }

    /// The failures of the rules on `object`; `old` is what it replaces.
    #[must_use]
    pub fn check(&self, schema: Schema<'_>, object: &Value, old: Option<&Value>) -> ErrorList {
        let mut errors = ErrorList::new();
        let mut state = Evaluation {
            budget: Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline()),
            errors: &mut errors,
            stopped: false,
        };
        self.root
            .check(schema, object, old, &Path::new(""), &mut state);
        errors
    }
}
