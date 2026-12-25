//! `x-kubernetes-validations`: CEL rules of a schema, checked when a definition is
//! written and evaluated on every write of a custom resource.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use v8s_api::schema::{Correlated, Kind, OwnedSchema, Schema};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_cel::rule::{self, OldSelf, Part, env};
use v8s_cel::{Activation, Budget, CompileError, EvalError, Program, RUNTIME_BUDGET};

use super::cel_schema::{self, Place, escape, visible};
use super::field_path::{self, Brackets};
use super::types::Props;
use super::validation::{RuleChecker, RuleInfo};
use crate::limits;

/// The longest message a `messageExpression` may make.
const MAX_MESSAGE_BYTES: usize = 5 * 1024;

const NOT_TYPED: &str = "failed to convert to declType for CEL validation rules";

fn refusal(error: &CompileError) -> String {
    format!("compilation failed: {}", error.message)
}

fn declared(optional_old_self: bool) -> OldSelf {
    if optional_old_self {
        OldSelf::Optional
    } else {
        OldSelf::Value
    }
}

/// Checks rules against the schema node they are written on.
#[derive(Default)]
pub struct CelRules {
    /// The expressions of the stored definition: their types are not checked again.
    stored: BTreeSet<String>,
}

impl CelRules {
    /// The check for an update of the definition.
    pub fn replacing(old: &Value) -> Self {
        let mut rules = Self::default();
        rules.collect(old);
        rules
    }

    fn collect(&mut self, value: &Value) {
        match value {
            Value::Object(fields) => {
                let rules = fields.get("x-kubernetes-validations");
                for rule in rules.and_then(Value::as_array).into_iter().flatten() {
                    self.stored.insert(text(rule, "rule"));
                    self.stored.insert(text(rule, "messageExpression"));
                }
                fields.values().for_each(|value| self.collect(value));
            }
            Value::Array(items) => items.iter().for_each(|value| self.collect(value)),
            _ => {}
        }
    }
}

impl RuleChecker for CelRules {
    fn check(
        &self,
        schema: &Value,
        place: Place,
        rule: &str,
        is_message: bool,
        optional_old_self: bool,
    ) -> Result<RuleInfo, String> {
        let visible = visible(schema, place).ok_or(
            "internal error: failed to construct type information for x-kubernetes-validations \
             rules: unable to convert structural schema to CEL declarations",
        )?;
        let owned = OwnedSchema::from_openapi(&visible).map_err(|e| e.to_string())?;
        let info = |program: &Program, uses_old_self: bool| RuleInfo {
            uses_old_self,
            max_cost: program.max_cost(),
            max_cardinality: v8s_cel::max_cardinality(owned.root()),
        };
        let part = if is_message {
            Part::MessageExpression
        } else {
            Part::Rule
        };
        let compile = |old_self: OldSelf| {
            if self.stored.contains(rule) {
                let program = env(owned.root(), old_self).compile(rule);
                program.map_err(|error| refusal(&error))
            } else {
                rule::check(owned.root(), old_self, part, rule)
            }
        };
        if !is_message && let Ok(program) = compile(OldSelf::Undeclared) {
            return Ok(info(&program, false));
        }
        compile(declared(optional_old_self)).map(|program| info(&program, !is_message))
    }
}

struct Rule {
    /// Or why the rule does not compile: then nothing it applies to is written.
    program: Result<Program, String>,
    text: String,
    message: String,
    /// The program and its source.
    message_expression: Option<(Program, String)>,
    reason: String,
    /// The field a failure is reported for, below the value.
    field: Option<Path>,
    uses_old_self: bool,
    optional_old_self: bool,
}

#[derive(Default)]
struct Node {
    /// What is visible of the schema, where the node above does not know it.
    own: Option<OwnedSchema>,
    rules: Vec<Rule>,
    /// By name, with the name in expressions.
    properties: Vec<(String, String, Node)>,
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

fn compile_rule(rule: &Value, holder: &Value, schema: Option<Schema<'_>>) -> Option<Rule> {
    let source = text(rule, "rule");
    if source.trim().is_empty() {
        return None;
    }
    let optional_old_self = rule.get("optionalOldSelf").and_then(Value::as_bool) == Some(true);
    let old_self = declared(optional_old_self);
    let (program, uses_old_self) = match schema {
        Some(schema) => match env(schema, OldSelf::Undeclared).compile(&source) {
            Ok(program) => (Ok(program), false),
            Err(_) => {
                let program = env(schema, old_self).compile(&source);
                let uses_old_self = program.is_ok();
                (program.map_err(|e| refusal(&e)), uses_old_self)
            }
        },
        None => (Err(NOT_TYPED.to_owned()), false),
    };
    let message_expression = Some(text(rule, "messageExpression"))
        .filter(|source| !source.is_empty())
        .and_then(|source| Some((env(schema?, old_self).compile(&source).ok()?, source)));
    let field = Some(text(rule, "fieldPath"))
        .filter(|path| !path.is_empty())
        .and_then(|path| {
            let holder = Props::deserialize(holder).ok()?;
            let (field, _) = field_path::resolve(&holder, &path, Brackets::Allowed).ok()?;
            Some(field)
        });
    Some(Rule {
        program,
        text: source,
        message: text(rule, "message"),
        message_expression,
        reason: text(rule, "reason"),
        field,
        uses_old_self,
        optional_old_self,
    })
}

fn has_rules(schema: &Value) -> bool {
    let nested = |key: &str| schema.get(key).is_some_and(has_rules);
    schema.get("x-kubernetes-validations").is_some()
        || nested("items")
        || nested("additionalProperties")
        || schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(|properties| properties.values().any(has_rules))
}

/// Compiles the rules of `raw` and below; `schema` is what is visible of it.
fn compile(raw: &Value, schema: Option<Schema<'_>>, place: Place) -> Node {
    let mut node = Node::default();
    if let Some(rules) = raw
        .get("x-kubernetes-validations")
        .and_then(Value::as_array)
    {
        node.rules = rules
            .iter()
            .filter_map(|rule| compile_rule(rule, raw, schema))
            .collect();
    }
    if let Some(properties) = raw.get("properties").and_then(Value::as_object) {
        for (name, property) in properties {
            let place = place.property(raw, name);
            let escaped = escape(name).unwrap_or_default().into_owned();
            let seen = schema.and_then(|schema| schema.child(&escaped));
            let below = if seen.is_some() {
                compile(property, seen, place)
            } else {
                // Rules above it cannot reach the property, its own can.
                let own = Some(property)
                    .filter(|property| has_rules(property))
                    .and_then(|property| visible(property, place))
                    .and_then(|schema| OwnedSchema::from_openapi(&schema).ok());
                let mut below = compile(property, own.as_ref().map(OwnedSchema::root), place);
                below.own = own;
                below
            };
            if !below.is_empty() {
                node.properties.push((name.clone(), escaped, below));
            }
        }
    }
    let nested = |key: &str, schema: Option<Schema<'_>>| {
        let raw = raw.get(key).filter(|v| v.is_object())?;
        let child = compile(raw, schema, Place::Elsewhere);
        (!child.is_empty()).then(|| Box::new(child))
    };
    node.items = nested("items", schema.and_then(Schema::items));
    node.additional = nested("additionalProperties", schema.and_then(Schema::additional));
    node
}

/// Where a value stands in the comparison with the object it updates. A value that is not
/// changed may keep breaking a rule.
#[derive(Clone, Copy, Default)]
struct Ratchet<'n, 'v> {
    /// The value's own old counterpart.
    current: Option<&'n Correlated<'v>>,
    /// Without one, that of the closest value above it that has one.
    above: Option<&'n Correlated<'v>>,
}

impl<'n, 'v> Ratchet<'n, 'v> {
    fn unchanged(self) -> bool {
        self.current
            .or(self.above)
            .is_some_and(Correlated::unchanged)
    }

    /// The position of something held by this value; `child` is its counterpart.
    fn below(self, child: Option<&'n Correlated<'v>>) -> Self {
        match self.current {
            Some(_) => Self {
                current: child,
                above: self.current,
            },
            None => self,
        }
    }
}

struct Evaluation<'a> {
    budget: &'a mut Budget,
    errors: &'a mut ErrorList,
    /// The budget ran out: nothing more is evaluated.
    stopped: bool,
    /// Whether what is unchanged may break a rule.
    ratcheting: bool,
}

/// The `type` a schema declares; empty for one that declares none.
fn type_name(schema: Schema<'_>) -> &'static str {
    match schema.kind() {
        Kind::Struct | Kind::Map => "object",
        Kind::List => "array",
        Kind::String | Kind::Bytes => "string",
        Kind::Bool => "boolean",
        Kind::Double => "number",
        Kind::Int32 | Kind::Int64 => "integer",
        _ => "",
    }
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

    fn failure(&self, path: &Path, value: BadValue, detail: String) -> Error {
        match self.reason.as_str() {
            "FieldValueForbidden" => Error::forbidden(path, detail),
            "FieldValueRequired" => Error::required(path, detail),
            "FieldValueDuplicate" => Error::duplicate(path, value),
            _ => Error::invalid(path, value, detail),
        }
    }

    /// Evaluates the rule on `value`. A rule that finds the value wrong is not held
    /// against it if `ratchet` says that it is unchanged; one that cannot be evaluated is.
    fn run(
        &self,
        schema: Option<Schema<'_>>,
        value: &Value,
        old: Option<&Value>,
        ratchet: Ratchet<'_, '_>,
        path: &Path,
        state: &mut Evaluation<'_>,
    ) {
        if self.uses_old_self && old.is_none() && !self.optional_old_self {
            return;
        }
        let kind = schema.map_or("", type_name);
        let (program, schema) = match (&self.program, schema) {
            (Ok(program), Some(schema)) => (program, schema),
            (failed, _) => {
                let problem = failed.as_ref().err().map_or(NOT_TYPED, String::as_str);
                let detail = format!("rule compile error: {problem}");
                state.errors.push(Error::invalid(path, kind, detail));
                return;
            }
        };
        let typed = |value: &Value| cel_schema::value(value, schema);
        let own = typed(value);
        let old = old.map(typed);
        let activation = |optional: bool| {
            let activation = Activation::new().bind("self", own.clone());
            match (&old, optional) {
                (Some(old), false) => activation.bind("oldSelf", old.clone()),
                (None, false) => activation,
                (old, true) => activation.bind(
                    "oldSelf",
                    v8s_cel::Value::Optional(old.clone().map(Arc::new)),
                ),
            }
        };
        let result = match program.eval(&activation(self.optional_old_self), state.budget) {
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
            Err(error @ (EvalError::CostLimitExceeded | EvalError::WorkLimitExceeded)) => {
                state.stopped = true;
                state.errors.push(Error::invalid(
                    path,
                    kind,
                    format!(
                        "'{error}': no further validation rules will be run due to call cost \
                         exceeds limit for rule: {}",
                        self.shown()
                    ),
                ));
                return;
            }
            Err(error) => {
                let detail = if error.to_string().starts_with("no such overload") {
                    format!(
                        "'{error}': call arguments did not match a supported operator, function \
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
        if result.as_bool() == Some(true)
            || (state.ratcheting && !self.uses_old_self && ratchet.unchanged())
        {
            return;
        }
        let path = match &self.field {
            Some(field) => path.child(field.as_str()),
            None => path.clone(),
        };
        // The message sees a plain `oldSelf` even where the rule sees an optional one.
        let message = self
            .message_expression
            .as_ref()
            .map(|(program, source)| (program.eval(&activation(false), state.budget), source));
        let detail = match message {
            Some((Err(EvalError::BudgetExhausted), _)) => {
                state.stopped = true;
                state.errors.push(Error::invalid(
                    &path,
                    kind,
                    "messageExpression evaluation failed due to running out of cost budget, no \
                     further validation rules will be run",
                ));
                return;
            }
            Some((Err(EvalError::CostLimitExceeded | EvalError::WorkLimitExceeded), source)) => {
                state.stopped = true;
                state.errors.push(Error::invalid(
                    &path,
                    kind,
                    format!(
                        "no further validation rules will be run due to call cost exceeds limit \
                         for messageExpression: {}",
                        BadValue::String(source.clone())
                    ),
                ));
                return;
            }
            Some((Ok(message), _)) => message
                .as_str()
                .map(str::trim)
                .filter(|message| {
                    !message.is_empty()
                        && message.len() <= MAX_MESSAGE_BYTES
                        && !message.contains('\n')
                })
                .map(str::to_owned),
            Some((Err(_), _)) | None => None,
        };
        let shown = match kind {
            "object" | "array" => BadValue::Omitted,
            _ => value.into(),
        };
        let detail = detail.unwrap_or_else(|| self.default_message());
        state.errors.push(self.failure(&path, shown, detail));
    }
}

impl Node {
    fn check<'v>(
        &self,
        schema: Option<Schema<'_>>,
        value: &'v Value,
        old: Option<&'v Value>,
        ratchet: Ratchet<'_, 'v>,
        path: &Path,
        state: &mut Evaluation<'_>,
    ) {
        if value.is_null() {
            return;
        }
        let schema = self.own.as_ref().map(OwnedSchema::root).or(schema);
        let old = old.filter(|old| !old.is_null());
        for rule in &self.rules {
            if state.stopped {
                return;
            }
            rule.run(schema, value, old, ratchet, path, state);
        }
        match value {
            Value::Object(map) => {
                for (name, escaped, node) in &self.properties {
                    let Some(value) = map.get(name) else {
                        continue;
                    };
                    let schema = schema.and_then(|schema| schema.child(escaped));
                    let old = old.and_then(|old| old.get(name));
                    let child = ratchet.current.and_then(|current| current.key(name));
                    // Both objects are converted to the version of the request, so a
                    // change of these does not show.
                    let hidden =
                        ratchet.above.is_none() && matches!(name.as_str(), "apiVersion" | "kind");
                    let below = if hidden {
                        Ratchet::default()
                    } else {
                        ratchet.below(child.as_ref())
                    };
                    let path = path.child(name);
                    node.check(schema, value, old, below, &path, state);
                }
                if let Some(node) = &self.additional {
                    let schema = schema.and_then(Schema::additional);
                    for (name, value) in map {
                        let old = old.and_then(|old| old.get(name));
                        let child = ratchet.current.and_then(|current| current.key(name));
                        let below = ratchet.below(child.as_ref());
                        node.check(schema, value, old, below, &path.key(name), state);
                    }
                }
            }
            Value::Array(list) => {
                if let Some(node) = &self.items {
                    let item = schema.and_then(Schema::items);
                    for (index, value) in list.iter().enumerate() {
                        let child = ratchet.current.and_then(|current| current.index(index));
                        let old = child.as_ref().map(Correlated::old);
                        let below = ratchet.below(child.as_ref());
                        node.check(item, value, old, below, &path.index(index), state);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Rules {
    /// Compiles the rules of the schema `raw`, an `openAPIV3Schema` or a part of one.
    /// `None` if it has no rules.
    #[must_use]
    pub fn compile(raw: &Value, place: Place) -> Option<Self> {
        if !has_rules(raw) {
            return None;
        }
        let own = visible(raw, place).and_then(|schema| OwnedSchema::from_openapi(&schema).ok());
        let mut root = compile(raw, own.as_ref().map(OwnedSchema::root), place);
        root.own = own;
        (!root.is_empty()).then_some(Self { root })
    }

    /// The failures of the rules on `object`; `old` correlates it with what it replaces.
    #[must_use]
    pub fn check<'v>(&self, object: &'v Value, old: Option<&Correlated<'v>>) -> ErrorList {
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(limits::deadline());
        let path = Path::default();
        self.evaluate(object, old, true, &path, &mut budget).0
    }

    /// The failures of the rules on the default of the schema at `path`: both when it
    /// replaces itself and when there was nothing before it. Once `budget` is spent no
    /// further default can be checked, and the second value is false.
    pub fn check_default(
        &self,
        default: &Value,
        schema: Schema<'_>,
        path: &Path,
        budget: &mut Budget,
    ) -> (ErrorList, bool) {
        let same = Correlated::new(default, default, schema);
        let mut alone = budget.clone();
        let (mut errors, mut complete) = self.evaluate(default, Some(&same), false, path, budget);
        if errors.is_empty() {
            let (found, all) = self.evaluate(default, None, false, path, &mut alone);
            errors.append(found);
            complete &= all;
            if alone.remaining() < budget.remaining() {
                *budget = alone;
            }
        }
        (errors, complete)
    }

    /// The second value is false if evaluation stopped before all rules had their turn.
    fn evaluate<'v>(
        &self,
        value: &'v Value,
        old: Option<&Correlated<'v>>,
        ratcheting: bool,
        path: &Path,
        budget: &mut Budget,
    ) -> (ErrorList, bool) {
        let mut errors = ErrorList::new();
        let mut state = Evaluation {
            budget,
            errors: &mut errors,
            stopped: false,
            ratcheting,
        };
        let ratchet = Ratchet {
            current: old,
            above: None,
        };
        let replaced = old.map(Correlated::old);
        self.root
            .check(None, value, replaced, ratchet, path, &mut state);
        let complete = !state.stopped;
        (errors, complete)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// What a rule on `schema` finds wrong with `object`.
    fn problems(schema: &Value, rule: &str, object: &Value) -> Vec<String> {
        let mut schema = schema.clone();
        schema["x-kubernetes-validations"] = json!([{"rule": rule}]);
        let rules = Rules::compile(&schema, Place::Elsewhere).unwrap();
        let errors = rules.check(object, None);
        errors.iter().map(ToString::to_string).collect()
    }

    /// The cases `escaping` and `map keys are not escaped` of upstream's
    /// `TestValidationExpressions` (v1.38).
    #[test]
    fn properties_are_selected_by_escaped_names_and_map_keys_as_they_are() {
        let numbers = json!({
            "true": 1, "false": 2, "null": 3, "in": 4, "as": 5,
            "break": 6, "const": 7, "continue": 8, "else": 9,
            "for": 10, "function": 11, "if": 12, "import": 13,
            "let": 14, "loop": 15, "package": 16, "namespace": 17,
            "return": 18, "var": 19, "void": 20, "while": 21,
            "int": 101, "uint": 102, "double": 103, "bool": 104,
            "string": 105, "bytes": 106, "list": 107, "map": 108,
            "null_type": 109, "type": 110,
            "self": 201, "getDate": 202, "all": 203, "size": 204, "_true": 301,
            "dot.dot": 401, "dash-dash": 402, "slash/slash": 403,
            "underscore_underscore": 404, "doubleunderscore__doubleunderscore": 405,
        });
        let numbers = numbers.as_object().unwrap();
        let properties: serde_json::Map<String, Value> = numbers
            .keys()
            .map(|name| (name.clone(), json!({"type": "integer"})))
            .collect();
        let schema = json!({"type": "object", "properties": properties});
        let object = Value::Object(numbers.clone());
        for (name, number) in numbers {
            let rule = format!("self.{} == {number}", escape(name).unwrap());
            assert_eq!(problems(&schema, &rule, &object), [""; 0], "{rule}");
        }
        for name in v8s_cel::RESERVED {
            let rule = format!("self.{name} == {}", numbers[name]);
            // These are literals or operators wherever they stand.
            let literal = matches!(name, "true" | "false" | "null" | "in");
            assert_eq!(
                problems(&schema, &rule, &object).is_empty(),
                !literal,
                "{rule}"
            );
        }
        let illegal = problems(&schema, "self.__illegal__ == 301", &object);
        assert!(illegal[0].contains("undefined field '__illegal__'"));

        let schema = json!({"type": "object", "properties": {
            "m": {"type": "object", "additionalProperties": {"type": "integer"}}}});
        let object = json!({"m": {"@": 1, "9": 2, "int": 3, "./-": 4, "a__dash__b": 5, "a-b": 6}});
        for rule in [
            "self.m['@'] == 1",
            "self.m['9'] == 2",
            "self.m['int'] == 3",
            "self.m['./-'] == 4",
            "self.m['a__dash__b'] == 5",
            "self.m.a__dash__b == 5",
        ] {
            assert_eq!(problems(&schema, rule, &object), [""; 0], "{rule}");
        }
    }

    /// The case `embedded object with usage of reserved keywords` of the same table.
    #[test]
    fn reserved_words_select_declared_fields_of_embedded_objects() {
        let text = || json!({"type": "string"});
        let metadata = json!({"type": "object", "properties": {
            "name": text(), "generateName": text(), "namespace": text()}});
        let schema = json!({"type": "object", "properties": {"embedded": {
            "type": "object",
            "x-kubernetes-embedded-resource": true,
            "properties": {
                "kind": text(),
                "apiVersion": text(),
                "metadata": metadata,
                "spec": {"type": "object", "properties": {"if": text()}},
            },
        }}});
        let object = json!({"embedded": {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "foo", "generateName": "pickItForMe", "namespace": "ns"},
            "spec": {"if": "reserved_keyword_if"},
        }});
        for rule in [
            "has(self.embedded.metadata.namespace)",
            "self.embedded.metadata.namespace == 'ns'",
            "has(self.embedded.spec.if)",
            "self.embedded.spec.if == 'reserved_keyword_if'",
        ] {
            assert_eq!(problems(&schema, rule, &object), [""; 0], "{rule}");
        }
    }

    #[test]
    fn a_stored_rule_that_does_not_compile_refuses_every_write() {
        let raw = json!({
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {"size": {"type": "integer"}},
                    "x-kubernetes-validations": [
                        {"rule": "self.gone > 1", "message": "hides nothing"},
                        {"rule": "self.size > 1"},
                        {"rule": " "},
                    ],
                },
            },
        });
        let schema = OwnedSchema::from_openapi(&raw).unwrap();
        let rules = Rules::compile(&raw, Place::Resource).unwrap();
        let object = json!({"spec": {"size": 2}});
        // Not even an update that changes nothing gets past it.
        let same = Correlated::new(&object, &object, schema.root());
        for old in [None, Some(&same)] {
            let errors: Vec<String> = rules
                .check(&object, old)
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(
                errors[0].starts_with(
                    "spec: Invalid value: \"object\": rule compile error: compilation failed: "
                ),
                "{errors:?}"
            );
        }
        // The rule has nothing to say about an object without the value.
        let absent = json!({});
        assert!(rules.check(&absent, None).is_empty());
    }

    fn strings(value: &Value) -> Vec<&str> {
        let items = value.as_array().into_iter().flatten();
        items.filter_map(Value::as_str).collect()
    }

    /// The expressions of upstream's `TestValidationExpressions`,
    /// `TestValidationExpressionsAtSchemaLevels`, `TestMessageExpression`,
    /// `TestOptionalOldSelf…`, `TestCelCompilation` and `BenchmarkRegex` (v1.38). Those
    /// that only fail when they run are accepted.
    #[test]
    fn expressions_are_accepted_and_refused_as_upstream() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("testdata/rule_expressions.json")).unwrap();
        let mut wrong = Vec::new();
        for case in &cases {
            let place = if case["resource"] == true {
                Place::Resource
            } else {
                Place::Elsewhere
            };
            let optional = case["optionalOldSelf"] == true;
            let check = |expression: &str, is_message: bool| {
                CelRules::default()
                    .check(&case["schema"], place, expression, is_message, optional)
                    .map(drop)
            };
            for (is_message, accepted, refused) in [
                (false, "accepted", "refused"),
                (true, "acceptedMessages", "refusedMessages"),
            ] {
                for expression in strings(&case[accepted]) {
                    if let Err(problem) = check(expression, is_message) {
                        wrong.push(format!("{}: {expression}: {problem}", case["name"]));
                    }
                }
                for case in case[refused].as_array().into_iter().flatten() {
                    let [expression, expected] = strings(case)[..] else {
                        panic!("{case} is no expression with its problem");
                    };
                    match check(expression, is_message) {
                        Err(problem) if problem.contains(expected) => {}
                        other => wrong.push(format!("{expression}: {expected}: {other:?}")),
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The rules of a schema and below that are refused.
    fn refused(schema: &Value, place: Place, found: &mut Vec<String>) {
        if !schema.is_object() {
            return;
        }
        for rule in schema["x-kubernetes-validations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let optional = rule["optionalOldSelf"] == true;
            for (key, is_message) in [("rule", false), ("messageExpression", true)] {
                let expression = text(rule, key);
                if !expression.is_empty()
                    && CelRules::default()
                        .check(schema, place, &expression, is_message, optional)
                        .is_err()
                {
                    found.push(expression);
                }
            }
        }
        for (name, property) in schema["properties"].as_object().into_iter().flatten() {
            refused(property, place.property(schema, name), found);
        }
        for key in ["items", "additionalProperties"] {
            refused(&schema[key], Place::Elsewhere, found);
        }
    }

    /// The schemas with rules of the definitions in upstream's tree (v1.38): the Gateway API
    /// and API exports in its integration tests, volume snapshots, and those its tests write.
    #[test]
    fn the_rules_of_real_definitions_are_accepted() {
        let schemas: Vec<Value> =
            serde_json::from_str(include_str!("testdata/rule_schemas.json")).unwrap();
        let mut found = Vec::new();
        for case in &schemas {
            let place = if case["resource"] == true {
                Place::Resource
            } else {
                Place::Elsewhere
            };
            refused(&case["schema"], place, &mut found);
        }
        // What upstream's tests expect to be refused as well.
        assert_eq!(
            found,
            [
                "self.z == 100",
                "self = 42",
                "self.metadata.labels.size() > 0",
                "asdausidyhASDNJm",
            ]
        );
    }

    #[test]
    fn a_stored_rule_keeps_its_type_errors() {
        let schema = |rule: &str| {
            json!({"type": "integer", "x-kubernetes-validations": [
                {"rule": rule, "messageExpression": "self"},
            ]})
        };
        let old = json!({"spec": {"versions": [
            {"schema": {"openAPIV3Schema": schema("self == 'one'")}},
        ]}});
        let check = |rules: &CelRules, expression: &str, is_message: bool| {
            rules
                .check(
                    &schema(expression),
                    Place::Elsewhere,
                    expression,
                    is_message,
                    false,
                )
                .map(drop)
        };
        let (new, update) = (CelRules::default(), CelRules::replacing(&old));
        let refused = check(&new, "self == 'one'", false).unwrap_err();
        assert!(refused.contains("applied to '(int, string)'"), "{refused}");
        assert_eq!(check(&update, "self == 'one'", false), Ok(()));
        assert!(check(&update, "self == 'two'", false).is_err());
        assert_eq!(
            check(&new, "self", true),
            Err("messageExpression must evaluate to a string".to_owned())
        );
        assert_eq!(check(&update, "self", true), Ok(()));
    }
}
