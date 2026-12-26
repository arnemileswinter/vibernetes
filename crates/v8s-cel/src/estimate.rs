//! The worst-case cost of an expression before it runs: what cel-go's checker estimates
//! at cost model version 0 with the Kubernetes size and call estimators.
//!
//! Sizes come from the schema of `self` or `device`, found by the path an expression takes through
//! it; a string, list or map without a declared bound is as large as a request allows.
//! The estimate follows that estimator's rules to the letter, its oddities included,
//! because the limits it is held to are part of the API. For an expression whose types
//! were not checked the cheaper reading is taken where a type is not known: that estimate
//! is never above the one with types.

use v8s_api::schema::{Field, Kind, Schema};

use crate::ast::{Comprehension, Expr, Node};
use crate::check::Declared;
use crate::device::{DEVICE, MAX_DOMAIN_LENGTH, MAX_ID_LENGTH};
use crate::overloads::{self, FORMAT, URL};
use crate::typecheck::Types;
use crate::types::{Head, OPTIONAL, Ty};
use crate::value::Value;

/// Bytes the largest request body has.
const MAX_REQUEST_SIZE: u64 = 3 * 1024 * 1024;

const LIST_CREATE: u64 = 10;
const MAP_CREATE: u64 = 30;
const STRUCT_CREATE: u64 = 40;
const AUTHORIZATION_CHECK: u64 = 350_000;
const STRING_TRAVERSAL: f64 = 0.1;
const REGEX_LENGTH: f64 = 0.25;
/// The longest regular expression a named format stands for.
const MAX_FORMAT_REGEX: f64 = 128.0;
const MAX_FORMAT_SIZE: u64 = 64;

/// The variables whose schema sizes are read from; an environment declares one of them.
const ROOTS: [&str; 2] = ["self", DEVICE];
/// The accumulator names of the comprehension macros; `cel.bind` uses its own.
const ACCUMULATORS: [&str; 2] = ["__result__", "@result"];

/// `ceil(amount × factor)` in the floating point arithmetic the limits were set with. What has
/// no bound stays so.
fn scaled(amount: u64, factor: f64) -> u64 {
    const LIMIT: f64 = 18_446_744_073_709_551_616.0;
    if amount == u64::MAX {
        return u64::MAX;
    }
    let amount = amount as f64;
    if amount > 0.0 && factor > 0.0 && amount > LIMIT / factor {
        return u64::MAX;
    }
    let product = (amount * factor).ceil();
    if product >= LIMIT {
        u64::MAX
    } else {
        product as u64
    }
}

/// The cost of walking that much of a string.
fn traversal(size: u64) -> u64 {
    scaled(size, STRING_TRAVERSAL)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Size {
    min: u64,
    max: u64,
}

impl Size {
    const UNKNOWN: Self = Self {
        min: 0,
        max: u64::MAX,
    };
    const ONE: Self = Self::fixed(1);

    const fn fixed(size: u64) -> Self {
        Self {
            min: size,
            max: size,
        }
    }

    const fn up_to(max: u64) -> Self {
        Self { min: 0, max }
    }

    const fn add(self, other: Self) -> Self {
        Self {
            min: self.min.saturating_add(other.min),
            max: self.max.saturating_add(other.max),
        }
    }

    const fn multiply(self, other: Self) -> Self {
        Self {
            min: self.min.saturating_mul(other.min),
            max: self.max.saturating_mul(other.max),
        }
    }

    fn union(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }
}

/// The sizes of what a list or map built by the expression holds.
#[derive(Debug, Clone, Copy)]
struct Entry {
    list: bool,
    key: Size,
    value: Size,
    /// The expression shows what is in it: a literal, or one put together from such. For
    /// the result of a function the estimator goes by the path, though it knows more.
    shown: bool,
}

impl Entry {
    fn union(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        let (a, b) = (a?, b?);
        Some(Self {
            list: a.list,
            key: a.key.union(b.key),
            value: a.value.union(b.value),
            shown: a.shown && b.shown,
        })
    }
}

/// The type of a value, as far as costs depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    /// Types were not checked, and the schema does not tell.
    Unknown,
    /// Only known when the expression runs: a call may go to any function that takes it.
    Dyn,
    /// Booleans, numbers, timestamps and durations.
    Scalar,
    String,
    Bytes,
    List,
    Map,
    Struct,
    Url,
    Format,
    /// Addresses, networks, quantities and versions: compared in one step.
    Opaque,
}

impl Sort {
    fn of(schema: Schema<'_>) -> Self {
        match schema.kind() {
            Kind::Struct => Self::Struct,
            Kind::Map => Self::Map,
            Kind::List => Self::List,
            Kind::Bytes => Self::Bytes,
            Kind::String => match schema.validation().format() {
                Some("date" | "date-time" | "duration") => Self::Scalar,
                _ => Self::String,
            },
            Kind::Bool
            | Kind::Int32
            | Kind::Int64
            | Kind::Double
            | Kind::Time
            | Kind::MicroTime => Self::Scalar,
            _ => Self::Unknown,
        }
    }

    fn of_type(ty: &Ty<'_>) -> Self {
        match ty {
            Ty::Bool | Ty::Int | Ty::Uint | Ty::Double | Ty::Timestamp | Ty::Duration => {
                Self::Scalar
            }
            Ty::String => Self::String,
            Ty::Bytes => Self::Bytes,
            Ty::Error | Ty::Dyn | Ty::Param(_) => Self::Dyn,
            Ty::Compound(Head::List, _) => Self::List,
            Ty::Compound(Head::Map, _) => Self::Map,
            Ty::Compound(Head::Type, _) => Self::Scalar,
            // One of a scalar has the size of the scalar.
            Ty::Compound(head, _) if *head == OPTIONAL => match ty.unwrapped().map(Self::of_type) {
                Some(Self::Scalar) => Self::Scalar,
                _ => Self::Struct,
            },
            Ty::Compound(Head::Opaque(_), _) => Self::Opaque,
            Ty::Null => Self::Struct,
            Ty::Object(_) if *ty == URL.ty() => Self::Url,
            Ty::Object(_) if *ty == FORMAT.ty() => Self::Format,
            Ty::Object(_)
                if overloads::COMPARED_AT_ONCE
                    .iter()
                    .any(|sig| *ty == sig.ty()) =>
            {
                Self::Opaque
            }
            Ty::Object(_) => Self::Struct,
        }
    }

    /// The sort two values share. An empty list says nothing of what it holds, so
    /// what is unknown gives way.
    fn shared(self, other: Self) -> Self {
        match (self, other) {
            (a, b) if a == b => a,
            (Self::Unknown, known) | (known, Self::Unknown) => known,
            _ => Self::Unknown,
        }
    }

    const fn is_text(self) -> bool {
        matches!(self, Self::String | Self::Bytes)
    }

    const fn may_be_text(self) -> bool {
        self.is_text() || matches!(self, Self::Dyn)
    }
}

/// What is known of an expression's value without running it.
#[derive(Debug, Clone)]
struct Shape<'s> {
    sort: Sort,
    /// The sort of what a list holds.
    items: Sort,
    /// The schema of the value, where the expression leads through declared fields.
    schema: Option<Schema<'s>>,
    /// The way from a variable to the value: field names, `@items`, `@values`, `@keys`
    /// and `@indices`. Empty where the estimator records none.
    path: Vec<String>,
    /// The size the expression itself gives: of a literal, or of a call's result.
    computed: Option<Size>,
    /// The size a comprehension gave its variable.
    local: Option<Size>,
    entry: Option<Entry>,
}

impl<'s> Shape<'s> {
    const UNKNOWN: Self = Self::of(Sort::Unknown, None);
    const SCALAR: Self = Self::of(Sort::Scalar, None);

    const fn of(sort: Sort, computed: Option<Size>) -> Self {
        Self {
            sort,
            items: Sort::Unknown,
            schema: None,
            path: Vec::new(),
            computed,
            local: None,
            entry: None,
        }
    }

    fn typed(schema: Option<Schema<'s>>, path: Vec<String>) -> Self {
        let items = schema
            .filter(|schema| matches!(schema.kind(), Kind::List))
            .and_then(Schema::items);
        Self {
            sort: schema.map_or(Sort::Unknown, Sort::of),
            items: items.map_or(Sort::Unknown, Sort::of),
            schema,
            path,
            ..Self::UNKNOWN
        }
    }

    /// What is shown to be in the list or map.
    fn shown(&self) -> Option<Entry> {
        self.entry.filter(|entry| entry.shown)
    }

    fn step(&self, segment: &str) -> Vec<String> {
        let mut path = self.path.clone();
        path.push(segment.to_owned());
        path
    }

    /// The schema of what a list holds or a map has as values.
    fn held(&self) -> Option<Schema<'s>> {
        self.schema.and_then(|schema| match schema.kind() {
            Kind::List => schema.items(),
            Kind::Map => schema.additional(),
            _ => None,
        })
    }
}

fn bound(declared: Option<i64>) -> Option<u64> {
    declared.map(|bound| u64::try_from(bound).unwrap_or(0))
}

/// The most elements, or bytes of a string, a value of the schema has.
fn max_elements(schema: Schema<'_>) -> u64 {
    let validation = schema.validation();
    let largest = MAX_REQUEST_SIZE - 2;
    match schema.kind() {
        Kind::IntOrString => {
            bound(validation.max_length()).map_or(largest, |length| length.saturating_mul(4))
        }
        Kind::List => bound(validation.max_items())
            .unwrap_or_else(|| largest / (schema.items().map_or(1, min_serialized_size) + 1)),
        Kind::Map => bound(validation.max_properties())
            .unwrap_or_else(|| largest / (schema.additional().map_or(1, min_serialized_size) + 6)),
        Kind::Bytes => bound(validation.max_length()).unwrap_or(largest),
        Kind::Time | Kind::MicroTime => 32,
        Kind::String => match validation.format() {
            Some("duration" | "date-time") => 32,
            Some("date") => 12,
            _ => match bound(validation.max_length()) {
                Some(length) => length.saturating_mul(4),
                None if validation.enumeration().len() > 0 => validation
                    .enumeration()
                    .filter_map(|json| serde_json::from_str::<String>(json).ok())
                    .map(|value| value.len() as u64)
                    .max()
                    .unwrap_or(0),
                None => largest,
            },
        },
        _ => 0,
    }
}

/// The fewest bytes a value of the schema takes as JSON. Only required fields without
/// a default count, so this ends on every schema a value can exist for.
fn min_serialized_size(schema: Schema<'_>) -> u64 {
    match schema.kind() {
        Kind::Struct => schema
            .fields()
            .filter(|field| field.required() && field.default().is_none())
            .map(|field| field.name().len() as u64 + min_serialized_size(field.schema()) + 4)
            .fold(2, u64::saturating_add),
        Kind::String => match schema.validation().format() {
            Some("duration") => 3,
            Some("date") => 12,
            Some("date-time") => 21,
            _ => 2,
        },
        Kind::Time | Kind::MicroTime => 21,
        Kind::Bool => 4,
        Kind::Int32 | Kind::Int64 | Kind::Double | Kind::IntOrString => 1,
        _ => 2,
    }
}

/// How often a value of the schema fits into one request: what a rule on it is
/// multiplied by when nothing bounds the lists and maps it sits in.
pub(crate) fn max_cardinality(schema: Schema<'_>) -> u64 {
    MAX_REQUEST_SIZE / (min_serialized_size(schema) + 1)
}

/// Functions whose result is a boolean, a number, a timestamp or a duration.
const SCALAR_RESULTS: &[&str] = &[
    "!_",
    "-_",
    "_-_",
    "_*_",
    "_/_",
    "_%_",
    "_==_",
    "_!=_",
    "_<_",
    "_<=_",
    "_>_",
    "_>=_",
    "_&&_",
    "_||_",
    "@in",
    "@not_strictly_false",
    "size",
    "int",
    "uint",
    "double",
    "bool",
    "timestamp",
    "duration",
    "contains",
    "startsWith",
    "endsWith",
    "matches",
    "isSorted",
    "indexOf",
    "lastIndexOf",
    "includes",
    "isIP",
    "isCIDR",
    "isURL",
    "isQuantity",
    "isSemver",
    "ip.isCanonical",
    "family",
    "prefixLength",
    "isMask",
    "isUnspecified",
    "isLoopback",
    "isLinkLocalMulticast",
    "isLinkLocalUnicast",
    "isGlobalUnicast",
    "containsIP",
    "containsCIDR",
    "sign",
    "isInteger",
    "asInteger",
    "asApproximateFloat",
    "isGreaterThan",
    "isLessThan",
    "compareTo",
    "major",
    "minor",
    "patch",
    "getFullYear",
    "getMonth",
    "getDate",
    "getDayOfMonth",
    "getDayOfWeek",
    "getDayOfYear",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
    "allowed",
    "errored",
    "hasValue",
    "sets.contains",
    "sets.equivalent",
    "sets.intersects",
];

/// Functions whose result is a string of a size the estimator does not know.
const STRING_RESULTS: &[&str] = &["string", "charAt", "format", "reason", "error"];

const OPAQUE_RESULTS: &[&str] = &["ip", "cidr", "masked", "quantity", "add", "sub", "semver"];

/// What a call costs beyond its operands, and what is known of its result.
struct Call {
    cost: u64,
    size: Option<Size>,
    sort: Option<Sort>,
    items: Sort,
    item_size: Option<Size>,
    /// As in [`Entry`].
    shown: bool,
}

impl Call {
    const fn cost(cost: u64) -> Self {
        Self {
            cost,
            size: None,
            sort: None,
            items: Sort::Unknown,
            item_size: None,
            shown: false,
        }
    }

    fn sized(cost: u64, sort: Sort, size: Size) -> Self {
        Self {
            size: Some(size),
            sort: Some(sort),
            ..Self::cost(cost)
        }
    }

    /// A call that builds a list: one step, the list, and `work`.
    fn list(work: u64, size: Size, items: Sort) -> Self {
        Self {
            items,
            ..Self::sized(
                work.saturating_add(LIST_CREATE).saturating_add(1),
                Sort::List,
                size,
            )
        }
    }
}

fn literal_count(node: Option<&Node>, otherwise: u64) -> u64 {
    match node.map(|node| &node.expr) {
        Some(Expr::Literal(Value::Int(count))) => u64::try_from(*count).unwrap_or(0),
        Some(Expr::Literal(Value::Uint(count))) => *count,
        _ => otherwise,
    }
}

/// `ceil(amount / divisor)`, in floating point as [`scaled`].
fn ratio(amount: u64, divisor: u64) -> u64 {
    let quotient = (amount as f64 / divisor as f64).ceil();
    if quotient >= 18_446_744_073_709_551_616.0 {
        u64::MAX
    } else {
        quotient as u64
    }
}

/// The size of what `replace` gives.
fn replaced(text: Size, from: Size, to: Size) -> Size {
    let mut count = Size::fixed(0);
    let mut retained = Size::fixed(0);
    if from.min == 0 {
        count.max = text.max.saturating_add(1);
        retained.max = text.max;
    } else if to.max <= from.min {
        retained.max = text.max;
    } else {
        count.max = ratio(text.max, from.min);
    }
    if from.max == 0 {
        count.min = text.min.saturating_add(1);
        retained.min = text.min;
    } else if from.max <= to.min {
        retained.min = text.min;
    } else {
        count.min = ratio(text.min, from.max);
    }
    count.multiply(to).add(retained)
}

fn literal<'s>(value: &Value) -> Shape<'s> {
    match value {
        Value::String(text) => {
            Shape::of(Sort::String, Some(Size::fixed(text.chars().count() as u64)))
        }
        Value::Bytes(bytes) => Shape::of(Sort::Bytes, Some(Size::fixed(bytes.len() as u64))),
        Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::Uint(_)
        | Value::Double(_)
        | Value::Timestamp(_)
        | Value::Duration(_) => Shape::of(Sort::Scalar, Some(Size::ONE)),
        _ => Shape::UNKNOWN,
    }
}

/// Whether a value is read as one attribute: from a variable, or from what a condition
/// chooses, by its fields and entries.
fn is_attribute(node: &Node) -> bool {
    match &node.expr {
        Expr::Ident(_) | Expr::Select { .. } => true,
        Expr::Call { function, .. } => {
            matches!(function.as_str(), "_[_]" | "_[?_]" | "_?._" | "_?_:_")
        }
        _ => false,
    }
}

/// What testing for a field costs more where a condition chooses what has it.
fn branch_cost(operand: &Node) -> u64 {
    let mut root = operand;
    loop {
        match &root.expr {
            Expr::Select {
                operand,
                test: false,
                ..
            } => root = operand,
            Expr::Call { function, args, .. } => match (function.as_str(), &args[..]) {
                ("_[_]" | "_[?_]" | "_?._", [first, ..]) => root = first,
                ("_?_:_", [_, then, otherwise]) => {
                    let branch = |node: &Node| {
                        let tests = matches!(
                            node,
                            Node {
                                expr: Expr::Select { test: true, .. },
                                ..
                            }
                        );
                        if tests || !is_attribute(node) {
                            1
                        } else {
                            branch_cost(node)
                        }
                    };
                    return branch(then).max(branch(otherwise));
                }
                _ => return 0,
            },
            _ => return 0,
        }
    }
}

/// Walks an expression, with what is known of the variables in scope.
pub(crate) struct Estimator<'e, 's> {
    variables: &'e [(String, Declared<'s>)],
    root: Option<Schema<'s>>,
    /// Whether the root is a device, whose sizes are told in another way.
    device: bool,
    /// What the type checker found, if it was asked.
    types: Option<&'e Types<'s>>,
    scope: Vec<(&'e str, Shape<'s>)>,
}

impl<'e, 's> Estimator<'e, 's> {
    pub fn new(variables: &'e [(String, Declared<'s>)], types: Option<&'e Types<'s>>) -> Self {
        let root = variables
            .iter()
            .find(|(name, _)| ROOTS.contains(&name.as_str()))
            .and_then(|(_, declared)| declared.schema());
        Self {
            variables,
            root,
            device: variables
                .iter()
                .any(|(_, declared)| matches!(declared, Declared::Device(_))),
            types,
            scope: Vec::new(),
        }
    }

    /// The most the expression costs to evaluate.
    pub fn max_cost(&mut self, node: &'e Node) -> u64 {
        self.node(node).0
    }

    /// The bound the schema declares for what a path leads to. The first segment names a
    /// variable; only for a device is it looked at, any other path is read from the root.
    fn declared(&self, path: &[String]) -> Option<Size> {
        let (variable, below) = path.split_first()?;
        if self.device && variable != DEVICE {
            return None;
        }
        let mut node = self.root?;
        let mut key = false;
        for segment in below {
            if key {
                return None;
            }
            match (segment.as_str(), node.kind()) {
                ("@items" | "@values", Kind::List) => node = node.items()?,
                ("@items" | "@values", Kind::Map) => node = node.additional()?,
                ("@keys", Kind::Map) => key = true,
                ("@items" | "@values" | "@keys" | "@indices", _) => return None,
                (name, Kind::Struct) => node = node.field(name)?.schema(),
                // The attributes of a device all have one bound, whatever their names.
                (_, Kind::Map) if self.device => {
                    node = node.additional()?;
                    if !matches!(node.kind(), Kind::IntOrString) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(Size::up_to(match (key, node.kind()) {
            (true, _) if self.device && below.len() == 2 => MAX_DOMAIN_LENGTH,
            (true, _) if self.device => MAX_ID_LENGTH,
            // The keys of other maps are strings without a bound of their own.
            (true, _) => 0,
            (false, Kind::Bool) if self.device => 1,
            (false, _) => max_elements(node),
        }))
    }

    fn known_size(&self, shape: &Shape<'s>) -> Option<Size> {
        let found = shape.computed.or_else(|| self.declared(&shape.path));
        match shape.sort {
            Sort::Scalar => found.or(Some(Size::ONE)),
            // A scalar has size one, anything else the size its variable was given:
            // the smaller of the two holds whichever the type is.
            Sort::Unknown => found.or_else(|| {
                let local = shape.local.map_or(1, |local| local.max.min(1));
                Some(Size::up_to(local))
            }),
            _ => found.or(shape.local),
        }
    }

    fn size(&self, shape: &Shape<'s>) -> Size {
        self.known_size(shape).unwrap_or(Size::UNKNOWN)
    }

    /// The size of what a list function's receiver holds: known only by its path.
    fn element_size(&self, list: &Shape<'s>) -> Size {
        if list.path.is_empty() {
            return Size::UNKNOWN;
        }
        self.declared(&list.step("@items")).unwrap_or(Size::UNKNOWN)
    }

    fn variable(&self, name: &str) -> Shape<'s> {
        if let Some((_, shape)) = self.scope.iter().rev().find(|(bound, _)| *bound == name) {
            return shape.clone();
        }
        let name = name.strip_prefix('.').unwrap_or(name);
        let declared = self.variables.iter().find(|(known, _)| known == name);
        let schema = declared.and_then(|(_, declared)| declared.schema());
        Shape::typed(schema, vec![name.to_owned()])
    }

    fn node(&mut self, node: &'e Node) -> (u64, Shape<'s>) {
        let (cost, mut shape) = self.untyped_node(node);
        if let Some(types) = self.types {
            if let Some(ty) = types.get(&node.id) {
                shape.sort = Sort::of_type(ty);
                shape.items = match ty {
                    Ty::Compound(Head::List, _) => {
                        ty.parts().first().map_or(Sort::Dyn, Sort::of_type)
                    }
                    _ => Sort::Unknown,
                };
            } else if shape.sort == Sort::Unknown {
                shape.sort = Sort::Dyn;
            }
        }
        (cost, shape)
    }

    fn untyped_node(&mut self, node: &'e Node) -> (u64, Shape<'s>) {
        match &node.expr {
            // The name of a type is a variable to the type checker.
            Expr::Literal(Value::Type(name)) if self.types.is_some() => {
                (1, Shape::typed(None, vec![name.to_string()]))
            }
            Expr::Literal(value) => (0, literal(value)),
            Expr::Ident(name) => (1, self.variable(name)),
            Expr::Select {
                operand: tested,
                field,
                test,
            } => {
                let (cost, operand) = self.node(tested);
                if *test {
                    let branch = self.types.map_or(0, |_| branch_cost(tested));
                    return (cost.saturating_add(branch), Shape::SCALAR);
                }
                let selected = operand.schema.and_then(|schema| match schema.kind() {
                    Kind::Struct => schema.field(field).map(Field::schema),
                    Kind::Map => schema.additional(),
                    _ => None,
                });
                let step = u64::from(
                    self.types.is_some() || matches!(operand.sort, Sort::Map | Sort::Struct),
                );
                let path = if operand.path.is_empty() {
                    Vec::new()
                } else {
                    operand.step(field)
                };
                (cost.saturating_add(step), Shape::typed(selected, path))
            }
            Expr::Call {
                function,
                target,
                args,
            } => self.call(function, target.as_deref(), args),
            Expr::List { elements, .. } => {
                let mut cost = LIST_CREATE;
                let mut items: Option<(Sort, Size)> = None;
                for element in elements {
                    let (element_cost, shape) = self.node(element);
                    cost = cost.saturating_add(element_cost);
                    let size = self.size(&shape);
                    items = Some(match items {
                        None => (shape.sort, size),
                        Some((sort, all)) if sort == shape.sort => (sort, all.union(size)),
                        Some((_, all)) => (Sort::Unknown, all.union(size)),
                    });
                }
                let (sort, item_size) = items.unwrap_or((Sort::Unknown, Size::fixed(0)));
                let size = Size::fixed(elements.len() as u64);
                let list = Shape {
                    items: sort,
                    entry: Some(Entry {
                        list: true,
                        key: Size::ONE,
                        value: item_size,
                        shown: true,
                    }),
                    ..Shape::of(Sort::List, Some(size))
                };
                (cost, list)
            }
            Expr::Map(entries) => {
                let mut cost = MAP_CREATE;
                let mut sizes: Option<(Size, Size)> = None;
                for entry in entries {
                    let (key_cost, key) = self.node(&entry.key);
                    let (value_cost, value) = self.node(&entry.value);
                    cost = cost.saturating_add(key_cost).saturating_add(value_cost);
                    let (key, value) = (self.size(&key), self.size(&value));
                    sizes = Some(match sizes {
                        None => (key, value),
                        Some((keys, values)) => (keys.union(key), values.union(value)),
                    });
                }
                let (key, value) = sizes.unwrap_or((Size::fixed(0), Size::fixed(0)));
                let shape = Shape {
                    entry: Some(Entry {
                        list: false,
                        key,
                        value,
                        shown: true,
                    }),
                    ..Shape::of(Sort::Map, Some(Size::fixed(entries.len() as u64)))
                };
                (cost, shape)
            }
            Expr::Struct { fields, .. } => {
                let mut cost = STRUCT_CREATE;
                for field in fields {
                    cost = cost.saturating_add(self.node(&field.value).0);
                }
                (cost, Shape::UNKNOWN)
            }
            Expr::Comprehension(comprehension) => self.comprehension(comprehension),
        }
    }

    fn call(
        &mut self,
        function: &str,
        target: Option<&'e Node>,
        args: &'e [Node],
    ) -> (u64, Shape<'s>) {
        let mut costs = Vec::with_capacity(args.len());
        let mut shapes = Vec::with_capacity(args.len());
        for arg in args {
            let (cost, shape) = self.node(arg);
            costs.push(cost);
            shapes.push(shape);
        }
        let operands = costs.iter().copied().fold(0, u64::saturating_add);
        match (function, &shapes[..]) {
            ("dyn", [shape]) if target.is_none() => {
                let unwrapped = Shape {
                    computed: self.known_size(shape),
                    entry: shape.entry,
                    ..Shape::UNKNOWN
                };
                return (operands.saturating_add(1), unwrapped);
            }
            // Either side may decide alone; the worst case evaluates both.
            ("_&&_" | "_||_", _) => return (operands, Shape::SCALAR),
            ("_?_:_", [_, then, otherwise]) => {
                let cost = costs[0].saturating_add(costs[1].max(costs[2]));
                let chosen = Shape {
                    sort: if then.sort == otherwise.sort {
                        then.sort
                    } else {
                        Sort::Unknown
                    },
                    items: then.items.shared(otherwise.items),
                    computed: Some(self.size(then).union(self.size(otherwise))),
                    entry: Entry::union(then.entry, otherwise.entry),
                    ..Shape::UNKNOWN
                };
                return (cost, chosen);
            }
            ("_[_]", [container, _]) => {
                let segment = if container.sort == Sort::List {
                    "@items"
                } else {
                    "@values"
                };
                let indexed = Shape {
                    computed: container.shown().map(|entry| entry.value),
                    ..Shape::typed(container.held(), container.step(segment))
                };
                let sort = match (indexed.sort, container.sort) {
                    (Sort::Unknown, Sort::List) => container.items,
                    (sort, _) => sort,
                };
                return (operands.saturating_add(1), Shape { sort, ..indexed });
            }
            _ => {}
        }
        let receiver = target.map(|target| self.node(target));
        let estimate = self.function(
            function,
            receiver.as_ref().map(|(_, shape)| shape),
            &shapes,
            args,
        );
        let cost = receiver
            .as_ref()
            .map_or(0, |(cost, _)| *cost)
            .saturating_add(operands)
            .saturating_add(estimate.cost);
        let sort = estimate.sort.unwrap_or_else(|| {
            if SCALAR_RESULTS.contains(&function) {
                Sort::Scalar
            } else if STRING_RESULTS.contains(&function) {
                Sort::String
            } else if OPAQUE_RESULTS.contains(&function) {
                Sort::Opaque
            } else {
                Sort::Unknown
            }
        });
        let result = Shape {
            items: estimate.items,
            entry: estimate.item_size.map(|value| Entry {
                list: true,
                key: Size::ONE,
                value,
                shown: estimate.shown,
            }),
            ..Shape::of(sort, estimate.size)
        };
        (cost, result)
    }

    /// The estimate of one call. `target` and `args` are the shapes of its operands,
    /// `nodes` the argument expressions. The Kubernetes estimator goes by function
    /// name alone, cel-go's by overload.
    fn function(
        &self,
        function: &str,
        target: Option<&Shape<'s>>,
        args: &[Shape<'s>],
        nodes: &[Node],
    ) -> Call {
        let size = |shape: &Shape<'s>| self.size(shape);
        let arg = |index: usize| args.get(index).map_or(Size::UNKNOWN, size);
        let sort = |index: usize| args.get(index).map_or(Sort::Unknown, |shape| shape.sort);
        match (function, target, args.len()) {
            ("sets.contains" | "sets.intersects" | "sets.equivalent", None, 2) => {
                let factor = if function == "sets.equivalent" {
                    2.0
                } else {
                    1.0
                };
                let pairs = arg(0).multiply(arg(1)).max;
                Call::cost(scaled(pairs, factor).saturating_add(1))
            }
            ("check", ..) => Call::cost(AUTHORIZATION_CHECK),
            ("fieldSelector" | "labelSelector", _, 1) => {
                // A selector is parsed into a list of requirements, each a struct
                // with a list of values, and at most one for every two characters.
                let length = arg(0).max;
                let requirements = scaled(length, 0.5);
                Call::cost(
                    LIST_CREATE
                        .saturating_add(traversal(length))
                        .saturating_add(scaled(requirements, (LIST_CREATE + STRUCT_CREATE) as f64)),
                )
            }
            ("value", Some(optional), 0) => Call {
                sort: Some(optional.sort),
                ..Call::cost(1)
            },
            (
                "isSorted" | "sum" | "max" | "min" | "indexOf" | "lastIndexOf" | "includes",
                Some(list),
                _,
            ) => {
                let count = size(list).max;
                let cost = if matches!(list.sort, Sort::List | Sort::Map) {
                    let per_item = if list.sort == Sort::List && list.items.is_text() {
                        traversal(self.element_size(list).max).saturating_add(1)
                    } else {
                        1
                    };
                    count.saturating_mul(per_item)
                } else if function == "includes" {
                    count
                } else {
                    traversal(count)
                };
                let scalar = list.sort == Sort::List && list.items == Sort::Scalar;
                Call {
                    sort: (scalar && matches!(function, "sum" | "max" | "min"))
                        .then_some(Sort::Scalar),
                    ..Call::cost(cost)
                }
            }
            ("url", None, 1) => Call::sized(traversal(arg(0).max), Sort::Url, arg(0)),
            ("jsonpatch.escapeKey", None, 1) => {
                Call::sized(traversal(arg(0).max), Sort::String, arg(0))
            }
            ("lowerAscii" | "upperAscii" | "substring" | "trim", Some(text), _) => {
                Call::sized(traversal(size(text).max), Sort::String, size(text))
            }
            ("replace", Some(text), 2..) => {
                let text = size(text);
                Call::sized(
                    scaled(text.max, 2.0 * STRING_TRAVERSAL),
                    Sort::String,
                    replaced(text, arg(0), arg(1)),
                )
            }
            ("split", Some(text), _) => {
                let text = size(text);
                let pieces = Size::up_to(match nodes.get(1).map(|node| &node.expr) {
                    // A negative limit stands for none.
                    Some(Expr::Literal(Value::Int(limit))) => {
                        u64::try_from(*limit).unwrap_or(u64::MAX)
                    }
                    _ => text.max,
                });
                Call {
                    items: Sort::String,
                    item_size: Some(Size::up_to(text.max)),
                    ..Call::sized(scaled(text.max, 2.0 * STRING_TRAVERSAL), Sort::List, pieces)
                }
            }
            ("join", Some(list), _) => {
                let count = size(list);
                let mut joined = if matches!(list.sort, Sort::List | Sort::Map) {
                    count.multiply(self.element_size(list))
                } else {
                    Size::fixed(0)
                };
                if !args.is_empty() {
                    let separators = Size {
                        min: count.min.saturating_sub(1),
                        max: count.max.saturating_sub(1),
                    };
                    joined = joined.add(arg(0).multiply(separators));
                }
                Call::sized(traversal(joined.max), Sort::String, joined)
            }
            ("find" | "findAll", Some(text), 1..) => {
                let text = size(text);
                let cost = traversal(text.max.saturating_add(1))
                    .saturating_mul(scaled(arg(0).max, REGEX_LENGTH));
                let found = Size::up_to(text.max);
                if function == "findAll" {
                    Call {
                        items: Sort::String,
                        item_size: Some(found),
                        ..Call::sized(cost, Sort::List, found)
                    }
                } else {
                    Call::sized(cost, Sort::String, found)
                }
            }
            ("ip", Some(_), 0) => Call::cost(1),
            (
                "cidr" | "isIP" | "isCIDR" | "ip" | "quantity" | "isQuantity" | "semver"
                | "isSemver",
                _,
                1..,
            ) => Call::cost(traversal(arg(0).max)),
            ("ip.isCanonical", _, 1..) => Call::cost(scaled(arg(0).max, 2.0 * STRING_TRAVERSAL)),
            ("containsIP" | "containsCIDR", _, 1..) => {
                // Two addresses of at most sixteen bytes are compared; a network adds
                // its own address and the prefix.
                let compared = if function == "containsIP" { 4 } else { 7 };
                let parsed = match sort(0) {
                    Sort::String | Sort::Dyn => traversal(arg(0).max),
                    _ => 0,
                };
                Call::cost(parsed.saturating_add(compared))
            }
            ("validate", _, 1..) => Call::cost(scaled(
                traversal(arg(0).max),
                MAX_FORMAT_REGEX * REGEX_LENGTH,
            )),
            ("format.named", ..) => Call {
                sort: Some(Sort::Format),
                ..Call::cost(1)
            },
            (
                "getScheme" | "getHostname" | "getHost" | "getPort" | "getEscapedPath" | "getQuery",
                Some(url),
                _,
            ) => {
                let url = size(url);
                let result = if function == "getEscapedPath" {
                    url.multiply(Size { min: 1, max: 3 })
                } else {
                    url
                };
                let sort = if function == "getQuery" {
                    Sort::Map
                } else {
                    Sort::String
                };
                Call::sized(1, sort, result)
            }
            ("_==_", None, 2) if sort(0) == sort(1) && sort(0) == Sort::Opaque => Call::cost(1),
            ("_==_", None, 2) if sort(0) == sort(1) && sort(0) == Sort::Format => {
                Call::cost(traversal(MAX_FORMAT_SIZE))
            }
            ("_==_", None, 2) if sort(0) == sort(1) && sort(0) == Sort::Url => {
                let known = self.known_size(&args[1]).map_or(1, |size| size.max);
                Call::cost(traversal(known))
            }
            ("slice", Some(list), 2) => {
                let start = literal_count(nodes.first(), 0);
                let end = literal_count(nodes.get(1), size(list).max);
                let length = end.saturating_sub(start);
                Call::list(length, Size::fixed(length), list.items)
            }
            ("lists.range", None, 1) => {
                let length = literal_count(nodes.first(), u64::MAX);
                Call::list(length, Size::fixed(length), Sort::Scalar)
            }
            ("reverse", Some(list), 0) => Call::list(size(list).max, size(list), list.items),
            ("flatten", Some(list), 0 | 1) => {
                let depth = if args.is_empty() {
                    1
                } else {
                    literal_count(nodes.first(), u64::MAX)
                };
                let length = size(list);
                Call::list(scaled(length.max, depth as f64), length, Sort::Unknown)
            }
            ("distinct", Some(list), 0) => {
                let pairs = size(list).multiply(size(list));
                Call::list(scaled(pairs.max, 2.0), pairs, list.items)
            }
            ("sort", Some(list), 0) | ("@sortByAssociatedKeys", Some(list), 1) => {
                let keys = if function == "sort" { list } else { &args[0] };
                let pairs = size(keys).multiply(size(keys));
                let may_be_text = keys.items.may_be_text() || keys.sort == Sort::Dyn;
                let factor = if may_be_text { 2.1 } else { 2.0 };
                Call::list(scaled(pairs.max, factor), pairs, list.items)
            }
            ("format", Some(text), _) => Call::cost(traversal(size(text).max)),
            ("bytes", None, 1) if matches!(sort(0), Sort::String | Sort::Dyn) => {
                let text = arg(0);
                let grown = Size {
                    min: text.min,
                    max: text.max.saturating_mul(4),
                };
                let least = u64::from(sort(0) == Sort::Dyn);
                Call::sized(traversal(text.max).max(least), Sort::Bytes, grown)
            }
            ("bytes", None, 1) => Call {
                sort: Some(Sort::Bytes),
                ..Call::cost(1)
            },
            ("string", None, 1) if matches!(sort(0), Sort::Bytes | Sort::Dyn) => {
                let bytes = arg(0);
                let shrunk = Size {
                    min: scaled(bytes.min, 0.25),
                    max: bytes.max,
                };
                let least = u64::from(sort(0) == Sort::Dyn);
                Call::sized(traversal(bytes.max).max(least), Sort::String, shrunk)
            }
            // Whatever it is, its text is not said to be longer.
            ("string", None, 1) if sort(0) == Sort::Unknown => {
                Call::sized(1, Sort::String, Size::up_to(arg(0).max))
            }
            ("strings.quote", None, 1) => {
                let text = arg(0);
                let quoted = Size {
                    min: text.min.saturating_add(2),
                    max: text.max.saturating_mul(2).saturating_add(2),
                };
                Call::sized(traversal(text.max), Sort::String, quoted)
            }
            ("startsWith" | "endsWith", Some(_), 1) => Call::cost(traversal(arg(0).max)),
            ("@in", None, 2) if sort(1) == Sort::List => Call::cost(arg(1).max),
            ("@in", None, 2) if sort(1) == Sort::Dyn => Call::cost(arg(1).max.max(1)),
            ("matches", Some(text), 1) => Call::cost(
                traversal(size(text).max.saturating_add(1))
                    .saturating_mul(scaled(arg(0).max, REGEX_LENGTH)),
            ),
            ("matches", None, 2) => Call::cost(
                traversal(arg(0).max.saturating_add(1))
                    .saturating_mul(scaled(arg(1).max, REGEX_LENGTH)),
            ),
            ("contains", Some(text), 1) => {
                Call::cost(traversal(size(text).max).saturating_mul(traversal(arg(0).max)))
            }
            ("_+_", None, 2) => {
                let sum = arg(0).add(arg(1));
                let (cost, joined) = match (sort(0), sort(1)) {
                    (Sort::List, _) | (_, Sort::List) => (1, Sort::List),
                    (Sort::String, _) | (_, Sort::String) => (traversal(sum.max), Sort::String),
                    (Sort::Bytes, _) | (_, Sort::Bytes) => (traversal(sum.max), Sort::Bytes),
                    (Sort::Scalar, Sort::Scalar) => {
                        return Call {
                            sort: Some(Sort::Scalar),
                            ..Call::cost(1)
                        };
                    }
                    (Sort::Dyn, Sort::Dyn) => (traversal(sum.max).max(1), Sort::Dyn),
                    _ => return Call::cost(1),
                };
                let entries = Entry::union(args[0].entry, args[1].entry);
                Call {
                    items: args[0].items.shared(args[1].items),
                    item_size: entries.map(|entry| entry.value),
                    shown: entries.is_some_and(|entry| entry.shown),
                    ..Call::sized(cost, joined, sum)
                }
            }
            ("_==_" | "_!=_", None, 2) => Call::cost(traversal(arg(0).max.min(arg(1).max))),
            ("_<_" | "_<=_" | "_>_" | "_>=_", None, 2)
                if sort(0).is_text() || sort(1).is_text() =>
            {
                Call::cost(traversal(arg(0).max.min(arg(1).max)))
            }
            ("_<_" | "_<=_" | "_>_" | "_>=_", None, 2)
                if sort(0) == Sort::Dyn && sort(1) == Sort::Dyn =>
            {
                Call::cost(traversal(arg(0).max.min(arg(1).max)).max(1))
            }
            _ => Call::cost(1),
        }
    }

    fn comprehension(&mut self, c: &'e Comprehension) -> (u64, Shape<'s>) {
        let (range_cost, range) = self.node(&c.range);
        let (initial_cost, initial) = self.node(&c.accu_init);
        let mut cost = range_cost.saturating_add(initial_cost);
        let base = self.scope.len();
        let accumulator = Shape {
            computed: None,
            local: self.known_size(&initial),
            ..initial.clone()
        };
        self.scope.push((c.accu_var.as_str(), accumulator));
        let binds = matches!(&c.range.expr, Expr::List { elements, .. } if elements.is_empty())
            && matches!(c.condition.expr, Expr::Literal(Value::Bool(false)))
            && !ACCUMULATORS.contains(&c.accu_var.as_str());
        if binds {
            let (result_cost, result) = self.node(&c.result);
            self.scope.truncate(base);
            // Not where the result is the bound variable itself.
            let named = matches!(&c.result.expr, Expr::Ident(name) if *name == c.accu_var);
            let entry = result.entry.map(|entry| Entry {
                shown: entry.shown && !named,
                ..entry
            });
            let bound = Shape {
                computed: self.known_size(&result),
                entry,
                path: Vec::new(),
                schema: None,
                local: None,
                ..result
            };
            return (cost.saturating_add(result_cost), bound);
        }

        // Whether the range counts as a list decides what its variable stands for.
        let listed = range
            .entry
            .map_or(range.sort == Sort::List, |entry| entry.list);
        let held = Shape::typed(
            range.held(),
            range.step(if listed { "@items" } else { "@values" }),
        );
        let value = Shape {
            sort: match (held.sort, listed) {
                (Sort::Unknown, true) => range.items,
                (sort, _) => sort,
            },
            local: range.shown().map(|entry| entry.value),
            ..held
        };
        let key = Shape {
            path: range.step(if listed { "@indices" } else { "@keys" }),
            local: range.shown().map(|entry| entry.key),
            ..Shape::of(
                match (listed, range.sort) {
                    (true, _) => Sort::Scalar,
                    (false, Sort::Map) => Sort::String,
                    (false, _) => Sort::Unknown,
                },
                None,
            )
        };
        match &c.iter_var2 {
            Some(second) => {
                self.scope.push((c.iter_var.as_str(), key));
                self.scope.push((second.as_str(), value));
            }
            None if listed => self.scope.push((c.iter_var.as_str(), value)),
            None => self.scope.push((c.iter_var.as_str(), key)),
        }
        let (condition_cost, _) = self.node(&c.condition);
        let (step_cost, step) = self.node(&c.step);
        self.scope.truncate(base + 1);
        let (result_cost, _) = self.node(&c.result);
        self.scope.truncate(base);

        let count = self.size(&range);
        let looped = count
            .max
            .saturating_mul(step_cost.saturating_add(condition_cost));
        cost = cost.saturating_add(result_cost).saturating_add(looped);
        let result = match &c.accu_init.expr {
            Expr::Literal(_) => Shape::of(initial.sort, self.known_size(&initial)),
            Expr::List { .. } | Expr::Map(_) => Shape {
                items: step.items,
                entry: step.entry,
                ..Shape::of(initial.sort, Some(count))
            },
            _ => Shape::UNKNOWN,
        };
        (cost, result)
    }
}
