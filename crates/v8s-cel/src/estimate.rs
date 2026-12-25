//! The worst-case cost of an expression before it runs: what cel-go's checker estimates
//! with the Kubernetes size and call estimators. Sizes come from the schemas of the
//! declared variables; a string, list or map without a declared bound is as large as a
//! request allows.

use v8s_api::schema::{Kind, Schema};

use crate::ast::{Comprehension, Expr, Node};
use crate::check::Declared;
use crate::value::Value;

/// Bytes the largest request body has.
const MAX_REQUEST_SIZE: u64 = 3 * 1024 * 1024;

const LIST_CREATE: u64 = 10;
const MAP_CREATE: u64 = 30;
const STRUCT_CREATE: u64 = 40;
const AUTHORIZATION_CHECK: u64 = 350_000;
/// The longest regular expression a named format stands for.
const MAX_FORMAT_REGEX: u64 = 128;
const MAX_FORMAT_SIZE: u64 = 64;

/// The accumulator names of the comprehension macros; `cel.bind` uses its own.
const ACCUMULATORS: [&str; 2] = ["__result__", "@result"];

/// `ceil(amount × numerator / denominator)`.
fn scaled(amount: u64, numerator: u64, denominator: u64) -> u64 {
    let product = u128::from(amount) * u128::from(numerator);
    u64::try_from(product.div_ceil(u128::from(denominator))).unwrap_or(u64::MAX)
}

/// The cost of walking that much of a string.
fn traversal(size: u64) -> u64 {
    scaled(size, 1, 10)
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

/// What kind of value an expression gives, as far as costs depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sort {
    Unknown,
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

/// What is known of an expression's value without running it.
#[derive(Debug, Clone)]
struct Shape<'s> {
    sort: Sort,
    size: Option<Size>,
    schema: Option<Schema<'s>>,
    /// What a list holds, or a map as values.
    items: Option<Box<Self>>,
    keys: Option<Box<Self>>,
}

impl<'s> Shape<'s> {
    const UNKNOWN: Self = Self::sized(Sort::Unknown, None);
    const SCALAR: Self = Self::sized(Sort::Scalar, Some(Size::ONE));

    const fn sized(sort: Sort, size: Option<Size>) -> Self {
        Self {
            sort,
            size,
            schema: None,
            items: None,
            keys: None,
        }
    }

    fn list(size: Size, items: Self) -> Self {
        Self {
            items: Some(Box::new(items)),
            ..Self::sized(Sort::List, Some(size))
        }
    }

    fn of(schema: Schema<'s>) -> Self {
        let bound = Some(Size::up_to(max_elements(schema)));
        let (sort, size) = match schema.kind() {
            Kind::Struct => (Sort::Struct, bound),
            Kind::Map => (Sort::Map, bound),
            Kind::List => (Sort::List, bound),
            Kind::Bytes => (Sort::Bytes, bound),
            Kind::String => match schema.validation().format() {
                Some("date" | "date-time" | "duration") => (Sort::Scalar, bound),
                _ => (Sort::String, bound),
            },
            Kind::Bool | Kind::Int32 | Kind::Int64 | Kind::Double => (Sort::Scalar, bound),
            Kind::IntOrString => (Sort::Unknown, bound),
            _ => (Sort::Unknown, None),
        };
        Self {
            schema: Some(schema),
            ..Self::sized(sort, size)
        }
    }

    fn size(&self) -> Size {
        self.size.unwrap_or(Size::UNKNOWN)
    }

    fn is_text(&self) -> bool {
        matches!(self.sort, Sort::String | Sort::Bytes)
    }

    /// What a list holds, or a map as values.
    fn items(&self) -> Self {
        let declared = self.schema.and_then(|schema| match schema.kind() {
            Kind::List => schema.items(),
            Kind::Map => schema.additional(),
            _ => None,
        });
        match (declared, &self.items) {
            (Some(schema), _) => Self::of(schema),
            (None, Some(items)) => (**items).clone(),
            (None, None) => Self::UNKNOWN,
        }
    }

    /// The keys of a map, or the indices of a list.
    fn keys(&self) -> Self {
        match (self.schema.map(Schema::kind), &self.keys) {
            // The estimator has no bound for the keys of a declared map.
            (Some(Kind::Map), _) => Self::sized(Sort::String, Some(Size::fixed(0))),
            (Some(Kind::List), _) => Self::SCALAR,
            (_, Some(keys)) => (**keys).clone(),
            _ if self.sort == Sort::List => Self::SCALAR,
            _ => Self::UNKNOWN,
        }
    }

    fn union(&self, other: &Self) -> Self {
        let both = |a: &Option<Box<Self>>, b: &Option<Box<Self>>| match (a, b) {
            (Some(a), Some(b)) => Some(Box::new(a.union(b))),
            _ => None,
        };
        Self {
            sort: if self.sort == other.sort {
                self.sort
            } else {
                Sort::Unknown
            },
            size: Some(self.size().union(other.size())),
            schema: self.schema.filter(|schema| other.schema == Some(*schema)),
            items: both(&self.items, &other.items),
            keys: both(&self.keys, &other.keys),
        }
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
        Kind::String => match validation.format() {
            Some("duration" | "date-time") => 32,
            Some("date") => 12,
            _ => match bound(validation.max_length()) {
                Some(length) => length.saturating_mul(4),
                None => validation
                    .enumeration()
                    .map(|value| value.len() as u64)
                    .max()
                    .unwrap_or(largest),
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

const STRING_RESULTS: &[&str] = &["string", "charAt", "format", "reason", "error", "getPort"];

const OPAQUE_RESULTS: &[&str] = &["ip", "cidr", "masked", "quantity", "add", "sub", "semver"];

/// What a call costs beyond its operands, and what is known of its result.
struct Call<'s> {
    cost: u64,
    result: Option<Shape<'s>>,
}

impl<'s> Call<'s> {
    const fn cost(cost: u64) -> Self {
        Self { cost, result: None }
    }

    fn with(cost: u64, result: Shape<'s>) -> Self {
        Self {
            cost,
            result: Some(result),
        }
    }
}

fn literal_count(node: Option<&Node>, otherwise: u64) -> u64 {
    match node.map(|node| &node.expr) {
        Some(Expr::Literal(Value::Int(count))) => u64::try_from(*count).unwrap_or(0),
        _ => otherwise,
    }
}

fn list_call<'s>(numerator: u64, denominator: u64, size: Size, items: Shape<'s>) -> Call<'s> {
    let cost = scaled(size.max, numerator, denominator)
        .saturating_add(1)
        .saturating_add(LIST_CREATE);
    Call::with(cost, Shape::list(size, items))
}

/// How many replacements `replace` makes at most and at least, and what stays.
fn replaced(text: Size, from: Size, to: Size) -> Size {
    let mut count = Size::fixed(0);
    let mut retained = Size::fixed(0);
    if from.min == 0 {
        count.max = text.max.saturating_add(1);
        retained.max = text.max;
    } else if to.max <= from.min {
        retained.max = text.max;
    } else {
        count.max = text.max.div_ceil(from.min);
    }
    if from.max == 0 {
        count.min = text.min.saturating_add(1);
        retained.min = text.min;
    } else if from.max <= to.min {
        retained.min = text.min;
    } else {
        count.min = text.min.div_ceil(from.max);
    }
    count.multiply(to).add(retained)
}

/// The estimate of one call. `target` and `args` are the shapes of its operands,
/// `nodes` the argument expressions.
fn call<'s>(
    function: &str,
    target: Option<&Shape<'s>>,
    args: &[Shape<'s>],
    nodes: &[Node],
) -> Call<'s> {
    let arg = |index: usize| args.get(index).map_or(Size::UNKNOWN, Shape::size);
    let string = |size: Size| Shape::sized(Sort::String, Some(size));
    // What is charged where the operand may or may not be text.
    let maybe_text = |shape: &Shape<'s>, text: u64| match shape.sort {
        Sort::String | Sort::Bytes => text,
        Sort::Unknown => text.max(1),
        _ => 1,
    };
    match (function, target, args.len()) {
        ("check", ..) => Call::cost(AUTHORIZATION_CHECK),
        (
            "isSorted" | "sum" | "max" | "min" | "indexOf" | "lastIndexOf" | "includes",
            Some(list),
            _,
        ) => {
            let size = list.size();
            let cost = if matches!(list.sort, Sort::List | Sort::Map) {
                let item = if list.sort == Sort::List {
                    list.items()
                } else {
                    list.keys()
                };
                let per_item = if item.is_text() {
                    traversal(item.size().max).saturating_add(1)
                } else {
                    1
                };
                size.max.saturating_mul(per_item)
            } else if function == "includes" {
                size.max
            } else {
                traversal(size.max)
            };
            Call::cost(cost)
        }
        ("url", None, 1) => {
            Call::with(traversal(arg(0).max), Shape::sized(Sort::Url, Some(arg(0))))
        }
        ("jsonpatch.escapeKey", None, 1) => Call::with(traversal(arg(0).max), string(arg(0))),
        ("lowerAscii" | "upperAscii" | "substring" | "trim", Some(text), _) => {
            Call::with(traversal(text.size().max), string(text.size()))
        }
        ("replace", Some(text), 2..) => {
            let size = text.size();
            Call::with(
                scaled(size.max, 2, 10),
                string(replaced(size, arg(0), arg(1))),
            )
        }
        ("split", Some(text), _) => {
            let size = text.size();
            let pieces = Size::up_to(literal_count(nodes.get(1), size.max));
            Call::with(
                scaled(size.max, 2, 10),
                Shape::list(pieces, string(Size::up_to(size.max))),
            )
        }
        ("join", Some(list), _) => {
            let count = list.size();
            let mut size = if list.sort == Sort::List {
                count.multiply(list.items().size())
            } else {
                Size::fixed(0)
            };
            if !args.is_empty() {
                let separators = Size {
                    min: count.min.saturating_sub(1),
                    max: count.max.saturating_sub(1),
                };
                size = size.add(arg(0).multiply(separators));
            }
            Call::with(traversal(size.max), string(size))
        }
        ("find" | "findAll", Some(text), 1..) => {
            let size = text.size();
            let cost =
                traversal(size.max.saturating_add(1)).saturating_mul(scaled(arg(0).max, 1, 4));
            let found = string(Size::up_to(size.max));
            let result = if function == "findAll" {
                Shape::list(Size::up_to(size.max), found)
            } else {
                found
            };
            Call::with(cost, result)
        }
        ("ip", Some(_), 0) => Call::cost(1),
        (
            "cidr" | "isIP" | "isCIDR" | "ip" | "quantity" | "isQuantity" | "semver" | "isSemver",
            _,
            1..,
        ) => Call::cost(traversal(arg(0).max)),
        ("ip.isCanonical", _, 1..) => Call::cost(scaled(arg(0).max, 2, 10)),
        ("containsIP" | "containsCIDR", _, 1..) => {
            // Two addresses of at most sixteen bytes are compared; a network adds its
            // own address and the prefix.
            let compared = if function == "containsIP" { 4 } else { 7 };
            let parsed = match args[0].sort {
                Sort::Opaque => 0,
                _ => traversal(arg(0).max),
            };
            Call::cost(compared + parsed)
        }
        ("validate", _, 1..) => {
            Call::cost(traversal(arg(0).max).saturating_mul(MAX_FORMAT_REGEX / 4))
        }
        ("format.named", ..) => Call::with(1, Shape::sized(Sort::Format, None)),
        (
            "getScheme" | "getHostname" | "getHost" | "getPort" | "getEscapedPath" | "getQuery",
            Some(url),
            _,
        ) => {
            let size = url.size();
            let size = if function == "getEscapedPath" {
                size.multiply(Size { min: 1, max: 3 })
            } else {
                size
            };
            let sort = if function == "getQuery" {
                Sort::Map
            } else {
                Sort::String
            };
            Call::with(1, Shape::sized(sort, Some(size)))
        }
        ("_==_", None, 2) if args[0].sort == args[1].sort && args[0].sort == Sort::Opaque => {
            Call::cost(1)
        }
        ("_==_", None, 2) if args[0].sort == args[1].sort && args[0].sort == Sort::Format => {
            Call::cost(traversal(MAX_FORMAT_SIZE))
        }
        ("_==_", None, 2) if args[0].sort == args[1].sort && args[0].sort == Sort::Url => {
            Call::cost(traversal(args[1].size.map_or(1, |size| size.max)))
        }
        ("slice", Some(list), 2) => {
            let start = literal_count(nodes.first(), 0);
            let end = literal_count(nodes.get(1), list.size().max);
            list_call(1, 1, Size::fixed(end.saturating_sub(start)), list.items())
        }
        ("lists.range", None, 1) => list_call(
            1,
            1,
            Size::fixed(literal_count(nodes.first(), u64::MAX)),
            Shape::SCALAR,
        ),
        ("reverse", Some(list), 0) => list_call(1, 1, list.size(), list.items()),
        ("flatten", Some(list), 0 | 1) => {
            let depth = if args.is_empty() {
                1
            } else {
                literal_count(nodes.first(), u64::MAX)
            };
            list_call(depth, 1, list.size(), Shape::UNKNOWN)
        }
        ("distinct", Some(list), 0) => {
            let size = list.size();
            list_call(2, 1, size.multiply(size), list.items())
        }
        ("sort", Some(list), 0) | ("@sortByAssociatedKeys", Some(list), 1) => {
            let (size, keys) = if function == "sort" {
                (list.size(), list.items())
            } else {
                (arg(0), args[0].items())
            };
            let numerator = if keys.is_text() || keys.sort == Sort::Unknown {
                21
            } else {
                20
            };
            list_call(numerator, 10, size.multiply(size), list.items())
        }
        ("format", Some(text), _) => Call::cost(traversal(text.size().max)),
        ("bytes", None, 1) => {
            let size = arg(0);
            let cost = match args[0].sort {
                Sort::String => traversal(size.max),
                Sort::Unknown => traversal(size.max).max(1),
                _ => 1,
            };
            let grown = Size {
                min: size.min,
                max: size.max.saturating_mul(4),
            };
            Call::with(cost, Shape::sized(Sort::Bytes, Some(grown)))
        }
        ("string", None, 1) if matches!(args[0].sort, Sort::Bytes | Sort::Unknown) => {
            let size = arg(0);
            let shrunk = Size {
                min: size.min / 4,
                max: size.max,
            };
            Call::with(maybe_text(&args[0], traversal(size.max)), string(shrunk))
        }
        ("strings.quote", None, 1) => {
            let size = arg(0);
            let quoted = Size {
                min: size.min.saturating_add(2),
                max: size.max.saturating_mul(2).saturating_add(2),
            };
            Call::with(traversal(size.max), string(quoted))
        }
        ("startsWith" | "endsWith", _, 1) => Call::cost(traversal(arg(0).max)),
        ("@in", None, 2) => Call::cost(match args[1].sort {
            Sort::List => arg(1).max,
            Sort::Unknown => arg(1).max.max(1),
            _ => 1,
        }),
        ("matches", Some(text), 1) => Call::cost(
            traversal(text.size().max.saturating_add(1)).saturating_mul(scaled(arg(0).max, 1, 4)),
        ),
        ("contains", Some(text), 1) => {
            Call::cost(traversal(text.size().max).saturating_mul(traversal(arg(0).max)))
        }
        ("_+_", None, 2) => {
            let size = arg(0).add(arg(1));
            let joined = args[0].union(&args[1]);
            let text = traversal(size.max);
            let (cost, sort) = match (args[0].sort, args[1].sort) {
                (Sort::List, _) | (_, Sort::List) => (1, Sort::List),
                (Sort::String, _) | (_, Sort::String) => (text, Sort::String),
                (Sort::Bytes, _) | (_, Sort::Bytes) => (text, Sort::Bytes),
                (Sort::Unknown, _) | (_, Sort::Unknown) => (text.max(1), Sort::Unknown),
                _ => return Call::with(1, Shape::SCALAR),
            };
            Call::with(
                cost,
                Shape {
                    sort,
                    size: Some(size),
                    schema: None,
                    ..joined
                },
            )
        }
        ("_<_" | "_<=_" | "_>_" | "_>=_" | "_==_" | "_!=_", None, 2) => {
            let compared = traversal(arg(0).max.min(arg(1).max));
            if matches!(function, "_==_" | "_!=_") || args.iter().any(Shape::is_text) {
                Call::cost(compared)
            } else if args.iter().any(|shape| shape.sort == Sort::Unknown) {
                Call::cost(compared.max(1))
            } else {
                Call::cost(1)
            }
        }
        ("_[_]", None, 2) => Call::with(1, args[0].items()),
        ("first" | "last", Some(list), 0) => {
            let item = list.items();
            Call::with(
                1,
                Shape::sized(item.sort, item.size.filter(|_| item.sort == Sort::Scalar)),
            )
        }
        _ => Call::cost(1),
    }
}

/// Walks an expression, with what is known of the variables in scope.
pub(crate) struct Estimator<'e, 's> {
    variables: &'e [(String, Declared<'s>)],
    scope: Vec<(&'e str, Shape<'s>)>,
}

impl<'e, 's> Estimator<'e, 's> {
    pub fn new(variables: &'e [(String, Declared<'s>)]) -> Self {
        Self {
            variables,
            scope: Vec::new(),
        }
    }

    /// The most the expression costs to evaluate.
    pub fn max_cost(&mut self, node: &'e Node) -> u64 {
        self.node(node).0
    }

    fn variable(&self, name: &str) -> Shape<'s> {
        let name = name.strip_prefix('.').unwrap_or(name);
        if let Some((_, shape)) = self.scope.iter().rev().find(|(bound, _)| *bound == name) {
            return shape.clone();
        }
        let declared = self.variables.iter().find(|(known, _)| known == name);
        match declared {
            Some((_, Declared::Schema(schema))) => Shape::of(*schema),
            _ => Shape::UNKNOWN,
        }
    }

    fn node(&mut self, node: &'e Node) -> (u64, Shape<'s>) {
        match &node.expr {
            Expr::Literal(value) => (0, literal(value)),
            Expr::Ident(name) => (1, self.variable(name)),
            Expr::Select {
                operand,
                field,
                test,
            } => {
                let (cost, operand) = self.node(operand);
                if *test {
                    return (cost, Shape::SCALAR);
                }
                let selected = match operand.schema.map(|schema| (schema, schema.kind())) {
                    Some((schema, Kind::Struct)) => schema.child(field).map(Shape::of),
                    Some((schema, Kind::Map)) => schema.additional().map(Shape::of),
                    _ => None,
                };
                let step = u64::from(matches!(operand.sort, Sort::Map | Sort::Struct));
                (
                    cost.saturating_add(step),
                    selected.unwrap_or(Shape::UNKNOWN),
                )
            }
            Expr::Call {
                function,
                target,
                args,
            } => self.call(function, target.as_deref(), args),
            Expr::List { elements, .. } => {
                let mut cost = LIST_CREATE;
                let mut items: Option<Shape<'s>> = None;
                for element in elements {
                    let (element_cost, shape) = self.node(element);
                    cost = cost.saturating_add(element_cost);
                    items = Some(items.map_or_else(|| shape.clone(), |all| all.union(&shape)));
                }
                let size = Size::fixed(elements.len() as u64);
                (cost, Shape::list(size, items.unwrap_or(Shape::UNKNOWN)))
            }
            Expr::Map(entries) => {
                let mut cost = MAP_CREATE;
                let mut keys: Option<Shape<'s>> = None;
                let mut values: Option<Shape<'s>> = None;
                for entry in entries {
                    let (key_cost, key) = self.node(&entry.key);
                    let (value_cost, value) = self.node(&entry.value);
                    cost = cost.saturating_add(key_cost).saturating_add(value_cost);
                    keys = Some(keys.map_or_else(|| key.clone(), |all| all.union(&key)));
                    values = Some(values.map_or_else(|| value.clone(), |all| all.union(&value)));
                }
                let shape = Shape {
                    items: values.map(Box::new),
                    keys: keys.map(Box::new),
                    ..Shape::sized(Sort::Map, Some(Size::fixed(entries.len() as u64)))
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
                return (operands.saturating_add(1), shape.clone());
            }
            // Either side may decide alone; the worst case evaluates both.
            ("_&&_" | "_||_", _) => return (operands, Shape::SCALAR),
            ("_?_:_", [_, then, otherwise]) => {
                let cost = costs[0].saturating_add(costs[1].max(costs[2]));
                return (cost, then.union(otherwise));
            }
            _ => {}
        }
        let receiver = target.map(|target| self.node(target));
        let estimate = call(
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
        let result = estimate.result.unwrap_or_else(|| {
            if SCALAR_RESULTS.contains(&function) {
                Shape::SCALAR
            } else if STRING_RESULTS.contains(&function) {
                Shape::sized(Sort::String, None)
            } else if OPAQUE_RESULTS.contains(&function) {
                Shape::sized(Sort::Opaque, None)
            } else {
                Shape::UNKNOWN
            }
        });
        (cost, result)
    }

    fn comprehension(&mut self, c: &'e Comprehension) -> (u64, Shape<'s>) {
        let (range_cost, range) = self.node(&c.range);
        let (initial_cost, initial) = self.node(&c.accu_init);
        let mut cost = range_cost.saturating_add(initial_cost);
        let base = self.scope.len();
        self.scope.push((c.accu_var.as_str(), initial.clone()));
        let binds = matches!(&c.range.expr, Expr::List { elements, .. } if elements.is_empty())
            && matches!(c.condition.expr, Expr::Literal(Value::Bool(false)))
            && !ACCUMULATORS.contains(&c.accu_var.as_str());
        if binds {
            let (result_cost, result) = self.node(&c.result);
            self.scope.truncate(base);
            return (cost.saturating_add(result_cost), result);
        }
        match &c.iter_var2 {
            Some(second) => {
                self.scope.push((c.iter_var.as_str(), range.keys()));
                self.scope.push((second.as_str(), range.items()));
            }
            None if range.sort == Sort::List => {
                self.scope.push((c.iter_var.as_str(), range.items()));
            }
            None => self.scope.push((c.iter_var.as_str(), range.keys())),
        }
        let (condition_cost, _) = self.node(&c.condition);
        let (step_cost, step) = self.node(&c.step);
        self.scope.truncate(base + 1);
        let (result_cost, _) = self.node(&c.result);
        self.scope.truncate(base);
        let count = range.size();
        let looped = count
            .max
            .saturating_mul(step_cost.saturating_add(condition_cost));
        cost = cost.saturating_add(result_cost).saturating_add(looped);
        let result = match &c.accu_init.expr {
            Expr::Literal(_) => initial,
            Expr::List { .. } | Expr::Map(_) => Shape {
                size: Some(count),
                items: step.items.or(initial.items),
                keys: step.keys.or(initial.keys),
                ..Shape::sized(initial.sort, None)
            },
            _ => Shape::UNKNOWN,
        };
        (cost, result)
    }
}

fn literal<'s>(value: &Value) -> Shape<'s> {
    match value {
        Value::String(text) => {
            Shape::sized(Sort::String, Some(Size::fixed(text.chars().count() as u64)))
        }
        Value::Bytes(bytes) => Shape::sized(Sort::Bytes, Some(Size::fixed(bytes.len() as u64))),
        Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::Uint(_)
        | Value::Double(_)
        | Value::Timestamp(_)
        | Value::Duration(_) => Shape::SCALAR,
        _ => Shape::UNKNOWN,
    }
}
