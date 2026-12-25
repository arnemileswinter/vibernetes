//! Walks of a value along its type: validation, the set of fields a value
//! sets, merging and comparing two values, and removing fields.
//!
//! An absent value (`None`) is not the same as `null`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value};

use super::path::{PathElement, compare_values};
use super::set::Set;
use super::types::{Atom, ListAtom, MapAtom, Scalar, TypeRef};
use crate::gofmt::{print_value, quote, type_name};
use crate::status::field::NOT_LISTED;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidationError {
    pub path: String,
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{}: {}", self.path, self.message)
        }
    }
}

/// One or more errors, the first of them if there are many; never empty where it is an
/// `Err`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ValidationErrors(pub Vec<ValidationError>);

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let [only] = self.0.as_slice() {
            return only.fmt(f);
        }
        f.write_str("errors:")?;
        for error in &self.0 {
            write!(f, "\n  {error}")?;
        }
        if self.0.len() >= MAX_ERRORS {
            write!(f, "\n  {NOT_LISTED}")?;
        }
        Ok(())
    }
}

type Errors = Vec<ValidationError>;

/// With so many errors a walk ends.
const MAX_ERRORS: usize = 100;

/// Adds `more` to `errors`; whether that is enough to end the walk.
fn add(errors: &mut Errors, more: Errors) -> bool {
    errors.extend(more);
    errors.len() >= MAX_ERRORS
}

fn error(message: impl Into<String>) -> Errors {
    vec![ValidationError {
        path: String::new(),
        message: message.into(),
    }]
}

fn prefixed(mut errors: Errors, element: &PathElement) -> Errors {
    if !errors.is_empty() {
        let prefix = element.to_string();
        for error in &mut errors {
            error.path.insert_str(0, &prefix);
        }
    }
    errors
}

fn finish<T>(value: T, errors: Errors) -> Result<T, ValidationErrors> {
    if errors.is_empty() {
        Ok(value)
    } else {
        Err(ValidationErrors(errors))
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    compare_values(a, b).is_eq()
}

/// A value as messages show it when a list or map was expected.
fn shown(value: &Value) -> String {
    format!("&{{{}}}", print_value(value))
}

/// A value as messages show it when a string was expected.
fn shown_verbose(value: &Value) -> String {
    fn inner(value: &Value) -> String {
        match value {
            Value::Null => "interface {}(nil)".to_owned(),
            Value::String(s) => quote(s),
            Value::Array(items) => {
                let items: Vec<String> = items.iter().map(inner).collect();
                format!("[]interface {{}}{{{}}}", items.join(", "))
            }
            Value::Object(members) => {
                let members: Vec<String> = members
                    .iter()
                    .map(|(key, value)| format!("{}:{}", quote(key), inner(value)))
                    .collect();
                format!("map[string]interface {{}}{{{}}}", members.join(", "))
            }
            scalar => print_value(scalar),
        }
    }
    format!("&value.valueUnstructured{{Value:{}}}", inner(value))
}

enum Resolved<'a> {
    Scalar(Scalar),
    List(ListAtom<'a>),
    Map(MapAtom<'a>),
}

fn unresolved(ty: TypeRef<'_>) -> Errors {
    error(format!(
        "schema error: no type found matching: {}",
        ty.name().unwrap_or("inlined type")
    ))
}

/// The one kind an atom is handled as: a map before a scalar before a list.
fn pick<'a>(atom: Atom<'a>, ty: TypeRef<'a>) -> Result<Resolved<'a>, Errors> {
    if let Some(map) = atom.map {
        Ok(Resolved::Map(map))
    } else if let Some(scalar) = atom.scalar {
        Ok(Resolved::Scalar(scalar))
    } else if let Some(list) = atom.list {
        Ok(Resolved::List(list))
    } else {
        Err(error(match ty.name() {
            Some(name) => format!("schema error: invalid atom: named type: {name}"),
            None => "schema error: invalid atom: inlined".to_owned(),
        }))
    }
}

fn resolve<'a>(ty: TypeRef<'a>, value: Option<&Value>) -> Result<Resolved<'a>, Errors> {
    let atom = ty.resolve().ok_or_else(|| unresolved(ty))?;
    pick(atom.deduce(value), ty)
}

fn validate_scalar(scalar: Scalar, value: Option<&Value>, prefix: &str) -> Errors {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Vec::new();
    };
    let is_scalar = matches!(value, Value::Bool(_) | Value::Number(_) | Value::String(_));
    match scalar {
        Scalar::Numeric if !value.is_number() => error(format!(
            "{prefix}expected numeric (int or float), got {}",
            type_name(value)
        )),
        Scalar::String if !value.is_string() => error(format!(
            "{prefix}expected string, got {}",
            shown_verbose(value)
        )),
        Scalar::Boolean if !value.is_boolean() => {
            error(format!("{prefix}expected boolean, got {}", shown(value)))
        }
        Scalar::Untyped if !is_scalar => {
            error(format!("{prefix}expected any scalar, got {}", shown(value)))
        }
        _ => Vec::new(),
    }
}

/// The path element of an element of an associative list.
fn list_element(list: &ListAtom<'_>, child: &Value) -> Result<PathElement, String> {
    if !list.associative {
        return Err("invalid indexing of non-associative list".to_owned());
    }
    if list.keys.is_empty() {
        return match child {
            Value::Object(_) => {
                Err("associative list without keys has an element that's a map type".to_owned())
            }
            Value::Array(_) => {
                Err("not supported: associative list with lists as elements".to_owned())
            }
            Value::Null => Err(
                "associative list without keys has an element that's an explicit null".to_owned(),
            ),
            scalar => Ok(PathElement::Value(scalar.clone())),
        };
    }
    let members = match child {
        Value::Null => {
            return Err("associative list with keys may not have a null element".to_owned());
        }
        Value::Object(members) => members,
        _ => {
            return Err("associative list with keys may not have non-map elements".to_owned());
        }
    };
    let mut key = Vec::with_capacity(list.keys.len());
    for name in &list.keys {
        if let Some(value) = members.get(*name) {
            key.push(((*name).to_owned(), value.clone()));
            continue;
        }
        let default = match list.elem.resolve() {
            None => Err("invalid elementType for list"),
            Some(Atom { map: None, .. }) => Err("associative list may not have non-map types"),
            Some(Atom { map: Some(map), .. }) => Ok(map.field_default(name)),
        };
        match default {
            Err(reason) => {
                return Err(format!("couldn't find default value for {name}: {reason}"));
            }
            Ok(Some(default)) => key.push(((*name).to_owned(), default)),
            Ok(None) => {}
        }
    }
    if key.is_empty() {
        let names: Vec<String> = list.keys.iter().map(|name| quote(name)).collect();
        return Err(format!(
            "associative list with keys has an element that omits all key fields [{}] (and doesn't have default values for any key fields)",
            names.join(" ")
        ));
    }
    Ok(PathElement::key(key))
}

/// Checks that `value` fits `ty`.
pub(crate) fn validate(
    ty: TypeRef<'_>,
    value: &Value,
    allow_duplicates: bool,
) -> Result<(), ValidationErrors> {
    finish((), validate_node(ty, value, allow_duplicates))
}

fn validate_node(ty: TypeRef<'_>, value: &Value, allow_duplicates: bool) -> Errors {
    let resolved = match resolve(ty, Some(value)) {
        Ok(resolved) => resolved,
        Err(errors) => return errors,
    };
    match (resolved, value) {
        (Resolved::Scalar(scalar), _) => validate_scalar(scalar, Some(value), ""),
        (Resolved::List(_) | Resolved::Map(_), Value::Null) => Vec::new(),
        (Resolved::List(list), Value::Array(items)) => {
            let mut errors = Vec::new();
            let mut observed = BTreeSet::new();
            for (at, child) in items.iter().enumerate() {
                let element = if list.associative {
                    match list_element(&list, child) {
                        Ok(element) => element,
                        Err(reason) => {
                            errors.extend(error(format!("element {at}: {reason}")));
                            return errors;
                        }
                    }
                } else {
                    PathElement::Index(i64::try_from(at).unwrap_or(i64::MAX))
                };
                if list.associative && !observed.insert(element.clone()) && !allow_duplicates {
                    errors.extend(error(format!("duplicate entries for key {element}")));
                }
                let more = validate_node(list.elem, child, allow_duplicates);
                if add(&mut errors, prefixed(more, &element)) {
                    break;
                }
            }
            errors
        }
        (Resolved::List(_), other) => error(format!("expected list, got {}", shown(other))),
        (Resolved::Map(map), Value::Object(members)) => {
            let mut errors = Vec::new();
            for (key, child) in members {
                let element = PathElement::field(key);
                let child_type = map.child(key);
                if map.field(key).is_none() && child_type.is_empty() {
                    errors.extend(prefixed(error("field not declared in schema"), &element));
                    return errors;
                }
                let more = validate_node(child_type, child, allow_duplicates);
                if add(&mut errors, prefixed(more, &element)) {
                    break;
                }
            }
            errors
        }
        (Resolved::Map(_), other) => error(format!("expected map, got {}", shown(other))),
    }
}

/// The fields `value` sets: every scalar, every list or map owned as a
/// whole, every element of an associative list, and every empty or
/// undeclared entry of a map.
pub(crate) fn field_set(ty: TypeRef<'_>, value: &Value) -> Result<Set, ValidationErrors> {
    let mut set = Set::new();
    let (_, errors) = field_set_node(ty, value, &mut set);
    finish(set, errors)
}

/// Adds the fields below `value` to `set`; the flag says whether `value` is set as a whole.
fn field_set_node(ty: TypeRef<'_>, value: &Value, set: &mut Set) -> (bool, Errors) {
    let resolved = match resolve(ty, Some(value)) {
        Ok(resolved) => resolved,
        Err(errors) => return (false, errors),
    };
    let mut errors = Vec::new();
    match (resolved, value) {
        (Resolved::Scalar(_), _) => return (true, errors),
        (Resolved::List(list), _) if !list.associative => return (true, errors),
        (Resolved::Map(map), _) if map.atomic => return (true, errors),
        (Resolved::List(list), Value::Array(items)) => {
            let elements: Vec<Option<PathElement>> = items
                .iter()
                .map(|child| list_element(&list, child).ok())
                .collect();
            let mut seen = BTreeSet::new();
            let mut duplicates = BTreeSet::new();
            for element in elements.iter().flatten() {
                if !seen.insert(element) && duplicates.insert(element) {
                    set.insert(std::slice::from_ref(element));
                }
            }
            for (element, child) in elements.iter().zip(items) {
                let Some(element) = element.as_ref().filter(|e| !duplicates.contains(e)) else {
                    continue;
                };
                let mut below = Set::new();
                let (_, more) = field_set_node(list.elem, child, &mut below);
                set.insert_node(element, true, below);
                if add(&mut errors, more) {
                    break;
                }
            }
        }
        (Resolved::Map(map), Value::Object(members)) => {
            for (key, child) in members {
                let mut below = Set::new();
                let (whole, more) = field_set_node(map.child(key), child, &mut below);
                let empty = match child {
                    Value::Null => true,
                    Value::Object(members) => members.is_empty(),
                    _ => false,
                };
                let is_member = whole || empty || map.field(key).is_none();
                set.insert_node(&PathElement::field(key), is_member, below);
                if add(&mut errors, more) {
                    break;
                }
            }
        }
        _ => {}
    }
    (false, errors)
}

fn as_list(value: Option<&Value>) -> Option<&Vec<Value>> {
    value.and_then(Value::as_array)
}

fn as_map(value: Option<&Value>) -> Option<&Map<String, Value>> {
    value.and_then(Value::as_object)
}

/// Both sides are absent, null, of another kind, or empty.
fn both_empty<T>(lhs: Option<&T>, rhs: Option<&T>, is_empty: impl Fn(&T) -> bool) -> bool {
    lhs.is_none_or(&is_empty) && rhs.is_none_or(&is_empty)
}

/// The two atoms a pair of values is handled with: one if a side is absent
/// or both sides are of the same kind.
fn resolve_pair<'a>(
    ty: TypeRef<'a>,
    lhs: Option<&Value>,
    rhs: Option<&Value>,
) -> Result<(Option<Resolved<'a>>, Resolved<'a>), Errors> {
    if lhs.is_none() && rhs.is_none() {
        return Err(error("at least one of lhs and rhs must be provided"));
    }
    let atom = ty.resolve().ok_or_else(|| unresolved(ty))?;
    let left = atom.clone().deduce(lhs);
    let right = atom.deduce(rhs);
    if rhs.is_none() {
        Ok((None, pick(left, ty)?))
    } else if lhs.is_none() || left.shape() == right.shape() {
        Ok((None, pick(right, ty)?))
    } else {
        let first = pick(left, ty)?;
        Ok((Some(first), pick(right, ty)?))
    }
}

fn scalar_errors(scalar: Scalar, lhs: Option<&Value>, rhs: Option<&Value>) -> Errors {
    let mut left = validate_scalar(scalar, lhs, "lhs: ");
    let right = validate_scalar(scalar, rhs, "rhs: ");
    if left.is_empty() || right.is_empty() {
        return Vec::new();
    }
    left.extend(right);
    left
}

/// The elements of a list with their path elements, in order, and the value
/// found under each element: `null` where the list repeats it.
struct Indexed<'v> {
    order: Vec<PathElement>,
    values: BTreeMap<PathElement, &'v Value>,
}

static NULL: Value = Value::Null;

fn index_list<'v>(
    list: &ListAtom<'_>,
    items: Option<&'v Vec<Value>>,
    allow_duplicates: bool,
    errors: &mut Errors,
) -> Indexed<'v> {
    let mut indexed = Indexed {
        order: Vec::new(),
        values: BTreeMap::new(),
    };
    for (at, child) in items.into_iter().flatten().enumerate() {
        let element = match list_element(list, child) {
            Ok(element) => element,
            Err(reason) => {
                if add(errors, error(format!("element {at}: {reason}"))) {
                    break;
                }
                continue;
            }
        };
        match indexed.values.get_mut(&element) {
            Some(_) if !allow_duplicates => {
                if add(
                    errors,
                    error(format!("duplicate entries for key {element}")),
                ) {
                    break;
                }
                continue;
            }
            Some(found) => *found = &NULL,
            None => {
                indexed.values.insert(element.clone(), child);
            }
        }
        indexed.order.push(element);
    }
    indexed
}

/// Merges `rhs` into `lhs`: `rhs` wins wherever both set a field, and the
/// elements of associative lists keep the order of `rhs` with those only in
/// `lhs` placed before the element they preceded.
pub(crate) fn merge(ty: TypeRef<'_>, lhs: &Value, rhs: &Value) -> Result<Value, ValidationErrors> {
    let (out, errors) = merge_node(ty, Some(lhs), Some(rhs));
    finish(out.unwrap_or(Value::Null), errors)
}

fn merge_node(
    ty: TypeRef<'_>,
    lhs: Option<&Value>,
    rhs: Option<&Value>,
) -> (Option<Value>, Errors) {
    let (first, second) = match resolve_pair(ty, lhs, rhs) {
        Ok(pair) => pair,
        Err(errors) => return (None, errors),
    };
    let mut errors = Vec::new();
    if let Some(first) = first {
        errors.extend(merge_as(&first, lhs, rhs).1);
    }
    let (out, more) = merge_as(&second, lhs, rhs);
    errors.extend(more);
    (out, errors)
}

fn merge_as(
    resolved: &Resolved<'_>,
    lhs: Option<&Value>,
    rhs: Option<&Value>,
) -> (Option<Value>, Errors) {
    let leaf = || (rhs.or(lhs).cloned(), Vec::new());
    match resolved {
        Resolved::Scalar(scalar) => {
            let errors = scalar_errors(*scalar, lhs, rhs);
            if errors.is_empty() {
                leaf()
            } else {
                (None, errors)
            }
        }
        Resolved::List(list) => {
            let (left, right) = (as_list(lhs), as_list(rhs));
            if !list.associative || both_empty(left, right, Vec::is_empty) {
                return leaf();
            }
            merge_lists(list, left, right)
        }
        Resolved::Map(map) => {
            let (left, right) = (as_map(lhs), as_map(rhs));
            if map.atomic || both_empty(left, right, Map::is_empty) {
                return leaf();
            }
            let mut out = Map::new();
            let mut errors = Vec::new();
            let keys: BTreeSet<&String> = left
                .into_iter()
                .flat_map(Map::keys)
                .chain(right.into_iter().flat_map(Map::keys))
                .collect();
            for key in keys {
                let (child, more) = merge_node(
                    map.child(key),
                    left.and_then(|m| m.get(key)),
                    right.and_then(|m| m.get(key)),
                );
                if let Some(child) = child {
                    out.insert(key.clone(), child);
                }
                if add(&mut errors, prefixed(more, &PathElement::field(key))) {
                    break;
                }
            }
            ((!out.is_empty()).then_some(Value::Object(out)), errors)
        }
    }
}

fn merge_lists(
    list: &ListAtom<'_>,
    lhs: Option<&Vec<Value>>,
    rhs: Option<&Vec<Value>>,
) -> (Option<Value>, Errors) {
    let mut errors = Vec::new();
    let right = index_list(list, rhs, false, &mut errors);
    let left = index_list(list, lhs, true, &mut errors);
    if !errors.is_empty() {
        return (None, errors);
    }
    let lhs = lhs.map_or(&[][..], Vec::as_slice);

    // Errors inside elements are not reported, as in the reference
    // implementation.
    let mut out = Vec::new();
    let mut item = |l: Option<&Value>, r: Option<&Value>| {
        if let (Some(merged), _) = merge_node(list.elem, l, r) {
            out.push(merged);
        }
    };

    let mut shared = right
        .order
        .iter()
        .filter(|element| left.values.contains_key(element));
    let mut next_shared = shared.next();
    let mut merged: BTreeSet<&PathElement> = BTreeSet::new();
    let (mut l, mut r) = (0, 0);
    while l < left.order.len() || r < right.order.len() {
        if l < left.order.len() && r < right.order.len() {
            let element = &left.order[l];
            if *element == right.order[r] {
                merged.insert(element);
                item(
                    left.values.get(element).copied(),
                    right.values.get(element).copied(),
                );
                l += 1;
                r += 1;
                next_shared = shared.next();
                continue;
            }
            if right.values.contains_key(element)
                && next_shared.is_some_and(|shared| shared != element)
            {
                l += 1;
                continue;
            }
        }
        if l < left.order.len() {
            let element = &left.order[l];
            if !right.values.contains_key(element) {
                item(lhs.get(l), None);
                l += 1;
                continue;
            } else if merged.contains(element) {
                l += 1;
            }
        }
        if r < right.order.len() {
            let element = &right.order[r];
            merged.insert(element);
            item(
                left.values.get(element).copied(),
                right.values.get(element).copied(),
            );
            r += 1;
            if next_shared == Some(element) {
                next_shared = shared.next();
            }
        }
    }
    ((!out.is_empty()).then_some(Value::Array(out)), errors)
}

/// How two values of one type differ, as sets of fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Comparison {
    pub removed: Set,
    pub modified: Set,
    pub added: Set,
}

impl Comparison {
    /// Drops the fields in `fields` and everything below them.
    pub(crate) fn exclude(&mut self, fields: Option<&Set>) {
        if let Some(fields) = fields.filter(|fields| !fields.is_empty()) {
            self.removed = self.removed.recursive_difference(fields);
            self.modified = self.modified.recursive_difference(fields);
            self.added = self.added.recursive_difference(fields);
        }
    }
}

pub(crate) fn compare(
    ty: TypeRef<'_>,
    lhs: &Value,
    rhs: &Value,
) -> Result<Comparison, ValidationErrors> {
    let mut walk = Compare {
        depth: 0,
        whole: Whole::default(),
        comparison: Comparison::default(),
    };
    let errors = walk.node(ty, Some(lhs), Some(rhs));
    finish(walk.comparison, errors)
}

/// How a value differs as a whole.
#[derive(Default)]
struct Whole {
    removed: bool,
    modified: bool,
    added: bool,
}

/// The walk is at one pair of values: it holds what differs below them and how they
/// differ themselves.
struct Compare {
    depth: usize,
    whole: Whole,
    comparison: Comparison,
}

impl Compare {
    fn node(&mut self, ty: TypeRef<'_>, lhs: Option<&Value>, rhs: Option<&Value>) -> Errors {
        if self.depth > 0
            && let (Some(lhs), Some(rhs)) = (lhs, rhs)
            && values_equal(lhs, rhs)
            && ty.resolve().is_some()
        {
            return Vec::new();
        }
        let (first, second) = match resolve_pair(ty, lhs, rhs) {
            Ok(pair) => pair,
            Err(errors) => return errors,
        };
        let mut errors = Vec::new();
        if let Some(first) = first {
            errors.extend(self.handle(&first, lhs, rhs).0);
        }
        let (more, leaf) = self.handle(&second, lhs, rhs);
        errors.extend(more);
        if !leaf {
            if lhs.is_none() {
                self.whole.added = true;
            } else if rhs.is_none() {
                self.whole.removed = true;
            }
        }
        errors
    }

    fn leaf(&mut self, lhs: Option<&Value>, rhs: Option<&Value>) -> (Errors, bool) {
        match (lhs, rhs) {
            (None, _) => self.whole.added = true,
            (_, None) => self.whole.removed = true,
            (Some(lhs), Some(rhs)) => {
                if !values_equal(lhs, rhs) {
                    self.whole.modified = true;
                }
            }
        }
        (Vec::new(), true)
    }

    fn child(
        &mut self,
        element: &PathElement,
        ty: TypeRef<'_>,
        lhs: Option<&Value>,
        rhs: Option<&Value>,
    ) -> Errors {
        let above = std::mem::take(&mut self.comparison);
        let whole_above = std::mem::take(&mut self.whole);
        self.depth += 1;
        let errors = self.node(ty, lhs, rhs);
        self.depth -= 1;
        let below = std::mem::replace(&mut self.comparison, above);
        let whole = std::mem::replace(&mut self.whole, whole_above);
        let found = &mut self.comparison;
        found
            .removed
            .insert_node(element, whole.removed, below.removed);
        found
            .modified
            .insert_node(element, whole.modified, below.modified);
        found.added.insert_node(element, whole.added, below.added);
        prefixed(errors, element)
    }

    fn mark(&mut self, element: &PathElement, pick: fn(&mut Comparison) -> &mut Set) {
        pick(&mut self.comparison).insert(std::slice::from_ref(element));
    }

    /// Returns the errors and whether the node was compared as a whole.
    fn handle(
        &mut self,
        resolved: &Resolved<'_>,
        lhs: Option<&Value>,
        rhs: Option<&Value>,
    ) -> (Errors, bool) {
        match resolved {
            Resolved::Scalar(scalar) => {
                let errors = scalar_errors(*scalar, lhs, rhs);
                if errors.is_empty() {
                    self.leaf(lhs, rhs)
                } else {
                    (errors, false)
                }
            }
            Resolved::List(list) => {
                let (left, right) = (as_list(lhs), as_list(rhs));
                if !list.associative || both_empty(left, right, Vec::is_empty) {
                    return self.leaf(lhs, rhs);
                }
                (self.lists(list, left, right), false)
            }
            Resolved::Map(map) => {
                let (left, right) = (as_map(lhs), as_map(rhs));
                if map.atomic || both_empty(left, right, Map::is_empty) {
                    return self.leaf(lhs, rhs);
                }
                let keys: BTreeSet<&String> = left
                    .into_iter()
                    .flat_map(Map::keys)
                    .chain(right.into_iter().flat_map(Map::keys))
                    .collect();
                let mut errors = Vec::new();
                for key in keys {
                    let more = self.child(
                        &PathElement::field(key),
                        map.child(key),
                        left.and_then(|m| m.get(key)),
                        right.and_then(|m| m.get(key)),
                    );
                    if add(&mut errors, more) {
                        break;
                    }
                }
                (errors, false)
            }
        }
    }

    fn lists(
        &mut self,
        list: &ListAtom<'_>,
        lhs: Option<&Vec<Value>>,
        rhs: Option<&Vec<Value>>,
    ) -> Errors {
        let mut errors = Vec::new();
        let mut order: Vec<PathElement> = Vec::new();
        let mut group = |items: Option<&Vec<Value>>,
                         seen: &BTreeMap<PathElement, Vec<Value>>,
                         order: &mut Vec<PathElement>| {
            let mut values: BTreeMap<PathElement, Vec<Value>> = BTreeMap::new();
            for (at, child) in items.into_iter().flatten().enumerate() {
                match list_element(list, child) {
                    Ok(element) => {
                        if !seen.contains_key(&element) && !values.contains_key(&element) {
                            order.push(element.clone());
                        }
                        values.entry(element).or_default().push(child.clone());
                    }
                    Err(reason) => {
                        if add(&mut errors, error(format!("element {at}: {reason}"))) {
                            break;
                        }
                    }
                }
            }
            values
        };
        let left = group(lhs, &BTreeMap::new(), &mut order);
        let right = group(rhs, &left, &mut order);

        for element in &order {
            if errors.len() >= MAX_ERRORS {
                break;
            }
            let l = left.get(element).map_or(&[][..], Vec::as_slice);
            let r = right.get(element).map_or(&[][..], Vec::as_slice);
            match (l.len(), r.len()) {
                (0 | 1, 0 | 1) => {
                    errors.extend(self.child(element, list.elem, l.first(), r.first()));
                }
                (2.., 2..) => {
                    let equal =
                        l.len() == r.len() && l.iter().zip(r).all(|(l, r)| values_equal(l, r));
                    if !equal {
                        self.mark(element, |c| &mut c.modified);
                    }
                }
                (2.., _) => {
                    if let Some(only) = r.first() {
                        errors.extend(self.child(element, list.elem, None, Some(only)));
                    }
                    self.mark(element, |c| &mut c.removed);
                }
                (_, _) => {
                    if let Some(only) = l.first() {
                        errors.extend(self.child(element, list.elem, Some(only), None));
                    }
                    self.mark(element, |c| &mut c.added);
                }
            }
        }
        errors
    }
}

/// `value` without the fields in `fields`. What is left of a list or map
/// that loses every entry, and of a value that cannot be descended into, is
/// `null`.
pub(crate) fn remove(ty: TypeRef<'_>, value: &Value, fields: &Set) -> Value {
    let Ok(resolved) = resolve(ty, Some(value)) else {
        return Value::Null;
    };
    match (resolved, value) {
        (Resolved::Scalar(_), _) => value.clone(),
        (Resolved::List(list), Value::Array(items)) if list.associative && !items.is_empty() => {
            let mut kept = Vec::with_capacity(items.len());
            for item in items {
                let Ok(element) = list_element(&list, item) else {
                    kept.push(item.clone());
                    continue;
                };
                if fields.has(std::slice::from_ref(&element)) {
                    continue;
                }
                kept.push(match fields.child(&element) {
                    Some(below) => remove(list.elem, item, below),
                    None => item.clone(),
                });
            }
            if kept.is_empty() {
                Value::Null
            } else {
                Value::Array(kept)
            }
        }
        (Resolved::Map(map), Value::Object(members)) if !map.atomic && !members.is_empty() => {
            let mut kept = Map::new();
            for (key, child) in members {
                let element = PathElement::field(key);
                if fields.has(std::slice::from_ref(&element)) {
                    continue;
                }
                kept.insert(
                    key.clone(),
                    match fields.child(&element) {
                        Some(below) => remove(map.child(key), child, below),
                        None => child.clone(),
                    },
                );
            }
            if kept.is_empty() {
                Value::Null
            } else {
                Value::Object(kept)
            }
        }
        _ => Value::Null,
    }
}

/// `set` with every declared field that has members below it made a member
/// itself.
pub(crate) fn with_named_fields(set: &Set, ty: TypeRef<'_>) -> Set {
    let atom = ty.resolve();
    let map = atom.as_ref().and_then(|atom| atom.map.as_ref());
    let list = atom.as_ref().and_then(|atom| atom.list.as_ref());
    let mut out = Set::new();
    for member in set.members() {
        out.insert(std::slice::from_ref(member));
    }
    for (element, child) in set.children() {
        let child_type = match (element, map, list) {
            (PathElement::Field(name), Some(map), _) => {
                if map.field(name).is_some() {
                    out.insert(std::slice::from_ref(element));
                }
                map.child(name)
            }
            (PathElement::Key(_), _, Some(list)) => list.elem,
            _ => TypeRef::Empty,
        };
        out.insert_child(element, with_named_fields(child, child_type));
    }
    out
}

/// Adapts a set of owned fields to a schema in which a list or map that was
/// owned by element is now owned as a whole. `None` if nothing changes.
pub(crate) fn reconcile(set: &Set, ty: TypeRef<'_>) -> Result<Option<Set>, String> {
    let mut walk = Reconcile {
        path: Vec::new(),
        atomic: Set::new(),
        changed: false,
    };
    let errors = walk.node(ty, Some(set), false);
    if !errors.is_empty() {
        return Err(format!(
            "errors reconciling field set with schema: {}",
            ValidationErrors(errors)
        ));
    }
    Ok(walk
        .changed
        .then(|| set.recursive_difference(&walk.atomic).union(&walk.atomic)))
}

struct Reconcile {
    path: Vec<PathElement>,
    /// The paths of lists and maps that became atomic.
    atomic: Set,
    changed: bool,
}

impl Reconcile {
    fn node(&mut self, ty: TypeRef<'_>, set: Option<&Set>, is_atomic: bool) -> Errors {
        let Some(atom) = ty.resolve() else {
            return error(format!(
                "could not resolve {}",
                ty.name().unwrap_or("inlined type")
            ));
        };
        let resolved = match pick(atom, ty) {
            Ok(resolved) => resolved,
            Err(errors) => return errors,
        };
        match resolved {
            Resolved::Scalar(_) => Vec::new(),
            Resolved::List(list) => {
                if !is_atomic && !list.associative {
                    self.collapse();
                    return Vec::new();
                }
                self.children(set, |_| Some(list.elem))
            }
            Resolved::Map(map) => {
                if map.elem.is_untyped_deduced() && !map.has_fields() {
                    return Vec::new();
                }
                if !is_atomic && map.atomic {
                    if set.is_some_and(|set| !set.is_empty()) {
                        self.collapse();
                    }
                    return Vec::new();
                }
                self.children(set, |element| {
                    let ty = match element {
                        PathElement::Field(name) => map.child(name),
                        _ => map.elem,
                    };
                    (!ty.is_empty()).then_some(ty)
                })
            }
        }
    }

    fn collapse(&mut self) {
        self.atomic.insert(&self.path);
        self.changed = true;
    }

    fn children<'a>(
        &mut self,
        set: Option<&Set>,
        child_type: impl Fn(&PathElement) -> Option<TypeRef<'a>>,
    ) -> Errors {
        let Some(set) = set else {
            return Vec::new();
        };
        let mut errors = Vec::new();
        let only_children = set
            .children()
            .filter(|(element, _)| !set.has(std::slice::from_ref(*element)))
            .map(|(element, _)| (element, false));
        let members = set.members().map(|element| (element, true));
        for (element, is_member) in only_children.chain(members) {
            let Some(ty) = child_type(element) else {
                continue;
            };
            let below = set.child(element);
            self.path.push(element.clone());
            let more = self.node(ty, below, is_member && below.is_none());
            self.path.pop();
            if add(&mut errors, more) {
                break;
            }
        }
        errors
    }
}
