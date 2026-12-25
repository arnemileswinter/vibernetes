//! Strategic merge patch: a merge patch whose treatment of each field is
//! chosen by the schema (merge lists by key, merge lists of scalars as sets,
//! replace) and by directives in the patch (`$patch`, `$retainKeys`,
//! `$setElementOrder/<field>`, `$deleteFromPrimitiveList/<field>`).
//!
//! Equality of values is that of decoded JSON: `1` and `1.0` differ.

use std::cmp::Ordering;
use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::gofmt::{FloatStyle, float, print_value, quote, type_name};
use crate::schema::{Kind, Schema};

type Object = Map<String, Value>;

const DIRECTIVE: &str = "$patch";
const RETAIN_KEYS: &str = "$retainKeys";
const DELETE_FROM_PRIMITIVE_LIST: &str = "$deleteFromPrimitiveList";
const SET_ELEMENT_ORDER: &str = "$setElementOrder";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StrategicPatchError {
    #[error("lists of lists are not supported")]
    NoListOfLists,
    #[error("invalid patch format of primitive list")]
    BadPrimitiveList,
    #[error("invalid patch format of retainKeys")]
    BadRetainKeys,
    #[error("invalid patch format of setElementOrder list")]
    BadSetElementOrder,
    #[error("the patch merges lists of too many elements")]
    TooManyElements,
    /// Any other way a patch does not fit the object or the schema.
    #[error("{0}")]
    Other(String),
}

use StrategicPatchError::Other;

type Result<T> = std::result::Result<T, StrategicPatchError>;

/// How often merging one patch may compare two elements: enough for a list of some five
/// thousand.
const MAX_COMPARISONS: usize = 1 << 25;

/// Takes what merging lists with so many `elements` together costs from `left`. Each
/// element is looked for among all others, as the order of the result depends on it.
fn charge(left: &mut usize, elements: usize) -> Result<()> {
    *left = elements
        .checked_mul(elements)
        .and_then(|comparisons| left.checked_sub(comparisons))
        .ok_or(StrategicPatchError::TooManyElements)?;
    Ok(())
}

fn bad_arg_type(expected: &'static str, actual: &Value) -> StrategicPatchError {
    Other(format!(
        "expected a {expected}, but received a {}",
        type_name(actual)
    ))
}

const MAP_TYPE: &str = "map[string]interface {}";
const LIST_TYPE: &str = "[]interface {}";

fn no_merge_key(element: &Object, key: &str) -> StrategicPatchError {
    Other(format!(
        "map: {} does not contain declared merge key: {key}",
        print_value(&Value::Object(element.clone()))
    ))
}

fn bad_patch_type(directive: &Value, patch: &Object) -> StrategicPatchError {
    let directive = match directive {
        Value::String(s) => s.clone(),
        Value::Null => "%!s(<nil>)".to_owned(),
        Value::Array(_) | Value::Object(_) => print_value(directive),
        other => format!("%!s({}={})", type_name(other), print_value(other)),
    };
    Other(format!(
        "unknown patch type: {directive} in map: {}",
        print_value(&Value::Object(patch.clone()))
    ))
}

/// How the schema says a field is patched.
#[derive(Clone, Copy)]
struct Meta<'a> {
    merge: bool,
    replace: bool,
    retain_keys: bool,
    merge_key: &'a str,
}

/// The name the reference implementation's type of a node has.
fn type_kind(schema: Schema<'_>) -> &'static str {
    match schema.kind() {
        Kind::Map => "map",
        Kind::List | Kind::Bytes => "slice",
        Kind::String => "string",
        Kind::Bool => "bool",
        Kind::Int32 => "int32",
        Kind::Int64 => "int64",
        Kind::Double => "float64",
        _ => "struct",
    }
}

/// The schema of the field `key` of an object described by `schema`.
fn lookup_struct<'a>(schema: Schema<'a>, key: &str) -> Result<(Schema<'a>, Meta<'a>)> {
    let kind = type_kind(schema);
    if kind != "struct" {
        return Err(Other(format!(
            "merging an object in json but data type is not struct, instead is: {kind}"
        )));
    }
    let field = schema.field(key).or_else(|| {
        schema
            .fields()
            .find(|field| field.name().eq_ignore_ascii_case(key))
    });
    let Some(field) = field else {
        let name = schema.name();
        let name = name.rsplit_once('.').map_or(name, |(_, last)| last);
        return Err(Other(format!(
            "unable to find api field in struct {name} for the json field {}",
            quote(key)
        )));
    };
    let meta = Meta {
        merge: field.patch_merge(),
        replace: field.patch_replace(),
        retain_keys: field.patch_retain_keys(),
        merge_key: field.patch_merge_key().unwrap_or_default(),
    };
    Ok((field.schema(), meta))
}

/// The schema of the elements of the list field `key`.
///
/// The reference implementation also accepts a field that is a pointer to a
/// single value; a field that is always serialised (one with a default) is
/// taken not to be one.
fn lookup_slice<'a>(schema: Schema<'a>, key: &str) -> Result<(Schema<'a>, Meta<'a>)> {
    let (field, meta) = lookup_struct(schema, key)?;
    match (field.kind(), field.items()) {
        (Kind::List, Some(items)) if type_kind(items) == "slice" => {
            Err(Other("unexpected slice of slice".to_owned()))
        }
        (Kind::List, Some(items)) => Ok((items, meta)),
        (Kind::List | Kind::Map | Kind::Bytes, _) => Err(not_a_list(schema)),
        _ if schema.field(key).is_some_and(|f| f.default().is_some()) => Err(not_a_list(schema)),
        _ => Ok((field, meta)),
    }
}

fn not_a_list(parent: Schema<'_>) -> StrategicPatchError {
    Other(format!(
        "expected slice or array type, but got: {}",
        type_kind(parent)
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElementKind {
    Map,
    Scalar(&'static str),
}

fn element_kind(lists: &[&[Value]]) -> Result<ElementKind> {
    element_kind_by(lists, type_name)
}

fn element_kind_by(lists: &[&[Value]], name: fn(&Value) -> &'static str) -> Result<ElementKind> {
    let mut found: Option<&Value> = None;
    for element in lists.iter().copied().flatten() {
        match found {
            None => {
                if element.is_array() {
                    return Err(StrategicPatchError::NoListOfLists);
                }
                found = Some(element);
            }
            Some(first) if name(first) != name(element) => {
                let lists: Vec<Value> = lists.iter().map(|l| Value::Array(l.to_vec())).collect();
                return Err(Other(format!(
                    "list element types are not identical: {}",
                    print_value(&Value::Array(lists))
                )));
            }
            Some(_) => {}
        }
    }
    match found {
        None => Err(Other("no elements in any of the given slices".to_owned())),
        Some(Value::Object(_)) => Ok(ElementKind::Map),
        Some(other) => Ok(ElementKind::Scalar(name(other))),
    }
}

/// Applies a strategic merge patch to `original`, an object of the type
/// `schema` describes.
///
/// # Errors
///
/// The patch uses a directive wrongly, addresses a list element without its
/// merge key, changes a value in a way the schema has no rule for, or merges lists of
/// too many elements.
pub fn apply(original: &Object, patch: Object, schema: Schema<'_>) -> Result<Object> {
    merge_map(original.clone(), patch, schema, &mut { MAX_COMPARISONS })
}

/// The strategic merge patch that turns `original` into `modified`, both
/// objects of the type `schema` describes. Numbers are compared by value:
/// `1` and `1.0` are equal.
///
/// # Errors
///
/// A list merged by key has an element without the key, a merged list has
/// elements of several types or lists as elements, or a changed value sits
/// where the schema has no field.
pub fn diff(original: &Object, modified: &Object, schema: Schema<'_>) -> Result<Object> {
    diff_maps(original, modified, schema, false)
}

/// The type of a value when every number is a float.
fn loose_type(value: &Value) -> &'static str {
    match value {
        Value::Number(_) => "float64",
        other => type_name(other),
    }
}

fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(l), Value::Number(r)) => l.as_f64() == r.as_f64(),
        (Value::Array(l), Value::Array(r)) => {
            l.len() == r.len() && l.iter().zip(r).all(|(l, r)| same(l, r))
        }
        (Value::Object(l), Value::Object(r)) => {
            l.len() == r.len()
                && l.iter()
                    .all(|(key, l)| r.get(key).is_some_and(|r| same(l, r)))
        }
        _ => left == right,
    }
}

/// What a value sorts by.
fn shown(value: &Value) -> String {
    match value.as_f64() {
        Some(number) => float(number, FloatStyle::Print),
        None => print_value(value),
    }
}

fn diff_maps(
    original: &Object,
    modified: &Object,
    schema: Schema<'_>,
    retain: bool,
) -> Result<Object> {
    let mut patch = Object::new();
    let mut retained = Vec::new();
    for (key, new) in modified {
        if retain && !new.is_null() {
            retained.push(Value::String(key.clone()));
        }
        let Some(old) = original.get(key) else {
            patch.insert(key.clone(), new.clone());
            continue;
        };
        if key == DIRECTIVE {
            if !old.is_string() || !new.is_string() {
                return Err(Other(format!("invalid value for special key: {DIRECTIVE}")));
            }
            if old != new {
                patch.insert(key.clone(), new.clone());
            }
            continue;
        }
        match (old, new) {
            (Value::Object(old), Value::Object(new)) => {
                diff_map_field(key, old, new, &mut patch, schema)?;
            }
            (Value::Array(old), Value::Array(new)) => {
                diff_list_field(key, old, new, &mut patch, schema)?;
            }
            _ if loose_type(old) != loose_type(new) || !same(old, new) => {
                patch.insert(key.clone(), new.clone());
            }
            _ => {}
        }
    }
    for key in original.keys() {
        if !modified.contains_key(key) {
            patch.insert(key.clone(), Value::Null);
        }
    }
    if !retained.is_empty() && !patch.is_empty() {
        patch.insert(RETAIN_KEYS.to_owned(), Value::Array(retained));
    }
    Ok(patch)
}

fn diff_map_field(
    key: &str,
    old: &Object,
    new: &Object,
    patch: &mut Object,
    schema: Schema<'_>,
) -> Result<()> {
    let (field, meta) = match lookup_struct(schema, key) {
        Ok(found) => found,
        Err(_) if same_maps(old, new) => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.replace {
        patch.insert(key.to_owned(), Value::Object(new.clone()));
        return Ok(());
    }
    let changes = diff_maps(old, new, field, meta.retain_keys)?;
    if !changes.is_empty() {
        patch.insert(key.to_owned(), Value::Object(changes));
    }
    Ok(())
}

fn same_maps(left: &Object, right: &Object) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .all(|(key, l)| right.get(key).is_some_and(|r| same(l, r)))
}

fn same_lists(left: &[Value], right: &[Value]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(l, r)| same(l, r))
}

fn diff_list_field(
    key: &str,
    old: &[Value],
    new: &[Value],
    patch: &mut Object,
    schema: Schema<'_>,
) -> Result<()> {
    let (items, meta) = match lookup_slice(schema, key) {
        Ok(found) => found,
        Err(_) if same_lists(old, new) => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.merge {
        if !same_lists(old, new) {
            patch.insert(key.to_owned(), Value::Array(new.to_vec()));
        }
        return Ok(());
    }
    let lists = diff_lists(old, new, items, meta)?;
    for (name, list) in [
        (key.to_owned(), lists.changed),
        (format!("{DELETE_FROM_PRIMITIVE_LIST}/{key}"), lists.deleted),
        (format!("{SET_ELEMENT_ORDER}/{key}"), lists.order),
    ] {
        if !list.is_empty() {
            patch.insert(name, Value::Array(list));
        }
    }
    Ok(())
}

#[derive(Default)]
struct ListDiff {
    changed: Vec<Value>,
    deleted: Vec<Value>,
    order: Vec<Value>,
}

fn diff_lists(old: &[Value], new: &[Value], items: Schema<'_>, meta: Meta<'_>) -> Result<ListDiff> {
    if old.is_empty() {
        return Ok(ListDiff {
            changed: new.to_vec(),
            ..ListDiff::default()
        });
    }
    let kind = element_kind_by(&[old, new], loose_type)?;
    let merge_key = meta.merge_key;
    if kind == ElementKind::Map {
        let (changed, deletes) = diff_lists_of_maps(old, new, items, meta)?;
        let mut changed = normalize_order(changed, new, merge_key, kind)?;
        let mut order_same = old.len() == new.len();
        for (old, new) in old.iter().zip(new) {
            if !order_same {
                break;
            }
            order_same = merge_key_equal(old, new, merge_key)?;
        }
        changed.extend(deletes);
        let order = if changed.is_empty() && order_same {
            Vec::new()
        } else {
            new.iter()
                .map(|element| {
                    let key = element.get(merge_key).cloned().unwrap_or(Value::Null);
                    Value::Object(Object::from_iter([(merge_key.to_owned(), key)]))
                })
                .collect()
        };
        return Ok(ListDiff {
            changed,
            deleted: Vec::new(),
            order,
        });
    }
    let mut old_sorted = old.to_vec();
    old_sorted.sort_by_cached_key(shown);
    let (added, deleted) = diff_sorted_scalars(&old_sorted, new);
    let changed = normalize_order(added, new, merge_key, kind)?;
    let order = if deleted.is_empty() && same_lists(&old_sorted, new) {
        Vec::new()
    } else {
        new.to_vec()
    };
    Ok(ListDiff {
        changed,
        deleted,
        order,
    })
}

/// The elements only `new` has and, once each, those only `old` has.
fn diff_sorted_scalars(old: &[Value], new: &[Value]) -> (Vec<Value>, Vec<Value>) {
    let mut new = new.to_vec();
    new.sort_by_cached_key(shown);
    let (mut added, mut deleted) = (Vec::new(), Vec::new());
    let (mut old, mut new) = (old.iter().peekable(), new.into_iter().peekable());
    loop {
        let order = match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(old), Some(new)) => shown(old).cmp(&shown(new)),
        };
        match order {
            Ordering::Equal => {
                old.next();
                new.next();
            }
            Ordering::Less => deleted.extend(old.next().cloned()),
            Ordering::Greater => added.extend(new.next()),
        }
    }
    let unique = deduplicate(&mut deleted);
    deleted.truncate(unique);
    (added, deleted)
}

/// The elements of a list in the order the reference implementation walks
/// them: by merge key as text, elements with the same key last first.
fn sorted_by_key<'v>(list: &'v [Value], merge_key: &str) -> Vec<(String, &'v Value)> {
    let mut sorted: Vec<(String, &Value)> = list
        .iter()
        .rev()
        .map(|element| {
            (
                shown(element.get(merge_key).unwrap_or(&Value::Null)),
                element,
            )
        })
        .collect();
    sorted.sort_by(|(left, _), (right, _)| left.cmp(right));
    sorted
}

fn keyed<'v>(element: &'v Value, merge_key: &str) -> Result<(&'v Object, &'v Value)> {
    let Value::Object(members) = element else {
        return Err(bad_arg_type(MAP_TYPE, element));
    };
    let key = members
        .get(merge_key)
        .ok_or_else(|| no_merge_key(members, merge_key))?;
    Ok((members, key))
}

/// The changed and added elements, and a delete directive for each removed
/// one.
fn diff_lists_of_maps(
    old: &[Value],
    new: &[Value],
    items: Schema<'_>,
    meta: Meta<'_>,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let merge_key = meta.merge_key;
    let (old, new) = (sorted_by_key(old, merge_key), sorted_by_key(new, merge_key));
    let (mut changed, mut deletes) = (Vec::new(), Vec::new());
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    loop {
        let old_keyed = old.peek().map(|(_, e)| keyed(e, merge_key)).transpose()?;
        let new_keyed = new.peek().map(|(_, e)| keyed(e, merge_key)).transpose()?;
        let order = match (old.peek(), new.peek()) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((old, _)), Some((new, _))) => old.cmp(new),
        };
        match (order, old_keyed, new_keyed) {
            (Ordering::Equal, Some((old_element, _)), Some((new_element, key))) => {
                let mut changes = diff_maps(old_element, new_element, items, meta.retain_keys)?;
                if !changes.is_empty() {
                    changes.insert(merge_key.to_owned(), key.clone());
                    changed.push(Value::Object(changes));
                }
                old.next();
                new.next();
            }
            (Ordering::Greater, _, Some((new_element, _))) => {
                changed.push(Value::Object(new_element.clone()));
                new.next();
            }
            (_, Some((_, key)), _) => {
                deletes.push(Value::Object(Object::from_iter([
                    (merge_key.to_owned(), key.clone()),
                    (DIRECTIVE.to_owned(), Value::from("delete")),
                ])));
                old.next();
            }
            _ => break,
        }
    }
    Ok((changed, deletes))
}

fn merge_map(
    mut original: Object,
    mut patch: Object,
    schema: Schema<'_>,
    left: &mut usize,
) -> Result<Object> {
    if let Some(directive) = patch.get(DIRECTIVE) {
        return match directive.as_str() {
            Some("replace") => {
                patch.remove(DIRECTIVE);
                Ok(patch)
            }
            Some("delete") => Ok(Object::new()),
            _ => Err(bad_patch_type(directive, &patch)),
        };
    }
    apply_retain_keys(&mut original, &mut patch)?;
    apply_element_order(&mut original, &mut patch, schema, left)?;

    for (key, value) in patch {
        let (key, is_delete_list) = match key.strip_prefix(DELETE_FROM_PRIMITIVE_LIST) {
            Some(rest) => match rest.strip_prefix('/') {
                Some("") => (key, true),
                Some(field) => (field.to_owned(), true),
                None => return Err(StrategicPatchError::BadPrimitiveList),
            },
            None => (key, false),
        };
        if value.is_null() {
            original.remove(&key);
            continue;
        }
        let same_type = original
            .get(&key)
            .is_some_and(|current| type_name(current) == type_name(&value));
        if !same_type {
            if !is_delete_list {
                let mut value = value;
                discard_nulls(&mut value);
                match remove_directives(value) {
                    Some(value) => original.insert(key, value),
                    None => original.remove(&key),
                };
            }
            continue;
        }
        let merged = match (original.remove(&key), value) {
            (Some(Value::Object(current)), Value::Object(value)) => {
                let (subschema, meta) = lookup_struct(schema, &key)?;
                Some(Value::Object(if meta.replace {
                    value
                } else {
                    merge_map(current, value, subschema, left)?
                }))
            }
            (Some(Value::Array(mut current)), Value::Array(value)) => {
                let (subschema, meta) = lookup_slice(schema, &key)?;
                Some(Value::Array(if meta.merge || is_delete_list {
                    merge_slice(
                        &mut current,
                        &value,
                        subschema,
                        meta.merge_key,
                        is_delete_list,
                        left,
                    )?
                } else {
                    value
                }))
            }
            (_, value) => remove_directives(value),
        };
        if let Some(merged) = merged {
            original.insert(key, merged);
        }
    }
    Ok(original)
}

/// `$retainKeys` lists the keys the object keeps; every other key goes, and
/// the patch may set none that is not listed.
fn apply_retain_keys(original: &mut Object, patch: &mut Object) -> Result<()> {
    let Some(retain) = patch.remove(RETAIN_KEYS) else {
        return Ok(());
    };
    let Value::Array(retain) = retain else {
        return Err(StrategicPatchError::BadRetainKeys);
    };
    let retain: HashSet<&str> = retain.iter().filter_map(Value::as_str).collect();
    let retained = |key: &str| retain.contains(key);
    for (key, value) in patch.iter() {
        let exempt = value.is_null()
            || key.starts_with(DELETE_FROM_PRIMITIVE_LIST)
            || key.starts_with(SET_ELEMENT_ORDER);
        if !exempt && !retained(key) {
            return Err(StrategicPatchError::BadRetainKeys);
        }
    }
    original.retain(|key, _| retained(key));
    Ok(())
}

/// Merges every list that the patch gives a `$setElementOrder` for and
/// orders the result; those lists and directives leave the patch.
fn apply_element_order(
    original: &mut Object,
    patch: &mut Object,
    schema: Schema<'_>,
    left: &mut usize,
) -> Result<()> {
    let directives: Vec<String> = patch
        .keys()
        .filter(|key| key.starts_with(SET_ELEMENT_ORDER))
        .cloned()
        .collect();
    for directive in directives {
        let Some(order) = patch.remove(&directive) else {
            continue;
        };
        let Value::Array(order) = order else {
            return Err(bad_arg_type(LIST_TYPE, &order));
        };
        let field = match directive
            .strip_prefix(SET_ELEMENT_ORDER)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            Some(field) => field.to_owned(),
            None => return Err(StrategicPatchError::BadSetElementOrder),
        };
        let original_list = match original.get(&field) {
            Some(Value::Array(list)) => Some(list.clone()),
            Some(other) => return Err(bad_arg_type(LIST_TYPE, other)),
            None => None,
        };
        let patch_list = match patch.get(&field) {
            Some(Value::Array(list)) => Some(list.clone()),
            Some(other) => return Err(bad_arg_type(LIST_TYPE, other)),
            None => None,
        };
        let (subschema, meta) = lookup_slice(schema, &field)?;
        let len = |list: &Option<Vec<Value>>| list.as_ref().map_or(0, Vec::len);
        charge(left, len(&original_list) + len(&patch_list) + order.len())?;
        check_patch_order(
            patch_list.as_deref().unwrap_or_default(),
            &order,
            meta.merge_key,
        )?;

        let mut server_order = original_list.clone().unwrap_or_default();
        let merged = match (&original_list, &patch_list) {
            (Some(list), None) => list.clone(),
            (None, Some(list)) => match remove_directives(Value::Array(list.clone())) {
                Some(Value::Array(list)) => list,
                _ => continue,
            },
            (Some(_), Some(list)) => {
                if meta.merge {
                    merge_slice(
                        &mut server_order,
                        list,
                        subschema,
                        meta.merge_key,
                        false,
                        left,
                    )?
                } else {
                    list.clone()
                }
            }
            (None, None) => continue,
        };
        let (patch_items, server_only) = partition(merged, &order, meta.merge_key)?;
        let kind = element_kind(&[
            original_list.as_deref().unwrap_or_default(),
            patch_list.as_deref().unwrap_or_default(),
        ])?;
        let ordered = normalize_element_order(
            patch_items,
            server_only,
            &order,
            &server_order,
            meta.merge_key,
            kind,
        )?;
        original.insert(field.clone(), Value::Array(ordered));
        patch.remove(&field);
    }
    Ok(())
}

/// The patch list must name its elements in the order `$setElementOrder`
/// gives them.
fn check_patch_order(patch: &[Value], order: &[Value], merge_key: &str) -> Result<()> {
    if patch.is_empty() || order.is_empty() {
        return Ok(());
    }
    let kept: Vec<&Value> = if merge_key.is_empty() {
        patch.iter().collect()
    } else {
        for element in patch {
            if !element.is_object() {
                return Err(bad_arg_type(MAP_TYPE, element));
            }
        }
        patch.iter().filter(|e| !is_delete(e)).collect()
    };
    let (mut at, mut order_at) = (0, 0);
    while at < kept.len() && order_at < order.len() {
        if kept[at].get(DIRECTIVE).is_some() {
            at += 1;
            continue;
        }
        if merge_key_equal(kept[at], &order[order_at], merge_key)? {
            at += 1;
        }
        order_at += 1;
    }
    if at < kept.len() {
        return Err(Other(format!(
            "The order in patch list:\n{}\n doesn't match {SET_ELEMENT_ORDER} list:\n{}\n",
            print_value(&Value::Array(patch.to_vec())),
            print_value(&Value::Array(order.to_vec())),
        )));
    }
    Ok(())
}

fn is_delete(element: &Value) -> bool {
    element.get(DIRECTIVE).and_then(Value::as_str) == Some("delete")
}

fn merge_key_equal(left: &Value, right: &Value, merge_key: &str) -> Result<bool> {
    if merge_key.is_empty() {
        return Ok(left == right);
    }
    let key_of = |element: &Value| match element {
        Value::Object(members) => members
            .get(merge_key)
            .cloned()
            .ok_or_else(|| no_merge_key(members, merge_key)),
        other => Err(bad_arg_type(MAP_TYPE, other)),
    };
    Ok(key_of(left)? == key_of(right)?)
}

fn discard_nulls(value: &mut Value) {
    match value {
        Value::Object(members) => {
            members.retain(|_, member| !member.is_null());
            members.values_mut().for_each(discard_nulls);
        }
        Value::Array(elements) => elements.iter_mut().for_each(discard_nulls),
        _ => {}
    }
}

/// The value without the objects that carry a `$patch` directive; `None` if
/// the value is such an object.
fn remove_directives(value: Value) -> Option<Value> {
    match value {
        Value::Object(members) => {
            if members.contains_key(DIRECTIVE) {
                return None;
            }
            Some(Value::Object(
                members
                    .into_iter()
                    .filter_map(|(key, member)| Some((key, remove_directives(member)?)))
                    .collect(),
            ))
        }
        Value::Array(elements) => Some(Value::Array(
            elements.into_iter().filter_map(remove_directives).collect(),
        )),
        other => Some(other),
    }
}

/// Merges `patch` into the list `original`.
///
/// The reference implementation works on the original list in place where
/// it has room, and callers order by what that leaves behind. `original` is
/// left as it leaves the list: with deleted elements closed up, the key of the
/// last element repeated in the gap, and new elements written over the gap.
fn merge_slice(
    original: &mut [Value],
    patch: &[Value],
    schema: Schema<'_>,
    merge_key: &str,
    is_delete_list: bool,
    left: &mut usize,
) -> Result<Vec<Value>> {
    if original.is_empty() && patch.is_empty() {
        return Ok(Vec::new());
    }
    charge(left, original.len() + patch.len())?;
    let kind = element_kind(&[original, patch])?;
    if kind != ElementKind::Map {
        if is_delete_list {
            return Ok(original
                .iter()
                .filter(|element| !patch.contains(element))
                .cloned()
                .collect());
        }
        let merged = if patch.is_empty() {
            let len = deduplicate(original);
            original[..len].to_vec()
        } else {
            let mut both = original.to_vec();
            both.extend(patch.iter().cloned());
            let len = deduplicate(&mut both);
            both.truncate(len);
            both
        };
        let (patch_items, server_only) = partition(merged, patch, merge_key)?;
        return normalize_element_order(patch_items, server_only, patch, original, merge_key, kind);
    }
    if merge_key.is_empty() {
        return Err(Other(format!(
            "cannot merge lists without merge key for {}",
            type_kind(schema)
        )));
    }

    let mut plain = Vec::with_capacity(patch.len());
    let mut replace = false;
    let mut len = original.len();
    for element in patch {
        let Value::Object(members) = element else {
            return Err(bad_arg_type(MAP_TYPE, element));
        };
        let Some(directive) = members.get(DIRECTIVE) else {
            plain.push(element.clone());
            continue;
        };
        match directive.as_str() {
            Some("delete") => {
                let Some(key) = members.get(merge_key) else {
                    return Err(no_merge_key(members, merge_key));
                };
                while let Some(at) = find_by_key(&original[..len], merge_key, key)? {
                    original[at..len].rotate_left(1);
                    len -= 1;
                    if at < len {
                        let last = original[len - 1].get(merge_key).cloned();
                        original[len] = Value::Object(Object::from_iter(
                            last.map(|key| (merge_key.to_owned(), key)),
                        ));
                    }
                }
            }
            Some("replace") => replace = true,
            Some("merge") => {
                return Err(Other(
                    "merging lists cannot yet be specified in the patch".to_owned(),
                ));
            }
            _ => return Err(bad_patch_type(directive, members)),
        }
    }
    if replace {
        let (patch_items, server_only) = partition(plain.clone(), &[], merge_key)?;
        return normalize_element_order(patch_items, server_only, &[], &plain, merge_key, kind);
    }

    let kept = len;
    // Elements that no longer fit the original list go to a list of its own.
    let mut grown: Option<Vec<Value>> = None;
    for element in &plain {
        let Value::Object(members) = element else {
            return Err(bad_arg_type(MAP_TYPE, element));
        };
        let Some(key) = members.get(merge_key) else {
            return Err(no_merge_key(members, merge_key));
        };
        let current = match &mut grown {
            Some(grown) => grown.as_mut_slice(),
            None => &mut original[..len],
        };
        match find_by_key(current, merge_key, key)? {
            Some(at) => {
                if let Value::Object(found) = current[at].take() {
                    current[at] = Value::Object(merge_map(found, members.clone(), schema, left)?);
                }
            }
            None => match &mut grown {
                Some(grown) => grown.push(element.clone()),
                None if len < original.len() => {
                    original[len] = element.clone();
                    len += 1;
                }
                None => {
                    let mut all = original.to_vec();
                    all.push(element.clone());
                    grown = Some(all);
                }
            },
        }
    }
    let merged = grown.unwrap_or_else(|| original[..len].to_vec());
    let (patch_items, server_only) = partition(merged, &plain, merge_key)?;
    normalize_element_order(
        patch_items,
        server_only,
        &plain,
        &original[..kept],
        merge_key,
        kind,
    )
}

fn find_by_key(list: &[Value], merge_key: &str, key: &Value) -> Result<Option<usize>> {
    for (at, element) in list.iter().enumerate() {
        let Value::Object(members) = element else {
            return Err(Other(format!("value for key {at} is not a map")));
        };
        if members.get(merge_key) == Some(key) {
            return Ok(Some(at));
        }
    }
    Ok(None)
}

/// Exchanges each later duplicate for the last element and shortens the list
/// by one; returns the length that remains in use.
fn deduplicate(list: &mut [Value]) -> usize {
    let Some(mut last) = list.len().checked_sub(1) else {
        return 0;
    };
    let mut at = 0;
    while at < last {
        let mut other = at + 1;
        while other <= last {
            if list[at] == list[other] {
                list.swap(other, last);
                last -= 1;
            } else {
                other += 1;
            }
        }
        at += 1;
    }
    last + 1
}

/// Splits `list` into the elements `by` names and the others.
fn partition(list: Vec<Value>, by: &[Value], merge_key: &str) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut named = Vec::with_capacity(list.len());
    let mut others = Vec::new();
    for element in list {
        let found = if merge_key.is_empty() {
            by.contains(&element)
        } else {
            let Value::Object(members) = &element else {
                return Err(bad_arg_type(MAP_TYPE, &element));
            };
            let Some(key) = members.get(merge_key) else {
                return Err(no_merge_key(members, merge_key));
            };
            find_by_key(by, merge_key, key)?.is_some()
        };
        if found {
            named.push(element);
        } else {
            others.push(element);
        }
    }
    Ok((named, others))
}

/// What identifies an element when lists are ordered: the merge key value of
/// a map, the value itself otherwise. A missing key is `null`.
fn identity<'v>(element: &'v Value, merge_key: &str, kind: ElementKind) -> &'v Value {
    match kind {
        ElementKind::Map => element.get(merge_key).unwrap_or(&Value::Null),
        ElementKind::Scalar(_) => element,
    }
}

fn position(order: &[Value], element: &Value, merge_key: &str, kind: ElementKind) -> Option<usize> {
    let wanted = identity(element, merge_key, kind);
    order
        .iter()
        .position(|other| identity(other, merge_key, kind) == wanted)
}

/// Orders the elements the patch names as the patch does and the others as
/// the server had them, then merges both, a server-only element going first
/// only where the server's order says so.
fn normalize_element_order(
    patch: Vec<Value>,
    server_only: Vec<Value>,
    patch_order: &[Value],
    server_order: &[Value],
    merge_key: &str,
    kind: ElementKind,
) -> Result<Vec<Value>> {
    let right = normalize_order(patch, patch_order, merge_key, kind)?;
    let left = normalize_order(server_only, server_order, merge_key, kind)?;

    let mut out = Vec::with_capacity(left.len() + right.len());
    let mut left = left.into_iter().peekable();
    let mut right = right.into_iter().peekable();
    loop {
        let take_left = match (left.peek(), right.peek()) {
            (None, None) => break,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(l), Some(r)) => matches!(
                (
                    position(server_order, l, merge_key, kind),
                    position(server_order, r, merge_key, kind),
                ),
                (Some(l), Some(r)) if l < r
            ),
        };
        out.extend(if take_left { left.next() } else { right.next() });
    }
    Ok(out)
}

fn normalize_order(
    list: Vec<Value>,
    order: &[Value],
    merge_key: &str,
    kind: ElementKind,
) -> Result<Vec<Value>> {
    let mut deleted = Vec::new();
    let mut kept = Vec::with_capacity(list.len());
    if kind == ElementKind::Map {
        for element in list.iter().chain(order) {
            let Value::Object(members) = element else {
                return Err(bad_arg_type(MAP_TYPE, element));
            };
            if !members.contains_key(merge_key) {
                return Err(no_merge_key(members, merge_key));
            }
        }
        for element in list {
            if is_delete(&element) {
                deleted.push(element);
            } else {
                kept.push(element);
            }
        }
    } else {
        kept = list;
    }
    let mut ranked: Vec<(Option<usize>, Value)> = kept
        .into_iter()
        .map(|element| (position(order, &element, merge_key, kind), element))
        .collect();
    reference_stable_sort(&mut ranked, |a, b| match (a.0, b.0) {
        (Some(a), Some(b)) => a < b,
        _ => true,
    });
    Ok(ranked
        .into_iter()
        .map(|(_, element)| element)
        .chain(deleted)
        .collect())
}

/// The reference implementation's stable sort, step for step. Its `less`
/// here is not a strict order (an element without a position is less than
/// everything), so the result depends on the algorithm and no other sort
/// reproduces it.
fn reference_stable_sort<T>(data: &mut [T], less: impl Fn(&T, &T) -> bool + Copy) {
    const BLOCK: usize = 20;
    let n = data.len();
    let mut start = 0;
    while start + BLOCK <= n {
        insertion_sort(&mut data[start..start + BLOCK], less);
        start += BLOCK;
    }
    insertion_sort(&mut data[start..], less);

    let mut block = BLOCK;
    while block < n {
        let mut a = 0;
        while a + 2 * block <= n {
            sym_merge(data, a, a + block, a + 2 * block, less);
            a += 2 * block;
        }
        if a + block < n {
            sym_merge(data, a, a + block, n, less);
        }
        block *= 2;
    }
}

fn insertion_sort<T>(data: &mut [T], less: impl Fn(&T, &T) -> bool) {
    for i in 1..data.len() {
        let mut j = i;
        while j > 0 && less(&data[j], &data[j - 1]) {
            data.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// Merges the sorted runs `data[a..m]` and `data[m..b]` in place.
fn sym_merge<T>(
    data: &mut [T],
    a: usize,
    m: usize,
    b: usize,
    less: impl Fn(&T, &T) -> bool + Copy,
) {
    if m - a == 1 {
        let (mut i, mut j) = (m, b);
        while i < j {
            let h = usize::midpoint(i, j);
            if less(&data[h], &data[a]) {
                i = h + 1;
            } else {
                j = h;
            }
        }
        for k in a..i - 1 {
            data.swap(k, k + 1);
        }
        return;
    }
    if b - m == 1 {
        let (mut i, mut j) = (a, m);
        while i < j {
            let h = usize::midpoint(i, j);
            if less(&data[m], &data[h]) {
                j = h;
            } else {
                i = h + 1;
            }
        }
        for k in (i + 1..=m).rev() {
            data.swap(k, k - 1);
        }
        return;
    }
    let mid = usize::midpoint(a, b);
    let n = mid + m;
    let (mut start, mut r) = if m > mid { (n - b, mid) } else { (a, m) };
    let p = n - 1;
    while start < r {
        let c = usize::midpoint(start, r);
        if less(&data[p - c], &data[c]) {
            r = c;
        } else {
            start = c + 1;
        }
    }
    let end = n - start;
    if start < m && m < end {
        data[start..end].rotate_left(m - start);
    }
    if a < start && start < mid {
        sym_merge(data, a, start, mid, less);
    }
    if mid < end && end < b {
        sym_merge(data, mid, end, b, less);
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;
    use crate::schema::{OwnedSchema, Tables};

    #[derive(Deserialize)]
    struct Case {
        #[serde(rename = "fn")]
        function: String,
        #[serde(rename = "type")]
        type_name: String,
        a: Object,
        b: Object,
        out: Option<Object>,
        error: Option<String>,
    }

    fn finalizers(names: impl Iterator<Item = String>) -> Object {
        let names: Vec<String> = names.collect();
        let object = json!({"metadata": {"finalizers": names}});
        object.as_object().unwrap().clone()
    }

    #[test]
    fn lists_of_too_many_elements_are_not_merged() {
        let schema = Tables::builtin().kind("", "v1", "ConfigMap").unwrap();
        let names = |range: std::ops::Range<u32>| finalizers(range.map(|i| format!("a/{i}")));
        let attack = names(0..350_000);
        for original in [finalizers(["b/1".to_owned()].into_iter()), attack.clone()] {
            assert_eq!(
                apply(&original, attack.clone(), schema),
                Err(StrategicPatchError::TooManyElements)
            );
        }

        let mut left = MAX_COMPARISONS;
        let merged = merge_map(names(0..200), names(100..400), schema, &mut left).unwrap();
        let merged = merged["metadata"]["finalizers"].as_array().unwrap().len();
        assert_eq!(merged, 400);
        assert_eq!(MAX_COMPARISONS - left, 500 * 500);
    }

    #[test]
    fn a_deleted_element_costs_no_copy_of_the_last_one() {
        let schema = Tables::builtin().kind("", "v1", "Pod").unwrap();
        let spec = |containers: Value| {
            let object = json!({"spec": {"containers": containers}});
            object.as_object().unwrap().clone()
        };
        let named = |name: &str| json!({"name": name, "image": name});
        let original = spec(json!([named("a"), named("b"), named("c"), named("d")]));
        let delete = |name: &str| json!({"name": name, "$patch": "delete"});
        let patch = spec(json!([delete("a"), named("e"), delete("c")]));
        assert_eq!(
            apply(&original, patch, schema).unwrap(),
            spec(json!([named("e"), named("b"), named("d")]))
        );
    }

    pub(crate) fn schema(root: &str) -> OwnedSchema {
        let definitions: Object =
            serde_json::from_str(include_str!("testdata/strategic_schema.json")).unwrap();
        OwnedSchema::from_definitions(&definitions, root, |name| {
            (name == "RawExtension").then_some(Kind::RawExtension)
        })
        .unwrap()
    }

    fn run(text: &str, function: &str, count: usize) {
        let cases: Vec<Case> = serde_json::from_str(text).unwrap();
        let cases: Vec<Case> = cases
            .into_iter()
            .filter(|case| case.function == function)
            .collect();
        assert_eq!(cases.len(), count);
        let mut failures = Vec::new();
        for case in cases {
            let schema = schema(&case.type_name);
            let got = match function {
                "apply" => apply(&case.a, case.b.clone(), schema.root()),
                _ => diff(&case.a, &case.b, schema.root()),
            };
            let want = match (&case.out, &case.error) {
                (Some(out), _) => Ok(out.clone()),
                (None, Some(error)) => Err(error.clone()),
                (None, None) => panic!("case without result"),
            };
            if got.clone().map_err(|e| e.to_string()) != want {
                failures.push(format!(
                    "a    {}\nb    {}\nwant {}\ngot  {}",
                    Value::Object(case.a),
                    Value::Object(case.b),
                    want.map_or_else(|e| e, |v| Value::Object(v).to_string()),
                    got.map_or_else(|e| e.to_string(), |v| Value::Object(v).to_string()),
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{}\n{} failures",
            failures.join("\n\n"),
            failures.len()
        );
    }

    /// Every distinct call the reference implementation's test suite makes
    /// with a typed schema, with what it returned for an object shaped as
    /// the API server's.
    #[test]
    fn reference_apply_cases() {
        run(include_str!("testdata/strategic_patch.json"), "apply", 221);
    }

    /// Random objects and patches, with what the reference implementation
    /// returned.
    #[test]
    fn reference_apply_random_cases() {
        run(
            include_str!("testdata/strategic_patch_random.json"),
            "apply",
            226,
        );
    }

    #[test]
    fn reference_diff_cases() {
        run(include_str!("testdata/strategic_patch.json"), "diff", 101);
    }

    #[test]
    fn reference_diff_random_cases() {
        run(
            include_str!("testdata/strategic_patch_random.json"),
            "diff",
            100,
        );
    }

    #[test]
    fn stable_sort_matches_any_stable_sort_on_strict_orders() {
        let mut state = 7u32;
        for len in [0, 1, 2, 19, 20, 21, 39, 40, 41, 97, 500] {
            let mut data: Vec<(u32, usize)> = (0..len)
                .map(|at| {
                    state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    ((state >> 16) % 13, at)
                })
                .collect();
            let mut expected = data.clone();
            expected.sort_by_key(|item| item.0);
            reference_stable_sort(&mut data, |a, b| a.0 < b.0);
            assert_eq!(data, expected);
        }
    }

    #[test]
    fn directives_decide_over_the_schema() {
        let schema = schema("MergeItem");
        let apply = |original: Value, patch: Value| {
            let (Value::Object(original), Value::Object(patch)) = (original, patch) else {
                panic!("not objects")
            };
            apply(&original, patch, schema.root()).map(Value::Object)
        };
        assert_eq!(
            apply(
                json!({"name": "a", "value": "b"}),
                json!({"$patch": "replace", "other": "c"})
            ),
            Ok(json!({"other": "c"}))
        );
        assert_eq!(
            apply(json!({"name": "a"}), json!({"$patch": "delete"})),
            Ok(json!({}))
        );
        assert_eq!(
            apply(json!({"name": "a"}), json!({"$patch": "frob"}))
                .unwrap_err()
                .to_string(),
            "unknown patch type: frob in map: map[$patch:frob]"
        );
        assert_eq!(
            apply(
                json!({"mergingList": [{"name": "a"}]}),
                json!({"mergingList": [{"value": "b"}]})
            )
            .unwrap_err()
            .to_string(),
            "map: map[value:b] does not contain declared merge key: name"
        );
        assert_eq!(
            apply(json!({}), json!({"$retainKeys": "name"})),
            Err(StrategicPatchError::BadRetainKeys)
        );
        assert_eq!(
            apply(json!({}), json!({"$setElementOrder": []})),
            Err(StrategicPatchError::BadSetElementOrder)
        );
        assert_eq!(
            apply(json!({}), json!({"$deleteFromPrimitiveList": [1]})),
            Err(StrategicPatchError::BadPrimitiveList)
        );
        assert_eq!(
            apply(
                json!({"mergingIntList": [[1]]}),
                json!({"mergingIntList": [[2]]})
            ),
            Err(StrategicPatchError::NoListOfLists)
        );
    }
}
