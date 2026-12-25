//! Strategic merge patch: a merge patch whose treatment of each field is
//! chosen by the schema (merge lists by key, merge lists of scalars as sets,
//! replace) and by directives in the patch (`$patch`, `$retainKeys`,
//! `$setElementOrder/<field>`, `$deleteFromPrimitiveList/<field>`).
//!
//! Equality of values is that of decoded JSON: `1` and `1.0` differ.

use serde_json::{Map, Value};

use crate::gofmt::{print_value, quote, type_name};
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
    /// Any other way a patch does not fit the object or the schema.
    #[error("{0}")]
    Other(String),
}

use StrategicPatchError::Other;

type Result<T> = std::result::Result<T, StrategicPatchError>;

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
    let mut found: Option<&Value> = None;
    for element in lists.iter().copied().flatten() {
        match found {
            None => {
                if element.is_array() {
                    return Err(StrategicPatchError::NoListOfLists);
                }
                found = Some(element);
            }
            Some(first) if type_name(first) != type_name(element) => {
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
        Some(other) => Ok(ElementKind::Scalar(type_name(other))),
    }
}

/// Applies a strategic merge patch to `original`, an object of the type
/// `schema` describes.
///
/// # Errors
///
/// The patch uses a directive wrongly, addresses a list element without its
/// merge key, or changes a value in a way the schema has no rule for.
pub fn apply(original: &Object, patch: Object, schema: Schema<'_>) -> Result<Object> {
    merge_map(original.clone(), patch, schema)
}

fn merge_map(mut original: Object, mut patch: Object, schema: Schema<'_>) -> Result<Object> {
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
    apply_element_order(&mut original, &mut patch, schema)?;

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
                    merge_map(current, value, subschema)?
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
    let retained = |key: &str| retain.iter().any(|kept| kept.as_str() == Some(key));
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
                    merge_slice(&mut server_order, list, subschema, meta.merge_key, false)?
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
/// left as it leaves the list: with deleted elements closed up, the last
/// element repeated in the gap, and new elements written over the gap.
fn merge_slice(
    original: &mut [Value],
    patch: &[Value],
    schema: Schema<'_>,
    merge_key: &str,
    is_delete_list: bool,
) -> Result<Vec<Value>> {
    if original.is_empty() && patch.is_empty() {
        return Ok(Vec::new());
    }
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
                    for to in at..len - 1 {
                        original[to] = original[to + 1].clone();
                    }
                    len -= 1;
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
                    current[at] = Value::Object(merge_map(found, members.clone(), schema)?);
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

/// Overwrites each later duplicate with the last element and shortens the
/// list by one; returns the length that remains in use.
fn deduplicate(list: &mut [Value]) -> usize {
    let Some(mut last) = list.len().checked_sub(1) else {
        return 0;
    };
    let mut at = 0;
    while at < last {
        let mut other = at + 1;
        while other <= last {
            if list[at] == list[other] {
                list[other] = list[last].clone();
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
    use crate::schema::OwnedSchema;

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
                _ => unreachable!(),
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
