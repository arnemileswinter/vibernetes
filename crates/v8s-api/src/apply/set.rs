//! Sets of field paths and their `FieldsV1` encoding.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::path::{PathElement, PathElementError, path_string};

/// A set of field paths, stored as a trie.
///
/// `members` are the paths that end at this node; `children` hold the paths
/// that continue. No child is ever empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Set {
    members: BTreeSet<PathElement>,
    children: BTreeMap<PathElement, Set>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldsV1Error {
    #[error("expected object")]
    NotAnObject,
    #[error("parsing key as path element: {0}")]
    Key(#[from] PathElementError),
    #[error("parsing value as set: {0}")]
    Value(Box<FieldsV1Error>),
}

impl Set {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_paths<'p>(paths: impl IntoIterator<Item = &'p [PathElement]>) -> Self {
        let mut set = Self::new();
        for path in paths {
            set.insert(path);
        }
        set
    }

    /// Adds a path; the empty path is not a member of any set.
    pub fn insert(&mut self, path: &[PathElement]) {
        match path {
            [] => {}
            [last] => {
                self.members.insert(last.clone());
            }
            [first, rest @ ..] => self.children.entry(first.clone()).or_default().insert(rest),
        }
    }

    /// Takes `path` and all paths below it out of the set.
    pub(crate) fn remove(&mut self, path: &[PathElement]) {
        match path {
            [] => {}
            [last] => {
                self.members.remove(last);
                self.children.remove(last);
            }
            [first, rest @ ..] => {
                if let Some(child) = self.children.get_mut(first) {
                    child.remove(rest);
                    if child.is_empty() {
                        self.children.remove(first);
                    }
                }
            }
        }
    }

    #[must_use]
    pub fn has(&self, path: &[PathElement]) -> bool {
        match path {
            [] => false,
            [last] => self.members.contains(last),
            [first, rest @ ..] => self.children.get(first).is_some_and(|c| c.has(rest)),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.children.is_empty()
    }

    /// The number of paths.
    #[must_use]
    pub fn size(&self) -> usize {
        self.members.len() + self.children.values().map(Self::size).sum::<usize>()
    }

    pub(crate) fn members(&self) -> impl Iterator<Item = &PathElement> {
        self.members.iter()
    }

    pub(crate) fn children(&self) -> impl Iterator<Item = (&PathElement, &Set)> {
        self.children.iter()
    }

    /// The paths below `element`, without that prefix.
    pub(crate) fn child(&self, element: &PathElement) -> Option<&Set> {
        self.children.get(element)
    }

    /// Adds the paths of `child` below `element`.
    pub(crate) fn insert_child(&mut self, element: &PathElement, child: Set) {
        if !child.is_empty() {
            self.children.insert(element.clone(), child);
        }
    }

    /// Adds `element` itself, if it is a member, and the paths of `below` below it.
    pub(crate) fn insert_node(&mut self, element: &PathElement, is_member: bool, below: Set) {
        if is_member {
            self.members.insert(element.clone());
        }
        self.insert_child(element, below);
    }

    fn with_child(mut self, element: &PathElement, child: Set) -> Self {
        if !child.is_empty() {
            self.children.insert(element.clone(), child);
        }
        self
    }

    #[must_use]
    pub fn union(&self, other: &Set) -> Set {
        let mut out = self.clone();
        out.members.extend(other.members.iter().cloned());
        for (element, child) in &other.children {
            match out.children.get_mut(element) {
                Some(mine) => *mine = mine.union(child),
                None => {
                    out.children.insert(element.clone(), child.clone());
                }
            }
        }
        out
    }

    #[must_use]
    pub fn intersection(&self, other: &Set) -> Set {
        let mut out = Set {
            members: self.members.intersection(&other.members).cloned().collect(),
            children: BTreeMap::new(),
        };
        for (element, child) in &self.children {
            if let Some(theirs) = other.children.get(element) {
                out = out.with_child(element, child.intersection(theirs));
            }
        }
        out
    }

    /// The paths of `self` that are not in `other`.
    #[must_use]
    pub fn difference(&self, other: &Set) -> Set {
        let mut out = Set {
            members: self.members.difference(&other.members).cloned().collect(),
            children: BTreeMap::new(),
        };
        for (element, child) in &self.children {
            out = match other.children.get(element) {
                Some(theirs) => out.with_child(element, child.difference(theirs)),
                None => out.with_child(element, child.clone()),
            };
        }
        out
    }

    /// The paths of `self` that are neither in `other` nor below a path in
    /// `other`.
    #[must_use]
    pub fn recursive_difference(&self, other: &Set) -> Set {
        let mut out = Set {
            members: self.members.difference(&other.members).cloned().collect(),
            children: BTreeMap::new(),
        };
        for (element, child) in &self.children {
            if other.members.contains(element) {
                continue;
            }
            out = match other.children.get(element) {
                Some(theirs) => out.with_child(element, child.recursive_difference(theirs)),
                None => out.with_child(element, child.clone()),
            };
        }
        out
    }

    /// The paths that are not a prefix of another path.
    #[must_use]
    pub fn leaves(&self) -> Set {
        Set {
            members: self
                .members
                .iter()
                .filter(|m| !self.children.contains_key(*m))
                .cloned()
                .collect(),
            children: self
                .children
                .iter()
                .map(|(element, child)| (element.clone(), child.leaves()))
                .collect(),
        }
    }

    /// Calls `visit` with every path: at each node the paths ending there,
    /// then the longer ones.
    pub fn for_each_path(&self, visit: &mut impl FnMut(&[PathElement])) {
        self.walk(&mut Vec::new(), visit);
    }

    fn walk(&self, prefix: &mut Vec<PathElement>, visit: &mut impl FnMut(&[PathElement])) {
        for member in &self.members {
            prefix.push(member.clone());
            visit(prefix);
            prefix.pop();
        }
        for (element, child) in &self.children {
            prefix.push(element.clone());
            child.walk(prefix, visit);
            prefix.pop();
        }
    }

    /// Decodes a `FieldsV1` value. Members of unknown element types are
    /// skipped.
    ///
    /// # Errors
    ///
    /// A value that is neither an object nor `null`, or a malformed member
    /// name.
    pub fn from_fields_v1(fields: &Value) -> Result<Set, FieldsV1Error> {
        Ok(read(fields)?.0.unwrap_or_default())
    }

    /// The `FieldsV1` value of the set.
    #[must_use]
    pub fn to_fields_v1(&self) -> Value {
        self.value(false)
    }

    fn value(&self, include_self: bool) -> Value {
        let mut out = Map::new();
        if include_self && !self.is_empty() {
            out.insert(".".to_owned(), Value::Object(Map::new()));
        }
        for member in &self.members {
            out.insert(member.encode(), Value::Object(Map::new()));
        }
        for (element, child) in &self.children {
            out.insert(
                element.encode(),
                child.value(self.members.contains(element)),
            );
        }
        Value::Object(out)
    }

    /// The `FieldsV1` JSON text with members in element order: fields by
    /// name, then keys, values and indexes.
    #[must_use]
    pub fn to_fields_v1_json(&self) -> String {
        let mut out = String::new();
        self.write(false, &mut out);
        out
    }

    fn write(&self, include_self: bool, out: &mut String) {
        out.push('{');
        let mut first = true;
        let mut name = |out: &mut String, name: &str| {
            if !std::mem::take(&mut first) {
                out.push(',');
            }
            out.push_str(&Value::from(name).to_string());
            out.push(':');
        };
        if include_self && !self.is_empty() {
            name(out, ".");
            out.push_str("{}");
        }
        let mut members = self.members.iter().peekable();
        let mut children = self.children.iter().peekable();
        loop {
            let member_first = match (members.peek(), children.peek()) {
                (None, None) => break,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(member), Some((element, _))) => member < element,
            };
            if member_first {
                if let Some(member) = members.next() {
                    name(out, &member.encode());
                    out.push_str("{}");
                }
            } else if let Some((element, child)) = children.next() {
                name(out, &element.encode());
                child.write(members.next_if_eq(&element).is_some(), out);
            }
        }
        out.push('}');
    }
}

impl std::fmt::Display for Set {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut lines = Vec::new();
        self.for_each_path(&mut |path| lines.push(path_string(path)));
        f.write_str(&lines.join("\n"))
    }
}

/// The set a `FieldsV1` node holds, if it has any content, and whether the
/// node itself is a member of its parent.
fn read(node: &Value) -> Result<(Option<Set>, bool), FieldsV1Error> {
    let members = match node {
        Value::Null => return Ok((None, true)),
        Value::Object(members) => members,
        _ => return Err(FieldsV1Error::NotAnObject),
    };
    let mut set: Option<Set> = None;
    let mut is_member = false;
    for (name, value) in members {
        if name == "." {
            is_member = true;
            continue;
        }
        let Some(element) = PathElement::decode(name)? else {
            continue;
        };
        let (below, child_is_member) =
            read(value).map_err(|e| FieldsV1Error::Value(Box::new(e)))?;
        if child_is_member {
            set.get_or_insert_default().members.insert(element.clone());
        }
        if let Some(below) = below {
            set.get_or_insert_default().children.insert(element, below);
        }
    }
    let is_member = is_member || set.is_none();
    Ok((set, is_member))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Case {
        a: String,
        b: String,
        union: String,
        intersection: String,
        difference: String,
        recursive_difference: String,
        leaves: String,
        paths: String,
        size: usize,
        equal: bool,
    }

    fn parse(text: &str) -> Set {
        Set::from_fields_v1(&serde_json::from_str(text).unwrap()).unwrap()
    }

    /// Random sets with the results the reference implementation computes
    /// for every operation, as the JSON text it writes.
    #[test]
    fn reference_operations() {
        let cases: Vec<Case> = serde_json::from_str(include_str!("testdata/sets.json")).unwrap();
        assert_eq!(cases.len(), 60);
        for case in cases {
            let (a, b) = (parse(&case.a), parse(&case.b));
            assert_eq!(a.to_fields_v1_json(), case.a);
            assert_eq!(b.to_fields_v1_json(), case.b);
            assert_eq!(
                a.union(&b).to_fields_v1_json(),
                case.union,
                "union of {} and {}",
                case.a,
                case.b
            );
            assert_eq!(a.intersection(&b).to_fields_v1_json(), case.intersection);
            assert_eq!(a.difference(&b).to_fields_v1_json(), case.difference);
            assert_eq!(
                a.recursive_difference(&b).to_fields_v1_json(),
                case.recursive_difference,
                "recursive difference of {} and {}",
                case.a,
                case.b
            );
            assert_eq!(a.leaves().to_fields_v1_json(), case.leaves);
            assert_eq!(a.to_string(), case.paths);
            assert_eq!(a.size(), case.size);
            assert_eq!(a == b, case.equal);
            assert_eq!(parse(&a.to_fields_v1().to_string()), a);
        }
    }

    #[test]
    fn insert_and_has() {
        let path = |names: &[&str]| -> Vec<PathElement> {
            names.iter().map(|n| PathElement::field(n)).collect()
        };
        let mut set = Set::new();
        assert!(set.is_empty());
        set.insert(&[]);
        assert!(set.is_empty());
        set.insert(&path(&["a", "b"]));
        set.insert(&path(&["a"]));
        set.insert(&path(&["c", "d", "e"]));
        assert!(set.has(&path(&["a"])));
        assert!(set.has(&path(&["a", "b"])));
        assert!(!set.has(&path(&["c"])));
        assert!(!set.has(&path(&["c", "d"])));
        assert!(!set.has(&[]));
        assert_eq!(set.size(), 3);
        assert_eq!(
            set.to_fields_v1_json(),
            r#"{"f:a":{".":{},"f:b":{}},"f:c":{"f:d":{"f:e":{}}}}"#
        );
        assert_eq!(
            set.leaves().to_fields_v1_json(),
            r#"{"f:a":{"f:b":{}},"f:c":{"f:d":{"f:e":{}}}}"#
        );
    }

    #[test]
    fn decoding_normalises() {
        let set = parse(
            r#"{"f:aad":{},"f:aaa":{},"k:{\"name\":\"second\"}":{},"k:{ \"protocol\":\"udp\",\"port\":443}":{},
                "k:{\"port\":80}":{},"v: 3":{},"v:\"aa\"":{},"v:true":{},"i:10":{},"i:2":{},"r:unknown":{"f:x":{}}}"#,
        );
        assert_eq!(
            set.to_fields_v1_json(),
            r#"{"f:aaa":{},"f:aad":{},"k:{\"name\":\"second\"}":{},"k:{\"port\":80}":{},"k:{\"port\":443,\"protocol\":\"udp\"}":{},"v:3":{},"v:\"aa\"":{},"v:true":{},"i:2":{},"i:10":{}}"#
        );
        assert_eq!(parse("null"), Set::new());
        assert_eq!(parse("{}"), Set::new());
        assert_eq!(
            parse(r#"{"f:a":null}"#).to_fields_v1_json(),
            r#"{"f:a":{}}"#
        );
        assert_eq!(
            parse(r#"{"f:a":{"r:unknown":{}}}"#).to_fields_v1_json(),
            r#"{"f:a":{}}"#
        );
        assert_eq!(
            parse(r#"{"f:a":{".":{},"f:b":{}}}"#).to_fields_v1_json(),
            r#"{"f:a":{".":{},"f:b":{}}}"#
        );
    }

    #[test]
    fn malformed_fields_are_errors() {
        for (fields, error) in [
            (json!([]), "expected object"),
            (json!(42), "expected object"),
            (json!({"f:a": 1}), "parsing value as set: expected object"),
            (json!({"f:a": []}), "parsing value as set: expected object"),
            (
                json!({"": {}}),
                "parsing key as path element: key must be 2 characters long",
            ),
            (
                json!({"x": {}}),
                "parsing key as path element: key must be 2 characters long",
            ),
            (
                json!({"xyz": {}}),
                "parsing key as path element: missing colon: xyz",
            ),
            (
                json!({"f:a": {"f:b": {"k:1": {}}}}),
                "parsing value as set: parsing value as set: parsing key as path element: \
                 expected object",
            ),
        ] {
            assert_eq!(Set::from_fields_v1(&fields).unwrap_err().to_string(), error);
        }
    }
}
