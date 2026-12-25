//! The JSONPath dialect of printer columns, scale paths and selectable fields: child
//! access by name or quoted key, indexes and slices, wildcards, recursive descent and
//! filters comparing a relative path with a literal.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
enum Step {
    Field(String),
    Index(i64),
    Slice(Option<i64>, Option<i64>),
    Wildcard,
    Recursive,
    Filter(Filter),
}

#[derive(Debug, Clone, PartialEq)]
struct Filter {
    path: JsonPath,
    /// The operator and the literal compared with; `None` tests for presence.
    comparison: Option<(Operator, Value)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

/// A parsed path, relative to the object it is evaluated on.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonPath {
    steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(String);

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn error<T>(&self, message: &str) -> Result<T, ParseError> {
        Err(ParseError(format!("{message} at position {}", self.at)))
    }

    fn eat(&mut self, prefix: &str) -> bool {
        let found = self.rest().starts_with(prefix);
        if found {
            self.at += prefix.len();
        }
        found
    }

    fn identifier(&mut self) -> &'a str {
        let rest = self.rest();
        let end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
            .unwrap_or(rest.len());
        self.at += end;
        &rest[..end]
    }

    fn quoted(&mut self) -> Result<String, ParseError> {
        let Some(quote) = self
            .rest()
            .chars()
            .next()
            .filter(|c| *c == '\'' || *c == '"')
        else {
            return self.error("expected a quoted string");
        };
        self.at += 1;
        let mut out = String::new();
        let mut chars = self.rest().char_indices();
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, escaped)) = chars.next() {
                    out.push(escaped);
                }
            } else if c == quote {
                self.at += i + 1;
                return Ok(out);
            } else {
                out.push(c);
            }
        }
        self.error("unterminated quoted string")
    }

    fn integer(&mut self) -> Option<i64> {
        let rest = self.rest();
        let end = rest
            .char_indices()
            .find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && *c == '-')))
            .map_or(rest.len(), |(i, _)| i);
        let value = rest[..end].parse().ok()?;
        self.at += end;
        Some(value)
    }

    fn steps(&mut self, nested: bool) -> Result<Vec<Step>, ParseError> {
        let mut steps = Vec::new();
        loop {
            if self.eat("..") {
                steps.push(Step::Recursive);
                let name = self.identifier();
                if !name.is_empty() {
                    steps.push(Step::Field(name.to_owned()));
                } else if self.eat("*") {
                    steps.push(Step::Wildcard);
                } else {
                    return self.error("expected a field name");
                }
            } else if self.eat(".") {
                if self.eat("*") {
                    steps.push(Step::Wildcard);
                    continue;
                }
                let name = self.identifier();
                if name.is_empty() {
                    if self.rest().is_empty() && steps.is_empty() {
                        return Ok(steps);
                    }
                    return self.error("expected a field name");
                }
                steps.push(Step::Field(name.to_owned()));
            } else if self.eat("[") {
                steps.push(self.bracket()?);
                if !self.eat("]") {
                    return self.error("expected ]");
                }
            } else if self.rest().is_empty() || nested {
                return Ok(steps);
            } else {
                return self.error("unexpected character");
            }
        }
    }

    fn bracket(&mut self) -> Result<Step, ParseError> {
        if self.eat("*") {
            return Ok(Step::Wildcard);
        }
        if self.eat("?(") {
            let filter = self.filter()?;
            if !self.eat(")") {
                return self.error("expected )");
            }
            return Ok(Step::Filter(filter));
        }
        if self.rest().starts_with(['\'', '"']) {
            return self.quoted().map(Step::Field);
        }
        let start = self.integer();
        if self.eat(":") {
            return Ok(Step::Slice(start, self.integer()));
        }
        match start {
            Some(index) => Ok(Step::Index(index)),
            None => self.error("expected an index, a slice, a key, * or a filter"),
        }
    }

    fn filter(&mut self) -> Result<Filter, ParseError> {
        if !self.eat("@") {
            return self.error("expected @");
        }
        let path = JsonPath {
            steps: self.steps(true)?,
        };
        self.at += self.rest().len() - self.rest().trim_start().len();
        let operator = [
            ("==", Operator::Equal),
            ("!=", Operator::NotEqual),
            ("<=", Operator::LessOrEqual),
            (">=", Operator::GreaterOrEqual),
            ("<", Operator::Less),
            (">", Operator::Greater),
        ]
        .into_iter()
        .find(|(text, _)| self.eat(text))
        .map(|(_, operator)| operator);
        let Some(operator) = operator else {
            return Ok(Filter {
                path,
                comparison: None,
            });
        };
        self.at += self.rest().len() - self.rest().trim_start().len();
        let literal = if self.rest().starts_with(['\'', '"']) {
            Value::String(self.quoted()?)
        } else {
            let rest = self.rest();
            let end = rest.find(')').unwrap_or(rest.len());
            let text = rest[..end].trim();
            self.at += end;
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
        };
        Ok(Filter {
            path,
            comparison: Some((operator, literal)),
        })
    }
}

fn index_of(index: i64, len: usize) -> Option<usize> {
    let len = i64::try_from(len).ok()?;
    let index = if index < 0 { index + len } else { index };
    usize::try_from(index).ok().filter(|_| index < len)
}

fn compare(operator: Operator, left: &Value, right: &Value) -> bool {
    use std::cmp::Ordering;
    let ordering = match (left, right) {
        (Value::Number(a), Value::Number(b)) => a.as_f64().partial_cmp(&b.as_f64()),
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    };
    match (operator, ordering) {
        (Operator::Equal, _) => left == right || ordering == Some(Ordering::Equal),
        (Operator::NotEqual, _) => left != right && ordering != Some(Ordering::Equal),
        (Operator::Less, Some(o)) => o == Ordering::Less,
        (Operator::LessOrEqual, Some(o)) => o != Ordering::Greater,
        (Operator::Greater, Some(o)) => o == Ordering::Greater,
        (Operator::GreaterOrEqual, Some(o)) => o != Ordering::Less,
        (_, None) => false,
    }
}

fn descendants<'a>(value: &'a Value, out: &mut Vec<&'a Value>) {
    out.push(value);
    match value {
        Value::Object(map) => map.values().for_each(|v| descendants(v, out)),
        Value::Array(list) => list.iter().for_each(|v| descendants(v, out)),
        _ => {}
    }
}

impl JsonPath {
    /// Parses a path as definitions write it: `.spec.replicas`, optionally in braces.
    ///
    /// # Errors
    /// The text is not a path of the supported dialect.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let trimmed = text.trim();
        let inner = trimmed
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .unwrap_or(trimmed);
        let inner = inner.strip_prefix('$').unwrap_or(inner);
        let mut parser = Parser { text: inner, at: 0 };
        let steps = parser.steps(false)?;
        Ok(Self { steps })
    }

    /// Every value the path selects, in document order. Missing keys select nothing.
    #[must_use]
    pub fn find<'a>(&self, root: &'a Value) -> Vec<&'a Value> {
        let mut current = vec![root];
        for step in &self.steps {
            let mut next = Vec::new();
            for value in current {
                match step {
                    Step::Field(name) => next.extend(value.get(name.as_str())),
                    Step::Index(index) => {
                        if let Value::Array(list) = value {
                            next.extend(index_of(*index, list.len()).map(|i| &list[i]));
                        }
                    }
                    Step::Slice(start, end) => {
                        if let Value::Array(list) = value {
                            let bound = |at: Option<i64>, default: usize| match at {
                                None => default,
                                Some(at) if at < 0 => {
                                    list.len().saturating_sub(usize::try_from(-at).unwrap_or(0))
                                }
                                Some(at) => usize::try_from(at).unwrap_or(0).min(list.len()),
                            };
                            let (start, end) = (bound(*start, 0), bound(*end, list.len()));
                            next.extend(list.get(start..end).into_iter().flatten());
                        }
                    }
                    Step::Wildcard => match value {
                        Value::Object(map) => next.extend(map.values()),
                        Value::Array(list) => next.extend(list),
                        _ => {}
                    },
                    Step::Recursive => descendants(value, &mut next),
                    Step::Filter(filter) => {
                        let candidates: Vec<&Value> = match value {
                            Value::Array(list) => list.iter().collect(),
                            Value::Object(map) => map.values().collect(),
                            _ => Vec::new(),
                        };
                        next.extend(candidates.into_iter().filter(|candidate| {
                            let found = filter.path.find(candidate);
                            match &filter.comparison {
                                None => !found.is_empty(),
                                Some((operator, literal)) => {
                                    found.iter().any(|v| compare(*operator, v, literal))
                                }
                            }
                        }));
                    }
                }
            }
            current = next;
        }
        current
    }
}

/// A value as text, the way a string column shows it: strings bare, composites as JSON.
#[must_use]
pub fn print(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "<nil>".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn find(path: &str, value: &Value) -> Vec<Value> {
        JsonPath::parse(path)
            .unwrap()
            .find(value)
            .into_iter()
            .cloned()
            .collect()
    }

    #[test]
    fn selects_what_the_path_names() {
        let object = json!({
            "spec": {"replicas": 3, "a-b": {"c.d": "dotted"}},
            "status": {
                "conditions": [
                    {"type": "Ready", "status": "True", "n": 1},
                    {"type": "Synced", "status": "False", "n": 5},
                ],
                "addresses": [{"value": "a"}, {"value": "b"}, {"value": "c"}],
            },
        });
        let cases = [
            (".spec.replicas", json!([3])),
            ("{.spec.replicas}", json!([3])),
            ("$.spec.replicas", json!([3])),
            (".spec.missing.deeper", json!([])),
            (".spec['a-b']['c.d']", json!(["dotted"])),
            (".spec.a-b[\"c.d\"]", json!(["dotted"])),
            (
                ".status.conditions[?(@.type==\"Ready\")].status",
                json!(["True"]),
            ),
            (
                ".status.conditions[?(@.type=='Synced')].status",
                json!(["False"]),
            ),
            (
                ".status.conditions[?(@.type!=\"Ready\")].type",
                json!(["Synced"]),
            ),
            (".status.conditions[?(@.n>1)].type", json!(["Synced"])),
            (".status.conditions[?(@.n <= 1)].type", json!(["Ready"])),
            (".status.conditions[?(@.missing)].type", json!([])),
            (
                ".status.conditions[?(@.n)].type",
                json!(["Ready", "Synced"]),
            ),
            (".status.addresses[*].value", json!(["a", "b", "c"])),
            (".status.addresses[0].value", json!(["a"])),
            (".status.addresses[-1].value", json!(["c"])),
            (".status.addresses[5].value", json!([])),
            (".status.addresses[1:].value", json!(["b", "c"])),
            (".status.addresses[:2].value", json!(["a", "b"])),
            (".status.addresses[-2:].value", json!(["b", "c"])),
            ("..value", json!(["a", "b", "c"])),
            (".spec.*", json!([{"c.d": "dotted"}, 3])),
        ];
        for (path, expected) in cases {
            assert_eq!(Value::Array(find(path, &object)), expected, "{path}");
        }
    }

    #[test]
    fn a_lone_dot_selects_the_root() {
        let object = json!({"a": 1});
        assert_eq!(find(".", &object), vec![object.clone()]);
    }

    #[test]
    fn malformed_paths_are_refused() {
        for path in ["spec", ".a[", ".a[?(x)]", ".a['b", ".a..", ".a[b]", ".a b"] {
            assert!(JsonPath::parse(path).is_err(), "{path}");
        }
    }

    #[test]
    fn prints_like_a_string_column() {
        assert_eq!(print(&json!("text")), "text");
        assert_eq!(print(&json!(3)), "3");
        assert_eq!(print(&json!(true)), "true");
        assert_eq!(print(&json!({"a": [1]})), "{\"a\":[1]}");
    }
}
