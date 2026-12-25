//! The JSONPath dialect of printer columns, parsed and evaluated as `k8s.io/client-go`
//! does: the odd corners decide which value a column shows, and whether it shows one.

use std::cmp::Ordering;

use serde_json::Value;

/// The most values an evaluation holds at a time. Repeated descents and unions multiply
/// what they select.
const MAX_VALUES: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq)]
enum Step {
    /// One value, whatever stands before it.
    Text(Value),
    /// The same value once for each value before it.
    Literal(Value),
    Field(String),
    Slice(Slice),
    Union(Vec<JsonPath>),
    Filter(Filter),
    Wildcard,
    Recursive,
    /// A word of the template language: it parses, but nothing here gives it a meaning.
    Word,
}

#[derive(Debug, Clone, PartialEq)]
struct Slice {
    start: i64,
    end: End,
    step: i64,
}

#[derive(Debug, Clone, PartialEq)]
enum End {
    /// `[2]`: a single element.
    AfterStart,
    At(i64),
    Length,
}

#[derive(Debug, Clone, PartialEq)]
struct Filter {
    left: JsonPath,
    /// `None` tests for presence.
    comparison: Option<(Operator, JsonPath)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
    /// Any other run of operator characters; it fails where it has to compare.
    Unknown,
}

/// A parsed path, relative to the object it is evaluated on.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonPath {
    steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("unterminated {0}")]
    Unterminated(&'static str),
    #[error("unrecognized character {0:?}")]
    Character(char),
    #[error("invalid multiple recursive descent")]
    RepeatedDescent,
    #[error("invalid array index {0}")]
    Index(String),
    #[error("cannot parse number {0}")]
    Number(String),
    #[error("cannot unquote {0}")]
    Quote(String),
    #[error("a filter compares with nothing")]
    Comparison,
}

/// The path asks for something the object does not allow.
#[derive(Debug, PartialEq, Eq)]
struct Unevaluable;

type Values<'a> = Vec<&'a Value>;

fn is_terminator(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\r' | '\n' | '.' | ',' | '[' | ']' | '$' | '@' | '{' | '}'
    )
}

fn is_operator(c: char) -> bool {
    matches!(c, '!' | '<' | '>' | '=')
}

/// The steps of a text up to its end or a closing brace.
fn steps(mut rest: &str) -> Result<Vec<Step>, ParseError> {
    let mut steps = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix("[?(") {
            let (step, after) = filter(after)?;
            steps.push(step);
            rest = after;
            continue;
        }
        if let Some(after) = rest.strip_prefix("..") {
            if steps.last() == Some(&Step::Recursive) {
                return Err(ParseError::RepeatedDescent);
            }
            steps.push(Step::Recursive);
            rest = after;
            if after.starts_with(|c: char| c == '_' || c.is_alphanumeric()) {
                let (step, after) = field(after)?;
                steps.push(step);
                rest = after;
            }
            continue;
        }
        let Some(first) = rest.chars().next() else {
            return Ok(steps);
        };
        let after = &rest[first.len_utf8()..];
        let step;
        (step, rest) = match first {
            '}' => return Ok(steps),
            ' ' | '@' | '$' => {
                rest = after;
                continue;
            }
            '[' => {
                let (selected, after) = bracket(after)?;
                steps.extend(selected);
                rest = after;
                continue;
            }
            '"' | '\'' => quoted(after, first)?,
            '.' => field(after)?,
            '+' | '-' => number(rest)?,
            c if c.is_ascii_digit() => number(rest)?,
            c if c == '_' || c.is_alphanumeric() => word(rest),
            c => return Err(ParseError::Character(c)),
        };
        steps.push(step);
    }
}

fn field(text: &str) -> Result<(Step, &str), ParseError> {
    let mut end = text.len();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '\\' {
            chars
                .next()
                .ok_or(ParseError::Unterminated("escape sequence"))?;
        } else if is_terminator(c) {
            end = i;
            break;
        }
    }
    let (name, rest) = text.split_at(end);
    let step = match name {
        "*" => Step::Wildcard,
        name => Step::Field(name.replace('\\', "")),
    };
    Ok((step, rest))
}

fn word(text: &str) -> (Step, &str) {
    let (word, rest) = text.split_at(text.find(is_terminator).unwrap_or(text.len()));
    let step = match word {
        "true" => Step::Literal(true.into()),
        "false" => Step::Literal(false.into()),
        _ => Step::Word,
    };
    (step, rest)
}

fn number(text: &str) -> Result<(Step, &str), ParseError> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let end = digits
        .find(|c: char| c != '.' && !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let (number, rest) = text.split_at(text.len() - digits.len() + end);
    let value = match number.parse::<i64>() {
        Ok(integer) => integer.into(),
        Err(_) => number
            .parse::<f64>()
            .map_err(|_| ParseError::Number(number.to_owned()))?
            .into(),
    };
    Ok((Step::Literal(value), rest))
}

/// Text in quotes; `text` starts after the opening one.
fn quoted(text: &str, quote: char) -> Result<(Step, &str), ParseError> {
    let mut previous = quote;
    for (i, c) in text.char_indices() {
        if c == '\n' {
            break;
        }
        if c == quote && previous != '\\' {
            let value = unescape(&text[..i], quote)?;
            return Ok((Step::Text(value.into()), &text[i + 1..]));
        }
        previous = c;
    }
    Err(ParseError::Unterminated("quoted string"))
}

fn unescape(text: &str, quote: char) -> Result<String, ParseError> {
    let refused = || ParseError::Quote(text.to_owned());
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let escaped = chars.next().ok_or_else(refused)?;
        out.push(match escaped {
            'a' => '\u{7}',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{b}',
            '\\' => '\\',
            c if c == quote => c,
            'x' | 'u' | 'U' => {
                let digits = match escaped {
                    'x' => 2,
                    'u' => 4,
                    _ => 8,
                };
                let mut code = 0;
                for _ in 0..digits {
                    let digit = chars.next().and_then(|c| c.to_digit(16));
                    code = (code << 4) | digit.ok_or_else(refused)?;
                }
                char::from_u32(code).ok_or_else(refused)?
            }
            _ => return Err(refused()),
        });
    }
    Ok(out)
}

/// What stands in brackets; `text` starts after the opening one.
fn bracket(text: &str) -> Result<(Vec<Step>, &str), ParseError> {
    let end = text
        .find([']', '\n'])
        .filter(|end| text[*end..].starts_with(']'))
        .ok_or(ParseError::Unterminated("array"))?;
    let (inner, rest) = (&text[..end], &text[end + 1..]);
    if inner.contains(',') {
        let paths = inner
            .split(',')
            .map(|part| JsonPath::parse(&format!("[{}]", part.trim_matches(' '))))
            .collect::<Result<_, _>>()?;
        return Ok((vec![Step::Union(paths)], rest));
    }
    let key = inner
        .strip_prefix('\'')
        .and_then(|key| key.strip_suffix('\''))
        .filter(|key| !key.contains('\''));
    if let Some(key) = key {
        return Ok((steps(&format!(".{key}"))?, rest));
    }
    let slice = slice(inner).ok_or_else(|| ParseError::Index(inner.to_owned()))?;
    Ok((vec![Step::Slice(slice)], rest))
}

fn slice(text: &str) -> Option<Slice> {
    if text.starts_with('+') || text.contains(":+") {
        return None;
    }
    let text = if text == "*" { ":" } else { text };
    let mut bounds = text.split(':').map(|bound| match bound {
        "" => Some(None),
        bound => bound.parse::<i64>().ok().map(Some),
    });
    let start = bounds.next()??.unwrap_or(0);
    let end = match bounds.next() {
        None => End::AfterStart,
        Some(end) => end?.map_or(End::Length, End::At),
    };
    let step = match bounds.next() {
        None => 1,
        Some(step) => step?.unwrap_or(1),
    };
    bounds
        .next()
        .is_none()
        .then_some(Slice { start, end, step })
}

/// A filter; `text` starts after its opening parenthesis.
fn filter(text: &str) -> Result<(Step, &str), ParseError> {
    let mut quote = None;
    let mut closed = false;
    let mut previous = '(';
    let mut end = None;
    for (i, c) in text.char_indices() {
        match c {
            '\n' => break,
            '"' | '\'' => match quote {
                None => quote = Some(c),
                Some(quote) => closed |= c == quote && previous != '\\',
            },
            ')' if quote.is_some() == closed => {
                end = Some(i);
                break;
            }
            _ => {}
        }
        previous = c;
    }
    let end = end.ok_or(ParseError::Unterminated("filter"))?;
    let rest = text[end + 1..]
        .strip_prefix(']')
        .ok_or(ParseError::Unterminated("array"))?;
    let inner = &text[..end];
    let presence = || {
        JsonPath::parse(inner).map(|left| Filter {
            left,
            comparison: None,
        })
    };
    let filter = match inner.find(is_operator) {
        None | Some(0) => presence()?,
        Some(at) => {
            let (left, tail) = inner.split_at(at);
            match tail.find(|c| !is_operator(c)) {
                Some(length) => {
                    let (operator, right) = tail.split_at(length);
                    let operator = match operator {
                        "==" => Operator::Equal,
                        "!=" => Operator::NotEqual,
                        "<" => Operator::Less,
                        "<=" => Operator::LessOrEqual,
                        ">" => Operator::Greater,
                        ">=" => Operator::GreaterOrEqual,
                        _ => Operator::Unknown,
                    };
                    Filter {
                        left: JsonPath::parse(left)?,
                        comparison: Some((operator, JsonPath::parse(right)?)),
                    }
                }
                None if tail.len() == 1 => presence()?,
                None => return Err(ParseError::Comparison),
            }
        }
    };
    Ok((Step::Filter(filter), rest))
}

/// Numbers compare among integers or among floats; other values only with their own kind.
fn compare(operator: Operator, left: &Value, right: &Value) -> Result<bool, Unevaluable> {
    let ordering = match (left, right) {
        (Value::Number(a), Value::Number(b)) => match (a.as_i64(), b.as_i64()) {
            (Some(a), Some(b)) => Some(a.cmp(&b)),
            (None, None) => a.as_f64().partial_cmp(&b.as_f64()),
            _ => return Err(Unevaluable),
        },
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b))
            if matches!(operator, Operator::Equal | Operator::NotEqual) =>
        {
            Some(a.cmp(b))
        }
        _ => return Err(Unevaluable),
    };
    Ok(match operator {
        Operator::Equal => ordering == Some(Ordering::Equal),
        Operator::NotEqual => ordering != Some(Ordering::Equal),
        Operator::Less => ordering == Some(Ordering::Less),
        Operator::LessOrEqual => ordering.is_some_and(Ordering::is_le),
        Operator::Greater => ordering == Some(Ordering::Greater),
        Operator::GreaterOrEqual => ordering.is_some_and(Ordering::is_ge),
        Operator::Unknown => return Err(Unevaluable),
    })
}

/// The containers and texts in a value, itself first, that are not empty.
fn descendants<'a>(value: &'a Value, out: &mut Values<'a>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            out.push(value);
            map.values().for_each(|v| descendants(v, out));
        }
        Value::Array(list) if !list.is_empty() => {
            out.push(value);
            list.iter().for_each(|v| descendants(v, out));
        }
        Value::String(text) if !text.is_empty() => out.push(value),
        _ => {}
    }
}

impl Slice {
    /// The elements the slice names, `None` if it names none.
    fn of<'a>(&self, list: &'a [Value]) -> Result<Option<&'a [Value]>, Unevaluable> {
        let length = i64::try_from(list.len()).map_err(|_| Unevaluable)?;
        let from_end = |at: i64| if at < 0 { at + length } else { at };
        let start = from_end(self.start);
        let end = match self.end {
            End::AfterStart if self.start == -1 => length,
            End::AfterStart => from_end(self.start.saturating_add(1)),
            End::At(end) => from_end(end),
            End::Length => length,
        };
        if start == end {
            return Ok(None);
        }
        if start >= length || self.step <= 0 {
            return Err(Unevaluable);
        }
        let index = |at: i64| usize::try_from(at).map_err(|_| Unevaluable);
        list.get(index(start)?..index(end)?)
            .map(Some)
            .ok_or(Unevaluable)
    }

    fn apply<'a>(&self, input: Values<'a>) -> Result<Values<'a>, Unevaluable> {
        let mut out = Vec::new();
        for value in input {
            match value {
                Value::Null => {}
                Value::Array(list) => {
                    let Some(elements) = self.of(list)? else {
                        // Upstream looks at no further list either.
                        return Ok(out);
                    };
                    let step = usize::try_from(self.step).map_err(|_| Unevaluable)?;
                    out.extend(elements.iter().step_by(step));
                }
                _ => return Err(Unevaluable),
            }
        }
        Ok(out)
    }
}

impl Filter {
    fn passes(&self, candidate: &Value) -> Result<bool, Unevaluable> {
        let left = self.left.evaluate(vec![candidate]);
        let Some((operator, right)) = &self.comparison else {
            // What cannot be evaluated counts as present.
            return Ok(left.map_or(true, |found| !found.is_empty()));
        };
        let left = match left?.as_slice() {
            [] => return Ok(false),
            [value] => *value,
            _ => return Err(Unevaluable),
        };
        match right.evaluate(vec![candidate])?.as_slice() {
            [] => Ok(false),
            [right] => compare(*operator, left, right),
            _ => Err(Unevaluable),
        }
    }
}

fn each<'a>(
    input: Values<'a>,
    select: impl Fn(&'a Value, &mut Values<'a>) -> Result<(), Unevaluable>,
) -> Result<Values<'a>, Unevaluable> {
    let mut out = Vec::new();
    for value in input {
        select(value, &mut out)?;
        if out.len() > MAX_VALUES {
            return Err(Unevaluable);
        }
    }
    Ok(out)
}

impl Step {
    fn apply<'a>(&'a self, input: Values<'a>) -> Result<Values<'a>, Unevaluable> {
        match self {
            Self::Text(text) => Ok(vec![text]),
            Self::Word => Err(Unevaluable),
            Self::Slice(slice) => slice.apply(input),
            Self::Union(paths) => {
                let mut out = Vec::new();
                for path in paths {
                    out.extend(path.evaluate(input.clone())?);
                    if out.len() > MAX_VALUES {
                        return Err(Unevaluable);
                    }
                }
                Ok(out)
            }
            Self::Literal(literal) => each(input, |_, out| {
                out.push(literal);
                Ok(())
            }),
            Self::Field(name) => each(input, |value, out| {
                out.extend(value.get(name.as_str()));
                Ok(())
            }),
            Self::Wildcard => each(input, |value, out| {
                match value {
                    Value::Object(map) => out.extend(map.values()),
                    Value::Array(list) => out.extend(list),
                    _ => {}
                }
                Ok(())
            }),
            Self::Recursive => each(input, |value, out| {
                descendants(value, out);
                Ok(())
            }),
            Self::Filter(filter) => each(input, |value, out| {
                for candidate in value.as_array().ok_or(Unevaluable)? {
                    if filter.passes(candidate)? {
                        out.push(candidate);
                    }
                }
                Ok(())
            }),
        }
    }
}

impl JsonPath {
    /// Parses a path as definitions write it: `.spec.replicas`.
    ///
    /// # Errors
    /// The text is not a path of the dialect.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        steps(text).map(|steps| Self { steps })
    }

    fn evaluate<'a>(&'a self, input: Values<'a>) -> Result<Values<'a>, Unevaluable> {
        self.steps
            .iter()
            .try_fold(input, |values, step| step.apply(values))
    }

    /// The first value the path selects; none if it cannot be evaluated on the object.
    #[must_use]
    pub fn first<'a>(&'a self, object: &'a Value) -> Option<&'a Value> {
        self.evaluate(vec![object]).ok()?.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::value::{go_json, go_print};

    use super::*;

    fn print(value: &Value) -> String {
        match value {
            Value::Null => "null".to_owned(),
            Value::Array(_) | Value::Object(_) => go_json(value),
            scalar => go_print(scalar),
        }
    }

    /// Everything the path selects, separated by spaces.
    fn select(path: &str, object: &Value) -> Result<String, Unevaluable> {
        let path = JsonPath::parse(path).unwrap();
        let found = path.evaluate(vec![object])?;
        Ok(found.into_iter().map(print).collect::<Vec<_>>().join(" "))
    }

    fn check(object: &Value, cases: &[(&str, &str)]) {
        for (path, expected) in cases {
            assert_eq!(select(path, object).as_deref(), Ok(*expected), "{path}");
        }
    }

    /// The table of upstream's `TestTypesInput` (v1.38).
    #[test]
    fn slices() {
        let types = json!({
            "bools": [true, false, true, false],
            "integers": [1, 2, 3, 4],
            "floats": [1.0, 2.2, 3.3, 4.0],
            "strings": ["one", "two", "three", "four"],
            "interfaces": [true, "one", 1, 1.1],
            "maps": [
                {"name": "one", "value": 1},
                {"name": "two", "value": 2.02},
                {"name": "three", "value": 3.03},
                {"name": "four", "value": 4.04},
            ],
        });
        check(
            &types,
            &[
                (" .bools ", "[true,false,true,false]"),
                (" .bools[0] ", "true"),
                (" .bools[-1] ", "false"),
                (" .bools[0:2] ", "true false"),
                (" .bools[:2] ", "true false"),
                (" .bools[:4:2] ", "true true"),
                (" .integers ", "[1,2,3,4]"),
                (" .integers[0] ", "1"),
                (" .integers[-2] ", "3"),
                (" .integers[0:2] ", "1 2"),
                (" .integers[:2] ", "1 2"),
                (" .integers[:4:2] ", "1 3"),
                (" .floats ", "[1,2.2,3.3,4]"),
                (" .floats[0] ", "1"),
                (" .floats[-2] ", "3.3"),
                (" .floats[0:2] ", "1 2.2"),
                (" .floats[:2] ", "1 2.2"),
                (" .floats[:4:2] ", "1 3.3"),
                (" .strings ", r#"["one","two","three","four"]"#),
                (" .strings[0] ", "one"),
                (" .strings[-2] ", "three"),
                (" .strings[0:2] ", "one two"),
                (" .strings[:2] ", "one two"),
                (" .strings[:4:2] ", "one three"),
                (" .interfaces ", r#"[true,"one",1,1.1]"#),
                (" .interfaces[0] ", "true"),
                (" .interfaces[-2] ", "1"),
                (" .interfaces[0:2] ", "true one"),
                (" .interfaces[:2] ", "true one"),
                (" .interfaces[:4:2] ", "true 1"),
                (" .maps[0] ", r#"{"name":"one","value":1}"#),
                (" .maps[-2] ", r#"{"name":"three","value":3.03}"#),
                (
                    " .maps[0:2] ",
                    r#"{"name":"one","value":1} {"name":"two","value":2.02}"#,
                ),
                (
                    " .maps[::2] ",
                    r#"{"name":"one","value":1} {"name":"three","value":3.03}"#,
                ),
                (
                    " .maps[1::2] ",
                    r#"{"name":"two","value":2.02} {"name":"four","value":4.04}"#,
                ),
            ],
        );
    }

    /// The paths of upstream's `TestStructInput` and `TestJSONInput` (v1.38).
    #[test]
    fn fields_filters_and_unions() {
        check(&json!([1, 2, 3]), &[("..", "[1,2,3]")]);
        check(&json!([2, 6, 3, 7]), &[("[?(@<5)]", "2 3")]);
        check(&json!([0, 1, 2, 3, 4]), &[("[1,3,4]", "1 3 4")]);
        check(&Value::Null, &[(r#""{""#, "{")]);
        let store = json!({
            "Book": [
                {"Author": "Nigel Rees", "Price": 8.95},
                {"Author": "Evelyn Waugh", "Price": 12.99},
            ],
            "Bicycle": [
                {"Color": "red", "IsNew": true, "Price": 19.95},
                {"Color": "green", "IsNew": false, "Price": 20.01},
            ],
            "Labels": {"web/html": 15, "k8s-app": 20},
        });
        check(
            &store,
            &[
                ("$.Labels.web/html", "15"),
                (".Labels.k8s-app", "20"),
                (".Bicycle[*].Color", "red green"),
                ("..Price", "19.95 20.01 8.95 12.99"),
                ("...Price", "19.95 20.01 8.95 12.99"),
                (".Book[-1:].Author", "Evelyn Waugh"),
                ("..Book[1].Price", "12.99"),
                (".Bicycle[?(@.IsNew==true)].Color", "red"),
                (".hello", ""),
            ],
        );
        assert_eq!(
            JsonPath::parse("......Price"),
            Err(ParseError::RepeatedDescent)
        );
        for path in ["hello", ".Labels[0]", ".Book[?(@.Price<>10)]", "end"] {
            assert_eq!(select(path, &store), Err(Unevaluable), "{path}");
        }

        let points = json!([
            {"id": "i1", "x": 4, "y": -5},
            {"id": "i2", "x": -2, "y": -5, "z": 1},
            {"id": "i5", "x": 0, "y": 2, "z": 1},
            {"id": "i7", "x": null, "y": 4},
        ]);
        check(
            &points,
            &[
                ("[?(@.z)].id", "i2 i5"),
                ("[0]['id']", "i1"),
                ("[-1]['x']", "null"),
            ],
        );
    }

    /// The paths of upstream's `TestKubernetes` (v1.38).
    #[test]
    fn nodes() {
        let node = |name: &str, cpu: &str, ready: bool, addresses: Value| {
            json!({
                "metadata": {"name": name, "labels": {"kubernetes.io/hostname": name}},
                "kind": "None",
                "status": {"capacity": {"cpu": cpu}, "ready": ready, "addresses": addresses},
            })
        };
        let nodes = json!({
            "items": [
                node("127.0.0.1", "4", true, json!([{"address": "127.0.0.1"}])),
                node("127.0.0.2", "8", false, json!([
                    {"address": "127.0.0.2"}, {"address": "127.0.0.3"},
                ])),
            ],
            "users": [
                {"name": "myself", "user": {}},
                {"name": "e2e", "user": {"password": "secret"}},
            ],
        });
        check(
            &nodes,
            &[
                (
                    ".items[*].status.addresses[*].address",
                    "127.0.0.1 127.0.0.2 127.0.0.3",
                ),
                (".items[*].metadata.name", "127.0.0.1 127.0.0.2"),
                (
                    ".items[*]['metadata.name', 'status.capacity']",
                    r#"127.0.0.1 127.0.0.2 {"cpu":"4"} {"cpu":"8"}"#,
                ),
                (r#".users[?(@.name=="e2e")].user.password"#, "secret"),
                (
                    r".items[0].metadata.labels.kubernetes\.io/hostname",
                    "127.0.0.1",
                ),
                (
                    r#".items[?(@.metadata.labels.kubernetes\.io/hostname=="127.0.0.1")].kind"#,
                    "None",
                ),
                (".items[?(@..ready==true)].metadata.name", "127.0.0.1"),
                ("..name", "127.0.0.1 127.0.0.2 myself e2e"),
            ],
        );
    }

    #[test]
    fn corners() {
        let object = json!({
            "": 7,
            "a": {"b.c": 1, "b": {"c": 2}},
            "lists": [{"l": [1]}, {"l": []}, {"l": [2]}],
            "mixed": [{"n": 1.5}, {"n": 2}],
            "others": [{"type": "x"}, {"n": 2}],
        });
        check(
            &object,
            &[
                (".", "7"),
                (".a['b.c']", "2"),
                (r".a['b\.c']", "1"),
                (".lists[*].l[*]", "1"),
                (".others[?(@.type=='x')].type", "x"),
                (r#".others[?(@.type=="\x78")].type"#, "x"),
                (".others[?(@.n >= 2)].n", "2"),
                (".others[?(@.type[0])].type", "x"),
                (".a.missing[0].x", ""),
                (".lists[1:1]", ""),
                (".a}.b", r#"{"b":{"c":2},"b.c":1}"#),
            ],
        );
        for path in [
            ".lists[1].l[0]",
            ".lists[3]",
            ".lists[-4]",
            ".lists[2:1]",
            ".lists[0:4]",
            ".lists[::-1]",
            ".mixed[?(@.n>1)].n",
            ".mixed[?(@.n=='x')]",
            ".a[?(@.b)]",
        ] {
            assert_eq!(select(path, &object), Err(Unevaluable), "{path}");
        }
    }

    #[test]
    fn malformed_paths_are_refused() {
        for path in [
            ".a[",
            ".a[0",
            ".a[b]",
            ".a[\"b\"]",
            ".a[+1]",
            ".a[1:2:3:4]",
            ".a['b",
            ".a[?(@.b]",
            ".a[?(@.b)",
            ".a[?(@.b=='c)]",
            ".a[?(@.b==)]",
            ".a\t.b",
            ".a\n",
            ".a\\",
            ".a 'b",
            ".a-1 (",
        ] {
            assert!(JsonPath::parse(path).is_err(), "{path:?}");
        }
    }
}
