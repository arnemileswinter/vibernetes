//! YAML request bodies, read the way the reference implementation reads
//! them: YAML 1.1 scalars (`yes` and `on` are booleans, `010` is eight),
//! only the first document, and the result is what the equivalent JSON
//! body would have given.

use std::collections::BTreeMap;

use saphyr_parser::{Event, Parser, ScalarStyle, ScanError, Span, Tag};
use serde_json::{Map, Number, Value};

use crate::gofmt::{FloatStyle, float, quote};
use crate::status::field::Reported;
use crate::value::{MAX_DEPTH, MAX_REQUEST_BODY, height};
use crate::weight::Weight;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum YamlError {
    #[error("yaml: {0}")]
    Syntax(String),
    #[error("yaml: invalid UTF-8")]
    NotUtf8,
    #[error("yaml: exceeded max depth of {MAX_DEPTH}")]
    TooDeep,
    #[error("yaml: document contains excessive aliasing")]
    ExcessiveAliasing,
    #[error("yaml: anchor value contains itself")]
    RecursiveAnchor,
    #[error("yaml: map merge requires map or sequence of maps as the value")]
    BadMerge,
    /// The scalar is not repeated: it may be a secret.
    #[error("yaml: cannot decode a !!str as a !!{tag}")]
    Tag { tag: String },
    #[error("Unsupported map key of type: {0}")]
    Key(&'static str),
    #[error("json: unsupported value: {0}")]
    Number(&'static str),
}

const CORE_TAGS: &str = "tag:yaml.org,2002:";

type Result<T> = std::result::Result<T, YamlError>;

/// One document of a YAML text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Document {
    /// The document as a JSON value; `null` if it is empty.
    pub value: Value,
    /// The first map keys that occur again in their map, each as
    /// `line N: key "k" already set in map` with the line of the later value: what strict
    /// decoding reports.
    pub duplicate_keys: Vec<String>,
}

/// The first document of `text` as a JSON value; `null` if there is none.
///
/// # Errors
///
/// The text is not YAML, nests too deep, has anchors, aliases and tags that expand it by
/// more than [`MAX_REQUEST_BODY`], or holds what JSON cannot: a map key that is
/// not a string, integer or boolean, or a number that is not finite.
pub fn to_value(text: &[u8]) -> Result<Value> {
    first(text).map(|document| document.value)
}

/// The [`Document::duplicate_keys`] of the first document. Empty for text [`to_value`]
/// refuses.
#[must_use]
pub fn duplicate_keys(text: &[u8]) -> Vec<String> {
    first(text)
        .map(|document| document.duplicate_keys)
        .unwrap_or_default()
}

/// Every document of `text`, read one at a time. Ends after the first that cannot be read,
/// for the reasons of [`to_value`].
///
/// # Errors
///
/// The text is not UTF-8.
pub fn documents(text: &[u8]) -> Result<impl Iterator<Item = Result<Document>>> {
    let mut reader = reader(text)?;
    let mut ended = false;
    Ok(std::iter::from_fn(move || {
        if ended {
            return None;
        }
        let next = reader.document().transpose();
        ended = !matches!(next, Some(Ok(_)));
        next
    }))
}

/// The bytes the first document of `text` takes as a value, as
/// [`of_json`](crate::weight::of_json) tells them.
#[must_use]
pub fn weight(text: &[u8]) -> usize {
    let mut weight = Weight::new();
    let Ok(text) = std::str::from_utf8(text) else {
        return weight.bytes;
    };
    for event in Parser::new_from_str(text) {
        let Ok((event, _)) = event else { break };
        match event {
            Event::Alias(anchor) => {
                weight.node();
                weight.repeat(anchor);
            }
            Event::Scalar(text, _, anchor, _) => {
                weight.node();
                let start = weight.bytes;
                weight.text(text.len());
                weight.anchor(anchor, start);
            }
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                weight.node();
                if !weight.open(matches!(event, Event::MappingStart(..))) {
                    break;
                }
                weight.name_open(anchor);
            }
            Event::SequenceEnd | Event::MappingEnd => weight.close(),
            Event::DocumentEnd => break,
            _ => {}
        }
    }
    weight.bytes
}

fn first(text: &[u8]) -> Result<Document> {
    Ok(reader(text)?.document()?.unwrap_or_default())
}

type Next<'t> = std::result::Result<(Event<'t>, Span), ScanError>;

fn reader(text: &[u8]) -> Result<Reader<impl Iterator<Item = Next<'_>>>> {
    let text = std::str::from_utf8(text).map_err(|_| YamlError::NotUtf8)?;
    Ok(Reader {
        events: Parser::new_from_str(text),
        anchors: BTreeMap::new(),
        decoded: 0,
        aliased: 0,
        copied: 0,
        line: 0,
        duplicates: Vec::new(),
        reported: Reported::default(),
    })
}

/// What a value takes: its nodes, map keys among them, and the memory of these with their
/// text.
#[derive(Debug, Clone, Copy)]
struct Size {
    nodes: usize,
    bytes: usize,
}

impl Size {
    const NODE: Self = Self {
        nodes: 1,
        bytes: size_of::<Value>(),
    };

    fn of_scalar(value: &Value) -> Self {
        Self {
            nodes: 1,
            bytes: size_of::<Value>() + value.as_str().map_or(0, str::len),
        }
    }

    fn add(&mut self, other: Self) {
        self.nodes += other.nodes;
        self.bytes += other.bytes;
    }
}

struct Reader<I> {
    events: I,
    /// Finished anchored values.
    anchors: BTreeMap<usize, (Value, Size)>,
    decoded: usize,
    aliased: usize,
    /// The bytes the document has beyond its text: what [`charge`] allowed.
    copied: usize,
    /// Where the event read last starts.
    line: usize,
    duplicates: Vec<String>,
    /// What `duplicates` still has room for.
    reported: Reported,
}

/// The bytes copied so far with `bytes` more, which are about to be. The size of an alias
/// says nothing about that of its value, so all copies of a document together are held to
/// what a body may have.
fn charge(copied: usize, bytes: usize) -> Result<usize> {
    copied
        .checked_add(bytes)
        .filter(|copied| *copied <= MAX_REQUEST_BODY)
        .ok_or(YamlError::ExcessiveAliasing)
}

/// The share of nodes that may come from aliases: nearly all of a small
/// document, a tenth of a huge one.
fn excessive(aliased: usize, decoded: usize) -> bool {
    const SMALL: usize = 400_000;
    const LARGE: usize = 4_000_000;
    if aliased <= 100 || decoded <= 1000 {
        return false;
    }
    // Compared in thousandths: 990 for a small document down to 100.
    let allowed = if decoded <= SMALL {
        990
    } else if decoded >= LARGE {
        100
    } else {
        990 - 890 * (decoded - SMALL) / (LARGE - SMALL)
    };
    aliased.saturating_mul(1000) > allowed.saturating_mul(decoded)
}

impl<'t, I: Iterator<Item = Next<'t>>> Reader<I> {
    /// The next document, `None` after the last. Anchors do not reach across documents.
    fn document(&mut self) -> Result<Option<Document>> {
        self.anchors.clear();
        (self.decoded, self.aliased, self.copied) = (0, 0, 0);
        self.reported = Reported::default();
        loop {
            match self.next()? {
                Event::StreamStart | Event::Nothing | Event::DocumentEnd => {}
                Event::DocumentStart(_) => {
                    let first = self.next()?;
                    let value = self.node(first, 0)?.0;
                    return Ok(Some(Document {
                        value,
                        duplicate_keys: std::mem::take(&mut self.duplicates),
                    }));
                }
                _ => return Ok(None),
            }
        }
    }

    fn next(&mut self) -> Result<Event<'t>> {
        match self.events.next() {
            Some(Ok((event, span))) => {
                self.line = span.start.line();
                if let Event::Scalar(_, _, _, Some(tag))
                | Event::SequenceStart(_, Some(tag))
                | Event::MappingStart(_, Some(tag)) = &event
                    && tag.handle != CORE_TAGS
                {
                    // A `%TAG` directive gives one long prefix to every tag.
                    self.copied = charge(self.copied, tag.handle.len())?;
                }
                Ok(event)
            }
            Some(Err(e)) => Err(YamlError::Syntax(e.to_string())),
            None => Err(YamlError::Syntax("unexpected end of stream".to_owned())),
        }
    }

    fn anchored(&mut self, anchor: usize, value: Value, size: Size) -> Result<(Value, Size)> {
        if anchor != 0 {
            self.copied = charge(self.copied, size.bytes)?;
            self.anchors.insert(anchor, (value.clone(), size));
        }
        Ok((value, size))
    }

    /// The value `event` starts, below `depth` maps and lists, and its size. Nesting
    /// beyond [`MAX_DEPTH`] is refused, also where aliases would build it.
    fn node(&mut self, event: Event<'t>, depth: usize) -> Result<(Value, Size)> {
        let room = MAX_DEPTH.checked_sub(depth).ok_or(YamlError::TooDeep)?;
        if room == 0 && matches!(event, Event::SequenceStart(..) | Event::MappingStart(..)) {
            return Err(YamlError::TooDeep);
        }
        match event {
            Event::Alias(anchor) => {
                let (value, size) = self
                    .anchors
                    .get(&anchor)
                    .ok_or(YamlError::RecursiveAnchor)?;
                self.copied = charge(self.copied, size.bytes)?;
                if height(value, room).is_none() {
                    return Err(YamlError::TooDeep);
                }
                self.aliased = self.aliased.saturating_add(size.nodes);
                self.decoded = self.decoded.saturating_add(size.nodes);
                if excessive(self.aliased, self.decoded) {
                    return Err(YamlError::ExcessiveAliasing);
                }
                Ok((value.clone(), *size))
            }
            Event::Scalar(text, style, anchor, tag) => {
                self.decoded += 1;
                let value = scalar(&text, style, tag.as_deref())?;
                let size = Size::of_scalar(&value);
                self.anchored(anchor, value, size)
            }
            Event::SequenceStart(anchor, _) => {
                self.decoded += 1;
                let (mut items, mut size) = (Vec::new(), Size::NODE);
                loop {
                    let event = self.next()?;
                    if event == Event::SequenceEnd {
                        break;
                    }
                    let (item, item_size) = self.node(event, depth + 1)?;
                    items.push(item);
                    size.add(item_size);
                }
                self.anchored(anchor, Value::Array(items), size)
            }
            Event::MappingStart(anchor, _) => {
                self.decoded += 1;
                let (mut members, mut size) = (Map::new(), Size::NODE);
                loop {
                    let event = self.next()?;
                    if event == Event::MappingEnd {
                        break;
                    }
                    let merges = matches!(
                        &event,
                        Event::Scalar(text, ScalarStyle::Plain, _, None) if text == "<<"
                    );
                    let (key, key_size) = self.node(event, depth + 1)?;
                    let next = self.next()?;
                    let line = self.line;
                    let (value, value_size) = self.node(next, depth + 1)?;
                    size.add(key_size);
                    size.add(value_size);
                    if merges {
                        merge(&mut members, value)?;
                    } else {
                        let shown = match &key {
                            Value::String(text) => quote(text),
                            other => other.to_string(),
                        };
                        let again = members.insert(key_text(key)?, value).is_some();
                        if again && self.reported.take(shown.len()) {
                            self.duplicates
                                .push(format!("line {line}: key {shown} already set in map"));
                        }
                    }
                }
                self.anchored(anchor, Value::Object(members), size)
            }
            _ => Err(YamlError::Syntax("unexpected event".to_owned())),
        }
    }
}

/// `<<`: the members of a map, or of each map of a list with earlier maps
/// winning, become members here. Members that follow replace them.
fn merge(into: &mut Map<String, Value>, from: Value) -> Result<()> {
    let maps = match from {
        Value::Object(_) => vec![from],
        Value::Array(maps) => maps,
        _ => return Err(YamlError::BadMerge),
    };
    for map in maps.into_iter().rev() {
        let Value::Object(members) = map else {
            return Err(YamlError::BadMerge);
        };
        into.extend(members);
    }
    Ok(())
}

fn key_text(key: Value) -> Result<String> {
    match key {
        Value::String(text) => Ok(text),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Number(n) if n.is_f64() => Err(YamlError::Key("float64")),
        Value::Number(n) => Ok(n.to_string()),
        Value::Null => Err(YamlError::Key("<nil>")),
        Value::Array(_) => Err(YamlError::Key("[]interface {}")),
        Value::Object(_) => Err(YamlError::Key("map[interface {}]interface {}")),
    }
}

fn scalar(text: &str, style: ScalarStyle, tag: Option<&Tag>) -> Result<Value> {
    let core = tag
        .filter(|tag| tag.handle == CORE_TAGS)
        .map(|tag| tag.suffix.as_str());
    match (tag, core) {
        (None, _) if style == ScalarStyle::Plain => plain(text),
        (Some(_), Some(kind @ ("int" | "float" | "bool" | "null"))) => {
            let value = plain(text)?;
            let fits = match kind {
                "int" => value.is_i64() || value.is_u64(),
                "float" => value.is_number(),
                "bool" => value.is_boolean(),
                _ => value.is_null(),
            };
            if fits {
                Ok(value)
            } else {
                Err(YamlError::Tag {
                    tag: kind.to_owned(),
                })
            }
        }
        _ => Ok(Value::String(text.to_owned())),
    }
}

/// A plain scalar by the YAML 1.1 rules. Map keys resolve the same way, so
/// the key `y` is `true`.
fn plain(text: &str) -> Result<Value> {
    Ok(match text {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            Value::Bool(true)
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            Value::Bool(false)
        }
        ".nan" | ".NaN" | ".NAN" => return Err(YamlError::Number("NaN")),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Err(YamlError::Number("+Inf"));
        }
        "-.inf" | "-.Inf" | "-.INF" => return Err(YamlError::Number("-Inf")),
        _ => match text.as_bytes()[0] {
            b'.' => decimal(text),
            b'0'..=b'9' | b'+' | b'-' => {
                let digits = text.replace('_', "");
                integer(&digits).or_else(|| decimal(&digits))
            }
            _ => None,
        }
        .unwrap_or_else(|| Value::String(text.to_owned())),
    })
}

/// An integer with an optional sign and base prefix; a leading zero means
/// octal.
fn integer(text: &str) -> Option<Value> {
    let (negative, signed, rest) = match text.as_bytes().first()? {
        b'-' => (true, true, &text[1..]),
        b'+' => (false, true, &text[1..]),
        _ => (false, false, text),
    };
    let prefixed =
        |prefix: &[u8]| rest.len() >= 3 && rest.as_bytes()[..2].eq_ignore_ascii_case(prefix);
    let (radix, digits) = if prefixed(b"0x") {
        (16, &rest[2..])
    } else if prefixed(b"0o") {
        (8, &rest[2..])
    } else if prefixed(b"0b") {
        (2, &rest[2..])
    } else if let Some(octal) = rest.strip_prefix('0') {
        (8, octal)
    } else {
        (10, rest)
    };
    let magnitude = if digits.is_empty() && rest == "0" {
        0
    } else if digits.bytes().all(|b| b.is_ascii_alphanumeric()) {
        u64::from_str_radix(digits, radix).ok()?
    } else {
        return None;
    };
    if negative {
        let value = 0_i64.checked_sub_unsigned(magnitude)?;
        Some(Value::from(value))
    } else if signed {
        i64::try_from(magnitude).ok().map(Value::from)
    } else {
        Some(Value::from(magnitude))
    }
}

/// A decimal number: digits with an optional fraction and exponent. It is
/// the number its JSON text gives, so `1.0` is the integer one.
fn decimal(text: &str) -> Option<Value> {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mantissa_fits = match mantissa.split_once('.') {
        Some(("", fraction)) => all_digits(fraction),
        Some((whole, fraction)) => {
            all_digits(whole) && (fraction.is_empty() || all_digits(fraction))
        }
        None => all_digits(mantissa),
    };
    let exponent_fits =
        exponent.is_none_or(|e| all_digits(e.strip_prefix(['+', '-']).unwrap_or(e)));
    if !mantissa_fits || !exponent_fits {
        return None;
    }
    let number: f64 = text.parse().ok().filter(|n: &f64| n.is_finite())?;
    // Zero has no sign as an integer.
    let json = float(number + 0.0, FloatStyle::Json);
    serde_json::from_str::<Number>(&json)
        .ok()
        .map(Value::Number)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(text: &str) -> Value {
        to_value(text.as_bytes()).unwrap()
    }

    #[test]
    fn scalars_resolve_like_yaml_1_1() {
        let text = "
a: yes
b: Off
c: ~
d:
e: 010
f: 0x1F
g: 1_000
h: 1.0
i: 1.5e3
j: .5
k: '1'
l: 2026-01-01
m: 0o17
nn: -12
o: 18446744073709551615
p: 08
q: 1e400
r: !!str 12
s: !custom 12
t: +7
u: 1.25
v: \"on\"
w: n
x: 1_0.5
y: 0x
z: -9223372036854775809
";
        assert_eq!(
            read(text),
            json!({
                "a": true, "b": false, "c": null, "d": null, "e": 8, "f": 31, "g": 1000,
                "h": 1, "i": 1500, "j": 0.5, "k": "1", "l": "2026-01-01", "m": 15, "nn": -12,
                "o": 18_446_744_073_709_551_615_u64, "p": 8, "q": "1e400", "r": "12",
                "s": "12", "t": 7, "u": 1.25, "v": "on", "w": false, "x": 10.5,
                "true": "0x", "z": -9_223_372_036_854_775_808.0,
            })
        );
    }

    #[test]
    fn keys_become_strings() {
        assert_eq!(
            read("1: a\ntrue: b\nc: d\n"),
            json!({"1": "a", "true": "b", "c": "d"})
        );
        assert_eq!(to_value(b"1.5: a"), Err(YamlError::Key("float64")));
        assert_eq!(to_value(b"[a]: b"), Err(YamlError::Key("[]interface {}")));
        assert_eq!(to_value(b"~: b"), Err(YamlError::Key("<nil>")));
    }

    #[test]
    fn only_the_first_document_counts() {
        assert_eq!(read(""), Value::Null);
        assert_eq!(read("# nothing\n"), Value::Null);
        assert_eq!(read("a: 1\n---\nb: 2\n"), json!({"a": 1}));
        assert_eq!(
            read("{\"a\": [1, \"x\", {\"b\": null}]}"),
            json!({"a": [1, "x", {"b": null}]})
        );
    }

    #[test]
    fn documents_are_read_one_after_the_other() {
        let all = |text: &str| {
            let documents = documents(text.as_bytes()).unwrap();
            documents.collect::<Vec<Result<Document>>>()
        };
        let values = |text: &str| {
            let documents = all(text).into_iter();
            documents.map(|d| d.unwrap().value).collect::<Vec<_>>()
        };
        assert_eq!(values(""), [] as [Value; 0]);
        assert_eq!(
            values("# first\n---\na: 1\n---\n---\nb: 2\n...\n---\n- c\n"),
            [json!({"a": 1}), Value::Null, json!({"b": 2}), json!(["c"])]
        );
        assert_eq!(values("{\"a\": 1}"), [json!({"a": 1})]);

        let read = all("a: 1\na: 2\n---\na: 1\n");
        assert_eq!(read[0].as_ref().unwrap().duplicate_keys.len(), 1);
        assert!(read[1].as_ref().unwrap().duplicate_keys.is_empty());

        let broken = all("a: 1\n---\nb: [\n---\nc: 1\n");
        assert_eq!(broken.len(), 2);
        assert!(broken[0].is_ok() && broken[1].is_err());
        assert_eq!(
            all("a: &x 1\n---\nb: *x\n")[1]
                .as_ref()
                .unwrap_err()
                .to_string()
                .get(..5),
            Some("yaml:")
        );
        assert!(documents(&[0xff]).is_err());
    }

    #[test]
    fn no_more_than_a_hundred_duplicate_keys_are_reported() {
        let text = "a: 1\n".repeat(200_000);
        assert_eq!(read(&text), json!({"a": 1}));
        assert_eq!(duplicate_keys(text.as_bytes()).len(), Reported::MAX_COUNT);
        let mut read = documents(b"a: 1\na: 2\n---\nb: 1\nb: 2\n").unwrap();
        assert!(read.all(|document| document.unwrap().duplicate_keys.len() == 1));
    }

    #[test]
    fn later_duplicate_keys_win_and_are_reported() {
        let text = "\na: 1\nspec:\n  foo: one\n  foo: two\n  1: z\n  bar:\n    - 1\n  1: w\na: 2\n";
        assert_eq!(
            read(text),
            json!({"a": 2, "spec": {"foo": "two", "1": "w", "bar": [1]}})
        );
        assert_eq!(
            duplicate_keys(text.as_bytes()),
            [
                "line 5: key \"foo\" already set in map",
                "line 9: key 1 already set in map",
                "line 10: key \"a\" already set in map",
            ]
        );
        assert!(duplicate_keys(b"a: 1\nb: {a: 1}\n").is_empty());
        assert!(duplicate_keys(b"a: [").is_empty());
    }

    #[test]
    fn aliases_and_merges_expand() {
        let text = "
base: &base {a: 1, b: 2}
other: &other {b: 3, c: 4}
same: *base
one:
  <<: *base
  b: 5
both:
  b: 0
  <<: [*base, *other]
";
        assert_eq!(
            read(text),
            json!({
                "base": {"a": 1, "b": 2},
                "other": {"b": 3, "c": 4},
                "same": {"a": 1, "b": 2},
                "one": {"a": 1, "b": 5},
                "both": {"a": 1, "b": 2, "c": 4},
            })
        );
        assert_eq!(
            to_value(b"a: &a 1\nb:\n  <<: *a\n"),
            Err(YamlError::BadMerge)
        );
        assert_eq!(to_value(b"a: &a [*a]\n"), Err(YamlError::RecursiveAnchor));
    }

    #[test]
    fn alias_bombs_are_refused() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x]\n");
        for level in 1..10 {
            let previous = format!("*a{}", level - 1);
            let items = vec![previous; 9].join(", ");
            text.push_str(&format!("a{level}: &a{level} [{items}]\n"));
        }
        assert_eq!(to_value(text.as_bytes()), Err(YamlError::ExcessiveAliasing));
    }

    /// Reads the document of `text` and gives the bytes copied for it as well.
    fn copying(text: &str) -> (Result<Option<Document>>, usize) {
        let mut reader = reader(text.as_bytes()).unwrap();
        let read = reader.document();
        (read, reader.copied)
    }

    fn weight(value: &Value) -> usize {
        let below = match value {
            Value::String(text) => text.len(),
            Value::Array(items) => items.iter().map(weight).sum(),
            Value::Object(members) => members
                .iter()
                .map(|(key, value)| size_of::<Value>() + key.len() + weight(value))
                .sum(),
            _ => 0,
        };
        size_of::<Value>() + below
    }

    #[test]
    fn copies_are_held_to_the_size_of_a_body() {
        let long = "x".repeat(2_900_000);
        let aliases = |count: usize| vec!["*a"; count].join(", ");
        let nested = "&n [".repeat(120) + &long + &"]".repeat(120);
        let distinct: String = (0..20).fold(long.clone(), |inner, i| format!("&n{i} [{inner}]"));
        let plain = vec!["1"; 210].join(", ");
        for attack in [
            format!("a: &a \"{long}\"\nb: [{}]\n", aliases(900)),
            format!("a: &a \"{long}\"\nb: [{plain}]\nc: [{}]\n", aliases(20_000)),
            format!("a: &a {{k: \"{long}\"}}\nb: {{<<: [{}]}}\n", aliases(90)),
            format!("a: &a {{k: \"{long}\"}}\nb: {{<<: *a}}\nc: {{<<: *a}}\n"),
            format!("a: &a \"{long}\"\nb: {{*a : 1}}\n"),
            nested,
            distinct,
            format!(
                "%TAG !t! {}\n---\n[{}]\n",
                "p".repeat(1 << 20),
                vec!["!t!x y"; 300_000].join(", ")
            ),
        ] {
            let (read, copied) = copying(&attack);
            assert_eq!(read, Err(YamlError::ExcessiveAliasing), "{}", &attack[..20]);
            assert!(copied <= MAX_REQUEST_BODY);
        }
    }

    #[test]
    fn copies_within_the_budget_are_made_and_counted() {
        let long = "x".repeat(700_000);
        let text = format!("a: &a [\"{long}\"]\nb: *a\nc: {{d: *a}}\n");
        let (read, copied) = copying(&text);
        let value = read.unwrap().unwrap().value;
        assert_eq!(value["b"], value["a"]);
        assert_eq!(value["c"]["d"], value["a"]);
        assert_eq!(copied, 3 * weight(&value["a"]));
        assert!(weight(&value) <= 2 * MAX_REQUEST_BODY);

        let plain = format!("a: \"{}\"\n", "x".repeat(MAX_REQUEST_BODY));
        let (read, copied) = copying(&plain);
        assert!(read.is_ok());
        assert_eq!(copied, 0);
    }

    #[test]
    fn unfit_documents_are_errors() {
        assert_eq!(to_value(b"a: .nan"), Err(YamlError::Number("NaN")));
        assert_eq!(to_value(b"a: -.inf"), Err(YamlError::Number("-Inf")));
        assert_eq!(to_value(&[0xff]), Err(YamlError::NotUtf8));
        assert!(matches!(to_value(b"a: [1, 2"), Err(YamlError::Syntax(_))));
        let tagged = to_value(b"password: !!int hunter2").unwrap_err();
        assert_eq!(tagged.to_string(), "yaml: cannot decode a !!str as a !!int");
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert_eq!(to_value(deep.as_bytes()), Err(YamlError::TooDeep));
        let fits = "[".repeat(127) + &"]".repeat(127);
        assert!(to_value(fits.as_bytes()).is_ok());
        let over = "[".repeat(128) + &"]".repeat(128);
        assert_eq!(to_value(over.as_bytes()), Err(YamlError::TooDeep));
        let nest = |inner: &str| "[".repeat(100) + inner + &"]".repeat(100);
        let aliased = format!(
            "a: &a {}
b: {}
",
            nest("1"),
            nest("*a")
        );
        assert_eq!(to_value(aliased.as_bytes()), Err(YamlError::TooDeep));
    }
}
