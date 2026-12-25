//! Shard selectors: a share of a collection, by the hash of a field of its objects.

use std::fmt;

use thiserror::Error;

const RANGE: &str = "shardRange";
/// One past the last hash.
const END: u128 = 1 << 64;

/// The field whose hash says which share an object is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardKey {
    Uid,
    Namespace,
}

impl ShardKey {
    fn path(self) -> &'static str {
        match self {
            Self::Uid => "object.metadata.uid",
            Self::Namespace => "object.metadata.namespace",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    start: u128,
    end: u128,
}

/// Selects the objects whose hash is in one of its ranges. Written as
/// `shardRange(object.metadata.uid, '0x0000000000000000', '0x8000000000000000')`, several
/// of them joined with `||`: the part of CEL a selector may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardSelector {
    key: ShardKey,
    ranges: Vec<Range>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShardError {
    #[error("empty shard selector is not allowed; omit the parameter for unfiltered lists")]
    Empty,
    #[error("CEL parse error: {expected} expected at {found:?}")]
    Syntax {
        expected: &'static str,
        found: String,
    },
    #[error("unsupported function {0:?}; only shardRange() and || are allowed")]
    Function(String),
    #[error(
        "unsupported field path {0:?}; supported: object.metadata.uid, object.metadata.namespace"
    )]
    Field(String),
    #[error("all shard ranges must use the same field, got {0:?} and {1:?}")]
    Mixed(&'static str, &'static str),
    #[error("{0} must be a 0x-prefixed 16-digit hex value or '0x10000000000000000', got {1:?}")]
    Hex(&'static str, String),
    #[error("shard range start {0} must be less than end {1}")]
    Order(String, String),
}

/// The FNV-1a hash of 64 bits.
fn hash(value: &str) -> u64 {
    value.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

impl ShardSelector {
    /// Reads a selector.
    ///
    /// # Errors
    /// The text is no selector.
    pub fn parse(text: &str) -> Result<Self, ShardError> {
        let mut reader = Reader(text.trim());
        if reader.0.is_empty() {
            return Err(ShardError::Empty);
        }
        let mut key = None;
        let mut ranges = Vec::new();
        let mut open = 0usize;
        loop {
            while reader.takes("(") {
                open += 1;
            }
            let (found, range) = reader.range()?;
            match key {
                Some(key) if key != found => {
                    return Err(ShardError::Mixed(ShardKey::path(key), found.path()));
                }
                _ => key = Some(found),
            }
            ranges.push(range);
            while open > 0 && reader.takes(")") {
                open -= 1;
            }
            if open == 0 && reader.0.is_empty() {
                break;
            }
            reader.expect("||")?;
        }
        Ok(Self {
            key: key.unwrap_or(ShardKey::Uid),
            ranges,
        })
    }

    /// Whether an object with this UID in this namespace is selected.
    #[must_use]
    pub fn matches(&self, uid: &str, namespace: &str) -> bool {
        let hash = u128::from(hash(match self.key {
            ShardKey::Uid => uid,
            ShardKey::Namespace => namespace,
        }));
        self.ranges
            .iter()
            .any(|range| (range.start..range.end).contains(&hash))
    }
}

impl fmt::Display for ShardSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, range) in self.ranges.iter().enumerate() {
            let joined = if index == 0 { "" } else { " || " };
            let (path, start, end) = (self.key.path(), range.start, range.end);
            write!(f, "{joined}{RANGE}({path}, '{start:#018x}', '{end:#018x}')")?;
        }
        Ok(())
    }
}

/// What is left to read, without leading white space.
struct Reader<'a>(&'a str);

impl<'a> Reader<'a> {
    fn advance(&mut self, by: usize) -> &'a str {
        let (taken, rest) = self.0.split_at(by);
        self.0 = rest.trim_start();
        taken
    }

    fn takes(&mut self, symbol: &str) -> bool {
        let found = self.0.starts_with(symbol);
        if found {
            self.advance(symbol.len());
        }
        found
    }

    fn unexpected(&self, expected: &'static str) -> ShardError {
        ShardError::Syntax {
            expected,
            found: self.0.chars().take(32).collect(),
        }
    }

    fn expect(&mut self, symbol: &'static str) -> Result<(), ShardError> {
        if self.takes(symbol) {
            return Ok(());
        }
        Err(self.unexpected(symbol))
    }

    fn name(&mut self) -> Result<&'a str, ShardError> {
        let len = self
            .0
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.0.len());
        if len == 0 || self.0.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(self.unexpected("a name"));
        }
        Ok(self.advance(len))
    }

    fn range(&mut self) -> Result<(ShardKey, Range), ShardError> {
        let function = self.name()?;
        self.expect("(")?;
        if function != RANGE {
            return Err(ShardError::Function(function.to_owned()));
        }
        let mut path = self.name()?.to_owned();
        while self.takes(".") {
            path = format!("{path}.{}", self.name()?);
        }
        let key = [ShardKey::Uid, ShardKey::Namespace]
            .into_iter()
            .find(|key| key.path() == path)
            .ok_or(ShardError::Field(path))?;
        self.expect(",")?;
        let (start, start_text) = self.bound("hexStart")?;
        self.expect(",")?;
        let (end, end_text) = self.bound("hexEnd")?;
        self.expect(")")?;
        if start >= end {
            let (start, end) = (start_text.to_owned(), end_text.to_owned());
            return Err(ShardError::Order(start, end));
        }
        Ok((key, Range { start, end }))
    }

    fn bound(&mut self, name: &'static str) -> Result<(u128, &'a str), ShardError> {
        let quote = match self.0.chars().next() {
            Some(quote @ ('\'' | '"')) => quote,
            _ => return Err(self.unexpected("a string")),
        };
        let text = self.0.get(1..).unwrap_or_default();
        let Some(len) = text.find(quote) else {
            return Err(self.unexpected("a string"));
        };
        let text = text.get(..len).unwrap_or_default();
        self.advance(len + 2);
        let wrong = || ShardError::Hex(name, text.to_owned());
        let digits = text.strip_prefix("0x").ok_or_else(wrong)?;
        let lowercase = |c: char| matches!(c, '0'..='9' | 'a'..='f');
        if !digits.chars().all(lowercase) {
            return Err(wrong());
        }
        let value = u128::from_str_radix(digits, 16).map_err(|_| wrong())?;
        if digits.len() == 16 || (digits.len() == 17 && value == END) {
            Ok((value, text))
        } else {
            Err(wrong())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOWER: &str =
        "shardRange(object.metadata.uid, '0x0000000000000000', '0x8000000000000000')";
    const UPPER: &str =
        "shardRange(object.metadata.uid, '0x8000000000000000', '0x10000000000000000')";

    #[test]
    fn hashes_are_those_of_fnv_1a() {
        assert_eq!(hash(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash("a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(hash("foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn a_selector_reads_as_it_is_written() {
        let both = format!("{LOWER} || {UPPER}");
        let namespaces =
            "shardRange(object.metadata.namespace, '0x00000000000000aa', '0x00000000000000ff')";
        for text in [LOWER, UPPER, &both, namespaces] {
            assert_eq!(ShardSelector::parse(text).unwrap().to_string(), text);
        }
        for text in [
            "shardRange(object.metadata.uid,'0x0000000000000000','0x8000000000000000')",
            "  shardRange( object.metadata.uid ,  '0x0000000000000000' ,  '0x8000000000000000' )  ",
            "((shardRange(object . metadata.uid, \"0x0000000000000000\", '0x8000000000000000')))",
        ] {
            assert_eq!(ShardSelector::parse(text).unwrap().to_string(), LOWER);
        }
        let grouped = format!("({LOWER}) || ({UPPER} || {LOWER})");
        assert!(ShardSelector::parse(&grouped).is_ok());
    }

    #[test]
    fn every_object_is_in_exactly_one_share() {
        let shares = [LOWER, UPPER].map(|text| ShardSelector::parse(text).unwrap());
        let mut counts = [0; 2];
        for index in 0..100 {
            let uid = format!("{index:02}-4b1c-8000-000000000000");
            let found = [0, 1].map(|share: usize| shares[share].matches(&uid, "default"));
            assert_ne!(found[0], found[1], "{uid}");
            counts[usize::from(found[1])] += 1;
        }
        assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
        let all = ShardSelector::parse(&format!("{LOWER} || {UPPER}")).unwrap();
        assert!(all.matches("a", "") && all.matches("", ""));
        let namespaces = LOWER.replace("uid", "namespace");
        let namespaces = ShardSelector::parse(&namespaces).unwrap();
        assert_eq!(namespaces.matches("a", "n"), namespaces.matches("b", "n"));
    }

    #[test]
    fn what_is_no_selector_is_refused() {
        let zero = "'0x0000000000000000'";
        let half = "'0x8000000000000000'";
        let uid = "object.metadata.uid";
        for text in [
            String::new(),
            "   ".to_owned(),
            format!("shardRange({uid}, '0000000000000000', {half})"),
            format!("shardRange({uid}, {zero}, '8000000000000000')"),
            format!("shardRange({uid}, '0x', {half})"),
            format!("shardRange(object.metadata.name, {zero}, {half})"),
            format!("shardRange(object.metadata.labels, {zero}, {half})"),
            format!("shardRange(metadata.uid, {zero}, {half})"),
            format!("other({uid}, {zero}, {half})"),
            format!("shardRange({uid}, '0x000000000000000000', {half})"),
            format!("shardRange({uid}, '0x000000000000000g', {half})"),
            format!("shardRange({uid}, '0x000000000000000A', {half})"),
            format!("shardRange({uid}, {zero}, '0x10000000000000001')"),
            format!("{LOWER} && {UPPER}"),
            format!("shardRange({uid}, 0, 8)"),
            format!("{uid} > '0x0'"),
            format!("shardRange({uid}, {zero})"),
            format!("shardRange({uid}, hex(0), {half})"),
            format!("{LOWER} || {}", UPPER.replace("uid", "namespace")),
            format!("shardRange({uid}, '0x0', {half})"),
            format!("shardRange({uid}, {zero}, '0xff')"),
            format!("shardRange({uid}, {half}, {half})"),
            format!("shardRange({uid}, {half}, {zero})"),
            format!("({LOWER}"),
            format!("{LOWER})"),
            format!("{LOWER} ||"),
            format!("{LOWER} {UPPER}"),
            format!("shardRange({uid}, '0x0000000000000000, 1)"),
        ] {
            assert!(ShardSelector::parse(&text).is_err(), "{text}");
        }
    }
}
