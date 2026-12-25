//! Label selectors: the string grammar (`app=web,tier in (a,b),!canary`) and the structured
//! `LabelSelector` API type.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::Operator;
use crate::gofmt::quote;
use crate::meta::StringMap;
use crate::meta::validation::{is_label_value, is_qualified_name};
use crate::status::field::{BadValue, Error, ErrorList, Path};

const BINARY_OPERATORS: &str = "in, notin, =, ==, !=, gt, lt";

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum SelectorError {
    /// A requirement breaks the rules for keys, values or operator arity.
    #[error("{}", .0.aggregate().unwrap_or_default())]
    Requirement(ErrorList),
    /// A key in a selector string is not a valid label key.
    #[error("{0}")]
    Key(Error),
    #[error("unable to parse requirement: {0}")]
    UnparsableRequirement(Box<SelectorError>),
    #[error("{0}")]
    Syntax(String),
    #[error("{} is not a valid label selector operator", quote(.0))]
    UnknownOperator(String),
}

fn syntax<T>(message: String) -> Result<T, SelectorError> {
    Err(SelectorError::Syntax(message))
}

fn values_bad_value(values: &[String]) -> BadValue {
    BadValue::Json(Value::Array(
        values.iter().map(|v| Value::String(v.clone())).collect(),
    ))
}

fn key_error(key: &str, path: &Path) -> Option<Error> {
    let errs = is_qualified_name(key);
    (!errs.is_empty()).then(|| Error::invalid(path, key, errs.join("; ")))
}

/// One condition on one label key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    key: Box<str>,
    operator: Operator,
    values: Box<[Box<str>]>,
}

impl Requirement {
    /// Builds a requirement after checking it:
    /// `In`/`NotIn` need at least one value, the equality operators exactly one, `Exists` and
    /// `DoesNotExist` none, `GreaterThan`/`LessThan` exactly one integer; the key must be a
    /// valid label key and every value a valid label value.
    ///
    /// # Errors
    /// [`SelectorError::Requirement`] listing every rule that is broken.
    pub fn new(key: &str, operator: Operator, values: Vec<String>) -> Result<Self, SelectorError> {
        let mut errs = ErrorList::new();
        let root = Path::default();
        if let Some(e) = key_error(key, &root.child("key")) {
            errs.push(e);
        }
        let values_path = root.child("values");
        let mut invalid = |detail: &str| {
            errs.push(Error::invalid(
                &values_path,
                values_bad_value(&values),
                detail,
            ));
        };
        match operator {
            Operator::In | Operator::NotIn => {
                if values.is_empty() {
                    invalid("for 'in', 'notin' operators, values set can't be empty");
                }
            }
            Operator::Equals | Operator::DoubleEquals | Operator::NotEquals => {
                if values.len() != 1 {
                    invalid("exact-match compatibility requires one single value");
                }
            }
            Operator::Exists | Operator::DoesNotExist => {
                if !values.is_empty() {
                    invalid("values set must be empty for exists and does not exist");
                }
            }
            Operator::GreaterThan | Operator::LessThan => {
                if values.len() != 1 {
                    invalid("for 'Gt', 'Lt' operators, exactly one value is required");
                }
                for (i, value) in values.iter().enumerate() {
                    if value.parse::<i64>().is_err() {
                        errs.push(Error::invalid(
                            &values_path.index(i),
                            value.as_str(),
                            "for 'Gt', 'Lt' operators, the value must be an integer",
                        ));
                    }
                }
            }
        }
        for (i, value) in values.iter().enumerate() {
            let problems = is_label_value(value);
            if !problems.is_empty() {
                errs.push(Error::invalid(
                    &values_path.index(i).key(key),
                    value.as_str(),
                    problems.join("; "),
                ));
            }
        }
        if !errs.is_empty() {
            return Err(SelectorError::Requirement(errs));
        }
        Ok(Self {
            key: key.into(),
            operator,
            values: values.into_iter().map(String::into_boxed_str).collect(),
        })
    }

    fn equals(key: &str, value: &str) -> Self {
        Self {
            key: key.into(),
            operator: Operator::Equals,
            values: Box::new([value.into()]),
        }
    }

    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    #[must_use]
    pub const fn operator(&self) -> Operator {
        self.operator
    }

    /// The values in the order they were given.
    pub fn values(&self) -> impl Iterator<Item = &str> {
        self.values.iter().map(|v| &**v)
    }

    fn has_value(&self, value: &str) -> bool {
        self.values.iter().any(|v| &**v == value)
    }

    #[must_use]
    pub fn matches(&self, labels: &StringMap) -> bool {
        let label = labels.get(&self.key);
        match self.operator {
            Operator::In | Operator::Equals | Operator::DoubleEquals => {
                label.is_some_and(|v| self.has_value(v))
            }
            Operator::NotIn | Operator::NotEquals => !label.is_some_and(|v| self.has_value(v)),
            Operator::Exists => label.is_some(),
            Operator::DoesNotExist => label.is_none(),
            Operator::GreaterThan | Operator::LessThan => {
                let (Some(Ok(have)), [want]) = (label.map(str::parse::<i64>), &*self.values) else {
                    return false;
                };
                let Ok(want) = want.parse::<i64>() else {
                    return false;
                };
                if self.operator == Operator::GreaterThan {
                    have > want
                } else {
                    have < want
                }
            }
        }
    }
}

impl fmt::Display for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.operator == Operator::DoesNotExist {
            f.write_str("!")?;
        }
        f.write_str(&self.key)?;
        let set = matches!(self.operator, Operator::In | Operator::NotIn);
        f.write_str(match self.operator {
            Operator::Equals => "=",
            Operator::DoubleEquals => "==",
            Operator::NotEquals => "!=",
            Operator::In => " in (",
            Operator::NotIn => " notin (",
            Operator::GreaterThan => ">",
            Operator::LessThan => "<",
            Operator::Exists | Operator::DoesNotExist => return Ok(()),
        })?;
        let mut values: Vec<&str> = self.values().collect();
        values.sort_unstable();
        f.write_str(&values.join(","))?;
        if set {
            f.write_str(")")?;
        }
        Ok(())
    }
}

/// A conjunction of requirements, kept sorted by key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selector {
    requirements: Vec<Requirement>,
    nothing: bool,
}

impl Selector {
    /// Matches every object.
    #[must_use]
    pub const fn everything() -> Self {
        Self {
            requirements: Vec::new(),
            nothing: false,
        }
    }

    /// Matches no object.
    #[must_use]
    pub const fn nothing() -> Self {
        Self {
            requirements: Vec::new(),
            nothing: true,
        }
    }

    fn from_requirements(mut requirements: Vec<Requirement>) -> Self {
        requirements.sort_by(|a, b| a.key.cmp(&b.key));
        Self {
            requirements,
            nothing: false,
        }
    }

    /// Parses the `labelSelector` query parameter.
    ///
    /// # Errors
    /// On a syntax error or a requirement that [`Requirement::new`] rejects.
    pub fn parse(selector: &str) -> Result<Self, SelectorError> {
        Parser::new(selector).parse().map(Self::from_requirements)
    }

    /// Selects objects carrying every given label. The labels are not checked.
    #[must_use]
    pub fn from_set<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self::from_requirements(
            set.into_iter()
                .map(|(k, v)| Requirement::equals(k, v))
                .collect(),
        )
    }

    /// Selects objects carrying every given label.
    ///
    /// # Errors
    /// When a key or value is not valid for a label.
    pub fn from_validated_set<'a>(
        set: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, SelectorError> {
        set.into_iter()
            .map(|(k, v)| Requirement::new(k, Operator::Equals, vec![v.to_owned()]))
            .collect::<Result<Vec<_>, _>>()
            .map(Self::from_requirements)
    }

    /// This selector with further requirements. A selector that matches nothing stays so.
    #[must_use]
    pub fn with(mut self, requirements: impl IntoIterator<Item = Requirement>) -> Self {
        if self.nothing {
            return self;
        }
        self.requirements.extend(requirements);
        Self::from_requirements(self.requirements)
    }

    /// Whether the selector has no requirements and so matches everything.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.nothing && self.requirements.is_empty()
    }

    #[must_use]
    pub const fn matches_nothing(&self) -> bool {
        self.nothing
    }

    #[must_use]
    pub fn requirements(&self) -> &[Requirement] {
        &self.requirements
    }

    #[must_use]
    pub fn matches(&self, labels: &StringMap) -> bool {
        !self.nothing && self.requirements.iter().all(|r| r.matches(labels))
    }

    /// The value `label` must have for an object to match, if the first requirement on that
    /// key pins it.
    #[must_use]
    pub fn requires_exact_match(&self, label: &str) -> Option<&str> {
        let r = self.requirements.iter().find(|r| &*r.key == label)?;
        match (r.operator, &*r.values) {
            (Operator::Equals | Operator::DoubleEquals | Operator::In, [value]) => Some(value),
            _ => None,
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, requirement) in self.requirements.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            requirement.fmt(f)?;
        }
        Ok(())
    }
}

impl std::str::FromStr for Selector {
    type Err = SelectorError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    EndOfString,
    ClosedPar,
    Comma,
    DoesNotExist,
    DoubleEquals,
    Equals,
    GreaterThan,
    Identifier,
    In,
    LessThan,
    NotEquals,
    NotIn,
    OpenPar,
}

fn symbol_token(s: &[u8]) -> Option<Token> {
    Some(match s {
        b")" => Token::ClosedPar,
        b"," => Token::Comma,
        b"!" => Token::DoesNotExist,
        b"==" => Token::DoubleEquals,
        b"=" => Token::Equals,
        b">" => Token::GreaterThan,
        b"<" => Token::LessThan,
        b"!=" => Token::NotEquals,
        b"(" => Token::OpenPar,
        _ => return None,
    })
}

const fn is_whitespace(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_special_symbol(ch: u8) -> bool {
    matches!(ch, b'=' | b'!' | b'(' | b')' | b',' | b'>' | b'<')
}

/// Splits a selector string into tokens. All delimiters are ASCII, so every literal is a
/// valid sub-slice of the input. A NUL byte reads as end of input, as it does upstream.
struct Lexer<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn read(&mut self) -> u8 {
        match self.s.as_bytes().get(self.pos) {
            Some(b) => {
                self.pos += 1;
                *b
            }
            None => 0,
        }
    }

    fn scan_id_or_keyword(&mut self) -> (Token, &'a str) {
        let start = self.pos;
        let mut end;
        loop {
            end = self.pos;
            let ch = self.read();
            if ch == 0 {
                break;
            }
            if is_special_symbol(ch) || is_whitespace(ch) {
                self.pos -= 1;
                break;
            }
        }
        let literal = self.s.get(start..end).unwrap_or_default();
        let token = match literal {
            "in" => Token::In,
            "notin" => Token::NotIn,
            _ => Token::Identifier,
        };
        (token, literal)
    }

    /// The longest operator at the current position: one symbol, or `==` or `!=`.
    fn scan_special_symbol(&mut self) -> (Token, &'a str) {
        let bytes = self.s.as_bytes();
        let start = self.pos;
        let two = bytes.get(start..start + 2).and_then(symbol_token);
        let (token, len) = match two {
            Some(token) => (token, 2),
            None => (
                bytes
                    .get(start..=start)
                    .and_then(symbol_token)
                    .unwrap_or(Token::EndOfString),
                1,
            ),
        };
        self.pos = start + len;
        (token, self.s.get(start..start + len).unwrap_or_default())
    }

    fn lex(&mut self) -> (Token, &'a str) {
        let mut ch = self.read();
        while is_whitespace(ch) {
            ch = self.read();
        }
        if ch == 0 {
            return (Token::EndOfString, "");
        }
        self.pos -= 1;
        if is_special_symbol(ch) {
            self.scan_special_symbol()
        } else {
            self.scan_id_or_keyword()
        }
    }
}

/// Where the parser is: inside a value position `in` and `notin` are plain identifiers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    KeyAndOperator,
    Values,
}

struct Parser<'a> {
    items: Vec<(Token, &'a str)>,
    position: usize,
}

impl<'a> Parser<'a> {
    fn new(selector: &'a str) -> Self {
        let mut lexer = Lexer {
            s: selector,
            pos: 0,
        };
        let mut items = Vec::new();
        loop {
            let item = lexer.lex();
            items.push(item);
            if item.0 == Token::EndOfString {
                break;
            }
        }
        Self { items, position: 0 }
    }

    fn lookahead(&self, context: Context) -> (Token, &'a str) {
        let (token, literal) = self
            .items
            .get(self.position)
            .copied()
            .unwrap_or((Token::EndOfString, ""));
        if context == Context::Values && matches!(token, Token::In | Token::NotIn) {
            return (Token::Identifier, literal);
        }
        (token, literal)
    }

    fn consume(&mut self, context: Context) -> (Token, &'a str) {
        let item = self.lookahead(context);
        self.position += 1;
        item
    }

    fn parse(&mut self) -> Result<Vec<Requirement>, SelectorError> {
        let mut requirements = Vec::new();
        loop {
            let (token, literal) = self.lookahead(Context::Values);
            match token {
                Token::Identifier | Token::DoesNotExist => {
                    let requirement = self
                        .parse_requirement()
                        .map_err(|e| SelectorError::UnparsableRequirement(Box::new(e)))?;
                    requirements.push(requirement);
                    let (token, literal) = self.consume(Context::Values);
                    match token {
                        Token::EndOfString => return Ok(requirements),
                        Token::Comma => {
                            let (next, literal) = self.lookahead(Context::Values);
                            if !matches!(next, Token::Identifier | Token::DoesNotExist) {
                                return syntax(format!(
                                    "found '{literal}', expected: identifier after ','"
                                ));
                            }
                        }
                        _ => {
                            return syntax(format!(
                                "found '{literal}', expected: ',' or 'end of string'"
                            ));
                        }
                    }
                }
                Token::EndOfString => return Ok(requirements),
                _ => {
                    return syntax(format!(
                        "found '{literal}', expected: !, identifier, or 'end of string'"
                    ));
                }
            }
        }
    }

    fn parse_requirement(&mut self) -> Result<Requirement, SelectorError> {
        let (key, operator) = self.parse_key_and_infer_operator()?;
        if let Some(operator) = operator {
            return Requirement::new(key, operator, Vec::new());
        }
        let operator = self.parse_operator()?;
        let values = match operator {
            Operator::In | Operator::NotIn => self.parse_values()?,
            _ => self.parse_exact_value()?,
        };
        Requirement::new(
            key,
            operator,
            values.into_iter().map(str::to_owned).collect(),
        )
    }

    fn parse_key_and_infer_operator(
        &mut self,
    ) -> Result<(&'a str, Option<Operator>), SelectorError> {
        let mut operator = None;
        let (mut token, mut literal) = self.consume(Context::Values);
        if token == Token::DoesNotExist {
            operator = Some(Operator::DoesNotExist);
            (token, literal) = self.consume(Context::Values);
        }
        if token != Token::Identifier {
            return syntax(format!("found '{literal}', expected: identifier"));
        }
        // Upstream reports this error against a nil path.
        if let Some(e) = key_error(literal, &Path::default()) {
            return Err(SelectorError::Key(e));
        }
        let (next, _) = self.lookahead(Context::Values);
        if matches!(next, Token::EndOfString | Token::Comma) && operator.is_none() {
            operator = Some(Operator::Exists);
        }
        Ok((literal, operator))
    }

    fn parse_operator(&mut self) -> Result<Operator, SelectorError> {
        let (token, literal) = self.consume(Context::KeyAndOperator);
        Ok(match token {
            Token::In => Operator::In,
            Token::Equals => Operator::Equals,
            Token::DoubleEquals => Operator::DoubleEquals,
            Token::GreaterThan => Operator::GreaterThan,
            Token::LessThan => Operator::LessThan,
            Token::NotIn => Operator::NotIn,
            Token::NotEquals => Operator::NotEquals,
            _ => return syntax(format!("found '{literal}', expected: {BINARY_OPERATORS}")),
        })
    }

    fn parse_values(&mut self) -> Result<BTreeSet<&'a str>, SelectorError> {
        let (token, literal) = self.consume(Context::Values);
        if token != Token::OpenPar {
            return syntax(format!("found '{literal}' expected: '('"));
        }
        let (token, literal) = self.lookahead(Context::Values);
        match token {
            Token::Identifier | Token::Comma => {
                let values = self.parse_identifiers_list()?;
                if self.consume(Context::Values).0 != Token::ClosedPar {
                    return syntax(format!("found '{literal}', expected: ')'"));
                }
                Ok(values)
            }
            Token::ClosedPar => {
                self.consume(Context::Values);
                Ok(BTreeSet::from([""]))
            }
            _ => syntax(format!(
                "found '{literal}', expected: ',', ')' or identifier"
            )),
        }
    }

    fn parse_identifiers_list(&mut self) -> Result<BTreeSet<&'a str>, SelectorError> {
        let mut values = BTreeSet::new();
        loop {
            let (token, literal) = self.consume(Context::Values);
            match token {
                Token::Identifier => {
                    values.insert(literal);
                    let (next, literal) = self.lookahead(Context::Values);
                    match next {
                        Token::Comma => {}
                        Token::ClosedPar => return Ok(values),
                        _ => return syntax(format!("found '{literal}', expected: ',' or ')'")),
                    }
                }
                Token::Comma => {
                    // "(," starts with an empty value, ",)" ends with one, ",," holds one.
                    if values.is_empty() {
                        values.insert("");
                    }
                    match self.lookahead(Context::Values).0 {
                        Token::ClosedPar => {
                            values.insert("");
                            return Ok(values);
                        }
                        Token::Comma => {
                            values.insert("");
                        }
                        _ => {}
                    }
                }
                _ => return syntax(format!("found '{literal}', expected: ',', or identifier")),
            }
        }
    }

    fn parse_exact_value(&mut self) -> Result<BTreeSet<&'a str>, SelectorError> {
        if matches!(
            self.lookahead(Context::Values).0,
            Token::EndOfString | Token::Comma
        ) {
            return Ok(BTreeSet::from([""]));
        }
        let (token, literal) = self.consume(Context::Values);
        if token == Token::Identifier {
            return Ok(BTreeSet::from([literal]));
        }
        syntax(format!("found '{literal}', expected: identifier"))
    }
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// One entry of `matchExpressions`. The operator is `In`, `NotIn`, `Exists` or
/// `DoesNotExist`; it is kept as written so that an unknown one can be reported.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LabelSelectorRequirement {
    #[serde(default, deserialize_with = "nullable")]
    pub key: String,
    #[serde(default, deserialize_with = "nullable")]
    pub operator: String,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub values: Vec<String>,
}

/// The structured selector embedded in API objects.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelSelector {
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub match_labels: BTreeMap<String, String>,
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub match_expressions: Vec<LabelSelectorRequirement>,
}

impl LabelSelector {
    /// The equivalent selector. Without labels and expressions it matches everything.
    ///
    /// # Errors
    /// On an unknown operator or a requirement that [`Requirement::new`] rejects.
    pub fn as_selector(&self) -> Result<Selector, SelectorError> {
        let mut requirements =
            Vec::with_capacity(self.match_labels.len() + self.match_expressions.len());
        for (key, value) in &self.match_labels {
            requirements.push(Requirement::new(
                key,
                Operator::Equals,
                vec![value.clone()],
            )?);
        }
        for expression in &self.match_expressions {
            let operator = match expression.operator.as_str() {
                "In" => Operator::In,
                "NotIn" => Operator::NotIn,
                "Exists" => Operator::Exists,
                "DoesNotExist" => Operator::DoesNotExist,
                other => return Err(SelectorError::UnknownOperator(other.to_owned())),
            };
            requirements.push(Requirement::new(
                &expression.key,
                operator,
                expression.values.clone(),
            )?);
        }
        Ok(Selector::from_requirements(requirements))
    }

    /// Checks the selector as a field of an API object located at `path`.
    /// `allow_invalid_label_values` keeps stored objects with historically accepted bad
    /// values in `matchExpressions` updatable.
    #[must_use]
    pub fn validate(&self, path: &Path, allow_invalid_label_values: bool) -> ErrorList {
        let mut errs = ErrorList::new();
        let labels_path = path.child("matchLabels");
        for (key, value) in &self.match_labels {
            for msg in is_qualified_name(key) {
                errs.push(Error::invalid(&labels_path, key.as_str(), msg));
            }
            for msg in is_label_value(value) {
                errs.push(Error::invalid(&labels_path, value.as_str(), msg));
            }
        }
        for (i, expression) in self.match_expressions.iter().enumerate() {
            let path = path.child("matchExpressions").index(i);
            match expression.operator.as_str() {
                "In" | "NotIn" => {
                    if expression.values.is_empty() {
                        errs.push(Error::required(
                            &path.child("values"),
                            "must be specified when `operator` is 'In' or 'NotIn'",
                        ));
                    }
                }
                "Exists" | "DoesNotExist" => {
                    if !expression.values.is_empty() {
                        errs.push(Error::forbidden(
                            &path.child("values"),
                            "may not be specified when `operator` is 'Exists' or 'DoesNotExist'",
                        ));
                    }
                }
                other => errs.push(Error::invalid(
                    &path.child("operator"),
                    other,
                    "not a valid selector operator",
                )),
            }
            for msg in is_qualified_name(&expression.key) {
                errs.push(Error::invalid(
                    &path.child("key"),
                    expression.key.as_str(),
                    msg,
                ));
            }
            if !allow_invalid_label_values {
                for (j, value) in expression.values.iter().enumerate() {
                    for msg in is_label_value(value) {
                        errs.push(Error::invalid(
                            &path.child("values").index(j),
                            value.as_str(),
                            msg,
                        ));
                    }
                }
            }
        }
        errs
    }
}

/// The selector for an optional `LabelSelector` field: an absent one matches nothing.
///
/// # Errors
/// As [`LabelSelector::as_selector`].
pub fn label_selector_as_selector(
    selector: Option<&LabelSelector>,
) -> Result<Selector, SelectorError> {
    selector.map_or_else(|| Ok(Selector::nothing()), LabelSelector::as_selector)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(pairs: &[(&str, &str)]) -> StringMap {
        pairs.iter().copied().collect()
    }

    fn req(key: &str, operator: Operator, values: &[&str]) -> Requirement {
        Requirement::new(
            key,
            operator,
            values.iter().map(|v| (*v).to_owned()).collect(),
        )
        .unwrap()
    }

    fn tokens(s: &str) -> Vec<Token> {
        Parser::new(s).items.into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn parse_and_restring() {
        for good in [
            "x=a,y=b,z=c",
            "",
            "x!=a,y=b",
            "x=",
            "x= ",
            "x=,z= ",
            "x= ,z= ",
            "!x",
            "x>1",
            "x>1,z<5",
        ] {
            let selector = Selector::parse(good).unwrap();
            assert_eq!(selector.to_string(), good.replace(' ', ""));
        }
        for bad in ["x=a||y=b", "x==a==b", "!x=a", "x<a"] {
            assert!(Selector::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Selector::parse("x=a,a=x").unwrap().to_string(),
            Selector::parse("a=x,x=a").unwrap().to_string()
        );
    }

    #[test]
    fn parse_error_messages() {
        let err = |s: &str| Selector::parse(s).unwrap_err().to_string();
        assert_eq!(
            err("x==a==b"),
            "found '==', expected: ',' or 'end of string'"
        );
        assert_eq!(err("!x=a"), "found '=', expected: ',' or 'end of string'");
        assert_eq!(
            err("x<a"),
            "unable to parse requirement: values[0]: Invalid value: \"a\": for 'Gt', 'Lt' \
             operators, the value must be an integer"
        );
        assert_eq!(err("x,,y"), "found ',', expected: identifier after ','");
        assert_eq!(
            err(",x,y"),
            "found ',', expected: !, identifier, or 'end of string'"
        );
        assert_eq!(
            err("a in (xyz),"),
            "found '', expected: identifier after ','"
        );
        assert_eq!(
            err("("),
            "found '(', expected: !, identifier, or 'end of string'"
        );
        assert_eq!(
            err("a ("),
            "unable to parse requirement: found '(', expected: in, notin, =, ==, !=, gt, lt"
        );
        assert_eq!(
            err("a notin("),
            "unable to parse requirement: found '', expected: ',', ')' or identifier"
        );
        assert_eq!(
            err("a in (xyz abc)"),
            "unable to parse requirement: found 'abc', expected: ',' or ')'"
        );
        assert_eq!(
            err("a in xyz"),
            "unable to parse requirement: found 'xyz' expected: '('"
        );
        assert_eq!(
            err("a in (x,=)"),
            "unable to parse requirement: found '=', expected: ',', or identifier"
        );
        assert_eq!(
            err("a==="),
            "unable to parse requirement: found '=', expected: identifier"
        );
        assert_eq!(
            err("!!"),
            "unable to parse requirement: found '!', expected: identifier"
        );
        assert!(err("x=a||y=b").starts_with(
            "unable to parse requirement: values[0][x]: Invalid value: \"a||y\": a valid label \
             must be an empty string or consist of"
        ));
        assert!(err("a/b/c").starts_with(
            "unable to parse requirement: <nil>: Invalid value: \"a/b/c\": a valid label key must"
        ));
        assert!(err("x in (a b").starts_with("unable to parse requirement: found 'b', expected"));
    }

    #[test]
    fn matching() {
        let yes = |selector: &str, labels: &[(&str, &str)]| {
            assert!(
                Selector::parse(selector).unwrap().matches(&set(labels)),
                "{selector}"
            );
        };
        let no = |selector: &str, labels: &[(&str, &str)]| {
            assert!(
                !Selector::parse(selector).unwrap().matches(&set(labels)),
                "{selector}"
            );
        };
        yes("", &[("x", "y")]);
        yes("x=y", &[("x", "y")]);
        yes("x=y,z=w", &[("x", "y"), ("z", "w")]);
        yes("x!=y,z!=w", &[("x", "z"), ("z", "a")]);
        yes("notin=in", &[("notin", "in")]);
        yes("x", &[("x", "z")]);
        yes("!x", &[("y", "z")]);
        yes("x>1", &[("x", "2")]);
        yes("x<1", &[("x", "0")]);
        no("x=z", &[]);
        no("x=y", &[("x", "z")]);
        no("x=y,z=w", &[("x", "w"), ("z", "w")]);
        no("x!=y,z!=w", &[("x", "z"), ("z", "w")]);
        no("x", &[("y", "z")]);
        no("!x", &[("x", "z")]);
        no("x>1", &[("x", "0")]);
        no("x<1", &[("x", "2")]);
        no("x>1", &[]);
        no("x>1", &[("x", "v2")]);
        yes("x!=y", &[]);
        yes("x notin (y)", &[]);
        let labels = [("foo", "bar"), ("baz", "blah")];
        yes("foo=bar", &labels);
        yes("baz=blah", &labels);
        yes("foo=bar,baz=blah", &labels);
        yes("foo in (bar,x),baz notin (x)", &labels);
        no("foo=blah", &labels);
        no("baz=bar", &labels);
        no("foo=bar,foobar=bar,baz=blah", &labels);
    }

    #[test]
    fn everything_nothing_and_sets() {
        let labels = set(&[("foo", "bar"), ("baz", "blah")]);
        assert!(Selector::everything().matches(&labels));
        assert!(Selector::everything().is_empty());
        assert!(!Selector::everything().matches_nothing());
        assert!(!Selector::nothing().matches(&labels));
        assert!(!Selector::nothing().is_empty());
        assert!(Selector::nothing().matches_nothing());
        assert_eq!(Selector::nothing().to_string(), "");
        let grown = Selector::nothing().with([req("a", Operator::Exists, &[])]);
        assert!(grown.matches_nothing());
        assert!(!Selector::parse("").unwrap().matches_nothing());

        let from = |pairs: &[(&str, &str)]| Selector::from_set(pairs.iter().copied());
        assert!(from(&[]).is_empty());
        assert!(from(&[]).matches(&labels));
        assert!(from(&[("foo", "bar")]).matches(&labels));
        assert!(from(&[("baz", "blah")]).matches(&labels));
        assert!(from(&[("foo", "bar"), ("baz", "blah")]).matches(&labels));
        assert!(!from(&[("foo", "bar"), ("x", "y")]).matches(&labels));
        assert_eq!(from(&[("z", "1"), ("a", "2")]).to_string(), "a=2,z=1");
    }

    #[test]
    fn lexer_single_tokens() {
        for (s, token) in [
            ("", Token::EndOfString),
            (",", Token::Comma),
            ("notin", Token::NotIn),
            ("in", Token::In),
            ("=", Token::Equals),
            ("==", Token::DoubleEquals),
            (">", Token::GreaterThan),
            ("<", Token::LessThan),
            ("!", Token::DoesNotExist),
            ("!=", Token::NotEquals),
            ("(", Token::OpenPar),
            (")", Token::ClosedPar),
            ("~", Token::Identifier),
            ("||", Token::Identifier),
        ] {
            let (got, literal) = Lexer { s, pos: 0 }.lex();
            assert_eq!(got, token, "{s}");
            assert_eq!(literal, s);
        }
    }

    #[test]
    fn lexer_sequences() {
        use Token::{
            ClosedPar, Comma, DoesNotExist, DoubleEquals, EndOfString, Equals, GreaterThan,
            Identifier, In, LessThan, NotEquals, NotIn, OpenPar,
        };
        let cases: [(&str, &[Token]); 12] = [
            (
                "key in ( value )",
                &[Identifier, In, OpenPar, Identifier, ClosedPar],
            ),
            (
                "key notin ( value )",
                &[Identifier, NotIn, OpenPar, Identifier, ClosedPar],
            ),
            (
                "key in ( value1, value2 )",
                &[
                    Identifier, In, OpenPar, Identifier, Comma, Identifier, ClosedPar,
                ],
            ),
            ("key", &[Identifier]),
            ("!key", &[DoesNotExist, Identifier]),
            ("()", &[OpenPar, ClosedPar]),
            ("", &[]),
            (
                "x in (),y",
                &[Identifier, In, OpenPar, ClosedPar, Comma, Identifier],
            ),
            (
                "== != (), = notin",
                &[
                    DoubleEquals,
                    NotEquals,
                    OpenPar,
                    ClosedPar,
                    Comma,
                    Equals,
                    NotIn,
                ],
            ),
            ("key>2", &[Identifier, GreaterThan, Identifier]),
            ("key<1", &[Identifier, LessThan, Identifier]),
            ("a===b", &[Identifier, DoubleEquals, Equals, Identifier]),
        ];
        for (s, want) in cases {
            let mut want = want.to_vec();
            want.push(EndOfString);
            assert_eq!(tokens(s), want, "{s}");
        }
        // A NUL byte ends an identifier, or the input when a token would start there.
        assert_eq!(tokens("a\0b"), [Identifier, Identifier, EndOfString]);
        assert_eq!(tokens("a \0b"), [Identifier, EndOfString]);
    }

    #[test]
    fn parse_operator_errors() {
        for ok in ["in", "=", "==", ">", "<", "notin", "!="] {
            assert!(Parser::new(ok).parse_operator().is_ok());
        }
        for (s, found) in [("!", "!"), ("exists", "exists"), ("(", "(")] {
            assert_eq!(
                Parser::new(s).parse_operator().unwrap_err().to_string(),
                format!("found '{found}', expected: in, notin, =, ==, !=, gt, lt")
            );
        }
    }

    #[test]
    fn requirement_constructor() {
        let long = "a".repeat(254);
        type Case<'a> = (&'a str, Operator, Vec<&'a str>, Option<(&'a str, &'a str)>);
        let cases: Vec<Case<'_>> = vec![
            ("x1", Operator::In, vec![], Some(("values", "[]"))),
            ("x2", Operator::NotIn, vec![], Some(("values", "[]"))),
            ("x3", Operator::In, vec!["foo"], None),
            ("x4", Operator::NotIn, vec!["foo"], None),
            (
                "x5",
                Operator::Equals,
                vec!["bar", "foo"],
                Some(("values", "[\"bar\",\"foo\"]")),
            ),
            ("x6", Operator::Exists, vec![], None),
            ("x7", Operator::DoesNotExist, vec![], None),
            (
                "x8",
                Operator::Exists,
                vec!["foo"],
                Some(("values", "[\"foo\"]")),
            ),
            ("x9", Operator::In, vec!["bar"], None),
            ("x11", Operator::GreaterThan, vec!["1"], None),
            ("x12", Operator::LessThan, vec!["6"], None),
            ("x13", Operator::GreaterThan, vec![], Some(("values", "[]"))),
            (
                "x14",
                Operator::GreaterThan,
                vec!["bar"],
                Some(("values[0]", "\"bar\"")),
            ),
            (
                "x15",
                Operator::LessThan,
                vec!["bar"],
                Some(("values[0]", "\"bar\"")),
            ),
            (&long, Operator::Exists, vec![], Some(("key", ""))),
            (
                "x16",
                Operator::Equals,
                vec![&long],
                Some(("values[0][x16]", "")),
            ),
            (
                "x17",
                Operator::Equals,
                vec!["a b"],
                Some(("values[0][x17]", "\"a b\"")),
            ),
        ];
        for (key, operator, values, want) in cases {
            let got = Requirement::new(
                key,
                operator,
                values.iter().map(|v| (*v).to_owned()).collect(),
            );
            match (got, want) {
                (Ok(_), None) => {}
                (Err(SelectorError::Requirement(errs)), Some((field, bad))) => {
                    assert_eq!(errs.len(), 1, "{key}");
                    assert_eq!(errs.iter().next().unwrap().field, field, "{key}");
                    if !bad.is_empty() {
                        assert_eq!(
                            errs.iter().next().unwrap().bad_value.to_string(),
                            bad,
                            "{key}"
                        );
                    }
                }
                (got, want) => panic!("{key}: got {got:?}, want {want:?}"),
            }
        }
        assert_eq!(
            Requirement::new("x1", Operator::In, vec![])
                .unwrap_err()
                .to_string(),
            "values: Invalid value: []: for 'in', 'notin' operators, values set can't be empty"
        );
        assert_eq!(
            Requirement::new("x5", Operator::Equals, vec!["bar".into(), "foo".into()])
                .unwrap_err()
                .to_string(),
            "values: Invalid value: [\"bar\",\"foo\"]: exact-match compatibility requires one \
             single value"
        );
        assert_eq!(
            Requirement::new("x8", Operator::Exists, vec!["foo".into()])
                .unwrap_err()
                .to_string(),
            "values: Invalid value: [\"foo\"]: values set must be empty for exists and does not \
             exist"
        );
        assert_eq!(
            Requirement::new("x13", Operator::LessThan, vec![])
                .unwrap_err()
                .to_string(),
            "values: Invalid value: []: for 'Gt', 'Lt' operators, exactly one value is required"
        );
        let two = Requirement::new("a b", Operator::GreaterThan, vec!["x".into()])
            .unwrap_err()
            .to_string();
        assert!(two.starts_with("[key: Invalid value: \"a b\": name part must consist of"));
        assert!(two.contains(
            ", values[0]: Invalid value: \"x\": for 'Gt', 'Lt' operators, the value must be an \
             integer]"
        ));
    }

    #[test]
    fn to_string() {
        for (requirements, want) in [
            (
                vec![
                    req("x", Operator::In, &["abc", "def"]),
                    req("y", Operator::NotIn, &["jkl"]),
                    req("z", Operator::Exists, &[]),
                ],
                "x in (abc,def),y notin (jkl),z",
            ),
            (
                vec![
                    req("x", Operator::NotIn, &["abc", "def"]),
                    req("y", Operator::NotEquals, &["jkl"]),
                    req("z", Operator::DoesNotExist, &[]),
                ],
                "x notin (abc,def),y!=jkl,!z",
            ),
            (
                vec![
                    req("x", Operator::NotIn, &["abc"]),
                    req("y", Operator::In, &["jkl", "mno"]),
                    req("z", Operator::NotIn, &[""]),
                ],
                "x notin (abc),y in (jkl,mno),z notin ()",
            ),
            (
                vec![
                    req("x", Operator::Equals, &["abc"]),
                    req("y", Operator::DoubleEquals, &["jkl"]),
                    req("z", Operator::NotEquals, &["a"]),
                    req("z", Operator::Exists, &[]),
                ],
                "x=abc,y==jkl,z!=a,z",
            ),
            (
                vec![
                    req("x", Operator::GreaterThan, &["2"]),
                    req("y", Operator::LessThan, &["8"]),
                    req("z", Operator::Exists, &[]),
                ],
                "x>2,y<8,z",
            ),
            (
                vec![req("x", Operator::In, &["b", "a", "c"])],
                "x in (a,b,c)",
            ),
        ] {
            assert_eq!(Selector::everything().with(requirements).to_string(), want);
        }
    }

    #[test]
    fn requirement_matching() {
        type Case<'a> = (&'a [(&'a str, &'a str)], Vec<Requirement>, bool);
        let cases: Vec<Case<'_>> = vec![
            (
                &[("x", "foo"), ("y", "baz")],
                vec![
                    req("x", Operator::In, &["foo"]),
                    req("y", Operator::NotIn, &["alpha"]),
                ],
                true,
            ),
            (
                &[("x", "foo"), ("y", "baz")],
                vec![
                    req("x", Operator::In, &["foo"]),
                    req("y", Operator::In, &["alpha"]),
                ],
                false,
            ),
            (
                &[("y", "")],
                vec![
                    req("x", Operator::NotIn, &[""]),
                    req("y", Operator::Exists, &[]),
                ],
                true,
            ),
            (
                &[("y", "")],
                vec![
                    req("x", Operator::DoesNotExist, &[]),
                    req("y", Operator::Exists, &[]),
                ],
                true,
            ),
            (
                &[("y", "")],
                vec![
                    req("x", Operator::NotIn, &[""]),
                    req("y", Operator::DoesNotExist, &[]),
                ],
                false,
            ),
            (&[("y", "baz")], vec![req("x", Operator::In, &[""])], false),
            (
                &[("z", "2")],
                vec![req("z", Operator::GreaterThan, &["1"])],
                true,
            ),
            (
                &[("z", "v2")],
                vec![req("z", Operator::GreaterThan, &["1"])],
                false,
            ),
        ];
        for (labels, requirements, want) in cases {
            let selector = Selector::everything().with(requirements);
            assert_eq!(selector.matches(&set(labels)), want, "{selector}");
        }
    }

    #[test]
    fn set_selector_parser() {
        let ok: Vec<(&str, Vec<Requirement>)> = vec![
            ("", vec![]),
            ("\rx", vec![req("x", Operator::Exists, &[])]),
            (
                "this-is-a-dns.domain.com/key-with-dash",
                vec![req(
                    "this-is-a-dns.domain.com/key-with-dash",
                    Operator::Exists,
                    &[],
                )],
            ),
            (
                "this-is-another-dns.domain.com/key-with-dash in (so,what)",
                vec![req(
                    "this-is-another-dns.domain.com/key-with-dash",
                    Operator::In,
                    &["so", "what"],
                )],
            ),
            (
                "0.1.2.domain/99 notin (10.10.100.1, tick.tack.clock)",
                vec![req(
                    "0.1.2.domain/99",
                    Operator::NotIn,
                    &["10.10.100.1", "tick.tack.clock"],
                )],
            ),
            ("foo  in\t (abc)", vec![req("foo", Operator::In, &["abc"])]),
            ("x notin\n (abc)", vec![req("x", Operator::NotIn, &["abc"])]),
            (
                "x  notin\t\t\t(abc,def)",
                vec![req("x", Operator::NotIn, &["abc", "def"])],
            ),
            (
                "x in (abc,def)",
                vec![req("x", Operator::In, &["abc", "def"])],
            ),
            ("x in (abc,)", vec![req("x", Operator::In, &["", "abc"])]),
            ("x in (abc,abc)", vec![req("x", Operator::In, &["abc"])]),
            ("x in ()", vec![req("x", Operator::In, &[""])]),
            ("x in (a,,)", vec![req("x", Operator::In, &["", "a"])]),
            ("x in (a,,,)", vec![req("x", Operator::In, &["", "a"])]),
            ("x in (a,,,,,,)", vec![req("x", Operator::In, &["", "a"])]),
            (
                "x in (a,,a,,a,,a,,)",
                vec![req("x", Operator::In, &["", "a"])],
            ),
            (
                "x notin (abc,,def),bar,z in (),w",
                vec![
                    req("bar", Operator::Exists, &[]),
                    req("w", Operator::Exists, &[]),
                    req("x", Operator::NotIn, &["", "abc", "def"]),
                    req("z", Operator::In, &[""]),
                ],
            ),
            (
                "x,y in (a)",
                vec![
                    req("x", Operator::Exists, &[]),
                    req("y", Operator::In, &["a"]),
                ],
            ),
            ("x=a", vec![req("x", Operator::Equals, &["a"])]),
            ("x>1", vec![req("x", Operator::GreaterThan, &["1"])]),
            ("x<7", vec![req("x", Operator::LessThan, &["7"])]),
            (
                "x=a,y!=b",
                vec![
                    req("x", Operator::Equals, &["a"]),
                    req("y", Operator::NotEquals, &["b"]),
                ],
            ),
            (
                "x=a,y!=b,z in (h,i,j)",
                vec![
                    req("x", Operator::Equals, &["a"]),
                    req("y", Operator::NotEquals, &["b"]),
                    req("z", Operator::In, &["h", "i", "j"]),
                ],
            ),
            ("x notin ( )", vec![req("x", Operator::NotIn, &[""])]),
            ("x notin (, a)", vec![req("x", Operator::NotIn, &["", "a"])]),
            ("a ", vec![req("a", Operator::Exists, &[])]),
            (
                "a in (x,y,notin, z,in)",
                vec![req("a", Operator::In, &["in", "notin", "x", "y", "z"])],
            ),
        ];
        for (input, want) in ok {
            assert_eq!(
                Selector::parse(input).unwrap().requirements(),
                want,
                "{input}"
            );
        }
        for bad in [
            "x=a||y=b",
            "x,,y",
            ",x,y",
            "x nott in (y)",
            "a in (xyz),",
            "a in (xyz)b notin ()",
            "a in (xyz abc)",
            "a notin(",
            "a (",
            "(",
        ] {
            assert!(Selector::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn with_keeps_requirements_sorted() {
        let selector = Selector::parse("b=1").unwrap().with([
            req("c", Operator::In, &["x"]),
            req("a", Operator::Exists, &[]),
        ]);
        assert_eq!(selector.to_string(), "a,b=1,c in (x)");
        assert_eq!(selector.requirements()[2].key(), "c");
        assert_eq!(selector.requirements()[2].operator(), Operator::In);
        assert_eq!(
            selector.requirements()[2].values().collect::<Vec<_>>(),
            ["x"]
        );
    }

    #[test]
    fn requires_exact_match() {
        let sel = |reqs: Vec<Requirement>| Selector::everything().with(reqs);
        assert_eq!(
            sel(vec![req("key", Operator::In, &["value"])]).requires_exact_match("key"),
            Some("value")
        );
        assert_eq!(
            sel(vec![req("key", Operator::In, &["value", "value2"])]).requires_exact_match("key"),
            None
        );
        let two = sel(vec![
            req("key", Operator::In, &["value", "value1"]),
            req("key2", Operator::In, &["value2"]),
        ]);
        assert_eq!(two.requires_exact_match("key2"), Some("value2"));
        assert_eq!(two.requires_exact_match("key"), None);
        assert_eq!(
            sel(vec![req("key", Operator::Equals, &["value"])]).requires_exact_match("key"),
            Some("value")
        );
        assert_eq!(
            sel(vec![req("key", Operator::DoubleEquals, &["value"])]).requires_exact_match("key"),
            Some("value")
        );
        assert_eq!(
            sel(vec![req("key", Operator::NotEquals, &["value"])]).requires_exact_match("key"),
            None
        );
        assert_eq!(Selector::nothing().requires_exact_match("key"), None);
        assert_eq!(
            Selector::from_set([("k", "v")]).requires_exact_match("k"),
            Some("v")
        );
    }

    #[test]
    fn validated_selector_from_set() {
        let good = Selector::from_validated_set([("key", "val")]).unwrap();
        assert_eq!(
            good.requirements(),
            [req("key", Operator::Equals, &["val"])]
        );
        assert!(Selector::from_validated_set([]).unwrap().is_empty());
        let long = "axahm2EJ8Phiephe2eixohbee9eGeiyees1thuozi1xoh0GiuH3diewi8iem7Nui";
        let Err(SelectorError::Requirement(errs)) = Selector::from_validated_set([("Key", long)])
        else {
            panic!("expected a requirement error");
        };
        assert_eq!(errs.len(), 1);
        assert_eq!(errs.iter().next().unwrap().field, "values[0][Key]");
        assert_eq!(
            errs.aggregate().unwrap(),
            format!("values[0][Key]: Invalid value: \"{long}\": must be no more than 63 bytes")
        );
    }

    #[test]
    fn label_selector_as_selector_table() {
        let match_labels: BTreeMap<String, String> = [("foo".to_owned(), "bar".to_owned())].into();
        let expressions = vec![LabelSelectorRequirement {
            key: "baz".into(),
            operator: "In".into(),
            values: vec!["qux".into(), "norf".into()],
        }];
        assert!(label_selector_as_selector(None).unwrap().matches_nothing());
        let empty = label_selector_as_selector(Some(&LabelSelector::default())).unwrap();
        assert!(empty.is_empty());
        for (input, want) in [
            (
                LabelSelector {
                    match_labels: match_labels.clone(),
                    ..LabelSelector::default()
                },
                "foo=bar",
            ),
            (
                LabelSelector {
                    match_expressions: expressions.clone(),
                    ..LabelSelector::default()
                },
                "baz in (norf,qux)",
            ),
            (
                LabelSelector {
                    match_labels: match_labels.clone(),
                    match_expressions: expressions.clone(),
                },
                "baz in (norf,qux),foo=bar",
            ),
        ] {
            let got = input.as_selector().unwrap();
            assert_eq!(got.to_string(), want);
            assert_eq!(got.to_string(), Selector::parse(want).unwrap().to_string());
        }
        let exists_with_values = LabelSelector {
            match_expressions: vec![LabelSelectorRequirement {
                key: "baz".into(),
                operator: "Exists".into(),
                values: vec!["qux".into(), "norf".into()],
            }],
            ..LabelSelector::default()
        };
        assert_eq!(
            exists_with_values.as_selector().unwrap_err().to_string(),
            "values: Invalid value: [\"qux\",\"norf\"]: values set must be empty for exists and \
             does not exist"
        );
        let unknown = LabelSelector {
            match_expressions: vec![LabelSelectorRequirement {
                key: "baz".into(),
                operator: "Gt".into(),
                values: vec![],
            }],
            ..LabelSelector::default()
        };
        assert_eq!(
            unknown.as_selector().unwrap_err().to_string(),
            "\"Gt\" is not a valid label selector operator"
        );
        let all = LabelSelector {
            match_expressions: vec![
                LabelSelectorRequirement {
                    key: "a".into(),
                    operator: "NotIn".into(),
                    values: vec!["x".into()],
                },
                LabelSelectorRequirement {
                    key: "b".into(),
                    operator: "DoesNotExist".into(),
                    values: vec![],
                },
                LabelSelectorRequirement {
                    key: "c".into(),
                    operator: "Exists".into(),
                    values: vec![],
                },
            ],
            ..LabelSelector::default()
        };
        assert_eq!(all.as_selector().unwrap().to_string(), "a notin (x),!b,c");
    }

    #[test]
    fn label_selector_json() {
        let text = r#"{"matchLabels":{"app":"web"},"matchExpressions":[{"key":"tier","operator":"In","values":["a","b"]},{"key":"canary","operator":"DoesNotExist"}]}"#;
        let selector: LabelSelector = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&selector).unwrap(), text);
        assert_eq!(
            selector.as_selector().unwrap().to_string(),
            "app=web,!canary,tier in (a,b)"
        );
        assert_eq!(
            serde_json::to_string(&LabelSelector::default()).unwrap(),
            "{}"
        );
        let nulls: LabelSelector = serde_json::from_str(
            r#"{"matchLabels":null,"matchExpressions":[{"key":"k","operator":"Exists","values":null}]}"#,
        )
        .unwrap();
        assert!(nulls.match_labels.is_empty());
        assert!(nulls.match_expressions[0].values.is_empty());
    }

    #[test]
    fn label_selector_validation() {
        let path = Path::new("spec").child("selector");
        let valid: LabelSelector = serde_json::from_str(
            r#"{"matchLabels":{"app":"web"},"matchExpressions":[{"key":"k","operator":"In","values":["a"]},{"key":"k2","operator":"Exists"}]}"#,
        )
        .unwrap();
        assert!(valid.validate(&path, false).is_empty());

        let invalid: LabelSelector = serde_json::from_str(
            r#"{"matchLabels":{"a b":"-"},"matchExpressions":[
                {"key":"k","operator":"In"},
                {"key":"k","operator":"Exists","values":["-x"]},
                {"key":"","operator":"Near"}]}"#,
        )
        .unwrap();
        let errs = invalid.validate(&path, false);
        let got: Vec<String> = errs.iter().map(ToString::to_string).collect();
        assert_eq!(got.len(), 8, "{got:#?}");
        assert!(got[0].starts_with("spec.selector.matchLabels: Invalid value: \"a b\": name part"));
        assert!(
            got[1].starts_with("spec.selector.matchLabels: Invalid value: \"-\": a valid label")
        );
        assert_eq!(
            got[2],
            "spec.selector.matchExpressions[0].values: Required value: must be specified when \
             `operator` is 'In' or 'NotIn'"
        );
        assert_eq!(
            got[3],
            "spec.selector.matchExpressions[1].values: Forbidden: may not be specified when \
             `operator` is 'Exists' or 'DoesNotExist'"
        );
        assert!(
            got[4]
                .starts_with("spec.selector.matchExpressions[1].values[0]: Invalid value: \"-x\"")
        );
        assert_eq!(
            got[5],
            "spec.selector.matchExpressions[2].operator: Invalid value: \"Near\": not a valid \
             selector operator"
        );
        assert!(got[6].starts_with("spec.selector.matchExpressions[2].key: Invalid value: \"\": name part must be non-empty"));
        assert_eq!(invalid.validate(&path, true).len(), 7);
    }
}
