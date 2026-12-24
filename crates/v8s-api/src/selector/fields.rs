//! Field selectors: `metadata.name=web,status.phase!=Running`.

use std::fmt;

use super::Operator;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FieldSelectorError {
    #[error("invalid selector: '{selector}'; can't understand '{term}'")]
    InvalidTerm { selector: String, term: String },
    #[error("invalid field selector: invalid escape sequence: {0}")]
    InvalidEscapeSequence(String),
    /// Upstream prints the character's code point, not the character.
    #[error("invalid field selector: unescaped character in value: {}", *.0 as u32)]
    UnescapedCharacter(char),
}

/// One term of a field selector. The operator is `Equals` or `NotEquals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRequirement {
    pub field: Box<str>,
    pub operator: Operator,
    pub value: Box<str>,
}

impl FieldRequirement {
    fn matches<'a>(&self, get: &impl Fn(&str) -> Option<&'a str>) -> bool {
        let equal = get(&self.field).unwrap_or("") == &*self.value;
        equal == (self.operator != Operator::NotEquals)
    }
}

impl fmt::Display for FieldRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = if self.operator == Operator::NotEquals {
            "!="
        } else {
            "="
        };
        write!(f, "{}{op}{}", self.field, escape_value(&self.value))
    }
}

/// A conjunction of field requirements. The empty selector matches everything.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FieldSelector {
    requirements: Vec<FieldRequirement>,
}

impl FieldSelector {
    #[must_use]
    pub const fn everything() -> Self {
        Self {
            requirements: Vec::new(),
        }
    }

    /// Selects objects whose `field` equals `value`.
    #[must_use]
    pub fn one_term_equal(field: &str, value: &str) -> Self {
        Self::from_set([(field, value)])
    }

    /// Selects objects whose `field` differs from `value`.
    #[must_use]
    pub fn one_term_not_equal(field: &str, value: &str) -> Self {
        Self {
            requirements: vec![FieldRequirement {
                field: field.into(),
                operator: Operator::NotEquals,
                value: value.into(),
            }],
        }
    }

    /// Selects objects that have every given field at the given value.
    #[must_use]
    pub fn from_set<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let requirements = set
            .into_iter()
            .map(|(field, value)| FieldRequirement {
                field: field.into(),
                operator: Operator::Equals,
                value: value.into(),
            })
            .collect();
        Self { requirements }
    }

    /// Parses the `fieldSelector` query parameter.
    ///
    /// # Errors
    /// When a term has no operator or its value is badly escaped.
    pub fn parse(selector: &str) -> Result<Self, FieldSelectorError> {
        let mut parts = split_terms(selector);
        parts.sort_unstable();
        let mut requirements = Vec::with_capacity(parts.len());
        for part in parts {
            if part.is_empty() {
                continue;
            }
            let Some((lhs, op, rhs)) = split_term(part) else {
                return Err(FieldSelectorError::InvalidTerm {
                    selector: selector.to_owned(),
                    term: part.to_owned(),
                });
            };
            let value = unescape_value(rhs)?;
            // A term whose field and value are both empty selects nothing in particular.
            if lhs.is_empty() && value.is_empty() {
                continue;
            }
            let operator = if op == "!=" {
                Operator::NotEquals
            } else {
                Operator::Equals
            };
            requirements.push(FieldRequirement {
                field: lhs.into(),
                operator,
                value: value.into(),
            });
        }
        Ok(Self { requirements })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requirements.is_empty()
    }

    #[must_use]
    pub fn requirements(&self) -> &[FieldRequirement] {
        &self.requirements
    }

    /// The value `field` must have for an object to match, if the selector pins it.
    #[must_use]
    pub fn requires_exact_match(&self, field: &str) -> Option<&str> {
        self.requirements
            .iter()
            .find(|r| r.operator != Operator::NotEquals && &*r.field == field)
            .map(|r| &*r.value)
    }

    /// Whether an object matches. `get` looks up a field's value; an unknown field counts as
    /// the empty string.
    pub fn matches<'a>(&self, get: impl Fn(&str) -> Option<&'a str>) -> bool {
        self.requirements.iter().all(|r| r.matches(&get))
    }
}

impl fmt::Display for FieldSelector {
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

impl std::str::FromStr for FieldSelector {
    type Err = FieldSelectorError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Escapes `\`, `,` and `=` so the value can stand in a selector string.
#[must_use]
pub fn escape_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ',' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Reverses [`escape_value`].
///
/// # Errors
/// On a backslash that does not escape `\`, `,` or `=`, and on a bare `,` or `=`.
pub fn unescape_value(s: &str) -> Result<String, FieldSelectorError> {
    let mut out = String::with_capacity(s.len());
    let mut in_slash = false;
    for c in s.chars() {
        if in_slash {
            if !matches!(c, '\\' | ',' | '=') {
                return Err(FieldSelectorError::InvalidEscapeSequence(format!("\\{c}")));
            }
            out.push(c);
            in_slash = false;
            continue;
        }
        match c {
            '\\' => in_slash = true,
            ',' | '=' => return Err(FieldSelectorError::UnescapedCharacter(c)),
            c => out.push(c),
        }
    }
    if in_slash {
        return Err(FieldSelectorError::InvalidEscapeSequence("\\".to_owned()));
    }
    Ok(out)
}

/// Splits at unescaped commas.
fn split_terms(selector: &str) -> Vec<&str> {
    if selector.is_empty() {
        return Vec::new();
    }
    let mut terms = Vec::with_capacity(1);
    let mut start = 0;
    let mut in_slash = false;
    for (i, c) in selector.char_indices() {
        if in_slash {
            in_slash = false;
        } else if c == '\\' {
            in_slash = true;
        } else if c == ',' {
            terms.push(&selector[start..i]);
            start = i + 1;
        }
    }
    terms.push(&selector[start..]);
    terms
}

/// Splits at the first operator.
fn split_term(term: &str) -> Option<(&str, &str, &str)> {
    for (i, _) in term.char_indices() {
        let remaining = &term[i..];
        for op in ["!=", "==", "="] {
            if let Some(rhs) = remaining.strip_prefix(op) {
                return Some((&term[..i], op, rhs));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(set: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<&'a str> {
        move |field| set.iter().find(|(k, _)| *k == field).map(|(_, v)| *v)
    }

    #[test]
    fn split_terms_table() {
        let cases: [(&str, &[&str]); 14] = [
            ("a", &["a"]),
            ("a=avalue", &["a=avalue"]),
            ("a=avalue,b=bvalue", &["a=avalue", "b=bvalue"]),
            (
                "a=avalue,b==bvalue,c!=cvalue",
                &["a=avalue", "b==bvalue", "c!=cvalue"],
            ),
            ("", &[]),
            ("a=a,", &["a=a", ""]),
            (",a=a", &["", "a=a"]),
            (r"k=\,,k2=v2", &[r"k=\,", "k2=v2"]),
            (r"k=\\,k2=v2", &[r"k=\\", "k2=v2"]),
            (r"k=\\\,,k2=v2", &[r"k=\\\,", "k2=v2"]),
            (r"k=\a\b\", &[r"k=\a\b\"]),
            (r"k=\", &[r"k=\"]),
            ("함=수,목=록", &["함=수", "목=록"]),
            (",", &["", ""]),
        ];
        for (selector, want) in cases {
            assert_eq!(split_terms(selector), want, "{selector}");
        }
    }

    #[test]
    fn split_term_table() {
        for (term, want) in [
            ("a=value", Some(("a", "=", "value"))),
            ("b==value", Some(("b", "==", "value"))),
            ("c!=value", Some(("c", "!=", "value"))),
            ("", None),
            ("a", None),
            (r"k=\,", Some(("k", "=", r"\,"))),
            (r"k=\=", Some(("k", "=", r"\="))),
            (r"k=\\\a\b\=\,\", Some(("k", "=", r"\\\a\b\=\,\"))),
            ("함=수", Some(("함", "=", "수"))),
        ] {
            assert_eq!(split_term(term), want, "{term}");
        }
    }

    #[test]
    fn escaping() {
        for (plain, escaped) in [
            ("", ""),
            ("a", "a"),
            ("=", r"\="),
            (",", r"\,"),
            (r"\", r"\\"),
            (r"\=\,\", r"\\\=\\\,\\"),
        ] {
            assert_eq!(escape_value(plain), escaped);
            assert_eq!(unescape_value(escaped).unwrap(), plain);
        }
        for invalid in [r"\", r"\\\", r"\a"] {
            assert!(matches!(
                unescape_value(invalid),
                Err(FieldSelectorError::InvalidEscapeSequence(_))
            ));
        }
        assert_eq!(
            unescape_value(r"\a").unwrap_err().to_string(),
            r"invalid field selector: invalid escape sequence: \a"
        );
        assert_eq!(
            unescape_value(r"x\").unwrap_err().to_string(),
            r"invalid field selector: invalid escape sequence: \"
        );
        assert_eq!(
            unescape_value("a=b").unwrap_err().to_string(),
            "invalid field selector: unescaped character in value: 61"
        );
        assert_eq!(
            unescape_value("a,b").unwrap_err().to_string(),
            "invalid field selector: unescaped character in value: 44"
        );
    }

    #[test]
    fn parse_and_restring() {
        for good in ["x=a,y=b,z=c", "", "x!=a,y=b", r"x=a||y\=b", r"x=a\=\=b"] {
            assert_eq!(FieldSelector::parse(good).unwrap().to_string(), good);
        }
        for bad in [
            "x=a||y=b",
            "x==a==b",
            "x=a,b",
            "x in (a)",
            "x in (a,b,c)",
            "x",
        ] {
            assert!(FieldSelector::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            FieldSelector::parse("x=a,b").unwrap_err().to_string(),
            "invalid selector: 'x=a,b'; can't understand 'b'"
        );
        assert_eq!(
            FieldSelector::parse("b==2,a=1").unwrap().to_string(),
            "a=1,b=2"
        );
        assert_eq!(
            FieldSelector::parse("x=a,a=x").unwrap(),
            "a=x,x=a".parse::<FieldSelector>().unwrap()
        );
        assert!(FieldSelector::parse(",,").unwrap().is_empty());
        assert!(FieldSelector::parse("=").unwrap().is_empty());
    }

    #[test]
    fn matching() {
        let yes = |selector: &str, set: &[(&str, &str)]| {
            assert!(
                FieldSelector::parse(selector).unwrap().matches(lookup(set)),
                "{selector}"
            );
        };
        let no = |selector: &str, set: &[(&str, &str)]| {
            assert!(
                !FieldSelector::parse(selector).unwrap().matches(lookup(set)),
                "{selector}"
            );
        };
        yes("", &[("x", "y")]);
        yes("x=y", &[("x", "y")]);
        yes("x=y,z=w", &[("x", "y"), ("z", "w")]);
        yes("x!=y,z!=w", &[("x", "z"), ("z", "a")]);
        yes("notin=in", &[("notin", "in")]);
        no("x=y", &[("x", "z")]);
        no("x=y,z=w", &[("x", "w"), ("z", "w")]);
        no("x!=y,z!=w", &[("x", "z"), ("z", "w")]);
        let fields = [("foo", "bar"), ("baz", "blah"), ("complex", r"=value\,\")];
        yes("foo=bar", &fields);
        yes("baz=blah", &fields);
        yes("foo=bar,baz=blah", &fields);
        yes(r"foo=bar,baz=blah,complex=\=value\\\,\\", &fields);
        no("foo=blah", &fields);
        no("baz=bar", &fields);
        no("foo=bar,foobar=bar,baz=blah", &fields);
        // An absent field is the empty string.
        yes("missing=", &fields);
        yes("missing!=x", &fields);
        no("missing!=", &fields);
    }

    #[test]
    fn constructed_selectors() {
        assert!(FieldSelector::everything().matches(lookup(&[("x", "y")])));
        assert!(FieldSelector::everything().is_empty());
        assert!(FieldSelector::one_term_equal("x", "y").matches(lookup(&[("x", "y")])));
        assert!(!FieldSelector::one_term_equal("x", "y").matches(lookup(&[("x", "z")])));
        assert!(FieldSelector::one_term_not_equal("x", "y").matches(lookup(&[("x", "z")])));
        assert_eq!(
            FieldSelector::one_term_not_equal("x", "a,b").to_string(),
            r"x!=a\,b"
        );
        let labelset = [("foo", "bar"), ("baz", "blah")];
        let from = |set: &[(&str, &str)]| FieldSelector::from_set(set.iter().copied());
        assert!(from(&[]).matches(lookup(&labelset)));
        assert!(from(&[]).is_empty());
        assert!(from(&[("foo", "bar")]).matches(lookup(&labelset)));
        assert!(from(&[("foo", "bar"), ("baz", "blah")]).matches(lookup(&labelset)));
        assert!(!from(&[("foo", "=blah")]).matches(lookup(&labelset)));
        assert!(!from(&[("foo", "bar"), ("foobar", "bar")]).matches(lookup(&labelset)));
    }

    #[test]
    fn exact_match_and_requirements() {
        let s = FieldSelector::parse("metadata.name==web,spec.nodeName!=n1,a=").unwrap();
        assert_eq!(s.requires_exact_match("metadata.name"), Some("web"));
        assert_eq!(s.requires_exact_match("a"), Some(""));
        assert_eq!(s.requires_exact_match("spec.nodeName"), None);
        assert_eq!(s.requires_exact_match("test"), None);
        assert_eq!(
            FieldSelector::everything().requires_exact_match("test"),
            None
        );
        let reqs: Vec<_> = s
            .requirements()
            .iter()
            .map(|r| (&*r.field, r.operator, &*r.value))
            .collect();
        assert_eq!(
            reqs,
            [
                ("a", Operator::Equals, ""),
                ("metadata.name", Operator::Equals, "web"),
                ("spec.nodeName", Operator::NotEquals, "n1"),
            ]
        );
    }
}
