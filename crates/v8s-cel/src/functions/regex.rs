//! Regular expressions (RE2 syntax, linear time) and the Kubernetes `find`/`findAll`.

use regex_lite::Regex;

use super::strings::PART;
use super::{Cx, Function, int, new_string, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

/// Bytes a compiled program may take, and what the first attempt at one gets.
const SIZE_LIMIT: usize = 1 << 20;
const SIZE_START: usize = 512;
/// Bytes one state of a program takes.
const STATE: usize = 32;
/// States a search visits in one step.
const STATES_PER_STEP: usize = 16;
/// How often repetitions within each other may repeat something, as in Go.
const MAX_REPEAT: u32 = 1000;

/// A compiled pattern. Searching visits each state at most once per character.
struct Pattern {
    regex: Regex,
    /// How many there are at most.
    states: usize,
    shape: Shape,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Shape {
    /// It may repeat something without an upper bound.
    endless: bool,
    /// It matches at the start of the text or not at all.
    anchored: bool,
}

impl Pattern {
    fn compile(cx: &mut Cx<'_, '_>, pattern: &str) -> Result<Self> {
        let illegal = |why: String| EvalError::new(format!("Illegal regex: {why}"));
        cx.tracker.read(pattern.len() as u64)?;
        let shape = shape(pattern).map_err(illegal)?;
        // The engine does not tell the size of a program: the limit it stays within does.
        let mut size = (pattern.len() + 4)
            .saturating_mul(STATE)
            .clamp(SIZE_START, SIZE_LIMIT);
        loop {
            let states = size / STATE;
            cx.tracker
                .step((states / STATES_PER_STEP + pattern.len() / 4) as u64)?;
            let regex = regex_lite::RegexBuilder::new(pattern)
                .size_limit(size)
                .build();
            match regex {
                Ok(regex) => {
                    return Ok(Self {
                        regex,
                        states,
                        shape,
                    });
                }
                Err(error) if size == SIZE_LIMIT => return Err(illegal(error.to_string())),
                Err(_) => size = (size * 2).min(SIZE_LIMIT),
            }
        }
    }

    /// Counts a search through that many bytes, before it is made.
    fn search(&self, cx: &mut Cx<'_, '_>, bytes: usize) -> Result<()> {
        let each = self.states.div_ceil(STATES_PER_STEP);
        // Without a start elsewhere the search ends with the longest match there can be,
        // and that takes a state for each character.
        let bytes = if self.shape.anchored && !self.shape.endless {
            bytes.min(self.states)
        } else {
            bytes
        };
        cx.tracker
            .step((bytes as u64).saturating_mul(each as u64).max(1))
    }
}

/// `n}`, `n,}` or `n,m}`: how many copies that makes, whether there may be more, and
/// the text after it.
fn repetition(text: &str) -> Option<(u32, bool, &str)> {
    let (count, rest) = text.split_once('}')?;
    let number = |digits: &str| {
        let valid = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        valid.then(|| digits.parse().unwrap_or(u32::MAX))
    };
    Some(match count.split_once(',') {
        None => (number(count)?, false, rest),
        Some((least, "")) => (number(least)?, true, rest),
        Some((least, most)) => (number(least)?.max(number(most)?), false, rest),
    })
}

/// The text after an escape, given what follows the backslash.
fn after_escape(text: &str) -> &str {
    let mut rest = text.chars();
    let escaped = rest.next();
    let rest = rest.as_str();
    match escaped {
        Some('x' | 'u' | 'U' | 'p' | 'P') if rest.starts_with('{') => {
            rest.split_once('}').map_or("", |(_, rest)| rest)
        }
        Some('Q') => rest.split_once("\\E").map_or("", |(_, rest)| rest),
        _ => rest,
    }
}

/// The text after a character class, given what follows its opening bracket.
fn after_class(text: &str) -> &str {
    let rest = text.strip_prefix('^').unwrap_or(text);
    let mut rest = rest.strip_prefix(']').unwrap_or(rest);
    while let Some(at) = rest.find(['\\', '[', ']']) {
        let (found, after) = rest[at..].split_at(1);
        rest = match found {
            "]" => return after,
            "\\" => after_escape(after),
            _ => match after.strip_prefix(':').and_then(|a| a.split_once(":]")) {
                Some((_, after)) => after,
                None => after,
            },
        };
    }
    ""
}

/// Fails where Go does: when repetitions within each other come to more than
/// [`MAX_REPEAT`].
pub(super) fn shape(pattern: &str) -> ::std::result::Result<Shape, String> {
    let mut endless = false;
    let after_anchor = pattern.strip_prefix('^');
    let mut anchored = after_anchor.is_some_and(|rest| !rest.starts_with(['*', '?', '{']));
    // How often what stands before repeats something in it, and the most of that in this
    // group and in those around it.
    let (mut last, mut most, mut outer) = (1u32, 1u32, Vec::new());
    let mut rest = pattern;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        let mut next = after;
        match c {
            '\\' => (next, last) = (after_escape(after), 1),
            '[' => (next, last) = (after_class(after), 1),
            '(' => {
                outer.push(most);
                (most, last) = (1, 1);
            }
            ')' => {
                last = most;
                most = most.max(outer.pop().unwrap_or(1));
            }
            '|' => {
                last = 1;
                anchored &= !outer.is_empty();
            }
            '*' | '+' => endless = true,
            '?' => {}
            '{' => match repetition(after) {
                // The engine takes some repetitions that Go does not.
                None => (last, endless) = (1, true),
                Some((count, open, after)) => {
                    last = last.saturating_mul(count);
                    if count > MAX_REPEAT || last > MAX_REPEAT {
                        let clause = &rest[..rest.len() - after.len()];
                        return Err(format!(
                            "error parsing regexp: invalid repeat count: `{clause}`"
                        ));
                    }
                    most = most.max(last);
                    endless |= open;
                    next = after;
                }
            },
            _ => last = 1,
        }
        rest = next;
    }
    Ok(Shape { endless, anchored })
}

pub(crate) fn is_match(cx: &mut Cx<'_, '_>, text: &str, pattern: &str) -> Result<bool> {
    let pattern = Pattern::compile(cx, pattern)?;
    pattern.search(cx, text.len())?;
    Ok(pattern.regex.is_match(text))
}

fn find(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, pattern) = (string(&args[0])?, string(&args[1])?);
    let pattern = Pattern::compile(cx, pattern)?;
    pattern.search(cx, text.len())?;
    let found = pattern.regex.find(text).map_or("", |m| m.as_str());
    new_string(cx, found)
}

fn find_all(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let (text, pattern) = (string(&args[0])?, string(&args[1])?);
    let limit = match args.get(2) {
        None => usize::MAX,
        Some(limit) => match int(limit)? {
            negative if negative < 0 => usize::MAX,
            limit => usize::try_from(limit).unwrap_or(usize::MAX),
        },
    };
    let pattern = Pattern::compile(cx, pattern)?;
    pattern.search(cx, text.len())?;
    let mut found = Vec::new();
    let (mut at, mut last) = (0, None);
    while found.len() < limit
        && at <= text.len()
        && let Some(next) = pattern.regex.find_at(text, at)
    {
        let end = next.end();
        if next.is_empty() && last == Some(end) {
            at = end + text[end..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        // Up to where a match ends, no search comes back to. Beyond, it may have looked
        // for a longer one: to the end of the text, or as far as its states reach.
        let beyond = text.len() - end;
        let beyond = if pattern.shape.endless {
            beyond
        } else {
            beyond.min(pattern.states)
        };
        pattern.search(cx, beyond)?;
        cx.tracker.hold_bytes(PART + next.len() as u64)?;
        found.push(Value::string(next.as_str()));
        (at, last) = (end, Some(end));
    }
    Ok(Value::list(found))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::member("find", 2..=2, find),
    Function::member("findAll", 2..=3, find_all),
];

#[cfg(test)]
mod tests {
    use super::shape;

    #[test]
    fn repetitions_within_each_other_multiply() {
        for (pattern, expected) in [
            ("a{1000}", false),
            ("a{1000}b{1000}", false),
            ("(a{10}){100}", false),
            ("((a{10}|b{2}){10}c{500}){2}", false),
            ("(a{1000}){0}", false),
            ("(a{500}b*){2}", true),
            ("a{3,}", true),
            ("[a-z]+", true),
            (r"[]\]{2000}[:alpha:]*+]", false),
            (r"\+\*\x{2028}", false),
            ("a{,2000}", true),
            ("a{2, }", true),
            (r"\Qa{2000}*\Eb", false),
        ] {
            let endless = shape(pattern).map(|shape| shape.endless);
            assert_eq!(endless, Ok(expected), "{pattern}");
        }
        for (pattern, clause) in [
            ("a{1001}", "{1001}"),
            ("a{1,1001}", "{1,1001}"),
            ("(a{1000}){15}", "{15}"),
            ("(?:(a{20})?b{60}){21,}", "{21,}"),
            ("((a{10}){10}){11}", "{11}"),
            (r"\d{99999999999}", "{99999999999}"),
        ] {
            let error = format!("error parsing regexp: invalid repeat count: `{clause}`");
            assert_eq!(shape(pattern), Err(error), "{pattern}");
        }
    }

    #[test]
    fn a_pattern_is_anchored_when_every_match_is_at_the_start() {
        for (pattern, expected) in [
            ("^a", true),
            ("^(a|b)$", true),
            (r"^a\|[|]b", true),
            ("a^", false),
            ("^a|b", false),
            ("^(a)|b", false),
            ("^*a", false),
            ("^?a", false),
            ("^{0,1}a", false),
        ] {
            let anchored = shape(pattern).map(|shape| shape.anchored);
            assert_eq!(anchored, Ok(expected), "{pattern}");
        }
    }
}
