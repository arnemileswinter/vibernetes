//! Whether a text is a regular expression in Go's syntax. The engine that runs them
//! knows less of that syntax; what it refuses may still be a regular expression.

use super::regex;

/// Times one repetition may ask for.
const MAX_REPEAT: u32 = 1000;

const POSIX_CLASSES: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

/// Whether Go compiles it, except for Unicode classes nobody knows.
pub(crate) fn is_valid(pattern: &str) -> bool {
    parse(pattern).is_some() && regex::endless(pattern).is_ok()
}

fn split(text: &str) -> Option<(char, &str)> {
    let mut chars = text.chars();
    let first = chars.next()?;
    Some((first, chars.as_str()))
}

fn parse(mut rest: &str) -> Option<()> {
    let mut open = 0usize;
    // Whether something stands before that can repeat, and whether it does already.
    let mut operand = false;
    let mut repeated = false;
    while let Some((c, after)) = split(rest) {
        let mut repeats = false;
        rest = after;
        match c {
            '(' => match after.strip_prefix('?') {
                None => (open, operand) = (open + 1, false),
                Some(flags) => {
                    let group;
                    (group, rest) = perl_group(flags)?;
                    if group {
                        (open, operand) = (open + 1, false);
                    }
                }
            },
            '|' => operand = false,
            ')' => (open, operand) = (open.checked_sub(1)?, true),
            '[' => {
                rest = class(after)?;
                operand = true;
            }
            '*' | '+' | '?' => repeats = true,
            '{' => match repetition(after) {
                None => operand = true,
                Some((min, max, after)) => {
                    if min > MAX_REPEAT || max.is_some_and(|max| max > MAX_REPEAT || min > max) {
                        return None;
                    }
                    rest = after;
                    repeats = true;
                }
            },
            '\\' => {
                rest = match after.chars().next()? {
                    'A' | 'b' | 'B' | 'z' => &after[1..],
                    'Q' => {
                        let quoted = &after[1..];
                        let (literal, after) = quoted.split_once("\\E").unwrap_or((quoted, ""));
                        operand |= !literal.is_empty();
                        rest = after;
                        repeated = false;
                        continue;
                    }
                    _ => match class_escape(after)? {
                        Some(after) => after,
                        None => escape(after)?.1,
                    },
                };
                operand = true;
            }
            _ => operand = true,
        }
        if repeats {
            rest = rest.strip_prefix('?').unwrap_or(rest);
            if repeated || !operand {
                return None;
            }
        }
        repeated = repeats;
    }
    (open == 0).then_some(())
}

/// What follows `(?`: whether it opens a group, and the text after it.
fn perl_group(text: &str) -> Option<(bool, &str)> {
    let named = text.strip_prefix("P<").or_else(|| text.strip_prefix('<'));
    if let Some(named) = named {
        let (name, rest) = named.split_once('>')?;
        let valid = !name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
        return valid.then_some((true, rest));
    }
    let (mut negated, mut flag) = (false, false);
    let mut rest = text;
    loop {
        let (c, after) = split(rest)?;
        rest = after;
        match c {
            'i' | 'm' | 's' | 'U' => flag = true,
            '-' if !negated => (negated, flag) = (true, false),
            ':' | ')' if flag || !negated => return Some((c == ':', rest)),
            _ => return None,
        }
    }
}

fn number(text: &str) -> Option<(u32, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, rest) = text.split_at(end);
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    Some((digits.parse().unwrap_or(u32::MAX), rest))
}

/// `n}`, `n,}` or `n,m}`; anything else leaves the brace a character like any other.
fn repetition(text: &str) -> Option<(u32, Option<u32>, &str)> {
    let (min, rest) = number(text)?;
    if let Some(rest) = rest.strip_prefix('}') {
        return Some((min, Some(min), rest));
    }
    let rest = rest.strip_prefix(',')?;
    if let Some(rest) = rest.strip_prefix('}') {
        return Some((min, None, rest));
    }
    let (max, rest) = number(rest)?;
    Some((min, Some(max), rest.strip_prefix('}')?))
}

/// The text after a class that follows a backslash, `Some(None)` if none does.
fn class_escape(text: &str) -> Option<Option<&str>> {
    let Some((c, rest)) = split(text) else {
        return Some(None);
    };
    match c {
        'd' | 'D' | 's' | 'S' | 'w' | 'W' => Some(Some(rest)),
        'p' | 'P' => match rest.strip_prefix('{') {
            Some(name) => Some(Some(name.split_once('}')?.1)),
            None => Some(Some(split(rest)?.1)),
        },
        _ => Some(None),
    }
}

/// The character that follows a backslash.
fn escape(text: &str) -> Option<(char, &str)> {
    let (c, rest) = split(text)?;
    let octal = |text: &str| {
        let digits = text
            .bytes()
            .take(3)
            .take_while(|b| (b'0'..=b'7').contains(b));
        digits.count()
    };
    let from = |digits: &str, radix: u32| {
        let code = u32::from_str_radix(digits, radix).ok()?;
        Some(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER))
    };
    match c {
        '0'..='7' => {
            let digits = octal(text);
            // One digit but zero refers to a group.
            if c != '0' && digits == 1 {
                return None;
            }
            Some((from(&text[..digits], 8)?, &text[digits..]))
        }
        'x' => {
            let (digits, rest) = match rest.strip_prefix('{') {
                Some(rest) => rest.split_once('}')?,
                None => (rest.get(..2)?, &rest[2..]),
            };
            let hex = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
            let code = u32::from_str_radix(digits, 16).ok()?;
            (hex && code <= u32::from(char::MAX)).then_some(())?;
            Some((from(digits, 16)?, rest))
        }
        'a' => Some(('\x07', rest)),
        'f' => Some(('\x0c', rest)),
        'n' => Some(('\n', rest)),
        'r' => Some(('\r', rest)),
        't' => Some(('\t', rest)),
        'v' => Some(('\x0b', rest)),
        _ if c.is_ascii() && !c.is_ascii_alphanumeric() => Some((c, rest)),
        _ => None,
    }
}

/// The text after a bracket expression, from behind its `[`.
fn class(text: &str) -> Option<&str> {
    let member = |text: &str| -> Option<(char, usize)> {
        let (c, rest) = match text.strip_prefix('\\') {
            Some(escaped) => escape(escaped)?,
            None => split(text)?,
        };
        Some((c, text.len() - rest.len()))
    };
    let mut rest = text.strip_prefix('^').unwrap_or(text);
    let mut first = true;
    loop {
        if !first && let Some(after) = rest.strip_prefix(']') {
            return Some(after);
        }
        first = false;
        if let Some((name, after)) = rest
            .strip_prefix("[:")
            .and_then(|named| named.split_once(":]"))
        {
            let name = name.strip_prefix('^').unwrap_or(name);
            if !POSIX_CLASSES.contains(&name) {
                return None;
            }
            rest = after;
            continue;
        }
        if let Some(escaped) = rest.strip_prefix('\\')
            && let Some(after) = class_escape(escaped)?
        {
            rest = after;
            continue;
        }
        let (low, length) = member(rest)?;
        rest = &rest[length..];
        if let Some(after) = rest.strip_prefix('-')
            && !after.is_empty()
            && !after.starts_with(']')
        {
            let (high, length) = member(after)?;
            if high < low {
                return None;
            }
            rest = &after[length..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_valid;

    /// Patterns of Go's own tests for its parser, and what the engine here refuses.
    #[test]
    fn what_go_compiles() {
        for pattern in [
            "",
            "a",
            "a.",
            "a.b",
            "ab",
            "a|b|c",
            "a*",
            "a*?",
            "a{2}",
            "a{2,3}",
            "a{2,}?",
            "(a)",
            "(?:ab)*",
            "[ace]",
            "[abc]",
            "[a-z]",
            "[a]",
            "[-a]",
            "[a-]",
            "[]a]",
            "[^]a]",
            "[[:lower:]]",
            "[^[:^lower:]]",
            "[\\d]",
            "[^\\D]",
            "\\pN",
            "\\p{Lu}",
            "\\P{^Lu}",
            "[\\p{Lu}]",
            "\\Q+|*?{[\\E",
            "\\Qab\\E*",
            "\\Q{2000}\\E",
            "(x{100}y{10}){10}",
            "\\Q\\\\E",
            "(?P<name>a)",
            "(?<name>a)",
            "(?i)abc",
            "(?i-s:a)",
            "()*",
            "^*",
            "a{",
            "a{,2}",
            "a{ ,2}",
            "a{01}",
            "{foo}",
            "[[]",
            "^[^[]+$",
            "[a&&b]",
            "\\x41",
            "\\x{10FFFF}",
            "\\123",
            "\\0",
            "\\_",
            "\\/",
            "\\-",
            "[\\]]",
            "[\\-a]",
            "a||b",
            "|a",
            "a(?i)*",
            "\\z",
            "é+",
            "[à-ü]",
            "^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$",
        ] {
            assert!(is_valid(pattern), "{pattern}");
        }
    }

    /// The table `invalidRegexps` of Go's tests, and more.
    #[test]
    fn what_go_refuses() {
        for pattern in [
            "(",
            ")",
            "(a",
            "a)",
            "(a))",
            "(a|b|",
            "a|b|)",
            "(a|b|))",
            "(a|b",
            "a|b)",
            "(a|b))",
            "[a-z",
            "([a-z)",
            "[a-z)",
            "([a-z]))",
            "x{1001}",
            "x{9876543210}",
            "x{2,1}",
            "x{1,9876543210}",
            "(x{1000}){15}",
            "((((((((((x{2}){2}){2}){2}){2}){2}){2}){2}){2}){2})",
            "(?P<name>a",
            "(?P<name>",
            "(?P<name",
            "(?P<x y>a)",
            "(?P<>a)",
            "(?<name>a",
            "(?<name",
            "(?<>a)",
            "[a-Z]",
            "(?i)(?s",
            "a**",
            "a**?",
            "a*+",
            "a++",
            "a?+",
            "a{2}{3}",
            "*",
            "+a",
            "a|*",
            "(*)",
            "(?=a)",
            "(?!a)",
            "(?<=a)",
            "(?<!a)",
            "(?>a)",
            "(?-)",
            "(?i",
            "(?i)*",
            "\\",
            "\\1",
            "\\8",
            "\\C",
            "\\Z",
            "\\h",
            "\\E",
            "\\q",
            "\\xZ1",
            "\\x{110000}",
            "\\x{}",
            "[[:word:x",
            "[[:nope:]]",
            "[",
            "[^",
            "[]",
            "\\p{Lu",
            "[z-\\d]",
        ] {
            assert!(!is_valid(pattern), "{pattern}");
        }
    }
}
