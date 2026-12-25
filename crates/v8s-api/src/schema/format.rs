//! The `format` of a string: which names are known, and what each accepts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::table::Kind;
use super::validate::compiled_pattern;
use crate::meta::validation::{is_dns1123_label, is_dns1123_subdomain};
use crate::time::Duration;

type Check = fn(&str) -> bool;

/// Names without their dashes, which do not count.
const STRING_FORMATS: [(&str, Check); 26] = [
    ("bsonobjectid", |text| matches("^[0-9a-fA-F]{24}$", text)),
    ("byte", is_base64),
    ("cidr", is_cidr),
    ("creditcard", is_credit_card),
    ("date", is_date),
    ("datetime", is_date_time),
    ("duration", is_duration),
    ("email", is_email),
    ("hexcolor", |text| {
        matches("^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$", text)
    }),
    ("hostname", is_hostname),
    ("ipv4", |text| {
        text.contains('.') && parse_ip_with_leading_zeros(text).is_some()
    }),
    ("ipv6", |text| text.parse::<Ipv6Addr>().is_ok()),
    ("isbn", |text| is_isbn10(text) || is_isbn13(text)),
    ("isbn10", is_isbn10),
    ("isbn13", is_isbn13),
    ("k8slongname", |text| is_dns1123_subdomain(text).is_empty()),
    ("k8sshortname", |text| is_dns1123_label(text).is_empty()),
    ("mac", is_mac),
    ("password", |_| true),
    ("rgbcolor", is_rgb_color),
    ("ssn", |text| {
        text.len() == 11 && matches(r"^\d{3}[- ]?\d{2}[- ]?\d{4}$", text)
    }),
    ("uri", is_request_uri),
    ("uuid", |text| {
        matches(
            "(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$",
            text,
        )
    }),
    ("uuid3", |text| {
        matches(
            "(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?3[0-9a-f]{3}-?[0-9a-f]{4}-?[0-9a-f]{12}$",
            text,
        )
    }),
    ("uuid4", |text| {
        matches(
            "(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?4[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}$",
            text,
        )
    }),
    ("uuid5", |text| {
        matches(
            "(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?5[0-9a-f]{3}-?[89ab][0-9a-f]{3}-?[0-9a-f]{12}$",
            text,
        )
    }),
];

fn string_format(name: &str) -> Option<Check> {
    let name = name.replace('-', "");
    STRING_FORMATS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, check)| *check)
}

/// Whether the format means anything for a value declared as `ty`, the empty text for
/// one without a single type. Any other format is ignored.
#[must_use]
pub fn known_format(ty: &str, format: &str) -> bool {
    match ty {
        "" | "string" => string_format(format).is_some(),
        "integer" => matches!(format, "int32" | "int64"),
        "number" => matches!(format, "float" | "double"),
        _ => false,
    }
}

/// The JSON type a schema of this kind declares, if it is a single one.
pub(super) fn declared_type(kind: Kind) -> &'static str {
    match kind {
        Kind::Bool => "boolean",
        Kind::Int32 | Kind::Int64 => "integer",
        Kind::Double => "number",
        Kind::String | Kind::Bytes | Kind::Time | Kind::MicroTime | Kind::Quantity => "string",
        Kind::Struct | Kind::Map | Kind::RawExtension => "object",
        Kind::List => "array",
        _ => "",
    }
}

/// Whether `text` is of the string format. An unknown format accepts everything.
pub(super) fn format_accepts(format: &str, text: &str) -> bool {
    string_format(format).is_none_or(|check| check(text))
}

fn matches(pattern: &str, text: &str) -> bool {
    compiled_pattern(pattern).is_ok_and(|regex| regex.is_match(text))
}

fn is_base64(text: &str) -> bool {
    let data = text.trim_end_matches('=');
    !text.is_empty()
        && text.len().is_multiple_of(4)
        && text.len() - data.len() <= 2
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn number(text: &str, digits: usize) -> Option<u32> {
    (text.len() == digits && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn is_date(text: &str) -> bool {
    let mut parts = text.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Some(year), Some(month), Some(day)) = (number(year, 4), number(month, 2), number(day, 2))
    else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day)
}

fn is_date_time(text: &str) -> bool {
    let text = text.to_lowercase();
    let mut parts = text.split('t');
    let (Some(date), Some(time)) = (parts.next(), parts.next()) else {
        return false;
    };
    let limits = [(0..2, "23"), (3..5, "59"), (6..8, "59")];
    is_date(date)
        && matches(
            r"^[0-9]{2}:[0-9]{2}:[0-9]{2}(.[0-9]+)?(z|([+-][0-9]{2}:[0-9]{2}))$",
            time,
        )
        && limits
            .into_iter()
            .all(|(range, limit)| time.get(range).is_some_and(|part| part <= limit))
}

/// A duration as Go writes it, or numbers with units such as `2 days`.
fn is_duration(text: &str) -> bool {
    const UNITS: [&[&str]; 8] = [
        &["ns", "nano"],
        &["us", "µs", "micro"],
        &["ms", "milli"],
        &["s", "sec"],
        &["m", "min"],
        &["h", "hr", "hour"],
        &["d", "day"],
        &["w", "wk", "week"],
    ];
    if text.parse::<Duration>().is_ok() {
        return true;
    }
    let mut found = false;
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        rest = &rest[start..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (factor, after) = rest.split_at(digits);
        rest = after;
        let unit = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let len = unit
            .find(|c: char| !(c.is_ascii_alphabetic() || c == 'µ'))
            .unwrap_or(unit.len());
        if len == 0 {
            continue;
        }
        if factor.parse::<i64>().is_err() {
            return false;
        }
        let name = unit[..len].to_lowercase();
        rest = &unit[len..];
        // The last name of a unit may go on: `seconds`, `minutes`.
        found |= UNITS.iter().any(|names| {
            names.contains(&name.as_str())
                || names.last().is_some_and(|last| name.starts_with(last))
        });
    }
    found
}

/// One host name: a label, or labels whose last one is made of letters. Unlike in DNS,
/// letters and symbols of any script are taken, and a name of one label has a dash only
/// after its first character.
fn is_hostname(text: &str) -> bool {
    fn plain(c: char) -> bool {
        if c.is_ascii() {
            return c.is_ascii_alphanumeric() || "$+<=>^`|~".contains(c);
        }
        let punctuation = matches!(
            c,
            '\u{a1}' | '\u{a7}' | '\u{ab}' | '\u{b6}' | '\u{b7}' | '\u{bb}' | '\u{bf}'
                | '\u{2010}'..='\u{2027}'
                | '\u{2030}'..='\u{205e}'
                | '\u{3001}'..='\u{3003}'
                | '\u{3008}'..='\u{3011}'
        );
        !(punctuation || c.is_whitespace() || c.is_control() || c.is_numeric())
    }
    let letter = |c: char| c.is_alphabetic();
    if text.len() > 255 || text.split('.').any(|label| label.len() > 63) {
        return false;
    }
    match text.rsplit_once('.') {
        None => {
            let mut chars = text.chars();
            let first = chars.next().is_some_and(plain);
            let rest = chars.as_str();
            first && rest.strip_prefix('-').unwrap_or(rest).chars().all(plain)
        }
        Some((labels, last)) => {
            last.chars().count() >= 2
                && last.chars().all(letter)
                && labels.split('.').all(|label| {
                    label.starts_with(plain)
                        && label.ends_with(plain)
                        && label.chars().all(|c| c == '-' || plain(c))
                })
        }
    }
}

/// An IP address whose IPv4 numbers may start with zeros, which do not make them octal.
fn parse_ip_with_leading_zeros(text: &str) -> Option<IpAddr> {
    let v4 = |text: &str| {
        let mut octets = [0; 4];
        let mut parts = text.split('.');
        for octet in &mut octets {
            let part = parts.next()?;
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let digits = part.trim_start_matches('0');
            *octet = if digits.is_empty() {
                0
            } else {
                digits.parse().ok()?
            };
        }
        parts.next().is_none().then(|| Ipv4Addr::from(octets))
    };
    match text.rsplit_once(':') {
        None => v4(text).map(IpAddr::V4),
        Some((head, tail)) if tail.contains('.') => format!("{head}:{}", v4(tail)?).parse().ok(),
        Some(_) => text.parse().ok(),
    }
}

fn is_cidr(text: &str) -> bool {
    let Some((address, prefix)) = text.split_once('/') else {
        return false;
    };
    let Some(address) = parse_ip_with_leading_zeros(address) else {
        return false;
    };
    let bits = if address.is_ipv4() { 32 } else { 128 };
    !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u32>().is_ok_and(|prefix| prefix <= bits)
}

/// 6, 8 or 20 bytes: pairs of digits between colons or dashes, or fours between dots.
fn is_mac(text: &str) -> bool {
    let hex = |digits: usize, separator: char| {
        let mut bytes = 0;
        for group in text.split(separator) {
            if group.len() != digits || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
            bytes += digits / 2;
        }
        matches!(bytes, 6 | 8 | 20)
    };
    hex(2, ':') || hex(2, '-') || hex(4, '.')
}

/// The `count` digits of `text`, which has none but those, whitespace and dashes; the last
/// one of an ISBN-10 may be `X`.
fn isbn_digits(text: &str, count: usize) -> Option<Vec<u32>> {
    let text: String = text
        .chars()
        .filter(|c| !(c.is_ascii_whitespace() || *c == '-'))
        .collect();
    if text.len() != count {
        return None;
    }
    text.char_indices()
        .map(|(i, c)| match c {
            'X' if count == 10 && i == 9 => Some(10),
            _ => c.to_digit(10),
        })
        .collect()
}

fn is_isbn10(text: &str) -> bool {
    isbn_digits(text, 10).is_some_and(|digits| {
        let sum: u32 = (1..).zip(&digits).map(|(at, digit)| at * digit).sum();
        sum.is_multiple_of(11)
    })
}

fn is_isbn13(text: &str) -> bool {
    isbn_digits(text, 13).is_some_and(|digits| {
        let sum: u32 = [1, 3].iter().cycle().zip(&digits).map(|(f, d)| f * d).sum();
        sum.is_multiple_of(10)
    })
}

fn is_credit_card(text: &str) -> bool {
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    let issued = matches(
        r"^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9][0-9])[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35\d{3})\d{11})$",
        &digits,
    );
    let sum: u32 = digits
        .chars()
        .rev()
        .filter_map(|c| c.to_digit(10))
        .enumerate()
        .map(|(at, digit)| match (at % 2, digit * 2) {
            (0, _) => digit,
            (_, doubled) if doubled >= 10 => doubled - 9,
            (_, doubled) => doubled,
        })
        .sum();
    issued && sum.is_multiple_of(10)
}

fn is_rgb_color(text: &str) -> bool {
    let part = |text: &str| {
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
        matches("^(0|[1-9][0-9]?|1[0-9][0-9]?|2[0-4][0-9]|25[0-5])$", text)
    };
    text.strip_prefix("rgb(")
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|parts| parts.split(',').count() == 3 && parts.split(',').all(part))
}

/// An absolute URI or an absolute path, as the first line of a request holds it.
fn is_request_uri(text: &str) -> bool {
    let escapes = |text: &str| {
        text.split('%').skip(1).all(|after| {
            let digits = after.as_bytes();
            digits.len() >= 2 && digits[..2].iter().all(u8::is_ascii_hexdigit)
        })
    };
    let port = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    if text.is_empty() || text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if text == "*" {
        return true;
    }
    let scheme_end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || "+-.".contains(c)))
        .filter(|end| text[*end..].starts_with(':'))
        .filter(|_| text.starts_with(|c: char| c.is_ascii_alphabetic()));
    let rest = scheme_end.map_or(text, |end| &text[end + 1..]);
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    if !rest.starts_with('/') {
        return scheme_end.is_some();
    }
    let Some(authority) = rest.strip_prefix("//").filter(|_| scheme_end.is_some()) else {
        return escapes(rest);
    };
    let (authority, path) = authority.split_at(authority.find('/').unwrap_or(authority.len()));
    let (user, host) = match authority.rsplit_once('@') {
        Some((user, host)) => (user, host),
        None => ("", authority),
    };
    let user_valid = user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b));
    let host_valid = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.rsplit_once(']').is_some_and(|(address, after)| {
            let address = address.split_once("%25").map_or(address, |(ip, _)| ip);
            address.parse::<Ipv6Addr>().is_ok()
                && (after.is_empty() || after.strip_prefix(':').is_some_and(port))
        }),
        None => {
            let (name, digits) = host.split_once(':').unwrap_or((host, ""));
            port(digits)
                && escapes(name)
                && name.chars().all(|c| {
                    !c.is_ascii() || c.is_ascii_alphanumeric() || "-_.~!$&'()*+,;=<>\"%".contains(c)
                })
        }
    };
    user_valid && escapes(user) && host_valid && escapes(path)
}

/// One mail address, alone or as `Name <address>`.
fn is_email(text: &str) -> bool {
    let mut reader = MailReader { rest: text };
    let Some(()) = reader.address() else {
        return false;
    };
    reader.skip_comments().is_some() && reader.rest.is_empty()
}

struct MailReader<'t> {
    rest: &'t str,
}

impl MailReader<'_> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t']);
    }

    fn take(&mut self, c: char) -> Option<()> {
        self.rest = self.rest.strip_prefix(c)?;
        Some(())
    }

    fn address(&mut self) -> Option<()> {
        self.skip_space();
        let start = self.rest;
        if self.addr_spec().is_some() {
            return Some(());
        }
        self.rest = start;
        if !start.starts_with('<') {
            self.phrase()?;
        }
        self.skip_space();
        self.take('<')?;
        self.addr_spec()?;
        self.take('>')
    }

    fn addr_spec(&mut self) -> Option<()> {
        self.skip_space();
        if self.rest.starts_with('"') {
            self.quoted().filter(|len| *len > 0)?;
        } else {
            self.dot_atom()?;
        }
        self.take('@')?;
        self.skip_space();
        match self.rest.strip_prefix('[') {
            None => self.dot_atom(),
            Some(literal) => {
                let (address, rest) = literal.split_once(']')?;
                address.parse::<IpAddr>().ok()?;
                self.rest = rest;
                Some(())
            }
        }
    }

    fn atom(&mut self) -> Option<&str> {
        let end = self
            .rest
            .find(|c: char| "()<>[]:;@\\,\"".contains(c) || (c.is_ascii() && !c.is_ascii_graphic()))
            .unwrap_or(self.rest.len());
        let (atom, rest) = self.rest.split_at(end);
        self.rest = rest;
        (!atom.is_empty()).then_some(atom)
    }

    fn dot_atom(&mut self) -> Option<()> {
        self.atom()?
            .split('.')
            .all(|part| !part.is_empty())
            .then_some(())
    }

    /// A quoted string; returns how many characters it holds.
    fn quoted(&mut self) -> Option<usize> {
        self.take('"')?;
        let mut len = 0;
        let mut chars = self.rest.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    self.rest = &self.rest[at + 1..];
                    return Some(len);
                }
                '\\' => {
                    chars.next().filter(|(_, c)| !c.is_ascii_control())?;
                }
                c if c.is_ascii_control() && c != '\t' => return None,
                _ => {}
            }
            len += 1;
        }
        None
    }

    fn phrase(&mut self) -> Option<()> {
        let mut words = 0;
        loop {
            self.skip_space();
            if self.rest.starts_with('"') {
                self.quoted()?;
            } else if self.atom().is_none() {
                break;
            }
            words += 1;
        }
        (words > 0).then_some(())
    }

    fn skip_comments(&mut self) -> Option<()> {
        self.skip_space();
        while self.take('(').is_some() {
            let mut depth = 1;
            let mut escaped = false;
            let end = self.rest.find(|c: char| {
                match c {
                    _ if escaped => {
                        escaped = false;
                        return false;
                    }
                    '\\' => escaped = true,
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })?;
            self.rest = &self.rest[end + 1..];
            self.skip_space();
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_formats_accept_what_upstream_accepts() {
        for (format, accepted, refused) in [
            (
                "bsonobjectid",
                &["507f1f77bcf86cd799439011"][..],
                &["507f1f77bcf86cd79943901", "507f1f77bcf86cd79943901z"][..],
            ),
            (
                "byte",
                &["aGVsbG8=", "+/=="],
                &["", "aGVsbG8", "a===", "aGVs\nbG8="],
            ),
            (
                "cidr",
                &[
                    "10.0.0.1/8",
                    "010.0.0.0/08",
                    "fd00::/64",
                    "::ffff:1.2.3.4/120",
                ],
                &[
                    "10.0.0.0",
                    "10.0.0.0/33",
                    "10.0.0.0/",
                    "10.0.0.256/8",
                    "fd00::/129",
                ],
            ),
            (
                "creditcard",
                &["4111 1111 1111 1111", "378282246310005"],
                &["4111111111111112", "1234", ""],
            ),
            (
                "date",
                &["2024-02-29", "0001-01-01"],
                &[
                    "2023-02-29",
                    "2024-2-9",
                    "2024-04-31",
                    "2024-01-01T00:00:00Z",
                    "",
                ],
            ),
            (
                "date-time",
                &["2014-12-15T19:30:20.000Z", "2014-12-15t19:30:20+02:00"],
                &[
                    "2014-12-15",
                    "2014-12-15T19:30:20",
                    "2014-12-15T24:30:20Z",
                    "2014-12-32T19:30:20Z",
                    "",
                ],
            ),
            (
                "duration",
                &[
                    "22 ns",
                    "1h30m",
                    "2 days",
                    "3 Weeks",
                    "5 µs",
                    "-1.5h",
                    "1 hour 5 min",
                ],
                &["", "soon", "5", "5 parsecs", "99999999999999999999 days"],
            ),
            (
                "email",
                &[
                    "a@b",
                    "first.last@example.com",
                    "Ann Lee <ann@example.com>",
                    "\"Lee, Ann\" <ann@example.com>",
                    "\"with space\"@example.com",
                    "a@[127.0.0.1]",
                    "a@example.com (Ann)",
                    "<a@example.com>",
                ],
                &[
                    "",
                    "a",
                    "a@",
                    "@b",
                    "a..b@c",
                    ".a@c",
                    "a@c.",
                    "a@b, c@d",
                    "a b@c",
                    "a@[example]",
                    "Ann <a@b",
                ],
            ),
            ("hexcolor", &["#FFFFFF", "abc"], &["#FFFF", "#GGGGGG", ""]),
            (
                "hostname",
                &[
                    "localhost",
                    "a-b",
                    "my-host.example.com",
                    "1a.example",
                    "somewhere.com",
                ],
                &[
                    "",
                    "my-host",
                    "-a",
                    "a.b",
                    "1.2.3.4",
                    "a_b",
                    "a..com",
                    "example.com.",
                    "host name",
                ],
            ),
            (
                "ipv4",
                &["10.0.0.1", "010.000.0.1", "::ffff:1.2.3.4"],
                &["10.0.0", "10.0.0.256", "::1", "", "a.b.c.d"],
            ),
            (
                "ipv6",
                &["::1", "fd00::1"],
                &["10.0.0.1", "fd00::1%eth0", ":::"],
            ),
            (
                "isbn",
                &["0321751043", "978-0321751041", "0-8044-2957-X"],
                &["0321751042", "978-0321751042", "", "X321751043"],
            ),
            ("isbn10", &["0321751043"], &["9780321751041"]),
            ("isbn13", &["978 0321751041"], &["0321751043"]),
            ("k8s-short-name", &["a", "a-1"], &["a-", "A", "a.b", ""]),
            ("k8s-long-name", &["a.b-c"], &["a.-", "A.b", ""]),
            (
                "mac",
                &[
                    "01:23:45:67:89:ab",
                    "01-23-45-67-89-ab-cd-ef",
                    "0123.4567.89AB",
                    "0123.4567.89ab.cdef",
                ],
                &["01:23-45:67:89:ab", "01:23:45:67:89", "0123.4567", ""],
            ),
            ("password", &["", "anything"], &[]),
            (
                "rgbcolor",
                &["rgb(0,31,255)", "rgb( 1, 2, 3 )"],
                &["rgb(0,31,256)", "rgb(1,2)", "rgb(01,2,3)", "(1,2,3)"],
            ),
            (
                "ssn",
                &["111-22-3333", "111 22 3333"],
                &["111223333", "111-22-333a"],
            ),
            (
                "uri",
                &[
                    "http://example.com/a?b=c",
                    "/path",
                    "mailto:a@b",
                    "https://u:p@[fd00::1]:8443/x%20y",
                    "*",
                ],
                &[
                    "",
                    "example.com",
                    "path/to",
                    "http://a b/",
                    "http://a:port/",
                    "http://[fd00::1/",
                    "/a%zz",
                    "/a\nb",
                ],
            ),
            (
                "uuid3",
                &["123E4567E89B32D3A456426614174000"],
                &["123e4567-e89b-12d3-a456-426614174000"],
            ),
            (
                "uuid4",
                &["123e4567-e89b-42d3-a456-426614174000"],
                &["123e4567-e89b-42d3-c456-426614174000"],
            ),
            (
                "uuid5",
                &["123e4567-e89b-52d3-a456-426614174000"],
                &["123e4567-e89b-42d3-a456-426614174000"],
            ),
        ] {
            for text in accepted {
                assert!(format_accepts(format, text), "{format}: {text:?}");
            }
            for text in refused {
                assert!(!format_accepts(format, text), "{format}: {text:?}");
            }
        }
    }

    #[test]
    fn every_format_takes_a_text_of_any_length() {
        for (format, _) in STRING_FORMATS {
            for part in ["9", "X", "a.", "%", "(", "\u{e9}"] {
                format_accepts(format, &part.repeat(100_000));
            }
        }
        assert_eq!(isbn_digits(&"9".repeat(100_000), 10), None);
    }

    #[test]
    fn a_format_belongs_to_a_type() {
        for (ty, format, known) in [
            ("string", "k8s-short-name", true),
            ("string", "k8sshortname", true),
            ("", "ipv4", true),
            ("string", "int32", false),
            ("string", "unknown-format", false),
            ("integer", "int64", true),
            ("integer", "uint32", false),
            ("number", "float", true),
            ("number", "float32", false),
            ("object", "ipv4", false),
        ] {
            assert_eq!(known_format(ty, format), known, "{ty} {format}");
        }
    }
}
