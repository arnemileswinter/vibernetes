//! The Kubernetes URL library. Parsing follows Go's `net/url`, which upstream uses.

use ::std::collections::BTreeMap;

use super::{Cx, Function, new_string, quote, string};
use crate::error::{EvalError, Result};
use crate::value::{Key, MapValue, Value};

/// What a pair of the query takes beyond its text.
const PAIR: usize = 96;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Url {
    scheme: String,
    /// Host with the port, as written.
    host: String,
    escaped_path: String,
    raw_query: String,
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes percent escapes; `plus_is_space` for query components.
fn unescape(text: &str, plus_is_space: bool) -> ::std::result::Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let pair = bytes
                    .get(at + 1)
                    .copied()
                    .and_then(hex)
                    .zip(bytes.get(at + 2).copied().and_then(hex));
                let Some((high, low)) = pair else {
                    let shown = text.get(at..(at + 3).min(text.len())).unwrap_or("%");
                    return Err(format!("invalid URL escape {}", quote(shown)));
                };
                out.push(high << 4 | low);
                at += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                at += 1;
            }
            other => {
                out.push(other);
                at += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn path_byte_kept(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-_.~$&+,/:;=@".contains(&byte)
}

fn valid_encoded_path(path: &str) -> bool {
    path.bytes()
        .all(|b| path_byte_kept(b) || b"!'()*[]%".contains(&b))
}

fn escape_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if path_byte_kept(byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn valid_optional_port(port: &str) -> bool {
    match port.strip_prefix(':') {
        Some(digits) => digits.bytes().all(|b| b.is_ascii_digit()),
        None => port.is_empty(),
    }
}

fn parse_host(host: &str) -> ::std::result::Result<String, String> {
    if host.starts_with('[') {
        let Some(end) = host.rfind(']') else {
            return Err("missing ']' in host".to_owned());
        };
        let port = &host[end + 1..];
        if !valid_optional_port(port) {
            return Err(format!("invalid port {} after host", quote(port)));
        }
        return Ok(host.to_owned());
    }
    if let Some(colon) = host.rfind(':') {
        let port = &host[colon..];
        if !valid_optional_port(port) {
            return Err(format!("invalid port {} after host", quote(port)));
        }
    }
    if let Some(bad) = host.chars().find(|c| {
        c.is_ascii() && !c.is_ascii_alphanumeric() && !"-_.~!$&'()*+,;=:[]<>\"%".contains(*c)
    }) {
        return Err(format!(
            "invalid character {} in host name",
            quote(&bad.to_string())
        ));
    }
    unescape(host, false)
}

/// The scheme and what follows its colon.
fn split_scheme(raw: &str) -> ::std::result::Result<(&str, &str), String> {
    for (index, byte) in raw.bytes().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index == 0 => return Err("missing protocol scheme".to_owned()),
            b':' => return Ok((&raw[..index], &raw[index + 1..])),
            _ => break,
        }
    }
    Ok(("", raw))
}

impl Url {
    pub(crate) fn len(&self) -> usize {
        self.scheme.len() + self.host.len() + self.escaped_path.len() + self.raw_query.len()
    }

    fn parse_inner(raw: &str, via_request: bool) -> ::std::result::Result<Self, String> {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("net/url: invalid control character in URL".to_owned());
        }
        if raw.is_empty() && via_request {
            return Err("empty url".to_owned());
        }
        if raw == "*" {
            return Ok(Self {
                escaped_path: "*".to_owned(),
                ..Self::default()
            });
        }
        let (scheme, rest) = split_scheme(raw)?;
        let scheme = scheme.to_ascii_lowercase();
        let (mut rest, raw_query) = match rest.split_once('?') {
            Some((rest, query)) => (rest, query),
            None => (rest, ""),
        };
        let mut url = Self {
            scheme,
            raw_query: raw_query.to_owned(),
            ..Self::default()
        };
        if !rest.starts_with('/') {
            if !url.scheme.is_empty() {
                return Ok(url);
            }
            if via_request {
                return Err("invalid URI for request".to_owned());
            }
            let first = rest.split('/').next().unwrap_or(rest);
            if first.contains(':') {
                return Err("first path segment in URL cannot contain colon".to_owned());
            }
        }
        if (!url.scheme.is_empty() || !via_request && !rest.starts_with("///"))
            && rest.starts_with("//")
        {
            let authority = &rest[2..];
            let end = authority.find('/').unwrap_or(authority.len());
            let (authority, path) = authority.split_at(end);
            rest = path;
            let host = match authority.rfind('@') {
                Some(at) => {
                    let userinfo = &authority[..at];
                    let valid = userinfo
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b));
                    if !valid {
                        return Err("net/url: invalid userinfo".to_owned());
                    }
                    &authority[at + 1..]
                }
                None => authority,
            };
            url.host = parse_host(host)?;
        }
        let path = unescape(rest, false)?;
        url.escaped_path = if valid_encoded_path(rest) {
            rest.to_owned()
        } else {
            escape_path(&path)
        };
        Ok(url)
    }

    /// Go's `url.ParseRequestURI`: an absolute URI or an absolute path.
    pub(crate) fn parse_request_uri(raw: &str) -> ::std::result::Result<Self, String> {
        Self::parse_inner(raw, true).map_err(|error| format!("parse {}: {error}", quote(raw)))
    }

    /// Checks as `url.ParseRequestURI`, then parses as `url.Parse`, which splits off a
    /// fragment.
    fn parse(raw: &str) -> ::std::result::Result<Self, String> {
        Self::parse_request_uri(raw)?;
        let without_fragment = raw.split_once('#').map_or(raw, |(before, _)| before);
        Self::parse_inner(without_fragment, false)
            .map_err(|error| format!("parse {}: {error}", quote(raw)))
    }

    fn port_start(&self) -> Option<usize> {
        let colon = self.host.rfind(':')?;
        let after_bracket = self.host.rfind(']').is_none_or(|end| colon > end);
        (after_bracket && valid_optional_port(&self.host[colon..])).then_some(colon)
    }

    fn hostname(&self) -> &str {
        let host = self
            .port_start()
            .map_or(&*self.host, |colon| &self.host[..colon]);
        host.strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host)
    }

    fn port(&self) -> &str {
        self.port_start()
            .map_or("", |colon| &self.host[colon + 1..])
    }

    fn query(&self) -> BTreeMap<String, Vec<String>> {
        let mut query: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for pair in self.raw_query.split('&') {
            if pair.is_empty() || pair.contains(';') {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if let (Ok(key), Ok(value)) = (unescape(key, true), unescape(value, true)) {
                query.entry(key).or_default().push(value);
            }
        }
        query
    }
}

fn url(value: &Value) -> Result<&Url> {
    match value {
        Value::Url(url) => Ok(url),
        _ => Err(EvalError::NoOverload),
    }
}

fn to_url(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let raw = string(&args[0])?;
    cx.tracker.hold_bytes(raw.len() as u64)?;
    Url::parse(raw)
        .map(|url| Value::Url(url.into()))
        .map_err(|error| {
            EvalError::new(format!(
                "URL parse error during conversion from string: {error}"
            ))
        })
}

fn is_url(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(
        Url::parse_request_uri(string(&args[0])?).is_ok(),
    ))
}

fn get_scheme(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, &*url(&args[0])?.scheme)
}

fn get_host(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, &*url(&args[0])?.host)
}

fn get_hostname(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, url(&args[0])?.hostname())
}

fn get_port(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, url(&args[0])?.port())
}

fn get_escaped_path(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, &*url(&args[0])?.escaped_path)
}

fn get_query(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let url = url(&args[0])?;
    let entries = url.raw_query.split('&').count();
    cx.tracker
        .hold_bytes((2 * url.raw_query.len() + PAIR * entries) as u64)?;
    let entries: MapValue = url
        .query()
        .into_iter()
        .map(|(key, values)| {
            (
                Key::String(key.into()),
                Value::list(values.into_iter().map(Value::string).collect()),
            )
        })
        .collect();
    Ok(Value::map(entries))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("url", 1..=1, to_url),
    Function::global("isURL", 1..=1, is_url),
    Function::member("getScheme", 1..=1, get_scheme),
    Function::member("getHost", 1..=1, get_host),
    Function::member("getHostname", 1..=1, get_hostname),
    Function::member("getPort", 1..=1, get_port),
    Function::member("getEscapedPath", 1..=1, get_escaped_path),
    Function::member("getQuery", 1..=1, get_query),
];
