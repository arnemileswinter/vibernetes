//! Links in proxied HTML and in redirects, rewritten so that a browser following them
//! comes back through the proxy.

use std::borrow::Cow;

/// HTML that is rewritten is held whole; longer documents pass unchanged.
pub(super) const MAX_HTML: usize = 1024 * 1024;

/// The attributes that hold URLs, per element.
const URL_ATTRIBUTES: [(&str, &[&str]); 25] = [
    ("a", &["href"]),
    ("applet", &["codebase"]),
    ("area", &["href"]),
    ("audio", &["src"]),
    ("base", &["href"]),
    ("blockquote", &["cite"]),
    ("body", &["background"]),
    ("button", &["formaction"]),
    ("command", &["icon"]),
    ("del", &["cite"]),
    ("embed", &["src"]),
    ("form", &["action"]),
    ("frame", &["longdesc", "src"]),
    ("head", &["profile"]),
    ("html", &["manifest"]),
    ("iframe", &["longdesc", "src"]),
    ("img", &["longdesc", "src", "usemap"]),
    ("input", &["src", "usemap", "formaction"]),
    ("ins", &["cite"]),
    ("link", &["href"]),
    ("object", &["classid", "codebase", "data", "usemap"]),
    ("q", &["cite"]),
    ("script", &["src"]),
    ("source", &["src"]),
    ("video", &["poster", "src"]),
];

/// Elements whose content is text up to their end tag.
const RAW_TEXT: [&str; 9] = [
    "iframe",
    "noembed",
    "noframes",
    "plaintext",
    "script",
    "style",
    "textarea",
    "title",
    "xmp",
];

pub(super) struct Rewriter<'a> {
    /// The path under which the proxy serves the root of the backend.
    pub prepend: &'a str,
    /// `host[:port]` of the backend.
    pub backend_host: &'a str,
    /// The host the client addressed.
    pub request_host: &'a str,
}

/// A path without `.`, `..` and empty segments, as Go's `path.Clean` leaves a rooted one.
pub(super) fn clean(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let mut out = String::with_capacity(path.len());
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn scheme_end(url: &str) -> Option<usize> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    valid.then_some(colon + 1)
}

impl Rewriter<'_> {
    /// `url` as the client has to request it, or `None` when it stays as it is:
    /// relative URLs resolve below the proxy by themselves, other hosts are not ours.
    pub(super) fn url(&self, url: &str) -> Option<String> {
        let split = url.find(['?', '#']).unwrap_or(url.len());
        let (location, suffix) = url.split_at(split);
        let (origin, host, path) = match scheme_end(location) {
            Some(end) => {
                let rest = location[end..].strip_prefix("//")?;
                let slash = rest.find('/').unwrap_or(rest.len());
                let origin_len = end + 2 + slash;
                (&location[..origin_len], &rest[..slash], &rest[slash..])
            }
            None => match location.strip_prefix("//") {
                Some(rest) => {
                    let slash = rest.find('/').unwrap_or(rest.len());
                    (&location[..2 + slash], &rest[..slash], &rest[slash..])
                }
                None => ("", "", location),
            },
        };
        let foreign = !host.is_empty() && host != self.backend_host && host != self.request_host;
        if foreign || !path.starts_with('/') {
            return None;
        }
        // The backend's own name is replaced by the proxy's, which a client reaches
        // without naming it.
        let origin = if host == self.request_host {
            origin
        } else {
            ""
        };
        let path = if path.starts_with(self.prepend) {
            Cow::Borrowed(path)
        } else {
            let mut joined = clean(&format!("{}/{path}", self.prepend));
            if path.ends_with('/') && !joined.ends_with('/') {
                joined.push('/');
            }
            Cow::Owned(joined)
        };
        Some(format!("{origin}{path}{suffix}"))
    }

    /// `html` with the URL attributes of its start tags rewritten. Everything else is
    /// copied byte for byte.
    pub(super) fn html(&self, html: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(html.len() + html.len() / 8);
        let mut pos = 0;
        while let Some(found) = html[pos..].iter().position(|b| *b == b'<') {
            let start = pos + found;
            out.extend_from_slice(&html[pos..start]);
            let rest = &html[start..];
            let mark = out.len();
            let end = if rest.starts_with(b"<!--") {
                copy_through(rest, b"-->", &mut out)
            } else if rest.get(1).is_some_and(u8::is_ascii_alphabetic) {
                self.start_tag(rest, &mut out)
            } else if rest.len() > 1 && matches!(rest[1], b'/' | b'!' | b'?') {
                copy_through(rest, b">", &mut out)
            } else {
                out.push(b'<');
                pos = start + 1;
                continue;
            };
            match end {
                Some(end) => pos = start + end,
                None => {
                    // Unterminated markup: the rest is passed on as it came.
                    out.truncate(mark);
                    out.extend_from_slice(rest);
                    return out;
                }
            }
        }
        out.extend_from_slice(&html[pos..]);
        out
    }

    /// Writes the start tag at the beginning of `rest`, and the raw text that follows
    /// it for elements that have such. Returns how much of `rest` that was.
    fn start_tag(&self, rest: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        let name_end = 1 + rest[1..]
            .iter()
            .position(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))?;
        let name = rest[1..name_end].to_ascii_lowercase();
        let name = std::str::from_utf8(&name).unwrap_or("");
        let attributes = URL_ATTRIBUTES
            .iter()
            .find(|(element, _)| *element == name)
            .map_or(&[][..], |(_, attributes)| *attributes);

        let mut copied = 0;
        let mut at = name_end;
        loop {
            while rest.get(at)?.is_ascii_whitespace() || rest[at] == b'/' {
                at += 1;
            }
            if rest[at] == b'>' {
                at += 1;
                break;
            }
            let key_start = at;
            while !(rest.get(at)?.is_ascii_whitespace() || matches!(rest[at], b'=' | b'>' | b'/')) {
                at += 1;
            }
            let key = rest[key_start..at].to_ascii_lowercase();
            while rest.get(at)?.is_ascii_whitespace() {
                at += 1;
            }
            if rest[at] != b'=' {
                continue;
            }
            at += 1;
            while rest.get(at)?.is_ascii_whitespace() {
                at += 1;
            }
            let (value_start, value_end, after) = match rest[at] {
                quote @ (b'"' | b'\'') => {
                    let close = at + 1 + rest[at + 1..].iter().position(|b| *b == quote)?;
                    (at + 1, close, close + 1)
                }
                _ => {
                    let len = rest[at..]
                        .iter()
                        .position(|b| b.is_ascii_whitespace() || *b == b'>')?;
                    (at, at + len, at + len)
                }
            };
            let rewritten = attributes
                .iter()
                .any(|attribute| attribute.as_bytes() == key)
                .then(|| std::str::from_utf8(&rest[value_start..value_end]).ok())
                .flatten()
                .and_then(unescape)
                .and_then(|value| self.url(&value));
            if let Some(url) = rewritten {
                out.extend_from_slice(&rest[copied..at]);
                out.push(b'"');
                escape(&url, out);
                out.push(b'"');
                copied = after;
            }
            at = after;
        }
        out.extend_from_slice(&rest[copied..at]);
        if !RAW_TEXT.contains(&name) {
            return Some(at);
        }
        let close = rest[at..].windows(2 + name.len()).position(|window| {
            window.starts_with(b"</") && window[2..].eq_ignore_ascii_case(name.as_bytes())
        });
        let end = close.map_or(rest.len(), |close| at + close);
        out.extend_from_slice(&rest[at..end]);
        Some(end)
    }
}

/// Copies `rest` up to and including `end`; returns how much that was.
fn copy_through(rest: &[u8], end: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    let at = rest.windows(end.len()).position(|window| window == end)?;
    out.extend_from_slice(&rest[..at + end.len()]);
    Some(at + end.len())
}

/// The text of an attribute value, or `None` when it uses a character reference that
/// is not understood here; such a value is left alone.
fn unescape(value: &str) -> Option<Cow<'_, str>> {
    if !value.contains('&') {
        return Some(Cow::Borrowed(value));
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let reference = &rest[at + 1..];
        let end = reference.find(';')?;
        let c = match &reference[..end] {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            numeric => {
                let digits = numeric.strip_prefix('#')?;
                let code = match digits.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => digits.parse().ok()?,
                };
                char::from_u32(code)?
            }
        };
        out.push(c);
        rest = &reference[end + 1..];
    }
    out.push_str(rest);
    Some(Cow::Owned(out))
}

fn escape(text: &str, out: &mut Vec<u8>) {
    for byte in text.bytes() {
        match byte {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'\'' => out.extend_from_slice(b"&#39;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'"' => out.extend_from_slice(b"&#34;"),
            byte => out.push(byte),
        }
    }
}
