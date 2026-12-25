//! URL query strings, decoded the way Go's `net/url` does.

use std::borrow::Cow;

/// Yields decoded `(key, value)` pairs. Pairs that do not decode are skipped,
/// as `url.Values` omits them.
pub(crate) fn pairs(query: &str) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decode(key)?, decode(value)?))
        })
}

/// All values of `key`, in order.
pub(crate) fn values<'a>(query: &'a str, key: &'a str) -> impl Iterator<Item = Cow<'a, str>> {
    pairs(query).filter(move |(k, _)| k == key).map(|(_, v)| v)
}

/// The flag `key`, as upstream converts one: its first value, which means true unless it
/// says otherwise.
pub(crate) fn flag(query: &str, key: &str) -> Option<bool> {
    values(query, key)
        .next()
        .map(|value| !matches!(&*value.to_ascii_lowercase(), "false" | "0"))
}

fn decode(text: &str) -> Option<Cow<'_, str>> {
    if !text.bytes().any(|b| b == b'%' || b == b'+') {
        return Some(Cow::Borrowed(text));
    }
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = char::from(bytes.next()?).to_digit(16)?;
                let lo = char::from(bytes.next()?).to_digit(16)?;
                out.push(u8::try_from(hi * 16 + lo).ok()?);
            }
            _ => out.push(b),
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_pairs() {
        let got: Vec<_> = pairs("a=1&b&&c=x%20y+z&bad=%zz&a=%41").collect();
        let want = [("a", "1"), ("b", ""), ("c", "x y z"), ("a", "A")];
        assert_eq!(got.len(), want.len());
        for ((k, v), (wk, wv)) in got.iter().zip(want) {
            assert_eq!((k.as_ref(), v.as_ref()), (wk, wv));
        }
        assert_eq!(values("a=1&b=2&a=3", "a").collect::<Vec<_>>(), ["1", "3"]);
        assert_eq!(pairs("x=%ff").count(), 0);
        assert_eq!(pairs("x=%4").count(), 0);
    }

    #[test]
    fn flags_are_true_unless_they_say_otherwise() {
        for (query, expected) in [
            ("", None),
            ("tty", Some(true)),
            ("tty=", Some(true)),
            ("tty=1", Some(true)),
            ("tty=TRUE", Some(true)),
            ("tty=yes", Some(true)),
            ("tty=no", Some(true)),
            ("tty=0", Some(false)),
            ("tty=False", Some(false)),
            ("tty=false&tty=true", Some(false)),
            ("tty=true&tty=false", Some(true)),
        ] {
            assert_eq!(flag(query, "tty"), expected, "{query}");
        }
    }
}
