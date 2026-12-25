//! Checks that are not specific to one API group: names, label and annotation maps,
//! numbers, ports, IP addresses and CIDRs, label selectors.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use v8s_api::meta::validation::{
    is_dns1035_label, is_dns1123_label, is_dns1123_subdomain, is_label_value, is_qualified_name,
};
use v8s_api::selector::LabelSelector;
use v8s_api::selector::labels::label_selector_as_selector;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

pub(super) const IMMUTABLE: &str = "field is immutable";
pub(super) const NEGATIVE: &str = "must be greater than or equal to 0";
pub(super) const NOT_POSITIVE: &str = "must be greater than zero";
const TOTAL_ANNOTATION_SIZE_LIMIT: usize = 256 * 1024;

fn invalid_each(value: &str, path: &Path, messages: Vec<String>) -> ErrorList {
    messages
        .into_iter()
        .map(|message| Error::invalid(path, value, message))
        .collect()
}

pub(super) fn dns1123_label(value: &str, path: &Path) -> ErrorList {
    invalid_each(value, path, is_dns1123_label(value))
}

pub(super) fn dns1123_subdomain(value: &str, path: &Path) -> ErrorList {
    invalid_each(value, path, is_dns1123_subdomain(value))
}

#[expect(dead_code, reason = "for Service names")]
pub(super) fn dns1035_label(value: &str, path: &Path) -> ErrorList {
    invalid_each(value, path, is_dns1035_label(value))
}

pub(super) fn qualified_name(value: &str, path: &Path) -> ErrorList {
    invalid_each(value, path, is_qualified_name(value))
}

/// A label map: every key a qualified name, every value a label value.
pub(super) fn labels<'a>(
    labels: impl IntoIterator<Item = (&'a str, &'a str)>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for (key, value) in labels {
        errors.append(qualified_name(key, path));
        errors.append(invalid_each(value, path, is_label_value(value)));
    }
    errors
}

pub(super) fn annotations<'a>(
    annotations: impl IntoIterator<Item = (&'a str, &'a str)>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut size = 0;
    for (key, value) in annotations {
        errors.append(invalid_each(
            key,
            path,
            is_qualified_name(&key.to_lowercase()),
        ));
        size += key.len() + value.len();
    }
    if size > TOTAL_ANNOTATION_SIZE_LIMIT {
        errors.push(Error::too_long(path, TOTAL_ANNOTATION_SIZE_LIMIT));
    }
    errors
}

pub(super) fn nonnegative(value: i64, path: &Path) -> ErrorList {
    if value < 0 {
        return Error::invalid(path, value, NEGATIVE).into();
    }
    ErrorList::new()
}

pub(super) fn positive(value: i64, path: &Path) -> ErrorList {
    if value <= 0 {
        return Error::invalid(path, value, NOT_POSITIVE).into();
    }
    ErrorList::new()
}

/// Absent and present-but-different both count as a change.
pub(super) fn immutable(new: Option<&Value>, old: Option<&Value>, path: &Path) -> ErrorList {
    if new == old {
        return ErrorList::new();
    }
    let shown = new.map_or(BadValue::Json(Value::Null), BadValue::from);
    Error::invalid(path, shown, IMMUTABLE).into()
}

pub(super) fn inclusive_range_error(lo: i64, hi: i64) -> String {
    format!("must be between {lo} and {hi}, inclusive")
}

pub(super) fn max_len_error(length: usize) -> String {
    format!("must be no more than {length} characters")
}

/// The text of a failed match against `format`, in the form upstream gives it.
pub(super) fn regex_error(message: &str, format: &str, examples: &[&str]) -> String {
    let mut text = message.to_owned();
    if examples.is_empty() {
        return format!("{text} (regex used for validation is '{format}')");
    }
    text.push_str(" (e.g. ");
    for (i, example) in examples.iter().enumerate() {
        if i > 0 {
            text.push_str(" or ");
        }
        text.push_str(&format!("'{example}', "));
    }
    format!("{text}regex used for validation is '{format}')")
}

pub(super) fn is_valid_port_num(port: i64) -> Vec<String> {
    if (1..=65535).contains(&port) {
        return Vec::new();
    }
    vec![inclusive_range_error(1, 65535)]
}

pub(super) fn is_valid_port_name(port: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if port.len() > 15 {
        errors.push(max_len_error(15));
    }
    let charset = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if port.is_empty() || !port.bytes().all(charset) {
        errors.push(
            "must contain only alpha-numeric characters (a-z, 0-9), and hyphens (-)".to_owned(),
        );
    }
    if !port.bytes().any(|b| b.is_ascii_lowercase()) {
        errors.push("must contain at least one letter (a-z)".to_owned());
    }
    if port.contains("--") {
        errors.push("must not contain consecutive hyphens".to_owned());
    }
    if port.starts_with('-') || port.ends_with('-') {
        errors.push("must not begin or end with a hyphen".to_owned());
    }
    errors
}

pub(super) fn is_valid_percent(percent: &str) -> Vec<String> {
    let digits = percent.strip_suffix('%').unwrap_or_default();
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Vec::new();
    }
    vec![regex_error(
        "a valid percent string must be a numeric string followed by an ending '%'",
        "[0-9]+%",
        &["1%", "93%"],
    )]
}

pub(super) fn is_http_header_name(value: &str) -> Vec<String> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Vec::new();
    }
    vec![regex_error(
        "a valid HTTP header must consist of alphanumeric characters or '-'",
        "[-A-Za-z0-9]+",
        &["X-Header-Name"],
    )]
}

pub(super) fn is_relaxed_env_var_name(value: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if value.is_empty() {
        errors.push("environment variable name must be non-empty".to_owned());
    }
    if value.chars().any(|c| !(' '..='~').contains(&c) || c == '=') {
        errors.push(
            "a valid environment variable name must consist only of printable ASCII characters \
             other than '='"
                .to_owned(),
        );
    }
    errors
}

/// Parses an IPv4 address the way Go's legacy parser does: leading zeros are decimal.
fn parse_ipv4_sloppy(value: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = value.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 && part.trim_start_matches('0').len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = part
            .trim_start_matches('0')
            .parse()
            .or_else(|_| {
                if part.bytes().all(|b| b == b'0') {
                    Ok(0)
                } else {
                    Err(())
                }
            })
            .ok()?;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

/// An address in any form older servers accepted. IPv4-mapped IPv6 addresses come back as
/// IPv4, as Go treats them.
pub(super) fn parse_ip_sloppy(value: &str) -> Option<IpAddr> {
    if let Some(v4) = parse_ipv4_sloppy(value) {
        return Some(IpAddr::V4(v4));
    }
    let v6 = match value.parse::<Ipv6Addr>() {
        Ok(v6) => v6,
        Err(_) => {
            // An embedded IPv4 tail with leading zeros.
            let (head, tail) = value.rsplit_once(':')?;
            let v4 = parse_ipv4_sloppy(tail)?;
            format!("{head}:{v4}").parse::<Ipv6Addr>().ok()?
        }
    };
    Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
}

fn parse_ip(path: &Path, value: &str, strict: bool) -> Result<IpAddr, ErrorList> {
    let Some(ip) = parse_ip_sloppy(value) else {
        return Err(Error::invalid(
            path,
            value,
            "must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)",
        )
        .into());
    };
    let mut errors = ErrorList::new();
    if strict {
        match value.parse::<IpAddr>() {
            Err(_) => errors.push(Error::invalid(path, value, "must not have leading 0s")),
            Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => errors.push(Error::invalid(
                path,
                value,
                "must not be an IPv4-mapped IPv6 address",
            )),
            Ok(_) => {}
        }
    }
    if errors.is_empty() {
        Ok(ip)
    } else {
        Err(errors)
    }
}

/// An IP address in canonical form.
#[cfg_attr(not(test), expect(dead_code, reason = "for Service and its addresses"))]
pub(super) fn ip(path: &Path, value: &str) -> ErrorList {
    match parse_ip(path, value, true) {
        Err(errors) => errors,
        Ok(ip) if ip.to_string() != value => Error::invalid(
            path,
            value,
            format!("must be in canonical form ({:?})", ip.to_string()),
        )
        .into(),
        Ok(_) => ErrorList::new(),
    }
}

/// An IP address in a field that used to accept non-canonical forms: values the stored
/// object already has stay valid.
pub(super) fn legacy_ip(path: &Path, value: &str, strict: bool, valid_old: &[&str]) -> ErrorList {
    if valid_old.contains(&value) {
        return ErrorList::new();
    }
    parse_ip(path, value, strict).err().unwrap_or_default()
}

/// A network: its address with the bits beyond the prefix cleared, and the prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Cidr {
    pub network: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => mask_v4(ip, self.prefix) == net,
            (IpAddr::V6(net), IpAddr::V6(ip)) => mask_v6(ip, self.prefix) == net,
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// The address as written and the network it lies in, accepting what older servers did.
pub(super) fn parse_cidr_sloppy(value: &str) -> Option<(IpAddr, Cidr)> {
    let (address, length) = value.split_once('/')?;
    let v6_syntax = address.contains(':');
    let ip = parse_ip_sloppy(address)?;
    if length.is_empty() || length.len() > 3 || !length.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut prefix: u8 = length.parse().ok()?;
    let network = match ip {
        // An IPv4-mapped address written as IPv6 takes an IPv6 prefix length.
        IpAddr::V4(v4) if v6_syntax => {
            prefix = prefix.checked_sub(96).filter(|p| *p <= 32)?;
            IpAddr::V4(mask_v4(v4, prefix))
        }
        IpAddr::V4(v4) if prefix <= 32 => IpAddr::V4(mask_v4(v4, prefix)),
        IpAddr::V6(v6) if prefix <= 128 => IpAddr::V6(mask_v6(v6, prefix)),
        _ => return None,
    };
    Some((ip, Cidr { network, prefix }))
}

fn parse_cidr(path: &Path, value: &str, strict: bool) -> Result<Cidr, ErrorList> {
    let Some((ip, cidr)) = parse_cidr_sloppy(value) else {
        return Err(Error::invalid(
            path,
            value,
            "must be a valid CIDR value, (e.g. 10.9.8.0/24 or 2001:db8::/64)",
        )
        .into());
    };
    if strict {
        let (address, length) = value.split_once('/').unwrap_or_default();
        let parsed = address
            .parse::<IpAddr>()
            .ok()
            .filter(|_| length == "0" || !length.starts_with('0'));
        let detail = match parsed {
            None => Some("must not have leading 0s in IP or prefix length"),
            Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
                Some("must not have an IPv4-mapped IPv6 address")
            }
            Some(_) if ip != cidr.network => {
                Some("must not have bits set beyond the prefix length")
            }
            Some(_) => None,
        };
        if let Some(detail) = detail {
            return Err(Error::invalid(path, value, detail).into());
        }
    }
    Ok(cidr)
}

/// A CIDR in canonical form.
#[cfg_attr(not(test), expect(dead_code, reason = "for Service and its addresses"))]
pub(super) fn cidr(path: &Path, value: &str) -> ErrorList {
    match parse_cidr(path, value, true) {
        Err(errors) => errors,
        Ok(cidr) if cidr.to_string() != value => Error::invalid(
            path,
            value,
            format!("must be in canonical form ({:?})", cidr.to_string()),
        )
        .into(),
        Ok(_) => ErrorList::new(),
    }
}

pub(super) fn legacy_cidr(path: &Path, value: &str, strict: bool, valid_old: &[&str]) -> ErrorList {
    if valid_old.contains(&value) {
        return ErrorList::new();
    }
    parse_cidr(path, value, strict).err().unwrap_or_default()
}

/// The `LabelSelector` in an object, if it has the shape of one.
pub(super) fn parse_label_selector(selector: Option<&Value>) -> Option<LabelSelector> {
    serde_json::from_value(selector?.clone()).ok()
}

pub(super) fn label_selector(
    selector: Option<&Value>,
    path: &Path,
    allow_invalid_label_values: bool,
) -> ErrorList {
    parse_label_selector(selector)
        .map(|s| s.validate(path, allow_invalid_label_values))
        .unwrap_or_default()
}

/// An `IntOrString` that is a non-negative integer or a percentage.
pub(super) fn positive_int_or_percent(value: &Value, path: &Path) -> ErrorList {
    match value {
        Value::String(text) => invalid_each(text, path, is_valid_percent(text)),
        Value::Number(number) => nonnegative(number.as_i64().unwrap_or(0), path),
        _ => Error::invalid(path, value, "must be an integer or percentage (e.g '5%%')").into(),
    }
}

/// The number in a valid percentage `IntOrString`.
pub(super) fn percent_value(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    if !is_valid_percent(text).is_empty() {
        return None;
    }
    Some(text.trim_end_matches('%').parse().unwrap_or(i64::MAX))
}

pub(super) fn not_more_than_100_percent(value: &Value, path: &Path) -> ErrorList {
    match percent_value(value) {
        Some(percent) if percent > 100 => {
            Error::invalid(path, value, "must not be greater than 100%").into()
        }
        _ => ErrorList::new(),
    }
}

fn is_condition_reason(reason: &str) -> bool {
    let bytes = reason.as_bytes();
    let inner = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b',' | b':');
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.iter().all(inner)
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// A list of `metav1.Condition`: types unique, every condition well-formed.
pub(super) fn conditions(conditions: &[Value], path: &Path) -> ErrorList {
    const STATUSES: [&str; 3] = ["False", "True", "Unknown"];
    let text = |condition: &'_ Value, key: &str| -> String {
        condition
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut errors = ErrorList::new();
    let mut seen = std::collections::BTreeSet::new();
    for (i, condition) in conditions.iter().enumerate() {
        let at = path.index(i);
        let kind = text(condition, "type");
        if !seen.insert(kind.clone()) {
            errors.push(Error::duplicate(&at, kind.as_str()));
        }
        if kind.is_empty() {
            errors.push(Error::required(&at.child("type"), "is required"));
        } else {
            errors.append(qualified_name(&kind, &at.child("type")));
        }
        let status = text(condition, "status");
        if status.is_empty() {
            errors.push(Error::required(&at.child("status"), ""));
        } else if !STATUSES.contains(&status.as_str()) {
            errors.push(Error::not_supported(
                &at.child("status"),
                status.as_str(),
                &STATUSES,
            ));
        }
        let observed = condition
            .get("observedGeneration")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if observed < 0 {
            errors.push(Error::invalid(
                &at.child("observedGeneration"),
                observed,
                "must be greater than or equal to zero",
            ));
        }
        if text(condition, "lastTransitionTime").is_empty() {
            errors.push(Error::required(&at.child("lastTransitionTime"), ""));
        }
        let reason = text(condition, "reason");
        if reason.is_empty() {
            errors.push(Error::required(&at.child("reason"), ""));
        } else {
            if !is_condition_reason(&reason) {
                errors.push(Error::invalid(
                    &at.child("reason"),
                    reason.as_str(),
                    regex_error(
                        "a condition reason must start with alphabetic character, optionally \
                         followed by a string of alphanumeric characters or '_,:', and must end \
                         with an alphanumeric character or '_'",
                        "[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?",
                        &[
                            "my_name",
                            "MY_NAME",
                            "MyName",
                            "ReasonA,ReasonB",
                            "ReasonA:ReasonB",
                        ],
                    ),
                ));
            }
            if reason.len() > 1024 {
                errors.push(Error::too_long(&at.child("reason"), 1024));
            }
        }
        if text(condition, "message").len() > 32 * 1024 {
            errors.push(Error::too_long(&at.child("message"), 32 * 1024));
        }
    }
    errors
}

/// A `LabelSelector` the way table cells show it.
pub(super) fn format_label_selector(selector: Option<&Value>) -> String {
    match label_selector_as_selector(parse_label_selector(selector).as_ref()) {
        Ok(selector) => match selector.to_string() {
            text if text.is_empty() => "<none>".to_owned(),
            text => text,
        },
        Err(_) => "<error>".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bodies(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(Error::body).collect()
    }

    #[test]
    fn ip_addresses() {
        let path = Path::new("ip");
        for good in ["1.2.3.4", "::1", "2001:db8::ffff", "0.0.0.0"] {
            assert!(ip(&path, good).is_empty(), "{good}");
        }
        assert_eq!(
            bodies(&ip(&path, "010.1.1.1")),
            ["Invalid value: \"010.1.1.1\": must not have leading 0s"]
        );
        assert_eq!(
            bodies(&ip(&path, "::ffff:1.2.3.4")),
            ["Invalid value: \"::ffff:1.2.3.4\": must not be an IPv4-mapped IPv6 address"]
        );
        assert_eq!(
            bodies(&ip(&path, "2001:DB8::1")),
            ["Invalid value: \"2001:DB8::1\": must be in canonical form (\"2001:db8::1\")"]
        );
        assert_eq!(
            bodies(&ip(&path, "1.2.3")),
            [
                "Invalid value: \"1.2.3\": must be a valid IP address, (e.g. 10.9.8.7 or \
              2001:db8::ffff)"
            ]
        );
        assert!(legacy_ip(&path, "010.1.1.1", false, &[]).is_empty());
        assert!(legacy_ip(&path, "bad", true, &["bad"]).is_empty());
        assert_eq!(parse_ip_sloppy("::ffff:1.2.3.4"), "1.2.3.4".parse().ok());
        assert_eq!(parse_ip_sloppy("1.2.3.256"), None);
        assert_eq!(parse_ip_sloppy("001.002.003.004"), "1.2.3.4".parse().ok());
    }

    #[test]
    fn cidrs() {
        let path = Path::new("cidr");
        for good in ["10.0.0.0/8", "0.0.0.0/0", "2001:db8::/64", "1.2.3.4/32"] {
            assert!(cidr(&path, good).is_empty(), "{good}");
        }
        assert_eq!(
            bodies(&cidr(&path, "10.1.2.3/8")),
            ["Invalid value: \"10.1.2.3/8\": must not have bits set beyond the prefix length"]
        );
        assert_eq!(
            bodies(&cidr(&path, "010.0.0.0/8")),
            ["Invalid value: \"010.0.0.0/8\": must not have leading 0s in IP or prefix length"]
        );
        assert_eq!(
            bodies(&cidr(&path, "10.0.0.0/08")),
            ["Invalid value: \"10.0.0.0/08\": must not have leading 0s in IP or prefix length"]
        );
        assert_eq!(
            bodies(&cidr(&path, "2001:DB8::/64")),
            ["Invalid value: \"2001:DB8::/64\": must be in canonical form (\"2001:db8::/64\")"]
        );
        assert_eq!(
            bodies(&cidr(&path, "10.0.0.0/33")),
            [
                "Invalid value: \"10.0.0.0/33\": must be a valid CIDR value, (e.g. 10.9.8.0/24 or \
              2001:db8::/64)"
            ]
        );
        assert!(legacy_cidr(&path, "10.1.2.3/8", false, &[]).is_empty());
        let (ip, net) = parse_cidr_sloppy("10.1.2.3/8").unwrap();
        assert_eq!(ip.to_string(), "10.1.2.3");
        assert_eq!(net.to_string(), "10.0.0.0/8");
        assert!(net.contains("10.255.0.1".parse().unwrap()));
        assert!(!net.contains("11.0.0.1".parse().unwrap()));
    }

    #[test]
    fn port_names_and_numbers() {
        assert!(is_valid_port_name("http").is_empty());
        assert!(is_valid_port_name("a-1").is_empty());
        assert_eq!(is_valid_port_name("1234").len(), 1);
        assert_eq!(is_valid_port_name("a--b").len(), 1);
        assert_eq!(is_valid_port_name("-a").len(), 1);
        assert_eq!(is_valid_port_name("").len(), 2);
        assert_eq!(is_valid_port_name("abcdefghijklmnop").len(), 1);
        assert!(is_valid_port_num(1).is_empty());
        assert_eq!(
            is_valid_port_num(0),
            ["must be between 1 and 65535, inclusive"]
        );
    }

    #[test]
    fn names_of_other_kinds() {
        assert!(is_relaxed_env_var_name("a b#").is_empty());
        assert_eq!(is_relaxed_env_var_name("a=b").len(), 1);
        assert_eq!(is_relaxed_env_var_name("").len(), 1);
        assert!(is_http_header_name("X-Header").is_empty());
        assert_eq!(is_http_header_name("X_Header").len(), 1);
        assert!(is_valid_percent("10%").is_empty());
        assert_eq!(is_valid_percent("%").len(), 1);
        assert_eq!(
            regex_error("m", "f", &["a", "b"]),
            "m (e.g. 'a',  or 'b', regex used for validation is 'f')"
        );
    }
}
