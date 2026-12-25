//! The Kubernetes IP address library.

use ::std::net::{IpAddr, Ipv6Addr};

use super::{Cx, Function, new_string, quote, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

struct ParseError {
    message: &'static str,
    at: Option<String>,
}

fn error(message: &'static str) -> ParseError {
    ParseError { message, at: None }
}

fn error_at(message: &'static str, at: &str) -> ParseError {
    ParseError {
        message,
        at: Some(at.to_owned()),
    }
}

fn parse_v4_fields(text: &str, fields: &mut [u8]) -> ::std::result::Result<(), ParseError> {
    let bytes = text.as_bytes();
    let (mut value, mut position, mut digits) = (0u32, 0, 0);
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if digits == 1 && value == 0 {
                    return Err(error("IPv4 field has octet with leading zero"));
                }
                value = value * 10 + u32::from(byte - b'0');
                digits += 1;
                if value > 255 {
                    return Err(error("IPv4 field has value >255"));
                }
            }
            b'.' => {
                if index == 0 || index == bytes.len() - 1 || bytes[index - 1] == b'.' {
                    return Err(error_at(
                        "IPv4 field must have at least one digit",
                        &text[index..],
                    ));
                }
                if position == 3 {
                    return Err(error("IPv4 address too long"));
                }
                fields[position] = u8::try_from(value).unwrap_or(u8::MAX);
                position += 1;
                value = 0;
                digits = 0;
            }
            _ => {
                let at = text.get(index..).unwrap_or("");
                return Err(error_at("unexpected character", at));
            }
        }
    }
    if position < 3 {
        return Err(error("IPv4 address too short"));
    }
    fields[3] = u8::try_from(value).unwrap_or(u8::MAX);
    Ok(())
}

/// Go's `netip.ParseAddr` for IPv6, down to its messages. The zone is cut off before.
fn parse_v6(text: &str) -> ::std::result::Result<[u8; 16], ParseError> {
    let mut ip = [0u8; 16];
    let mut rest = text;
    let mut ellipsis = None;
    if let Some(after) = rest.strip_prefix("::") {
        ellipsis = Some(0);
        rest = after;
        if rest.is_empty() {
            return Ok(ip);
        }
    }
    let mut filled = 0;
    while filled < 16 {
        let bytes = rest.as_bytes();
        let (mut offset, mut group) = (0, 0u32);
        while let Some(digit) = bytes.get(offset).and_then(|b| char::from(*b).to_digit(16)) {
            group = (group << 4) + digit;
            if offset > 3 {
                return Err(error_at("each group must have 4 or less digits", rest));
            }
            offset += 1;
        }
        if offset == 0 {
            return Err(error_at(
                "each colon-separated field must have at least one digit",
                rest,
            ));
        }
        if bytes.get(offset) == Some(&b'.') {
            if ellipsis.is_none() && filled != 12 {
                return Err(error_at(
                    "embedded IPv4 address must replace the final 2 fields of the address",
                    rest,
                ));
            }
            if filled + 4 > 16 {
                return Err(error_at(
                    "too many hex fields to fit an embedded IPv4 at the end of the address",
                    rest,
                ));
            }
            parse_v4_fields(rest, &mut ip[filled..filled + 4])?;
            rest = "";
            filled += 4;
            break;
        }
        ip[filled] = u8::try_from(group >> 8).unwrap_or(u8::MAX);
        ip[filled + 1] = u8::try_from(group & 0xff).unwrap_or(u8::MAX);
        filled += 2;
        rest = &rest[offset..];
        if rest.is_empty() {
            break;
        }
        if !rest.starts_with(':') {
            return Err(error_at("unexpected character, want colon", rest));
        }
        if rest.len() == 1 {
            return Err(error_at("colon must be followed by more characters", rest));
        }
        rest = &rest[1..];
        if let Some(after) = rest.strip_prefix(':') {
            if ellipsis.is_some() {
                return Err(error_at("multiple :: in address", rest));
            }
            ellipsis = Some(filled);
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
    }
    if !rest.is_empty() {
        return Err(error_at("trailing garbage after address", rest));
    }
    if filled < 16 {
        let Some(ellipsis) = ellipsis else {
            return Err(error("address string too short"));
        };
        let gap = 16 - filled;
        ip.copy_within(ellipsis..filled, ellipsis + gap);
        ip[ellipsis..ellipsis + gap].fill(0);
    } else if ellipsis.is_some() {
        return Err(error("the :: must expand to at least one field of zeros"));
    }
    Ok(ip)
}

/// Go's `netip.ParseAddr`: the address and whether it has a zone.
fn parse_addr(raw: &str) -> ::std::result::Result<(IpAddr, bool), ParseError> {
    match raw.bytes().find(|b| matches!(b, b'.' | b':' | b'%')) {
        Some(b'.') => {
            let mut fields = [0u8; 4];
            parse_v4_fields(raw, &mut fields)?;
            Ok((IpAddr::from(fields), false))
        }
        Some(b':') => {
            let (address, zone) = match raw.split_once('%') {
                Some((_, "")) => return Err(error("zone must be a non-empty string")),
                Some((address, _)) => (address, true),
                None => (raw, false),
            };
            let ip = parse_v6(address)?;
            Ok((IpAddr::from(ip), zone))
        }
        Some(_) => Err(error("missing IPv6 address")),
        None => Err(error("unable to parse IP")),
    }
}

/// The message of Go's `netip.ParseAddr` for an address it refuses.
pub(crate) fn parse_go(raw: &str) -> ::std::result::Result<(IpAddr, bool), String> {
    parse_addr(raw).map_err(|error| {
        let at = error
            .at
            .map_or_else(String::new, |at| format!(" (at {})", quote(&at)));
        format!("ParseAddr({}): {}{at}", quote(raw), error.message)
    })
}

/// Parses an address and refuses zones and IPv4-mapped IPv6, as upstream does.
pub(crate) fn parse(raw: &str) -> ::std::result::Result<IpAddr, String> {
    let (parsed, zone) = parse_go(raw).map_err(|error| {
        format!(
            "IP Address {} parse error during conversion from string: {error}",
            quote(raw)
        )
    })?;
    if zone {
        return Err(format!(
            "IP address {} with zone value is not allowed",
            quote(raw)
        ));
    }
    if matches!(parsed, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        return Err(format!(
            "IPv4-mapped IPv6 address {} is not allowed",
            quote(raw)
        ));
    }
    Ok(parsed)
}

fn address(value: &Value) -> Result<IpAddr> {
    match value {
        Value::Ip(address) => Ok(*address),
        _ => Err(EvalError::NoOverload),
    }
}

fn to_ip(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    parse(string(&args[0])?)
        .map(Value::Ip)
        .map_err(EvalError::new)
}

fn is_ip(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(parse(string(&args[0])?).is_ok()))
}

fn is_canonical(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let raw = string(&args[0])?;
    let parsed = parse(raw).map_err(EvalError::new)?;
    Ok(Value::Bool(parsed.to_string() == raw))
}

fn to_string(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, address(&args[0])?.to_string())
}

fn family(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(match address(&args[0])? {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }))
}

fn is_unspecified(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(address(&args[0])?.is_unspecified()))
}

fn is_loopback(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(address(&args[0])?.is_loopback()))
}

fn link_local_multicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.octets()[..3] == [224, 0, 0],
        IpAddr::V6(v6) => v6.octets()[0] == 0xff && v6.octets()[1] & 0x0f == 0x02,
    }
}

fn link_local_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

fn is_link_local_multicast(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(link_local_multicast(address(&args[0])?)))
}

fn is_link_local_unicast(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(link_local_unicast(address(&args[0])?)))
}

fn is_global_unicast(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let address = address(&args[0])?;
    let special = match address {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6 == Ipv6Addr::UNSPECIFIED,
    };
    Ok(Value::Bool(
        !special
            && !address.is_loopback()
            && !address.is_multicast()
            && !link_local_unicast(address),
    ))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("ip", 1..=1, to_ip),
    Function::global("isIP", 1..=1, is_ip),
    Function::global("ip.isCanonical", 1..=1, is_canonical),
    Function::global("string", 1..=1, to_string),
    Function::member("family", 1..=1, family),
    Function::member("isUnspecified", 1..=1, is_unspecified),
    Function::member("isLoopback", 1..=1, is_loopback),
    Function::member("isLinkLocalMulticast", 1..=1, is_link_local_multicast),
    Function::member("isLinkLocalUnicast", 1..=1, is_link_local_unicast),
    Function::member("isGlobalUnicast", 1..=1, is_global_unicast),
];
