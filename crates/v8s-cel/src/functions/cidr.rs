//! The Kubernetes CIDR library.

use ::std::fmt;
use ::std::net::IpAddr;

use super::{Cx, Function, new_string, quote, string};
use crate::error::{EvalError, Result};
use crate::value::Value;

/// An address with a prefix length. The address keeps the bits beyond the prefix, as
/// Go's `netip.Prefix` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    address: IpAddr,
    bits: u8,
}

fn to_bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

fn mask(address: IpAddr, bits: u8) -> IpAddr {
    let (value, width) = to_bits(address);
    let keep = u32::from(bits);
    let masked = if keep == 0 {
        0
    } else {
        value >> (u32::from(width) - keep) << (u32::from(width) - keep)
    };
    match address {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an IPv4 address is 32 bits"
        )]
        IpAddr::V4(_) => IpAddr::V4((masked as u32).into()),
        IpAddr::V6(_) => IpAddr::V6(masked.into()),
    }
}

impl Cidr {
    /// Go's `netip.ParsePrefix`, then upstream's refusal of IPv4-mapped IPv6.
    fn parse(raw: &str) -> ::std::result::Result<Self, String> {
        let failed = |why: &str| {
            format!(
                "network address parse error during conversion from string: netip.ParsePrefix({}): {why}",
                quote(raw)
            )
        };
        let Some((address, bits)) = raw.rsplit_once('/') else {
            return Err(failed("no '/'"));
        };
        let (address, zone) = super::ip::parse_go(address).map_err(|error| failed(&error))?;
        if zone {
            return Err(failed("IPv6 zones cannot be present in a prefix"));
        }
        let bad_bits = || failed(&format!("bad bits after slash: {}", quote(bits)));
        if bits.len() > 1 && !matches!(bits.as_bytes()[0], b'1'..=b'9') {
            return Err(bad_bits());
        }
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad_bits());
        }
        let width = to_bits(address).1;
        let bits = bits
            .parse::<u8>()
            .ok()
            .filter(|bits| *bits <= width)
            .ok_or_else(|| failed("prefix length out of range"))?;
        if matches!(address, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(format!(
                "IPv4-mapped IPv6 address {} is not allowed",
                quote(raw)
            ));
        }
        Ok(Self { address, bits })
    }

    fn masked(self) -> Self {
        Self {
            address: mask(self.address, self.bits),
            bits: self.bits,
        }
    }

    fn contains(self, address: IpAddr) -> bool {
        address.is_ipv4() == self.address.is_ipv4()
            && mask(address, self.bits) == mask(self.address, self.bits)
    }

    fn contains_cidr(self, other: Self) -> bool {
        self.bits <= other.bits && self.contains(other.address)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

fn cidr(value: &Value) -> Result<Cidr> {
    match value {
        Value::Cidr(cidr) => Ok(*cidr),
        _ => Err(EvalError::NoOverload),
    }
}

fn parse(raw: &str) -> Result<Cidr> {
    Cidr::parse(raw).map_err(|error| {
        EvalError::new(format!(
            "network address parse error during conversion from string: {error}"
        ))
    })
}

fn to_cidr(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    parse(string(&args[0])?).map(Value::Cidr)
}

fn is_cidr(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Bool(Cidr::parse(string(&args[0])?).is_ok()))
}

fn to_string(cx: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    new_string(cx, cidr(&args[0])?.to_string())
}

fn contains_ip(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let cidr = cidr(&args[0])?;
    let address = match &args[1] {
        Value::Ip(address) => *address,
        Value::String(raw) => super::ip::parse(raw).map_err(EvalError::new)?,
        _ => return Err(EvalError::NoOverload),
    };
    Ok(Value::Bool(cidr.contains(address)))
}

fn contains_cidr(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let cidr = cidr(&args[0])?;
    let other = match &args[1] {
        Value::Cidr(other) => *other,
        Value::String(raw) => parse(raw)?,
        _ => return Err(EvalError::NoOverload),
    };
    Ok(Value::Bool(cidr.contains_cidr(other)))
}

fn ip(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Ip(cidr(&args[0])?.address))
}

fn prefix_length(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Int(i64::from(cidr(&args[0])?.bits)))
}

fn masked(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    Ok(Value::Cidr(cidr(&args[0])?.masked()))
}

fn is_mask(_: &mut Cx<'_, '_>, args: &[Value]) -> Result {
    let cidr = cidr(&args[0])?;
    Ok(Value::Bool(cidr == cidr.masked()))
}

pub(crate) const FUNCTIONS: &[Function] = &[
    Function::global("cidr", 1..=1, to_cidr),
    Function::global("isCIDR", 1..=1, is_cidr),
    Function::global("string", 1..=1, to_string),
    Function::member("containsIP", 2..=2, contains_ip),
    Function::member("containsCIDR", 2..=2, contains_cidr),
    Function::member("ip", 1..=1, ip),
    Function::member("prefixLength", 1..=1, prefix_length),
    Function::member("masked", 1..=1, masked),
    Function::member("isMask", 1..=1, is_mask),
];
