use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// The address family a piece of the pod network is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    #[must_use]
    pub const fn of(address: &IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub(crate) const fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not an address range in CIDR notation")]
pub struct ParseCidrError(String);

/// An address range in CIDR notation. The host bits of the address are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

pub(crate) fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

pub(crate) fn address(family: Family, bits: u128) -> IpAddr {
    match family {
        #[expect(clippy::cast_possible_truncation, reason = "IPv4 values fit 32 bits")]
        Family::V4 => IpAddr::V4(Ipv4Addr::from(bits as u32)),
        Family::V6 => IpAddr::V6(Ipv6Addr::from(bits)),
    }
}

impl Cidr {
    /// The range of `prefix` bits that holds `address`.
    ///
    /// # Panics
    /// Never: a prefix longer than the address is cut to its length.
    #[must_use]
    pub fn new(address: IpAddr, prefix: u8) -> Self {
        let family = Family::of(&address);
        let prefix = prefix.min(family.bits());
        let mask = Self::mask(family, prefix);
        Self {
            address: self::address(family, bits(address) & mask),
            prefix,
        }
    }

    fn mask(family: Family, prefix: u8) -> u128 {
        let width = u32::from(family.bits());
        let host = width - u32::from(prefix);
        let all = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        if host >= 128 {
            0
        } else {
            all & !((1u128 << host) - 1)
        }
    }

    #[must_use]
    pub const fn family(&self) -> Family {
        Family::of(&self.address)
    }

    #[must_use]
    pub const fn address(&self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        Family::of(&address) == self.family()
            && bits(address) & Self::mask(self.family(), self.prefix) == bits(self.address)
    }

    #[must_use]
    pub fn contains_range(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains(other.address)
    }

    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains_range(other) || other.contains_range(self)
    }

    /// The first and the last address of the range, as numbers.
    pub(crate) fn bounds(&self) -> (u128, u128) {
        let first = bits(self.address);
        let host = u32::from(self.family().bits() - self.prefix);
        let span = if host >= 128 {
            u128::MAX
        } else {
            (1u128 << host) - 1
        };
        (first, first | span)
    }

    /// The first address after the network address: the gateway `host-local` hands to pods
    /// and never to a pod.
    pub(crate) fn gateway(&self) -> IpAddr {
        address(self.family(), bits(self.address).saturating_add(1))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = ParseCidrError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let error = || ParseCidrError(text.to_owned());
        let (address, prefix) = text.split_once('/').ok_or_else(error)?;
        let address: IpAddr = address.parse().map_err(|_| error())?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(error());
        }
        let prefix: u8 = prefix.parse().map_err(|_| error())?;
        if prefix > Family::of(&address).bits() {
            return Err(error());
        }
        Ok(Self::new(address, prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn parses_and_normalises() {
        assert_eq!(cidr("10.42.1.7/24").to_string(), "10.42.1.0/24");
        assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(cidr("fd00:42::1:5/112").to_string(), "fd00:42::1:0/112");
        assert_eq!(cidr("::/0").to_string(), "::/0");
        assert_eq!(cidr("10.0.0.1/32").to_string(), "10.0.0.1/32");
        for bad in [
            "",
            "10.0.0.0",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0/8",
            "::/129",
            "10.0.0.0/8; drop",
            "10.0.0.0/ 8",
            "a/8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn containment_and_overlap() {
        let cluster = cidr("10.42.0.0/16");
        let node = cidr("10.42.3.0/24");
        assert!(cluster.contains_range(&node));
        assert!(!node.contains_range(&cluster));
        assert!(cluster.overlaps(&node) && node.overlaps(&cluster));
        assert!(!node.overlaps(&cidr("10.42.4.0/24")));
        assert!(node.overlaps(&cidr("10.42.3.128/25")));
        assert!(node.contains("10.42.3.255".parse().unwrap()));
        assert!(!node.contains("10.42.4.0".parse().unwrap()));
        assert!(!cidr("::/0").contains("10.0.0.1".parse().unwrap()));
        assert!(!cidr("0.0.0.0/0").overlaps(&cidr("::/0")));
        assert!(cidr("0.0.0.0/0").contains("255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn gateway_is_the_first_host() {
        assert_eq!(cidr("10.42.3.0/24").gateway().to_string(), "10.42.3.1");
        assert_eq!(cidr("fd00::/64").gateway().to_string(), "fd00::1");
    }
}
