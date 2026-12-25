//! IP networks in CIDR notation: the one parser and the one arithmetic every component
//! uses for pod, Service and policy ranges.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::str::FromStr;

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

    /// The length of an address in bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}

/// An address as a number.
#[must_use]
pub fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// The address of `family` with that number; of an IPv4 number the low 32 bits count.
#[must_use]
pub fn address(family: Family, bits: u128) -> IpAddr {
    match family {
        #[expect(clippy::cast_possible_truncation, reason = "IPv4 values fit 32 bits")]
        Family::V4 => IpAddr::V4(Ipv4Addr::from(bits as u32)),
        Family::V6 => IpAddr::V6(Ipv6Addr::from(bits)),
    }
}

/// The bits of an address of `family` beyond a prefix of `prefix` bits, all set.
fn host_mask(family: Family, prefix: u8) -> u128 {
    match u32::from(family.bits().saturating_sub(prefix)) {
        128 => u128::MAX,
        host => (1u128 << host) - 1,
    }
}

/// `address/prefix` as written: the address in the canonical form of its family, the
/// prefix length in decimal digits and no longer than the address. The address keeps
/// the bits beyond the prefix.
#[must_use]
pub fn split(text: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = text.split_once('/')?;
    let address: IpAddr = address.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= Family::of(&address).bits()).then_some((address, prefix))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not an address range in CIDR notation")]
pub struct ParseError(String);

/// A network: its first address and prefix length. Host bits are always zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// The network of `prefix` bits that holds `address`; none when the prefix is longer
    /// than the address.
    #[must_use]
    pub fn new(address: IpAddr, prefix: u8) -> Option<Self> {
        (prefix <= Family::of(&address).bits()).then(|| Self::containing(address, prefix))
    }

    /// As [`Cidr::new`], with a prefix longer than the address cut to its length.
    #[must_use]
    pub fn containing(address: IpAddr, prefix: u8) -> Self {
        let family = Family::of(&address);
        let prefix = prefix.min(family.bits());
        Self {
            address: self::address(family, bits(address) & !host_mask(family, prefix)),
            prefix,
        }
    }

    /// The network that holds one address.
    #[must_use]
    pub const fn host(address: IpAddr) -> Self {
        Self {
            address,
            prefix: Family::of(&address).bits(),
        }
    }

    #[must_use]
    pub const fn family(&self) -> Family {
        Family::of(&self.address)
    }

    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        self.address.is_ipv6()
    }

    /// The first address of the network.
    #[must_use]
    pub const fn address(&self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether the network is all addresses of its family.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.prefix == 0
    }

    /// Whether the network holds one address only.
    #[must_use]
    pub const fn is_host(&self) -> bool {
        self.prefix == self.family().bits()
    }

    /// The first and the last address of the network, as numbers.
    #[must_use]
    pub fn bounds(&self) -> (u128, u128) {
        let first = bits(self.address);
        (first, first | host_mask(self.family(), self.prefix))
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let (first, last) = self.bounds();
        Family::of(&address) == self.family() && (first..=last).contains(&bits(address))
    }

    /// Whether every address of `other` is in this network.
    #[must_use]
    pub fn contains_range(&self, other: &Self) -> bool {
        other.prefix >= self.prefix && self.contains(other.address)
    }

    /// Whether the two networks share an address.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains_range(other) || other.contains_range(self)
    }

    /// The highest address of the network.
    #[must_use]
    pub fn last(&self) -> IpAddr {
        address(self.family(), self.bounds().1)
    }

    /// The first address after the network address, or the network address itself where
    /// there is no other.
    #[must_use]
    pub fn gateway(&self) -> IpAddr {
        self.nth(1).unwrap_or(self.address)
    }

    /// The address `offset` places after the network address, if the network is that large.
    #[must_use]
    pub fn nth(&self, offset: u128) -> Option<IpAddr> {
        let (first, last) = self.bounds();
        (offset <= last - first).then(|| address(self.family(), first | offset))
    }

    /// How many subnets of `prefix` bits fit, saturating at `u32::MAX`.
    #[must_use]
    pub fn subnet_count(&self, prefix: u8) -> u32 {
        if prefix < self.prefix || prefix > self.family().bits() {
            return 0;
        }
        1u32.checked_shl(u32::from(prefix - self.prefix))
            .unwrap_or(u32::MAX)
    }

    /// The `index`th subnet of `prefix` bits.
    #[must_use]
    pub fn subnet(&self, index: u32, prefix: u8) -> Option<Self> {
        if index >= self.subnet_count(prefix) {
            return None;
        }
        let shift = u32::from(self.family().bits() - prefix);
        let offset = u128::from(index).checked_shl(shift).unwrap_or(0);
        Some(Self {
            address: address(self.family(), bits(self.address) | offset),
            prefix,
        })
    }

    /// The indexes of the subnets of `prefix` bits that `other` overlaps: none when it lies
    /// outside this network.
    #[must_use]
    pub fn overlapping_subnets(&self, other: &Self, prefix: u8) -> Range<u32> {
        let count = self.subnet_count(prefix);
        if other.family() != self.family() || count == 0 {
            return 0..0;
        }
        let (first, last) = other.bounds();
        let (start, end) = self.bounds();
        if last < start || first > end {
            return 0..0;
        }
        let shift = u32::from(self.family().bits() - prefix);
        let index = |address: u128| {
            let offset = (address.clamp(start, end) - start)
                .checked_shr(shift)
                .unwrap_or(0);
            u32::try_from(offset).unwrap_or(u32::MAX).min(count - 1)
        };
        index(first)..index(last).saturating_add(1).min(count)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = ParseError;

    /// Host bits in the address are cleared.
    fn from_str(text: &str) -> Result<Self, ParseError> {
        split(text)
            .and_then(|(address, prefix)| Self::new(address, prefix))
            .ok_or_else(|| ParseError(text.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn parses_and_clears_host_bits() {
        assert_eq!(cidr("10.244.3.7/16").to_string(), "10.244.0.0/16");
        assert_eq!(cidr("fd00:10:244::5/48").to_string(), "fd00:10:244::/48");
        assert_eq!(cidr("fd00:42::1:5/112").to_string(), "fd00:42::1:0/112");
        assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(cidr("::/0").to_string(), "::/0");
        assert_eq!(cidr("10.0.0.1/32").to_string(), "10.0.0.1/32");
        assert_eq!(cidr("fd00::1/128").to_string(), "fd00::1/128");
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
            " 10.0.0.0/8",
            "10.0.0.0/256",
            "a/8",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
            assert_eq!(split(bad), None, "{bad}");
        }
        assert_eq!(
            split("10.244.3.7/16"),
            Some(("10.244.3.7".parse().unwrap(), 16))
        );
    }

    #[test]
    fn a_prefix_longer_than_the_address_is_refused_or_cut() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(Cidr::new(v4, 33), None);
        assert_eq!(Cidr::containing(v4, 33), Cidr::host(v4));
        assert_eq!(Cidr::new(v4, 32), Some(Cidr::host(v4)));
        assert!(Cidr::host(v4).is_host() && !Cidr::host(v4).is_zero());
        assert_eq!(Cidr::containing(v4, 8).to_string(), "10.0.0.0/8");
        assert!(Cidr::containing("fd00::1".parse().unwrap(), 0).is_zero());
    }

    #[test]
    fn contains_only_its_own_family_and_range() {
        let net = cidr("10.96.0.0/12");
        assert!(net.contains("10.96.0.1".parse().unwrap()));
        assert!(net.contains("10.111.255.255".parse().unwrap()));
        assert!(!net.contains("10.112.0.0".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
        assert!(!cidr("::/0").contains("10.0.0.1".parse().unwrap()));
        assert!(cidr("::/0").contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
        assert!(cidr("0.0.0.0/0").contains("255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn containment_and_overlap_of_networks() {
        let cluster = cidr("10.42.0.0/16");
        let node = cidr("10.42.3.0/24");
        assert!(cluster.contains_range(&node));
        assert!(!node.contains_range(&cluster));
        assert!(cluster.overlaps(&node) && node.overlaps(&cluster));
        assert!(!node.overlaps(&cidr("10.42.4.0/24")));
        assert!(node.overlaps(&cidr("10.42.3.128/25")));
        assert!(!cidr("0.0.0.0/0").overlaps(&cidr("::/0")));
        assert_eq!(node.bounds(), (0x0a2a_0300, 0x0a2a_03ff));
        assert_eq!(cidr("::/0").bounds(), (0, u128::MAX));
    }

    #[test]
    fn first_last_and_nth_address_stay_inside() {
        let net = cidr("10.96.0.0/30");
        assert_eq!(net.nth(1), Some("10.96.0.1".parse().unwrap()));
        assert_eq!(net.nth(3), Some("10.96.0.3".parse().unwrap()));
        assert_eq!(net.nth(4), None);
        assert_eq!(net.last().to_string(), "10.96.0.3");
        assert_eq!(cidr("fd00::/112").nth(1), Some("fd00::1".parse().unwrap()));
        assert_eq!(cidr("fd00::/112").last().to_string(), "fd00::ffff");
        assert_eq!(cidr("10.42.3.0/24").gateway().to_string(), "10.42.3.1");
        assert_eq!(cidr("fd00::/64").gateway().to_string(), "fd00::1");
        assert_eq!(cidr("10.0.0.1/32").gateway().to_string(), "10.0.0.1");
    }

    #[test]
    fn subnets_are_indexed_in_address_order() {
        let net = cidr("10.244.0.0/16");
        assert_eq!(net.subnet_count(24), 256);
        assert_eq!(net.subnet(0, 24).unwrap().to_string(), "10.244.0.0/24");
        assert_eq!(net.subnet(255, 24).unwrap().to_string(), "10.244.255.0/24");
        assert_eq!(net.subnet(256, 24), None);
        assert_eq!(net.subnet_count(8), 0);
        assert_eq!(net.subnet_count(33), 0);
        let v6 = cidr("fd00:10:244::/48");
        assert_eq!(v6.subnet_count(64), 65536);
        assert_eq!(v6.subnet(1, 64).unwrap().to_string(), "fd00:10:244:1::/64");
        assert_eq!(cidr("fd00::/8").subnet_count(64), u32::MAX);
    }

    #[test]
    fn overlapping_subnets_cover_what_another_network_touches() {
        let net = cidr("10.244.0.0/16");
        assert_eq!(net.overlapping_subnets(&cidr("10.244.5.0/24"), 24), 5..6);
        assert_eq!(net.overlapping_subnets(&cidr("10.244.4.0/22"), 24), 4..8);
        assert_eq!(net.overlapping_subnets(&cidr("10.244.5.128/25"), 24), 5..6);
        assert_eq!(net.overlapping_subnets(&cidr("10.0.0.0/8"), 24), 0..256);
        assert_eq!(net.overlapping_subnets(&cidr("10.245.0.0/24"), 24), 0..0);
        assert_eq!(net.overlapping_subnets(&cidr("fd00::/64"), 24), 0..0);
    }
}
