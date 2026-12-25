//! IP networks in CIDR notation, as far as carving node subnets out of a cluster range and
//! naming addresses within a range need them.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid CIDR address: {0}")]
pub struct CidrError(String);

/// A network: its first address and prefix length. Host bits are always zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    ipv6: bool,
    network: u128,
    prefix: u8,
}

fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

impl Cidr {
    const fn bits(&self) -> u8 {
        if self.ipv6 { 128 } else { 32 }
    }

    fn host_mask(&self) -> u128 {
        match u32::from(self.bits() - self.prefix) {
            128 => u128::MAX,
            host_bits => (1u128 << host_bits) - 1,
        }
    }

    #[must_use]
    pub const fn is_ipv6(&self) -> bool {
        self.ipv6
    }

    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    fn address(&self, bits: u128) -> IpAddr {
        if self.ipv6 {
            IpAddr::V6(Ipv6Addr::from(bits))
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "IPv4 networks hold 32-bit values"
            )]
            IpAddr::V4(Ipv4Addr::from(bits as u32))
        }
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv6() == self.ipv6 && to_bits(ip) & !self.host_mask() == self.network
    }

    /// The highest address of the network.
    #[must_use]
    pub fn last(&self) -> IpAddr {
        self.address(self.network | self.host_mask())
    }

    /// Whether the two networks share an address.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.ipv6 == other.ipv6
            && self.network <= (other.network | other.host_mask())
            && other.network <= (self.network | self.host_mask())
    }

    /// The address `offset` places after the network address, if the network is that large.
    #[must_use]
    pub fn nth(&self, offset: u128) -> Option<IpAddr> {
        (offset <= self.host_mask()).then(|| self.address(self.network | offset))
    }

    /// How many subnets of `prefix` bits fit, saturating at `u32::MAX`.
    #[must_use]
    pub fn subnet_count(&self, prefix: u8) -> u32 {
        if prefix < self.prefix || prefix > self.bits() {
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
        let shift = u32::from(self.bits() - prefix);
        let offset = u128::from(index).checked_shl(shift).unwrap_or(0);
        Some(Self {
            ipv6: self.ipv6,
            network: self.network | offset,
            prefix,
        })
    }

    /// The indexes of the subnets of `prefix` bits that `other` overlaps: none when it lies
    /// outside this network.
    #[must_use]
    pub fn overlapping_subnets(&self, other: &Self, prefix: u8) -> std::ops::Range<u32> {
        let count = self.subnet_count(prefix);
        if other.ipv6 != self.ipv6 || count == 0 {
            return 0..0;
        }
        let (first, last) = (other.network, other.network | other.host_mask());
        let (start, end) = (self.network, self.network | self.host_mask());
        if last < start || first > end {
            return 0..0;
        }
        let shift = u32::from(self.bits() - prefix);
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
        write!(f, "{}/{}", self.address(self.network), self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, CidrError> {
        let invalid = || CidrError(s.to_owned());
        let (address, prefix) = s.split_once('/').ok_or_else(invalid)?;
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let mut cidr = Self {
            ipv6: address.is_ipv6(),
            network: 0,
            prefix,
        };
        if prefix > cidr.bits() {
            return Err(invalid());
        }
        cidr.network = to_bits(address) & !cidr.host_mask();
        Ok(cidr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_masks_host_bits() {
        assert_eq!(cidr("10.244.3.7/16").to_string(), "10.244.0.0/16");
        assert_eq!(cidr("fd00:10:244::5/48").to_string(), "fd00:10:244::/48");
        assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "x/8",
            "::/129",
            "10.0.0.0/-1",
            "",
        ] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn contains_only_its_own_family_and_range() {
        let net = cidr("10.96.0.0/12");
        assert!(net.contains("10.96.0.1".parse().unwrap()));
        assert!(net.contains("10.111.255.255".parse().unwrap()));
        assert!(!net.contains("10.112.0.0".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
    }

    #[test]
    fn nth_address_stays_inside() {
        let net = cidr("10.96.0.0/30");
        assert_eq!(net.nth(1), Some("10.96.0.1".parse().unwrap()));
        assert_eq!(net.nth(3), Some("10.96.0.3".parse().unwrap()));
        assert_eq!(net.nth(4), None);
        assert_eq!(cidr("fd00::/112").nth(1), Some("fd00::1".parse().unwrap()));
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
