//! The address a machine has in the cluster when none is given: that of the interface
//! carrying the default route, IPv4 before IPv6.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::str::FromStr;

use crate::Error;

/// The values of a flag that takes one per IP family, separated by commas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerFamily<T>(pub Vec<T>);

impl<T: FromStr<Err: fmt::Display>> FromStr for PerFamily<T> {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        text.split(',')
            .map(|part| part.trim().parse::<T>().map_err(|error| error.to_string()))
            .collect::<Result<Vec<T>, String>>()
            .map(Self)
    }
}

/// Checks what `flag` was given, each value told by whether it is IPv6.
///
/// # Errors
/// Unless there is one value, or two of different IP families.
pub fn one_per_family(is_ipv6: &[bool], flag: &str) -> Result<(), Error> {
    match is_ipv6 {
        [_] => Ok(()),
        [first, second] if first != second => Ok(()),
        _ => Err(format!("{flag} takes one value, or two of different IP families").into()),
    }
}

/// Why other machines cannot reach `ip`, if they cannot.
pub fn unreachable(ip: IpAddr) -> Option<&'static str> {
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    };
    if ip.is_loopback() {
        Some("a loopback address")
    } else if ip.is_unspecified() {
        Some("the unspecified address")
    } else if link_local {
        Some("a link-local address")
    } else if ip.is_multicast() {
        Some("a multicast address")
    } else {
        None
    }
}

/// The source address the kernel routes towards `destination` from. Connecting a
/// datagram socket sends nothing; it only asks the routing table.
fn source_towards(destination: SocketAddr) -> Option<IpAddr> {
    let any: SocketAddr = match destination {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(any).ok()?;
    socket.connect(destination).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The address of the interface carrying the default route. The destinations are the
/// documentation ranges: nothing is sent, and only a default route leads there.
pub fn of_default_route() -> Option<IpAddr> {
    let v4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 9));
    let v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9));
    [v4, v6]
        .into_iter()
        .filter_map(source_towards)
        .find(|ip| unreachable(*ip).is_none())
}

/// The machine's address when no flag names one: what `detected` found, refused with the
/// name of the flag to give when there is nothing other machines can reach.
///
/// # Errors
/// When nothing usable was detected.
pub fn chosen(detected: Option<IpAddr>, flag: &str) -> Result<IpAddr, Error> {
    match detected {
        Some(ip) => match unreachable(ip) {
            None => Ok(ip),
            Some(why) => {
                Err(format!("the address of this machine would be {ip}, {why}; give {flag}").into())
            }
        },
        None => Err(format!(
            "this machine has no default route to take its address from; give {flag}"
        )
        .into()),
    }
}

/// Refuses an address other control-plane servers are told to reach this one at when they
/// cannot.
///
/// # Errors
/// When `ip` is a loopback or otherwise unreachable address.
pub fn peer(ip: IpAddr, flag: &str) -> Result<(), Error> {
    match unreachable(ip) {
        None => Ok(()),
        Some(why) => {
            Err(format!("other servers cannot reach this one at {ip}, {why}; give {flag}").into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn addresses_other_machines_cannot_reach_are_named() {
        for (address, why) in [
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("::", "unspecified"),
            ("169.254.7.7", "link-local"),
            ("fe80::1", "link-local"),
            ("224.0.0.1", "multicast"),
        ] {
            assert!(unreachable(ip(address)).unwrap().contains(why), "{address}");
        }
        for address in ["10.0.0.5", "192.168.1.9", "fd00::5", "2001:db8::1"] {
            assert_eq!(unreachable(ip(address)), None, "{address}");
        }
    }

    #[test]
    fn a_detected_address_is_taken_and_an_unusable_one_names_the_flag() {
        assert_eq!(
            chosen(Some(ip("10.0.0.5")), "--node-ip").unwrap(),
            ip("10.0.0.5")
        );
        let loopback = chosen(Some(ip("127.0.0.1")), "--node-ip")
            .unwrap_err()
            .to_string();
        assert!(
            loopback.contains("loopback") && loopback.contains("--node-ip"),
            "{loopback}"
        );
        let none = chosen(None, "--node-ip").unwrap_err().to_string();
        assert!(
            none.contains("no default route") && none.contains("--node-ip"),
            "{none}"
        );
    }

    #[test]
    fn a_loopback_peer_address_is_refused() {
        assert!(peer(ip("10.0.0.5"), "--advertise-address").is_ok());
        let refused = peer(ip("127.0.0.1"), "--advertise-address")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("--advertise-address"), "{refused}");
    }

    #[test]
    fn detection_never_yields_an_unusable_address() {
        if let Some(found) = of_default_route() {
            assert_eq!(unreachable(found), None);
        }
    }
}
