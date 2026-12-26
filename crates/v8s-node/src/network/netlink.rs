//! Netlink messages, as far as the pod network needs them: links, addresses and routes
//! over rtnetlink, and the framing generic netlink families share.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;

use super::cidr::{Cidr, Family};
use crate::sys::netlink as socket;
pub(crate) use crate::sys::netlink::Protocol;

const HEADER_LEN: usize = 16;
/// Larger than any datagram the kernel sends: dumps are cut at 32 KiB.
const RECEIVE_BUFFER: usize = 64 * 1024;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_ACK: u16 = 0x4;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_GROUP: u16 = 27;
const IFLA_INFO_KIND: u16 = 1;
const IFF_UP: u32 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u32 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

pub(crate) const fn af(family: Family) -> u8 {
    match family {
        Family::V4 => AF_INET,
        Family::V6 => AF_INET6,
    }
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed netlink message")
}

const fn align(len: usize) -> usize {
    (len + 3) & !3
}

/// A request under construction: header, a fixed family header, then attributes.
pub(crate) struct Request {
    bytes: Vec<u8>,
}

impl Request {
    pub(crate) fn new(kind: u16, flags: u16, family_header: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(family_header);
        bytes.resize(align(bytes.len()), 0);
        Self { bytes }
    }

    pub(crate) fn attribute(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        let len = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
        self.bytes.extend_from_slice(&len.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes.resize(align(self.bytes.len()), 0);
        self
    }

    pub(crate) fn string(&mut self, kind: u16, value: &str) -> &mut Self {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.attribute(kind, &bytes)
    }

    /// Writes an attribute whose value is the attributes `fill` writes.
    pub(crate) fn nested(&mut self, kind: u16, fill: impl FnOnce(&mut Self)) -> &mut Self {
        let start = self.bytes.len();
        self.attribute(kind | NLA_F_NESTED, &[]);
        fill(self);
        let len = u16::try_from(self.bytes.len() - start).unwrap_or(u16::MAX);
        self.bytes[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Everything after the netlink header.
    #[cfg(test)]
    pub(crate) fn body(&self) -> &[u8] {
        &self.bytes[HEADER_LEN..]
    }

    fn finish(mut self, sequence: u32) -> Vec<u8> {
        let len = u32::try_from(self.bytes.len()).unwrap_or(u32::MAX);
        self.bytes[0..4].copy_from_slice(&len.to_ne_bytes());
        self.bytes[8..12].copy_from_slice(&sequence.to_ne_bytes());
        self.bytes
    }
}

/// The attributes in `bytes`, as (type without flags, value).
pub(crate) fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes(bytes.get(0..2)?.try_into().ok()?));
        let kind = u16::from_ne_bytes(bytes.get(2..4)?.try_into().ok()?) & NLA_TYPE_MASK;
        let value = bytes.get(4..len)?;
        bytes = bytes.get(align(len)..).unwrap_or(&[]);
        Some((kind, value))
    })
}

pub(crate) fn u16_of(value: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(value.get(0..2)?.try_into().ok()?))
}

pub(crate) fn u32_of(value: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(value.get(0..4)?.try_into().ok()?))
}

pub(crate) fn u64_of(value: &[u8]) -> Option<u64> {
    Some(u64::from_ne_bytes(value.get(0..8)?.try_into().ok()?))
}

pub(crate) fn string_of(value: &[u8]) -> Option<&str> {
    let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
    std::str::from_utf8(&value[..end]).ok()
}

pub(crate) fn address_of(value: &[u8]) -> Option<IpAddr> {
    match value.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(value).ok()?,
        ))),
        _ => None,
    }
}

pub(crate) fn address_bytes(address: &IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// One answer of the kernel: what follows its netlink header.
pub(crate) type Answer = Vec<u8>;

/// Splits a datagram into its messages. `Err` carries the kernel's verdict when a message
/// ends the exchange: `Ok(())` for an acknowledgement or the end of a dump.
fn parse_datagram(
    mut datagram: &[u8],
    sequence: u32,
    answers: &mut Vec<Answer>,
) -> io::Result<Option<io::Result<()>>> {
    while !datagram.is_empty() {
        let header = datagram.get(..HEADER_LEN).ok_or_else(malformed)?;
        let len = u32_of(header).ok_or_else(malformed)? as usize;
        let kind = u16_of(&header[4..]).ok_or_else(malformed)?;
        let message_sequence = u32_of(&header[8..]).ok_or_else(malformed)?;
        let payload = datagram.get(HEADER_LEN..len).ok_or_else(malformed)?;
        datagram = datagram.get(align(len)..).unwrap_or(&[]);
        if message_sequence != sequence {
            continue;
        }
        match kind {
            NLMSG_DONE => return Ok(Some(Ok(()))),
            NLMSG_ERROR => {
                let code = i32::from_ne_bytes(
                    payload
                        .get(0..4)
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(malformed)?,
                );
                return Ok(Some(if code == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(code.saturating_neg()))
                }));
            }
            _ => answers.push(payload.to_vec()),
        }
    }
    Ok(None)
}

/// A connection to one netlink protocol of the kernel.
pub(crate) struct Socket {
    socket: OwnedFd,
    sequence: u32,
}

impl Socket {
    pub(crate) fn open(protocol: Protocol) -> io::Result<Self> {
        Ok(Self {
            socket: socket::open(protocol)?,
            sequence: 0,
        })
    }

    /// Sends a request that asks for an acknowledgement or a dump, and collects what the
    /// kernel answers until it ends the exchange.
    pub(crate) fn request(&mut self, request: Request) -> io::Result<Vec<Answer>> {
        self.sequence = self.sequence.wrapping_add(1);
        socket::send(&self.socket, &request.finish(self.sequence))?;
        let mut buffer = vec![0u8; RECEIVE_BUFFER];
        let mut answers = Vec::new();
        loop {
            let received = socket::receive(&self.socket, &mut buffer)?;
            if let Some(verdict) = parse_datagram(&buffer[..received], self.sequence, &mut answers)?
            {
                return verdict.map(|()| answers);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Link {
    pub index: u32,
    pub name: String,
    pub mtu: u32,
    pub up: bool,
    pub group: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Address {
    pub link: u32,
    pub address: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    pub destination: Cidr,
    pub link: Option<u32>,
    pub priority: u32,
    pub source: Option<IpAddr>,
    /// Whether an administrator or the agent added it, not the kernel on its own.
    pub is_static: bool,
}

fn link_header(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[4..8].copy_from_slice(&index.to_ne_bytes());
    header[8..12].copy_from_slice(&flags.to_ne_bytes());
    header[12..16].copy_from_slice(&change.to_ne_bytes());
    header
}

fn parse_link(payload: &[u8]) -> Option<Link> {
    let header = payload.get(..16)?;
    let mut link = Link {
        index: u32_of(&header[4..])?,
        name: String::new(),
        mtu: 0,
        up: u32_of(&header[8..])? & IFF_UP != 0,
        group: 0,
    };
    for (kind, value) in attributes(&payload[16..]) {
        match kind {
            IFLA_IFNAME => link.name = string_of(value)?.to_owned(),
            IFLA_MTU => link.mtu = u32_of(value)?,
            IFLA_GROUP => link.group = u32_of(value)?,
            _ => {}
        }
    }
    Some(link)
}

fn parse_address(payload: &[u8]) -> Option<Address> {
    let header = payload.get(..8)?;
    let mut found = None;
    for (kind, value) in attributes(&payload[8..]) {
        match kind {
            // The interface's own address; IFA_ADDRESS is the peer on point-to-point links.
            IFA_LOCAL => found = address_of(value),
            IFA_ADDRESS if found.is_none() => found = address_of(value),
            _ => {}
        }
    }
    Some(Address {
        link: u32_of(&header[4..])?,
        address: found?,
        prefix: header[1],
    })
}

fn parse_route(payload: &[u8]) -> Option<Route> {
    let header = payload.get(..12)?;
    let family = match header[0] {
        AF_INET => Family::V4,
        AF_INET6 => Family::V6,
        _ => return None,
    };
    if header[7] != RTN_UNICAST {
        return None;
    }
    let mut table = u32::from(header[4]);
    let unspecified = match family {
        Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut route = Route {
        destination: Cidr::containing(unspecified, header[1]),
        link: None,
        priority: 0,
        source: None,
        is_static: header[5] == RTPROT_STATIC,
    };
    for (kind, value) in attributes(&payload[12..]) {
        match kind {
            RTA_DST => route.destination = Cidr::containing(address_of(value)?, header[1]),
            RTA_OIF => route.link = u32_of(value),
            RTA_PRIORITY => route.priority = u32_of(value)?,
            RTA_PREFSRC => route.source = address_of(value),
            RTA_TABLE => table = u32_of(value)?,
            _ => {}
        }
    }
    (table == RT_TABLE_MAIN).then_some(route)
}

fn route_request(kind: u16, flags: u16, destination: &Cidr, link: u32, scope: u8) -> Request {
    let header = [
        af(destination.family()),
        destination.prefix(),
        0,
        0,
        #[expect(clippy::cast_possible_truncation, reason = "the main table is 254")]
        {
            RT_TABLE_MAIN as u8
        },
        RTPROT_STATIC,
        scope,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    let mut request = Request::new(kind, flags | NLM_F_ACK, &header);
    request
        .attribute(RTA_DST, &address_bytes(&destination.address()))
        .attribute(RTA_OIF, &link.to_ne_bytes());
    request
}

/// Links, addresses and routes of this network namespace.
pub(crate) struct RouteSocket(Socket);

impl RouteSocket {
    pub(crate) fn open() -> io::Result<Self> {
        Socket::open(Protocol::Route).map(Self)
    }

    fn dump<T>(
        &mut self,
        kind: u16,
        header: &[u8],
        parse: impl Fn(&[u8]) -> Option<T>,
    ) -> io::Result<Vec<T>> {
        let answers = self.0.request(Request::new(kind, NLM_F_DUMP, header))?;
        Ok(answers.iter().filter_map(|answer| parse(answer)).collect())
    }

    pub(crate) fn links(&mut self) -> io::Result<Vec<Link>> {
        self.dump(RTM_GETLINK, &link_header(0, 0, 0), parse_link)
    }

    /// The link of that index; the kernel answers `ENODEV` when there is none.
    pub(crate) fn link_at(&mut self, index: u32) -> io::Result<Option<Link>> {
        let request = Request::new(RTM_GETLINK, NLM_F_ACK, &link_header(index, 0, 0));
        let answers = self.0.request(request)?;
        Ok(answers.iter().find_map(|answer| parse_link(answer)))
    }

    pub(crate) fn addresses(&mut self) -> io::Result<Vec<Address>> {
        self.dump(RTM_GETADDR, &[0; 8], parse_address)
    }

    /// Unicast routes of the main table.
    pub(crate) fn routes(&mut self, family: Family) -> io::Result<Vec<Route>> {
        let mut header = [0u8; 12];
        header[0] = af(family);
        self.dump(RTM_GETROUTE, &header, parse_route)
    }

    /// Fails with `AlreadyExists` when a link of that name exists, and with `Unsupported`
    /// when the kernel has no WireGuard.
    pub(crate) fn add_wireguard_link(&mut self, name: &str) -> io::Result<()> {
        let mut request = Request::new(
            RTM_NEWLINK,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            &link_header(0, 0, 0),
        );
        request.string(IFLA_IFNAME, name);
        request.nested(IFLA_LINKINFO, |info| {
            info.string(IFLA_INFO_KIND, "wireguard");
        });
        self.0.request(request).map(drop)
    }

    pub(crate) fn delete_link(&mut self, index: u32) -> io::Result<()> {
        let request = Request::new(RTM_DELLINK, NLM_F_ACK, &link_header(index, 0, 0));
        self.0.request(request).map(drop)
    }

    pub(crate) fn delete_links_named(&mut self, name: &str) -> io::Result<()> {
        for link in self.links()? {
            if link.name == name {
                self.delete_link(link.index)?;
            }
        }
        Ok(())
    }

    pub(crate) fn set_link_up(&mut self, index: u32, mtu: u32) -> io::Result<()> {
        let mut request = Request::new(RTM_NEWLINK, NLM_F_ACK, &link_header(index, IFF_UP, IFF_UP));
        request.attribute(IFLA_MTU, &mtu.to_ne_bytes());
        self.0.request(request).map(drop)
    }

    pub(crate) fn set_link_group(&mut self, index: u32, group: u32) -> io::Result<()> {
        let mut request = Request::new(RTM_SETLINK, NLM_F_ACK, &link_header(index, 0, 0));
        request.attribute(IFLA_GROUP, &group.to_ne_bytes());
        self.0.request(request).map(drop)
    }

    /// Gives the link `address` as a host address, without a route to a subnet.
    pub(crate) fn add_address(&mut self, link: u32, address: &IpAddr) -> io::Result<()> {
        let family = Family::of(address);
        let mut header = [af(family), family.bits(), 0, RT_SCOPE_UNIVERSE, 0, 0, 0, 0];
        header[4..8].copy_from_slice(&link.to_ne_bytes());
        let mut request = Request::new(
            RTM_NEWADDR,
            NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            &header,
        );
        let bytes = address_bytes(address);
        request
            .attribute(IFA_LOCAL, &bytes)
            .attribute(IFA_ADDRESS, &bytes);
        self.0.request(request).map(drop)
    }

    /// Routes `destination` out of `link`; packets the node itself sends there carry
    /// `source`.
    pub(crate) fn replace_route(
        &mut self,
        destination: &Cidr,
        link: u32,
        source: Option<&IpAddr>,
    ) -> io::Result<()> {
        let mut request = route_request(
            RTM_NEWROUTE,
            NLM_F_CREATE | NLM_F_REPLACE,
            destination,
            link,
            RT_SCOPE_LINK,
        );
        if let Some(source) = source {
            request.attribute(RTA_PREFSRC, &address_bytes(source));
        }
        self.0.request(request).map(drop)
    }

    pub(crate) fn delete_route(&mut self, destination: &Cidr, link: u32) -> io::Result<()> {
        let request = route_request(RTM_DELROUTE, 0, destination, link, RT_SCOPE_LINK);
        self.0.request(request).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u32::try_from(16 + payload.len()).unwrap().to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&0u16.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(align(bytes.len()), 0);
        bytes
    }

    #[test]
    fn request_layout_is_what_the_kernel_reads() {
        let mut request = Request::new(RTM_NEWLINK, NLM_F_ACK, &link_header(7, 1, 1));
        request.string(IFLA_IFNAME, "v8s-wg");
        request.nested(IFLA_LINKINFO, |info| {
            info.string(IFLA_INFO_KIND, "wireguard");
        });
        let bytes = request.finish(9);
        let mut expected = Vec::new();
        expected.extend_from_slice(&64u32.to_ne_bytes());
        expected.extend_from_slice(&16u16.to_ne_bytes());
        expected.extend_from_slice(&5u16.to_ne_bytes());
        expected.extend_from_slice(&9u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[0, 0, 0, 0]);
        expected.extend_from_slice(&7u32.to_ne_bytes());
        expected.extend_from_slice(&1u32.to_ne_bytes());
        expected.extend_from_slice(&1u32.to_ne_bytes());
        expected.extend_from_slice(&11u16.to_ne_bytes());
        expected.extend_from_slice(&3u16.to_ne_bytes());
        expected.extend_from_slice(b"v8s-wg\0\0");
        expected.extend_from_slice(&20u16.to_ne_bytes());
        expected.extend_from_slice(&(18u16 | 0x8000).to_ne_bytes());
        expected.extend_from_slice(&14u16.to_ne_bytes());
        expected.extend_from_slice(&1u16.to_ne_bytes());
        expected.extend_from_slice(b"wireguard\0\0\0");
        assert_eq!(bytes, expected);
    }

    #[test]
    fn attributes_survive_padding_and_truncation() {
        let mut request = Request::new(0, 0, &[]);
        request.attribute(1, &[1]).attribute(2, &[1, 2, 3, 4, 5]);
        let bytes = request.finish(0);
        let parsed: Vec<_> = attributes(&bytes[16..]).collect();
        assert_eq!(parsed, [(1, &[1][..]), (2, &[1, 2, 3, 4, 5][..])]);
        // An attribute that claims more than is there ends the walk.
        assert_eq!(attributes(&[12, 0, 1, 0, 1, 2]).count(), 0);
        assert_eq!(attributes(&[2, 0, 1, 0]).count(), 0);
    }

    #[test]
    fn exchange_ends_with_acknowledgement_error_or_done() {
        let mut answers = Vec::new();
        let mut datagram = message(16, 5, &[1, 2, 3, 4]);
        datagram.extend(message(16, 4, &[9]));
        assert!(
            parse_datagram(&datagram, 5, &mut answers)
                .unwrap()
                .is_none()
        );
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0], [1, 2, 3, 4]);

        let done = message(NLMSG_DONE, 5, &[0; 4]);
        assert!(matches!(
            parse_datagram(&done, 5, &mut answers),
            Ok(Some(Ok(())))
        ));
        let ack = message(NLMSG_ERROR, 5, &0i32.to_ne_bytes());
        assert!(matches!(
            parse_datagram(&ack, 5, &mut answers),
            Ok(Some(Ok(())))
        ));
        let refused = message(NLMSG_ERROR, 5, &(-95i32).to_ne_bytes());
        let Ok(Some(Err(error))) = parse_datagram(&refused, 5, &mut answers) else {
            panic!("no error");
        };
        assert_eq!(error.raw_os_error(), Some(95));
        assert!(parse_datagram(&[1, 2, 3], 5, &mut answers).is_err());
        let mut cut = message(16, 5, &[0; 8]);
        cut.truncate(20);
        assert!(parse_datagram(&cut, 5, &mut answers).is_err());
    }

    #[test]
    fn parses_routes_of_the_main_table_only() {
        let mut payload = vec![AF_INET, 24, 0, 0, 254, 4, 253, RTN_UNICAST, 0, 0, 0, 0];
        let mut attrs = Request::new(0, 0, &[]);
        attrs
            .attribute(RTA_DST, &[10, 42, 3, 0])
            .attribute(RTA_OIF, &5u32.to_ne_bytes())
            .attribute(RTA_PREFSRC, &[10, 42, 1, 1])
            .attribute(RTA_PRIORITY, &100u32.to_ne_bytes());
        payload.extend_from_slice(&attrs.finish(0)[16..]);
        assert_eq!(
            parse_route(&payload),
            Some(Route {
                destination: "10.42.3.0/24".parse().unwrap(),
                link: Some(5),
                priority: 100,
                source: Some("10.42.1.1".parse().unwrap()),
                is_static: true,
            })
        );
        let default = [AF_INET, 0, 0, 0, 254, 4, 0, RTN_UNICAST, 0, 0, 0, 0];
        assert_eq!(
            parse_route(&default).unwrap().destination.to_string(),
            "0.0.0.0/0"
        );
        let mut local_table = payload.clone();
        local_table[4] = 255;
        assert_eq!(parse_route(&local_table), None);
    }

    // Reading needs no privilege, so this talks to the real kernel.
    #[test]
    fn the_kernel_lists_the_loopback_link_and_its_address() {
        let mut socket = RouteSocket::open().unwrap();
        let links = socket.links().unwrap();
        let loopback = links.iter().find(|link| link.name == "lo").unwrap();
        assert!(loopback.mtu > 0);
        let addresses = socket.addresses().unwrap();
        if loopback.up {
            assert!(addresses.iter().any(|a| a.link == loopback.index
                && a.address == IpAddr::V4(Ipv4Addr::LOCALHOST)
                && a.prefix == 8));
        }
        socket.routes(Family::V4).unwrap();
        socket.routes(Family::V6).unwrap();
    }
}
