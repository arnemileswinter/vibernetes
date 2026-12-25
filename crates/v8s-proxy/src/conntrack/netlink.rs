//! The kernel's connection tracking table over ctnetlink.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;

use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink};

use super::{Conntrack, Flow, Tuple};
use crate::ruleset::{Family, Protocol};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const CTNETLINK: u16 = 1 << 8;
const CT_NEW: u16 = CTNETLINK;
const CT_GET: u16 = CTNETLINK | 1;
const CT_DELETE: u16 = CTNETLINK | 2;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

const IPPROTO_UDP: u8 = 17;
const IPPROTO_SCTP: u8 = 132;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const ENOENT: i32 = 2;

const HEADER: usize = 16;
/// Large enough for any single netlink message the kernel sends in a dump.
const RECEIVE_BUFFER: usize = 32 * 1024;

const fn align(n: usize) -> usize {
    (n + 3) & !3
}

fn attribute(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let length = u16::try_from(4 + payload.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(out.len()), 0);
}

fn tuple_attribute(out: &mut Vec<u8>, kind: u16, tuple: &Tuple, protocol: u8) {
    let mut ip = Vec::new();
    match (tuple.src.ip(), tuple.dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            attribute(&mut ip, CTA_IP_V4_SRC, &src.octets());
            attribute(&mut ip, CTA_IP_V4_DST, &dst.octets());
        }
        (src, dst) => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => ip,
            };
            attribute(&mut ip, CTA_IP_V6_SRC, &v6(src).octets());
            attribute(&mut ip, CTA_IP_V6_DST, &v6(dst).octets());
        }
    }
    let mut proto = Vec::new();
    attribute(&mut proto, CTA_PROTO_NUM, &[protocol]);
    attribute(
        &mut proto,
        CTA_PROTO_SRC_PORT,
        &tuple.src.port().to_be_bytes(),
    );
    attribute(
        &mut proto,
        CTA_PROTO_DST_PORT,
        &tuple.dst.port().to_be_bytes(),
    );
    let mut nested = Vec::new();
    attribute(&mut nested, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    attribute(&mut nested, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto);
    attribute(out, kind | NLA_F_NESTED, &nested);
}

const fn af(family: Family) -> u8 {
    match family {
        Family::V4 => AF_INET,
        Family::V6 => AF_INET6,
    }
}

fn message(kind: u16, flags: u16, family: Family, attributes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(HEADER + 4 + attributes.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(length as usize);
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
    out.extend_from_slice(&1u32.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    // nfgenmsg: family, version, resource id.
    out.extend_from_slice(&[af(family), 0, 0, 0]);
    out.extend_from_slice(attributes);
    out
}

fn dump_request(family: Family) -> Vec<u8> {
    message(CT_GET, NLM_F_DUMP, family, &[])
}

fn delete_request(flow: &Flow) -> Vec<u8> {
    let protocol = match flow.protocol {
        Protocol::Sctp => IPPROTO_SCTP,
        Protocol::Udp | Protocol::Tcp => IPPROTO_UDP,
    };
    let mut attributes = Vec::new();
    tuple_attribute(&mut attributes, CTA_TUPLE_ORIG, &flow.original, protocol);
    message(
        CT_DELETE,
        NLM_F_ACK,
        Family::of(&flow.original.dst.ip()),
        &attributes,
    )
}

/// Attributes in `bytes` as (type, payload); stops at the first malformed one.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]));
        let kind = u16::from_ne_bytes([*bytes.get(2)?, *bytes.get(3)?]) & NLA_TYPE_MASK;
        let payload = bytes.get(4..length)?;
        bytes = bytes.get(align(length)..).unwrap_or_default();
        Some((kind, payload))
    })
}

fn parse_tuple(bytes: &[u8]) -> Option<(u8, Tuple)> {
    let (mut src, mut dst, mut protocol, mut src_port, mut dst_port) = (None, None, None, 0, 0);
    let v4 = |b: &[u8]| Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?)));
    let v6 = |b: &[u8]| Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?)));
    let port = |b: &[u8]| Some(u16::from_be_bytes(<[u8; 2]>::try_from(b).ok()?));
    for (kind, payload) in attributes(bytes) {
        for (inner, value) in attributes(payload) {
            match (kind, inner) {
                (CTA_TUPLE_IP, CTA_IP_V4_SRC) => src = v4(value),
                (CTA_TUPLE_IP, CTA_IP_V4_DST) => dst = v4(value),
                (CTA_TUPLE_IP, CTA_IP_V6_SRC) => src = v6(value),
                (CTA_TUPLE_IP, CTA_IP_V6_DST) => dst = v6(value),
                (CTA_TUPLE_PROTO, CTA_PROTO_NUM) => protocol = value.first().copied(),
                (CTA_TUPLE_PROTO, CTA_PROTO_SRC_PORT) => src_port = port(value)?,
                (CTA_TUPLE_PROTO, CTA_PROTO_DST_PORT) => dst_port = port(value)?,
                _ => {}
            }
        }
    }
    Some((
        protocol?,
        Tuple {
            src: SocketAddr::new(src?, src_port),
            dst: SocketAddr::new(dst?, dst_port),
        },
    ))
}

/// The UDP or SCTP flow in the body of a conntrack message, after the netlink header.
fn parse_flow(body: &[u8]) -> Option<Flow> {
    let (mut original, mut reply) = (None, None);
    for (kind, payload) in attributes(body.get(4..)?) {
        match kind {
            CTA_TUPLE_ORIG => original = parse_tuple(payload),
            CTA_TUPLE_REPLY => reply = parse_tuple(payload),
            _ => {}
        }
    }
    let ((protocol, original), (_, reply)) = (original?, reply?);
    let protocol = match protocol {
        IPPROTO_UDP => Protocol::Udp,
        IPPROTO_SCTP => Protocol::Sctp,
        _ => return None,
    };
    Some(Flow {
        protocol,
        original,
        reply,
    })
}

enum Message<'a> {
    Flow(&'a [u8]),
    Done,
    /// Zero is an acknowledgement.
    Error(i32),
    Other,
}

/// Splits a datagram into its netlink messages.
fn messages(mut bytes: &[u8]) -> impl Iterator<Item = Message<'_>> {
    std::iter::from_fn(move || {
        let header = bytes.get(..HEADER)?;
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let body = bytes.get(HEADER..length)?;
        bytes = bytes.get(align(length)..).unwrap_or_default();
        Some(match kind {
            NLMSG_DONE => Message::Done,
            NLMSG_ERROR => Message::Error(
                body.get(..4)
                    .and_then(|code| <[u8; 4]>::try_from(code).ok())
                    .map_or(0, i32::from_ne_bytes),
            ),
            CT_NEW => Message::Flow(body),
            _ => Message::Other,
        })
    })
}

/// One socket per request: requests are rare and a fresh socket has no stale replies.
#[derive(Debug, Default, Clone, Copy)]
pub struct Netlink;

fn request(request: &[u8]) -> io::Result<OwnedFd> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )?;
    rustix::net::send(&socket, request, SendFlags::empty())?;
    Ok(socket)
}

/// Reads replies until the kernel says the request is complete.
fn replies(socket: &OwnedFd, visit: &mut dyn FnMut(&[u8])) -> io::Result<()> {
    let mut buffer = vec![0u8; RECEIVE_BUFFER];
    loop {
        let (length, _) = rustix::net::recv(socket, buffer.as_mut_slice(), RecvFlags::empty())?;
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        for message in messages(&buffer[..length]) {
            match message {
                Message::Flow(body) => visit(body),
                Message::Done | Message::Error(0) => return Ok(()),
                Message::Error(code) => return Err(io::Error::from_raw_os_error(-code)),
                Message::Other => {}
            }
        }
    }
}

impl Conntrack for Netlink {
    fn flows(&self, family: Family, visit: &mut dyn FnMut(Flow)) -> io::Result<()> {
        let socket = request(&dump_request(family))?;
        replies(&socket, &mut |body| {
            if let Some(flow) = parse_flow(body) {
                visit(flow);
            }
        })
    }

    fn delete(&self, flow: &Flow) -> io::Result<()> {
        let socket = request(&delete_request(flow))?;
        match replies(&socket, &mut |_| {}) {
            Err(error) if error.raw_os_error() == Some(ENOENT) => Ok(()),
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Flow {
        let client: SocketAddr = "10.0.2.1:40000".parse().unwrap();
        Flow {
            protocol: Protocol::Udp,
            original: Tuple {
                src: client,
                dst: "172.30.0.10:53".parse().unwrap(),
            },
            reply: Tuple {
                src: "10.0.1.1:5353".parse().unwrap(),
                dst: client,
            },
        }
    }

    #[test]
    fn delete_request_has_the_ctnetlink_layout() {
        let bytes = delete_request(&flow());
        let mut expected = Vec::new();
        expected.extend_from_slice(&72u32.to_ne_bytes());
        expected.extend_from_slice(&0x0102u16.to_ne_bytes());
        expected.extend_from_slice(&5u16.to_ne_bytes());
        expected.extend_from_slice(&1u32.to_ne_bytes());
        expected.extend_from_slice(&0u32.to_ne_bytes());
        expected.extend_from_slice(&[2, 0, 0, 0]);
        let nla = |length: u16, kind: u16| [length.to_ne_bytes(), kind.to_ne_bytes()].concat();
        expected.extend(nla(52, 0x8001));
        expected.extend(nla(20, 0x8001));
        expected.extend(nla(8, 1));
        expected.extend([10, 0, 2, 1]);
        expected.extend(nla(8, 2));
        expected.extend([172, 30, 0, 10]);
        expected.extend(nla(28, 0x8002));
        expected.extend(nla(5, 1));
        expected.extend([17, 0, 0, 0]);
        expected.extend(nla(6, 2));
        expected.extend([0x9c, 0x40, 0, 0]);
        expected.extend(nla(6, 3));
        expected.extend([0, 53, 0, 0]);
        assert_eq!(bytes, expected);
    }

    fn dump_message(flow: &Flow, protocol_udp: bool) -> Vec<u8> {
        let mut attributes = Vec::new();
        let protocol = match flow.protocol {
            Protocol::Sctp => IPPROTO_SCTP,
            Protocol::Udp | Protocol::Tcp => IPPROTO_UDP,
        };
        tuple_attribute(&mut attributes, CTA_TUPLE_ORIG, &flow.original, protocol);
        tuple_attribute(&mut attributes, CTA_TUPLE_REPLY, &flow.reply, protocol);
        // An attribute the parser has no use for.
        attribute(&mut attributes, 7, &300u32.to_be_bytes());
        let mut message = message(CT_NEW, 0, Family::V4, &attributes);
        if !protocol_udp {
            let position = message.iter().position(|b| *b == IPPROTO_UDP).unwrap();
            message[position] = 6;
        }
        message
    }

    #[test]
    fn parses_a_dump_and_skips_other_protocols() {
        let v6 = Flow {
            protocol: Protocol::Sctp,
            original: Tuple {
                src: "[fd00::1]:1000".parse().unwrap(),
                dst: "[fd00:10:96::a]:53".parse().unwrap(),
            },
            reply: Tuple {
                src: "[fd00::2]:53".parse().unwrap(),
                dst: "[fd00::1]:1000".parse().unwrap(),
            },
        };
        let mut datagram = dump_message(&flow(), true);
        datagram.extend(dump_message(&flow(), false));
        datagram.extend(dump_message(&v6, true));
        datagram.extend(message(NLMSG_DONE, 0, Family::V4, &[]));
        let mut flows = Vec::new();
        let mut done = false;
        for message in messages(&datagram) {
            match message {
                Message::Flow(body) => flows.extend(parse_flow(body)),
                Message::Done => done = true,
                Message::Error(_) | Message::Other => panic!("unexpected message"),
            }
        }
        assert!(done);
        assert_eq!(flows, [flow(), v6]);
    }

    #[test]
    fn truncated_input_ends_parsing_without_panicking() {
        let datagram = dump_message(&flow(), true);
        for length in 0..datagram.len() {
            for message in messages(&datagram[..length]) {
                if let Message::Flow(body) = message {
                    let _ = parse_flow(body);
                }
            }
            let _ = parse_flow(&datagram[HEADER..length.max(HEADER)]);
        }
        let mut error = message(NLMSG_ERROR, 0, Family::V4, &[]);
        error.truncate(HEADER + 4);
        error[HEADER..].copy_from_slice(&(-ENOENT).to_ne_bytes());
        error[..4].copy_from_slice(&20u32.to_ne_bytes());
        assert!(matches!(
            messages(&error).next(),
            Some(Message::Error(code)) if code == -ENOENT
        ));
    }
}
