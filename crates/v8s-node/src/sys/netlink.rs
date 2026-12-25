//! Netlink sockets: the kernel's configuration interface for links, addresses, routes and
//! WireGuard devices.

use std::io;
use std::os::fd::OwnedFd;

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Route,
    Generic,
}

/// A socket on which requests go to the kernel and its answers come back.
pub(crate) fn open(protocol: Protocol) -> io::Result<OwnedFd> {
    let protocol = match protocol {
        Protocol::Route => None,
        Protocol::Generic => Some(netlink::GENERIC),
    };
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        protocol,
    )?;
    rustix::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    Ok(socket)
}

pub(crate) fn send(socket: &OwnedFd, message: &[u8]) -> io::Result<()> {
    let kernel = SocketAddrNetlink::new(0, 0);
    let sent = rustix::net::sendto(socket, message, SendFlags::empty(), &kernel)?;
    if sent == message.len() {
        Ok(())
    } else {
        Err(io::Error::other("netlink message was cut short"))
    }
}

/// Receives one datagram into `buffer` and returns its length. A datagram larger than the
/// buffer is an error, never silently cut.
pub(crate) fn receive(socket: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    let (received, full) = rustix::net::recv(socket, &mut *buffer, RecvFlags::TRUNC)?;
    if full > buffer.len() || received > buffer.len() {
        return Err(io::Error::other("netlink answer larger than the buffer"));
    }
    Ok(received)
}
