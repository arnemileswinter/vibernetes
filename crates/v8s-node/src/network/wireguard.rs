//! The kernel's WireGuard devices, configured over generic netlink.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use v8s_crypto::wireguard::{KEY_LEN, PresharedKey, PrivateKey, PublicKey};

use super::cidr::{Cidr, Family};
use super::netlink::{
    NLM_F_ACK, NLM_F_DUMP, Protocol, Request, Socket, address_bytes, address_of, af, attributes,
    u16_of, u64_of,
};

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_GENL_NAME: &str = "wireguard";
const WG_GENL_VERSION: u8 = 1;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;

const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// A peer as it should be.
#[derive(Clone)]
pub(crate) struct PeerConfig {
    pub public_key: PublicKey,
    pub preshared_key: Option<PresharedKey>,
    pub endpoint: SocketAddr,
    pub keepalive_seconds: u16,
    pub allowed_ips: Vec<Cidr>,
}

/// A peer as the kernel has it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PeerState {
    pub public_key: PublicKey,
    pub preshared_key: [u8; KEY_LEN],
    pub endpoint: Option<SocketAddr>,
    pub keepalive_seconds: u16,
    pub allowed_ips: Vec<Cidr>,
    /// Unix time of the last completed handshake; zero when there was none.
    pub last_handshake: i64,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct DeviceState {
    pub private_key: Option<[u8; KEY_LEN]>,
    pub listen_port: u16,
    pub peers: Vec<PeerState>,
}

fn genl_header(command: u8, version: u8) -> [u8; 4] {
    [command, version, 0, 0]
}

fn endpoint_bytes(endpoint: &SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(28);
    bytes.extend_from_slice(&u16::from(af(Family::of(&endpoint.ip()))).to_ne_bytes());
    bytes.extend_from_slice(&endpoint.port().to_be_bytes());
    match endpoint {
        SocketAddr::V4(v4) => {
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&[0; 8]);
        }
        SocketAddr::V6(v6) => {
            bytes.extend_from_slice(&v6.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.scope_id().to_ne_bytes());
        }
    }
    bytes
}

fn endpoint_of(value: &[u8]) -> Option<SocketAddr> {
    let family = u16_of(value)?;
    let port = u16::from_be_bytes(value.get(2..4)?.try_into().ok()?);
    if family == u16::from(af(Family::V4)) {
        let address = <[u8; 4]>::try_from(value.get(4..8)?).ok()?;
        Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(address),
            port,
        )))
    } else if family == u16::from(af(Family::V6)) {
        let flow = u32::from_be_bytes(value.get(4..8)?.try_into().ok()?);
        let address = <[u8; 16]>::try_from(value.get(8..24)?).ok()?;
        let scope = u32::from_ne_bytes(value.get(24..28)?.try_into().ok()?);
        Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(address),
            port,
            flow,
            scope,
        )))
    } else {
        None
    }
}

fn allowed_ip_of(value: &[u8]) -> Option<Cidr> {
    let mut address: Option<IpAddr> = None;
    let mut prefix = None;
    for (kind, value) in attributes(value) {
        match kind {
            WGALLOWEDIP_A_IPADDR => address = address_of(value),
            WGALLOWEDIP_A_CIDR_MASK => prefix = value.first().copied(),
            _ => {}
        }
    }
    Some(Cidr::containing(address?, prefix?))
}

fn peer_of(value: &[u8]) -> Option<PeerState> {
    let mut peer = PeerState {
        public_key: PublicKey::from_bytes([0; KEY_LEN]),
        preshared_key: [0; KEY_LEN],
        endpoint: None,
        keepalive_seconds: 0,
        allowed_ips: Vec::new(),
        last_handshake: 0,
        received_bytes: 0,
        sent_bytes: 0,
    };
    let mut keyed = false;
    for (kind, value) in attributes(value) {
        match kind {
            WGPEER_A_PUBLIC_KEY => {
                peer.public_key = PublicKey::from_bytes(value.try_into().ok()?);
                keyed = true;
            }
            WGPEER_A_PRESHARED_KEY => peer.preshared_key = value.try_into().ok()?,
            WGPEER_A_ENDPOINT => peer.endpoint = endpoint_of(value),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => peer.keepalive_seconds = u16_of(value)?,
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                peer.last_handshake = i64::from_ne_bytes(value.get(0..8)?.try_into().ok()?);
            }
            WGPEER_A_RX_BYTES => peer.received_bytes = u64_of(value)?,
            WGPEER_A_TX_BYTES => peer.sent_bytes = u64_of(value)?,
            WGPEER_A_ALLOWEDIPS => {
                peer.allowed_ips
                    .extend(attributes(value).filter_map(|(_, ip)| allowed_ip_of(ip)));
            }
            _ => {}
        }
    }
    keyed.then_some(peer)
}

/// Folds one message of a device dump into `device`. A peer with many allowed addresses
/// continues in the next message under the same key.
fn merge_device(device: &mut DeviceState, payload: &[u8]) {
    for (kind, value) in attributes(payload.get(4..).unwrap_or(&[])) {
        match kind {
            WGDEVICE_A_PRIVATE_KEY => device.private_key = value.try_into().ok(),
            WGDEVICE_A_LISTEN_PORT => device.listen_port = u16_of(value).unwrap_or(0),
            WGDEVICE_A_PEERS => {
                for peer in attributes(value).filter_map(|(_, peer)| peer_of(peer)) {
                    match device.peers.last_mut() {
                        Some(last) if last.public_key == peer.public_key => {
                            last.allowed_ips.extend(peer.allowed_ips);
                        }
                        _ => device.peers.push(peer),
                    }
                }
            }
            _ => {}
        }
    }
}

fn peer_attributes(request: &mut Request, peer: &PeerConfig) {
    request
        .attribute(WGPEER_A_PUBLIC_KEY, peer.public_key.as_bytes())
        .attribute(WGPEER_A_FLAGS, &WGPEER_F_REPLACE_ALLOWEDIPS.to_ne_bytes())
        .attribute(
            WGPEER_A_PRESHARED_KEY,
            peer.preshared_key
                .as_ref()
                .map_or(&[0; KEY_LEN], |key| key.as_bytes()),
        )
        .attribute(WGPEER_A_ENDPOINT, &endpoint_bytes(&peer.endpoint))
        .attribute(
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
            &peer.keepalive_seconds.to_ne_bytes(),
        )
        .nested(WGPEER_A_ALLOWEDIPS, |ips| {
            for cidr in &peer.allowed_ips {
                ips.nested(0, |ip| {
                    ip.attribute(
                        WGALLOWEDIP_A_FAMILY,
                        &u16::from(af(cidr.family())).to_ne_bytes(),
                    )
                    .attribute(WGALLOWEDIP_A_IPADDR, &address_bytes(&cidr.address()))
                    .attribute(WGALLOWEDIP_A_CIDR_MASK, &[cidr.prefix()]);
                });
            }
        });
}

/// The WireGuard family of generic netlink.
pub(crate) struct WireguardSocket {
    socket: Socket,
    family: u16,
}

impl WireguardSocket {
    /// Fails with `NotFound` when the kernel has no WireGuard loaded.
    pub(crate) fn open() -> io::Result<Self> {
        let mut socket = Socket::open(Protocol::Generic)?;
        let mut request =
            Request::new(GENL_ID_CTRL, NLM_F_ACK, &genl_header(CTRL_CMD_GETFAMILY, 1));
        request.string(CTRL_ATTR_FAMILY_NAME, WG_GENL_NAME);
        let family = socket
            .request(request)?
            .iter()
            .flat_map(|answer| attributes(answer.get(4..).unwrap_or(&[])))
            .find(|(kind, _)| *kind == CTRL_ATTR_FAMILY_ID)
            .and_then(|(_, value)| u16_of(value))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "no wireguard netlink family")
            })?;
        Ok(Self { socket, family })
    }

    fn set(&self, interface: &str) -> Request {
        let mut request = Request::new(
            self.family,
            NLM_F_ACK,
            &genl_header(WG_CMD_SET_DEVICE, WG_GENL_VERSION),
        );
        request.string(WGDEVICE_A_IFNAME, interface);
        request
    }

    pub(crate) fn device(&mut self, interface: &str) -> io::Result<DeviceState> {
        let mut request = Request::new(
            self.family,
            NLM_F_DUMP,
            &genl_header(WG_CMD_GET_DEVICE, WG_GENL_VERSION),
        );
        request.string(WGDEVICE_A_IFNAME, interface);
        let mut device = DeviceState::default();
        for answer in self.socket.request(request)? {
            merge_device(&mut device, &answer);
        }
        Ok(device)
    }

    pub(crate) fn set_identity(
        &mut self,
        interface: &str,
        private_key: &PrivateKey,
        listen_port: u16,
    ) -> io::Result<()> {
        let mut request = self.set(interface);
        request
            .attribute(WGDEVICE_A_PRIVATE_KEY, private_key.as_bytes())
            .attribute(WGDEVICE_A_LISTEN_PORT, &listen_port.to_ne_bytes());
        self.socket.request(request).map(drop)
    }

    /// Creates the peer or brings it to `peer`; its session survives when the keys stay.
    pub(crate) fn set_peer(&mut self, interface: &str, peer: &PeerConfig) -> io::Result<()> {
        let mut request = self.set(interface);
        request.nested(WGDEVICE_A_PEERS, |peers| {
            peers.nested(0, |attributes| peer_attributes(attributes, peer));
        });
        if request.len() > usize::from(u16::MAX) {
            return Err(io::Error::other("too many allowed addresses for one peer"));
        }
        self.socket.request(request).map(drop)
    }

    pub(crate) fn remove_peer(&mut self, interface: &str, peer: &PublicKey) -> io::Result<()> {
        let mut request = self.set(interface);
        request.nested(WGDEVICE_A_PEERS, |peers| {
            peers.nested(0, |attributes| {
                attributes
                    .attribute(WGPEER_A_PUBLIC_KEY, peer.as_bytes())
                    .attribute(WGPEER_A_FLAGS, &WGPEER_F_REMOVE_ME.to_ne_bytes());
            });
        });
        self.socket.request(request).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(key: u8, allowed: &[&str]) -> PeerConfig {
        PeerConfig {
            public_key: PublicKey::from_bytes([key; KEY_LEN]),
            preshared_key: None,
            endpoint: "192.168.1.2:51820".parse().unwrap(),
            keepalive_seconds: 25,
            allowed_ips: allowed.iter().map(|ip| ip.parse().unwrap()).collect(),
        }
    }

    /// A device message as the kernel sends it, built from peers as we would set them.
    fn device_message(peers: &[PeerConfig]) -> Vec<u8> {
        let mut request = Request::new(0, 0, &genl_header(WG_CMD_GET_DEVICE, 1));
        request
            .attribute(WGDEVICE_A_PRIVATE_KEY, &[7; KEY_LEN])
            .attribute(WGDEVICE_A_LISTEN_PORT, &51820u16.to_ne_bytes())
            .nested(WGDEVICE_A_PEERS, |list| {
                for peer in peers {
                    list.nested(0, |attributes| {
                        peer_attributes(attributes, peer);
                        attributes
                            .attribute(
                                WGPEER_A_LAST_HANDSHAKE_TIME,
                                &[&1_700_000_000i64.to_ne_bytes()[..], &[0; 8]].concat(),
                            )
                            .attribute(WGPEER_A_RX_BYTES, &10u64.to_ne_bytes())
                            .attribute(WGPEER_A_TX_BYTES, &20u64.to_ne_bytes());
                    });
                }
            });
        request.body().to_vec()
    }

    #[test]
    fn what_is_set_is_what_a_dump_reads_back() {
        let mut with_key = peer(1, &["10.42.1.0/24", "fd00:42:0:1::/64"]);
        with_key.preshared_key = Some(
            PresharedKey::derive(b"s", &with_key.public_key, &PublicKey::from_bytes([9; 32]))
                .unwrap(),
        );
        let mut device = DeviceState::default();
        merge_device(
            &mut device,
            &device_message(&[with_key.clone(), peer(2, &["10.42.2.0/24"])]),
        );
        assert_eq!(device.private_key, Some([7; KEY_LEN]));
        assert_eq!(device.listen_port, 51820);
        assert_eq!(device.peers.len(), 2);
        let first = &device.peers[0];
        assert_eq!(first.public_key, with_key.public_key);
        assert!(
            with_key
                .preshared_key
                .unwrap()
                .matches(&first.preshared_key)
        );
        assert_eq!(first.endpoint, Some(with_key.endpoint));
        assert_eq!(first.keepalive_seconds, 25);
        assert_eq!(first.allowed_ips, with_key.allowed_ips);
        assert_eq!(first.last_handshake, 1_700_000_000);
        assert_eq!((first.received_bytes, first.sent_bytes), (10, 20));
        assert_eq!(device.peers[1].preshared_key, [0; KEY_LEN]);
    }

    #[test]
    fn a_peer_continued_in_the_next_message_is_one_peer() {
        let mut device = DeviceState::default();
        merge_device(&mut device, &device_message(&[peer(1, &["10.42.1.0/24"])]));
        merge_device(
            &mut device,
            &device_message(&[peer(1, &["10.43.1.0/24"]), peer(2, &["10.42.2.0/24"])]),
        );
        assert_eq!(device.peers.len(), 2);
        assert_eq!(
            device.peers[0].allowed_ips,
            [
                "10.42.1.0/24".parse().unwrap(),
                "10.43.1.0/24".parse::<Cidr>().unwrap()
            ]
        );
    }

    #[test]
    fn garbage_from_the_kernel_side_is_not_a_peer() {
        let mut device = DeviceState::default();
        merge_device(&mut device, &[]);
        merge_device(&mut device, &[0, 1, 0, 0, 0xff, 0xff, 8, 0]);
        let mut request = Request::new(0, 0, &genl_header(0, 1));
        request.nested(WGDEVICE_A_PEERS, |list| {
            list.nested(0, |peer| {
                peer.attribute(WGPEER_A_PUBLIC_KEY, &[1; 31]);
            });
            list.nested(0, |peer| {
                peer.attribute(WGPEER_A_RX_BYTES, &1u64.to_ne_bytes());
            });
        });
        merge_device(&mut device, request.body());
        assert!(device.peers.is_empty());
    }

    #[test]
    fn endpoints_round_trip_in_socket_address_layout() {
        let v4: SocketAddr = "192.168.1.2:51820".parse().unwrap();
        let bytes = endpoint_bytes(&v4);
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[2..8], &[0xca, 0x6c, 192, 168, 1, 2]);
        assert_eq!(endpoint_of(&bytes), Some(v4));
        let v6: SocketAddr = "[fd00::2]:51820".parse().unwrap();
        let bytes = endpoint_bytes(&v6);
        assert_eq!(bytes.len(), 28);
        assert_eq!(endpoint_of(&bytes), Some(v6));
        assert_eq!(endpoint_of(&bytes[..20]), None);
        assert_eq!(endpoint_of(&[0; 16]), None);
    }
}
