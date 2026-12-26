//! Brings the kernel's tunnel device, its peers and the routes through it to the state the
//! peer set asks for.

use std::io;
use std::net::IpAddr;

use v8s_crypto::wireguard::{KEY_LEN, PrivateKey, PublicKey};

use super::cidr::{Cidr, Family};
use super::netlink::{Link, Route, RouteSocket};
use super::nft::{MESH_INTERFACE, POD_LINKS};
use super::wireguard::{DeviceState, PeerConfig, PeerState, WireguardSocket};

/// The parts of the kernel the pod network configures.
pub(crate) trait Kernel: Send {
    /// MTU of the interface that carries `node_ip`, or else of the default route.
    fn underlay_mtu(&mut self, node_ip: &IpAddr) -> io::Result<u32>;
    /// Lets the node route packets of `family` between interfaces.
    fn enable_forwarding(&mut self, family: Family) -> io::Result<()>;
    fn link(&mut self, name: &str) -> io::Result<Option<Link>>;
    fn link_addresses(&mut self, link: u32) -> io::Result<Vec<IpAddr>>;
    fn link_routes(&mut self, link: u32) -> io::Result<Vec<Route>>;
    /// Puts the links the host routes inside `cidrs` lead to into the group
    /// [`POD_LINKS`], and returns where those routes lead and over which link.
    fn mark_pod_links(&mut self, cidrs: &[Cidr]) -> io::Result<Vec<(IpAddr, u32)>>;
    /// Whether the node has a link of that index. Fails unless the kernel says so or denies
    /// it.
    fn has_link(&mut self, link: u32) -> io::Result<bool>;
    fn add_wireguard_link(&mut self, name: &str) -> io::Result<()>;
    /// Removes the link of that name if there is one.
    fn remove_link(&mut self, name: &str) -> io::Result<()>;
    fn set_link_up(&mut self, link: u32, mtu: u32) -> io::Result<()>;
    fn add_address(&mut self, link: u32, address: &IpAddr) -> io::Result<()>;
    fn replace_route(&mut self, to: &Cidr, link: u32, source: Option<&IpAddr>) -> io::Result<()>;
    fn delete_route(&mut self, to: &Cidr, link: u32) -> io::Result<()>;
    fn device(&mut self, name: &str) -> io::Result<DeviceState>;
    fn set_identity(&mut self, name: &str, key: &PrivateKey, port: u16) -> io::Result<()>;
    fn set_peer(&mut self, name: &str, peer: &PeerConfig) -> io::Result<()>;
    fn remove_peer(&mut self, name: &str, peer: &PublicKey) -> io::Result<()>;
}

const ENODEV: i32 = 19;

pub(crate) struct Desired<'a> {
    pub mtu: u32,
    pub private_key: &'a PrivateKey,
    pub listen_port: u16,
    /// One address per family out of this node's pod range: the source of what the node
    /// itself sends to pods on other nodes, so that answers come back through the tunnel.
    pub addresses: &'a [IpAddr],
    pub peers: &'a [PeerConfig],
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MeshError {
    #[error("the kernel has no WireGuard (module wireguard): {0}")]
    NoWireguard(io::Error),
    #[error("configuring the tunnel: {0}")]
    Kernel(#[from] io::Error),
}

fn same_peer(current: &PeerState, wanted: &PeerConfig) -> bool {
    let same_key = match &wanted.preshared_key {
        Some(key) => key.matches(&current.preshared_key),
        None => current.preshared_key == [0; KEY_LEN],
    };
    let mut have = current.allowed_ips.clone();
    let mut want = wanted.allowed_ips.clone();
    have.sort_unstable();
    want.sort_unstable();
    same_key
        && current.endpoint == Some(wanted.endpoint)
        && current.keepalive_seconds == wanted.keepalive_seconds
        && have == want
}

/// Makes the tunnel what `desired` says and returns the peers as the kernel reports them.
/// A node without peers and without a device is left without one.
pub(crate) fn reconcile(
    kernel: &mut dyn Kernel,
    desired: &Desired<'_>,
) -> Result<Vec<PeerState>, MeshError> {
    let name = MESH_INTERFACE;
    let link = match kernel.link(name)? {
        Some(link) => link,
        None if desired.peers.is_empty() => return Ok(Vec::new()),
        None => {
            kernel.add_wireguard_link(name).map_err(|error| {
                if error.kind() == io::ErrorKind::Unsupported {
                    MeshError::NoWireguard(error)
                } else {
                    MeshError::Kernel(error)
                }
            })?;
            kernel
                .link(name)?
                .ok_or_else(|| io::Error::other("the tunnel interface vanished"))?
        }
    };
    let device = kernel.device(name).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            MeshError::NoWireguard(error)
        } else {
            MeshError::Kernel(error)
        }
    })?;
    let identity_set = device
        .private_key
        .is_some_and(|key| desired.private_key.matches(&key))
        && device.listen_port == desired.listen_port;
    if !identity_set {
        kernel.set_identity(name, desired.private_key, desired.listen_port)?;
    }
    for current in &device.peers {
        if !desired
            .peers
            .iter()
            .any(|p| p.public_key == current.public_key)
        {
            kernel.remove_peer(name, &current.public_key)?;
        }
    }
    for wanted in desired.peers {
        let current = device
            .peers
            .iter()
            .find(|p| p.public_key == wanted.public_key);
        if !current.is_some_and(|current| same_peer(current, wanted)) {
            kernel.set_peer(name, wanted)?;
        }
    }
    if !link.up || link.mtu != desired.mtu {
        kernel.set_link_up(link.index, desired.mtu)?;
    }
    let addresses = kernel.link_addresses(link.index)?;
    for address in desired.addresses {
        if !addresses.contains(address) {
            kernel.add_address(link.index, address)?;
        }
    }
    let wanted_routes: Vec<(Cidr, Option<&IpAddr>)> = desired
        .peers
        .iter()
        .flat_map(|peer| &peer.allowed_ips)
        .map(|cidr| {
            let source = desired
                .addresses
                .iter()
                .find(|address| Family::of(address) == cidr.family());
            (*cidr, source)
        })
        .collect();
    let routes = kernel.link_routes(link.index)?;
    for route in &routes {
        if !wanted_routes.iter().any(|(to, _)| *to == route.destination) {
            kernel.delete_route(&route.destination, link.index)?;
        }
    }
    for (to, source) in wanted_routes {
        let present = routes
            .iter()
            .any(|route| route.destination == to && route.source.as_ref() == source);
        if !present {
            kernel.replace_route(&to, link.index, source)?;
        }
    }
    Ok(kernel.device(name)?.peers)
}

/// The addresses inside `cidrs` that a route of their own leads to, each with its link.
/// Not those of the tunnel, whose own IPv6 address has such a route as well.
fn pod_links<'a>(routes: &[Route], links: &'a [Link], cidrs: &[Cidr]) -> Vec<(IpAddr, &'a Link)> {
    routes
        .iter()
        .filter(|route| route.destination.prefix() == route.destination.family().bits())
        .filter(|route| {
            let address = route.destination.address();
            cidrs.iter().any(|cidr| cidr.contains(address))
        })
        .filter_map(|route| {
            let link = links.iter().find(|link| Some(link.index) == route.link)?;
            (link.name != MESH_INTERFACE).then_some((route.destination.address(), link))
        })
        .collect()
}

fn is_there(answer: io::Result<Option<Link>>, link: u32) -> io::Result<bool> {
    match answer {
        Ok(Some(found)) if found.index == link => Ok(true),
        Ok(_) => Err(io::Error::other("the kernel says nothing about the link")),
        Err(error) if error.raw_os_error() == Some(ENODEV) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The running kernel, over netlink and `/proc/sys`.
pub(crate) struct LinuxKernel {
    routes: RouteSocket,
    wireguard: Option<WireguardSocket>,
}

impl LinuxKernel {
    pub(crate) fn open() -> io::Result<Self> {
        Ok(Self {
            routes: RouteSocket::open()?,
            wireguard: None,
        })
    }

    fn wireguard(&mut self) -> io::Result<&mut WireguardSocket> {
        match &mut self.wireguard {
            Some(socket) => Ok(socket),
            empty => Ok(empty.insert(WireguardSocket::open()?)),
        }
    }
}

fn enable(setting: &str) -> io::Result<()> {
    let path = format!("/proc/sys/{setting}");
    if std::fs::read_to_string(&path)?.trim() == "1" {
        return Ok(());
    }
    std::fs::write(&path, "1\n")
}

impl Kernel for LinuxKernel {
    fn underlay_mtu(&mut self, node_ip: &IpAddr) -> io::Result<u32> {
        let holder = self
            .routes
            .addresses()?
            .into_iter()
            .find(|address| address.address == *node_ip)
            .map(|address| address.link);
        let link = match holder {
            Some(link) => link,
            None => self
                .routes
                .routes(Family::of(node_ip))?
                .into_iter()
                .filter(|route| route.destination.prefix() == 0)
                .min_by_key(|route| route.priority)
                .and_then(|route| route.link)
                .ok_or_else(|| {
                    io::Error::other(
                        "no interface holds the node address and there is no default route",
                    )
                })?,
        };
        self.routes
            .links()?
            .into_iter()
            .find(|candidate| candidate.index == link)
            .map(|link| link.mtu)
            .ok_or_else(|| io::Error::other("the node's network interface vanished"))
    }

    fn enable_forwarding(&mut self, family: Family) -> io::Result<()> {
        match family {
            Family::V4 => {
                enable("net/ipv4/ip_forward")?;
                // A host port bound to a loopback address is forwarded to a pod.
                enable("net/ipv4/conf/all/route_localnet")
            }
            Family::V6 => enable("net/ipv6/conf/all/forwarding"),
        }
    }

    fn link(&mut self, name: &str) -> io::Result<Option<Link>> {
        Ok(self
            .routes
            .links()?
            .into_iter()
            .find(|link| link.name == name))
    }

    fn link_addresses(&mut self, link: u32) -> io::Result<Vec<IpAddr>> {
        Ok(self
            .routes
            .addresses()?
            .into_iter()
            .filter(|address| address.link == link)
            .map(|address| address.address)
            .collect())
    }

    fn link_routes(&mut self, link: u32) -> io::Result<Vec<Route>> {
        let mut routes = self.routes.routes(Family::V4)?;
        routes.extend(self.routes.routes(Family::V6)?);
        // The kernel's own routes on the link are not the agent's to remove.
        routes.retain(|route| route.link == Some(link) && route.is_static);
        Ok(routes)
    }

    fn has_link(&mut self, link: u32) -> io::Result<bool> {
        is_there(self.routes.link_at(link), link)
    }

    fn mark_pod_links(&mut self, cidrs: &[Cidr]) -> io::Result<Vec<(IpAddr, u32)>> {
        let mut routes = self.routes.routes(Family::V4)?;
        routes.extend(self.routes.routes(Family::V6)?);
        let links = self.routes.links()?;
        let pods = pod_links(&routes, &links, cidrs);
        for (_, link) in &pods {
            if link.group == POD_LINKS {
                continue;
            }
            match self.routes.set_link_group(link.index, POD_LINKS) {
                Ok(()) => {}
                // The pod went away in between, and its route with the link.
                Err(error) if error.raw_os_error() == Some(ENODEV) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(pods
            .into_iter()
            .map(|(address, link)| (address, link.index))
            .collect())
    }

    fn add_wireguard_link(&mut self, name: &str) -> io::Result<()> {
        self.routes.add_wireguard_link(name)
    }

    fn remove_link(&mut self, name: &str) -> io::Result<()> {
        self.routes.delete_links_named(name)
    }

    fn set_link_up(&mut self, link: u32, mtu: u32) -> io::Result<()> {
        self.routes.set_link_up(link, mtu)
    }

    fn add_address(&mut self, link: u32, address: &IpAddr) -> io::Result<()> {
        self.routes.add_address(link, address)
    }

    fn replace_route(&mut self, to: &Cidr, link: u32, source: Option<&IpAddr>) -> io::Result<()> {
        self.routes.replace_route(to, link, source)
    }

    fn delete_route(&mut self, to: &Cidr, link: u32) -> io::Result<()> {
        self.routes.delete_route(to, link)
    }

    fn device(&mut self, name: &str) -> io::Result<DeviceState> {
        self.wireguard()?.device(name)
    }

    fn set_identity(&mut self, name: &str, key: &PrivateKey, port: u16) -> io::Result<()> {
        self.wireguard()?.set_identity(name, key, port)
    }

    fn set_peer(&mut self, name: &str, peer: &PeerConfig) -> io::Result<()> {
        self.wireguard()?.set_peer(name, peer)
    }

    fn remove_peer(&mut self, name: &str, peer: &PublicKey) -> io::Result<()> {
        self.wireguard()?.remove_peer(name, peer)
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A kernel in memory. Clones share it.
    #[derive(Default)]
    pub(crate) struct State {
        pub link: Option<Link>,
        pub addresses: Vec<IpAddr>,
        pub routes: Vec<Route>,
        pub device: DeviceState,
        pub forwarding: Vec<Family>,
        pub wireguard_missing: bool,
        pub underlay_mtu: u32,
        /// Whether pods have no link the node knows of.
        pub pods_unrouted: bool,
        /// Whether the links of the pods were deleted, or the kernel does not tell.
        pub pod_links_deleted: bool,
        pub links_unanswered: bool,
        /// What was asked to be marked, call by call.
        pub marked: Vec<Vec<Cidr>>,
        /// Calls that changed something.
        pub writes: usize,
    }

    #[derive(Clone, Default)]
    pub(crate) struct FakeKernel(pub Arc<Mutex<State>>);

    impl FakeKernel {
        pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.0.lock().unwrap()
        }
    }

    impl Kernel for FakeKernel {
        fn underlay_mtu(&mut self, _: &IpAddr) -> io::Result<u32> {
            Ok(self.state().underlay_mtu)
        }

        fn enable_forwarding(&mut self, family: Family) -> io::Result<()> {
            let mut state = self.state();
            if !state.forwarding.contains(&family) {
                state.forwarding.push(family);
            }
            Ok(())
        }

        fn link(&mut self, name: &str) -> io::Result<Option<Link>> {
            Ok(self.state().link.clone().filter(|link| link.name == name))
        }

        fn link_addresses(&mut self, _: u32) -> io::Result<Vec<IpAddr>> {
            Ok(self.state().addresses.clone())
        }

        fn link_routes(&mut self, _: u32) -> io::Result<Vec<Route>> {
            Ok(self.state().routes.clone())
        }

        fn has_link(&mut self, _: u32) -> io::Result<bool> {
            let state = self.state();
            if state.links_unanswered {
                return Err(io::Error::other("no answer"));
            }
            Ok(!state.pod_links_deleted)
        }

        fn mark_pod_links(&mut self, cidrs: &[Cidr]) -> io::Result<Vec<(IpAddr, u32)>> {
            let mut state = self.state();
            state.marked.push(cidrs.to_vec());
            Ok(cidrs
                .iter()
                .filter(|cidr| !state.pods_unrouted && cidr.prefix() == cidr.family().bits())
                .map(|cidr| (cidr.address(), 9))
                .collect())
        }

        fn remove_link(&mut self, name: &str) -> io::Result<()> {
            self.state().link.take_if(|link| link.name == name);
            Ok(())
        }

        fn add_wireguard_link(&mut self, name: &str) -> io::Result<()> {
            let mut state = self.state();
            if state.wireguard_missing {
                return Err(io::Error::from_raw_os_error(95));
            }
            state.writes += 1;
            state.link = Some(Link {
                index: 7,
                name: name.to_owned(),
                mtu: 1420,
                up: false,
                group: 0,
            });
            Ok(())
        }

        fn set_link_up(&mut self, _: u32, mtu: u32) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            let link = state.link.as_mut().unwrap();
            link.mtu = mtu;
            link.up = true;
            Ok(())
        }

        fn add_address(&mut self, _: u32, address: &IpAddr) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state.addresses.push(*address);
            Ok(())
        }

        fn replace_route(
            &mut self,
            to: &Cidr,
            link: u32,
            source: Option<&IpAddr>,
        ) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state.routes.retain(|route| route.destination != *to);
            state.routes.push(Route {
                destination: *to,
                link: Some(link),
                priority: 0,
                source: source.copied(),
                is_static: true,
            });
            Ok(())
        }

        fn delete_route(&mut self, to: &Cidr, _: u32) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state.routes.retain(|route| route.destination != *to);
            Ok(())
        }

        fn device(&mut self, _: &str) -> io::Result<DeviceState> {
            Ok(self.state().device.clone())
        }

        fn set_identity(&mut self, _: &str, key: &PrivateKey, port: u16) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state.device.private_key = Some(*key.as_bytes());
            state.device.listen_port = port;
            Ok(())
        }

        fn set_peer(&mut self, _: &str, peer: &PeerConfig) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state
                .device
                .peers
                .retain(|p| p.public_key != peer.public_key);
            state.device.peers.push(PeerState {
                public_key: peer.public_key,
                preshared_key: peer
                    .preshared_key
                    .as_ref()
                    .map_or([0; KEY_LEN], |k| *k.as_bytes()),
                endpoint: Some(peer.endpoint),
                keepalive_seconds: peer.keepalive_seconds,
                allowed_ips: peer.allowed_ips.clone(),
                last_handshake: 0,
                received_bytes: 0,
                sent_bytes: 0,
            });
            Ok(())
        }

        fn remove_peer(&mut self, _: &str, peer: &PublicKey) -> io::Result<()> {
            let mut state = self.state();
            state.writes += 1;
            state.device.peers.retain(|p| p.public_key != *peer);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_crypto::wireguard::PresharedKey;

    use super::fake::FakeKernel;
    use super::*;

    fn peer(key: u8, allowed: &[&str]) -> PeerConfig {
        PeerConfig {
            public_key: PublicKey::from_bytes([key; KEY_LEN]),
            preshared_key: None,
            endpoint: format!("192.168.1.{key}:51820").parse().unwrap(),
            keepalive_seconds: 0,
            allowed_ips: allowed.iter().map(|ip| ip.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn a_link_is_missing_only_when_the_kernel_says_so() {
        let link = |index| Link {
            index,
            name: "vethpod".to_owned(),
            mtu: 1500,
            up: true,
            group: 0,
        };
        assert!(is_there(Ok(Some(link(9))), 9).unwrap());
        assert!(!is_there(Err(io::Error::from_raw_os_error(ENODEV)), 9).unwrap());
        assert!(is_there(Ok(None), 9).is_err());
        assert!(is_there(Ok(Some(link(8))), 9).is_err());
        let busy = io::Error::from_raw_os_error(16);
        assert!(is_there(Err(busy), 9).is_err());
    }

    #[test]
    fn only_routes_of_single_pods_lead_to_pod_links() {
        let route = |to: &str, link| Route {
            destination: to.parse().unwrap(),
            link,
            priority: 0,
            source: None,
            is_static: false,
        };
        let routes = [
            route("0.0.0.0/0", Some(1)),
            route("10.42.0.0/24", Some(7)),
            route("10.42.0.5/32", Some(9)),
            route("10.42.0.6/32", None),
            route("10.42.1.5/32", Some(10)),
            route("172.17.0.2/32", Some(11)),
            route("fd00:42::1/128", Some(7)),
            route("fd00:42::5/128", Some(9)),
        ];
        let links = [
            (1, "eth0"),
            (7, MESH_INTERFACE),
            (9, "vethpod"),
            (10, "vethother"),
            (11, "vethforeign"),
        ]
        .map(|(index, name)| Link {
            index,
            name: name.to_owned(),
            mtu: 1500,
            up: true,
            group: 0,
        });
        let own: [Cidr; 2] = ["10.42.0.0/24", "fd00:42::/64"].map(|cidr| cidr.parse().unwrap());
        let found: Vec<(String, u32)> = pod_links(&routes, &links, &own)
            .into_iter()
            .map(|(address, link)| (address.to_string(), link.index))
            .collect();
        assert_eq!(
            found,
            [("10.42.0.5".to_owned(), 9), ("fd00:42::5".to_owned(), 9)]
        );
    }

    fn apply(
        kernel: &FakeKernel,
        key: &PrivateKey,
        peers: &[PeerConfig],
    ) -> Result<usize, MeshError> {
        let addresses = ["10.42.0.1".parse().unwrap()];
        let desired = Desired {
            mtu: 1440,
            private_key: key,
            listen_port: 51820,
            addresses: &addresses,
            peers,
        };
        let before = kernel.state().writes;
        reconcile(&mut kernel.clone(), &desired)?;
        Ok(kernel.state().writes - before)
    }

    fn routes(kernel: &FakeKernel) -> Vec<(String, Option<String>)> {
        let mut routes: Vec<_> = kernel
            .state()
            .routes
            .iter()
            .map(|r| (r.destination.to_string(), r.source.map(|s| s.to_string())))
            .collect();
        routes.sort();
        routes
    }

    #[test]
    fn a_node_without_peers_needs_no_wireguard() {
        let kernel = FakeKernel::default();
        kernel.state().wireguard_missing = true;
        let key = PrivateKey::generate().unwrap();
        assert_eq!(apply(&kernel, &key, &[]).unwrap(), 0);
        assert!(kernel.state().link.is_none());
        let error = apply(&kernel, &key, &[peer(2, &["10.42.1.0/24"])]).unwrap_err();
        assert!(matches!(error, MeshError::NoWireguard(_)), "{error}");
        assert!(error.to_string().contains("module wireguard"));
    }

    #[test]
    fn converges_and_then_changes_nothing() {
        let kernel = FakeKernel::default();
        let key = PrivateKey::generate().unwrap();
        let peers = [
            peer(2, &["10.42.1.0/24"]),
            peer(3, &["10.42.2.0/24", "fd00:42:0:2::/64"]),
        ];
        assert!(apply(&kernel, &key, &peers).unwrap() > 0);
        {
            let state = kernel.state();
            let link = state.link.as_ref().unwrap();
            assert_eq!(
                (link.name.as_str(), link.mtu, link.up),
                ("v8s-wg", 1440, true)
            );
            assert_eq!(state.addresses, ["10.42.0.1".parse::<IpAddr>().unwrap()]);
            assert!(key.matches(&state.device.private_key.unwrap()));
            assert_eq!(state.device.listen_port, 51820);
            assert_eq!(state.device.peers.len(), 2);
        }
        assert_eq!(
            routes(&kernel),
            [
                ("10.42.1.0/24".to_owned(), Some("10.42.0.1".to_owned())),
                ("10.42.2.0/24".to_owned(), Some("10.42.0.1".to_owned())),
                ("fd00:42:0:2::/64".to_owned(), None),
            ]
        );
        assert_eq!(apply(&kernel, &key, &peers).unwrap(), 0);
    }

    #[test]
    fn stale_peers_and_routes_go_and_changed_ones_are_updated() {
        let kernel = FakeKernel::default();
        let key = PrivateKey::generate().unwrap();
        apply(
            &kernel,
            &key,
            &[peer(2, &["10.42.1.0/24"]), peer(3, &["10.42.2.0/24"])],
        )
        .unwrap();

        let mut moved = peer(3, &["10.42.5.0/24"]);
        moved.endpoint = "192.168.1.33:4000".parse().unwrap();
        moved.preshared_key =
            Some(PresharedKey::derive(b"s", &moved.public_key, &moved.public_key).unwrap());
        // One peer removed, one updated: two device writes, two routes out, one in.
        assert_eq!(
            apply(&kernel, &key, std::slice::from_ref(&moved)).unwrap(),
            5
        );
        {
            let state = kernel.state();
            assert_eq!(state.device.peers.len(), 1);
            let current = &state.device.peers[0];
            assert_eq!(current.endpoint, Some(moved.endpoint));
            assert!(
                moved
                    .preshared_key
                    .as_ref()
                    .unwrap()
                    .matches(&current.preshared_key)
            );
            assert_eq!(current.allowed_ips, moved.allowed_ips);
        }
        assert_eq!(
            routes(&kernel),
            [("10.42.5.0/24".to_owned(), Some("10.42.0.1".to_owned()))]
        );
        assert_eq!(
            apply(&kernel, &key, std::slice::from_ref(&moved)).unwrap(),
            0
        );

        // The last peer leaves: the device stays, empty.
        assert_eq!(apply(&kernel, &key, &[]).unwrap(), 2);
        assert!(kernel.state().device.peers.is_empty());
        assert!(kernel.state().routes.is_empty());
    }

    #[test]
    fn drift_in_the_kernel_is_repaired() {
        let kernel = FakeKernel::default();
        let key = PrivateKey::generate().unwrap();
        let peers = [peer(2, &["10.42.1.0/24"])];
        apply(&kernel, &key, &peers).unwrap();
        {
            let mut state = kernel.state();
            state.link.as_mut().unwrap().up = false;
            state.device.listen_port = 1;
            state.routes[0].source = None;
            state.addresses.clear();
            state.device.peers[0]
                .allowed_ips
                .push("10.99.0.0/16".parse().unwrap());
        }
        assert_eq!(apply(&kernel, &key, &peers).unwrap(), 5);
        assert_eq!(apply(&kernel, &key, &peers).unwrap(), 0);
        let other = PrivateKey::generate().unwrap();
        assert_eq!(apply(&kernel, &other, &peers).unwrap(), 1);
    }
}
