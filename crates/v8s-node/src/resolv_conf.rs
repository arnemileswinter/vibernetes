//! Which resolver configuration of the machine pods can inherit. The usual file names
//! a resolver on a loopback address where a local stub such as systemd-resolved runs;
//! no pod reaches that, so the file the stub itself reads its upstream resolvers from
//! is taken instead.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use crate::pod::dns::parse_resolv_conf;

/// The files tried, in this order, below the root of the host.
const CANDIDATES: [&str; 2] = ["etc/resolv.conf", "run/systemd/resolve/resolv.conf"];

/// Whether a pod can reach a resolver at this address: not when it means the machine
/// itself or one link of it.
fn reachable_from_pods(address: IpAddr) -> bool {
    let link_local = match address {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    !(address.is_loopback() || address.is_unspecified() || address.is_multicast() || link_local)
}

/// Whether the file names at least one resolver and only resolvers pods can reach.
fn usable(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let Ok(config) = parse_resolv_conf(&bytes) else {
        return false;
    };
    !config.servers.is_empty()
        && config
            .servers
            .iter()
            .all(|server| server.parse::<IpAddr>().is_ok_and(reachable_from_pods))
}

/// The first resolver configuration below `host_root` that pods can inherit, `None`
/// when the machine has none. Nothing is made up in its place.
#[must_use]
pub fn locate(host_root: &Path) -> Option<PathBuf> {
    CANDIDATES
        .iter()
        .map(|candidate| host_root.join(candidate))
        .find(|path| usable(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("v8s-resolv-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        for (path, content) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        root
    }

    #[test]
    fn the_stub_resolver_gives_way_to_its_upstreams() {
        let upstream = "run/systemd/resolve/resolv.conf";
        let plain = host("plain", &[("etc/resolv.conf", "nameserver 192.0.2.53\n")]);
        assert_eq!(locate(&plain), Some(plain.join("etc/resolv.conf")));

        let stub = host(
            "stub",
            &[
                ("etc/resolv.conf", "nameserver 127.0.0.53\noptions edns0\n"),
                (upstream, "nameserver 192.0.2.1\nnameserver 2001:db8::1\n"),
            ],
        );
        assert_eq!(locate(&stub), Some(stub.join(upstream)));

        // One loopback resolver among others spoils the file.
        let mixed = host(
            "mixed",
            &[("etc/resolv.conf", "nameserver 192.0.2.53\nnameserver ::1\n")],
        );
        assert_eq!(locate(&mixed), None);

        // Nothing usable: nothing is made up.
        let none = host(
            "none",
            &[
                ("etc/resolv.conf", "nameserver 127.0.0.53\n"),
                (upstream, "search example.org\n"),
            ],
        );
        assert_eq!(locate(&none), None);
        assert_eq!(locate(&host("empty", &[])), None);
        for root in [plain, stub, mixed, none] {
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn resolvers_of_the_machine_itself_are_not_for_pods() {
        for address in [
            "127.0.0.53",
            "::1",
            "0.0.0.0",
            "169.254.1.1",
            "fe80::1",
            "224.0.0.1",
        ] {
            assert!(!reachable_from_pods(address.parse().unwrap()), "{address}");
        }
        for address in ["192.168.1.1", "10.0.0.2", "2001:db8::53", "fd00::53"] {
            assert!(reachable_from_pods(address.parse().unwrap()), "{address}");
        }
    }
}
