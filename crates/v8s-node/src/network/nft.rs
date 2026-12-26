//! The agent's nftables table. Every change is one transaction fed to `nft -f -`; the text
//! is built from typed values only, so nothing in it can be mistaken for syntax.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use v8s_proxy::{TableId, open_files};

use super::cidr::{Cidr, Family};
use super::hostport::SandboxPorts;

pub(crate) const TABLE: &str = "v8s-node";
/// The tunnel interface of the node-to-node mesh.
pub(crate) const MESH_INTERFACE: &str = "v8s-wg";

/// Just before the service proxy's destination NAT, so that a host port wins over a node
/// port of the same number.
const HOST_PORT_PRIORITY: i32 = -101;
const SOURCE_NAT_PRIORITY: i32 = 100;
/// Before connection tracking.
const RAW_PRIORITY: i32 = -300;
const INPUT_PRIORITY: i32 = 0;
/// The interface group the host end of every pod's link is put into. Its name, `veth` and
/// something random, is one that links of other programs have too.
pub(crate) const POD_LINKS: u32 = 0x7638;

/// What the table holds for one address family.
pub(crate) struct Ruleset<'a> {
    pub family: Family,
    /// Whether pods have the links this node makes. Without them pods are known by their
    /// source addresses alone, and host ports and the way out are not this table's.
    pub own_links: bool,
    /// This node's pod ranges.
    pub pod_cidrs: &'a [Cidr],
    pub cluster_cidrs: &'a [Cidr],
    /// The addresses of every node of the cluster, of both families.
    pub node_addresses: &'a BTreeSet<IpAddr>,
    /// By sandbox id. `None` leaves the host port rules in the kernel as they are.
    pub host_ports: Option<&'a BTreeMap<String, SandboxPorts>>,
    /// TCP ports of this node that pods get no answer on.
    pub closed_to_pods: &'a [u16],
    /// Address and TCP port of what servers speak to each other at, where the cluster
    /// names it.
    pub control_tcp: &'a BTreeSet<(IpAddr, u16)>,
    /// Address and UDP port of every node's tunnel.
    pub control_udp: &'a BTreeSet<(IpAddr, u16)>,
    pub wireguard_port: u16,
    /// Where the container runtime serves streams, once it is known.
    pub runtime_streams: Option<SocketAddr>,
}

/// The table of `family` as nft names it.
pub(crate) fn table(family: Family) -> String {
    format!("{} {TABLE}", family_name(family).0)
}

/// The transaction that leaves no `table`, whether there was one or not.
pub(crate) fn delete_table(table: &str) -> String {
    format!("add table {table}\ndelete table {table}\n")
}

/// Leaves connections to `listener` where they go. The first address translation of a
/// connection is its last: one to the address it has already keeps every later one off,
/// the service proxy's included, where a mere `return` ends this chain alone.
fn stay_at(listener: SocketAddr) -> String {
    let (ip, _, _) = family_name(Family::of(&listener.ip()));
    let (address, port) = (listener.ip(), listener.port());
    let to = endpoint(address, port);
    format!("{ip} daddr {address} tcp dport {port} dnat to {to}")
}

/// Makes sure of the chain in which `table` translates addresses at `hook`.
fn nat_chain(table: &str, hook: &str) -> String {
    format!("add chain {table} {hook} {{ type nat hook {hook} priority {HOST_PORT_PRIORITY}; }}\n")
}

/// The transaction that keeps the runtime's streams while the table is still the one an
/// earlier agent left; the first [`Ruleset`] takes its place.
pub(crate) fn keep_runtime_streams(listener: SocketAddr) -> String {
    let table = table(Family::of(&listener.ip()));
    let chain = nat_chain(&table, "output");
    let stay = stay_at(listener);
    format!("add table {table}\n{chain}insert rule {table} output {stay}\n")
}

/// The whole table of an address family that has no pods: nothing but the runtime's
/// streams.
pub(crate) fn runtime_streams_alone(listener: SocketAddr) -> String {
    let mut out = delete_table(&table(Family::of(&listener.ip())));
    out.push_str(&keep_runtime_streams(listener));
    out
}

/// The transaction that has connections to `own_ports` stay on the node, whatever an
/// earlier agent and its service proxy left; the first [`Ruleset`] takes its place. Like
/// [`stay_at`] it settles the translation, so the proxy's table does not see them either.
pub(crate) fn keep_own_ports(family: Family, own_ports: &BTreeSet<u16>) -> String {
    let table = table(family);
    let (ip, _, _) = family_name(family);
    let ports: Vec<String> = own_ports.iter().map(u16::to_string).collect();
    let ports = ports.join(", ");
    let mut out = format!("add table {table}\n");
    for hook in ["prerouting", "output"] {
        out.push_str(&nat_chain(&table, hook));
        let _ = writeln!(
            out,
            "insert rule {table} {hook} fib daddr type local \
             meta l4proto {{ tcp, udp, sctp }} th dport {{ {ports} }} dnat to {ip} daddr"
        );
    }
    out
}

const fn family_name(family: Family) -> (&'static str, &'static str, &'static str) {
    match family {
        Family::V4 => ("ip", "127.0.0.0/8", "224.0.0.0/4"),
        Family::V6 => ("ip6", "::1/128", "ff00::/8"),
    }
}

fn endpoint(address: IpAddr, port: u16) -> String {
    match address {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// A sandbox id as a rule comment, or nothing when it is not plainly harmless.
fn comment(sandbox: &str) -> String {
    let harmless = (1..=64).contains(&sandbox.len())
        && sandbox
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if harmless {
        format!(" comment \"{sandbox}\"")
    } else {
        String::new()
    }
}

impl Ruleset<'_> {
    /// The transaction that brings the table to this state, whatever it held before.
    pub(crate) fn render(&self) -> String {
        let (ip, loopback, multicast) = family_name(self.family);
        let address_type = match self.family {
            Family::V4 => "ipv4_addr",
            Family::V6 => "ipv6_addr",
        };
        let table = format!("{ip} {TABLE}");
        let mesh = MESH_INTERFACE;
        let in_family = |cidr: &&Cidr| cidr.family() == self.family;
        let mut out = String::new();
        let mut line = |text: std::fmt::Arguments<'_>| {
            let _ = writeln!(out, "{text}");
        };
        line(format_args!("add table {table}"));
        for chain in ["host-ports", "host-port-hairpin"] {
            line(format_args!("add chain {table} {chain}"));
        }
        for (chain, kind, hook, priority) in [
            ("guard", "filter", "prerouting", RAW_PRIORITY),
            ("pod-input", "filter", "input", INPUT_PRIORITY),
            ("pod-forward", "filter", "forward", INPUT_PRIORITY),
            ("prerouting", "nat", "prerouting", HOST_PORT_PRIORITY),
            ("output", "nat", "output", HOST_PORT_PRIORITY),
            ("postrouting", "nat", "postrouting", SOURCE_NAT_PRIORITY),
        ] {
            line(format_args!(
                "add chain {table} {chain} {{ type {kind} hook {hook} priority {priority}; }}"
            ));
            line(format_args!("flush chain {table} {chain}"));
        }
        // Loopback addresses are routable on this node so that a host port bound to one
        // can be forwarded; nothing from outside may use that.
        line(format_args!(
            "add rule {table} guard iifname != \"lo\" {ip} daddr {loopback} drop"
        ));
        // A pod sends from the addresses routed to its link and from no other: policy
        // and the rules below tell pods by their source address.
        let specified = match self.family {
            Family::V4 => "",
            Family::V6 => "ip6 saddr != :: ",
        };
        if self.own_links {
            line(format_args!(
                "add rule {table} guard iifgroup {POD_LINKS} {specified}fib saddr . iif oif \
                 missing drop"
            ));
        }
        let from_pods: Vec<String> = if self.own_links {
            vec![format!("iifgroup {POD_LINKS}")]
        } else {
            let ranges = self.cluster_cidrs.iter().filter(in_family);
            ranges.map(|cidr| format!("{ip} saddr {cidr}")).collect()
        };
        let closed: Vec<String> = self.closed_to_pods.iter().map(u16::to_string).collect();
        let closed = closed.join(", ");
        for cidr in self.cluster_cidrs.iter().filter(in_family) {
            if !closed.is_empty() {
                line(format_args!(
                    "add rule {table} pod-input {ip} saddr {cidr} tcp dport {{ {closed} }} drop"
                ));
            }
            if self.own_links {
                line(format_args!(
                    "add rule {table} pod-input {ip} saddr {cidr} udp dport {} drop",
                    self.wireguard_port
                ));
            }
        }
        // A pod's packet to another node leaves with this node's address, so that node
        // cannot tell it from this node's own: what pods may not ask of a node is refused
        // here, after any service translation, whichever node it is for.
        let nodes: Vec<String> = self
            .node_addresses
            .iter()
            .filter(|address| Family::of(address) == self.family)
            .map(ToString::to_string)
            .collect();
        line(format_args!(
            "add set {table} nodes {{ type {address_type}; }}"
        ));
        line(format_args!("flush set {table} nodes"));
        if !nodes.is_empty() {
            line(format_args!(
                "add element {table} nodes {{ {} }}",
                nodes.join(", ")
            ));
        }
        for from_pods in &from_pods {
            if !closed.is_empty() {
                line(format_args!(
                    "add rule {table} pod-forward {from_pods} {ip} daddr @nodes tcp dport \
                     {{ {closed} }} drop"
                ));
            }
            line(format_args!(
                "add rule {table} pod-forward {from_pods} {ip} daddr @nodes udp dport {} drop",
                self.wireguard_port
            ));
        }
        // The same for the ports nodes and servers name themselves, which need not be this
        // node's own numbers.
        for (protocol, pairs) in [("tcp", self.control_tcp), ("udp", self.control_udp)] {
            let pairs: Vec<String> = pairs
                .iter()
                .filter(|(address, _)| Family::of(address) == self.family)
                .map(|(address, port)| format!("{address} . {port}"))
                .collect();
            line(format_args!(
                "add set {table} control-{protocol} {{ type {address_type} . inet_service; }}"
            ));
            line(format_args!("flush set {table} control-{protocol}"));
            if !pairs.is_empty() {
                line(format_args!(
                    "add element {table} control-{protocol} {{ {} }}",
                    pairs.join(", ")
                ));
            }
            for from_pods in &from_pods {
                line(format_args!(
                    "add rule {table} pod-forward {from_pods} {ip} daddr . {protocol} dport \
                     @control-{protocol} drop"
                ));
            }
        }
        if self.family == Family::V6 && self.own_links {
            // Link-local addresses are in no policy set; pods need them for neighbour
            // discovery only.
            line(format_args!(
                "add rule {table} pod-input iifgroup {POD_LINKS} ip6 saddr fe80::/10 \
                 meta l4proto != ipv6-icmp drop"
            ));
        } else if self.family == Family::V6 && !closed.is_empty() {
            // Nodes and servers do not reach each other at link-local addresses.
            line(format_args!(
                "add rule {table} pod-input ip6 saddr fe80::/10 tcp dport {{ {closed} }} drop"
            ));
        }
        if let Some(listener) = self.runtime_streams
            && Family::of(&listener.ip()) == self.family
        {
            line(format_args!(
                "add rule {table} output {}",
                stay_at(listener)
            ));
        }
        if !self.own_links {
            line(format_args!("flush chain {table} host-ports"));
            line(format_args!("flush chain {table} host-port-hairpin"));
            return out;
        }
        for chain in ["prerouting", "output"] {
            line(format_args!(
                "add rule {table} {chain} fib daddr type local jump host-ports"
            ));
        }
        line(format_args!(
            "add rule {table} postrouting jump host-port-hairpin"
        ));
        line(format_args!(
            "add rule {table} postrouting {ip} saddr {loopback} oifname != \"lo\" masquerade"
        ));
        let mut inside = vec![multicast.to_owned()];
        inside.extend(
            self.cluster_cidrs
                .iter()
                .filter(in_family)
                .map(ToString::to_string),
        );
        let inside = inside.join(", ");
        for pod_cidr in self.pod_cidrs.iter().filter(in_family) {
            line(format_args!(
                "add rule {table} postrouting {ip} saddr {pod_cidr} {ip} daddr != {{ {inside} }} \
                 oifname != \"{mesh}\" masquerade"
            ));
        }
        let Some(host_ports) = self.host_ports else {
            return out;
        };
        line(format_args!("flush chain {table} host-ports"));
        line(format_args!("flush chain {table} host-port-hairpin"));
        let mut any_address = Vec::new();
        for (sandbox, entry) in host_ports {
            let Some(pod_ip) = entry
                .pod_ips
                .iter()
                .find(|address| Family::of(address) == self.family)
            else {
                continue;
            };
            let comment = comment(sandbox);
            let mut forwarded = false;
            for port in &entry.ports {
                let protocol = port.protocol.nft();
                let to = endpoint(*pod_ip, port.container_port);
                let rule = match port.host_ip {
                    Some(host_ip) if Family::of(&host_ip) != self.family => continue,
                    Some(host_ip) => format!(
                        "add rule {table} host-ports {ip} daddr {host_ip} {protocol} dport {} \
                         dnat to {to}{comment}",
                        port.host_port
                    ),
                    None => {
                        any_address.push(format!(
                            "add rule {table} host-ports {protocol} dport {} dnat to {to}{comment}",
                            port.host_port
                        ));
                        forwarded = true;
                        continue;
                    }
                };
                forwarded = true;
                line(format_args!("{rule}"));
            }
            if forwarded {
                // A pod reaching itself through its host port must not see its own
                // address as the source.
                line(format_args!(
                    "add rule {table} host-port-hairpin {ip} saddr {pod_ip} {ip} daddr {pod_ip} \
                     masquerade{comment}"
                ));
            }
        }
        // A port bound to one address wins over the same port bound to all.
        for rule in any_address {
            line(format_args!("{rule}"));
        }
        out
    }
}

pub(crate) type Applying<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

/// Hands a transaction to the kernel: all of it takes effect, or none.
pub(crate) trait Nft: Send + Sync {
    fn apply<'a>(&'a self, script: &'a str) -> Applying<'a>;

    /// Which table the kernel has under `table`, a family and a name.
    fn table(&self, table: &str) -> TableId;
}

/// Time `nft` has for one transaction; it is killed after that.
const NFT_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether it is open what the kernel has after a transaction, and `before` whether it was
/// before: one that timed out may have been taken, one that was refused changed nothing.
pub(crate) fn is_in_doubt(before: bool, applied: &io::Result<()>) -> bool {
    match applied {
        Ok(()) => false,
        Err(error) => before || error.kind() == io::ErrorKind::TimedOut,
    }
}

/// The `nft` program on the agent's search path.
pub(crate) struct NftCommand;

impl Nft for NftCommand {
    fn apply<'a>(&'a self, script: &'a str) -> Applying<'a> {
        Box::pin(feed("nft", script, NFT_TIMEOUT))
    }

    fn table(&self, table: &str) -> TableId {
        TableId::read(table)
    }
}

/// Has `program` read `script` as `nft` reads a transaction, and waits for it at most
/// `limit`.
async fn feed(program: &str, script: &str, limit: Duration) -> io::Result<()> {
    let mut command = tokio::process::Command::new(program);
    crate::passed::hide_from(command.as_std_mut());
    let mut child = command
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    open_files::give_back(child.id());
    let finished = async {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes()).await?;
        }
        child.wait_with_output().await
    };
    // Dropping the child at the deadline kills it.
    let output = tokio::time::timeout(limit, finished).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{program} did not finish within {limit:?}"),
        )
    })??;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::{Applying, BTreeMap, Nft, TableId, io};

    #[derive(Default)]
    struct Tables {
        numbers: BTreeMap<String, u64>,
        last: u64,
    }

    /// Keeps the transactions it is given, and which tables they leave.
    #[derive(Default)]
    pub(crate) struct Recorded {
        pub scripts: Mutex<Vec<String>>,
        pub fail: AtomicBool,
        /// Takes a transaction and never says so.
        pub hang: AtomicBool,
        tables: Mutex<Tables>,
    }

    impl Recorded {
        /// What `nft flush ruleset` does.
        pub(crate) fn flush(&self) {
            self.tables.lock().unwrap().numbers.clear();
        }

        pub(crate) fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.scripts.lock().unwrap())
        }
    }

    impl Nft for Recorded {
        fn apply<'a>(&'a self, script: &'a str) -> Applying<'a> {
            Box::pin(async move {
                if self.fail.load(Ordering::Relaxed) {
                    return Err(io::Error::other("refused"));
                }
                {
                    let mut tables = self.tables.lock().unwrap();
                    for line in script.lines() {
                        if let Some(table) = line.strip_prefix("delete table ") {
                            tables.numbers.remove(table);
                        } else if let Some(table) = line.strip_prefix("add table ")
                            && !tables.numbers.contains_key(table)
                        {
                            tables.last += 1;
                            let number = tables.last;
                            tables.numbers.insert(table.to_owned(), number);
                        }
                    }
                }
                self.scripts.lock().unwrap().push(script.to_owned());
                if self.hang.load(Ordering::Relaxed) {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }

        fn table(&self, table: &str) -> TableId {
            match self.tables.lock().unwrap().numbers.get(table) {
                Some(number) => TableId::Handle(*number),
                None => TableId::Absent,
            }
        }
    }

    impl Nft for Arc<Recorded> {
        fn apply<'a>(&'a self, script: &'a str) -> Applying<'a> {
            (**self).apply(script)
        }

        fn table(&self, table: &str) -> TableId {
            (**self).table(table)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::hostport::{HostPort, Protocol};
    use super::*;

    /// Whether the process has ended, reaped or not.
    fn ended(pid: &str) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit(") ")
                .next()
                .is_some_and(|rest| rest.starts_with('Z')),
            Err(_) => true,
        }
    }

    #[tokio::test]
    async fn program_that_does_not_finish_is_killed_at_its_deadline() {
        let noted = std::env::temp_dir().join(format!("v8s-nft-pid-{}", std::process::id()));
        // The shell reads the script as nft reads a transaction: `-f -`.
        let script = format!("echo $$ > {}; exec sleep 600\n", noted.display());
        let began = std::time::Instant::now();
        let error = feed("sh", &script, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < Duration::from_secs(30));
        let pid = std::fs::read_to_string(&noted).unwrap();
        std::fs::remove_file(&noted).unwrap();
        for _ in 0..100 {
            if ended(pid.trim()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("process {pid} outlived its deadline");
    }

    #[tokio::test]
    async fn program_that_fails_is_reported_with_what_it_said() {
        let error = feed("sh", "echo broken >&2; exit 3\n", Duration::from_secs(30))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "sh: broken");
        feed("sh", "exit 0\n", Duration::from_secs(30))
            .await
            .unwrap();
    }

    fn cidrs(texts: &[&str]) -> Vec<Cidr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    fn sandbox(ips: &[&str], ports: &[(Protocol, Option<&str>, u16, u16)]) -> SandboxPorts {
        SandboxPorts {
            pod_ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            ports: ports
                .iter()
                .map(|(protocol, host_ip, host_port, container_port)| HostPort {
                    protocol: *protocol,
                    host_ip: host_ip.map(|ip| ip.parse().unwrap()),
                    host_port: *host_port,
                    container_port: *container_port,
                })
                .collect(),
        }
    }

    fn control_tcp() -> BTreeSet<(IpAddr, u16)> {
        [("192.168.1.9", 7443), ("fd00::9", 7443)]
            .map(|(address, port)| (address.parse().unwrap(), port))
            .into()
    }

    fn control_udp() -> BTreeSet<(IpAddr, u16)> {
        [("192.168.1.2".parse().unwrap(), 51821)].into()
    }

    fn nodes() -> BTreeSet<IpAddr> {
        ["192.168.1.2", "192.168.1.3", "fd00::2"]
            .iter()
            .map(|address| address.parse().unwrap())
            .collect()
    }

    const BASE: &str = r#"add table ip v8s-node
add chain ip v8s-node host-ports
add chain ip v8s-node host-port-hairpin
add chain ip v8s-node guard { type filter hook prerouting priority -300; }
flush chain ip v8s-node guard
add chain ip v8s-node pod-input { type filter hook input priority 0; }
flush chain ip v8s-node pod-input
add chain ip v8s-node pod-forward { type filter hook forward priority 0; }
flush chain ip v8s-node pod-forward
add chain ip v8s-node prerouting { type nat hook prerouting priority -101; }
flush chain ip v8s-node prerouting
add chain ip v8s-node output { type nat hook output priority -101; }
flush chain ip v8s-node output
add chain ip v8s-node postrouting { type nat hook postrouting priority 100; }
flush chain ip v8s-node postrouting
add rule ip v8s-node guard iifname != "lo" ip daddr 127.0.0.0/8 drop
add rule ip v8s-node guard iifgroup 30264 fib saddr . iif oif missing drop
add rule ip v8s-node pod-input ip saddr 10.42.0.0/16 tcp dport { 6444, 7000 } drop
add rule ip v8s-node pod-input ip saddr 10.42.0.0/16 udp dport 51820 drop
add set ip v8s-node nodes { type ipv4_addr; }
flush set ip v8s-node nodes
add element ip v8s-node nodes { 192.168.1.2, 192.168.1.3 }
add rule ip v8s-node pod-forward iifgroup 30264 ip daddr @nodes tcp dport { 6444, 7000 } drop
add rule ip v8s-node pod-forward iifgroup 30264 ip daddr @nodes udp dport 51820 drop
add set ip v8s-node control-tcp { type ipv4_addr . inet_service; }
flush set ip v8s-node control-tcp
add element ip v8s-node control-tcp { 192.168.1.9 . 7443 }
add rule ip v8s-node pod-forward iifgroup 30264 ip daddr . tcp dport @control-tcp drop
add set ip v8s-node control-udp { type ipv4_addr . inet_service; }
flush set ip v8s-node control-udp
add element ip v8s-node control-udp { 192.168.1.2 . 51821 }
add rule ip v8s-node pod-forward iifgroup 30264 ip daddr . udp dport @control-udp drop
add rule ip v8s-node prerouting fib daddr type local jump host-ports
add rule ip v8s-node output fib daddr type local jump host-ports
add rule ip v8s-node postrouting jump host-port-hairpin
add rule ip v8s-node postrouting ip saddr 127.0.0.0/8 oifname != "lo" masquerade
add rule ip v8s-node postrouting ip saddr 10.42.3.0/24 ip daddr != { 224.0.0.0/4, 10.42.0.0/16 } oifname != "v8s-wg" masquerade
"#;

    #[test]
    fn masquerades_pod_traffic_that_leaves_the_cluster() {
        let pod = cidrs(&["10.42.3.0/24", "fd00:42:0:3::/64"]);
        let cluster = cidrs(&["10.42.0.0/16", "fd00:42::/48"]);
        let nodes = nodes();
        let ruleset = Ruleset {
            family: Family::V4,
            own_links: true,
            pod_cidrs: &pod,
            cluster_cidrs: &cluster,
            host_ports: None,
            node_addresses: &nodes,
            closed_to_pods: &[6444, 7000],
            control_tcp: &control_tcp(),
            control_udp: &control_udp(),
            wireguard_port: 51820,
            runtime_streams: None,
        };
        assert_eq!(ruleset.render(), BASE);
        let v6 = Ruleset {
            family: Family::V6,
            ..ruleset
        }
        .render();
        assert!(v6.contains(
            "add rule ip6 v8s-node postrouting ip6 saddr fd00:42:0:3::/64 ip6 daddr != \
             { ff00::/8, fd00:42::/48 } oifname != \"v8s-wg\" masquerade\n"
        ));
        assert!(v6.contains("iifname != \"lo\" ip6 daddr ::1/128 drop\n"));
        assert!(v6.contains(
            "add rule ip6 v8s-node guard iifgroup 30264 ip6 saddr != :: fib saddr . iif oif \
             missing drop\n"
        ));
        assert!(v6.contains(
            "add rule ip6 v8s-node pod-input ip6 saddr fd00:42::/48 tcp dport { 6444, 7000 } drop\n"
        ));
        assert!(v6.contains(
            "add set ip6 v8s-node nodes { type ipv6_addr; }\nflush set ip6 v8s-node nodes\n\
             add element ip6 v8s-node nodes { fd00::2 }\n\
             add rule ip6 v8s-node pod-forward iifgroup 30264 ip6 daddr @nodes tcp dport \
             { 6444, 7000 } drop\n"
        ));
        assert!(v6.contains(
            "add rule ip6 v8s-node pod-input iifgroup 30264 ip6 saddr fe80::/10 meta l4proto \
             != ipv6-icmp drop\n"
        ));
        assert!(v6.contains(
            "add element ip6 v8s-node control-tcp { fd00::9 . 7443 }\n\
             add rule ip6 v8s-node pod-forward iifgroup 30264 ip6 daddr . tcp dport \
             @control-tcp drop\n"
        ));
        assert!(!v6.contains("add element ip6 v8s-node control-udp"));
        assert!(!v6.contains("10.42"));
    }

    #[test]
    fn over_links_of_others_only_what_is_closed_to_pods_stays() {
        let cluster = cidrs(&["10.42.0.0/16", "fd00:42::/48"]);
        let host_ports = BTreeMap::from([(
            "aaa1".to_owned(),
            sandbox(&["10.42.3.5"], &[(Protocol::Tcp, None, 8080, 80)]),
        )]);
        let rules = |family| {
            Ruleset {
                family,
                own_links: false,
                pod_cidrs: &cidrs(&["10.42.3.0/24", "fd00:42:0:3::/64"]),
                cluster_cidrs: &cluster,
                host_ports: Some(&host_ports),
                node_addresses: &nodes(),
                closed_to_pods: &[6444, 10250],
                control_tcp: &control_tcp(),
                control_udp: &control_udp(),
                wireguard_port: 51820,
                runtime_streams: Some("127.0.0.1:40001".parse().unwrap()),
            }
            .render()
            .lines()
            .filter_map(|line| line.strip_prefix("add rule "))
            .map(str::to_owned)
            .collect::<Vec<_>>()
        };
        assert_eq!(
            rules(Family::V4),
            [
                "ip v8s-node guard iifname != \"lo\" ip daddr 127.0.0.0/8 drop",
                "ip v8s-node pod-input ip saddr 10.42.0.0/16 tcp dport { 6444, 10250 } drop",
                "ip v8s-node pod-forward ip saddr 10.42.0.0/16 ip daddr @nodes tcp dport { 6444, 10250 } drop",
                "ip v8s-node pod-forward ip saddr 10.42.0.0/16 ip daddr @nodes udp dport 51820 drop",
                "ip v8s-node pod-forward ip saddr 10.42.0.0/16 ip daddr . tcp dport @control-tcp drop",
                "ip v8s-node pod-forward ip saddr 10.42.0.0/16 ip daddr . udp dport @control-udp drop",
                "ip v8s-node output ip daddr 127.0.0.1 tcp dport 40001 dnat to 127.0.0.1:40001",
            ]
        );
        assert_eq!(
            rules(Family::V6),
            [
                "ip6 v8s-node guard iifname != \"lo\" ip6 daddr ::1/128 drop",
                "ip6 v8s-node pod-input ip6 saddr fd00:42::/48 tcp dport { 6444, 10250 } drop",
                "ip6 v8s-node pod-forward ip6 saddr fd00:42::/48 ip6 daddr @nodes tcp dport { 6444, 10250 } drop",
                "ip6 v8s-node pod-forward ip6 saddr fd00:42::/48 ip6 daddr @nodes udp dport 51820 drop",
                "ip6 v8s-node pod-forward ip6 saddr fd00:42::/48 ip6 daddr . tcp dport @control-tcp drop",
                "ip6 v8s-node pod-forward ip6 saddr fd00:42::/48 ip6 daddr . udp dport @control-udp drop",
                "ip6 v8s-node pod-input ip6 saddr fe80::/10 tcp dport { 6444, 10250 } drop",
            ]
        );
    }

    #[test]
    fn forwards_host_ports_with_specific_addresses_first() {
        let pod = cidrs(&["10.42.3.0/24"]);
        let cluster = cidrs(&["10.42.0.0/16"]);
        let nodes = nodes();
        let host_ports = BTreeMap::from([
            (
                "aaa1".to_owned(),
                sandbox(
                    &["10.42.3.5", "fd00:42:0:3::5"],
                    &[
                        (Protocol::Tcp, None, 8080, 80),
                        (Protocol::Tcp, Some("127.0.0.1"), 8081, 80),
                    ],
                ),
            ),
            (
                "bbb2".to_owned(),
                sandbox(
                    &["10.42.3.6"],
                    &[
                        (Protocol::Tcp, Some("192.168.1.7"), 8080, 8080),
                        (Protocol::Udp, Some("192.168.1.7"), 8080, 8080),
                        (Protocol::Sctp, Some("fd00::7"), 9, 9),
                    ],
                ),
            ),
            (
                "ccc3".to_owned(),
                sandbox(&["fd00:42:0:3::7"], &[(Protocol::Tcp, None, 1, 1)]),
            ),
            ("ddd4".to_owned(), sandbox(&["10.42.3.8"], &[])),
        ]);
        let ruleset = Ruleset {
            family: Family::V4,
            own_links: true,
            pod_cidrs: &pod,
            cluster_cidrs: &cluster,
            host_ports: Some(&host_ports),
            node_addresses: &nodes,
            closed_to_pods: &[6444, 7000],
            control_tcp: &control_tcp(),
            control_udp: &control_udp(),
            wireguard_port: 51820,
            runtime_streams: None,
        };
        let expected = format!(
            "{BASE}{}",
            r#"flush chain ip v8s-node host-ports
flush chain ip v8s-node host-port-hairpin
add rule ip v8s-node host-ports ip daddr 127.0.0.1 tcp dport 8081 dnat to 10.42.3.5:80 comment "aaa1"
add rule ip v8s-node host-port-hairpin ip saddr 10.42.3.5 ip daddr 10.42.3.5 masquerade comment "aaa1"
add rule ip v8s-node host-ports ip daddr 192.168.1.7 tcp dport 8080 dnat to 10.42.3.6:8080 comment "bbb2"
add rule ip v8s-node host-ports ip daddr 192.168.1.7 udp dport 8080 dnat to 10.42.3.6:8080 comment "bbb2"
add rule ip v8s-node host-port-hairpin ip saddr 10.42.3.6 ip daddr 10.42.3.6 masquerade comment "bbb2"
add rule ip v8s-node host-ports tcp dport 8080 dnat to 10.42.3.5:80 comment "aaa1"
"#
        );
        assert_eq!(ruleset.render(), expected);
        let v6 = Ruleset {
            family: Family::V6,
            ..ruleset
        }
        .render();
        assert!(!v6.contains("sctp"));
        assert!(v6.contains(
            "add rule ip6 v8s-node host-ports tcp dport 8080 dnat to [fd00:42:0:3::5]:80 comment \"aaa1\"\n"
        ));
        assert!(v6.contains(
            "add rule ip6 v8s-node host-ports tcp dport 1 dnat to [fd00:42:0:3::7]:1 comment \"ccc3\"\n"
        ));
    }

    #[test]
    fn connections_to_the_runtime_are_settled_before_any_host_port() {
        let (nodes, host_ports) = (
            nodes(),
            BTreeMap::from([(
                "aaa1".to_owned(),
                sandbox(&["10.42.3.5"], &[(Protocol::Tcp, None, 40001, 80)]),
            )]),
        );
        let rules = |family, listener: &str| {
            Ruleset {
                family,
                own_links: true,
                pod_cidrs: &[],
                cluster_cidrs: &[],
                host_ports: Some(&host_ports),
                node_addresses: &nodes,
                closed_to_pods: &[],
                control_tcp: &control_tcp(),
                control_udp: &control_udp(),
                wireguard_port: 51820,
                runtime_streams: Some(listener.parse().unwrap()),
            }
            .render()
        };
        let in_chain = |script: &str, chain: &str| -> Vec<String> {
            script
                .lines()
                .filter_map(|line| line.split_once(&format!("v8s-node {chain} ")))
                .map(|(_, rule)| rule.to_owned())
                .filter(|rule| !rule.starts_with('{'))
                .collect()
        };
        let script = rules(Family::V4, "127.0.0.1:40001");
        assert_eq!(
            in_chain(&script, "output"),
            [
                "ip daddr 127.0.0.1 tcp dport 40001 dnat to 127.0.0.1:40001",
                "fib daddr type local jump host-ports",
            ]
        );
        // From elsewhere the pod has the port, as it asked.
        assert_eq!(
            in_chain(&script, "prerouting"),
            ["fib daddr type local jump host-ports"]
        );
        assert!(script.contains("host-ports tcp dport 40001 dnat to 10.42.3.5:80"));
        assert!(!rules(Family::V6, "127.0.0.1:40001").contains("40001"));
        assert!(rules(Family::V6, "[::1]:40001").contains(
            "add rule ip6 v8s-node output ip6 daddr ::1 tcp dport 40001 dnat to [::1]:40001\n"
        ));
    }

    #[test]
    fn nothing_untrusted_reaches_the_script_as_syntax() {
        let pod = cidrs(&["10.42.3.0/24"]);
        let nodes = nodes();
        let hostile = [
            "x\"; flush ruleset; #",
            "a\nadd rule ip v8s-node guard drop",
            "id with space",
            "{}",
            &"a".repeat(65),
            "",
        ];
        let host_ports: BTreeMap<String, SandboxPorts> = hostile
            .iter()
            .map(|id| {
                (
                    (*id).to_owned(),
                    sandbox(&["10.42.3.5"], &[(Protocol::Tcp, None, 80, 80)]),
                )
            })
            .collect();
        let script = Ruleset {
            family: Family::V4,
            own_links: true,
            pod_cidrs: &pod,
            cluster_cidrs: &[],
            host_ports: Some(&host_ports),
            node_addresses: &nodes,
            closed_to_pods: &[6444, 7000],
            control_tcp: &control_tcp(),
            control_udp: &control_udp(),
            wireguard_port: 51820,
            runtime_streams: None,
        }
        .render();
        assert!(!script.contains("flush ruleset"));
        assert!(!script.contains("comment"));
        let allowed = |c: char| c.is_ascii_alphanumeric() || " \n\"{}.,:;/!=-_*@".contains(c);
        assert!(script.chars().all(allowed), "{script}");
        assert_eq!(
            script
                .lines()
                .filter(|l| l.contains(" host-ports tcp dport 80 "))
                .count(),
            hostile.len()
        );
        for line in script.lines() {
            assert!(
                [
                    "add table ",
                    "add chain ",
                    "add rule ",
                    "flush chain ",
                    "add set ",
                    "flush set ",
                    "add element ",
                ]
                .iter()
                .any(|start| line.starts_with(start)),
                "{line}"
            );
            assert_eq!(line.matches('"').count() % 2, 0, "{line}");
        }
    }
}
