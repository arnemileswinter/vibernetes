//! The proxy's nftables table as data, and its text form for `nft -f -`.
//!
//! Everything that reaches the script is typed: addresses, ports and protocols are rendered
//! from parsed values, and the only free-form strings are [`Name`] and [`Comment`], which
//! cannot be constructed from characters that mean anything to the nft grammar.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

pub const TABLE: &str = "v8s-proxy";

const NAME_MAX: usize = 255;
const COMMENT_MAX: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    #[must_use]
    pub const fn of(ip: &IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub(crate) const fn nft(self) -> &'static str {
        match self {
            Self::V4 => "ip",
            Self::V6 => "ip6",
        }
    }

    const fn addr_type(self) -> &'static str {
        match self {
            Self::V4 => "ipv4_addr",
            Self::V6 => "ipv6_addr",
        }
    }

    pub(crate) const fn loopback(self) -> Cidr {
        match self {
            Self::V4 => Cidr {
                addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                prefix: 8,
            },
            Self::V6 => Cidr {
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                prefix: 128,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
}

impl Protocol {
    /// From the API's spelling; an unset protocol is TCP.
    #[must_use]
    pub fn from_api(s: Option<&str>) -> Option<Self> {
        match s {
            None | Some("TCP") => Some(Self::Tcp),
            Some("UDP") => Some(Self::Udp),
            Some("SCTP") => Some(Self::Sctp),
            Some(_) => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }
}

/// A network in canonical form: host bits are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let addr = match addr {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix.min(32)));
                (prefix <= 32)
                    .then(|| IpAddr::V4(Ipv4Addr::from(a.to_bits() & mask.unwrap_or(0))))?
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix.min(128)));
                (prefix <= 128)
                    .then(|| IpAddr::V6(Ipv6Addr::from(a.to_bits() & mask.unwrap_or(0))))?
            }
        };
        Some(Self { addr, prefix })
    }

    /// Parses `address/prefix`, ignoring surrounding whitespace.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = s.trim().split_once('/')?;
        Self::new(addr.parse().ok()?, prefix.parse().ok()?)
    }

    #[must_use]
    pub const fn host(addr: IpAddr) -> Self {
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, prefix }
    }

    #[must_use]
    pub const fn family(&self) -> Family {
        Family::of(&self.addr)
    }

    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.prefix == 0
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        Self::new(ip, self.prefix).is_some_and(|net| net.addr == self.addr)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::host(self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

const fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/')
}

/// The name of a chain, set or map: a bare nft identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Arc<str>);

impl Name {
    /// `None` unless `s` starts with a letter, consists of letters, digits and `-_./`, and
    /// fits the kernel's name length.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        let valid = s.len() <= NAME_MAX
            && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && s.bytes().all(name_byte);
        valid.then(|| Self(s.into()))
    }

    #[must_use]
    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Text for a quoted nft comment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Comment(Box<str>);

impl Comment {
    /// Cut to the kernel's comment length. `None` when `s` holds anything but letters,
    /// digits and `-_./:`.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        s.bytes()
            .all(|b| name_byte(b) || b == b':')
            .then(|| Self(s[..s.len().min(COMMENT_MAX)].into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainType {
    Filter,
    Nat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
}

/// Standard priorities, so that tables of other components order themselves against ours
/// by the usual names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// Before destination NAT: sees the service address.
    BeforeDstnat,
    Dstnat,
    Filter,
    Srcnat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseChain {
    pub chain_type: ChainType,
    pub hook: Hook,
    pub priority: Priority,
}

impl fmt::Display for BaseChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let chain_type = match self.chain_type {
            ChainType::Filter => "filter",
            ChainType::Nat => "nat",
        };
        let hook = match self.hook {
            Hook::Prerouting => "prerouting",
            Hook::Input => "input",
            Hook::Forward => "forward",
            Hook::Output => "output",
            Hook::Postrouting => "postrouting",
        };
        // As numbers: nft knows the names only in some hooks (`dstnat` not in output).
        let priority = match self.priority {
            Priority::BeforeDstnat => -110,
            Priority::Dstnat => -100,
            Priority::Filter => 0,
            Priority::Srcnat => 100,
        };
        write!(
            f,
            "{{ type {chain_type} hook {hook} priority {priority} ; }}"
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    CtStateNew,
    CtStatusDnat,
    Daddr {
        negate: bool,
        net: Cidr,
    },
    DaddrIn(Vec<Cidr>),
    DaddrInSet(Name),
    Saddr {
        negate: bool,
        net: Cidr,
    },
    SaddrNotIn(Vec<Cidr>),
    SaddrInSet(Name),
    FibDaddrLocal,
    FibSaddrLocal,
    L4Proto(Protocol),
    /// Source and destination are the same endpoint: a pod reached itself through a service.
    Hairpin(Name),
    /// Remembers the source address in an affinity set, restarting its timeout.
    UpdateAffinity(Name),
    MarkMasquerade,
    /// Matches marked packets and clears the mark.
    TakeMasqueradeMark,
    Masquerade,
    /// Looks up destination address, protocol and port in a verdict map.
    DispatchDest(Name),
    /// Looks up protocol and destination port in a verdict map.
    DispatchPort(Name),
    Jump(Name),
    Goto(Name),
    Drop,
    Reject,
    Dnat(SocketAddr),
    DnatRandom(Vec<SocketAddr>),
    GotoRandom(Vec<Name>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub stmts: Vec<Stmt>,
    pub comment: Option<&'static str>,
}

impl Rule {
    /// The chains this rule sends packets to.
    pub fn chains(&self) -> impl Iterator<Item = &Name> {
        self.stmts.iter().flat_map(|stmt| match stmt {
            Stmt::Jump(chain) | Stmt::Goto(chain) => std::slice::from_ref(chain),
            Stmt::GotoRandom(chains) => chains.as_slice(),
            _ => &[],
        })
    }

    /// The verdict maps this rule looks into.
    pub fn maps(&self) -> impl Iterator<Item = &Name> {
        self.stmts.iter().filter_map(|stmt| match stmt {
            Stmt::DispatchDest(map) | Stmt::DispatchPort(map) => Some(map),
            _ => None,
        })
    }

    /// The sets this rule looks into or writes to.
    pub fn sets(&self) -> impl Iterator<Item = &Name> {
        self.stmts.iter().filter_map(|stmt| match stmt {
            Stmt::DaddrInSet(set)
            | Stmt::SaddrInSet(set)
            | Stmt::Hairpin(set)
            | Stmt::UpdateAffinity(set) => Some(set),
            _ => None,
        })
    }

    #[must_use]
    pub const fn new(stmts: Vec<Stmt>) -> Self {
        Self {
            stmts,
            comment: None,
        }
    }

    #[must_use]
    pub const fn commented(stmts: Vec<Stmt>, comment: &'static str) -> Self {
        Self {
            stmts,
            comment: Some(comment),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chain {
    pub base: Option<BaseChain>,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Addr(IpAddr),
    Dest(IpAddr, Protocol, u16),
    Port(Protocol, u16),
    /// An endpoint as both source and destination.
    Hairpin(IpAddr, Protocol, u16),
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Addr(ip) => write!(f, "{ip}"),
            Self::Dest(ip, protocol, port) => write!(f, "{ip} . {} . {port}", protocol.as_str()),
            Self::Port(protocol, port) => write!(f, "{} . {port}", protocol.as_str()),
            Self::Hairpin(ip, protocol, port) => {
                write!(f, "{ip} . {ip} . {} . {port}", protocol.as_str())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKind {
    Addrs,
    Hairpins,
    /// Filled by the kernel from rules; the model never lists its elements.
    Affinity {
        timeout_seconds: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    pub kind: SetKind,
    pub elements: BTreeSet<Key>,
}

impl Set {
    #[must_use]
    pub const fn new(kind: SetKind) -> Self {
        Self {
            kind,
            elements: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    Dest,
    Port,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Goto(Name),
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub verdict: Verdict,
    pub comment: Option<Comment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictMap {
    pub kind: MapKind,
    pub elements: BTreeMap<Key, Entry>,
}

impl VerdictMap {
    #[must_use]
    pub const fn new(kind: MapKind) -> Self {
        Self {
            kind,
            elements: BTreeMap::new(),
        }
    }
}

/// The whole table for one address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ruleset {
    pub family: Family,
    pub mark: u32,
    pub chains: BTreeMap<Name, Chain>,
    pub sets: BTreeMap<Name, Set>,
    pub maps: BTreeMap<Name, VerdictMap>,
}

impl Ruleset {
    #[must_use]
    pub const fn new(family: Family, mark: u32) -> Self {
        Self {
            family,
            mark,
            chains: BTreeMap::new(),
            sets: BTreeMap::new(),
            maps: BTreeMap::new(),
        }
    }
}

/// One nft command. A sequence of them is a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op<'a> {
    AddTable,
    DeleteTable,
    AddChain(&'a Name, Option<BaseChain>),
    FlushChain(&'a Name),
    DeleteChain(&'a Name),
    AddRule(&'a Name, &'a Rule),
    AddSet(&'a Name, SetKind),
    FlushSet(&'a Name),
    DeleteSet(&'a Name),
    AddMap(&'a Name, MapKind),
    FlushMap(&'a Name),
    DeleteMap(&'a Name),
    AddSetElements(&'a Name, Vec<&'a Key>),
    DeleteSetElements(&'a Name, Vec<&'a Key>),
    AddMapElements(&'a Name, Vec<(&'a Key, &'a Entry)>),
    DeleteMapElements(&'a Name, Vec<&'a Key>),
}

/// Renders a transaction for `nft -f -`.
#[must_use]
pub fn render(family: Family, mark: u32, ops: &[Op<'_>]) -> String {
    let mut out = String::new();
    let mut writer = Writer {
        out: &mut out,
        family,
        mark,
    };
    for op in ops {
        // Writing to a String cannot fail.
        let _ = writer.op(op);
    }
    out
}

struct Writer<'a> {
    out: &'a mut String,
    family: Family,
    mark: u32,
}

impl Writer<'_> {
    fn op(&mut self, op: &Op<'_>) -> fmt::Result {
        let ip = self.family.nft();
        let addr = self.family.addr_type();
        match op {
            Op::AddTable => write!(self.out, "add table {ip} {TABLE}")?,
            Op::DeleteTable => write!(self.out, "delete table {ip} {TABLE}")?,
            Op::AddChain(name, None) => write!(self.out, "add chain {ip} {TABLE} {name}")?,
            Op::AddChain(name, Some(base)) => {
                write!(self.out, "add chain {ip} {TABLE} {name} {base}")?;
            }
            Op::FlushChain(name) => write!(self.out, "flush chain {ip} {TABLE} {name}")?,
            Op::DeleteChain(name) => write!(self.out, "delete chain {ip} {TABLE} {name}")?,
            Op::AddRule(chain, rule) => {
                write!(self.out, "add rule {ip} {TABLE} {chain}")?;
                for stmt in &rule.stmts {
                    self.out.push(' ');
                    self.stmt(stmt)?;
                }
                if let Some(comment) = rule.comment {
                    debug_assert!(Comment::new(&comment.replace(' ', "-")).is_some());
                    write!(self.out, " comment \"{comment}\"")?;
                }
            }
            Op::AddSet(name, kind) => {
                write!(self.out, "add set {ip} {TABLE} {name} {{ type ")?;
                match kind {
                    SetKind::Addrs => write!(self.out, "{addr} ; }}")?,
                    SetKind::Hairpins => {
                        write!(self.out, "{addr} . {addr} . inet_proto . inet_service ; }}")?;
                    }
                    SetKind::Affinity { timeout_seconds } => write!(
                        self.out,
                        "{addr} ; flags dynamic,timeout ; timeout {timeout_seconds}s ; }}"
                    )?,
                }
            }
            Op::FlushSet(name) => write!(self.out, "flush set {ip} {TABLE} {name}")?,
            Op::DeleteSet(name) => write!(self.out, "delete set {ip} {TABLE} {name}")?,
            Op::AddMap(name, kind) => {
                let key = match kind {
                    MapKind::Dest => format!("{addr} . inet_proto . inet_service"),
                    MapKind::Port => "inet_proto . inet_service".to_owned(),
                };
                write!(
                    self.out,
                    "add map {ip} {TABLE} {name} {{ type {key} : verdict ; }}"
                )?;
            }
            Op::FlushMap(name) => write!(self.out, "flush map {ip} {TABLE} {name}")?,
            Op::DeleteMap(name) => write!(self.out, "delete map {ip} {TABLE} {name}")?,
            Op::AddSetElements(name, keys) => self.keys("add", name, keys)?,
            Op::DeleteSetElements(name, keys) | Op::DeleteMapElements(name, keys) => {
                self.keys("delete", name, keys)?;
            }
            Op::AddMapElements(name, entries) => {
                write!(self.out, "add element {ip} {TABLE} {name} {{ ")?;
                for (i, (key, entry)) in entries.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    write!(self.out, "{key}")?;
                    if let Some(comment) = &entry.comment {
                        write!(self.out, " comment \"{}\"", comment.0)?;
                    }
                    match &entry.verdict {
                        Verdict::Goto(chain) => write!(self.out, " : goto {chain}")?,
                        Verdict::Drop => self.out.push_str(" : drop"),
                    }
                }
                self.out.push_str(" }");
            }
        }
        self.out.push('\n');
        Ok(())
    }

    fn keys(&mut self, verb: &str, name: &Name, keys: &[&Key]) -> fmt::Result {
        let ip = self.family.nft();
        write!(self.out, "{verb} element {ip} {TABLE} {name} {{ ")?;
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            write!(self.out, "{key}")?;
        }
        self.out.push_str(" }");
        Ok(())
    }

    fn cidrs(&mut self, nets: &[Cidr]) -> fmt::Result {
        self.out.push_str("{ ");
        for (i, net) in nets.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            write!(self.out, "{net}")?;
        }
        self.out.push_str(" }");
        Ok(())
    }

    fn stmt(&mut self, stmt: &Stmt) -> fmt::Result {
        let ip = self.family.nft();
        let mark = self.mark;
        let not = |negate: bool| if negate { "!= " } else { "" };
        match stmt {
            Stmt::CtStateNew => self.out.push_str("ct state new"),
            Stmt::CtStatusDnat => self.out.push_str("ct status dnat"),
            Stmt::Daddr { negate, net } => {
                write!(self.out, "{ip} daddr {}{net}", not(*negate))?;
            }
            Stmt::DaddrIn(nets) => {
                write!(self.out, "{ip} daddr ")?;
                self.cidrs(nets)?;
            }
            Stmt::DaddrInSet(set) => write!(self.out, "{ip} daddr @{set}")?,
            Stmt::Saddr { negate, net } => {
                write!(self.out, "{ip} saddr {}{net}", not(*negate))?;
            }
            Stmt::SaddrNotIn(nets) => {
                write!(self.out, "{ip} saddr != ")?;
                self.cidrs(nets)?;
            }
            Stmt::SaddrInSet(set) => write!(self.out, "{ip} saddr @{set}")?,
            Stmt::FibDaddrLocal => self.out.push_str("fib daddr type local"),
            Stmt::FibSaddrLocal => self.out.push_str("fib saddr type local"),
            Stmt::L4Proto(protocol) => write!(self.out, "meta l4proto {}", protocol.as_str())?,
            Stmt::Hairpin(set) => write!(
                self.out,
                "{ip} saddr . {ip} daddr . meta l4proto . th dport @{set}"
            )?,
            Stmt::UpdateAffinity(set) => write!(self.out, "update @{set} {{ {ip} saddr }}")?,
            Stmt::MarkMasquerade => write!(self.out, "mark set mark or {mark:#x}")?,
            Stmt::TakeMasqueradeMark => write!(
                self.out,
                "mark and {mark:#x} != 0 mark set mark xor {mark:#x}"
            )?,
            Stmt::Masquerade => self.out.push_str("masquerade fully-random"),
            Stmt::DispatchDest(map) => {
                write!(self.out, "{ip} daddr . meta l4proto . th dport vmap @{map}")?;
            }
            Stmt::DispatchPort(map) => {
                write!(self.out, "meta l4proto . th dport vmap @{map}")?;
            }
            Stmt::Jump(chain) => write!(self.out, "jump {chain}")?,
            Stmt::Goto(chain) => write!(self.out, "goto {chain}")?,
            Stmt::Drop => self.out.push_str("drop"),
            Stmt::Reject => self.out.push_str("reject"),
            Stmt::Dnat(to) => write!(self.out, "dnat to {to}")?,
            Stmt::DnatRandom(endpoints) => {
                write!(
                    self.out,
                    "dnat {ip} addr . port to numgen random mod {} map {{ ",
                    endpoints.len()
                )?;
                for (i, endpoint) in endpoints.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    write!(self.out, "{i} : {} . {}", endpoint.ip(), endpoint.port())?;
                }
                self.out.push_str(" }");
            }
            Stmt::GotoRandom(chains) => {
                write!(self.out, "numgen random mod {} vmap {{ ", chains.len())?;
                for (i, chain) in chains.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    write!(self.out, "{i} : goto {chain}")?;
                }
                self.out.push_str(" }");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_is_canonical_and_matches() {
        let net = Cidr::parse(" 203.0.113.77/25").unwrap();
        assert_eq!(net.to_string(), "203.0.113.0/25");
        assert!(net.contains("203.0.113.2".parse().unwrap()));
        assert!(!net.contains("203.0.113.130".parse().unwrap()));
        assert!(!net.contains("2001:db8::1".parse().unwrap()));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().is_zero());
        assert!(
            Cidr::parse("::/0")
                .unwrap()
                .contains("fd00::1".parse().unwrap())
        );
        assert_eq!(
            Cidr::parse("fd00:10::5/64").unwrap().to_string(),
            "fd00:10::/64"
        );
        assert_eq!(
            Cidr::host("10.0.0.1".parse().unwrap()).to_string(),
            "10.0.0.1"
        );
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0",
            "x/8",
            "10.0.0.0/8; drop",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn names_and_comments_admit_no_nft_syntax() {
        assert!(Name::new("service-ns1/svc1/tcp/p80").is_some());
        assert!(Name::new("endpoint-ns/svc/tcp/__fd00.10..1/80").is_some());
        for bad in [
            "",
            "9lives",
            "-x",
            "a b",
            "a;b",
            "a\nb",
            "a{b",
            "a\"b",
            "a#b",
            "a@b",
            "a$b",
            "a\\b",
            "a:b",
            "ä",
            &"a".repeat(256),
        ] {
            assert_eq!(Name::new(bad), None, "{bad:?}");
        }
        assert!(Name::new(&"a".repeat(255)).is_some());

        assert_eq!(Comment::new("ns/svc:p80").unwrap().0.as_ref(), "ns/svc:p80");
        assert_eq!(Comment::new(&"c".repeat(200)).unwrap().0.len(), 128);
        for bad in ["a\"b", "a b", "a\nb", "a;b", "a\\b"] {
            assert_eq!(Comment::new(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn renders_both_families_from_the_same_statements() {
        let chain = Name::new("c").unwrap();
        let set = Name::new("s").unwrap();
        let rule = Rule::commented(
            vec![
                Stmt::CtStatusDnat,
                Stmt::Hairpin(set.clone()),
                Stmt::Daddr {
                    negate: true,
                    net: Family::V6.loopback(),
                },
                Stmt::Masquerade,
            ],
            "hairpin",
        );
        let v6 = render(Family::V6, 0x4000, &[Op::AddRule(&chain, &rule)]);
        assert_eq!(
            v6,
            "add rule ip6 v8s-proxy c ct status dnat ip6 saddr . ip6 daddr . meta l4proto . \
             th dport @s ip6 daddr != ::1 masquerade fully-random comment \"hairpin\"\n"
        );
        let dnat = Rule::new(vec![
            Stmt::L4Proto(Protocol::Udp),
            Stmt::Dnat("[fd00::1]:53".parse().unwrap()),
        ]);
        let random = Rule::new(vec![Stmt::DnatRandom(vec![
            "[fd00::1]:53".parse().unwrap(),
            "[fd00::2]:53".parse().unwrap(),
        ])]);
        assert_eq!(
            render(
                Family::V6,
                0x4000,
                &[
                    Op::AddRule(&chain, &dnat),
                    Op::AddRule(&chain, &random),
                    Op::AddSet(&set, SetKind::Hairpins),
                ]
            ),
            "add rule ip6 v8s-proxy c meta l4proto udp dnat to [fd00::1]:53\n\
             add rule ip6 v8s-proxy c dnat ip6 addr . port to numgen random mod 2 map \
             { 0 : fd00::1 . 53, 1 : fd00::2 . 53 }\n\
             add set ip6 v8s-proxy s { type ipv6_addr . ipv6_addr . inet_proto . inet_service ; }\n"
        );
    }
}
