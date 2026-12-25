//! The policy ruleset as transactions for `nft -f -`. Only numbers, addresses and fixed
//! words are written: sets and chains are named by their position, never after anything
//! from the API.

use std::fmt::Write as _;
use std::net::IpAddr;

use super::super::cidr::Family;
use super::super::nft::POD_LINKS;
use super::ruleset::{
    Allow, Chain, Change, Element, ISOLATED_EGRESS, ISOLATED_INGRESS, PeerMatch, PortMatch,
    Ruleset, SetKind,
};

pub(crate) const TABLE: &str = "inet v8s-policy";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Ingress,
    Egress,
}

impl Direction {
    const fn name(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }

    /// The bit of the connection mark that says these policies let the connection pass.
    const fn passed(self) -> u32 {
        match self {
            Self::Ingress => 0x4000_0000,
            Self::Egress => 0x8000_0000,
        }
    }
}

/// Which packets of a connection a rule reads: those of the one who opened it, whom the
/// policies judge, or the answers, which have the two ends the other way round. Where the
/// rules are, both carry the real ends, whatever translation the connection has.
#[derive(Clone, Copy)]
enum Packets {
    Forth,
    Back,
}

impl Packets {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Forth => "",
            Self::Back => "-back",
        }
    }

    const fn source(self, family: Family) -> &'static str {
        match (self, family) {
            (Self::Forth, Family::V4) => "ip saddr",
            (Self::Forth, Family::V6) => "ip6 saddr",
            (Self::Back, Family::V4) => "ip daddr",
            (Self::Back, Family::V6) => "ip6 daddr",
        }
    }

    const fn destination(self, family: Family) -> &'static str {
        match (self, family) {
            (Self::Forth, Family::V4) => "ip daddr",
            (Self::Forth, Family::V6) => "ip6 daddr",
            (Self::Back, Family::V4) => "ip saddr",
            (Self::Back, Family::V6) => "ip6 saddr",
        }
    }

    const fn port(self) -> &'static str {
        match self {
            Self::Forth => "th dport",
            Self::Back => "th sport",
        }
    }

    /// The address of the pod a policy applies to.
    const fn subject(self, direction: Direction, family: Family) -> &'static str {
        match direction {
            Direction::Ingress => self.destination(family),
            Direction::Egress => self.source(family),
        }
    }

    /// The address of the other end.
    const fn other(self, direction: Direction, family: Family) -> &'static str {
        match direction {
            Direction::Ingress => self.source(family),
            Direction::Egress => self.destination(family),
        }
    }

    /// Which of a packet's interfaces is the link of the pod a policy applies to.
    const fn link(self, direction: Direction) -> &'static str {
        match (self, direction) {
            (Self::Forth, Direction::Egress) | (Self::Back, Direction::Ingress) => "iifgroup",
            (Self::Forth, Direction::Ingress) | (Self::Back, Direction::Egress) => "oifgroup",
        }
    }
}

const fn suffix(family: Family) -> &'static str {
    match family {
        Family::V4 => "v4",
        Family::V6 => "v6",
    }
}

fn element(out: &mut String, element: &Element) {
    let _ = match element {
        Element::Address(address) => write!(out, "{address}"),
        Element::Port(address, port) => write!(out, "{address} . {port}"),
    };
}

fn family_of(element: &Element) -> Family {
    match element {
        Element::Address(address) | Element::Port(address, _) => Family::of(address),
    }
}

/// `add element` or `delete element` lines, one per family that has elements.
fn elements(out: &mut String, verb: &str, set: usize, families: &[Family], items: &[&Element]) {
    for family in families {
        let mut items = items
            .iter()
            .filter(|item| family_of(item) == *family)
            .peekable();
        if items.peek().is_none() {
            continue;
        }
        let _ = write!(
            out,
            "{verb} element {TABLE} set-{set}-{} {{ ",
            suffix(*family)
        );
        for (i, item) in items.enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            element(out, item);
        }
        out.push_str(" }\n");
    }
}

fn range<T: std::fmt::Display + PartialEq>(out: &mut String, first: &T, last: &T) {
    let _ = if first == last {
        write!(out, "{first}")
    } else {
        write!(out, "{first}-{last}")
    };
}

impl Ruleset {
    /// The rules of one allow: one per family when addresses are compared, else one.
    fn allow(
        &self,
        out: &mut String,
        chain: &str,
        direction: Direction,
        packets: Packets,
        allow: &Allow,
    ) {
        let families = &self.structure.families;
        let addressed = !matches!(
            (&allow.peer, &allow.ports),
            (PeerMatch::Any, PortMatch::Any | PortMatch::Numbered(..))
        );
        let passes: &[Option<Family>] = if addressed {
            &[Some(Family::V4), Some(Family::V6)]
        } else {
            &[None]
        };
        for family in passes {
            if family.is_some_and(|family| !families.contains(&family)) {
                continue;
            }
            let address_family = family.unwrap_or(Family::V4);
            let other = packets.other(direction, address_family);
            let suffix = suffix(address_family);
            let mut rule = format!("add rule {TABLE} {chain}");
            match &allow.peer {
                PeerMatch::Any => {}
                PeerMatch::Set(set) => {
                    let _ = write!(rule, " {other} @set-{set}-{suffix}");
                }
                PeerMatch::Ranges(ranges) => {
                    let mut ranges = ranges
                        .iter()
                        .filter(|(first, _)| Some(Family::of(first)) == *family)
                        .peekable();
                    if ranges.peek().is_none() {
                        continue;
                    }
                    let _ = write!(rule, " {other} {{ ");
                    for (i, (first, last)) in ranges.enumerate() {
                        if i > 0 {
                            rule.push_str(", ");
                        }
                        range::<IpAddr>(&mut rule, first, last);
                    }
                    rule.push_str(" }");
                }
            }
            match &allow.ports {
                PortMatch::Any => {}
                PortMatch::Numbered(protocol, ranges) => {
                    let _ = write!(rule, " meta l4proto {}", protocol.nft());
                    if ranges != &[(0, u16::MAX)] {
                        let _ = write!(rule, " {} {{ ", packets.port());
                        for (i, (first, last)) in ranges.iter().enumerate() {
                            if i > 0 {
                                rule.push_str(", ");
                            }
                            range(&mut rule, first, last);
                        }
                        rule.push_str(" }");
                    }
                }
                PortMatch::Named(set) => {
                    // A set that is not one of ports cannot be matched: no rule.
                    let Some(SetKind::Ports(protocol)) = self.structure.sets.get(*set) else {
                        continue;
                    };
                    let _ = write!(
                        rule,
                        " meta l4proto {} {} . {} @set-{set}-{suffix}",
                        protocol.nft(),
                        packets.destination(address_family),
                        packets.port()
                    );
                }
            }
            let _ = writeln!(rule, " goto {}-passed", direction.name());
            out.push_str(&rule);
        }
    }

    /// The chains that judge the pods a policy applies to; what nothing allows ends there.
    fn chains(&self, out: &mut String, direction: Direction, packets: Packets, chains: &[Chain]) {
        let name = format!("{}{}", direction.name(), packets.suffix());
        for (n, chain) in chains.iter().enumerate() {
            let _ = writeln!(out, "add chain {TABLE} {name}-{n}");
            for item in &chain.allows {
                self.allow(out, &format!("{name}-{n}"), direction, packets, item);
            }
        }
        let _ = writeln!(out, "add chain {TABLE} {name}");
        for (n, chain) in chains.iter().enumerate() {
            for family in &self.structure.families {
                let _ = writeln!(
                    out,
                    "add rule {TABLE} {name} {} @set-{}-{} jump {name}-{n}",
                    packets.subject(direction, *family),
                    chain.subjects,
                    suffix(*family)
                );
            }
        }
        let _ = writeln!(out, "add rule {TABLE} {name} drop");
    }

    /// Sends `packets` in `chain` to their judgement when a policy applies to the pod, and
    /// lets those of other pods of this node pass for good.
    fn judge(
        &self,
        out: &mut String,
        chain: &str,
        direction: Direction,
        packets: Packets,
        isolated: usize,
    ) {
        let name = direction.name();
        for family in &self.structure.families {
            let _ = writeln!(
                out,
                "add rule {TABLE} {chain} {} @set-{isolated}-{} goto {name}{}",
                packets.subject(direction, *family),
                suffix(*family),
                packets.suffix()
            );
        }
        let _ = writeln!(
            out,
            "add rule {TABLE} {chain} {} {POD_LINKS} goto {name}-passed",
            packets.link(direction)
        );
    }

    /// The transaction that replaces whatever the table held with this ruleset.
    pub(crate) fn script(&self) -> String {
        let families = &self.structure.families;
        let mut out = String::new();
        // A table can only be deleted when it exists, and only a new one is empty.
        let _ = writeln!(
            out,
            "add table {TABLE}\ndelete table {TABLE}\nadd table {TABLE}"
        );
        for (set, kind) in self.structure.sets.iter().enumerate() {
            for family in families {
                let address = match family {
                    Family::V4 => "ipv4_addr",
                    Family::V6 => "ipv6_addr",
                };
                let kind = match kind {
                    SetKind::Addresses => "",
                    SetKind::Ports(_) => " . inet_service",
                };
                let _ = writeln!(
                    out,
                    "add set {TABLE} set-{set}-{} {{ type {address}{kind}; }}",
                    suffix(*family)
                );
            }
        }
        for (set, items) in self.elements.iter().enumerate() {
            elements(
                &mut out,
                "add",
                set,
                families,
                &items.iter().collect::<Vec<_>>(),
            );
        }
        for (direction, chains, isolated) in [
            (
                Direction::Ingress,
                &self.structure.ingress,
                ISOLATED_INGRESS,
            ),
            (Direction::Egress, &self.structure.egress, ISOLATED_EGRESS),
        ] {
            let (name, bit) = (direction.name(), direction.passed());
            // An error message belongs to a connection without being a packet of it.
            let _ = writeln!(
                out,
                "add chain {TABLE} {name}-passed\n\
                 add rule {TABLE} {name}-passed ct state new,established ct mark set ct mark or {bit:#010x}\n\
                 add rule {TABLE} {name}-passed accept"
            );
            self.chains(&mut out, direction, Packets::Forth, chains);
            self.chains(&mut out, direction, Packets::Back, chains);
            let _ = writeln!(out, "add chain {TABLE} {name}-answers");
            self.judge(
                &mut out,
                &format!("{name}-answers"),
                direction,
                Packets::Back,
                isolated,
            );
        }
        // A packet between two pods of this node passes both forward chains: accepting it
        // in one leaves the other to judge it.
        for (chain, hook, priority, direction, isolated) in [
            (
                "forward-egress",
                "forward",
                0,
                Direction::Egress,
                ISOLATED_EGRESS,
            ),
            (
                "forward-ingress",
                "forward",
                1,
                Direction::Ingress,
                ISOLATED_INGRESS,
            ),
            (
                "input-egress",
                "input",
                0,
                Direction::Egress,
                ISOLATED_EGRESS,
            ),
        ] {
            let _ = writeln!(
                out,
                "add chain {TABLE} {chain} {{ type filter hook {hook} priority {priority}; policy accept; }}"
            );
            // An open connection stays open once it has passed. One that has not was opened
            // while this table was missing and is judged like a new one.
            let bit = direction.passed();
            let _ = writeln!(
                out,
                "add rule {TABLE} {chain} ct state established,related ct mark and {bit:#010x} == {bit:#010x} accept"
            );
            let _ = writeln!(
                out,
                "add rule {TABLE} {chain} ct state established,related ct direction reply accept"
            );
            if hook == "input" && families.contains(&Family::V6) {
                // A pod finds its gateway, the node, by neighbour discovery.
                let _ = writeln!(
                    out,
                    "add rule {TABLE} {chain} icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept"
                );
            }
            if hook == "input" {
                // A pod's link-local address is in no set; without this rule it would
                // be a way around the pod's egress rules to its node.
                let _ = writeln!(
                    out,
                    "add rule {TABLE} {chain} iifgroup {POD_LINKS} ip6 saddr fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff meta l4proto {{ tcp, udp, sctp }} drop"
                );
            }
            self.judge(&mut out, chain, direction, Packets::Forth, isolated);
        }
        // Answers in a connection that has not passed. Who opened a TCP connection that is
        // tracked from the middle on, as nothing tracked it while the tables were missing,
        // cannot be told: it has to be allowed both ways round. The node is free to send to
        // its pods, but not to answer a connection its pod may not open.
        for (chain, hook, direction) in [
            ("forward-egress-back", "forward", Direction::Egress),
            ("forward-ingress-back", "forward", Direction::Ingress),
            ("output-egress-back", "output", Direction::Egress),
        ] {
            let (name, bit) = (direction.name(), direction.passed());
            let _ = writeln!(
                out,
                "add chain {TABLE} {chain} {{ type filter hook {hook} priority 0; policy accept; }}\n\
                 add rule {TABLE} {chain} ct state established,related ct mark and {bit:#010x} == 0 ct direction reply goto {name}-answers\n\
                 add rule {TABLE} {chain} ct state new tcp flags and (syn | ack) != syn goto {name}-answers"
            );
        }
        out
    }

    /// The transaction for a change of elements; `None` when the change is not one.
    pub(crate) fn update_script(&self, change: &Change) -> Option<String> {
        let Change::Elements(changes) = change else {
            return None;
        };
        let families = &self.structure.families;
        let mut out = String::new();
        for (set, removed, added) in changes {
            elements(
                &mut out,
                "delete",
                *set,
                families,
                &removed.iter().collect::<Vec<_>>(),
            );
            elements(
                &mut out,
                "add",
                *set,
                families,
                &added.iter().collect::<Vec<_>>(),
            );
        }
        Some(out)
    }
}
