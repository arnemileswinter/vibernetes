//! Follows one new connection through a table, hook by hook, for tests that state what
//! should happen to it rather than which rules should exist.

use std::net::{IpAddr, SocketAddr};

use crate::plan;
use crate::ruleset::{Key, Name, Protocol, Rule, Ruleset, Stmt, Verdict};

struct Tracer<'a> {
    table: &'a Ruleset,
    /// Addresses the routing table holds as local.
    node_ips: &'a [IpAddr],
    src: IpAddr,
    dst: SocketAddr,
    protocol: Protocol,
    dnat: bool,
    marked: bool,
    masqueraded: bool,
    /// Endpoints the connection may be sent to, or `DROP` or `REJECT`.
    outputs: Vec<String>,
}

enum Step {
    /// The rule did not match or ran to its end.
    NextRule,
    /// A `goto` came back: evaluation resumes in the calling chain.
    LeaveChain,
    /// The packet's fate is decided.
    Done,
}

impl Tracer<'_> {
    /// True when a terminal verdict was reached.
    fn chain(&mut self, name: &Name) -> bool {
        let chain = self
            .table
            .chains
            .get(name)
            .unwrap_or_else(|| panic!("no chain {name}"));
        for rule in &chain.rules {
            match self.rule(rule) {
                Step::NextRule => {}
                Step::LeaveChain => return false,
                Step::Done => return true,
            }
        }
        false
    }

    fn goto(&mut self, chain: &Name) -> Step {
        if self.chain(chain) {
            Step::Done
        } else {
            Step::LeaveChain
        }
    }

    fn verdict(&mut self, verdict: Option<&Verdict>) -> Step {
        match verdict {
            None => Step::NextRule,
            Some(Verdict::Goto(chain)) => self.goto(chain),
            Some(Verdict::Drop) => {
                self.outputs.push("DROP".to_owned());
                Step::Done
            }
        }
    }

    fn rule(&mut self, rule: &Rule) -> Step {
        let (src, dst, port) = (self.src, self.dst.ip(), self.dst.port());
        for stmt in &rule.stmts {
            let matched = match stmt {
                Stmt::CtStateNew | Stmt::UpdateAffinity(_) => true,
                Stmt::CtStatusDnat => self.dnat,
                Stmt::Daddr { negate, net } => net.contains(dst) != *negate,
                Stmt::DaddrIn(nets) => nets.iter().any(|net| net.contains(dst)),
                Stmt::DaddrInSet(set) => self.table.sets[set].elements.contains(&Key::Addr(dst)),
                Stmt::Saddr { negate, net } => net.contains(src) != *negate,
                Stmt::SaddrNotIn(nets) => !nets.iter().any(|net| net.contains(src)),
                // Affinity sets fill at run time; a traced connection is a client's first.
                Stmt::SaddrInSet(set) => self.table.sets[set].elements.contains(&Key::Addr(src)),
                Stmt::FibDaddrLocal => dst.is_loopback() || self.node_ips.contains(&dst),
                Stmt::FibSaddrLocal => src.is_loopback() || self.node_ips.contains(&src),
                Stmt::L4Proto(protocol) => *protocol == self.protocol,
                Stmt::Hairpin(set) => {
                    src == dst
                        && self.table.sets[set].elements.contains(&Key::Hairpin(
                            dst,
                            self.protocol,
                            port,
                        ))
                }
                Stmt::MarkMasquerade => {
                    self.marked = true;
                    true
                }
                Stmt::TakeMasqueradeMark => std::mem::take(&mut self.marked),
                Stmt::Masquerade => {
                    self.masqueraded = true;
                    true
                }
                Stmt::DispatchDest(map) => {
                    let key = Key::Dest(dst, self.protocol, port);
                    let verdict = self.table.maps[map].elements.get(&key).map(|e| &e.verdict);
                    return self.verdict(verdict);
                }
                Stmt::DispatchPort(map) => {
                    let key = Key::Port(self.protocol, port);
                    let verdict = self.table.maps[map].elements.get(&key).map(|e| &e.verdict);
                    return self.verdict(verdict);
                }
                Stmt::Jump(chain) => {
                    if self.chain(chain) {
                        return Step::Done;
                    }
                    true
                }
                Stmt::Goto(chain) => return self.goto(chain),
                Stmt::Drop => {
                    self.outputs.push("DROP".to_owned());
                    return Step::Done;
                }
                Stmt::Reject => {
                    self.outputs.push("REJECT".to_owned());
                    return Step::Done;
                }
                Stmt::Dnat(to) => {
                    self.outputs.push(to.to_string());
                    return Step::Done;
                }
                // Any endpoint may be chosen, so all of them are the answer.
                Stmt::DnatRandom(endpoints) => {
                    self.outputs
                        .extend(endpoints.iter().map(ToString::to_string));
                    return Step::Done;
                }
                Stmt::GotoRandom(chains) => {
                    for chain in chains {
                        self.chain(chain);
                    }
                    return Step::Done;
                }
            };
            if !matched {
                return Step::NextRule;
            }
        }
        Step::NextRule
    }
}

/// What happens to a new connection arriving from outside the host's own processes, or from
/// one of them when `src` is a loopback address: where
/// it may be sent (endpoints joined by `, `, or `DROP`, `REJECT`, or nothing when the
/// proxy leaves it alone) and whether its source is masqueraded.
pub fn trace(
    table: &Ruleset,
    node_ips: &[IpAddr],
    src: IpAddr,
    protocol: Protocol,
    dst: SocketAddr,
) -> (String, bool) {
    let mut tracer = Tracer {
        table,
        node_ips,
        src,
        dst,
        protocol,
        dnat: false,
        marked: false,
        masqueraded: false,
        outputs: Vec::new(),
    };
    let (pre_dnat, nat, filter) = if src.is_loopback() {
        (
            plan::filter_output_pre_dnat(),
            plan::nat_output(),
            plan::filter_output(),
        )
    } else {
        (
            plan::filter_prerouting_pre_dnat(),
            plan::nat_prerouting(),
            plan::filter_forward(),
        )
    };
    if tracer.chain(&pre_dnat) {
        return (tracer.outputs.join(", "), tracer.marked);
    }
    tracer.chain(&nat);
    // The routing decision and the later hooks see the translated destination.
    if let Some(endpoint) = tracer.outputs.first() {
        tracer.dst = endpoint.parse().expect("an endpoint");
        tracer.dnat = true;
    }
    if tracer.chain(&filter) {
        return (tracer.outputs.join(", "), tracer.marked);
    }
    tracer.chain(&plan::filter_input());
    tracer.chain(&plan::nat_postrouting());
    (tracer.outputs.join(", "), tracer.masqueraded)
}
