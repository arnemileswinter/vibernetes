//! The nft commands that turn the table the kernel has into the table it should have.

use crate::ruleset::{Name, Op, Rule, Ruleset, SetKind};

#[derive(Debug, PartialEq, Eq)]
pub struct Transaction<'a> {
    pub ops: Vec<Op<'a>>,
    /// Chains this transaction empties but leaves in place. A chain cannot be deleted in
    /// the transaction that removes the last reference to it on every supported kernel, so
    /// the caller deletes them later.
    pub stale_chains: Vec<Name>,
}

/// With no `applied` table the kernel's table is replaced whole. Otherwise only the
/// differences are written, unless `full`, which rewrites every rule and element while
/// keeping the affinity sets and what clients they remember.
#[must_use]
pub fn transaction<'a>(
    applied: Option<&'a Ruleset>,
    desired: &'a Ruleset,
    full: bool,
) -> Transaction<'a> {
    let mut ops = Vec::new();
    let everything = applied.is_none() || full;
    match applied {
        None => ops.extend([Op::AddTable, Op::DeleteTable, Op::AddTable]),
        Some(_) if full => ops.extend([Op::AddTable, Op::FlushTable]),
        Some(_) => {}
    }

    // A set whose definition changes is deleted and added again, which the kernel allows
    // only once no rule uses it: the rules that do are rewritten around it.
    let redefined = |name: &Name| {
        let before = applied.and_then(|applied| applied.sets.get(name));
        let after = desired.sets.get(name);
        before.zip(after).is_some_and(|(a, b)| a.kind != b.kind)
    };
    let mut rewritten = Vec::new();
    for (name, chain) in &desired.chains {
        let existing = applied.and_then(|applied| applied.chains.get(name));
        if everything || existing.is_none() {
            ops.push(Op::AddChain(name, chain.base));
        }
        let uses_redefined = || chain.rules.iter().flat_map(Rule::sets).any(redefined);
        if everything || existing != Some(chain) || uses_redefined() {
            if !everything && existing.is_some() {
                ops.push(Op::FlushChain(name));
            }
            rewritten.push((name, chain));
        }
    }
    let mut stale_chains = Vec::new();
    for name in applied.iter().flat_map(|applied| applied.chains.keys()) {
        if !desired.chains.contains_key(name) {
            if !full {
                ops.push(Op::FlushChain(name));
            }
            stale_chains.push(name.clone());
        }
    }

    // Rules that used a set are gone by now, so the set can go too.
    for (name, set) in applied.iter().flat_map(|applied| &applied.sets) {
        if desired.sets.get(name).map(|desired| desired.kind) != Some(set.kind) {
            ops.push(Op::DeleteSet(name));
        }
    }
    for (name, set) in &desired.sets {
        let existing = applied.and_then(|applied| applied.sets.get(name));
        let recreated = existing.is_none_or(|existing| existing.kind != set.kind);
        if everything || recreated {
            ops.push(Op::AddSet(name, set.kind));
        }
        if matches!(set.kind, SetKind::Affinity { .. }) {
            continue;
        }
        if full && !recreated {
            ops.push(Op::FlushSet(name));
        }
        match existing {
            Some(existing) if !everything && !recreated => {
                let gone: Vec<_> = existing.elements.difference(&set.elements).collect();
                if !gone.is_empty() {
                    ops.push(Op::DeleteSetElements(name, gone));
                }
                let new: Vec<_> = set.elements.difference(&existing.elements).collect();
                if !new.is_empty() {
                    ops.push(Op::AddSetElements(name, new));
                }
            }
            _ if !set.elements.is_empty() => {
                ops.push(Op::AddSetElements(name, set.elements.iter().collect()));
            }
            _ => {}
        }
    }
    for (name, map) in &desired.maps {
        let existing = applied.and_then(|applied| applied.maps.get(name));
        if everything || existing.is_none() {
            ops.push(Op::AddMap(name, map.kind));
        }
        if full && existing.is_some() {
            ops.push(Op::FlushMap(name));
        }
        match existing {
            Some(existing) if !everything => {
                let gone: Vec<_> = existing
                    .elements
                    .iter()
                    .filter(|(key, entry)| map.elements.get(key) != Some(entry))
                    .map(|(key, _)| key)
                    .collect();
                if !gone.is_empty() {
                    ops.push(Op::DeleteMapElements(name, gone));
                }
                let new: Vec<_> = map
                    .elements
                    .iter()
                    .filter(|(key, entry)| existing.elements.get(key) != Some(entry))
                    .collect();
                if !new.is_empty() {
                    ops.push(Op::AddMapElements(name, new));
                }
            }
            _ if !map.elements.is_empty() => {
                ops.push(Op::AddMapElements(name, map.elements.iter().collect()));
            }
            _ => {}
        }
    }

    for (name, chain) in rewritten {
        ops.extend(chain.rules.iter().map(|rule| Op::AddRule(name, rule)));
    }
    Transaction { ops, stale_chains }
}
