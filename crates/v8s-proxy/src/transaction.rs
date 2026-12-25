//! The nft commands that turn the table the kernel has into the table it should have.

use std::collections::BTreeSet;

use crate::nft::Existing;
use crate::ruleset::{self, Entry, Family, Key, Name, Op, Rule, Ruleset, SetKind, Verdict};

/// Text of one piece of a transaction that is sent in pieces. The kernel takes a
/// transaction as one netlink message, several times the size of its text, and refuses
/// one larger than the socket buffer nft could get.
const PIECE_BYTES: usize = 32 * 1024;

/// Set and map elements per command while a table is filled for the first time.
const ELEMENTS_PER_COMMAND: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub struct Transaction<'a> {
    pub ops: Vec<Op<'a>>,
    /// Chains this transaction empties but leaves in place. A chain cannot be deleted in
    /// the transaction that removes the last reference to it on every supported kernel, so
    /// the caller deletes them later.
    pub stale_chains: Vec<Name>,
    /// Positions in `ops` where the transaction may be cut in two: what comes before a
    /// cut leaves a table in which every packet still meets either the old or the new
    /// rules for its service, whole.
    pub cuts: Vec<usize>,
}

impl<'a> Transaction<'a> {
    /// The transaction as the fewest runs of commands that each stay under the size the
    /// kernel takes, cut only where it may be cut.
    #[must_use]
    pub fn pieces(&self, family: Family, mark: u32) -> Vec<&[Op<'a>]> {
        let mut pieces = Vec::new();
        let (mut start, mut previous, mut size) = (0, 0, 0);
        for cut in self.cuts.iter().copied().chain([self.ops.len()]) {
            let group = ruleset::render(family, mark, &self.ops[previous..cut]).len();
            if size > 0 && size + group > PIECE_BYTES {
                pieces.push(&self.ops[start..previous]);
                start = previous;
                size = 0;
            }
            size += group;
            previous = cut;
        }
        if start < self.ops.len() {
            pieces.push(&self.ops[start..]);
        }
        pieces
    }
}

/// The names in a table that is to be rewritten in place.
pub struct Names<'a> {
    chains: Vec<&'a Name>,
    sets: Vec<(&'a Name, Option<u32>)>,
    maps: Vec<&'a Name>,
}

const fn timeout(kind: SetKind) -> Option<u32> {
    match kind {
        SetKind::Affinity { timeout_seconds } => Some(timeout_seconds),
        SetKind::Addrs | SetKind::Hairpins => None,
    }
}

impl<'a> From<&'a Existing> for Names<'a> {
    fn from(existing: &'a Existing) -> Self {
        Self {
            chains: existing.chains.iter().collect(),
            sets: existing.sets.iter().map(|(name, t)| (name, *t)).collect(),
            maps: existing.maps.iter().collect(),
        }
    }
}

impl<'a> From<&'a Ruleset> for Names<'a> {
    fn from(table: &'a Ruleset) -> Self {
        Self {
            chains: table.chains.keys().collect(),
            sets: table
                .sets
                .iter()
                .map(|(name, set)| (name, timeout(set.kind)))
                .collect(),
            maps: table.maps.keys().collect(),
        }
    }
}

struct Rewrite<'a> {
    desired: &'a Ruleset,
    in_place: bool,
    ops: Vec<Op<'a>>,
    cuts: Vec<usize>,
    chains: BTreeSet<&'a Name>,
    maps: BTreeSet<&'a Name>,
}

impl<'a> Rewrite<'a> {
    fn cut(&mut self) {
        self.cuts.push(self.ops.len());
    }

    /// Writes a chain after everything its rules send packets on to.
    fn chain(&mut self, name: &'a Name) {
        let desired = self.desired;
        let Some(chain) = desired.chains.get(name) else {
            return;
        };
        if !self.chains.insert(name) {
            return;
        }
        for rule in &chain.rules {
            for map in rule.maps() {
                self.map(map);
            }
            for next in rule.chains() {
                self.chain(next);
            }
        }
        if self.in_place {
            self.ops.push(Op::FlushChain(name));
        }
        self.ops
            .extend(chain.rules.iter().map(|rule| Op::AddRule(name, rule)));
        self.cut();
    }

    fn map(&mut self, name: &'a Name) {
        let desired = self.desired;
        let Some((name, map)) = desired.maps.get_key_value(name) else {
            return;
        };
        if !self.maps.insert(name) {
            return;
        }
        for entry in map.elements.values() {
            if let Verdict::Goto(chain) = &entry.verdict {
                self.chain(chain);
            }
        }
        let elements: Vec<(&Key, &Entry)> = map.elements.iter().collect();
        if self.in_place {
            // Old and new elements must change places at once.
            self.ops.push(Op::FlushMap(name));
            if !elements.is_empty() {
                self.ops.push(Op::AddMapElements(name, elements));
            }
            self.cut();
        } else {
            for some in elements.chunks(ELEMENTS_PER_COMMAND) {
                self.ops.push(Op::AddMapElements(name, some.to_vec()));
                self.cut();
            }
        }
    }
}

/// Writes the whole table over the one that is there. Nothing a packet can reach is ever
/// half written, so the transaction can be cut (see [`Transaction::cuts`]), and the
/// affinity sets keep the clients they remember.
///
/// `None` when a set in the table would have to be defined anew, which cannot be done
/// while rules of unknown content may use it.
#[must_use]
pub fn rewrite<'a>(existing: &Names<'a>, desired: &'a Ruleset) -> Option<Transaction<'a>> {
    let redefined = existing.sets.iter().any(|&(name, existing)| {
        let wanted = desired.sets.get(name).map(|set| timeout(set.kind));
        wanted.is_some_and(|wanted| wanted != existing)
    });
    (!redefined).then(|| write(Some(existing), desired))
}

/// Writes the table as a new one, in place of whatever is there. Until its last piece is
/// in, services are missing from it.
#[must_use]
pub fn replace(desired: &Ruleset) -> Transaction<'_> {
    write(None, desired)
}

fn write<'a>(existing: Option<&Names<'a>>, desired: &'a Ruleset) -> Transaction<'a> {
    let mut w = Rewrite {
        desired,
        in_place: existing.is_some(),
        ops: vec![Op::AddTable],
        cuts: Vec::new(),
        chains: BTreeSet::new(),
        maps: BTreeSet::new(),
    };
    if existing.is_none() {
        w.ops.extend([Op::DeleteTable, Op::AddTable]);
    }
    w.cut();
    for (name, chain) in &desired.chains {
        w.ops.push(Op::AddChain(name, chain.base));
        w.cut();
    }
    for (name, map) in &desired.maps {
        w.ops.push(Op::AddMap(name, map.kind));
        w.cut();
    }
    for (name, set) in &desired.sets {
        w.ops.push(Op::AddSet(name, set.kind));
        if matches!(set.kind, SetKind::Affinity { .. }) {
            w.cut();
            continue;
        }
        let elements: Vec<&Key> = set.elements.iter().collect();
        if w.in_place {
            w.ops.push(Op::FlushSet(name));
            if !elements.is_empty() {
                w.ops.push(Op::AddSetElements(name, elements));
            }
            w.cut();
        } else {
            w.cut();
            for some in elements.chunks(ELEMENTS_PER_COMMAND) {
                w.ops.push(Op::AddSetElements(name, some.to_vec()));
                w.cut();
            }
        }
    }
    for name in desired.chains.keys() {
        w.chain(name);
    }
    for name in desired.maps.keys() {
        w.map(name);
    }

    let mut stale_chains = Vec::new();
    if let Some(existing) = existing {
        for &name in &existing.chains {
            if !desired.chains.contains_key(name) {
                w.ops.push(Op::FlushChain(name));
                stale_chains.push(name.clone());
            }
        }
        for &name in &existing.maps {
            if !desired.maps.contains_key(name) {
                w.ops.push(Op::DeleteMap(name));
            }
        }
        for &(name, _) in &existing.sets {
            if !desired.sets.contains_key(name) {
                w.ops.push(Op::DeleteSet(name));
            }
        }
    }
    Transaction {
        ops: w.ops,
        stale_chains,
        cuts: w.cuts,
    }
}

/// With no `applied` table the kernel's table is replaced whole; with `full`, every rule
/// and element of the applied one is written again. Otherwise only the differences are
/// written, as one transaction that cannot be cut.
#[must_use]
pub fn transaction<'a>(
    applied: Option<&'a Ruleset>,
    desired: &'a Ruleset,
    full: bool,
) -> Transaction<'a> {
    match applied {
        Some(applied) if full => {
            rewrite(&applied.into(), desired).unwrap_or_else(|| difference(applied, desired))
        }
        Some(applied) => difference(applied, desired),
        None => replace(desired),
    }
}

fn difference<'a>(applied: &'a Ruleset, desired: &'a Ruleset) -> Transaction<'a> {
    let mut ops = Vec::new();

    // A set whose definition changes is deleted and added again, which the kernel allows
    // only once no rule uses it: the rules that do are rewritten around it.
    let redefined = |name: &Name| {
        let before = applied.sets.get(name);
        let after = desired.sets.get(name);
        before.zip(after).is_some_and(|(a, b)| a.kind != b.kind)
    };
    let mut rewritten = Vec::new();
    for (name, chain) in &desired.chains {
        let existing = applied.chains.get(name);
        if existing.is_none() {
            ops.push(Op::AddChain(name, chain.base));
        }
        let uses_redefined = || chain.rules.iter().flat_map(Rule::sets).any(redefined);
        if existing != Some(chain) || uses_redefined() {
            if existing.is_some() {
                ops.push(Op::FlushChain(name));
            }
            rewritten.push((name, chain));
        }
    }
    let mut stale_chains = Vec::new();
    for name in applied.chains.keys() {
        if !desired.chains.contains_key(name) {
            ops.push(Op::FlushChain(name));
            stale_chains.push(name.clone());
        }
    }

    // Rules that used a set are gone by now, so the set can go too.
    for (name, set) in &applied.sets {
        if desired.sets.get(name).map(|desired| desired.kind) != Some(set.kind) {
            ops.push(Op::DeleteSet(name));
        }
    }
    for (name, set) in &desired.sets {
        let existing = applied
            .sets
            .get(name)
            .filter(|existing| existing.kind == set.kind);
        if existing.is_none() {
            ops.push(Op::AddSet(name, set.kind));
        }
        if matches!(set.kind, SetKind::Affinity { .. }) {
            continue;
        }
        let gone: Vec<_> = existing
            .into_iter()
            .flat_map(|existing| existing.elements.difference(&set.elements))
            .collect();
        if !gone.is_empty() {
            ops.push(Op::DeleteSetElements(name, gone));
        }
        let new: Vec<_> = set
            .elements
            .iter()
            .filter(|&key| existing.is_none_or(|existing| !existing.elements.contains(key)))
            .collect();
        if !new.is_empty() {
            ops.push(Op::AddSetElements(name, new));
        }
    }
    for (name, map) in &desired.maps {
        let existing = applied.maps.get(name);
        if existing.is_none() {
            ops.push(Op::AddMap(name, map.kind));
        }
        let before = existing.map(|existing| &existing.elements);
        let gone: Vec<_> = before
            .into_iter()
            .flatten()
            .filter(|&(key, entry)| map.elements.get(key) != Some(entry))
            .map(|(key, _)| key)
            .collect();
        if !gone.is_empty() {
            ops.push(Op::DeleteMapElements(name, gone));
        }
        let new: Vec<_> = map
            .elements
            .iter()
            .filter(|&(key, entry)| before.and_then(|before| before.get(key)) != Some(entry))
            .collect();
        if !new.is_empty() {
            ops.push(Op::AddMapElements(name, new));
        }
    }

    for (name, chain) in rewritten {
        ops.extend(chain.rules.iter().map(|rule| Op::AddRule(name, rule)));
    }
    Transaction {
        ops,
        stale_chains,
        cuts: Vec::new(),
    }
}
