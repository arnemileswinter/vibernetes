//! A model of the kernel's side of nft for tests: it applies transactions with the
//! kernel's all-or-nothing semantics and refuses what the kernel refuses (dangling
//! references, deleting what is in use, conflicting redefinitions).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use v8s_api::client::BoxFuture;

use crate::nft::{Existing, Nft, NftError};
use crate::ruleset::{self, Family, Name, Op, Ruleset, Set, SetKind, Verdict, VerdictMap};
use crate::tables::TableId;

#[derive(Default)]
pub struct Kernel {
    pub tables: BTreeMap<Family, Ruleset>,
    /// Every transaction received, as nft would read it.
    pub scripts: Vec<String>,
    /// Transactions to refuse before accepting again.
    pub failures: usize,
    /// The next transaction is accepted and then panics who sent it.
    pub panics: bool,
    /// The number of each table: none is used twice.
    pub handles: BTreeMap<Family, u64>,
    pub last_handle: u64,
}

fn chain_in_use(table: &Ruleset, name: &Name) -> bool {
    table
        .chains
        .values()
        .flat_map(|chain| &chain.rules)
        .any(|rule| rule.chains().any(|chain| chain == name))
        || table
            .maps
            .values()
            .flat_map(|map| map.elements.values())
            .any(|entry| entry.verdict == Verdict::Goto(name.clone()))
}

fn apply(
    table: &mut Option<Ruleset>,
    family: Family,
    mark: u32,
    op: &Op<'_>,
) -> Result<(), String> {
    if matches!(op, Op::AddTable) {
        table.get_or_insert_with(|| Ruleset::new(family, mark));
        return Ok(());
    }
    if matches!(op, Op::DeleteTable) {
        return table
            .take()
            .map(|_| ())
            .ok_or_else(|| "no table".to_owned());
    }
    let t = table.as_mut().ok_or("no table")?;
    let missing = |what: &str, name: &Name| format!("{what} {name} does not exist");
    match op {
        Op::AddTable | Op::DeleteTable => {}
        Op::AddChain(name, base) => {
            let chain = t
                .chains
                .entry((*name).clone())
                .or_insert_with(|| ruleset::Chain {
                    base: *base,
                    rules: Vec::new(),
                });
            if chain.base != *base {
                return Err(format!("chain {name} exists with another hook"));
            }
        }
        Op::FlushChain(name) => {
            t.chains
                .get_mut(*name)
                .ok_or_else(|| missing("chain", name))?
                .rules
                .clear();
        }
        Op::DeleteChain(name) => {
            if chain_in_use(t, name) {
                return Err(format!("chain {name} is in use"));
            }
            t.chains
                .remove(*name)
                .ok_or_else(|| missing("chain", name))?;
        }
        Op::AddRule(name, rule) => {
            if let Some(chain) = rule.chains().find(|c| !t.chains.contains_key(*c)) {
                return Err(missing("chain", chain));
            }
            if let Some(set) = rule.sets().find(|s| !t.sets.contains_key(*s)) {
                return Err(missing("set", set));
            }
            if let Some(map) = rule.maps().find(|m| !t.maps.contains_key(*m)) {
                return Err(missing("map", map));
            }
            t.chains
                .get_mut(*name)
                .ok_or_else(|| missing("chain", name))?
                .rules
                .push((*rule).clone());
        }
        Op::AddSet(name, kind) => {
            let set = t
                .sets
                .entry((*name).clone())
                .or_insert_with(|| Set::new(*kind));
            if set.kind != *kind {
                return Err(format!("set {name} exists with another definition"));
            }
        }
        Op::FlushSet(name) => {
            t.sets
                .get_mut(*name)
                .ok_or_else(|| missing("set", name))?
                .elements
                .clear();
        }
        Op::DeleteSet(name) => {
            let in_use = t
                .chains
                .values()
                .flat_map(|chain| &chain.rules)
                .any(|rule| rule.sets().any(|set| set == *name));
            if in_use {
                return Err(format!("set {name} is in use"));
            }
            t.sets.remove(*name).ok_or_else(|| missing("set", name))?;
        }
        Op::AddMap(name, kind) => {
            let map = t
                .maps
                .entry((*name).clone())
                .or_insert_with(|| VerdictMap::new(*kind));
            if map.kind != *kind {
                return Err(format!("map {name} exists with another definition"));
            }
        }
        Op::FlushMap(name) => {
            t.maps
                .get_mut(*name)
                .ok_or_else(|| missing("map", name))?
                .elements
                .clear();
        }
        Op::DeleteMap(name) => {
            let in_use = t
                .chains
                .values()
                .flat_map(|chain| &chain.rules)
                .any(|rule| rule.maps().any(|map| map == *name));
            if in_use {
                return Err(format!("map {name} is in use"));
            }
            t.maps.remove(*name).ok_or_else(|| missing("map", name))?;
        }
        Op::AddSetElements(name, keys) => {
            let set = t.sets.get_mut(*name).ok_or_else(|| missing("set", name))?;
            set.elements.extend(keys.iter().map(|key| **key));
        }
        Op::DeleteSetElements(name, keys) => {
            let set = t.sets.get_mut(*name).ok_or_else(|| missing("set", name))?;
            for key in keys {
                if !set.elements.remove(*key) {
                    return Err(format!("no element {key} in {name}"));
                }
            }
        }
        Op::AddMapElements(name, entries) => {
            for (key, entry) in entries {
                if let Verdict::Goto(chain) = &entry.verdict
                    && !t.chains.contains_key(chain)
                {
                    return Err(missing("chain", chain));
                }
                let map = t.maps.get_mut(*name).ok_or_else(|| missing("map", name))?;
                if let Some(existing) = map.elements.insert(**key, (*entry).clone())
                    && existing != **entry
                {
                    return Err(format!("element {key} exists in {name}"));
                }
            }
        }
        Op::DeleteMapElements(name, keys) => {
            let map = t.maps.get_mut(*name).ok_or_else(|| missing("map", name))?;
            for key in keys {
                if map.elements.remove(*key).is_none() {
                    return Err(format!("no element {key} in {name}"));
                }
            }
        }
    }
    Ok(())
}

impl Kernel {
    pub fn run(&mut self, family: Family, mark: u32, ops: &[Op<'_>]) -> Result<(), String> {
        self.scripts.push(ruleset::render(family, mark, ops));
        if self.failures > 0 {
            self.failures -= 1;
            return Err("injected failure".to_owned());
        }
        let mut table = self.tables.get(&family).cloned();
        let mut handle = self.handles.get(&family).copied();
        for op in ops {
            apply(&mut table, family, mark, op).map_err(|error| format!("{op:?}: {error}"))?;
            if table.is_none() {
                handle = None;
            } else if handle.is_none() {
                self.last_handle += 1;
                handle = Some(self.last_handle);
            }
        }
        match handle {
            Some(handle) => self.handles.insert(family, handle),
            None => self.handles.remove(&family),
        };
        match table {
            Some(table) => self.tables.insert(family, table),
            None => self.tables.remove(&family),
        };
        Ok(())
    }

    /// What `nft flush ruleset` does.
    pub fn flush(&mut self) {
        self.tables.clear();
        self.handles.clear();
    }

    /// The table without the chains that were emptied and await deletion.
    pub fn table(&self, family: Family) -> Ruleset {
        let mut table = self.tables[&family].clone();
        let unused: Vec<Name> = table
            .chains
            .iter()
            .filter(|(name, chain)| {
                chain.rules.is_empty() && chain.base.is_none() && !chain_in_use(&table, name)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in unused {
            table.chains.remove(&name);
        }
        table
    }
}

#[derive(Clone, Default)]
pub struct FakeNft(pub Arc<Mutex<Kernel>>);

impl Nft for FakeNft {
    fn existing(&mut self, family: Family) -> BoxFuture<'_, Option<Existing>> {
        let kernel = self.0.lock().unwrap();
        let existing = kernel.tables.get(&family).map(|table| Existing {
            chains: table.chains.keys().cloned().collect(),
            sets: table
                .sets
                .iter()
                .map(|(name, set)| {
                    let timeout = match set.kind {
                        SetKind::Affinity { timeout_seconds } => Some(timeout_seconds),
                        _ => None,
                    };
                    (name.clone(), timeout)
                })
                .collect(),
            maps: table.maps.keys().cloned().collect(),
        });
        Box::pin(std::future::ready(existing))
    }

    fn table(&self, family: Family) -> TableId {
        let kernel = self.0.lock().unwrap();
        match kernel.handles.get(&family) {
            Some(handle) => TableId::Handle(*handle),
            None => TableId::Absent,
        }
    }

    fn run<'a>(
        &'a mut self,
        family: Family,
        mark: u32,
        ops: &'a [Op<'a>],
    ) -> BoxFuture<'a, Result<(), NftError>> {
        let mut kernel = self.0.lock().unwrap();
        let result = kernel.run(family, mark, ops);
        let panics = std::mem::take(&mut kernel.panics);
        drop(kernel);
        assert!(!panics, "it breaks its sender");
        Box::pin(async move { result.map_err(NftError::Rejected) })
    }
}
