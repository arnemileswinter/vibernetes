//! The owner-reference graph: one compact node per object in the cluster, and per owner
//! that objects refer to without it having been seen ("virtual" nodes).
//!
//! The graph only decides what deserves a closer look; every such decision is confirmed
//! against the API before anything is deleted.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use v8s_api::meta::ObjectMeta;

const FINALIZER_ORPHAN: &str = "orphan";
const FINALIZER_FOREGROUND: &str = "foregroundDeletion";

/// An object UID. The UUIDs the API server assigns take 16 bytes.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Uid {
    Uuid([u8; 16]),
    Other(Box<str>),
}

const HYPHENS: [usize; 4] = [8, 13, 18, 23];

fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut uuid = [0; 16];
    let mut digits = 0;
    for (index, byte) in bytes.iter().enumerate() {
        if HYPHENS.contains(&index) {
            if *byte != b'-' {
                return None;
            }
            continue;
        }
        uuid[digits / 2] = uuid[digits / 2] << 4 | nibble(*byte)?;
        digits += 1;
    }
    Some(uuid)
}

impl Uid {
    pub(crate) fn new(text: &str) -> Self {
        parse_uuid(text).map_or_else(|| Self::Other(text.into()), Self::Uuid)
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(text) => f.write_str(text),
            Self::Uuid(bytes) => {
                for (index, byte) in bytes.iter().enumerate() {
                    if matches!(index, 4 | 6 | 8 | 10) {
                        f.write_str("-")?;
                    }
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

#[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Kind {
    pub(crate) api_version: Box<str>,
    pub(crate) kind: Box<str>,
}

/// Where an object is, as observed or as an owner reference claims. An empty namespace
/// means cluster-scoped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Identity {
    pub(crate) kind: Arc<Kind>,
    pub(crate) namespace: Arc<str>,
    pub(crate) name: Box<str>,
    pub(crate) uid: Uid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Owner {
    uid: Uid,
    kind: Arc<Kind>,
    name: Box<str>,
    blocks_deletion: bool,
}

const BEING_DELETED: u8 = 1;
/// Deleted in the foreground: waits for its blocking dependents to go first.
const DELETING_DEPENDENTS: u8 = 1 << 1;
/// Known only from owner references.
const VIRTUAL: u8 = 1 << 2;
/// Deleted with its dependents to be orphaned.
const ORPHANING: u8 = 1 << 3;

#[derive(Debug)]
struct Node {
    kind: Arc<Kind>,
    namespace: Arc<str>,
    name: Box<str>,
    owners: Box<[Owner]>,
    dependents: Vec<Uid>,
    state: u8,
}

impl Node {
    const fn is(&self, state: u8) -> bool {
        self.state & state != 0
    }

    fn identity(&self, uid: &Uid) -> Identity {
        Identity {
            kind: self.kind.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            uid: uid.clone(),
        }
    }

    fn is_at(&self, place: &Identity) -> bool {
        self.kind == place.kind && self.namespace == place.namespace && self.name == place.name
    }

    /// Whether this node, as a dependent, refers to its owner `owner` at exactly that place.
    fn agrees_on(&self, owner: &Identity) -> bool {
        if !owner.namespace.is_empty() && owner.namespace != self.namespace {
            return false;
        }
        self.owners
            .iter()
            .any(|o| o.uid == owner.uid && o.kind == owner.kind && o.name == owner.name)
    }
}

/// What a change to the graph asks the collector to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Check against the API whether the object has to go or lose owner references.
    AttemptToDelete(Uid),
    /// Remove the owner from its dependents' references, then let it go.
    AttemptToOrphan(Uid),
    /// The owner is known not to exist at this place.
    Absent(Identity),
    /// The dependent names an owner that exists, but in another namespace.
    InvalidNamespace { dependent: Identity, owner: Uid },
}

/// What the collector needs to know about a node to work on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) identity: Identity,
    pub(crate) being_deleted: bool,
    pub(crate) deleting_dependents: bool,
    pub(crate) is_virtual: bool,
}

/// Holds one node per object and per missing owner: bounded by the number of objects in the
/// cluster plus the owner references they carry. Kinds and namespaces are stored once; the
/// pools are swept of unused entries after as many removals as there are nodes, and no less
/// often than every [`SWEEP_FLOOR`] removals.
#[derive(Debug, Default)]
pub(crate) struct Graph {
    nodes: HashMap<Uid, Node>,
    kinds: HashSet<Arc<Kind>>,
    namespaces: HashSet<Arc<str>>,
    removals_since_sweep: usize,
}

const SWEEP_FLOOR: usize = 1024;

impl Graph {
    pub(crate) fn kind(&mut self, api_version: &str, kind: &str) -> Arc<Kind> {
        // The lookup key borrows nothing, so the common hit costs one small allocation; a
        // miss keeps it.
        let wanted = Kind {
            api_version: api_version.into(),
            kind: kind.into(),
        };
        if let Some(known) = self.kinds.get(&wanted) {
            return known.clone();
        }
        let new = Arc::new(wanted);
        self.kinds.insert(new.clone());
        new
    }

    fn namespace(&mut self, namespace: &str) -> Arc<str> {
        if let Some(known) = self.namespaces.get(namespace) {
            return known.clone();
        }
        let new: Arc<str> = namespace.into();
        self.namespaces.insert(new.clone());
        new
    }

    fn sweep_pools(&mut self) {
        self.removals_since_sweep += 1;
        if self.removals_since_sweep < self.nodes.len().max(SWEEP_FLOOR) {
            return;
        }
        self.removals_since_sweep = 0;
        self.kinds.retain(|kind| Arc::strong_count(kind) > 1);
        self.namespaces
            .retain(|namespace| Arc::strong_count(namespace) > 1);
    }

    pub(crate) fn identity_of(&mut self, kind: &Arc<Kind>, object: &ObjectMeta) -> Identity {
        Identity {
            kind: kind.clone(),
            namespace: self.namespace(&object.namespace),
            name: object.name.clone(),
            uid: Uid::new(&object.uid),
        }
    }

    pub(crate) fn snapshot(&self, uid: &Uid) -> Option<Snapshot> {
        self.nodes.get(uid).map(|node| Snapshot {
            identity: node.identity(uid),
            being_deleted: node.is(BEING_DELETED),
            deleting_dependents: node.is(DELETING_DEPENDENTS),
            is_virtual: node.is(VIRTUAL),
        })
    }

    pub(crate) fn dependents(&self, uid: &Uid) -> Vec<Snapshot> {
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        node.dependents
            .iter()
            .filter_map(|dependent| self.snapshot(dependent))
            .collect()
    }

    /// The dependents that keep an owner deleted in the foreground from going.
    pub(crate) fn blocking_dependents(&self, uid: &Uid) -> Vec<Snapshot> {
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        node.dependents
            .iter()
            .filter(|dependent| {
                self.nodes
                    .get(*dependent)
                    .is_some_and(|d| d.owners.iter().any(|o| o.uid == *uid && o.blocks_deletion))
            })
            .filter_map(|dependent| self.snapshot(dependent))
            .collect()
    }

    /// The UIDs of the observed objects of one kind.
    pub(crate) fn observed_of(&self, kind: &Kind) -> Vec<Uid> {
        self.nodes
            .iter()
            .filter(|(_, node)| !node.is(VIRTUAL) && *node.kind == *kind)
            .map(|(uid, _)| uid.clone())
            .collect()
    }

    fn owners_of(&mut self, object: &ObjectMeta) -> Box<[Owner]> {
        object
            .owner_references
            .iter()
            .map(|reference| Owner {
                uid: Uid::new(&reference.uid),
                kind: self.kind(&reference.api_version, &reference.kind),
                name: reference.name.clone(),
                blocks_deletion: reference.block_owner_deletion,
            })
            .collect()
    }

    /// Links a node to owners it newly refers to, creating virtual nodes for owners not
    /// seen yet.
    fn add_dependent_to_owners(&mut self, uid: &Uid, owners: &[Owner], effects: &mut Vec<Effect>) {
        let Some(dependent) = self.nodes.get(uid) else {
            return;
        };
        let dependent_identity = dependent.identity(uid);
        let namespace = &dependent_identity.namespace;
        let mut doubtful = false;
        for owner in owners {
            match self.nodes.get_mut(&owner.uid) {
                None => {
                    self.nodes.insert(
                        owner.uid.clone(),
                        Node {
                            kind: owner.kind.clone(),
                            namespace: namespace.clone(),
                            name: owner.name.clone(),
                            owners: Box::default(),
                            dependents: vec![uid.clone()],
                            state: VIRTUAL,
                        },
                    );
                    // The API tells whether the owner exists.
                    effects.push(Effect::AttemptToDelete(owner.uid.clone()));
                }
                Some(node) => {
                    if !node.dependents.contains(uid) {
                        node.dependents.push(uid.clone());
                    }
                    if doubtful {
                        continue;
                    }
                    let namespaced = !node.namespace.is_empty();
                    if namespaced && node.namespace != *namespace {
                        if !node.is(VIRTUAL) {
                            effects.push(Effect::InvalidNamespace {
                                dependent: dependent_identity.clone(),
                                owner: owner.uid.clone(),
                            });
                        }
                        doubtful = true;
                    } else if node.kind != owner.kind || node.name != owner.name {
                        doubtful = true;
                    } else if !namespaced && node.namespace != *namespace && node.is(VIRTUAL) {
                        // The owner may be a missing object of a namespaced kind that a
                        // cluster-scoped dependent refers to.
                        doubtful = true;
                    }
                }
            }
        }
        if doubtful {
            effects.push(Effect::AttemptToDelete(uid.clone()));
        }
    }

    fn remove_dependent_from_owners(&mut self, uid: &Uid, owners: &[Owner]) {
        for owner in owners {
            if let Some(node) = self.nodes.get_mut(&owner.uid) {
                node.dependents.retain(|dependent| dependent != uid);
            }
        }
    }

    /// The dependents of a node, split into those that refer to it at `place` and the rest.
    fn partition_dependents(&self, uid: &Uid, place: &Identity) -> (Vec<Uid>, Vec<Uid>) {
        let Some(node) = self.nodes.get(uid) else {
            return (Vec::new(), Vec::new());
        };
        node.dependents
            .iter()
            .filter(|dependent| self.nodes.contains_key(*dependent))
            .cloned()
            .partition(|dependent| self.nodes[dependent].agrees_on(place))
    }

    /// Takes in an object of `kind` as it is now.
    pub(crate) fn observe(
        &mut self,
        kind: &Arc<Kind>,
        object: &ObjectMeta,
        effects: &mut Vec<Effect>,
    ) {
        let observed = self.identity_of(kind, object);
        let uid = observed.uid.clone();
        let owners = self.owners_of(object);

        let known = self
            .nodes
            .get(&uid)
            .map(|node| (node.is(VIRTUAL), node.is_at(&observed)));
        match known {
            None => {
                self.nodes.insert(
                    uid.clone(),
                    Node {
                        kind: observed.kind.clone(),
                        namespace: observed.namespace.clone(),
                        name: observed.name.clone(),
                        owners: owners.clone(),
                        dependents: Vec::new(),
                        state: if object.deletion_timestamp.is_some() {
                            BEING_DELETED
                        } else {
                            0
                        },
                    },
                );
                self.add_dependent_to_owners(&uid, &owners, effects);
            }
            Some((was_virtual, in_place)) => {
                if was_virtual && !in_place {
                    // Dependents that expected the owner elsewhere have to be looked at.
                    let (_, disagreeing) = self.partition_dependents(&uid, &observed);
                    for dependent in disagreeing {
                        let node = &self.nodes[&dependent];
                        if !observed.namespace.is_empty() && node.namespace != observed.namespace {
                            effects.push(Effect::InvalidNamespace {
                                dependent: node.identity(&dependent),
                                owner: uid.clone(),
                            });
                        }
                        effects.push(Effect::AttemptToDelete(dependent));
                    }
                }
                let Some(node) = self.nodes.get_mut(&uid) else {
                    return;
                };
                if was_virtual {
                    node.kind = observed.kind.clone();
                    node.namespace = observed.namespace.clone();
                    node.name = observed.name.clone();
                    node.state &= !VIRTUAL;
                }
                self.update_owners(&uid, &owners, effects);
                if object.deletion_timestamp.is_some()
                    && let Some(node) = self.nodes.get_mut(&uid)
                {
                    node.state |= BEING_DELETED;
                }
            }
        }
        self.process_transitions(&uid, object, effects);
    }

    /// Forgets the owners and the state of a node, so that it can be observed as if it were
    /// new while its own dependents stay, and has it and those owners looked at.
    pub(crate) fn detach(&mut self, uid: &Uid, effects: &mut Vec<Effect>) {
        effects.push(Effect::AttemptToDelete(uid.clone()));
        let Some(node) = self.nodes.get_mut(uid) else {
            return;
        };
        node.state &= VIRTUAL;
        let owners = std::mem::take(&mut node.owners);
        self.remove_dependent_from_owners(uid, &owners);
        effects.extend(
            owners
                .iter()
                .map(|o| Effect::AttemptToDelete(o.uid.clone())),
        );
    }

    fn update_owners(&mut self, uid: &Uid, new: &[Owner], effects: &mut Vec<Effect>) {
        let Some(node) = self.nodes.get_mut(uid) else {
            return;
        };
        if *node.owners == *new {
            return;
        }
        let old = std::mem::replace(&mut node.owners, new.into());
        let was = |owner: &Owner| old.iter().find(|o| o.uid == owner.uid);
        let is = |owner: &Owner| new.iter().find(|o| o.uid == owner.uid);
        let added: Vec<Owner> = new.iter().filter(|o| was(o).is_none()).cloned().collect();
        let removed: Vec<Owner> = old.iter().filter(|o| is(o).is_none()).cloned().collect();
        // An owner deleted in the foreground that this object no longer blocks may be free
        // to go.
        let unblocked = old
            .iter()
            .filter(|o| o.blocks_deletion && is(o).is_none_or(|now| !now.blocks_deletion));
        for owner in unblocked {
            if self.nodes.contains_key(&owner.uid) {
                effects.push(Effect::AttemptToDelete(owner.uid.clone()));
            }
        }
        self.add_dependent_to_owners(uid, &added, effects);
        self.remove_dependent_from_owners(uid, &removed);
    }

    fn process_transitions(&mut self, uid: &Uid, object: &ObjectMeta, effects: &mut Vec<Effect>) {
        if object.deletion_timestamp.is_none() {
            return;
        }
        let has = |finalizer: &str| object.finalizers.iter().any(|f| &**f == finalizer);
        let Some(node) = self.nodes.get_mut(uid) else {
            return;
        };
        if has(FINALIZER_ORPHAN) && !node.is(ORPHANING) {
            node.state |= ORPHANING;
            effects.push(Effect::AttemptToOrphan(uid.clone()));
        }
        if has(FINALIZER_FOREGROUND) && !node.is(DELETING_DEPENDENTS) {
            node.state |= DELETING_DEPENDENTS;
            effects.extend(node.dependents.iter().cloned().map(Effect::AttemptToDelete));
            effects.push(Effect::AttemptToDelete(uid.clone()));
        }
    }

    /// Takes in that an object is gone: seen deleted (`verified_absent` false), or found
    /// missing at `deleted` when asked for there.
    pub(crate) fn remove(
        &mut self,
        deleted: &Identity,
        verified_absent: bool,
        effects: &mut Vec<Effect>,
    ) {
        let uid = &deleted.uid;
        let Some(node) = self.nodes.get(uid) else {
            return;
        };
        if verified_absent {
            let in_place = node.is_at(deleted);
            if node.is(VIRTUAL) {
                let (agreeing, disagreeing) = self.partition_dependents(uid, deleted);
                if !disagreeing.is_empty() {
                    // Some dependents expect the owner elsewhere: the node stays for them.
                    if !agreeing.is_empty() {
                        effects.push(Effect::Absent(deleted.clone()));
                        effects.extend(agreeing.into_iter().map(Effect::AttemptToDelete));
                    }
                    if in_place
                        && let Some(alternate) = self.alternate_identity(&disagreeing, deleted)
                    {
                        if let Some(node) = self.nodes.get_mut(uid) {
                            node.kind = alternate.kind;
                            node.namespace = alternate.namespace;
                            node.name = alternate.name;
                        }
                        effects.push(Effect::AttemptToDelete(uid.clone()));
                    }
                    return;
                }
            } else if !in_place {
                // An observed object is not removed for being absent somewhere else.
                let (agreeing, _) = self.partition_dependents(uid, deleted);
                if !agreeing.is_empty() {
                    effects.push(Effect::Absent(deleted.clone()));
                    effects.extend(agreeing.into_iter().map(Effect::AttemptToDelete));
                }
                return;
            }
        }
        let Some(node) = self.nodes.remove(uid) else {
            return;
        };
        self.remove_dependent_from_owners(uid, &node.owners);
        if !node.dependents.is_empty() {
            effects.push(Effect::Absent(deleted.clone()));
        }
        effects.extend(node.dependents.iter().cloned().map(Effect::AttemptToDelete));
        for owner in &node.owners {
            // An owner deleted in the foreground may have waited for this one.
            if self
                .nodes
                .get(&owner.uid)
                .is_some_and(|o| o.is(DELETING_DEPENDENTS))
            {
                effects.push(Effect::AttemptToDelete(owner.uid.clone()));
            }
        }
        drop(node);
        self.sweep_pools();
    }

    /// Another place the dependents say the owner is at, now that it is known not to be at
    /// `absent`: the least of them, to be deterministic.
    fn alternate_identity(&mut self, dependents: &[Uid], absent: &Identity) -> Option<Identity> {
        let cluster_scoped = absent.namespace.is_empty();
        let mut alternates = BTreeSet::new();
        for dependent in dependents {
            let Some(node) = self.nodes.get(dependent) else {
                continue;
            };
            for owner in node.owners.iter().filter(|o| o.uid == absent.uid) {
                let same_place = owner.kind == absent.kind && owner.name == absent.name;
                if same_place && (cluster_scoped || absent.namespace == node.namespace) {
                    continue;
                }
                // A kind found cluster-scoped once is cluster-scoped for every reference.
                let namespace = if cluster_scoped && owner.kind == absent.kind {
                    absent.namespace.clone()
                } else {
                    node.namespace.clone()
                };
                alternates.insert(Identity {
                    kind: owner.kind.clone(),
                    namespace,
                    name: owner.name.clone(),
                    uid: absent.uid.clone(),
                });
            }
        }
        alternates.into_iter().find(|alternate| alternate != absent)
    }
}

#[cfg(test)]
mod tests;
