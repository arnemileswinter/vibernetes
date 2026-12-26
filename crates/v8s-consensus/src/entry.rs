use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;

use crate::wire::{Reader, WireError, Writer};

/// Identity of one server's log. Never reused: a server that lost its disk
/// joins under a new id, because the old one may have voted.
pub type NodeId = u64;
pub type Term = u64;
pub type Index = u64;

/// The pin of the key a server proves itself to the others with: the
/// SHA-384 of its `SubjectPublicKeyInfo`. The configuration names it with
/// the server, so a certificate for a member's id over any other key is
/// nobody's, whoever signed it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyPin(pub [u8; 48]);

impl std::fmt::Debug for KeyPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sha384:")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl std::fmt::Display for KeyPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

/// Names a state by how it came about: a value picked at random where the
/// cluster was founded, and every command since. It travels with the state
/// only, so a server that was sent the log and not the state cannot name the
/// state the log goes on from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Digest(pub [u8; 16]);

impl Digest {
    /// The state after `payload`. Only commands change it.
    pub fn after(self, payload: &Payload) -> Self {
        let Payload::Command(data) = payload else {
            return self;
        };
        let mut whole = Vec::with_capacity(self.0.len() + data.len());
        whole.extend_from_slice(&self.0);
        whole.extend_from_slice(data);
        let mut next = Self::default();
        next.0
            .copy_from_slice(&v8s_crypto::digest::sha384(&whole)[..16]);
        next
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub index: Index,
    pub term: Term,
    /// The state after this entry.
    pub state: Digest,
    pub payload: Payload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Written by a new leader so that entries of earlier terms commit.
    Noop,
    /// Opaque to consensus; the state machine applies it.
    Command(Bytes),
    /// In force from the moment it is in a server's log, committed or not.
    Membership(Membership),
}

/// Bytes an entry is accounted with in every byte bound, besides its payload.
const ENTRY_OVERHEAD: usize = 40;

impl Entry {
    pub fn size(&self) -> usize {
        ENTRY_OVERHEAD
            + match &self.payload {
                Payload::Noop => 0,
                Payload::Command(data) => data.len(),
                Payload::Membership(m) => {
                    let members = m.members.values().map(|m| 64 + m.address.len());
                    members.sum::<usize>() + 8 * m.removed.len()
                }
            }
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u64(self.index);
        w.u64(self.term);
        w.array(&self.state.0);
        match &self.payload {
            Payload::Noop => w.u8(0),
            Payload::Command(data) => {
                w.u8(1);
                w.bytes(data);
            }
            Payload::Membership(m) => {
                w.u8(2);
                m.encode(w);
            }
        }
    }

    pub(crate) fn decode(r: &mut Reader) -> Result<Self, WireError> {
        let index = r.u64()?;
        let term = r.u64()?;
        let state = Digest(r.array()?);
        let payload = match r.u8()? {
            0 => Payload::Noop,
            1 => Payload::Command(r.bytes()?),
            2 => Payload::Membership(Membership::decode(r)?),
            _ => return Err(WireError::Invalid("entry kind")),
        };
        Ok(Self {
            index,
            term,
            state,
            payload,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Where the transport reaches the server; opaque to the core.
    pub address: String,
    /// A learner receives the log but neither votes nor counts for a quorum.
    pub voter: bool,
    /// The key the server proves itself with, for as long as it is a
    /// member under this id.
    pub key: KeyPin,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    pub members: BTreeMap<NodeId, Member>,
    /// Every member there was and is no more. None comes back under its id.
    pub removed: BTreeSet<NodeId>,
}

impl Membership {
    pub fn single(id: NodeId, address: String, key: KeyPin) -> Self {
        Self {
            members: BTreeMap::from([(
                id,
                Member {
                    address,
                    voter: true,
                    key,
                },
            )]),
            removed: BTreeSet::new(),
        }
    }

    pub fn voters(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.members
            .iter()
            .filter(|(_, m)| m.voter)
            .map(|(id, _)| *id)
    }

    pub fn is_voter(&self, id: NodeId) -> bool {
        self.members.get(&id).is_some_and(|m| m.voter)
    }

    pub fn quorum(&self) -> usize {
        self.voters().count() / 2 + 1
    }

    /// The configuration as it travels, for whoever hands it to a server
    /// outside the protocol; [`from_bytes`](Self::from_bytes) reads it.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.encode(&mut w);
        w.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(Bytes::copy_from_slice(bytes));
        let members = Self::decode(&mut r).ok()?;
        r.end().ok()?;
        Some(members)
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        self.encode_members(w);
        self.encode_removed(w);
    }

    pub(crate) fn decode(r: &mut Reader) -> Result<Self, WireError> {
        let mut membership = Self::decode_members(r)?;
        membership.decode_removed(r)?;
        Ok(membership)
    }

    fn encode_removed(&self, w: &mut Writer) {
        w.u32(u32::try_from(self.removed.len()).unwrap_or(u32::MAX));
        self.removed.iter().for_each(|id| w.u64(*id));
    }

    fn decode_removed(&mut self, r: &mut Reader) -> Result<(), WireError> {
        for _ in 0..r.u32()? {
            self.removed.insert(r.u64()?);
        }
        Ok(())
    }

    fn encode_members(&self, w: &mut Writer) {
        w.u32(u32::try_from(self.members.len()).unwrap_or(u32::MAX));
        for (id, member) in &self.members {
            w.u64(*id);
            w.u8(u8::from(member.voter));
            w.bytes(member.address.as_bytes());
            w.array(&member.key.0);
        }
    }

    fn decode_members(r: &mut Reader) -> Result<Self, WireError> {
        let count = r.u32()?;
        let mut members = BTreeMap::new();
        for _ in 0..count {
            let id = r.u64()?;
            let voter = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(WireError::Invalid("voter flag")),
            };
            let address = String::from_utf8(r.bytes()?.to_vec())
                .map_err(|_| WireError::Invalid("member address"))?;
            let key = KeyPin(r.array()?);
            members.insert(
                id,
                Member {
                    address,
                    voter,
                    key,
                },
            );
        }
        Ok(Self {
            members,
            removed: BTreeSet::new(),
        })
    }
}

/// The log position a snapshot replaces, with the membership in force there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub index: Index,
    pub term: Term,
    /// The state at `index`.
    pub state: Digest,
    /// What the state the cluster was founded on was named. A server takes
    /// no image in place of its state but one that goes back to the same.
    pub origin: Digest,
    /// Where each term began, up to `index` and at most the last
    /// [`TERMS`](Self::TERMS). The first one may have begun earlier.
    pub terms: Vec<(Index, Term)>,
    pub membership: Membership,
}

impl SnapshotMeta {
    pub const TERMS: usize = 1024;

    pub(crate) fn encode(&self, w: &mut Writer) {
        self.encode_place(w);
        w.array(&self.state.0);
        w.array(&self.origin.0);
        w.u32(u32::try_from(self.terms.len()).unwrap_or(u32::MAX));
        for (from, term) in &self.terms {
            w.u64(*from);
            w.u64(*term);
        }
        self.membership.encode_removed(w);
    }

    pub(crate) fn decode(r: &mut Reader) -> Result<Self, WireError> {
        let mut meta = Self::decode_place(r)?;
        meta.state = Digest(r.array()?);
        meta.origin = Digest(r.array()?);
        let count = r.u32()? as usize;
        if count > Self::TERMS {
            return Err(WireError::Invalid("count of terms"));
        }
        for _ in 0..count {
            let next = (r.u64()?, r.u64()?);
            let rises = |last: &(Index, Term)| last.0 < next.0 && last.1 < next.1;
            if !meta.terms.last().is_none_or(rises) {
                return Err(WireError::Invalid("order of terms"));
            }
            meta.terms.push(next);
        }
        let ends = |last: &(Index, Term)| last.0 <= meta.index && last.1 == meta.term;
        if !meta.terms.last().is_none_or(ends) {
            return Err(WireError::Invalid("order of terms"));
        }
        meta.membership.decode_removed(r)?;
        Ok(meta)
    }

    /// What a file carries. Whoever founds a cluster on it gives the state
    /// another name and the cluster its own members, so nobody was removed.
    pub(crate) fn encode_place(&self, w: &mut Writer) {
        w.u64(self.index);
        w.u64(self.term);
        self.membership.encode_members(w);
    }

    pub(crate) fn decode_place(r: &mut Reader) -> Result<Self, WireError> {
        Ok(Self {
            index: r.u64()?,
            term: r.u64()?,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: Membership::decode_members(r)?,
        })
    }
}
