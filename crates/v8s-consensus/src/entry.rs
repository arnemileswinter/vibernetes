use std::collections::BTreeMap;

use bytes::Bytes;

use crate::wire::{Reader, WireError, Writer};

/// Identity of one server's log. Never reused: a server that lost its disk
/// joins under a new id, because the old one may have voted.
pub type NodeId = u64;
pub type Term = u64;
pub type Index = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub index: Index,
    pub term: Term,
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
const ENTRY_OVERHEAD: usize = 24;

impl Entry {
    pub fn size(&self) -> usize {
        ENTRY_OVERHEAD
            + match &self.payload {
                Payload::Noop => 0,
                Payload::Command(data) => data.len(),
                Payload::Membership(m) => m.members.values().map(|m| 16 + m.address.len()).sum(),
            }
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u64(self.index);
        w.u64(self.term);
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
        let payload = match r.u8()? {
            0 => Payload::Noop,
            1 => Payload::Command(r.bytes()?),
            2 => Payload::Membership(Membership::decode(r)?),
            _ => return Err(WireError::Invalid("entry kind")),
        };
        Ok(Self {
            index,
            term,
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    pub members: BTreeMap<NodeId, Member>,
}

impl Membership {
    pub fn single(id: NodeId, address: String) -> Self {
        Self {
            members: BTreeMap::from([(
                id,
                Member {
                    address,
                    voter: true,
                },
            )]),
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

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u32(u32::try_from(self.members.len()).unwrap_or(u32::MAX));
        for (id, member) in &self.members {
            w.u64(*id);
            w.u8(u8::from(member.voter));
            w.bytes(member.address.as_bytes());
        }
    }

    pub(crate) fn decode(r: &mut Reader) -> Result<Self, WireError> {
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
            members.insert(id, Member { address, voter });
        }
        Ok(Self { members })
    }
}

/// The log position a snapshot replaces, with the membership in force there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub index: Index,
    pub term: Term,
    pub membership: Membership,
}

impl SnapshotMeta {
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u64(self.index);
        w.u64(self.term);
        self.membership.encode(w);
    }

    pub(crate) fn decode(r: &mut Reader) -> Result<Self, WireError> {
        Ok(Self {
            index: r.u64()?,
            term: r.u64()?,
            membership: Membership::decode(r)?,
        })
    }
}
