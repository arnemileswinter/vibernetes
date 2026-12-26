use bytes::Bytes;

use crate::entry::{Digest, Entry, Index, SnapshotMeta, Term};
use crate::wire::{Reader, WireError, Writer};

/// No server follows a term beyond this one. Terms grow by one per
/// election, so none is reached honestly; a message that names a higher
/// one is dropped, or the term it forced on the cluster could never be
/// outbid again.
pub const MAX_TERM: Term = 1 << 62;

/// The last entry a server knows as agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub index: Index,
    pub term: Term,
    /// See [`SnapshotMeta::origin`].
    pub origin: Digest,
}

/// What servers say to each other. The sender is known from the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// `pre` asks whether the sender would win at `term` without anyone
    /// changing term. `transfer` marks an election the leader asked for.
    Vote {
        term: Term,
        last_index: Index,
        last_term: Term,
        /// The state after the last entry.
        last_state: Digest,
        pre: bool,
        transfer: bool,
    },
    VoteReply {
        term: Term,
        granted: bool,
        pre: bool,
    },
    Append {
        term: Term,
        prev_index: Index,
        prev_term: Term,
        prev_state: Digest,
        entries: Vec<Entry>,
        commit: Index,
    },
    /// On success `index` is the last index known to match and durable; on
    /// failure it echoes `prev_index` and `hint` is where a match is plausible.
    AppendReply {
        term: Term,
        success: bool,
        index: Index,
        hint: Index,
    },
    Heartbeat {
        term: Term,
        /// The first entry of this term.
        first: Index,
        commit: Index,
        /// The state at `commit`, if the leader's log still names it.
        state: Option<Digest>,
        seq: u64,
    },
    HeartbeatReply {
        term: Term,
        seq: u64,
        /// Set where the heartbeat named nothing to compare: this answer says
        /// that the sender is there, and not that it holds the same state.
        apart: Option<Held>,
    },
    Snapshot {
        term: Term,
        meta: SnapshotMeta,
        /// The length of the whole image.
        size: u64,
        offset: u64,
        data: Bytes,
        done: bool,
    },
    /// `offset` is the next byte the receiver expects; `done` that the
    /// receiver holds the state at `index`.
    SnapshotReply {
        term: Term,
        index: Index,
        offset: u64,
        done: bool,
    },
    TimeoutNow {
        term: Term,
    },
    ReadIndex {
        id: u64,
    },
    /// `index` is absent when the receiver could not confirm leadership.
    ReadIndexReply {
        id: u64,
        index: Option<Index>,
    },
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        match self {
            Self::Vote {
                term,
                last_index,
                last_term,
                last_state,
                pre,
                transfer,
            } => {
                w.u8(1);
                w.u64(*term);
                w.u64(*last_index);
                w.u64(*last_term);
                w.array(&last_state.0);
                w.u8(u8::from(*pre));
                w.u8(u8::from(*transfer));
            }
            Self::VoteReply { term, granted, pre } => {
                w.u8(2);
                w.u64(*term);
                w.u8(u8::from(*granted));
                w.u8(u8::from(*pre));
            }
            Self::Append {
                term,
                prev_index,
                prev_term,
                prev_state,
                entries,
                commit,
            } => {
                w.u8(3);
                w.u64(*term);
                w.u64(*prev_index);
                w.u64(*prev_term);
                w.array(&prev_state.0);
                w.u64(*commit);
                w.u32(u32::try_from(entries.len()).unwrap_or(u32::MAX));
                for entry in entries {
                    entry.encode(&mut w);
                }
            }
            Self::AppendReply {
                term,
                success,
                index,
                hint,
            } => {
                w.u8(4);
                w.u64(*term);
                w.u8(u8::from(*success));
                w.u64(*index);
                w.u64(*hint);
            }
            Self::Heartbeat {
                term,
                first,
                commit,
                state,
                seq,
            } => {
                w.u8(5);
                w.u64(*term);
                w.u64(*first);
                w.u64(*commit);
                w.u8(u8::from(state.is_some()));
                w.array(&state.unwrap_or_default().0);
                w.u64(*seq);
            }
            Self::HeartbeatReply { term, seq, apart } => {
                w.u8(6);
                w.u64(*term);
                w.u64(*seq);
                w.u8(u8::from(apart.is_some()));
                if let Some(held) = apart {
                    w.u64(held.index);
                    w.u64(held.term);
                    w.array(&held.origin.0);
                }
            }
            Self::Snapshot {
                term,
                meta,
                size,
                offset,
                data,
                done,
            } => {
                w.u8(7);
                w.u64(*term);
                meta.encode(&mut w);
                w.u64(*size);
                w.u64(*offset);
                w.u8(u8::from(*done));
                w.bytes(data);
            }
            Self::SnapshotReply {
                term,
                index,
                offset,
                done,
            } => {
                w.u8(8);
                w.u64(*term);
                w.u64(*index);
                w.u64(*offset);
                w.u8(u8::from(*done));
            }
            Self::TimeoutNow { term } => {
                w.u8(9);
                w.u64(*term);
            }
            Self::ReadIndex { id } => {
                w.u8(10);
                w.u64(*id);
            }
            Self::ReadIndexReply { id, index } => {
                w.u8(11);
                w.u64(*id);
                w.u8(u8::from(index.is_some()));
                w.u64(index.unwrap_or(0));
            }
        }
        w.0
    }

    pub fn decode(frame: Bytes) -> Result<Self, WireError> {
        let mut r = Reader(frame);
        let message = match r.u8()? {
            1 => Self::Vote {
                term: r.u64()?,
                last_index: r.u64()?,
                last_term: r.u64()?,
                last_state: Digest(r.array()?),
                pre: r.bool()?,
                transfer: r.bool()?,
            },
            2 => Self::VoteReply {
                term: r.u64()?,
                granted: r.bool()?,
                pre: r.bool()?,
            },
            3 => {
                let term = r.u64()?;
                let prev_index = r.u64()?;
                let prev_term = r.u64()?;
                let prev_state = Digest(r.array()?);
                let commit = r.u64()?;
                let count = r.u32()?;
                let mut entries = Vec::new();
                for _ in 0..count {
                    entries.push(Entry::decode(&mut r)?);
                }
                Self::Append {
                    term,
                    prev_index,
                    prev_term,
                    prev_state,
                    entries,
                    commit,
                }
            }
            4 => Self::AppendReply {
                term: r.u64()?,
                success: r.bool()?,
                index: r.u64()?,
                hint: r.u64()?,
            },
            5 => {
                let (term, first, commit) = (r.u64()?, r.u64()?, r.u64()?);
                let named = r.u8()? != 0;
                let state = Digest(r.array()?);
                Self::Heartbeat {
                    term,
                    first,
                    commit,
                    state: named.then_some(state),
                    seq: r.u64()?,
                }
            }
            6 => Self::HeartbeatReply {
                term: r.u64()?,
                seq: r.u64()?,
                apart: match r.u8()? {
                    0 => None,
                    _ => Some(Held {
                        index: r.u64()?,
                        term: r.u64()?,
                        origin: Digest(r.array()?),
                    }),
                },
            },
            7 => {
                let term = r.u64()?;
                let meta = SnapshotMeta::decode(&mut r)?;
                let size = r.u64()?;
                let offset = r.u64()?;
                let done = r.bool()?;
                Self::Snapshot {
                    term,
                    meta,
                    size,
                    offset,
                    data: r.bytes()?,
                    done,
                }
            }
            8 => Self::SnapshotReply {
                term: r.u64()?,
                index: r.u64()?,
                offset: r.u64()?,
                done: r.bool()?,
            },
            9 => Self::TimeoutNow { term: r.u64()? },
            10 => Self::ReadIndex { id: r.u64()? },
            11 => {
                let id = r.u64()?;
                let present = r.bool()?;
                let index = r.u64()?;
                Self::ReadIndexReply {
                    id,
                    index: present.then_some(index),
                }
            }
            _ => return Err(WireError::Invalid("message kind")),
        };
        r.end()?;
        if message.term().is_some_and(|term| term > MAX_TERM) {
            return Err(WireError::Invalid("term"));
        }
        Ok(message)
    }

    /// The term the sender says it is in, for messages that carry one.
    pub fn term(&self) -> Option<Term> {
        match self {
            Self::Vote { term, .. }
            | Self::VoteReply { term, .. }
            | Self::Append { term, .. }
            | Self::AppendReply { term, .. }
            | Self::Heartbeat { term, .. }
            | Self::HeartbeatReply { term, .. }
            | Self::Snapshot { term, .. }
            | Self::SnapshotReply { term, .. }
            | Self::TimeoutNow { term } => Some(*term),
            _ => None,
        }
    }

    /// Payload bytes, for bounding queues.
    pub fn size(&self) -> usize {
        match self {
            Self::Append { entries, .. } => entries.iter().map(Entry::size).sum(),
            Self::Snapshot { data, .. } => data.len(),
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Membership, Payload};

    #[test]
    fn a_term_no_election_reaches_is_refused() {
        let reply = |term| Message::AppendReply {
            term,
            success: false,
            index: 0,
            hint: 0,
        };
        let within = Bytes::from(reply(MAX_TERM).encode());
        assert_eq!(Message::decode(within), Ok(reply(MAX_TERM)));
        for term in [MAX_TERM + 1, u64::MAX] {
            let beyond = Bytes::from(reply(term).encode());
            assert_eq!(Message::decode(beyond), Err(WireError::Invalid("term")));
        }
    }

    #[test]
    fn every_message_round_trips() {
        let mut meta = SnapshotMeta {
            index: 9,
            term: 3,
            state: Digest([8; 16]),
            origin: Digest([8; 16]),
            terms: vec![(2, 1), (7, 3)],
            membership: Membership::single(7, "a:1".into(), crate::entry::KeyPin([3; 48])),
        };
        meta.membership.removed = [2, 5].into();
        let messages = [
            Message::Vote {
                term: 4,
                last_index: 10,
                last_term: 3,
                last_state: Digest([7; 16]),
                pre: true,
                transfer: false,
            },
            Message::VoteReply {
                term: 4,
                granted: true,
                pre: false,
            },
            Message::Append {
                term: 4,
                prev_index: 10,
                prev_term: 3,
                prev_state: Digest([6; 16]),
                entries: vec![
                    Entry {
                        index: 11,
                        term: 4,
                        state: Digest([8; 16]),
                        payload: Payload::Noop,
                    },
                    Entry {
                        index: 12,
                        term: 4,
                        state: Digest([8; 16]),
                        payload: Payload::Command(Bytes::from_static(b"x")),
                    },
                    Entry {
                        index: 13,
                        term: 4,
                        state: Digest([8; 16]),
                        payload: Payload::Membership(meta.membership.clone()),
                    },
                ],
                commit: 10,
            },
            Message::AppendReply {
                term: 4,
                success: false,
                index: 10,
                hint: 2,
            },
            Message::Heartbeat {
                term: 4,
                first: 9,
                commit: 10,
                state: Some(Digest([7; 16])),
                seq: 77,
            },
            Message::Heartbeat {
                term: 4,
                first: 9,
                commit: 0,
                state: None,
                seq: 78,
            },
            Message::HeartbeatReply {
                term: 4,
                seq: 77,
                apart: None,
            },
            Message::HeartbeatReply {
                term: 4,
                seq: 78,
                apart: Some(Held {
                    index: 9,
                    term: 3,
                    origin: Digest([6; 16]),
                }),
            },
            Message::Snapshot {
                term: 4,
                meta,
                size: 517,
                offset: 512,
                data: Bytes::from_static(b"chunk"),
                done: true,
            },
            Message::SnapshotReply {
                term: 4,
                index: 9,
                offset: 517,
                done: true,
            },
            Message::TimeoutNow { term: 4 },
            Message::ReadIndex { id: 5 },
            Message::ReadIndexReply {
                id: 5,
                index: Some(10),
            },
            Message::ReadIndexReply { id: 6, index: None },
        ];
        for message in messages {
            assert_eq!(
                Message::decode(Bytes::from(message.encode())).unwrap(),
                message
            );
        }
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        for len in 0..64 {
            let frame: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let _ = Message::decode(Bytes::from(frame));
        }
        let mut huge = vec![3u8];
        huge.extend_from_slice(&[0; 32]);
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Message::decode(Bytes::from(huge)).is_err());
    }
}
