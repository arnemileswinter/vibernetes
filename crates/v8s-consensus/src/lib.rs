//! Consensus for the store's write log.
//!
//! [`core`] is the Raft protocol as a pure state machine. [`Node`] runs it
//! against a [`LogStore`], a [`StateMachine`] and a [`Transport`].

pub mod cluster;
pub mod core;
mod entry;
mod machine;
mod message;
pub mod net;
mod node;
mod reads;
#[cfg(test)]
mod sim;
pub mod snapshot;
mod storage;
pub mod tls;
mod transport;
mod vouch;
mod wire;

pub use entry::{
    Digest, Entry, Index, KeyPin, Member, Membership, NodeId, Payload, SnapshotMeta, Term,
};
pub use machine::{InstallError, MachineError, SnapshotSink, SnapshotSource, StateMachine};
pub use message::Message;
pub use node::{
    ChangeError, Export, Failure, Node, Options, Part, ProposeError, ReadError, StartError,
};
pub use storage::{Identity, LogStore, Memory, Redb, StorageError};
pub use transport::{Reply, Transport, TransportError};
pub use wire::WireError;
