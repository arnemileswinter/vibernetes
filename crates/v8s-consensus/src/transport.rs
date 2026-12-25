use std::future::Future;

use crate::core::{Change, Rejected};
use crate::entry::{Membership, NodeId};
use crate::message::Message;

/// How servers reach each other. Protocol messages are datagrams: the
/// transport may drop them, and consensus repairs that. Requests are
/// answered or fail.
pub trait Transport: Send + Sync + 'static {
    /// Queues `message` for `to` without waiting; drops it when the peer is
    /// unreachable or its queue is full.
    fn send(&self, to: NodeId, message: Message);

    /// The servers to keep connections to, with their addresses.
    fn set_members(&self, membership: &Membership);

    /// Asks the server at `address` to change the membership.
    fn request(
        &self,
        address: &str,
        change: Change,
    ) -> impl Future<Output = Result<Reply, TransportError>> + Send;
}

/// Answer to a membership request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Done,
    /// Ask the leader instead, if one is named.
    NotLeader {
        leader: Option<(NodeId, String)>,
    },
    Refused(Rejected),
    /// The change may or may not have happened; asking again is safe.
    Unknown,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("cannot reach {address}: {source}")]
    Unreachable {
        address: String,
        source: std::io::Error,
    },
    #[error("peer at {0} is not a control-plane server of this cluster")]
    Unauthorized(String),
    #[error("peer sent an invalid frame: {0}")]
    Protocol(#[from] crate::wire::WireError),
    #[error("no answer in time")]
    Timeout,
}
