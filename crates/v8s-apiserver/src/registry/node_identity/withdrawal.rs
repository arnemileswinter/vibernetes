//! What ends requests that stay open when the node they came from is no longer that node.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use tokio::time::Interval;

use super::super::{Registry, UserInfo};
use super::{NODE_NETWORK_USER_PREFIX, NODE_USER_PREFIX};
use crate::authn::NODE_NAME_KEY;
use crate::serve::{Body, BoxError};

/// How soon after the revocation an open request ends.
const PERIOD: Duration = Duration::from_secs(2);

/// Watches over what one request holds open: the identity of the node it came from.
#[derive(Clone)]
pub struct Withdrawal {
    registry: Registry,
    node: Arc<str>,
    since: i64,
}

/// The node a user is, or runs on by the word of its token.
fn node_of(user: &UserInfo) -> Option<&str> {
    let name = user.name.as_str();
    name.strip_prefix(NODE_USER_PREFIX)
        .or_else(|| name.strip_prefix(NODE_NETWORK_USER_PREFIX))
        .or_else(|| user.extra.get(NODE_NAME_KEY)?.first().map(String::as_str))
}

impl Withdrawal {
    /// For a request of `user` that came at `received`; `None` when no node is behind it.
    #[must_use]
    pub fn of(registry: &Registry, user: &UserInfo, received: SystemTime) -> Option<Self> {
        node_of(user).map(|node| Self::of_node(registry, node, received))
    }

    /// For what is begun with `node` at `begun`.
    #[must_use]
    pub fn of_node(registry: &Registry, node: &str, begun: SystemTime) -> Self {
        let since = begun.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self {
            registry: registry.clone(),
            node: node.into(),
            since: i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        }
    }

    fn happened(&self) -> bool {
        // What cannot be looked up is not known to be good.
        self.registry
            .node_identities()
            .is_withdrawn(&self.node, self.since)
            .unwrap_or(true)
    }

    /// Resolves when the identity was withdrawn.
    pub async fn wait(&self) {
        loop {
            tokio::time::sleep(PERIOD).await;
            if self.happened() {
                return;
            }
        }
    }

    /// `body`, failing once the identity was withdrawn.
    #[must_use]
    pub fn ending(self, body: Body) -> Body {
        let mut tick = tokio::time::interval(PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Withdrawable {
            body,
            withdrawal: self,
            tick,
        }
        .boxed()
    }
}

/// Resolves when what `withdrawal` watches over was withdrawn; never without one.
pub async fn withdrawn(withdrawal: Option<&Withdrawal>) {
    match withdrawal {
        Some(withdrawal) => withdrawal.wait().await,
        None => std::future::pending().await,
    }
}

struct Withdrawable {
    body: Body,
    withdrawal: Withdrawal,
    tick: Interval,
}

impl hyper::body::Body for Withdrawable {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        while self.tick.poll_tick(context).is_ready() {
            if self.withdrawal.happened() {
                let gone = "the identity of the node was withdrawn";
                return Poll::Ready(Some(Err(gone.into())));
            }
        }
        Pin::new(&mut self.body).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
