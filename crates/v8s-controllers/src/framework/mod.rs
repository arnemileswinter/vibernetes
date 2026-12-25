//! What every controller is built from: shared caches, the worker loop, expectations,
//! ownership, pod creation, revision history, events and the clock.
//!
//! A controller takes what it needs from a [`Context`], registers handlers on the informers
//! it reads, and implements [`Reconciler`]. Its decisions are pure functions of what the
//! caches show; the framework does the I/O around them.

mod clock;
mod events;
mod expectations;
mod history;
mod informer;
pub mod metrics;
mod pod;
mod podcontrol;
mod refmanager;
pub mod resource;
mod rewrite;
mod runner;
mod selector;
mod status;
#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{mpsc, watch};
use v8s_api::client::Client;
use v8s_api::status::Status;

pub use self::clock::{Clock, SystemClock};
pub use self::events::{EventRecorder, EventType};
pub use self::expectations::{Expectations, UidTrackingExpectations};
pub use self::history::{
    History, REVISION_HASH_LABEL, equal_revision, find_equal_revisions, new_revision,
    next_revision, revision_hash, revision_name, sort_revisions, template_hash,
};
pub use self::informer::{Handler, Informer, Informers};
pub use self::pod::{
    DELETION_COST_ANNOTATION, deletion_cost, deletion_order, is_pod_active, is_pod_available,
    is_pod_ready, is_pod_terminal, is_pod_terminating, next_availability_check, pod_condition,
    pod_phase, sort_for_deletion,
};
pub use self::podcontrol::{PodControl, pod_from_template, slow_start_batch};
pub use self::refmanager::{Owner, RefManager, is_controlled_by};
pub use self::rewrite::rewritten;
pub(crate) use self::runner::restarted_on_panic;
pub use self::runner::{RESYNC, Reconciler, run_workers};
pub use self::selector::selector;
pub use self::status::{pod_template, update_status};

/// Turns `true` once, when the process is to stop.
pub type Shutdown = watch::Receiver<bool>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Api(#[from] Status),
    #[error("malformed object: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("{0}")]
    Invalid(String),
    /// What the sync waits for has not happened yet, and nothing is wrong so far.
    #[error("{0}")]
    Pending(String),
}

/// What a controller wants a client for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Reading single objects and writing: as the controller's own service account.
    Act,
    /// Listing and watching a resource to follow it: as the process itself, like the
    /// shared informers, since the role of a controller's account covers what it writes
    /// and not what it follows.
    Follow,
}

/// Makes the clients of a controller, from the name of its service account.
pub type Accounts = Arc<dyn Fn(&'static str, Purpose) -> Arc<dyn Client> + Send + Sync>;

/// What the controllers of one process share.
pub struct Context {
    /// The client of the process itself, which feeds the informers and writes the events.
    client: Arc<dyn Client>,
    accounts: Option<Accounts>,
    pub informers: Arc<Informers>,
    pub clock: Arc<dyn Clock>,
    events: mpsc::Sender<events::Event>,
    event_writer: Mutex<Option<events::EventWriter>>,
}

impl Context {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, clock: Arc<dyn Clock>) -> Self {
        let (events, writer) = events::channel();
        Self {
            informers: Arc::new(Informers::new(client.clone())),
            client,
            accounts: None,
            clock,
            events,
            event_writer: Mutex::new(Some(writer)),
        }
    }

    /// A context whose controllers each act as their own service account, so that none
    /// can do more than the role of its account allows.
    #[must_use]
    pub fn with_accounts(
        client: Arc<dyn Client>,
        clock: Arc<dyn Clock>,
        accounts: Accounts,
    ) -> Self {
        Self {
            accounts: Some(accounts),
            ..Self::new(client, clock)
        }
    }

    /// The client of the process itself, for the controller that makes the tokens of the
    /// accounts the others act as. Its role allows no other controller's writes.
    #[must_use]
    pub fn manager_client(&self) -> Arc<dyn Client> {
        self.client.clone()
    }

    /// The client of the controller whose service account in `kube-system` is `account`.
    #[must_use]
    pub fn client_for(&self, account: &'static str) -> Arc<dyn Client> {
        match &self.accounts {
            Some(accounts) => accounts(account, Purpose::Act),
            None => self.client.clone(),
        }
    }

    /// The client the controller of `account` starts its own lists and watches with,
    /// where the shared informers do not serve it.
    #[must_use]
    pub fn follower_for(&self, account: &'static str) -> Arc<dyn Client> {
        match &self.accounts {
            Some(accounts) => accounts(account, Purpose::Follow),
            None => self.client.clone(),
        }
    }

    /// A recorder of events reported by `component`, such as `replicaset-controller`.
    #[must_use]
    pub fn recorder(&self, component: &'static str) -> EventRecorder {
        events::recorder(self.events.clone(), component)
    }

    #[must_use]
    pub fn pod_control(&self, account: &'static str, component: &'static str) -> PodControl {
        PodControl::new(self.client_for(account), self.recorder(component))
    }

    /// Feeds the informers and writes recorded events until shutdown. Runs once.
    pub async fn run(&self, mut shutdown: Shutdown) {
        let writer = self
            .event_writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let events = async {
            if let Some(writer) = writer {
                writer.run(self.client.clone(), self.clock.clone()).await;
            }
        };
        let informers = self.informers.run(shutdown.clone());
        tokio::select! {
            ((), ()) = async { tokio::join!(informers, events) } => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
    }
}
