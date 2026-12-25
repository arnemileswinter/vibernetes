use std::future::Future;

use bytes::Bytes;

use crate::entry::Index;

/// What consensus replicates. The store's write log implements this in the
/// wiring layer: `apply` replays one batch, a snapshot is a dump.
///
/// Durability is the state machine's own business and may lag: after a crash
/// the entries above [`durable`](Self::durable) are applied again from the
/// log, which is the only thing synced per commit. What must hold is that the
/// durable state is exactly the result of applying a prefix of the log.
pub trait StateMachine: Send + 'static {
    type Source: SnapshotSource;
    type Sink: SnapshotSink;

    /// The index the durable state corresponds to. Called once, first.
    fn durable(&mut self) -> impl Future<Output = Result<Index, MachineError>> + Send;

    /// Looks at a command the log holds. Called at start for each of them,
    /// in order, those the durable state reflects included, before the
    /// member votes, leads or answers anything. An error means that the log
    /// does not go on from this state, and the member does not start.
    fn check(&mut self, _index: Index, _command: &Bytes) -> Result<(), MachineError> {
        Ok(())
    }

    /// Applies the entry at `index`, which follows the last applied one.
    /// `command` is `None` for entries consensus wrote for itself; the index
    /// advances all the same.
    fn apply(
        &mut self,
        index: Index,
        command: Option<Bytes>,
    ) -> impl Future<Output = Result<(), MachineError>> + Send;

    /// Makes everything applied so far durable and returns its index.
    fn sync(&mut self) -> impl Future<Output = Result<Index, MachineError>> + Send;

    /// An image of the state after the last applied entry, and that entry's index.
    fn snapshot(
        &mut self,
    ) -> impl Future<Output = Result<(Index, Self::Source), MachineError>> + Send;

    /// Somewhere to stage an image that arrives in chunks.
    fn sink(&mut self) -> Result<Self::Sink, MachineError>;

    /// Replaces the whole state with a staged image of the state at `index`,
    /// atomically and durably.
    fn install(
        &mut self,
        index: Index,
        image: Self::Sink,
    ) -> impl Future<Output = Result<(), InstallError>> + Send;
}

pub trait SnapshotSource: Send + 'static {
    /// The length of the whole image in bytes. The receiver is told it
    /// first and takes no byte more.
    fn size(&self) -> u64;

    /// The next at most `max_bytes` of the image; `None` after the last.
    fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError>;
}

pub trait SnapshotSink: Send + 'static {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError>;
}

/// Why an image of the state was not installed.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    /// The image is not one the state machine can hold. Nothing changed,
    /// and another image may be tried.
    #[error("refused an image of the state: {0}")]
    Image(#[source] MachineError),
    /// The storage failed. Which state is durable, the old one or the new
    /// one, only a restart tells.
    #[error(transparent)]
    Storage(MachineError),
}

#[derive(Debug, thiserror::Error)]
#[error("state machine: {0}")]
pub struct MachineError(#[source] Box<dyn std::error::Error + Send + Sync>);

impl MachineError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}
