use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::BoxFuture;
use v8s_api::client::cache::ObjectKey;
use v8s_api::client::queue::WorkQueue;
use v8s_api::contain::contained;

use super::{Error, Informer, Informers, Shutdown, metrics};

/// How often a controller looks at all of its objects, whatever the watches told. The first
/// time comes up to as much later, by the controller's name, so that they do not all start at
/// once.
pub const RESYNC: Duration = Duration::from_secs(3600);

/// A controller that works off a queue of object keys.
pub trait Reconciler: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    fn queue(&self) -> &WorkQueue<ObjectKey>;

    /// The objects whose keys the queue takes. All of them are queued every [`RESYNC`], which
    /// finds what no event announced; none for a controller that sees to that itself.
    fn objects(&self) -> Vec<&Arc<Informer>>;

    /// Brings the world closer to what the object under `key` asks for. An error requeues the
    /// key with backoff.
    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>>;

    /// Whether `error` is likely to be over at one of the next tries, so that only one that
    /// stays is worth a warning.
    fn is_passing(&self, error: &Error) -> bool {
        matches!(error, Error::Pending(_))
    }
}

/// The failures in a row after which none counts as passing: with the default pacing of a
/// queue, close to three minutes.
const PATIENCE: u32 = 15;

fn is_worth_a_warning(controller: &dyn Reconciler, error: &Error, failures: u32) -> bool {
    failures >= PATIENCE || !controller.is_passing(error)
}

/// Hands a key back to its queue if the sync that holds it does not come to an end: a panic
/// in one sync must not take the key out of the controller's hands for good.
struct Held<'a> {
    queue: &'a WorkQueue<ObjectKey>,
    key: &'a ObjectKey,
    finished: bool,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.queue.add_rate_limited(self.key.clone());
            self.queue.done(self.key);
        }
    }
}

async fn work(controller: Arc<dyn Reconciler>) {
    let queue = controller.queue();
    let name = controller.name();
    while let Some((key, waited)) = queue.take().await {
        metrics::taken(name, waited, queue.len());
        let started = Instant::now();
        let under_way = metrics::UnderWay::start(name, started);
        let mut held = Held {
            queue,
            key: &key,
            finished: false,
        };
        match controller.sync(&key).await {
            Ok(()) => queue.forget(&key),
            Err(error) => {
                if is_worth_a_warning(&*controller, &error, queue.num_requeues(&key)) {
                    tracing::warn!(controller = name, %key, %error, "sync failed");
                } else {
                    tracing::debug!(controller = name, %key, %error, "sync failed, trying again");
                }
                metrics::retried(name);
                queue.add_rate_limited(key.clone());
            }
        }
        queue.done(&key);
        held.finished = true;
        drop(held);
        drop(under_way);
        metrics::worked(name, started.elapsed(), queue.len());
    }
}

/// The wait before a worker that ended is started again: doubles from [`RESTART_MIN`] to
/// [`RESTART_MAX`] and starts over once a worker has run for [`RESTART_MAX`].
pub const RESTART_MIN: Duration = Duration::from_secs(1);
pub const RESTART_MAX: Duration = Duration::from_secs(60);

/// Runs what `make` makes and, when a panic ends it, makes it again after a wait that grows
/// while that keeps happening. For the followers inside a controller, whose end nobody else
/// would notice.
pub(crate) async fn restarted_on_panic<Fut>(name: &str, make: impl Fn() -> Fut)
where
    Fut: Future<Output = ()>,
{
    let mut wait = RESTART_MIN;
    loop {
        let started = Instant::now();
        let Err(error) = contained(make()).await else {
            return;
        };
        tracing::error!(controller = name, %error, "a part of a controller ended; starting it again");
        metrics::worker_restarted(name);
        if started.elapsed() >= RESTART_MAX {
            wait = RESTART_MIN;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RESTART_MAX);
    }
}

fn first_resync(name: &str) -> Duration {
    let sum: u64 = name.bytes().map(|byte| u64::from(byte) * 37).sum();
    RESYNC + Duration::from_secs(sum % RESYNC.as_secs())
}

/// Runs `workers` workers of a controller once the informers are filled, until shutdown; the
/// workers finish the key they hold.
pub async fn run_workers(
    informers: Arc<Informers>,
    controller: Arc<dyn Reconciler>,
    workers: usize,
    mut shutdown: Shutdown,
) {
    tokio::select! {
        () = informers.wait_synced() => {}
        _ = shutdown.wait_for(|stop| *stop) => return,
    }
    let name = controller.name();
    informers.begin(name);
    let mut tasks = JoinSet::new();
    for _ in 0..workers.max(1) {
        tasks.spawn(work(controller.clone()));
    }
    // A worker ends before shutdown only by a panic in a sync. It is replaced, so that the
    // controller keeps its workers, after a wait that grows while the panics keep coming.
    let mut wait = RESTART_MIN;
    let mut last_restart = Instant::now();
    let mut resync = tokio::time::interval_at(Instant::now() + first_resync(name), RESYNC);
    resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let ended = tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => break,
            _ = resync.tick() => {
                for object in controller.objects().iter().flat_map(|informer| informer.list()) {
                    controller.queue().add(ObjectKey::of(&object));
                }
                continue;
            }
            Some(ended) = tasks.join_next() => ended,
        };
        match ended {
            Err(error) if error.is_panic() => {
                tracing::error!(controller = name, %error, "a worker panicked; starting another");
            }
            Err(error) => {
                tracing::error!(controller = name, %error, "a worker was cancelled; starting another");
            }
            Ok(()) => {
                tracing::error!(
                    controller = name,
                    "a worker ended while its queue is open; starting another"
                );
            }
        }
        metrics::worker_restarted(name);
        if last_restart.elapsed() >= RESTART_MAX {
            wait = RESTART_MIN;
        }
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => break,
            () = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(RESTART_MAX);
        last_restart = Instant::now();
        tasks.spawn(work(controller.clone()));
    }
    controller.queue().shut_down();
    while let Some(ended) = tasks.join_next().await {
        if let Err(error) = ended {
            tracing::error!(controller = name, %error, "a worker ended abnormally at shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::ident::GroupResource;
    use v8s_api::status::Status;

    use super::*;

    struct Patient(WorkQueue<ObjectKey>);

    impl Reconciler for Patient {
        fn name(&self) -> &'static str {
            "patient"
        }

        fn queue(&self) -> &WorkQueue<ObjectKey> {
            &self.0
        }

        fn objects(&self) -> Vec<&Arc<Informer>> {
            Vec::new()
        }

        fn sync<'a>(&'a self, _: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn a_failure_that_passes_is_a_warning_only_once_it_stays() {
        let controller = Patient(WorkQueue::default());
        let pending = Error::Pending("not there yet".into());
        assert!(!is_worth_a_warning(&controller, &pending, 0));
        assert!(!is_worth_a_warning(&controller, &pending, PATIENCE - 1));
        assert!(is_worth_a_warning(&controller, &pending, PATIENCE));

        let pods = GroupResource::from_static("", "pods");
        let conflict = Error::Api(Status::conflict(&pods, "p", "modified"));
        assert!(is_worth_a_warning(&controller, &conflict, 0));
    }
}
