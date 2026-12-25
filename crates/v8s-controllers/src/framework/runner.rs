use std::sync::Arc;

use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::BoxFuture;
use v8s_api::client::cache::ObjectKey;
use v8s_api::client::queue::WorkQueue;

use super::{Error, Informers, Shutdown, metrics};

/// A controller that works off a queue of object keys.
pub trait Reconciler: Send + Sync + 'static {
    fn name(&self) -> &'static str;

    fn queue(&self) -> &WorkQueue<ObjectKey>;

    /// Brings the world closer to what the object under `key` asks for. An error requeues the
    /// key with backoff.
    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>>;
}

async fn work(controller: Arc<dyn Reconciler>) {
    let queue = controller.queue();
    let name = controller.name();
    while let Some((key, waited)) = queue.take().await {
        metrics::taken(name, waited, queue.len());
        let started = Instant::now();
        match controller.sync(&key).await {
            Ok(()) => queue.forget(&key),
            Err(error) => {
                tracing::warn!(controller = name, %key, %error, "sync failed");
                metrics::retried(name);
                queue.add_rate_limited(key.clone());
            }
        }
        queue.done(&key);
        metrics::worked(name, started.elapsed(), queue.len());
    }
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
    let mut tasks = JoinSet::new();
    for _ in 0..workers.max(1) {
        tasks.spawn(work(controller.clone()));
    }
    let _ = shutdown.wait_for(|stop| *stop).await;
    controller.queue().shut_down();
    while tasks.join_next().await.is_some() {}
}
