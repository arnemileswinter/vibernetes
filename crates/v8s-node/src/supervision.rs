//! Who notices when a task of the agent ends. None of them is meant to: one that ends,
//! by returning or by a panic, is counted and either started again or, when the node
//! cannot do without it, ends the agent for the service manager to start afresh.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

static ENDED: AtomicU64 = AtomicU64::new(0);

const RESTART_MIN: Duration = Duration::from_secs(1);
const RESTART_MAX: Duration = Duration::from_secs(60);

/// How many tasks of the agent have ended although they should not, since it started.
#[must_use]
pub fn ended_tasks() -> u64 {
    ENDED.load(Ordering::Relaxed)
}

/// The pause before the next start of something that has now ended `times` in a row.
pub(crate) fn restart_delay(times: u32) -> Duration {
    RESTART_MIN
        .saturating_mul(2u32.saturating_pow(times.saturating_sub(1)))
        .min(RESTART_MAX)
}

/// Runs what `start` makes for ever: when it returns it is started again, after a pause
/// that grows while it keeps ending early.
pub(crate) async fn restarting<F, Fut>(name: &'static str, mut start: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut times = 0;
    loop {
        let began = Instant::now();
        start().await;
        ENDED.fetch_add(1, Ordering::Relaxed);
        times = if began.elapsed() >= RESTART_MAX {
            1
        } else {
            times + 1
        };
        let pause = restart_delay(times);
        tracing::error!(task = name, ?pause, "a task of the agent ended; it is started again");
        tokio::time::sleep(pause).await;
    }
}

/// Runs `task` as a task of its own, so that a panic in it ends nothing else, and tells
/// how it ended. The task is aborted when the returned future is dropped.
pub(crate) async fn isolated<T: Send + 'static>(
    task: impl Future<Output = T> + Send + 'static,
) -> Result<T, JoinError> {
    struct AbortOnDrop<T>(JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut running = AbortOnDrop(tokio::spawn(task));
    (&mut running.0).await
}

/// Counts and reports a task that ended by a panic.
pub(crate) fn crashed(name: &str, detail: &str, error: &JoinError) {
    ENDED.fetch_add(1, Ordering::Relaxed);
    tracing::error!(task = name, detail, %error, "a task of the agent crashed");
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;

    use super::*;

    #[test]
    fn restarts_are_paused_longer_and_longer_up_to_a_minute() {
        let pauses: Vec<u64> = [1, 2, 3, 7, 40].map(|n| restart_delay(n).as_secs()).to_vec();
        assert_eq!(pauses, [1, 2, 4, 60, 60]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_ends_is_started_again() {
        let starts = Arc::new(AtomicU32::new(0));
        let counted = starts.clone();
        let running = tokio::spawn(restarting("test", move || {
            counted.fetch_add(1, Ordering::Relaxed);
            async {}
        }));
        tokio::time::sleep(Duration::from_secs(8)).await;
        // Started at 0 s, and again after pauses of 1, 2 and 4 seconds.
        assert_eq!(starts.load(Ordering::Relaxed), 4);
        running.abort();
    }

    #[tokio::test]
    async fn a_panic_stays_in_its_task() {
        let ended = isolated(async {
            assert!(std::hint::black_box(false), "boom");
        })
        .await;
        assert!(ended.unwrap_err().is_panic());
        assert_eq!(isolated(async { 7 }).await.unwrap(), 7);
    }
}
