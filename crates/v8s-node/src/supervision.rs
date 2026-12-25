//! Who notices when a task of the agent ends. None of them is meant to: one that ends,
//! by returning or by a panic, is counted and either started again or, when the node
//! cannot do without it, ends the agent for the service manager to start afresh.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use v8s_api::contain::Panicked;
use v8s_metrics::{CounterVec, Encoder};

// The same families as the server's, so that one query covers both.
static RESTARTS: CounterVec<1> = CounterVec::new(
    "v8s_task_restarts_total",
    "Counter of long-lived tasks of the process that ended and were started again or ended the process, by task.",
    ["task"],
    32,
    (),
);
static PANICS: CounterVec<1> = CounterVec::new(
    "v8s_panics_total",
    "Counter of panics caught at a task boundary, by the kind of task that panicked.",
    ["task"],
    32,
    (),
);

/// Writes the counters of ended and crashed tasks.
pub(crate) fn collect(out: &mut Encoder) {
    out.collect(&RESTARTS);
    out.collect(&PANICS);
}

/// Counts the end of the long-lived task `task`: it is started again, or its end ends
/// the agent. `task` is one of a fixed set of names, never the name of a pod.
pub(crate) fn restarted(task: &str) {
    RESTARTS.with(&[task]).inc();
}

/// Counts and reports a task of the kind `task` that ended although it should not
/// have. `detail` says which one it was and goes to the log only.
pub(crate) fn ended(task: &str, detail: &str) {
    restarted(task);
    tracing::error!(task, detail, "a task of the agent ended");
}

const RESTART_MIN: Duration = Duration::from_secs(1);
const RESTART_MAX: Duration = Duration::from_secs(60);

/// The pause before the next start of something that has now ended `times` in a row.
pub(crate) fn restart_delay(times: u32) -> Duration {
    RESTART_MIN
        .saturating_mul(2u32.saturating_pow(times.saturating_sub(1)))
        .min(RESTART_MAX)
}

/// Runs `work` on one thing among others, such as a pod, or on one of the duties of a loop.
/// A panic in it ends only it: it is counted and reported, and there is no result.
/// `detail` says which one it was and goes to the log only.
pub(crate) async fn contained<T>(
    task: &'static str,
    detail: &str,
    work: impl Future<Output = T>,
) -> Option<T> {
    let ended = v8s_api::contain::contained(work).await;
    ended.map_err(|error| panicked(task, detail, &error)).ok()
}

/// As [`contained`], for work that waits for nothing.
pub(crate) fn caught<T>(task: &'static str, detail: &str, work: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(work))
        .map_err(|panic| panicked(task, detail, &Panicked::from(panic)))
        .ok()
}

fn panicked(task: &str, detail: &str, error: &Panicked) {
    PANICS.with(&[task]).inc();
    tracing::error!(task, detail, %error, "a task of the agent crashed");
}

/// Runs what `start` makes for ever: when it returns or panics it is started again,
/// after a pause that grows while it keeps ending early. What `start` makes must be
/// fit to run more than once.
pub(crate) async fn restarting<F, Fut>(name: &'static str, mut start: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut times = 0;
    loop {
        let began = Instant::now();
        // Boxed: the tasks of the agent run side by side in one future.
        contained(name, "", Box::pin(start())).await;
        restarted(name);
        times = if began.elapsed() >= RESTART_MAX {
            1
        } else {
            times + 1
        };
        let pause = restart_delay(times);
        tracing::error!(
            task = name,
            ?pause,
            "a task of the agent ended; it is started again"
        );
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

/// Counts and reports a task of the kind `task` that ended by a panic. `detail` says
/// which one it was (a pod, a route) and goes to the log only.
pub(crate) fn crashed(task: &str, detail: &str, error: &JoinError) {
    PANICS.with(&[task]).inc();
    tracing::error!(task, detail, %error, "a task of the agent crashed");
}

/// How many tasks of the kind `task` ended by a panic so far.
#[cfg(test)]
pub(crate) fn panics(task: &str) -> u64 {
    PANICS.with(&[task]).get()
}

/// Spawns a task that is not started again: a panic in it ends only it, and is counted
/// and reported as by [`crashed`]. Aborting the returned handle aborts the task.
pub(crate) fn spawn_watched<F>(
    task: &'static str,
    detail: impl Into<String>,
    future: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let detail = detail.into();
    tokio::spawn(async move {
        if let Err(error) = isolated(future).await
            && error.is_panic()
        {
            crashed(task, &detail, &error);
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[test]
    fn restarts_are_paused_longer_and_longer_up_to_a_minute() {
        let pauses: Vec<u64> = [1, 2, 3, 7, 40]
            .map(|n| restart_delay(n).as_secs())
            .to_vec();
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
        assert_eq!(RESTARTS.with(&["test"]).get(), 4);
        running.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_panics_is_started_again() {
        let starts = Arc::new(AtomicU32::new(0));
        let counted = starts.clone();
        let running = tokio::spawn(restarting("panicking", move || {
            let first = counted.fetch_add(1, Ordering::Relaxed) == 0;
            async move {
                assert!(!std::hint::black_box(first), "boom");
                std::future::pending::<()>().await;
            }
        }));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(starts.load(Ordering::Relaxed), 2);
        assert_eq!(PANICS.with(&["panicking"]).get(), 1);
        assert_eq!(RESTARTS.with(&["panicking"]).get(), 1);
        assert!(!running.is_finished());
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

        let broken = contained("contained", "detail", async {
            assert!(std::hint::black_box(false), "boom");
        });
        assert_eq!(broken.await, None);
        assert_eq!(contained("contained", "detail", async { 7 }).await, Some(7));
        assert_eq!(PANICS.with(&["contained"]).get(), 1);

        let broken = caught("caught", "detail", || {
            assert!(std::hint::black_box(false), "boom");
        });
        assert_eq!(broken, None);
        assert_eq!(caught("caught", "detail", || 7), Some(7));
        assert_eq!(PANICS.with(&["caught"]).get(), 1);

        spawn_watched("watched", "detail", async {
            assert!(std::hint::black_box(false), "boom");
        })
        .await
        .unwrap();
        assert_eq!(PANICS.with(&["watched"]).get(), 1);
    }
}
