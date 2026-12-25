//! Who watches the tasks that live as long as the process. Every such task is started here,
//! so that its end, by return or by panic, is seen at once, reported under its name and
//! counted in `v8s_task_restarts_total`. What happens then is one of two things:
//!
//! - a task the process can do without for a moment is started again, after a wait that
//!   doubles from [`RESTART_MIN`] to [`RESTART_MAX`] while it keeps ending;
//! - a task whose end leaves the process unsafe or useless ends the process with a failure
//!   code, so that its supervisor starts it again. A process that exits is not ready.
//!
//! Aborting the returned handle ends the watched task with its watcher.

use std::future::Future;
use std::process;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinError, JoinHandle};
use tokio::time::Instant;
use tracing::error;

use crate::panics;

pub const RESTART_MIN: Duration = Duration::from_secs(1);
pub const RESTART_MAX: Duration = Duration::from_secs(60);

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Waits for `run` and takes it along if the waiting itself is cancelled.
async fn ended<T>(run: JoinHandle<T>) -> Result<T, JoinError> {
    let abort = AbortOnDrop(run.abort_handle());
    let ended = run.await;
    drop(abort);
    ended
}

fn report<T>(name: &'static str, ended: &Result<T, JoinError>, then: &'static str) {
    match ended {
        Ok(_) => error!(task = name, then, "a long-lived task ended"),
        Err(cause) if cause.is_panic() => {
            error!(task = name, %cause, then, "a long-lived task panicked");
        }
        Err(cause) => error!(task = name, %cause, then, "a long-lived task was cancelled"),
    }
    v8s_apiserver::metrics::restarted(name);
}

/// How a task that was [`watched`] ended.
pub struct Ended {
    pub name: &'static str,
    pub panicked: bool,
}

/// Runs `task` as a task of its own and says under its name how it ended, for an owner that
/// keeps several and decides itself what the end of one means. Dropping the future ends
/// the task.
pub async fn watched<Fut>(name: &'static str, task: Fut) -> Ended
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let panicked = ended(tokio::spawn(task)).await.is_err();
    Ended { name, panicked }
}

/// The waits between restarts.
#[derive(Clone, Copy)]
struct Backoff {
    min: Duration,
    max: Duration,
}

const BACKOFF: Backoff = Backoff {
    min: RESTART_MIN,
    max: RESTART_MAX,
};

fn is_told(stopped: Option<&watch::Receiver<bool>>) -> bool {
    stopped.is_some_and(|stopped| *stopped.borrow())
}

/// Resolves once the task is told to stop; never when nobody can tell it any more.
async fn told(stopped: Option<&mut watch::Receiver<bool>>) {
    if let Some(stopped) = stopped
        && stopped.wait_for(|stop| *stop).await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

async fn keep_running<F, Fut>(
    name: &'static str,
    backoff: Backoff,
    mut stopped: Option<watch::Receiver<bool>>,
    mut make: F,
) where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let mut wait = backoff.min;
    loop {
        if is_told(stopped.as_ref()) {
            return;
        }
        let started = Instant::now();
        let run = ended(tokio::spawn(make())).await;
        if is_told(stopped.as_ref()) {
            return;
        }
        report(name, &run, "starting it again");
        if started.elapsed() >= backoff.max {
            wait = backoff.min;
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = told(stopped.as_mut()) => return,
        }
        wait = (wait * 2).min(backoff.max);
    }
}

/// Runs what `make` makes, and makes it again whenever it ends.
pub fn restartable<F, Fut>(name: &'static str, make: F) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    tokio::spawn(keep_running(name, BACKOFF, None, make))
}

/// Runs what `make` makes, and makes it again whenever it ends, until `stopped` turns true:
/// an end after that is the end, and nothing is made from then on. Dropping the future ends
/// the task.
pub async fn restarted_until<F, Fut>(name: &'static str, stopped: watch::Receiver<bool>, make: F)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    keep_running(name, BACKOFF, Some(stopped), make).await;
}

/// [`restarted_until`] as a task of its own.
pub fn restartable_until<F, Fut>(
    name: &'static str,
    stopped: watch::Receiver<bool>,
    make: F,
) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    tokio::spawn(restarted_until(name, stopped, make))
}

async fn fatal_when_ended<T>(name: &'static str, run: JoinHandle<T>, fatal: impl FnOnce()) {
    let run = ended(run).await;
    report(name, &run, "exiting");
    fatal();
}

fn exit() {
    process::exit(panics::EXIT_CODE);
}

/// Runs a task the process cannot work without and that never ends by itself: when it
/// ends, the process exits.
pub fn critical<Fut>(name: &'static str, task: Fut) -> JoinHandle<()>
where
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    let run = tokio::spawn(panics::critical(name, task));
    tokio::spawn(fatal_when_ended(name, run, exit))
}

/// As [`critical`], for a task that someone else started.
pub fn critical_handle<T: Send + 'static>(
    name: &'static str,
    run: JoinHandle<T>,
) -> JoinHandle<()> {
    tokio::spawn(fatal_when_ended(name, run, exit))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    const QUICK: Backoff = Backoff {
        min: Duration::from_millis(1),
        max: Duration::from_millis(4),
    };

    async fn until(mut done: impl FnMut() -> bool) {
        for _ in 0..2000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("did not happen in time");
    }

    #[tokio::test]
    async fn a_task_that_panics_or_returns_is_started_again_and_counted() {
        let name = "test-restartable";
        let before = v8s_apiserver::metrics::restarts(name);
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let watcher = tokio::spawn(keep_running(name, QUICK, None, move || {
            let run = counted.fetch_add(1, Ordering::Relaxed);
            async move {
                match run {
                    0 => panic!("the first run panics"),
                    1 => {}
                    _ => std::future::pending::<()>().await,
                }
            }
        }));
        until(|| runs.load(Ordering::Relaxed) == 3).await;
        assert_eq!(v8s_apiserver::metrics::restarts(name) - before, 2);
        watcher.abort();
    }

    #[tokio::test]
    async fn aborting_the_watcher_ends_the_task() {
        let alive = Arc::new(());
        let held = alive.clone();
        let watcher = tokio::spawn(keep_running("test-abort", QUICK, None, move || {
            let held = held.clone();
            async move {
                let _held = held;
                std::future::pending::<()>().await;
            }
        }));
        until(|| Arc::strong_count(&alive) == 3).await;
        watcher.abort();
        until(|| Arc::strong_count(&alive) == 1).await;
    }

    #[tokio::test]
    async fn a_task_told_to_stop_is_not_started_again() {
        let (stop, stopped) = watch::channel(false);
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let waiting = stopped.clone();
        let watcher = tokio::spawn(keep_running(
            "test-stopped",
            QUICK,
            Some(stopped),
            move || {
                counted.fetch_add(1, Ordering::Relaxed);
                let mut waiting = waiting.clone();
                async move {
                    let _ = waiting.wait_for(|stop| *stop).await;
                }
            },
        ));
        until(|| runs.load(Ordering::Relaxed) == 1).await;
        stop.send_replace(true);
        watcher.await.unwrap();
        assert_eq!(runs.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_told_to_stop_while_it_waits_ends_at_once_and_is_not_started_again() {
        let (stop, stopped) = watch::channel(false);
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let watcher = tokio::spawn(restarted_until("test-waiting", stopped, move || {
            counted.fetch_add(1, Ordering::Relaxed);
            async { assert!(!std::hint::black_box(true), "every run panics") }
        }));
        // Runs at 0, 1, 3, 7, 15 and 31 seconds; the next one would come at 63.
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert_eq!(runs.load(Ordering::Relaxed), 6);
        stop.send_replace(true);
        let told = Instant::now();
        watcher.await.unwrap();
        assert!(told.elapsed() < Duration::from_secs(1));
        assert_eq!(runs.load(Ordering::Relaxed), 6);
    }

    #[tokio::test]
    async fn a_task_already_told_to_stop_is_never_started() {
        let (_stop, stopped) = watch::channel(true);
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        restarted_until("test-never", stopped, move || {
            counted.fetch_add(1, Ordering::Relaxed);
            std::future::pending::<()>()
        })
        .await;
        assert_eq!(runs.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn the_end_of_a_critical_task_is_fatal_whether_it_returns_or_panics() {
        for panics in [false, true] {
            let name = "test-critical";
            let before = v8s_apiserver::metrics::restarts(name);
            let fatal = Arc::new(AtomicBool::new(false));
            let seen = fatal.clone();
            let run = tokio::spawn(async move {
                assert!(!panics, "the task panics");
            });
            fatal_when_ended(name, run, move || seen.store(true, Ordering::Relaxed)).await;
            assert!(fatal.load(Ordering::Relaxed), "panics: {panics}");
            assert_eq!(v8s_apiserver::metrics::restarts(name) - before, 1);
        }
    }
}
