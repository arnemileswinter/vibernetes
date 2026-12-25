//! What a panic costs. A panic in a task that serves one request or one connection
//! ends that task and is counted; a panic in a task or thread the process cannot work
//! without ends the process with a failure code, so that its supervisor restarts it.

use std::future::Future;
use std::process;

use tracing::error;

tokio::task_local! {
    static CRITICAL: &'static str;
}

/// The exit code of a process that stopped because a critical task panicked.
pub const EXIT_CODE: i32 = 101;

/// Marks `task` as one the process cannot work without: when it panics, the process
/// exits. Tasks it spawns are not marked: a long-lived task is started through
/// [`crate::supervise`], which sees the end of each one.
pub fn critical<F: Future>(name: &'static str, task: F) -> impl Future<Output = F::Output> {
    CRITICAL.scope(name, task)
}

/// Whether a panic on a thread outside the runtime ends the process. It does unless
/// whoever started the thread turns its panic into an error of its own.
fn fatal_outside(thread: Option<&str>) -> bool {
    thread != Some(v8s_cel::COMPILER_THREAD)
}

/// Installs the process-wide panic hook. Every panic is reported and counted in
/// `v8s_panics_total`. The process exits on a panic in a [`critical`] task and on a
/// panic in a thread that is not a runtime thread: the store writer and the consensus
/// log run on such threads. A panic of the expression compiler is the exception, it
/// fails the one expression. A panic in the main task ends the process by itself.
pub fn install() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        v8s_apiserver::metrics::panicked("any");
        let critical = CRITICAL.try_with(|name| *name).ok();
        let thread = std::thread::current();
        let outside =
            tokio::runtime::Handle::try_current().is_err() && fatal_outside(thread.name());
        if let Some(task) = critical {
            error!(task, "a critical task panicked: exiting");
            process::exit(EXIT_CODE);
        }
        if outside {
            error!(
                thread = thread.name().unwrap_or("unnamed"),
                "a thread outside the runtime panicked: exiting"
            );
            process::exit(EXIT_CODE);
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::fatal_outside;

    #[test]
    fn only_the_expression_compiler_may_panic_outside_the_runtime() {
        assert!(fatal_outside(None));
        assert!(fatal_outside(Some("store-writer")));
        assert!(!fatal_outside(Some(v8s_cel::COMPILER_THREAD)));
    }
}
