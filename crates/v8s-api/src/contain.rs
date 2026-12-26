//! Keeps a panic in the work on one object from ending the work on the others.

use std::any::Any;
use std::future::{Future, poll_fn};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The work ended by a panic, with this message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("panicked: {0}")]
pub struct Panicked(String);

impl From<Box<dyn Any + Send>> for Panicked {
    fn from(panic: Box<dyn Any + Send>) -> Self {
        let message = panic
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("no message");
        Self(message.to_owned())
    }
}

/// Runs `work`, whose panic becomes an error. For work that shares state with others only
/// behind locks that survive a panic of their holder, or whose caller puts right what the
/// work may have left half done.
///
/// # Errors
/// The work panicked.
pub fn contained<T>(work: impl Future<Output = T>) -> impl Future<Output = Result<T, Panicked>> {
    // Boxed: contained work contains other work, and unboxed each layer would have all
    // below it on the stack, more than once while it is moved.
    let mut work = Box::pin(work);
    poll_fn(move |context| {
        // Not polled again after a panic: the error is the end of this future.
        match catch_unwind(AssertUnwindSafe(|| work.as_mut().poll(context))) {
            Ok(polled) => polled.map(Ok),
            Err(panic) => std::task::Poll::Ready(Err(Panicked::from(panic))),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_before_or_after_a_wait_is_an_error_with_its_message() {
        assert_eq!(contained(async { 7 }).await, Ok(7));
        let at_once = contained(async {
            assert!(!std::hint::black_box(true), "at once");
        });
        assert_eq!(at_once.await.unwrap_err().to_string(), "panicked: at once");
        let later = contained(async {
            tokio::task::yield_now().await;
            let object = "web";
            assert!(!std::hint::black_box(true), "later, at {object}");
        });
        let message = later.await.unwrap_err().to_string();
        assert_eq!(message, "panicked: later, at web");
    }
}
