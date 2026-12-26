//! What the runtime is still making, whether or not anybody waits for it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

/// What is made after its owner was removed belongs to nothing, and containerd dies when it
/// is asked to stop a container without a sandbox.
#[derive(Debug, Default)]
pub(super) struct Creations {
    /// How many there are, by the uid of the pod that gets a sandbox, the id of the sandbox
    /// that gets a container, or that of the container that is started.
    under_way: Mutex<HashMap<String, usize>>,
    ended: Notify,
}

/// One creation; it has ended, however it did, when this is dropped.
#[derive(Debug)]
pub(super) struct Creation {
    creations: Arc<Creations>,
    of: String,
}

impl Creations {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn begin(self: &Arc<Self>, of: &str) -> Creation {
        *self.lock().entry(of.to_owned()).or_default() += 1;
        Creation {
            creations: self.clone(),
            of: of.to_owned(),
        }
    }

    pub(super) fn are_under_way(&self, of: &str) -> bool {
        self.lock().contains_key(of)
    }

    /// Returns when no creation of `of` is under way.
    pub(super) async fn are_over(&self, of: &str) {
        loop {
            let ended = self.ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if !self.are_under_way(of) {
                return;
            }
            ended.await;
        }
    }
}

impl Drop for Creation {
    fn drop(&mut self) {
        let mut under_way = self.creations.lock();
        if let Some(count) = under_way.get_mut(&self.of) {
            *count -= 1;
            if *count == 0 {
                under_way.remove(&self.of);
            }
        }
        drop(under_way);
        self.creations.ended.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_creation_has_ended_however_it_did() {
        let creations = Arc::new(Creations::default());
        let first = creations.begin("s1");
        let given_up = creations.begin("s1");
        let given_up = tokio::spawn(async move {
            let _creation = given_up;
            std::future::pending::<()>().await;
        });
        let panicking = creations.begin("s1");
        let panicking = tokio::spawn(async move {
            let _creation = panicking;
            panic!("the call panics");
        });
        creations.are_over("s2").await;
        assert!(panicking.await.is_err());
        given_up.abort();
        assert!(given_up.await.is_err());
        assert!(creations.are_under_way("s1"));
        tokio::join!(creations.are_over("s1"), async {
            tokio::task::yield_now().await;
            drop(first);
        });
        assert!(creations.lock().is_empty());
    }
}
