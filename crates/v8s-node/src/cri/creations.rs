//! Which sandboxes the runtime is still making containers in.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

/// A container that comes into being after its sandbox was removed belongs to nothing, and
/// containerd dies when it is asked to stop one.
#[derive(Debug, Default)]
pub(super) struct Creations {
    /// How many there are, by the id of the sandbox.
    under_way: Mutex<HashMap<String, usize>>,
    ended: Notify,
}

/// One creation; it has ended, however it did, when this is dropped.
#[derive(Debug)]
pub(super) struct Creation {
    creations: Arc<Creations>,
    sandbox_id: String,
}

impl Creations {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, usize>> {
        self.under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn begin(self: &Arc<Self>, sandbox_id: &str) -> Creation {
        *self.lock().entry(sandbox_id.to_owned()).or_default() += 1;
        Creation {
            creations: self.clone(),
            sandbox_id: sandbox_id.to_owned(),
        }
    }

    pub(super) fn are_under_way(&self, sandbox_id: &str) -> bool {
        self.lock().contains_key(sandbox_id)
    }

    /// Returns when no creation in the sandbox is under way.
    pub(super) async fn are_over(&self, sandbox_id: &str) {
        loop {
            let ended = self.ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if !self.are_under_way(sandbox_id) {
                return;
            }
            ended.await;
        }
    }
}

impl Drop for Creation {
    fn drop(&mut self) {
        let mut under_way = self.creations.lock();
        if let Some(count) = under_way.get_mut(&self.sandbox_id) {
            *count -= 1;
            if *count == 0 {
                under_way.remove(&self.sandbox_id);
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
