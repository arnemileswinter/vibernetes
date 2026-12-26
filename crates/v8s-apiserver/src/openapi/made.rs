//! A large document that is made when asked for, from something that changes.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::timeout;
use v8s_api::status::Status;

use crate::document::Document;

#[derive(Clone)]
struct Last {
    /// Identifies what the document was made from.
    state: String,
    document: Arc<Document>,
}

/// The last document made, compressed. One is made at a time, and requests that arrive
/// meanwhile share it, even if it is of the state before theirs: however fast the state
/// changes, a request waits for the making of one document and the work is not done once
/// per request.
pub(super) struct Made {
    last: Arc<Mutex<Option<Last>>>,
    turn: Arc<tokio::sync::Mutex<()>>,
    /// How long a request waits before it is answered with the last document.
    patience: Duration,
}

impl Made {
    pub(super) fn new(patience: Duration) -> Self {
        Self {
            last: Arc::default(),
            turn: Arc::default(),
            patience,
        }
    }

    fn last(&self) -> Option<Last> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.last().is_none()
    }

    /// The document of `state`, which `make` makes if it is not there.
    pub(super) async fn get(
        &self,
        state: &str,
        make: impl FnOnce() -> Result<Document, Status> + Send + 'static,
    ) -> Result<Arc<Document>, Status> {
        let seen = self.last();
        if let Some(last) = seen.as_ref().filter(|last| last.state == state) {
            return Ok(Arc::clone(&last.document));
        }
        let making = self.make(state.to_owned(), seen.as_ref(), make);
        let Some(older) = &seen else {
            return making.await;
        };
        match timeout(self.patience, making).await {
            Ok(Ok(document)) => Ok(document),
            Ok(Err(error)) => {
                tracing::warn!(%error, "an OpenAPI document could not be made: the last one is served");
                Ok(Arc::clone(&older.document))
            }
            Err(_) => Ok(Arc::clone(&older.document)),
        }
    }

    async fn make(
        &self,
        state: String,
        seen: Option<&Last>,
        make: impl FnOnce() -> Result<Document, Status> + Send + 'static,
    ) -> Result<Arc<Document>, Status> {
        let turn = Arc::clone(&self.turn).lock_owned().await;
        if let Some(last) = self.last()
            && seen.is_none_or(|seen| !Arc::ptr_eq(&seen.document, &last.document))
        {
            return Ok(last.document);
        }
        let last = Arc::clone(&self.last);
        // The turn goes along: a client that leaves neither stops the work nor lets
        // somebody else start it again.
        let made = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let document = Arc::new(make()?);
            *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(Last {
                state,
                document: Arc::clone(&document),
            });
            Ok(document)
        });
        made.await.map_err(Status::internal_error)?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;

    fn document(text: &str) -> Document {
        Document::compressed(text.as_bytes())
    }

    #[tokio::test]
    async fn requests_during_the_making_share_one_document() {
        let made = Made::new(Duration::from_secs(60));
        let count = Arc::new(AtomicUsize::new(0));
        let get = |state: &'static str| {
            let count = Arc::clone(&count);
            made.get(state, move || {
                count.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(50));
                Ok(document(state))
            })
        };
        let (a, b, c) = tokio::join!(get("1"), get("2"), get("3"));
        for shared in [a, b, c] {
            assert_eq!(shared.unwrap().plain(), "1");
        }
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert_eq!(get("3").await.unwrap().plain(), "3");
        assert_eq!(get("3").await.unwrap().plain(), "3");
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn the_last_document_is_served_while_the_next_takes_long_or_fails() {
        let made = Made::new(Duration::from_millis(20));
        let first = made.get("1", || Ok(document("1"))).await.unwrap();
        let failed = made.get("2", || Err(Status::internal_error("no"))).await;
        assert!(Arc::ptr_eq(&failed.unwrap(), &first));

        let (go, wait) = mpsc::channel::<()>();
        let slow = move || {
            let _ = wait.recv();
            Ok(document("2"))
        };
        assert!(Arc::ptr_eq(&made.get("2", slow).await.unwrap(), &first));
        // Nobody waits any more; the work goes on, and once.
        let again = made.get("2", || Err(Status::internal_error("started again")));
        assert!(Arc::ptr_eq(&again.await.unwrap(), &first));
        go.send(()).unwrap();
        let _turn = made.turn.lock().await;
        assert_eq!(made.last().unwrap().document.plain(), "2");
    }

    #[tokio::test]
    async fn a_failure_with_nothing_older_is_told_and_tried_again() {
        let made = Made::new(Duration::from_secs(60));
        let failed = made.get("1", || Err(Status::internal_error("no"))).await;
        assert_eq!(failed.err().unwrap().code, 500);
        assert_eq!(
            made.get("1", || Ok(document("1"))).await.unwrap().plain(),
            "1"
        );
    }
}
