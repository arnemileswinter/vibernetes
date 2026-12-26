//! Audit events sent to an HTTPS server, in lists and one list at a time. Requests never
//! wait for it: events queue up to a bound, and what does not fit, or does not arrive
//! after a few attempts, is dropped and counted.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{AuditError, Waiting};
use crate::remote::{Again, Remote};

/// Upstream's bounds and pauses, with one on bytes besides.
const QUEUE_EVENTS: usize = 10_000;
const QUEUE_BYTES: usize = 16 << 20;
const LIST_EVENTS: usize = 400;
/// The size from which a list takes no further event.
const LIST_BYTES: usize = 1 << 20;
const LIST_WAIT: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 30_000 });
const FIRST_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 10_000 });
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// What a server that ends still gives to the events that wait.
const LAST_WAIT: Duration = Duration::from_secs(5);

const HEAD: &[u8] =
    br#"{"kind":"EventList","apiVersion":"audit.k8s.io/v1","metadata":{},"items":["#;
const TAIL: &[u8] = b"]}";

struct Shared {
    waiting: Waiting,
    dropped: AtomicU64,
}

impl Shared {
    fn lost(&self, events: usize) {
        self.dropped.fetch_add(events as u64, Ordering::Relaxed);
        crate::metrics::audit_events_lost("webhook", events);
    }
}

/// The sending side.
#[derive(Clone)]
pub(super) struct Webhook {
    queue: mpsc::Sender<Bytes>,
    closing: mpsc::Sender<SyncSender<()>>,
    shared: Arc<Shared>,
}

impl Webhook {
    /// Starts a thread of its own, so that a busy server and one that ends leave it alone.
    pub fn start(remote: Remote) -> Result<Self, AuditError> {
        let (queue, events) = mpsc::channel(QUEUE_EVENTS);
        let (closing, closed) = mpsc::channel(1);
        let shared = Arc::new(Shared {
            waiting: Waiting::up_to(QUEUE_BYTES),
            dropped: AtomicU64::new(0),
        });
        let worker = Worker {
            remote,
            events,
            list: Vec::new(),
            shared: Arc::clone(&shared),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(AuditError::Thread)?;
        std::thread::Builder::new()
            .name("audit-webhook".to_owned())
            .spawn(move || runtime.block_on(worker.run(closed)))
            .map_err(AuditError::Thread)?;
        Ok(Self {
            queue,
            closing,
            shared,
        })
    }

    /// Queues an event, one JSON document. Never blocks.
    pub fn record(&self, event: Bytes) {
        let size = event.len();
        if !self.shared.waiting.take(size) {
            self.shared.lost(1);
        } else if self.queue.try_send(event).is_err() {
            self.shared.waiting.release(size);
            self.shared.lost(1);
        }
    }

    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Sends what is queued, blocking until that is done or takes too long.
    pub fn close(&self) {
        let (done, finished) = sync_channel(1);
        if self.closing.try_send(done).is_ok() {
            // A worker that is gone has counted what it had.
            let _ = finished.recv();
        }
    }
}

struct Worker {
    remote: Remote,
    events: mpsc::Receiver<Bytes>,
    /// What is sent next, or is on its way.
    list: Vec<Bytes>,
    shared: Arc<Shared>,
}

impl Worker {
    async fn run(mut self, mut closing: mpsc::Receiver<SyncSender<()>>) {
        let done = tokio::select! {
            () = self.deliver() => None,
            done = closing.recv() => done,
        };
        self.events.close();
        if timeout(LAST_WAIT, self.deliver_rest()).await.is_err() {
            tracing::error!("the audit webhook did not take the last events in time");
        }
        self.lose_list();
        while let Ok(event) = self.events.try_recv() {
            self.shared.waiting.release(event.len());
            self.shared.lost(1);
        }
        if let Some(done) = done {
            let _ = done.send(());
        }
    }

    /// Sends events for as long as there is somebody to record any.
    async fn deliver(&mut self) {
        while let Some(event) = self.events.recv().await {
            self.list.push(event);
            // A list that is not full goes when its time is over.
            let _ = timeout(LIST_WAIT, self.fill()).await;
            let again = Again {
                first_pause: FIRST_PAUSE,
                after: |_| true,
            };
            let sent = self.remote.post_again(self.body(), CALL_TIMEOUT, again);
            match sent.await {
                Ok(_) => self.sent(),
                Err(error) => {
                    tracing::error!(%error, events = self.list.len(), "audit events not sent");
                    self.lose_list();
                }
            }
        }
    }

    async fn fill(&mut self) {
        while !self.is_full()
            && let Some(event) = self.events.recv().await
        {
            self.list.push(event);
        }
    }

    /// Sends what is left, each list once. The first may be one that was on its way.
    async fn deliver_rest(&mut self) {
        loop {
            while !self.is_full()
                && let Ok(event) = self.events.try_recv()
            {
                self.list.push(event);
            }
            if self.list.is_empty() {
                return;
            }
            match self.remote.post_once(self.body(), LAST_WAIT).await {
                Ok(_) => self.sent(),
                Err(error) => {
                    tracing::error!(%error, "the last audit events were not sent");
                    return;
                }
            }
        }
    }

    fn is_full(&self) -> bool {
        self.list.len() >= LIST_EVENTS || self.bytes() >= LIST_BYTES
    }

    fn bytes(&self) -> usize {
        self.list.iter().map(Bytes::len).sum()
    }

    fn body(&self) -> Bytes {
        let size = HEAD.len() + self.bytes() + self.list.len() + TAIL.len();
        let mut body = Vec::with_capacity(size);
        body.extend_from_slice(HEAD);
        for (index, event) in self.list.iter().enumerate() {
            if index > 0 {
                body.push(b',');
            }
            body.extend_from_slice(event);
        }
        body.extend_from_slice(TAIL);
        body.into()
    }

    /// Makes room for new events.
    fn sent(&mut self) {
        self.shared.waiting.release(self.bytes());
        self.list.clear();
    }

    fn lose_list(&mut self) {
        self.shared.lost(self.list.len());
        self.sent();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use serde_json::{Value, json};
    use tokio::time::sleep;

    use super::*;
    use crate::remote::testing::Server;

    fn event(number: usize) -> Bytes {
        format!("{{\"auditID\":\"{number}\"}}\n").into()
    }

    async fn close(webhook: &Webhook) -> u64 {
        let closing = webhook.clone();
        tokio::task::spawn_blocking(move || closing.close())
            .await
            .unwrap();
        webhook.dropped()
    }

    fn numbers(server: &Server) -> Vec<usize> {
        let received = server.received();
        let events = received.iter().flat_map(|received| {
            assert_eq!(received.body["kind"], "EventList");
            assert_eq!(received.body["apiVersion"], "audit.k8s.io/v1");
            received.body["items"].as_array().unwrap()
        });
        events
            .map(|event| event["auditID"].as_str().unwrap().parse().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn events_arrive_in_order_and_in_bounded_lists() {
        let server = Server::start(|_| (200, Value::Null)).await;
        let webhook = Webhook::start(server.remote("/audit")).unwrap();
        for number in 0..1000 {
            webhook.record(event(number));
        }
        // A list that is on its way when the server stops is sent once more.
        while webhook.shared.waiting.bytes.load(Ordering::Relaxed) > 0 {
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(numbers(&server), (0..1000).collect::<Vec<_>>());
        assert_eq!(close(&webhook).await, 0);
        for received in server.received() {
            assert_eq!(received.path, "/audit");
            assert!(received.body["items"].as_array().unwrap().len() <= LIST_EVENTS);
        }
        webhook.record(event(0));
        assert_eq!(webhook.dropped(), 1);
    }

    #[tokio::test]
    async fn a_list_that_is_not_full_goes_after_a_while() {
        let server = Server::start(|_| (200, Value::Null)).await;
        let webhook = Webhook::start(server.remote("/")).unwrap();
        webhook.record(event(7));
        while server.received().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(numbers(&server), [7]);
        assert_eq!(close(&webhook).await, 0);
    }

    #[tokio::test]
    async fn any_failure_is_tried_again_and_then_counted() {
        let fails = Arc::new(AtomicBool::new(true));
        let answer = Arc::clone(&fails);
        let server = Server::start(move |_| {
            let status = if answer.load(Ordering::Relaxed) {
                403
            } else {
                200
            };
            (status, json!({}))
        })
        .await;
        let webhook = Webhook::start(server.remote("/")).unwrap();
        webhook.record(event(1));
        while webhook.dropped() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(numbers(&server), [1; 5]);
        fails.store(false, Ordering::Relaxed);
        webhook.record(event(2));
        assert_eq!(close(&webhook).await, 1);
        assert_eq!(numbers(&server).last(), Some(&2));
    }

    #[test]
    fn what_does_not_fit_is_dropped_at_once() {
        // Nobody takes what is queued.
        let queue = |events, bytes| {
            let (queue, waiting) = mpsc::channel(events);
            let shared = Arc::new(Shared {
                waiting: Waiting::up_to(bytes),
                dropped: AtomicU64::new(0),
            });
            let closing = mpsc::channel(1).0;
            let webhook = Webhook {
                queue,
                closing,
                shared,
            };
            (webhook, waiting)
        };
        let (webhook, _waiting) = queue(4, 1 << 20);
        (0..10).for_each(|number| webhook.record(event(number)));
        assert_eq!(webhook.dropped(), 6);
        // One event is taken whatever its size.
        let (webhook, _waiting) = queue(4, 1);
        (0..10).for_each(|number| webhook.record(event(number)));
        assert_eq!(webhook.dropped(), 9);
    }
}
