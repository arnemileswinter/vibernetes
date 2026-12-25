//! Whether the store still takes writes, asked of it regularly so that the health
//! endpoints answer from memory.
//!
//! Each round sends an empty transaction through the writer, which changes nothing and
//! proves that the writer answers, and asks whether this server is up to date, which on
//! a replicated control plane takes a round trip to the majority.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::time::timeout;
use v8s_store::{Store, TxnError};

/// Time between two rounds.
const PERIOD: Duration = Duration::from_secs(5);
/// How long one question may take.
const PATIENCE: Duration = Duration::from_secs(5);
/// A writer that has not answered for this long counts as stuck. One slow round or a
/// full commit queue is not that.
const STUCK_AFTER: Duration = Duration::from_secs(20);

struct Seen {
    /// When the writer last answered; before the first answer, when asking began.
    answered: Instant,
    /// Why this server could not tell that it is up to date in the last round.
    behind: Option<String>,
}

type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

pub struct Probe {
    store: Store,
    clock: Clock,
    patience: Duration,
    seen: Mutex<Seen>,
}

impl Probe {
    pub fn new(store: Store) -> Arc<Self> {
        Self::timed(store, Box::new(Instant::now), PATIENCE)
    }

    /// A probe that reads the time from `clock` and gives one question `patience`.
    fn timed(store: Store, clock: Clock, patience: Duration) -> Arc<Self> {
        let answered = clock();
        Arc::new(Self {
            store,
            clock,
            patience,
            seen: Mutex::new(Seen {
                answered,
                behind: Some("the store was not asked yet".to_owned()),
            }),
        })
    }

    /// Asks every [`PERIOD`], for as long as it is polled.
    pub async fn run(&self) {
        loop {
            self.ask().await;
            tokio::time::sleep(PERIOD).await;
        }
    }

    async fn ask(&self) {
        // A store that follows a log says so from its writer, which is an answer too.
        let answered = matches!(
            timeout(self.patience, self.store.commit_here(Vec::new())).await,
            Ok(Ok(_) | Err(TxnError::Following))
        );
        let behind = match timeout(self.patience, self.store.linearize()).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!(
                "this server cannot tell that it is up to date: {error}"
            )),
            Err(_) => Some("this server got no answer on whether it is up to date".to_owned()),
        };
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if answered {
            seen.answered = (self.clock)();
        }
        seen.behind = behind;
    }

    /// Whether writes can work at all on this server: the writer answers and the
    /// backend took the last write.
    pub fn writes(&self) -> Result<(), String> {
        if self.store.backend_failing() {
            return Err("the backend of the store refused the last write".to_owned());
        }
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let silent = (self.clock)().saturating_duration_since(seen.answered);
        if silent > STUCK_AFTER {
            return Err(format!(
                "the writer of the store has not answered for {} s",
                silent.as_secs()
            ));
        }
        Ok(())
    }

    /// Whether this server can serve what was written anywhere: [`Probe::writes`], and
    /// it could tell in the last round that it is up to date.
    pub fn current(&self) -> Result<(), String> {
        self.writes()?;
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.behind.clone().map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use v8s_store::{Backend, BackendError, Batch, Config, Memory, Op, Record, Revision};

    use super::*;

    /// A backend that refuses writes on demand, or does not come back from one.
    #[derive(Default)]
    struct Faulty {
        inner: Memory,
        refuse: Arc<AtomicBool>,
        stall: Arc<AtomicBool>,
    }

    impl Backend for Faulty {
        fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError> {
            self.inner.load(sink)
        }

        fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
            while self.stall.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            if self.refuse.load(Ordering::SeqCst) {
                return Err(BackendError::new("no space left on device"));
            }
            self.inner.apply(batch)
        }

        fn replace(
            &mut self,
            ceiling: Revision,
            position: v8s_store::Position,
            next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
        ) -> Result<(), BackendError> {
            self.inner.replace(ceiling, position, next)
        }

        fn position(&mut self) -> Result<v8s_store::Position, BackendError> {
            self.inner.position()
        }

        fn sync(&mut self) -> Result<(), BackendError> {
            self.inner.sync()
        }
    }

    fn put(key: &str) -> Op {
        Op::Put {
            revision_at: None,
            key: key.as_bytes().to_vec().into(),
            value: b"1".to_vec().into(),
            expect: v8s_store::Expect::Any,
            ttl: None,
        }
    }

    #[tokio::test]
    async fn a_store_that_answers_is_alive_and_after_the_first_round_ready() {
        let store = Store::open(Box::new(Memory::default()), Config::default()).unwrap();
        let probe = Probe::new(store);
        assert_eq!(probe.writes(), Ok(()));
        assert!(
            probe.current().is_err(),
            "nothing is known before the first round"
        );
        probe.ask().await;
        assert_eq!(probe.writes(), Ok(()));
        assert_eq!(probe.current(), Ok(()));
    }

    #[tokio::test]
    async fn a_backend_that_refuses_a_write_fails_both_until_a_write_is_kept() {
        let refuse = Arc::new(AtomicBool::new(false));
        let backend = Faulty {
            refuse: refuse.clone(),
            ..Faulty::default()
        };
        let store = Store::open(Box::new(backend), Config::default()).unwrap();
        let probe = Probe::new(store.clone());
        probe.ask().await;

        refuse.store(true, Ordering::SeqCst);
        assert!(store.commit(vec![put("a")]).await.is_err());
        probe.ask().await;
        let refused = probe.writes().unwrap_err();
        assert!(refused.contains("refused the last write"), "{refused}");
        assert_eq!(probe.current().unwrap_err(), refused);

        refuse.store(false, Ordering::SeqCst);
        store.commit(vec![put("a")]).await.unwrap();
        assert_eq!(probe.current(), Ok(()));
    }

    #[tokio::test]
    async fn a_writer_that_stopped_answering_fails_both_once_it_was_silent_for_long() {
        let stall = Arc::new(AtomicBool::new(false));
        let backend = Faulty {
            stall: stall.clone(),
            ..Faulty::default()
        };
        let store = Store::open(Box::new(backend), Config::default()).unwrap();
        let time = Arc::new(Mutex::new(Instant::now()));
        let clock = time.clone();
        let probe = Probe::timed(
            store.clone(),
            Box::new(move || *clock.lock().unwrap()),
            Duration::from_millis(50),
        );
        let pass = |seconds| *time.lock().unwrap() += Duration::from_secs(seconds);
        probe.ask().await;
        assert_eq!(probe.current(), Ok(()));

        // The writer hangs in the backend with a write, and answers nobody.
        stall.store(true, Ordering::SeqCst);
        let writing = store.clone();
        let hanging = tokio::spawn(async move { writing.commit(vec![put("a")]).await });
        tokio::task::yield_now().await;
        pass(15);
        probe.ask().await;
        assert_eq!(probe.writes(), Ok(()), "a slow round is not a stuck writer");
        pass(6);
        probe.ask().await;
        let stuck = probe.writes().unwrap_err();
        assert!(stuck.contains("has not answered for 21 s"), "{stuck}");
        assert_eq!(probe.current().unwrap_err(), stuck);

        stall.store(false, Ordering::SeqCst);
        hanging.await.unwrap().unwrap();
        probe.ask().await;
        assert_eq!(probe.current(), Ok(()));
    }
}
