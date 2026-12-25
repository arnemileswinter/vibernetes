//! Decisions that depend on the answer of another server.
//!
//! Authorizers, authenticators and everything that asks them are plain functions. One
//! that needs a webhook's answer registers a [`Question`] and refuses for the time being;
//! [`settled`] throws that refusal away, waits for the answer and decides again, until no
//! question is open. Answers count for one decision only: what may be reused longer is
//! the asker's to remember. A question asked where nobody settles it stays a refusal.

use std::any::Any;
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use v8s_api::status::Status;

/// Questions one decision may ask.
const MAX_QUESTIONS: usize = 256;

/// Set once anything exists that may ask. Until then decisions run as if this module
/// did not exist.
static IN_USE: AtomicBool = AtomicBool::new(false);

type Answer = Arc<dyn Any + Send + Sync>;
type Key = (u64, String);
type Question = Pin<Box<dyn Future<Output = Answer> + Send>>;

#[derive(Default)]
struct Run {
    answers: HashMap<Key, Answer>,
    open: Option<(Key, Question)>,
}

tokio::task_local! {
    static RUN: RefCell<Run>;
}

/// Something that asks questions, told apart from every other one.
#[derive(Debug)]
pub(crate) struct Asker(u64);

impl Asker {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        IN_USE.store(true, Ordering::Relaxed);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The answer to the question `key`, if this decision has it. Otherwise `None`, and
    /// the decision is made again once `question` has been answered; what is returned
    /// until then must be a refusal.
    pub fn ask<T, F>(&self, key: &str, question: impl FnOnce() -> F) -> Option<T>
    where
        T: Clone + Send + Sync + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let key = (self.0, key.to_owned());
        RUN.try_with(|run| {
            let mut run = run.borrow_mut();
            if let Some(answer) = run.answers.get(&key) {
                return answer.downcast_ref::<T>().cloned();
            }
            if run.open.is_none() {
                let question = question();
                let question = async move { Arc::new(question.await) as Answer };
                run.open = Some((key, Box::pin(question)));
            }
            None
        })
        .unwrap_or_else(|_| {
            tracing::error!("a decision that cannot wait needed the answer of another server");
            None
        })
    }
}

/// Whether the decision being made has an open question and will be made again.
pub(crate) fn is_open() -> bool {
    RUN.try_with(|run| run.borrow().open.is_some())
        .unwrap_or(false)
}

/// Decides, once every question the decision asks has been answered.
///
/// # Errors
/// 500 for a decision that does not stop asking.
pub(crate) async fn settled<T>(mut decide: impl FnMut() -> T) -> Result<T, Status> {
    settled_with(&mut (), |()| decide()).await
}

/// As [`settled`], for a decision that changes `state`: it starts from the same state
/// each time.
///
/// # Errors
/// 500 for a decision that does not stop asking.
pub(crate) async fn settled_with<S: Clone, T>(
    state: &mut S,
    mut decide: impl FnMut(&mut S) -> T,
) -> Result<T, Status> {
    if !IN_USE.load(Ordering::Relaxed) {
        return Ok(decide(state));
    }
    let mut answers = HashMap::new();
    for _ in 0..=MAX_QUESTIONS {
        let (key, question) = {
            let mut trial = state.clone();
            let run = RefCell::new(Run {
                answers: std::mem::take(&mut answers),
                open: None,
            });
            let (decision, run) =
                RUN.sync_scope(run, || (decide(&mut trial), RUN.with(RefCell::take)));
            answers = run.answers;
            match run.open {
                None => {
                    *state = trial;
                    return Ok(decision);
                }
                Some(open) => open,
            }
        };
        answers.insert(key, question.await);
    }
    Err(Status::internal_error(
        "a decision needed too many answers of other servers",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_decision_is_made_again_with_every_answer() {
        let asker = Asker::new();
        let mut runs = 0;
        let mut state = Vec::new();
        let sum = settled_with(&mut state, |state: &mut Vec<u32>| {
            runs += 1;
            state.push(runs);
            let one: Option<u32> = asker.ask("one", || async { 1 });
            let two: Option<u32> = asker.ask("two", || async { 2 });
            assert_eq!(is_open(), one.is_none() || two.is_none());
            Some(one? + two?)
        })
        .await
        .unwrap();
        assert_eq!(sum, Some(3));
        assert_eq!(runs, 3);
        assert_eq!(state, [3], "earlier runs leave nothing behind");
    }

    #[tokio::test]
    async fn askers_do_not_hear_each_others_answers() {
        let (first, second) = (Asker::new(), Asker::new());
        let answers = settled(|| {
            let first: Option<bool> = first.ask("same", || async { true });
            let second: Option<bool> = second.ask("same", || async { false });
            (first, second)
        });
        assert_eq!(answers.await.unwrap(), (Some(true), Some(false)));
    }

    #[tokio::test]
    async fn a_question_nobody_settles_stays_open() {
        let asker = Asker::new();
        assert_eq!(asker.ask("one", || async { true }), None::<bool>);
        assert!(!is_open());
    }

    #[tokio::test]
    async fn a_decision_that_never_stops_asking_fails() {
        let asker = Asker::new();
        let mut asked = 0;
        let endless = settled(|| {
            asked += 1;
            asker.ask::<bool, _>(&asked.to_string(), || async { true })
        });
        assert_eq!(endless.await.unwrap_err().code, 500);
    }
}
