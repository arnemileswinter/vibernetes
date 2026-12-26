//! The reads of one server that wait for a leader to confirm an index.
//!
//! One question is open at a time. It is asked again under a new id when
//! another leader is there, together with the reads that came since, and under
//! its own id when the answer stays away: whoever waits for it came before it
//! was asked first, so any answer to it is late enough for all of them. An
//! answer under another id than that of the open question counts for nothing.

use crate::core::Leadership;
use crate::entry::{NodeId, Term};

/// Transports drop what they cannot deliver.
const ASK_AGAIN_MS: u64 = 1000;

struct Open<W> {
    id: u64,
    to: (Term, Option<NodeId>),
    asked: u64,
    waiting: Vec<(u64, W)>,
}

pub struct Reads<W> {
    own: NodeId,
    last_id: u64,
    open: Option<Open<W>>,
    queued: Vec<(u64, W)>,
}

impl<W> Reads<W> {
    /// Answers may outlive the process they were for, so `first_id` is another
    /// one at every start.
    pub fn new(own: NodeId, first_id: u64) -> Self {
        Self {
            own,
            last_id: first_id,
            open: None,
            queued: Vec::new(),
        }
    }

    pub fn queued(&self) -> usize {
        self.queued.len()
    }

    pub fn push(&mut self, now: u64, waiter: W) {
        self.queued.push((now, waiter));
    }

    /// The id to ask under now, if there is something to ask.
    #[must_use]
    pub fn next(&mut self, now: u64, leadership: Leadership) -> Option<u64> {
        let to = (leadership.term, leadership.leader);
        match &mut self.open {
            None if self.queued.is_empty() => return None,
            None => {}
            // The new one may be this server itself, which then asks for a
            // confirmation in its own term.
            Some(open) if leadership.leader.is_some() && open.to != to => {
                open.waiting.append(&mut self.queued);
                std::mem::swap(&mut open.waiting, &mut self.queued);
            }
            Some(open) => {
                let lost = now.saturating_sub(open.asked) >= ASK_AGAIN_MS;
                let elsewhere = leadership.leader.is_some_and(|leader| leader != self.own);
                if !(lost && elsewhere) {
                    return None;
                }
                open.asked = now;
                return Some(open.id);
            }
        }
        self.last_id = self.last_id.wrapping_add(1);
        self.open = Some(Open {
            id: self.last_id,
            to,
            asked: now,
            waiting: std::mem::take(&mut self.queued),
        });
        Some(self.last_id)
    }

    /// Whoever waited for the answer to `id`.
    #[must_use]
    pub fn answered(&mut self, id: u64) -> Vec<W> {
        let open = self.open.take_if(|open| open.id == id);
        let waiting = open.map(|open| open.waiting).unwrap_or_default();
        waiting.into_iter().map(|(_, waiter)| waiter).collect()
    }

    /// Whoever came longer than `patience` ago.
    #[must_use]
    pub fn overdue(&mut self, now: u64, patience: u64) -> Vec<W> {
        let late = |(came, _): &mut (u64, W)| now.saturating_sub(*came) > patience;
        let mut overdue: Vec<_> = self.queued.extract_if(.., late).collect();
        if let Some(open) = &mut self.open {
            overdue.extend(open.waiting.extract_if(.., late));
        }
        self.open.take_if(|open| open.waiting.is_empty());
        overdue.into_iter().map(|(_, waiter)| waiter).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn led(term: Term, leader: Option<NodeId>) -> Leadership {
        Leadership {
            term,
            leader,
            ..Leadership::default()
        }
    }

    #[test]
    fn a_new_leader_is_asked_for_all_who_wait_and_an_old_answer_counts_for_nothing() {
        let mut reads = Reads::new(1, 40);
        assert_eq!(reads.next(0, led(1, Some(2))), None);
        reads.push(0, 'a');
        assert_eq!(reads.next(0, led(1, Some(2))), Some(41));
        reads.push(10, 'b');
        assert_eq!(reads.next(10, led(1, Some(2))), None);
        assert_eq!(reads.next(20, led(2, None)), None);
        assert_eq!(reads.next(30, led(2, Some(3))), Some(42));
        assert!(reads.answered(41).is_empty());
        assert_eq!(reads.answered(42), ['a', 'b']);
        assert!(reads.answered(42).is_empty());

        // The same one again, in a later term.
        reads.push(40, 'c');
        assert_eq!(reads.next(40, led(2, Some(3))), Some(43));
        assert_eq!(reads.next(50, led(4, Some(3))), Some(44));
        // This server itself.
        assert_eq!(reads.next(60, led(5, Some(1))), Some(45));
        assert_eq!(reads.next(9000, led(5, Some(1))), None);
        assert_eq!(reads.answered(45), ['c']);
    }

    #[test]
    fn a_question_without_an_answer_is_repeated_once_a_second() {
        let mut reads = Reads::new(1, 0);
        reads.push(0, 'a');
        assert_eq!(reads.next(0, led(1, Some(2))), Some(1));
        reads.push(500, 'b');
        assert_eq!(reads.next(999, led(1, Some(2))), None);
        assert_eq!(reads.next(1000, led(1, Some(2))), Some(1));
        assert_eq!(reads.next(1999, led(1, Some(2))), None);
        assert_eq!(reads.next(2000, led(1, Some(2))), Some(1));
        // 'b' came after the question.
        assert_eq!(reads.answered(1), ['a']);
        assert_eq!(reads.next(2000, led(1, Some(2))), Some(2));
        assert_eq!(reads.answered(2), ['b']);
    }

    #[test]
    fn whoever_waited_too_long_is_let_go_alone() {
        let mut reads = Reads::new(1, 0);
        reads.push(0, 'a');
        assert_eq!(reads.next(0, led(1, Some(2))), Some(1));
        reads.push(600, 'b');
        assert!(reads.overdue(1000, 1000).is_empty());
        assert_eq!(reads.overdue(1001, 1000), ['a']);
        assert_eq!(reads.next(1001, led(1, Some(2))), Some(2));
        assert_eq!(reads.answered(2), ['b']);
    }
}
