//! Linearizability of a history of reads and writes on one register, by
//! searching for an order of the calls that respects real time (Wing & Gong,
//! with Lowe's memoisation of visited configurations).

use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Every write carries a value no other write carries.
    Write(u64),
    Read(Option<u64>),
}

#[derive(Clone, Copy, Debug)]
pub struct Call {
    pub invoke: u64,
    /// `None`: the caller never learned the outcome; the call may take
    /// effect at any later time or never.
    pub complete: Option<u64>,
    pub op: Op,
}

pub fn linearizable(history: &[Call]) -> bool {
    let observed: HashSet<u64> = history
        .iter()
        .filter_map(|call| match call.op {
            Op::Read(value) => value,
            Op::Write(_) => None,
        })
        .collect();
    // An unacknowledged write nobody read can be ordered "never".
    let mut calls: Vec<Call> = history
        .iter()
        .filter(|call| match call.op {
            Op::Write(value) => call.complete.is_some() || observed.contains(&value),
            Op::Read(_) => call.complete.is_some(),
        })
        .copied()
        .collect();
    calls.sort_by_key(|call| call.invoke);
    let mut search = Search {
        calls: &calls,
        seen: HashSet::new(),
    };
    search.run(&mut vec![false; calls.len()], None)
}

struct Search<'a> {
    calls: &'a [Call],
    seen: HashSet<(Vec<bool>, Option<u64>)>,
}

impl Search<'_> {
    fn run(&mut self, done: &mut Vec<bool>, value: Option<u64>) -> bool {
        let pending = || {
            self.calls
                .iter()
                .zip(done.iter())
                .filter(|(_, done)| !**done)
        };
        if pending().all(|(call, _)| call.complete.is_none()) {
            return true;
        }
        if !self.seen.insert((done.clone(), value)) {
            return false;
        }
        // A call can be next only if no pending call ended before it began.
        let horizon = pending()
            .filter_map(|(call, _)| call.complete)
            .min()
            .unwrap_or(u64::MAX);
        for i in 0..self.calls.len() {
            let call = self.calls[i];
            if done[i] || call.invoke > horizon {
                continue;
            }
            let next = match call.op {
                Op::Write(written) => Some(written),
                Op::Read(read) if read == value => value,
                Op::Read(_) => continue,
            };
            done[i] = true;
            if self.run(done, next) {
                return true;
            }
            done[i] = false;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(invoke: u64, complete: impl Into<Option<u64>>, op: Op) -> Call {
        Call {
            invoke,
            complete: complete.into(),
            op,
        }
    }

    #[test]
    fn sequential_and_overlapping_histories_pass() {
        assert!(linearizable(&[]));
        assert!(linearizable(&[
            call(0, 1, Op::Read(None)),
            call(2, 3, Op::Write(1)),
            call(4, 5, Op::Read(Some(1))),
        ]));
        // The read overlaps both writes and may see either.
        for seen in [1, 2] {
            assert!(linearizable(&[
                call(0, 10, Op::Write(1)),
                call(1, 9, Op::Write(2)),
                call(2, 8, Op::Read(Some(seen))),
            ]));
        }
    }

    #[test]
    fn stale_and_phantom_reads_fail() {
        // Write 2 finished before the read began.
        assert!(!linearizable(&[
            call(0, 1, Op::Write(1)),
            call(2, 3, Op::Write(2)),
            call(4, 5, Op::Read(Some(1))),
        ]));
        assert!(!linearizable(&[call(0, 1, Op::Read(Some(9)))]));
        // Two reads may not see the register go back in time.
        assert!(!linearizable(&[
            call(0, 1, Op::Write(1)),
            call(2, 9, Op::Write(2)),
            call(3, 4, Op::Read(Some(2))),
            call(5, 6, Op::Read(Some(1))),
        ]));
    }

    #[test]
    fn a_write_without_outcome_may_land_late_or_never() {
        assert!(linearizable(&[
            call(0, None, Op::Write(1)),
            call(5, 6, Op::Read(None)),
            call(7, 8, Op::Read(Some(1))),
        ]));
        assert!(linearizable(&[
            call(0, None, Op::Write(1)),
            call(5, 6, Op::Read(None))
        ]));
        // But not before it was invoked.
        assert!(!linearizable(&[
            call(0, 1, Op::Read(Some(1))),
            call(5, None, Op::Write(1))
        ]));
    }
}
