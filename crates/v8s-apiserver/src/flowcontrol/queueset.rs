//! The requests of one priority level: which run, which wait in which queue, and which
//! waiting one runs next. Flows are dealt onto queues by shuffle sharding and the queues
//! are served by fair queuing, so that a flow that asks for much delays itself rather
//! than the others.
//!
//! Every request takes one seat. Time is virtual: it advances with the service each
//! active queue could have got, and a queue's next request starts where its last one
//! ended.

use std::collections::VecDeque;

use tokio::time::Instant;

use super::config::Response;

/// What a request is taken to cost before it has run, in seconds.
const ESTIMATED_SERVICE: f64 = 0.003;

/// A seat held by a running request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Grant {
    /// The queue the request was dispatched from; none when the level does not queue.
    queue: Option<usize>,
    pub(super) started: Instant,
}

#[derive(Debug)]
pub(super) enum Start<T> {
    /// The request runs now.
    Execute(Grant),
    /// The request waits under this id in a queue of the given length. Other requests,
    /// or this one, may have been given a seat on the way.
    Enqueued {
        id: u64,
        queue_length: usize,
        dispatched: Vec<(T, Grant)>,
    },
    /// No seat and no room to wait. The request is handed back.
    Rejected(T),
}

#[derive(Debug)]
struct Waiter<T> {
    id: u64,
    /// Virtual time of arrival.
    arrival: f64,
    request: T,
}

#[derive(Debug)]
struct Queue<T> {
    waiting: VecDeque<Waiter<T>>,
    executing: usize,
    /// Virtual time at which the next request of this queue starts.
    next_dispatch: f64,
}

impl<T> Queue<T> {
    fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            executing: 0,
            next_dispatch: 0.0,
        }
    }

    fn is_idle(&self) -> bool {
        self.waiting.is_empty() && self.executing == 0
    }

    /// A queue that was passed over while it had nothing to send does not get the time
    /// it did not use.
    fn bound_next_dispatch(&mut self) {
        if let Some(oldest) = self.waiting.front() {
            self.next_dispatch = self.next_dispatch.max(oldest.arrival);
        }
    }
}

#[derive(Debug)]
pub(super) struct QueueSet<T> {
    response: Response,
    limit: usize,
    queues: Vec<Queue<T>>,
    virtual_time: f64,
    synced: Instant,
    robin: usize,
    enqueues: usize,
    executing: usize,
    waiting: usize,
    next_id: u64,
}

/// Deals `hand` distinct queues out of `deck` from the hash of a flow.
fn deal(mut hash: u64, deck: usize, hand: usize) -> Vec<usize> {
    let deck = deck.max(1);
    let hand = hand.clamp(1, deck);
    let mut cards: Vec<usize> = Vec::with_capacity(hand);
    let mut remainders = Vec::with_capacity(hand);
    for i in 0..hand {
        let left = (deck - i) as u64;
        remainders.push(usize::try_from(hash % left).unwrap_or(0));
        hash /= left;
    }
    for (i, remainder) in remainders.iter().enumerate() {
        let mut card = *remainder;
        for earlier in remainders[..i].iter().rev() {
            if card >= *earlier {
                card += 1;
            }
        }
        cards.push(card);
    }
    cards
}

impl<T> QueueSet<T> {
    pub(super) fn new(response: Response, limit: usize, now: Instant) -> Self {
        let mut set = Self {
            response,
            limit,
            queues: Vec::new(),
            virtual_time: 0.0,
            synced: now,
            robin: 0,
            enqueues: 0,
            executing: 0,
            waiting: 0,
            next_id: 0,
        };
        set.grow();
        set
    }

    fn desired_queues(&self) -> usize {
        match self.response {
            Response::Queue { queues, .. } => queues.max(1),
            Response::Exempt | Response::Reject => 0,
        }
    }

    fn grow(&mut self) {
        while self.queues.len() < self.desired_queues() {
            self.queues.push(Queue::new());
        }
    }

    /// Queues beyond the wanted number go when nothing is left in them.
    fn shrink(&mut self) {
        while self.queues.len() > self.desired_queues()
            && self.queues.last().is_some_and(Queue::is_idle)
        {
            self.queues.pop();
        }
        if self.robin >= self.queues.len() {
            self.robin = 0;
        }
    }

    pub(super) fn executing(&self) -> usize {
        self.executing
    }

    pub(super) fn waiting(&self) -> usize {
        self.waiting
    }

    pub(super) fn response(&self) -> Response {
        self.response
    }

    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    /// The seats asked for: in use and waited for.
    pub(super) fn demand(&self) -> usize {
        self.executing + self.waiting
    }

    pub(super) fn is_idle(&self) -> bool {
        self.demand() == 0
    }

    fn sync(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.synced).as_secs_f64();
        self.synced = now;
        let active = self.queues.iter().filter(|queue| !queue.is_idle()).count();
        if active == 0 {
            return;
        }
        let requested: usize = self
            .queues
            .iter()
            .map(|queue| queue.executing + queue.waiting.len())
            .sum();
        let served = requested.min(self.limit);
        self.virtual_time += elapsed * count(served) / count(active);
    }

    /// A level always has one seat, however little the allocation leaves it: its
    /// requests slow down, they do not stop.
    fn has_room(&self) -> bool {
        self.response == Response::Exempt || self.executing < self.limit.max(1)
    }

    /// The queue of the flow's hand with the least waiting in it.
    fn shard(&mut self, hash: u64, hand_size: usize) -> usize {
        let hand = deal(hash, self.desired_queues(), hand_size);
        let offset = self.enqueues % hand.len();
        self.enqueues = self.enqueues.wrapping_add(1);
        let mut best = hand[offset];
        for i in 1..hand.len() {
            let candidate = hand[(offset + i) % hand.len()];
            if self.queues[candidate].waiting.len() < self.queues[best].waiting.len() {
                best = candidate;
            }
        }
        best
    }

    /// Takes in a request of the flow with the given hash.
    pub(super) fn start(&mut self, now: Instant, hash: u64, request: T) -> Start<T> {
        self.sync(now);
        let Response::Queue {
            hand_size,
            queue_length_limit,
            ..
        } = self.response
        else {
            if !self.has_room() {
                return Start::Rejected(request);
            }
            self.executing += 1;
            return Start::Execute(Grant {
                queue: None,
                started: now,
            });
        };
        self.grow();
        let index = self.shard(hash, hand_size);
        let full = self.queues[index].waiting.len() >= queue_length_limit;
        if !self.has_room() && full {
            return Start::Rejected(request);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let arrival = self.virtual_time;
        let queue = &mut self.queues[index];
        if queue.is_idle() {
            queue.next_dispatch = arrival;
        }
        queue.waiting.push_back(Waiter {
            id,
            arrival,
            request,
        });
        queue.bound_next_dispatch();
        let queue_length = queue.waiting.len();
        self.waiting += 1;
        Start::Enqueued {
            id,
            queue_length,
            dispatched: self.dispatch(now),
        }
    }

    /// Gives seats to waiting requests while there are both.
    fn dispatch(&mut self, now: Instant) -> Vec<(T, Grant)> {
        let mut dispatched = Vec::new();
        while self.waiting != 0 && self.has_room() {
            // Round robin from behind the queue served last, so that ties rotate.
            let queues = self.queues.len();
            let mut chosen: Option<(usize, f64)> = None;
            for step in 1..=queues {
                let index = (self.robin + step) % queues;
                let queue = &self.queues[index];
                if queue.waiting.is_empty() {
                    continue;
                }
                let finish = queue.next_dispatch + ESTIMATED_SERVICE;
                if chosen.is_none_or(|(_, least)| finish < least) {
                    chosen = Some((index, finish));
                }
            }
            let Some((index, _)) = chosen else { break };
            let queue = &mut self.queues[index];
            let Some(waiter) = queue.waiting.pop_front() else {
                break;
            };
            queue.executing += 1;
            queue.next_dispatch += ESTIMATED_SERVICE;
            queue.bound_next_dispatch();
            self.robin = index;
            self.waiting -= 1;
            self.executing += 1;
            let grant = Grant {
                queue: Some(index),
                started: now,
            };
            dispatched.push((waiter.request, grant));
        }
        dispatched
    }

    /// Takes a waiting request out of its queue. `None` when it does not wait any more.
    pub(super) fn cancel(&mut self, now: Instant, id: u64) -> Option<T> {
        self.sync(now);
        let (queue, position) = self.queues.iter().enumerate().find_map(|(index, queue)| {
            let position = queue.waiting.iter().position(|waiter| waiter.id == id)?;
            Some((index, position))
        })?;
        let waiter = self.queues[queue].waiting.remove(position)?;
        self.queues[queue].bound_next_dispatch();
        self.waiting -= 1;
        self.shrink();
        Some(waiter.request)
    }

    /// Frees the seat of a request that ended and passes it on.
    pub(super) fn finish(&mut self, now: Instant, grant: Grant) -> Vec<(T, Grant)> {
        self.sync(now);
        self.executing = self.executing.saturating_sub(1);
        if let Some(queue) = grant.queue.and_then(|index| self.queues.get_mut(index)) {
            queue.executing = queue.executing.saturating_sub(1);
            // The queue is charged what the request took, not what it was taken to cost.
            let took = now.saturating_duration_since(grant.started).as_secs_f64();
            queue.next_dispatch += took - ESTIMATED_SERVICE;
            queue.bound_next_dispatch();
        }
        let dispatched = self.dispatch(now);
        self.shrink();
        dispatched
    }

    /// Changes the number of seats and seats who can now run.
    pub(super) fn set_limit(&mut self, now: Instant, limit: usize) -> Vec<(T, Grant)> {
        self.sync(now);
        self.limit = limit;
        self.dispatch(now)
    }

    /// Changes what the level does with requests it has no seat for. Requests already
    /// waiting stay where they are.
    pub(super) fn reconfigure(&mut self, now: Instant, response: Response) -> Vec<(T, Grant)> {
        self.sync(now);
        self.response = response;
        self.grow();
        self.shrink();
        self.dispatch(now)
    }
}

fn count(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::*;

    const QUEUING: Response = Response::Queue {
        queues: 4,
        hand_size: 1,
        queue_length_limit: 2,
    };

    fn set(response: Response, limit: usize) -> QueueSet<&'static str> {
        QueueSet::new(response, limit, Instant::now())
    }

    fn names(dispatched: &[(&'static str, Grant)]) -> Vec<&'static str> {
        dispatched.iter().map(|(name, _)| *name).collect()
    }

    /// Starts a request and says whether it runs at once.
    fn start(
        set: &mut QueueSet<&'static str>,
        hash: u64,
        name: &'static str,
    ) -> Option<(u64, Option<Grant>)> {
        match set.start(Instant::now(), hash, name) {
            Start::Execute(grant) => Some((0, Some(grant))),
            Start::Enqueued { id, dispatched, .. } => {
                let own = dispatched.iter().find(|(other, _)| *other == name);
                assert!(dispatched.len() <= 1, "{dispatched:?}");
                Some((id, own.map(|(_, grant)| *grant)))
            }
            Start::Rejected(_) => None,
        }
    }

    #[test]
    fn a_hand_is_distinct_queues_and_the_same_for_the_same_flow() {
        for hash in [0, 1, 17, u64::MAX, 0x0123_4567_89ab_cdef] {
            let hand = deal(hash, 8, 4);
            assert_eq!(hand.len(), 4);
            assert_eq!(hand.iter().collect::<BTreeSet<_>>().len(), 4, "{hand:?}");
            assert!(hand.iter().all(|card| *card < 8), "{hand:?}");
            assert_eq!(hand, deal(hash, 8, 4));
        }
        assert_eq!(deal(5, 1, 1), [0]);
        // A hand cannot be larger than the deck.
        assert_eq!(deal(5, 2, 6).len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_exempt_level_runs_everything() {
        let mut set = set(Response::Exempt, 0);
        for _ in 0..100 {
            assert!(start(&mut set, 0, "any").unwrap().1.is_some());
        }
        assert_eq!((set.executing(), set.waiting()), (100, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rejecting_level_runs_up_to_its_limit() {
        let mut set = set(Response::Reject, 2);
        let first = start(&mut set, 0, "a").unwrap().1.unwrap();
        assert!(start(&mut set, 0, "b").is_some());
        assert!(start(&mut set, 0, "c").is_none());
        assert_eq!(names(&set.finish(Instant::now(), first)), [""; 0]);
        assert!(start(&mut set, 0, "c").is_some());
        assert_eq!(set.demand(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_level_without_seats_still_runs_one_request_at_a_time() {
        let mut set = set(Response::Reject, 0);
        let only = start(&mut set, 0, "a").unwrap().1.unwrap();
        assert!(start(&mut set, 0, "b").is_none());
        set.finish(Instant::now(), only);
        assert!(start(&mut set, 0, "b").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_queue_holds_what_has_no_seat_up_to_its_length_and_serves_in_order() {
        let mut set = set(QUEUING, 1);
        let running = start(&mut set, 7, "a").unwrap().1.unwrap();
        assert_eq!(start(&mut set, 7, "b").unwrap().1, None);
        assert_eq!(start(&mut set, 7, "c").unwrap().1, None);
        assert!(start(&mut set, 7, "d").is_none(), "the flow's queue is full");
        assert_eq!((set.executing(), set.waiting()), (1, 2));

        let next = set.finish(Instant::now(), running);
        assert_eq!(names(&next), ["b"]);
        let next = set.finish(Instant::now(), next[0].1);
        assert_eq!(names(&next), ["c"]);
        assert_eq!(names(&set.finish(Instant::now(), next[0].1)), [""; 0]);
        assert!(set.is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn a_flow_that_floods_does_not_starve_another() {
        let wide = Response::Queue {
            queues: 4,
            hand_size: 1,
            queue_length_limit: 50,
        };
        let mut set = set(wide, 1);
        // With a hand of one, the hash picks the queue: two flows, two queues.
        assert_ne!(deal(0, 4, 1), deal(1, 4, 1));
        let mut running = start(&mut set, 0, "noisy").unwrap().1.unwrap();
        for _ in 0..20 {
            assert_eq!(start(&mut set, 0, "noisy").unwrap().1, None);
        }
        assert_eq!(start(&mut set, 1, "quiet").unwrap().1, None);

        // The quiet flow's request is the next or the one after, not the twenty-second.
        let mut order = Vec::new();
        for _ in 0..3 {
            tokio::time::advance(Duration::from_millis(3)).await;
            let next = set.finish(Instant::now(), running);
            order.push(next[0].0);
            running = next[0].1;
        }
        assert!(order[..2].contains(&"quiet"), "{order:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_gives_up_leaves_its_queue() {
        let mut set = set(QUEUING, 1);
        let running = start(&mut set, 7, "a").unwrap().1.unwrap();
        let (waiting, _) = start(&mut set, 7, "b").unwrap();
        start(&mut set, 7, "c").unwrap();
        assert_eq!(set.cancel(Instant::now(), waiting), Some("b"));
        assert_eq!(set.cancel(Instant::now(), waiting), None);
        assert_eq!(set.waiting(), 1);
        assert_eq!(names(&set.finish(Instant::now(), running)), ["c"]);
    }

    #[tokio::test(start_paused = true)]
    async fn more_seats_and_other_settings_take_effect_on_who_waits() {
        let mut set = set(QUEUING, 1);
        start(&mut set, 7, "a").unwrap();
        start(&mut set, 7, "b").unwrap();
        start(&mut set, 7, "c").unwrap();
        assert_eq!(names(&set.set_limit(Instant::now(), 2)), ["b"]);
        assert_eq!(set.limit(), 2);
        // A level that stops queuing still serves who waits, and queues nothing new.
        assert_eq!(names(&set.reconfigure(Instant::now(), Response::Reject)), [""; 0]);
        assert!(start(&mut set, 7, "d").is_none());
        assert_eq!(names(&set.reconfigure(Instant::now(), Response::Exempt)), ["c"]);
        assert_eq!((set.executing(), set.waiting()), (3, 0));
    }
}
