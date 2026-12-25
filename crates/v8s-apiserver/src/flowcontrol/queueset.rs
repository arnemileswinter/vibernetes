//! The requests of one priority level: which run, which wait in which queue, and which
//! waiting one runs next. Flows are dealt onto queues by shuffle sharding and the queues
//! are served by fair queuing, so that a flow that asks for much delays itself rather
//! than the others.
//!
//! A request takes the seats of its [`Work`]. Time is virtual: it advances with the
//! service each active queue could have got, and a queue's next request starts where its
//! last one ended.

use std::collections::VecDeque;

use tokio::time::Instant;

use super::config::Response;
use super::estimator::Work;

/// How long a request is taken to run before it has run, in seconds.
const ESTIMATED_SERVICE: f64 = 0.003;

/// A seat held by a running request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Grant {
    /// Names the request among those of its level.
    pub(super) id: u64,
    /// The queue the request was dispatched from; none when the level does not queue.
    pub(super) queue: Option<usize>,
    pub(super) started: Instant,
    /// The work as it was fitted to the level's seats.
    pub(super) work: Work,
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
    work: Work,
    request: T,
}

#[derive(Debug)]
struct Queue<T> {
    waiting: VecDeque<Waiter<T>>,
    /// Seats the waiting requests ask for.
    waiting_seats: usize,
    /// Seats in use.
    executing: usize,
    /// Virtual time at which the next request of this queue starts.
    next_dispatch: f64,
}

impl<T> Queue<T> {
    fn new() -> Self {
        Self {
            waiting: VecDeque::new(),
            waiting_seats: 0,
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
    /// Seats in use.
    executing: usize,
    waiting: usize,
    waiting_seats: usize,
    next_id: u64,
}

/// A queue as it stands at one moment.
pub(super) struct Standing<'a, T> {
    pub(super) waiting: Vec<(&'a T, Work)>,
    pub(super) seats_in_use: usize,
    pub(super) next_dispatch: f64,
    /// What the waiting requests are taken to cost, in seat-seconds.
    pub(super) work: f64,
}

/// What a request is taken to cost before it has run, in seat-seconds.
fn estimated(work: &Work) -> f64 {
    count(work.initial) * ESTIMATED_SERVICE + work.lingering()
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
            waiting_seats: 0,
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

    #[cfg(test)]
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
        self.executing + self.waiting_seats
    }

    pub(super) fn is_idle(&self) -> bool {
        self.demand() == 0
    }

    pub(super) fn standing(&self) -> impl Iterator<Item = Standing<'_, T>> {
        self.queues.iter().map(|queue| Standing {
            waiting: (queue.waiting.iter())
                .map(|waiter| (&waiter.request, waiter.work))
                .collect(),
            seats_in_use: queue.executing,
            next_dispatch: queue.next_dispatch,
            work: (queue.waiting.iter())
                .map(|waiter| estimated(&waiter.work))
                .sum(),
        })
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
            .map(|queue| queue.executing + queue.waiting_seats)
            .sum();
        let served = requested.min(self.limit);
        self.virtual_time += elapsed * count(served) / count(active);
    }

    /// A request wider than the level runs when the level is empty, so that a level
    /// always serves, however little the allocation leaves it: its requests slow down,
    /// they do not stop.
    fn has_room(&self, seats: usize) -> bool {
        if self.response == Response::Exempt {
            true
        } else if seats > self.limit {
            self.executing == 0
        } else {
            self.executing + seats <= self.limit
        }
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
    pub(super) fn start(&mut self, now: Instant, hash: u64, work: Work, request: T) -> Start<T> {
        self.sync(now);
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let Response::Queue {
            hand_size,
            queue_length_limit,
            ..
        } = self.response
        else {
            if !self.has_room(work.seats()) {
                return Start::Rejected(request);
            }
            self.executing += work.seats();
            return Start::Execute(Grant {
                id,
                queue: None,
                started: now,
                work,
            });
        };
        self.grow();
        let index = self.shard(hash, hand_size);
        let full = self.queues[index].waiting.len() >= queue_length_limit;
        if !self.has_room(work.seats()) && full {
            return Start::Rejected(request);
        }
        let arrival = self.virtual_time;
        let queue = &mut self.queues[index];
        if queue.is_idle() {
            queue.next_dispatch = arrival;
        }
        queue.waiting.push_back(Waiter {
            id,
            arrival,
            work,
            request,
        });
        queue.waiting_seats += work.seats();
        queue.bound_next_dispatch();
        let queue_length = queue.waiting.len();
        self.waiting += 1;
        self.waiting_seats += work.seats();
        Start::Enqueued {
            id,
            queue_length,
            dispatched: self.dispatch(now),
        }
    }

    /// Gives seats to waiting requests while there are both. The request whose turn it
    /// is waits for the seats it needs; none behind it is served first.
    fn dispatch(&mut self, now: Instant) -> Vec<(T, Grant)> {
        let mut dispatched = Vec::new();
        while self.waiting != 0 {
            // Round robin from behind the queue served last, so that ties rotate.
            let queues = self.queues.len();
            let mut chosen: Option<(usize, f64, usize)> = None;
            for step in 1..=queues {
                let index = (self.robin + step) % queues;
                let queue = &self.queues[index];
                let Some(oldest) = queue.waiting.front() else {
                    continue;
                };
                let finish = queue.next_dispatch + estimated(&oldest.work);
                if chosen.is_none_or(|(_, least, _)| finish < least) {
                    chosen = Some((index, finish, oldest.work.seats()));
                }
            }
            let Some((index, _, asked)) = chosen else {
                break;
            };
            if !self.has_room(asked) {
                break;
            }
            let limit = self.limit;
            let queue = &mut self.queues[index];
            let Some(waiter) = queue.waiting.pop_front() else {
                break;
            };
            let work = waiter.work.lingering_on(limit);
            queue.waiting_seats -= asked;
            queue.executing += work.seats();
            queue.next_dispatch += estimated(&work);
            queue.bound_next_dispatch();
            self.robin = index;
            self.waiting -= 1;
            self.waiting_seats -= asked;
            self.executing += work.seats();
            let grant = Grant {
                id: waiter.id,
                queue: Some(index),
                started: now,
                work,
            };
            dispatched.push((waiter.request, grant));
        }
        dispatched
    }

    /// Takes a waiting request out of its queue. `None` when it does not wait any more.
    pub(super) fn cancel(&mut self, now: Instant, id: u64) -> Option<(T, Vec<(T, Grant)>)> {
        self.sync(now);
        let (queue, position) = self.queues.iter().enumerate().find_map(|(index, queue)| {
            let position = queue.waiting.iter().position(|waiter| waiter.id == id)?;
            Some((index, position))
        })?;
        let waiter = self.queues[queue].waiting.remove(position)?;
        self.queues[queue].waiting_seats -= waiter.work.seats();
        self.queues[queue].bound_next_dispatch();
        self.waiting -= 1;
        self.waiting_seats -= waiter.work.seats();
        // The request may have been the one the others waited behind.
        let dispatched = self.dispatch(now);
        self.shrink();
        Some((waiter.request, dispatched))
    }

    /// Notes that a request ended: its queue is charged what the request took, not what
    /// it was taken to cost. Its seats stay taken until [`Self::vacate`].
    pub(super) fn end(&mut self, now: Instant, grant: &Grant) {
        self.sync(now);
        if let Some(queue) = grant.queue.and_then(|index| self.queues.get_mut(index)) {
            let took = now.saturating_duration_since(grant.started).as_secs_f64();
            queue.next_dispatch += count(grant.work.initial) * (took - ESTIMATED_SERVICE);
            queue.bound_next_dispatch();
        }
    }

    /// Frees the seats of a request and passes them on.
    pub(super) fn vacate(&mut self, now: Instant, grant: Grant) -> Vec<(T, Grant)> {
        self.sync(now);
        let seats = grant.work.seats();
        self.executing = self.executing.saturating_sub(seats);
        if let Some(queue) = grant.queue.and_then(|index| self.queues.get_mut(index)) {
            queue.executing = queue.executing.saturating_sub(seats);
        }
        let dispatched = self.dispatch(now);
        self.shrink();
        dispatched
    }

    /// Takes back seats that were given to a request that no longer wants them.
    pub(super) fn forgo(&mut self, now: Instant, grant: Grant) -> Vec<(T, Grant)> {
        if let Some(queue) = grant.queue.and_then(|index| self.queues.get_mut(index)) {
            queue.next_dispatch -= estimated(&grant.work);
            queue.bound_next_dispatch();
        }
        self.vacate(now, grant)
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

    fn wide(initial: usize) -> Work {
        Work {
            initial,
            ..Work::ONE
        }
    }

    /// Ends a request and frees its seats at once.
    fn finish(set: &mut QueueSet<&'static str>, grant: Grant) -> Vec<(&'static str, Grant)> {
        set.end(Instant::now(), &grant);
        set.vacate(Instant::now(), grant)
    }

    /// Starts a request of one seat and says whether it runs at once.
    fn start(
        set: &mut QueueSet<&'static str>,
        hash: u64,
        name: &'static str,
    ) -> Option<(u64, Option<Grant>)> {
        start_wide(set, hash, name, Work::ONE)
    }

    fn start_wide(
        set: &mut QueueSet<&'static str>,
        hash: u64,
        name: &'static str,
        work: Work,
    ) -> Option<(u64, Option<Grant>)> {
        match set.start(Instant::now(), hash, work, name) {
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
        assert_eq!(names(&finish(&mut set, first)), [""; 0]);
        assert!(start(&mut set, 0, "c").is_some());
        assert_eq!(set.demand(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_level_without_seats_still_runs_one_request_at_a_time() {
        let mut set = set(Response::Reject, 0);
        let only = start(&mut set, 0, "a").unwrap().1.unwrap();
        assert!(start(&mut set, 0, "b").is_none());
        finish(&mut set, only);
        assert!(start(&mut set, 0, "b").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_queue_holds_what_has_no_seat_up_to_its_length_and_serves_in_order() {
        let mut set = set(QUEUING, 1);
        let running = start(&mut set, 7, "a").unwrap().1.unwrap();
        assert_eq!(start(&mut set, 7, "b").unwrap().1, None);
        assert_eq!(start(&mut set, 7, "c").unwrap().1, None);
        assert!(
            start(&mut set, 7, "d").is_none(),
            "the flow's queue is full"
        );
        assert_eq!((set.executing(), set.waiting()), (1, 2));

        let next = finish(&mut set, running);
        assert_eq!(names(&next), ["b"]);
        let next = finish(&mut set, next[0].1);
        assert_eq!(names(&next), ["c"]);
        assert_eq!(names(&finish(&mut set, next[0].1)), [""; 0]);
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
            let next = finish(&mut set, running);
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
        let (gone, dispatched) = set.cancel(Instant::now(), waiting).unwrap();
        assert_eq!((gone, names(&dispatched)), ("b", vec![]));
        assert!(set.cancel(Instant::now(), waiting).is_none());
        assert_eq!(set.waiting(), 1);
        assert_eq!(names(&finish(&mut set, running)), ["c"]);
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
        assert_eq!(
            names(&set.reconfigure(Instant::now(), Response::Reject)),
            [""; 0]
        );
        assert!(start(&mut set, 7, "d").is_none());
        assert_eq!(
            names(&set.reconfigure(Instant::now(), Response::Exempt)),
            ["c"]
        );
        assert_eq!((set.executing(), set.waiting()), (3, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wide_request_takes_its_seats_and_none_behind_it_runs_first() {
        let mut set = set(QUEUING, 4);
        let first = start_wide(&mut set, 7, "a", wide(3)).unwrap().1.unwrap();
        assert_eq!(set.executing(), 3);
        // Three seats are not free, and the one that is stays free for who waits first.
        let (waiting, running) = start_wide(&mut set, 7, "b", wide(3)).unwrap();
        assert_eq!(running, None);
        assert_eq!(start(&mut set, 7, "c").unwrap().1, None);
        assert_eq!((set.executing(), set.waiting(), set.demand()), (3, 2, 7));

        let next = finish(&mut set, first);
        assert_eq!(names(&next), ["b", "c"]);
        assert_eq!((set.executing(), set.waiting()), (4, 0));
        for (_, grant) in next {
            finish(&mut set, grant);
        }
        assert!(set.is_idle());

        // A request that gives up lets those behind it run.
        let first = start_wide(&mut set, 7, "a", wide(3)).unwrap().1.unwrap();
        let (waiting_again, _) = start_wide(&mut set, 7, "b", wide(3)).unwrap();
        assert_ne!(waiting, waiting_again);
        start(&mut set, 7, "c").unwrap();
        let (_, dispatched) = set.cancel(Instant::now(), waiting_again).unwrap();
        assert_eq!(names(&dispatched), ["c"]);
        finish(&mut set, first);
        assert_eq!(set.executing(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_wider_than_the_level_runs_alone() {
        let mut set = set(Response::Reject, 2);
        let one = start(&mut set, 0, "a").unwrap().1.unwrap();
        assert!(start_wide(&mut set, 0, "b", wide(5)).is_none());
        finish(&mut set, one);
        let alone = start_wide(&mut set, 0, "b", wide(5)).unwrap().1.unwrap();
        assert_eq!(set.executing(), 5);
        assert!(start(&mut set, 0, "c").is_none());
        finish(&mut set, alone);
        assert!(start(&mut set, 0, "c").is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn seats_held_after_a_request_are_free_only_when_given_up() {
        let after = Work {
            initial: 1,
            after: 6,
            linger: Duration::from_millis(10),
        };
        let mut set = set(QUEUING, 2);
        // The work after the request is done on the seats there are, for longer.
        let first = start_wide(&mut set, 7, "a", after).unwrap().1.unwrap();
        assert_eq!((first.work.after, set.executing()), (2, 2));
        assert_eq!(first.work.linger, Duration::from_millis(30));
        assert_eq!(start_wide(&mut set, 7, "b", after).unwrap().1, None);

        set.end(Instant::now(), &first);
        assert_eq!((set.executing(), set.waiting()), (2, 1));
        let next = set.vacate(Instant::now(), first);
        assert_eq!(names(&next), ["b"]);
        assert_eq!(set.executing(), 2);

        // Seats nobody used are taken back whole.
        assert_eq!(names(&set.forgo(Instant::now(), next[0].1)), [""; 0]);
        assert!(set.is_idle());
    }
}
