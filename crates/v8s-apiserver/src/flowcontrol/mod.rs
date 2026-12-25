//! API Priority and Fairness: which requests run and which wait when the server is busy.
//!
//! [`FlowControl::admit`] classifies a request by the FlowSchemas, takes a seat for it
//! at its priority level, or makes it wait in one of the level's queues, or refuses it.
//! The [`Seat`] it returns is held while the request runs; a request takes as many seats
//! as its [`Work`] says, some of them for a while after it ended. The seats of the server are
//! divided among the levels by their shares; a level lends what it does not use and
//! borrows what others lend, re-divided every [`ADJUSTMENT_PERIOD`].
//!
//! Nothing here is a source of truth: the levels' state follows the stored objects,
//! handed in as a [`Configuration`] with every request.

mod allocation;
pub mod config;
mod dump;
mod estimator;
mod metrics;
mod queueset;

use std::collections::BTreeMap;
use std::fmt;
use std::hash::{DefaultHasher, Hasher};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout};
use v8s_api::status::Status;

use self::allocation::{Class, Demand, allocate};
pub use self::config::Configuration;
use self::config::{EXEMPT, PriorityLevel, Response};
use self::estimator::MAX_SEATS;
pub use self::estimator::{Load, Work, estimate};
pub use self::metrics::METRICS;
use self::metrics::{
    CURRENT_LIMIT, DEMAND_HIGH_WATERMARK, DEMAND_SMOOTHED, DISPATCHED, EXECUTING, EXECUTING_SEATS,
    EXECUTION_DURATION, FAIR_FRACTION, IN_QUEUE, LOWER_LIMIT, NOMINAL_LIMIT,
    QUEUE_LENGTH_AFTER_ENQUEUE, REJECTED, UPPER_LIMIT, WAIT_DURATION, WORK_ESTIMATED_SEATS,
};
use self::queueset::{Grant, QueueSet, Start};
use crate::authn::UserInfo;
use crate::limits::is_long_running;
use crate::request_info::RequestInfo;

/// How often the seats are divided anew among the levels.
const ADJUSTMENT_PERIOD: Duration = Duration::from_secs(10);
/// The longest a request waits in a queue, whatever the request timeout.
const MAX_QUEUE_WAIT: Duration = Duration::from_secs(15);
const RETRY_AFTER_SECONDS: i32 = 1;

/// The levels of what a cluster runs on: its administrators, its nodes and the election
/// of its control loops.
const VITAL: [&str; 4] = [EXEMPT, "system", "node-high", "leader-election"];

static FLOW_SCHEMA_UID: HeaderName = HeaderName::from_static("x-kubernetes-pf-flowschema-uid");
static PRIORITY_LEVEL_UID: HeaderName =
    HeaderName::from_static("x-kubernetes-pf-prioritylevel-uid");

/// The schema and level a request was classified under, for its response.
#[derive(Debug, Default)]
pub struct Classification {
    flow_schema_uid: Option<Arc<str>>,
    priority_level_uid: Option<Arc<str>>,
    vital: bool,
}

impl Classification {
    /// Whether the cluster stops working when requests like this one do not get through.
    #[must_use]
    pub fn is_vital(&self) -> bool {
        self.vital
    }

    /// Names the FlowSchema and the PriorityLevelConfiguration in the response headers.
    pub fn stamp(&self, headers: &mut HeaderMap) {
        for (name, uid) in [
            (&FLOW_SCHEMA_UID, &self.flow_schema_uid),
            (&PRIORITY_LEVEL_UID, &self.priority_level_uid),
        ] {
            let value = uid.as_deref().filter(|uid| !uid.is_empty());
            if let Some(value) = value.and_then(|uid| HeaderValue::from_str(uid).ok()) {
                headers.insert(name, value);
            }
        }
    }
}

/// The level, schema and kind of one request, as the counters name them.
#[derive(Debug, Clone)]
struct Flow {
    level: Arc<str>,
    schema: Arc<str>,
    watch: bool,
}

impl Flow {
    fn labels(&self) -> [&str; 2] {
        [&*self.level, &*self.schema]
    }
}

/// A request as it came in.
#[derive(Debug)]
struct Asked {
    schema: Arc<str>,
    /// Tells the flows of the schema apart.
    flow: String,
    user: String,
    info: RequestInfo,
    arrived: Instant,
}

/// What became of the requests of a level.
#[derive(Debug, Default)]
struct Totals {
    dispatched: u64,
    rejected: u64,
    cancelled: u64,
}

/// A request waiting in a queue.
#[derive(Debug)]
struct Waiting {
    asked: Arc<Asked>,
    grant: oneshot::Sender<Grant>,
}

#[derive(Debug)]
struct Level {
    queues: QueueSet<Waiting>,
    exempt: bool,
    nominal: usize,
    lower: usize,
    upper: usize,
    /// The seats the level keeps in the next division whatever the others ask for.
    floor: usize,
    /// The most seats one request of the level takes.
    max_seats: usize,
    demand: Demand,
    /// The requests that run, by the ids of their grants.
    running: BTreeMap<u64, (Arc<Asked>, Grant)>,
    totals: Totals,
    /// No stored object describes the level any more; it goes when it is idle.
    quiescing: bool,
}

#[derive(Debug)]
struct State {
    /// The version of the configuration the levels follow.
    version: Option<u64>,
    levels: BTreeMap<Arc<str>, Level>,
    nominal_sum: usize,
    adjusted: Instant,
}

struct Shared {
    /// Seats of the whole server; `0` switches the dispatcher off.
    server_limit: usize,
    queue_wait: Duration,
    state: Mutex<State>,
}

pub struct FlowControl {
    shared: Arc<Shared>,
}

impl fmt::Debug for FlowControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowControl")
            .field("server_limit", &self.shared.server_limit)
            .finish_non_exhaustive()
    }
}

/// A request counted as running until this is dropped.
#[derive(Debug)]
pub struct Seat {
    held: Option<(Arc<Shared>, Flow, Grant)>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        if let Some((shared, flow, grant)) = self.held.take() {
            shared.release(&flow, grant);
        }
    }
}

/// A place in a queue, given up when the request stops waiting for it.
struct Pending {
    shared: Arc<Shared>,
    flow: Flow,
    id: u64,
    grant: oneshot::Receiver<Grant>,
    waits: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.waits {
            return;
        }
        let now = Instant::now();
        let mut state = self.shared.lock();
        let Some(level) = state.levels.get_mut(&self.flow.level) else {
            return;
        };
        if let Some((_, dispatched)) = level.queues.cancel(now, self.id) {
            level.totals.rejected += 1;
            level.totals.cancelled += 1;
            IN_QUEUE.with(&self.flow.labels()).dec();
            deliver(&self.flow.level, level, dispatched, now);
        } else if let Ok(grant) = self.grant.try_recv() {
            // The seat came while the request was giving up: it goes to the next.
            level.running.remove(&grant.id);
            let dispatched = level.queues.forgo(now, grant);
            deliver(&self.flow.level, level, dispatched, now);
        }
        level.note_demand(&self.flow.level, now);
        state.reap(&self.flow.level);
    }
}

/// How the seats are divided among the limited levels.
enum Division {
    /// Every level gets what it must keep.
    Lower,
    /// Every level gets what it must keep and this part of what it used beyond that.
    Between(f64),
    /// Every level gets its allocation; with it, the proportion of the targets met.
    Fair(Vec<f64>, f64),
    /// The bounds cannot hold the seats: the division stays as it is.
    Kept,
}

enum Started {
    Execute(Grant),
    Enqueued(u64),
    Rejected(&'static str),
}

fn seats(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

fn whole(seats: f64) -> usize {
    // Rounded and never negative.
    seats.round().max(0.0) as usize
}

/// The most seats one request of a level with `nominal` seats takes: few enough that
/// the flows of a hand still run side by side.
fn widest(nominal: usize, response: Response) -> usize {
    match response {
        Response::Queue { hand_size, .. } => (nominal * 15)
            .div_ceil(100)
            .min(nominal / hand_size.max(1))
            .clamp(1, MAX_SEATS),
        Response::Exempt | Response::Reject => MAX_SEATS,
    }
}

/// `percent` of `of`, rounded.
fn percent(of: usize, percent: u32) -> usize {
    (of * percent as usize + 50) / 100
}

fn flow_hash(schema: &str, flow: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(schema.as_bytes());
    hasher.write_u8(0);
    hasher.write(flow.as_bytes());
    hasher.finish()
}

fn too_busy() -> Status {
    Status::too_many_requests(
        "Too many requests, please try again later.",
        RETRY_AFTER_SECONDS,
    )
}

/// Hands out the seats the level just gave to waiting requests.
fn deliver(name: &str, level: &mut Level, mut dispatched: Vec<(Waiting, Grant)>, now: Instant) {
    while let Some((waiting, grant)) = dispatched.pop() {
        IN_QUEUE.with(&[name, &*waiting.asked.schema]).dec();
        if let Err(grant) = waiting.grant.send(grant) {
            // Nobody waits for the seat any more: it goes to the next.
            dispatched.extend(level.queues.forgo(now, grant));
        } else {
            level.run(waiting.asked, grant);
        }
    }
}

impl Level {
    fn run(&mut self, asked: Arc<Asked>, grant: Grant) {
        self.totals.dispatched += 1;
        self.running.insert(grant.id, (asked, grant));
    }

    fn note_demand(&mut self, name: &str, now: Instant) {
        self.demand.set(now, self.queues.demand());
        EXECUTING_SEATS
            .with(&[name])
            .set(seats(self.queues.executing()));
    }
}

impl State {
    /// Makes the levels those of `configuration`, unless they already follow a newer one.
    fn follow(&mut self, configuration: &Configuration, server_limit: usize, now: Instant) {
        if self
            .version
            .is_some_and(|version| version >= configuration.version)
        {
            return;
        }
        self.version = Some(configuration.version);
        let share_sum: usize = configuration
            .levels
            .values()
            .map(|level| level.shares as usize)
            .sum();
        self.nominal_sum = 0;
        for (name, spec) in &configuration.levels {
            let nominal = (server_limit * spec.shares as usize).div_ceil(share_sum.max(1));
            let lendable = percent(nominal, spec.lendable_percent);
            let borrowing = spec
                .borrowing_limit_percent
                .map_or(server_limit, |limit| percent(nominal, limit));
            let lower = nominal.saturating_sub(lendable);
            let upper = nominal + borrowing;
            self.nominal_sum += nominal;
            NOMINAL_LIMIT.with(&[&**name]).set(seats(nominal));
            LOWER_LIMIT.with(&[&**name]).set(seats(lower));
            UPPER_LIMIT.with(&[&**name]).set(seats(upper));
            let exempt = spec.response == Response::Exempt;
            let max_seats = widest(nominal, spec.response);
            if let Some(level) = self.levels.get_mut(name) {
                (level.nominal, level.lower, level.upper) = (nominal, lower, upper);
                level.max_seats = max_seats;
                level.exempt = exempt;
                level.quiescing = false;
                let dispatched = level.queues.reconfigure(now, spec.response);
                deliver(name, level, dispatched, now);
            } else {
                let initial = nominal.saturating_sub(lendable / 2);
                let level = Level {
                    queues: QueueSet::new(spec.response, initial, now),
                    exempt,
                    nominal,
                    lower,
                    upper,
                    floor: lower,
                    max_seats,
                    demand: Demand::new(now),
                    running: BTreeMap::new(),
                    totals: Totals::default(),
                    quiescing: false,
                };
                self.levels.insert(name.clone(), level);
            }
        }
        for (name, level) in &mut self.levels {
            level.quiescing = !configuration.levels.contains_key(name);
        }
        self.levels
            .retain(|_, level| !(level.quiescing && level.queues.is_idle()));
        self.adjust(now);
    }

    /// Divides the seats of the server among the levels by what each asked for lately,
    /// within what each must keep and may borrow.
    fn adjust(&mut self, now: Instant) {
        self.adjusted = now;
        let mut classes = Vec::new();
        let mut exempt_use = 0;
        let (mut lower_sum, mut floor_sum) = (0, 0);
        for (name, level) in &mut self.levels {
            level.demand.close_period(now);
            let high = level.demand.high_watermark;
            DEMAND_HIGH_WATERMARK.with(&[&**name]).set(seats(high));
            DEMAND_SMOOTHED.with(&[&**name]).set(level.demand.smoothed);
            if level.quiescing {
                continue;
            }
            if level.exempt {
                level.floor = level.lower.max(high);
                exempt_use += level.floor;
            } else {
                level.floor = level.lower.max(level.nominal.min(high));
                classes.push(Class {
                    lower: seats(level.floor),
                    upper: seats(level.upper),
                    target: seats(level.floor).max(level.demand.smoothed),
                });
                lower_sum += level.lower;
                floor_sum += level.floor;
            }
        }
        if classes.is_empty() && self.nominal_sum > 0 {
            return;
        }
        // What exempt requests use is not there for the others: when it leaves less than
        // the floors, the levels fall back towards what they must keep.
        let remaining = self.nominal_sum.saturating_sub(exempt_use);
        let division = if remaining <= lower_sum {
            Division::Lower
        } else if remaining <= floor_sum {
            Division::Between(seats(remaining - lower_sum) / seats(floor_sum - lower_sum))
        } else {
            match allocate(self.nominal_sum, &classes) {
                Some((allocations, fraction)) => Division::Fair(allocations, fraction),
                None => Division::Kept,
            }
        };
        FAIR_FRACTION.get().set(match &division {
            Division::Fair(_, fraction) => *fraction,
            _ => 0.0,
        });
        let mut limited = 0;
        for (name, level) in &mut self.levels {
            if level.quiescing {
                continue;
            }
            let limit = if level.exempt {
                level.floor
            } else {
                let index = limited;
                limited += 1;
                match &division {
                    Division::Lower => level.lower,
                    Division::Between(share) => {
                        level.lower + whole(seats(level.floor - level.lower) * share)
                    }
                    Division::Fair(allocations, _) => allocations
                        .get(index)
                        .copied()
                        .map_or(level.queues.limit(), whole),
                    Division::Kept => level.queues.limit(),
                }
            };
            CURRENT_LIMIT.with(&[&**name]).set(seats(limit));
            let dispatched = level.queues.set_limit(now, limit);
            deliver(name, level, dispatched, now);
            level.note_demand(name, now);
        }
    }

    fn adjust_when_due(&mut self, now: Instant) {
        if now.saturating_duration_since(self.adjusted) >= ADJUSTMENT_PERIOD {
            self.adjust(now);
        }
    }

    fn start(
        &mut self,
        flow: &Flow,
        hash: u64,
        work: Work,
        asked: Asked,
        grant: oneshot::Sender<Grant>,
    ) -> Started {
        let now = asked.arrived;
        let asked = Arc::new(asked);
        let Some(level) = self.levels.get_mut(&flow.level) else {
            return Started::Rejected("concurrency-limit");
        };
        let waiting = Waiting {
            asked: asked.clone(),
            grant,
        };
        let work = work.narrowed(level.max_seats);
        WORK_ESTIMATED_SEATS
            .with(&flow.labels())
            .observe(seats(work.seats()));
        let started = match level.queues.start(now, hash, work, waiting) {
            Start::Execute(grant) => {
                level.run(asked, grant);
                Started::Execute(grant)
            }
            Start::Rejected(_) if matches!(level.queues.response(), Response::Queue { .. }) => {
                Started::Rejected("queue-full")
            }
            Start::Rejected(_) => Started::Rejected("concurrency-limit"),
            Start::Enqueued {
                id,
                queue_length,
                dispatched,
            } => {
                IN_QUEUE.with(&flow.labels()).inc();
                QUEUE_LENGTH_AFTER_ENQUEUE
                    .with(&flow.labels())
                    .observe(seats(queue_length));
                deliver(&flow.level, level, dispatched, now);
                Started::Enqueued(id)
            }
        };
        if matches!(started, Started::Rejected(_)) {
            level.totals.rejected += 1;
        }
        level.note_demand(&flow.level, now);
        started
    }

    /// Frees the seats of a request that is over.
    fn vacate(&mut self, name: &str, grant: Grant, now: Instant) {
        if let Some(level) = self.levels.get_mut(name) {
            let dispatched = level.queues.vacate(now, grant);
            deliver(name, level, dispatched, now);
            level.note_demand(name, now);
        }
        self.reap(name);
        self.adjust_when_due(now);
    }

    /// Forgets a level that nothing describes and nothing uses.
    fn reap(&mut self, name: &str) {
        if self
            .levels
            .get(name)
            .is_some_and(|level| level.quiescing && level.queues.is_idle())
        {
            self.levels.remove(name);
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends a request. Its seats are free at once, or after the time its change keeps
    /// the watches busy.
    fn release(self: &Arc<Self>, flow: &Flow, grant: Grant) {
        let now = Instant::now();
        EXECUTING.with(&flow.labels()).dec();
        let kind = if flow.watch { "watch" } else { "regular" };
        EXECUTION_DURATION
            .with(&[&*flow.level, &*flow.schema, kind])
            .observe(now.saturating_duration_since(grant.started).as_secs_f64());
        let linger = if grant.work.after == 0 {
            Duration::ZERO
        } else {
            grant.work.linger
        };
        let mut state = self.lock();
        if let Some(level) = state.levels.get_mut(&flow.level) {
            level.queues.end(now, &grant);
            level.running.remove(&grant.id);
        }
        // Outside a runtime nothing can come back later: the seats are free at once.
        let Some(runtime) = Handle::try_current().ok().filter(|_| !linger.is_zero()) else {
            state.vacate(&flow.level, grant, now);
            return;
        };
        drop(state);
        let (shared, level) = (self.clone(), flow.level.clone());
        runtime.spawn(async move {
            sleep(linger).await;
            shared.lock().vacate(&level, grant, Instant::now());
        });
    }
}

impl FlowControl {
    /// A dispatcher over `server_limit` seats; `0` lets every request through. A request
    /// waits for a seat at most a quarter of `request_timeout`.
    #[must_use]
    pub fn new(server_limit: usize, request_timeout: Duration) -> Self {
        let now = Instant::now();
        Self {
            shared: Arc::new(Shared {
                server_limit,
                queue_wait: (request_timeout / 4).min(MAX_QUEUE_WAIT),
                state: Mutex::new(State {
                    version: None,
                    levels: BTreeMap::new(),
                    nominal_sum: 0,
                    adjusted: now,
                }),
            }),
        }
    }

    /// Takes the seats of the request, waiting for them where its priority level queues.
    /// `work` is asked for what the request costs once it is known to need seats.
    /// Requests that stay open by design take none, except a watch, which holds its
    /// seats until it is set up.
    ///
    /// # Errors
    /// 429 when the level has neither a seat nor room to wait, or no seat came in time.
    pub async fn admit(
        &self,
        configuration: &Configuration,
        info: &RequestInfo,
        user: &UserInfo,
        work: impl FnOnce() -> Work,
    ) -> (Classification, Result<Seat, Status>) {
        let shared = &self.shared;
        let watch = info.verb == "watch";
        if is_long_running(info) && !watch {
            return (Classification::default(), Ok(Seat { held: None }));
        }
        let classified = configuration.classify(info, user);
        let vital = |level: &PriorityLevel| VITAL.contains(&&*level.name);
        if shared.server_limit == 0 {
            let classification = Classification {
                vital: classified.is_some_and(|(_, level)| vital(level)),
                ..Classification::default()
            };
            return (classification, Ok(Seat { held: None }));
        }
        let Some((schema, level)) = classified else {
            return (Classification::default(), Err(too_busy()));
        };
        let classification = Classification {
            flow_schema_uid: Some(schema.uid.clone()),
            priority_level_uid: Some(level.uid.clone()),
            vital: vital(level),
        };
        let flow = Flow {
            level: level.name.clone(),
            schema: schema.name.clone(),
            watch,
        };
        let distinguisher = schema.flow(info, user);
        let hash = flow_hash(&schema.name, distinguisher);
        let work = work();
        let (sender, receiver) = oneshot::channel();
        let arrived = Instant::now();
        let asked = Asked {
            schema: flow.schema.clone(),
            flow: distinguisher.to_owned(),
            user: user.name.clone(),
            info: info.clone(),
            arrived,
        };
        let started = {
            let mut state = shared.lock();
            state.follow(configuration, shared.server_limit, arrived);
            state.adjust_when_due(arrived);
            state.start(&flow, hash, work, asked, sender)
        };
        let waited = |executed: &str| {
            WAIT_DURATION
                .with(&[&*flow.level, &*flow.schema, executed])
                .observe(
                    Instant::now()
                        .saturating_duration_since(arrived)
                        .as_secs_f64(),
                );
        };
        let refused = |reason: &str| -> Result<Seat, Status> {
            REJECTED.with(&[&*flow.level, &*flow.schema, reason]).inc();
            waited("false");
            Err(too_busy())
        };
        let grant = match started {
            Started::Execute(grant) => grant,
            Started::Rejected(reason) => return (classification, refused(reason)),
            Started::Enqueued(id) => {
                let mut pending = Pending {
                    shared: shared.clone(),
                    flow: flow.clone(),
                    id,
                    grant: receiver,
                    waits: true,
                };
                match timeout(shared.queue_wait, &mut pending.grant).await {
                    Ok(Ok(grant)) => {
                        pending.waits = false;
                        grant
                    }
                    Ok(Err(_)) => {
                        pending.waits = false;
                        return (classification, refused("cancelled"));
                    }
                    Err(_) => {
                        drop(pending);
                        return (classification, refused("time-out"));
                    }
                }
            }
        };
        waited("true");
        DISPATCHED.with(&flow.labels()).inc();
        EXECUTING.with(&flow.labels()).inc();
        let seat = Seat {
            held: Some((shared.clone(), flow, grant)),
        };
        (classification, Ok(seat))
    }
}

#[cfg(test)]
mod tests;
