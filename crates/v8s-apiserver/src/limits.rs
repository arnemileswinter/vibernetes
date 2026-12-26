//! Bounds on what authenticated requests make the server hold: how many are in flight, how
//! long one may take, and how much memory their bodies take as they come and once they are
//! decoded. Which of the requests in flight run and which wait is the dispatcher's, see
//! [`crate::flowcontrol`].

use std::borrow::Cow;
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::ready;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Response;
use http::header::{CONTENT_LENGTH, HeaderMap};
use hyper::body::Body;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::error::Elapsed;
use tokio::time::timeout;
use v8s_api::connections::{Bounds, Gate, Place};
use v8s_api::status::Status;

use crate::arrival::{self, Arrived};
use crate::authn::UserInfo;
use crate::budget::Budgets;
use crate::flowcontrol::{Classification, Configuration, FlowControl, Seat, Work};
use crate::request_info::RequestInfo;
use crate::serve::{self, BoxError, ConnectionInfo, MAX_REQUEST_BODY};
use crate::streaming::Streaming;
use crate::unread::{Reader, Unread};

const RETRY_AFTER_SECONDS: i32 = 1;

/// The time a request has where no other is configured, and the time work has that
/// serves no request.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

tokio::task_local! {
    static DEADLINE: Instant;
}

/// Runs the work of one request, which has `limit` to produce its response. What the
/// work does synchronously finds its end by [`deadline`].
///
/// # Errors
/// The work took longer.
pub async fn within<F: Future>(limit: Duration, work: F) -> Result<F::Output, Elapsed> {
    timeout(limit, due_in(limit, work)).await
}

/// Runs the work of one request to its end, with `limit` from now as its [`deadline`].
pub async fn due_in<F: Future>(limit: Duration, work: F) -> F::Output {
    DEADLINE.scope(Instant::now() + limit, work).await
}

/// When the request this task serves has to be answered. Evaluations that cannot be
/// cancelled, such as expressions, stop by it. Work that serves no request has the
/// default time of one from now.
#[must_use]
pub fn deadline() -> Instant {
    DEADLINE
        .try_with(|deadline| *deadline)
        .unwrap_or_else(|_| Instant::now() + DEFAULT_REQUEST_TIMEOUT)
}

/// What a request that takes too long is answered.
#[must_use]
pub fn timed_out() -> Status {
    Status::timeout("request did not complete within the allotted timeout", 0)
}

/// Ends a write that has not been committed when the time of its request is up. The
/// client is told that it did not complete, and what admission ignores as a failure may
/// have failed for want of time alone.
///
/// # Errors
/// The [`deadline`] has passed.
pub fn in_time() -> Result<(), Status> {
    if Instant::now() < deadline() {
        Ok(())
    } else {
        Err(timed_out())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// With the next, the requests in flight: their sum is the seats the priority
    /// levels share. Both `0` lifts the bound. Long-running requests are not counted.
    pub max_requests_inflight: usize,
    pub max_mutating_requests_inflight: usize,
    /// Time a request that is not long-running has to produce its response.
    pub request_timeout: Duration,
    /// Request body bytes all requests together may hold in memory.
    pub max_buffered_body_bytes: usize,
    /// Memory the objects of all writes together may take, decoded.
    pub max_decoded_bytes: usize,
    pub watches: Watches,
}

/// How many watches clients may have open. Those of nodes have places of their own, the
/// others hold nobody to a share while there is room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watches {
    pub of_nodes: usize,
    pub of_others: usize,
}

/// A node has ten: its agent one, its service proxy four and its pod network five. One
/// more follows the ClusterTrustBundles while a pod mounts one.
const WATCHES_PER_NODE: usize = 12;
/// What else runs on every node has watches too.
const OTHER_WATCHES_PER_NODE: usize = 4;
const LEAST_OTHER_WATCHES: usize = 4096;
/// Every change of a pod or a node wakes two watches of each node, which takes some 10 ms
/// of CPU for 1000 nodes. Beyond so many, writes would suffer.
const MOST_NODES_WATCHING: usize = 2048;

impl Watches {
    /// For the nodes that a server which may use `memory` has places for.
    #[must_use]
    pub fn sized(memory: usize) -> Self {
        let nodes = serve::nodes(memory).min(MOST_NODES_WATCHING);
        Self {
            of_nodes: nodes * WATCHES_PER_NODE,
            of_others: LEAST_OTHER_WATCHES + (nodes - serve::LEAST_NODES) * OTHER_WATCHES_PER_NODE,
        }
    }

    fn places(self) -> Gate {
        Gate::new(Bounds {
            // Only until it is said whose the watch is, which is at once.
            unproven: UNPROVEN_WATCHES,
            unproven_per_source: UNPROVEN_WATCHES,
            proven: self.of_others,
            reserved: self.of_nodes,
            local: 0,
            is_local: |_| false,
        })
    }
}

const UNPROVEN_WATCHES: usize = 1024;

/// The place of a watch for as long as this is held.
#[derive(Debug)]
pub struct Watching {
    _place: Place,
    lost: oneshot::Receiver<Infallible>,
}

impl Watching {
    /// Resolves when the watch has to make room for one of a client that has fewer.
    pub async fn displaced(&mut self) {
        let _ = (&mut self.lost).await;
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_requests_inflight: 400,
            max_mutating_requests_inflight: 200,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_buffered_body_bytes: 64 * MIB,
            max_decoded_bytes: 512 * MIB,
            watches: Watches::sized(0),
        }
    }
}

#[derive(Debug)]
pub struct RequestLimits {
    request_timeout: Duration,
    flow: FlowControl,
    bodies: Budgets,
    decoded: Budgets,
    unread: Unread,
    watches: Gate,
    /// Polls of heavy work that may run at a time.
    turns: Arc<Semaphore>,
}

const MIB: usize = 1024 * 1024;
const LARGE_BODY: usize = 64 * 1024;
/// Objects that take as much memory are large, and there is always this much for them.
const LARGE_DECODED: usize = 4 * MIB;
const LEAST_FOR_LARGE: usize = 128 * MIB;
const LEAST_FOR_LARGE_AND_VITAL: usize = 32 * MIB;
/// Answers that wait for their clients take one part in so many of what decoded objects
/// may, and at least as much as follows.
const UNREAD_PART: usize = 4;
const LEAST_UNREAD: usize = 64 * MIB;
/// Work on objects that take as much memory takes a worker for long.
const HEAVY: usize = MIB;
/// A request waits for memory for one part in so many of its time, and is then told to come
/// back while there is time to tell it.
const PATIENCE: u32 = 4;

impl Default for RequestLimits {
    fn default() -> Self {
        Self::new(&Config::default())
    }
}

/// Whether a request stays open by design: a watch, and the streams and proxied
/// requests that are served, for the kinds that have them. A subresource that only
/// bears such a name is a request like any other.
#[must_use]
pub fn is_long_running(info: &RequestInfo) -> bool {
    info.is_resource_request && (info.verb == "watch" || Streaming::serves(info))
}

pub(crate) fn too_busy() -> Status {
    Status::too_many_requests(
        "Too many requests, please try again later.",
        RETRY_AFTER_SECONDS,
    )
}

impl RequestLimits {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let workers = Handle::try_current().map_or(1, |runtime| runtime.metrics().num_workers());
        Self {
            request_timeout: config.request_timeout,
            flow: FlowControl::new(
                config
                    .max_requests_inflight
                    .saturating_add(config.max_mutating_requests_inflight),
                config.request_timeout,
            ),
            bodies: Budgets::new(
                config.max_buffered_body_bytes,
                LARGE_BODY,
                MAX_REQUEST_BODY,
                MAX_REQUEST_BODY,
            ),
            decoded: Budgets::new(
                config.max_decoded_bytes,
                LARGE_DECODED,
                LEAST_FOR_LARGE_AND_VITAL,
                LEAST_FOR_LARGE,
            ),
            unread: Unread::new((config.max_decoded_bytes / UNREAD_PART).max(LEAST_UNREAD)),
            watches: config.watches.places(),
            turns: Arc::new(Semaphore::new(workers.saturating_sub(1).max(1))),
        }
    }

    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Counts a request as in flight at the priority level the stored FlowSchemas give
    /// it, on as many seats as its `work` takes, waiting for them where the level queues.
    ///
    /// # Errors
    /// 429 when the level has no seats for the request.
    pub async fn admit(
        &self,
        configuration: &Configuration,
        info: &RequestInfo,
        user: &UserInfo,
        work: impl FnOnce() -> Work,
    ) -> (Classification, Result<Seat, Status>) {
        self.flow.admit(configuration, info, user, work).await
    }

    /// The page about the requests in flight at `path`, if there is one.
    #[must_use]
    pub fn dump(&self, path: &str, details: bool) -> Option<String> {
        self.flow.dump(path, details)
    }

    /// What the memory of a request of `user` is counted on.
    #[must_use]
    pub fn account<'a>(
        &'a self,
        user: &'a UserInfo,
        classification: &Classification,
    ) -> Account<'a> {
        Account {
            limits: self,
            vital: classification.is_vital(),
            holder: holder(&user.name),
        }
    }

    /// `response` to a request of `user`, which ends early if the client leaves it unread,
    /// and its `connection` with it if that has no other, as over HTTP/1.1.
    #[must_use]
    pub fn bound_unread(
        &self,
        user: &UserInfo,
        classification: &Classification,
        connection: &Arc<ConnectionInfo>,
        alone: bool,
        response: Response<serve::Body>,
    ) -> Response<serve::Body> {
        let holder = holder(&user.name);
        let reader = Reader {
            holder: &holder,
            vital: classification.is_vital(),
            handed: connection.handed(),
            connection: alone.then(|| connection.clone()),
        };
        self.unread.bound(reader, response)
    }

    /// Runs the work of one request to its end. If it is `heavy`, the other tasks of the
    /// worker that runs it move to another thread each time it is run, so that they do not
    /// wait while a large object is read, validated and written. At least one worker is
    /// left to them: heavy work waits for its turn before each run and never keeps it
    /// while it waits for something, which may be a webhook that has a write of its own.
    pub async fn apart<F: Future>(&self, heavy: bool, mut work: Pin<&mut F>) -> F::Output {
        let mut turn = None;
        std::future::poll_fn(|cx| {
            if !(heavy && has_other_workers()) {
                return work.as_mut().poll(cx);
            }
            let waiting =
                turn.get_or_insert_with(|| Box::pin(Arc::clone(&self.turns).acquire_owned()));
            let _turn = ready!(waiting.as_mut().poll(cx));
            turn = None;
            tokio::task::block_in_place(|| work.as_mut().poll(cx))
        })
        .await
    }
}

fn has_other_workers() -> bool {
    Handle::try_current()
        .is_ok_and(|runtime| runtime.runtime_flavor() == RuntimeFlavor::MultiThread)
}

/// Runs work that takes long, or waits for such work, where nothing can be awaited. The
/// other tasks of the worker move to another thread.
pub(crate) fn off_worker<T>(work: impl FnOnce() -> T) -> T {
    if has_other_workers() {
        tokio::task::block_in_place(work)
    } else {
        work()
    }
}

/// Whose memory a request takes, and which.
#[derive(Debug)]
pub struct Account<'a> {
    limits: &'a RequestLimits,
    vital: bool,
    holder: Cow<'a, str>,
}

impl Account<'_> {
    /// Reads the body of a request, which counts for as long as the result is held.
    ///
    /// # Errors
    /// 413, 504 and 429, see [`arrival::read`].
    pub async fn read<B>(&self, headers: &HeaderMap, body: B) -> Result<Arrived, Status>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let declared = headers
            .get(CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok())
            .and_then(|length| length.parse().ok());
        let budget = self.limits.bodies.of(self.vital);
        arrival::read(budget, &self.holder, declared, body, self.patience()).await
    }

    /// Does the work of a write whose objects take `bytes` once they are decoded, when
    /// there is memory for them.
    ///
    /// # Errors
    /// Those of the work, or 429 when there is no memory for it for long.
    pub async fn with_memory<T>(
        &self,
        bytes: usize,
        work: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        let budget = self.limits.decoded.of(self.vital);
        let reserved = budget.reserve(&self.holder, bytes, self.patience());
        let _memory = reserved.await.ok_or_else(too_busy)?;
        self.apart(bytes >= HEAVY, std::pin::pin!(work)).await
    }

    /// A place for a watch of `user`, from `peer`.
    ///
    /// # Errors
    /// 429 when all are taken and nobody has more of them than this user.
    pub fn watch(&self, user: &UserInfo, peer: IpAddr) -> Result<Watching, Status> {
        let too_many = || Status::too_many_requests("too many watches", RETRY_AFTER_SECONDS);
        let (keep, lost) = oneshot::channel();
        let place = self.limits.watches.admit(peer, move || drop(keep));
        let place = place.ok_or_else(too_many)?;
        serve::count(&place, &user.name, &user.groups).map_err(|_| too_many())?;
        Ok(Watching {
            _place: place,
            lost,
        })
    }

    /// See [`RequestLimits::apart`].
    pub async fn apart<F: Future>(&self, heavy: bool, work: Pin<&mut F>) -> F::Output {
        self.limits.apart(heavy, work).await
    }

    fn patience(&self) -> Duration {
        self.limits.request_timeout / PATIENCE
    }
}

/// Who the memory of the user `name` is shared with: whoever may create one service account
/// of a namespace may create many.
fn holder(name: &str) -> Cow<'_, str> {
    name.strip_prefix("system:serviceaccount:")
        .and_then(|account| account.split_once(':'))
        .map_or(Cow::Borrowed(name), |(namespace, _)| {
            Cow::Owned(format!("system:serviceaccounts:{namespace}"))
        })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::{HeaderValue, Method};
    use http_body_util::Full;
    use tokio::task::JoinSet;

    use super::*;
    use crate::arrival::testing::Sent;

    fn info(method: &Method, path: &str) -> RequestInfo {
        RequestInfo::resolve(method, path, None).unwrap()
    }

    fn limits(reading: usize, mutating: usize) -> RequestLimits {
        RequestLimits::new(&Config {
            max_requests_inflight: reading,
            max_mutating_requests_inflight: mutating,
            request_timeout: Duration::from_millis(50),
            max_buffered_body_bytes: 0,
            max_decoded_bytes: 0,
            watches: Watches::sized(0),
        })
    }

    fn user(groups: &[&str]) -> UserInfo {
        UserInfo {
            name: "jane".to_owned(),
            groups: groups.iter().map(ToString::to_string).collect(),
            ..UserInfo::default()
        }
    }

    #[tokio::test]
    async fn the_two_bounds_together_are_the_seats_requests_share() {
        let limits = limits(1, 1);
        let configuration = Configuration::default();
        let jane = user(&["system:authenticated"]);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let post = info(&Method::POST, "/api/v1/namespaces/a/pods");
        let held = limits
            .admit(&configuration, &get, &jane, || Work::ONE)
            .await
            .1
            .unwrap();
        let _write = limits
            .admit(&configuration, &post, &jane, || Work::ONE)
            .await
            .1
            .unwrap();
        let refused = limits
            .admit(&configuration, &get, &jane, || Work::ONE)
            .await
            .1
            .unwrap_err();
        assert_eq!(refused.code, 429);
        assert_eq!(refused.retry_after_seconds(), Some(1));
        drop(held);
        assert!(
            limits
                .admit(&configuration, &post, &jane, || Work::ONE)
                .await
                .1
                .is_ok()
        );
    }

    #[test]
    fn places_for_watches_grow_with_the_nodes_a_server_has_places_for() {
        let sized = |gib: usize| {
            let watches = Watches::sized(gib * 1024 * MIB);
            (watches.of_nodes, watches.of_others)
        };
        assert_eq!(Watches::sized(512 * MIB), Watches::sized(0));
        assert_eq!(sized(0), (3072, 4096));
        assert_eq!(sized(2), (3072, 4096));
        assert_eq!(sized(16), (24_576, 11_264));
        assert_eq!(sized(256), sized(16));
    }

    #[tokio::test]
    async fn who_has_most_watches_makes_room_for_others_and_nodes_need_none() {
        let limits = RequestLimits::new(&Config {
            watches: Watches {
                of_nodes: 1,
                of_others: 4,
            },
            ..Config::default()
        });
        let named = |name: &str, group: &str| UserInfo {
            name: name.to_owned(),
            groups: vec![group.to_owned()],
            ..UserInfo::default()
        };
        let watch = |user: &UserInfo| {
            let account = Account {
                limits: &limits,
                vital: false,
                holder: Cow::Borrowed(""),
            };
            account.watch(user, IpAddr::from([192, 0, 2, 1]))
        };
        let (greedy, other) = (named("greedy", "g"), named("other", "g"));
        let mut held: Vec<_> = (0..4).map(|_| watch(&greedy).unwrap()).collect();
        assert_eq!(watch(&greedy).unwrap_err().code, 429);
        let node = watch(&named("system:node:a", "system:nodes")).unwrap();
        let others = [watch(&other).unwrap(), watch(&other).unwrap()];
        assert_eq!(watch(&other).unwrap_err().code, 429);
        for mut newest in held.split_off(2) {
            newest.displaced().await;
        }
        for kept in held.iter_mut().chain([node].iter_mut()) {
            let lost = tokio::time::timeout(Duration::from_millis(1), kept.displaced());
            assert!(lost.await.is_err());
        }
        drop(others);
        watch(&greedy).unwrap();
    }

    #[tokio::test]
    async fn long_running_requests_and_cluster_admins_always_pass() {
        let limits = limits(1, 0);
        let configuration = Configuration::default();
        let jane = user(&["system:authenticated"]);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let _held = limits
            .admit(&configuration, &get, &jane, || Work::ONE)
            .await
            .1
            .unwrap();
        assert!(
            limits
                .admit(&configuration, &get, &jane, || Work::ONE)
                .await
                .1
                .is_err()
        );
        let masters = user(&["system:masters"]);
        assert!(
            limits
                .admit(&configuration, &get, &masters, || Work::ONE)
                .await
                .1
                .is_ok()
        );
        for path in [
            "/api/v1/namespaces/a/pods/p/attach",
            "/api/v1/namespaces/a/pods/p/exec",
            "/api/v1/namespaces/a/pods/p/log",
            "/api/v1/namespaces/a/pods/p/portforward",
        ] {
            let info = info(&Method::GET, path);
            let (_, seat) = limits
                .admit(&configuration, &info, &jane, || Work::ONE)
                .await;
            assert!(seat.is_ok(), "{path}");
            assert!(is_long_running(&info), "{path}");
        }
        let watch = RequestInfo::resolve(&Method::GET, "/api/v1/pods", Some("watch=true"));
        let watch = watch.unwrap();
        assert!(is_long_running(&watch));
        assert!(!is_long_running(&get));
        assert!(!is_long_running(&info(&Method::GET, "/healthz")));
        for (method, path) in [
            (Method::POST, "/api/v1/namespaces/a/configmaps/c/proxy"),
            (Method::POST, "/api/v1/namespaces/a/secrets/s/exec"),
            (Method::POST, "/apis/apps/v1/namespaces/a/deployments/d/log"),
            (
                Method::POST,
                "/apis/example.com/v1/namespaces/a/pods/p/attach",
            ),
            (Method::POST, "/api/v1/namespaces/a/services/s/portforward"),
            (Method::GET, "/api/v1/proxy/namespaces/a/pods/p"),
        ] {
            let info = info(&method, path);
            assert!(!is_long_running(&info), "{path}");
            let (_, seat) = limits
                .admit(&configuration, &info, &jane, || Work::ONE)
                .await;
            assert!(seat.is_err(), "{path}");
        }
    }

    #[tokio::test]
    async fn bounds_of_zero_are_no_bound() {
        let limits = limits(0, 0);
        let configuration = Configuration::default();
        let jane = user(&["system:authenticated"]);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let mut held = Vec::new();
        for _ in 0..1000 {
            held.push(
                limits
                    .admit(&configuration, &get, &jane, || Work::ONE)
                    .await
                    .1
                    .unwrap(),
            );
        }
    }

    fn account<'a>(limits: &'a RequestLimits, name: &'a str, vital: bool) -> Account<'a> {
        Account {
            limits,
            vital,
            holder: holder(name),
        }
    }

    fn length(bytes: usize) -> HeaderMap {
        HeaderMap::from_iter([(CONTENT_LENGTH, HeaderValue::from(bytes))])
    }

    const TENANTS: [&str; 2] = ["system:serviceaccount:a:x", "system:serviceaccount:b:x"];

    /// The bodies of 128 requests of two tenants, each of which declares 65535 bytes, sends
    /// `sent` and then nothing any more.
    async fn attack(limits: &Arc<RequestLimits>, sent: usize) -> JoinSet<()> {
        let mut attackers = JoinSet::new();
        for index in 0..128 {
            let limits = Arc::clone(limits);
            attackers.spawn(async move {
                let tenant = account(&limits, TENANTS[index % 2], false);
                let _ = tenant.read(&length(65_535), Sent::stalled(sent)).await;
            });
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        attackers
    }

    /// Whether `name` gets a small body read within a second.
    async fn gets_through(limits: &RequestLimits, name: &str, vital: bool) -> bool {
        let account = account(limits, name, vital);
        let headers = length(300);
        let read = account.read(&headers, Full::new(Bytes::from(vec![b' '; 300])));
        let read = timeout(Duration::from_secs(1), read).await;
        read.is_ok_and(|read| read.is_ok())
    }

    #[tokio::test(start_paused = true)]
    async fn bodies_that_are_declared_and_not_sent_hold_up_nobody() {
        let limits = Arc::new(RequestLimits::default());
        let _attackers = attack(&limits, 0).await;
        assert!(gets_through(&limits, "system:node:n1", true).await);
        assert!(gets_through(&limits, "jane", false).await);
        assert!(gets_through(&limits, TENANTS[0], false).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lease_is_renewed_while_the_memory_of_others_is_full() {
        let limits = Arc::new(RequestLimits::default());
        let _attackers = attack(&limits, 65_534).await;
        assert!(!gets_through(&limits, "jane", false).await);
        assert!(gets_through(&limits, "system:node:n1", true).await);
        // What does not come to its end is given up before long.
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(gets_through(&limits, "jane", false).await);

        let others = account(&limits, "jane", false);
        let node = account(&limits, "system:node:n1", true);
        let giant = others.with_memory(usize::MAX, async {
            node.with_memory(8 * MIB, async { Ok(1) }).await
        });
        assert_eq!(giant.await.unwrap(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_service_accounts_of_a_namespace_share_what_one_user_has() {
        let limits = RequestLimits::default();
        let first = account(&limits, "system:serviceaccount:a:x", false);
        let whole = || Full::new(Bytes::from(vec![b' '; 60_000]));
        let mut held = Vec::new();
        while let Ok(arrived) = first.read(&length(60_000), whole()).await {
            held.push(arrived);
        }
        assert!(!held.is_empty());
        let second = account(&limits, "system:serviceaccount:a:y", false);
        let refused = second.read(&length(60_000), whole()).await;
        assert_eq!(refused.unwrap_err().code, 429);
        let elsewhere = account(&limits, "system:serviceaccount:b:x", false);
        assert!(elsewhere.read(&length(60_000), whole()).await.is_ok());

        assert_eq!(holder("system:node:n1"), "system:node:n1");
        assert_eq!(holder("system:serviceaccount:"), "system:serviceaccount:");
    }

    /// With one worker, what waits for another task of it can only go on if that task
    /// has moved to another thread.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn heavy_work_leaves_the_worker_to_others() {
        tokio::spawn(async {
            let (done, waiting) = std::sync::mpsc::channel();
            tokio::spawn(async move { done.send(()) });
            let work =
                std::pin::pin!(
                    async move { waiting.recv_timeout(Duration::from_secs(30)).is_ok() }
                );
            assert!(RequestLimits::default().apart(true, work).await);
        })
        .await
        .unwrap();
    }

    /// Work that waits, as for a webhook that has a heavy write of its own, leaves its turn
    /// to others.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn heavy_work_takes_turns_and_keeps_none_while_it_waits() {
        let limits = Arc::new(limits(0, 0));
        assert_eq!(limits.turns.available_permits(), 1);
        let running = Arc::new(AtomicUsize::new(0));
        let inner = {
            let (limits, running) = (Arc::clone(&limits), Arc::clone(&running));
            move || async move {
                let work = async {
                    for _ in 0..20 {
                        assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0);
                        std::thread::sleep(Duration::from_millis(1));
                        running.fetch_sub(1, Ordering::SeqCst);
                        tokio::task::yield_now().await;
                    }
                };
                limits.apart(true, std::pin::pin!(work)).await;
            }
        };
        let webhooks = (0..4).map(|_| {
            let (limits, inner) = (Arc::clone(&limits), inner.clone());
            tokio::spawn(async move {
                let work = async { tokio::spawn(inner()).await.unwrap() };
                limits.apart(true, std::pin::pin!(work)).await;
            })
        });
        for webhook in webhooks.collect::<Vec<_>>() {
            timeout(Duration::from_secs(30), webhook)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn work_waits_for_memory_and_is_then_refused() {
        let limits = limits(0, 0);
        let (jane, joe) = (
            account(&limits, "jane", false),
            account(&limits, "joe", false),
        );
        let small = async || joe.with_memory(1000, async { Ok(1) }).await;
        let large = async || joe.with_memory(8 * MIB, async { Ok(1) }).await;
        let giant = jane.with_memory(usize::MAX, async {
            // A lease is renewed while a giant is written, another large object waits.
            assert_eq!(small().await.unwrap(), 1);
            let refused = large().await.unwrap_err();
            assert_eq!(refused.code, 429);
            assert_eq!(refused.retry_after_seconds(), Some(1));
            Ok(2)
        });
        assert_eq!(giant.await.unwrap(), 2);
        assert_eq!(large().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn bodies_beyond_the_budget_wait_and_are_then_refused() {
        // The budget is never smaller than one body of the largest size.
        let limits = limits(0, 0);
        let jane = account(&limits, "jane", false);
        let read = async |bytes: usize| {
            let body = Full::new(Bytes::from(vec![b' '; bytes]));
            jane.read(&HeaderMap::new(), body).await
        };
        let first = read(LARGE_BODY).await.unwrap();
        assert_eq!(read(LARGE_BODY).await.unwrap_err().code, 429);
        assert!(read(0).await.unwrap().is_empty());
        drop(first);
        assert!(read(LARGE_BODY).await.is_ok());
    }
}
