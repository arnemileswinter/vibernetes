//! Bounds on what authenticated requests make the server hold: how many are in flight, how
//! long one may take, and how much memory their bodies take as they come and once they are
//! decoded. Which of the requests in flight run and which wait is the dispatcher's, see
//! [`crate::flowcontrol`].

use std::pin::Pin;
use std::sync::Arc;
use std::task::ready;
use std::time::{Duration, Instant};

use http::Method;
use http::header::{CONTENT_LENGTH, HeaderMap};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Semaphore;
use tokio::time::error::Elapsed;
use tokio::time::timeout;
use v8s_api::status::Status;

use crate::authn::UserInfo;
use crate::budget::{Budget, Reserved};
use crate::flowcontrol::{Classification, Configuration, FlowControl, Seat, Work};
use crate::request_info::RequestInfo;
use crate::serve::MAX_REQUEST_BODY;
use crate::streaming::Streaming;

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
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_requests_inflight: 400,
            max_mutating_requests_inflight: 200,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_buffered_body_bytes: 64 * MIB,
            max_decoded_bytes: 512 * MIB,
        }
    }
}

#[derive(Debug)]
pub struct RequestLimits {
    request_timeout: Duration,
    flow: FlowControl,
    bodies: Budget,
    decoded: Budget,
    /// Polls of heavy work that may run at a time.
    turns: Arc<Semaphore>,
}

const MIB: usize = 1024 * 1024;
const LARGE_BODY: usize = 64 * 1024;
/// Objects that take as much memory are large, and there is always this much for them.
const LARGE_DECODED: usize = 4 * MIB;
const LEAST_FOR_LARGE: usize = 128 * MIB;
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

fn too_busy() -> Status {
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
            bodies: Budget::new(config.max_buffered_body_bytes, LARGE_BODY, MAX_REQUEST_BODY),
            decoded: Budget::new(config.max_decoded_bytes, LARGE_DECODED, LEAST_FOR_LARGE),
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

    /// Sets memory aside for the body of a request before it is read: its declared
    /// length, or the largest body allowed when none is declared.
    ///
    /// # Errors
    /// 429 when there is no room for it for long.
    pub async fn reserve_body(
        &self,
        user: &UserInfo,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<Option<Reserved>, Status> {
        match body_bytes(method, headers) {
            0 => Ok(None),
            bytes => self.reserve(&self.bodies, user, bytes).await.map(Some),
        }
    }

    /// Does the work of a write whose objects take `bytes` once they are decoded, when
    /// there is memory for them.
    ///
    /// # Errors
    /// Those of the work, or 429 when there is no memory for it for long.
    pub async fn with_memory<T>(
        &self,
        user: &UserInfo,
        bytes: usize,
        work: impl Future<Output = Result<T, Status>>,
    ) -> Result<T, Status> {
        let _memory = self.reserve(&self.decoded, user, bytes).await?;
        self.apart(bytes >= HEAVY, std::pin::pin!(work)).await
    }

    async fn reserve(
        &self,
        budget: &Budget,
        user: &UserInfo,
        bytes: usize,
    ) -> Result<Reserved, Status> {
        budget
            .reserve(&user.name, bytes, self.request_timeout / PATIENCE)
            .await
            .ok_or_else(too_busy)
    }

    /// Runs the work of one request to its end. If it is `heavy`, the other tasks of the
    /// worker that runs it move to another thread each time it is run, so that they do not
    /// wait while a large object is read, validated and written. At least one worker is
    /// left to them: heavy work waits for its turn before each run and never keeps it
    /// while it waits for something, which may be a webhook that has a write of its own.
    pub async fn apart<F: Future>(&self, heavy: bool, mut work: Pin<&mut F>) -> F::Output {
        let mut turn = None;
        std::future::poll_fn(|cx| {
            let others = heavy
                && Handle::try_current()
                    .is_ok_and(|runtime| runtime.runtime_flavor() == RuntimeFlavor::MultiThread);
            if !others {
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

/// The memory to set aside for the body of a request.
fn body_bytes(method: &Method, headers: &HeaderMap) -> usize {
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok())
        .and_then(|length| length.parse::<usize>().ok());
    match declared {
        Some(length) => length.min(MAX_REQUEST_BODY),
        None if method == Method::GET || method == Method::HEAD => 0,
        None => MAX_REQUEST_BODY,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::HeaderValue;

    use super::*;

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
            "/api/v1/namespaces/a/pods/p/exec",
            "/api/v1/namespaces/a/pods/p/log",
            "/api/v1/namespaces/a/pods/p/portforward",
        ] {
            let info = info(&Method::GET, path);
            let (_, seat) = limits
                .admit(&configuration, &info, &jane, || Work::ONE)
                .await;
            assert!(seat.is_ok(), "{path}");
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

    #[test]
    fn the_memory_for_a_body_follows_its_declared_length() {
        let mut headers = HeaderMap::new();
        assert_eq!(body_bytes(&Method::GET, &headers), 0);
        assert_eq!(body_bytes(&Method::POST, &headers), MAX_REQUEST_BODY);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert_eq!(body_bytes(&Method::POST, &headers), 10);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99999999999"));
        assert_eq!(body_bytes(&Method::PUT, &headers), MAX_REQUEST_BODY);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(body_bytes(&Method::DELETE, &headers), 0);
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
        let (jane, joe) = (user(&[]), UserInfo::default());
        let small = async || limits.with_memory(&joe, 1000, async { Ok(1) }).await;
        let large = async || limits.with_memory(&joe, 8 * MIB, async { Ok(1) }).await;
        let giant = limits.with_memory(&jane, usize::MAX, async {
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
        let headers = HeaderMap::new();
        let jane = user(&[]);
        let reserve = async |method: Method| limits.reserve_body(&jane, &method, &headers).await;
        let first = reserve(Method::POST).await.unwrap();
        assert_eq!(reserve(Method::POST).await.unwrap_err().code, 429);
        assert!(reserve(Method::GET).await.unwrap().is_none());
        drop(first);
        assert!(reserve(Method::POST).await.is_ok());
    }
}
