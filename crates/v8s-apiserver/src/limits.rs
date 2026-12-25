//! Bounds on what authenticated requests make the server hold: how many are in
//! flight, how long one may take, and how much request body is buffered.

use std::sync::Arc;
use std::time::{Duration, Instant};

use http::Method;
use http::header::{CONTENT_LENGTH, HeaderMap};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::error::Elapsed;
use tokio::time::timeout;
use v8s_api::status::Status;

use crate::request_info::RequestInfo;
use crate::serve::MAX_REQUEST_BODY;
use crate::streaming::Streaming;

const RETRY_AFTER_SECONDS: i32 = 1;

/// The group whose members are never refused for load, as upstream.
const EXEMPT_GROUP: &str = "system:masters";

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

#[derive(Debug, Clone)]
pub struct Config {
    /// Reading requests in flight; `0` lifts the bound. Long-running requests are not counted.
    pub max_requests_inflight: usize,
    /// Writing requests in flight; `0` lifts the bound.
    pub max_mutating_requests_inflight: usize,
    /// Time a request that is not long-running has to produce its response.
    pub request_timeout: Duration,
    /// Request body bytes all requests together may hold in memory.
    pub max_buffered_body_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_requests_inflight: 400,
            max_mutating_requests_inflight: 200,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_buffered_body_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct RequestLimits {
    request_timeout: Duration,
    reading: Option<Arc<Semaphore>>,
    mutating: Option<Arc<Semaphore>>,
    bodies: Arc<Semaphore>,
}

/// A request counted as in flight until this is dropped.
#[derive(Debug)]
pub struct InFlight {
    _permit: Option<OwnedSemaphorePermit>,
}

/// Memory set aside for one request body until this is dropped.
#[derive(Debug)]
pub struct BodyBudget {
    _permit: Option<OwnedSemaphorePermit>,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self::new(&Config::default())
    }
}

fn bound(max: usize) -> Option<Arc<Semaphore>> {
    (max > 0).then(|| Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS))))
}

/// Whether a request stays open by design: a watch, and the streams and proxied
/// requests that are served, for the kinds that have them. A subresource that only
/// bears such a name is a request like any other.
#[must_use]
pub fn is_long_running(info: &RequestInfo) -> bool {
    info.is_resource_request && (info.verb == "watch" || Streaming::serves(info))
}

fn is_mutating(verb: &str) -> bool {
    !matches!(verb, "get" | "list" | "watch" | "head" | "options")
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
        let budget = u32::try_from(config.max_buffered_body_bytes)
            .unwrap_or(u32::MAX)
            .max(body_limit());
        Self {
            request_timeout: config.request_timeout,
            reading: bound(config.max_requests_inflight),
            mutating: bound(config.max_mutating_requests_inflight),
            bodies: Arc::new(Semaphore::new(budget as usize)),
        }
    }

    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Counts a request as in flight, or refuses it when its kind is at the bound.
    /// Long-running requests and members of `system:masters` always pass.
    pub fn admit(&self, info: &RequestInfo, groups: &[String]) -> Result<InFlight, Status> {
        let bounded = if is_mutating(&info.verb) {
            &self.mutating
        } else {
            &self.reading
        };
        let permit = match bounded {
            Some(_) if is_long_running(info) => None,
            Some(_) if groups.iter().any(|group| group == EXEMPT_GROUP) => None,
            Some(semaphore) => Some(
                semaphore
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| too_busy())?,
            ),
            None => None,
        };
        Ok(InFlight { _permit: permit })
    }

    /// Sets memory aside for the body of a request before it is read: its declared
    /// length, or the largest body allowed when none is declared. Waits for room at
    /// most as long as a request may take.
    pub async fn reserve_body(
        &self,
        method: &Method,
        headers: &HeaderMap,
    ) -> Result<BodyBudget, Status> {
        let bytes = body_bytes(method, headers);
        if bytes == 0 {
            return Ok(BodyBudget { _permit: None });
        }
        let waiting = self.bodies.clone().acquire_many_owned(bytes);
        match timeout(self.request_timeout, waiting).await {
            Ok(Ok(permit)) => Ok(BodyBudget {
                _permit: Some(permit),
            }),
            _ => Err(too_busy()),
        }
    }
}

fn body_limit() -> u32 {
    u32::try_from(MAX_REQUEST_BODY).unwrap_or(u32::MAX)
}

/// The memory to set aside for the body of a request.
fn body_bytes(method: &Method, headers: &HeaderMap) -> u32 {
    let declared = headers
        .get(CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok())
        .and_then(|length| length.parse::<u64>().ok());
    match declared {
        Some(length) => u32::try_from(length).unwrap_or(u32::MAX).min(body_limit()),
        None if method == Method::GET || method == Method::HEAD => 0,
        None => body_limit(),
    }
}

#[cfg(test)]
mod tests {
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
        })
    }

    #[test]
    fn reads_and_writes_are_bounded_apart() {
        let limits = limits(1, 1);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let post = info(&Method::POST, "/api/v1/namespaces/a/pods");
        let held = limits.admit(&get, &[]).unwrap();
        let refused = limits.admit(&get, &[]).unwrap_err();
        assert_eq!(refused.code, 429);
        assert_eq!(refused.retry_after_seconds(), Some(1));
        let _write = limits.admit(&post, &[]).unwrap();
        assert!(limits.admit(&post, &[]).is_err());
        drop(held);
        assert!(limits.admit(&get, &[]).is_ok());
    }

    #[test]
    fn long_running_requests_and_cluster_admins_always_pass() {
        let limits = limits(1, 1);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let _held = limits.admit(&get, &[]).unwrap();
        let masters = [EXEMPT_GROUP.to_owned()];
        assert!(limits.admit(&get, &masters).is_ok());
        for (method, path) in [
            (Method::GET, "/api/v1/namespaces/a/pods/p/log"),
            (Method::GET, "/api/v1/namespaces/a/pods/p/exec"),
            (Method::GET, "/api/v1/namespaces/a/pods/p/portforward"),
            (Method::GET, "/api/v1/namespaces/a/services/s/proxy/x"),
        ] {
            let info = info(&method, path);
            assert!(is_long_running(&info), "{path}");
            assert!(limits.admit(&info, &[]).is_ok(), "{path}");
        }
        let watch = RequestInfo::resolve(&Method::GET, "/api/v1/pods", Some("watch=true"));
        let watch = watch.unwrap();
        assert!(is_long_running(&watch));
        assert!(!is_long_running(&get));
        assert!(!is_long_running(&info(&Method::GET, "/healthz")));
        let post = info(&Method::POST, "/api/v1/namespaces/a/pods");
        let _write = limits.admit(&post, &[]).unwrap();
        for (method, path) in [
            (Method::POST, "/api/v1/namespaces/a/configmaps/c/proxy"),
            (Method::POST, "/api/v1/namespaces/a/secrets/s/exec"),
            (Method::POST, "/apis/apps/v1/namespaces/a/deployments/d/log"),
            (Method::POST, "/apis/example.com/v1/namespaces/a/pods/p/attach"),
            (Method::POST, "/api/v1/namespaces/a/services/s/portforward"),
            (Method::GET, "/api/v1/proxy/namespaces/a/pods/p"),
        ] {
            let info = info(&method, path);
            assert!(!is_long_running(&info), "{path}");
            assert!(limits.admit(&info, &[]).is_err(), "{path}");
        }
    }

    #[test]
    fn a_bound_of_zero_is_no_bound() {
        let limits = limits(0, 0);
        let get = info(&Method::GET, "/api/v1/namespaces/a/pods/p");
        let held: Vec<_> = (0..1000)
            .map(|_| limits.admit(&get, &[]).unwrap())
            .collect();
        assert_eq!(held.len(), 1000);
    }

    #[test]
    fn the_memory_for_a_body_follows_its_declared_length() {
        let mut headers = HeaderMap::new();
        assert_eq!(body_bytes(&Method::GET, &headers), 0);
        assert_eq!(body_bytes(&Method::POST, &headers), body_limit());
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert_eq!(body_bytes(&Method::POST, &headers), 10);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("99999999999"));
        assert_eq!(body_bytes(&Method::PUT, &headers), body_limit());
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(body_bytes(&Method::DELETE, &headers), 0);
    }

    #[tokio::test]
    async fn bodies_beyond_the_budget_wait_and_are_then_refused() {
        // The budget is never smaller than one body of the largest size.
        let limits = limits(0, 0);
        let headers = HeaderMap::new();
        let first = limits.reserve_body(&Method::POST, &headers).await.unwrap();
        let refused = limits.reserve_body(&Method::POST, &headers).await;
        assert_eq!(refused.unwrap_err().code, 429);
        assert!(limits.reserve_body(&Method::GET, &headers).await.is_ok());
        drop(first);
        assert!(limits.reserve_body(&Method::POST, &headers).await.is_ok());
    }
}
