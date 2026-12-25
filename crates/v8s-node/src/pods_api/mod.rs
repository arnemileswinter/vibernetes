//! The pods API: the pods of the node with the status the agent itself gives them, for
//! agents on the node that would otherwise ask the API server. It is the kubelet's
//! `pods` `v1alpha1` gRPC service on the kubelet's socket path, open to the agent's
//! user only: pods carry what their environment holds.

mod feed;

use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_core::Stream;
use k8s_openapi::api::core::v1::{Pod, PodStatus};
use serde_json::Value;
use tokio::sync::mpsc;
use tonic::{Code, Request, Response, Status};
use v8s_api::proto::encode_message;
use v8s_api::schema::Tables;
use v8s_metrics::{CounterVec, Encoder};

use self::feed::{News, Shown};
use self::proto::v1alpha1;
use self::proto::v1alpha1::EventType;
use self::proto::v1alpha1::pods_server::{Pods, PodsServer};
use crate::devices::serve;
use crate::pod::directory::PodDirectory;
use crate::pod_resources::{Limit, listen};

pub(crate) use self::feed::PodFeed;

/// The generated bindings.
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    dead_code,
    missing_docs,
    reason = "generated code"
)]
mod proto {
    pub(super) mod v1alpha1 {
        tonic::include_proto!("podsapi/v1alpha1");
    }
}

/// The socket, below the agent's root.
const SOCKET: &str = "pods-api/pods-api.sock";
const API_VERSION: &str = "v1alpha1";

static DROPPED_EVENTS: CounterVec<0> = CounterVec::new(
    "kubelet_pod_watch_events_dropped_total",
    "Cumulative number of pod watch events dropped.",
    [],
    1,
    (),
);

const fn family(name: &'static str, help: &'static str) -> CounterVec<2> {
    CounterVec::new(name, help, ["server_api_version", "status_code"], 8, ())
}

static REQUESTS: CounterVec<2> = family(
    "kubelet_pod_requests_total",
    "Cumulative number of requests to the PodsAPI endpoint. Broken down by server api version and status code.",
);
static LIST_REQUESTS: CounterVec<2> = family(
    "kubelet_pod_requests_list_total",
    "Number of requests to the PodsAPI List endpoint. Broken down by server api version and status code.",
);
static GET_REQUESTS: CounterVec<2> = family(
    "kubelet_pod_requests_get_total",
    "Number of requests to the PodsAPI Get endpoint. Broken down by server api version and status code.",
);
static WATCH_REQUESTS: CounterVec<2> = family(
    "kubelet_pod_requests_watch_total",
    "Number of requests to the PodsAPI Watch endpoint. Broken down by server api version and status code.",
);

pub(crate) fn collect_metrics(out: &mut Encoder) {
    out.collect(&DROPPED_EVENTS);
    for family in [&REQUESTS, &LIST_REQUESTS, &GET_REQUESTS, &WATCH_REQUESTS] {
        out.collect(family);
    }
}

/// Counts a request that ended with `code`.
fn count(of_its_kind: &CounterVec<2>, code: Code) {
    let code = match code {
        Code::Ok => "OK",
        Code::Cancelled => "Canceled",
        Code::NotFound => "NotFound",
        Code::ResourceExhausted => "ResourceExhausted",
        Code::FailedPrecondition => "FailedPrecondition",
        Code::Internal => "Internal",
        _ => "Unknown",
    };
    REQUESTS.with(&[API_VERSION, code]).inc();
    of_its_kind.with(&[API_VERSION, code]).inc();
}

fn code_of<T>(answer: &Result<T, Status>) -> Code {
    answer.as_ref().map_or_else(Status::code, |_| Code::Ok)
}

/// The status of a pod the agent has generated none for yet: the API's, but not that the
/// pod is ready, which nobody has checked since the agent started.
fn unverified(status: Option<&PodStatus>) -> PodStatus {
    let mut status = status.cloned().unwrap_or_default();
    if status.phase.as_deref().unwrap_or_default().is_empty() {
        status.phase = Some("Pending".to_owned());
    }
    let ready = status
        .conditions
        .iter_mut()
        .flatten()
        .find(|condition| condition.type_ == "Ready" && condition.status == "True");
    if let Some(ready) = ready {
        ready.status = "False".to_owned();
        ready.reason = Some("ContainersNotReady".to_owned());
        ready.message = Some("Kubelet is initializing pod containers".to_owned());
    }
    status
}

/// The pod as a protobuf message.
fn message(pod: &Pod, status: Option<&PodStatus>) -> Result<Vec<u8>, Status> {
    let failed = |why: String| Status::internal(format!("failed to marshal pod: {why}"));
    let schema = Tables::builtin()
        .kind("", "v1", "Pod")
        .ok_or_else(|| failed("its type is unknown".to_owned()))?;
    let mut object = serde_json::to_value(pod).map_err(|error| failed(error.to_string()))?;
    if let (Some(status), Value::Object(fields)) = (status, &mut object) {
        let status = serde_json::to_value(status).map_err(|error| failed(error.to_string()))?;
        fields.insert("status".to_owned(), status);
    }
    let mut out = Vec::new();
    encode_message(&object, schema, &mut out).map_err(|error| failed(error.to_string()))?;
    Ok(out)
}

fn shown_message(shown: &Shown) -> Result<Vec<u8>, Status> {
    match &shown.status {
        Some(status) => message(&shown.pod, Some(status)),
        None => message(&shown.pod, Some(&unverified(shown.pod.status.as_ref()))),
    }
}

pub(crate) struct PodsApi {
    feed: Arc<PodFeed>,
    pods: Arc<PodDirectory>,
    limit: Limit,
}

impl PodsApi {
    pub(crate) fn new(feed: Arc<PodFeed>, pods: Arc<PodDirectory>) -> Self {
        Self {
            feed,
            pods,
            limit: Limit::new(),
        }
    }

    /// Serves the API on its socket below `root`, for good.
    pub(crate) async fn run(self, root: &Path) {
        let listener = listen(&root.join(SOCKET)).await;
        serve(listener, PodsServer::new(self)).await;
    }

    /// Before the pods of the node are known, none would look like no pods.
    fn check_ready(&self) -> Result<(), Status> {
        if self.pods.is_synced() {
            Ok(())
        } else {
            Err(Status::failed_precondition("Kubelet is initializing"))
        }
    }

    fn list(&self) -> Result<v1alpha1::ListPodsResponse, Status> {
        self.check_ready()?;
        let pods = self.feed.list().iter().map(shown_message);
        Ok(v1alpha1::ListPodsResponse {
            pods: pods.collect::<Result<_, _>>()?,
        })
    }

    fn get(&self, pod_uid: &str) -> Result<v1alpha1::GetPodResponse, Status> {
        self.check_ready()?;
        let shown = self
            .feed
            .get(pod_uid)
            .ok_or_else(|| Status::not_found(format!("pod with UID {pod_uid} not found")))?;
        Ok(v1alpha1::GetPodResponse {
            pod: shown_message(&shown)?,
        })
    }
}

#[tonic::async_trait]
impl Pods for PodsApi {
    type WatchPodsStream = Watch;

    async fn watch_pods(
        &self,
        _: Request<v1alpha1::WatchPodsRequest>,
    ) -> Result<Response<Watch>, Status> {
        self.limit.take(Instant::now())?;
        if let Err(status) = self.check_ready() {
            count(&WATCH_REQUESTS, status.code());
            return Err(status);
        }
        let (pods, news) = self.feed.watch();
        Ok(Response::new(Watch {
            pods: pods.into_iter(),
            synced: false,
            news,
            ended: None,
        }))
    }

    async fn list_pods(
        &self,
        _: Request<v1alpha1::ListPodsRequest>,
    ) -> Result<Response<v1alpha1::ListPodsResponse>, Status> {
        self.limit.take(Instant::now())?;
        let answer = self.list();
        count(&LIST_REQUESTS, code_of(&answer));
        answer.map(Response::new)
    }

    async fn get_pod(
        &self,
        request: Request<v1alpha1::GetPodRequest>,
    ) -> Result<Response<v1alpha1::GetPodResponse>, Status> {
        self.limit.take(Instant::now())?;
        let answer = self.get(&request.get_ref().pod_uid);
        count(&GET_REQUESTS, code_of(&answer));
        answer.map(Response::new)
    }
}

/// What one watcher gets: the pods there are, the end of those, then the news.
pub(crate) struct Watch {
    pods: std::vec::IntoIter<Shown>,
    synced: bool,
    news: mpsc::Receiver<News>,
    /// How the agent ended the watch, if it was not the client.
    ended: Option<Code>,
}

fn event(
    event_type: EventType,
    pod: Result<Vec<u8>, Status>,
) -> Result<v1alpha1::WatchPodsEvent, Status> {
    Ok(v1alpha1::WatchPodsEvent {
        r#type: event_type.into(),
        pod: pod.inspect_err(|_| DROPPED_EVENTS.get().inc())?,
    })
}

impl Stream for Watch {
    type Item = Result<v1alpha1::WatchPodsEvent, Status>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ended.is_some() {
            return Poll::Ready(None);
        }
        let next = if let Some(shown) = self.pods.next() {
            event(EventType::Added, shown_message(&shown))
        } else if !self.synced {
            self.synced = true;
            event(EventType::InitialSyncComplete, Ok(Vec::new()))
        } else {
            match std::task::ready!(self.news.poll_recv(context)) {
                Some(News::Added(shown)) => event(EventType::Added, shown_message(&shown)),
                Some(News::Modified(shown)) => event(EventType::Modified, shown_message(&shown)),
                Some(News::Deleted(pod)) => event(EventType::Deleted, message(&pod, None)),
                None => Err(Status::resource_exhausted("watch client channel closed")),
            }
        };
        if let Err(status) = &next {
            self.ended = Some(status.code());
        }
        Poll::Ready(Some(next))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        count(&WATCH_REQUESTS, self.ended.unwrap_or(Code::Cancelled));
    }
}

#[cfg(test)]
mod tests;
