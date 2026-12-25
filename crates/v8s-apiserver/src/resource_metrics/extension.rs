//! Reads of the metrics APIs that extension API servers serve, for callers inside the
//! process.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use v8s_api::client::BoxFuture;
use v8s_api::ident::GroupResource;
use v8s_api::status::Status;

use super::MAX_DOCUMENT_BYTES;
use crate::aggregator::Aggregator;
use crate::aggregator::proxy::{Requester, Route};

/// GETs below `/apis/<group>/<version>` of groups registered with a service, made as one
/// user.
pub struct ExtensionApis {
    aggregator: Arc<Aggregator>,
    user: String,
    groups: Vec<String>,
}

impl ExtensionApis {
    #[must_use]
    pub fn new(aggregator: Arc<Aggregator>, user: &str) -> Self {
        Self {
            aggregator,
            user: user.to_owned(),
            groups: vec!["system:authenticated".to_owned()],
        }
    }

    /// The body of the answer to a GET of `path`, query included. A group-version no
    /// extension API server serves is not found.
    pub fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>> {
        Box::pin(self.read(path))
    }

    async fn read(&self, path: &str) -> Result<Bytes, Status> {
        let missing = || Status {
            message: "the server could not find the requested resource".to_owned(),
            ..Status::not_found(&GroupResource::new("", ""), "")
        };
        let mut segments = path.strip_prefix("/apis/").ok_or_else(missing)?.split('/');
        let (Some(group), Some(version)) = (segments.next(), segments.next()) else {
            return Err(missing());
        };
        let proxy = self.aggregator.proxy();
        let Some(Route::Remote(backend)) = proxy.route(group, version) else {
            return Err(missing());
        };
        let request = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(http::header::ACCEPT, "application/json")
            .body(Empty::<Bytes>::new())
            .map_err(Status::internal_error)?;
        let extra = BTreeMap::new();
        let requester = Requester {
            name: &self.user,
            uid: "",
            groups: &self.groups,
            extra: &extra,
        };
        let response = proxy.proxy(request, requester, &backend, ()).await;
        let status = response.status();
        // Frame by frame: a bound of the form `E: Into<BoxError>` on the body's boxed
        // error keeps this future from being proven `Send`.
        let mut response = response.into_body();
        let mut body = Vec::new();
        while let Some(frame) = response.frame().await {
            let frame = frame
                .map_err(|error| Status::internal_error(format!("reading {path}: {error}")))?;
            if let Ok(data) = frame.into_data() {
                if body.len() + data.len() > MAX_DOCUMENT_BYTES {
                    return Err(Status::internal_error(format!(
                        "reading {path}: more than {MAX_DOCUMENT_BYTES} bytes"
                    )));
                }
                body.extend_from_slice(&data);
            }
        }
        let body = Bytes::from(body);
        if status.is_success() {
            return Ok(body);
        }
        let said = serde_json::from_slice::<serde_json::Value>(&body).ok();
        let said = said.as_ref().and_then(|said| said["message"].as_str());
        let message = said.map_or_else(|| format!("{path}: {status}"), str::to_owned);
        Err(match status {
            StatusCode::NOT_FOUND => Status {
                message,
                ..missing()
            },
            StatusCode::SERVICE_UNAVAILABLE => Status::service_unavailable(message),
            _ => Status::internal_error(message),
        })
    }
}
