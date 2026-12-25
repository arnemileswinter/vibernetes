use std::time::Duration;

use bytes::Bytes;
use http::Request;
use http::header::{ACCEPT, HOST};
use http_body_util::{BodyExt, Limited};
use v8s_api::client::BoxFuture;

use super::{Streaming, location};
use crate::resource_metrics::{Kubelets, MAX_DOCUMENT_BYTES};
use crate::serve::empty;

/// Time a kubelet has to start answering with its metrics.
const METRICS_TIMEOUT: Duration = Duration::from_secs(10);

impl Kubelets for Streaming {
    fn resource_metrics<'a>(&'a self, node: &'a str) -> BoxFuture<'a, Result<Bytes, String>> {
        Box::pin(async move {
            let backend =
                location::kubelet(&*self.objects, node).map_err(|status| status.message)?;
            let request = Request::get("/metrics/resource")
                .header(HOST, backend.authority())
                .header(ACCEPT, "text/plain;version=0.0.4")
                .body(empty())
                .map_err(|error| error.to_string())?;
            let response = self
                .transport
                .send(&backend, request, METRICS_TIMEOUT)
                .await?;
            if !response.status().is_success() {
                return Err(format!("the kubelet answered {}", response.status()));
            }
            let body = Limited::new(response.into_body(), MAX_DOCUMENT_BYTES)
                .collect()
                .await;
            body.map(http_body_util::Collected::to_bytes)
                .map_err(|error| error.to_string())
        })
    }
}
