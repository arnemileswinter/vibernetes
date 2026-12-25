//! `/statusz` and `/flagz` of the node agent.

use http::header::WARNING;
use http::{HeaderValue, Response, StatusCode};
use v8s_api::zpages::{Component, Page};

use super::server::{Body, respond};
use crate::config::KUBERNETES_VERSION;

pub(super) const KUBELET: Component = Component {
    name: "kubelet",
    version: KUBERNETES_VERSION,
    paths: &PATHS,
};
/// The first segments of the paths the kubelet API serves, sorted.
const PATHS: [&str; 15] = [
    "/attach",
    "/checkpoint",
    "/configz",
    "/containerLogs",
    "/exec",
    "/flagz",
    "/healthz",
    "/logs",
    "/metrics",
    "/pods",
    "/portForward",
    "/run",
    "/runningpods",
    "/stats",
    "/statusz",
];

pub(super) fn answer(page: Page) -> Response<Body> {
    let code = StatusCode::from_u16(page.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut response = respond(code, page.content_type, page.body);
    let warning = page.warning.map(|text| format!("299 - \"{text}\""));
    if let Some(warning) = warning.and_then(|text| HeaderValue::from_str(&text).ok()) {
        response.headers_mut().insert(WARNING, warning);
    }
    response
}
