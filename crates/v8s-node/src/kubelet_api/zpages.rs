//! `/statusz` and `/flagz`: what this agent is and how it was started, as text for
//! people, or as an object of `config.k8s.io` for a program that asks for one.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::SystemTime;

use http::header::WARNING;
use http::{HeaderValue, Response, StatusCode};
use k8s_openapi::jiff::Timestamp;
use serde_json::json;

use super::server::{Body, respond, text};
use crate::config::KUBERNETES_VERSION;

const GROUP: &str = "config.k8s.io";
const COMPONENT: &str = "kubelet";
const NOTICE: &str = "Warning: This endpoint is not meant to be machine parseable, has no formatting compatibility guarantees and is for debugging purposes only.";
/// What the field for the Go version holds: there is none.
const GO_VERSION: &str = "none: built with Rust";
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Text,
    /// An object of this version of the group.
    Object(&'static str),
}

/// What the `Accept` header asks for of a page whose objects are of `kind`; `None`
/// when it is nothing the page has.
fn shape(accept: Option<&str>, kind: &str) -> Option<Shape> {
    let Some(accept) = accept.map(str::trim).filter(|accept| !accept.is_empty()) else {
        return Some(Shape::Text);
    };
    for clause in accept.split(',') {
        let mut parts = clause.split(';').map(str::trim);
        match parts.next().unwrap_or_default() {
            "text/plain" | "text/*" | "*/*" => return Some(Shape::Text),
            "application/json" => {
                let (mut group, mut version, mut object) = (None, None, None);
                for part in parts {
                    match part.split_once('=') {
                        Some(("g", value)) => group = Some(value),
                        Some(("v", value)) => version = Some(value),
                        Some(("as", value)) => object = Some(value),
                        _ => {}
                    }
                }
                if group == Some(GROUP) && object == Some(kind) {
                    match version {
                        Some("v1beta1") => return Some(Shape::Object("v1beta1")),
                        Some("v1alpha1") => return Some(Shape::Object("v1alpha1")),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn not_acceptable(kind: &str) -> Response<Body> {
    text(
        StatusCode::NOT_ACCEPTABLE,
        format!(
            "only text/plain and application/json;g={GROUP};v=v1beta1;as={kind} are served\n"
        ),
    )
}

fn object(version: &str, page: &str, body: &serde_json::Value) -> Response<Body> {
    let mut response = respond(StatusCode::OK, "application/json", body.to_string());
    if version == "v1alpha1" {
        let warning = format!(
            "299 - \"This version of the {page} endpoint is deprecated. Please use a newer version.\""
        );
        if let Ok(warning) = HeaderValue::from_str(&warning) {
            response.headers_mut().insert(WARNING, warning);
        }
    }
    response
}

pub(super) fn statusz(started: SystemTime, accept: Option<&str>) -> Response<Body> {
    let Some(shape) = shape(accept, "Statusz") else {
        return not_acceptable("Statusz");
    };
    let up = started.elapsed().unwrap_or_default().as_secs();
    let start = Timestamp::try_from(started).unwrap_or(Timestamp::UNIX_EPOCH);
    let binary = KUBERNETES_VERSION.trim_start_matches('v');
    let emulation = binary.split('.').take(2).collect::<Vec<_>>().join(".");
    match shape {
        Shape::Text => text(
            StatusCode::OK,
            format!(
                "\n{COMPONENT} statusz\n{NOTICE}\n\nStarted: {}\nUp: {} hr {:02} min {:02} sec\nGo version: {GO_VERSION}\nBinary version: {binary}\nEmulation version: {emulation}\nPaths: {}\n",
                start.strftime("%a %b %e %H:%M:%S UTC %Y"),
                up / 3600,
                (up / 60) % 60,
                up % 60,
                PATHS.join(" "),
            ),
        ),
        Shape::Object(version) => object(
            version,
            "statusz",
            &json!({
                "kind": "Statusz",
                "apiVersion": format!("{GROUP}/{version}"),
                "metadata": {"name": COMPONENT},
                "startTime": start.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
                "uptimeSeconds": up,
                "goVersion": GO_VERSION,
                "binaryVersion": binary,
                "emulationVersion": emulation,
                "paths": PATHS,
            }),
        ),
    }
}

pub(super) fn flagz(flags: &BTreeMap<String, String>, accept: Option<&str>) -> Response<Body> {
    let Some(shape) = shape(accept, "Flagz") else {
        return not_acceptable("Flagz");
    };
    match shape {
        Shape::Text => {
            let mut page = format!(
                "\n{COMPONENT} flagz\n{NOTICE}\nNote: This shows command-line flag values (or defaults if unset), not the effective runtime configuration. Values set via configuration files are not reflected here; where available, /configz reports the resolved configuration.\n"
            );
            for (name, value) in flags {
                let _ = writeln!(page, "{name}={value}");
            }
            text(StatusCode::OK, page)
        }
        Shape::Object(version) => object(
            version,
            "flagz",
            &json!({
                "kind": "Flagz",
                "apiVersion": format!("{GROUP}/{version}"),
                "metadata": {"name": COMPONENT},
                "flags": flags,
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_header_chooses_text_or_an_object() {
        assert_eq!(shape(None, "Statusz"), Some(Shape::Text));
        assert_eq!(shape(Some(" "), "Statusz"), Some(Shape::Text));
        assert_eq!(shape(Some("*/*"), "Statusz"), Some(Shape::Text));
        assert_eq!(
            shape(
                Some("application/json;v=v1beta1;g=config.k8s.io;as=Statusz"),
                "Statusz"
            ),
            Some(Shape::Object("v1beta1"))
        );
        assert_eq!(
            shape(
                Some("application/yaml, application/json; as=Flagz; g=config.k8s.io; v=v1alpha1"),
                "Flagz"
            ),
            Some(Shape::Object("v1alpha1"))
        );
        assert_eq!(shape(Some("application/json"), "Statusz"), None);
        assert_eq!(
            shape(
                Some("application/json;v=v1beta1;g=config.k8s.io;as=Flagz"),
                "Statusz"
            ),
            None
        );
    }
}
