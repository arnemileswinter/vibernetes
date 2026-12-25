//! `/statusz` and `/flagz` of the API server.

use std::collections::BTreeMap;
use std::time::SystemTime;

use v8s_api::zpages::{Component, Page};

use crate::version::KUBERNETES_VERSION;

const APISERVER: Component = Component {
    name: "apiserver",
    version: KUBERNETES_VERSION,
    paths: &[
        "/flagz", "/healthz", "/livez", "/metrics", "/readyz", "/version",
    ],
};

/// What the process tells about itself.
#[derive(Debug, Clone)]
pub struct Process {
    pub started: SystemTime,
    /// The flags it was started with; none of them holds a secret.
    pub flags: BTreeMap<String, String>,
}

impl Process {
    pub(crate) fn respond(&self, path: &str, accept: Option<&str>) -> Option<Page> {
        match path {
            "/statusz" => Some(APISERVER.statusz(self.started, accept)),
            "/flagz" => Some(APISERVER.flagz(&self.flags, accept)),
            _ => None,
        }
    }
}
