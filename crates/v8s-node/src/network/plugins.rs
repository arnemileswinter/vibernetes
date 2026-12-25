//! The CNI plugins the pod network needs, where the runtime looks for them.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::conflist::PLUGINS;
use crate::cri::CniPlugins;

const LOOPBACK: &str = "loopback";

fn is_program(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
}

/// What the runtime does not find, as one sentence; `None` when nothing is missing.
pub(crate) fn missing(runtime: &CniPlugins) -> Option<String> {
    let missing: Vec<&str> = PLUGINS
        .into_iter()
        .chain(runtime.loopback.then_some(LOOPBACK))
        .filter(|plugin| !runtime.dirs.iter().any(|dir| is_program(&dir.join(plugin))))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let dirs: Vec<_> = runtime
        .dirs
        .iter()
        .map(|dir| dir.display().to_string())
        .collect();
    Some(format!(
        "no executable CNI plugin {} in {}, where the container runtime looks for it",
        missing.join(", "),
        if dirs.is_empty() {
            "any directory".to_owned()
        } else {
            dirs.join(", ")
        }
    ))
}
