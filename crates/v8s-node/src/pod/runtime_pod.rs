//! What the runtime holds for one pod: its sandboxes and containers, newest first.

use std::collections::HashMap;
use std::path::Path;

use k8s_openapi::api::core::v1::{Container, ContainerUser, LinuxContainerUser, Pod};

use super::resources::{quota_to_milli_cpu, shares_to_milli_cpu};
use super::stop_signal;
use crate::cri::v1::{ContainerState, PodSandboxState};
use crate::cri::{self, Runtime, v1};
use crate::sys;

pub(crate) const POD_NAME_LABEL: &str = "io.kubernetes.pod.name";
pub(crate) const POD_NAMESPACE_LABEL: &str = "io.kubernetes.pod.namespace";
pub(crate) const POD_UID_LABEL: &str = "io.kubernetes.pod.uid";
pub(crate) const CONTAINER_NAME_LABEL: &str = "io.kubernetes.container.name";

pub(crate) const HASH_ANNOTATION: &str = "io.kubernetes.container.hash";
pub(crate) const RESTART_COUNT_ANNOTATION: &str = "io.kubernetes.container.restartCount";
pub(crate) const TERMINATION_MESSAGE_PATH_ANNOTATION: &str =
    "io.kubernetes.container.terminationMessagePath";
pub(crate) const TERMINATION_MESSAGE_POLICY_ANNOTATION: &str =
    "io.kubernetes.container.terminationMessagePolicy";
pub(crate) const TERMINATION_GRACE_ANNOTATION: &str = "io.kubernetes.pod.terminationGracePeriod";

/// The termination message file is read up to this size.
const MAX_TERMINATION_MESSAGE_BYTES: u64 = 4096;
/// The log tail used as termination message is at most this long.
const MAX_TERMINATION_LOG_BYTES: usize = 2048;
const MAX_TERMINATION_LOG_LINES: usize = 80;
/// How much of the end of a log file is read to find that tail.
const LOG_TAIL_READ_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Created,
    Running,
    Exited,
    Unknown,
}

/// One container as the runtime reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContainerRecord {
    pub id: String,
    pub name: String,
    /// Empty when the runtime has the sandbox no more.
    pub sandbox_id: String,
    pub state: State,
    /// Unix nanoseconds; zero when the container has not reached that point.
    pub created_at: i64,
    pub started_at: i64,
    pub finished_at: i64,
    pub exit_code: i32,
    pub image: String,
    pub image_ref: String,
    pub reason: String,
    pub message: String,
    pub hash: u64,
    pub restart_count: i32,
    /// What the runtime says the container runs with.
    pub resources: Option<Reported>,
    /// Who its first process started as; older runtimes do not tell.
    pub user: Option<v1::ContainerUser>,
    /// The API's name of the signal it is stopped with; older runtimes do not tell.
    pub stop_signal: Option<String>,
}

impl ContainerRecord {
    pub(crate) fn api_user(&self) -> Option<ContainerUser> {
        let user = self.user.as_ref()?;
        let linux = user.linux.as_ref().map(|linux| LinuxContainerUser {
            uid: linux.uid,
            gid: linux.gid,
            supplemental_groups: Some(linux.supplemental_groups.clone())
                .filter(|groups| !groups.is_empty()),
        });
        Some(ContainerUser { linux })
    }
}

/// CPU in millicores and memory in bytes as the runtime enforces them; zero where it
/// enforces nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Reported {
    pub cpu_request: i64,
    pub cpu_limit: i64,
    pub memory_limit: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RuntimePod {
    pub ips: Vec<String>,
    pub sandboxes: Vec<v1::PodSandboxStatus>,
    pub containers: Vec<ContainerRecord>,
}

impl RuntimePod {
    /// The newest container of that name.
    pub(crate) fn find(&self, name: &str) -> Option<&ContainerRecord> {
        self.containers.iter().find(|c| c.name == name)
    }

    /// The newest container of that name in the newest sandbox.
    pub(crate) fn find_active(&self, name: &str) -> Option<&ContainerRecord> {
        let active = self.sandboxes.first()?;
        self.containers
            .iter()
            .find(|c| c.name == name && c.sandbox_id == active.id)
    }

    pub(crate) fn has_ready_sandbox(&self) -> bool {
        self.sandboxes
            .iter()
            .any(|s| s.state == i32::from(PodSandboxState::SandboxReady))
    }
}

/// Identifies the parts of a container's definition whose change requires a restart: its
/// name and image, nothing else. Stored with the container, so it must stay stable across
/// agent versions.
pub(crate) fn container_hash(container: &Container) -> u64 {
    let image = container.image.as_deref().unwrap_or_default();
    let mut hash: u32 = 0x811c_9dc5;
    for byte in container.name.bytes().chain([0]).chain(image.bytes()) {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    u64::from(hash)
}

fn pod_filter(uid: &str) -> HashMap<String, String> {
    HashMap::from([(POD_UID_LABEL.to_owned(), uid.to_owned())])
}

/// The last lines of a CRI log file, without the per-line prefix.
fn log_tail(path: &str) -> String {
    let Ok(data) = sys::read_regular(Path::new(path), LOG_TAIL_READ_BYTES, true) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&data);
    let mut lines: Vec<&str> = text.lines().collect();
    // A read that starts inside the file starts inside a line.
    if u64::try_from(data.len()).is_ok_and(|read| read == LOG_TAIL_READ_BYTES) && !lines.is_empty()
    {
        lines.remove(0);
    }
    let mut tail = String::new();
    for line in &lines[lines.len().saturating_sub(MAX_TERMINATION_LOG_LINES)..] {
        // `<time> <stream> <P|F> <content>`
        let mut parts = line.splitn(4, ' ');
        let (Some(_), Some(_), Some(tag), Some(content)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        tail.push_str(content);
        if tag == "F" {
            tail.push('\n');
        }
    }
    if tail.len() > MAX_TERMINATION_LOG_BYTES {
        let mut start = tail.len() - MAX_TERMINATION_LOG_BYTES;
        while !tail.is_char_boundary(start) {
            start += 1;
        }
        tail.drain(..start);
    }
    tail
}

/// The message a terminated container left: the content of its termination message file,
/// or the tail of its log when the policy asks for that and the file is empty.
fn termination_message(status: &v1::ContainerStatus) -> String {
    let path = status
        .annotations
        .get(TERMINATION_MESSAGE_PATH_ANNOTATION)
        .map_or("", String::as_str);
    let policy = status
        .annotations
        .get(TERMINATION_MESSAGE_POLICY_ANNOTATION)
        .map_or("", String::as_str);
    let fallback = policy == "FallbackToLogsOnError"
        && status.exit_code != 0
        && status.reason != "ContainerCannotRun";
    let mount = status
        .mounts
        .iter()
        .find(|m| !path.is_empty() && m.container_path == path);
    let (message, check_logs) = match mount {
        None => (String::new(), fallback),
        Some(mount) => match sys::read_regular(
            Path::new(&mount.host_path),
            MAX_TERMINATION_MESSAGE_BYTES,
            false,
        ) {
            Ok(data) => {
                let empty = data.is_empty();
                (
                    String::from_utf8_lossy(&data).into_owned(),
                    fallback && empty,
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (String::new(), fallback),
            Err(e) => (
                format!("Error on reading termination log {}: {e}", mount.host_path),
                false,
            ),
        },
    };
    if check_logs {
        log_tail(&status.log_path)
    } else {
        message
    }
}

fn record(status: v1::ContainerStatus, sandbox_id: String) -> ContainerRecord {
    let state = match ContainerState::try_from(status.state) {
        Ok(ContainerState::ContainerCreated) => State::Created,
        Ok(ContainerState::ContainerRunning) => State::Running,
        Ok(ContainerState::ContainerExited) => State::Exited,
        _ => State::Unknown,
    };
    let exited = state == State::Exited;
    let mut message = if exited {
        status.message.clone()
    } else {
        String::new()
    };
    if exited {
        let left = termination_message(&status);
        if !left.is_empty() {
            if !message.is_empty() {
                message.push_str(": ");
            }
            message.push_str(&left);
        }
    }
    let resources = status
        .resources
        .as_ref()
        .and_then(|r| r.linux.as_ref())
        .map(|linux| Reported {
            cpu_request: shares_to_milli_cpu(linux.cpu_shares),
            cpu_limit: quota_to_milli_cpu(linux.cpu_quota, linux.cpu_period),
            memory_limit: linux.memory_limit_in_bytes.max(0),
        });
    ContainerRecord {
        resources,
        user: status.user,
        stop_signal: stop_signal::from_runtime(status.stop_signal),
        name: status
            .labels
            .get(CONTAINER_NAME_LABEL)
            .cloned()
            .or_else(|| status.metadata.as_ref().map(|m| m.name.clone()))
            .unwrap_or_default(),
        hash: status
            .annotations
            .get(HASH_ANNOTATION)
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or_default(),
        restart_count: status
            .annotations
            .get(RESTART_COUNT_ANNOTATION)
            .and_then(|c| c.parse().ok())
            .unwrap_or_default(),
        sandbox_id,
        state,
        created_at: status.created_at,
        started_at: if state == State::Created {
            0
        } else {
            status.started_at
        },
        finished_at: if exited { status.finished_at } else { 0 },
        exit_code: if exited { status.exit_code } else { 0 },
        image: status.image.map(|i| i.image).unwrap_or_default(),
        image_ref: if status.image_id.is_empty() {
            status.image_ref
        } else {
            status.image_id
        },
        reason: if exited { status.reason } else { String::new() },
        message,
        id: status.id,
    }
}

/// Reads everything the runtime holds for the pod `uid`.
pub(crate) async fn fetch<R: Runtime>(runtime: &R, uid: &str) -> cri::Result<RuntimePod> {
    let filter = v1::PodSandboxFilter {
        label_selector: pod_filter(uid),
        ..v1::PodSandboxFilter::default()
    };
    let mut listed = runtime.list_pod_sandbox(Some(filter)).await?;
    listed.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
    let mut pod = RuntimePod::default();
    for (index, sandbox) in listed.iter().enumerate() {
        let status = match runtime.pod_sandbox_status(&sandbox.id).await {
            Ok(status) => status,
            // Removed between the list and now.
            Err(error) if error.is_not_found() => continue,
            Err(error) => return Err(error),
        };
        if index == 0
            && status.state == i32::from(PodSandboxState::SandboxReady)
            && let Some(network) = &status.network
            && !network.ip.is_empty()
        {
            pod.ips.push(network.ip.clone());
            pod.ips
                .extend(network.additional_ips.iter().map(|ip| ip.ip.clone()));
        }
        pod.sandboxes.push(status);
    }
    let filter = v1::ContainerFilter {
        label_selector: pod_filter(uid),
        ..v1::ContainerFilter::default()
    };
    for container in runtime.list_containers(Some(filter)).await? {
        let mut sandbox_id = container.pod_sandbox_id;
        if !pod.sandboxes.iter().any(|s| s.id == sandbox_id) {
            sandbox_id.clear();
        }
        match runtime.container_status(&container.id).await {
            Ok(status) => pod.containers.push(record(status, sandbox_id)),
            Err(error) if error.is_not_found() => {}
            Err(error) => return Err(error),
        }
    }
    pod.containers
        .sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
    Ok(pod)
}

/// An ephemeral container has the fields of a container plus the container it targets.
pub(crate) fn ephemeral_containers(pod: &Pod) -> Vec<(Container, Option<String>)> {
    pod.spec
        .iter()
        .flat_map(|s| s.ephemeral_containers.iter().flatten())
        .filter_map(|ephemeral| {
            let container = serde_json::to_value(ephemeral)
                .and_then(serde_json::from_value)
                .ok()?;
            Some((container, ephemeral.target_container_name.clone()))
        })
        .collect()
}

pub(crate) fn uid(pod: &Pod) -> &str {
    pod.metadata.uid.as_deref().unwrap_or_default()
}

const LONGEST_UID: usize = 63;

/// Whether `uid` may name directories and slices: whatever else a manifest gives as one
/// could lead out of where those of pods belong.
pub(crate) fn is_pod_uid(uid: &str) -> bool {
    (1..=LONGEST_UID).contains(&uid.len())
        && uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `uid` is one the API server or the node itself makes: a UUID, or the 32
/// hexadecimal digits of a static pod. Where others keep files too, nothing less says that
/// a name is a pod's.
pub(crate) fn is_generated_uid(uid: &str) -> bool {
    let is_hex = |part: &str| part.bytes().all(|b| b.is_ascii_hexdigit());
    let parts: Vec<&str> = uid.split('-').collect();
    let lengths: Vec<usize> = parts.iter().map(|part| part.len()).collect();
    matches!(lengths[..], [32] | [8, 4, 4, 4, 12]) && parts.into_iter().all(is_hex)
}

pub(crate) fn name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

pub(crate) fn namespace(pod: &Pod) -> &str {
    pod.metadata.namespace.as_deref().unwrap_or_default()
}

/// `name_namespace(uid)`, the form pods take in messages.
pub(crate) fn describe(pod: &Pod) -> String {
    format!("{}_{}({})", name(pod), namespace(pod), uid(pod))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uids_that_were_made_are_told_from_other_names() {
        for (uid, generated) in [
            ("067798be-454e-4be4-9047-1aa06aea63f7", true),
            ("4cf8db2d06c07d701a51e59b25b2c16c", true),
            ("nextcloud", false),
            ("backup", false),
            ("", false),
            ("4cf8db2d06c07d701a51e59b25b2c16", false),
            ("4cf8db2d06c07d701a51e59b25b2c16z", false),
            ("067798be-454e-4be4-90471-aa06aea63f7", false),
        ] {
            assert_eq!(is_generated_uid(uid), generated, "{uid}");
            assert!(!generated || is_pod_uid(uid));
        }
    }

    #[test]
    fn hash_covers_name_and_image_only() {
        let container = Container {
            name: "foo".to_owned(),
            image: Some("busybox".to_owned()),
            ..Container::default()
        };
        // Pinned: a different value would restart every container on an agent upgrade.
        assert_eq!(container_hash(&container), 0xb1de_ab19);
        let other = Container {
            image: Some("busybox:1.36".to_owned()),
            ..container.clone()
        };
        assert_ne!(container_hash(&container), container_hash(&other));
        let same = Container {
            args: Some(vec!["x".to_owned()]),
            ..container.clone()
        };
        assert_eq!(container_hash(&container), container_hash(&same));
    }

    #[test]
    fn log_tail_strips_the_line_prefix() {
        let dir = std::env::temp_dir().join(format!("v8s-logtail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("0.log");
        std::fs::write(
            &path,
            "2026-01-01T00:00:00.1Z stdout F first line\n2026-01-01T00:00:00.2Z stderr P par\n2026-01-01T00:00:00.3Z stderr F tial\n",
        )
        .unwrap();
        assert_eq!(log_tail(path.to_str().unwrap()), "first line\npartial\n");
        assert_eq!(log_tail("/nonexistent/x.log"), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn termination_message_from_file_then_logs() {
        let dir = std::env::temp_dir().join(format!("v8s-termmsg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("termination-log");
        let log = dir.join("0.log");
        std::fs::write(&file, "from file").unwrap();
        std::fs::write(&log, "2026-01-01T00:00:00Z stdout F from log\n").unwrap();
        let mut status = v1::ContainerStatus {
            exit_code: 1,
            log_path: log.to_str().unwrap().to_owned(),
            mounts: vec![v1::Mount {
                container_path: "/dev/termination-log".to_owned(),
                host_path: file.to_str().unwrap().to_owned(),
                ..v1::Mount::default()
            }],
            annotations: HashMap::from([
                (
                    TERMINATION_MESSAGE_PATH_ANNOTATION.to_owned(),
                    "/dev/termination-log".to_owned(),
                ),
                (
                    TERMINATION_MESSAGE_POLICY_ANNOTATION.to_owned(),
                    "FallbackToLogsOnError".to_owned(),
                ),
            ]),
            ..v1::ContainerStatus::default()
        };
        assert_eq!(termination_message(&status), "from file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(termination_message(&status), "from log\n");
        status.exit_code = 0;
        assert_eq!(termination_message(&status), "");
        status.exit_code = 1;
        status.annotations.insert(
            TERMINATION_MESSAGE_POLICY_ANNOTATION.to_owned(),
            "File".to_owned(),
        );
        assert_eq!(termination_message(&status), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
