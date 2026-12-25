//! The audit log: one JSON line per request, at the metadata level.
//!
//! Events carry who did what to which object and how it ended, never a
//! request or response body, so no Secret or token content can reach the
//! log. Recording never blocks a request: events go through a bounded
//! queue to a writer thread, and what does not fit is dropped and counted.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use thiserror::Error;
use v8s_api::time::MicroTime;

use crate::authn::UserInfo;
use crate::request_info::RequestInfo;

/// How far a request had got when an event was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    /// The response headers of a long-running request were sent.
    ResponseStarted,
    ResponseComplete,
    Panic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectReference {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resource: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subresource: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct User<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    username: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    uid: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    groups: &'a [String],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    extra: &'a BTreeMap<String, Vec<String>>,
}

impl<'a> User<'a> {
    fn of(user: &'a UserInfo) -> Self {
        Self {
            username: &user.name,
            uid: &user.uid,
            groups: &user.groups,
            extra: &user.extra,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct ResponseStatus {
    code: u16,
}

/// An `audit.k8s.io/v1` Event at the metadata level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event<'a> {
    /// Identifies the request across its events; see [`audit_id`].
    pub audit_id: &'a str,
    pub stage: Stage,
    /// Path and query as received.
    pub request_uri: &'a str,
    pub request: &'a RequestInfo,
    /// Who the request came from.
    pub user: &'a UserInfo,
    /// Who it acted as, when that is someone else.
    pub impersonated: Option<&'a UserInfo>,
    pub source_ips: &'a [String],
    pub user_agent: &'a str,
    /// The HTTP status code of the response.
    pub response_code: Option<u16>,
    pub request_received: SystemTime,
    pub stage_time: SystemTime,
    pub annotations: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Line<'a> {
    kind: &'static str,
    api_version: &'static str,
    level: &'static str,
    #[serde(rename = "auditID")]
    audit_id: &'a str,
    stage: Stage,
    #[serde(rename = "requestURI")]
    request_uri: &'a str,
    verb: &'a str,
    user: User<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    impersonated_user: Option<User<'a>>,
    #[serde(rename = "sourceIPs", skip_serializing_if = "<[String]>::is_empty")]
    source_ips: &'a [String],
    #[serde(skip_serializing_if = "str::is_empty")]
    user_agent: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    object_ref: Option<ObjectReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_status: Option<ResponseStatus>,
    request_received_timestamp: String,
    stage_timestamp: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    annotations: &'a BTreeMap<String, String>,
}

fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    MicroTime::from_unix(
        i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
        since.subsec_nanos(),
    )
    .to_string()
}

impl Event<'_> {
    /// The event as one line of JSON, with the newline.
    fn line(&self) -> Result<Vec<u8>, serde_json::Error> {
        let request = self.request;
        let line = Line {
            kind: "Event",
            api_version: "audit.k8s.io/v1",
            level: "Metadata",
            audit_id: self.audit_id,
            stage: self.stage,
            request_uri: self.request_uri,
            verb: &request.verb,
            user: User::of(self.user),
            impersonated_user: self.impersonated.map(User::of),
            source_ips: self.source_ips,
            user_agent: self.user_agent,
            object_ref: request.is_resource_request.then(|| ObjectReference {
                resource: request.resource.clone(),
                namespace: request.namespace.clone(),
                name: request.name.clone(),
                api_group: request.api_group.clone(),
                api_version: request.api_version.clone(),
                subresource: request.subresource.clone(),
            }),
            response_status: self.response_code.map(|code| ResponseStatus { code }),
            request_received_timestamp: timestamp(self.request_received),
            stage_timestamp: timestamp(self.stage_time),
            annotations: self.annotations,
        };
        let mut bytes = serde_json::to_vec(&line)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// A new identifier for a request's audit events.
pub fn audit_id() -> Result<String, AuditError> {
    v8s_crypto::random::uuid().map_err(|_| AuditError::Random)
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit log {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("audit log writer thread: {0}")]
    Thread(io::Error),
    #[error("random number generator failed")]
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfig {
    pub path: PathBuf,
    /// The size from which the file is rotated before the next event.
    pub max_file_bytes: u64,
    /// Rotated files kept, as `<path>.1` (newest) to `<path>.<n>`.
    pub max_backups: u32,
    /// Events that may wait for the writer; more are dropped.
    pub queue_capacity: usize,
}

impl AuditConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_file_bytes: 64 << 20,
            max_backups: 3,
            queue_capacity: 1024,
        }
    }
}

/// The sending side of the audit log.
pub struct AuditLog {
    queue: SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
    writer: JoinHandle<()>,
}

impl AuditLog {
    /// Opens (or creates, owner-only) the log file and starts its writer.
    pub fn open(config: &AuditConfig) -> Result<Self, AuditError> {
        let file = Rotating::open(config)?;
        let (queue, events) = sync_channel(config.queue_capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let failed = dropped.clone();
        let writer = std::thread::Builder::new()
            .name("audit".to_owned())
            .spawn(move || write_events(file, &events, &failed))
            .map_err(AuditError::Thread)?;
        Ok(Self {
            queue,
            dropped,
            writer,
        })
    }

    /// Queues an event. Never blocks; an event that cannot be queued is counted as dropped.
    pub fn record(&self, event: &Event<'_>) {
        let queued = event
            .line()
            .ok()
            .is_some_and(|line| match self.queue.try_send(line) {
                Ok(()) => true,
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
            });
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Events lost so far: queue full, or the file could not be written.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Writes out what is queued and stops the writer. Returns the number of dropped events.
    pub fn close(self) -> u64 {
        drop(self.queue);
        // A writer that panicked has lost what was queued; there is nothing left to flush.
        let _ = self.writer.join();
        self.dropped.load(Ordering::Relaxed)
    }
}

fn write_events(mut file: Rotating, events: &Receiver<Vec<u8>>, dropped: &AtomicU64) {
    while let Ok(line) = events.recv() {
        if let Err(error) = file.write(&line) {
            dropped.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, "audit event not written");
        }
    }
}

/// The log file with its size, rotated by renaming.
struct Rotating {
    config: AuditConfig,
    file: File,
    size: u64,
}

impl Rotating {
    fn open(config: &AuditConfig) -> Result<Self, AuditError> {
        let (file, size) = open_append(&config.path).map_err(|source| AuditError::Io {
            path: config.path.clone(),
            source,
        })?;
        Ok(Self {
            config: config.clone(),
            file,
            size,
        })
    }

    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        if self.size > 0 && self.size + line.len() as u64 > self.config.max_file_bytes {
            self.rotate()?;
        }
        self.file.write_all(line)?;
        self.size += line.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        let backup = |index: u32| {
            let mut name = self.config.path.clone().into_os_string();
            name.push(format!(".{index}"));
            PathBuf::from(name)
        };
        if self.config.max_backups == 0 {
            fs::remove_file(&self.config.path)?;
        } else {
            for index in (1..self.config.max_backups).rev() {
                match fs::rename(backup(index), backup(index + 1)) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                    _ => {}
                }
            }
            fs::rename(&self.config.path, backup(1))?;
        }
        (self.file, self.size) = open_append(&self.config.path)?;
        Ok(())
    }
}

fn open_append(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use http::Method;

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("v8s-audit-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn user() -> UserInfo {
        UserInfo {
            name: "jane".to_owned(),
            uid: "u1".to_owned(),
            groups: vec!["devs".to_owned(), "system:authenticated".to_owned()],
            extra: [(
                "authentication.kubernetes.io/credential-id".to_owned(),
                vec!["JTI=1".to_owned()],
            )]
            .into(),
        }
    }

    fn record(log: &AuditLog, request: &RequestInfo, uri: &str) {
        log.record(&Event {
            audit_id: "id-1",
            stage: Stage::ResponseComplete,
            request_uri: uri,
            request,
            user: &user(),
            impersonated: None,
            source_ips: &["10.0.0.7".to_owned()],
            user_agent: "kubectl/v1.38.0",
            response_code: Some(200),
            request_received: UNIX_EPOCH + Duration::from_micros(1_700_000_000_123_456),
            stage_time: UNIX_EPOCH + Duration::from_micros(1_700_000_000_223_456),
            annotations: &[(
                "authorization.k8s.io/decision".to_owned(),
                "allow".to_owned(),
            )]
            .into(),
        });
    }

    #[test]
    fn an_impersonated_request_names_both_users() {
        let dir = TempDir::new("impersonated");
        let path = dir.0.join("audit.log");
        let log = AuditLog::open(&AuditConfig::new(path.clone())).unwrap();
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        let acted_as = UserInfo {
            name: "system:admin".to_owned(),
            groups: vec!["system:masters".to_owned()],
            ..UserInfo::default()
        };
        log.record(&Event {
            audit_id: "id-2",
            stage: Stage::ResponseComplete,
            request_uri: "/api/v1/pods",
            request: &request,
            user: &user(),
            impersonated: Some(&acted_as),
            source_ips: &[],
            user_agent: "",
            response_code: Some(200),
            request_received: UNIX_EPOCH,
            stage_time: UNIX_EPOCH,
            annotations: &BTreeMap::new(),
        });
        assert_eq!(log.close(), 0);

        let written = fs::read_to_string(&path).unwrap();
        let event: serde_json::Value = serde_json::from_str(written.trim_end()).unwrap();
        assert_eq!(event["user"]["username"], "jane");
        assert_eq!(
            event["impersonatedUser"],
            serde_json::json!({"username": "system:admin", "groups": ["system:masters"]})
        );
    }

    #[test]
    fn events_are_json_lines_with_metadata_only() {
        let dir = TempDir::new("lines");
        let path = dir.0.join("audit.log");
        let log = AuditLog::open(&AuditConfig::new(path.clone())).unwrap();
        let secret =
            RequestInfo::resolve(&Method::GET, "/api/v1/namespaces/ns/secrets/token", None)
                .unwrap();
        record(&log, &secret, "/api/v1/namespaces/ns/secrets/token");
        let health = RequestInfo::resolve(&Method::GET, "/healthz", None).unwrap();
        record(&log, &health, "/healthz?verbose");
        assert_eq!(log.close(), 0);

        let written = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = written.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            concat!(
                r#"{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"id-1","#,
                r#""stage":"ResponseComplete","requestURI":"/api/v1/namespaces/ns/secrets/token","verb":"get","#,
                r#""user":{"username":"jane","uid":"u1","groups":["devs","system:authenticated"],"#,
                r#""extra":{"authentication.kubernetes.io/credential-id":["JTI=1"]}},"#,
                r#""sourceIPs":["10.0.0.7"],"userAgent":"kubectl/v1.38.0","#,
                r#""objectRef":{"resource":"secrets","namespace":"ns","name":"token","apiVersion":"v1"},"#,
                r#""responseStatus":{"code":200},"#,
                r#""requestReceivedTimestamp":"2023-11-14T22:13:20.123456Z","#,
                r#""stageTimestamp":"2023-11-14T22:13:20.223456Z","#,
                r#""annotations":{"authorization.k8s.io/decision":"allow"}}"#
            )
        );
        let health: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(health["requestURI"], "/healthz?verbose");
        assert!(health.get("objectRef").is_none());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn files_rotate_by_size() {
        let dir = TempDir::new("rotate");
        let path = dir.0.join("audit.log");
        let config = AuditConfig {
            max_file_bytes: 1000,
            max_backups: 2,
            ..AuditConfig::new(path.clone())
        };
        let log = AuditLog::open(&config).unwrap();
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        for index in 0..30 {
            record(&log, &request, &format!("/api/v1/pods?n={index:02}"));
            // Let the writer keep up: this test is about rotation, not about dropping.
            while log.queue.try_send(Vec::new()).is_err() {
                std::thread::yield_now();
            }
        }
        assert_eq!(log.close(), 0);

        let read = |name: &str| fs::read_to_string(dir.0.join(name)).unwrap_or_default();
        let (current, newer, older) = (read("audit.log"), read("audit.log.1"), read("audit.log.2"));
        assert!(!dir.0.join("audit.log.3").exists());
        for file in [&current, &newer, &older] {
            assert!(!file.is_empty() && file.len() <= 1000, "{}", file.len());
            assert!(file.ends_with('\n'));
        }
        // The newest events are in the current file, each file continues the one before.
        assert!(current.contains("n=29"));
        let last = |file: &str| file.lines().last().unwrap().to_owned();
        let first = |file: &str| file.lines().next().unwrap().to_owned();
        let number = |line: String| {
            line.split_once("?n=").unwrap().1[..2]
                .parse::<u32>()
                .unwrap()
        };
        assert_eq!(number(last(&newer)) + 1, number(first(&current)));
        assert_eq!(number(last(&older)) + 1, number(first(&newer)));
    }

    #[test]
    fn full_queue_drops_and_counts_without_blocking() {
        let dir = TempDir::new("drop");
        let config = AuditConfig {
            queue_capacity: 4,
            ..AuditConfig::new(dir.0.join("audit.log"))
        };
        // No writer: nothing drains the queue.
        let (queue, events) = sync_channel(config.queue_capacity);
        let writer = std::thread::spawn(|| {});
        let log = AuditLog {
            queue,
            dropped: Arc::new(AtomicU64::new(0)),
            writer,
        };
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        for _ in 0..10 {
            record(&log, &request, "/api/v1/pods");
        }
        assert_eq!(log.dropped(), 6);
        assert_eq!(events.try_iter().count(), 4);
        drop(events);
        record(&log, &request, "/api/v1/pods");
        assert_eq!(log.close(), 7);
    }

    #[test]
    fn appends_to_an_existing_log_and_reports_unusable_paths() {
        let dir = TempDir::new("append");
        let path = dir.0.join("audit.log");
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        for _ in 0..2 {
            let log = AuditLog::open(&AuditConfig::new(path.clone())).unwrap();
            record(&log, &request, "/api/v1/pods");
            log.close();
        }
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
        let missing = AuditConfig::new(dir.0.join("missing").join("audit.log"));
        assert!(matches!(
            AuditLog::open(&missing),
            Err(AuditError::Io { .. })
        ));
        assert_ne!(audit_id().unwrap(), audit_id().unwrap());
    }
}
