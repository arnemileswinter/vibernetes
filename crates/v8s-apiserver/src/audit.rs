//! The audit log: JSON lines saying who did what to which object and how it ended.
//!
//! What is recorded of a request is the [`Policy`]'s to say; without a policy file it is
//! the metadata of every request and never a body, so no Secret or token content can
//! reach the log. Recording never blocks a request: events go through a bounded queue to
//! a writer thread, and what does not fit is dropped and counted. A webhook, if there is
//! one, gets the same events through a queue of its own; neither waits for the other.

mod policy;
mod request;
mod webhook;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use v8s_api::time::MicroTime;

pub(crate) use self::policy::PATCH_PREFIX;
pub use self::policy::{Level, Policy, PolicyError};
pub(crate) use self::request::{Audited, Origin, request_object, request_patch};
use self::webhook::Webhook;
use crate::authn::UserInfo;
use crate::config_file::ConfigError;
use crate::kubeconfig;

/// How far a request had got when an event was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    /// Before anything was done for it.
    RequestReceived,
    /// The response headers of a long-running request were sent.
    ResponseStarted,
    /// The response was sent in full, or its client has gone.
    ResponseComplete,
    Panic,
}

impl Stage {
    const ALL: [Self; 4] = [
        Self::RequestReceived,
        Self::ResponseStarted,
        Self::ResponseComplete,
        Self::Panic,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::RequestReceived => "RequestReceived",
            Self::ResponseStarted => "ResponseStarted",
            Self::ResponseComplete => "ResponseComplete",
            Self::Panic => "Panic",
        }
    }
}

/// The object a request is about, as far as the request says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectReference {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resource: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub resource_version: String,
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

/// An `audit.k8s.io/v1` Event.
#[derive(Debug, Clone, PartialEq)]
pub struct Event<'a> {
    pub level: Level,
    /// Identifies the request across its events; see [`audit_id`].
    pub audit_id: &'a str,
    pub stage: Stage,
    /// Path and query as received.
    pub request_uri: &'a str,
    pub verb: &'a str,
    /// Who the request came from.
    pub user: &'a UserInfo,
    /// Who it acted as, when that is someone else.
    pub impersonated: Option<&'a UserInfo>,
    /// The narrow impersonation permission that let it, such as `impersonate:user-info`.
    pub impersonation_constraint: Option<&'a str>,
    pub source_ips: &'a [String],
    pub user_agent: &'a str,
    /// None for a request that is not about a resource.
    pub object_ref: Option<&'a ObjectReference>,
    /// The HTTP status code of the response.
    pub response_code: Option<u16>,
    pub request_object: Option<&'a Value>,
    pub response_object: Option<&'a Value>,
    pub request_received: SystemTime,
    pub stage_time: SystemTime,
    pub annotations: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationMetadata<'a> {
    impersonation_constraint: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Line<'a> {
    kind: &'static str,
    api_version: &'static str,
    level: Level,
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
    object_ref: Option<&'a ObjectReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_status: Option<ResponseStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_object: Option<&'a Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_object: Option<&'a Value>,
    request_received_timestamp: String,
    stage_timestamp: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    annotations: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authentication_metadata: Option<AuthenticationMetadata<'a>>,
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
        let line = Line {
            kind: "Event",
            api_version: "audit.k8s.io/v1",
            level: self.level,
            audit_id: self.audit_id,
            stage: self.stage,
            request_uri: self.request_uri,
            verb: self.verb,
            user: User::of(self.user),
            impersonated_user: self.impersonated.map(User::of),
            source_ips: self.source_ips,
            user_agent: self.user_agent,
            object_ref: self.object_ref,
            response_status: self.response_code.map(|code| ResponseStatus { code }),
            request_object: self.request_object,
            response_object: self.response_object,
            request_received_timestamp: timestamp(self.request_received),
            stage_timestamp: timestamp(self.stage_time),
            annotations: self.annotations,
            authentication_metadata: self.impersonation_constraint.map(|constraint| {
                AuthenticationMetadata {
                    impersonation_constraint: constraint,
                }
            }),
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
    #[error("audit writer thread: {0}")]
    Thread(io::Error),
    /// The kubeconfig of the webhook cannot be used.
    #[error("audit webhook: {0}")]
    Webhook(ConfigError),
    #[error("random number generator failed")]
    Random,
}

/// The path that stands for the standard output.
const STDOUT: &str = "-";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfig {
    /// The log file; `-` is the standard output, which is not rotated.
    pub path: PathBuf,
    pub policy: Policy,
    /// The size from which the file is rotated before the next event.
    pub max_file_bytes: u64,
    /// Rotated files kept, as `<path>.1` (newest) to `<path>.<n>`.
    pub max_backups: u32,
    /// Days a rotated file is kept at most; `0` for no such bound.
    pub max_age_days: u32,
    /// Events that may wait for the writer; more are dropped.
    pub queue_capacity: usize,
    /// Bytes of events that may wait for the writer; more are dropped.
    pub queue_bytes: usize,
    /// The kubeconfig of a server that gets the events as well.
    pub webhook: Option<PathBuf>,
}

impl AuditConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            policy: Policy::default(),
            max_file_bytes: 64 << 20,
            max_backups: 3,
            max_age_days: 0,
            queue_capacity: 1024,
            queue_bytes: 16 << 20,
            webhook: None,
        }
    }
}

/// The sending side of the audit log. Clones write to the same log.
#[derive(Clone)]
pub struct AuditLog {
    queue: SyncSender<Message>,
    webhook: Option<Webhook>,
    shared: Arc<Shared>,
}

struct Shared {
    policy: Policy,
    dropped: AtomicU64,
    waiting: Waiting,
}

/// The bytes of the events in a queue, up to a bound.
struct Waiting {
    bytes: AtomicUsize,
    max: usize,
}

impl Waiting {
    const fn up_to(max: usize) -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            max,
        }
    }

    /// Whether an event fits, which then counts until it is released. One event is taken
    /// whatever its size.
    fn take(&self, size: usize) -> bool {
        let waiting = self.bytes.fetch_add(size, Ordering::Relaxed);
        let fits = waiting == 0 || waiting.saturating_add(size) <= self.max;
        if !fits {
            self.release(size);
        }
        fits
    }

    fn release(&self, size: usize) {
        self.bytes.fetch_sub(size, Ordering::Relaxed);
    }
}

enum Message {
    Event(Bytes),
    /// Everything sent before this is written once it is answered; nothing is after it.
    Close(SyncSender<()>),
}

impl Shared {
    fn new(config: &AuditConfig) -> Arc<Self> {
        Arc::new(Self {
            policy: config.policy.clone(),
            dropped: AtomicU64::new(0),
            waiting: Waiting::up_to(config.queue_bytes),
        })
    }

    fn lost(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        crate::metrics::audit_events_lost("log", 1);
    }
}

impl AuditLog {
    /// Opens (or creates, owner-only) the log file and starts what writes to it and to
    /// the webhook.
    pub fn open(config: &AuditConfig) -> Result<Self, AuditError> {
        let webhook = match &config.webhook {
            Some(path) => {
                let remote = kubeconfig::load(path).map_err(AuditError::Webhook)?;
                Some(Webhook::start(remote)?)
            }
            None => None,
        };
        let file = Rotating::open(config)?;
        let (queue, events) = sync_channel(config.queue_capacity);
        let shared = Shared::new(config);
        std::thread::Builder::new()
            .name("audit".to_owned())
            .spawn({
                let shared = shared.clone();
                move || write_events(file, events, &shared)
            })
            .map_err(AuditError::Thread)?;
        Ok(Self {
            queue,
            webhook,
            shared,
        })
    }

    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.shared.policy
    }

    /// Queues an event. Never blocks; an event that cannot be queued is counted as dropped.
    pub fn record(&self, event: &Event<'_>) {
        crate::metrics::audit_event();
        let Ok(line) = event.line().map(Bytes::from) else {
            return self.shared.lost();
        };
        if let Some(webhook) = &self.webhook {
            webhook.record(line.clone());
        }
        let size = line.len();
        if !self.shared.waiting.take(size) {
            self.shared.lost();
        } else if self.queue.try_send(Message::Event(line)).is_err() {
            self.shared.waiting.release(size);
            self.shared.lost();
        }
    }

    /// Events the log lacks so far: queue full, or the file could not be written.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Events the webhook did not get so far.
    #[must_use]
    pub fn not_sent(&self) -> u64 {
        self.webhook.as_ref().map_or(0, Webhook::dropped)
    }

    /// Writes out what is queued and stops the writers, blocking until that is done; the
    /// webhook has a few seconds for it. Events recorded later are dropped. Returns the
    /// number of events the log lacks.
    pub fn close(&self) -> u64 {
        let (done, written) = sync_channel(1);
        if self.queue.send(Message::Close(done)).is_ok() {
            // A writer that panicked has lost what was queued; nothing is left to wait for.
            let _ = written.recv();
        }
        if let Some(webhook) = &self.webhook {
            webhook.close();
        }
        self.dropped()
    }
}

fn write_events(mut file: Rotating, events: Receiver<Message>, shared: &Shared) {
    while let Ok(message) = events.recv() {
        match message {
            Message::Event(line) => {
                if let Err(error) = file.write(&line) {
                    shared.lost();
                    tracing::error!(%error, "audit event not written");
                }
                shared.waiting.release(line.len());
            }
            Message::Close(done) => {
                events.try_iter().for_each(|_| shared.lost());
                drop(events);
                let _ = done.send(());
                return;
            }
        }
    }
}

/// The log file with its size, rotated by renaming.
struct Rotating {
    config: AuditConfig,
    /// None for the standard output.
    file: Option<File>,
    size: u64,
}

impl Rotating {
    fn open(config: &AuditConfig) -> Result<Self, AuditError> {
        let mut log = Self {
            config: config.clone(),
            file: None,
            size: 0,
        };
        if config.path != Path::new(STDOUT) {
            let (file, size) = open_append(&config.path).map_err(|source| AuditError::Io {
                path: config.path.clone(),
                source,
            })?;
            (log.file, log.size) = (Some(file), size);
            log.remove_expired();
        }
        Ok(log)
    }

    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        if self.file.is_some()
            && self.size > 0
            && self.size + line.len() as u64 > self.config.max_file_bytes
        {
            self.rotate()?;
        }
        match &mut self.file {
            Some(file) => file.write_all(line)?,
            None => io::stdout().lock().write_all(line)?,
        }
        self.size += line.len() as u64;
        Ok(())
    }

    fn backup(&self, index: u32) -> PathBuf {
        let mut name = self.config.path.clone().into_os_string();
        name.push(format!(".{index}"));
        PathBuf::from(name)
    }

    fn rotate(&mut self) -> io::Result<()> {
        if self.config.max_backups == 0 {
            fs::remove_file(&self.config.path)?;
        } else {
            for index in (1..self.config.max_backups).rev() {
                match fs::rename(self.backup(index), self.backup(index + 1)) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                    _ => {}
                }
            }
            fs::rename(&self.config.path, self.backup(1))?;
        }
        let (file, size) = open_append(&self.config.path)?;
        (self.file, self.size) = (Some(file), size);
        self.remove_expired();
        Ok(())
    }

    /// Removes the rotated files whose newest event is older than they are to be kept.
    fn remove_expired(&self) {
        if self.config.max_age_days == 0 {
            return;
        }
        let limit = DAY * self.config.max_age_days;
        for index in 1..=self.config.max_backups {
            let path = self.backup(index);
            let expired = fs::metadata(&path)
                .and_then(|file| file.modified())
                .is_ok_and(|written| written.elapsed().is_ok_and(|age| age > limit));
            if expired && let Err(error) = fs::remove_file(&path) {
                tracing::warn!(path = %path.display(), %error, "an old audit log stays");
            }
        }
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

    use http::Method;

    use super::*;
    use crate::remote::testing::Server;
    use crate::request_info::RequestInfo;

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

    fn event<'a>(
        request: &'a RequestInfo,
        object_ref: Option<&'a ObjectReference>,
        user: &'a UserInfo,
        annotations: &'a BTreeMap<String, String>,
    ) -> Event<'a> {
        Event {
            level: Level::Metadata,
            audit_id: "id-1",
            stage: Stage::ResponseComplete,
            request_uri: &request.path,
            verb: &request.verb,
            user,
            impersonated: None,
            impersonation_constraint: None,
            source_ips: &[],
            user_agent: "",
            object_ref,
            response_code: Some(200),
            request_object: None,
            response_object: None,
            request_received: UNIX_EPOCH,
            stage_time: UNIX_EPOCH,
            annotations,
        }
    }

    fn record(log: &AuditLog, request: &RequestInfo, uri: &str) {
        let object_ref = ObjectReference::of(request);
        let annotations: BTreeMap<String, String> = [(
            "authorization.k8s.io/decision".to_owned(),
            "allow".to_owned(),
        )]
        .into();
        log.record(&Event {
            request_uri: uri,
            source_ips: &["10.0.0.7".to_owned()],
            user_agent: "kubectl/v1.38.0",
            request_received: UNIX_EPOCH + Duration::from_micros(1_700_000_000_123_456),
            stage_time: UNIX_EPOCH + Duration::from_micros(1_700_000_000_223_456),
            ..event(request, object_ref.as_ref(), &user(), &annotations)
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
            impersonated: Some(&acted_as),
            impersonation_constraint: Some("impersonate:user-info"),
            ..event(&request, None, &user(), &BTreeMap::new())
        });
        assert_eq!(log.close(), 0);

        let written = fs::read_to_string(&path).unwrap();
        let event: serde_json::Value = serde_json::from_str(written.trim_end()).unwrap();
        assert_eq!(event["user"]["username"], "jane");
        assert_eq!(
            event["impersonatedUser"],
            serde_json::json!({"username": "system:admin", "groups": ["system:masters"]})
        );
        assert_eq!(
            event["authenticationMetadata"],
            serde_json::json!({"impersonationConstraint": "impersonate:user-info"})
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
            while log.shared.waiting.bytes.load(Ordering::Relaxed) > 0 {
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
        let log = AuditLog {
            queue,
            webhook: None,
            shared: Shared::new(&config),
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
    fn waiting_events_are_bounded_in_bytes_and_one_always_fits() {
        let dir = TempDir::new("bytes");
        let config = AuditConfig {
            queue_bytes: 1,
            ..AuditConfig::new(dir.0.join("audit.log"))
        };
        let (queue, events) = sync_channel(config.queue_capacity);
        let log = AuditLog {
            queue,
            webhook: None,
            shared: Shared::new(&config),
        };
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        for _ in 0..3 {
            record(&log, &request, "/api/v1/pods");
        }
        assert_eq!(log.dropped(), 2);
        assert_eq!(events.try_iter().count(), 1);
    }

    #[test]
    fn what_is_queued_when_the_log_closes_is_written() {
        let dir = TempDir::new("close");
        let path = dir.0.join("audit.log");
        let log = AuditLog::open(&AuditConfig::new(path.clone())).unwrap();
        let elsewhere = log.clone();
        let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
        for _ in 0..200 {
            record(&elsewhere, &request, "/api/v1/pods");
        }
        assert_eq!(log.close(), 0);
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 200);
        record(&elsewhere, &request, "/api/v1/pods");
        assert_eq!((elsewhere.dropped(), log.close()), (1, 1));
    }

    #[tokio::test]
    async fn the_log_has_what_the_webhook_does_not_take() {
        let dir = TempDir::new("webhook");
        let path = dir.0.join("audit.log");
        for (status, not_sent) in [(200, 0), (500, 1)] {
            let server = Server::start(move |_| (status, Value::Null)).await;
            let config = AuditConfig {
                webhook: Some(server.kubeconfig("/audit")),
                ..AuditConfig::new(path.clone())
            };
            let log = AuditLog::open(&config).unwrap();
            let request = RequestInfo::resolve(&Method::GET, "/api/v1/pods", None).unwrap();
            record(&log, &request, "/api/v1/pods");
            let closing = log.clone();
            let lost = tokio::task::spawn_blocking(move || closing.close());
            assert_eq!(lost.await.unwrap(), 0);
            assert_eq!(log.not_sent(), not_sent);

            let received = server.received();
            assert_eq!(received[0].authorization.as_deref(), Some("Bearer caller"));
            let written = fs::read_to_string(&path).unwrap();
            let written: Value = serde_json::from_str(written.lines().last().unwrap()).unwrap();
            assert_eq!(received[0].body["items"][0], written);
        }
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 2);
    }

    #[test]
    fn rotated_files_go_when_they_are_too_old() {
        let dir = TempDir::new("age");
        let path = dir.0.join("audit.log");
        let old = dir.0.join("audit.log.2");
        for name in ["audit.log.1", "audit.log.2"] {
            fs::write(dir.0.join(name), "{}\n").unwrap();
        }
        let long_ago = SystemTime::now() - DAY * 8;
        let file = File::options().write(true).open(&old).unwrap();
        file.set_modified(long_ago).unwrap();
        let config = AuditConfig {
            max_age_days: 7,
            ..AuditConfig::new(path)
        };
        AuditLog::open(&config).unwrap().close();
        assert!(!old.exists() && dir.0.join("audit.log.1").exists());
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
