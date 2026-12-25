//! Manifests from files: every YAML and JSON file in the directories of the leading server
//! is applied to the cluster, again when it changes, and the objects it created are deleted
//! when the file, or the object in it, is gone.
//!
//! Whoever writes such a file is a cluster administrator. A directory or file that anyone
//! but root (or the user the server runs as) owns or can write is therefore refused.
//!
//! What a file created is kept in a record beside the server's own data, never in the
//! cluster, so nobody can have an object deleted by writing to the API. A server deletes
//! only what its own record holds: one that was never given a file, or lost its data
//! directory, deletes nothing.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;
use tracing::{info, warn};
use v8s_api::client::{
    Client, DeleteOptions, Patch, Preconditions, PropagationPolicy, WriteOptions,
};
use v8s_api::ident::{GroupVersionKind, GroupVersionResource, ResourceRef, parse_api_version};
use v8s_api::patch::yaml;
use v8s_api::status::Status;
use v8s_apiserver::authz::bootstrap_policy::MANIFESTS_USER;
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::pki::write_private;
use v8s_apiserver::registry::Registry;
use v8s_controllers::framework::{EventRecorder, EventType, Owner};

/// Where the manifests are under the data directory unless flags name other places.
const DIRECTORY: &str = "server/manifests";
/// What the files created, under the data directory.
const RECORD: &str = "server/manifests.json";
/// Owner of the fields the files set.
const FIELD_MANAGER: &str = "vibernetes-manifests";
/// On an object a file created: the file. An object without it is never deleted.
const CREATED_BY: &str = "vibernetes.io/manifest";
/// Where a namespaced object goes that names no namespace, as with kubectl.
const DEFAULT_NAMESPACE: &str = "default";

/// How often the directories are looked at.
const POLL: Duration = Duration::from_secs(15);
/// The wait before a file that failed is applied again; it doubles up to the maximum.
const RETRY_MIN: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// A file larger than this is not read.
const MAX_FILE: u64 = 10 * 1024 * 1024;
/// How deep directories are followed.
const MAX_DEPTH: usize = 8;
/// Failures of one file that are told at once.
const TOLD: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    dirs: Vec<PathBuf>,
    record: PathBuf,
}

impl Settings {
    /// The manifests of `dirs`, or of the default directory under `data_dir` when none is
    /// named; that one is created if it is not there.
    ///
    /// # Errors
    /// When a directory under `data_dir` cannot be created.
    pub fn new(data_dir: &Path, mut dirs: Vec<PathBuf>) -> std::io::Result<Self> {
        let record = data_dir.join(RECORD);
        let make = |dir: &Path| {
            let mut private = fs::DirBuilder::new();
            private.recursive(true).mode(0o700).create(dir)
        };
        if dirs.is_empty() {
            let default = data_dir.join(DIRECTORY);
            make(&default)?;
            dirs.push(default);
        } else if let Some(beside) = record.parent() {
            make(beside)?;
        }
        Ok(Self { dirs, record })
    }
}

/// Applies the manifests for as long as it is polled.
pub async fn run(settings: Settings, registry: Registry, events: EventRecorder) {
    let mut manifests = Manifests::new(settings, registry, events);
    loop {
        manifests.pass().await;
        tokio::time::sleep(manifests.wait()).await;
    }
}

/// Which object, whatever version it is asked for at.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    group: String,
    resource: String,
    namespace: Option<String>,
    name: String,
}

/// An object a file created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Created {
    group: String,
    resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespace: Option<String>,
    name: String,
    uid: String,
}

impl Created {
    fn key(&self) -> Key {
        Key {
            group: self.group.clone(),
            resource: self.resource.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
        }
    }
}

/// What the files created, by path, in the order they created it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Record {
    files: BTreeMap<String, Vec<Created>>,
}

impl Record {
    fn read(file: &Path) -> Self {
        let read = match fs::read(file) {
            Ok(text) => serde_json::from_slice(&text).map_err(|e| e.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.to_string()),
        };
        read.unwrap_or_else(|error| {
            warn!(
                file = %file.display(),
                error,
                "the record of what manifests created is not readable: objects of removed \
                 manifests stay"
            );
            Self::default()
        })
    }
}

/// What tells a changed file from an unchanged one without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signature {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Signature {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Found {
    path: String,
    /// None for a file that cannot be looked at, such as a link to nothing.
    signature: Option<Signature>,
    /// Whether a file of the same name with `.skip` behind it lies beside it.
    skipped: bool,
}

/// What the directories hold, and what of them was refused.
#[derive(Debug, Default, PartialEq, Eq)]
struct Listing {
    found: Vec<Found>,
    refused: Vec<String>,
}

/// Whether only the administrator of the machine decides on what lies here.
fn trusted(metadata: &fs::Metadata, own_uid: u32) -> Result<(), String> {
    let (owner, mode) = (metadata.uid(), metadata.mode() & 0o7777);
    if owner != 0 && owner != own_uid {
        return Err(format!("it belongs to the user {owner}, not to root"));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "others than its owner can write it (mode {mode:o})"
        ));
    }
    Ok(())
}

/// Adds what lies in `dir`, in the order of the names, to `listing`.
fn list(dir: &Path, own_uid: u32, depth: usize, listing: &mut Listing) {
    let names = || -> Result<Vec<String>, String> {
        if depth == 0 {
            return Err(format!("directories deeper than {MAX_DEPTH} are not read"));
        }
        let metadata = fs::metadata(dir).map_err(|e| e.to_string())?;
        trusted(&metadata, own_uid)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            // A name that is not text is not one of a manifest.
            if let Ok(name) = entry.map_err(|e| e.to_string())?.file_name().into_string() {
                names.push(name);
            }
        }
        names.sort_unstable();
        Ok(names)
    };
    let names = match names() {
        Ok(names) => names,
        Err(problem) => {
            listing
                .refused
                .push(format!("{}: {problem}", dir.display()));
            return;
        }
    };
    for name in names.iter().filter(|name| !name.starts_with('.')) {
        let path = dir.join(name);
        let metadata = fs::metadata(&path).ok();
        if metadata.as_ref().is_some_and(fs::Metadata::is_dir) {
            list(&path, own_uid, depth - 1, listing);
            continue;
        }
        let extension = path.extension().and_then(|extension| extension.to_str());
        let (true, Some(text)) = (
            matches!(extension, Some("yaml" | "yml" | "json")),
            path.to_str(),
        ) else {
            continue;
        };
        listing.found.push(Found {
            path: text.to_owned(),
            signature: metadata.as_ref().map(Signature::of),
            skipped: names.binary_search(&format!("{name}.skip")).is_ok(),
        });
    }
}

/// One object of a file.
#[derive(Debug, PartialEq, Eq)]
struct Manifest {
    kind: GroupVersionKind,
    namespace: Option<String>,
    name: String,
    /// The object as JSON.
    object: Vec<u8>,
}

/// Adds the objects of one document: one, or those of a `List`.
fn objects(value: Value, into: &mut Vec<Manifest>) -> Result<(), String> {
    let text = |pointer: &str| {
        let found = value.pointer(pointer).and_then(Value::as_str);
        found.filter(|text| !text.is_empty())
    };
    if value.is_null() {
        return Ok(());
    }
    if !value.is_object() {
        return Err("not an object".to_owned());
    }
    let api_version = text("/apiVersion").ok_or("apiVersion not set")?;
    let kind = text("/kind").ok_or("kind not set")?;
    if (api_version, kind) == ("v1", "List") {
        let Value::Object(mut list) = value else {
            return Ok(());
        };
        let Some(Value::Array(items)) = list.remove("items") else {
            return Err("a List without items".to_owned());
        };
        return items.into_iter().try_for_each(|item| objects(item, into));
    }
    let (group, version) = parse_api_version(api_version).map_err(|e| e.to_string())?;
    let name = text("/metadata/name").ok_or_else(|| format!("{kind}: metadata.name not set"))?;
    into.push(Manifest {
        kind: GroupVersionKind::new(group, version, kind),
        namespace: text("/metadata/namespace").map(str::to_owned),
        name: name.to_owned(),
        object: serde_json::to_vec(&value).map_err(|e| e.to_string())?,
    });
    Ok(())
}

/// Why nothing of a file was applied: the reason of the Event and what is wrong.
type Unreadable = (&'static str, String);

fn parse(text: &[u8]) -> Result<Vec<Manifest>, Unreadable> {
    let failed = |problem: String| ("ParseManifestFailed", problem);
    let mut manifests = Vec::new();
    let documents = yaml::documents(text).map_err(|e| failed(e.to_string()))?;
    for (index, document) in documents.enumerate() {
        let failed = |problem: String| failed(format!("document {}: {problem}", index + 1));
        let document = document.map_err(|e| failed(e.to_string()))?;
        if !document.duplicate_keys.is_empty() {
            return Err(failed(document.duplicate_keys.join(", ")));
        }
        objects(document.value, &mut manifests).map_err(failed)?;
    }
    Ok(manifests)
}

/// The objects of the file at `path`. The checks are made on the open file: what is
/// checked is what is read.
fn read(path: &str, own_uid: u32) -> Result<Vec<Manifest>, Unreadable> {
    let failed = |problem: String| ("ReadManifestFailed", problem);
    // Opening anything else, such as a pipe, could wait for ever.
    let regular = |metadata: &fs::Metadata| {
        let regular = metadata.is_file().then_some(());
        regular.ok_or_else(|| failed("not a file".to_owned()))
    };
    regular(&fs::metadata(path).map_err(|e| failed(e.to_string()))?)?;
    let file = fs::File::open(path).map_err(|e| failed(e.to_string()))?;
    let metadata = file.metadata().map_err(|e| failed(e.to_string()))?;
    regular(&metadata)?;
    trusted(&metadata, own_uid).map_err(failed)?;
    let mut text = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut text)
        .map_err(|e| failed(e.to_string()))?;
    if text.len() as u64 > MAX_FILE {
        return Err(failed(format!("larger than {MAX_FILE} bytes")));
    }
    parse(&text)
}

/// Runs `work`, which waits for the disk, on a thread that may wait.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok()
}

struct Failure {
    told: String,
    wait: Duration,
    retry_at: Instant,
}

/// A file as it was applied last.
struct State {
    signature: Option<Signature>,
    /// The objects the file names; None while it cannot be read.
    wanted: Option<HashSet<Key>>,
    /// Those of them that went through: another attempt leaves them alone, as a Job may
    /// have run and be gone by then.
    applied: HashSet<Key>,
    failure: Option<Failure>,
}

/// What became of one object of a file.
struct Applied {
    key: Key,
    /// Set unless the object was there before any file named it.
    created: Option<Created>,
}

struct Manifests {
    settings: Settings,
    own_uid: u32,
    registry: Registry,
    client: InProcess,
    events: EventRecorder,
    record: Record,
    files: BTreeMap<String, State>,
    refused: Vec<String>,
    /// What could not be deleted, as it was told last.
    undeleted: Vec<String>,
}

impl Manifests {
    fn new(settings: Settings, registry: Registry, events: EventRecorder) -> Self {
        Self {
            record: Record::read(&settings.record),
            settings,
            own_uid: fs::metadata("/proc/self").map_or(0, |metadata| metadata.uid()),
            client: InProcess::user(registry.clone(), MANIFESTS_USER),
            registry,
            events,
            files: BTreeMap::new(),
            refused: Vec::new(),
            undeleted: Vec::new(),
        }
    }

    /// How long until something is due.
    fn wait(&self) -> Duration {
        let now = Instant::now();
        let failures = self.files.values().filter_map(|file| file.failure.as_ref());
        failures
            .map(|failure| failure.retry_at.saturating_duration_since(now))
            .fold(POLL, Duration::min)
    }

    /// Records an Event about the namespace `kube-system`: a file is no object of the
    /// cluster that one could be about.
    async fn tell(&self, event_type: EventType, reason: &str, message: &str) {
        let namespaces = GroupVersionResource::from_static("", "v1", "namespaces");
        let target = ResourceRef::cluster(namespaces, "kube-system");
        if let Ok(namespace) = self.client.get(&target).await {
            let regarding = Owner {
                resource: &target.gvr,
                api_version: "v1",
                kind: "Namespace",
                meta: &namespace.meta,
            };
            self.events.event(&regarding, event_type, reason, message);
        }
    }

    /// Looks at the directories once: applies what is new, changed or due again, then
    /// deletes what no file names any more.
    async fn pass(&mut self) {
        let (dirs, own_uid) = (self.settings.dirs.clone(), self.own_uid);
        let listed = blocking(move || {
            let mut listing = Listing::default();
            for dir in &dirs {
                list(dir, own_uid, MAX_DEPTH, &mut listing);
            }
            listing
        });
        let Some(listing) = listed.await else {
            return;
        };
        if self.refused != listing.refused {
            for problem in &listing.refused {
                warn!(problem, "a directory of manifests is refused");
                let message = format!("Manifests are not read from {problem}");
                self.tell(EventType::Warning, "ReadManifestFailed", &message)
                    .await;
            }
            self.refused.clone_from(&listing.refused);
        }
        for found in listing.found.iter().filter(|found| !found.skipped) {
            let due = match self.files.get(&found.path) {
                Some(state) if state.signature == found.signature => {
                    let failure = state.failure.as_ref();
                    failure.is_some_and(|failure| failure.retry_at <= Instant::now())
                }
                _ => true,
            };
            if due {
                self.apply_file(found).await;
            }
        }
        self.prune(&listing).await;
    }

    async fn apply_file(&mut self, found: &Found) {
        let (path, own_uid) = (found.path.clone(), self.own_uid);
        let read = blocking(move || read(&path, own_uid)).await;
        let read = read.unwrap_or_else(|| {
            let problem = "reading it ended abnormally".to_owned();
            Err(("ParseManifestFailed", problem))
        });
        let previous = self.files.remove(&found.path);
        let known = previous.is_some();
        let (mut applied, failed_before) = previous
            .filter(|state| state.signature == found.signature)
            .map(|state| (state.applied, state.failure))
            .unwrap_or_default();
        let (wanted, problem) = match read {
            Ok(manifests) => {
                let (wanted, problems) =
                    self.apply_all(&found.path, &manifests, &mut applied).await;
                let more = problems.len().saturating_sub(TOLD);
                let mut told = problems;
                told.truncate(TOLD);
                if more > 0 {
                    told.push(format!("and {more} more"));
                }
                let problem = (!told.is_empty()).then(|| ("ApplyManifestFailed", told.join("; ")));
                (Some(wanted), problem)
            }
            Err(unreadable) => (None, Some(unreadable)),
        };
        let failure = match problem {
            None => {
                info!(file = found.path, "manifest applied");
                if known {
                    let message = format!("Applied manifest at {:?}", found.path);
                    self.tell(EventType::Normal, "AppliedManifest", &message)
                        .await;
                }
                None
            }
            Some((reason, problem)) => {
                if failed_before.as_ref().is_none_or(|f| f.told != problem) {
                    warn!(file = found.path, problem, "manifest not applied");
                    let message = format!("Manifest at {:?}: {problem}", found.path);
                    self.tell(EventType::Warning, reason, &message).await;
                }
                let wait = failed_before.map_or(RETRY_MIN, |f| (f.wait * 2).min(RETRY_MAX));
                Some(Failure {
                    told: problem,
                    wait,
                    retry_at: Instant::now() + wait,
                })
            }
        };
        self.files.insert(
            found.path.clone(),
            State {
                signature: found.signature,
                wanted,
                applied,
                failure,
            },
        );
    }

    /// Applies the objects of one file in their order, but not those an earlier attempt has
    /// `applied`. An object that fails holds up no other. Returns which objects the file
    /// names, as far as their kinds are served, and what went wrong.
    async fn apply_all(
        &mut self,
        path: &str,
        manifests: &[Manifest],
        applied: &mut HashSet<Key>,
    ) -> (HashSet<Key>, Vec<String>) {
        let (mut wanted, mut problems) = (HashSet::new(), Vec::new());
        let mut created = Vec::new();
        let earlier = applied.clone();
        for manifest in manifests {
            let kind = &manifest.kind;
            let served = self.registry.catalog().iter().find(|i| i.gvk == *kind);
            let Some(served) = served else {
                problems.push(format!(
                    "{} {}: the server does not serve this kind in {}",
                    kind.kind,
                    manifest.name,
                    kind.api_version()
                ));
                continue;
            };
            let namespace = served.namespaced.then(|| {
                let given = manifest.namespace.as_deref();
                given.unwrap_or(DEFAULT_NAMESPACE).to_owned()
            });
            let target = ResourceRef {
                gvr: served.gvr.clone(),
                namespace: namespace.as_deref().map(Into::into),
                name: manifest.name.as_str().into(),
                subresource: None,
            };
            wanted.insert(key(&target));
            if earlier.contains(&key(&target)) {
                continue;
            }
            match self.apply(path, manifest, &target).await {
                Ok(object) => {
                    applied.insert(object.key);
                    created.extend(object.created);
                }
                Err(status) => {
                    applied.remove(&key(&target));
                    // What is wrong with a Secret may quote it, and Events are read by many.
                    let problem = if kind.group.is_empty() && kind.kind == "Secret" {
                        status.reason.as_str().to_owned()
                    } else {
                        status.message
                    };
                    problems.push(format!("{} {}: {problem}", kind.kind, manifest.name));
                }
            }
        }
        let new: HashSet<Key> = created.iter().map(Created::key).collect();
        let earlier = self.record.files.get(path).cloned().unwrap_or_default();
        let mut objects: Vec<Created> = earlier
            .into_iter()
            .filter(|object| !new.contains(&object.key()))
            .collect();
        objects.extend(created);
        self.set_recorded(path, objects).await;
        (wanted, problems)
    }

    async fn apply(
        &self,
        path: &str,
        manifest: &Manifest,
        target: &ResourceRef,
    ) -> Result<Applied, Status> {
        let live = match self.client.get(target).await {
            Ok(live) => Some(live),
            Err(status) if status.is_not_found() => None,
            Err(status) => return Err(status),
        };
        if live
            .as_ref()
            .is_some_and(|live| live.meta.deletion_timestamp.is_some())
        {
            return Err(Status::conflict(
                &target.gvr.group_resource(),
                &target.name,
                "object is being deleted",
            ));
        }
        let ours = live
            .as_ref()
            .is_none_or(|live| created_by(&live.bytes).is_some());
        let mut object: Value =
            serde_json::from_slice(&manifest.object).map_err(Status::internal_error)?;
        if let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) {
            match &target.namespace {
                Some(namespace) => metadata.insert("namespace".to_owned(), json!(&**namespace)),
                None => metadata.remove("namespace"),
            };
            if ours {
                let annotations = metadata.entry("annotations").or_insert(Value::Null);
                if annotations.is_null() {
                    *annotations = json!({});
                }
                if let Some(annotations) = annotations.as_object_mut() {
                    annotations.insert(CREATED_BY.to_owned(), json!(path));
                }
            }
        }
        let options = WriteOptions {
            field_manager: Some(FIELD_MANAGER.to_owned()),
            ..WriteOptions::default()
        };
        let patch = Patch::apply(Bytes::from(object.to_string()), true);
        let stored = self.client.patch(target, patch, &options).await?;
        Ok(Applied {
            key: key(target),
            created: ours.then(|| Created {
                group: target.gvr.group.to_string(),
                resource: target.gvr.resource.to_string(),
                namespace: target.namespace.as_ref().map(ToString::to_string),
                name: target.name.to_string(),
                uid: stored.meta.uid.to_string(),
            }),
        })
    }

    /// Sets what `path` created, in memory and on disk.
    async fn set_recorded(&mut self, path: &str, objects: Vec<Created>) {
        let before = self.record.files.get(path);
        if before.map_or(&[][..], Vec::as_slice) == objects {
            return;
        }
        if objects.is_empty() {
            self.record.files.remove(path);
        } else {
            self.record.files.insert(path.to_owned(), objects);
        }
        let file = self.settings.record.clone();
        let saved = match serde_json::to_vec(&self.record) {
            Ok(text) => blocking(move || write_private(&file, &text).map_err(|e| e.to_string()))
                .await
                .unwrap_or_else(|| Err("writing it ended abnormally".to_owned())),
            Err(error) => Err(error.to_string()),
        };
        if let Err(error) = saved {
            warn!(
                error,
                "the record of what manifests created is not written: after a restart, objects \
                 of manifests removed until then stay"
            );
        }
    }

    /// Deletes what the record holds and no file names any more, the newest first. Nothing
    /// is deleted while a file or directory cannot be read: it may name the object now.
    async fn prune(&mut self, listing: &Listing) {
        let present: BTreeMap<&str, bool> = listing
            .found
            .iter()
            .map(|found| (&*found.path, found.skipped))
            .collect();
        self.files
            .retain(|path, _| present.get(&**path) == Some(&false));
        let readable = self.files.values().all(|state| state.wanted.is_some());
        if !listing.refused.is_empty() || !readable {
            return;
        }
        let mut named: HashSet<Key> = HashSet::new();
        for (path, skipped) in &present {
            if *skipped {
                let recorded = self.record.files.get(*path);
                named.extend(recorded.into_iter().flatten().map(Created::key));
            } else if let Some(state) = self.files.get(*path) {
                named.extend(state.wanted.iter().flatten().cloned());
            }
        }
        let mut undeleted = Vec::new();
        for (path, recorded) in self.record.files.clone().into_iter().rev() {
            // What came from a directory this server no longer has is left as it is.
            let configured = |dir: &PathBuf| Path::new(&path).starts_with(dir);
            if !self.settings.dirs.iter().any(configured) {
                continue;
            }
            let removed = !present.contains_key(&*path);
            let applied = |state: &State| state.failure.is_none();
            if !removed && !self.files.get(&path).is_some_and(applied) {
                continue;
            }
            let mut kept = Vec::new();
            for object in recorded.into_iter().rev() {
                let state = self.files.get(&path);
                let wanted = state.and_then(|state| state.wanted.as_ref());
                if wanted.is_some_and(|wanted| wanted.contains(&object.key())) {
                    kept.push(object);
                } else if !named.contains(&object.key())
                    && let Err(problem) = self.delete(&path, &object).await
                {
                    undeleted.push(format!("{} {}: {problem}", object.resource, object.name));
                    kept.push(object);
                }
            }
            kept.reverse();
            self.set_recorded(&path, kept).await;
            if removed && !self.record.files.contains_key(&path) {
                let message = format!("Deleted what the manifest at {path:?} created");
                self.tell(EventType::Normal, "DeletingManifest", &message)
                    .await;
            }
        }
        if !undeleted.is_empty() && undeleted != self.undeleted {
            let problem = undeleted.join("; ");
            warn!(problem, "objects of removed manifests are not deleted yet");
            let message = format!("Objects of removed manifests are not deleted yet: {problem}");
            self.tell(EventType::Warning, "DeleteManifestFailed", &message)
                .await;
        }
        self.undeleted = undeleted;
    }

    /// Asks for the deletion of `object`, unless it is gone, is another one of the name, or
    /// no longer says that a file created it.
    async fn delete(&self, path: &str, object: &Created) -> Result<(), Status> {
        let catalog = self.registry.catalog();
        let Some(served) = catalog.served(&object.group, &object.resource) else {
            // Gone with its definition, unless that is only not served yet.
            let definitions = GroupVersionResource::from_static(
                "apiextensions.k8s.io",
                "v1",
                "customresourcedefinitions",
            );
            let name = format!("{}.{}", object.resource, object.group);
            let definition = ResourceRef::cluster(definitions, name);
            return match self.client.get(&definition).await {
                Ok(_) => Err(Status::service_unavailable("its kind is not served yet")),
                Err(status) if status.is_not_found() => Ok(()),
                Err(status) => Err(status),
            };
        };
        let target = ResourceRef {
            gvr: served.gvr.clone(),
            namespace: object.namespace.as_deref().map(Into::into),
            name: object.name.as_str().into(),
            subresource: None,
        };
        let live = match self.client.get(&target).await {
            Ok(live) => live,
            Err(status) if status.is_not_found() => return Ok(()),
            Err(status) => return Err(status),
        };
        if *live.meta.uid != *object.uid || live.meta.deletion_timestamp.is_some() {
            return Ok(());
        }
        if created_by(&live.bytes).is_none() {
            info!(
                resource = object.resource,
                namespace = object.namespace,
                name = object.name,
                "no longer annotated as created by a manifest: it stays"
            );
            return Ok(());
        }
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(object.uid.clone()),
                resource_version: None,
            },
            propagation_policy: Some(PropagationPolicy::Background),
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Ok(_) => {}
            Err(status) if status.is_not_found() => {}
            Err(status) => return Err(status),
        }
        info!(
            file = path,
            resource = object.resource,
            namespace = object.namespace,
            name = object.name,
            "deleted: no manifest names it any more"
        );
        Ok(())
    }
}

fn key(target: &ResourceRef) -> Key {
    Key {
        group: target.gvr.group.to_string(),
        resource: target.gvr.resource.to_string(),
        namespace: target.namespace.as_ref().map(ToString::to_string),
        name: target.name.to_string(),
    }
}

/// The file that created the object, if one did.
fn created_by(object: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Annotated {
        metadata: Metadata,
    }
    #[derive(Deserialize)]
    struct Metadata {
        #[serde(default)]
        annotations: BTreeMap<String, String>,
    }
    let object: Annotated = serde_json::from_slice(object).ok()?;
    let mut annotations = object.metadata.annotations;
    annotations.remove(CREATED_BY)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use v8s_api::ident::ResourceScope;
    use v8s_apiserver::crd::CustomResources;
    use v8s_controllers::framework::{Context, SystemClock};
    use v8s_store::{Config, Memory, Store};

    use super::*;

    /// A server with manifests: its data directory, and the cluster it is in.
    struct Server {
        dir: PathBuf,
        registry: Registry,
        manifests: Manifests,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    async fn cluster() -> Registry {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        registry.bootstrap_manifests(true).await.unwrap();
        registry
    }

    impl Server {
        fn new(name: &str, registry: &Registry) -> Self {
            let dir = format!("v8s-manifests-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(dir);
            let _ = fs::remove_dir_all(&dir);
            let manifests = Self::start(&dir, registry);
            Self {
                dir,
                registry: registry.clone(),
                manifests,
            }
        }

        fn start(dir: &Path, registry: &Registry) -> Manifests {
            let settings = Settings::new(dir, Vec::new()).unwrap();
            let client = Arc::new(InProcess::new(registry.clone(), "system:test"));
            let events = Context::new(client, Arc::new(SystemClock)).recorder("manifests");
            Manifests::new(settings, registry.clone(), events)
        }

        fn restart(&mut self) {
            self.manifests = Self::start(&self.dir, &self.registry);
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(DIRECTORY).join(name)
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.path(name);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn remove(&self, name: &str) {
            fs::remove_file(self.path(name)).unwrap();
        }

        /// What is wrong with the file, as it was told.
        fn problem(&self, name: &str) -> Option<String> {
            let state = &self.manifests.files[self.path(name).to_str().unwrap()];
            state.failure.as_ref().map(|failure| failure.told.clone())
        }

        fn retry_now(&mut self) {
            for state in self.manifests.files.values_mut() {
                if let Some(failure) = &mut state.failure {
                    failure.retry_at = Instant::now();
                }
            }
        }
    }

    const CONFIG_MAPS: GroupVersionResource =
        GroupVersionResource::from_static("", "v1", "configmaps");

    async fn config_map(registry: &Registry, name: &str) -> Option<Value> {
        let target = ResourceRef::namespaced(CONFIG_MAPS, "default", name);
        let root = InProcess::new(registry.clone(), "system:test");
        let found = root.get(&target).await.ok()?;
        Some(found.decode().unwrap())
    }

    /// A ConfigMap as a document of a file.
    fn document(name: &str, value: &str) -> String {
        format!(
            "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\ndata: {{k: {value}}}\n"
        )
    }

    async fn create_by_hand(registry: &Registry, name: &str) {
        let root = InProcess::new(registry.clone(), "system:test");
        let body = json!({"metadata": {"name": name}}).to_string();
        let scope = ResourceScope::namespaced(CONFIG_MAPS, "default");
        root.create(&scope, body.into(), &WriteOptions::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_file_is_applied_changed_and_taken_back() {
        let registry = cluster().await;
        let mut server = Server::new("life", &registry);
        create_by_hand(&registry, "own").await;
        let own = document("own", "here");
        server.write(
            "a.yaml",
            &[document("a", "one"), document("b", "one"), own.clone()].concat(),
        );
        server.write("notes.txt", "no manifest");
        server.manifests.pass().await;
        let a = config_map(&registry, "a").await.unwrap();
        assert_eq!(a["data"]["k"], "one");
        assert_eq!(
            a["metadata"]["annotations"][CREATED_BY],
            server.path("a.yaml").to_str().unwrap()
        );
        assert_eq!(a["metadata"]["managedFields"][0]["manager"], FIELD_MANAGER);
        assert!(config_map(&registry, "b").await.is_some());
        let taken = config_map(&registry, "own").await.unwrap();
        assert_eq!(taken["data"]["k"], "here");
        assert!(taken["metadata"]["annotations"][CREATED_BY].is_null());

        server.write("a.yaml", &[document("a", "two"), own.clone()].concat());
        server.manifests.pass().await;
        assert_eq!(
            config_map(&registry, "a").await.unwrap()["data"]["k"],
            "two"
        );
        assert!(config_map(&registry, "b").await.is_none());

        server.write("a.yaml.skip", "");
        server.write("a.yaml", &own);
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_some());
        server.remove("a.yaml.skip");
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_none());

        server.write("a.yaml", &[document("a", "three"), own].concat());
        server.manifests.pass().await;
        server.remove("a.yaml");
        // What a file created is known after a restart too.
        server.restart();
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_none());
        assert!(
            config_map(&registry, "own").await.is_some(),
            "it was there before"
        );
        assert!(server.manifests.record.files.is_empty());
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_read_blocks_no_other_and_nothing_is_deleted_meanwhile() {
        let registry = cluster().await;
        let mut server = Server::new("broken", &registry);
        server.write("a.yaml", "a: [");
        server.write("b.yaml", &document("b", "one"));
        server.write("c.json", r#"{"apiVersion": "v1", "kind": "ConfigMap"}"#);
        server.manifests.pass().await;
        assert!(config_map(&registry, "b").await.is_some());
        assert!(
            server
                .problem("a.yaml")
                .unwrap()
                .starts_with("document 1: yaml:")
        );
        let nameless = server.problem("c.json").unwrap();
        assert!(nameless.contains("metadata.name not set"), "{nameless}");
        assert!(server.manifests.wait() <= RETRY_MIN);

        server.remove("b.yaml");
        server.manifests.pass().await;
        assert!(
            config_map(&registry, "b").await.is_some(),
            "a.yaml may name it"
        );
        server.remove("a.yaml");
        server.remove("c.json");
        server.manifests.pass().await;
        assert!(config_map(&registry, "b").await.is_none());
        assert_eq!(server.manifests.wait(), POLL);
    }

    #[tokio::test]
    async fn an_object_waits_for_its_definition() {
        let registry = cluster().await;
        let custom = CustomResources::new(registry.clone());
        let mut server = Server::new("custom", &registry);
        let widget = "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w}\n";
        server.write("a.yaml", &[widget, &document("a", "one")].concat());
        server.write(
            "b.yaml",
            "
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.example.com}
spec:
  group: example.com
  scope: Cluster
  names: {plural: widgets, singular: widget, kind: Widget, listKind: WidgetList}
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object}}
",
        );
        server.manifests.pass().await;
        let waiting = server.problem("a.yaml").unwrap();
        assert!(waiting.contains("does not serve this kind"), "{waiting}");
        assert!(config_map(&registry, "a").await.is_some());
        assert_eq!(server.problem("b.yaml"), None);

        custom.sync().await.unwrap();
        server.retry_now();
        server.manifests.pass().await;
        assert_eq!(server.problem("a.yaml"), None);
        let widgets = GroupVersionResource::from_static("example.com", "v1", "widgets");
        let widget = ResourceRef::cluster(widgets, "w");
        let root = InProcess::new(registry.clone(), "system:test");
        assert!(root.get(&widget).await.is_ok());

        server.remove("a.yaml");
        server.manifests.pass().await;
        assert!(root.get(&widget).await.is_err());
    }

    #[tokio::test]
    async fn what_others_can_write_is_refused() {
        let registry = cluster().await;
        let mut server = Server::new("trust", &registry);
        server.write("a.yaml", &document("a", "one"));
        server.write("b.yaml", &document("b", "one"));
        let open = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        open(&server.path("a.yaml"), 0o620);
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_none());
        assert!(server.problem("a.yaml").unwrap().contains("mode 620"));
        assert!(config_map(&registry, "b").await.is_some());

        let dir = server.dir.join(DIRECTORY);
        open(&server.path("a.yaml"), 0o600);
        open(&dir, 0o702);
        server.remove("b.yaml");
        server.manifests.pass().await;
        assert_eq!(server.manifests.refused.len(), 1);
        assert!(config_map(&registry, "a").await.is_none());
        assert!(config_map(&registry, "b").await.is_some());

        open(&dir, 0o755);
        server.manifests.pass().await;
        assert!(server.manifests.refused.is_empty());
        assert!(config_map(&registry, "a").await.is_some());
        assert!(config_map(&registry, "b").await.is_none());

        let metadata = fs::metadata(server.path("a.yaml")).unwrap();
        let uid = metadata.uid();
        assert_eq!(trusted(&metadata, uid), Ok(()));
        assert_eq!(trusted(&metadata, uid + 1).is_err(), uid != 0);
    }

    #[tokio::test]
    async fn an_object_moves_between_files_and_stays() {
        let registry = cluster().await;
        let mut server = Server::new("move", &registry);
        server.write("a.yaml", &document("x", "one"));
        server.manifests.pass().await;
        let before = config_map(&registry, "x").await.unwrap();
        server.remove("a.yaml");
        server.write("b.yaml", &document("x", "two"));
        server.manifests.pass().await;
        let after = config_map(&registry, "x").await.unwrap();
        assert_eq!(after["metadata"]["uid"], before["metadata"]["uid"]);
        assert_eq!(after["data"]["k"], "two");
        assert_eq!(server.manifests.record.files.len(), 1);
        server.remove("b.yaml");
        server.manifests.pass().await;
        assert!(config_map(&registry, "x").await.is_none());
    }

    #[tokio::test]
    async fn a_server_deletes_only_what_it_applied_itself() {
        let registry = cluster().await;
        let mut first = Server::new("first", &registry);
        first.write("a.yaml", &document("a", "one"));
        first.manifests.pass().await;
        let mut second = Server::new("second", &registry);
        second.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_some());

        second.write("a.yaml", &document("a", "one"));
        second.manifests.pass().await;
        second.remove("a.yaml");
        second.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_none());

        // Another object of the name is not the one the first server recorded.
        create_by_hand(&registry, "a").await;
        first.remove("a.yaml");
        first.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_some());
        assert!(first.manifests.record.files.is_empty());
    }

    #[tokio::test]
    async fn another_attempt_applies_only_what_failed() {
        let registry = cluster().await;
        let mut server = Server::new("again", &registry);
        let root = InProcess::new(registry.clone(), "system:test");
        let object = |name: &str| ResourceRef::namespaced(CONFIG_MAPS, "default", name);
        // An object that is being deleted cannot be applied until it is gone.
        create_by_hand(&registry, "b").await;
        let hold = json!({"metadata": {"finalizers": ["example.com/hold"]}}).to_string();
        root.patch(&object("b"), Patch::merge(hold), &WriteOptions::default())
            .await
            .unwrap();
        root.delete(&object("b"), &DeleteOptions::default())
            .await
            .unwrap();
        let text = [document("a", "one"), document("b", "one")].concat();
        server.write("a.yaml", &text);
        server.manifests.pass().await;
        assert!(server.problem("a.yaml").is_some());

        root.delete(&object("a"), &DeleteOptions::default())
            .await
            .unwrap();
        let release = json!({"metadata": {"finalizers": null}}).to_string();
        root.patch(
            &object("b"),
            Patch::merge(release),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
        server.retry_now();
        server.manifests.pass().await;
        assert_eq!(server.problem("a.yaml"), None);
        let b = config_map(&registry, "b").await.unwrap();
        assert_eq!(b["data"]["k"], "one");
        assert!(config_map(&registry, "a").await.is_none());

        server.write("a.yaml", &[&*text, "# changed\n"].concat());
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_some());
    }

    #[tokio::test]
    async fn an_object_without_the_annotation_outlives_its_file() {
        let registry = cluster().await;
        let mut server = Server::new("keep", &registry);
        server.write("a.yaml", &document("a", "one"));
        server.manifests.pass().await;
        let root = InProcess::new(registry.clone(), "system:test");
        let target = ResourceRef::namespaced(CONFIG_MAPS, "default", "a");
        let patch = json!({"metadata": {"annotations": {CREATED_BY: null}}}).to_string();
        root.patch(&target, Patch::merge(patch), &WriteOptions::default())
            .await
            .unwrap();
        server.remove("a.yaml");
        server.manifests.pass().await;
        assert!(config_map(&registry, "a").await.is_some());
        assert!(server.manifests.record.files.is_empty());
    }

    #[test]
    fn a_file_holds_documents_and_lists() {
        let text = "
apiVersion: v1
kind: List
items:
  - {apiVersion: v1, kind: Namespace, metadata: {name: space}}
  - {apiVersion: apps/v1, kind: Deployment, metadata: {name: d, namespace: space}}
---
# nothing
---
{\"apiVersion\": \"v1\", \"kind\": \"ConfigMap\", \"metadata\": {\"name\": \"c\"}}
";
        let manifests = parse(text.as_bytes()).unwrap();
        let named: Vec<_> = manifests
            .iter()
            .map(|m| {
                (
                    &*m.kind.group,
                    &*m.kind.kind,
                    m.namespace.as_deref(),
                    &*m.name,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("", "Namespace", None, "space"),
                ("apps", "Deployment", Some("space"), "d"),
                ("", "ConfigMap", None, "c"),
            ]
        );
        for (text, problem) in [
            ("a: 1\n", "document 1: apiVersion not set"),
            ("---\n---\n- 1\n", "document 2: not an object"),
            (
                "{apiVersion: v1, kind: Pod, metadata: {generateName: p}}",
                "document 1: Pod: metadata.name not set",
            ),
            (
                "{apiVersion: v1, kind: List}",
                "document 1: a List without items",
            ),
            (
                "apiVersion: v1\nkind: Pod\nkind: Pod\n",
                "document 1: line 3: key \"kind\" already set in map",
            ),
        ] {
            assert_eq!(parse(text.as_bytes()).unwrap_err().1, problem);
        }
    }
}
