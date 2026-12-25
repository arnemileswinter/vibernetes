//! An in-memory [`Client`] for unit tests of controllers and other API consumers.
//!
//! It behaves like the real API where consumers can tell the difference: one revision counter
//! across all resources, server-owned metadata, optimistic concurrency, generation bumps on
//! spec changes, finalizer-aware deletion, selector filtering, paging, and watches that
//! replay from a revision or report that it is gone.
//!
//! What it does not have, because it knows no schemas: defaulting, validation, admission,
//! version conversion, garbage collection and graceful pod termination. Only merge patches
//! are supported, and a plain update replaces the status along with everything else.

use std::collections::{BTreeMap, VecDeque};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use tokio::sync::mpsc;

use super::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, PatchType,
    PropagationPolicy, ResourceVersionMatch, Result, WatchEvent, WatchOptions, WatchStream,
    WriteOptions,
};
use crate::ident::{
    GroupKind, GroupResource, GroupVersionResource, Name, ResourceRef, ResourceScope,
};
use crate::meta::{self, MetaError, StoreEncoding};
use crate::selector::{fields, labels};
use crate::status::field::{Error as FieldError, Path};
use crate::status::{CAUSE_RESOURCE_VERSION_TOO_LARGE, Reason, Status, StatusCause, StatusDetails};
use crate::time::Time;
use crate::value::Value;

/// Events kept for watches that resume from a revision.
const LOG_CAPACITY: usize = 1024;
/// Events a watcher may leave unread before its watch is closed.
const WATCH_BUFFER: usize = 1024;

const SUCCESS: &[u8] =
    br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","code":201}"#;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    group: Name,
    resource: Name,
    namespace: Box<str>,
    name: Box<str>,
}

impl Key {
    fn of(target: &ResourceRef) -> Self {
        Self {
            group: target.gvr.group.clone(),
            resource: target.gvr.resource.clone(),
            namespace: target.namespace.as_deref().unwrap_or_default().into(),
            name: (*target.name).into(),
        }
    }

    fn in_scope(&self, scope: &ResourceScope) -> bool {
        self.group == scope.gvr.group
            && self.resource == scope.gvr.resource
            && scope
                .namespace
                .as_ref()
                .is_none_or(|ns| **ns == *self.namespace)
    }

    fn group_resource(&self) -> GroupResource {
        GroupResource {
            group: self.group.clone(),
            resource: self.resource.clone(),
        }
    }
}

struct Entry {
    object: Object,
    encoding: StoreEncoding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Added,
    Modified,
    Deleted,
}

struct Logged {
    revision: u64,
    key: Key,
    kind: Kind,
    object: Object,
    previous: Option<Object>,
}

struct Filter {
    labels: labels::Selector,
    fields: fields::FieldSelector,
}

impl Filter {
    fn new(label_selector: Option<&str>, field_selector: Option<&str>) -> Result<Self> {
        let labels = labels::Selector::parse(label_selector.unwrap_or_default())
            .map_err(|e| Status::bad_request(e.to_string()))?;
        let fields = fields::FieldSelector::parse(field_selector.unwrap_or_default())
            .map_err(|e| Status::bad_request(e.to_string()))?;
        Ok(Self { labels, fields })
    }

    fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.fields.is_empty()
    }

    fn matches(&self, object: &Object) -> bool {
        if !self.labels.matches(&object.meta.labels) {
            return false;
        }
        if self.fields.is_empty() {
            return true;
        }
        let value: Value = serde_json::from_slice(&object.bytes).unwrap_or_default();
        self.fields.matches(|field| field_value(&value, field))
    }

    /// The event a watcher with this filter sees for a logged change, if any: an object that
    /// starts or stops matching appears or disappears.
    fn translate(&self, logged: &Logged) -> Option<WatchEvent> {
        let object = logged.object.clone();
        let now = self.matches(&logged.object);
        let before = logged
            .previous
            .as_ref()
            .is_some_and(|previous| self.matches(previous));
        match (logged.kind, before, now) {
            (Kind::Added, _, true) | (Kind::Modified, false, true) => {
                Some(WatchEvent::Added(object))
            }
            (Kind::Modified, true, true) => Some(WatchEvent::Modified(object)),
            (Kind::Modified, true, false) | (Kind::Deleted, _, true) => {
                Some(WatchEvent::Deleted(object))
            }
            _ => None,
        }
    }
}

/// Any scalar in the object can be selected on by its dotted path.
fn field_value<'a>(object: &'a Value, field: &str) -> Option<&'a str> {
    let mut value = object;
    for segment in field.split('.') {
        value = value.get(segment)?;
    }
    value.as_str()
}

struct Watcher {
    scope: ResourceScope,
    filter: Filter,
    bookmarks: bool,
    events: mpsc::Sender<Result<WatchEvent>>,
}

struct Events(mpsc::Receiver<Result<WatchEvent>>);

impl Stream for Events {
    type Item = Result<WatchEvent>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

struct State {
    revision: u64,
    /// Revision of the newest event no longer in the log.
    compacted: u64,
    objects: BTreeMap<Key, Entry>,
    log: VecDeque<Logged>,
    watchers: Vec<Watcher>,
    /// The resource whose events are not delivered for now.
    held: Option<GroupVersionResource>,
    now: Time,
    generated: u64,
}

fn bad_object(e: &MetaError) -> Status {
    Status::bad_request(e.to_string())
}

fn no_such_endpoint() -> Status {
    Status {
        code: 404,
        reason: Reason::NotFound,
        message: "the server could not find the requested resource".to_owned(),
        details: None,
    }
}

fn parse(body: &[u8]) -> Result<Value> {
    let value: Value =
        serde_json::from_slice(body).map_err(|e| Status::bad_request(e.to_string()))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(bad_object(&MetaError::NotAnObject))
    }
}

fn reject_dry_run(dry_run: bool) -> Result<()> {
    if dry_run {
        Err(Status::bad_request(
            "the fake client does not support dry run",
        ))
    } else {
        Ok(())
    }
}

fn metadata_str<'a>(object: &'a Value, key: &str) -> &'a str {
    object
        .get("metadata")
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn grace_period(object: &Value) -> i64 {
    object
        .pointer("/metadata/deletionGracePeriodSeconds")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

fn finalizers(object: &Value) -> Vec<String> {
    object
        .get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_revision(text: &str) -> Result<u64> {
    text.parse()
        .map_err(|_| Status::bad_request(format!("invalid resource version {text:?}")))
}

fn too_large(requested: u64, current: u64) -> Status {
    let mut status = Status::timeout(
        &format!("Too large resource version: {requested}, current: {current}"),
        1,
    );
    status.details = Some(Box::new(StatusDetails {
        retry_after_seconds: 1,
        causes: vec![StatusCause {
            cause_type: CAUSE_RESOURCE_VERSION_TOO_LARGE.to_owned(),
            message: "Too large resource version".to_owned(),
            field: String::new(),
        }],
        ..StatusDetails::default()
    }));
    status
}

/// RFC 7386.
fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(crate::value::Map::new());
    }
    if let Value::Object(target) = target {
        for (key, value) in patch {
            if value.is_null() {
                target.remove(key);
            } else {
                merge_patch(target.entry(key.clone()).or_insert(Value::Null), value);
            }
        }
    }
}

const NAME_ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";

impl State {
    fn generated_suffix(&mut self) -> String {
        self.generated += 1;
        let mut n = self.generated;
        let mut suffix = [NAME_ALPHABET[0]; 5];
        for slot in suffix.iter_mut().rev() {
            #[expect(clippy::cast_possible_truncation, reason = "the remainder is below 27")]
            let digit = (n % NAME_ALPHABET.len() as u64) as usize;
            *slot = NAME_ALPHABET[digit];
            n /= NAME_ALPHABET.len() as u64;
        }
        String::from_utf8_lossy(&suffix).into_owned()
    }

    fn record(&mut self, key: Key, kind: Kind, object: &Object, previous: Option<Object>) {
        let logged = Logged {
            revision: self.revision,
            key,
            kind,
            object: object.clone(),
            previous,
        };
        let held = self.held.as_ref();
        self.watchers.retain(|watcher| {
            if !logged.key.in_scope(&watcher.scope) || held == Some(&watcher.scope.gvr) {
                return true;
            }
            match watcher.filter.translate(&logged) {
                // A watcher that is gone or too far behind loses its watch.
                Some(event) => watcher.events.try_send(Ok(event)).is_ok(),
                None => !watcher.events.is_closed(),
            }
        });
        self.log.push_back(logged);
        if self.log.len() > LOG_CAPACITY
            && let Some(dropped) = self.log.pop_front()
        {
            self.compacted = dropped.revision;
        }
    }

    /// Stores `value` under the next revision.
    fn put(&mut self, key: Key, value: &Value, kind: Kind) -> Result<Object> {
        let encoding = StoreEncoding::new(value).map_err(|e| bad_object(&e))?;
        self.revision += 1;
        let object = Object::from_bytes(encoding.with_revision(self.revision))
            .map_err(|e| bad_object(&e))?;
        let previous = self.objects.insert(
            key.clone(),
            Entry {
                object: object.clone(),
                encoding,
            },
        );
        self.record(key, kind, &object, previous.map(|entry| entry.object));
        Ok(object)
    }

    /// Removes the object, whose final state is `last`.
    fn remove(&mut self, key: Key, last: &Value) -> Result<()> {
        let encoding = StoreEncoding::new(last).map_err(|e| bad_object(&e))?;
        self.revision += 1;
        let object = Object::from_bytes(encoding.with_revision(self.revision))
            .map_err(|e| bad_object(&e))?;
        let previous = self.objects.remove(&key);
        self.record(
            key,
            Kind::Deleted,
            &object,
            previous.map(|entry| entry.object),
        );
        Ok(())
    }

    fn current(&self, key: &Key) -> Result<(&Entry, Value)> {
        let entry = self
            .objects
            .get(key)
            .ok_or_else(|| Status::not_found(&key.group_resource(), &key.name))?;
        Ok((entry, parse(&entry.object.bytes)?))
    }

    /// Writes the new state of an existing object: nothing if it is unchanged, its removal if
    /// it is marked for deletion and the last finalizer is gone.
    fn settle(&mut self, key: Key, new: &Value) -> Result<Option<Object>> {
        let deleting = !metadata_str(new, "deletionTimestamp").is_empty();
        if deleting && finalizers(new).is_empty() && grace_period(new) == 0 {
            self.remove(key, new)?;
            return Ok(None);
        }
        let encoding = StoreEncoding::new(new).map_err(|e| bad_object(&e))?;
        if let Some(entry) = self.objects.get(&key)
            && entry.encoding == encoding
        {
            return Ok(Some(entry.object.clone()));
        }
        self.put(key, new, Kind::Modified).map(Some)
    }

    fn create(&mut self, scope: &ResourceScope, body: &[u8]) -> Result<Object> {
        let mut value = parse(body)?;
        let body_namespace = metadata_str(&value, "namespace").to_owned();
        if let Some(namespace) = &scope.namespace {
            if !body_namespace.is_empty() && body_namespace != **namespace {
                return Err(Status::bad_request(
                    "the namespace of the provided object does not match the namespace sent on \
                     the request",
                ));
            }
            meta::set_namespace(&mut value, namespace).map_err(|e| bad_object(&e))?;
        }
        let mut name = metadata_str(&value, "name").to_owned();
        if name.is_empty() {
            let prefix = metadata_str(&value, "generateName").to_owned();
            if prefix.is_empty() {
                let kind = value
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let error = FieldError::required(
                    &Path::new("metadata").child("name"),
                    "name or generateName is required",
                );
                return Err(Status::invalid(
                    &GroupKind::new(scope.gvr.group.clone(), kind),
                    "",
                    &error.into(),
                ));
            }
            name = format!("{prefix}{}", self.generated_suffix());
        }
        let key = Key::of(&scope.object(name.as_str()));
        if self.objects.contains_key(&key) {
            return Err(Status::already_exists(&key.group_resource(), &name));
        }
        let uid = format!("00000000-0000-4000-8000-{:012x}", self.revision + 1);
        let set = [
            meta::set_name(&mut value, &name),
            meta::set_uid(&mut value, &uid),
            meta::set_creation_timestamp(&mut value, self.now),
            meta::set_generation(&mut value, 1),
            meta::set_deletion(&mut value, None, None),
            meta::clear_self_link(&mut value),
        ];
        set.into_iter()
            .collect::<Result<(), _>>()
            .map_err(|e| bad_object(&e))?;
        self.put(key, &value, Kind::Added)
    }

    fn update(&mut self, target: &ResourceRef, mut body: Value) -> Result<Object> {
        let status_only = match target.subresource.as_deref() {
            None => false,
            // `approval` of a certificate signing request writes status conditions.
            Some("status" | "approval") => true,
            Some(_) => return Err(no_such_endpoint()),
        };
        let key = Key::of(target);
        let resource = key.group_resource();
        let (entry, current) = self.current(&key)?;
        let current_object = entry.object.clone();
        let cm = &current_object.meta;

        let name = metadata_str(&body, "name");
        if !name.is_empty() && name != &*target.name {
            return Err(Status::bad_request(format!(
                "the name of the object ({name}) does not match the name on the URL ({})",
                target.name
            )));
        }
        let uid = metadata_str(&body, "uid");
        if !uid.is_empty() && uid != &*cm.uid {
            return Err(Status::conflict(
                &resource,
                &target.name,
                format_args!(
                    "Precondition failed: UID in precondition: {uid}, UID in object meta: {}",
                    cm.uid
                ),
            ));
        }
        let revision = metadata_str(&body, "resourceVersion");
        if !revision.is_empty() && revision != &*cm.resource_version {
            return Err(Status::conflict(
                &resource,
                &target.name,
                "the object has been modified; please apply your changes to the latest version \
                 and try again",
            ));
        }

        let new = if status_only {
            let mut new = current;
            if let Value::Object(fields) = &mut new {
                match body.get_mut("status").map(Value::take) {
                    Some(status) => fields.insert("status".to_owned(), status),
                    None => fields.remove("status"),
                };
            }
            new
        } else {
            let spec_changed = body.get("spec") != current.get("spec");
            let generation = cm.generation + i64::from(spec_changed);
            let set = [
                meta::set_name(&mut body, &cm.name),
                meta::set_uid(&mut body, &cm.uid),
                meta::set_generation(&mut body, generation),
                meta::set_deletion(
                    &mut body,
                    cm.deletion_timestamp,
                    cm.deletion_grace_period_seconds,
                ),
                meta::clear_self_link(&mut body),
                match cm.creation_timestamp {
                    Some(time) => meta::set_creation_timestamp(&mut body, time),
                    None => Ok(()),
                },
                if cm.namespace.is_empty() {
                    Ok(())
                } else {
                    meta::set_namespace(&mut body, &cm.namespace)
                },
            ];
            set.into_iter()
                .collect::<Result<(), _>>()
                .map_err(|e| bad_object(&e))?;
            body
        };
        // An update that removes the last finalizer of a deleted object answers with its
        // final state.
        Ok(self.settle(key, &new)?.unwrap_or(current_object))
    }

    fn patch(&mut self, target: &ResourceRef, patch: &Patch) -> Result<Object> {
        if patch.patch_type != PatchType::Merge {
            return Err(Status::unsupported_media_type(&[
                PatchType::Merge.content_type()
            ]));
        }
        let change: Value =
            serde_json::from_slice(&patch.body).map_err(|e| Status::bad_request(e.to_string()))?;
        let (_, mut patched) = self.current(&Key::of(target))?;
        merge_patch(&mut patched, &change);
        if !patched.is_object() {
            return Err(bad_object(&MetaError::NotAnObject));
        }
        self.update(target, patched)
    }

    fn delete(&mut self, key: Key, options: &DeleteOptions) -> Result<Option<Object>> {
        let resource = key.group_resource();
        let (entry, mut value) = self.current(&key)?;
        let object = entry.object.clone();
        let checks = [
            (
                "UID",
                options.preconditions.uid.as_deref(),
                &*object.meta.uid,
            ),
            (
                "ResourceVersion",
                options.preconditions.resource_version.as_deref(),
                &*object.meta.resource_version,
            ),
        ];
        for (what, expected, actual) in checks {
            if let Some(expected) = expected
                && expected != actual
            {
                return Err(Status::conflict(
                    &resource,
                    &key.name,
                    format_args!(
                        "Precondition failed: {what} in precondition: {expected}, {what} in \
                         object meta: {actual}"
                    ),
                ));
            }
        }
        let mut finalizers = finalizers(&value);
        let wanted = match options.propagation_policy {
            Some(PropagationPolicy::Foreground) => Some("foregroundDeletion"),
            Some(PropagationPolicy::Orphan) => Some("orphan"),
            Some(PropagationPolicy::Background) | None => None,
        };
        if let Some(wanted) = wanted
            && !finalizers.iter().any(|f| f == wanted)
        {
            finalizers.push(wanted.to_owned());
            meta::metadata_mut(&mut value)
                .map_err(|e| bad_object(&e))?
                .insert("finalizers".to_owned(), finalizers.into());
        }
        // A deletion with a grace period leaves the object, marked, to whoever ends it
        // with a deletion without one; a later deletion can only shorten the period.
        let asked = options.grace_period_seconds.map(|seconds| seconds.max(0));
        let shorter = asked.is_some_and(|seconds| seconds < grace_period(&value));
        if object.meta.deletion_timestamp.is_none() || shorter {
            let grace = asked.unwrap_or(0);
            let time = Time::from_unix(self.now.unix().saturating_add(grace));
            meta::set_deletion(&mut value, Some(time), Some(grace)).map_err(|e| bad_object(&e))?;
        }
        self.settle(key, &value)
    }

    fn matching(&self, scope: &ResourceScope, filter: &Filter) -> Vec<(&Key, &Object)> {
        self.objects
            .iter()
            .filter(|(key, entry)| key.in_scope(scope) && filter.matches(&entry.object))
            .map(|(key, entry)| (key, &entry.object))
            .collect()
    }

    fn list(&self, scope: &ResourceScope, options: &ListOptions) -> Result<ObjectList> {
        let filter = Filter::new(
            options.label_selector.as_deref(),
            options.field_selector.as_deref(),
        )?;
        match options.resource_version.as_deref() {
            None | Some("" | "0") => {}
            Some(text) => {
                let requested = parse_revision(text)?;
                if requested > self.revision {
                    return Err(too_large(requested, self.revision));
                }
                if options.resource_version_match == Some(ResourceVersionMatch::Exact)
                    && requested != self.revision
                {
                    return Err(Status::resource_expired(format!(
                        "too old resource version: {requested} ({})",
                        self.revision
                    )));
                }
            }
        }
        let after = match options.continue_token.as_deref() {
            None | Some("") => None,
            Some(token) => Some(
                token
                    .split_once('/')
                    .ok_or_else(|| Status::bad_request("continue key is not valid"))?,
            ),
        };
        let mut matching = self.matching(scope, &filter);
        if let Some(after) = after {
            matching.retain(|(key, _)| (&*key.namespace, &*key.name) > after);
        }
        let limit = options
            .limit
            .map_or(usize::MAX, |limit| limit as usize)
            .max(1);
        let rest = matching.len().saturating_sub(limit);
        matching.truncate(limit);
        let continue_token = match matching.last() {
            Some((key, _)) if rest > 0 => Some(format!("{}/{}", key.namespace, key.name)),
            _ => None,
        };
        Ok(ObjectList {
            resource_version: self.revision.to_string(),
            remaining_item_count: (rest > 0 && filter.is_empty()).then_some(rest as u64),
            continue_token,
            items: matching
                .into_iter()
                .map(|(_, object)| object.clone())
                .collect(),
        })
    }

    fn watch(&mut self, scope: &ResourceScope, options: &WatchOptions) -> Result<WatchStream> {
        let filter = Filter::new(
            options.label_selector.as_deref(),
            options.field_selector.as_deref(),
        )?;
        let held = self.held.as_ref() == Some(&scope.gvr);
        let initial: Vec<WatchEvent> = match options.resource_version.as_deref() {
            None | Some("" | "0") => self
                .matching(scope, &filter)
                .into_iter()
                .map(|(_, object)| WatchEvent::Added(object.clone()))
                .collect(),
            Some(text) => {
                let from = parse_revision(text)?;
                if from > self.revision {
                    return Err(too_large(from, self.revision));
                }
                if from < self.compacted {
                    return Err(Status::resource_expired(format!(
                        "too old resource version: {from} ({})",
                        self.compacted
                    )));
                }
                self.log
                    .iter()
                    .filter(|logged| !held && logged.revision > from && logged.key.in_scope(scope))
                    .filter_map(|logged| filter.translate(logged))
                    .collect()
            }
        };
        let (events, receiver) = mpsc::channel(WATCH_BUFFER + initial.len());
        for event in initial {
            // The channel was sized to hold the initial events.
            let _ = events.try_send(Ok(event));
        }
        self.watchers.push(Watcher {
            scope: scope.clone(),
            filter,
            bookmarks: options.allow_bookmarks,
            events,
        });
        Ok(Box::pin(Events(receiver)))
    }

    fn create_subresource(&mut self, target: &ResourceRef, body: &[u8]) -> Result<Bytes> {
        let mut pod = target.clone();
        pod.subresource = None;
        let key = Key::of(&pod);
        match target.subresource.as_deref() {
            Some("binding") => {
                let node = parse(body)?
                    .get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let (_, mut value) = self.current(&key)?;
                let assigned = value
                    .get("spec")
                    .and_then(|s| s.get("nodeName"))
                    .and_then(Value::as_str);
                if let Some(assigned) = assigned.filter(|n| !n.is_empty()) {
                    return Err(Status::conflict(
                        &key.group_resource(),
                        &key.name,
                        format_args!("pod {} is already assigned to node {assigned:?}", key.name),
                    ));
                }
                merge_patch(&mut value, &serde_json::json!({"spec": {"nodeName": node}}));
                self.settle(key, &value)?;
            }
            Some("eviction") => {
                self.delete(key, &DeleteOptions::default())?;
            }
            _ => return Err(no_such_endpoint()),
        }
        Ok(Bytes::from_static(SUCCESS))
    }
}

/// See the [module documentation](self).
pub struct FakeClient {
    state: Mutex<State>,
}

impl Default for FakeClient {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeClient {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State {
                revision: 0,
                compacted: 0,
                objects: BTreeMap::new(),
                log: VecDeque::new(),
                watchers: Vec::new(),
                held: None,
                now: Time::from_unix(0),
                generated: 0,
            }),
        }
    }

    // A panicking test thread must not hide the state from the assertions of another.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the time used for creation and deletion timestamps.
    pub fn set_now(&self, now: Time) {
        self.state().now = now;
    }

    /// The revision of the latest write.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.state().revision
    }

    /// Forgets the event history: a watch from any earlier revision is told to list again.
    pub fn compact(&self) {
        let mut state = self.state();
        state.log.clear();
        state.compacted = state.revision;
    }

    /// Ends every open watch without an error, as a server closing connections does.
    pub fn close_watches(&self) {
        self.state().watchers.clear();
    }

    /// Keeps the events and bookmarks of `gvr` from watches that start at a revision.
    pub fn hold_events(&self, gvr: &GroupVersionResource) {
        self.state().held = Some(gvr.clone());
    }

    /// Ends the watches whose events were held: opened again, they deliver them.
    pub fn release_events(&self) {
        let mut state = self.state();
        let held = state.held.take();
        state
            .watchers
            .retain(|watcher| held.as_ref() != Some(&watcher.scope.gvr));
    }

    /// Sends a bookmark at the current revision to the watches that asked for bookmarks.
    pub fn send_bookmarks(&self) {
        let mut state = self.state();
        let resource_version = state.revision.to_string();
        let held = state.held.clone();
        state.watchers.retain(|watcher| {
            !watcher.bookmarks
                || held.as_ref() == Some(&watcher.scope.gvr)
                || watcher
                    .events
                    .try_send(Ok(WatchEvent::Bookmark {
                        resource_version: resource_version.clone(),
                    }))
                    .is_ok()
        });
    }
}

fn ready<'a, T: Send + 'a>(value: T) -> BoxFuture<'a, T> {
    Box::pin(std::future::ready(value))
}

impl Client for FakeClient {
    fn request_bookmarks(&self) {
        self.send_bookmarks();
    }

    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        let result = match target.subresource.as_deref() {
            None | Some("status") => self
                .state()
                .current(&Key::of(target))
                .map(|(entry, _)| entry.object.clone()),
            Some(_) => Err(no_such_endpoint()),
        };
        ready(result)
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        ready(self.state().list(scope, options))
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        ready(self.state().watch(scope, options))
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        ready(reject_dry_run(options.dry_run).and_then(|()| self.state().create(scope, &body)))
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        ready(
            reject_dry_run(options.dry_run)
                .and_then(|()| self.state().create_subresource(target, &body)),
        )
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        ready(
            reject_dry_run(options.dry_run)
                .and_then(|()| parse(&body))
                .and_then(|body| self.state().update(target, body)),
        )
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        ready(reject_dry_run(options.dry_run).and_then(|()| self.state().patch(target, &patch)))
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        let result = if target.subresource.is_some() {
            Err(no_such_endpoint())
        } else {
            reject_dry_run(options.dry_run)
                .and_then(|()| self.state().delete(Key::of(target), options))
        };
        ready(result)
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        let result = reject_dry_run(options.dry_run).and_then(|()| {
            let mut state = self.state();
            let filter = Filter::new(
                selection.label_selector.as_deref(),
                selection.field_selector.as_deref(),
            )?;
            let keys: Vec<Key> = state
                .matching(scope, &filter)
                .into_iter()
                .map(|(key, _)| key.clone())
                .collect();
            for key in keys {
                state.delete(key, options)?;
            }
            Ok(())
        });
        ready(result)
    }
}
