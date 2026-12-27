//! List: selectors, pagination and the resource version rules.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use v8s_api::ident::{GroupKind, ResourceScope};
use v8s_api::meta::ObjectMeta;
use v8s_api::selector::{FieldSelector, Selector, ShardSelector};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::status::{CAUSE_RESOURCE_VERSION_TOO_LARGE, Status, StatusCause};
use v8s_api::value::Value;
use v8s_store::{Range, RangeError, Store};

use super::alias::Aliased;
use super::resource::ResourceInfo;
use super::resource::StrategyRef;
use super::strategy::Strategy;
use super::{Registry, convert, parse_resource_version};

const NOT_OLDER_THAN: &str = "NotOlderThan";
const EXACT: &str = "Exact";
/// Objects read at a time, or keys while a selector filters.
const PAGE: usize = 512;

const INCONSISTENT_CONTINUE: &str = "The provided continue parameter is too old to display a \
    consistent list result. You can start a new list without the continue parameter, or use \
    the continue token in this response to retrieve the remainder of the results. Continuing \
    with the provided token results in an inconsistent list - objects that were created, \
    modified, or deleted between the time the first chunk was returned and now may show up in \
    the list.";

/// The query parameters of list and watch, in their wire syntax.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListOptions {
    pub label_selector: Option<String>,
    pub field_selector: Option<String>,
    pub limit: Option<i64>,
    pub continue_token: Option<String>,
    pub resource_version: Option<String>,
    pub resource_version_match: Option<String>,
    pub allow_watch_bookmarks: bool,
    pub send_initial_events: Option<bool>,
    pub shard_selector: Option<String>,
}

impl ListOptions {
    /// The share of the collection the request is about, if not all of it.
    ///
    /// # Errors
    /// 400 for a shard selector that does not parse.
    pub fn shard(&self) -> Result<Option<ShardSelector>, Status> {
        let text = self.shard_selector.as_deref().filter(|t| !t.is_empty());
        text.map(ShardSelector::parse)
            .transpose()
            .map_err(|e| Status::bad_request(format!("invalid shard selector: {e}")))
    }
}

/// A list read a page at a time, every page at the revision of the first, so that what
/// the request holds of it is a page however long the list is. The store keeps a past
/// revision readable for a limited time and for a limited number of lists; a page asked
/// for after that fails as an expired continue token does.
pub struct Cursor {
    registry: Registry,
    info: Arc<ResourceInfo>,
    alias: Option<Aliased>,
    selection: Selection,
    namespace: Option<String>,
    prefix: Bytes,
    limit: usize,
    /// The list goes on from a continue token.
    continued: bool,
    /// The selector pins one name: a lookup, not a walk.
    single: bool,
    start: Option<Bytes>,
    after: Option<Bytes>,
    revision: Option<u64>,
    taken: usize,
    /// The store has keys after the last one read.
    more: bool,
    /// How many, once a list of all objects has stopped at its limit.
    remaining: Option<u64>,
    done: bool,
    view: Option<fn(&Bytes) -> Bytes>,
}

impl Cursor {
    /// Shows the client `view` of every object of every page read from here on.
    pub fn view_through(&mut self, view: fn(&Bytes) -> Bytes) {
        self.view = Some(view);
    }

    /// The next objects of the list in their served version, at most 512 of them, or
    /// `None` after the last. A page can be empty before the last.
    ///
    /// # Errors
    /// As [`Registry::list_served`].
    pub async fn next_page(&mut self) -> Result<Option<Vec<Bytes>>, Status> {
        if self.done {
            return Ok(None);
        }
        let mut items = self.read().await?;
        convert::view_all(&*self.info.strategy, &mut items);
        let mut items = self.registry.served_form(&self.info, items).await?;
        if self.selection.defers() {
            items.retain(|item| self.selection.matches_served(item));
        }
        if let Some(alias) = self.alias {
            for item in &mut items {
                *item = alias.outward(item);
            }
        }
        if let Some(view) = self.view {
            for item in &mut items {
                *item = view(item);
            }
        }
        Ok(Some(items))
    }

    async fn read(&mut self) -> Result<Vec<Bytes>, Status> {
        let store = self.registry.store();
        if self.single {
            let name = self.selection.name().unwrap_or_default();
            let key = self.info.key(self.namespace.as_deref(), name);
            self.revision = Some(store.revision());
            self.done = true;
            let found = store
                .get(&key)
                .filter(|value| self.selection.matches(&value.bytes));
            return Ok(found.into_iter().map(|value| value.bytes).collect());
        }
        let want = match self.limit {
            0 => PAGE,
            limit => limit.saturating_sub(self.taken).min(PAGE),
        };
        let everything = self.selection.is_everything();
        let batch = if everything { want } else { PAGE };
        // To count visits all that is left, so only the last page of a limited list does,
        // and not again after a rewind.
        let last = self.limit > 0 && self.taken.saturating_add(want) >= self.limit;
        let count = everything && last && self.remaining.is_none();
        let mut items = Vec::new();
        loop {
            let range = Range {
                prefix: &self.prefix,
                after: self.after.as_deref(),
                revision: self.revision,
                limit: batch,
                count,
            };
            let page = store
                .range(range)
                .map_err(|error| unreadable(&error, self.revision, self.continued))?;
            self.revision = Some(page.revision);
            self.more = page.more;
            self.remaining = self.remaining.or(page.remaining);
            let mut read = page.items.into_iter();
            for item in read.by_ref() {
                let matches = self.selection.matches(&item.value.bytes);
                self.after = Some(item.key);
                if matches {
                    items.push(item.value.bytes);
                    if items.len() == want {
                        break;
                    }
                }
            }
            self.more |= read.len() > 0;
            if !self.more || items.len() == want {
                break;
            }
            // A selector can match nothing in a collection of any size.
            tokio::task::yield_now().await;
        }
        self.taken = self.taken.saturating_add(items.len());
        self.done = !self.more || (self.limit > 0 && self.taken >= self.limit);
        Ok(items)
    }

    /// Nothing is left to read.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The request named how many objects it wants at most.
    #[must_use]
    pub fn is_limited(&self) -> bool {
        self.limit > 0
    }

    /// The revision the list is consistent at, known from the first page on.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.unwrap_or_default()
    }

    /// Where a list that stopped at its limit goes on, known after its last page.
    #[must_use]
    pub fn continue_token(&self) -> Option<String> {
        let last = self.after.as_ref().filter(|_| self.done && self.more)?;
        let revision = i64::try_from(self.revision()).unwrap_or(i64::MAX);
        let start = String::from_utf8_lossy(self.info.relative(last));
        Some(encode_continue(revision, &start))
    }

    /// Objects after the last one of a list that stopped at its limit, where that is
    /// known without reading them.
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        self.remaining.filter(|_| self.done && self.more)
    }

    /// The share of the collection the list is of, if not all of it.
    #[must_use]
    pub fn shard(&self) -> Option<&ShardSelector> {
        self.selection.shard.as_ref()
    }

    /// Back to the first object, at the same revision.
    pub fn rewind(&mut self) {
        self.after.clone_from(&self.start);
        self.taken = 0;
        self.more = false;
        self.done = false;
    }
}

/// What a read the store refused is to the client.
fn unreadable(error: &RangeError, pinned: Option<u64>, continued: bool) -> Status {
    match error {
        RangeError::Compacted { .. } if continued => {
            Status::resource_expired(INCONSISTENT_CONTINUE)
        }
        RangeError::Compacted { current } => Status::resource_expired(format!(
            "too old resource version: {} ({current})",
            pinned.unwrap_or_default()
        )),
        RangeError::FutureRevision { current } => too_large(pinned.unwrap_or_default(), *current),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// The revision the list is consistent at.
    pub revision: u64,
    /// Stored bytes of the objects, in key order.
    pub items: Vec<Bytes>,
    pub(super) keys: Vec<Bytes>,
    pub continue_token: Option<String>,
    pub remaining: Option<u64>,
}

/// The selectors of a request, checked against what the resource supports.
pub(super) struct Selection {
    labels: Selector,
    fields: FieldSelector,
    shard: Option<ShardSelector>,
    /// A field selector names a field outside the metadata.
    decodes: bool,
    /// Field selectors are left to [`Selection::matches_served`].
    deferred: bool,
    strategy: StrategyRef,
}

impl Selection {
    pub fn parse(info: &ResourceInfo, options: &ListOptions) -> Result<Self, Status> {
        let labels = match options.label_selector.as_deref() {
            Some(text) => Selector::parse(text).map_err(|e| Status::bad_request(e.to_string()))?,
            None => Selector::everything(),
        };
        let fields = match options.field_selector.as_deref() {
            Some(text) => {
                FieldSelector::parse(text).map_err(|e| Status::bad_request(e.to_string()))?
            }
            None => FieldSelector::everything(),
        };
        let mut decodes = false;
        for requirement in fields.requirements() {
            let field = &*requirement.field;
            if matches!(field, "metadata.name" | "metadata.namespace") {
                continue;
            }
            if !info.strategy.is_selectable(field) {
                return Err(Status::bad_request(format!(
                    "field label not supported: {field}"
                )));
            }
            decodes = true;
        }
        Ok(Self {
            labels,
            fields,
            shard: options.shard()?,
            decodes,
            deferred: false,
            strategy: info.strategy.clone(),
        })
    }

    /// Leaves the field selectors to [`Selection::matches_served`] when the fields they
    /// name exist only in the served version of an object, which is had by asking
    /// outside the process: [`Selection::matches`] then judges by labels alone. The
    /// caller converts what matched and asks again.
    pub fn defer_converted_fields(&mut self) {
        let converted = self
            .strategy
            .conversion()
            .is_some_and(|conversion| !conversion.serves_stored() && conversion.leaves_process());
        self.deferred = self.decodes && converted;
    }

    pub fn defers(&self) -> bool {
        self.deferred
    }

    /// Whether an object in its served version matches, field selectors included.
    pub fn matches_served(&self, bytes: &[u8]) -> bool {
        self.matches_form(bytes, true)
    }

    pub fn strategy(&self) -> &dyn Strategy {
        &*self.strategy
    }

    pub fn is_everything(&self) -> bool {
        self.labels.is_empty() && self.fields.is_empty() && self.shard.is_none()
    }

    /// The object name the selector pins, if any.
    fn name(&self) -> Option<&str> {
        self.fields.requires_exact_match("metadata.name")
    }

    /// Whether stored bytes match. Bytes that do not parse match nothing.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        self.matches_form(bytes, !self.deferred)
    }

    fn matches_form(&self, bytes: &[u8], fields: bool) -> bool {
        if self.is_everything() {
            return true;
        }
        let Ok(meta) = ObjectMeta::from_json(bytes) else {
            return false;
        };
        if !self.labels.matches(&meta.labels) {
            return false;
        }
        let shard = self.shard.as_ref();
        if shard.is_some_and(|shard| !shard.matches(&meta.uid, &meta.namespace)) {
            return false;
        }
        if self.fields.is_empty() || !fields {
            return true;
        }
        let object: Value = if self.decodes {
            match serde_json::from_slice(bytes) {
                Ok(object) => object,
                Err(_) => return false,
            }
        } else {
            Value::Null
        };
        let values: Vec<(&str, String)> = self
            .fields
            .requirements()
            .iter()
            .map(|r| {
                let value = match &*r.field {
                    "metadata.name" => meta.name.to_string(),
                    "metadata.namespace" => meta.namespace.to_string(),
                    field => self.strategy.field(&object, field),
                };
                (&*r.field, value)
            })
            .collect();
        self.fields.matches(|field| {
            values
                .iter()
                .find(|(name, _)| *name == field)
                .map(|(_, value)| value.as_str())
        })
    }
}

#[derive(Serialize, Deserialize)]
struct ContinueToken {
    v: String,
    rv: i64,
    start: String,
}

const TOKEN_VERSION: &str = "meta.k8s.io/v1";

fn encode_continue(revision: i64, start: &str) -> String {
    let token = ContinueToken {
        v: TOKEN_VERSION.to_owned(),
        rv: revision,
        start: start.to_owned(),
    };
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(&token).unwrap_or_default())
}

fn decode_continue(token: &str) -> Result<ContinueToken, Status> {
    let invalid = |why: &dyn std::fmt::Display| {
        Status::bad_request(format!("continue key is not valid: {why}"))
    };
    let json = URL_SAFE_NO_PAD.decode(token).map_err(|e| invalid(&e))?;
    let token: ContinueToken = serde_json::from_slice(&json).map_err(|e| invalid(&e))?;
    if token.v != TOKEN_VERSION {
        return Err(invalid(&format_args!(
            "server does not recognize this encoded version {:?}",
            token.v
        )));
    }
    if token.rv == 0 || token.rv < -1 || token.start.is_empty() || token.start.contains('\0') {
        return Err(invalid(
            &"incorrect encoded start resourceVersion (version meta.k8s.io/v1)",
        ));
    }
    Ok(token)
}

/// The continue token of a request that carries one.
fn continues(options: &ListOptions) -> Option<&str> {
    options.continue_token.as_deref().filter(|t| !t.is_empty())
}

/// The token that continues an expired list from the same key at the current state,
/// giving up consistency with the pages already returned. It goes into the 410 answer.
#[must_use]
pub fn inconsistent_continue(expired: &str) -> Option<String> {
    let token = decode_continue(expired).ok()?;
    Some(encode_continue(-1, &token.start))
}

pub(super) fn too_large(requested: u64, current: u64) -> Status {
    let mut status = Status::timeout(
        &format!("Too large resource version: {requested}, current: {current}"),
        1,
    );
    let mut details = status.details.take().unwrap_or_default();
    details.causes = vec![StatusCause {
        cause_type: CAUSE_RESOURCE_VERSION_TOO_LARGE.to_owned(),
        message: "Too large resource version".to_owned(),
        field: String::new(),
    }];
    status.details = Some(details);
    status
}

/// Checks the combination of options as upstream validates `ListOptions`.
pub(super) fn validate(options: &ListOptions, watch: bool) -> Result<(), Status> {
    let mut errors = ErrorList::new();
    let version_match = options
        .resource_version_match
        .as_deref()
        .unwrap_or_default();
    let match_path = Path::new("resourceVersionMatch");
    let initial_path = Path::new("sendInitialEvents");
    if watch {
        if options.send_initial_events.is_some() && version_match != NOT_OLDER_THAN {
            errors.push(Error::forbidden(
                &match_path,
                "sendInitialEvents requires setting resourceVersionMatch to NotOlderThan",
            ));
        }
        if !version_match.is_empty() {
            if options.send_initial_events.is_none() {
                errors.push(Error::forbidden(
                    &match_path,
                    "resourceVersionMatch is forbidden for watch unless sendInitialEvents is provided",
                ));
            }
            if version_match != NOT_OLDER_THAN {
                errors.push(Error::not_supported(
                    &match_path,
                    version_match,
                    &[NOT_OLDER_THAN],
                ));
            }
        }
    } else {
        let version = options.resource_version.as_deref().unwrap_or_default();
        if !version_match.is_empty() {
            if version.is_empty() {
                errors.push(Error::forbidden(
                    &match_path,
                    "resourceVersionMatch is forbidden unless resourceVersion is provided",
                ));
            }
            if !matches!(version_match, NOT_OLDER_THAN | EXACT) {
                errors.push(Error::not_supported(
                    &match_path,
                    version_match,
                    &[EXACT, NOT_OLDER_THAN, ""],
                ));
            }
            if version_match == EXACT && version == "0" {
                errors.push(Error::forbidden(
                    &match_path,
                    "resourceVersionMatch \"exact\" is forbidden for resourceVersion \"0\"",
                ));
            }
        }
        if options.send_initial_events.is_some() {
            errors.push(Error::forbidden(
                &initial_path,
                "sendInitialEvents is forbidden for list",
            ));
        }
    }
    if !version_match.is_empty() && continues(options).is_some() {
        errors.push(Error::forbidden(
            &match_path,
            "resourceVersionMatch is forbidden when continue is provided",
        ));
    }
    if options.limit.is_some_and(|limit| limit < 0) {
        errors.push(Error::invalid(
            &Path::new("limit"),
            options.limit.unwrap_or_default(),
            "must be greater than or equal to 0",
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Status::invalid(
            &GroupKind::new("meta.k8s.io", "ListOptions"),
            "",
            &errors,
        ))
    }
}

/// How long a read waits for this server to reach the revision the client has seen.
const CATCH_UP: Duration = Duration::from_secs(3);

impl Registry {
    /// Returns once this server can answer a read that names `version`: with none, once
    /// it holds every write acknowledged so far; with a revision, once it reached it. A
    /// client that talks to several servers names revisions one of them has yet to see.
    ///
    /// # Errors
    /// The server cannot vouch for its state, or does not reach the revision in time.
    pub async fn freshen(&self, version: Option<&str>) -> Result<(), Status> {
        let requested = match version.unwrap_or_default() {
            "" => return self.linearize().await,
            version => parse_resource_version(version)?,
        };
        if requested > self.revision() {
            // Whatever a client has seen was agreed on before it asked.
            let _ = tokio::time::timeout(CATCH_UP, self.linearize()).await;
        }
        let current = self.revision();
        if requested > current {
            return Err(too_large(requested, current));
        }
        Ok(())
    }

    /// [`Registry::freshen`] for a list or watch: a list that goes on from a continue
    /// token reads at the revision of its first page.
    ///
    /// # Errors
    /// As [`Registry::freshen`].
    pub async fn freshen_for(&self, options: &ListOptions) -> Result<(), Status> {
        let Some(token) = continues(options) else {
            return self.freshen(options.resource_version.as_deref()).await;
        };
        match decode_continue(token).map(|token| u64::try_from(token.rv)) {
            Ok(Ok(revision)) => self.freshen(Some(&revision.to_string())).await,
            // A token without a revision reads what is there; a bad one is refused when
            // the list is read.
            _ => Ok(()),
        }
    }
}

impl Registry {
    /// Lists the objects in `scope`.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive. For an expired continue token the
    /// answer should also carry [`inconsistent_continue`].
    pub fn list(&self, scope: &ResourceScope, options: &ListOptions) -> Result<List, Status> {
        if let Some(alias) = self.aliased(&scope.gvr) {
            return Ok(alias.list(self.list(&alias.scope(scope), options)?));
        }
        let info = self.resource_in(scope)?;
        validate(options, false)?;
        let selection = Selection::parse(&info, options)?;
        let mut list = self.select(&info, scope.namespace.as_deref(), &selection, options)?;
        convert::view_all(&*info.strategy, &mut list.items);
        Ok(list)
    }

    /// [`Registry::list`] with every object in the served version, and with field
    /// selectors judged on that version: a field of one version need not exist in the
    /// version objects are stored in. A page may then hold fewer objects than `limit`.
    ///
    /// # Errors
    /// As [`Registry::list`], or the conversion failed.
    pub async fn list_served(
        &self,
        scope: &ResourceScope,
        options: &ListOptions,
    ) -> Result<List, Status> {
        if let Some(alias) = self.aliased(&scope.gvr) {
            let list = Box::pin(self.list_served(&alias.scope(scope), options)).await?;
            return Ok(alias.list(list));
        }
        let info = self.resource_in(scope)?;
        validate(options, false)?;
        let mut selection = Selection::parse(&info, options)?;
        selection.defer_converted_fields();
        let namespace = scope.namespace.as_deref();
        let mut list = self
            .select_in_turns(&info, namespace, &selection, options)
            .await?;
        convert::view_all(&*info.strategy, &mut list.items);
        list.items = self
            .served_form(&info, std::mem::take(&mut list.items))
            .await?;
        if selection.defers() {
            let keep: Vec<bool> = list
                .items
                .iter()
                .map(|item| selection.matches_served(item))
                .collect();
            let mut kept = keep.iter().copied();
            list.items.retain(|_| kept.next().unwrap_or(false));
            let mut kept = keep.iter().copied();
            list.keys.retain(|_| kept.next().unwrap_or(false));
        }
        Ok(list)
    }

    /// [`Registry::list_served`] a page at a time: for a list that may be too long to
    /// hold.
    ///
    /// # Errors
    /// As [`Registry::list`]; nothing is read yet.
    pub fn cursor(&self, scope: &ResourceScope, options: &ListOptions) -> Result<Cursor, Status> {
        let alias = self.aliased(&scope.gvr);
        let target = alias.map(|alias| alias.scope(scope));
        let scope = target.as_ref().unwrap_or(scope);
        let info = self.resource_in(scope)?;
        validate(options, false)?;
        let mut selection = Selection::parse(&info, options)?;
        if alias.is_none() {
            selection.defer_converted_fields();
        }
        let namespace = scope.namespace.as_deref();
        let prefix = info.prefix(namespace);
        let limit = usize::try_from(options.limit.unwrap_or(0)).unwrap_or(0);
        let (after, pinned) = self.start(&info, &prefix, options, limit)?;
        let single = selection.name().is_some()
            && after.is_none()
            && pinned.is_none()
            && (namespace.is_some() || !info.namespaced);
        Ok(Cursor {
            registry: self.clone(),
            alias,
            selection,
            namespace: namespace.map(str::to_owned),
            prefix,
            limit,
            continued: continues(options).is_some(),
            single,
            start: after.clone(),
            after,
            revision: pinned,
            taken: 0,
            more: false,
            remaining: None,
            done: false,
            view: None,
            info,
        })
    }

    /// The key a list goes on after and the revision it is to be read at, as its
    /// continue token or its resource version say.
    fn start(
        &self,
        info: &ResourceInfo,
        prefix: &[u8],
        options: &ListOptions,
        limit: usize,
    ) -> Result<(Option<Bytes>, Option<u64>), Status> {
        let version = options.resource_version.as_deref().unwrap_or_default();
        if let Some(token) = continues(options) {
            if !version.is_empty() && version != "0" {
                return Err(Status::bad_request(
                    "specifying resource version is not allowed when using continue",
                ));
            }
            let token = decode_continue(token)?;
            let mut key = info.resource_prefix().as_bytes().to_vec();
            key.extend_from_slice(token.start.as_bytes());
            if !key.starts_with(prefix) {
                return Err(Status::bad_request(
                    "continue key is not valid: the key is outside of the requested collection",
                ));
            }
            return Ok((Some(key.into()), u64::try_from(token.rv).ok()));
        }
        if version.is_empty() || version == "0" {
            return Ok((None, None));
        }
        let requested = parse_resource_version(version)?;
        let current = self.store().revision();
        if requested > current {
            return Err(too_large(requested, current));
        }
        let exact = match options.resource_version_match.as_deref() {
            Some(EXACT) => true,
            Some(_) => false,
            None => limit > 0,
        };
        Ok((None, exact.then_some(requested)))
    }

    /// What `selection` finds, read at once.
    fn select(
        &self,
        info: &ResourceInfo,
        namespace: Option<&str>,
        selection: &Selection,
        options: &ListOptions,
    ) -> Result<List, Status> {
        let mut reading = self.reading(info, namespace, selection, options)?;
        while !reading.go_on(self.store(), usize::MAX)? {}
        Ok(reading.list)
    }

    /// What `selection` finds, read a batch at a time with others served in between.
    pub(super) async fn select_in_turns(
        &self,
        info: &ResourceInfo,
        namespace: Option<&str>,
        selection: &Selection,
        options: &ListOptions,
    ) -> Result<List, Status> {
        let mut reading = self.reading(info, namespace, selection, options)?;
        while !reading.go_on(self.store(), PAGE)? {
            tokio::task::yield_now().await;
        }
        Ok(reading.list)
    }

    fn reading<'s>(
        &self,
        info: &'s ResourceInfo,
        namespace: Option<&str>,
        selection: &'s Selection,
        options: &ListOptions,
    ) -> Result<Reading<'s>, Status> {
        let prefix = info.prefix(namespace);
        let limit = usize::try_from(options.limit.unwrap_or(0)).unwrap_or(0);
        let revision = self.store().revision();
        let (after, pinned) = self.start(info, &prefix, options, limit)?;
        // A pinned name is one lookup, whatever the size of the collection.
        let single = selection
            .name()
            .filter(|_| after.is_none() && pinned.is_none())
            .filter(|_| namespace.is_some() || !info.namespaced)
            .map(|name| info.key(namespace, name));
        Ok(Reading {
            info,
            selection,
            prefix,
            limit,
            continued: continues(options).is_some(),
            single,
            after,
            pinned,
            list: List {
                revision,
                items: Vec::new(),
                keys: Vec::new(),
                continue_token: None,
                remaining: None,
            },
        })
    }
}

/// A list as far as it has been read.
struct Reading<'s> {
    info: &'s ResourceInfo,
    selection: &'s Selection,
    prefix: Bytes,
    limit: usize,
    continued: bool,
    /// The key of the only object asked for.
    single: Option<Bytes>,
    after: Option<Bytes>,
    pinned: Option<u64>,
    list: List,
}

impl Reading<'_> {
    /// Reads on, at most `batch` objects. Whether the list is complete.
    fn go_on(&mut self, store: &Store, batch: usize) -> Result<bool, Status> {
        if let Some(key) = self.single.take() {
            let found = store
                .get(&key)
                .filter(|value| self.selection.matches(&value.bytes));
            if let Some(value) = found {
                self.list.items.push(value.bytes);
                self.list.keys.push(key);
            }
            return Ok(true);
        }
        let filtered = !self.selection.is_everything();
        let missing = match self.limit {
            0 => usize::MAX,
            limit => limit.saturating_sub(self.list.items.len()),
        };
        let batch = batch.min(if filtered { missing.max(PAGE) } else { missing });
        let range = Range {
            prefix: &self.prefix,
            after: self.after.as_deref(),
            revision: self.pinned,
            // Of the store `0` asks for everything.
            limit: if batch == usize::MAX { 0 } else { batch },
            count: !filtered && self.limit > 0 && batch == missing,
        };
        let page = store
            .range(range)
            .map_err(|error| unreadable(&error, self.pinned, self.continued))?;
        self.list.revision = page.revision;
        self.pinned = Some(page.revision);
        let mut read = page.items.into_iter();
        for item in read.by_ref() {
            self.after = Some(item.key.clone());
            if self.selection.matches(&item.value.bytes) {
                self.list.items.push(item.value.bytes);
                self.list.keys.push(item.key);
                if self.list.items.len() == self.limit {
                    break;
                }
            }
        }
        let more = page.more || read.len() > 0;
        let full = self.limit > 0 && self.list.items.len() == self.limit;
        if let (true, true, Some(last)) = (full, more, &self.after) {
            let revision = i64::try_from(self.list.revision).unwrap_or(i64::MAX);
            let start = String::from_utf8_lossy(self.info.relative(last));
            self.list.continue_token = Some(encode_continue(revision, &start));
            self.list.remaining = page.remaining;
        }
        Ok(!more || full)
    }
}
