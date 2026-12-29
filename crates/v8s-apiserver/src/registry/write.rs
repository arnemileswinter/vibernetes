//! Create, update and the seam for patch. Every write records field ownership in
//! `managedFields`.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use v8s_api::apply::{FieldManager, PathElement, Set, builtin_zero_object};
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::StoreEncoding;
use v8s_api::status::Status;
use v8s_api::value::{MAX_DEPTH, Value, height, to_canonical_bytes};
use v8s_store::{Expect, Op, TxnError};

use super::decode::{Decoded, check_typed, decode, decode_form};
use super::objectmeta::{self, copy_meta, finalizers, is_deleting, meta_str, metadata, set_meta};
use super::resource::ResourceInfo;
use super::strategy::{Context, Generation, Strategy};
use super::{
    FieldValidation, Registry, UserInfo, convert, node_labels, not_served, now,
    parse_resource_version, parse_stored, store_error, system_user,
};
use crate::admission::{Operation, Options, Outcome, Request};
use crate::authz::{Attributes, Authorizer, forbidden_message};
use crate::limits;
use crate::settle::{settled, settled_with};

/// Attempts to find a free generated name, as upstream, or to win a claim a strategy makes
/// along with the object.
const GENERATE_NAME_ATTEMPTS: usize = 8;
/// Attempts to commit an unconditional update or a patch against concurrent writers.
const UPDATE_ATTEMPTS: usize = 16;

const MODIFIED: &str =
    "the object has been modified; please apply your changes to the latest version and try again";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteOptions {
    /// Run everything but the commit.
    pub dry_run: bool,
    pub field_manager: Option<String>,
    pub field_validation: FieldValidation,
    /// The client's name, from its user agent: the field manager when none is given.
    pub client: Option<String>,
    /// The resource the request names, when its objects are those of the one written.
    pub alias: Option<GroupVersionResource>,
}

impl WriteOptions {
    pub(super) fn through(&self, alias: &GroupVersionResource) -> Self {
        Self {
            alias: Some(alias.clone()),
            ..self.clone()
        }
    }

    fn manager(&self) -> &str {
        let given = self
            .field_manager
            .as_deref()
            .filter(|manager| !manager.is_empty());
        given.or(self.client.as_deref()).unwrap_or("unknown")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The object as stored, or as it would have been stored for a dry run.
    pub object: Bytes,
    /// False when an existing object was updated.
    pub created: bool,
    /// One entry per `Warning` header the response should carry.
    pub warnings: Vec<String>,
    /// What admission wants recorded with the request's audit event.
    pub audit_annotations: Vec<(String, String)>,
}

impl WriteOptions {
    fn admission(&self) -> Options<'_> {
        Options::Write {
            field_manager: self.field_manager.as_deref(),
            field_validation: match self.field_validation {
                FieldValidation::Ignore => "Ignore",
                FieldValidation::Warn => "Warn",
                FieldValidation::Strict => "Strict",
            },
        }
    }
}

/// Writes a plugin wants committed with the write it was asked about, in the same
/// transaction: both happen or neither does.
#[derive(Debug, Default, Clone)]
pub(crate) struct Staged(Vec<StagedOp>);

#[derive(Debug, Clone)]
struct StagedOp {
    op: Op,
    /// The answer when another writer keeps getting there first.
    lost: Status,
}

impl Staged {
    fn ops(&self) -> impl Iterator<Item = Op> + '_ {
        self.0.iter().map(|staged| staged.op.clone())
    }

    /// Why the transaction lost, if it was operation `op` of the staged ones that did.
    fn lost(&self, op: usize) -> Option<Status> {
        self.0.get(op).map(|staged| staged.lost.clone())
    }
}

/// What a patch makes of an object.
pub(super) struct Transformed {
    pub object: Value,
    /// The `managedFields` of `object` already record this write, as after an apply.
    pub managed: bool,
}

/// A function from the current object, if there is one, to its replacement.
pub(super) type Transform<'a> =
    &'a (dyn Fn(Option<&Value>) -> Result<Transformed, Status> + Send + Sync);

/// A function from a stored object to its replacement.
pub(super) type Amendment<'a> = &'a (dyn Fn(&Value) -> Result<Value, Status> + Send + Sync);

/// The field ownership of one write: which fields the endpoint cannot change, and the
/// manager that tracks the rest.
pub(super) struct Ownership {
    api_version: String,
    reset: BTreeMap<String, Set>,
}

impl Ownership {
    pub(super) fn new(info: &ResourceInfo, subresource: Option<&str>) -> Self {
        let api_version = info.gvk.api_version();
        let field = |name: &str| [PathElement::Field(name.to_owned())];
        let mut reset = BTreeMap::new();
        if info.has_status() {
            let fields = match subresource {
                Some("status") => Set::from_paths([&field("spec")[..]]),
                _ => Set::from_paths([&field("status")[..]]),
            };
            reset.insert(api_version.clone(), fields);
        }
        Self { api_version, reset }
    }

    pub(super) fn manager<'a>(
        &'a self,
        info: &'a ResourceInfo,
        subresource: Option<&'a str>,
    ) -> FieldManager<'a> {
        let manager = FieldManager::new(info.schema(), &self.api_version, &info.gvk.kind)
            .with_subresource(subresource.unwrap_or_default())
            .with_reset_fields(&self.reset);
        match info.schema().filter(|_| !info.is_custom()) {
            Some(schema) => manager.with_zero_object(builtin_zero_object(schema)),
            None => manager,
        }
    }
}

/// The members of an object without those called one of `skipped`.
fn members<'v>(
    object: Option<&'v Value>,
    skipped: &[&str],
) -> impl Iterator<Item = (&'v String, &'v Value)> {
    object
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(move |(key, _)| !skipped.contains(&key.as_str()))
}

/// Whether two objects differ in nothing but what two writes of the same content differ
/// in: the revision and the times in `managedFields`.
fn same_content(a: &Value, b: &Value) -> bool {
    fn entries(object: &Value) -> &[Value] {
        object
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    }
    let (a_entries, b_entries) = (entries(a), entries(b));
    members(Some(a), &["metadata"]).eq(members(Some(b), &["metadata"]))
        && members(a.get("metadata"), &["resourceVersion", "managedFields"]).eq(members(
            b.get("metadata"),
            &["resourceVersion", "managedFields"],
        ))
        && a_entries.len() == b_entries.len()
        && a_entries
            .iter()
            .zip(b_entries)
            .all(|(a, b)| members(Some(a), &["time"]).eq(members(Some(b), &["time"])))
}

enum Source<'a> {
    Replace {
        /// The object of the request until the first attempt takes it.
        object: Option<Value>,
        /// Reads it again, for an attempt after that.
        again: &'a (dyn Fn() -> Result<Value, Status> + Send + Sync),
    },
    Transform(Transform<'a>),
    /// A change the server itself makes to a stored object: the strategy is not asked.
    Amend(Amendment<'a>),
}

/// An object that nests deeper than bodies may could be stored and never read again.
/// `managedFields` nest by some levels more than the fields they name.
pub(super) fn encode(object: &Value) -> Result<StoreEncoding, Status> {
    if height(object, MAX_DEPTH).is_none() {
        return Err(Status::bad_request(format!(
            "the object or its managedFields would nest deeper than {MAX_DEPTH} levels"
        )));
    }
    StoreEncoding::new(object).map_err(Status::internal_error)
}

/// What admission made of the body of a subresource, as the kind the subresource takes.
fn redecode(
    info: &ResourceInfo,
    subresource: Option<&str>,
    object: &Value,
    namespace: Option<&str>,
) -> Result<Value, Status> {
    let body = to_canonical_bytes(object);
    let form = info.form(subresource);
    let Decoded { mut object, .. } = decode_form(&form, &body, FieldValidation::Ignore)?;
    set_namespace(info, &mut object, namespace)?;
    Ok(object)
}

/// The subresources whose bodies name by their metadata the object they are about, as
/// a precondition. Any other body that is created loses what only the system sets.
const NAMING_SUBRESOURCES: [(&str, &str); 2] = [("pods", "binding"), ("serviceaccounts", "token")];

fn is_foreign(strategy: &dyn Strategy, subresource: Option<&str>) -> bool {
    subresource.is_some_and(|s| strategy.foreign_subresources().contains(&s))
}

/// What a write of a subresource that is a kind of its own answers with.
fn foreign_view(
    strategy: &dyn Strategy,
    subresource: Option<&str>,
    mut written: Written,
) -> Result<Written, Status> {
    if let Some(subresource) = subresource.filter(|_| is_foreign(strategy, subresource)) {
        let view = strategy
            .subresource_view(subresource, &parse_stored(&written.object)?)
            .ok_or_else(not_served)?;
        written.object = to_canonical_bytes(&view);
    }
    Ok(written)
}

/// The result with its object in the served version.
async fn served(strategy: &dyn Strategy, mut written: Written) -> Result<Written, Status> {
    if strategy.conversion().is_some() {
        written.object = convert::finish_one(strategy, written.object).await?;
    }
    Ok(written)
}

/// The bytes of an object that was not committed: no resource version.
fn uncommitted(mut object: Value) -> Bytes {
    set_meta(&mut object, "resourceVersion", None);
    to_canonical_bytes(&object)
}

fn conflict(resource: &GroupResource, name: &str) -> Status {
    Status::conflict(resource, name, MODIFIED)
}

fn name_mismatch(object: &Value, name: &str) -> Status {
    Status::bad_request(format!(
        "the name of the object ({}) does not match the name on the URL ({name})",
        meta_str(object, "name")
    ))
}

/// Reconciles the namespace in the path with the one in the object.
fn set_namespace(
    info: &ResourceInfo,
    object: &mut Value,
    namespace: Option<&str>,
) -> Result<(), Status> {
    if !info.namespaced {
        set_meta(object, "namespace", None);
        return Ok(());
    }
    let Some(namespace) = namespace else {
        return Err(Status::bad_request("namespace is required"));
    };
    let given = meta_str(object, "namespace");
    if given.is_empty() {
        set_meta(object, "namespace", Some(namespace.into()));
    } else if given != namespace {
        return Err(Status::bad_request(
            "the namespace of the provided object does not match the namespace sent on the \
             request",
        ));
    }
    Ok(())
}

/// Whether anything but type, metadata and status differs.
fn spec_differs(a: &Value, b: &Value) -> bool {
    const SKIP: [&str; 4] = ["apiVersion", "kind", "metadata", "status"];
    members(Some(a), &SKIP).ne(members(Some(b), &SKIP))
}

/// Replaces every top-level field of `object` except the listed ones with that of `old`.
/// What of the metadata a write of the status does not change, for the kinds of
/// [`status_keeps_meta`].
const STATUS_KEPT_META: [&str; 4] = ["labels", "annotations", "finalizers", "ownerReferences"];

/// The built-in kinds whose status is written by another party than their spec, as
/// group and resource. ServiceCIDR is one more; its strategy sees to it.
const STATUS_KEEPS_META: [(&str, &str); 10] = [
    (
        "admissionregistration.k8s.io",
        "validatingadmissionpolicies",
    ),
    ("apiregistration.k8s.io", "apiservices"),
    ("certificates.k8s.io", "podcertificaterequests"),
    ("flowcontrol.apiserver.k8s.io", "flowschemas"),
    (
        "flowcontrol.apiserver.k8s.io",
        "prioritylevelconfigurations",
    ),
    ("resource.k8s.io", "devicetaintrules"),
    ("resource.k8s.io", "resourceclaims"),
    ("storage.k8s.io", "csinodes"),
    ("storage.k8s.io", "volumeattachments"),
    ("storagemigration.k8s.io", "storageversionmigrations"),
];

/// Whether a write of the status leaves labels, annotations, finalizers and owners
/// as they are: for every custom resource and the built-in kinds upstream does so for.
fn status_keeps_meta(custom: bool, group: &str, resource: &str) -> bool {
    custom || STATUS_KEEPS_META.contains(&(group, resource))
}

/// Gives an object of a built-in kind that has no status the one its kind is always
/// served with: the fields that are serialised even when unset, and nothing reported.
fn fill_status(info: &ResourceInfo, object: &mut Value) {
    if info.is_custom() || !info.has_status() {
        return;
    }
    let field = info.schema().and_then(|schema| schema.field("status"));
    let Some(field) = field.filter(|field| field.default().is_some()) else {
        return;
    };
    if let Some(top) = object.as_object_mut()
        && top.get("status").is_none_or(Value::is_null)
    {
        top.insert("status".to_owned(), builtin_zero_object(field.schema()));
    }
}

fn prepare_for_create(ctx: &Context<'_>, object: &mut Value) {
    ctx.info.strategy.prepare_for_create(ctx, object);
    fill_status(ctx.info, object);
}

fn keep_only(object: &mut Value, old: &Value, writable: &[&str]) {
    let (Some(new), Some(old)) = (object.as_object_mut(), old.as_object()) else {
        return;
    };
    new.retain(|key, _| writable.contains(&key.as_str()));
    for (key, value) in old {
        if !writable.contains(&key.as_str()) {
            new.insert(key.clone(), value.clone());
        }
    }
}

impl Registry {
    /// Creates the object in `body`.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub async fn create(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        body: &[u8],
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_in(scope)?;
        if let Some(alias) = self.aliased(&scope.gvr) {
            let options = options.through(&scope.gvr);
            let (body, repeated) = alias.inward(body, &info.gvk, options.field_validation)?;
            let scope = alias.scope(scope);
            let mut written = Box::pin(self.create(user, &scope, &body, &options)).await?;
            written.warnings.extend(repeated);
            return Ok(alias.written(written));
        }
        if !info.has_verb("create") {
            return Err(Status::method_not_supported(
                &info.group_resource(),
                "create",
            ));
        }
        let decoded = decode(&info, body, options.field_validation)?;
        let written = self
            .create_decoded(
                &info,
                user,
                scope.namespace.as_deref(),
                decoded,
                false,
                options,
            )
            .await?;
        served(&*info.strategy, written).await
    }

    /// The object the operator wrote in a file, completed and checked as one that is
    /// created. It is not stored.
    pub(crate) fn complete_manifest(
        &self,
        resource: &GroupVersionResource,
        body: &[u8],
    ) -> Result<Value, Status> {
        let info = self.resource(resource)?;
        let Decoded { mut object, .. } = decode(&info, body, FieldValidation::Strict)?;
        let strategy = &*info.strategy;
        let ctx = Context {
            registry: self,
            info: &info,
            user: &system_user("manifests"),
            verb: "create",
            subresource: None,
            alias: None,
            now: now(),
        };
        prepare_for_create(&ctx, &mut object);
        let mut errors = objectmeta::validate(&object, info.namespaced, strategy.name_validator());
        errors.append(strategy.validate(&ctx, &object));
        if !errors.is_empty() {
            let name = meta_str(&object, "name");
            return Err(Status::invalid(&info.group_kind(), name, &errors));
        }
        strategy.canonicalize(&mut object);
        Ok(object)
    }

    async fn create_decoded(
        &self,
        info: &ResourceInfo,
        user: &UserInfo,
        namespace: Option<&str>,
        decoded: Decoded,
        managed: bool,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let Decoded {
            mut object,
            mut warnings,
        } = decoded;
        let strategy = &*info.strategy;
        let resource = info.group_resource();
        let ctx = Context {
            registry: self,
            info,
            user,
            verb: "create",
            alias: options.alias.as_ref(),
            subresource: None,
            now: now(),
        };
        set_namespace(info, &mut object, namespace)?;
        // Strategies derive content from the uid, so it is there before they prepare.
        set_meta(&mut object, "uid", Some(objectmeta::new_uid()?.into()));
        let prepare = |object: &mut Value| -> Result<(), Status> {
            for key in [
                "deletionTimestamp",
                "deletionGracePeriodSeconds",
                "selfLink",
            ] {
                set_meta(object, key, None);
            }
            if strategy.generation() != Generation::Untracked {
                set_meta(object, "generation", Some(1.into()));
            }
            strategy.begin(&ctx, object, None)?;
            prepare_for_create(&ctx, object);
            Ok(())
        };
        prepare(&mut object)?;

        let requested_name = meta_str(&object, "name").to_owned();
        let addressed = self.addressed(options)?;
        let addressed = addressed.as_deref().unwrap_or(info);
        let request = Request {
            registry: self,
            operation: Operation::Create,
            user,
            resource: &info.gvr,
            kind: &info.gvk,
            requested: (&addressed.gvk, &addressed.gvr),
            subresource: "",
            namespace: namespace.unwrap_or_default(),
            name: &requested_name,
            old_object: None,
            options: options.admission(),
            dry_run: options.dry_run,
        };
        let mut outcome = Outcome::default();
        if let Some(chain) = self.admission() {
            chain.admit(&request, &mut object, &mut outcome).await?;
            if outcome.mutated_externally {
                set_namespace(info, &mut object, namespace)?;
                prepare(&mut object)?;
            }
        }
        check_typed(&info.form(None), &object)?;
        let reviewed = settled_with(&mut object, |object| strategy.review(&ctx, object));
        if let Some(result) = reviewed.await? {
            if let Some(chain) = self.admission() {
                chain.validate(&request, &object, &mut outcome).await?;
            }
            result?;
            set_meta(&mut object, "uid", None);
            warnings.append(&mut outcome.warnings);
            return Ok(Written {
                object: to_canonical_bytes(&object),
                created: true,
                warnings,
                audit_annotations: outcome.audit_annotations,
            });
        }
        set_meta(
            &mut object,
            "creationTimestamp",
            Some(ctx.now.to_string().into()),
        );
        let base = meta_str(&object, "generateName").to_owned();
        let generate = meta_str(&object, "name").is_empty() && !base.is_empty();
        if generate {
            let name = objectmeta::generate_name(&base)?;
            set_meta(&mut object, "name", Some(name.into()));
            // What a strategy derives from the name waits for the generated one.
            prepare_for_create(&ctx, &mut object);
        }

        let mut errors = objectmeta::validate(&object, info.namespaced, strategy.name_validator());
        errors.append(settled(|| strategy.validate(&ctx, &object)).await?);
        errors.append(strategy.validate_api_name(meta_str(&object, "name")));
        if !errors.is_empty() {
            let name = if generate {
                ""
            } else {
                meta_str(&object, "name")
            };
            return Err(Status::invalid(&info.group_kind(), name, &errors));
        }
        warnings.append(&mut strategy.warnings(&ctx, &object, None));
        warnings.append(&mut node_labels::warnings(
            &info.group_resource(),
            &object,
            None,
        ));
        settled(|| strategy.admit(&ctx, &object, None)).await??;
        strategy.canonicalize(&mut object);
        if !managed {
            let ownership = Ownership::new(info, None);
            let fields = ownership.manager(info, None);
            object = fields
                .update(None, object, options.manager(), ctx.now)
                .object;
        }
        if let Some(chain) = self.admission() {
            chain.validate(&request, &object, &mut outcome).await?;
        }
        warnings.append(&mut outcome.warnings);
        let audit_annotations = std::mem::take(&mut outcome.audit_annotations);
        if !meta_str(&object, "resourceVersion").is_empty() {
            return Err(Status::bad_request(
                "resourceVersion should not be set on objects to be created",
            ));
        }

        // Uniqueness of a name, generated or not, rests on the store's check alone.
        let mut lost = None;
        for attempt in 1..=GENERATE_NAME_ATTEMPTS {
            let effects = strategy.side_effects(&ctx, Some(&object), None)?;
            let stored = effects.object.as_ref().unwrap_or(&object);
            let name = meta_str(&object, "name").to_owned();
            let key = info.key(namespace, &name);
            let exists = || {
                if generate {
                    Status::generate_name_conflict(&resource, &name, 1)
                } else {
                    Status::already_exists(&resource, &name)
                }
            };
            let converted = convert::storage(strategy, stored).await?;
            let stored = converted.as_ref().unwrap_or(stored);
            if options.dry_run {
                if self.store().get(&key).is_some() {
                    return Err(exists());
                }
                return Ok(Written {
                    object: uncommitted(stored.clone()),
                    created: true,
                    warnings,
                    audit_annotations,
                });
            }
            let encoding = encode(stored)?;
            let put = Op::Put {
                key,
                value: encoding.bytes.clone(),
                revision_at: Some(encoding.rv_offset),
                expect: Expect::Absent,
                ttl: strategy.ttl(),
            };
            let mut ops = vec![put];
            ops.extend(effects.ops);
            let own = ops.len();
            ops.extend(outcome.staged.ops());
            limits::in_time()?;
            match self.commit(ops).await {
                Ok(revision) => {
                    return Ok(Written {
                        object: encoding.with_revision(revision),
                        created: true,
                        warnings,
                        audit_annotations,
                    });
                }
                Err(TxnError::Conflict { op, .. }) if op >= own => {
                    lost = outcome.staged.lost(op - own);
                    if let Some(chain) = self.admission() {
                        chain.restage(&request, &object, &mut outcome).await?;
                    }
                }
                Err(TxnError::Conflict { op: 1.., .. }) => {}
                Err(TxnError::Conflict { .. }) if generate && attempt < GENERATE_NAME_ATTEMPTS => {
                    let name = objectmeta::generate_name(&base)?;
                    set_meta(&mut object, "name", Some(name.into()));
                    prepare_for_create(&ctx, &mut object);
                    strategy.canonicalize(&mut object);
                }
                Err(TxnError::Conflict { .. }) => return Err(exists()),
                Err(error) => return Err(store_error(&error)),
            }
        }
        Err(lost.unwrap_or_else(|| {
            Status::internal_error("the object could not be created: too many concurrent writers")
        }))
    }

    /// Replaces the object, or the part of it the subresource in `target` owns, with
    /// `body`.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub async fn update(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        body: &[u8],
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_of(target)?;
        if let Some(alias) = self.aliased(&target.gvr) {
            let options = options.through(&target.gvr);
            let (body, repeated) = alias.inward(body, &info.gvk, options.field_validation)?;
            let target = alias.target(target);
            let mut written = Box::pin(self.update(user, &target, &body, &options)).await?;
            written.warnings.extend(repeated);
            return Ok(alias.written(written));
        }
        let subresource = target.subresource.as_deref();
        let form = info.form(subresource);
        let read = || decode_form(&form, body, options.field_validation);
        let Decoded { object, warnings } = read()?;
        let source = Source::Replace {
            object: Some(object),
            again: &|| read().map(|decoded| decoded.object),
        };
        let mut written = self
            .write(&info, user, target, source, options, None)
            .await?;
        written.warnings.extend(warnings);
        let written = served(&*info.strategy, written).await?;
        foreign_view(&*info.strategy, subresource, written)
    }

    /// Checks an update as [`Self::update`] does and, in place of committing it, adds it to
    /// `staged`: it then happens with the write `staged` belongs to, or not at all.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub(crate) async fn stage_update(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        body: &[u8],
        staged: &mut Staged,
    ) -> Result<(), Status> {
        let options = WriteOptions::default();
        let info = self.resource_of(target)?;
        let form = info.form(target.subresource.as_deref());
        let read = || decode_form(&form, body, options.field_validation);
        let source = Source::Replace {
            object: Some(read()?.object),
            again: &|| read().map(|decoded| decoded.object),
        };
        self.write(&info, user, target, source, &options, Some(staged))
            .await
            .map(drop)
    }

    /// The resource the request names, when its objects are those of another one.
    fn addressed(&self, options: &WriteOptions) -> Result<Option<Arc<ResourceInfo>>, Status> {
        options
            .alias
            .as_ref()
            .map(|gvr| self.resource(gvr))
            .transpose()
    }

    /// Creates a subresource of an existing object (`binding`, `eviction`) and returns
    /// what the subresource answers.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub async fn create_subresource(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        body: &[u8],
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_of(target)?;
        let subresource = target
            .subresource
            .as_deref()
            .filter(|subresource| info.subresources.contains(subresource))
            .ok_or_else(not_served)?;
        let namespace = target.namespace.as_deref();
        let ctx = Context {
            registry: self,
            info: &info,
            user,
            verb: "create",
            alias: options.alias.as_ref(),
            subresource: Some(subresource),
            now: now(),
        };
        let form = info.form(Some(subresource));
        let Decoded {
            object: mut body,
            mut warnings,
        } = decode_form(&form, body, options.field_validation)?;
        if !NAMING_SUBRESOURCES.contains(&(info.gvr.resource.as_str(), subresource)) {
            for key in [
                "uid",
                "creationTimestamp",
                "deletionTimestamp",
                "deletionGracePeriodSeconds",
                "selfLink",
            ] {
                set_meta(&mut body, key, None);
            }
        }
        set_namespace(&info, &mut body, namespace)?;
        let mut outcome = Outcome::default();
        if let Some(chain) = self.admission() {
            let request = Request {
                registry: self,
                operation: Operation::Create,
                user,
                resource: &info.gvr,
                kind: form.kind,
                requested: (form.kind, &info.gvr),
                subresource,
                namespace: namespace.unwrap_or_default(),
                name: &target.name,
                old_object: None,
                options: options.admission(),
                dry_run: options.dry_run,
            };
            chain.admit(&request, &mut body, &mut outcome).await?;
            if outcome.mutated_externally {
                body = redecode(&info, Some(subresource), &body, namespace)?;
            }
            check_typed(&form, &body)?;
            chain.validate(&request, &body, &mut outcome).await?;
        }
        limits::in_time()?;
        warnings.append(&mut outcome.warnings);
        let created = info
            .strategy
            .create_subresource(&ctx, target, body, options)
            .ok_or_else(not_served)?
            .await?;
        Ok(Written {
            object: to_canonical_bytes(&created),
            created: true,
            warnings,
            audit_annotations: outcome.audit_annotations,
        })
    }

    /// Replaces the object with what `transform` makes of its current state, retrying
    /// when another writer gets in between. This is the seam patch and apply plug into.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive.
    pub(super) async fn transform(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        transform: Transform<'_>,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_of(target)?;
        let written = self
            .write(
                &info,
                user,
                target,
                Source::Transform(transform),
                options,
                None,
            )
            .await?;
        let written = served(&*info.strategy, written).await?;
        foreign_view(&*info.strategy, target.subresource.as_deref(), written)
    }

    /// Replaces the stored object with what `amendment` makes of it, past the strategy:
    /// for changes a subresource handler has already checked itself (`binding`).
    pub(super) async fn amend(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        amendment: Amendment<'_>,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_of(target)?;
        let written = self
            .write(&info, user, target, Source::Amend(amendment), options, None)
            .await?;
        served(&*info.strategy, written).await
    }

    /// A write that makes the object it names is a create, whatever verb asked for it,
    /// and needs the right to create as well.
    async fn may_create(
        &self,
        gvr: &GroupVersionResource,
        user: &UserInfo,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<(), Status> {
        let attributes = Attributes {
            user,
            verb: "create",
            is_resource_request: true,
            path: "",
            namespace: namespace.unwrap_or_default(),
            api_group: gvr.group.as_str(),
            api_version: gvr.version.as_str(),
            resource: gvr.resource.as_str(),
            subresource: "",
            name,
            field_selector: "",
            label_selector: "",
        };
        let authorizer = self.authorizer();
        let authorization = settled(|| authorizer.authorize(&attributes)).await?;
        if authorization.is_allowed() {
            return Ok(());
        }
        let message = forbidden_message(&attributes, &authorization.reason);
        Err(Status::forbidden(&gvr.group_resource(), name, message))
    }

    async fn write(
        &self,
        info: &ResourceInfo,
        user: &UserInfo,
        target: &ResourceRef,
        mut source: Source<'_>,
        options: &WriteOptions,
        mut staged: Option<&mut Staged>,
    ) -> Result<Written, Status> {
        let strategy = &*info.strategy;
        let resource = info.group_resource();
        let name = target.name.as_str();
        let namespace = target.namespace.as_deref();
        let amend = matches!(source, Source::Amend(_));
        let subresource = target.subresource.as_deref().filter(|_| !amend);
        let key = info.key(namespace, name);
        let addressed = self.addressed(options)?;
        let addressed = addressed.as_deref().unwrap_or(info);
        let foreign = subresource.filter(|_| is_foreign(strategy, subresource));
        let form = info.form(subresource);
        // The object as the subresource shows it, if that is a kind of its own.
        let shown = |object: &Value| -> Result<Option<Value>, Status> {
            let view = |name| strategy.subresource_view(name, object);
            foreign
                .map(|name| view(name).ok_or_else(not_served))
                .transpose()
        };
        let ctx = Context {
            registry: self,
            info,
            user,
            verb: if matches!(source, Source::Transform(_)) {
                "patch"
            } else {
                "update"
            },
            alias: options.alias.as_ref(),
            subresource,
            now: now(),
        };

        let mut lost = None;
        for _ in 0..UPDATE_ATTEMPTS {
            let Some(current) = self.store().get(&key) else {
                return match source {
                    Source::Replace { object, again }
                        if strategy.allow_create_on_update()
                            && subresource.is_none()
                            && staged.is_none() =>
                    {
                        let object = object.map_or_else(again, Ok)?;
                        if meta_str(&object, "name") != name {
                            return Err(name_mismatch(&object, name));
                        }
                        self.may_create(&addressed.gvr, user, namespace, name)
                            .await?;
                        let decoded = Decoded {
                            object,
                            warnings: Vec::new(),
                        };
                        Box::pin(
                            self.create_decoded(info, user, namespace, decoded, false, options),
                        )
                        .await
                    }
                    // A patch that makes an object out of nothing is an apply.
                    Source::Transform(transform) if subresource.is_none() => {
                        let created = transform(None)?;
                        self.may_create(&addressed.gvr, user, namespace, name)
                            .await?;
                        if meta_str(&created.object, "name") != name {
                            return Err(name_mismatch(&created.object, name));
                        }
                        let body =
                            serde_json::to_vec(&created.object).map_err(Status::internal_error)?;
                        let managed = created.managed;
                        drop(created);
                        let decoded = decode(info, &body, options.field_validation)?;
                        Box::pin(
                            self.create_decoded(info, user, namespace, decoded, managed, options),
                        )
                        .await
                    }
                    _ => Err(Status::not_found(&resource, name)),
                };
            };
            let old = convert::served(strategy, &current.bytes).await?;
            let mut warnings = Vec::new();
            let mut managed = false;
            let (mut object, conditional) = match &mut source {
                Source::Replace { object, again } => {
                    let object = object.take().map_or_else(*again, Ok)?;
                    let version = meta_str(&object, "resourceVersion");
                    let conditional = !version.is_empty() && version != "0";
                    (object, conditional)
                }
                Source::Amend(amendment) => (amendment(&old)?, false),
                Source::Transform(transform) => {
                    let view = shown(&old)?;
                    let patched = transform(Some(view.as_ref().unwrap_or(&old)))?;
                    managed = patched.managed && foreign.is_none();
                    let body =
                        serde_json::to_vec(&patched.object).map_err(Status::internal_error)?;
                    drop(patched);
                    let decoded = decode_form(&form, &body, options.field_validation)?;
                    warnings = decoded.warnings;
                    (decoded.object, false)
                }
            };

            if meta_str(&object, "name") != name {
                return Err(name_mismatch(&object, name));
            }
            set_namespace(info, &mut object, namespace)?;
            let version = meta_str(&object, "resourceVersion");
            if !version.is_empty()
                && version != "0"
                && parse_resource_version(version)? != current.mod_revision
            {
                return Err(conflict(&resource, name));
            }
            let (uid, old_uid) = (meta_str(&object, "uid"), meta_str(&old, "uid"));
            if !uid.is_empty() && uid != old_uid {
                return Err(Status::conflict(
                    &resource,
                    name,
                    format_args!(
                        "Precondition failed: UID in precondition: {uid}, UID in object meta: \
                         {old_uid}"
                    ),
                ));
            }

            let prepare = |mut object: Value| -> Result<Value, Status> {
                match subresource {
                    None if amend => {}
                    None if info.has_status() => {
                        if let Some(top) = object.as_object_mut() {
                            match old.get("status") {
                                Some(status) => top.insert("status".to_owned(), status.clone()),
                                None => top.remove("status"),
                            };
                        }
                    }
                    None => {}
                    Some("status") if info.has_status() => {
                        keep_only(&mut object, &old, &["metadata", "status"]);
                        let gvr = &info.gvr;
                        let custom = info.is_custom();
                        if status_keeps_meta(custom, gvr.group.as_str(), gvr.resource.as_str()) {
                            for field in STATUS_KEPT_META {
                                copy_meta(&mut object, &old, field);
                            }
                        }
                    }
                    Some(other) => {
                        object = strategy
                            .update_subresource(other, object, &old)
                            .ok_or_else(not_served)?;
                    }
                }

                copy_meta(&mut object, &old, "generation");
                if !amend {
                    strategy.begin(&ctx, &mut object, Some(&old))?;
                    strategy.prepare_for_update(&ctx, &mut object, &old);
                    fill_status(info, &mut object);
                }
                if meta_str(&object, "uid").is_empty() {
                    copy_meta(&mut object, &old, "uid");
                }
                for key in ["creationTimestamp", "deletionTimestamp"] {
                    if metadata(&old).contains_key(key) {
                        copy_meta(&mut object, &old, key);
                    }
                }
                if !metadata(&object).contains_key("deletionGracePeriodSeconds") {
                    copy_meta(&mut object, &old, "deletionGracePeriodSeconds");
                }
                set_meta(&mut object, "selfLink", None);
                Ok(object)
            };
            let old_view = shown(&old)?;
            // Admission is asked about the body: what a subresource that is a kind of its
            // own makes of the object follows from what admission makes of the body.
            if foreign.is_none() {
                object = prepare(object)?;
            }

            let request = Request {
                registry: self,
                operation: Operation::Update,
                user,
                resource: &info.gvr,
                kind: form.kind,
                requested: if foreign.is_some() {
                    (form.kind, &info.gvr)
                } else {
                    (&addressed.gvk, &addressed.gvr)
                },
                subresource: subresource.unwrap_or_default(),
                namespace: namespace.unwrap_or_default(),
                name,
                old_object: Some(old_view.as_ref().unwrap_or(&old)),
                options: options.admission(),
                dry_run: options.dry_run,
            };
            let mut outcome = Outcome::default();
            if let Some(chain) = self.admission() {
                chain.admit(&request, &mut object, &mut outcome).await?;
                if outcome.mutated_externally {
                    object = match foreign {
                        Some(_) => redecode(info, foreign, &object, namespace)?,
                        None => prepare(object)?,
                    };
                }
            }
            if foreign.is_some() {
                object = prepare(object)?;
            }
            if strategy.generation() == Generation::Spec
                && !amend
                && (subresource.is_none() || foreign.is_some())
                && spec_differs(&object, &old)
            {
                let generation = metadata(&old)
                    .get("generation")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                set_meta(&mut object, "generation", Some((generation + 1).into()));
            }

            if !amend {
                check_typed(&info.form(None), &object)?;
            }
            let mut errors =
                objectmeta::validate(&object, info.namespaced, strategy.name_validator());
            errors.append(objectmeta::validate_update(&object, &old));
            if !amend {
                let judged = settled(|| strategy.validate_update(&ctx, &object, &old));
                errors.append(judged.await?);
            }
            if !errors.is_empty() {
                return Err(Status::invalid(&info.group_kind(), name, &errors));
            }
            if !amend {
                warnings.append(&mut strategy.warnings(&ctx, &object, Some(&old)));
                warnings.append(&mut node_labels::warnings(
                    &info.group_resource(),
                    &object,
                    Some(&old),
                ));
                settled(|| strategy.admit(&ctx, &object, Some(&old))).await??;
                strategy.canonicalize(&mut object);
            }
            if let Some(chain) = self.admission() {
                let view = shown(&object)?;
                let judged = view.as_ref().unwrap_or(&object);
                chain.validate(&request, judged, &mut outcome).await?;
            }
            warnings.append(&mut outcome.warnings);
            let audit_annotations = outcome.audit_annotations;
            let charges = outcome.staged;

            // Removing the last finalizer of an object that is waiting to go completes
            // its deletion.
            // An object deleted without a grace period of its own was held back by its
            // strategy, and goes once the strategy holds it no longer.
            let grace = metadata(&old).get("deletionGracePeriodSeconds");
            let released = || match grace.map(Value::as_i64) {
                Some(seconds) => seconds == Some(0),
                None => matches!(strategy.begin_delete(&mut object.clone()), Ok(false)),
            };
            let finished = is_deleting(&old) && finalizers(&object).is_empty() && released();
            let effects =
                strategy.side_effects(&ctx, (!finished).then_some(&object), Some(&old))?;
            if let Some(replaced) = effects.object {
                object = replaced;
            }
            if !managed {
                let ownership = Ownership::new(info, subresource);
                let fields = ownership.manager(info, subresource);
                object = fields
                    .update(Some(&old), object, options.manager(), ctx.now)
                    .object;
            }
            // A write that changes nothing is not one: the revision stays. Unless what is
            // stored is sealed with a former key: then the write is there to replace it.
            let stale = !options.dry_run && self.inner.store.is_stale(&key);
            if !stale && same_content(&object, &old) {
                return Ok(Written {
                    object: current.bytes,
                    created: false,
                    warnings,
                    audit_annotations,
                });
            }
            let converted = convert::storage(strategy, &object).await?;
            let encoding = encode(converted.as_ref().unwrap_or(&object))?;
            if options.dry_run {
                return Ok(Written {
                    object: encoding.with_revision(current.mod_revision),
                    created: false,
                    warnings,
                    audit_annotations,
                });
            }
            let expect = Expect::ModRevision(current.mod_revision);
            let op = if finished {
                Op::Delete {
                    key: key.clone(),
                    last: Some(encoding.bytes.clone()),
                    revision_at: Some(encoding.rv_offset),
                    expect,
                }
            } else {
                Op::Put {
                    key: key.clone(),
                    value: encoding.bytes.clone(),
                    revision_at: Some(encoding.rv_offset),
                    expect,
                    ttl: strategy.ttl(),
                }
            };
            let mut ops = vec![op];
            ops.extend(effects.ops);
            if let Some(staged) = staged.as_deref_mut() {
                let lost = conflict(&resource, name);
                let ops = ops.into_iter().map(|op| StagedOp {
                    op,
                    lost: lost.clone(),
                });
                staged.0.extend(ops.chain(charges.0));
                return Ok(Written {
                    object: encoding.with_revision(current.mod_revision),
                    created: false,
                    warnings,
                    audit_annotations,
                });
            }
            let own = ops.len();
            ops.extend(charges.ops());
            limits::in_time()?;
            match self.commit(ops).await {
                Ok(revision) => {
                    return Ok(Written {
                        object: encoding.with_revision(revision),
                        created: false,
                        warnings,
                        audit_annotations,
                    });
                }
                // The plugin that staged the write decides again, by what is there now.
                Err(TxnError::Conflict { op, .. }) if op >= own => lost = charges.lost(op - own),
                Err(TxnError::Conflict { op: 1.., .. }) => {}
                Err(TxnError::Conflict { .. }) if conditional => {
                    return Err(conflict(&resource, name));
                }
                Err(TxnError::Conflict { .. }) => {}
                Err(error) => return Err(store_error(&error)),
            }
        }
        Err(lost.unwrap_or_else(|| conflict(&resource, name)))
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::schema::Tables;

    use super::*;

    #[test]
    fn a_status_write_keeps_the_metadata_of_the_kinds_upstream_keeps_it_for() {
        for (group, resource) in STATUS_KEEPS_META {
            assert!(status_keeps_meta(false, group, resource));
            let status = format!("{resource}/status");
            let mut has_status = false;
            for served in Tables::builtin().groups() {
                if served.name() != group {
                    continue;
                }
                for version in served.versions() {
                    for found in version.resources() {
                        if found.name() == resource {
                            has_status |= found.subresources().any(|sub| sub.name() == status);
                        }
                    }
                }
            }
            assert!(has_status, "{group}/{resource} has no status to write");
        }
        assert!(status_keeps_meta(true, "example.com", "widgets"));
        for (group, resource) in [
            ("", "pods"),
            ("", "nodes"),
            ("apps", "deployments"),
            ("batch", "jobs"),
            ("apiextensions.k8s.io", "customresourcedefinitions"),
        ] {
            assert!(!status_keeps_meta(false, group, resource), "{resource}");
        }
    }
}
