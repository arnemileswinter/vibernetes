use std::borrow::Cow;
use std::collections::BTreeSet;

use bytes::Bytes;
use serde::Deserialize;
use serde::de::IgnoredAny;
use v8s_api::meta::validation::ValidateNameFn;
use v8s_api::status::Status;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::{Map, Value};
use v8s_crypto::csr::CertificateRequest;
use v8s_store::{Expect, Op, Range};

use super::access::{at, child_mut, field, int, list, list_mut, set, string, strings};
use super::{
    AGE_COLUMN, Column, Context, Effects, Generation, NAME_COLUMN, Strategy, signername, x509,
};
use crate::pki::{RequestError, request_der};
use crate::registry::parse_stored;
use crate::registry::write::encode;

/// Requests one user may have that wait for a decision, for up to a day. Whoever has a join
/// token may file them.
const MAX_UNDECIDED: usize = 256;
/// Requests one user may have at all. A machine that is denied a name asks every few
/// seconds, and that must not hold up the others with its token: a new request takes the
/// place of the oldest denied one.
const MAX_REQUESTS: usize = 8192;
/// Denied requests deleted at most with one new one, and the bytes after which no other
/// one is added: all of them have to fit into the transaction of the new one.
const DELETED_AT_ONCE: usize = 64;
const DELETED_BYTES: usize = 512 << 10;
const LEGACY_UNKNOWN_SIGNER: &str = "kubernetes.io/legacy-unknown";
const APPROVED: &str = "Approved";
const DENIED: &str = "Denied";
const FAILED: &str = "Failed";
const TRUE_ONLY: [&str; 1] = ["True"];
const STATUSES: [&str; 3] = ["False", "True", "Unknown"];
const USAGES: [&str; 23] = [
    "any",
    "cert sign",
    "client auth",
    "code signing",
    "content commitment",
    "crl sign",
    "data encipherment",
    "decipher only",
    "digital signature",
    "email protection",
    "encipher only",
    "ipsec end system",
    "ipsec tunnel",
    "ipsec user",
    "key agreement",
    "key encipherment",
    "microsoft sgc",
    "netscape sgc",
    "ocsp signing",
    "s/mime",
    "server auth",
    "signing",
    "timestamping",
];

const ML_DSA_REFUSED: [&str; 5] = [
    "data encipherment",
    "decipher only",
    "encipher only",
    "key agreement",
    "key encipherment",
];
const ML_DSA_SIGNING: [&str; 4] = [
    "cert sign",
    "content commitment",
    "crl sign",
    "digital signature",
];

pub struct CertificateSigningRequest;

/// What an update may do, and what it keeps accepting because the stored object already
/// has it.
#[derive(Default)]
struct Options {
    allow_setting_approval_conditions: bool,
    allow_setting_certificate: bool,
    allow_legacy_signer_name: bool,
    allow_duplicate_condition_types: bool,
    allow_empty_condition_type: bool,
    allow_arbitrary_certificate: bool,
    allow_unknown_usages: bool,
    allow_duplicate_usages: bool,
}

fn any_name(_name: &str, _prefix: bool) -> Vec<String> {
    Vec::new()
}

fn spec_str<'a>(object: &'a Value, key: &str) -> &'a str {
    field(object, "spec").map_or("", |spec| string(spec, key))
}

fn usages(object: &Value) -> impl Iterator<Item = &str> + Clone {
    field(object, "spec")
        .map(|spec| strings(spec, "usages"))
        .into_iter()
        .flatten()
}

fn conditions(object: &Value) -> &[Value] {
    field(object, "status")
        .map(|status| list(status, "conditions"))
        .unwrap_or_default()
}

fn conditions_of<'a>(object: &'a Value, kind: &str) -> Vec<&'a Value> {
    conditions(object)
        .iter()
        .filter(|c| string(c, "type") == kind)
        .collect()
}

fn certificate(object: &Value) -> &str {
    field(object, "status").map_or("", |status| string(status, "certificate"))
}

fn has_duplicates<'a>(values: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    values.into_iter().any(|value| !seen.insert(value))
}

/// The PEM request, if the holder of its key made it, or why it cannot be used.
fn request(encoded: &str) -> Result<CertificateRequest, String> {
    use base64::Engine;
    let pem = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    // Clients read the first block of a document, whatever its type; it has to be the
    // request that is signed.
    match (x509::decode(&pem), request_der(pem.as_bytes())) {
        (Some((block, _)), Ok(der)) if block.der.as_slice() == &*der => {
            CertificateRequest::from_der(&der).map_err(|error| error.to_string())
        }
        _ => Err(RequestError::NotPem.to_string()),
    }
}

/// An ML-DSA key signs and does nothing else (RFC 9881, section 5).
fn validate_ml_dsa_usages(object: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, usage) in usages(object).enumerate() {
        if ML_DSA_REFUSED.contains(&usage) {
            errors.push(Error::invalid(
                &path.index(i),
                usage,
                format!(
                    "When using ML-DSA keys, the usages [{}] are not allowed",
                    ML_DSA_REFUSED.join(" ")
                ),
            ));
        }
    }
    if !usages(object).any(|usage| ML_DSA_SIGNING.contains(&usage)) {
        errors.push(Error::invalid(
            path,
            BadValue::Json(usages(object).collect()),
            format!(
                "When using ML-DSA keys, at least one of [{}] usages are required",
                ML_DSA_SIGNING.join(" ")
            ),
        ));
    }
    errors
}

/// Why the PEM certificate chain in `status.certificate` cannot be used.
fn certificate_error(encoded: &str) -> Option<String> {
    use base64::Engine;
    if encoded.is_empty() {
        return None;
    }
    let pem = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    let mut rest = pem.as_str();
    let mut blocks = 0;
    while let Some((block, after)) = x509::decode(rest) {
        if block.kind != x509::CERTIFICATE {
            return Some(format!(
                "only CERTIFICATE PEM blocks are allowed, found {:?}",
                block.kind
            ));
        }
        if block.has_headers {
            return Some("no PEM block headers are permitted".to_owned());
        }
        if x509::certificate(&block.der).is_none() {
            return Some("x509: malformed certificate".to_owned());
        }
        blocks += 1;
        rest = after;
    }
    (blocks == 0).then(|| "must contain at least one CERTIFICATE PEM block".to_owned())
}

fn validate_conditions(object: &Value, options: &Options) -> ErrorList {
    let path = Path::new("status").child("conditions");
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, condition) in conditions(object).iter().enumerate() {
        let kind = string(condition, "type");
        if !options.allow_empty_condition_type && kind.is_empty() {
            errors.push(Error::required(&path.index(i).child("type"), ""));
        }
        let allowed: &[&str] = if [APPROVED, DENIED, FAILED].contains(&kind) {
            &TRUE_ONLY
        } else {
            &STATUSES
        };
        let status_path = path.index(i).child("status");
        match string(condition, "status") {
            "" => errors.push(Error::required(&status_path, "")),
            status if !allowed.contains(&status) => {
                errors.push(Error::not_supported(&status_path, status, allowed));
            }
            _ => {}
        }
        if !options.allow_duplicate_condition_types && !seen.insert(kind) {
            errors.push(Error::duplicate(&path.index(i).child("type"), kind));
        }
    }
    errors
}

/// A request is approved or denied, never both. A stored request that is both stays
/// acceptable as long as it stays both.
fn validate_decision(object: &Value, old: Option<&Value>) -> ErrorList {
    let decided =
        |object: &Value| [APPROVED, DENIED].map(|kind| !conditions_of(object, kind).is_empty());
    let now = decided(object);
    if now != [true, true] || old.is_some_and(|old| decided(old) == now) {
        return ErrorList::new();
    }
    Error::invalid(
        &Path::new("status").child("conditions"),
        "{conditions[{\"type\": \"Approved\"}], conditions[{\"type\": \"Denied\"}]}",
        "must specify at most one of: conditions[{\"type\": \"Approved\"}], \
         conditions[{\"type\": \"Denied\"}]",
    )
    .into()
}

fn validate(object: &Value, options: &Options) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let encoded = spec_str(object, "request");
    let request = request(encoded);
    if let Err(error) = &request {
        errors.push(Error::invalid(
            &path.child("request"),
            encoded,
            error.as_str(),
        ));
    }
    let usages_path = path.child("usages");
    if usages(object).next().is_none() {
        errors.push(Error::required(&usages_path, ""));
    }
    if !options.allow_unknown_usages {
        for (i, usage) in usages(object).enumerate() {
            if !USAGES.contains(&usage) {
                errors.push(Error::not_supported(&usages_path.index(i), usage, &USAGES));
            }
        }
    }
    if !options.allow_duplicate_usages {
        let mut seen = BTreeSet::new();
        for (i, usage) in usages(object).enumerate() {
            if !seen.insert(usage) {
                errors.push(Error::duplicate(&usages_path.index(i), usage));
            }
        }
    }
    if request.is_ok_and(|request| request.is_ml_dsa()) {
        errors.append(validate_ml_dsa_usages(object, &usages_path));
    }
    let signer = spec_str(object, "signerName");
    let signer_path = path.child("signerName");
    if !options.allow_legacy_signer_name && signer == LEGACY_UNKNOWN_SIGNER {
        errors.push(Error::invalid(
            &signer_path,
            signer,
            "the legacy signerName is not allowed via this API version",
        ));
    } else {
        errors.append(signername::validate(&signer_path, signer));
    }
    if let Some(seconds) = field(object, "spec").and_then(|spec| int(spec, "expirationSeconds"))
        && seconds < 600
    {
        errors.push(Error::invalid(
            &path.child("expirationSeconds"),
            seconds,
            "may not specify a duration less than 600 seconds (10 minutes)",
        ));
    }
    errors.append(validate_conditions(object, options));
    if !options.allow_arbitrary_certificate
        && let Some(error) = certificate_error(certificate(object))
    {
        errors.push(Error::invalid(
            &Path::new("status").child("certificate"),
            "<certificate data>",
            error,
        ));
    }
    errors
}

fn options_from(object: &Value, old: &Value) -> Options {
    Options {
        allow_legacy_signer_name: spec_str(old, "signerName") == LEGACY_UNKNOWN_SIGNER,
        allow_duplicate_condition_types: has_duplicates(
            conditions(old).iter().map(|c| string(c, "type")),
        ),
        allow_empty_condition_type: conditions(old).iter().any(|c| string(c, "type").is_empty()),
        allow_arbitrary_certificate: certificate(object) == certificate(old)
            || certificate_error(certificate(old)).is_some(),
        allow_unknown_usages: usages(old).any(|usage| !USAGES.contains(&usage)),
        allow_duplicate_usages: has_duplicates(usages(old)),
        ..Options::default()
    }
}

fn validate_update(object: &Value, old: &Value, options: &Options) -> ErrorList {
    let mut errors = validate(object, options);
    errors.append(validate_decision(object, Some(old)));
    let conditions_path = Path::new("status").child("conditions");
    let count = |object, kind| conditions_of(object, kind).len();
    for kind in [APPROVED, DENIED, FAILED] {
        if count(object, kind) < count(old, kind) {
            errors.push(Error::forbidden(
                &conditions_path,
                format!("updates may not remove a condition of type {kind:?}"),
            ));
        }
    }
    if !options.allow_setting_approval_conditions {
        for kind in [APPROVED, DENIED] {
            if count(object, kind) > count(old, kind) {
                errors.push(Error::forbidden(
                    &conditions_path,
                    format!("updates may not add a condition of type {kind:?}"),
                ));
            }
        }
    }
    if certificate(object) != certificate(old) {
        let path = Path::new("status").child("certificate");
        if !options.allow_setting_certificate {
            errors.push(Error::forbidden(
                &path,
                "updates may not set certificate content",
            ));
        } else if !certificate(old).is_empty() {
            errors.push(Error::forbidden(
                &path,
                "updates may not modify existing certificate content",
            ));
        }
    }
    errors
}

/// Puts the stored approval and denial conditions back in place of the new ones when
/// there are as many of them: the status subresource cannot rewrite a decision.
fn preserve_condition_instances(object: &mut Value, old: &Value, kind: &str) {
    let stored = conditions_of(old, kind);
    let Some(status) = object.get_mut("status") else {
        return;
    };
    let new: Vec<&mut Value> = list_mut(status, "conditions")
        .iter_mut()
        .filter(|c| string(c, "type") == kind)
        .collect();
    if new.len() == stored.len() {
        for (new, stored) in new.into_iter().zip(stored) {
            *new = stored.clone();
        }
    }
}

fn populate_condition_timestamps(object: &mut Value, old: &Value, now: &str) {
    let Some(status) = object.get_mut("status") else {
        return;
    };
    for condition in list_mut(status, "conditions") {
        if field(condition, "lastUpdateTime").is_none() {
            set(condition, "lastUpdateTime", now);
        }
        if field(condition, "lastTransitionTime").is_none() {
            let transition = conditions(old)
                .iter()
                .find(|stored| {
                    string(stored, "type") == string(condition, "type")
                        && string(stored, "status") == string(condition, "status")
                        && field(stored, "lastTransitionTime").is_some()
                })
                .map_or(now, |stored| string(stored, "lastTransitionTime"))
                .to_owned();
            set(condition, "lastTransitionTime", transition);
        }
    }
}

fn copy_field(object: &mut Value, old: &Value, key: &str) {
    if let Some(top) = object.as_object_mut() {
        match old.get(key) {
            Some(value) => top.insert(key.to_owned(), value.clone()),
            None => top.remove(key),
        };
    }
}

/// What the bounds on the requests of one user look at.
#[derive(Deserialize)]
struct Filed<'a> {
    #[serde(default)]
    metadata: FiledMeta,
    #[serde(borrow, default)]
    spec: FiledSpec<'a>,
    #[serde(borrow, default)]
    status: FiledStatus<'a>,
}

#[derive(Deserialize, Default)]
struct FiledMeta {
    #[serde(default)]
    finalizers: Option<Vec<IgnoredAny>>,
}

#[derive(Deserialize, Default)]
struct FiledSpec<'a> {
    #[serde(borrow, default)]
    username: Cow<'a, str>,
}

#[derive(Deserialize, Default)]
struct FiledStatus<'a> {
    #[serde(default)]
    certificate: Option<IgnoredAny>,
    #[serde(borrow, default)]
    conditions: Option<Vec<FiledCondition<'a>>>,
}

#[derive(Deserialize)]
struct FiledCondition<'a> {
    #[serde(borrow, default, rename = "type")]
    kind: Cow<'a, str>,
}

/// The requests of one user that are stored.
#[derive(Default)]
struct Requests {
    all: usize,
    undecided: usize,
    /// Those that were denied and that no finalizer holds: the revision each was made at,
    /// and its key.
    denied: Vec<(u64, Bytes)>,
}

impl Requests {
    fn of_requester(ctx: &Context<'_>) -> Result<Self, Status> {
        let stored = ctx
            .registry
            .store()
            .range(Range {
                prefix: &ctx.info.prefix(None),
                ..Range::default()
            })
            .map_err(Status::internal_error)?;
        let mut requests = Self::default();
        for item in stored.items {
            let Ok(filed) = serde_json::from_slice::<Filed<'_>>(&item.value.bytes) else {
                continue;
            };
            if filed.spec.username != ctx.user.name {
                continue;
            }
            requests.all += 1;
            let conditions = filed.status.conditions.unwrap_or_default();
            if filed.status.certificate.is_none() && conditions.is_empty() {
                requests.undecided += 1;
            }
            let held = filed.metadata.finalizers.is_some_and(|f| !f.is_empty());
            if !held && conditions.iter().any(|condition| condition.kind == DENIED) {
                requests.denied.push((item.value.create_revision, item.key));
            }
        }
        Ok(requests)
    }

    /// Refuses another request of a user who has too many.
    fn admit_another(&self, user: &str) -> Result<(), Status> {
        if self.undecided < MAX_UNDECIDED && self.all - self.denied.len() < MAX_REQUESTS {
            return Ok(());
        }
        Err(Status::too_many_requests(
            format!(
                "{user:?} has {} certificate signing requests, {} of them undecided; at most \
                 {MAX_REQUESTS} and {MAX_UNDECIDED} are kept. Where many machines ask with one \
                 join token, give them a new one: its requests are counted by themselves",
                self.all, self.undecided
            ),
            60,
        ))
    }

    /// The oldest denied ones that make room for another.
    fn superseded(mut self) -> impl Iterator<Item = Bytes> {
        let excess = (self.all + 1).saturating_sub(MAX_REQUESTS);
        self.denied.sort_unstable();
        self.denied
            .into_iter()
            .take(excess.min(DELETED_AT_ONCE))
            .map(|(_, key)| key)
    }
}

impl Strategy for CertificateSigningRequest {
    fn name_validator(&self) -> ValidateNameFn {
        any_name
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.signerName"]
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            AGE_COLUMN,
            Column::new(
                "SignerName",
                "string",
                "signerName indicates the requested signer, and is a qualified name.",
            ),
            Column::new(
                "Requestor",
                "string",
                "username contains the name of the user that created the \
                 CertificateSigningRequest.",
            ),
            Column::new(
                "RequestedDuration",
                "string",
                "expirationSeconds is the requested duration of validity of the issued \
                 certificate.",
            ),
            Column::new(
                "Condition",
                "string",
                "conditions applied to the request. Known conditions are \"Approved\", \
                 \"Denied\", and \"Failed\".",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let has = |kind| !conditions_of(object, kind).is_empty();
        let mut condition = if has(DENIED) {
            "Denied"
        } else if has(APPROVED) {
            "Approved"
        } else {
            "Pending"
        }
        .to_owned();
        if has(FAILED) {
            condition.push_str(",Failed");
        }
        if !certificate(object).is_empty() {
            condition.push_str(",Issued");
        }
        let signer = match spec_str(object, "signerName") {
            "" => "<none>",
            signer => signer,
        };
        let duration = at(object, "spec/expirationSeconds")
            .and_then(Value::as_i64)
            .map_or_else(|| "<none>".to_owned(), human_duration);
        vec![
            signer.into(),
            spec_str(object, "username").into(),
            duration.into(),
            condition.into(),
        ]
    }

    fn begin(
        &self,
        ctx: &Context<'_>,
        _object: &mut Value,
        old: Option<&Value>,
    ) -> Result<(), Status> {
        if old.is_none() {
            Requests::of_requester(ctx)?.admit_another(&ctx.user.name)?;
        }
        Ok(())
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        if let Some(spec) = child_mut(object, "spec").and_then(Value::as_object_mut) {
            for key in ["username", "uid", "groups", "extra"] {
                spec.remove(key);
            }
            let user = ctx.user;
            if !user.name.is_empty() {
                spec.insert("username".to_owned(), user.name.as_str().into());
            }
            if !user.uid.is_empty() {
                spec.insert("uid".to_owned(), user.uid.as_str().into());
            }
            if !user.groups.is_empty() {
                spec.insert("groups".to_owned(), user.groups.clone().into());
            }
            if !user.extra.is_empty() {
                let extra: Map<String, Value> = user
                    .extra
                    .iter()
                    .map(|(key, values)| (key.clone(), values.clone().into()))
                    .collect();
                spec.insert("extra".to_owned(), extra.into());
            }
        }
        set(object, "status", Value::Object(Map::new()));
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        copy_field(object, old, "spec");
        match ctx.subresource {
            Some("status") => {
                preserve_condition_instances(object, old, APPROVED);
                preserve_condition_instances(object, old, DENIED);
                populate_condition_timestamps(object, old, &ctx.now.to_string());
            }
            Some("approval") => populate_condition_timestamps(object, old, &ctx.now.to_string()),
            _ => {}
        }
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        if subresource != "approval" {
            return None;
        }
        let decided = field(&object, "status").and_then(|status| status.get("conditions"));
        let mut result = object.clone();
        copy_field(&mut result, old, "spec");
        copy_field(&mut result, old, "status");
        if let Some(status) = child_mut(&mut result, "status").and_then(Value::as_object_mut) {
            match decided {
                Some(conditions) => status.insert("conditions".to_owned(), conditions.clone()),
                None => status.remove("conditions"),
            };
        }
        Some(result)
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, &Options::default())
    }

    fn side_effects(
        &self,
        ctx: &Context<'_>,
        object: Option<&Value>,
        old: Option<&Value>,
    ) -> Result<Effects, Status> {
        let mut effects = Effects::default();
        if object.is_none() || old.is_some() {
            return Ok(effects);
        }
        let mut bytes = 0;
        for key in Requests::of_requester(ctx)?.superseded() {
            if bytes > DELETED_BYTES {
                break;
            }
            let Some(current) = ctx.registry.store().get(&key) else {
                continue;
            };
            let last = encode(&parse_stored(&current.bytes)?)?;
            bytes += last.bytes.len();
            effects.ops.push(Op::Delete {
                key,
                last: Some(last.bytes),
                revision_at: Some(last.rv_offset),
                expect: Expect::ModRevision(current.mod_revision),
            });
        }
        Ok(effects)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut options = options_from(object, old);
        match ctx.subresource {
            Some("status") => options.allow_setting_certificate = true,
            Some("approval") => options.allow_setting_approval_conditions = true,
            // Spec and status are the stored ones; only metadata can differ.
            _ => return ErrorList::new(),
        }
        validate_update(object, old, &options)
    }
}

/// A duration the way `kubectl get` shows one.
fn human_duration(seconds: i64) -> String {
    let (minutes, hours, days) = (seconds / 60, seconds / 3600, seconds / 86400);
    if seconds < 120 {
        format!("{seconds}s")
    } else if minutes < 10 {
        match seconds % 60 {
            0 => format!("{minutes}m"),
            s => format!("{minutes}m{s}s"),
        }
    } else if hours < 3 {
        format!("{minutes}m")
    } else if hours < 8 {
        match minutes % 60 {
            0 => format!("{hours}h"),
            m => format!("{hours}h{m}m"),
        }
    } else if hours < 48 {
        format!("{hours}h")
    } else if days < 8 {
        match hours % 24 {
            0 => format!("{days}d"),
            h => format!("{days}d{h}h"),
        }
    } else if days < 365 * 2 {
        format!("{days}d")
    } else if days < 365 * 8 {
        match days % 365 {
            0 => format!("{}y", days / 365),
            d => format!("{}y{d}d", days / 365),
        }
    } else {
        format!("{}y", days / 365)
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
    use v8s_crypto::alg::RequestKeyType;
    use v8s_crypto::csr::generate;
    use v8s_store::{Config, Memory, Store};

    use super::super::fixture::Fixture as Server;
    use super::*;
    use crate::registry::{ListOptions, Registry, WriteOptions, system_user};

    fn request_of(key_type: RequestKeyType) -> String {
        encoded(&generate(key_type).unwrap().request)
    }

    fn encoded(der: &[u8]) -> String {
        STANDARD.encode(format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            STANDARD.encode(der)
        ))
    }

    fn request() -> String {
        request_of(RequestKeyType::Ed25519)
    }

    fn csr() -> Value {
        json!({
            "metadata": {"name": "csr"},
            "spec": {
                "request": request(),
                "signerName": "example.com/something",
                "usages": ["any"],
            },
        })
    }

    fn with(pointer: &str, value: Value) -> Value {
        let mut object = csr();
        put(&mut object, pointer, value);
        object
    }

    fn put(object: &mut Value, pointer: &str, value: Value) {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        if object.pointer(parent).is_none() {
            put(object, parent, json!({}));
        }
        object.pointer_mut(parent).unwrap()[key] = value;
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn create_errors(object: &Value) -> Vec<String> {
        texts(&validate(object, &Options::default()))
    }

    #[test]
    fn create_table() {
        let max_domain = format!(
            "{}.com",
            ["a".repeat(63).as_str(); 4].join(".")[..249].to_owned()
        );
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("valid", csr(), vec![]),
            (
                "signerName has no slash",
                with("/spec/signerName", json!("an.example.com")),
                vec![
                    "spec.signerName: Invalid value: \"an.example.com\": must be a fully \
                     qualified domain and path of the form 'example.com/signer-name'"
                        .into(),
                ],
            ),
            (
                "signerName has more than one slash",
                with("/spec/signerName", json!("example.com/a/b")),
                vec![
                    "spec.signerName: Invalid value: \"example.com/a/b\": must be a fully \
                     qualified domain and path of the form 'example.com/signer-name'"
                        .into(),
                ],
            ),
            (
                "signer name with dots in the path",
                with("/spec/signerName", json!("example.com/some.thing")),
                vec![],
            ),
            (
                "signerName domain is not fully qualified",
                with("/spec/signerName", json!("example/some-signer-name")),
                vec![
                    "spec.signerName: Invalid value: \"example\": should be a domain with at \
                     least two segments separated by dots"
                        .into(),
                ],
            ),
            (
                "no signerName",
                with("/spec/signerName", json!("")),
                vec!["spec.signerName: Required value".into()],
            ),
            (
                "legacy signer",
                with("/spec/signerName", json!("kubernetes.io/legacy-unknown")),
                vec![
                    "spec.signerName: Invalid value: \"kubernetes.io/legacy-unknown\": the \
                     legacy signerName is not allowed via this API version"
                        .into(),
                ],
            ),
            (
                "domain of 253 characters",
                with("/spec/signerName", json!(format!("{max_domain}/foo"))),
                vec![],
            ),
            (
                "no usages",
                with("/spec/usages", json!([])),
                vec!["spec.usages: Required value".into()],
            ),
            (
                "unknown and duplicate usages",
                with("/spec/usages", json!(["any", "unknown", "any"])),
                vec![
                    format!(
                        "spec.usages[1]: Unsupported value: \"unknown\": supported values: {}",
                        USAGES.map(|usage| format!("{usage:?}")).join(", ")
                    ),
                    "spec.usages[2]: Duplicate value: \"any\"".into(),
                ],
            ),
            (
                "request is not a certificate request",
                with(
                    "/spec/request",
                    json!(
                        STANDARD.encode(
                            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n"
                        )
                    ),
                ),
                vec![format!(
                    "spec.request: Invalid value: {:?}: PEM block type must be CERTIFICATE REQUEST",
                    STANDARD
                        .encode("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")
                )],
            ),
            (
                "expirationSeconds too small",
                with("/spec/expirationSeconds", json!(599)),
                vec![
                    "spec.expirationSeconds: Invalid value: 599: may not specify a duration \
                     less than 600 seconds (10 minutes)"
                        .into(),
                ],
            ),
            (
                "expirationSeconds at the minimum",
                with("/spec/expirationSeconds", json!(600)),
                vec![],
            ),
            (
                "approved condition that is not true",
                with(
                    "/status/conditions",
                    json!([{"type": "Approved", "status": "False"}]),
                ),
                vec![
                    "status.conditions[0].status: Unsupported value: \"False\": supported \
                     values: \"True\""
                        .into(),
                ],
            ),
            (
                "condition without type and status, twice",
                with("/status/conditions", json!([{}, {}])),
                vec![
                    "status.conditions[0].type: Required value".into(),
                    "status.conditions[0].status: Required value".into(),
                    "status.conditions[1].type: Required value".into(),
                    "status.conditions[1].status: Required value".into(),
                    "status.conditions[1].type: Duplicate value: \"\"".into(),
                ],
            ),
            (
                "custom condition with an unknown status",
                with(
                    "/status/conditions",
                    json!([{"type": "Custom", "status": "Maybe"}]),
                ),
                vec![
                    "status.conditions[0].status: Unsupported value: \"Maybe\": supported \
                     values: \"False\", \"True\", \"Unknown\""
                        .into(),
                ],
            ),
            (
                "certificate without a block",
                with("/status/certificate", json!(STANDARD.encode("garbage"))),
                vec![
                    "status.certificate: Invalid value: \"<certificate data>\": must contain at \
                     least one CERTIFICATE PEM block"
                        .into(),
                ],
            ),
            (
                "certificate of another block type",
                with("/status/certificate", json!(request())),
                vec![
                    "status.certificate: Invalid value: \"<certificate data>\": only CERTIFICATE \
                     PEM blocks are allowed, found \"CERTIFICATE REQUEST\""
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(create_errors(&object), expected, "{name}");
        }
    }

    #[test]
    fn the_request_is_signed_by_a_key_of_a_known_type() {
        for key_type in RequestKeyType::ALL {
            let mut object = with("/spec/request", json!(request_of(*key_type)));
            put(&mut object, "/spec/usages", json!(["digital signature"]));
            assert_eq!(create_errors(&object), [""; 0], "{key_type}");
        }
        let mut forged = generate(RequestKeyType::EcdsaP521).unwrap().request;
        let last = forged.len() - 1;
        forged[last] ^= 1;
        for (der, reason) in [
            (
                &forged[..],
                "certificate request is not signed by its own key",
            ),
            (&[1, 2, 3][..], "malformed certificate request"),
        ] {
            let request = encoded(der);
            assert_eq!(
                create_errors(&with("/spec/request", json!(request))),
                [format!(
                    "spec.request: Invalid value: {request:?}: {reason}"
                )]
            );
        }
    }

    #[test]
    fn a_document_that_reads_as_two_requests_is_refused() {
        let pem = |text: &str| {
            let request = STANDARD.encode(text);
            create_errors(&with("/spec/request", json!(request)))
        };
        let block = |text: &str| String::from_utf8(STANDARD.decode(text).unwrap()).unwrap();
        let (one, other) = (block(&request()), block(&request()));
        assert_eq!(pem(&format!("subject: jane\n{one}")), [""; 0]);
        assert_eq!(pem(&format!("{one}{other}")), [""; 0]);
        let certificate = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        assert_eq!(pem(&format!("{certificate}{one}")).len(), 1);
        // One reader takes a block without a proper end for the first one, another does not.
        let open = one.replace("-----END CERTIFICATE REQUEST", "-----END REQUEST");
        assert_eq!(pem(&format!("{open}{other}")).len(), 1);
    }

    #[test]
    fn an_ml_dsa_key_is_only_certified_for_signing() {
        let mut object = with("/spec/request", json!(request_of(RequestKeyType::MlDsa65)));
        put(&mut object, "/spec/usages", json!(["client auth"]));
        assert_eq!(
            create_errors(&object),
            [
                "spec.usages: Invalid value: [\"client auth\"]: When using ML-DSA keys, at least \
                 one of [cert sign content commitment crl sign digital signature] usages are \
                 required"
            ]
        );
        put(
            &mut object,
            "/spec/usages",
            json!(["digital signature", "key encipherment"]),
        );
        assert_eq!(
            create_errors(&object),
            [
                "spec.usages[1]: Invalid value: \"key encipherment\": When using ML-DSA keys, the \
                 usages [data encipherment decipher only encipher only key agreement key \
                 encipherment] are not allowed"
            ]
        );
    }

    fn certificate_pem() -> String {
        STANDARD.encode(x509::testing::authority("ca", 1_000_000, 2_000_000))
    }

    #[test]
    fn certificate_content() {
        assert!(create_errors(&with("/status/certificate", json!(certificate_pem()))).is_empty());
        let with_headers = STANDARD
            .encode("-----BEGIN CERTIFICATE-----\nk: v\n\nAQID\n-----END CERTIFICATE-----\n");
        assert_eq!(
            certificate_error(&with_headers).as_deref(),
            Some("no PEM block headers are permitted")
        );
        let not_x509 =
            STANDARD.encode("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n");
        assert_eq!(
            certificate_error(&not_x509).as_deref(),
            Some("x509: malformed certificate")
        );
    }

    fn update_errors(subresource: &str, new: &Value, old: &Value) -> Vec<String> {
        let mut options = options_from(new, old);
        match subresource {
            "status" => options.allow_setting_certificate = true,
            _ => options.allow_setting_approval_conditions = true,
        }
        texts(&validate_update(new, old, &options))
    }

    fn condition(kind: &str) -> Value {
        json!({"type": kind, "status": "True"})
    }

    #[test]
    fn update_table() {
        let conditions = |kinds: &[&str]| {
            with(
                "/status/conditions",
                kinds
                    .iter()
                    .map(|kind| condition(kind))
                    .collect::<Vec<_>>()
                    .into(),
            )
        };
        let issued = with("/status/certificate", json!(certificate_pem()));
        let remove = |kind: &str| {
            format!(
                "status.conditions: Forbidden: updates may not remove a condition of type {kind:?}"
            )
        };
        let add = |kind: &str| {
            format!(
                "status.conditions: Forbidden: updates may not add a condition of type {kind:?}"
            )
        };
        let cases: Vec<(&str, &str, Value, Value, Vec<String>)> = vec![
            ("no-op", "status", csr(), csr(), vec![]),
            ("no-op", "approval", csr(), csr(), vec![]),
            (
                "approve through status",
                "status",
                conditions(&["Approved"]),
                csr(),
                vec![add("Approved")],
            ),
            (
                "approve through approval",
                "approval",
                conditions(&["Approved"]),
                csr(),
                vec![],
            ),
            (
                "deny through status",
                "status",
                conditions(&["Denied"]),
                csr(),
                vec![add("Denied")],
            ),
            (
                "deny through approval",
                "approval",
                conditions(&["Denied"]),
                csr(),
                vec![],
            ),
            (
                "fail through status",
                "status",
                conditions(&["Failed"]),
                csr(),
                vec![],
            ),
            (
                "fail through approval",
                "approval",
                conditions(&["Failed"]),
                csr(),
                vec![],
            ),
            (
                "remove approval",
                "status",
                csr(),
                conditions(&["Approved"]),
                vec![remove("Approved")],
            ),
            (
                "remove approval",
                "approval",
                csr(),
                conditions(&["Approved"]),
                vec![remove("Approved")],
            ),
            (
                "remove denial",
                "approval",
                csr(),
                conditions(&["Denied"]),
                vec![remove("Denied")],
            ),
            (
                "remove failure",
                "status",
                csr(),
                conditions(&["Failed"]),
                vec![remove("Failed")],
            ),
            (
                "remove failure",
                "approval",
                csr(),
                conditions(&["Failed"]),
                vec![remove("Failed")],
            ),
            (
                "set certificate through status",
                "status",
                issued.clone(),
                csr(),
                vec![],
            ),
            (
                "set certificate through approval",
                "approval",
                issued.clone(),
                csr(),
                vec![
                    "status.certificate: Forbidden: updates may not set certificate content".into(),
                ],
            ),
            (
                "reset certificate",
                "status",
                csr(),
                issued.clone(),
                vec![
                    "status.certificate: Forbidden: updates may not modify existing certificate \
                     content"
                        .into(),
                ],
            ),
            (
                "approve and deny",
                "approval",
                conditions(&["Approved", "Denied"]),
                csr(),
                vec![
                    "status.conditions: Invalid value: \"{conditions[{\\\"type\\\": \
                     \\\"Approved\\\"}], conditions[{\\\"type\\\": \\\"Denied\\\"}]}\": must \
                     specify at most one of: conditions[{\"type\": \"Approved\"}], \
                     conditions[{\"type\": \"Denied\"}]"
                        .into(),
                ],
            ),
            (
                "stored approval and denial stay",
                "approval",
                conditions(&["Approved", "Denied", "Failed"]),
                conditions(&["Approved", "Denied"]),
                vec![],
            ),
        ];
        for (name, subresource, new, old, expected) in cases {
            assert_eq!(
                update_errors(subresource, &new, &old),
                expected,
                "{name} ({subresource})"
            );
        }
    }

    #[test]
    fn update_keeps_accepting_what_is_stored() {
        let mut old = with("/spec/signerName", json!("kubernetes.io/legacy-unknown"));
        put(&mut old, "/spec/usages", json!(["any", "any", "bogus"]));
        put(
            &mut old,
            "/status/conditions",
            json!([{"status": "True"}, {"status": "True"}]),
        );
        put(
            &mut old,
            "/status/certificate",
            json!(STANDARD.encode("junk")),
        );
        assert_eq!(create_errors(&old).len(), 7);
        assert_eq!(update_errors("status", &old, &old), [""; 0]);
    }

    #[test]
    fn condition_timestamps_and_preserved_decisions() {
        let mut old = csr();
        put(
            &mut old,
            "/status/conditions",
            json!([{
                "type": "Approved", "status": "True", "reason": "stored",
                "lastUpdateTime": "2020-01-01T00:00:00Z",
                "lastTransitionTime": "2020-01-01T00:00:00Z",
            }]),
        );
        let mut new = csr();
        put(
            &mut new,
            "/status/conditions",
            json!([
                {"type": "Approved", "status": "True", "reason": "rewritten"},
                {"type": "Failed", "status": "True"},
            ]),
        );
        let mut through_status = new.clone();
        preserve_condition_instances(&mut through_status, &old, APPROVED);
        populate_condition_timestamps(&mut through_status, &old, "2024-01-01T00:00:00Z");
        let written = conditions(&through_status);
        assert_eq!(written[0], conditions(&old)[0]);
        assert_eq!(written[1]["lastUpdateTime"], "2024-01-01T00:00:00Z");
        assert_eq!(written[1]["lastTransitionTime"], "2024-01-01T00:00:00Z");

        populate_condition_timestamps(&mut new, &old, "2024-01-01T00:00:00Z");
        let written = conditions(&new);
        assert_eq!(written[0]["reason"], "rewritten");
        assert_eq!(written[0]["lastUpdateTime"], "2024-01-01T00:00:00Z");
        assert_eq!(written[0]["lastTransitionTime"], "2020-01-01T00:00:00Z");
    }

    #[test]
    fn cells_show_the_state() {
        let mut object = with("/spec/expirationSeconds", json!(3600));
        put(&mut object, "/spec/username", json!("alice"));
        assert_eq!(
            CertificateSigningRequest.cells(&object),
            [
                json!("example.com/something"),
                json!("alice"),
                json!("60m"),
                json!("Pending")
            ]
        );
        put(
            &mut object,
            "/status/conditions",
            json!([condition("Approved"), condition("Failed")]),
        );
        put(&mut object, "/status/certificate", json!("Zm9v"));
        assert_eq!(
            CertificateSigningRequest.cells(&object)[3],
            "Approved,Failed,Issued"
        );
        put(
            &mut object,
            "/status/conditions",
            json!([condition("Approved"), condition("Denied")]),
        );
        assert_eq!(CertificateSigningRequest.cells(&object)[3], "Denied,Issued");
        for (seconds, text) in [
            (119, "119s"),
            (150, "2m30s"),
            (7200 * 2, "4h"),
            (86400 * 3 + 3600, "3d1h"),
        ] {
            assert_eq!(human_duration(seconds), text);
        }
    }

    struct Fixture {
        registry: Registry,
        target: ResourceRef,
    }

    impl Fixture {
        async fn update(
            &self,
            subresource: Option<&str>,
            body: &Value,
        ) -> Result<Value, v8s_api::status::Status> {
            let mut target = self.target.clone();
            target.subresource = subresource.map(Into::into);
            self.registry
                .update(
                    &system_user("signer"),
                    &target,
                    body.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await
                .map(|written| serde_json::from_slice(&written.object).unwrap())
        }
    }

    #[tokio::test]
    async fn requestor_is_recorded_and_each_subresource_writes_its_part() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let gvr = GroupVersionResource::from_static(
            "certificates.k8s.io",
            "v1",
            "certificatesigningrequests",
        );
        let scope = ResourceScope::all(gvr);
        let mut body = csr();
        put(&mut body, "/spec/username", json!("mallory"));
        put(&mut body, "/status/certificate", json!("Zm9v"));
        let mut user = system_user("alice");
        user.uid = "uid-1".to_owned();
        user.extra.insert("scope".to_owned(), vec!["a".to_owned()]);
        let created = registry
            .create(
                &user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let created: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(created["spec"]["username"], "alice");
        assert_eq!(created["spec"]["uid"], "uid-1");
        assert_eq!(created["spec"]["groups"], json!(user.groups));
        assert_eq!(created["spec"]["extra"], json!({"scope": ["a"]}));
        assert_eq!(created["status"], json!({}));
        assert!(created["metadata"].get("generation").is_none());

        let f = Fixture {
            registry,
            target: scope.object("csr"),
        };
        let mut changed = created.clone();
        put(&mut changed, "/spec/signerName", json!("example.com/other"));
        put(
            &mut changed,
            "/status/conditions",
            json!([condition("Approved")]),
        );
        put(&mut changed, "/metadata/labels", json!({"a": "b"}));
        let plain = f.update(None, &changed).await.unwrap();
        assert_eq!(plain["spec"], created["spec"]);
        assert_eq!(plain["status"], json!({}));
        assert_eq!(plain["metadata"]["labels"]["a"], "b");

        let mut changed = plain.clone();
        put(&mut changed, "/spec/signerName", json!("example.com/other"));
        put(
            &mut changed,
            "/status/conditions",
            json!([condition("Approved")]),
        );
        let refused = f.update(Some("status"), &changed).await.unwrap_err();
        assert!(
            refused
                .message
                .contains("updates may not add a condition of type \"Approved\"")
        );

        put(
            &mut changed,
            "/status/certificate",
            json!(certificate_pem()),
        );
        let approved = f.update(Some("approval"), &changed).await.unwrap();
        assert_eq!(approved["spec"], created["spec"]);
        assert!(approved["status"].get("certificate").is_none());
        let stored = &approved["status"]["conditions"][0];
        assert_eq!(stored["type"], "Approved");
        assert!(stored["lastUpdateTime"].is_string() && stored["lastTransitionTime"].is_string());

        let mut signed = approved.clone();
        put(&mut signed, "/status/certificate", json!(certificate_pem()));
        put(
            &mut signed,
            "/status/conditions/0/reason",
            json!("rewritten"),
        );
        let issued = f.update(Some("status"), &signed).await.unwrap();
        assert_eq!(
            issued["status"]["certificate"],
            json!(certificate_pem_of(&signed))
        );
        assert!(issued["status"]["conditions"][0].get("reason").is_none());
    }

    #[tokio::test]
    async fn a_user_has_only_so_many_undecided_requests() {
        let server = Server::new("certificates.k8s.io", "certificatesigningrequests").await;
        let named = |name: &str| with("/metadata/name", json!(name));
        for n in 0..MAX_UNDECIDED {
            server.create(named(&format!("csr-{n}"))).await.unwrap();
        }
        let refused = server.create(named("more")).await.unwrap_err();
        assert_eq!(refused.code, 429, "{refused}");
        // Nobody else is held up.
        let other = system_user("other");
        let scope = ResourceScope::all(server.target("other", None).gvr);
        let body = named("other").to_string();
        let filed = server
            .registry
            .create(&other, &scope, body.as_bytes(), &WriteOptions::default())
            .await;
        filed.unwrap();
        // One that is signed or denied counts no more.
        let mut signed = named("csr-0");
        put(&mut signed, "/status/certificate", json!(certificate_pem()));
        server.update(Some("status"), &signed).await.unwrap();
        server.create(named("more")).await.unwrap();
        let mut denied = named("csr-1");
        put(
            &mut denied,
            "/status/conditions",
            json!([condition(DENIED)]),
        );
        server.update(Some("approval"), &denied).await.unwrap();
        server.create(named("another")).await.unwrap();
        assert_eq!(server.create(named("last")).await.unwrap_err().code, 429);
    }

    #[tokio::test]
    async fn a_new_request_takes_the_place_of_the_oldest_denied_one() {
        let server = Server::new("certificates.k8s.io", "certificatesigningrequests").await;
        let named = |name: &str| with("/metadata/name", json!(name));
        let info = server
            .registry
            .resource(&server.target("csr", None).gvr)
            .unwrap();
        // As if stored one after the other: `d-0` is the oldest denied one.
        let decided = |name: String, conditions: Value| {
            let mut object = named(&name);
            put(&mut object, "/spec/username", json!(server.user.name));
            put(&mut object, "/status/conditions", conditions);
            Op::Put {
                key: info.key(None, &name),
                value: object.to_string().into(),
                revision_at: None,
                expect: Expect::Absent,
                ttl: None,
            }
        };
        let approved = json!([condition(APPROVED)]);
        for n in 0..2 {
            let op = decided(format!("d-{n}"), json!([condition(DENIED)]));
            server.registry.commit(vec![op]).await.unwrap();
        }
        let others: Vec<Op> = (2..MAX_REQUESTS)
            .map(|n| decided(format!("a-{n}"), approved.clone()))
            .collect();
        for batch in others.chunks(512) {
            server.registry.commit(batch.to_vec()).await.unwrap();
        }
        let there = |name: &str| server.registry.get(&server.target(name, None)).is_ok();

        server.create(named("new")).await.unwrap();
        assert!(there("new") && there("d-1") && !there("d-0"));
        server.create(named("newer")).await.unwrap();
        assert!(there("newer") && !there("d-1"));
        // Of those that were not denied none has to go.
        let refused = server.create(named("newest")).await.unwrap_err();
        assert_eq!(refused.code, 429, "{refused}");
        assert!(refused.message.contains("give them a new one"), "{refused}");
    }

    #[tokio::test]
    async fn requests_are_listed_by_signer() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            "certificates.k8s.io",
            "v1",
            "certificatesigningrequests",
        ));
        for (name, signer) in [("a", "example.com/one"), ("b", "example.com/two")] {
            let mut body = with("/spec/signerName", json!(signer));
            put(&mut body, "/metadata/name", json!(name));
            registry
                .create(
                    &system_user("test"),
                    &scope,
                    body.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await
                .unwrap();
        }
        let names = |selector: &str| -> Vec<String> {
            let options = ListOptions {
                field_selector: Some(selector.to_owned()),
                ..ListOptions::default()
            };
            registry
                .list(&scope, &options)
                .unwrap()
                .items
                .iter()
                .map(|item| {
                    let object: Value = serde_json::from_slice(item).unwrap();
                    object["metadata"]["name"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        assert_eq!(names("spec.signerName=example.com/two"), ["b"]);
        assert_eq!(names("spec.signerName!=example.com/two"), ["a"]);
        assert_eq!(names("spec.signerName=example.com/none"), [""; 0]);
    }

    fn certificate_pem_of(object: &Value) -> &str {
        certificate(object)
    }
}
