//! ServiceAccounts, and the `token` subresource that issues their bound tokens.

use std::time::SystemTime;

use serde_json::json;
use v8s_api::ident::{
    GroupKind, GroupResource, GroupVersionKind, GroupVersionResource, ResourceRef, ResourceScope,
    parse_api_version,
};
use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, SubresourceFuture};
use crate::authn::{Binding, BoundKind, ObjectRef, ServiceAccountLookup, TokenSpec};
use crate::registry::objectmeta::{is_deleting, meta_str};
use crate::registry::{ListOptions, Registry, WriteOptions};
use crate::remarks;

static ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");

const ENFORCE_MOUNTABLE_SECRETS: &str = "kubernetes.io/enforce-mountable-secrets";
/// Accounts one line of the log names.
const MAX_NAMED: usize = 50;
const DEFAULT_EXPIRATION_SECONDS: i64 = 3600;
const MIN_EXPIRATION_SECONDS: i64 = 600;
const MAX_EXPIRATION_SECONDS: i64 = 1 << 32;

const GROUP: &str = "authentication.k8s.io";
const ADMISSION_REVIEW_API_GROUPS: &str = "admissionReviewAPIGroups";

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The kind a bound object reference names.
fn bound_kind(reference: &Value) -> GroupVersionKind {
    let (group, version) = parse_api_version(text(reference, "/apiVersion")).unwrap_or_default();
    GroupVersionKind::new(group, version, text(reference, "/kind"))
}

fn is_webhook_configuration(kind: &GroupVersionKind) -> bool {
    kind.group == "admissionregistration.k8s.io"
        && kind.version == "v1"
        && [
            "ValidatingWebhookConfiguration",
            "MutatingWebhookConfiguration",
        ]
        .contains(&kind.kind.as_str())
}

/// What a webhook attests with a token: the one API group it reviews objects of.
fn validate_attestations(attestations: Option<&Value>, path: &Path) -> ErrorList {
    let entries = attestations.and_then(Value::as_object);
    let mut entries = entries.into_iter().flatten();
    let (Some((key, values)), None) = (entries.next(), entries.next()) else {
        let given = attestations.unwrap_or(&Value::Null);
        let detail =
            "webhook bound requests require exactly one admissionReviewAPIGroups attestation";
        return Error::invalid(path, given, detail).into();
    };
    let path = path.key(key);
    if key != ADMISSION_REVIEW_API_GROUPS {
        return Error::not_supported(&path, key.as_str(), &[ADMISSION_REVIEW_API_GROUPS]).into();
    }
    let Some([group]) = values.as_array().map(Vec::as_slice) else {
        return Error::invalid(&path, values, "must specify a single value").into();
    };
    let (path, group) = (path.index(0), group.as_str().unwrap_or_default());
    match group {
        "" => Error::invalid(&path, group, "may not be an empty string").into(),
        "*" => ErrorList::new(),
        _ => is_dns1123_subdomain(group)
            .into_iter()
            .map(|reason| {
                let detail = format!("must specify a valid API Group: {reason}");
                Error::invalid(&path, group, detail)
            })
            .collect(),
    }
}

/// Checks a TokenRequest whose defaults are filled in.
fn validate(spec: &Value) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let expiration = spec.get("expirationSeconds").and_then(Value::as_i64);
    let expiration = expiration.unwrap_or_default();
    if expiration < MIN_EXPIRATION_SECONDS {
        let detail = "may not specify a duration less than 10 minutes";
        let path = path.child("expirationSeconds");
        errors.push(Error::invalid(&path, expiration, detail));
    }
    if expiration > MAX_EXPIRATION_SECONDS {
        let detail = "may not specify a duration larger than 2^32 seconds";
        let path = path.child("expirationSeconds");
        errors.push(Error::invalid(&path, expiration, detail));
    }
    let bound = spec.get("boundObjectRef").filter(|bound| bound.is_object());
    let attestations = spec.get("attestations").filter(|given| !given.is_null());
    if bound.is_some_and(|bound| is_webhook_configuration(&bound_kind(bound))) {
        let audiences = spec.get("audiences").unwrap_or(&Value::Null);
        if audiences.as_array().is_none_or(|all| all.len() != 1) {
            let detail = "must be length 1 when bound to a webhook config";
            errors.push(Error::invalid(&path.child("audiences"), audiences, detail));
        }
        errors.append(validate_attestations(
            attestations,
            &path.child("attestations"),
        ));
    } else if let Some(given) = attestations
        && given.as_object().is_none_or(|given| !given.is_empty())
    {
        let detail = "attestations may only be specified with a webhook bound object reference";
        return Error::invalid(&path.child("attestations"), given, detail).into();
    }
    errors
}

/// The object a requested token is bound to, checked against what is stored.
fn binding(
    ctx: &Context<'_>,
    namespace: &str,
    account: &str,
    request: &Value,
) -> Result<Binding, Status> {
    let Some(reference) = request
        .pointer("/spec/boundObjectRef")
        .filter(|r| r.is_object())
    else {
        return Ok(Binding::None);
    };
    let kind = bound_kind(reference);
    let (name, uid) = (text(reference, "/name"), text(reference, "/uid"));
    let (bound, resource, namespace) = match (kind.group.as_str(), kind.kind.as_str()) {
        ("", "Pod") => (BoundKind::Pod, "pods", namespace),
        ("", "Secret") => (BoundKind::Secret, "secrets", namespace),
        ("", "Node") => (BoundKind::Node, "nodes", ""),
        _ => {
            let why = if is_webhook_configuration(&kind) {
                " (feature gate APIServerWebhookAuthenticationToken is disabled)"
            } else {
                ""
            };
            return Err(Status::bad_request(format!(
                "cannot bind token to object of type {kind}{why}"
            )));
        }
    };
    let resource = GroupResource::new("", resource);
    let lookup = |kind, namespace: &str, name: &str| {
        ServiceAccountLookup::get(ctx.registry, kind, namespace, name)
            .map_err(|e| Status::internal_error(e.0))
    };
    let Some(live) = lookup(bound, namespace, name)? else {
        return Err(Status::not_found(&resource, name));
    };
    if !uid.is_empty() && uid != live.uid {
        let cause = format!(
            "the UID in the bound object reference ({uid}) does not match the UID in record. The object might have been deleted and then recreated"
        );
        return Err(Status::conflict(&resource, name, cause));
    }
    let object = ObjectRef {
        name: name.to_owned(),
        uid: live.uid,
    };
    Ok(match bound {
        BoundKind::Pod => {
            let pod = ctx.registry.stored("", "pods", namespace, name);
            let pod: Value = pod
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let runs_as = match text(&pod, "/spec/serviceAccountName") {
                "" => "default",
                named => named,
            };
            if runs_as != account {
                return Err(Status::bad_request(format!(
                    "cannot bind token for serviceaccount \"{account}\" to pod running with \
                     different serviceaccount name."
                )));
            }
            let node_name = text(&pod, "/spec/nodeName");
            let node = match lookup(BoundKind::Node, "", node_name) {
                Ok(Some(node)) if !node_name.is_empty() => Some(ObjectRef {
                    name: node_name.to_owned(),
                    uid: node.uid,
                }),
                _ => None,
            };
            Binding::Pod { pod: object, node }
        }
        BoundKind::Secret => Binding::Secret(object),
        _ => Binding::Node(object),
    })
}

fn enforcement(account: &Value) -> Option<&Value> {
    account
        .pointer("/metadata/annotations")?
        .get(ENFORCE_MOUNTABLE_SECRETS)
}

/// Says in the log which stored accounts expect a restriction that is not enforced:
/// their pods may mount every secret of the namespace. Accounts that cannot be read keep
/// no server from starting: they are repaired through its API.
pub(in crate::registry) fn warn_of_unenforced(registry: &Registry) {
    let (count, names) = match unenforced(registry) {
        Ok(found) => found,
        Err(status) => {
            tracing::warn!(
                %status,
                "the ServiceAccounts were not searched for the annotation \
                 {ENFORCE_MOUNTABLE_SECRETS}, which is not supported"
            );
            return;
        }
    };
    if count > 0 {
        tracing::warn!(
            count,
            accounts = names.join(", "),
            "these ServiceAccounts carry the annotation {ENFORCE_MOUNTABLE_SECRETS}, which is \
             not supported: their pods may mount any secret of their namespace; separate \
             secrets by namespace and remove the annotation"
        );
    }
}

/// How many accounts there are, and the names of the first.
fn unenforced(registry: &Registry) -> Result<(usize, Vec<String>), Status> {
    let accounts = ResourceScope::all(ACCOUNTS.clone());
    let mut count = 0;
    let mut names = Vec::new();
    for stored in registry.list(&accounts, &ListOptions::default())?.items {
        let account: Value = serde_json::from_slice(&stored).map_err(Status::internal_error)?;
        if enforcement(&account).is_none() {
            continue;
        }
        count += 1;
        if names.len() < MAX_NAMED {
            let (namespace, name) = (meta_str(&account, "namespace"), meta_str(&account, "name"));
            names.push(format!("{namespace}/{name}"));
        }
    }
    Ok((count, names))
}

/// The annotation asks for a restriction, so it is not left without effect.
fn validate_annotations(account: &Value) -> ErrorList {
    if enforcement(account).is_none() {
        return ErrorList::new();
    }
    let path = Path::new("metadata").child("annotations");
    let detail = "not supported; separate secrets by namespace";
    Error::forbidden(&path.key(ENFORCE_MOUNTABLE_SECRETS), detail).into()
}

pub struct ServiceAccount;

impl Strategy for ServiceAccount {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_annotations(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        // Its finalizers are removed by writes; refused, they would hold it and its
        // namespace for good.
        if is_deleting(old) && enforcement(object) == enforcement(old) {
            return ErrorList::new();
        }
        self.validate(ctx, object)
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Secrets",
                "string",
                "Secrets is a list of the secrets in the same namespace that pods running using \
                 this ServiceAccount are allowed to use.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let secrets = object.get("secrets").and_then(Value::as_array);
        vec![secrets.map_or(0, Vec::len).into()]
    }

    fn create_subresource<'a>(
        &'a self,
        ctx: &'a Context<'a>,
        target: &'a ResourceRef,
        mut body: Value,
        _options: &'a WriteOptions,
    ) -> Option<SubresourceFuture<'a>> {
        if ctx.subresource != Some("token") {
            return None;
        }
        Some(Box::pin(async move {
            let account = ctx.registry.get(&ResourceRef {
                subresource: None,
                ..target.clone()
            })?;
            let account: Value =
                serde_json::from_slice(&account).map_err(Status::internal_error)?;
            issue(ctx, &account, &mut body)?;
            Ok(body)
        }))
    }
}

/// No token is issued that would be refused: whoever asks keeps a token for long, and asks
/// again soon after an error.
fn refuse_withdrawn(ctx: &Context<'_>, binding: &Binding) -> Result<(), Status> {
    let (Binding::Pod {
        node: Some(node), ..
    }
    | Binding::Node(node)) = binding
    else {
        return Ok(());
    };
    let withdrawn = ServiceAccountLookup::is_withdrawn(ctx.registry, &node.name, ctx.now.unix())
        .map_err(|e| Status::internal_error(e.0))?;
    if withdrawn {
        let resource = GroupResource::new("", "nodes");
        let cause = "its identity was withdrawn, so that a token for it would be refused";
        return Err(Status::conflict(&resource, &node.name, cause));
    }
    Ok(())
}

/// Fills a TokenRequest for the ServiceAccount `account` with a signed token.
fn issue(ctx: &Context<'_>, account: &Value, request: &mut Value) -> Result<(), Status> {
    let Some(tokens) = ctx.registry.tokens() else {
        return Err(Status::internal_error("token issuing is not set up"));
    };
    if !request.is_object() || request.get("spec").is_some_and(|spec| !spec.is_object()) {
        return Err(Status::bad_request("the body must be a TokenRequest"));
    }
    let (namespace, name) = (meta_str(account, "namespace"), meta_str(account, "name"));
    // A body that names an account names the one the token is asked of.
    for (field, expected) in [("name", name), ("namespace", namespace)] {
        let given = meta_str(request, field);
        if !given.is_empty() && given != expected {
            let detail = format!("must match the service account {field} if specified");
            let error = Error::invalid(&Path::new("metadata").child(field), given, detail);
            let kind = GroupKind::new(GROUP, "TokenRequest");
            return Err(Status::invalid(&kind, name, &error.into()));
        }
    }
    let (given, uid) = (meta_str(request, "uid"), meta_str(account, "uid"));
    if !given.is_empty() && given != uid {
        let resource = GroupResource::new(GROUP, "TokenRequest");
        let cause = format!(
            "the UID in the token request ({given}) does not match the UID of the service \
             account ({uid})"
        );
        return Err(Status::conflict(&resource, name, cause));
    }
    let requested = request
        .pointer("/spec/expirationSeconds")
        .and_then(Value::as_i64);
    let expiration = requested.unwrap_or(DEFAULT_EXPIRATION_SECONDS);
    let mut audiences: Vec<String> = request
        .pointer("/spec/audiences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    if audiences.is_empty() {
        audiences.clone_from(&tokens.audiences);
    }
    request["spec"]["audiences"] = json!(audiences);
    request["spec"]["expirationSeconds"] = expiration.into();
    let errors = validate(&request["spec"]);
    if !errors.is_empty() {
        let kind = GroupKind::new(GROUP, "TokenRequest");
        return Err(Status::invalid(&kind, "", &errors));
    }
    let binding = binding(ctx, namespace, name, request)?;
    refuse_withdrawn(ctx, &binding)?;
    let spec = TokenSpec {
        namespace,
        service_account: &ObjectRef {
            name: name.to_owned(),
            uid: meta_str(account, "uid").to_owned(),
        },
        binding: &binding,
        audiences: &audiences,
        expiration_seconds: expiration,
        warn_after_seconds: 0,
    };
    let issued = tokens
        .issuer
        .issue(&spec, SystemTime::now())
        .map_err(Status::internal_error)?;
    remarks::annotate(
        "authentication.kubernetes.io/issued-credential-id",
        &issued.credential_id,
    );
    request["kind"] = "TokenRequest".into();
    request["apiVersion"] = "authentication.k8s.io/v1".into();
    request["metadata"] = json!({
        "name": name,
        "namespace": namespace,
        "creationTimestamp": ctx.now.to_string(),
    });
    request["status"] = json!({
        "token": issued.token,
        "expirationTimestamp": Time::from_unix(issued.expires_at).to_string(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use v8s_store::{Expect, Op};

    use super::super::fixture::{Fixture, causes};
    use super::*;
    use crate::registry::write::encode;

    #[tokio::test]
    async fn enforcing_mountable_secrets_is_refused() {
        let f = Fixture::new("", "serviceaccounts").await;
        let expected = [
            "metadata.annotations[kubernetes.io/enforce-mountable-secrets]: Forbidden: not \
             supported; separate secrets by namespace",
        ];
        let mut account = json!({"metadata": {"name": "a"}, "secrets": [{"name": "s"}]});
        let mut created = f.create(account.clone()).await.unwrap();
        for object in [&mut account, &mut created] {
            object["metadata"]["annotations"] = json!({ENFORCE_MOUNTABLE_SECRETS: "true"});
        }
        account["metadata"]["name"] = "b".into();
        assert_eq!(causes(&f.create(account).await.unwrap_err()), expected);
        let refused = f.update(None, &created).await.unwrap_err();
        assert_eq!(causes(&refused), expected);
        assert_eq!(unenforced(&f.registry).unwrap(), (0, Vec::new()));

        // One that is stored all the same is told of.
        let stored = encode(&created).unwrap();
        let info = f.registry.resource(&ACCOUNTS).unwrap();
        let put = Op::Put {
            key: info.key(Some("default"), "a"),
            value: stored.bytes.clone(),
            revision_at: Some(stored.rv_offset),
            expect: Expect::Any,
            ttl: None,
        };
        f.registry.commit(vec![put]).await.unwrap();
        let found = unenforced(&f.registry).unwrap();
        assert_eq!(found, (1, vec!["default/a".to_owned()]));
        created["metadata"]["labels"] = json!({"b": "c"});
        let meta = created["metadata"].as_object_mut().unwrap();
        meta.remove("resourceVersion");
        let refused = f.update(None, &created).await.unwrap_err();
        assert_eq!(causes(&refused), expected);
        f.update(None, &json!({"metadata": {"name": "a"}}))
            .await
            .unwrap();
        assert_eq!(unenforced(&f.registry).unwrap().0, 0);
    }

    fn webhook(kind: &str) -> Value {
        json!({
            "kind": kind,
            "apiVersion": "admissionregistration.k8s.io/v1",
            "name": "my-webhook",
            "uid": "uid-123",
        })
    }

    #[test]
    fn attestations_as_upstream() {
        let validating = || webhook("ValidatingWebhookConfiguration");
        let one = || json!(["https://example.com"]);
        let pod = json!({"kind": "Pod", "apiVersion": "v1", "name": "my-pod", "uid": "uid-123"});
        let cases = [
            (json!({}), ""),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {"admissionReviewAPIGroups": ["apps"]},
                }),
                "",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {"admissionReviewAPIGroups": ["*"]},
                }),
                "",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {"admissionReviewAPIGroups": []},
                }),
                "spec.attestations[admissionReviewAPIGroups]: Invalid value: []: must specify a \
                 single value",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {
                        "admissionReviewAPIGroups": ["apps"],
                        "unknownKey": ["value"],
                    },
                }),
                "spec.attestations: Invalid value: {\"admissionReviewAPIGroups\":[\"apps\"],\
                 \"unknownKey\":[\"value\"]}: webhook bound requests require exactly one \
                 admissionReviewAPIGroups attestation",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": webhook("MutatingWebhookConfiguration"),
                    "attestations": {"admissionReviewAPIGroups": ["apps", "extensions"]},
                }),
                "spec.attestations[admissionReviewAPIGroups]: Invalid value: \
                 [\"apps\",\"extensions\"]: must specify a single value",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {"admissionReviewAPIGroups": [""]},
                }),
                "spec.attestations[admissionReviewAPIGroups][0]: Invalid value: \"\": may not be \
                 an empty string",
            ),
            (
                json!({
                    "boundObjectRef": pod,
                    "attestations": {"admissionReviewAPIGroups": ["apps"]},
                }),
                "spec.attestations: Invalid value: {\"admissionReviewAPIGroups\":[\"apps\"]}: \
                 attestations may only be specified with a webhook bound object reference",
            ),
            (
                json!({"attestations": {"admissionReviewAPIGroups": ["apps"]}}),
                "spec.attestations: Invalid value: {\"admissionReviewAPIGroups\":[\"apps\"]}: \
                 attestations may only be specified with a webhook bound object reference",
            ),
            (
                json!({"audiences": one(), "boundObjectRef": validating()}),
                "spec.attestations: Invalid value: null: webhook bound requests require exactly \
                 one admissionReviewAPIGroups attestation",
            ),
            (
                json!({
                    "audiences": one(),
                    "boundObjectRef": validating(),
                    "attestations": {"unknownKey": ["value"]},
                }),
                "spec.attestations[unknownKey]: Unsupported value: \"unknownKey\": supported \
                 values: \"admissionReviewAPIGroups\"",
            ),
            (
                json!({
                    "audiences": ["https://a.com", "https://b.com"],
                    "boundObjectRef": validating(),
                    "attestations": {"admissionReviewAPIGroups": ["apps"]},
                }),
                "spec.audiences: Invalid value: [\"https://a.com\",\"https://b.com\"]: must be \
                 length 1 when bound to a webhook config",
            ),
        ];
        for (mut spec, expected) in cases {
            spec["expirationSeconds"] = (MIN_EXPIRATION_SECONDS + 1).into();
            let found = validate(&spec).aggregate().unwrap_or_default();
            assert_eq!(found, expected, "{spec}");
        }
    }

    #[test]
    fn a_webhook_attests_a_valid_group() {
        let attested = json!({"admissionReviewAPIGroups": ["Not A Group"]});
        let errors = validate_attestations(Some(&attested), &Path::new("spec"));
        let errors: Vec<_> = errors.into_iter().collect();
        assert!(!errors.is_empty());
        for error in errors {
            assert!(error.detail.starts_with("must specify a valid API Group: "));
        }
    }
}
