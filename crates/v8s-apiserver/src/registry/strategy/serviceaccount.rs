//! ServiceAccounts, and the `token` subresource that issues their bound tokens.

use std::time::SystemTime;

use serde_json::json;
use v8s_api::ident::{GroupKind, GroupResource, ResourceRef};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, SubresourceFuture};
use crate::authn::{Binding, BoundKind, ObjectRef, ServiceAccountLookup, TokenSpec};
use crate::registry::WriteOptions;
use crate::registry::objectmeta::meta_str;

const DEFAULT_EXPIRATION_SECONDS: i64 = 3600;
const MIN_EXPIRATION_SECONDS: i64 = 600;
const MAX_EXPIRATION_SECONDS: i64 = 1 << 32;

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn invalid(
    field: &str,
    value: impl Into<v8s_api::status::field::BadValue>,
    detail: &str,
) -> Status {
    let error = Error::invalid(&Path::new("spec").child(field), value, detail);
    let kind = GroupKind::new("authentication.k8s.io", "TokenRequest");
    Status::invalid(&kind, "", &error.into())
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
    let (kind, name, uid) = (
        text(reference, "/kind"),
        text(reference, "/name"),
        text(reference, "/uid"),
    );
    let (bound, resource, namespace) = match kind {
        "Pod" => (BoundKind::Pod, "pods", namespace),
        "Secret" => (BoundKind::Secret, "secrets", namespace),
        "Node" => (BoundKind::Node, "nodes", ""),
        other => {
            let detail = "supported kinds are Pod, Secret and Node";
            return Err(invalid("boundObjectRef", other, detail));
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

pub struct ServiceAccount;

impl Strategy for ServiceAccount {
    fn generation(&self) -> Generation {
        Generation::Untracked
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
    for (field, expected) in [
        ("name", name),
        ("namespace", namespace),
        ("uid", meta_str(account, "uid")),
    ] {
        let given = meta_str(request, field);
        if !given.is_empty() && given != expected {
            let detail = format!("must match the service account {field} if specified");
            let error = Error::invalid(&Path::new("metadata").child(field), given, detail);
            let kind = GroupKind::new("authentication.k8s.io", "TokenRequest");
            return Err(Status::invalid(&kind, name, &error.into()));
        }
    }
    let requested = request
        .pointer("/spec/expirationSeconds")
        .and_then(Value::as_i64);
    let expiration = requested.unwrap_or(DEFAULT_EXPIRATION_SECONDS);
    if expiration < MIN_EXPIRATION_SECONDS {
        let detail = "may not specify a duration less than 10 minutes";
        return Err(invalid("expirationSeconds", expiration, detail));
    }
    if expiration > MAX_EXPIRATION_SECONDS {
        let detail = "may not specify a duration larger than 2^32 seconds";
        return Err(invalid("expirationSeconds", expiration, detail));
    }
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
    let binding = binding(ctx, namespace, name, request)?;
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
    request["kind"] = "TokenRequest".into();
    request["apiVersion"] = "authentication.k8s.io/v1".into();
    request["metadata"] = json!({
        "name": name,
        "namespace": namespace,
        "creationTimestamp": ctx.now.to_string(),
    });
    request["spec"]["audiences"] = json!(audiences);
    request["spec"]["expirationSeconds"] = expiration.into();
    request["status"] = json!({
        "token": issued.token,
        "expirationTimestamp": Time::from_unix(issued.expires_at).to_string(),
    });
    Ok(())
}
