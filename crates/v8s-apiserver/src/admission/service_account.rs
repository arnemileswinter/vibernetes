use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};
use crate::registry::generate_name;

static SERVICE_ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");

const DEFAULT_ACCOUNT: &str = "default";
const VOLUME_PREFIX: &str = "kube-api-access-";
const MOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";
/// The lifetime asked for the mounted token; the token issuer extends it.
const TOKEN_EXPIRATION_SECONDS: i64 = 60 * 60 + 7;

/// Gives every pod a service account, mounts the account's token into its containers and
/// hands it the account's image pull secrets.
pub struct ServiceAccount;

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn is_mirror(pod: &Value) -> bool {
    pod.pointer("/metadata/annotations")
        .and_then(Value::as_object)
        .is_some_and(|a| a.contains_key(MIRROR_ANNOTATION))
}

fn token_volume() -> Value {
    json!({
        "defaultMode": 0o644,
        "sources": [
            {"serviceAccountToken": {"path": "token", "expirationSeconds": TOKEN_EXPIRATION_SECONDS}},
            {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
            {"downwardAPI": {"items": [{
                "path": "namespace",
                "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"},
            }]}},
        ],
    })
}

fn mounts_token(container: &Value) -> bool {
    list(container, "/volumeMounts")
        .iter()
        .any(|mount| text(mount, "/mountPath") == MOUNT_PATH)
}

/// Mounts the volume into the container unless something is mounted at the token path.
fn mount(container: &mut Value, volume: &str) -> bool {
    if mounts_token(container) {
        return false;
    }
    let Some(container) = container.as_object_mut() else {
        return false;
    };
    let mounts = container
        .entry("volumeMounts")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(mounts) = mounts.as_array_mut() {
        mounts.push(json!({"name": volume, "readOnly": true, "mountPath": MOUNT_PATH}));
    }
    true
}

fn mount_token(pod: &mut Value) -> Result<(), Status> {
    let existing = list(pod, "/spec/volumes")
        .iter()
        .map(|volume| text(volume, "/name"))
        .find(|name| name.starts_with(VOLUME_PREFIX))
        .map(str::to_owned);
    let volume = match &existing {
        Some(name) => name.clone(),
        None => generate_name(VOLUME_PREFIX)?,
    };
    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    let mut needed = false;
    for kind in ["initContainers", "containers"] {
        for container in spec
            .get_mut(kind)
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            needed |= mount(container, &volume);
        }
    }
    if existing.is_none() && needed {
        let volumes = spec
            .entry("volumes")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(volumes) = volumes.as_array_mut() {
            volumes.push(json!({"name": volume, "projected": token_volume()}));
        }
    }
    Ok(())
}

fn should_automount(account: &Value, pod: &Value) -> bool {
    pod.pointer("/spec/automountServiceAccountToken")
        .and_then(Value::as_bool)
        .or_else(|| {
            account
                .get("automountServiceAccountToken")
                .and_then(Value::as_bool)
        })
        .unwrap_or(true)
}

const CONTAINER_KINDS: [&str; 3] = ["initContainers", "containers", "ephemeralContainers"];

/// Whether the pod's volumes, containers or image pulls name a secret.
fn has_secret_reference(pod: &Value) -> bool {
    const VOLUME_SOURCES: [&str; 3] = [
        "/secret/secretName",
        "/iscsi/secretRef/name",
        "/csi/nodePublishSecretRef/name",
    ];
    let named = |value: &Value, pointer: &str| !text(value, pointer).is_empty();
    let in_volumes = list(pod, "/spec/volumes").iter().any(|volume| {
        VOLUME_SOURCES.iter().any(|pointer| named(volume, pointer))
            || list(volume, "/projected/sources")
                .iter()
                .any(|source| named(source, "/secret/name"))
    });
    let in_containers = CONTAINER_KINDS.iter().any(|kind| {
        list(pod, &format!("/spec/{kind}")).iter().any(|container| {
            list(container, "/envFrom")
                .iter()
                .any(|from| named(from, "/secretRef/name"))
                || list(container, "/env")
                    .iter()
                    .any(|env| named(env, "/valueFrom/secretKeyRef/name"))
        })
    });
    in_volumes || in_containers || !list(pod, "/spec/imagePullSecrets").is_empty()
}

fn ignores(request: &Request<'_>, object: &Value) -> bool {
    !request.is_resource("", "pods")
        || !matches!(request.subresource, "" | "dynamic")
        || !object.is_object()
}

fn account(request: &Request<'_>, pod: &Value) -> Result<Value, Status> {
    let name = text(pod, "/spec/serviceAccountName");
    if name.is_empty() {
        return Err(request.forbidden(
            pod,
            format_args!(
                "no service account specified for pod {}/{}",
                request.namespace,
                text(pod, "/metadata/name")
            ),
        ));
    }
    let lookup = request.get(&SERVICE_ACCOUNTS, Some(request.namespace), name);
    match lookup {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(request.forbidden(
            pod,
            format_args!(
                "error looking up service account {}/{name}: serviceaccount \"{name}\" not found",
                request.namespace
            ),
        )),
        Err(status) => Err(request.forbidden(
            pod,
            format_args!(
                "error looking up service account {}/{name}: {}",
                request.namespace, status.message
            ),
        )),
    }
}

fn names(containers: &[Value]) -> BTreeSet<&str> {
    containers.iter().map(|c| text(c, "/name")).collect()
}

/// A container added to a running pod gets the token mount its siblings have.
fn admit_dynamic_update(request: &Request<'_>, pod: &mut Value) {
    let Some(old) = request.old_object else {
        return;
    };
    if pod
        .pointer("/spec/automountServiceAccountToken")
        .and_then(Value::as_bool)
        == Some(false)
    {
        return;
    }
    let name = text(pod, "/spec/serviceAccountName");
    if !name.is_empty()
        && let Ok(Some(account)) = request.get(&SERVICE_ACCOUNTS, Some(request.namespace), name)
        && !should_automount(&account, pod)
    {
        return;
    }
    let Some(volume) = list(old, "/spec/volumes")
        .iter()
        .map(|v| text(v, "/name"))
        .find(|name| name.starts_with(VOLUME_PREFIX))
    else {
        return;
    };
    if !list(pod, "/spec/volumes")
        .iter()
        .any(|v| text(v, "/name") == volume)
    {
        return;
    }
    let before = names(list(old, "/spec/containers"));
    for container in pod
        .pointer_mut("/spec/containers")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if !before.contains(text(container, "/name")) {
            mount(container, volume);
        }
    }
}

impl ServiceAccount {
    fn validate_create(request: &Request<'_>, pod: &Value) -> Result<(), Status> {
        if is_mirror(pod) {
            let refused = if !text(pod, "/spec/serviceAccountName").is_empty() {
                "a mirror pod may not reference service accounts"
            } else if has_secret_reference(pod) {
                "a mirror pod may not reference secrets"
            } else if list(pod, "/spec/volumes").iter().any(|volume| {
                list(volume, "/projected/sources")
                    .iter()
                    .any(|source| source.get("serviceAccountToken").is_some())
            }) {
                "a mirror pod may not use ServiceAccountToken volume projections"
            } else {
                return Ok(());
            };
            return Err(request.forbidden(pod, refused));
        }
        account(request, pod).map(drop)
    }

    fn validate_dynamic_update(request: &Request<'_>, pod: &Value) -> Result<(), Status> {
        let Some(old) = request.old_object else {
            return Err(request.forbidden(pod, "expected an old pod but got a <nil>"));
        };
        let volumes = |pod| -> BTreeSet<&str> {
            list(pod, "/spec/volumes")
                .iter()
                .map(|v| text(v, "/name"))
                .collect()
        };
        let (now, before) = (volumes(pod), volumes(old));
        for name in now.difference(&before) {
            if name.starts_with(VOLUME_PREFIX) {
                return Err(request.forbidden(
                    pod,
                    format_args!(
                        "volumes with prefix {VOLUME_PREFIX:?} are reserved for service account \
                         tokens and cannot be added dynamically"
                    ),
                ));
            }
        }
        if before
            .difference(&now)
            .any(|name| name.starts_with(VOLUME_PREFIX))
        {
            return Err(request.forbidden(
                pod,
                format_args!(
                    "volumes with prefix {VOLUME_PREFIX:?} are reserved for service account \
                     tokens and cannot be removed dynamically"
                ),
            ));
        }
        Ok(())
    }
}

impl Plugin for ServiceAccount {
    fn name(&self) -> &'static str {
        "ServiceAccount"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        pod: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if ignores(request, pod) {
            return Ok(());
        }
        match (request.operation, request.subresource) {
            (Operation::Create, _) => {}
            (Operation::Update, "dynamic") => {
                admit_dynamic_update(request, pod);
                return Ok(());
            }
            _ => return Ok(()),
        }
        if is_mirror(pod) {
            return Self::validate_create(request, pod);
        }
        if text(pod, "/spec/serviceAccountName").is_empty()
            && let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut)
        {
            spec.insert("serviceAccountName".to_owned(), DEFAULT_ACCOUNT.into());
            spec.insert("serviceAccount".to_owned(), DEFAULT_ACCOUNT.into());
        }
        let account = account(request, pod)?;
        if should_automount(&account, pod) {
            mount_token(pod)?;
        }
        let pull_secrets: Vec<Value> = list(&account, "/imagePullSecrets")
            .iter()
            .map(|secret| json!({"name": text(secret, "/name")}))
            .collect();
        if list(pod, "/spec/imagePullSecrets").is_empty()
            && !pull_secrets.is_empty()
            && let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut)
        {
            spec.insert("imagePullSecrets".to_owned(), pull_secrets.into());
        }
        Self::validate_create(request, pod)
    }

    fn validate(
        &self,
        request: &Request<'_>,
        pod: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if ignores(request, pod) {
            return Ok(());
        }
        match (request.operation, request.subresource) {
            (Operation::Create, _) => Self::validate_create(request, pod),
            (Operation::Update, "dynamic") => Self::validate_dynamic_update(request, pod),
            _ => Ok(()),
        }
    }
}
