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
const ENFORCE_MOUNTABLE_SECRETS: &str = "kubernetes.io/enforce-mountable-secrets";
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

/// Every secret the pod's volumes and containers name, image pull secrets aside.
fn secret_names(pod: &Value) -> BTreeSet<&str> {
    const VOLUME_SOURCES: [&str; 10] = [
        "/secret/secretName",
        "/azureFile/secretName",
        "/cephfs/secretRef/name",
        "/cinder/secretRef/name",
        "/flexVolume/secretRef/name",
        "/rbd/secretRef/name",
        "/scaleIO/secretRef/name",
        "/iscsi/secretRef/name",
        "/storageos/secretRef/name",
        "/csi/nodePublishSecretRef/name",
    ];
    let mut names = BTreeSet::new();
    for volume in list(pod, "/spec/volumes") {
        names.extend(VOLUME_SOURCES.iter().map(|pointer| text(volume, pointer)));
        for source in list(volume, "/projected/sources") {
            names.insert(text(source, "/secret/name"));
        }
    }
    for kind in CONTAINER_KINDS {
        for container in list(pod, &format!("/spec/{kind}")) {
            for from in list(container, "/envFrom") {
                names.insert(text(from, "/secretRef/name"));
            }
            for env in list(container, "/env") {
                names.insert(text(env, "/valueFrom/secretKeyRef/name"));
            }
        }
    }
    names.remove("");
    names
}

fn has_secret_reference(pod: &Value) -> bool {
    !secret_names(pod).is_empty() || !list(pod, "/spec/imagePullSecrets").is_empty()
}

fn enforces_mountable_secrets(account: &Value) -> bool {
    account
        .pointer("/metadata/annotations")
        .and_then(|a| a.get(ENFORCE_MOUNTABLE_SECRETS))
        .and_then(Value::as_str)
        .is_some_and(|v| matches!(v, "1" | "t" | "T" | "TRUE" | "true" | "True"))
}

fn check_mountable_secrets(
    account: &Value,
    pod: &Value,
    old: Option<&Value>,
) -> Result<(), String> {
    let mountable: BTreeSet<&str> = list(account, "/secrets")
        .iter()
        .map(|s| text(s, "/name"))
        .collect();
    let mut disallowed: BTreeSet<&str> =
        secret_names(pod).difference(&mountable).copied().collect();
    if let Some(old) = old {
        let before = secret_names(old);
        disallowed.retain(|name| !before.contains(name));
    }
    if disallowed.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = disallowed.iter().map(|n| format!("{n:?}")).collect();
    Err(format!(
        "pod references secrets [{}] which are not allowed because service account {} does not \
         reference them",
        names.join(" "),
        text(account, "/metadata/name")
    ))
}

fn limit_secret_references(account: &Value, pod: &Value) -> Result<(), String> {
    check_mountable_secrets(account, pod, None)?;
    let allowed: BTreeSet<&str> = list(account, "/imagePullSecrets")
        .iter()
        .map(|s| text(s, "/name"))
        .collect();
    for (index, secret) in list(pod, "/spec/imagePullSecrets").iter().enumerate() {
        let name = text(secret, "/name");
        if !allowed.contains(name) {
            return Err(format!(
                "imagePullSecrets[{index}].name=\"{name}\" is not allowed because service \
                 account {} does not reference that imagePullSecret",
                text(account, "/metadata/name")
            ));
        }
    }
    Ok(())
}

fn ignores(request: &Request<'_>, object: &Value) -> bool {
    !request.is_resource("", "pods")
        || !matches!(request.subresource, "" | "ephemeralcontainers" | "dynamic")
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
        let account = account(request, pod)?;
        if enforces_mountable_secrets(&account) {
            limit_secret_references(&account, pod).map_err(|e| request.forbidden(pod, e))?;
        }
        Ok(())
    }

    fn limit_update_secret_references(request: &Request<'_>, pod: &Value) -> Result<(), Status> {
        let account = account(request, pod)?;
        if !enforces_mountable_secrets(&account) {
            return Ok(());
        }
        check_mountable_secrets(&account, pod, request.old_object)
            .map_err(|e| request.forbidden(pod, e))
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
        let mut added = false;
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
            added = true;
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
        let before = names(list(old, "/spec/containers"));
        let new_container = list(pod, "/spec/containers")
            .iter()
            .any(|c| !before.contains(text(c, "/name")));
        if added || new_container {
            return Self::limit_update_secret_references(request, pod);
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
            (Operation::Update, "ephemeralcontainers") => {
                Self::limit_update_secret_references(request, pod)
            }
            (Operation::Update, "dynamic") => Self::validate_dynamic_update(request, pod),
            _ => Ok(()),
        }
    }
}
