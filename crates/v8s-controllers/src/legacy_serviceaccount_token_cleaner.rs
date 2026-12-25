//! Cleaner of legacy ServiceAccount tokens: a token Secret that was generated for a
//! ServiceAccount and that nobody used for a year is marked invalid, and deleted when
//! nobody wanted it back for another year. Tokens users made are left alone.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::ServiceAccount;
use serde::Deserialize;
use serde_json::{Value, json};
use v8s_api::client::{
    Client, DeleteOptions, ListOptions, Object, Patch, Preconditions, WriteOptions,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::legacy_token::{
    INVALID_SINCE_LABEL, LAST_USED_LABEL, TRACKING_CONFIG_MAP, TRACKING_NAMESPACE,
    TRACKING_SINCE_KEY, day, start_of,
};
use v8s_api::meta;
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::framework::resource::PODS;
use crate::framework::{Clock, Context, Informer, Informers, Shutdown};
use crate::root_ca_publisher::CONFIG_MAPS;
use crate::serviceaccount::SERVICE_ACCOUNTS;
use crate::serviceaccount_token::{
    NAME_ANNOTATION, SECRET_FIELD_SELECTOR, SECRET_TYPE, SECRETS, UID_ANNOTATION,
};

const COMPONENT: &str = "legacy-serviceaccount-token-cleaner-controller";
const SYNC_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const DAY_SECONDS: i64 = 24 * 60 * 60;
/// How long a token is left unused before it is marked invalid, and how long it is left
/// so before it is deleted.
const CLEAN_UP_SECONDS: i64 = 365 * DAY_SECONDS;

pub struct LegacyServiceAccountTokenCleaner {
    /// Reads the token Secrets, as the controller manager.
    reader: Arc<dyn Client>,
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    informers: Arc<Informers>,
    service_accounts: Arc<Informer>,
    pods: Arc<Informer>,
}

/// What becomes of a token Secret nobody uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    MarkInvalid,
    Keep,
    Delete,
}

/// The days one sweep goes by.
struct Sweep {
    today: String,
    /// What was made at or after this time is left alone.
    preserve_from: Time,
    /// What was used, or marked, on this day or after it is left alone.
    preserve_day: String,
}

impl Sweep {
    /// `None` while tokens have not been tracked for long enough to know what is unused.
    fn at(now: Time, tracked_since: Time) -> Option<Self> {
        // Tracking began at some time of that day: the day after is the first whole one.
        let first_day = tracked_since.unix().saturating_add(DAY_SECONDS);
        if now.unix() < first_day.saturating_add(CLEAN_UP_SECONDS) {
            return None;
        }
        let preserve_from = Time::from_unix(now.unix() - CLEAN_UP_SECONDS);
        Some(Self {
            today: day(now),
            preserve_from,
            preserve_day: day(preserve_from),
        })
    }

    /// Whether what the Secret says of itself allows cleaning it up.
    fn is_unused(&self, secret: &Object) -> bool {
        let meta = &secret.meta;
        let is_token = secret
            .decode::<Typed>()
            .is_ok_and(|typed| typed.kind == SECRET_TYPE);
        let is_old = meta
            .creation_timestamp
            .is_some_and(|created| created < self.preserve_from);
        // Without the label the token was not used since tracking began. A label that
        // cannot be read does not say when it was.
        let unused = meta
            .labels
            .get(LAST_USED_LABEL)
            .is_none_or(|used| start_of(used).is_some() && used < self.preserve_day.as_str());
        is_token && is_old && meta.deletion_timestamp.is_none() && unused
    }

    fn step(&self, secret: &Object) -> Step {
        let since = secret.meta.labels.get(INVALID_SINCE_LABEL);
        match since.filter(|since| start_of(since).is_some()) {
            None => Step::MarkInvalid,
            Some(since) if since >= self.preserve_day.as_str() => Step::Keep,
            Some(_) => Step::Delete,
        }
    }
}

#[derive(Deserialize)]
struct Typed {
    #[serde(default, rename = "type")]
    kind: String,
}

/// Where the sources of a volume name a Secret.
const VOLUME_SECRETS: [&str; 10] = [
    "/azureFile/secretName",
    "/cephfs/secretRef/name",
    "/cinder/secretRef/name",
    "/csi/nodePublishSecretRef/name",
    "/flexVolume/secretRef/name",
    "/iscsi/secretRef/name",
    "/rbd/secretRef/name",
    "/scaleIO/secretRef/name",
    "/secret/secretName",
    "/storageos/secretRef/name",
];

fn items<'a>(value: &'a Value, path: &str) -> impl Iterator<Item = &'a Value> + use<'a> {
    let list = value.pointer(path).and_then(Value::as_array);
    list.into_iter().flatten()
}

/// The names of the Secrets a pod refers to: for pulling images, in the environment of
/// any of its containers and in its volumes.
fn pod_secrets(pod: &Value) -> HashSet<String> {
    let mut found: Vec<Option<&Value>> = Vec::new();
    let pulls = items(pod, "/spec/imagePullSecrets");
    found.extend(pulls.map(|reference| reference.get("name")));
    for containers in ["containers", "initContainers", "ephemeralContainers"] {
        for container in items(pod, &format!("/spec/{containers}")) {
            let whole = items(container, "/envFrom");
            found.extend(whole.map(|source| source.pointer("/secretRef/name")));
            let keys = items(container, "/env");
            found.extend(keys.map(|variable| variable.pointer("/valueFrom/secretKeyRef/name")));
        }
    }
    for volume in items(pod, "/spec/volumes") {
        found.extend(VOLUME_SECRETS.map(|path| volume.pointer(path)));
        let projected = items(volume, "/projected/sources");
        found.extend(projected.map(|source| source.pointer("/secret/name")));
    }
    let names = found.into_iter().flatten().filter_map(Value::as_str);
    names.map(str::to_owned).collect()
}

impl LegacyServiceAccountTokenCleaner {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        Arc::new(Self {
            reader: ctx.client.clone(),
            client: ctx.client_for("legacy-service-account-token-cleaner"),
            clock: ctx.clock.clone(),
            informers: ctx.informers.clone(),
            service_accounts: ctx.informers.informer(&SERVICE_ACCOUNTS),
            pods: ctx.informers.informer(&PODS),
        })
    }

    /// The day the API servers began to record the use of tokens, if they say so.
    async fn tracked_since(&self) -> Result<Option<Time>, Status> {
        let target = ResourceRef::namespaced(CONFIG_MAPS, TRACKING_NAMESPACE, TRACKING_CONFIG_MAP);
        let config_map: Value = match self.client.get(&target).await {
            Ok(object) => object.decode().map_err(Status::internal_error)?,
            Err(status) if status.is_not_found() => return Ok(None),
            Err(status) => return Err(status),
        };
        Ok(config_map["data"][TRACKING_SINCE_KEY]
            .as_str()
            .and_then(start_of))
    }

    /// Whether the ServiceAccount the Secret names exists and lists the Secret, which is
    /// what tells a generated token from one a user made.
    fn is_auto_generated(&self, secret: &Object) -> Result<bool, Status> {
        let annotations = meta::annotations(&secret.bytes).map_err(Status::internal_error)?;
        let name = annotations.get(NAME_ANNOTATION).unwrap_or_default();
        let uid = annotations.get(UID_ANNOTATION).unwrap_or_default();
        let Some(account) = self.service_accounts.get(&secret.meta.namespace, name) else {
            return Ok(false);
        };
        if !uid.is_empty() && *uid != *account.meta.uid {
            return Ok(false);
        }
        let account: ServiceAccount = account.decode().map_err(Status::internal_error)?;
        Ok(account
            .secrets
            .iter()
            .flatten()
            .any(|reference| reference.name.as_deref() == Some(&*secret.meta.name)))
    }

    /// The names of the Secrets the pods of a namespace refer to.
    fn secrets_in_use(&self, namespace: &str) -> Result<HashSet<String>, Status> {
        let mut names = HashSet::new();
        for pod in self.pods.in_namespace(namespace) {
            let pod: Value = pod.decode().map_err(Status::internal_error)?;
            names.extend(pod_secrets(&pod));
        }
        Ok(names)
    }

    async fn mark_invalid(&self, secret: &Object, today: &str) -> Result<(), Status> {
        let target = ResourceRef::namespaced(SECRETS, &*secret.meta.namespace, &*secret.meta.name);
        let patch = json!({
            "metadata": {"uid": &*secret.meta.uid, "labels": {INVALID_SINCE_LABEL: today}},
        });
        let patch = Patch::merge(patch.to_string());
        self.client
            .patch(&target, patch, &WriteOptions::default())
            .await
            .map(drop)
    }

    /// Deletes the Secret as it was read: one that changed since may have been used.
    async fn delete(&self, secret: &Object) -> Result<(), Status> {
        let target = ResourceRef::namespaced(SECRETS, &*secret.meta.namespace, &*secret.meta.name);
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: None,
                resource_version: Some(secret.meta.resource_version.to_string()),
            },
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Err(status) if !status.is_conflict() && !status.is_not_found() => Err(status),
            _ => Ok(()),
        }
    }

    async fn clean(
        &self,
        sweep: &Sweep,
        secret: &Object,
        in_use: &mut HashMap<String, HashSet<String>>,
    ) -> Result<(), Status> {
        if !sweep.is_unused(secret) || !self.is_auto_generated(secret)? {
            return Ok(());
        }
        let (namespace, name) = (&*secret.meta.namespace, &*secret.meta.name);
        let used = match in_use.entry(namespace.to_owned()) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(unknown) => unknown.insert(self.secrets_in_use(namespace)?),
        };
        if used.contains(name) {
            return Ok(());
        }
        match sweep.step(secret) {
            Step::Keep => Ok(()),
            Step::MarkInvalid => {
                tracing::info!(
                    namespace,
                    name,
                    "marking an unused generated service account token as invalid"
                );
                self.mark_invalid(secret, &sweep.today).await
            }
            Step::Delete => {
                tracing::info!(
                    namespace,
                    name,
                    "deleting an unused generated service account token"
                );
                self.delete(secret).await
            }
        }
    }

    async fn sweep(&self) -> Result<(), Status> {
        let now = Time::from_unix(self.clock.now().as_second());
        let Some(tracked_since) = self.tracked_since().await? else {
            tracing::warn!("it is not known since when service account tokens are tracked");
            return Ok(());
        };
        let Some(sweep) = Sweep::at(now, tracked_since) else {
            return Ok(());
        };
        let options = ListOptions {
            field_selector: Some(SECRET_FIELD_SELECTOR.to_owned()),
            ..ListOptions::default()
        };
        let secrets = ResourceScope::all(SECRETS);
        let secrets = self.reader.list(&secrets, &options).await?;
        let mut in_use = HashMap::new();
        for secret in secrets.items {
            if let Err(status) = self.clean(&sweep, &secret, &mut in_use).await {
                let meta = &secret.meta;
                tracing::warn!(namespace = %meta.namespace, name = %meta.name, error = %status, "unable to clean up a service account token");
            }
        }
        Ok(())
    }

    /// Sweeps once a day until shutdown.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        tokio::select! {
            () = self.informers.wait_synced() => {}
            _ = shutdown.wait_for(|stop| *stop) => return,
        }
        self.informers.begin(COMPONENT);
        loop {
            if let Err(error) = self.sweep().await {
                tracing::warn!(%error, "unable to look for unused service account tokens");
            }
            tokio::select! {
                () = tokio::time::sleep(SYNC_INTERVAL) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }
}

#[cfg(test)]
mod tests;
