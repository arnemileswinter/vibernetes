//! Legacy ServiceAccount token Secrets: a Secret of type `kubernetes.io/service-account-token`
//! that names an existing ServiceAccount is filled with a signed token, the root CA and the
//! namespace; one whose account is gone is deleted.

use std::sync::{Arc, Weak};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{Secret, ServiceAccount};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey, Store, reflect};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{
    Client, DeleteOptions, ListWatch, ListWatchOptions, Object, Preconditions, WriteOptions,
};
use v8s_api::contain::contained;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta;
use v8s_api::status::Status;

use crate::framework::{Context, Informer, Informers, RESYNC, Shutdown, rewritten};
use crate::serviceaccount::SERVICE_ACCOUNTS;

pub(crate) const SECRETS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "secrets");

const COMPONENT: &str = "serviceaccount-token-controller";
pub const SECRET_TYPE: &str = "kubernetes.io/service-account-token";
/// Selects the Secrets this controller needs to see.
pub const SECRET_FIELD_SELECTOR: &str = "type=kubernetes.io/service-account-token";

pub(crate) const NAME_ANNOTATION: &str = "kubernetes.io/service-account.name";
pub(crate) const UID_ANNOTATION: &str = "kubernetes.io/service-account.uid";
const TOKEN_KEY: &str = "token";
const ROOT_CA_KEY: &str = "ca.crt";
const NAMESPACE_KEY: &str = "namespace";

/// What a legacy token asserts: the account and the Secret that holds the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTokenClaims<'a> {
    pub namespace: &'a str,
    pub service_account_name: &'a str,
    pub service_account_uid: &'a str,
    pub secret_name: &'a str,
}

#[derive(Debug, thiserror::Error)]
#[error("signing service account token: {0}")]
pub struct TokenSignError(pub String);

/// Implemented by the server with its service-account signing key.
pub trait TokenSigner: Send + Sync {
    /// A signed token without expiry that the server's authenticator accepts while the Secret
    /// and the account exist.
    ///
    /// # Errors
    /// When no signing key is usable.
    fn sign_legacy(&self, claims: &LegacyTokenClaims<'_>) -> Result<String, TokenSignError>;
}

/// The account a token Secret names: its name and, if recorded, its UID.
fn account_of(secret: &Object) -> Option<(String, String)> {
    let annotations = meta::annotations(&secret.bytes).ok()?;
    let name = annotations.get(NAME_ANNOTATION).filter(|n| !n.is_empty())?;
    Some((
        name.to_owned(),
        annotations
            .get(UID_ANNOTATION)
            .unwrap_or_default()
            .to_owned(),
    ))
}

#[derive(Clone, Copy)]
struct Missing {
    ca: bool,
    namespace: bool,
    token: bool,
}

impl Missing {
    fn of(secret: &Secret, root_ca: &str) -> Self {
        let data = |key: &str| secret.data.as_ref().and_then(|d| d.get(key));
        Self {
            ca: !root_ca.is_empty()
                && data(ROOT_CA_KEY).is_none_or(|ca| ca.0 != root_ca.as_bytes()),
            namespace: data(NAMESPACE_KEY).is_none_or(|n| n.0.is_empty()),
            token: data(TOKEN_KEY).is_none_or(|t| t.0.is_empty()),
        }
    }

    fn any(self) -> bool {
        self.ca || self.namespace || self.token
    }
}

/// The Secret completed for `account`, or `None` when it lacks nothing.
fn completed(
    secret: &Secret,
    account: &ServiceAccount,
    root_ca: &str,
    signer: &dyn TokenSigner,
) -> Result<Option<Secret>, TokenSignError> {
    let missing = Missing::of(secret, root_ca);
    if !missing.any() {
        return Ok(None);
    }
    let namespace = secret.metadata.namespace.as_deref().unwrap_or_default();
    let account_name = account.metadata.name.as_deref().unwrap_or_default();
    let account_uid = account.metadata.uid.as_deref().unwrap_or_default();
    let mut new = secret.clone();
    let new_data = new.data.get_or_insert_default();
    if missing.ca {
        new_data.insert(
            ROOT_CA_KEY.to_owned(),
            ByteString(root_ca.as_bytes().to_vec()),
        );
    }
    if missing.namespace {
        new_data.insert(
            NAMESPACE_KEY.to_owned(),
            ByteString(namespace.as_bytes().to_vec()),
        );
    }
    if missing.token {
        let token = signer.sign_legacy(&LegacyTokenClaims {
            namespace,
            service_account_name: account_name,
            service_account_uid: account_uid,
            secret_name: secret.metadata.name.as_deref().unwrap_or_default(),
        })?;
        new_data.insert(TOKEN_KEY.to_owned(), ByteString(token.into_bytes()));
    }
    let annotations = new.metadata.annotations.get_or_insert_default();
    annotations.insert(NAME_ANNOTATION.to_owned(), account_name.to_owned());
    annotations.insert(UID_ANNOTATION.to_owned(), account_uid.to_owned());
    Ok(Some(new))
}

fn in_namespace(store: &Store<ObjectKey>, namespace: &str) -> Vec<Object> {
    let end = format!("{namespace}\0");
    store.range(ObjectKey::new(namespace, "")..ObjectKey::new(&end, ""))
}

fn internal(error: impl std::fmt::Display) -> Status {
    Status::internal_error(error)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Work {
    Secret(ObjectKey),
    Account(ObjectKey),
}

pub struct ServiceAccountTokenController {
    client: Arc<dyn Client>,
    service_accounts: Arc<Informer>,
    informers: Arc<Informers>,
    /// Only the Secrets of type [`SECRET_TYPE`].
    secrets: Store<ObjectKey>,
    signer: Arc<dyn TokenSigner>,
    root_ca: watch::Receiver<Arc<str>>,
    // Holds each token Secret and each ServiceAccount at most once.
    queue: WorkQueue<Work>,
}

impl ServiceAccountTokenController {
    #[must_use]
    pub fn new(
        ctx: &Context,
        signer: Arc<dyn TokenSigner>,
        root_ca: watch::Receiver<Arc<str>>,
    ) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.manager_client(),
            service_accounts: ctx.informers.informer(&SERVICE_ACCOUNTS),
            informers: ctx.informers.clone(),
            secrets: Store::default(),
            signer,
            root_ca,
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.service_accounts.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Updated { key, .. } | Change::Deleted { key, .. } = change
            {
                controller.queue.add(Work::Account(key.clone()));
            }
        });
        controller
    }

    /// Follows the token Secrets and works off what they and the accounts ask for, until
    /// shutdown.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        // Changes wait here only while the queue's lock is taken.
        let (changes, mut changed) = mpsc::channel(64);
        let source = ListWatch::new(
            self.client.clone(),
            ResourceScope::all(SECRETS),
            ListWatchOptions {
                field_selector: Some(SECRET_FIELD_SELECTOR.to_owned()),
                ..ListWatchOptions::default()
            },
        );
        let reflecting = reflect(source, &self.secrets, changes);
        let enqueueing = async {
            while let Some(change) = changed.recv().await {
                self.queue.add(Work::Secret(change.key().clone()));
            }
        };
        let mut root_ca = self.root_ca.clone();
        let republishing = async {
            let mut resync = tokio::time::interval_at(Instant::now() + RESYNC, RESYNC);
            resync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut followed = true;
            loop {
                tokio::select! {
                    changed = root_ca.changed(), if followed => followed = changed.is_ok(),
                    _ = resync.tick() => {}
                }
                for secret in self.secrets.list() {
                    self.queue.add(Work::Secret(ObjectKey::of(&secret)));
                }
            }
        };
        let working = async {
            self.service_accounts.wait_synced().await;
            self.secrets.wait_synced().await;
            self.informers.begin(COMPONENT);
            while let Some(work) = self.queue.get().await {
                let result = contained(async {
                    match &work {
                        Work::Secret(key) => self.sync_secret(key).await,
                        Work::Account(key) => self.sync_service_account(key).await,
                    }
                });
                match result
                    .await
                    .unwrap_or_else(|panicked| Err(internal(panicked)))
                {
                    Ok(()) => self.queue.forget(&work),
                    Err(error) => {
                        tracing::warn!(?work, %error, "service account token sync failed");
                        self.queue.add_rate_limited(work.clone());
                    }
                }
                self.queue.done(&work);
            }
        };
        tokio::select! {
            _ = async { tokio::join!(reflecting, enqueueing, republishing, working) } => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
    }

    /// The account in the cache or, failing that, at the server, if it is the one `uid` names.
    async fn account(&self, key: &ObjectKey, uid: &str) -> Result<Option<Object>, Status> {
        let matches = |account: &Object| uid.is_empty() || *account.meta.uid == *uid;
        if let Some(account) = self.service_accounts.get_key(key).filter(matches) {
            return Ok(Some(account));
        }
        let target = ResourceRef::namespaced(SERVICE_ACCOUNTS, &*key.namespace, &*key.name);
        match self.client.get(&target).await {
            Ok(account) => Ok(Some(account).filter(matches)),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status),
        }
    }

    async fn delete_secret(&self, secret: &Object) -> Result<(), Status> {
        let target = ResourceRef::namespaced(SECRETS, &*secret.meta.namespace, &*secret.meta.name);
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(secret.meta.uid.to_string()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        match self.client.delete(&target, &options).await {
            Ok(_) => Ok(()),
            Err(status) if status.is_not_found() || status.is_conflict() => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// Fills the token Secret under `key`, or deletes it when its account does not exist.
    async fn sync_secret(&self, key: &ObjectKey) -> Result<(), Status> {
        let Some(cached) = self.secrets.get(key) else {
            return self.forget_secret(key).await;
        };
        let Some((account_name, account_uid)) = account_of(&cached) else {
            return Ok(());
        };
        let account_key = ObjectKey::new(&key.namespace, &account_name);
        let Some(account) = self.account(&account_key, &account_uid).await? else {
            return self.delete_secret(&cached).await;
        };
        let root_ca = self.root_ca.borrow().clone();
        let account: ServiceAccount = account.decode().map_err(internal)?;
        let cached_secret: Secret = cached.decode().map_err(internal)?;
        if !Missing::of(&cached_secret, &root_ca).any() {
            return Ok(());
        }
        // Sign only for the Secret as the server has it now.
        let target = ResourceRef::namespaced(SECRETS, &*key.namespace, &*key.name);
        let live = match self.client.get(&target).await {
            Ok(live) => live,
            Err(status) if status.is_not_found() => return Ok(()),
            Err(status) => return Err(status),
        };
        if live.meta.resource_version != cached.meta.resource_version {
            return Ok(());
        }
        let secret: Secret = live.decode().map_err(internal)?;
        let Some(new) = completed(&secret, &account, &root_ca, &*self.signer).map_err(internal)?
        else {
            return Ok(());
        };
        let body = rewritten(&live, &new).map_err(internal)?;
        match self
            .client
            .update(&target, body, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_conflict() || status.is_not_found() => Ok(()),
            Err(status) => Err(status),
        }
    }

    /// Removes a deleted token Secret from the `secrets` of the accounts that list it.
    async fn forget_secret(&self, key: &ObjectKey) -> Result<(), Status> {
        for cached in self.service_accounts.in_namespace(&key.namespace) {
            let mut account: ServiceAccount = cached.decode().map_err(internal)?;
            let Some(secrets) = &mut account.secrets else {
                continue;
            };
            let before = secrets.len();
            secrets.retain(|reference| reference.name.as_deref() != Some(&*key.name));
            if secrets.len() == before {
                continue;
            }
            let target =
                ResourceRef::namespaced(SERVICE_ACCOUNTS, &*key.namespace, &*cached.meta.name);
            let body = rewritten(&cached, &account).map_err(internal)?;
            match self
                .client
                .update(&target, body, &WriteOptions::default())
                .await
            {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status),
            }
        }
        Ok(())
    }

    /// Deletes the token Secrets that name the account under `key` but not the account that
    /// exists now.
    async fn sync_service_account(&self, key: &ObjectKey) -> Result<(), Status> {
        let current_uid = self
            .service_accounts
            .get_key(key)
            .map(|a| a.meta.uid.clone());
        for secret in in_namespace(&self.secrets, &key.namespace) {
            let stale = account_of(&secret).is_some_and(|(name, uid)| {
                *name == *key.name
                    && current_uid
                        .as_deref()
                        .is_none_or(|current| !uid.is_empty() && *uid != *current)
            });
            if stale {
                self.delete_secret(&secret).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
