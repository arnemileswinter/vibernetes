//! What the server writes down about tokens kept in Secrets: on each Secret the day its
//! token was last used, and in a ConfigMap since when that is done.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use tokio::time::Instant;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::legacy_token::{
    LAST_USED_LABEL, TRACKING_CONFIG_MAP, TRACKING_NAMESPACE, TRACKING_SINCE_KEY, day, start_of,
};
use v8s_api::patch::MERGE_PATCH;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Registry, UserInfo, WriteOptions, now, parse_stored, system_user};

const USER: &str = "system:apiserver";
/// How often the ConfigMap is looked after.
const PERIOD: Duration = Duration::from_secs(60);
/// The least time between two creations of the ConfigMap by this server: while servers of
/// a version that removes it take part, they do not fight over it.
const CREATION_PERIOD: Duration = Duration::from_secs(30 * 60);

/// The token Secrets, by namespace and name, on which a use is being recorded: however
/// many requests come with a token, one write is under way for it.
#[derive(Default)]
pub(super) struct TokenUses(Mutex<HashSet<(String, String)>>);

/// Ends the recording it was made for, also when that did not run to its end.
struct Recording {
    registry: Registry,
    secret: (String, String),
}

impl Recording {
    /// `None` while another one is under way.
    fn begin(registry: &Registry, namespace: &str, name: &str) -> Option<Self> {
        let secret = (namespace.to_owned(), name.to_owned());
        let uses = &registry.inner.token_uses.0;
        let first = uses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(secret.clone());
        first.then(|| Self {
            registry: registry.clone(),
            secret,
        })
    }

    async fn run(self, uid: String, day: String) {
        let (namespace, name) = &self.secret;
        let secrets = GroupVersionResource::new("", "v1", "secrets");
        let target = ResourceRef::namespaced(secrets, namespace.as_str(), name.as_str());
        let patch = json!({"metadata": {"uid": uid, "labels": {LAST_USED_LABEL: day}}});
        let written = self
            .registry
            .patch(
                &system_user(USER),
                &target,
                MERGE_PATCH,
                patch.to_string().as_bytes(),
                None,
                &WriteOptions::default(),
            )
            .await;
        if let Err(error) = written {
            tracing::error!(namespace, name, %error, "unable to label a legacy service account token with the day it was used");
        }
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        self.registry
            .inner
            .token_uses
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.secret);
    }
}

impl Registry {
    /// Labels the token Secret `name` with `day`, in the background.
    pub(super) fn record_token_use(&self, namespace: &str, name: &str, uid: &str, day: &str) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if let Some(recording) = Recording::begin(self, namespace, name) {
            runtime.spawn(recording.run(uid.to_owned(), day.to_owned()));
        }
    }

    /// Keeps the ConfigMap that says since when the use of tokens is recorded, for as long
    /// as it is polled.
    pub async fn track_legacy_tokens(&self) {
        let user = system_user(USER);
        let mut created = None;
        let mut ticks = tokio::time::interval(PERIOD);
        loop {
            ticks.tick().await;
            if let Err(status) = self.keep_tracking_since(&user, &mut created).await {
                tracing::warn!(%status, "unable to note since when legacy service account tokens are tracked");
            }
        }
    }

    /// `created` is when this server last created the ConfigMap.
    async fn keep_tracking_since(
        &self,
        user: &UserInfo,
        created: &mut Option<Instant>,
    ) -> Result<(), Status> {
        let options = WriteOptions::default();
        let config_maps = GroupVersionResource::new("", "v1", "configmaps");
        let scope = ResourceScope::namespaced(config_maps, TRACKING_NAMESPACE);
        let target = scope.object(TRACKING_CONFIG_MAP);
        let today = day(now());
        let stored = match self.get(&target) {
            Ok(stored) => stored,
            Err(status) if status.is_not_found() => {
                if created.is_some_and(|at| at.elapsed() < CREATION_PERIOD) {
                    return Ok(());
                }
                let body = json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": TRACKING_CONFIG_MAP, "namespace": TRACKING_NAMESPACE},
                    "data": {TRACKING_SINCE_KEY: today},
                });
                let body = body.to_string();
                return match self.create(user, &scope, body.as_bytes(), &options).await {
                    Ok(_) => {
                        *created = Some(Instant::now());
                        Ok(())
                    }
                    // Another server of the cluster was first.
                    Err(status) if status.is_already_exists() => {
                        *created = Some(Instant::now());
                        Ok(())
                    }
                    Err(status) => Err(status),
                };
            }
            Err(status) => return Err(status),
        };
        let mut live = parse_stored(&stored)?;
        let since = live
            .get("data")
            .and_then(|data| data.get(TRACKING_SINCE_KEY))
            .and_then(Value::as_str);
        if since.and_then(start_of).is_some() {
            return Ok(());
        }
        if !live["data"].is_object() {
            live["data"] = json!({});
        }
        live["data"][TRACKING_SINCE_KEY] = today.into();
        let body = v8s_api::value::to_canonical_bytes(&live);
        match self.update(user, &target, &body, &options).await {
            Ok(_) => Ok(()),
            // Whoever changed it meanwhile is seen on the next pass.
            Err(status) if status.is_conflict() || status.is_not_found() => Ok(()),
            Err(status) => Err(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::DeleteOptions;
    use v8s_store::{Config, Memory, Store};

    use super::*;

    async fn registry() -> Registry {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        registry
    }

    fn tracking() -> ResourceRef {
        let config_maps = GroupVersionResource::new("", "v1", "configmaps");
        ResourceRef::namespaced(config_maps, TRACKING_NAMESPACE, TRACKING_CONFIG_MAP)
    }

    fn data(registry: &Registry) -> Value {
        parse_stored(&registry.get(&tracking()).unwrap()).unwrap()["data"].clone()
    }

    async fn patch(registry: &Registry, target: &ResourceRef, patch: Value) {
        let (user, body) = (system_user("test"), patch.to_string());
        registry
            .patch(
                &user,
                target,
                MERGE_PATCH,
                body.as_bytes(),
                None,
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_day_tracking_began_is_noted_and_kept() {
        let registry = registry().await;
        let user = system_user(USER);
        let mut created = None;
        registry
            .keep_tracking_since(&user, &mut created)
            .await
            .unwrap();
        let since = data(&registry)["since"].as_str().unwrap().to_owned();
        assert!(start_of(&since).is_some(), "{since}");

        patch(
            &registry,
            &tracking(),
            json!({"data": {"since": "2020-02-29"}}),
        )
        .await;
        registry
            .keep_tracking_since(&user, &mut created)
            .await
            .unwrap();
        assert_eq!(data(&registry), json!({"since": "2020-02-29"}));
    }

    #[tokio::test]
    async fn a_day_that_cannot_be_read_becomes_today() {
        let registry = registry().await;
        let user = system_user(USER);
        let mut created = None;
        registry
            .keep_tracking_since(&user, &mut created)
            .await
            .unwrap();
        for broken in [
            json!({"data": {"since": "yesterday", "other": "kept"}}),
            json!({"data": {"since": null}}),
            json!({"data": null}),
        ] {
            patch(&registry, &tracking(), broken).await;
            registry
                .keep_tracking_since(&user, &mut created)
                .await
                .unwrap();
            let since = data(&registry)["since"].as_str().map(str::to_owned);
            assert!(since.as_deref().and_then(start_of).is_some(), "{since:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_deleted_config_map_comes_back_after_half_an_hour() {
        let registry = registry().await;
        let user = system_user(USER);
        let mut created = None;
        registry
            .keep_tracking_since(&user, &mut created)
            .await
            .unwrap();
        registry
            .delete(&user, &tracking(), &DeleteOptions::default())
            .await
            .unwrap();
        for (minutes, there) in [(1, false), (28, false), (2, true)] {
            tokio::time::advance(Duration::from_secs(minutes * 60)).await;
            registry
                .keep_tracking_since(&user, &mut created)
                .await
                .unwrap();
            assert_eq!(registry.get(&tracking()).is_ok(), there);
        }
    }

    #[tokio::test]
    async fn one_write_at_a_time_records_the_use_of_a_token() {
        let registry = registry().await;
        let user = system_user("test");
        let secrets = GroupVersionResource::new("", "v1", "secrets");
        let scope = ResourceScope::namespaced(secrets, "default");
        let body = json!({"metadata": {"name": "a"}}).to_string();
        let created = registry
            .create(&user, &scope, body.as_bytes(), &WriteOptions::default())
            .await
            .unwrap();
        let uid = parse_stored(&created.object).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned();
        let label = || {
            let secret = parse_stored(&registry.get(&scope.object("a")).unwrap()).unwrap();
            secret["metadata"]["labels"][LAST_USED_LABEL]
                .as_str()
                .map(str::to_owned)
        };

        let first = Recording::begin(&registry, "default", "a").unwrap();
        assert!(Recording::begin(&registry, "default", "a").is_none());
        assert!(Recording::begin(&registry, "default", "b").is_some());
        // A Secret made again under the name is another one.
        first
            .run("another".to_owned(), "2026-01-01".to_owned())
            .await;
        assert_eq!(label(), None);

        let second = Recording::begin(&registry, "default", "a").unwrap();
        second.run(uid, "2026-01-02".to_owned()).await;
        assert_eq!(label().as_deref(), Some("2026-01-02"));
        assert!(Recording::begin(&registry, "default", "a").is_some());
    }
}
