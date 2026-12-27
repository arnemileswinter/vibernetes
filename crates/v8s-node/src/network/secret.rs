use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use k8s_openapi::api::core::v1::Secret;
use v8s_api::client::Client;
use v8s_api::ident::ResourceRef;
use v8s_api::status::Status;

use crate::api::SECRETS;

/// Shorter secrets are refused: the preshared keys are only as strong as this.
const MIN_SECRET_LEN: usize = 32;

/// The cluster-wide secret every pair of nodes derives its WireGuard preshared key from,
/// and the one that replaces it.
///
/// A tunnel needs the same key at both ends, so the nodes change keys at one agreed time:
/// the successor is published well before `not_before`, every node has read it by then,
/// and each switches when its own clock reaches that time. A tunnel in use keeps its
/// session across the switch; one that opens while two clocks disagree waits out the
/// difference.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshSecret {
    pub current: Vec<u8>,
    /// The successor and the Unix time from which it is the one to use.
    pub next: Option<(Vec<u8>, i64)>,
}

impl MeshSecret {
    /// The secret to use at `now`, and when to ask again because the answer changes.
    #[must_use]
    pub fn at(&self, now: i64) -> (&[u8], Option<i64>) {
        match &self.next {
            Some((next, not_before)) if now >= *not_before => (next, None),
            Some((_, not_before)) => (&self.current, Some(*not_before)),
            None => (&self.current, None),
        }
    }
}

/// Where the mesh secret comes from. Whoever can read it can undo the protection the
/// preshared keys add, and nothing else.
pub trait PresharedSecret: Send + Sync {
    /// The secret, or why it cannot be had now. The mesh stays down until it can.
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<MeshSecret, String>> + Send + '_>>;
}

/// The secret as keys of a Secret object, read over the API: `<key>` holds the secret, and
/// during a change `<key>-next` its successor and `<key>-next-not-before` the Unix time,
/// in decimal seconds, of the switch.
///
/// While no server answers, the secret is the one read last: the tunnels in the kernel use
/// it as well, and a node whose network works is not to count as one that is not ready.
pub struct ApiSecret {
    client: Arc<dyn Client>,
    target: ResourceRef,
    key: String,
    last: Mutex<Option<MeshSecret>>,
}

impl ApiSecret {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, namespace: &str, name: &str, key: &str) -> Self {
        Self {
            client,
            target: ResourceRef::namespaced(SECRETS, namespace.to_owned(), name.to_owned()),
            key: key.to_owned(),
            last: Mutex::default(),
        }
    }

    fn last(&self) -> std::sync::MutexGuard<'_, Option<MeshSecret>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The secret read last if there was no answer; one that was refused is an error.
    fn unread(&self, status: &Status) -> Result<MeshSecret, String> {
        let unanswered = status.is_timeout() || status.is_service_unavailable();
        let last = self.last().clone().filter(|_| unanswered);
        last.ok_or_else(|| format!("reading the mesh secret: {status}"))
    }
}

impl PresharedSecret for ApiSecret {
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<MeshSecret, String>> + Send + '_>> {
        Box::pin(async move {
            let object = match self.client.get(&self.target).await {
                Ok(object) => object,
                Err(status) => return self.unread(&status),
            };
            let secret: Secret = object
                .decode()
                .map_err(|_| "the mesh secret is not a Secret".to_owned())?;
            let mut data = secret.data.unwrap_or_default();
            let mut value = |key: &str| data.remove(key).map(|value| value.0);
            let long_enough = |value: Vec<u8>| {
                if value.len() < MIN_SECRET_LEN {
                    return Err(format!(
                        "the mesh secret is shorter than {MIN_SECRET_LEN} bytes"
                    ));
                }
                Ok(value)
            };
            let current = value(&self.key)
                .ok_or_else(|| format!("the mesh secret has no key {:?}", self.key))
                .and_then(long_enough)?;
            let next = match value(&format!("{}-next", self.key)) {
                Some(next) => {
                    let not_before = value(&format!("{}-next-not-before", self.key))
                        .and_then(|text| String::from_utf8(text).ok()?.trim().parse().ok())
                        .ok_or("the mesh secret's successor has no time to start at")?;
                    Some((long_enough(next)?, not_before))
                }
                None => None,
            };
            let secret = MeshSecret { current, next };
            *self.last() = Some(secret.clone());
            Ok(secret)
        })
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use k8s_openapi::ByteString;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use v8s_api::client::WriteOptions;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::ident::ResourceScope;

    use super::*;

    async fn secret_with(key: &str, value: &[u8]) -> Result<Vec<u8>, String> {
        secret_of(&[(key, value)])
            .await
            .map(|secret| secret.current)
    }

    async fn secret_of(entries: &[(&str, &[u8])]) -> Result<MeshSecret, String> {
        source_of(entries).await.read().await
    }

    async fn source_of(entries: &[(&str, &[u8])]) -> ApiSecret {
        let client = Arc::new(FakeClient::new());
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some("mesh".to_owned()),
                namespace: Some("kube-system".to_owned()),
                ..ObjectMeta::default()
            },
            data: Some(
                entries
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), ByteString(value.to_vec())))
                    .collect(),
            ),
            ..Secret::default()
        };
        client
            .create(
                &ResourceScope::namespaced(SECRETS, "kube-system"),
                Bytes::from(serde_json::to_vec(&secret).unwrap()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        ApiSecret::new(client, "kube-system", "mesh", "psk")
    }

    #[tokio::test]
    async fn the_last_secret_holds_while_no_server_answers() {
        let source = source_of(&[("psk", &[7; 32])]).await;
        let silent = [
            Status::timeout("no answer", 0),
            Status::service_unavailable("no server"),
        ];
        assert!(silent.iter().all(|status| source.unread(status).is_err()));
        let read = source.read().await;
        assert!(silent.iter().all(|status| source.unread(status) == read));
        let secrets = SECRETS.group_resource();
        let refused = [
            Status::forbidden(&secrets, "mesh", "revoked"),
            Status::not_found(&secrets, "mesh"),
        ];
        assert!(refused.iter().all(|status| source.unread(status).is_err()));
    }

    #[tokio::test]
    async fn reads_one_key_of_a_secret() {
        assert_eq!(secret_with("psk", &[7; 32]).await, Ok(vec![7u8; 32]));
        assert!(
            secret_with("other", &[7; 32])
                .await
                .unwrap_err()
                .contains("no key")
        );
        assert!(
            secret_with("psk", &[7; 31])
                .await
                .unwrap_err()
                .contains("shorter")
        );
        let client = Arc::new(FakeClient::new());
        let missing = ApiSecret::new(client, "kube-system", "mesh", "psk")
            .read()
            .await;
        assert!(
            missing
                .err()
                .unwrap()
                .starts_with("reading the mesh secret")
        );
    }

    #[tokio::test]
    async fn a_successor_takes_over_at_its_time() {
        let entries: [(&str, &[u8]); 3] = [
            ("psk", &[7; 32]),
            ("psk-next", &[8; 32]),
            ("psk-next-not-before", b"1000\n"),
        ];
        let secret = secret_of(&entries).await.unwrap();
        assert_eq!(secret.at(999), (&[7u8; 32][..], Some(1000)));
        assert_eq!(secret.at(1000), (&[8u8; 32][..], None));
        let alone = secret_of(&entries[..1]).await.unwrap();
        assert_eq!(alone.at(5000), (&[7u8; 32][..], None));

        assert!(
            secret_of(&entries[..2])
                .await
                .err()
                .unwrap()
                .contains("no time")
        );
        let short: [(&str, &[u8]); 3] = [entries[0], ("psk-next", &[8; 31]), entries[2]];
        assert!(secret_of(&short).await.err().unwrap().contains("shorter"));
        let unreadable: [(&str, &[u8]); 3] =
            [entries[0], entries[1], ("psk-next-not-before", b"soon")];
        assert!(secret_of(&unreadable).await.is_err());
    }
}
