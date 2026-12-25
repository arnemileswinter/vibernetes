use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use k8s_openapi::api::core::v1::Secret;
use v8s_api::client::Client;
use v8s_api::ident::ResourceRef;

use crate::api::SECRETS;

/// Shorter secrets are refused: the preshared keys are only as strong as this.
const MIN_SECRET_LEN: usize = 32;

/// Where the cluster-wide secret comes from that every pair of nodes derives its WireGuard
/// preshared key from. Whoever can read it can undo the protection the preshared keys add,
/// and nothing else.
pub trait PresharedSecret: Send + Sync {
    /// The secret, or why it cannot be had now. The mesh stays down until it can.
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>>;
}

/// The secret as one key of a Secret object, read over the API.
pub struct ApiSecret {
    client: Arc<dyn Client>,
    target: ResourceRef,
    key: String,
}

impl ApiSecret {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, namespace: &str, name: &str, key: &str) -> Self {
        Self {
            client,
            target: ResourceRef::namespaced(SECRETS, namespace.to_owned(), name.to_owned()),
            key: key.to_owned(),
        }
    }
}

impl PresharedSecret for ApiSecret {
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        Box::pin(async move {
            let object = self
                .client
                .get(&self.target)
                .await
                .map_err(|status| format!("reading the mesh secret: {status}"))?;
            let secret: Secret = object
                .decode()
                .map_err(|_| "the mesh secret is not a Secret".to_owned())?;
            let value = secret
                .data
                .and_then(|mut data| data.remove(&self.key))
                .ok_or_else(|| format!("the mesh secret has no key {:?}", self.key))?
                .0;
            if value.len() < MIN_SECRET_LEN {
                return Err(format!(
                    "the mesh secret is shorter than {MIN_SECRET_LEN} bytes"
                ));
            }
            Ok(value)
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
        let client = Arc::new(FakeClient::new());
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some("mesh".to_owned()),
                namespace: Some("kube-system".to_owned()),
                ..ObjectMeta::default()
            },
            data: Some([(key.to_owned(), ByteString(value.to_vec()))].into()),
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
            .read()
            .await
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
        assert!(missing.unwrap_err().starts_with("reading the mesh secret"));
    }
}
