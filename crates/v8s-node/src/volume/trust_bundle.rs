//! Trust anchors for `clusterTrustBundle` projections: one named ClusterTrustBundle, or
//! every bundle of a signer that a label selector picks, as one PEM file without
//! duplicates.
//!
//! The bundles come from a single watch that starts with the first projection a pod on
//! this node asks for and then follows every ClusterTrustBundle of the cluster.

use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::ClusterTrustBundleProjection;
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use v8s_api::client::{Client, ListWatch, ListWatchEvent, ListWatchOptions, Object};
use v8s_api::ident::ResourceScope;
use v8s_api::meta::StringMap;
use v8s_api::selector::labels::{LabelSelector, label_selector_as_selector};

use super::pem;
use crate::api::CLUSTER_TRUST_BUNDLES;

/// How long a projection waits for the first list of bundles.
const SYNC_TIMEOUT: Duration = Duration::from_secs(10);
const READ_RETRY: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub(crate) enum TrustBundleError {
    #[error("ClusterTrustBundle projection requires either name or signerName to be set")]
    NoSelection,
    #[error("the ClusterTrustBundles of the cluster have not been read yet")]
    NotSynced,
    #[error(
        "while getting ClusterTrustBundle: clustertrustbundle.certificates.k8s.io {0:?} not found"
    )]
    NotFound(String),
    #[error("combination of signerName and labelSelector matched zero ClusterTrustBundles")]
    NoMatch,
    #[error("while parsing label selector: {0}")]
    Selector(String),
}

struct Bundle {
    signer: Box<str>,
    labels: StringMap,
    pem: Box<str>,
}

#[derive(Deserialize)]
struct Spec {
    #[serde(default, rename = "signerName")]
    signer_name: Option<Box<str>>,
    #[serde(default, rename = "trustBundle")]
    trust_bundle: Box<str>,
}

#[derive(Deserialize)]
struct Stored {
    spec: Spec,
}

type Bundles = Arc<Mutex<HashMap<Box<str>, Bundle>>>;

struct Reader {
    task: JoinHandle<()>,
    synced: watch::Receiver<bool>,
}

pub(crate) struct TrustBundles {
    client: Arc<dyn Client>,
    /// Every ClusterTrustBundle of the cluster by name; as many entries as the API holds.
    bundles: Bundles,
    reader: Mutex<Option<Reader>>,
    /// Orders anchors the same way until the agent restarts, and differently after, so
    /// that nothing comes to rely on an order.
    order: RandomState,
}

impl Drop for TrustBundles {
    fn drop(&mut self) {
        let reader = self
            .reader
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(reader) = reader.take() {
            reader.task.abort();
        }
    }
}

fn store(bundles: &mut HashMap<Box<str>, Bundle>, object: &Object) {
    match object.decode::<Stored>() {
        Ok(stored) => {
            bundles.insert(
                object.meta.name.clone(),
                Bundle {
                    signer: stored.spec.signer_name.unwrap_or_default(),
                    labels: object.meta.labels.clone(),
                    pem: stored.spec.trust_bundle,
                },
            );
        }
        Err(error) => {
            tracing::warn!(name = %object.meta.name, %error, "undecodable ClusterTrustBundle");
        }
    }
}

async fn read(mut source: ListWatch, bundles: Bundles, synced: watch::Sender<bool>) {
    loop {
        let event = match source.next().await {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(%error, "reading ClusterTrustBundles failed");
                tokio::time::sleep(READ_RETRY).await;
                continue;
            }
        };
        let mut bundles = bundles.lock().unwrap_or_else(PoisonError::into_inner);
        match event {
            ListWatchEvent::Replace(objects) => {
                bundles.clear();
                for object in &objects {
                    store(&mut bundles, object);
                }
                synced.send_replace(true);
            }
            ListWatchEvent::Apply(object) => store(&mut bundles, &object),
            ListWatchEvent::Delete(object) => {
                bundles.remove(&object.meta.name);
            }
        }
    }
}

impl TrustBundles {
    pub(crate) fn new(client: Arc<dyn Client>) -> Self {
        Self {
            client,
            bundles: Arc::default(),
            reader: Mutex::new(None),
            order: RandomState::new(),
        }
    }

    async fn wait_for_sync(&self) -> Result<(), TrustBundleError> {
        let mut synced = {
            let mut reader = self.reader.lock().unwrap_or_else(PoisonError::into_inner);
            // A reader that ended would leave the bundles as they were for ever.
            if reader
                .as_ref()
                .is_some_and(|reader| reader.task.is_finished())
            {
                tracing::error!("the reader of ClusterTrustBundles ended; it is started again");
                *reader = None;
            }
            let reader = reader.get_or_insert_with(|| {
                let source = ListWatch::new(
                    self.client.clone(),
                    ResourceScope::all(CLUSTER_TRUST_BUNDLES),
                    ListWatchOptions::default(),
                );
                let (sender, synced) = watch::channel(false);
                Reader {
                    task: tokio::spawn(read(source, self.bundles.clone(), sender)),
                    synced,
                }
            });
            reader.synced.clone()
        };
        match tokio::time::timeout(SYNC_TIMEOUT, synced.wait_for(|synced| *synced)).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(TrustBundleError::NotSynced),
        }
    }

    /// The anchors of `selected` as PEM, each once.
    fn normalize<'a>(&self, selected: impl Iterator<Item = &'a Bundle>) -> Vec<u8> {
        let anchors: BTreeSet<Vec<u8>> = selected.flat_map(|b| pem::blocks(&b.pem)).collect();
        let mut anchors: Vec<(u64, Vec<u8>)> = anchors
            .into_iter()
            .map(|anchor| (self.order.hash_one(&anchor), anchor))
            .collect();
        anchors.sort();
        let mut out = Vec::new();
        for (_, anchor) in &anchors {
            pem::encode("CERTIFICATE", anchor, &mut out);
        }
        out
    }

    /// The file content of `projection`. Empty when the projection is optional and
    /// selects nothing.
    pub(crate) async fn anchors(
        &self,
        projection: &ClusterTrustBundleProjection,
    ) -> Result<Vec<u8>, TrustBundleError> {
        let optional = projection.optional == Some(true);
        if projection.name.is_none() && projection.signer_name.is_none() {
            return Err(TrustBundleError::NoSelection);
        }
        self.wait_for_sync().await?;
        let bundles = self.bundles.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(name) = &projection.name {
            return match bundles.get(name.as_str()) {
                Some(bundle) => Ok(self.normalize(std::iter::once(bundle))),
                None if optional => Ok(Vec::new()),
                None => Err(TrustBundleError::NotFound(name.clone())),
            };
        }
        let signer = projection.signer_name.as_deref().unwrap_or_default();
        // An absent selector selects nothing, an empty one everything.
        let selector = projection
            .label_selector
            .as_ref()
            .map(|selector| {
                serde_json::to_value(selector).and_then(serde_json::from_value::<LabelSelector>)
            })
            .transpose()
            .map_err(|e| TrustBundleError::Selector(e.to_string()))?;
        let selector = label_selector_as_selector(selector.as_ref())
            .map_err(|e| TrustBundleError::Selector(e.to_string()))?;
        let mut selected = bundles
            .values()
            .filter(|b| &*b.signer == signer && selector.matches(&b.labels))
            .peekable();
        if selected.peek().is_none() {
            return if optional {
                Ok(Vec::new())
            } else {
                Err(TrustBundleError::NoMatch)
            };
        }
        Ok(self.normalize(selected))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use serde_json::{Value, json};
    use v8s_api::client::fake::FakeClient;
    use v8s_api::client::{DeleteOptions, WriteOptions};

    use super::*;

    fn certificate(seed: u8) -> (Vec<u8>, String) {
        let der: Vec<u8> = (0..70).map(|i| seed.wrapping_add(i)).collect();
        let mut pem = Vec::new();
        pem::encode("CERTIFICATE", &der, &mut pem);
        (der, String::from_utf8(pem).unwrap())
    }

    async fn create(
        client: &FakeClient,
        name: &str,
        signer: Option<&str>,
        labels: Value,
        pem: &str,
    ) {
        let mut spec = json!({"trustBundle": pem});
        if let Some(signer) = signer {
            spec["signerName"] = json!(signer);
        }
        let body = json!({"apiVersion": "certificates.k8s.io/v1", "kind": "ClusterTrustBundle",
            "metadata": {"name": name, "labels": labels}, "spec": spec});
        client
            .create(
                &ResourceScope::all(CLUSTER_TRUST_BUNDLES),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    fn projection(value: Value) -> ClusterTrustBundleProjection {
        serde_json::from_value(value).unwrap()
    }

    fn decoded(pem: &[u8]) -> BTreeSet<Vec<u8>> {
        let blocks = pem::blocks(std::str::from_utf8(pem).unwrap());
        let unique: BTreeSet<Vec<u8>> = blocks.iter().cloned().collect();
        assert_eq!(unique.len(), blocks.len(), "an anchor is written once");
        unique
    }

    /// Polls until the watch has delivered what the test changed.
    async fn eventually(
        bundles: &TrustBundles,
        projection: &ClusterTrustBundleProjection,
        want: &[&Vec<u8>],
    ) {
        let want: BTreeSet<Vec<u8>> = want.iter().map(|der| (*der).clone()).collect();
        for _ in 0..200 {
            if let Ok(pem) = bundles.anchors(projection).await
                && decoded(&pem) == want
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the projection never showed the wanted anchors");
    }

    #[tokio::test]
    async fn selects_by_name_and_by_signer_with_labels() {
        let client = Arc::new(FakeClient::new());
        let (a, a_pem) = certificate(1);
        let (b, b_pem) = certificate(2);
        let (c, c_pem) = certificate(3);
        let (d, d_pem) = certificate(4);
        create(
            &client,
            "plain",
            None,
            json!({}),
            &format!("{a_pem}{b_pem}"),
        )
        .await;
        create(
            &client,
            "example.com:signer:one",
            Some("example.com/signer"),
            json!({"alive": "true"}),
            &format!("{b_pem}text between blocks\n{c_pem}"),
        )
        .await;
        create(
            &client,
            "example.com:signer:two",
            Some("example.com/signer"),
            json!({"alive": "false"}),
            &format!("{c_pem}{d_pem}"),
        )
        .await;
        create(
            &client,
            "other.io:signer:one",
            Some("other.io/signer"),
            json!({"alive": "true"}),
            &a_pem,
        )
        .await;
        let bundles = TrustBundles::new(client.clone());

        let by_name = bundles
            .anchors(&projection(json!({"name": "plain", "path": "ca.pem"})))
            .await
            .unwrap();
        assert_eq!(decoded(&by_name), BTreeSet::from([a.clone(), b.clone()]));
        assert_eq!(
            bundles
                .anchors(&projection(json!({"name": "plain", "path": "ca.pem"})))
                .await
                .unwrap(),
            by_name,
            "the order holds while the agent runs"
        );

        let cases = [
            (json!({"matchLabels": {"alive": "true"}}), vec![&b, &c]),
            (json!({}), vec![&b, &c, &d]),
            (
                json!({"matchExpressions": [{"key": "alive", "operator": "In", "values": ["false"]}]}),
                vec![&c, &d],
            ),
        ];
        for (selector, want) in cases {
            let pem = bundles
                .anchors(&projection(json!({"signerName": "example.com/signer",
                    "labelSelector": selector, "path": "ca.pem"})))
                .await
                .unwrap();
            let want: BTreeSet<Vec<u8>> = want.into_iter().cloned().collect();
            assert_eq!(decoded(&pem), want, "{selector}");
        }
    }

    #[tokio::test]
    async fn missing_bundles_fail_unless_optional() {
        let client = Arc::new(FakeClient::new());
        let (_, pem) = certificate(1);
        create(
            &client,
            "s:one",
            Some("example.com/signer"),
            json!({"a": "b"}),
            &pem,
        )
        .await;
        let bundles = TrustBundles::new(client.clone());
        let cases = [
            (
                json!({"path": "ca.pem"}),
                "requires either name or signerName",
            ),
            (
                json!({"name": "absent", "path": "ca.pem"}),
                "\"absent\" not found",
            ),
            (
                json!({"signerName": "example.com/signer", "path": "ca.pem"}),
                "matched zero ClusterTrustBundles",
            ),
            (
                json!({"signerName": "example.com/signer", "path": "ca.pem",
                    "labelSelector": {"matchLabels": {"a": "c"}}}),
                "matched zero ClusterTrustBundles",
            ),
            (
                json!({"signerName": "nobody", "labelSelector": {}, "path": "ca.pem"}),
                "matched zero ClusterTrustBundles",
            ),
            (
                json!({"signerName": "example.com/signer", "path": "ca.pem",
                    "labelSelector": {"matchExpressions": [{"key": "a", "operator": "Near"}]}}),
                "while parsing label selector",
            ),
        ];
        for (source, message) in cases {
            let error = bundles
                .anchors(&projection(source.clone()))
                .await
                .unwrap_err();
            assert!(error.to_string().contains(message), "{source}: {error}");
            let mut optional = source.clone();
            optional["optional"] = json!(true);
            let outcome = bundles.anchors(&projection(optional)).await;
            if message.contains("zero") || message.contains("not found") {
                assert_eq!(outcome.unwrap(), Vec::<u8>::new(), "{source}");
            } else {
                assert!(outcome.is_err(), "{source}");
            }
        }
    }

    #[tokio::test]
    async fn follows_changes_of_the_bundles() {
        let client = Arc::new(FakeClient::new());
        let (a, a_pem) = certificate(1);
        let (b, b_pem) = certificate(2);
        create(
            &client,
            "s:one",
            Some("example.com/signer"),
            json!({}),
            &a_pem,
        )
        .await;
        let bundles = TrustBundles::new(client.clone());
        let by_signer = projection(json!({"signerName": "example.com/signer",
            "labelSelector": {}, "optional": true, "path": "ca.pem"}));
        eventually(&bundles, &by_signer, &[&a]).await;

        create(
            &client,
            "s:two",
            Some("example.com/signer"),
            json!({}),
            &b_pem,
        )
        .await;
        eventually(&bundles, &by_signer, &[&a, &b]).await;

        let target = ResourceScope::all(CLUSTER_TRUST_BUNDLES).object("s:one");
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
        eventually(&bundles, &by_signer, &[&b]).await;

        // A watch that cannot be resumed lists again.
        client.compact();
        client.close_watches();
        let target = ResourceScope::all(CLUSTER_TRUST_BUNDLES).object("s:two");
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
        eventually(&bundles, &by_signer, &[]).await;
    }
}
