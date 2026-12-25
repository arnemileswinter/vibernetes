//! Revision history: the hashes that name revisions and the ControllerRevision objects
//! StatefulSets and DaemonSets keep theirs in.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use k8s_openapi::api::apps::v1::ControllerRevision;
use k8s_openapi::apimachinery::pkg::runtime::RawExtension;
use serde_json::Value;
use v8s_api::client::{Client, DeleteOptions, Object, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::selector::labels::Selector;

use super::resource::CONTROLLER_REVISIONS;
use super::{Error, Informer, Owner, rewritten};

pub const REVISION_HASH_LABEL: &str = "controller.kubernetes.io/hash";

const FNV_OFFSET: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;

fn fnv1(hash: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(hash, |hash, byte| {
        hash.wrapping_mul(FNV_PRIME) ^ u32::from(*byte)
    })
}

fn fnv1a(hash: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(hash, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(FNV_PRIME)
    })
}

/// Writes a number in an alphabet without vowels and look-alikes, so that no hash spells a
/// word.
fn safe_encode(number: u32) -> String {
    const ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
    number
        .to_string()
        .bytes()
        .map(|digit| char::from(ALPHABET[usize::from(digit) % ALPHABET.len()]))
        .collect()
}

/// The hash that names what is created from a pod template: equal templates give equal
/// hashes, and a collision count gives a different one for the same template.
#[must_use]
pub fn template_hash(template: &Value, collision_count: Option<i32>) -> String {
    let mut hash = fnv1a(FNV_OFFSET, template.to_string().as_bytes());
    if let Some(count) = collision_count {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&count.to_le_bytes());
        hash = fnv1a(hash, &bytes);
    }
    safe_encode(hash)
}

fn data_bytes(revision: &ControllerRevision) -> Vec<u8> {
    match &revision.data {
        RawExtension(Value::Null) => Vec::new(),
        RawExtension(data) => data.to_string().into_bytes(),
    }
}

/// The hash of a revision's data, varied by `probe` to step past a name collision.
#[must_use]
pub fn revision_hash(revision: &ControllerRevision, probe: Option<i32>) -> String {
    let mut hash = fnv1(FNV_OFFSET, &data_bytes(revision));
    if let Some(probe) = probe {
        hash = fnv1(hash, probe.to_string().as_bytes());
    }
    safe_encode(hash)
}

#[must_use]
pub fn revision_name(prefix: &str, hash: &str) -> String {
    let mut end = prefix.len().min(223);
    while !prefix.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}-{hash}", &prefix[..end])
}

/// A revision of `owner` holding `data`, named and labelled by the hash of that data.
#[must_use]
pub fn new_revision(
    owner: &Owner<'_>,
    template_labels: &BTreeMap<String, String>,
    data: Value,
    revision: i64,
    collision_count: Option<i32>,
) -> ControllerRevision {
    let mut new = ControllerRevision {
        data: RawExtension(data),
        revision: Some(revision),
        ..ControllerRevision::default()
    };
    let hash = revision_hash(&new, collision_count);
    let mut labels = template_labels.clone();
    labels.insert(REVISION_HASH_LABEL.to_owned(), hash.clone());
    new.metadata.labels = Some(labels);
    new.metadata.name = Some(revision_name(&owner.meta.name, &hash));
    new.metadata.namespace = Some(owner.meta.namespace.to_string());
    new.metadata.owner_references =
        serde_json::from_value(Value::Array(vec![owner.controller_reference()])).ok();
    new
}

/// Oldest first: by revision number, then creation time, then name.
pub fn sort_revisions(revisions: &mut [ControllerRevision]) {
    revisions.sort_by(|a, b| {
        a.revision
            .cmp(&b.revision)
            .then_with(|| {
                a.metadata
                    .creation_timestamp
                    .cmp(&b.metadata.creation_timestamp)
            })
            .then_with(|| a.metadata.name.cmp(&b.metadata.name))
    });
}

#[must_use]
pub fn equal_revision(a: &ControllerRevision, b: &ControllerRevision) -> bool {
    data_bytes(a) == data_bytes(b)
}

/// The revisions holding the same data as `needle`, in the order given.
#[must_use]
pub fn find_equal_revisions<'a>(
    revisions: &'a [ControllerRevision],
    needle: &ControllerRevision,
) -> Vec<&'a ControllerRevision> {
    revisions
        .iter()
        .filter(|revision| equal_revision(revision, needle))
        .collect()
}

/// One more than the newest revision number.
#[must_use]
pub fn next_revision(revisions: &[ControllerRevision]) -> i64 {
    revisions
        .iter()
        .filter_map(|revision| revision.revision)
        .max()
        .map_or(1, |newest| newest.saturating_add(1))
}

/// The ControllerRevisions of the cluster.
#[derive(Clone)]
pub struct History {
    client: Arc<dyn Client>,
    revisions: Arc<Informer>,
}

fn name_of(revision: &ControllerRevision) -> (&str, &str) {
    (
        revision.metadata.namespace.as_deref().unwrap_or_default(),
        revision.metadata.name.as_deref().unwrap_or_default(),
    )
}

impl History {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, revisions: Arc<Informer>) -> Self {
        Self { client, revisions }
    }

    /// The cached revisions in the owner's namespace that the selector matches and that the
    /// owner controls or nobody does.
    #[must_use]
    pub fn list(&self, owner: &Owner<'_>, selector: &Selector) -> Vec<Object> {
        let mut revisions = self.revisions.select(&owner.meta.namespace, selector);
        revisions.retain(|revision| {
            revision
                .meta
                .controller()
                .is_none_or(|controller| controller.uid == owner.meta.uid)
        });
        revisions
    }

    /// Stores a new revision. When its name is taken by a revision with other data, counts
    /// the collision and tries the next name; when by one with the same data, returns that.
    ///
    /// # Errors
    /// The API's refusal.
    pub async fn create(
        &self,
        owner: &Owner<'_>,
        revision: &ControllerRevision,
        collision_count: &mut i32,
    ) -> Result<ControllerRevision, Error> {
        let scope = ResourceScope::namespaced(CONTROLLER_REVISIONS.clone(), &*owner.meta.namespace);
        let mut clone = revision.clone();
        loop {
            let hash = revision_hash(revision, Some(*collision_count));
            let name = revision_name(&owner.meta.name, &hash);
            clone.metadata.name = Some(name.clone());
            let body = Bytes::from(serde_json::to_vec(&clone)?);
            match self
                .client
                .create(&scope, body, &WriteOptions::default())
                .await
            {
                Ok(created) => return Ok(created.decode()?),
                Err(status) if status.is_already_exists() => {
                    let existing: ControllerRevision = self
                        .client
                        .get(&scope.object(name.as_str()))
                        .await?
                        .decode()?;
                    if equal_revision(&existing, &clone) {
                        return Ok(existing);
                    }
                    *collision_count += 1;
                }
                Err(status) => return Err(status.into()),
            }
        }
    }

    /// The revision as it is stored: from the cache if that shows the version `revision` was
    /// read at.
    async fn stored(&self, revision: &ControllerRevision) -> Result<Object, Error> {
        let (namespace, name) = name_of(revision);
        let read_at = revision.metadata.resource_version.as_deref();
        let cached = self.revisions.get(namespace, name);
        if let Some(cached) = cached.filter(|c| Some(&*c.meta.resource_version) == read_at) {
            return Ok(cached);
        }
        let target = ResourceRef::namespaced(CONTROLLER_REVISIONS.clone(), namespace, name);
        Ok(self.client.get(&target).await?)
    }

    /// Renumbers a stored revision.
    ///
    /// # Errors
    /// The API's refusal; a conflict is retried by the caller's next sync.
    pub async fn update_revision(
        &self,
        revision: &ControllerRevision,
        number: i64,
    ) -> Result<ControllerRevision, Error> {
        if revision.revision == Some(number) {
            return Ok(revision.clone());
        }
        let mut clone = revision.clone();
        clone.revision = Some(number);
        let (namespace, name) = name_of(revision);
        let target = ResourceRef::namespaced(CONTROLLER_REVISIONS.clone(), namespace, name);
        let body = rewritten(&self.stored(revision).await?, &clone)?;
        Ok(self
            .client
            .update(&target, body, &WriteOptions::default())
            .await?
            .decode()?)
    }

    /// # Errors
    /// The API's refusal.
    pub async fn delete(&self, revision: &ControllerRevision) -> Result<(), Error> {
        let (namespace, name) = name_of(revision);
        let target = ResourceRef::namespaced(CONTROLLER_REVISIONS.clone(), namespace, name);
        self.client
            .delete(&target, &DeleteOptions::default())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
    use k8s_openapi::jiff::Timestamp;
    use serde_json::json;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::client::{ListOptions, ListWatchEvent, Patch};
    use v8s_api::meta::ObjectMeta;

    use super::*;
    use crate::framework::Informers;
    use crate::framework::resource::STATEFUL_SETS;

    #[test]
    fn hashes_match_the_reference_functions() {
        // FNV-1 and FNV-1a test vectors.
        assert_eq!(fnv1(FNV_OFFSET, b""), 0x811c_9dc5);
        assert_eq!(fnv1(FNV_OFFSET, b"a"), 0x050c_5d7e);
        assert_eq!(fnv1(FNV_OFFSET, b"foobar"), 0x31f0_b262);
        assert_eq!(fnv1a(FNV_OFFSET, b"a"), 0xe40c_292c);
        assert_eq!(fnv1a(FNV_OFFSET, b"foobar"), 0xbf9c_f968);
        // '0'..'9' are bytes 48..57; modulo 27 they select these letters.
        assert_eq!(safe_encode(1_234_567_890), "56789bcdf4");
    }

    #[test]
    fn template_hash_depends_on_template_and_collision_count() {
        let a = json!({"metadata": {"labels": {"app": "a"}}, "spec": {"containers": []}});
        let b = json!({"metadata": {"labels": {"app": "b"}}, "spec": {"containers": []}});
        assert_eq!(template_hash(&a, None), template_hash(&a.clone(), None));
        assert_ne!(template_hash(&a, None), template_hash(&b, None));
        assert_ne!(template_hash(&a, None), template_hash(&a, Some(0)));
        assert_ne!(template_hash(&a, Some(0)), template_hash(&a, Some(1)));
        let hash = template_hash(&a, None);
        assert!(
            hash.len() <= 10
                && hash
                    .bytes()
                    .all(|c| b"bcdfghjklmnpqrstvwxz2456789".contains(&c))
        );
    }

    fn owner_meta() -> ObjectMeta {
        ObjectMeta::from_json(
            json!({"metadata": {"name": "web", "namespace": "ns", "uid": "u1"}})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    }

    fn owner(meta: &ObjectMeta) -> Owner<'_> {
        Owner {
            resource: &STATEFUL_SETS,
            api_version: "apps/v1",
            kind: "StatefulSet",
            meta,
        }
    }

    #[test]
    fn a_new_revision_is_named_and_labelled_by_its_hash() {
        let meta = owner_meta();
        let labels = BTreeMap::from([("app".to_owned(), "web".to_owned())]);
        let data = json!({"spec": {"template": {"x": 1}}});
        let revision = new_revision(&owner(&meta), &labels, data.clone(), 3, None);
        let hash = revision_hash(&revision, None);
        assert_eq!(
            revision.metadata.name.as_deref(),
            Some(format!("web-{hash}").as_str())
        );
        assert_eq!(revision.metadata.namespace.as_deref(), Some("ns"));
        assert_eq!(revision.revision, Some(3));
        let stored = revision.metadata.labels.as_ref().unwrap();
        assert_eq!(stored["app"], "web");
        assert_eq!(stored[REVISION_HASH_LABEL], hash);
        let owners = revision.metadata.owner_references.as_ref().unwrap();
        assert_eq!(owners.len(), 1);
        assert_eq!(
            (owners[0].uid.as_str(), owners[0].controller),
            ("u1", Some(true))
        );

        let probed = new_revision(&owner(&meta), &labels, data, 3, Some(1));
        assert_ne!(probed.metadata.name, revision.metadata.name);
        assert!(equal_revision(&probed, &revision));
    }

    #[test]
    fn long_owner_names_are_cut() {
        let name = revision_name(&"a".repeat(300), "hash");
        assert_eq!(name.len(), 223 + 1 + 4);
    }

    fn revision(name: &str, number: i64, created: i64, data: i64) -> ControllerRevision {
        let mut revision = ControllerRevision {
            revision: Some(number),
            data: RawExtension(json!({"v": data})),
            ..ControllerRevision::default()
        };
        revision.metadata.name = Some(name.to_owned());
        revision.metadata.creation_timestamp = Some(Time(Timestamp::from_second(created).unwrap()));
        revision
    }

    #[test]
    fn revisions_sort_by_number_then_age_then_name() {
        let mut revisions = vec![
            revision("d", 2, 0, 0),
            revision("c", 1, 5, 0),
            revision("b", 1, 1, 0),
            revision("a", 1, 5, 0),
        ];
        sort_revisions(&mut revisions);
        let names: Vec<_> = revisions
            .iter()
            .map(|r| r.metadata.name.clone().unwrap())
            .collect();
        assert_eq!(names, ["b", "a", "c", "d"]);
        assert_eq!(next_revision(&revisions), 3);
        assert_eq!(next_revision(&[]), 1);
    }

    #[test]
    fn equal_revisions_are_found_by_data() {
        let revisions = vec![
            revision("a", 1, 0, 1),
            revision("b", 2, 0, 2),
            revision("c", 3, 0, 1),
        ];
        let found = find_equal_revisions(&revisions, &revision("x", 9, 9, 1));
        let names: Vec<_> = found
            .iter()
            .map(|r| r.metadata.name.as_deref().unwrap())
            .collect();
        assert_eq!(names, ["a", "c"]);
    }

    #[tokio::test]
    async fn create_steps_past_collisions_and_reuses_equal_revisions() {
        let client = Arc::new(FakeClient::new());
        let informers = Informers::new(client.clone());
        let history = History::new(client.clone(), informers.informer(&CONTROLLER_REVISIONS));
        let meta = owner_meta();
        let owner = owner(&meta);
        let labels = BTreeMap::new();

        let first = new_revision(&owner, &labels, json!({"v": 1}), 1, Some(0));
        let mut collisions = 0;
        let created = history
            .create(&owner, &first, &mut collisions)
            .await
            .unwrap();
        assert_eq!(collisions, 0);
        assert_eq!(created.metadata.name, first.metadata.name);

        // The same data again: the stored revision is returned.
        let again = history
            .create(&owner, &first, &mut collisions)
            .await
            .unwrap();
        assert_eq!(
            (collisions, &again.metadata.uid),
            (0, &created.metadata.uid)
        );

        // Other data stored under the name the next revision would get.
        let second = new_revision(&owner, &labels, json!({"v": 2}), 2, Some(0));
        let mut squatter = first.clone();
        squatter.metadata.name = second.metadata.name.clone();
        let scope = ResourceScope::namespaced(CONTROLLER_REVISIONS.clone(), "ns");
        client
            .create(
                &scope,
                serde_json::to_vec(&squatter).unwrap().into(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let created = history
            .create(&owner, &second, &mut collisions)
            .await
            .unwrap();
        assert_eq!(collisions, 1);
        assert_eq!(
            created.metadata.name.unwrap(),
            revision_name("web", &revision_hash(&second, Some(1)))
        );

        let renumbered = history.update_revision(&again, 7).await.unwrap();
        assert_eq!(renumbered.revision, Some(7));
        history.delete(&renumbered).await.unwrap();
        assert!(
            client
                .get(&scope.object(name_of(&renumbered).1))
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn renumbering_keeps_what_the_type_does_not_know() {
        let client = Arc::new(FakeClient::new());
        let informers = Informers::new(client.clone());
        let informer = informers.informer(&CONTROLLER_REVISIONS);
        let history = History::new(client.clone(), informer.clone());
        let meta = owner_meta();
        let owner = owner(&meta);
        let scope = ResourceScope::namespaced(CONTROLLER_REVISIONS.clone(), "ns");
        let first = new_revision(&owner, &BTreeMap::new(), json!({"v": 1}), 1, Some(0));
        let stale = history.create(&owner, &first, &mut 0).await.unwrap();
        let target = scope.object(name_of(&stale).1);
        let future = Patch::merge(json!({"future": {"a": 1}}).to_string());
        client
            .patch(&target, future, &WriteOptions::default())
            .await
            .unwrap();

        let conflict = history.update_revision(&stale, 2).await.unwrap_err();
        assert!(matches!(conflict, Error::Api(status) if status.is_conflict()));

        // Read from the API while the cache is empty and from the cache once it is not.
        let mut current = history.create(&owner, &first, &mut 0).await.unwrap();
        for number in [2, 3] {
            current = history.update_revision(&current, number).await.unwrap();
            let stored = client.get(&target).await.unwrap();
            let stored: Value = stored.decode().unwrap();
            assert_eq!(stored["revision"], number);
            assert_eq!(stored["future"], json!({"a": 1}));
            let listed = client.list(&scope, &ListOptions::default()).await.unwrap();
            informer.apply(ListWatchEvent::Replace(listed.items));
        }
    }
}
