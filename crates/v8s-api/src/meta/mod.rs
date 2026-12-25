//! Object metadata: extraction from stored bytes, server-owned fields, and the encoding that
//! lets the store stamp the resource version.
//!
//! # Resource version contract between registry and store
//!
//! An object's `metadata.resourceVersion` is the store revision of the write that produced
//! it, which is known only when that write commits. The registry therefore hands the store
//! each value as [`StoreEncoding`]: canonical JSON whose `metadata.resourceVersion` is the
//! empty string, plus the byte offset between its two quotes. While copying the value into
//! its log the store inserts the decimal revision at that offset
//! ([`StoreEncoding::write_with_revision`] is the whole operation). This applies to every
//! value-carrying operation, including the final state attached to a delete, so that a
//! `Deleted` watch event carries the revision of the deletion.
//!
//! What is stored, cached and fanned out to watchers is thus the complete object as clients
//! see it. GET returns those bytes, LIST concatenates them, and nothing on a read path parses
//! or rewrites an object. The store needs no knowledge of the format beyond "insert the
//! revision here".

mod list;
pub mod object_meta;
pub mod validation;

use std::fmt;
use std::io::Write;

use bytes::Bytes;
use serde::Deserialize;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

pub use self::list::{SplitList, partial_object_metadata, split_list};
use crate::time::Time;
use crate::value::{Map, Value, write_canonical};

#[derive(Debug, thiserror::Error)]
pub enum MetaError {
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("object is not a JSON object")]
    NotAnObject,
    #[error("metadata is not a JSON object")]
    MetadataNotAnObject,
}

/// An immutable string-to-string map kept as a sorted slice: two words per map instead of a
/// tree, and lookups by binary search.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StringMap(Box<[(Box<str>, Box<str>)]>);

impl StringMap {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .binary_search_by(|(k, _)| (**k).cmp(key))
            .ok()
            .map(|i| &*self.0[i].1)
    }

    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (&**k, &**v))
    }

    // Later entries win, as they do when JSON with a repeated key is decoded.
    fn from_vec(mut entries: Vec<(Box<str>, Box<str>)>) -> Self {
        entries.reverse();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|later, first| later.0 == first.0);
        Self(entries.into_boxed_slice())
    }
}

impl<K: Into<Box<str>>, V: Into<Box<str>>> FromIterator<(K, V)> for StringMap {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::from_vec(
            iter.into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        )
    }
}

impl<'de> Deserialize<'de> for StringMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StringMap;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of strings")
            }
            fn visit_unit<E>(self) -> Result<StringMap, E> {
                Ok(StringMap::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<StringMap, A::Error> {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0).min(64));
                while let Some((k, v)) = map.next_entry::<Box<str>, Option<Box<str>>>()? {
                    entries.push((k, v.unwrap_or_default()));
                }
                Ok(StringMap::from_vec(entries))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerReference {
    #[serde(default, deserialize_with = "nullable")]
    pub api_version: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    pub kind: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    pub name: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    pub uid: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    pub controller: bool,
    #[serde(default, deserialize_with = "nullable")]
    pub block_owner_deletion: bool,
}

/// The metadata the control plane keeps next to an object's bytes.
///
/// Annotations and managed fields are large and rarely needed, so they stay in the bytes; see
/// [`annotations`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectMeta {
    pub api_version: Box<str>,
    pub kind: Box<str>,
    pub namespace: Box<str>,
    pub name: Box<str>,
    pub generate_name: Box<str>,
    pub uid: Box<str>,
    pub resource_version: Box<str>,
    pub generation: i64,
    pub labels: StringMap,
    pub owner_references: Box<[OwnerReference]>,
    pub finalizers: Box<[Box<str>]>,
    pub creation_timestamp: Option<Time>,
    pub deletion_timestamp: Option<Time>,
    pub deletion_grace_period_seconds: Option<i64>,
    pub has_managed_fields: bool,
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Decodes a struct from a JSON object or null, and from nothing else. The derived
/// implementations alone would also take an array of the fields in order.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct V<T>(PhantomData<T>);
    impl<'de, T: Deserialize<'de> + Default> Visitor<'de> for V<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_unit<E>(self) -> Result<T, E> {
            Ok(T::default())
        }
        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    deserializer.deserialize_any(V(PhantomData))
}

fn top_level<'a, T: Deserialize<'a> + Default>(bytes: &'a [u8]) -> Result<T, MetaError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    if !bytes
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{')
    {
        return Err(MetaError::NotAnObject);
    }
    let value = object(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Whether an array has elements, without looking at them.
#[derive(Default)]
struct NonEmpty(bool);

impl<'de> Deserialize<'de> for NonEmpty {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = NonEmpty;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }
            fn visit_unit<E>(self) -> Result<NonEmpty, E> {
                Ok(NonEmpty(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<NonEmpty, A::Error> {
                let mut any = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    any = true;
                }
                Ok(NonEmpty(any))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireMeta {
    #[serde(default, deserialize_with = "nullable")]
    namespace: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    name: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    generate_name: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    uid: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    resource_version: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    generation: i64,
    #[serde(default)]
    labels: StringMap,
    #[serde(default, deserialize_with = "nullable")]
    owner_references: Box<[OwnerReference]>,
    #[serde(default, deserialize_with = "nullable")]
    finalizers: Box<[Box<str>]>,
    #[serde(default)]
    creation_timestamp: Option<Time>,
    #[serde(default)]
    deletion_timestamp: Option<Time>,
    #[serde(default)]
    deletion_grace_period_seconds: Option<i64>,
    #[serde(default)]
    managed_fields: NonEmpty,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireObject {
    #[serde(default, deserialize_with = "nullable")]
    api_version: Box<str>,
    #[serde(default, deserialize_with = "nullable")]
    kind: Box<str>,
    #[serde(default, deserialize_with = "object")]
    metadata: WireMeta,
}

impl ObjectMeta {
    /// Reads the metadata out of an object's JSON. Everything else in the object is skipped
    /// without being decoded.
    ///
    /// # Errors
    /// When the bytes are not a JSON object or a metadata field has the wrong type.
    pub fn from_json(bytes: &[u8]) -> Result<Self, MetaError> {
        let WireObject {
            api_version,
            kind,
            metadata: m,
        } = top_level(bytes)?;
        Ok(Self {
            api_version,
            kind,
            namespace: m.namespace,
            name: m.name,
            generate_name: m.generate_name,
            uid: m.uid,
            resource_version: m.resource_version,
            generation: m.generation,
            labels: m.labels,
            owner_references: m.owner_references,
            finalizers: m.finalizers,
            creation_timestamp: m.creation_timestamp,
            deletion_timestamp: m.deletion_timestamp,
            deletion_grace_period_seconds: m.deletion_grace_period_seconds,
            has_managed_fields: m.managed_fields.0,
        })
    }

    /// The owner reference marked as controller, if any.
    #[must_use]
    pub fn controller(&self) -> Option<&OwnerReference> {
        self.owner_references.iter().find(|r| r.controller)
    }

    #[must_use]
    pub fn is_deleting(&self) -> bool {
        self.deletion_timestamp.is_some()
    }
}

/// Reads an object's annotations from its JSON.
///
/// # Errors
/// When the bytes are not a JSON object or the annotations are not a map of strings.
pub fn annotations(bytes: &[u8]) -> Result<StringMap, MetaError> {
    #[derive(Default, Deserialize)]
    struct Meta {
        #[serde(default)]
        annotations: StringMap,
    }
    #[derive(Deserialize)]
    struct Object {
        #[serde(default, deserialize_with = "nullable")]
        metadata: Meta,
    }
    Ok(serde_json::from_slice::<Object>(bytes)?
        .metadata
        .annotations)
}

/// The object's `metadata` map, created if absent.
///
/// # Errors
/// When the value or its `metadata` is not a JSON object.
pub fn metadata_mut(object: &mut Value) -> Result<&mut Map<String, Value>, MetaError> {
    let Value::Object(top) = object else {
        return Err(MetaError::NotAnObject);
    };
    match top
        .entry("metadata")
        .or_insert_with(|| Value::Object(Map::new()))
    {
        Value::Object(metadata) => Ok(metadata),
        _ => Err(MetaError::MetadataNotAnObject),
    }
}

fn set(object: &mut Value, key: &str, value: Value) -> Result<(), MetaError> {
    metadata_mut(object)?.insert(key.to_owned(), value);
    Ok(())
}

fn unset(object: &mut Value, key: &str) -> Result<(), MetaError> {
    metadata_mut(object)?.remove(key);
    Ok(())
}

/// # Errors
/// When the value or its `metadata` is not a JSON object; the same holds for every setter
/// below.
pub fn set_name(object: &mut Value, name: &str) -> Result<(), MetaError> {
    set(object, "name", name.into())
}

pub fn set_namespace(object: &mut Value, namespace: &str) -> Result<(), MetaError> {
    set(object, "namespace", namespace.into())
}

pub fn set_uid(object: &mut Value, uid: &str) -> Result<(), MetaError> {
    set(object, "uid", uid.into())
}

pub fn set_creation_timestamp(object: &mut Value, time: Time) -> Result<(), MetaError> {
    set(object, "creationTimestamp", time.to_string().into())
}

pub fn set_resource_version(object: &mut Value, resource_version: &str) -> Result<(), MetaError> {
    set(object, "resourceVersion", resource_version.into())
}

pub fn set_generation(object: &mut Value, generation: i64) -> Result<(), MetaError> {
    set(object, "generation", generation.into())
}

/// Marks the object as being deleted, or clears the mark with `None`.
pub fn set_deletion(
    object: &mut Value,
    time: Option<Time>,
    grace_period_seconds: Option<i64>,
) -> Result<(), MetaError> {
    match time {
        Some(time) => set(object, "deletionTimestamp", time.to_string().into())?,
        None => unset(object, "deletionTimestamp")?,
    }
    match grace_period_seconds {
        Some(seconds) => set(object, "deletionGracePeriodSeconds", seconds.into()),
        None => unset(object, "deletionGracePeriodSeconds"),
    }
}

/// `selfLink` is never served.
pub fn clear_self_link(object: &mut Value) -> Result<(), MetaError> {
    unset(object, "selfLink")
}

/// An object as the registry hands it to the store: complete except for the resource
/// version, which the store inserts at `rv_offset` when the write commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEncoding {
    /// Canonical JSON with `metadata.resourceVersion` set to `""`.
    pub bytes: Bytes,
    /// The offset in `bytes` between the quotes of that empty string.
    pub rv_offset: usize,
}

impl StoreEncoding {
    /// Serialises `object` for the store. Whatever resource version the value carries is
    /// dropped.
    ///
    /// # Errors
    /// When the value or its `metadata` is not a JSON object.
    pub fn new(object: &Value) -> Result<Self, MetaError> {
        const KEY: &str = "resourceVersion";
        let Value::Object(top) = object else {
            return Err(MetaError::NotAnObject);
        };
        let mut out = Vec::with_capacity(512);
        let mut rv_offset = None;
        let mut write_rv = |out: &mut Vec<u8>, first: bool| {
            if !first {
                out.push(b',');
            }
            out.extend_from_slice(b"\"resourceVersion\":\"");
            rv_offset = Some(out.len());
            out.push(b'"');
        };
        let mut write_metadata = |out: &mut Vec<u8>, metadata: Option<&Map<String, Value>>| {
            out.push(b'{');
            let mut first = true;
            let mut pending = true;
            for (key, value) in metadata.into_iter().flatten() {
                if key == KEY {
                    continue;
                }
                if pending && key.as_str() > KEY {
                    write_rv(out, first);
                    (first, pending) = (false, false);
                }
                write_entry(out, key, value, first);
                first = false;
            }
            if pending {
                write_rv(out, first);
            }
            out.push(b'}');
        };

        out.push(b'{');
        let mut first = true;
        let mut pending = true;
        for (key, value) in top {
            if key == "metadata" {
                let Value::Object(metadata) = value else {
                    return Err(MetaError::MetadataNotAnObject);
                };
                write_key(&mut out, key, first);
                write_metadata(&mut out, Some(metadata));
                pending = false;
            } else {
                if pending && key.as_str() > "metadata" {
                    write_key(&mut out, "metadata", first);
                    write_metadata(&mut out, None);
                    (first, pending) = (false, false);
                }
                write_entry(&mut out, key, value, first);
            }
            first = false;
        }
        if pending {
            write_key(&mut out, "metadata", first);
            write_metadata(&mut out, None);
        }
        out.push(b'}');
        match rv_offset {
            Some(rv_offset) => Ok(Self {
                bytes: out.into(),
                rv_offset,
            }),
            None => Err(MetaError::MetadataNotAnObject),
        }
    }

    /// Appends the object with `revision` as its resource version.
    pub fn write_with_revision(&self, revision: u64, out: &mut Vec<u8>) {
        let (head, tail) = self.bytes.split_at(self.rv_offset.min(self.bytes.len()));
        out.reserve(self.bytes.len() + 20);
        out.extend_from_slice(head);
        // Writing to a Vec cannot fail.
        let _ = write!(out, "{revision}");
        out.extend_from_slice(tail);
    }

    /// The object with `revision` as its resource version.
    #[must_use]
    pub fn with_revision(&self, revision: u64) -> Bytes {
        let mut out = Vec::new();
        self.write_with_revision(revision, &mut out);
        out.into()
    }
}

fn write_key(out: &mut Vec<u8>, key: &str, first: bool) {
    if !first {
        out.push(b',');
    }
    write_canonical(key, out);
    out.push(b':');
}

fn write_entry(out: &mut Vec<u8>, key: &str, value: &Value, first: bool) {
    write_key(out, key, first);
    write_canonical(value, out);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::value::to_canonical_bytes;

    const POD: &str = r#"{
        "spec": {"containers": [{"name": "c", "image": "i", "metadata": {"name": "decoy"}}]},
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "web-1",
            "namespace": "default",
            "generateName": "web-",
            "uid": "8f2b",
            "resourceVersion": "42",
            "generation": 3,
            "labels": {"tier": "front", "app": "web"},
            "annotations": {"note": "line\nbreak", "a": "b"},
            "ownerReferences": [
                {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web", "uid": "u1",
                 "controller": true, "blockOwnerDeletion": true},
                {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm", "uid": "u2"}
            ],
            "finalizers": ["example.com/hold", "kubernetes"],
            "creationTimestamp": "2024-05-06T07:08:09Z",
            "deletionTimestamp": "2024-05-06T08:00:00Z",
            "deletionGracePeriodSeconds": 30,
            "managedFields": [{"manager": "kubectl", "fieldsV1": {"f:spec": {}}}],
            "selfLink": "/x"
        },
        "status": {"phase": "Running"}
    }"#;

    #[test]
    fn extracts_every_field() {
        let m = ObjectMeta::from_json(POD.as_bytes()).unwrap();
        assert_eq!(&*m.api_version, "v1");
        assert_eq!(&*m.kind, "Pod");
        assert_eq!(&*m.name, "web-1");
        assert_eq!(&*m.namespace, "default");
        assert_eq!(&*m.generate_name, "web-");
        assert_eq!(&*m.uid, "8f2b");
        assert_eq!(&*m.resource_version, "42");
        assert_eq!(m.generation, 3);
        assert_eq!(m.labels.get("app"), Some("web"));
        assert_eq!(m.labels.get("tier"), Some("front"));
        assert_eq!(m.labels.get("none"), None);
        assert_eq!(
            m.labels.iter().collect::<Vec<_>>(),
            [("app", "web"), ("tier", "front")]
        );
        assert_eq!(m.owner_references.len(), 2);
        let controller = m.controller().unwrap();
        assert_eq!(&*controller.name, "web");
        assert!(controller.block_owner_deletion);
        assert!(!m.owner_references[1].controller);
        assert_eq!(
            &*m.finalizers,
            [Box::from("example.com/hold"), Box::from("kubernetes")]
        );
        assert_eq!(
            m.creation_timestamp,
            Some("2024-05-06T07:08:09Z".parse().unwrap())
        );
        assert_eq!(
            m.deletion_timestamp,
            Some("2024-05-06T08:00:00Z".parse().unwrap())
        );
        assert!(m.is_deleting());
        assert_eq!(m.deletion_grace_period_seconds, Some(30));
        assert!(m.has_managed_fields);
    }

    #[test]
    fn absent_and_null_fields_are_defaults() {
        for text in [
            "{}",
            r#"{"metadata":{}}"#,
            r#"{"metadata":null,"kind":null}"#,
            r#"{"metadata":{"name":null,"labels":null,"finalizers":null,"ownerReferences":null,
                "creationTimestamp":null,"managedFields":null,"generation":null,
                "deletionGracePeriodSeconds":null}}"#,
            r#"{"metadata":{"managedFields":[],"labels":{}}}"#,
        ] {
            assert_eq!(
                ObjectMeta::from_json(text.as_bytes()).unwrap(),
                ObjectMeta::default()
            );
        }
        let m = ObjectMeta::from_json(br#"{"metadata":{"labels":{"a":null}}}"#).unwrap();
        assert_eq!(m.labels.get("a"), Some(""));
    }

    #[test]
    fn rejects_what_is_not_an_object_with_well_typed_metadata() {
        for text in [
            "[]",
            "1",
            "",
            "{",
            r#"{"metadata":[]}"#,
            r#"{"metadata":{"name":1}}"#,
            r#"{"metadata":{"labels":{"a":1}}}"#,
            r#"{"metadata":{"creationTimestamp":"soon"}}"#,
        ] {
            assert!(ObjectMeta::from_json(text.as_bytes()).is_err(), "{text}");
        }
    }

    #[test]
    fn repeated_label_keys_keep_the_last_value() {
        let m =
            ObjectMeta::from_json(br#"{"metadata":{"labels":{"a":"1","b":"x","a":"2"}}}"#).unwrap();
        assert_eq!(m.labels.len(), 2);
        assert_eq!(m.labels.get("a"), Some("2"));
        let built: StringMap = [("b", "1"), ("a", "2"), ("b", "3")].into_iter().collect();
        assert_eq!(built.iter().collect::<Vec<_>>(), [("a", "2"), ("b", "3")]);
        assert!(built.contains_key("a"));
        assert!(!StringMap::default().contains_key("a"));
        assert!(StringMap::default().is_empty());
    }

    #[test]
    fn annotations_on_demand() {
        let a = annotations(POD.as_bytes()).unwrap();
        assert_eq!(a.get("note"), Some("line\nbreak"));
        assert_eq!(a.len(), 2);
        assert!(annotations(b"{}").unwrap().is_empty());
        assert!(annotations(br#"{"metadata":{"annotations":[]}}"#).is_err());
    }

    #[test]
    fn server_owned_fields() {
        let mut object = json!({"kind": "ConfigMap", "metadata": {"selfLink": "/x"}});
        set_name(&mut object, "cm").unwrap();
        set_namespace(&mut object, "ns").unwrap();
        set_uid(&mut object, "u-1").unwrap();
        set_creation_timestamp(&mut object, Time::from_unix(1_715_000_000)).unwrap();
        set_resource_version(&mut object, "7").unwrap();
        set_generation(&mut object, 1).unwrap();
        set_deletion(&mut object, Some(Time::from_unix(1_715_000_060)), Some(30)).unwrap();
        clear_self_link(&mut object).unwrap();
        assert_eq!(
            object["metadata"],
            json!({
                "name": "cm", "namespace": "ns", "uid": "u-1", "resourceVersion": "7",
                "generation": 1, "creationTimestamp": "2024-05-06T12:53:20Z",
                "deletionTimestamp": "2024-05-06T12:54:20Z", "deletionGracePeriodSeconds": 30
            })
        );
        set_deletion(&mut object, None, None).unwrap();
        assert!(object["metadata"].get("deletionTimestamp").is_none());
        assert!(
            object["metadata"]
                .get("deletionGracePeriodSeconds")
                .is_none()
        );

        let mut bare = json!({});
        set_uid(&mut bare, "u").unwrap();
        assert_eq!(bare, json!({"metadata": {"uid": "u"}}));
        assert!(matches!(
            set_uid(&mut json!([]), "u"),
            Err(MetaError::NotAnObject)
        ));
        assert!(matches!(
            set_uid(&mut json!({"metadata": 1}), "u"),
            Err(MetaError::MetadataNotAnObject)
        ));
    }

    #[test]
    fn store_encoding_equals_canonical_bytes_with_the_revision_set() {
        for object in [
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a", "uid": "u"},
                   "spec": {"x": 1.0}}),
            json!({"metadata": {"name": "a", "resourceVersion": "999", "zz": 1}}),
            json!({"metadata": {"resourceVersion": "1"}}),
            json!({"metadata": {"selfLink": "s", "uid": "u"}}),
            json!({"metadata": {}}),
            json!({"kind": "A"}),
            json!({"spec": {}}),
            json!({"a": 1, "z": 2}),
            json!({}),
        ] {
            let encoding = StoreEncoding::new(&object).unwrap();
            assert_eq!(
                &encoding.bytes[encoding.rv_offset - 1..=encoding.rv_offset],
                b"\"\""
            );
            for revision in [1, 42, u64::MAX] {
                let mut want = object.clone();
                set_resource_version(&mut want, &revision.to_string()).unwrap();
                let got = encoding.with_revision(revision);
                assert_eq!(got, to_canonical_bytes(&want), "{object}");
                let meta = ObjectMeta::from_json(&got).unwrap();
                assert_eq!(*meta.resource_version, revision.to_string());
            }
        }
    }

    #[test]
    fn store_encoding_appends_to_a_shared_buffer() {
        let encoding = StoreEncoding::new(&json!({"metadata": {"name": "a"}})).unwrap();
        let mut log = b"header".to_vec();
        encoding.write_with_revision(5, &mut log);
        assert_eq!(
            log,
            br#"header{"metadata":{"name":"a","resourceVersion":"5"}}"#
        );
    }

    #[test]
    fn store_encoding_rejects_non_objects() {
        assert!(matches!(
            StoreEncoding::new(&json!([])),
            Err(MetaError::NotAnObject)
        ));
        assert!(matches!(
            StoreEncoding::new(&json!({"metadata": "x"})),
            Err(MetaError::MetadataNotAnObject)
        ));
    }
}
