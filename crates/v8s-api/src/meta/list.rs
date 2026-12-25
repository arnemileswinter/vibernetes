//! Views of served bytes that copy no object: a list response cut into its items, and an
//! object reduced to its metadata.

use bytes::Bytes;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::{MetaError, nullable, top_level};

/// A list response: its own metadata and the bytes of each item, which are slices of the
/// response body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SplitList {
    pub kind: String,
    pub resource_version: String,
    pub continue_token: Option<String>,
    pub remaining_item_count: Option<u64>,
    pub items: Vec<Bytes>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireListMeta {
    #[serde(default, deserialize_with = "nullable")]
    resource_version: String,
    #[serde(default, rename = "continue")]
    continue_token: Option<String>,
    #[serde(default)]
    remaining_item_count: Option<u64>,
}

#[derive(Default, Deserialize)]
struct WireList<'a> {
    #[serde(default, deserialize_with = "nullable")]
    kind: String,
    #[serde(default, deserialize_with = "nullable")]
    metadata: WireListMeta,
    #[serde(default, borrow, deserialize_with = "nullable")]
    items: Vec<&'a RawValue>,
}

/// Cuts a `*List` response body into its items without decoding them.
///
/// # Errors
/// When the body is not a JSON object with the shape of a list.
pub fn split_list(body: &Bytes) -> Result<SplitList, MetaError> {
    let WireList {
        kind,
        metadata,
        items,
    } = top_level(body)?;
    Ok(SplitList {
        kind,
        resource_version: metadata.resource_version,
        continue_token: metadata.continue_token.filter(|token| !token.is_empty()),
        remaining_item_count: metadata.remaining_item_count,
        items: items
            .into_iter()
            .map(|item| body.slice_ref(item.get().as_bytes()))
            .collect(),
    })
}

/// The `meta.k8s.io/v1` `PartialObjectMetadata` of an object: its metadata, verbatim, and
/// nothing else.
///
/// # Errors
/// When the bytes are not a JSON object.
pub fn partial_object_metadata(object: &[u8]) -> Result<Bytes, MetaError> {
    #[derive(Default, Deserialize)]
    struct Wire<'a> {
        #[serde(default, borrow)]
        metadata: Option<&'a RawValue>,
    }
    const HEAD: &str =
        r#"{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":"#;
    let metadata = top_level::<Wire<'_>>(object)?
        .metadata
        .map_or("{}", RawValue::get);
    if !metadata.starts_with('{') {
        return Err(MetaError::MetadataNotAnObject);
    }
    let mut out = Vec::with_capacity(HEAD.len() + metadata.len() + 1);
    out.extend_from_slice(HEAD.as_bytes());
    out.extend_from_slice(metadata.as_bytes());
    out.push(b'}');
    Ok(out.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::ObjectMeta;

    #[test]
    fn items_are_slices_of_the_body() {
        let body = Bytes::from_static(
            br#"{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"42","continue":"next","remainingItemCount":7},"items":[{"metadata":{"name":"a","labels":{"x":"]}"}}}, {"metadata":{"name":"b"},"spec":{"containers":[{"name":"c"}]}}]}"#,
        );
        let list = split_list(&body).unwrap();
        assert_eq!(list.kind, "PodList");
        assert_eq!(list.resource_version, "42");
        assert_eq!(list.continue_token.as_deref(), Some("next"));
        assert_eq!(list.remaining_item_count, Some(7));
        assert_eq!(list.items.len(), 2);
        let range = body.as_ptr_range();
        for (item, name) in list.items.iter().zip(["a", "b"]) {
            assert!(range.contains(&item.as_ptr()));
            assert_eq!(&*ObjectMeta::from_json(item).unwrap().name, name);
        }
        assert_eq!(
            &list.items[1][..],
            br#"{"metadata":{"name":"b"},"spec":{"containers":[{"name":"c"}]}}"#
        );
    }

    #[test]
    fn empty_and_null_lists() {
        for body in [
            &br#"{"metadata":{"resourceVersion":"1","continue":""},"items":[]}"#[..],
            br#"{"metadata":{"resourceVersion":"1"},"items":null}"#,
            br#"{"metadata":{"resourceVersion":"1"}}"#,
        ] {
            let list = split_list(&Bytes::copy_from_slice(body)).unwrap();
            assert_eq!(list.resource_version, "1");
            assert_eq!(list.continue_token, None);
            assert!(list.items.is_empty());
        }
    }

    #[test]
    fn what_is_not_a_list_is_rejected() {
        for body in [&b"[]"[..], b"{\"items\":{}}", b"{\"items\":[1,]}", b""] {
            assert!(split_list(&Bytes::copy_from_slice(body)).is_err());
        }
    }

    #[test]
    fn partial_metadata_keeps_the_metadata_verbatim() {
        let object = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","uid":"u","annotations":{"k":"v"}},"spec":{"nodeName":"n"}}"#;
        let partial = partial_object_metadata(object).unwrap();
        assert_eq!(
            &partial[..],
            br#"{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"a","uid":"u","annotations":{"k":"v"}}}"#
        );
        let meta = ObjectMeta::from_json(&partial).unwrap();
        assert_eq!(&*meta.kind, "PartialObjectMetadata");
        assert_eq!(&*meta.uid, "u");
        assert_eq!(
            &partial_object_metadata(b"{}").unwrap()[..],
            br#"{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{}}"#
        );
        assert!(partial_object_metadata(br#"{"metadata":[]}"#).is_err());
        assert!(partial_object_metadata(b"1").is_err());
    }
}
