//! Patch requests. JSON merge patch is applied here; the other patch types plug in at
//! [`Registry::transform`] the same way.

use v8s_api::client::{Patch, PatchType};
use v8s_api::ident::ResourceRef;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Registry, UserInfo, WriteOptions, Written};

const SUPPORTED: [&str; 1] = ["application/merge-patch+json"];

/// RFC 7386.
fn merge(target: &mut Value, patch: Value) {
    let Value::Object(patch) = patch else {
        *target = patch;
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Default::default());
    }
    let Some(target) = target.as_object_mut() else {
        return;
    };
    for (key, value) in patch {
        if value.is_null() {
            target.remove(&key);
        } else {
            merge(target.entry(key).or_insert(Value::Null), value);
        }
    }
}

impl Registry {
    /// Patches the object, or the part of it the subresource in `target` owns.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive; 415 for a patch type that is not
    /// supported.
    pub async fn patch(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        patch: &Patch,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        if patch.patch_type != PatchType::Merge {
            return Err(Status::unsupported_media_type(&SUPPORTED));
        }
        let body: Value = serde_json::from_slice(&patch.body)
            .map_err(|e| Status::bad_request(format!("error decoding patch: {e}")))?;
        if !body.is_object() {
            return Err(Status::bad_request(
                "error decoding patch: json: cannot unmarshal into Go value of type \
                 map[string]interface {}",
            ));
        }
        let apply = move |current: &Value| {
            let mut patched = current.clone();
            merge(&mut patched, body.clone());
            Ok(patched)
        };
        self.transform(user, target, &apply, options).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn merge_patch_follows_the_rfc_examples() {
        let cases = [
            (json!({"a": "b"}), json!({"a": "c"}), json!({"a": "c"})),
            (
                json!({"a": "b"}),
                json!({"b": "c"}),
                json!({"a": "b", "b": "c"}),
            ),
            (json!({"a": "b"}), json!({"a": null}), json!({})),
            (json!({"a": ["b"]}), json!({"a": "c"}), json!({"a": "c"})),
            (
                json!({"a": {"b": "c"}}),
                json!({"a": {"b": "d", "c": null}}),
                json!({"a": {"b": "d"}}),
            ),
            (
                json!({"a": [{"b": "c"}]}),
                json!({"a": [1]}),
                json!({"a": [1]}),
            ),
            (
                json!({"e": null}),
                json!({"a": 1}),
                json!({"e": null, "a": 1}),
            ),
            (
                json!({}),
                json!({"a": {"bb": {"ccc": null}}}),
                json!({"a": {"bb": {}}}),
            ),
        ];
        for (mut target, patch, expected) in cases {
            merge(&mut target, patch);
            assert_eq!(target, expected);
        }
    }
}
