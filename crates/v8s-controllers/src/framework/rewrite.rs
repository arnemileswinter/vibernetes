//! Writing back an object that was changed through a type of this build. The API may serve
//! fields the type does not have; what is written has them as they were read.

use std::collections::HashMap;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use v8s_api::client::Object;

/// `stored` with what differs between it, seen as a `T`, and `new`. All that `T` does not
/// know stays, except in a list element that `new` changes: such an element is replaced as
/// a whole, since nothing says which of the old ones it was.
///
/// The body carries the resource version of `new`, whichever version `stored` is, and none
/// if `new` has none.
///
/// # Errors
/// When `stored` does not have the shape of `T`.
pub fn rewritten<T>(stored: &Object, new: &T) -> Result<Bytes, serde_json::Error>
where
    T: Serialize + DeserializeOwned,
{
    let mut object: Value = stored.decode()?;
    let known = serde_json::to_value(stored.decode::<T>()?)?;
    carry(&mut object, &known, serde_json::to_value(new)?);
    serde_json::to_vec(&object).map(Bytes::from)
}

/// Applies the way from `known` to `new` to `stored`, which `known` is the typed view of.
fn carry(stored: &mut Value, known: &Value, new: Value) {
    if *known == new {
        return;
    }
    match (stored, known, new) {
        (Value::Object(stored), Value::Object(known), Value::Object(new)) => {
            stored.retain(|field, _| new.contains_key(field) || !known.contains_key(field));
            for (field, new) in new {
                match (stored.get_mut(&field), known.get(&field)) {
                    (Some(stored), Some(known)) => carry(stored, known, new),
                    _ => {
                        stored.insert(field, new);
                    }
                }
            }
        }
        (Value::Array(stored), Value::Array(known), Value::Array(new)) => {
            *stored = elements(std::mem::take(stored), known, new);
        }
        (stored, _, new) => *stored = new,
    }
}

/// The elements of `new`, those that were there before as they are stored.
fn elements(stored: Vec<Value>, known: &[Value], new: Vec<Value>) -> Vec<Value> {
    let mut before: HashMap<String, Vec<Value>> = HashMap::new();
    for (stored, known) in stored.into_iter().zip(known).rev() {
        before.entry(known.to_string()).or_default().push(stored);
    }
    new.into_iter()
        .map(|new| {
            let same = before.get_mut(&new.to_string()).and_then(Vec::pop);
            same.unwrap_or(new)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{ObjectReference, ServiceAccount};
    use serde_json::json;

    use super::*;

    fn written(stored: &Value, change: impl FnOnce(&mut ServiceAccount)) -> Value {
        let stored = Object::from_bytes(stored.to_string().into()).unwrap();
        let mut account: ServiceAccount = stored.decode().unwrap();
        change(&mut account);
        serde_json::from_slice(&rewritten(&stored, &account).unwrap()).unwrap()
    }

    #[test]
    fn what_the_type_does_not_know_stays() {
        let stored = json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "name": "a",
                "resourceVersion": "5",
                "labels": {"gone": "1", "kept": "1"},
                "annotations": {"only": "1"},
                "future": {"deep": [1]},
            },
            "secrets": [
                {"name": "x", "future": 1},
                {"name": "y", "future": 2},
                {"name": "y", "future": 3},
                {"name": "z", "future": 4},
            ],
            "future": null,
        });
        assert_eq!(written(&stored, |_| {}), stored);

        let new = written(&stored, |account| {
            account.metadata.annotations = None;
            let labels = account.metadata.labels.as_mut().unwrap();
            labels.remove("gone");
            labels.insert("new".to_owned(), "1".to_owned());
            account.automount_service_account_token = Some(false);
            let secrets = account.secrets.as_mut().unwrap();
            secrets.remove(0);
            secrets[2].namespace = Some("n".to_owned());
            secrets.push(ObjectReference {
                name: Some("w".to_owned()),
                ..ObjectReference::default()
            });
        });
        assert_eq!(
            new,
            json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {
                    "name": "a",
                    "resourceVersion": "5",
                    "labels": {"kept": "1", "new": "1"},
                    "future": {"deep": [1]},
                },
                "automountServiceAccountToken": false,
                "secrets": [
                    {"name": "y", "future": 2},
                    {"name": "y", "future": 3},
                    {"name": "z", "namespace": "n"},
                    {"name": "w"},
                ],
                "future": null,
            })
        );
    }

    #[test]
    fn the_version_the_change_was_made_on_is_the_one_sent() {
        let stored = json!({"metadata": {"name": "a", "resourceVersion": "7"}, "future": 1});
        let new = written(&stored, |account| {
            account.metadata.resource_version = Some("5".to_owned());
        });
        assert_eq!(new["metadata"]["resourceVersion"], "5");
        assert_eq!(new["future"], 1);
        assert_eq!(
            (&new["apiVersion"], &new["kind"]),
            (&json!("v1"), &json!("ServiceAccount"))
        );
    }
}
